// IR path emulation for indirect dispatch recovery (BUILD_PLAN Phase 3
// WS3). See include/dc/ir_path_emu.hpp for the contract.
//
// Design: a forward may-value-set dataflow over registers (the same
// CallTargetEnv model resolveIndirectCallTargets uses) is extended so
// that an Assign whose value is a word-table load proves the loaded
// target set whenever the table index is bounded — by an env-proven
// value set, an `x & m` mask, or a range proven by dominating CondJump
// guards. Because the proof runs inside the dataflow transfer, multi-path
// merges (PathMeld) union the per-path target sets for free, and clobbers
// kill them exactly like register values.
//
// Guard-range proofs are the new capability beyond calls.cpp: for each
// CondJump dominating the use block whose edge toward the use is forced
// (the other successor cannot reach the use), collectBounds extracts the
// index constraint and boundsToIndexRange folds it; constraints from all
// such guards intersect (must-facts). A freshness scan proves no
// statement between guard and use redefines or clobbers the index
// expression's leaf registers.

#include "passes/passes_internal.hpp"
#include "dc/ir_path_emu.hpp"

#include <algorithm>
#include <optional>
#include <set>
#include <unordered_map>
#include <unordered_set>

namespace dc {
namespace {

// Hard caps keep the analysis bounded on hostile/huge functions. Sites
// exceeding them simply produce no result (all-or-nothing).
constexpr int kMaxEmuBlocks = 1024;      // CFG size limit for the engine
constexpr int kMaxEmuCandidates = 256;   // max enumerated slot indices
constexpr int kMaxEmuTargets = 256;      // max unique targets per site
constexpr int kMaxEmuRegion = 2048;      // freshness-region DFS budget
constexpr int kMaxEmuWorklist = 65536;   // env fixpoint step budget
constexpr int kMaxEmuGuardAlts = 32;     // DNF alternatives per guard
constexpr int kMaxEmuBoundAlts = 64;     // merged alternatives across guards

// ---------------------------------------------------------------------------
// DNF guard bounds for call-table indices.
//
// Duplicated from src/passes/switch.cpp (collectBoundLeaf /
// collectBoundsDnfRec / collectBoundsDnf / normalizeRanges): those helpers
// live in the switch pass's anonymous namespace and src/passes is owned by
// another lane this round, so the call-table path keeps a local copy with
// identical semantics. Each alternative is one conjunction of
// detail::RawBound that folds to a single interval via
// detail::boundsToIndexRange; the outer list is the union of alternatives,
// so a disjunctive guard like `a <=u 3 || (a >=u 8 && a <=u 11)` proves the
// index set [0,3] U [8,11] instead of being rejected outright.
// ---------------------------------------------------------------------------

using BoundAlt = std::vector<detail::RawBound>;
using BoundAlts = std::vector<BoundAlt>;

// Leaf comparison -> single RawBound. Mirrors the tail of
// detail::collectBounds: immediate on the right (swapped compare when it
// was on the left), the proven-range space picked by sameExpr against
// value/idxRaw/indexExpr, Eq/Ne yielding only exact points, and polarity
// applied via detail::boundNegateCmp on the false side.
bool boundLeaf(const ExprPtr& cond, bool truth, const ExprPtr& idxRaw,
               const ExprPtr& indexExpr, const ExprPtr& value,
               detail::RawBound& out, const ArchInfo& arch) {
    if (!cond || cond->kind != Expr::Kind::Bin) return false;
    const BinOp op = cond->binOp;
    if (!detail::isIntCompare(op, arch)) return false;

    const ExprPtr* valSide = nullptr;
    int64_t k = 0;
    BinOp cop = op;
    if (cond->rhs && cond->rhs->kind == Expr::Kind::Imm) {
        valSide = &cond->lhs;
        k = cond->rhs->imm;
    } else if (cond->lhs && cond->lhs->kind == Expr::Kind::Imm) {
        valSide = &cond->rhs;
        k = cond->lhs->imm;
        cop = detail::boundSwapCmp(op, arch);
    } else {
        return false;
    }
    if (!*valSide) return false;

    detail::BoundSpace space;
    if (sameExpr(*valSide, value)) {
        space = detail::BoundSpace::kValue;
    } else if (sameExpr(*valSide, idxRaw) || sameExpr(*valSide, indexExpr)) {
        space = detail::BoundSpace::kIndex;
    } else {
        return false;
    }

    if (cop == BinOp::Eq || cop == BinOp::Ne) {
        // Only equality yields a usable point; disequality cannot bound.
        const bool equal = (cop == BinOp::Eq) == truth;
        if (!equal) return false;
        out = {space, BinOp::Eq, k, true};
        return true;
    }
    if (!truth) cop = detail::boundNegateCmp(cop, arch);
    out = {space, cop, k, false};
    return true;
}

// DNF recursive worker: appends the alternatives proving `cond == truth`
// to `out`. And-true / Or-false are conjunctions (cross product of the
// sides' alternatives); And-false / Or-true are disjunctions (union).
// `(cmp) == 0` / `!= 0` wrappers unwrap exactly like detail::collectBounds.
bool collectBoundsDnfRec(const ExprPtr& cond, bool truth,
                         const ExprPtr& idxRaw, const ExprPtr& indexExpr,
                         const ExprPtr& value, BoundAlts& out,
                         const ArchInfo& arch) {
    if (!cond) return false;
    if (cond->kind == Expr::Kind::Un && cond->unOp == UnOp::LogNot)
        return collectBoundsDnfRec(cond->lhs, !truth, idxRaw, indexExpr,
                                   value, out, arch);
    if (cond->kind != Expr::Kind::Bin) return false;
    const BinOp op = cond->binOp;
    if (op == BinOp::And || op == BinOp::Or) {
        const bool conjunctive = (op == BinOp::And) == truth;
        BoundAlts la, ra;
        if (!collectBoundsDnfRec(cond->lhs, truth, idxRaw, indexExpr, value,
                                 la, arch) ||
            !collectBoundsDnfRec(cond->rhs, truth, idxRaw, indexExpr, value,
                                 ra, arch))
            return false;
        if (conjunctive) {
            for (const auto& a : la) {
                for (const auto& b : ra) {
                    BoundAlt m = a;
                    m.insert(m.end(), b.begin(), b.end());
                    out.push_back(std::move(m));
                    if (out.size() > static_cast<size_t>(kMaxEmuGuardAlts))
                        return false;  // DNF blow-up cap
                }
            }
        } else {
            out.insert(out.end(), la.begin(), la.end());
            out.insert(out.end(), ra.begin(), ra.end());
            if (out.size() > static_cast<size_t>(kMaxEmuGuardAlts))
                return false;
        }
        return true;
    }
    // `(cmp) == 0` / `(cmp) != 0` wrappers around a comparison.
    if ((op == BinOp::Eq || op == BinOp::Ne) &&
        ((cond->rhs && cond->rhs->kind == Expr::Kind::Imm &&
          cond->rhs->imm == 0) ||
         (cond->lhs && cond->lhs->kind == Expr::Kind::Imm &&
          cond->lhs->imm == 0))) {
        const ExprPtr& inner =
            (cond->rhs && cond->rhs->kind == Expr::Kind::Imm &&
             cond->rhs->imm == 0)
                ? cond->lhs
                : cond->rhs;
        // cond == truth  <=>  inner == (op == Ne ? truth : !truth)
        return collectBoundsDnfRec(inner, op == BinOp::Ne ? truth : !truth,
                                   idxRaw, indexExpr, value, out, arch);
    }
    detail::RawBound b;
    if (!boundLeaf(cond, truth, idxRaw, indexExpr, value, b, arch))
        return false;
    out.push_back({b});
    return true;
}

// collectBounds in DNF: `out` receives the union of bound conjunctions
// proven when `cond` evaluates to `truth`. Returns false on any
// unsupported shape — same all-or-nothing contract as
// detail::collectBounds.
bool collectBoundsDnf(const ExprPtr& cond, bool truth, const ExprPtr& idxRaw,
                      const ExprPtr& indexExpr, const ExprPtr& value,
                      BoundAlts& out, const ArchInfo& arch) {
    out.clear();
    return collectBoundsDnfRec(cond, truth, idxRaw, indexExpr, value, out,
                               arch);
}

// Sorts and merges overlapping or touching inclusive intervals. Adjacent
// runs ([0,3] + [4,7]) merge because their union IS contiguous.
void normalizeRanges(std::vector<std::pair<int64_t, int64_t>>& rs) {
    std::sort(rs.begin(), rs.end());
    std::vector<std::pair<int64_t, int64_t>> m;
    for (const auto& r : rs) {
        if (r.first > r.second) continue;
        if (!m.empty() && r.first <= m.back().second + 1) {
            m.back().second = std::max(m.back().second, r.second);
        } else {
            m.push_back(r);
        }
    }
    rs = std::move(m);
}

// Where an index/target expression is evaluated: block `block`, with
// only stmts[0, prefixEnd) preceding it.
struct UsePt {
    int block = -1;
    int prefixEnd = 0;
    bool guardsOk = false;  // clean-CFG flag for guard/certified proofs
};

struct EnumResult {
    std::vector<Addr> targets;                    // sorted unique
    std::vector<std::pair<uint32_t, Addr>> indexed;  // slot -> target
};

class PathEmu {
public:
    PathEmu(const Function& f, const ProgramView& e, const ArchInfo& a)
        : fn(f), elf(e), arch(a) {}

    IrPathSites run() {
        n = static_cast<int>(fn.blocks.size());
        if (n == 0 || n > kMaxEmuBlocks) return {};
        reachCache.reserve(256);
        domChainCache.reserve(256);
        buildCfg();
        if (!reachable[entryIdx()]) return {};
        computeGuardsOk();
        if (!computeEnv()) return {};
        if (guardsOk) {
            computeDom();
            // certifyReg may have probed dominatorsOf during computeEnv,
            // before dom[] existed — drop those empty cached chains.
            domChainCache.clear();
        }
        return collectSites();
    }

private:
    const Function& fn;
    const ProgramView& elf;
    const ArchInfo& arch;
    int n = 0;
    std::vector<std::vector<int>> preds, succs;
    std::vector<char> reachable;
    bool guardsOk = false;
    std::vector<std::optional<detail::CallTargetEnv>> in, outEnv;
    // Dominator bitsets over block ids (only when guardsOk).
    int domWords = 0;
    std::vector<std::vector<uint64_t>> dom;
    mutable std::unordered_map<int, std::vector<char>> reachCache;
    mutable std::unordered_map<int, std::vector<int>> domChainCache;

    int entryIdx() const {
        return (fn.entry >= 0 && fn.entry < n) ? fn.entry : 0;
    }

    void buildCfg() {
        preds.assign(n, {});
        succs.assign(n, {});
        for (int i = 0; i < n; ++i) {
            for (int s : fn.blocks[i].succ)
                if (s >= 0 && s < n) {
                    succs[i].push_back(s);
                    preds[s].push_back(i);
                }
        }
        reachable.assign(n, 0);
        std::vector<int> wl{entryIdx()};
        reachable[entryIdx()] = 1;
        for (size_t h = 0; h < wl.size(); ++h) {
            for (int s : succs[wl[h]])
                if (!reachable[s]) {
                    reachable[s] = 1;
                    wl.push_back(s);
                }
        }
    }

    // Guard-derived bounds are only sound when every CFG edge is known:
    // a non-switch IndirectJump has unknown successors that could bypass
    // any dominator, and a decode gap means blocks (and edges) are
    // missing entirely.
    void computeGuardsOk() {
        guardsOk = fn.decodeHaltPc == 0;
        for (const auto& b : fn.blocks) {
            if (b.term.kind == TermKind::IndirectJump && !b.term.isSwitch) {
                guardsOk = false;
                break;
            }
        }
    }

    // ---- forward may-value-set env (CallTargetEnv model) ---------------

    // Transfer for one statement at use-point `up`. Mirrors the
    // resolveIndirectCallTargets transfer, extended so table-load assigns
    // prove their target sets through proveIndexSet.
    void applyStmt(const Stmt& s, detail::CallTargetEnv& env,
                   std::unordered_map<uint32_t, ExprPtr>& defs,
                   const UsePt& up) {
        using detail::CallTargetSet;
        switch (s.kind) {
            case StmtKind::Assign:
                if (s.dst == arch.conv.zeroReg) {
                    env[arch.conv.zeroReg] = CallTargetSet{0};
                } else {
                    CallTargetSet vals;
                    if (detail::evalCallTargetSet(s.value, env, vals, arch) &&
                        !vals.empty()) {
                        env[s.dst] = std::move(vals);
                    } else {
                        EnumResult er;
                        if (tableProof(s.value, env, defs, up, er)) {
                            env[s.dst] = CallTargetSet(er.targets.begin(),
                                                       er.targets.end());
                        } else {
                            env.erase(s.dst);
                        }
                    }
                    defs[s.dst] = s.value;
                }
                return;
            case StmtKind::Call:
                for (uint32_t r : arch.regs.intIds())
                    if (isCallerSaved(r, arch)) {
                        env.erase(r);
                        defs.erase(r);
                    }
                return;
            case StmtKind::Syscall:
                for (uint32_t r : arch.conv.intArgRegs) {
                    env.erase(r);
                    defs.erase(r);
                }
                for (uint32_t r : arch.conv.scratchRegs) {
                    env.erase(r);
                    defs.erase(r);
                }
                return;
            case StmtKind::Store:
                return;
        }
    }

    void transferBlock(int b, detail::CallTargetEnv& env) {
        std::unordered_map<uint32_t, ExprPtr> defs;
        int i = 0;
        for (const auto& s : fn.blocks[b].stmts) {
            UsePt up{b, i, guardsOk};
            applyStmt(s, env, defs, up);
            env[arch.conv.zeroReg] = detail::CallTargetSet{0};
            ++i;
        }
    }

    bool computeEnv() {
        const int entry = entryIdx();
        in.assign(n, std::nullopt);
        outEnv.assign(n, std::nullopt);
        in[entry] = detail::CallTargetEnv{
            {arch.conv.zeroReg, detail::CallTargetSet{0}}};
        std::vector<char> queued(n, 1);
        std::vector<int> wl;
        wl.reserve(n);
        for (int i = 0; i < n; ++i) wl.push_back(i);
        size_t steps = 0;
        for (size_t head = 0; head < wl.size(); ++head) {
            if (++steps > static_cast<size_t>(kMaxEmuWorklist)) return false;
            const int b = wl[head];
            queued[b] = 0;
            std::optional<detail::CallTargetEnv> bin;
            if (b == entry) {
                bin = detail::CallTargetEnv{
                    {arch.conv.zeroReg, detail::CallTargetSet{0}}};
            } else {
                for (int p : preds[b]) {
                    if (!outEnv[p] || !reachable[p]) continue;
                    if (!bin) {
                        bin = *outEnv[p];
                        continue;
                    }
                    for (auto it = bin->begin(); it != bin->end();) {
                        const auto jt = outEnv[p]->find(it->first);
                        if (jt == outEnv[p]->end() ||
                            !detail::mergeCallTargetSets(it->second,
                                                         jt->second, arch))
                            it = bin->erase(it);
                        else
                            ++it;
                    }
                }
            }
            in[b] = bin;
            std::optional<detail::CallTargetEnv> res;
            if (bin) {
                detail::CallTargetEnv env = *bin;
                transferBlock(b, env);
                env[arch.conv.zeroReg] = detail::CallTargetSet{0};
                res = std::move(env);
            }
            if (res != outEnv[b]) {
                outEnv[b] = std::move(res);
                for (int s : succs[b]) {
                    if (!queued[s]) {
                        queued[s] = 1;
                        wl.push_back(s);
                    }
                }
            }
        }
        return true;
    }

    // ---- dominators (bitsets; guardsOk only) ----------------------------

    static int popcount64(uint64_t v) {
        int c = 0;
        while (v) { c += static_cast<int>(v & 1); v >>= 1; }
        return c;
    }

    void computeDom() {
        domWords = (n + 63) / 64;
        dom.assign(n, std::vector<uint64_t>(domWords, 0));
        const int entry = entryIdx();
        auto setBit = [&](int b, int x) {
            dom[b][x >> 6] |= uint64_t{1} << (x & 63);
        };
        auto getBit = [&](int b, int x) -> bool {
            return (dom[b][x >> 6] >> (x & 63)) & 1;
        };
        // Reachable universe.
        std::vector<uint64_t> all(domWords, 0);
        for (int i = 0; i < n; ++i)
            if (reachable[i]) all[i >> 6] |= uint64_t{1} << (i & 63);
        for (int i = 0; i < n; ++i) {
            if (!reachable[i]) continue;
            dom[i] = (i == entry) ? std::vector<uint64_t>(domWords, 0)
                                  : all;
            if (i == entry) setBit(entry, entry);
        }
        bool changed = true;
        for (int iter = 0; iter < n && changed; ++iter) {
            changed = false;
            for (int b = 0; b < n; ++b) {
                if (!reachable[b] || b == entry) continue;
                // new = {b} U intersect(dom[p] for reachable preds p)
                std::vector<uint64_t> acc = all;
                bool first = true;
                for (int p : preds[b]) {
                    if (!reachable[p]) continue;
                    if (first) {
                        acc = dom[p];
                        first = false;
                    } else {
                        for (int w = 0; w < domWords; ++w)
                            acc[w] &= dom[p][w];
                    }
                }
                if (first) acc.assign(domWords, 0);  // no reachable preds
                acc[b >> 6] |= uint64_t{1} << (b & 63);
                if (acc != dom[b]) {
                    dom[b] = std::move(acc);
                    changed = true;
                }
            }
        }
    }

    // Proper dominators of `b`, nearest first (the dominator chain is
    // totally ordered; deeper dominators have larger dom sets).
    std::vector<int> dominatorsOf(int b) const {
        const auto cit = domChainCache.find(b);
        if (cit != domChainCache.end()) return cit->second;
        std::vector<int> outv;
        if (dom.empty() || b < 0 || b >= n || !reachable[b]) {
            domChainCache.emplace(b, outv);
            return outv;
        }
        for (int d = 0; d < n; ++d) {
            if (d == b) continue;
            if ((dom[b][d >> 6] >> (d & 63)) & 1) outv.push_back(d);
        }
        std::sort(outv.begin(), outv.end(), [&](int x, int y) {
            int cx = 0, cy = 0;
            for (uint64_t w : dom[x]) cx += popcount64(w);
            for (uint64_t w : dom[y]) cy += popcount64(w);
            return cx > cy;
        });
        domChainCache.emplace(b, outv);
        return outv;
    }

    // Blocks that can reach `b` (inclusive), over the succ CFG.
    const std::vector<char>& reachTo(int b) const {
        auto it = reachCache.find(b);
        if (it != reachCache.end()) return it->second;
        std::vector<char> r(n, 0);
        std::vector<int> wl{b};
        r[b] = 1;
        for (size_t h = 0; h < wl.size(); ++h) {
            for (int p : preds[wl[h]])
                if (!r[p]) {
                    r[p] = 1;
                    wl.push_back(p);
                }
        }
        return reachCache.emplace(b, std::move(r)).first->second;
    }

    // ---- certified cross-block index resolution -------------------------

    // True when stmt clobbers/defines leaf reg r.
    bool stmtKillsReg(const Stmt& s, uint32_t r) const {
        if (s.kind == StmtKind::Assign) return s.dst == r;
        if (s.kind == StmtKind::Call) return isCallerSaved(r, arch);
        if (s.kind == StmtKind::Syscall) return detail::syscallClobbers(r, arch);
        return false;
    }

    // Certifies that reg r has a single reaching definition dominating the
    // use point: exactly one block reaching the use assigns r, that block
    // dominates the use block, and no clobbering call/syscall sits between
    // the def and the use. Returns the defining expression on success.
    bool certifyReg(uint32_t r, const UsePt& up, ExprPtr& defOut) const {
        if (!guardsOk || r == arch.conv.zeroReg) return false;
        const std::vector<char>& reach = reachTo(up.block);
        // Locate the unique assign block inside the reach set.
        int defBlock = -1;
        size_t defIdx = 0;
        ExprPtr defVal;
        int assignBlocks = 0;
        for (int b = 0; b < n; ++b) {
            if (!reach[b]) continue;
            bool has = false;
            size_t last = 0;
            ExprPtr val;
            for (size_t i = 0; i < fn.blocks[b].stmts.size(); ++i) {
                const Stmt& s = fn.blocks[b].stmts[i];
                if (s.kind == StmtKind::Assign && s.dst == r) {
                    has = true;
                    last = i;
                    val = s.value;
                }
            }
            if (!has) continue;
            ++assignBlocks;
            if (assignBlocks > 1) return false;
            defBlock = b;
            defIdx = last;
            defVal = val;
        }
        if (assignBlocks != 1 || defBlock < 0) return false;
        // The unique def block must dominate the use block.
        const auto doms = dominatorsOf(up.block);
        if (std::find(doms.begin(), doms.end(), defBlock) == doms.end())
            return false;
        // Within the def block, nothing after the assign may clobber r
        // (a later Assign to r cannot exist — this is the last one).
        const auto& dstmts = fn.blocks[defBlock].stmts;
        for (size_t i = defIdx + 1; i < dstmts.size(); ++i)
            if (stmtKillsReg(dstmts[i], r)) return false;
        // Within the use block prefix, nothing may clobber/define r
        // (an Assign would already have been resolved into the expr).
        const auto& ustmts = fn.blocks[up.block].stmts;
        const int pe = std::min<int>(up.prefixEnd,
                                     static_cast<int>(ustmts.size()));
        for (int i = 0; i < pe; ++i)
            if (stmtKillsReg(ustmts[i], r)) return false;
        // Between def and use: every block reachable from the def that can
        // still reach the use must not clobber r.
        std::unordered_set<int> between;
        {
            std::vector<int> wl;
            for (int s : succs[defBlock])
                if (s != defBlock && reach[s]) {
                    between.insert(s);
                    wl.push_back(s);
                }
            for (size_t h = 0; h < wl.size() && between.size() <= static_cast<size_t>(kMaxEmuRegion);
                 ++h) {
                for (int s : succs[wl[h]])
                    if (!between.count(s) && s != defBlock && reach[s]) {
                        between.insert(s);
                        wl.push_back(s);
                    }
            }
            if (between.size() > static_cast<size_t>(kMaxEmuRegion)) return false;
        }
        for (int b : between) {
            if (b == up.block) continue;  // prefix already checked
            for (const auto& s : fn.blocks[b].stmts)
                if (stmtKillsReg(s, r)) return false;
        }
        defOut = defVal;
        return true;
    }

    // Substitutes certified single-def registers inside `idx`.
    ExprPtr substituteCertified(const ExprPtr& idx, const UsePt& up) const {
        if (!idx || !guardsOk) return idx;
        std::unordered_set<uint32_t> reads;
        collectReads(idx, reads);
        std::unordered_map<uint32_t, ExprPtr> defs;
        for (uint32_t r : reads) {
            ExprPtr e;
            if (certifyReg(r, up, e)) defs[r] = e;
        }
        if (defs.empty()) return idx;
        return resolveRegExprs(idx, defs);
    }

    // ---- guard-range proof ----------------------------------------------

    // Freshness: no statement on any path from the guard's chosen edge to
    // the use point may redefine or clobber a leaf register of the index
    // expression. Region = forward-reachable from `chosen` intersected
    // with reachTo(use block); the use block is scanned only up to
    // prefixEnd, and the guard's own stmts are exempt (they precede the
    // condition the bound was measured on).
    bool regionStable(int guardBlock, int chosen, const UsePt& up,
                      const std::unordered_set<uint32_t>& leafRegs) const {
        const std::vector<char>& reach = reachTo(up.block);
        std::unordered_set<int> seen;
        std::vector<int> wl{chosen};
        seen.insert(chosen);
        for (size_t h = 0; h < wl.size(); ++h) {
            if (seen.size() > static_cast<size_t>(kMaxEmuRegion)) return false;
            const int b = wl[h];
            // The use block terminates every path: its prefix is checked
            // separately below and its successors are irrelevant.
            if (b == up.block) continue;
            const int lim = (b == guardBlock)
                                ? 0
                                : static_cast<int>(fn.blocks[b].stmts.size());
            for (int i = 0; i < lim; ++i) {
                const Stmt& s = fn.blocks[b].stmts[i];
                for (uint32_t r : leafRegs)
                    if (stmtKillsReg(s, r)) return false;
            }
            for (int s : succs[b]) {
                if (s == guardBlock || !reach[s] || seen.count(s) ||
                    s == up.block)
                    continue;
                seen.insert(s);
                wl.push_back(s);
            }
        }
        // Use-block prefix.
        const auto& ustmts = fn.blocks[up.block].stmts;
        const int pe = std::min<int>(up.prefixEnd,
                                     static_cast<int>(ustmts.size()));
        for (int i = 0; i < pe; ++i) {
            const Stmt& s = ustmts[i];
            for (uint32_t r : leafRegs)
                if (stmtKillsReg(s, r)) return false;
        }
        return true;
    }

    // Intersect the index ranges proven by every dominating CondJump whose
    // edge toward the use is forced. Each guard contributes a DNF union of
    // bound conjunctions; the intersection is distributed over the unions
    // (the same construction recoverSwitches' guard-chain attempt uses),
    // so disjunctive guards prove range SETS like [0,3] U [8,11] and
    // multi-guard chains intersect per alternative. A guard that cannot
    // be parsed or whose freshness region is unstable simply contributes
    // no constraint — every retained guard is still an independent
    // must-fact, so the result stays a proven superset of the true index
    // set. Returns the sorted disjoint proven index ranges; false when no
    // guard proved a bound (or the merged set cannot fold to intervals).
    bool guardRanges(const ExprPtr& idxRaw, const ExprPtr& idxResolved,
                     const UsePt& up,
                     std::vector<std::pair<int64_t, int64_t>>& ranges)
        const {
        ranges.clear();
        ExprPtr value;
        int64_t delta = 0;
        detail::splitSwitchIndex(idxResolved ? idxResolved : idxRaw, value,
                                 delta);
        std::unordered_set<uint32_t> leafRegs;
        collectReads(idxRaw, leafRegs);
        if (idxResolved) collectReads(idxResolved, leafRegs);
        if (value) collectReads(value, leafRegs);
        leafRegs.erase(arch.conv.zeroReg);

        // `proven` accumulates one merged RawBound conjunction per DNF
        // alternative across all guards; the single empty conjunction
        // seeds it (no constraints yet = the full index space).
        BoundAlts proven(1);
        bool any = false;
        const auto doms = dominatorsOf(up.block);
        const std::vector<char>& reach = reachTo(up.block);
        for (int g : doms) {
            const BasicBlock& gb = fn.blocks[g];
            if (gb.term.kind != TermKind::CondJump || !gb.term.cond) continue;
            // Map the two successor addresses to block ids.
            auto succId = [&](Addr a) -> int {
                for (int i = 0; i < n; ++i)
                    if (fn.blocks[i].start == a) return i;
                return -1;
            };
            const int tId = succId(gb.term.target);
            const int fId = succId(gb.term.fallthrough);
            const bool canT = tId >= 0 && reach[tId];
            const bool canF = fId >= 0 && reach[fId];
            if (canT == canF) continue;  // ambiguous or unreachable
            const bool truth = canT;     // edge toward use is cond-true
            const int chosen = canT ? tId : fId;
            // Real guards compare a register against a `li`'d constant
            // (`addi t0,zero,2; bltu a0,t0`), not a literal immediate. The
            // value-set env proves such registers singleton on every
            // reaching path, so substitute those reads with Imm before
            // bound extraction — the same must-fact the switch pass sees
            // after simplifyFunction's const prop. Unproven or multi-valued
            // reads stay registers and simply fail to bound (conservative).
            ExprPtr gcond = gb.term.cond;
            if (g >= 0 && g < n && outEnv[g]) {
                std::unordered_set<uint32_t> reads;
                collectReads(gcond, reads);
                std::unordered_map<uint32_t, ExprPtr> cdefs;
                for (uint32_t r : reads) {
                    const auto it = outEnv[g]->find(r);
                    // Index bounds live in the 32-bit slot space; wider
                    // singletons are left symbolic (they cannot bound a
                    // table index anyway).
                    if (it != outEnv[g]->end() && it->second.size() == 1 &&
                        it->second[0] <= 0xFFFFFFFFull)
                        cdefs[r] = Expr::makeImm(
                            static_cast<int64_t>(it->second[0]));
                }
                if (!cdefs.empty()) gcond = resolveRegExprs(gcond, cdefs);
            }
            BoundAlts alts;
            if (!collectBoundsDnf(gcond, truth, idxRaw, idxResolved,
                                  value, alts, arch))
                continue;
            if (!regionStable(g, chosen, up, leafRegs)) continue;
            // Intersect: cross product of the accumulated alternatives
            // with this guard's union. Every combination must fold through
            // boundsToIndexRange later — dropping one would shrink the
            // proven set and misroute real slots, so an overflow skips
            // the guard entirely (proven stays a valid superset).
            BoundAlts next;
            bool mergeOk = true;
            for (const auto& p : proven) {
                for (const auto& a : alts) {
                    BoundAlt m = p;
                    m.insert(m.end(), a.begin(), a.end());
                    next.push_back(std::move(m));
                    if (next.size() >
                        static_cast<size_t>(kMaxEmuBoundAlts)) {
                        mergeOk = false;
                        break;
                    }
                }
                if (!mergeOk) break;
            }
            if (!mergeOk || next.empty()) continue;
            proven = std::move(next);
            any = true;
        }
        if (!any) return false;
        for (const auto& alt : proven) {
            int64_t lo = 0, hi = -1;
            if (!detail::boundsToIndexRange(alt, delta, lo, hi, arch))
                return false;
            lo = std::max<int64_t>(lo, 0);
            hi = std::min<int64_t>(hi, 0xFFFFFFFFll);
            if (lo <= hi) ranges.push_back({lo, hi});
        }
        normalizeRanges(ranges);
        return !ranges.empty();
    }

    // ---- index-set proofs -----------------------------------------------

    // Combines an optional env value set with an optional mask bound and
    // an optional proven guard-range SET into the final slot-index list
    // (all-or-nothing, capped). The effective domain is [0, mask] when
    // mask-bounded, intersected with every proven guard range — guard
    // ranges may be a disjoint union, and only slots inside the proven
    // set are ever enumerated.
    bool combineProof(const detail::CallTargetSet* envSet, int64_t maskM,
                      bool haveMask,
                      const std::vector<std::pair<int64_t, int64_t>>*
                          guardRanges,
                      std::vector<uint32_t>& out) const {
        const bool haveGuard = guardRanges && !guardRanges->empty();
        std::vector<std::pair<int64_t, int64_t>> domain;
        if (haveMask && haveGuard) {
            for (const auto& g : *guardRanges) {
                const int64_t lo = std::max<int64_t>(0, g.first);
                const int64_t hi = std::min<int64_t>(maskM, g.second);
                if (lo <= hi) domain.push_back({lo, hi});
            }
        } else if (haveMask) {
            domain.push_back({0, maskM});
        } else if (haveGuard) {
            domain = *guardRanges;
        } else {
            domain.push_back({0, 0xFFFFFFFFll});
        }
        normalizeRanges(domain);
        if (domain.empty()) return false;
        if (envSet) {
            std::set<uint32_t> vals;
            for (Addr a : *envSet) {
                const uint32_t v = static_cast<uint32_t>(a);
                bool inside = false;
                for (const auto& r : domain)
                    if (static_cast<int64_t>(v) >= r.first &&
                        static_cast<int64_t>(v) <= r.second) {
                        inside = true;
                        break;
                    }
                if (!inside) continue;
                vals.insert(v);
                if (vals.size() > static_cast<size_t>(kMaxEmuCandidates))
                    return false;
            }
            if (vals.empty()) return false;
            out.assign(vals.begin(), vals.end());
            return true;
        }
        if (!haveMask && !haveGuard) return false;
        int64_t total = 0;
        for (const auto& r : domain) {
            total += r.second - r.first + 1;
            if (total > kMaxEmuCandidates) return false;
        }
        out.clear();
        for (const auto& r : domain)
            for (int64_t i = r.first; i <= r.second; ++i)
                out.push_back(static_cast<uint32_t>(i));
        return !out.empty();
    }

    // Shallow index proof (env value set or mask/range only — used for
    // the inner index of a two-level table where guard context does not
    // apply).
    bool proveIndexShallow(const ExprPtr& idx,
                           const detail::CallTargetEnv& env, const UsePt& up,
                           std::vector<uint32_t>& out) const {
        detail::CallTargetSet es;
        const detail::CallTargetSet* envSet = nullptr;
        if (detail::evalCallTargetSet(idx, env, es, arch) && !es.empty())
            envSet = &es;
        int64_t m = -1;
        bool haveMask = detail::callTableMaskBound(idx, m, arch);
        ExprPtr resIdx;
        if (!haveMask && up.guardsOk) {
            resIdx = substituteCertified(idx, up);
            haveMask = detail::callTableMaskBound(resIdx, m, arch);
        }
        // No guard proof at this depth: pass no range set.
        return combineProof(envSet, m, haveMask, nullptr, out);
    }

    // Proves the set of values the table index expression `idx` may take
    // at use-point `up`. Returns false when unproven.
    bool proveIndexSet(const ExprPtr& idx,
                       const detail::CallTargetEnv& env, const UsePt& up,
                       std::vector<uint32_t>& out) const {
        out.clear();
        if (!idx) return false;
        // Two-level table: the index is itself a word-table load. The
        // inner index must prove shallowly; each loaded word becomes an
        // outer slot index. All reads are all-or-nothing.
        if (idx->kind == Expr::Kind::Load) {
            detail::TableDispatch inner;
            if (!detail::classifyTableTarget(idx, inner, arch)) return false;
            std::vector<uint32_t> jset;
            if (!proveIndexShallow(inner.idx, env, up, jset)) return false;
            std::set<uint32_t> vals;
            for (uint32_t j : jset) {
                const uint64_t a = static_cast<uint64_t>(inner.base) +
                                   static_cast<uint64_t>(j) * 4;
                if (arch.addrBits < 64 && (a >> arch.addrBits)) return false;
                const auto w = elf.readU32(a);
                if (!w) return false;
                vals.insert(static_cast<uint32_t>(*w));
                if (vals.size() > static_cast<size_t>(kMaxEmuCandidates)) return false;
            }
            if (vals.empty()) return false;
            out.assign(vals.begin(), vals.end());
            return true;
        }
        detail::CallTargetSet es;
        const detail::CallTargetSet* envSet = nullptr;
        if (detail::evalCallTargetSet(idx, env, es, arch) && !es.empty())
            envSet = &es;
        int64_t m = -1;
        bool haveMask = detail::callTableMaskBound(idx, m, arch);
        ExprPtr resIdx;
        if (!haveMask && up.guardsOk) {
            resIdx = substituteCertified(idx, up);
            haveMask = detail::callTableMaskBound(resIdx, m, arch);
        }
        std::vector<std::pair<int64_t, int64_t>> granges;
        // Guard ranges are only computed when the env cannot prove the
        // index — they are the expensive path and would only tighten an
        // already-exact set.
        if (!envSet && up.guardsOk) {
            if (!resIdx) resIdx = substituteCertified(idx, up);
            guardRanges(idx, resIdx, up, granges);
        }
        return combineProof(envSet, m, haveMask,
                            granges.empty() ? nullptr : &granges, out);
    }

    // ---- table enumeration ----------------------------------------------

    // Reads every proven slot; all-or-nothing on readability and on the
    // candidate cap. Does NOT gate on isExecutableAddress — env stores
    // raw target sets and the exec check happens at site recording (same
    // split as calls.cpp).
    bool enumerateTargets(const detail::TableDispatch& td,
                          const std::vector<uint32_t>& indices,
                          EnumResult& res) const {
        res.targets.clear();
        res.indexed.clear();
        for (uint32_t idx : indices) {
            const uint64_t entryAddr = static_cast<uint64_t>(td.base) +
                                       static_cast<uint64_t>(idx) * 4;
            if (arch.addrBits < 64 && (entryAddr >> arch.addrBits))
                return false;
            const auto word = elf.readU32(entryAddr);
            if (!word) return false;
            const Addr t = td.offsetTable
                ? maskAddr(static_cast<Addr>(td.anchor) + *word, arch)
                : static_cast<Addr>(*word);
            res.indexed.emplace_back(idx, t);
            const auto it = std::lower_bound(res.targets.begin(),
                                             res.targets.end(), t);
            if (it != res.targets.end() && *it == t) continue;
            if (res.targets.size() >= static_cast<size_t>(kMaxEmuTargets)) return false;
            res.targets.insert(it, t);
        }
        return !res.targets.empty();
    }

    // Table-load proof for an Assign value (env transfer) or a use-point
    // expr: classify, prove the index, enumerate slots.
    bool tableProof(const ExprPtr& value,
                    const detail::CallTargetEnv& env,
                    const std::unordered_map<uint32_t, ExprPtr>& defs,
                    const UsePt& up, EnumResult& res) const {
        const ExprPtr resolved = resolveRegExprs(value, defs);
        detail::TableDispatch td;
        if (!detail::classifyTableTarget(resolved, td, arch)) return false;
        std::vector<uint32_t> idxSet;
        if (!proveIndexSet(td.idx, env, up, idxSet)) return false;
        return enumerateTargets(td, idxSet, res);
    }

    // ---- site extraction -------------------------------------------------

    IrPathSites collectSites() {
        IrPathSites sites;
        for (int b = 0; b < n; ++b) {
            if (!reachable[b] || !in[b]) continue;
            detail::CallTargetEnv env = *in[b];
            std::unordered_map<uint32_t, ExprPtr> defs;
            int i = 0;
            for (const auto& s : fn.blocks[b].stmts) {
                if (s.kind == StmtKind::Call && s.callee &&
                    s.callee->kind != Expr::Kind::Imm) {
                    UsePt up{b, i, guardsOk};
                    if (auto site = trySite(s.callee, env, defs, up,
                                            IrPathSite::Kind::Call, &s))
                        sites.push_back(std::move(*site));
                }
                UsePt up{b, i, guardsOk};
                applyStmt(s, env, defs, up);
                env[arch.conv.zeroReg] = detail::CallTargetSet{0};
                ++i;
            }
            const Terminator& t = fn.blocks[b].term;
            if (t.kind == TermKind::IndirectJump && !t.isSwitch &&
                t.targetExpr) {
                UsePt up{b, static_cast<int>(fn.blocks[b].stmts.size()),
                         guardsOk};
                if (auto site = trySite(t.targetExpr, env, defs, up,
                                        IrPathSite::Kind::Jump, nullptr))
                    sites.push_back(std::move(*site));
            }
        }
        return sites;
    }

    // Attempts both proofs for one dispatch expression: the table-load
    // path (indexed pairs) and the plain env value-set fallback.
    std::optional<IrPathSite> trySite(
        const ExprPtr& rawExpr, const detail::CallTargetEnv& env,
        const std::unordered_map<uint32_t, ExprPtr>& defs, const UsePt& up,
        IrPathSite::Kind kind, const Stmt* callStmt) const {
        std::optional<IrPathSite> best;
        const ExprPtr resolved = resolveRegExprs(rawExpr, defs);
        detail::TableDispatch td;
        if (detail::classifyTableTarget(resolved, td, arch)) {
            std::vector<uint32_t> idxSet;
            if (proveIndexSet(td.idx, env, up, idxSet)) {
                EnumResult er;
                if (enumerateTargets(td, idxSet, er) &&
                    std::all_of(er.targets.begin(), er.targets.end(),
                                [&](Addr a) {
                                    return elf.isExecutableAddress(a);
                                })) {
                    IrPathSite site;
                    site.kind = kind;
                    site.call = callStmt;
                    site.block = &fn.blocks[up.block];
                    site.targets = std::move(er.targets);
                    site.indexed = std::move(er.indexed);
                    best = std::move(site);
                }
            }
        }
        if (!best) {
            // Plain value-set fallback: env lookup of the raw expr (its
            // Reg leaves carry assign-time-proven sets — evaluating the
            // def-inlined `resolved` form under the site env would be
            // unsound).
            detail::CallTargetSet vals;
            if (detail::evalCallTargetSet(rawExpr, env, vals, arch) &&
                !vals.empty() && vals.size() <= static_cast<size_t>(kMaxEmuTargets) &&
                std::all_of(vals.begin(), vals.end(), [&](Addr a) {
                    return elf.isExecutableAddress(a);
                })) {
                IrPathSite site;
                site.kind = kind;
                site.call = callStmt;
                site.block = &fn.blocks[up.block];
                site.targets = std::move(vals);
                best = std::move(site);
            }
        }
        if (best) {
            best->siteAddr =
                kind == IrPathSite::Kind::Call
                    ? (callStmt ? callStmt->insnAddr : 0)
                    : fn.blocks[up.block].term.insnAddr;
        }
        return best;
    }
};

}  // namespace

IrPathSites resolveIndirectTargets(const Function& fn,
                                   const ProgramView& elf,
                                   const ArchInfo& arch) {
    PathEmu emu(fn, elf, arch);
    return emu.run();
}

}  // namespace dc
