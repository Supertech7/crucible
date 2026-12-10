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
#include "passes/bounds_dnf.hpp"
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
constexpr int kMaxEmuBoundAlts = 64;     // merged alternatives across guards

// Sign extension is not a no-op, so guard proofs cannot simply equate
// sext32(x) with x. For table indices we may use x as the proof variable
// when the final proven slot range is entirely inside the non-negative
// signed source-width half; there the sign extension is numerically the
// identity. guardRanges records the width here and rejects wider ranges
// after interval folding rather than risking a wrap-sized table index.
ExprPtr stripSignExtProofVariable(const ExprPtr& e, uint32_t& sourceWidth) {
    const ExprPtr z = detail::stripRedundantZeroExt(e);
    if (!z || z->kind != Expr::Kind::SignExt) return z;
    uint32_t sw = signExtSourceWidth(z);
    if (sw == 0 && z->lhs) sw = z->lhs->bits;
    if (sw == 0 || sw >= 63) return z;
    sourceWidth = sw;
    return detail::stripRedundantZeroExt(z->lhs);
}

// The DNF guard-bound helpers (BoundAlt/BoundAlts, collectBoundLeaf,
// collectBoundsDnfRec, collectBoundsDnf, normalizeRanges) are shared with
// src/passes/switch.cpp via detail:: in passes/bounds_dnf.hpp — formerly
// a deliberate local duplicate. The per-guard alternative cap is the
// shared kBoundsDnfMaxAlts (32, same as the old kMaxEmuGuardAlts).
using detail::BoundAlt;
using detail::BoundAlts;
using detail::collectBoundsDnf;
using detail::normalizeRanges;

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

// Dataflow state: the register may-value-sets plus a mutable-memory model.
// A Store whose address evaluates to exactly one constant records a slot
// (overlapping slots are culled first — partial rewrites make the wider
// content unknowable); a Store to anything else, a call, or a syscall
// clears the memory model entirely because an uncontrolled write may
// alias every slot. Loads resolve against the model through
// evalCallTargetSet's memory-aware path, falling back to read-only image
// bytes — writable memory never written inside the function is NOT
// constant-folded because the pre-entry state is unknown.
struct SlotEnv {
    detail::CallTargetEnv regs;
    detail::CallTargetMemEnv mem;
    bool operator==(const SlotEnv& o) const {
        return regs == o.regs && mem == o.mem;
    }
    bool operator!=(const SlotEnv& o) const { return !(*this == o); }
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
    std::vector<std::optional<SlotEnv>> in, outEnv;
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
    void applyStmt(const Stmt& s, SlotEnv& env,
                   std::unordered_map<uint32_t, ExprPtr>& defs,
                   const UsePt& up) {
        using detail::CallTargetSet;
        switch (s.kind) {
            case StmtKind::Assign:
                if (s.dst == arch.conv.zeroReg) {
                    env.regs[arch.conv.zeroReg] = CallTargetSet{0};
                } else {
                    CallTargetSet vals;
                    if (detail::evalCallTargetSet(s.value, env.regs, vals,
                                                  arch, &elf, &env.mem) &&
                        !vals.empty()) {
                        env.regs[s.dst] = std::move(vals);
                    } else {
                        EnumResult er;
                        if (tableProof(s.value, env, defs, up, er)) {
                            env.regs[s.dst] = CallTargetSet(er.targets.begin(),
                                                             er.targets.end());
                        } else {
                            env.regs.erase(s.dst);
                        }
                    }
                    defs[s.dst] = s.value;
                }
                return;
            case StmtKind::Call:
                for (uint32_t r : arch.regs.intIds())
                    if (isCallerSaved(r, arch)) {
                        env.regs.erase(r);
                        defs.erase(r);
                    }
                // A call may write memory through any pointer it can
                // reach — the slot model is intra-function only.
                env.mem.clear();
                return;
            case StmtKind::Syscall: {
                std::unordered_set<uint32_t> sysDefs;
                collectSyscallDefs(s.syscallNum, sysDefs, arch);
                for (uint32_t r : sysDefs) {
                    env.regs.erase(r);
                    defs.erase(r);
                }
                env.mem.clear();
                return;
            }
            case StmtKind::Store: {
                // Unknown-address, atomic, and masked stores may write
                // anywhere — conservatively drop every tracked slot.
                // (Atomic/predicated forms are memory-affecting by their
                // IR contract even when the address is constant.)
                if (s.atomic || s.mask || s.width == 0) {
                    env.mem.clear();
                    return;
                }
                CallTargetSet addrs;
                if (!detail::evalCallTargetSet(s.addr, env.regs, addrs,
                                               arch, &elf, &env.mem) ||
                    addrs.size() != 1) {
                    env.mem.clear();
                    return;
                }
                const Addr a = addrs[0];
                // Overlap culling: any existing slot touching the written
                // byte range is dropped entirely — a partial rewrite does
                // not shift or truncate the old may-set, it destroys it.
                const uint64_t lo = a, hi = a + static_cast<uint64_t>(s.width);
                for (auto it = env.mem.begin(); it != env.mem.end();) {
                    const uint64_t slo = it->first;
                    const uint64_t shi = slo + it->second.width;
                    if (slo < hi && lo < shi)
                        it = env.mem.erase(it);
                    else
                        ++it;
                }
                // Unknown stored values still killed the slot above; only
                // a provable value set (and a scalar width) is recorded.
                CallTargetSet vals;
                if (s.width <= 8 && !s.fpSize &&
                    detail::evalCallTargetSet(s.value, env.regs, vals, arch,
                                              &elf, &env.mem) &&
                    !vals.empty())
                    env.mem[a] = detail::CallTargetMemSlot{
                        s.width, std::move(vals)};
                return;
            }
        }
    }

    void transferBlock(int b, SlotEnv& env) {
        std::unordered_map<uint32_t, ExprPtr> defs;
        int i = 0;
        for (const auto& s : fn.blocks[b].stmts) {
            UsePt up{b, i, guardsOk};
            applyStmt(s, env, defs, up);
            env.regs[arch.conv.zeroReg] = detail::CallTargetSet{0};
            ++i;
        }
    }

    bool computeEnv() {
        const int entry = entryIdx();
        in.assign(n, std::nullopt);
        outEnv.assign(n, std::nullopt);
        in[entry] = SlotEnv{
            {{arch.conv.zeroReg, detail::CallTargetSet{0}}}, {}};
        std::vector<char> queued(n, 1);
        std::vector<int> wl;
        wl.reserve(n);
        for (int i = 0; i < n; ++i) wl.push_back(i);
        size_t steps = 0;
        for (size_t head = 0; head < wl.size(); ++head) {
            if (++steps > static_cast<size_t>(kMaxEmuWorklist)) return false;
            const int b = wl[head];
            queued[b] = 0;
            std::optional<SlotEnv> bin;
            if (b == entry) {
                bin = SlotEnv{
                    {{arch.conv.zeroReg, detail::CallTargetSet{0}}}, {}};
            } else {
                for (int p : preds[b]) {
                    if (!outEnv[p] || !reachable[p]) continue;
                    if (!bin) {
                        bin = *outEnv[p];
                        continue;
                    }
                    for (auto it = bin->regs.begin(); it != bin->regs.end();) {
                        const auto jt = outEnv[p]->regs.find(it->first);
                        if (jt == outEnv[p]->regs.end() ||
                            !detail::mergeCallTargetSets(it->second,
                                                         jt->second, arch))
                            it = bin->regs.erase(it);
                        else
                            ++it;
                    }
                    // Memory slots merge like registers: present on every
                    // predecessor with the same width, value sets unioned.
                    // A slot written on only one path is dropped — the
                    // other path's content there is unknowable from this
                    // function alone.
                    for (auto it = bin->mem.begin(); it != bin->mem.end();) {
                        const auto jt = outEnv[p]->mem.find(it->first);
                        if (jt == outEnv[p]->mem.end() ||
                            jt->second.width != it->second.width ||
                            !detail::mergeCallTargetSets(it->second.vals,
                                                         jt->second.vals,
                                                         arch))
                            it = bin->mem.erase(it);
                        else
                            ++it;
                    }
                }
            }
            in[b] = bin;
            std::optional<SlotEnv> res;
            if (bin) {
                SlotEnv env = *bin;
                transferBlock(b, env);
                env.regs[arch.conv.zeroReg] = detail::CallTargetSet{0};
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
        if (s.kind == StmtKind::Syscall) {
            std::unordered_set<uint32_t> sysDefs;
            collectSyscallDefs(s.syscallNum, sysDefs, arch);
            return sysDefs.count(r) != 0;
        }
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
        uint32_t signExtSource = 0;
        value = stripSignExtProofVariable(value, signExtSource);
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
                    const auto it = outEnv[g]->regs.find(r);
                    // Index bounds live in the 32-bit slot space; wider
                    // singletons are left symbolic (they cannot bound a
                    // table index anyway).
                    if (it != outEnv[g]->regs.end() && it->second.size() == 1 &&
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
        if (signExtSource != 0) {
            // Affine sign-extended indices involve modular addition after
            // the extension; handle only the direct delta-zero form rather
            // than approximating that wrap-sensitive composition.
            if (delta != 0) return false;
            const int64_t signedMax =
                (int64_t{1} << (signExtSource - 1)) - 1;
            for (const auto& r : ranges)
                if (r.second > signedMax) return false;
        }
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
                           const SlotEnv& env, const UsePt& up,
                           std::vector<uint32_t>& out) const {
        detail::CallTargetSet es;
        const detail::CallTargetSet* envSet = nullptr;
        if (detail::evalCallTargetSet(idx, env.regs, es, arch, &elf,
                                      &env.mem) &&
            !es.empty())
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
                       const SlotEnv& env, const UsePt& up,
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
                                   static_cast<uint64_t>(j) * inner.entryBytes;
                if (arch.addrBits < 64 && (a >> arch.addrBits)) return false;
                const auto w = detail::readTableWord(elf, a, inner.entryBytes);
                if (!w || *w > 0xffffffffull) return false;
                vals.insert(static_cast<uint32_t>(*w));
                if (vals.size() > static_cast<size_t>(kMaxEmuCandidates)) return false;
            }
            if (vals.empty()) return false;
            out.assign(vals.begin(), vals.end());
            return true;
        }
        detail::CallTargetSet es;
        const detail::CallTargetSet* envSet = nullptr;
        if (detail::evalCallTargetSet(idx, env.regs, es, arch, &elf,
                                      &env.mem) &&
            !es.empty())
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
                                       static_cast<uint64_t>(idx) * td.entryBytes;
            if (arch.addrBits < 64 && (entryAddr >> arch.addrBits))
                return false;
            const auto word = detail::readTableWord(elf, entryAddr,
                                                    td.entryBytes);
            if (!word) return false;
            uint64_t entry = *word;
            if (td.signEntries && td.entryBytes < 8) {
                const unsigned sb = td.entryBytes * 8;
                if (entry & (1ull << (sb - 1))) entry |= ~0ull << sb;
            }
            const Addr t = td.offsetTable
                ? maskAddr(static_cast<Addr>(td.anchor) +
                               static_cast<Addr>(entry), arch)
                : maskAddr(static_cast<Addr>(entry), arch);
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
                    const SlotEnv& env,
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
            SlotEnv env = *in[b];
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
                env.regs[arch.conv.zeroReg] = detail::CallTargetSet{0};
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
        const ExprPtr& rawExpr, const SlotEnv& env,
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
            if (detail::evalCallTargetSet(rawExpr, env.regs, vals, arch,
                                          &elf, &env.mem) &&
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
