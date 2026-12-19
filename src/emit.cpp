#include "emit/emit_internal.hpp"
#include "dc/perf.hpp"

#include "dc/ir_path_emu.hpp"
#include "passes/passes_internal.hpp"

#include <chrono>
#include <cstdio>

namespace dc {
using namespace detail;


namespace {

void fpPush(std::vector<uint64_t>& out, uint64_t v) { out.push_back(v); }

// Exact sequence of inputs refineCallArgCounts consumes plus the mutation-
// relevant arg-vector sizes. If two scans produce the same sequence, the
// second scan is the same deterministic refinement over the same immutable
// program view; skipping it cannot change the function.
std::vector<uint64_t> refineFingerprint(const Function& fn) {
    std::unordered_map<Addr, int> blockAt;
    for (const auto& block : fn.blocks) blockAt[block.start] = block.id;
    std::vector<uint64_t> out;
    // Bind the sequence to this function's identity/extent. Aliased or
    // empty functions can otherwise have indistinguishable call streams.
    fpPush(out, 0x465052415449454dull);  // "FPRATIEM" sentinel
    fpPush(out, static_cast<uint64_t>(fn.address));
    fpPush(out, static_cast<uint64_t>(static_cast<int64_t>(fn.entry)));
    fpPush(out, static_cast<uint64_t>(fn.name.size()));
    for (const unsigned char c : fn.name) fpPush(out, c);
    for (const auto& block : fn.blocks) {
        for (const auto& stmt : block.stmts) {
            if (stmt.kind != StmtKind::Call) continue;
            fpPush(out, 1);
            const bool direct = stmt.callee && stmt.callee->kind == Expr::Kind::Imm;
            fpPush(out, direct ? 1 : 0);
            fpPush(out, direct ? static_cast<uint64_t>(static_cast<int64_t>(stmt.callee->imm)) : 0);
            fpPush(out, static_cast<uint64_t>(static_cast<int64_t>(stmt.argCount)));
            fpPush(out, static_cast<uint64_t>(static_cast<int64_t>(stmt.fpArgCount)));
            fpPush(out, static_cast<uint64_t>(stmt.args.size()));
        }
        if ((block.term.kind == TermKind::TailCall || block.term.kind == TermKind::CondJump) &&
            !blockAt.count(block.term.target)) {
            fpPush(out, 2);
            fpPush(out, static_cast<uint64_t>(block.term.kind));
            fpPush(out, static_cast<uint64_t>(block.term.target));
            fpPush(out, static_cast<uint64_t>(static_cast<int64_t>(block.term.argCount)));
            fpPush(out, static_cast<uint64_t>(static_cast<int64_t>(block.term.fpArgCount)));
            fpPush(out, 0);  // fixed-width record: same size as a Call record
        }
    }
    return out;
}


// Final arity mutations in exactly the same site order refineFingerprint
// uses. This is the deterministic output contract of refineCallArgCounts;
// recursive scan memos are intentionally not part of it.
std::vector<std::pair<int, int>> refineSiteArities(const Function& fn) {
    std::unordered_map<Addr, int> blockAt;
    for (const auto& block : fn.blocks) blockAt[block.start] = block.id;
    std::vector<std::pair<int, int>> out;
    for (const auto& block : fn.blocks) {
        for (const auto& stmt : block.stmts)
            if (stmt.kind == StmtKind::Call)
                out.emplace_back(stmt.argCount, stmt.fpArgCount);
        if ((block.term.kind == TermKind::TailCall || block.term.kind == TermKind::CondJump) &&
            !blockAt.count(block.term.target))
            out.emplace_back(block.term.argCount, block.term.fpArgCount);
    }
    return out;
}

// Replay a previously recorded refinement outcome. Returns false when the
// site's shape does not match exactly; callers must fall back to the real
// scan rather than approximating.
bool applyRefineOutcome(Function& fn, const CallArityCache::RefineOutcome& outcome) {
    std::unordered_map<Addr, int> blockAt;
    for (const auto& block : fn.blocks) blockAt[block.start] = block.id;
    size_t site = 0;
    const auto next = [&](int& ia, int& fa) {
        if (site >= outcome.siteArities.size()) return false;
        ia = outcome.siteArities[site].first;
        fa = outcome.siteArities[site].second;
        ++site;
        return true;
    };
    for (auto& block : fn.blocks) {
        for (auto& stmt : block.stmts) {
            if (stmt.kind != StmtKind::Call) continue;
            int ia = 0, fa = 0;
            if (!next(ia, fa)) return false;
            stmt.argCount = ia;
            stmt.fpArgCount = fa;
            const size_t count = static_cast<size_t>(std::clamp(stmt.argCount, 0, 8));
            if (stmt.args.size() > count) stmt.args.resize(count);
        }
        if ((block.term.kind == TermKind::TailCall || block.term.kind == TermKind::CondJump) &&
            !blockAt.count(block.term.target)) {
            int ia = 0, fa = 0;
            if (!next(ia, fa)) return false;
            block.term.argCount = ia;
            block.term.fpArgCount = fa;
        }
    }
    return site == outcome.siteArities.size();
}

}  // namespace

void detail::prepareCallsWithCache(Function& fn, const ProgramView& elf,
                           CallArityCache& cache, const ArchInfo& arch) {
    static const bool dbg = [] {
#ifdef _MSC_VER
        char* buf = nullptr;
        size_t len = 0;
        const bool on = (_dupenv_s(&buf, &len, "DC_PREPARE_DEBUG") == 0 &&
                         buf && buf[0] != 0 && buf[0] != '0');
        std::free(buf);
        return on;
#else
        const char* v = std::getenv("DC_PREPARE_DEBUG");
        return v && v[0] != 0 && v[0] != '0';
#endif
    }();
    const auto stage = [&](const char* name, const auto& run) {
        if (!dbg) {
            run();
            return;
        }
        const auto started = std::chrono::steady_clock::now();
        run();
        const double ms = std::chrono::duration<double, std::milli>(
            std::chrono::steady_clock::now() - started).count();
        std::fprintf(stderr, "[prepare] fn=%s stage=%s ms=%.3f\n",
                     fn.name.c_str(), name, ms);
    };
    stage("annotate-syscall-args", [&] { annotateSyscallArgCounts(fn, arch); });
    stage("annotate-call-args", [&] { annotateCallArgs(fn, arch); });
    const std::vector<uint64_t> before = refineFingerprint(fn);
    CallArityCache::RefineOutcome outcome;
    bool haveOutcome = false;
    {
        std::lock_guard<std::mutex> lock(cache.mu);
        if (const auto it = cache.refineOutcomes.find(before);
            it != cache.refineOutcomes.end()) {
            outcome = it->second;
            haveOutcome = true;
        }
    }
    if (haveOutcome) {
        bool applied = false;
        stage("refine-call-args-replay", [&] { applied = applyRefineOutcome(fn, outcome); });
        if (!applied) {
            // A mismatch means the caller's scan-order assumption was wrong;
            // never approximate — run the authoritative refinement instead.
            haveOutcome = false;
        }
    }
    if (!haveOutcome) {
        ArityMemo scanCache;
        stage("refine-call-args", [&] { PERF_SCOPE(dc::perf::refineArity); refineCallArgCounts(fn, elf, scanCache, cache, arch); });
        outcome.siteArities = refineSiteArities(fn);
        std::lock_guard<std::mutex> lock(cache.mu);
        cache.refineOutcomes.emplace(before, std::move(outcome));
    }
    stage("mark-call-results", [&] { markCallResults(fn, arch); });
    stage("recover-switches", [&] { recoverSwitches(fn, elf, arch); });
    stage("fold-two-arm-switches", [&] { foldTwoArmSwitches(fn, arch); });
}

void prepareCalls(Function& fn, const ProgramView& elf, const ArchInfo& arch,
                 CallArityCache* sharedCache) {
    CallArityCache local;
    detail::prepareCallsWithCache(fn, elf,
                                  sharedCache ? *sharedCache : local, arch);
}

namespace {

// Compare-chain switch recovery.
//
// Sparse switches (and -O0/-Os code generally) lower to a linear chain of
// compares instead of a jump table: a block ending in `key == v_i` /
// `key != v_i` whose two edges lead to a case body and the next compare,
// terminating in a default block. This pass rewrites such a chain into the
// same `IndirectJump`+`isSwitch` terminator the jump-table recovery
// produces, so the structurer's switch emission (inline bodies, join
// reasoning, goto arms), the flat emitter, and dense-switch enum recovery
// all apply unchanged.
//
// A chain link is admitted only when every check holds — anything irregular
// leaves the if-chain untouched (a missed switch is fine; a wrong one is
// not):
//   * cond is `key <Eq|Ne> Imm` (either operand order, `!(...)` and
//     `(cmp) == 0` / `(cmp) != 0` wrappers, or x0 as the immediate 0) on a
//     PURE key expression that is structurally identical (`sameExpr`) in
//     every link — the key prints once as the switch index, so Loads and
//     other impure shapes stay rejected;
//   * distinct case values only (duplicate `case` labels are illegal C);
//   * >= 4 cases — below that an if-chain reads better;
//   * every non-head link is statement-free and its ONLY predecessor is the
//     previous link, so the whole tail can be removed without orphaning an
//     outside edge;
//   * both edges of every link resolve to real internal blocks, and no case
//     target or the default lands inside the removable tail.

struct CaseCond {
    ExprPtr keyExpr;   // the compared expression (emitted once as index)
    int64_t value = 0; // case constant
    bool caseOnTaken = false;  // term.target reaches the case body
};

bool parseCaseCond(const ExprPtr& cond, CaseCond& out, const ArchInfo& arch) {
    const ExprPtr* e = &cond;
    // Peel `!` and `(cmp) == 0` / `(cmp) != 0` wrappers, tracking parity:
    // every `!` or `== 0` inverts the inner comparison's truth value while
    // `!= 0` preserves it (mirroring collectBounds' unwrapping in
    // passes.cpp). Only Eq/Ne inners unwrap — `(a + b) == 0` is itself a
    // key-vs-0 compare and falls through to the leaf parse below.
    bool flip = false;
    for (;;) {
        if (!*e) return false;
        if ((*e)->kind == Expr::Kind::Un && (*e)->unOp == UnOp::LogNot) {
            flip = !flip;
            e = &(*e)->lhs;
            continue;
        }
        if ((*e)->kind == Expr::Kind::Bin &&
            ((*e)->binOp == BinOp::Eq || (*e)->binOp == BinOp::Ne)) {
            const auto isZeroImm = [&arch](const ExprPtr& x) {
                return x && ((x->kind == Expr::Kind::Imm && x->imm == 0) ||
                             (x->kind == Expr::Kind::Reg && x->reg == arch.conv.zeroReg));
            };
            const ExprPtr* inner = nullptr;
            if (isZeroImm((*e)->rhs)) {
                inner = &(*e)->lhs;
            } else if (isZeroImm((*e)->lhs)) {
                inner = &(*e)->rhs;
            }
            if (inner && *inner && (*inner)->kind == Expr::Kind::Bin &&
                ((*inner)->binOp == BinOp::Eq || (*inner)->binOp == BinOp::Ne)) {
                if ((*e)->binOp == BinOp::Eq) flip = !flip;
                e = inner;
                continue;
            }
        }
        break;
    }
    if (!*e || (*e)->kind != Expr::Kind::Bin || !(*e)->lhs || !(*e)->rhs) {
        return false;
    }
    const BinOp op = (*e)->binOp;
    if (op != BinOp::Eq && op != BinOp::Ne) return false;
    // The key may be any pure expression: it is emitted verbatim once as
    // the switch index, and every link is statement-free so it evaluates
    // to the same value throughout the chain. Constants (foldable) and
    // x0 (always zero) are not useful dispatch keys; Loads/Opaque/CSR
    // reads are impure and stay rejected.
    const auto isKey = [&arch](const ExprPtr& x) {
        if (!x || x->kind == Expr::Kind::Imm || x->kind == Expr::Kind::FImm) {
            return false;
        }
        if (x->kind == Expr::Kind::Reg && x->reg == arch.conv.zeroReg) return false;
        return isPure(x);
    };
    const auto isZero = [&arch](const ExprPtr& x) {
        return x->kind == Expr::Kind::Reg && x->reg == arch.conv.zeroReg;
    };
    const ExprPtr* keySide = nullptr;
    const ExprPtr* immSide = nullptr;
    if (isKey((*e)->lhs) &&
        ((*e)->rhs->kind == Expr::Kind::Imm || isZero((*e)->rhs))) {
        keySide = &(*e)->lhs;
        immSide = &(*e)->rhs;
    } else if (isKey((*e)->rhs) &&
               ((*e)->lhs->kind == Expr::Kind::Imm || isZero((*e)->lhs))) {
        keySide = &(*e)->rhs;
        immSide = &(*e)->lhs;
    } else {
        return false;
    }
    const int64_t value = (*immSide)->kind == Expr::Kind::Imm
                              ? (*immSide)->imm
                              : 0;  // x0 reads as 0
    // A case label must fit the promoted switch type (int); wider
    // constants cannot come from a 32-bit compare anyway.
    if (value < std::numeric_limits<int32_t>::min() ||
        value > std::numeric_limits<int32_t>::max()) {
        return false;
    }
    out.keyExpr = *keySide;
    out.value = value;
    // cond-true means "key == value" iff the leaf is Eq under an even
    // number of inverting wrappers.
    out.caseOnTaken = ((op == BinOp::Eq) != flip);
    return true;
}

struct CompareChain {
    int head = -1;
    ExprPtr keyExpr;
    std::vector<std::pair<int64_t, int>> arms;  // case value -> block id
    std::vector<int> links;                     // compare blocks, head first
    int def = -1;                               // default block id
};

}  // namespace

void recoverCompareSwitches(Function& fn, const ArchInfo& arch) {
    const int n = static_cast<int>(fn.blocks.size());
    if (n < 6) return;  // head + >=4 compares + bodies + default cannot fit

    std::unordered_map<Addr, int> blockAt;
    for (const auto& b : fn.blocks) blockAt[b.start] = b.id;
    std::vector<std::vector<int>> preds(n);
    for (const auto& b : fn.blocks) {
        for (int s : b.succ) {
            if (s >= 0 && s < n) preds[s].push_back(b.id);
        }
    }
    const auto edgeId = [&](const Terminator& t, bool taken) -> int {
        const auto it = blockAt.find(taken ? t.target : t.fallthrough);
        return it != blockAt.end() ? it->second : -1;
    };

    std::vector<CompareChain> chains;
    for (int h = 0; h < n; ++h) {
        const BasicBlock& hb = fn.blocks[h];
        if (hb.term.kind != TermKind::CondJump || !hb.term.cond) continue;
        CaseCond c0;
        if (!parseCaseCond(hb.term.cond, c0, arch)) continue;

        CompareChain ch;
        ch.head = h;
        ch.keyExpr = c0.keyExpr;
        std::unordered_set<int> inChain{h};
        std::set<int64_t> values;
        bool ok = true;
        int cur = h;
        // Bound the walk: real dispatch chains are short, and the cap keeps
        // a pathological self-similar region from costing O(n^2).
        for (int steps = 0; steps < 64 && ok; ++steps) {
            const BasicBlock& b = fn.blocks[cur];
            CaseCond c;
            if (!parseCaseCond(b.term.cond, c, arch) ||
                !sameExpr(c.keyExpr, ch.keyExpr)) {
                ok = false;
                break;
            }
            const int caseT = edgeId(b.term, c.caseOnTaken);
            const int nextT = edgeId(b.term, !c.caseOnTaken);
            if (caseT < 0 || nextT < 0 || inChain.count(caseT) ||
                !values.insert(c.value).second) {
                ok = false;
                break;
            }
            ch.arms.push_back({c.value, caseT});
            ch.links.push_back(cur);
            // The chain continues only through a statement-free compare on
            // the same key whose sole predecessor is this block; anything
            // else is the default arm.
            const BasicBlock& nb = fn.blocks[nextT];
            CaseCond nc;
            if (!inChain.count(nextT) && nb.stmts.empty() &&
                nb.term.kind == TermKind::CondJump &&
                preds[nextT].size() == 1 && preds[nextT][0] == cur &&
                parseCaseCond(nb.term.cond, nc, arch) &&
                sameExpr(nc.keyExpr, ch.keyExpr)) {
                inChain.insert(nextT);
                cur = nextT;
                continue;
            }
            ch.def = nextT;
            break;
        }
        if (!ok || ch.def < 0 || ch.arms.size() < 4) continue;

        // No arm or the default may land inside the removable tail, and no
        // removed block may be the function entry.
        bool clean = ch.def != fn.entry;
        for (size_t i = 1; clean && i < ch.links.size(); ++i) {
            if (ch.links[i] == fn.entry || ch.def == ch.links[i]) clean = false;
        }
        for (const auto& [v, tgt] : ch.arms) {
            if (!clean) break;
            for (size_t i = 1; i < ch.links.size(); ++i) {
                if (tgt == ch.links[i]) { clean = false; break; }
            }
        }
        if (clean) chains.push_back(std::move(ch));
    }
    if (chains.empty()) return;

    // Chains are vertex-disjoint by construction (a continuation requires a
    // single predecessor), but a dropped chain can still claim blocks a live
    // chain points at — recompute the removal set from live chains only.
    std::unordered_set<int> removed;
    for (const auto& ch : chains) {
        for (size_t i = 1; i < ch.links.size(); ++i) removed.insert(ch.links[i]);
    }
    std::vector<CompareChain> live;
    for (auto& ch : chains) {
        if (removed.count(ch.head) || removed.count(ch.def)) continue;
        bool hit = false;
        for (const auto& [v, tgt] : ch.arms) {
            if (removed.count(tgt)) { hit = true; break; }
        }
        if (!hit) live.push_back(std::move(ch));
    }
    if (live.empty()) return;

    removed.clear();
    for (const auto& ch : live) {
        for (size_t i = 1; i < ch.links.size(); ++i) removed.insert(ch.links[i]);
    }

    for (const auto& ch : live) {
        BasicBlock& hb = fn.blocks[ch.head];
        Terminator& t = hb.term;
        t.kind = TermKind::IndirectJump;
        t.isSwitch = true;
        t.switchIndex = ch.keyExpr;
        t.switchCases.clear();
        for (const auto& [v, tgt] : ch.arms) {
            t.switchCases.push_back({v, fn.blocks[tgt].start});
        }
        t.switchDefault = fn.blocks[ch.def].start;
        t.cond.reset();
        t.targetExpr.reset();
        t.target = 0;
        t.fallthrough = 0;
        t.argCount = -1;
        t.fpArgCount = -1;
        t.tailArgs.clear();
        hb.succ.clear();  // case bodies have no static predecessor, like
                          // jump-table arms (see hasIndirectJump below)
    }
    // Case bodies and the default lose their only static predecessors, so
    // they need the same keep-everything reachability model jump-table
    // switches use: the emitters walk unconsumed blocks explicitly.
    fn.hasIndirectJump = true;

    std::vector<int> remap(n, -1);
    std::vector<BasicBlock> kept;
    kept.reserve(n - removed.size());
    for (int i = 0; i < n; ++i) {
        if (removed.count(i)) continue;
        remap[i] = static_cast<int>(kept.size());
        kept.push_back(std::move(fn.blocks[i]));
    }
    for (size_t i = 0; i < kept.size(); ++i) {
        BasicBlock& b = kept[i];
        b.id = static_cast<int>(i);
        std::vector<int> s;
        s.reserve(b.succ.size());
        for (int x : b.succ) {
            if (x >= 0 && x < n && remap[x] >= 0 &&
                std::find(s.begin(), s.end(), remap[x]) == s.end()) {
                s.push_back(remap[x]);
            }
        }
        b.succ = std::move(s);
    }
    if (fn.entry >= 0 && fn.entry < n) {
        fn.entry = remap[fn.entry] >= 0 ? remap[fn.entry] : 0;
    }
    fn.blocks = std::move(kept);
}

namespace {

// IR path-emulation switch recovery (ir_path_emu.cpp Jump sites).
//
// resolveIndirectTargets proves indirect-JUMP target sets the table and
// compare recoveries cannot: non-contiguous env-merged index sets,
// guard-intersected ranges on CFG shapes collectGuardChain rejects, PIC
// offset tables needing the emu env, and computed gotos through
// function-pointer tables. Sites carrying `indexed` slot->target pairs
// are consumed here by rewriting the terminator into the same
// IndirectJump+isSwitch shape recoverSwitches produces, so every
// downstream path (structurer inline/arm bodies, flat termText, dense
// enum recovery) applies unchanged.
//
// All-or-nothing is preserved end to end: the engine drops any site that
// fails a proof, and this pass additionally rejects a site when
//   * any proven target is not a basic-block leader of the function
//     (the engine proves executability, not block membership),
//   * the split index expression is not pure and block-fresh
//     (switchIndexFresh over the whole dispatch block — the printed
//     `switch (...)` must observe the same index value the table load
//     used), or
//   * a register inlined by resolveRegExprs is redefined between the
//     table load and the terminator (defs[] holds LAST assigns; a reg
//     reassigned after the load would print the wrong index).
//
// Case values: `indexed` keys are raw table-slot indices — values of the
// classified index expression. splitSwitchIndex factors an affine
// `value + delta`, so the emitted `switch (value)` keeps original
// labels: case = uint32(slot) - uint32(delta), the same arithmetic
// commitSwitch in passes/switch.cpp uses. Sparse proven sets are fine —
// C case labels need not be contiguous, and `default:` (the modal
// target, matching the autoDefault convention) covers every slot
// aliased to it; the engine's must-fact guarantee means no other index
// value can occur. Sites whose index cannot print as a pure block-fresh
// expression — two-level tables (outer index is itself a Load), or
// indices only provable through impure exprs — stay computed gotos.

// True when `needle` occurs as a subexpression of `e` (structural
// equality). Used to tell whether a substituted register's inlined def
// feeds the table index versus only the post-load target arithmetic.
bool exprHasSubexpr(const ExprPtr& e, const ExprPtr& needle, int depth = 0) {
    if (!e || !needle || depth > 24) return false;
    if (sameExpr(e, needle)) return true;
    for (const auto& a : e->args)
        if (exprHasSubexpr(a, needle, depth + 1)) return true;
    return exprHasSubexpr(e->lhs, needle, depth + 1) ||
           exprHasSubexpr(e->rhs, needle, depth + 1) ||
           exprHasSubexpr(e->selElse, needle, depth + 1);
}

// True when `e` contains a word Load whose address matches the
// `base + idx*entryBytes` table shape (either absolute or anchor-relative).
bool exprHasTableLoad(const ExprPtr& e, const ArchInfo& arch, int depth = 0) {
    if (!e || depth > 16) return false;
    if (e->kind == Expr::Kind::Load) {
        Addr base = 0;
        ExprPtr idx;
        const uint32_t wordBytes = arch.addrBits >= 64 ? 8u : 4u;
        if ((e->width == 4 || e->width == wordBytes) &&
            matchTableAddr(e->lhs, base, idx, e->width, arch))
            return true;
    }
    for (const auto& a : e->args)
        if (exprHasTableLoad(a, arch, depth + 1)) return true;
    return exprHasTableLoad(e->lhs, arch, depth + 1) ||
           exprHasTableLoad(e->rhs, arch, depth + 1) ||
           exprHasTableLoad(e->selElse, arch, depth + 1);
}

}  // namespace

void recoverIrPathSwitches(Function& fn, const ProgramView& elf,
                           const ArchInfo& arch) {
    bool need = false;
    for (const auto& b : fn.blocks) {
        // Conditional indirects (`if (cond) goto *target`) are not
        // dispatches — their fallthrough edge must survive.
        if (b.term.kind == TermKind::IndirectJump && !b.term.isSwitch &&
            !b.term.cond && b.term.targetExpr) {
            need = true;
            break;
        }
    }
    if (!need) return;
    // One engine run per function: it builds the CFG/env/dominator
    // analyses internally and returns every proven site at once.
    const IrPathSites sites = resolveIndirectTargets(fn, elf, arch);
    if (sites.empty()) return;

    std::unordered_map<Addr, int> blockAt;
    for (const auto& b : fn.blocks) blockAt[b.start] = b.id;

    bool changed = false;
    for (const IrPathSite& site : sites) {
        // Only table-proven Jump sites carry slot->target pairs; the
        // env value-set fallback yields bare target sets with no case
        // labels, so it stays an indirect goto.
        if (site.kind != IrPathSite::Kind::Jump || site.indexed.empty() ||
            !site.block) {
            continue;
        }
        // site.block points into fn.blocks (engine contract); verify
        // before dereferencing — a stale or foreign pointer must not
        // rewrite a terminator.
        if (site.block < fn.blocks.data() ||
            site.block >= fn.blocks.data() + fn.blocks.size()) {
            continue;
        }
        // site.block is const but points into the mutable fn.blocks —
        // recover via the index so the terminator rewrite is well-formed.
        BasicBlock* blk =
            &fn.blocks[static_cast<size_t>(site.block - fn.blocks.data())];
        Terminator& term = blk->term;
        if (term.kind != TermKind::IndirectJump || term.isSwitch ||
            term.cond || !term.targetExpr) {
            continue;
        }

        // Rebuild the engine's reaching-defs map for this block: last
        // Assign per register, with Call/Syscall clobbers erasing entries
        // (mirrors PathEmu::applyStmt so the classified dispatch matches
        // the one the engine proved). lastAssign keeps the stmt index of
        // each surviving def for the positional guard below.
        std::unordered_map<uint32_t, ExprPtr> defs;
        std::unordered_map<uint32_t, int> lastAssign;
        {
            int si = 0;
            for (const auto& s : blk->stmts) {
                if (s.kind == StmtKind::Assign) {
                    if (s.dst != arch.conv.zeroReg) {
                        defs[s.dst] = s.value;
                        lastAssign[s.dst] = si;
                    }
                } else if (s.kind == StmtKind::Call) {
                    for (uint32_t r : arch.regs.intIds())
                        if (isCallerSaved(r, arch)) {
                            defs.erase(r);
                            lastAssign.erase(r);
                        }
                } else if (s.kind == StmtKind::Syscall) {
                    std::unordered_set<uint32_t> sysDefs;
                    collectSyscallDefs(s.syscallNum, sysDefs, arch);
                    for (uint32_t r : sysDefs) {
                        defs.erase(r);
                        lastAssign.erase(r);
                    }
                }
                ++si;
            }
        }

        const ExprPtr resolved = resolveRegExprs(term.targetExpr, defs);
        TableDispatch td;
        if (!classifyTableTarget(resolved, td, arch)) continue;
        ExprPtr value;
        int64_t delta = 0;
        splitSwitchIndex(td.idx, value, delta, arch);
        if (!value) continue;
        // The printed index must be pure and unmodified across the whole
        // dispatch block: its terminator value must equal the index the
        // table load consumed.
        if (!switchIndexFresh(value, blk->stmts, 0, nullptr, 0, arch)) {
            continue;
        }

        // Positional guard. defs[] holds each register's LAST assign, but
        // the table load consumed its index at stmt kLoad. A substituted
        // reg whose inlined def feeds td.idx must have lastAssign <= kLoad:
        // a later def means the load observed an earlier value than the
        // printed index would. Regs feeding only post-load arithmetic
        // (the PIC anchor add, the loaded word itself) evaluate at the
        // terminator and are unconstrained — they are never printed.
        std::unordered_set<uint32_t> subst;
        uint32_t loadReg = 0;
        int loadCandidates = 0;
        {
            std::unordered_set<uint32_t> expanded;
            std::unordered_set<const Expr*> seen;
            std::vector<ExprPtr> wl{term.targetExpr};
            while (!wl.empty()) {
                const ExprPtr e = wl.back();
                wl.pop_back();
                if (!e || !seen.insert(e.get()).second) continue;
                std::unordered_set<uint32_t> reads;
                collectReads(e, reads);
                for (uint32_t r : reads) {
                    const auto it = defs.find(r);
                    if (it == defs.end() ||
                        sameExpr(it->second, Expr::makeReg(r))) {
                        continue;
                    }
                    subst.insert(r);
                    if (exprHasTableLoad(it->second, arch)) {
                        ++loadCandidates;
                        loadReg = r;
                    }
                    if (expanded.insert(r).second) wl.push_back(it->second);
                }
            }
        }
        if (loadCandidates > 1) continue;  // ambiguous load owner
        const int kLoad =
            loadReg != 0 ? lastAssign[loadReg]
                         : static_cast<int>(blk->stmts.size());
        bool positionalOk = kLoad >= 0;
        for (uint32_t r : subst) {
            if (!positionalOk) break;
            if (lastAssign[r] <= kLoad) continue;
            const auto it = defs.find(r);
            if (it != defs.end() && exprHasSubexpr(td.idx, it->second)) {
                positionalOk = false;
            }
        }
        if (!positionalOk) continue;

        // Every proven target must head a basic block of this function —
        // the engine proves executability, not block membership, and a
        // target outside the blocks would emit a dangling arm.
        bool targetsOk = true;
        for (const auto& [slot, tgt] : site.indexed) {
            if (!blockAt.count(tgt)) {
                targetsOk = false;
                break;
            }
        }
        if (!targetsOk) continue;

        // Default arm: the modal target (same convention as the
        // autoDefault path in recoverSwitches). Slots aliasing it are
        // covered by `default:` instead of duplicate case labels.
        Addr defAddr = 0;
        {
            std::unordered_map<Addr, int> freq;
            int best = 0;
            for (const auto& [slot, tgt] : site.indexed) {
                const int n = ++freq[tgt];
                if (n > best) {
                    best = n;
                    defAddr = tgt;
                }
            }
        }
        if (defAddr == 0) continue;

        std::vector<std::pair<int64_t, Addr>> cases;
        for (const auto& [slot, tgt] : site.indexed) {
            if (tgt == defAddr) continue;
            // Same wrap arithmetic as commitSwitch: slot - delta in
            // uint32, reinterpreted as the int32 case label.
            const uint32_t caseBits =
                static_cast<uint32_t>(slot) - static_cast<uint32_t>(delta);
            cases.emplace_back(
                static_cast<int64_t>(static_cast<int32_t>(caseBits)), tgt);
        }
        if (cases.empty()) continue;

        term.isSwitch = true;
        term.switchIndex = value;
        term.switchCases = std::move(cases);
        term.switchDefault = defAddr;
        // The table load that fed targetExpr is now dead; clearing the
        // expr lets the simplify sweep below remove the load (it
        // dereferences an absolute address and must not survive into
        // recompiled output).
        term.targetExpr.reset();
        // Wire the indirect edges so structuring/emission reaches the
        // arms, exactly like recoverSwitches' commit path.
        {
            std::unordered_set<Addr> tgts;
            for (const auto& c : term.switchCases) tgts.insert(c.second);
            tgts.insert(defAddr);
            for (Addr a : tgts) {
                const int id = blockAt[a];
                if (std::find(blk->succ.begin(), blk->succ.end(), id) ==
                    blk->succ.end()) {
                    blk->succ.push_back(id);
                }
            }
        }
        fn.hasIndirectJump = true;
        changed = true;
    }

    if (changed) {
        // Sweep the now-dead table-load chains, then give two-target
        // switches the same if/else downgrade recoverSwitches' output
        // gets (both are idempotent).
        simplifyFunction(fn, arch);
        foldTwoArmSwitches(fn, arch);
    }
}

std::string sanitizeName(std::string name) {
    if (name.empty()) return "sub_0";
    for (char& c : name) {
        const auto uc = static_cast<unsigned char>(c);
        if (!std::isalnum(uc) && c != '_') c = '_';
    }
    if (std::isdigit(static_cast<unsigned char>(name.front()))) name.insert(name.begin(), '_');

    static const std::unordered_set<std::string> keywords = {
        "auto", "break", "case", "char", "const", "continue", "default", "do",
        "double", "else", "enum", "extern", "float", "for", "goto", "if",
        "inline", "int", "long", "register", "restrict", "return", "short",
        "signed", "sizeof", "static", "struct", "switch", "typedef", "union",
        "unsigned", "void", "volatile", "while", "asm", "bool", "true", "false",
        // C++ keywords: the output may be compiled as C++.
        "alignas", "alignof", "and", "and_eq", "bitand", "bitor", "catch",
        "char8_t", "char16_t", "char32_t", "class", "compl", "concept",
        "const_cast", "consteval", "constexpr", "constinit", "co_await",
        "co_return", "co_yield", "decltype", "delete", "dynamic_cast",
        "explicit", "export", "final", "friend", "mutable", "namespace",
        "new", "noexcept", "not", "not_eq", "nullptr", "operator", "or",
        "or_eq", "override", "private", "protected", "public", "reinterpret_cast",
        "requires", "static_assert", "static_cast", "template", "this",
        "thread_local", "throw", "try", "typename", "using", "virtual",
        "wchar_t", "xor", "xor_eq",
    };
    if (keywords.count(name)) name += "_";
    return name;
}

}  // namespace dc
