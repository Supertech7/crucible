#include "passes_internal.hpp"

#include "dc/smt.hpp"
#include "dc/smt_expr.hpp"

#include <cstdio>
#include <cstdlib>
#include <optional>
#include <unordered_map>
#include <unordered_set>

namespace dc {
namespace {

// Control-flow deobfuscation budgets. The solver-backed edge-fact proofs
// use the same discipline as foldOpaquePredicates (src/passes/
// opaque_predicates.cpp): one lazily-created SmtSolver per function, a
// per-check timeout, and a per-function cap on proof obligations. Each
// candidate edge costs up to two check() calls (one per polarity).
constexpr unsigned kCfgTimeoutMs = 100;
constexpr int kMaxFactCandidates = 32;  // CondJump->CondJump edge proofs
constexpr int kMaxFactChecks = 64;      // total solver check() calls
// Trampoline chains longer than this are left alone (they are already
// cheap for the structurer; the cap only bounds our walk).
constexpr int kMaxTrampolineHops = 32;
// Expression audit limits — identical in spirit to opaque_predicates.cpp:
// Expr is hash-consed, so a DAG can have exponentially many root-to-leaf
// paths; the node counter bounds total visits.
constexpr int kMaxCondDepth = 64;
constexpr int kMaxCondNodes = 1024;

// Block-address bookkeeping shared by all three sub-passes.
struct CfgMaps {
    std::unordered_map<Addr, int> idxAt;    // block start -> block index
    std::unordered_map<int, int> posOfId;   // block id -> block index
};

CfgMaps buildMaps(const Function& fn) {
    CfgMaps m;
    for (int i = 0; i < static_cast<int>(fn.blocks.size()); ++i) {
        m.idxAt[fn.blocks[i].start] = i;
        m.posOfId[fn.blocks[i].id] = i;
    }
    return m;
}

// Recompute a block's succ list from its current terminator, mirroring the
// edge construction in src/cfg.cpp (internal targets only, deduplicated).
// Only Jump/CondJump are rewritten by this pass; anything else keeps its
// existing succ list.
void rebuildSucc(Function& fn, BasicBlock& b, const CfgMaps& maps) {
    if (b.term.kind != TermKind::Jump && b.term.kind != TermKind::CondJump)
        return;
    std::vector<int> s;
    auto add = [&](Addr a) {
        auto it = maps.idxAt.find(a);
        if (it == maps.idxAt.end()) return;
        const int id = fn.blocks[it->second].id;
        if (std::find(s.begin(), s.end(), id) == s.end()) s.push_back(id);
    };
    if (b.term.kind == TermKind::Jump) {
        add(b.term.target);
    } else {
        add(b.term.target);
        add(b.term.fallthrough);
    }
    b.succ = std::move(s);
}

// Predecessor information over BOTH explicit succ edges and recovered
// switch edges. succ lists only explicit edges (cfg.cpp adds no succ
// entries for IndirectJump), so isSwitch case/default targets are merged
// in here — without them a block reachable only as a switch arm would
// look single-predecessor when it is not. `unknownIndirect` is set when
// the function contains an unresolved (non-switch) IndirectJump: its
// targets are unknowable, so NO block can be proven single-predecessor.
struct PredInfo {
    std::vector<std::vector<int>> preds;  // block index -> pred indices
    bool unknownIndirect = false;
};

PredInfo buildPredInfo(const Function& fn, const CfgMaps& maps) {
    PredInfo info;
    const int n = static_cast<int>(fn.blocks.size());
    info.preds.resize(n);
    struct SwEdge { int from; Addr to; };
    std::vector<SwEdge> sw;
    for (int i = 0; i < n; ++i) {
        for (int sid : fn.blocks[i].succ) {
            auto it = maps.posOfId.find(sid);
            if (it != maps.posOfId.end())
                info.preds[it->second].push_back(i);
        }
        const Terminator& t = fn.blocks[i].term;
        if (t.kind == TermKind::IndirectJump) {
            if (t.isSwitch) {
                for (const auto& c : t.switchCases) sw.push_back({i, c.second});
                if (t.switchDefault != 0) sw.push_back({i, t.switchDefault});
            } else {
                info.unknownIndirect = true;
            }
        }
    }
    for (const auto& e : sw) {
        auto it = maps.idxAt.find(e.to);
        if (it == maps.idxAt.end()) continue;
        auto& v = info.preds[it->second];
        if (std::find(v.begin(), v.end(), e.from) == v.end())
            v.push_back(e.from);
    }
    return info;
}

// True when `pred` is the ONLY predecessor block of `b`.
bool solePred(const PredInfo& pi, int b, int pred) {
    const auto& v = pi.preds[b];
    if (v.empty()) return false;
    for (int p : v)
        if (p != pred) return false;
    return true;
}

// Follows a chain of provably-empty unconditional-jump blocks starting at
// edge target `a`. On success returns the final destination (always a
// block start) and fills `chain` with the skipped block indices. On any
// failure — non-block address, statement-bearing block, non-Jump
// terminator, a pure jump cycle, or the hop cap — returns `a` with an
// empty chain so the caller leaves the edge untouched.
Addr chaseChain(const std::vector<BasicBlock>& blocks,
                const std::unordered_map<Addr, int>& idxAt, Addr a,
                std::vector<int>& chain) {
    chain.clear();
    Addr cur = a;
    std::unordered_set<Addr> seen;
    for (int hop = 0; hop < kMaxTrampolineHops; ++hop) {
        auto it = idxAt.find(cur);
        if (it == idxAt.end()) { chain.clear(); return a; }
        const BasicBlock& b = blocks[it->second];
        if (!b.stmts.empty() || b.term.kind != TermKind::Jump ||
            b.term.target == 0)
            return cur;  // destination block start
        if (!seen.insert(cur).second) { chain.clear(); return a; }
        chain.push_back(it->second);
        cur = b.term.target;
    }
    chain.clear();
    return a;
}

// Pass 1: collapse edges that land on dead-end trampoline chains — the
// classic obfuscator "j L1; ...; L1: j real_target" noise where every
// hop is a statement-free Jump block whose ONLY predecessor is the
// previous hop. Such chains are deleted outright (not just bypassed), so
// the structurer never sees the redirect blocks at all.
//
// Why the sole-predecessor requirement: a trampoline shared by several
// edges (common in normal compiler output — shared tails, loop latches,
// switch-compare residue) is NOT bogus; bypassing it would only orphan
// the block and change structuring for the worse. Requiring every chain
// member to have exactly one predecessor guarantees the whole chain
// becomes unreachable once the source edge is retargeted, which is what
// makes deletion semantics-preserving. Jump cycles bail out inside
// chaseChain; Fall edges are never rewritten (a physical fallthrough into
// the next block is layout, not a redirect).
//
// Deletion keeps the id == index invariant the emitter relies on:
// blocks are compacted, ids reassigned, and every succ entry remapped.
// Terminator target/fallthrough and switch case/default fields are
// addresses, not ids, so they need no remap.
void resolveTrampolines(Function& fn, const ArchInfo& arch) {
    const int n0 = static_cast<int>(fn.blocks.size());
    if (n0 == 0) return;
    const CfgMaps maps = buildMaps(fn);
    const PredInfo pi = buildPredInfo(fn, maps);
    // Without predecessor information (unresolved indirect jumps) no
    // chain can be proven dead — leave everything alone.
    if (pi.unknownIndirect) return;
    const bool dbg = getenv("DC_CFG_DEBUG") != nullptr;

    std::unordered_set<int> dead;
    for (int i = 0; i < n0; ++i) {
        if (dead.count(i)) continue;
        BasicBlock& b = fn.blocks[i];
        Terminator& t = b.term;
        Addr addrs[2];
        int cnt = 0;
        if (t.kind == TermKind::Jump) {
            addrs[cnt++] = t.target;
        } else if (t.kind == TermKind::CondJump) {
            addrs[cnt++] = t.target;
            if (t.fallthrough != t.target) addrs[cnt++] = t.fallthrough;
        } else {
            continue;
        }
        for (int e = 0; e < cnt; ++e) {
            const Addr a = addrs[e];
            if (a == 0) continue;
            std::vector<int> chain;
            const Addr dest = chaseChain(fn.blocks, maps.idxAt, a, chain);
            if (chain.empty() || dest == a) continue;
            // Every chain member must be reachable ONLY through the chain
            // itself (first member solely from this block, each later
            // member solely from the previous hop) — then retargeting the
            // source edge makes the entire chain unreachable.
            bool ok = true;
            int prev = i;
            for (int c : chain) {
                if (dead.count(c) || c == fn.entry ||
                    !solePred(pi, c, prev)) {
                    ok = false;
                    break;
                }
                prev = c;
            }
            if (!ok) continue;
            // Rewrite EVERY edge field of this terminator that targets
            // the chain head — a CondJump could reach it on both edges.
            if (t.kind == TermKind::Jump) {
                if (t.target == a) t.target = dest;
            } else {
                if (t.target == a) t.target = dest;
                if (t.fallthrough == a) t.fallthrough = dest;
            }
            rebuildSucc(fn, b, maps);
            for (int c : chain) dead.insert(c);
            if (dbg)
                std::fprintf(stderr,
                             "[cfg] fn=%s tramp blk@0x%lx -> 0x%lx (%zu hops)\n",
                             fn.name.c_str(), (unsigned long)a,
                             (unsigned long)dest, chain.size());
        }
    }
    if (dead.empty()) return;

    // Safety net: no surviving block may still reference a dead block —
    // the sole-predecessor proof says this cannot happen, but if it ever
    // did, deleting would corrupt the CFG, so bail out instead.
    for (int i = 0; i < n0; ++i) {
        if (dead.count(i)) continue;
        for (int s : fn.blocks[i].succ)
            if (dead.count(s)) return;
    }

    std::vector<int> remap(n0, -1);
    std::vector<BasicBlock> kept;
    kept.reserve(n0 - dead.size());
    for (int i = 0; i < n0; ++i) {
        if (dead.count(i)) continue;
        remap[i] = static_cast<int>(kept.size());
        kept.push_back(std::move(fn.blocks[i]));
    }
    for (auto& b : kept) {
        for (int& s : b.succ) s = remap[s];
    }
    // Reassign ids = new indices (the invariant cfg.cpp establishes and
    // the emitter relies on: succ entries and id fields coincide).
    for (size_t i = 0; i < kept.size(); ++i) kept[i].id = static_cast<int>(i);
    fn.entry = remap[fn.entry];
    fn.blocks = std::move(kept);
}

// Budget audit for a condition expression: returns false when the
// expression exceeds the depth/node budget. Sets `hasSsa` when any Ssa
// leaf is present (edge-fact proofs reject those — see
// foldDuplicatedCondEdges for why Reg leaves alone are checkable).
bool auditCond(const ExprPtr& e, int depth, int& nodes, bool& hasSsa) {
    if (!e || depth > kMaxCondDepth || nodes > kMaxCondNodes) return false;
    ++nodes;
    if (e->kind == Expr::Kind::Ssa) hasSsa = true;
    switch (e->kind) {
        case Expr::Kind::Bin:
        case Expr::Kind::Select:
        case Expr::Kind::Fma:
        case Expr::Kind::Concat:
        case Expr::Kind::Flag:
            return auditCond(e->lhs, depth + 1, nodes, hasSsa) &&
                   auditCond(e->rhs, depth + 1, nodes, hasSsa) &&
                   (e->kind != Expr::Kind::Select ||
                    auditCond(e->selElse, depth + 1, nodes, hasSsa));
        case Expr::Kind::Un:
        case Expr::Kind::Load:
        case Expr::Kind::Extract:
        case Expr::Kind::ZeroExt:
        case Expr::Kind::SignExt:
            return auditCond(e->lhs, depth + 1, nodes, hasSsa);
        case Expr::Kind::Intrinsic:
            for (const auto& a : e->args)
                if (!auditCond(a, depth + 1, nodes, hasSsa)) return false;
            return true;
        default:
            return true;
    }
}

// Pass 2: conditional bogus edges. When a CondJump edge leads to a block
// whose ONLY predecessor is this edge, the edge's truth value is an
// established fact inside the successor: on the taken edge `cond` holds,
// on the fallthrough edge `!cond` holds. If the successor itself ends in
// a CondJump whose condition the solver proves constant UNDER that fact,
// the successor's dead arm is bogus and folds exactly like an opaque
// predicate.
//
// Proof discipline (same as foldOpaquePredicates): SmtExprTranslator
// lowers both conditions in ONE translator so Reg leaves share solver
// variables; every leaf is a fresh uninterpreted variable, wordBits(arch)
// wide, and only UNSAT is trusted. `fact && !f2` UNSAT proves f2 true on
// this edge (fold to taken); `fact && f2` UNSAT proves f2 false (fold to
// fallthrough). Sat, Unknown (100 ms timeout), untranslatable shapes,
// and budget exhaustion all leave the terminator untouched.
//
// Soundness requirements, all enforced before a proof is attempted:
//  * the successor has exactly one predecessor block (this edge) — no
//    other path can reach it with a different fact. Predecessors come
//    from buildPredInfo (explicit + switch edges); an unresolved
//    IndirectJump makes the whole pass decline.
//  * no statement in the successor defines a register the successor's
//    condition reads (collectStmtDefs covers Assign dsts and Call/
//    Syscall clobbers), so the leaf values the translator equates across
//    the two conditions really are the same at runtime.
//  * the successor's condition contains no Ssa leaves: an Ssa version is
//    only meaningful relative to its def site, and this pass has no
//    version-aware clobber check — Reg leaves get the defs check above.
// The predecessor map is rebuilt after every fold: a folded CondJump
// creates a NEW explicit edge that would otherwise leave a stale
// (too-small) predecessor set and let a later candidate claim a false
// single-predecessor proof.
// The fold itself (CondJump -> Jump/TailCall, dead arm loses a
// predecessor) mirrors foldOpaquePredicates exactly.
void foldDuplicatedCondEdges(Function& fn, const ArchInfo& arch) {
    const int n = static_cast<int>(fn.blocks.size());
    if (n == 0) return;
    const CfgMaps maps = buildMaps(fn);
    const PredInfo pi0 = buildPredInfo(fn, maps);
    if (pi0.unknownIndirect) return;

    const unsigned word = wordBits(arch);
    const bool dbg = getenv("DC_CFG_DEBUG") != nullptr;
    std::optional<SmtSolver> smt;
    int tried = 0;
    int checks = 0;
    bool predsDirty = false;
    PredInfo pi = pi0;

    for (int i = 0; i < n; ++i) {
        BasicBlock& ib = fn.blocks[i];
        Terminator& it = ib.term;
        if (it.kind != TermKind::CondJump || !it.cond) continue;
        for (int edge = 0; edge < 2; ++edge) {
            if (tried >= kMaxFactCandidates || checks >= kMaxFactChecks)
                return;
            if (predsDirty) { pi = buildPredInfo(fn, maps); predsDirty = false; }
            const Addr ea = edge == 0 ? it.target : it.fallthrough;
            if (ea == 0) continue;
            auto jt = maps.idxAt.find(ea);
            if (jt == maps.idxAt.end()) continue;  // leaves the function
            const int j = jt->second;
            if (j == i) continue;                  // self-edge: no fact
            BasicBlock& jb = fn.blocks[j];
            if (jb.term.kind != TermKind::CondJump || !jb.term.cond)
                continue;
            // Single predecessor: every recorded pred must be block i.
            if (!solePred(pi, j, i)) continue;

            // Budget-audit both conditions; the successor's must not
            // contain Ssa leaves (see comment above).
            int nodes = 0;
            bool hasSsa = false;
            if (!auditCond(jb.term.cond, 0, nodes, hasSsa) || hasSsa)
                continue;
            nodes = 0;
            if (!auditCond(it.cond, 0, nodes, hasSsa)) continue;

            // The successor body must not redefine any register its
            // condition reads, or the shared solver variables would equate
            // two different runtime values.
            if (!jb.stmts.empty()) {
                std::unordered_set<uint32_t> defs;
                for (const Stmt& s : jb.stmts)
                    collectStmtDefs(s, defs, arch);
                if (!defs.empty()) {
                    std::unordered_set<uint32_t> reads;
                    collectReads(jb.term.cond, reads);
                    bool clobbered = false;
                    for (uint32_t r : reads)
                        if (defs.count(r)) { clobbered = true; break; }
                    if (clobbered) continue;
                }
            }

            ++tried;
            if (!smt) {
                auto sr = SmtSolver::create();
                if (!sr.ok) return;  // no solver: nothing can be proven
                sr.value.setTimeoutMs(kCfgTimeoutMs);
                smt.emplace(std::move(sr.value));
            }
            // One translator per obligation: the edge condition and the
            // successor condition share leaf variables on purpose — the
            // proof is "fact => f2" over the SAME register values.
            SmtExprTranslator tr(*smt, word, nullptr);
            Z3_ast f1 = tr.toBool(it.cond);   // "cond != 0" at block i's end
            Z3_ast f2 = tr.toBool(jb.term.cond);
            if (dbg)
                std::fprintf(stderr,
                             "[cfg] fn=%s edge %d->%d f1=%s f2=%s\n",
                             fn.name.c_str(), i, j, f1 ? "ok" : "FAIL",
                             f2 ? "ok" : "FAIL");
            if (!f1 || !f2) continue;

            // fact: taken edge => cond true; fallthrough => cond false.
            Z3_ast fact = edge == 0 ? f1 : smt->booleanNot(f1);
            ++checks;
            smt->push();
            smt->assertFormula(fact);
            smt->assertFormula(smt->booleanNot(f2));
            SmtSolver::Status st = smt->check();
            smt->pop();

            bool toTaken;
            if (st == SmtSolver::Status::Unsat) {
                toTaken = true;   // fact => f2: successor's taken edge only
            } else if (st == SmtSolver::Status::Sat &&
                       checks < kMaxFactChecks) {
                // A model exists for fact && !f2; f2 is constant only if
                // the opposite polarity is UNSAT (fact => !f2).
                ++checks;
                smt->push();
                smt->assertFormula(fact);
                smt->assertFormula(f2);
                st = smt->check();
                smt->pop();
                if (st != SmtSolver::Status::Unsat) continue;
                toTaken = false;
            } else {
                continue;  // Unknown (timeout) or budget exhausted
            }

            if (dbg)
                std::fprintf(stderr, "[cfg] fn=%s FOLD blk=%d %s\n",
                             fn.name.c_str(), j, toTaken ? "taken" : "fall");
            const Addr dest = toTaken ? jb.term.target : jb.term.fallthrough;
            if (dest == 0) continue;
            if (maps.idxAt.find(dest) == maps.idxAt.end()) {
                // Surviving edge leaves the function: tail call, keeping
                // argCount/fpArgCount (same convention as foldOpaque-
                // Predicates / foldPathConditions).
                jb.term.kind = TermKind::TailCall;
            } else {
                jb.term.kind = TermKind::Jump;
                jb.term.argCount = -1;
                jb.term.fpArgCount = -1;
            }
            jb.term.target = dest;
            jb.term.fallthrough = 0;
            jb.term.cond.reset();
            jb.term.tailArgs.clear();
            rebuildSucc(fn, jb, maps);
            predsDirty = true;  // jb's outgoing edges just changed
        }
    }
}

// Pass 3 (stretch): dispatcher constant-state collapse. A flattened
// state machine dispatches on a state variable through an isSwitch
// IndirectJump; each case arm assigns the state variable and jumps back.
// Full recovery (proving the transition graph acyclic/bounded and
// rebuilding the original CFG) is out of scope — instead this does the
// provable local version: when a predecessor of the dispatcher assigns
// the index register an Imm constant as its last definition, the dispatch
// outcome for THAT edge is a concrete case target, and the edge can jump
// straight there, skipping the dispatcher body.
//
// Soundness requirements:
//  * the dispatcher body is EMPTY — bypassing it must skip no effects
//    (no statements means the index register cannot be redefined between
//    block entry and the indirect jump either);
//  * switchIndex is exactly Reg(r) — no arithmetic on the state var;
//  * the predecessor's LAST definition of r (in program order, with
//    Call/Syscall clobbers counting as definitions via collectStmtDefs)
//    is an Assign of an Imm — anything else leaves the state unknown;
//  * the resolved target is an internal block start different from the
//    dispatcher itself.
// Edges that cannot be resolved keep going through the dispatcher, which
// stays alive for them — each retargeted edge is proven independently.
std::optional<int64_t> lastImmDef(const std::vector<Stmt>& stmts,
                                  uint32_t r, const ArchInfo& arch) {
    for (auto it = stmts.rbegin(); it != stmts.rend(); ++it) {
        std::unordered_set<uint32_t> defs;
        collectStmtDefs(*it, defs, arch);
        if (!defs.count(r)) continue;
        if (it->kind == StmtKind::Assign && it->dst == r && it->value &&
            it->value->kind == Expr::Kind::Imm)
            return it->value->imm;
        return std::nullopt;  // last def is not a constant
    }
    return std::nullopt;
}

void resolveConstantDispatch(Function& fn, const ArchInfo& arch) {
    const int n = static_cast<int>(fn.blocks.size());
    if (n == 0) return;
    const CfgMaps maps = buildMaps(fn);
    const bool dbg = getenv("DC_CFG_DEBUG") != nullptr;
    for (int d = 0; d < n; ++d) {
        BasicBlock& db = fn.blocks[d];
        const Terminator& dt = db.term;
        if (dt.kind != TermKind::IndirectJump || !dt.isSwitch ||
            !dt.switchIndex || dt.switchIndex->kind != Expr::Kind::Reg ||
            !db.stmts.empty())
            continue;
        const uint32_t r = dt.switchIndex->reg;
        for (int p = 0; p < n; ++p) {
            if (p == d) continue;
            BasicBlock& pb = fn.blocks[p];
            Terminator& pt = pb.term;
            // Collect this predecessor's edges into the dispatcher; each
            // is resolved independently (a CondJump may have both edges
            // here — they share the same end-of-block register state).
            bool needResolve = false;
            if (pt.kind == TermKind::Jump && pt.target == db.start)
                needResolve = true;
            else if (pt.kind == TermKind::CondJump &&
                     (pt.target == db.start || pt.fallthrough == db.start))
                needResolve = true;
            else if (pt.kind == TermKind::Fall && pb.end == db.start)
                needResolve = true;
            if (!needResolve) continue;
            const std::optional<int64_t> k = lastImmDef(pb.stmts, r, arch);
            if (!k) continue;
            Addr t = dt.switchDefault;
            for (const auto& c : dt.switchCases)
                if (c.first == *k) { t = c.second; break; }
            if (t == 0 || t == db.start || !maps.idxAt.count(t)) continue;
            if (dbg)
                std::fprintf(stderr,
                             "[cfg] fn=%s dispatch blk=%d state=%lld -> 0x%lx\n",
                             fn.name.c_str(), p, (long long)*k,
                             (unsigned long)t);
            if (pt.kind == TermKind::Jump) {
                pt.target = t;
            } else if (pt.kind == TermKind::CondJump) {
                if (pt.target == db.start) pt.target = t;
                if (pt.fallthrough == db.start) pt.fallthrough = t;
            } else {  // Fall -> Jump to the resolved case target
                pt.kind = TermKind::Jump;
                pt.target = t;
                pt.fallthrough = 0;
                pt.argCount = -1;
                pt.fpArgCount = -1;
            }
            rebuildSucc(fn, pb, maps);
        }
    }
}

}  // namespace

// Control-flow deobfuscation (Z3-backed where needed). Three
// semantics-preserving sub-passes, run in order:
//
//  1. resolveTrampolines — collapses and DELETES dead-end chains of
//     statement-free Jump-only blocks that a Jump/CondJump edge can
//     reach only through the chain itself (sole-predecessor proof over
//     explicit + switch edges). Shared trampolines and Fall edges are
//     left alone; nothing is rewritten when an unresolved indirect jump
//     makes predecessorhood unprovable.
//  2. foldDuplicatedCondEdges — folds a successor CondJump whose
//     condition is provably constant UNDER the edge fact established by
//     its single-predecessor CondJump source ("conditional edges whose
//     condition duplicates an already-established fact"). Only UNSAT is
//     trusted; proof discipline identical to foldOpaquePredicates.
//  3. resolveConstantDispatch — for isSwitch dispatchers with empty
//     bodies indexed by Reg(r), retargets predecessor edges whose last
//     definition of r is an Imm constant directly to the resolved case
//     target (constant-state dispatcher collapse). Full flattening
//     recovery is NOT attempted — unresolved predecessors keep the
//     dispatcher edge.
//
// A final trampoline sweep cleans up chains the folds just created (and
// deletes them). Runs once at emission time after foldOpaquePredicates;
// per-function solver and expression budgets bound compile-time cost.
void deobfuscateControlFlow(Function& fn, const ArchInfo& arch) {
    if (fn.blocks.empty()) return;
    resolveTrampolines(fn, arch);
    foldDuplicatedCondEdges(fn, arch);
    resolveConstantDispatch(fn, arch);
    resolveTrampolines(fn, arch);
}

}  // namespace dc
