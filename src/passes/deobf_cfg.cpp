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
            if (t.isSwitch && t.switchIndex) {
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

// Removes the blocks whose indices are in `dead`, compacting the vector
// and reassigning ids = new indices (the invariant cfg.cpp establishes
// and the emitter relies on: succ entries and id fields coincide).
// Callers must guarantee no surviving block references a dead block and
// fn.entry is not dead; both are re-checked defensively here.
void compactOutBlocks(Function& fn, const std::unordered_set<int>& dead) {
    const int n0 = static_cast<int>(fn.blocks.size());
    if (dead.count(fn.entry)) return;  // never delete the entry block
    // Safety net: no surviving block may still reference a dead block —
    // callers prove this, but if it ever failed, deleting would corrupt
    // the CFG, so bail out before touching anything.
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
    for (size_t i = 0; i < kept.size(); ++i) kept[i].id = static_cast<int>(i);
    fn.entry = remap[fn.entry];
    fn.blocks = std::move(kept);
}

// Pass 4: exact-reachability pruning for resolved indirect CFGs.
//
// buildFunction keeps every decoded block whenever an indirect jump is
// present because a computed goto can name targets that have no static
// predecessor. Switch recovery changes that contract: an isSwitch
// terminator with a proven index carries its complete target set in
// switchCases/switchDefault (plus the real fallthrough edge for a
// conditional indirect). Once every indirect terminator has that form,
// terminator-expressed reachability is exact rather than approximate, and
// decoded padding/dead trampoline blocks can never execute. Drop them so
// the structurer does not emit orphan labels and gotos for unreachable
// machine code. Compare-chain switches deliberately have empty succ
// lists, so the walk derives edges from terminator fields instead of
// trusting succ alone.
void pruneResolvedUnreachableBlocks(Function& fn) {
    // Only indirect discovery uses the keep-everything reachability
    // approximation. In a direct-only function unreachable hand-built IR
    // blocks are often deliberate structural negative controls, and real
    // lifting never discovers them in the first place.
    if (!fn.hasIndirectJump) return;
    const int n = static_cast<int>(fn.blocks.size());
    if (n == 0 || fn.entry < 0 || fn.entry >= n) return;
    const CfgMaps maps = buildMaps(fn);

    std::vector<std::vector<int>> adj(n);
    const auto addEdge = [&](int u, Addr a) {
        const auto it = maps.idxAt.find(a);
        if (it == maps.idxAt.end()) return;
        const int v = it->second;
        if (std::find(adj[u].begin(), adj[u].end(), v) == adj[u].end())
            adj[u].push_back(v);
    };
    for (int u = 0; u < n; ++u) {
        const Terminator& t = fn.blocks[u].term;
        switch (t.kind) {
            case TermKind::Fall:
                addEdge(u, fn.blocks[u].end);
                break;
            case TermKind::Jump:
                addEdge(u, t.target);
                break;
            case TermKind::CondJump:
                addEdge(u, t.target);
                addEdge(u, t.fallthrough);
                break;
            case TermKind::IndirectJump:
                if (!t.isSwitch || !t.switchIndex) return;
                if (t.cond) addEdge(u, t.fallthrough);
                for (const auto& c : t.switchCases) addEdge(u, c.second);
                if (t.switchDefault != 0) addEdge(u, t.switchDefault);
                break;
            case TermKind::Return:
            case TermKind::TailCall:
                break;
        }
    }

    std::vector<char> seen(n, false);
    std::vector<int> work{fn.entry};
    seen[fn.entry] = true;
    while (!work.empty()) {
        const int u = work.back();
        work.pop_back();
        for (int v : adj[u]) {
            if (!seen[v]) {
                seen[v] = true;
                work.push_back(v);
            }
        }
    }

    std::unordered_set<int> dead;
    for (int i = 0; i < n; ++i)
        if (!seen[i]) dead.insert(i);
    if (dead.empty()) return;

    // compactOutBlocks checks succ references, but compare-chain switches
    // intentionally carry their edges only in terminator fields. Repeat
    // the exact edge audit here so a future edge-model bug fails safe
    // (no pruning) rather than deleting a reachable arm.
    for (int u = 0; u < n; ++u) {
        if (dead.count(u)) continue;
        const Terminator& t = fn.blocks[u].term;
        const auto hitsDead = [&](Addr a) {
            const auto it = maps.idxAt.find(a);
            return it != maps.idxAt.end() && dead.count(it->second);
        };
        if ((t.kind == TermKind::Fall && hitsDead(fn.blocks[u].end)) ||
            ((t.kind == TermKind::Jump || t.kind == TermKind::CondJump) &&
             hitsDead(t.target)) ||
            (t.kind == TermKind::CondJump && hitsDead(t.fallthrough)))
            return;
        if (t.kind == TermKind::IndirectJump) {
            if (t.cond && hitsDead(t.fallthrough)) return;
            if (t.switchDefault != 0 && hitsDead(t.switchDefault)) return;
            bool armHitsDead = false;
            for (const auto& c : t.switchCases)
                if (hitsDead(c.second)) { armHitsDead = true; break; }
            if (armHitsDead) return;
        }
    }

    compactOutBlocks(fn, dead);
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
namespace {
bool cfgDebugEnabled() {
    static const bool on = [] {
#ifdef _MSC_VER
        char* buf = nullptr;
        size_t len = 0;
        const bool set = (_dupenv_s(&buf, &len, "DC_CFG_DEBUG") == 0 && buf != nullptr);
        std::free(buf);
        return set;
#else
        return getenv("DC_CFG_DEBUG") != nullptr;
#endif
    }();
    return on;
}
}  // namespace

void resolveTrampolines(Function& fn, const ArchInfo& /*arch*/) {
    const int n0 = static_cast<int>(fn.blocks.size());
    if (n0 == 0) return;
    const CfgMaps maps = buildMaps(fn);
    const PredInfo pi = buildPredInfo(fn, maps);
    // Without predecessor information (unresolved indirect jumps) no
    // chain can be proven dead — leave everything alone.
    if (pi.unknownIndirect) return;
    const bool dbg = cfgDebugEnabled();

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

    compactOutBlocks(fn, dead);
}

// Budget audit for a condition expression: returns false when the
// expression exceeds the depth/node budget. Sets `hasSsa` when any Ssa
// leaf is present (reported for completeness — Ssa leaves are
// proof-eligible here; see foldDuplicatedCondEdges for why a version id
// is a safe shared solver variable, unlike a bare Reg leaf).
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
//  * Ssa leaves need no equivalent of the defs check: a version id
//    denotes ONE immutable SSA value (single-assignment by
//    construction), so the same id appearing in the predecessor and
//    successor conditions is the same runtime value at both evaluation
//    points — statements in the successor body cannot rewrite a version
//    (redefining the underlying register produces a DIFFERENT version
//    id, and the leaf still names the original). Distinct ids lower to
//    distinct solver variables, which is the conservative direction: it
//    can only weaken a proof, never invent one. This relies on the IR's
//    SSA contract — version ids are function-local unique definition
//    tokens, the same contract substituteSsa and the emitter's `v<id>`
//    naming already assume.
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
    const bool dbg = cfgDebugEnabled();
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

            // Budget-audit both conditions. Ssa leaves are allowed (see
            // the pass comment): a version id is an immutable single
            // value, so sharing its solver variable across the two
            // conditions is exact — unlike Reg leaves it needs no
            // redefinition check in the successor body.
            int nodes = 0;
            bool hasSsa = false;
            if (!auditCond(jb.term.cond, 0, nodes, hasSsa)) continue;
            nodes = 0;
            hasSsa = false;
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
                sr.value.setTimeoutMs(detail::solverTimeoutMs(kCfgTimeoutMs));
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

// Pass 3 (stretch): dispatcher constant-state collapse + bounded
// state-machine (flattening) recovery. A flattened state machine
// dispatches on a state variable through an isSwitch IndirectJump; each
// case arm assigns the state variable and jumps back to the dispatcher.
// This pass retargets every predecessor edge whose state value is a
// provable Imm constant directly to the resolved case/default target,
// bypassing the dispatcher — and when EVERY incoming edge resolves, the
// dispatcher is left with zero predecessors and is deleted outright,
// recovering the original state-machine CFG (arms now jump straight to
// their successor arms; the state-variable writes remain as ordinary
// assignments).
//
// Soundness requirements for a single edge retarget:
//  * switchIndex is Reg(r) or And(Reg(r), Imm m) — the mask-bounded
//    form recoverSwitches' Attempt C produces for unguarded tables;
//    the effective index is then `k & m` (32-bit) of the resolved
//    state constant. Anything else is rejected;
//  * the predecessor's LAST definition of r (in program order, with
//    Call/Syscall clobbers counting as definitions via collectStmtDefs)
//    is an Assign of an Imm — anything else leaves the state unknown.
//    For an EMPTY dispatcher body that is just the predecessor's own
//    last def. For a NON-EMPTY body the dispatcher statements run after
//    the edge is taken and before the indirect jump, so they are the
//    LATER definitions: the effective last def is found by scanning the
//    dispatcher body first, then the predecessor. No solver is needed —
//    the values are structural Imm leaves;
//  * the resolved target is an internal block start different from the
//    dispatcher itself.
//
// Non-empty dispatcher bodies: bypassing the block would skip its
// statements, so they are COPIED into the predecessor's statement list
// (appended last — exactly where the dispatcher body ran: after the
// predecessor's own statements, before its terminator). The register
// state at that point is identical, so the copies are semantics-
// preserving. This is only legal when EVERY outgoing edge of the
// predecessor reaches the dispatcher — otherwise the copies would also
// run on paths that never dispatched — and never for an IndirectJump
// predecessor (its switchIndex expression is evaluated before the
// copied statements would have run, and could select a different case).
// CondJump predecessors need both edges to reach the dispatcher: with
// both targets rewritten to the same resolved address the branch
// outcome is irrelevant, so terminator reads cannot change semantics.
// A size cap (kMaxDispatchBodyStmts) bounds code growth from copying.
//
// Switch-source predecessors (a recovered jump table whose cases all
// lead to the dispatcher) are handled too: the state value is fixed for
// the whole switch, so each case/default entry targeting the dispatcher
// is retargeted independently — partial retargets are fine.
//
// Recovery (deletion) is ALL-OR-NOTHING per dispatcher and deliberately
// weaker than a dominance proof: each edge retarget above is proven
// independently, so unresolved predecessors simply keep the dispatcher
// edge (the per-edge fallback). The dispatcher block itself is deleted
// only when it is PROVABLY unreachable afterwards — zero predecessors
// over explicit + switch edges (buildPredInfo), no terminator field of
// any surviving block still naming its start address, it is not
// fn.entry, the function has no unresolved indirect jump (whose targets
// are unknowable), and at most kMaxDispatchStates distinct Imm state
// values were resolved (a hard budget on the flattened-machine size we
// attempt to recover). The cap bounds only the deletion decision —
// per-edge retargeting is proven independently and its cost is already
// O(dispatchers x blocks), so the budget exists to keep recovered
// machines reviewable, not to bound solver or rewrite work. Dominance
// of the dispatcher over its arms is NOT required: deleting an
// unreachable block cannot change semantics, and every surviving edge
// was retargeted by its own proof.
constexpr int kMaxDispatchStates = 64;
constexpr size_t kMaxDispatchBodyStmts = 32;

// The dispatch index expression reduced to what this pass can reason
// about: a bare `Reg(r)`, or `And(Reg(r), Imm m)` / `And(Imm m, Reg(r))`
// — the mask-bounded form recoverSwitches' Attempt C produces for
// unguarded tables (`x & m` provably lands in [0, m], so no range proof
// is needed and it is by far the most common recovered shape). Anything
// else (arithmetic on the state var, non-constant masks, Ssa leaves)
// is rejected.
struct DispIndex {
    uint32_t reg = 0;
    bool masked = false;
    uint32_t mask = 0;  // only when masked
};

std::optional<DispIndex> dispatchIndex(const ExprPtr& e) {
    if (!e) return std::nullopt;
    if (e->kind == Expr::Kind::Reg) return DispIndex{e->reg, false, 0};
    if (e->kind == Expr::Kind::Bin && e->binOp == BinOp::And) {
        const Expr* imm = nullptr;
        uint32_t reg = 0;
        if (e->lhs && e->lhs->kind == Expr::Kind::Imm &&
            e->rhs && e->rhs->kind == Expr::Kind::Reg) {
            imm = e->lhs.get();
            reg = e->rhs->reg;
        } else if (e->rhs && e->rhs->kind == Expr::Kind::Imm &&
                   e->lhs && e->lhs->kind == Expr::Kind::Reg) {
            imm = e->rhs.get();
            reg = e->lhs->reg;
        } else {
            return std::nullopt;
        }
        return DispIndex{reg, true, static_cast<uint32_t>(imm->imm)};
    }
    return std::nullopt;
}

// The concrete switch-index value for a resolved state constant `k`:
// identity for a bare Reg index; `k & mask` (32-bit, matching the RV32
// And node) for the masked form.
int64_t dispatchValueOf(const DispIndex& di, int64_t k) {
    if (!di.masked) return k;
    return static_cast<int64_t>(static_cast<uint32_t>(k) & di.mask);
}

// Reverse-program-order scan for the last definition of `r`. Sets
// `foundDef` when ANY definition exists; returns the Imm value only
// when that last def is `Assign(r, Imm)` — nullopt otherwise (including
// the no-definition case, which callers distinguish via foundDef).
std::optional<int64_t> lastDefValue(const std::vector<Stmt>& stmts,
                                    uint32_t r, const ArchInfo& arch,
                                    bool& foundDef) {
    foundDef = false;
    for (auto it = stmts.rbegin(); it != stmts.rend(); ++it) {
        std::unordered_set<uint32_t> defs;
        collectStmtDefs(*it, defs, arch);
        if (!defs.count(r)) continue;
        foundDef = true;
        if (it->kind == StmtKind::Assign && it->dst == r && it->value &&
            it->value->kind == Expr::Kind::Imm)
            return it->value->imm;
        return std::nullopt;  // last def is not a constant
    }
    return std::nullopt;
}

std::optional<int64_t> lastImmDef(const std::vector<Stmt>& stmts,
                                  uint32_t r, const ArchInfo& arch) {
    bool foundDef = false;
    return lastDefValue(stmts, r, arch, foundDef);
}

// The state value seen at the dispatcher's indirect jump for an edge
// from `pb`: with a non-empty dispatcher body its statements are the
// LATER definitions (they run after pb's terminator edge is taken), so
// scan them first, then pb's own statements.
std::optional<int64_t> lastDispatchValue(const BasicBlock& pb,
                                         const BasicBlock& db,
                                         uint32_t r, const ArchInfo& arch) {
    if (db.stmts.empty()) return lastImmDef(pb.stmts, r, arch);
    bool foundDef = false;
    std::optional<int64_t> v = lastDefValue(db.stmts, r, arch, foundDef);
    if (foundDef) return v;
    return lastDefValue(pb.stmts, r, arch, foundDef);
}

// Which of a block's outgoing edges reach `d` (the dispatcher start).
// `any` = at least one edge reaches it; `all` = EVERY outgoing edge
// reaches it (required before copying dispatcher statements into the
// block — see resolveConstantDispatch).
struct DispEdges {
    bool any = false;
    bool all = false;
};

DispEdges dispatchEdges(const BasicBlock& b, Addr d) {
    DispEdges e;
    const Terminator& t = b.term;
    switch (t.kind) {
        case TermKind::Jump:
            e.any = e.all = (t.target == d);
            break;
        case TermKind::CondJump: {
            const bool et = t.target == d;
            const bool ef = t.fallthrough == d;
            e.any = et || ef;
            e.all = et && ef;
            break;
        }
        case TermKind::Fall:
            e.any = e.all = (b.end == d);
            break;
        case TermKind::IndirectJump:
            if (t.cond) {
                // Conditional indirect: the fall-through edge is a real
                // CFG edge to d; the taken edge is computed.
                e.any = e.all = (t.fallthrough == d);
            } else if (t.isSwitch) {
                bool anyCase = false, allCases = true, sawCase = false;
                for (const auto& c : t.switchCases) {
                    sawCase = true;
                    if (c.second == d) anyCase = true;
                    else allCases = false;
                }
                const bool defHit = (t.switchDefault == d);
                // switchDefault == 0 means "no default edge".
                const bool defOk = (t.switchDefault == 0 || defHit);
                e.any = anyCase || defHit;
                e.all = allCases && defOk && (sawCase || defHit);
            }
            break;
        default:
            break;
    }
    return e;
}

// Retargets every edge of `pb` that reaches `d` to `t` (the resolved
// case/default target). For IndirectJump switch terminators only the
// matching case/default entries are rewritten.
void retargetDispatchEdges(BasicBlock& pb, Addr d, Addr t) {
    Terminator& pt = pb.term;
    switch (pt.kind) {
        case TermKind::Jump:
            if (pt.target == d) pt.target = t;
            break;
        case TermKind::CondJump:
            if (pt.target == d) pt.target = t;
            if (pt.fallthrough == d) pt.fallthrough = t;
            break;
        case TermKind::Fall:
            pt.kind = TermKind::Jump;
            pt.target = t;
            pt.fallthrough = 0;
            pt.argCount = -1;
            pt.fpArgCount = -1;
            break;
        case TermKind::IndirectJump:
            if (pt.cond) {
                if (pt.fallthrough == d) pt.fallthrough = t;
            } else if (pt.isSwitch) {
                for (auto& c : pt.switchCases)
                    if (c.second == d) c.second = t;
                if (pt.switchDefault == d) pt.switchDefault = t;
            }
            break;
        default:
            break;
    }
}

void resolveConstantDispatch(Function& fn, const ArchInfo& arch) {
    const int n = static_cast<int>(fn.blocks.size());
    if (n == 0) return;
    const CfgMaps maps = buildMaps(fn);
    const bool dbg = cfgDebugEnabled();

    // Distinct Imm state values resolved per dispatcher index — the
    // recovery (orphan deletion) is capped at kMaxDispatchStates.
    std::unordered_map<int, std::unordered_set<int64_t>> dispStates;

    for (int d = 0; d < n; ++d) {
        BasicBlock& db = fn.blocks[d];
        const Terminator& dt = db.term;
        if (dt.kind != TermKind::IndirectJump || !dt.isSwitch)
            continue;
        const std::optional<DispIndex> di = dispatchIndex(dt.switchIndex);
        if (!di) continue;
        const uint32_t r = di->reg;
        const bool bodyEmpty = db.stmts.empty();
        const bool copyableBody =
            !bodyEmpty && db.stmts.size() <= kMaxDispatchBodyStmts;
        auto& vals = dispStates[d];
        for (int p = 0; p < n; ++p) {
            if (p == d) continue;
            BasicBlock& pb = fn.blocks[p];
            const DispEdges ei = dispatchEdges(pb, db.start);
            if (!ei.any) continue;
            // Non-empty body: the statements must be copied into pb to
            // preserve their effects — only legal when every outgoing
            // edge of pb reaches the dispatcher, the body is small
            // enough to duplicate, and the terminator is not an indirect
            // jump (see the pass comment for why).
            if (!bodyEmpty &&
                (!copyableBody || !ei.all ||
                 pb.term.kind == TermKind::IndirectJump))
                continue;
            const std::optional<int64_t> k =
                lastDispatchValue(pb, db, r, arch);
            if (!k) continue;
            const int64_t eff = dispatchValueOf(*di, *k);
            Addr t = dt.switchDefault;
            for (const auto& c : dt.switchCases)
                if (c.first == eff) { t = c.second; break; }
            if (t == 0 || t == db.start || !maps.idxAt.count(t)) continue;
            vals.insert(eff);
            if (dbg)
                std::fprintf(stderr,
                             "[cfg] fn=%s dispatch blk=%d state=%lld idx=%lld -> 0x%lx\n",
                             fn.name.c_str(), p, (long long)*k,
                             (long long)eff, (unsigned long)t);
            if (!bodyEmpty)
                pb.stmts.insert(pb.stmts.end(), db.stmts.begin(),
                                db.stmts.end());
            retargetDispatchEdges(pb, db.start, t);
            rebuildSucc(fn, pb, maps);
        }
    }

    // Recovery completion: a dispatcher whose EVERY incoming edge was
    // retargeted is unreachable — delete it (the flattened state machine
    // is now a direct CFG). All-or-nothing per dispatcher, gated on the
    // provable-unreachability checks described above.
    const PredInfo pi = buildPredInfo(fn, maps);
    std::unordered_set<int> dead;
    if (!pi.unknownIndirect) {
        for (const auto& [d, vals] : dispStates) {
            if (d == fn.entry || vals.size() > kMaxDispatchStates ||
                !pi.preds[d].empty())
                continue;
            const Addr ds = fn.blocks[d].start;
            // Defensive: no terminator field of ANY surviving block may
            // still name the dispatcher start (covers edge kinds
            // buildPredInfo does not model, e.g. TailCall targets).
            bool referenced = false;
            for (int i = 0; i < n && !referenced; ++i) {
                const Terminator& t = fn.blocks[i].term;
                if (t.target == ds || t.fallthrough == ds ||
                    t.switchDefault == ds) {
                    referenced = true;
                    break;
                }
                for (const auto& c : t.switchCases)
                    if (c.second == ds) { referenced = true; break; }
            }
            if (referenced) continue;
            if (dbg)
                std::fprintf(stderr,
                             "[cfg] fn=%s dispatch RECOVER blk=%d deleted "
                             "(%zu states)\n",
                             fn.name.c_str(), d, vals.size());
            dead.insert(d);
        }
    }
    if (!dead.empty()) compactOutBlocks(fn, dead);
}

}  // namespace

// Control-flow deobfuscation (Z3-backed where needed). Four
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
//     Reg leaves still require the successor-body no-clobber check;
//     Ssa leaves are exempt (immutable version values — see the pass
//     comment).
//  3. resolveConstantDispatch — for isSwitch dispatchers indexed by
//     Reg(r) or And(Reg(r), Imm) (the mask-bounded form switch
//     recovery emits for unguarded tables), retargets predecessor edges
//     whose last definition of the state register is an Imm constant
//     directly to the resolved case target
//     (constant-state dispatcher collapse). Non-empty dispatcher bodies
//     are supported by copying their statements into fully-dispatching
//     predecessors; switch-source predecessors are retargeted per case
//     entry. When every incoming edge resolves the orphaned dispatcher
//     is deleted — bounded flattened state-machine recovery (<=64
//     distinct states, provable unreachability required). Unresolved
//     predecessors keep the dispatcher edge.
//  4. pruneResolvedUnreachableBlocks — when every indirect terminator is
//     a resolved isSwitch dispatch, terminator-expressed reachability is
//     exact and unreachable decoded fragments are deleted.
//
// A final trampoline sweep cleans up chains the folds just created (and
// deletes them). Once every indirect target set is enumerable, a final
// exact-reachability prune then drops decoded padding and trampoline
// fragments the folds orphaned. Runs once at emission time after
// foldOpaquePredicates; per-function solver and expression budgets bound
// compile-time cost.
void deobfuscateControlFlow(Function& fn, const ArchInfo& arch) {
    if (fn.blocks.empty()) return;
    resolveTrampolines(fn, arch);
    foldDuplicatedCondEdges(fn, arch);
    resolveConstantDispatch(fn, arch);
    resolveTrampolines(fn, arch);
    pruneResolvedUnreachableBlocks(fn);
}

}  // namespace dc
