#include "passes_internal.hpp"

namespace dc {
using namespace detail;


void foldConstDataLoads(
    Function& fn, const ProgramView& elf,
    ObjectAccessWidths* widths, const ArchInfo& arch) {
    for (auto& block : fn.blocks) {
        for (auto& stmt : block.stmts) {
            switch (stmt.kind) {
                case StmtKind::Assign:
                    stmt.value = foldConstDataLoad(stmt.value, elf, 0, widths, arch);
                    break;
                case StmtKind::Store:
                    stmt.addr = foldConstDataLoad(stmt.addr, elf, 0, widths, arch);
                    stmt.value = foldConstDataLoad(stmt.value, elf, 0, widths, arch);
                    stmt.mask = foldConstDataLoad(stmt.mask, elf, 0, widths, arch);
                    break;
                case StmtKind::Call:
                    stmt.callee = foldConstDataLoad(stmt.callee, elf, 0, widths, arch);
                    stmt.cond = foldConstDataLoad(stmt.cond, elf, 0, widths, arch);
                    for (auto& arg : stmt.args)
                        arg = foldConstDataLoad(arg, elf, 0, widths, arch);
                    break;
                case StmtKind::Syscall:
                    break;
            }
        }
        block.term.cond = foldConstDataLoad(block.term.cond, elf, 0, widths, arch);
        block.term.targetExpr = foldConstDataLoad(block.term.targetExpr, elf, 0, widths, arch);
        block.term.switchIndex = foldConstDataLoad(block.term.switchIndex, elf, 0, widths, arch);
        block.term.retVal = foldConstDataLoad(block.term.retVal, elf, 0, widths, arch);
    }
}


// Splits a block that fuses a loop body with its back-edge latch — several
// statements ending in an unconditional jump to a conditional header — so
// the last statement becomes a separate latch block. The structurer's `for`
// recovery needs the init/header/body/latch block shape; this is plain CFG
// fission (body stmts keep their order ahead of the step), so semantics are
// unchanged. Runs at emission time, after every analysis.
void splitLoopSteps(Function& fn, const ArchInfo& /*arch*/) {
    std::unordered_map<Addr, int> at;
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

        const Addr dest = b.term.target;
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
void foldTailCallArgs(Function& fn, const ArchInfo& arch) {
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
            if (s.dst < arch.conv.retReg || s.dst >= arch.conv.intArgRegAt(argc)) break;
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
            const uint32_t r = arch.conv.intArgRegAt(k);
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

// ---------------------------------------------------------------------------
// Irreducible-entry node splitting (emission aid).
//
// The structurer's TraceDAG bad-edge selection (Structurer::selectBadEdges
// in src/emit/emit_emit.cpp) cuts the extra entry edges of irreducible
// loops and prints each as a `goto`. This pass removes most of them ahead
// of time by bounded node splitting: for a bad edge u->v whose target sits
// inside a natural loop L of the filtered (reducible) graph, the whole loop
// body is duplicated once and u is retargeted to the copy of v. The copy is
// entered at exactly one point; every cycle inside it keeps the single
// dominating header it had in L, so the copy is itself reducible and
// structures normally, while the original loop loses the extra entry.
// Exits of the copy still target the original successor blocks, so the
// duplication is semantics-exact — it is the same machine code reached
// through a private copy, like the switch-arm body duplication in emit_seq.
//
// Bounds: at most kMaxRounds splits per function, kMaxLoopBody blocks per
// duplicated loop, kMaxDupTotal duplicated blocks overall. Anything larger,
// or a region containing a computed-goto terminator, keeps the honest
// `goto` fallback. The analysis below is a faithful port of the
// structurer's own bad-edge selection so the two always agree on which
// edges are irreducible entries.
// ---------------------------------------------------------------------------

uint64_t irredEdgeKey(int u, int v) {
    return (static_cast<uint64_t>(static_cast<uint32_t>(u)) << 32) |
           static_cast<uint32_t>(v);
}

// Port of Structurer::rpoOf (emit_emit.cpp).
std::vector<int> splitRpoOf(const std::vector<std::vector<int>>& adj,
                            int entry) {
    const int n = static_cast<int>(adj.size());
    std::vector<bool> seen(n, false);
    std::vector<int> order;
    std::vector<std::pair<int, size_t>> stack;
    if (entry >= 0 && entry < n) {
        seen[entry] = true;
        stack.emplace_back(entry, 0);
    }
    while (!stack.empty()) {
        const size_t top = stack.size() - 1;
        const int id = stack[top].first;
        if (stack[top].second < adj[id].size()) {
            const int s = adj[id][stack[top].second++];
            if (s >= 0 && s < n && !seen[s]) {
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

// Port of Structurer::domOf (emit_emit.cpp).
std::vector<int> splitDomOf(const std::vector<std::vector<int>>& preds,
                            int entry, const std::vector<int>& rpo) {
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
            if (b == entry) continue;
            int newIdom = -1;
            for (int p : preds[b]) {
                if (p < 0 || p >= n || idom[p] == -1) continue;
                newIdom = newIdom == -1 ? p : intersect(p, newIdom);
            }
            if (newIdom != -1 && idom[b] != newIdom) {
                idom[b] = newIdom;
                changed = true;
            }
        }
    }
    return idom;
}

// Port of Structurer::selectBadEdges (emit_emit.cpp): Tarjan's reducibility
// test via DFS spanning tree + reverse-preorder reachunder walk. Returns
// the edge set whose removal leaves a reducible graph — exactly the edges
// the structurer would print as `goto L_<addr>`.
std::unordered_set<uint64_t> irreducibleEdges(
    const std::vector<BasicBlock>& blocks, int entry) {
    const int n = static_cast<int>(blocks.size());
    std::unordered_set<uint64_t> bad;
    if (n < 4) return bad;  // smallest irreducible cycle needs >= 4 blocks

    constexpr uint8_t EF_TREE = 1, EF_BACK = 2, EF_IRRED = 4;
    std::unordered_set<uint64_t> irred;
    std::vector<int> pre(n), numdesc(n), copymap(n);
    std::vector<char> done(n), mark(n);
    std::vector<int> preorder;
    preorder.reserve(n);
    int rebuilds = 0;
    bool needRebuild = true;

    auto find = [&](int a) {
        int r = a;
        while (copymap[r] != r) r = copymap[r];
        while (copymap[a] != a) {
            const int p = copymap[a];
            copymap[a] = r;
            a = p;
        }
        return r;
    };

    while (needRebuild && rebuilds < 512) {
        ++rebuilds;
        needRebuild = false;

        // Analysis adjacency: full graph minus already-marked edges.
        std::vector<std::vector<int>> as(n), ap(n);
        std::vector<std::unordered_map<int, uint8_t>> efl(n);
        for (int u = 0; u < n; ++u) {
            std::unordered_set<int> seen;
            for (int v : blocks[u].succ) {
                if (v < 0 || v >= n || !seen.insert(v).second) continue;
                if (irred.count(irredEdgeKey(u, v))) continue;
                as[u].push_back(v);
                ap[v].push_back(u);
            }
        }
        std::fill(pre.begin(), pre.end(), -1);
        std::fill(done.begin(), done.end(), static_cast<char>(0));
        std::fill(mark.begin(), mark.end(), static_cast<char>(0));
        for (int i = 0; i < n; ++i) {
            copymap[i] = i;
            numdesc[i] = 1;
        }
        for (auto& m : efl) m.clear();
        preorder.clear();

        // Roots are blocks with no in-edges; the entry is visited last so
        // it lands first in reverse postorder (structurer's DFS order).
        std::vector<int> roots;
        for (int i = 0; i < n; ++i)
            if (ap[i].empty() && i != entry) roots.push_back(i);
        if (entry >= 0 && entry < n && ap[entry].empty())
            roots.push_back(entry);

        std::vector<std::pair<int, size_t>> st;
        auto dfs = [&](int s) {
            pre[s] = static_cast<int>(preorder.size());
            preorder.push_back(s);
            st.emplace_back(s, 0);
            while (!st.empty()) {
                const int u = st.back().first;
                size_t& ci = st.back().second;
                if (ci >= as[u].size()) {
                    done[u] = 1;
                    st.pop_back();
                    if (!st.empty())
                        numdesc[st.back().first] += numdesc[u];
                    continue;
                }
                const int v = as[u][ci++];
                uint8_t& fl = efl[u][v];
                if (pre[v] == -1) {
                    fl |= EF_TREE;
                    pre[v] = static_cast<int>(preorder.size());
                    preorder.push_back(v);
                    st.emplace_back(v, 0);
                } else if (!done[v]) {
                    fl |= EF_BACK;
                }
            }
        };
        for (int r : roots) {
            if (pre[r] == -1) dfs(r);
        }
        for (int i = 0; i < n; ++i) {
            if (pre[i] == -1) dfs(i);
        }

        std::vector<int> reachunder;
        reachunder.reserve(n);
        for (int xi = static_cast<int>(preorder.size()) - 1; xi >= 0; --xi) {
            const int x = preorder[xi];
            reachunder.clear();
            for (int y : ap[x]) {
                auto it = efl[y].find(x);
                if (it == efl[y].end() || !(it->second & EF_BACK)) continue;
                if (y == x) continue;
                const int yr = find(y);
                if (!mark[yr]) {
                    mark[yr] = 1;
                    reachunder.push_back(yr);
                }
            }
            for (size_t q = 0; q < reachunder.size(); ++q) {
                const int t = reachunder[q];
                for (int y : ap[t]) {
                    auto it = efl[y].find(t);
                    if (it == efl[y].end() || (it->second & EF_IRRED))
                        continue;
                    const int yp = find(y);
                    if (pre[x] > pre[yp] || pre[x] + numdesc[x] <= pre[yp]) {
                        it->second |= EF_IRRED;
                        irred.insert(irredEdgeKey(y, t));
                        if (it->second & EF_TREE) needRebuild = true;
                    } else if (!mark[yp] && yp != x) {
                        mark[yp] = 1;
                        reachunder.push_back(yp);
                    }
                }
            }
            for (int s : reachunder) {
                mark[s] = 0;
                copymap[s] = x;
            }
        }
    }

    bad = std::move(irred);
    return bad;
}

// Port of Structurer::buildFilteredAdj + the body half of findLoops
// (emit_emit.cpp): natural loops of the graph minus the bad edges, with a
// synthetic super-root feeding the entry and any bad-edge target not
// reachable through filtered edges. Returns header -> body block ids.
std::unordered_map<int, std::set<int>> filteredLoopBodies(
    const std::vector<BasicBlock>& blocks, int entry,
    const std::unordered_set<uint64_t>& bad) {
    const int n = static_cast<int>(blocks.size());
    const int root = n;
    std::unordered_map<int, std::set<int>> loops;
    if (n <= 0) return loops;

    std::vector<std::vector<int>> succ(n + 1), pred(n + 1);
    for (int u = 0; u < n; ++u) {
        for (int v : blocks[u].succ) {
            if (v < 0 || v >= n || bad.count(irredEdgeKey(u, v))) continue;
            succ[u].push_back(v);
            pred[v].push_back(u);
        }
    }
    // Reachability from the entry in the filtered graph.
    std::vector<char> seen(n, 0);
    std::vector<int> bfs;
    if (entry >= 0 && entry < n) {
        seen[entry] = 1;
        bfs.push_back(entry);
    }
    for (size_t q = 0; q < bfs.size(); ++q) {
        for (int v : succ[bfs[q]]) {
            if (v >= 0 && v < n && !seen[v]) {
                seen[v] = 1;
                bfs.push_back(v);
            }
        }
    }
    std::vector<int> entries;
    if (entry >= 0 && entry < n) entries.push_back(entry);
    for (uint64_t k : bad) {
        const int t = static_cast<int>(k & 0xffffffffull);
        if (t >= 0 && t < n && !seen[t]) entries.push_back(t);
    }
    std::sort(entries.begin(), entries.end());
    entries.erase(std::unique(entries.begin(), entries.end()), entries.end());
    for (int e : entries) {
        succ[root].push_back(e);
        pred[e].push_back(root);
    }

    const auto rpo = splitRpoOf(succ, root);
    const auto idom = splitDomOf(pred, root, rpo);
    const auto dominates = [&](int a, int b) {
        while (b >= 0 && b < static_cast<int>(idom.size())) {
            if (b == a) return true;
            if (idom[b] == b || idom[b] == -1) break;
            b = idom[b];
        }
        return false;
    };

    for (int u = 0; u < n; ++u) {
        for (int h : succ[u]) {
            if (h == root || h < 0 || h >= n) continue;
            if (!dominates(h, u)) continue;  // backedge h <- u
            std::set<int> body;
            body.insert(h);
            std::vector<int> stack{u};
            while (!stack.empty()) {
                const int x = stack.back();
                stack.pop_back();
                if (body.count(x)) continue;
                body.insert(x);
                for (int p : pred[x]) {
                    if (p != root) stack.push_back(p);
                }
            }
            auto& L = loops[h];
            L.insert(body.begin(), body.end());
        }
    }
    return loops;
}

// The irreducible cycle through `v`: nodes mutually reachable with it in
// the FULL graph (bad edges included — they are what make the cycle
// irreducible). Forward and backward BFS over `succ` give the SCC without
// a full Tarjan pass; emission-time CFGs are small enough for this.
std::set<int> sccOf(const std::vector<BasicBlock>& blocks, int v) {
    const int n = static_cast<int>(blocks.size());
    std::set<int> fwd, bwd;
    {
        std::vector<int> wl{v};
        fwd.insert(v);
        while (!wl.empty()) {
            const int x = wl.back();
            wl.pop_back();
            for (int s : blocks[x].succ) {
                if (s < 0 || s >= n || fwd.count(s)) continue;
                fwd.insert(s);
                wl.push_back(s);
            }
        }
    }
    {
        // Reverse adjacency on the fly: predecessors of x are blocks whose
        // succ lists contain x — build it once outside in practice, but n is
        // small here so a per-call build keeps the helper self-contained.
        std::vector<std::vector<int>> pred(n);
        for (int x = 0; x < n; ++x)
            for (int s : blocks[x].succ)
                if (s >= 0 && s < n) pred[s].push_back(x);
        std::vector<int> wl{v};
        bwd.insert(v);
        while (!wl.empty()) {
            const int x = wl.back();
            wl.pop_back();
            for (int p : pred[x]) {
                if (bwd.count(p)) continue;
                bwd.insert(p);
                wl.push_back(p);
            }
        }
    }
    std::set<int> scc;
    for (int x : fwd)
        if (bwd.count(x)) scc.insert(x);
    return scc;
}

// True when every IndirectJump terminator in fn names its COMPLETE target
// set: a recovered jump-table or compare-chain switch (isSwitch) carries
// every reachable target block in switchCases plus switchDefault — the
// recovery proofs guarantee no index value escapes that set. A computed
// goto (!isSwitch, or a switch missing its index expr) has an unknowable
// target set: any block address, including one inside a region this pass
// might duplicate, could be a hidden target, so those functions keep the
// veto.
bool indirectTargetsResolved(const Function& fn) {
    for (const auto& b : fn.blocks) {
        const Terminator& t = b.term;
        if (t.kind != TermKind::IndirectJump) continue;
        if (!t.isSwitch || !t.switchIndex) return false;
    }
    return true;
}

// Duplicates the natural loop body containing `v` so the bad edge u->v
// enters a private, single-entry (hence reducible) copy. The duplicated
// region must cover v's whole irreducible SCC: a smaller inner loop would
// leave the copy's exits landing mid-outer-loop, trading the removed goto
// for several new ones. Returns false — leaving the CFG untouched — when
// no loop covers the SCC, the loop is too large, the source cannot be
// retargeted, or the region holds an unresolved computed goto.
bool splitBadEdgeLoop(Function& fn, int u, int v,
                      const std::unordered_map<int, std::set<int>>& loops,
                      size_t dupBudget,
                      const std::vector<int>* fullIdom) {
    const int n = static_cast<int>(fn.blocks.size());
    if (u < 0 || u >= n || v < 0 || v >= n || u == v) return false;

    const std::set<int> scc = sccOf(fn.blocks, v);
    // Smallest filtered-graph loop body that contains the entire SCC.
    const std::set<int>* body = nullptr;
    for (const auto& [h, b] : loops) {
        if (b.size() < scc.size()) continue;
        bool covers = true;
        for (int x : scc) {
            if (!b.count(x)) {
                covers = false;
                break;
            }
        }
        if (!covers) continue;
        if (!body || b.size() < body->size()) body = &b;
    }
    if (!body || body->empty()) return false;
    // A cycle nested under a resolved switch dispatch AND containing one
    // of that dispatch's arm entries belongs to the switch's arm structure.
    // (Dominance proves there is no clean non-switch path into the cycle.)
    // Splitting it copies case bodies across arm boundaries and leaves
    // sibling arms entering synthetic loop fragments — materially worse
    // than the honest shared tail the switch structurer already knows how
    // to emit. This does NOT veto the intended dispatch-into-loop shape:
    // there at least one clean path bypasses the dispatch, so the dispatch
    // does not dominate the cycle target. A loop wholly private to one arm
    // normally contains no arm entry and remains splittable.
    if (fullIdom) {
        const auto dominatesFull = [&](int a, int b) {
            while (b >= 0 && b < static_cast<int>(fullIdom->size())) {
                if (b == a) return true;
                if ((*fullIdom)[b] == b || (*fullIdom)[b] == -1) break;
                b = (*fullIdom)[b];
            }
            return false;
        };
        const auto targetInBody = [&](Addr a) {
            for (int x : *body)
                if (fn.blocks[x].start == a) return true;
            return false;
        };
        for (int d = 0; d < n; ++d) {
            const Terminator& dt = fn.blocks[d].term;
            if (dt.kind != TermKind::IndirectJump || !dt.isSwitch ||
                !dt.switchIndex || d == v || body->count(d) ||
                !dominatesFull(d, v))
                continue;
            bool armInCycle = targetInBody(dt.switchDefault);
            for (const auto& c : dt.switchCases) {
                if (armInCycle) break;
                armInCycle = targetInBody(c.second);
            }
            if (armInCycle) return false;
        }
    }
    constexpr size_t kMaxLoopBody = 64;
    if (body->size() > kMaxLoopBody || body->size() > dupBudget) return false;
    if (body->count(u)) return false;  // internal edge: retarget hits the copy

    // The source's terminator must be able to express the retarget, and no
    // copied block may carry an UNRESOLVED computed goto (its targets are
    // addresses the copy cannot remap). A resolved switch inside the
    // region is fine: the copy remaps its in-region case targets through
    // addrMap below and shares the rest with the original.
    {
        const Terminator& t = fn.blocks[u].term;
        const Addr vStart = fn.blocks[v].start;
        bool matched = false;
        switch (t.kind) {
            case TermKind::Jump:
                matched = t.target == vStart;
                break;
            case TermKind::CondJump:
                matched = t.target == vStart || t.fallthrough == vStart;
                break;
            case TermKind::Fall:
                matched = fn.blocks[u].end == vStart;
                break;
            case TermKind::IndirectJump:
                if (!t.isSwitch || !t.switchIndex) return false;
                if (t.switchDefault == vStart) matched = true;
                for (const auto& c : t.switchCases)
                    if (c.second == vStart) matched = true;
                break;
            default:
                return false;
        }
        if (!matched) return false;
    }
    for (int x : *body) {
        const Terminator& t = fn.blocks[x].term;
        if (t.kind == TermKind::IndirectJump &&
            (!t.isSwitch || !t.switchIndex))
            return false;
    }

    // Copy set in deterministic (id) order; synthetic addresses skip every
    // address any terminator can name — block starts plus switch case /
    // default targets, which may point at non-leader addresses. Seeding
    // `used` with the full target set keeps a synthetic copy address from
    // ever colliding with an enumerable indirect-jump target (a case arm
    // would otherwise silently retarget onto the copy).
    std::vector<int> copyset(body->begin(), body->end());
    std::unordered_set<Addr> used;
    used.reserve(fn.blocks.size() * 4);
    for (const auto& b : fn.blocks) {
        used.insert(b.start);
        used.insert(b.end);
        used.insert(b.term.target);
        used.insert(b.term.fallthrough);
        used.insert(b.term.switchDefault);
        for (const auto& c : b.term.switchCases) used.insert(c.second);
    }
    Addr synth = 0xefff0000;
    const int n0 = n;
    std::unordered_map<int, int> idMap;
    std::unordered_map<Addr, Addr> addrMap;
    idMap.reserve(copyset.size() * 2);
    addrMap.reserve(copyset.size() * 2);
    for (size_t i = 0; i < copyset.size(); ++i) {
        const int x = copyset[i];
        while (used.count(synth)) ++synth;
        const int nid = n0 + static_cast<int>(i);
        idMap[x] = nid;
        addrMap[fn.blocks[x].start] = synth;
        used.insert(synth);
        ++synth;
    }
    const auto mapAddr = [&](Addr a) {
        const auto it = addrMap.find(a);
        return it != addrMap.end() ? it->second : a;
    };

    // Retarget the bad edge u->v to u->v' before appending (indices stay
    // valid either way; doing it first keeps the match check honest).
    const int vCopy = idMap[v];
    const Addr vCopyStart = addrMap[fn.blocks[v].start];
    {
        BasicBlock& ub = fn.blocks[u];
        const auto retarget = [&](Addr& f) {
            if (f == fn.blocks[v].start) f = vCopyStart;
        };
        switch (ub.term.kind) {
            case TermKind::Jump:
                retarget(ub.term.target);
                break;
            case TermKind::CondJump:
                retarget(ub.term.target);
                retarget(ub.term.fallthrough);
                break;
            case TermKind::Fall:
                retarget(ub.end);
                break;
            case TermKind::IndirectJump:
                // A conditional indirect's fall-through edge is a real CFG
                // edge — retarget it like a CondJump fallthrough. (Uncondi-
                // tional/switch IndirectJumps never carry fallthrough.)
                retarget(ub.term.fallthrough);
                for (auto& c : ub.term.switchCases) {
                    if (c.second == fn.blocks[v].start) c.second = vCopyStart;
                }
                if (ub.term.switchDefault == fn.blocks[v].start)
                    ub.term.switchDefault = vCopyStart;
                break;
            default:
                break;
        }
        for (int& s : ub.succ)
            if (s == v) s = vCopy;
    }

    // Append the private copies: identical statements/terminator shape with
    // every in-region successor remapped to its copy and every exit left
    // pointing at the original block.
    std::vector<BasicBlock> copies;
    copies.reserve(copyset.size());
    for (int x : copyset) {
        BasicBlock c = fn.blocks[x];  // stmts/disasm/term copy verbatim
        c.id = idMap[x];
        c.start = addrMap[fn.blocks[x].start];
        c.end = mapAddr(c.end);
        c.term.target = mapAddr(c.term.target);
        c.term.fallthrough = mapAddr(c.term.fallthrough);
        c.term.switchDefault = mapAddr(c.term.switchDefault);
        for (auto& cs : c.term.switchCases) cs.second = mapAddr(cs.second);
        for (int& s : c.succ) {
            const auto it = idMap.find(s);
            if (it != idMap.end()) s = it->second;
        }
        copies.push_back(std::move(c));
    }
    for (auto& c : copies) fn.blocks.push_back(std::move(c));
    return true;
}

// Forward-reachable block-id set from `start`, bounded to `budget` blocks.
// Stop blocks are never expanded (the start itself is exempt); with
// includeTerminalStops they are still recorded as terminal members of the
// reach set. The stop set clips the walk to the within-iteration slice:
// without it, a switch inside a loop overapproximates — paths flowing
// through the join, around the back-edge and through the dispatch again
// would reach every arm, degenerating all blocks to universal and disabling
// duplication. Truncation/clipping is a quality bound, never a correctness
// risk: duplication is semantics-preserving regardless of reach-set
// completeness.
std::set<int> forwardReach(const std::vector<BasicBlock>& blocks, int start,
                           const std::set<int>& stop, size_t budget,
                           bool includeTerminalStops = false) {
    std::set<int> out;
    const int n = static_cast<int>(blocks.size());
    if (start < 0 || start >= n) return out;
    std::vector<int> wl{start};
    out.insert(start);
    while (!wl.empty() && out.size() < budget) {
        const int x = wl.back();
        wl.pop_back();
        if (x < 0 || x >= n) continue;
        for (int s : blocks[x].succ) {
            if (s < 0 || s >= n || out.count(s)) continue;
            if (stop.count(s)) {
                if (includeTerminalStops) out.insert(s);
                continue;
            }
            out.insert(s);
            wl.push_back(s);
        }
    }
    return out;
}

// Duplicates `region` blocks as private copies and retargets every edge
// from a block in `enterFrom` (outside the region) that points at a region
// block onto that block's copy. Modeled on splitBadEdgeLoop: copies are
// verbatim statement/terminator duplicates with synthetic addresses, every
// in-region successor remapped to its copy, every exit left pointing at
// the original. Returns false — CFG untouched — when any region block
// carries an unresolved computed goto, the region exceeds budget, or no
// entry edge exists.
bool duplicateRegionForEntries(Function& fn, const std::set<int>& region,
                               const std::set<int>& enterFrom,
                               size_t dupBudget) {
    const int n = static_cast<int>(fn.blocks.size());
    if (region.empty() || region.size() > dupBudget) return false;
    for (int x : region) {
        if (x < 0 || x >= n) return false;
        const Terminator& t = fn.blocks[x].term;
        if (t.kind == TermKind::IndirectJump &&
            (!t.isSwitch || !t.switchIndex))
            return false;
    }

    // Entry edges: succ arcs (u -> v) with u in enterFrom outside the
    // region and v inside. Without at least one there is nothing to do.
    std::vector<std::pair<int, int>> entries;
    for (int u : enterFrom) {
        if (u < 0 || u >= n || region.count(u)) continue;
        for (int s : fn.blocks[u].succ) {
            if (region.count(s)) entries.push_back({u, s});
        }
    }
    if (entries.empty()) return false;

    // Every source terminator must be able to express the retarget; the
    // edge must actually be representable (address-matched) — same shapes
    // splitBadEdgeLoop admits.
    for (const auto& [u, v] : entries) {
        const Terminator& t = fn.blocks[u].term;
        const Addr vStart = fn.blocks[v].start;
        bool matched = false;
        switch (t.kind) {
            case TermKind::Jump:
                matched = t.target == vStart;
                break;
            case TermKind::CondJump:
                matched = t.target == vStart || t.fallthrough == vStart;
                break;
            case TermKind::Fall:
                matched = fn.blocks[u].end == vStart;
                break;
            case TermKind::IndirectJump:
                if (!t.isSwitch || !t.switchIndex) return false;
                if (t.switchDefault == vStart) matched = true;
                if (t.fallthrough == vStart) matched = true;
                for (const auto& c : t.switchCases)
                    if (c.second == vStart) matched = true;
                break;
            default:
                return false;
        }
        if (!matched) return false;
    }

    // Copy set in deterministic (id) order; synthetic addresses skip every
    // address any terminator can name — same collision discipline as
    // splitBadEdgeLoop.
    std::vector<int> copyset(region.begin(), region.end());
    std::unordered_set<Addr> used;
    used.reserve(fn.blocks.size() * 4);
    for (const auto& b : fn.blocks) {
        used.insert(b.start);
        used.insert(b.end);
        used.insert(b.term.target);
        used.insert(b.term.fallthrough);
        used.insert(b.term.switchDefault);
        for (const auto& c : b.term.switchCases) used.insert(c.second);
    }
    Addr synth = 0xefff0000;
    const int n0 = n;
    std::unordered_map<int, int> idMap;
    std::unordered_map<Addr, Addr> addrMap;
    for (size_t i = 0; i < copyset.size(); ++i) {
        const int x = copyset[i];
        while (used.count(synth)) ++synth;
        const int nid = n0 + static_cast<int>(i);
        idMap[x] = nid;
        addrMap[fn.blocks[x].start] = synth;
        used.insert(synth);
        ++synth;
    }
    const auto mapAddr = [&](Addr a) {
        const auto it = addrMap.find(a);
        return it != addrMap.end() ? it->second : a;
    };

    // Retarget each entry edge onto the copy of its target. Terminator-kind
    // mechanics mirror splitBadEdgeLoop exactly, including the Fall-end
    // rewrite and multi-edge terminators (every matching field moves).
    for (const auto& [u, v] : entries) {
        BasicBlock& ub = fn.blocks[u];
        const Addr vStart = fn.blocks[v].start;
        const Addr vCopyStart = addrMap[vStart];
        const int vCopy = idMap[v];
        const auto retarget = [&](Addr& f) {
            if (f == vStart) f = vCopyStart;
        };
        switch (ub.term.kind) {
            case TermKind::Jump:
                retarget(ub.term.target);
                break;
            case TermKind::CondJump:
                retarget(ub.term.target);
                retarget(ub.term.fallthrough);
                break;
            case TermKind::Fall:
                retarget(ub.end);
                break;
            case TermKind::IndirectJump:
                retarget(ub.term.fallthrough);
                for (auto& c : ub.term.switchCases) {
                    if (c.second == vStart) c.second = vCopyStart;
                }
                if (ub.term.switchDefault == vStart)
                    ub.term.switchDefault = vCopyStart;
                break;
            default:
                break;
        }
        for (int& s : ub.succ)
            if (s == v) s = vCopy;
    }

    // Append the private copies: identical statements/terminator shape with
    // every in-region successor remapped to its copy and every exit left
    // pointing at the original block.
    std::vector<BasicBlock> copies;
    copies.reserve(copyset.size());
    for (int x : copyset) {
        BasicBlock c = fn.blocks[x];  // stmts/disasm/term copy verbatim
        c.id = idMap[x];
        c.start = addrMap[fn.blocks[x].start];
        c.end = mapAddr(c.end);
        c.term.target = mapAddr(c.term.target);
        c.term.fallthrough = mapAddr(c.term.fallthrough);
        c.term.switchDefault = mapAddr(c.term.switchDefault);
        for (auto& cs : c.term.switchCases) cs.second = mapAddr(cs.second);
        for (int& s : c.succ) {
            const auto it = idMap.find(s);
            if (it != idMap.end()) s = it->second;
        }
        copies.push_back(std::move(c));
    }
    for (auto& c : copies) fn.blocks.push_back(std::move(c));
    return true;
}

}  // namespace

// Emission aid: bounded node splitting for irreducible loops. Each bad
// (irreducible-entry) edge whose target lies inside a natural loop of the
// filtered graph gets a private copy of that loop body; the edge is
// retargeted into the copy, which is single-entry and therefore reducible.
// Semantics are preserved exactly — the copy executes the same statements
// on the same registers and shares every exit target with the original.
// Edges that cannot be split (target outside any loop, oversized regions,
// computed gotos) keep the structurer's `goto` fallback. Runs at emission
// time after every analysis; idempotent (a split graph reports no bad
// edges for the retargeted edge).
void splitIrreducibleEntries(Function& fn, const ArchInfo& arch) {
    (void)arch;
    // Functions with UNRESOLVED computed gotos keep the honest goto form:
    // their target sets are unknowable, so a duplicated block could be a
    // hidden indirect target whose original must remain reachable, and the
    // reducibility analysis is least reliable on those CFGs. When every
    // indirect jump resolved to an enumerable switch target set, the
    // argument above shows duplication is exact — proceed.
    if (fn.hasIndirectJump && !indirectTargetsResolved(fn)) return;
    constexpr int kMaxRounds = 16;
    constexpr size_t kMaxDupTotal = 192;
    size_t dupTotal = 0;
    const int entry = (fn.entry >= 0 && fn.entry < static_cast<int>(fn.blocks.size()))
                          ? fn.entry
                          : 0;
    for (int round = 0; round < kMaxRounds; ++round) {
        const auto bad = irreducibleEdges(fn.blocks, entry);
        if (bad.empty()) break;
        const auto loops = filteredLoopBodies(fn.blocks, entry, bad);
        // Full-graph dominators for the switch-nested-cycle veto below.
        // (filteredLoopBodies deliberately uses a filtered/rooted graph;
        // this one must reflect the real reachability or a bypass edge
        // would be invisible — exactly the distinction the veto depends on.)
        const int nDom = static_cast<int>(fn.blocks.size());
        std::vector<std::vector<int>> fullSucc(nDom), fullPred(nDom);
        for (int x = 0; x < nDom; ++x) {
            for (int y : fn.blocks[x].succ) {
                if (y < 0 || y >= nDom) continue;
                fullSucc[x].push_back(y);
                fullPred[y].push_back(x);
            }
        }
        const auto fullRpo = splitRpoOf(fullSucc, entry);
        const auto fullIdom = splitDomOf(fullPred, entry, fullRpo);
        // Deterministic candidate order: lowest (source,target) key first.
        std::vector<uint64_t> edges(bad.begin(), bad.end());
        std::sort(edges.begin(), edges.end());
        bool progressed = false;
        for (uint64_t k : edges) {
            const int u = static_cast<int>(k >> 32);
            const int v = static_cast<int>(k & 0xffffffffull);
            const size_t before = fn.blocks.size();
            if (splitBadEdgeLoop(fn, u, v, loops,
                                 kMaxDupTotal - dupTotal > 0
                                     ? kMaxDupTotal - dupTotal
                                     : 0,
                                 &fullIdom)) {
                dupTotal += fn.blocks.size() - before;
                progressed = true;
                break;  // recompute analysis on the mutated graph
            }
        }
        if (!progressed) break;
    }
}

// Emission aid: jump-threading reversal (tail duplication) for switch arms.
//
// gcc jump-threading merges switch-case if-chain tails into SHARED
// continuation blocks that several case arms enter at different depths:
// case 3 falls into the chain at B1, case 5 enters mid-chain at B3, and the
// shared suffix B3->B4->... is reachable from both. The structurer's
// per-case cone reasoning then vetoes every arm — the shared blocks
// genuinely belong to several cones — and the whole switch degrades to
// goto arms.
//
// This pass reverses the threading exactly: for each switch dispatch,
// forward-reachability partitions the post-dispatch graph into private
// blocks (one arm), universal blocks (every arm — the genuine join, left
// shared so it emits once after the switch), and partially-shared blocks
// (2..k-1 arms — the threading artifact). The arm reaching the most
// partial blocks (the earliest entrant) keeps the originals; every other
// arm gets a private copy of the portion it reaches, with its entry edges
// retargeted onto the copies. Copy exits share the original join blocks,
// so the post-switch continuation still emits exactly once.
//
// Correctness notes:
//   * Entry-edge selection is a heuristic under the clipped reach
//     approximation, not a semantic proof: terminal clipping can hide
//     paths that first cross another arm entry. Misclassification only
//     changes which identical copy an edge uses — the correctness argument
//     is the next bullet, not exclusivity.
//   * Copies are verbatim; duplication is always semantics-preserving.
//   * The region never contains the dispatch itself and never crosses into
//     universal (join) blocks.
//   * One arm duplication per round with full recompute — reachability
//     changes as copies land, so no stale-set retargeting.
// Budget-capped like splitIrreducibleEntries; functions with unresolved
// computed gotos keep the honest goto form (a hidden indirect target
// inside a copied region could otherwise become unreachable).
void duplicateThreadedTails(Function& fn, const ArchInfo& arch) {
    (void)arch;
    if (fn.hasIndirectJump && !indirectTargetsResolved(fn)) return;
    constexpr int kMaxRounds = 64;
    constexpr size_t kMaxDupTotal = 192;
    constexpr size_t kReachBudget = 96;
    size_t dupTotal = 0;
    // (dispatch, arm-entry) pairs already duplicated. Pathological shapes —
    // universal blocks edging back into the shared region — leave some
    // entries unretargeted, so the same arm would re-select every round and
    // duplicate itself until the budget cap filled the function with dead
    // copies. One duplication per arm is the useful maximum regardless.
    std::set<std::pair<int, int>> done;
    for (int round = 0; round < kMaxRounds; ++round) {
        const int n = static_cast<int>(fn.blocks.size());
        std::unordered_map<Addr, int> byStart;
        byStart.reserve(n * 2);
        for (int i = 0; i < n; ++i) byStart[fn.blocks[i].start] = i;

        bool progressed = false;
        for (int d = 0; d < n && !progressed; ++d) {
            const Terminator& dt = fn.blocks[d].term;
            if (dt.kind != TermKind::IndirectJump || !dt.isSwitch ||
                !dt.switchIndex)
                continue;
            // Distinct arm entry blocks (multiple case values aliasing one
            // target form ONE arm; the default edge is an arm too). Arms
            // targeting the dispatch itself (loop-back cases) are
            // pathological for slicing — skip the dispatch entirely.
            std::vector<int> arms;
            std::set<int> armSet;
            const auto addArm = [&](Addr a) {
                const auto it = byStart.find(a);
                if (it == byStart.end() || it->second == d) return;
                if (armSet.insert(it->second).second) arms.push_back(it->second);
            };
            for (const auto& c : dt.switchCases) addArm(c.second);
            addArm(dt.switchDefault);
            if (arms.size() < 2) continue;

            const size_t k = arms.size();
            std::vector<std::set<int>> reach;
            reach.reserve(k);
            std::unordered_map<int, size_t> rcount;
            for (size_t i = 0; i < k; ++i) {
                // Clip the walk at the dispatch and every OTHER arm entry:
                // paths completing a loop iteration pass through the
                // dispatch, and paths crossing another arm's entry are
                // threaded shapes the per-arm slice must not claim.
                std::set<int> stop;
                stop.insert(d);
                for (size_t j = 0; j < k; ++j)
                    if (j != i) stop.insert(arms[j]);
                // Record other arm entries as terminal blocks. They are
                // still not expanded — crossing one would conflate arm
                // bodies — but a merge INTO an entry is itself the shared
                // tail shape this pass must see (notably cases merging into
                // a non-postdominating default entry).
                reach.push_back(forwardReach(fn.blocks, arms[i], stop,
                                             kReachBudget, true));
                for (int x : reach.back()) ++rcount[x];
            }
            // Partially-shared blocks: reached by 2..k-1 arms. Universal
            // blocks (all k) are the genuine join — never duplicated.
            std::set<int> partial;
            for (const auto& [x, c] : rcount) {
                if (c >= 2 && c < k) partial.insert(x);
            }
            if (partial.empty()) continue;
            // The dispatch never participates in copy regions.
            partial.erase(d);

            // Terminal inclusion exposes merges into arm entries, but it
            // also truncates each arm slice at those entries. Everything
            // downstream can therefore look "partially shared" even when it
            // is the common post-switch continuation reached by every arm.
            // When an arm entry is a candidate, reclassify the non-entry
            // blocks with an unclipped walk (still stopping at the
            // dispatch). Blocks reachable from every arm are treated as
            // continuation; that reachability is an overapproximation, so
            // the filter can only decline a duplication opportunity, never
            // create one. Copying continuation blocks can duplicate an
            // arbitrary amount of downstream code. Arm entries are exempt:
            // reachability is not postdominance, and copying the small
            // non-postdominating entry tail is the purpose of this mode.
            bool partialArmEntry = false;
            for (int x : partial)
                if (armSet.count(x)) partialArmEntry = true;
            if (partialArmEntry) {
                std::unordered_map<int, size_t> flowCount;
                for (size_t i = 0; i < k; ++i) {
                    const std::set<int> flow = forwardReach(
                        fn.blocks, arms[i], std::set<int>{d}, kReachBudget);
                    for (int x : flow) ++flowCount[x];
                }
                for (auto it = partial.begin(); it != partial.end();) {
                    const auto fc = flowCount.find(*it);
                    if (!armSet.count(*it) && fc != flowCount.end() &&
                        fc->second >= k)
                        it = partial.erase(it);
                    else
                        ++it;
                }
                if (partial.empty()) continue;
            }

            // An arm entry inside the partial set belongs to exactly one
            // arm. That arm must keep the original block: the dispatch
            // terminator still names it as a case/default target, and moving
            // the entry itself would merely rename the sharing rather than
            // reversing it. Multiple partial arm entries are a more complex
            // chain-of-arms shape; leave those untouched rather than picking
            // an arbitrary owner.
            int forcedKeeper = -1;
            for (int x : partial) {
                if (!armSet.count(x)) continue;
                if (forcedKeeper != -1) {
                    forcedKeeper = -2;  // ambiguous: more than one arm entry
                    break;
                }
                for (size_t i = 0; i < k; ++i)
                    if (arms[i] == x) forcedKeeper = static_cast<int>(i);
            }
            if (forcedKeeper == -2) continue;

            // Keeper: the arm reaching the most partial blocks enters the
            // shared chain earliest — its paths stay on the originals.
            size_t best = 0;
            int keeper = 0;
            std::vector<size_t> partialCount(k, 0);
            for (size_t i = 0; i < k; ++i) {
                for (int x : partial)
                    if (reach[i].count(x)) ++partialCount[i];
                if (partialCount[i] > best) {
                    best = partialCount[i];
                    keeper = static_cast<int>(i);
                }
            }
            if (forcedKeeper >= 0) keeper = forcedKeeper;

            // First duplicable non-keeper arm wins this round.
            for (size_t i = 0; i < k && !progressed; ++i) {
                if (static_cast<int>(i) == keeper || partialCount[i] == 0)
                    continue;
                if (done.count({d, arms[i]})) continue;
                std::set<int> region;
                for (int x : partial)
                    if (reach[i].count(x)) region.insert(x);
                if (region.empty()) continue;
                const size_t budget = kMaxDupTotal - dupTotal;
                if (region.size() > budget) continue;
                // A region that escapes into another arm entry which can
                // flow BACK into the same region is part of a cross-arm
                // cycle, not an acyclic jump-threaded tail. Copying only
                // the slice before that entry splits the cycle at an
                // arbitrary point: the copy still exits into the shared
                // arm, while the keeper's original region becomes that
                // arm's private loop. The result is worse structuring than
                // the honest shared-tail gotos this pass is meant to avoid
                // (swconem's diamond-escape cycle is the pinned shape).
                // Acyclic inter-case fallthrough does not reenter the
                // region and remains duplicable.
                bool cyclicCrossArm = false;
                std::unordered_map<int, bool> reentryMemo;
                const auto armReentersRegion = [&](int y) {
                    const auto mi = reentryMemo.find(y);
                    if (mi != reentryMemo.end()) return mi->second;
                    // Same dispatch-clipping discipline as the reach slices:
                    // reentering after a fresh loop iteration through the
                    // dispatch is not a cross-arm cycle within one switch
                    // execution. The budget keeps this quality probe cheap;
                    // truncation merely declines the veto (never a
                    // correctness decision).
                    const std::set<int> back =
                        forwardReach(fn.blocks, y, std::set<int>{d},
                                     kReachBudget);
                    bool hit = false;
                    for (int z : back) {
                        if (region.count(z)) {
                            hit = true;
                            break;
                        }
                    }
                    reentryMemo[y] = hit;
                    return hit;
                };
                for (int x : region) {
                    if (x < 0 || x >= n) continue;
                    for (int y : fn.blocks[x].succ) {
                        if (y < 0 || y >= n || region.count(y) ||
                            !armSet.count(y))
                            continue;
                        if (armReentersRegion(y)) {
                            cyclicCrossArm = true;
                            break;
                        }
                    }
                    if (cyclicCrossArm) break;
                }
                // Terminal inclusion can also place the owner arm's entry
                // inside the copy region. That is useful for acyclic merges
                // (copy the small default tail into the merging cases), but
                // if that entry participates in a cycle through the same
                // region, copying would split the cycle at an arbitrary
                // point — the fixture-12 failure mode. Detect a true cycle
                // by requiring reachability in both directions; merely
                // reaching downstream tail blocks is not a veto.
                if (!cyclicCrossArm) {
                    for (int y : region) {
                        if (!armSet.count(y)) continue;
                        const std::set<int> forward =
                            forwardReach(fn.blocks, y, std::set<int>{d},
                                         kReachBudget);
                        for (int z : forward) {
                            if (z == y || !region.count(z)) continue;
                            const std::set<int> back =
                                forwardReach(fn.blocks, z, std::set<int>{d},
                                             kReachBudget);
                            if (back.count(y)) {
                                cyclicCrossArm = true;
                                break;
                            }
                        }
                        if (cyclicCrossArm) break;
                    }
                }
                if (cyclicCrossArm) continue;
                // Entry sources: blocks in reach[i] outside the region.
                // Universal (post-join) blocks are excluded: retargeting a
                // join block's edge would misroute the other arms' genuine
                // post-switch paths. Include the dispatch itself only when
                // this arm's own entry is being copied; otherwise the
                // retarget scan could move the keeper/default edge onto the
                // copy and recreate the sharing under a synthetic address.
                // (Correctness never depends on this — copies execute
                // identically for any entrant — but structuring quality
                // does.)
                std::set<int> enterFrom;
                for (int x : reach[i])
                    if (!region.count(x) && rcount[x] < k) enterFrom.insert(x);
                if (region.count(arms[i])) enterFrom.insert(d);
                // One attempt per arm: failure is shape-deterministic —
                // retrying the same arm next round never helps.
                done.insert({d, arms[i]});
                const size_t before = fn.blocks.size();
                if (duplicateRegionForEntries(fn, region, enterFrom, budget)) {
                    dupTotal += fn.blocks.size() - before;
                    progressed = true;  // recompute on the mutated graph
                }
            }
        }
        if (!progressed) break;
        if (dupTotal >= kMaxDupTotal) break;
    }
}

// Emission aid: duplicate small switch-arm entry tails for OUT-OF-SWITCH
// predecessors.
//
// duplicateThreadedTails reverses sharing among the arms of one dispatch,
// but real jump-threaded cascades also merge pre-switch special cases into
// a non-postdominating arm entry. The x64 mode-string scanner is the
// canonical shape: several x/a character paths jump directly to the final
// default entry D, D executes one small tail statement (for example
// `r13 = rdi`) and falls into the post-switch continuation. D must remain
// the dispatch's default target, so it cannot simply be trampolined; the
// external edges are also outside every per-arm reach slice, so the
// intra-switch pass never sees them.
//
// This pass handles the narrow profitable shape exactly: an arm entry with
// a short straight-line body and exactly one successor keeps the original
// block for every switch-dispatch edge, while each reachable predecessor
// outside the dispatch's forward arm region receives a private verbatim
// copy of that entry block. Copy exits still target the original
// continuation. As with the other node-splitting passes, duplication is
// semantics-preserving independent of the classification heuristic; the
// dispatch-reach and cycle checks exist only to avoid making structuring
// worse. Unresolved computed gotos veto the pass because predecessorhood
// is not provably complete in those functions.
// Collects a small, acyclic, single-exit (or all-terminating) multi-block
// DAG tail rooted at `root` for jump-threaded cascade duplication. Stops at
// `stopSet` (dispatch / other switch arm entries) and refuses to cross into
// IndirectJump blocks or cycles. Returns empty when the candidate violates
// any bound or exits to multiple distinct continuation blocks (which would
// trade one goto for several).
std::set<int> collectBoundedAcyclicTail(
    const Function& fn,
    const std::vector<std::vector<int>>& adj,
    int root,
    const std::set<int>& stopSet,
    size_t maxBlocks,
    size_t maxStmts,
    size_t maxDepth) {
    const int n = static_cast<int>(fn.blocks.size());
    if (root < 0 || root >= n || maxBlocks == 0) return {};

    // First, require the root itself to be a non-trivial CondJump head (the
    // single-block Jump/Fall straight-line tail path is handled first so its
    // exact behavior is preserved).
    const BasicBlock& rb = fn.blocks[root];
    if (rb.term.kind != TermKind::CondJump) return {};
    if (rb.stmts.size() > maxStmts) return {};

    std::set<int> region;
    std::vector<std::pair<int, size_t>> bfs;
    region.insert(root);
    bfs.emplace_back(root, 0);
    size_t totalStmts = rb.stmts.size();

    size_t head = 0;
    while (head < bfs.size()) {
        const auto [x, depth] = bfs[head++];
        const BasicBlock& xb = fn.blocks[x];
        if (xb.term.kind == TermKind::IndirectJump) return {};
        if (xb.term.kind != TermKind::Jump &&
            xb.term.kind != TermKind::Fall &&
            xb.term.kind != TermKind::CondJump &&
            xb.term.kind != TermKind::Return &&
            xb.term.kind != TermKind::TailCall) {
            return {};
        }

        // Only expand children while under maxDepth; nodes at maxDepth may
        // still exit to a common continuation block outside `region`.
        if (depth >= maxDepth) continue;

        for (int s : adj[x]) {
            if (s < 0 || s >= n) continue;
            if (region.count(s)) continue;
            if (stopSet.count(s)) continue;
            const BasicBlock& sb = fn.blocks[s];
            // A non-root Jump/Fall block with a single outgoing edge is a
            // likely shared continuation candidate — leave it outside the
            // duplicated region unless it terminates explicitly.
            if ((sb.term.kind == TermKind::Jump ||
                 sb.term.kind == TermKind::Fall) &&
                sb.succ.size() == 1) {
                continue;
            }
            if (sb.term.kind == TermKind::IndirectJump) continue;
            if (region.size() >= maxBlocks) return {};
            if (totalStmts + sb.stmts.size() > maxStmts) return {};
            region.insert(s);
            totalStmts += sb.stmts.size();
            bfs.emplace_back(s, depth + 1);
        }
    }

    if (region.size() < 2) return {};

    // Verify acyclicity inside `region` (3-color DFS: 0=unseen, 1=active, 2=done).
    std::unordered_map<int, int> color;
    std::function<bool(int)> hasCycle = [&](int u) -> bool {
        color[u] = 1;
        for (int s : adj[u]) {
            if (!region.count(s)) continue;
            const int c = color[s];
            if (c == 1) return true;
            if (c == 0 && hasCycle(s)) return true;
        }
        color[u] = 2;
        return false;
    };
    for (int node : region) {
        if (color[node] == 0 && hasCycle(node)) return {};
    }

    // Require at most one distinct external continuation target so duplication
    // does not trade one goto for multiple gotos to different continuations.
    std::set<int> exits;
    for (int node : region) {
        for (int s : adj[node]) {
            if (s >= 0 && s < n && !region.count(s)) exits.insert(s);
        }
    }
    if (exits.size() > 1) return {};

    return region;
}

void duplicateExternalArmEntryTails(Function& fn, const ArchInfo& arch) {
    (void)arch;
    if (fn.hasIndirectJump && !indirectTargetsResolved(fn)) return;
    // Most functions have no recovered dispatch at all. Building the
    // terminator-complete reachability graph is worthwhile only when a
    // resolved switch can actually own an arm-entry candidate.
    bool haveResolvedSwitch = false;
    for (const auto& b : fn.blocks) {
        const Terminator& t = b.term;
        if (t.kind == TermKind::IndirectJump && t.isSwitch && t.switchIndex) {
            haveResolvedSwitch = true;
            break;
        }
    }
    if (!haveResolvedSwitch) return;
    constexpr int kMaxRounds = 16;
    constexpr size_t kMaxTailStmts = 4;
    constexpr size_t kMaxCopies = 32;
    constexpr size_t kMaxDagBlocks = 4;
    constexpr size_t kMaxDagStmts = 8;
    constexpr size_t kMaxDagDepth = 3;

    size_t copyTotal = 0;
    for (int round = 0; round < kMaxRounds && copyTotal < kMaxCopies;
         ++round) {
        const int n = static_cast<int>(fn.blocks.size());
        if (n == 0) return;
        std::unordered_map<Addr, int> byStart;
        byStart.reserve(n * 2);
        for (int i = 0; i < n; ++i) byStart[fn.blocks[i].start] = i;

        // Analysis adjacency is terminator-complete: compare-chain switches
        // intentionally leave succ empty, so their case/default targets are
        // added here. Transformations still use succ through
        // duplicateRegionForEntries; this graph is for classification only.
        std::vector<std::vector<int>> adj(n), pred(n);
        const auto addAdj = [&](int u, int v) {
            if (v < 0 || v >= n) return;
            adj[u].push_back(v);
        };
        const auto addAddr = [&](int u, Addr a) {
            const auto it = byStart.find(a);
            if (it != byStart.end()) addAdj(u, it->second);
        };
        for (int u = 0; u < n; ++u) {
            for (int s : fn.blocks[u].succ) addAdj(u, s);
            const Terminator& t = fn.blocks[u].term;
            if (t.kind == TermKind::IndirectJump && t.isSwitch) {
                if (t.cond) addAddr(u, t.fallthrough);
                for (const auto& c : t.switchCases) addAddr(u, c.second);
                if (t.switchDefault != 0) addAddr(u, t.switchDefault);
            }
            auto& edges = adj[u];
            std::sort(edges.begin(), edges.end());
            edges.erase(std::unique(edges.begin(), edges.end()), edges.end());
        }
        for (int u = 0; u < n; ++u)
            for (int v : adj[u]) pred[v].push_back(u);

        const auto reachFrom = [&](int start) {
            std::set<int> out;
            if (start < 0 || start >= n) return out;
            std::vector<int> work{start};
            out.insert(start);
            while (!work.empty()) {
                const int x = work.back();
                work.pop_back();
                for (int y : adj[x]) {
                    if (out.insert(y).second) work.push_back(y);
                }
            }
            return out;
        };
        const std::set<int> entryReach = reachFrom(fn.entry);

        const auto switchSourceTo = [&](int u, int target) {
            const Terminator& t = fn.blocks[u].term;
            if (t.kind != TermKind::IndirectJump || !t.isSwitch) return false;
            const Addr start = fn.blocks[target].start;
            if (t.switchDefault == start) return true;
            for (const auto& c : t.switchCases)
                if (c.second == start) return true;
            return false;
        };

        struct ExtJob {
            int pred = -1;
            int arm = -1;
            std::set<int> region;
        };
        std::vector<ExtJob> jobs;  // (external pred, arm entry, tail region)
        for (int d = 0; d < n; ++d) {
            const Terminator& dt = fn.blocks[d].term;
            if (dt.kind != TermKind::IndirectJump || !dt.isSwitch ||
                !dt.switchIndex)
                continue;
            std::vector<int> arms;
            std::set<int> armSet;
            const auto addArm = [&](Addr a) {
                const auto it = byStart.find(a);
                if (it == byStart.end() || it->second == d) return;
                if (armSet.insert(it->second).second) arms.push_back(it->second);
            };
            for (const auto& c : dt.switchCases) addArm(c.second);
            if (dt.switchDefault != 0) addArm(dt.switchDefault);
            if (arms.empty()) continue;

            // Restrict the expensive dispatch reachability walk to
            // dispatches with at least one narrow single-block tail or
            // bounded acyclic multi-block DAG tail candidate.
            struct TailCand {
                int arm = -1;
                std::set<int> region;
            };
            std::vector<TailCand> candidates;
            for (int a : arms) {
                if (a < 0 || a >= n || !entryReach.count(a)) continue;
                const BasicBlock& ab = fn.blocks[a];
                const bool singleTail =
                    ab.stmts.size() <= kMaxTailStmts &&
                    (ab.term.kind == TermKind::Jump ||
                     ab.term.kind == TermKind::Fall) &&
                    ab.succ.size() == 1 &&
                    ab.succ[0] >= 0 && ab.succ[0] < n && ab.succ[0] != a;
                if (singleTail) {
                    candidates.push_back({a, std::set<int>{a}});
                    continue;
                }
                std::set<int> stopSet = armSet;
                stopSet.erase(a);
                stopSet.insert(d);
                std::set<int> dag = collectBoundedAcyclicTail(
                    fn, adj, a, stopSet,
                    kMaxDagBlocks, kMaxDagStmts, kMaxDagDepth);
                if (!dag.empty()) {
                    candidates.push_back({a, std::move(dag)});
                }
            }
            if (candidates.empty()) continue;

            const std::set<int> dispatchReach = reachFrom(d);
            for (const TailCand& cand : candidates) {
                const int a = cand.arm;
                std::vector<int> external;
                for (int p : pred[a]) {
                    if (p == d || p < 0 || p >= n) continue;
                    if (!entryReach.count(p)) continue;
                    if (dispatchReach.count(p)) continue;
                    if (switchSourceTo(p, a)) continue;
                    if (cand.region.count(p)) continue;
                    external.push_back(p);
                }
                if (external.empty()) continue;
                // A predecessor reachable downstream of the arm entry is
                // part of a cycle/back-edge shape. Duplicating that entry
                // edge is still exact, but it tends to replace one honest
                // loop-entry goto with a copied loop fragment; decline it.
                const std::set<int> targetReach = reachFrom(a);
                for (int p : external) {
                    if (targetReach.count(p)) continue;
                    jobs.push_back({p, a, cand.region});
                }
            }
        }
        if (jobs.empty()) break;
        std::sort(jobs.begin(), jobs.end(),
                  [](const ExtJob& lhs, const ExtJob& rhs) {
                      if (lhs.pred != rhs.pred) return lhs.pred < rhs.pred;
                      return lhs.arm < rhs.arm;
                  });
        jobs.erase(std::unique(jobs.begin(), jobs.end(),
                               [](const ExtJob& lhs, const ExtJob& rhs) {
                                   return lhs.pred == rhs.pred &&
                                          lhs.arm == rhs.arm;
                               }),
                   jobs.end());

        bool progressed = false;
        for (const ExtJob& job : jobs) {
            if (copyTotal >= kMaxCopies) break;
            if (job.region.size() > kMaxCopies - copyTotal) continue;
            const size_t before = fn.blocks.size();
            if (duplicateRegionForEntries(fn, job.region,
                                          std::set<int>{job.pred},
                                          kMaxCopies - copyTotal)) {
                copyTotal += fn.blocks.size() - before;
                progressed = true;
            }
        }
        if (!progressed) break;
    }
}

// Emission aid: join-arm entry splitting for switch structuring.
//
// The structurer's join reasoning excludes every case-arm target block
// from being the switch join (joinable() vetoes bodyIdSet members — an
// arm entry can't simultaneously be inside the switch and after it). But
// the common gcc shape makes the DEFAULT arm (or any arm) target the
// convergence block directly: out-of-range values skip all case work and
// land straight in the continuation. The join then gets consumed inside
// the switch as that arm's body and every other arm degrades to
// `goto L_<join>` instead of `break`.
//
// This pass breaks the aliasing exactly: any arm entry that has
// predecessors OTHER than the dispatch (i.e. it doubles as a continuation
// target) gets a private empty trampoline — the dispatch edge retargets
// onto the trampoline, the real block stops being an arm entry, and the
// join machinery can establish it as the post-switch continuation. The
// trampoline arm emits nothing but its jump, which the arm-end logic
// prints as `break` once the join establishes. Semantics-preserving by
// construction (the trampoline adds no statements); single pass, no
// iteration — the trampolines themselves are never reprocessed because
// only original dispatch edges are examined.
void splitJoinArmEntries(Function& fn, const ArchInfo& arch) {
    (void)arch;
    if (fn.hasIndirectJump && !indirectTargetsResolved(fn)) return;
    const int n = static_cast<int>(fn.blocks.size());

    // Predecessor map over the ORIGINAL graph (trampoline insertion below
    // is applied after analysis, so the scan never sees its own output).
    std::vector<std::vector<int>> pred(n);
    for (int u = 0; u < n; ++u)
        for (int s : fn.blocks[u].succ)
            if (s >= 0 && s < n) pred[s].push_back(u);

    std::unordered_map<Addr, int> byStart;
    byStart.reserve(n * 2);
    for (int i = 0; i < n; ++i) byStart[fn.blocks[i].start] = i;

    // Synthetic addresses skip everything any terminator can name — same
    // collision discipline as the duplication passes.
    std::unordered_set<Addr> used;
    used.reserve(n * 4);
    for (const auto& b : fn.blocks) {
        used.insert(b.start);
        used.insert(b.end);
        used.insert(b.term.target);
        used.insert(b.term.fallthrough);
        used.insert(b.term.switchDefault);
        for (const auto& c : b.term.switchCases) used.insert(c.second);
    }
    Addr synth = 0xefff0000;

    // Postdominators over the original graph: pdom[b] = {b} ∪ ⋂ pdom[s]
    // over successors, empty-succ blocks self-only. Sets only shrink, so
    // iteration terminates; emission CFGs are small enough for set copy
    // costs. Needed to distinguish the join shape from fallthrough case
    // entries — both have non-dispatch predecessors locally, but only the
    // join postdominates the dispatch.
    std::vector<std::set<int>> pdom(n);
    for (int i = 0; i < n; ++i) {
        bool sink = true;
        for (int s : fn.blocks[i].succ)
            if (s >= 0 && s < n) sink = false;
        if (sink) {
            pdom[i].insert(i);
        } else {
            for (int x = 0; x < n; ++x) pdom[i].insert(x);
        }
    }
    for (bool changed = true; changed;) {
        changed = false;
        for (int i = 0; i < n; ++i) {
            std::set<int> acc;
            bool first = true;
            for (int s : fn.blocks[i].succ) {
                if (s < 0 || s >= n) continue;
                if (first) {
                    acc = pdom[s];
                    first = false;
                } else {
                    for (auto it = acc.begin(); it != acc.end();) {
                        if (!pdom[s].count(*it)) it = acc.erase(it);
                        else ++it;
                    }
                }
            }
            acc.insert(i);
            if (acc != pdom[i]) {
                pdom[i] = std::move(acc);
                changed = true;
            }
        }
    }

    // Plan first: (dispatch, arm-target-addr) pairs needing a trampoline.
    // One trampoline per distinct target address serves every aliased case
    // value plus the default — retargeting is address-keyed.
    struct Plan {
        int armId;
        Addr armStart;
        Addr synthAddr;
    };
    std::unordered_map<int, std::vector<Plan>> plans;
    for (int d = 0; d < n; ++d) {
        const Terminator& dt = fn.blocks[d].term;
        if (dt.kind != TermKind::IndirectJump || !dt.isSwitch ||
            !dt.switchIndex)
            continue;
        std::set<Addr> targets;
        for (const auto& c : dt.switchCases) targets.insert(c.second);
        targets.insert(dt.switchDefault);
        for (Addr a : targets) {
            const auto it = byStart.find(a);
            if (it == byStart.end() || it->second == d) continue;
            const int aid = it->second;
            // Doubling as a continuation target means at least one
            // predecessor other than the dispatch itself.
            bool shared = false;
            for (int p : pred[aid]) {
                if (p != d) {
                    shared = true;
                    break;
                }
            }
            if (!shared) continue;
            // Fallthrough case entries share the local signature (a
            // non-dispatch predecessor inside the switch) but must not
            // split — they don't converge the switch, and removing them
            // from the arm-entry set would let sibling arms absorb their
            // bodies, degrading exact C fallthrough to goto arms. The join
            // alone postdominates the dispatch: every path through the
            // switch passes through it.
            if (!pdom[d].count(aid)) continue;
            while (used.count(synth)) ++synth;
            plans[d].push_back({aid, a, synth});
            used.insert(synth);
            ++synth;
        }
    }
    if (plans.empty()) return;

    // Apply: append trampolines first (ids stable — originals never move),
    // then retarget the dispatch edges.
    const int n0 = n;
    std::unordered_map<int, std::vector<int>> trampIds;  // d -> copy ids
    int nextId = n0;
    for (auto& [d, ps] : plans) {
        for (const Plan& p : ps) {
            BasicBlock t;
            t.id = nextId++;
            t.start = p.synthAddr;
            t.end = p.synthAddr;  // zero-length synthetic: no machine bytes
            t.term.kind = TermKind::Jump;
            t.term.target = p.armStart;
            t.succ = {p.armId};
            trampIds[d].push_back(t.id);
            fn.blocks.push_back(std::move(t));
        }
    }
    // Retarget each dispatch's edges: every case value / default / carry
    // edge naming the arm target moves to that target's trampoline.
    for (auto& [d, ps] : plans) {
        BasicBlock& db = fn.blocks[d];
        int tix = 0;
        for (const Plan& p : ps) {
            const int tid = trampIds[d][tix++];
            const Addr tStart = fn.blocks[tid].start;
            for (auto& c : db.term.switchCases)
                if (c.second == p.armStart) c.second = tStart;
            if (db.term.switchDefault == p.armStart)
                db.term.switchDefault = tStart;
            if (db.term.fallthrough == p.armStart)
                db.term.fallthrough = tStart;
            for (int& s : db.succ)
                if (s == p.armId) s = tid;
        }
    }
}

}  // namespace dc
