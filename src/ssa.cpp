#include "dc/ssa.hpp"

#include <algorithm>
#include <set>
#include <unordered_map>
#include <unordered_set>

namespace dc {
namespace {

void stmtReads(const Stmt& s, std::unordered_set<uint32_t>& out,
               const ArchInfo& arch) {
    // Shared ABI-complete model: explicit expr reads plus implicit syscall
    // a0..a7 reads and uncovered/null call argument slots.
    collectStmtReadsAll(s, out, arch);
}

// Registers a statement defines (Assign dst; call/syscall clobbers).
void stmtDefs(const Stmt& s, std::unordered_set<uint32_t>& out,
              const ArchInfo& arch) {
    collectStmtDefs(s, out, arch);
}

struct Cfg {
    int n = 0;
    int entry = 0;
    std::vector<std::vector<int>> succ, pred;
    std::vector<int> idom, rpo;
    std::vector<std::set<int>> df;
};

Cfg buildCfg(const Function& fn) {
    Cfg c;
    c.n = static_cast<int>(fn.blocks.size());
    c.entry = fn.entry;
    c.succ.resize(c.n);
    c.pred.resize(c.n);
    for (const auto& b : fn.blocks) {
        // CFG arrays are indexed by block id; buildFunction guarantees
        // id == position, but a hand-built Function may not.
        if (b.id < 0 || b.id >= c.n) continue;
        for (int s : b.succ) {
            if (s >= 0 && s < c.n) {
                c.succ[b.id].push_back(s);
                c.pred[s].push_back(b.id);
            }
        }
    }
    // Reverse postorder from entry.
    std::vector<bool> seen(c.n, false);
    std::vector<int> order;
    std::vector<std::pair<int, size_t>> stack;
    if (c.entry >= 0 && c.entry < c.n) {
        seen[c.entry] = true;
        stack.emplace_back(c.entry, 0);
    }
    while (!stack.empty()) {
        auto& top = stack.back();
        if (top.second < c.succ[top.first].size()) {
            int s = c.succ[top.first][top.second++];
            if (!seen[s]) {
                seen[s] = true;
                stack.emplace_back(s, 0);
            }
        } else {
            order.push_back(top.first);
            stack.pop_back();
        }
    }
    std::reverse(order.begin(), order.end());
    c.rpo = order;
    std::vector<int> rpoNum(c.n, -1);
    for (size_t i = 0; i < order.size(); ++i) rpoNum[order[i]] = static_cast<int>(i);

    // Iterative dominators (Cooper-Harvey-Kennedy).
    c.idom.assign(c.n, -1);
    if (c.entry >= 0 && c.entry < c.n) c.idom[c.entry] = c.entry;
    const auto intersect = [&](int a, int b) {
        while (a != b) {
            while (rpoNum[a] > rpoNum[b]) a = c.idom[a];
            while (rpoNum[b] > rpoNum[a]) b = c.idom[b];
        }
        return a;
    };
    bool changed = true;
    while (changed) {
        changed = false;
        for (int b : order) {
            if (b == c.entry) continue;
            int newIdom = -1;
            for (int p : c.pred[b]) {
                if (c.idom[p] == -1) continue;
                newIdom = newIdom == -1 ? p : intersect(p, newIdom);
            }
            if (newIdom != -1 && c.idom[b] != newIdom) {
                c.idom[b] = newIdom;
                changed = true;
            }
        }
    }

    // Dominance frontier.
    c.df.resize(c.n);
    for (int b = 0; b < c.n; ++b) {
        if (c.pred[b].size() < 2) continue;
        for (int p : c.pred[b]) {
            int runner = p;
            while (runner != -1 && runner != c.idom[b]) {
                c.df[runner].insert(b);
                runner = c.idom[runner];
            }
        }
    }
    return c;
}

}  // namespace

int SsaForm::countVersions(uint32_t reg) const {
    int count = 0;
    for (const auto& v : versions)
        if (v.reg == reg) ++count;
    return count;
}

SsaForm constructSsa(const Function& fn, const ArchInfo& arch) {
    SsaForm form;
    const int n = static_cast<int>(fn.blocks.size());
    if (n == 0) return form;
    const Cfg cfg = buildCfg(fn);
    // CFG arrays and the rename walk are indexed by block id/position;
    // reject hand-built Functions that violate the buildFunction
    // invariant (id == index, entry in range) instead of reading OOB.
    for (size_t i = 0; i < fn.blocks.size(); ++i)
        if (fn.blocks[i].id != static_cast<int>(i)) return form;
    if (cfg.entry < 0 || cfg.entry >= cfg.n) return form;

    const auto newVersion = [&](uint32_t reg, int block, int stmt, bool isPhi) {
        const uint32_t id = static_cast<uint32_t>(form.versions.size());
        SsaVersion v;
        v.id = id;
        v.reg = reg;
        v.block = block;
        v.stmt = stmt;
        v.isPhi = isPhi;
        form.versions.push_back(v);
        return id;
    };

    // Registers that define each block, and every register mentioned anywhere.
    std::vector<std::unordered_set<uint32_t>> defRegs(n);
    std::unordered_set<uint32_t> allRegs;
    std::unordered_set<Addr> termBlockStarts;
    for (const auto& b : fn.blocks) termBlockStarts.insert(b.start);
    for (const auto& b : fn.blocks) {
        for (const auto& s : b.stmts) {
            std::unordered_set<uint32_t> defs;
            stmtDefs(s, defs, arch);
            for (uint32_t r : defs) {
                defRegs[b.id].insert(r);
                allRegs.insert(r);
            }
            std::unordered_set<uint32_t> reads;
            stmtReads(s, reads, arch);
            for (uint32_t r : reads) allRegs.insert(r);
        }
        // ABI-complete terminator reads: explicit exprs plus tailArgs,
        // implicit tail-call/branch arg slots, bare-return a0, and
        // function-leaving edges — a register read only implicitly still
        // needs a version stack or splitRegVersions cannot rewrite it.
        const bool condLeaves =
            b.term.kind == TermKind::CondJump &&
            (!termBlockStarts.count(b.term.target) ||
             !termBlockStarts.count(b.term.fallthrough));
        std::unordered_set<uint32_t> reads;
        collectTermReadsAll(b.term, reads, condLeaves, arch);
        for (uint32_t r : reads) allRegs.insert(r);
    }

    // Live-in version for every mentioned register (bottom of each stack).
    std::unordered_map<uint32_t, uint32_t> liveIn;
    for (uint32_t r : allRegs) liveIn[r] = newVersion(r, -1, -1, false);

    // Iterated dominance-frontier phi placement per register.
    std::vector<std::unordered_map<uint32_t, uint32_t>> phiAt(n);
    for (uint32_t r : allRegs) {
        std::vector<int> worklist;
        std::set<int> hasDef;
        for (int b = 0; b < n; ++b)
            if (defRegs[b].count(r)) {
                worklist.push_back(b);
                hasDef.insert(b);
            }
        while (!worklist.empty()) {
            const int b = worklist.back();
            worklist.pop_back();
            for (int d : cfg.df[b]) {
                if (phiAt[d].count(r)) continue;
                const uint32_t vid = newVersion(r, d, -1, true);
                // Pre-fill with this register's live-in version: a
                // predecessor unreachable from the entry is never visited
                // during renaming, and slot 0 would alias an unrelated
                // register's live-in version. The entry block gets one
                // extra slot for the virtual function-entry edge (same
                // convention as the entry special case below) — without
                // it splitRegVersions finds no live-in copy to materialize.
                form.versions[vid].phiArgs.assign(
                    cfg.pred[d].size() + (d == cfg.entry ? 1 : 0), liveIn[r]);
                phiAt[d][r] = vid;
                if (!hasDef.count(d)) {
                    hasDef.insert(d);
                    worklist.push_back(d);
                }
            }
        }
    }

    // Entry block as a loop header: the function-entry edge is not a CFG
    // predecessor, so dominance-frontier placement never puts a phi at the
    // entry even when a back-edge definition reaches it. Without one, uses
    // dominated by the entry resolve to the live-in version and the
    // back-edge def looks dead (and reads observe the stale entry value).
    // Place a phi for every register defined in a block that can reach the
    // entry; the virtual entry-edge argument stays liveIn[r].
    if (cfg.entry >= 0 && cfg.entry < n) {
        std::vector<char> reachesEntry(n, 0);
        std::vector<int> stk;
        reachesEntry[cfg.entry] = 1;
        stk.push_back(cfg.entry);
        while (!stk.empty()) {
            const int b = stk.back();
            stk.pop_back();
            for (int p : cfg.pred[b]) {
                if (p >= 0 && p < n && !reachesEntry[p]) {
                    reachesEntry[p] = 1;
                    stk.push_back(p);
                }
            }
        }
        for (uint32_t r : allRegs) {
            if (phiAt[cfg.entry].count(r)) continue;
            bool need = false;
            for (int b = 0; b < n && !need; ++b)
                if (b != cfg.entry && reachesEntry[b] && defRegs[b].count(r))
                    need = true;
            // A def wholly inside an entry that is itself a loop header
            // (has real back-edge predecessors) is loop-carried: the
            // back-edge version must merge with liveIn at the entry top
            // even though no *other* block defines the register.
            if (!need && !cfg.pred[cfg.entry].empty() &&
                defRegs[cfg.entry].count(r))
                need = true;
            if (!need) continue;
            const uint32_t vid = newVersion(r, cfg.entry, -1, true);
            // pred.size() + 1 slots: real predecessors plus the virtual
            // entry edge, pre-filled with the live-in version — real preds
            // overwrite their slot during renaming, the leftover keeps it.
            form.versions[vid].phiArgs.assign(
                static_cast<size_t>(cfg.pred[cfg.entry].size()) + 1, liveIn[r]);
            phiAt[cfg.entry][r] = vid;
        }
    }

    // Renaming over the dominator tree with a version stack per register.
    std::unordered_map<uint32_t, std::vector<uint32_t>> stacks;
    for (uint32_t r : allRegs) stacks[r].push_back(liveIn[r]);

    std::vector<std::vector<int>> domChildren(n);
    for (int b = 0; b < n; ++b)
        if (b != cfg.entry && cfg.idom[b] >= 0 && cfg.idom[b] != b)
            domChildren[cfg.idom[b]].push_back(b);

    const auto recordReads = [&](int b, int stmtIdx, const std::unordered_set<uint32_t>& reads) {
        for (uint32_t r : reads) {
            auto it = stacks.find(r);
            if (it != stacks.end() && !it->second.empty())
                form.readVersion[std::make_tuple(b, stmtIdx, r)] = it->second.back();
        }
    };

    std::vector<uint32_t> pushLog;
    const auto push = [&](uint32_t r, uint32_t vid) {
        stacks[r].push_back(vid);
        pushLog.push_back(r);
    };

    // Dominator-tree preorder with explicit exit frames so stacks pop correctly.
    struct Step {
        int block;
        bool exit;
        size_t pushes;
    };
    std::vector<Step> steps;
    std::vector<bool> entered(n, false);
    steps.push_back({cfg.entry, false, 0});
    while (!steps.empty()) {
        const Step st = steps.back();
        steps.pop_back();
        const int b = st.block;
        if (st.exit) {
            for (size_t i = 0; i < st.pushes; ++i) {
                const uint32_t r = pushLog.back();
                pushLog.pop_back();
                stacks[r].pop_back();
            }
            continue;
        }
        if (entered[b]) continue;
        entered[b] = true;

        size_t pushes = 0;
        const auto& block = fn.blocks[b];
        for (const auto& kv : phiAt[b]) {
            push(kv.first, kv.second);
            ++pushes;
        }
        for (size_t i = 0; i < block.stmts.size(); ++i) {
            const auto& s = block.stmts[i];
            std::unordered_set<uint32_t> reads;
            stmtReads(s, reads, arch);
            recordReads(b, static_cast<int>(i), reads);
            std::unordered_set<uint32_t> defs;
            stmtDefs(s, defs, arch);
            for (uint32_t r : defs) {
                const uint32_t vid = newVersion(r, b, static_cast<int>(i), false);
                if (s.kind == StmtKind::Assign && r == s.dst)
                    form.versions[vid].value = s.value;
                form.defStmts[std::make_pair(b, r)].push_back(static_cast<int>(i));
                push(r, vid);
                ++pushes;
            }
        }
        std::unordered_set<uint32_t> treads;
        const bool condLeaves =
            block.term.kind == TermKind::CondJump &&
            (!termBlockStarts.count(block.term.target) ||
             !termBlockStarts.count(block.term.fallthrough));
        collectTermReadsAll(block.term, treads, condLeaves, arch);
        recordReads(b, static_cast<int>(block.stmts.size()), treads);

        // Fill each successor's phi arguments with the version leaving this block.
        for (int s : cfg.succ[b]) {
            for (const auto& kv : phiAt[s]) {
                const uint32_t r = kv.first;
                const uint32_t phiVid = kv.second;
                int slot = -1;
                for (size_t p = 0; p < cfg.pred[s].size(); ++p)
                    if (cfg.pred[s][p] == b) {
                        slot = static_cast<int>(p);
                        break;
                    }
                if (slot >= 0 && !stacks[r].empty())
                    form.versions[phiVid].phiArgs[slot] = stacks[r].back();
            }
        }

        steps.push_back({b, true, pushes});
        const auto& children = domChildren[b];
        for (size_t i = children.size(); i-- > 0;)
            steps.push_back({children[i], false, 0});
    }

    return form;
}

}  // namespace dc
