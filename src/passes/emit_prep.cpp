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
void splitLoopSteps(Function& fn, const ArchInfo& arch) {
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

}  // namespace dc
