#include "passes_internal.hpp"

namespace dc {
using namespace detail;


void recoverArithIdioms(Function& fn, const ArchInfo& arch) {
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
            if (st.kind == StmtKind::Assign && st.dst != arch.conv.zeroReg && st.value) {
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
            if (q != arch.conv.stackPointer && q < 0x2000) archInvolved = true;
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
                if (sdivPow2Match(out, x, k, arch)) {
                    return makeRawDivPow2(x, k, arch);
                }
                if (out->lhs && out->lhs->kind == Expr::Kind::Reg &&
                    out->rhs && out->rhs->kind == Expr::Kind::Imm &&
                    out->rhs->imm >= 1 && out->rhs->imm <= 30 &&
                    splitDivX(bi, at, out->lhs->reg, out->rhs->imm, x)) {
                    return makeRawDivPow2(x, out->rhs->imm, arch);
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
    std::unordered_set<Addr> blockStarts;
    for (const auto& b : fn.blocks) blockStarts.insert(b.start);
    const auto liveOut = liveOutSets(fn, arch);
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
            live.insert(arch.conv.retReg);
            live.insert(arch.conv.fpRetReg);
        }
        if (t.tailArgs.empty() &&
            (t.kind == TermKind::TailCall ||
             (t.kind == TermKind::CondJump &&
              (!blockStarts.count(t.target) || !blockStarts.count(t.fallthrough))))) {
            const int count = t.argCount >= 0 ? std::min(t.argCount, 8) : 8;
            for (int j = 0; j < count; ++j)
                live.insert(arch.conv.intArgRegAt(j));
            const int fcount = t.fpArgCount >= 0 ? std::min(t.fpArgCount, 8) : 0;
            for (int j = 0; j < fcount; ++j)
                live.insert(arch.conv.fpArgRegAt(static_cast<uint32_t>(j)));
        } else if (!t.tailArgs.empty() &&
                   (t.kind == TermKind::TailCall ||
                    (t.kind == TermKind::CondJump &&
                     (!blockStarts.count(t.target) ||
                      !blockStarts.count(t.fallthrough))))) {
            // Folded integer args are explicit exprs; FP args stay implicit.
            const int fcount = t.fpArgCount >= 0 ? std::min(t.fpArgCount, 8) : 0;
            for (int j = 0; j < fcount; ++j)
                live.insert(arch.conv.fpArgRegAt(static_cast<uint32_t>(j)));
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
                    collectStmtDefs(s, defs, arch);
                    for (uint32_t r : defs) live.erase(r);
                    collectStmtReadsAll(s, live, arch);
                    break;
                }
            }
        }
    }
}


void foldPow2DivRem(Function& fn, const ArchInfo& arch) {
    for (auto& block : fn.blocks) {
        std::unordered_map<uint32_t, DivRemDef> defs;
        const int n = static_cast<int>(block.stmts.size());
        for (int i = 0; i < n; ++i) {
            Stmt& s = block.stmts[i];
            switch (s.kind) {
                case StmtKind::Assign:
                    s.value = foldDivRemExpr(s.value, defs, i, block.stmts, 0, arch);
                    defs[s.dst] = {s.value, i};
                    break;
                case StmtKind::Store:
                    s.addr = foldDivRemExpr(s.addr, defs, i, block.stmts, 0, arch);
                    s.value = foldDivRemExpr(s.value, defs, i, block.stmts, 0, arch);
                    break;
                case StmtKind::Call:
                    s.callee = foldDivRemExpr(s.callee, defs, i, block.stmts, 0, arch);
                    for (auto& a : s.args)
                        a = foldDivRemExpr(a, defs, i, block.stmts, 0, arch);
                    for (auto it = defs.begin(); it != defs.end();) {
                        if (isCallerSaved(it->first, arch)) it = defs.erase(it);
                        else ++it;
                    }
                    break;
                case StmtKind::Syscall:
                    for (auto it = defs.begin(); it != defs.end();) {
                        if (isCallerSaved(it->first, arch)) it = defs.erase(it);
                        else ++it;
                    }
                    break;
            }
        }
        const int termIdx = n;
        Terminator& t = block.term;
        switch (t.kind) {
            case TermKind::CondJump:
                t.cond = foldDivRemExpr(t.cond, defs, termIdx, block.stmts, 0, arch);
                break;
            case TermKind::Return:
                if (t.retVal)
                    t.retVal = foldDivRemExpr(t.retVal, defs, termIdx,
                                              block.stmts, 0, arch);
                break;
            case TermKind::IndirectJump:
                if (t.targetExpr)
                    t.targetExpr = foldDivRemExpr(t.targetExpr, defs, termIdx,
                                                  block.stmts, 0, arch);
                if (t.isSwitch && t.switchIndex)
                    t.switchIndex = foldDivRemExpr(t.switchIndex, defs,
                                                   termIdx, block.stmts, 0, arch);
                break;
            case TermKind::TailCall:
                for (auto& a : t.tailArgs)
                    a = foldDivRemExpr(a, defs, termIdx, block.stmts, 0, arch);
                break;
            default:
                break;
        }
    }
}

}  // namespace dc
