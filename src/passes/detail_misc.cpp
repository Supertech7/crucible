#include "passes_internal.hpp"

namespace dc {
namespace detail {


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
//     is impure, e.g. contains a load, arch) is first bound to a tmp_N temporary
//     so it evaluates once, at the call point, before any callee write
//     can clobber a register it observes.
//
// The callee's standalone definition is always kept: emitted functions
// form a stable linkable interface, and name-dependent elision would
// break stripped-vs-symbolized output parity.

// Returns true when `callee` is a trivial inline candidate and fills `dsts`
// with the architectural registers its body defines.
bool trivialInlineShape(const Function& callee, std::set<uint32_t>& dsts, const ArchInfo& arch) {
    if (callee.blocks.size() != 1) return false;
    const BasicBlock& b = callee.blocks[0];
    if (b.term.kind != TermKind::Return || !b.succ.empty()) return false;
    // Lifter provenance: buildFunction records a disassembly line per
    // instruction, so a lifted block always has one. Hand-built IR (unit
    // tests, synthetic callers, arch) carries none and is left untouched.
    if (b.disasm.empty()) return false;
    if (b.stmts.size() > 8) return false;
    int cost = 0;
    std::unordered_set<uint32_t> defined;
    const auto readsOk = [&](const ExprPtr& e) {
        std::unordered_set<uint32_t> reads;
        collectReads(e, reads);
        for (uint32_t r : reads) {
            if (r == arch.conv.zeroReg) continue;
            // Pseudo-registers (frame slots 0x100+, CSE temps 0x1000+, SSA
            // splits 0x2000+) and the FP register file have no inlining
            // contract; ra is call-clobbered ABI state whose post-call
            // value (the return address) cannot be reproduced.
            if (r >= 0x100 || arch.regs.isFp(r) || r == arch.conv.linkRegister) return false;
            // A read must be defined earlier in the block, an argument
            // register (bound to the call's argument expressions at the
            // site), or x0 — anything else would observe caller state the
            // spliced body cannot account for.
            if (!defined.count(r) && !isArgReg(r, arch)) return false;
        }
        return true;
    };
    for (const Stmt& s : b.stmts) {
        if (s.kind != StmtKind::Assign || !s.value || s.dst == arch.conv.zeroReg)
            return false;
        cost += exprCost(s.value);
        if (cost > 48) return false;
        // Only caller-saved registers may be written: callee-saved writes
        // would need a save/restore the leaf body does not show, and
        // sp/gp/tp are frame/global state a trivial helper never touches.
        if (!isCallerSaved(s.dst, arch) || s.dst == arch.conv.linkRegister || s.dst >= 0x100 ||
            arch.regs.isFp(s.dst)) {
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
uint32_t nextFreeTmpReg(const Function& fn, const ArchInfo& /*arch*/) {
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
                    noteExpr(s.mask);
                    break;
                case StmtKind::Call:
                    noteExpr(s.callee);
                    noteExpr(s.cond);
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
                     uint32_t& nextTmp, std::vector<Stmt>& out, const ArchInfo& arch) {
    const BasicBlock& b = callee.blocks[0];
    const int argc = call.argCount >= 0 ? std::min(call.argCount, 8)
                                     : static_cast<int>(call.args.size());
    // Registers the spliced body writes architecturally. a0 is excluded
    // when the result is dead (its defs move to temporaries instead).
    std::unordered_set<uint32_t> written;
    for (const Stmt& s : b.stmts)
        if (s.dst != arch.conv.retReg || keepA0) written.insert(s.dst);

    const auto allocTmp = [&]() -> uint32_t {
        if (nextTmp >= 256) return arch.conv.zeroReg;  // tmp_ range exhausted: bail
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
        const uint32_t areg = arch.conv.intArgRegAt(static_cast<int>(i));
        bool safe = isPure(call.args[i]);
        if (safe) {
            std::unordered_set<uint32_t> reads;
            collectReads(call.args[i], reads);
            for (uint32_t r : reads)
                if (written.count(r)) { safe = false; break; }
        }
        if (!safe) {
            const uint32_t t = allocTmp();
            if (t == arch.conv.zeroReg) return false;
            Stmt staged = Stmt::makeAssign(t, call.args[i]);
            // The staged argument is evaluated at the call site: attribute
            // it to the call instruction that produced the argument expr.
            staged.insnAddr = call.insnAddr;
            out.push_back(std::move(staged));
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
            if (r == arch.conv.zeroReg) continue;
            if (env.count(r) || defined.count(r)) continue;
            int idx = -1;
            if (isArgReg(r, arch) && argRegIndex(r, idx, arch) && idx < argc) continue;
            return false;
        }
        return true;
    };

    for (const Stmt& s : b.stmts) {
        if (!readsOk(s.value)) return false;
        Stmt moved = s;
        moved.value = substRegEnv(s.value, env, arch);
        if (!withinInlineExprBudget(moved.value)) return false;
        if (s.dst == arch.conv.retReg && !keepA0) {
            const uint32_t t = allocTmp();
            if (t == arch.conv.zeroReg) return false;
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
            const ExprPtr retValue = substRegEnv(b.term.retVal, env, arch);
            if (!withinInlineExprBudget(retValue)) return false;
            Stmt retAssign = Stmt::makeAssign(arch.conv.retReg, retValue);
            // Materializes the callee's return value at the call/branch
            // instruction that produced the terminator.
            retAssign.insnAddr = b.term.insnAddr;
            out.push_back(std::move(retAssign));
        }
    }
    return true;
}



ExprPtr makeRawBin(BinOp op, ExprPtr lhs, ExprPtr rhs, const ArchInfo& /*arch*/) {
    // Raw Bin node without makeBin's canonicalization folds; interned so
    // identical raw nodes share one canonical object.
    Expr e;
    e.kind = Expr::Kind::Bin;
    e.binOp = op;
    e.lhs = std::move(lhs);
    e.rhs = std::move(rhs);
    return Expr::intern(std::move(e));
}

// Recognizes makeBin's signed pow2-division expansion
//   (x + ((x >>s 31) & (d-1))) >>s k    ==    x /s d    where d = 2^k
// The (x >>s 31) & mask bias is a fingerprint only this fold produces, so
// the match is exact even on coincidental shapes. On success returns the
// dividend and the shift count k (1..31).
bool matchSarDivPow2(const ExprPtr& e, ExprPtr& dividend, int& k, const ArchInfo& /*arch*/) {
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


// Follows Reg reads through same-block assign defs (bounded). Returns the
// resolved expr and the defining stmt index (-1 when the input was not a
// resolvable Reg).
std::pair<ExprPtr, int> resolveDivRemDef(const ExprPtr& e,
                                         const std::unordered_map<uint32_t, DivRemDef>& defs, const ArchInfo& /*arch*/) {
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
                   const std::vector<Stmt>& stmts, const ArchInfo& /*arch*/) {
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
                       int useIdx, const std::vector<Stmt>& stmts, int depth, const ArchInfo& arch) {
    if (!e || depth > 32) return e;
    ExprPtr cur = e;
    // Post-order: fold children first so an inline expansion inside a Shl
    // operand has already become a raw Div node.
    switch (cur->kind) {
        case Expr::Kind::Bin: {
            auto l = foldDivRemExpr(cur->lhs, defs, useIdx, stmts, depth + 1);
            auto r = foldDivRemExpr(cur->rhs, defs, useIdx, stmts, depth + 1);
            if (l != cur->lhs || r != cur->rhs) {
                Expr m(*cur);
                m.lhs = std::move(l);
                m.rhs = std::move(r);
                cur = Expr::intern(std::move(m));
            }
            break;
        }
        case Expr::Kind::Un: {
            auto l = foldDivRemExpr(cur->lhs, defs, useIdx, stmts, depth + 1);
            if (l != cur->lhs) {
                Expr m(*cur);
                m.lhs = std::move(l);
                cur = Expr::intern(std::move(m));
            }
            break;
        }
        case Expr::Kind::Select:
        case Expr::Kind::Fma: {
            auto c = foldDivRemExpr(cur->lhs, defs, useIdx, stmts, depth + 1);
            auto t = foldDivRemExpr(cur->rhs, defs, useIdx, stmts, depth + 1);
            auto f = foldDivRemExpr(cur->selElse, defs, useIdx, stmts, depth + 1);
            if (c != cur->lhs || t != cur->rhs || f != cur->selElse) {
                Expr m(*cur);
                m.lhs = std::move(c);
                m.rhs = std::move(t);
                m.selElse = std::move(f);
                cur = Expr::intern(std::move(m));
            }
            break;
        }
        case Expr::Kind::Load: {
            auto a = foldDivRemExpr(cur->lhs, defs, useIdx, stmts, depth + 1);
            if (a != cur->lhs) {
                Expr m(*cur);
                m.lhs = std::move(a);
                cur = Expr::intern(std::move(m));
            }
            break;
        }
        default:
            break;
    }
    // (x + ((x >>s 31) & (d-1))) >>s k  ->  x / d   (shared RulePool rule)
    if (ExprPtr r = ruleSarDivPow2ToDiv(cur, arch)) return r;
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



// Reverse postorder / immediate-dominator helpers for
// foldGuardedElseReturn (the Structurer keeps its own private copies, arch).
std::vector<int> geRpo(const std::vector<std::vector<int>>& adj, int entry,
                         int n, const ArchInfo& /*arch*/) {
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
                         const std::vector<int>& rpo, const ArchInfo& /*arch*/) {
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



// ---------------------------------------------------------------------------
// Constant-store-sequence -> aggregate recovery (constseq.cc, gap #4)
// ---------------------------------------------------------------------------


// recoverFrame promotes word-sized stack slots to pseudo-registers
// 0x100 + byteDepth for byteDepth in [1, FRAME_BUDGET] (see slotReg above).
// Only Assigns to that range can be promoted stores; CSE temps (0x1000+),
// SSA splits (0x2000+), and FP regs (0x4000+) are excluded by the range.
bool isFrameSlotReg(uint32_t r, const ArchInfo& /*arch*/) {
    return r > SLOT_REG_BASE && r <= SLOT_REG_BASE + FRAME_BUDGET;
}

// Folds a store/assign value to a 32-bit constant. The env seeds x0 -> 0
// (the register always reads as zero); every other register must already
// be an Imm/Bin-of-Imms shape — evalConst rejects loads and reg reads.
bool constInitValue(const ExprPtr& e, uint32_t& out, const ArchInfo& arch) {
    std::unordered_map<uint32_t, uint32_t> env;
    env[arch.conv.zeroReg] = 0;
    return evalConst(e, env, out, arch);
}

// One candidate element of a constant-store run. `group` selects the
// ConstInitKind: 0 = slot assign, 1 = register-based store, 2 = absolute
// store. `off` is the unified sort key — the slot dst for group 0, the
// addrBaseOffset byte offset for group 1, the absolute address for group 2.

bool classifyConstStore(const Stmt& s, ConstCand& c, const ArchInfo& arch) {
    if (s.kind == StmtKind::Assign && s.value && isFrameSlotReg(s.dst, arch)) {
        uint32_t v;
        if (!constInitValue(s.value, v, arch)) return false;
        c.group = 0;
        c.off = static_cast<int64_t>(s.dst);
        c.width = 4;
        c.value = v;
        c.dst = s.dst;
        return true;
    }
    if (s.kind == StmtKind::Store && !s.atomic && !s.mask && s.fpSize == 0 && s.addr &&
        s.value && (s.width == 1 || s.width == 2 || s.width == 4)) {
        uint32_t v;
        if (!constInitValue(s.value, v, arch)) return false;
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
bool constCandCompatible(const ConstCand& a, const ConstCand& b, const ArchInfo& /*arch*/) {
    if (a.group != b.group) return false;
    if (a.group == 1) return sameExpr(a.base, b.base);
    return true;
}

// Dominator info over block ids (ids are dense 0..n-1, matching the
// succ-as-index convention used by forwardStoresAcrossBlocks).

ConstDomInfo constDomInfo(const Function& fn, const ArchInfo& arch) {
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
    const std::vector<int> rpo = geRpo(adj, entry, n - 1, arch);
    d.reach.assign(n, 0);
    for (int b : rpo)
        if (b >= 0 && b < n) d.reach[b] = 1;
    d.idom = geDom(pred, entry, rpo, arch);
    d.ok = true;
    return d;
}

bool constDominates(const ConstDomInfo& d, int a, int b, const ArchInfo& /*arch*/) {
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
void collectStmtRegReads(const Stmt& s, std::unordered_set<uint32_t>& reads, const ArchInfo& arch) {
    collectStmtReadsAll(s, reads, arch);
}

void collectTermRegReads(const Terminator& t, std::unordered_set<uint32_t>& reads, const ArchInfo& /*arch*/) {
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
// block included, arch) or sits inside the run block at/after firstStmt. Reads
// in unreachable blocks can never execute and are ignored. Additionally
// each member register must have exactly one definition in the function —
// the run's assign — so no earlier or later write can disagree with the
// initializer.
bool slotRegionSafe(const Function& fn, const ConstDomInfo& dom, int runBlock,
                    size_t firstStmt, const std::vector<uint32_t>& dsts, const ArchInfo& arch) {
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
            if (k < ns) collectStmtRegReads(blk.stmts[k], reads, arch);
            else collectTermRegReads(blk.term, reads, arch);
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
                if (!constDominates(dom, runBlock, r, arch)) return false;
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
                         const ProgramView& elf, int bi,
                         std::vector<ConstCand>& elems,
                         std::vector<ConstInitRegion>& out, const ArchInfo& arch) {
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
            if (!slotRegionSafe(fn, dom, bi, sLo, dsts, arch)) continue;
            region.baseOffset = t.lo;  // smallest member dst (reference)
        }
        out.push_back(std::move(region));
    }
}


}  // namespace detail
}  // namespace dc
