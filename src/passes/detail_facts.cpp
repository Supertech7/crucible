#include "passes_internal.hpp"

namespace dc {
namespace detail {

// Entry-block constant propagation, defined below with the const-call
// evaluator: a register with exactly one Assign in the whole function,
// defined in the entry block with a constant value, holds that value at
// every read — the entry block dominates all others, so only earlier
// entry-block statements and the definition's own value are excluded.
// Same-block substitution cannot see these reads when they sit in a
// successor's terminator (e.g. `t1 = 1` feeding a loop header's
// condition). Caller-saved registers are skipped when the function
// contains a call/syscall clobber, and a0..a7 are skipped outright: tail
// calls and function-leaving branches read them implicitly, and an erased
// assign would leave the ABI register unwritten.

// Redundant load elimination (intra-block): a second load of the same
// address with the same width and sign extension can reuse the first
// load's destination register when no store/call/syscall intervenes and
// neither the address registers nor the result register are redefined.
// Only whole-value loads are recorded, so `x = *p + 1` never claims x
// holds *p.

ExprPtr dedupLoads(const ExprPtr& e, const std::vector<LoadFact>& facts,
                   int depth, const ArchInfo& arch) {
    if (!e || depth > 32) return e;
    if (e->kind == Expr::Kind::Load) {
        for (auto it = facts.rbegin(); it != facts.rend(); ++it)
            if (it->width == e->width && it->signExt == e->signExt &&
                it->fpSize == e->fpSize &&
                sameExpr(it->addr, e->lhs))
                return Expr::makeReg(it->dst);
        return Expr::makeLoad(dedupLoads(e->lhs, facts, depth + 1),
                              e->width, e->signExt, e->fpSize);
    }
    switch (e->kind) {
        case Expr::Kind::Bin:
            return Expr::makeBin(e->binOp, dedupLoads(e->lhs, facts, depth + 1),
                                 dedupLoads(e->rhs, facts, depth + 1));
        case Expr::Kind::Un:
            return Expr::makeUn(e->unOp, dedupLoads(e->lhs, facts, depth + 1));
        case Expr::Kind::Select:
            return Expr::makeSelect(dedupLoads(e->lhs, facts, depth + 1),
                                    dedupLoads(e->rhs, facts, depth + 1),
                                    dedupLoads(e->selElse, facts, depth + 1));
        case Expr::Kind::Fma:
            return Expr::makeFma(e->fmaOp, e->width,
                                 dedupLoads(e->lhs, facts, depth + 1),
                                 dedupLoads(e->rhs, facts, depth + 1),
                                 dedupLoads(e->selElse, facts, depth + 1));
        default:
            return e;
    }
}

void eliminateRedundantLoads(Function& fn, const ArchInfo& arch) {
    for (auto& block : fn.blocks) {
        std::vector<LoadFact> facts;
        const auto killForWrite = [&](uint32_t dst) {
            if (dst == arch.conv.zeroReg) return;
            facts.erase(std::remove_if(facts.begin(), facts.end(),
                                       [&](const LoadFact& f) {
                                           return f.dst == dst ||
                                                  f.addrReads.count(dst) != 0;
                                       }),
                        facts.end());
        };
        for (auto& stmt : block.stmts) {
            // Rewrite reads first: the statement's own writes take effect
            // only after its expressions are evaluated.
            switch (stmt.kind) {
                case StmtKind::Assign:
                    stmt.value = dedupLoads(stmt.value, facts);
                    break;
                case StmtKind::Store:
                    stmt.addr = dedupLoads(stmt.addr, facts);
                    stmt.value = dedupLoads(stmt.value, facts);
                    break;
                case StmtKind::Call:
                    stmt.callee = dedupLoads(stmt.callee, facts);
                    for (auto& arg : stmt.args) arg = dedupLoads(arg, facts);
                    break;
                case StmtKind::Syscall:
                    break;
            }
            switch (stmt.kind) {
                case StmtKind::Assign:
                    killForWrite(stmt.dst);
                    if (stmt.value && stmt.dst != arch.conv.zeroReg &&
                        stmt.value->kind == Expr::Kind::Load) {
                        LoadFact f;
                        f.addr = stmt.value->lhs;
                        f.width = stmt.value->width;
                        f.signExt = stmt.value->signExt;
                        f.fpSize = stmt.value->fpSize;
                        f.dst = stmt.dst;
                        collectReads(f.addr, f.addrReads);
                        facts.push_back(std::move(f));
                    }
                    break;
                case StmtKind::Store:
                case StmtKind::Call:
                case StmtKind::Syscall:
                    facts.clear();  // memory may have changed
                    break;
            }
        }
        block.term.cond = dedupLoads(block.term.cond, facts);
        block.term.targetExpr = dedupLoads(block.term.targetExpr, facts);
        block.term.switchIndex = dedupLoads(block.term.switchIndex, facts);
        block.term.retVal = dedupLoads(block.term.retVal, facts);
        for (auto& arg : block.term.tailArgs) arg = dedupLoads(arg, facts);
    }
}
// Tail-merge identical bare returns: two statement-free `return E` blocks
// (or bare `return`s, which both read a0 implicitly) do exactly the same
// thing, so predecessors of the later one are retargeted to the earliest
// match. This collapses `if (c) { ...; return a0; } return a0;` into
// `if (c) { ...; } return a0;` — the guarded body's exit now reaches the
// same continuation as the unguarded path. Only Jump/CondJump edges can be
// retargeted (Fall successors are positional and IndirectJump arms are
// left alone); partial merges are still sound.
void mergeIdenticalReturns(Function& fn, const ArchInfo& arch) {
    std::vector<int> rets;
    for (const auto& b : fn.blocks)
        if (b.term.kind == TermKind::Return && b.stmts.empty())
            rets.push_back(b.id);
    for (size_t i = 0; i < rets.size(); ++i) {
        BasicBlock& loser = fn.blocks[rets[i]];
        int win = -1;
        for (size_t j = 0; j < i; ++j) {
            const BasicBlock& w = fn.blocks[rets[j]];
            const bool same =
                (!loser.term.retVal && !w.term.retVal) ||
                (loser.term.retVal && w.term.retVal &&
                 sameExpr(loser.term.retVal, w.term.retVal));
            if (same) { win = rets[j]; break; }
        }
        if (win < 0) continue;
        const Addr winStart = fn.blocks[win].start;
        for (auto& p : fn.blocks) {
            Terminator& t = p.term;
            bool hit = false;
            if (t.kind == TermKind::Jump && t.target == loser.start) {
                t.target = winStart;
                hit = true;
            } else if (t.kind == TermKind::CondJump) {
                if (t.target == loser.start) { t.target = winStart; hit = true; }
                if (t.fallthrough == loser.start) {
                    t.fallthrough = winStart;
                    hit = true;
                }
            }
            if (hit)
                for (auto& s : p.succ)
                    if (s == loser.id) s = win;
        }
    }
}


// Arithmetic idiom recovery. Compilers lower signed `x / 2^k` to
// `(x + ((x >> (32-k)) & (2^k-1))) >> k` and small multiplies like `x * 3`
// to `(x << 1) + x`. Both are exact under RV32 wrap-around semantics, so
// rewriting them back is semantics-preserving and far more readable. The
// divide pattern is also matched through a same-block temp
// (`t = x + bias; d = t >> k`) for the multi-use temps inlining keeps.


// The rounding bias of a signed divide-by-2^k: `(x >>s 31) & (2^k-1)`
// replicates the sign into the low k bits (0 for x >= 0, 2^k-1 for x < 0).
// A shift by (32-k) is NOT equivalent for k >= 2 — it extracts the top k
// bits of x, which is nonzero for large positive x. The unmasked logical
// `(u32)x >> 31` yields 0/1, which is only the k == 1 bias.
bool sdivBiasMatch(const ExprPtr& bias, const ExprPtr& x, int64_t k, const ArchInfo& arch) {
    if (!bias || !x || bias->kind != Expr::Kind::Bin) return false;
    const auto isSignX = [&](const ExprPtr& e, bool arith) {
        return e && e->kind == Expr::Kind::Bin &&
               e->binOp == (arith ? BinOp::Sar : BinOp::Shr) &&
               e->lhs && e->rhs && e->rhs->kind == Expr::Kind::Imm &&
               e->rhs->imm == 31 && sameExpr(e->lhs, x);
    };
    if (bias->binOp == BinOp::And && bias->lhs && bias->rhs &&
        bias->rhs->kind == Expr::Kind::Imm && bias->rhs->imm == ((int64_t(1) << k) - 1))
        return isSignX(bias->lhs, true);
    return k == 1 && bias->binOp == BinOp::Shr && isSignX(bias, false);
}

// `x + bias`  ==>  dividend `x` of a signed divide-by-2^k.
bool sdivAddMatch(const ExprPtr& e, ExprPtr& xOut, int64_t k, const ArchInfo& arch) {
    if (!e || e->kind != Expr::Kind::Bin || e->binOp != BinOp::Add ||
        !e->lhs || !e->rhs)
        return false;
    for (int o = 0; o < 2; ++o) {
        const ExprPtr& x = o ? e->rhs : e->lhs;
        const ExprPtr& bias = o ? e->lhs : e->rhs;
        if (sdivBiasMatch(bias, x, k, arch)) {
            xOut = x;
            return true;
        }
    }
    return false;
}

// `(x + bias) >> k` (arithmetic)  ==>  `x / 2^k`  (signed, truncating).
bool sdivPow2Match(const ExprPtr& e, ExprPtr& xOut, int64_t& kOut, const ArchInfo& arch) {
    if (!e || e->kind != Expr::Kind::Bin || e->binOp != BinOp::Sar ||
        !e->rhs || e->rhs->kind != Expr::Kind::Imm)
        return false;
    const int64_t k = e->rhs->imm;
    if (k < 1 || k > 30)
        return false;
    if (!sdivAddMatch(e->lhs, xOut, k)) return false;
    kOut = k;
    return true;
}

// Raw Div node: Expr::makeBin canonicalizes x / 2^k back into the shift
// idiom, which is exactly what this pass is undoing.
ExprPtr makeRawDivPow2(const ExprPtr& x, int64_t k, const ArchInfo& arch) {
    // Expr::intern hash-conses without canonicalizing (unlike makeBin).
    Expr e;
    e.kind = Expr::Kind::Bin;
    e.binOp = BinOp::Div;
    e.lhs = x;
    e.rhs = Expr::makeImm(int64_t(1) << k);
    return Expr::intern(std::move(e));
}

// Defined below with the other liveness helpers.



// Counts Reg(r) occurrences in an expression.
int countRegReads(const ExprPtr& e, uint32_t r, const ArchInfo& arch) {
    if (!e) return 0;
    if (e->kind == Expr::Kind::Reg) return e->reg == r ? 1 : 0;
    int n = countRegReads(e->lhs, r) + countRegReads(e->rhs, r);
    if (e->kind == Expr::Kind::Select || e->kind == Expr::Kind::Fma)
        n += countRegReads(e->selElse, r);
    // Intrinsic children live in `args`, not lhs/rhs/selElse.
    if (e->kind == Expr::Kind::Intrinsic)
        for (const auto& arg : e->args) n += countRegReads(arg, r, arch);
    return n;
}

// Reg reads in a statement's expression positions, in a fixed order shared
// with replaceRegReadStmt so counting and substitution agree.
int countStmtRegReads(const Stmt& stmt, uint32_t r, const ArchInfo& arch) {
    switch (stmt.kind) {
        case StmtKind::Assign: return countRegReads(stmt.value, r, arch);
        case StmtKind::Store: return countRegReads(stmt.addr, r, arch) + countRegReads(stmt.value, r, arch) + countRegReads(stmt.mask, r, arch);
        case StmtKind::Call: {
            int n = countRegReads(stmt.callee, r, arch);
            for (const auto& a : stmt.args) n += countRegReads(a, r, arch);
            return n;
        }
        case StmtKind::Syscall: return 0;
    }
    return 0;
}

// Implicit ABI reads with no expression slot (mirrors countTermRegReads and
// the liveness model): a Syscall consumes a0..a7, and a Call reads the
// a-registers for argument slots its args vector does not cover — including
// null arg exprs, which read their ABI register implicitly.
bool stmtImplicitRegRead(const Stmt& stmt, uint32_t r, const ArchInfo& arch) {
    if (stmt.kind == StmtKind::Syscall)
        return stmt.syscallNum <= 1 && arch.conv.isArgReg(r);
    if (stmt.kind != StmtKind::Call) return false;
    if (arch.conv.isFpArgReg(r)) {
        int fidx = -1;
        if (!arch.conv.fpArgRegIndex(r, fidx)) return false;
        return stmt.fpArgCount >= 0 && fidx < stmt.fpArgCount;
    }
    const int count = stmt.argCount >= 0
        ? std::min(stmt.argCount, static_cast<int>(arch.conv.intArgRegs.size()))
        : static_cast<int>(stmt.args.size());
    int j = -1;
    if (!arch.conv.argRegIndex(r, j) || j >= count) return false;
    return j >= static_cast<int>(stmt.args.size()) || !stmt.args[j];
}

// Replaces every Reg(r) read inside `e` with `repl`, rebuilding parents.
ExprPtr replaceRegReads(const ExprPtr& e, uint32_t r, const ExprPtr& repl, const ArchInfo& arch) {
    if (!e) return e;
    if (e->kind == Expr::Kind::Reg) return e->reg == r ? repl : e;
    if (e->kind == Expr::Kind::Bin)
        return Expr::makeBin(e->binOp, replaceRegReads(e->lhs, r, repl),
                             replaceRegReads(e->rhs, r, repl));
    if (e->kind == Expr::Kind::Un)
        return Expr::makeUn(e->unOp, replaceRegReads(e->lhs, r, repl));
    if (e->kind == Expr::Kind::Load)
        return Expr::makeLoad(replaceRegReads(e->lhs, r, repl), e->width, e->signExt, e->fpSize);
    if (e->kind == Expr::Kind::Select)
        return Expr::makeSelect(replaceRegReads(e->lhs, r, repl),
                                replaceRegReads(e->rhs, r, repl),
                                replaceRegReads(e->selElse, r, repl));
    if (e->kind == Expr::Kind::Fma)
        return Expr::makeFma(e->fmaOp, e->width,
                             replaceRegReads(e->lhs, r, repl),
                             replaceRegReads(e->rhs, r, repl),
                             replaceRegReads(e->selElse, r, repl));
    return e;
}

// Substitutes the single Reg(r) read in a statement's expression positions.
// Precondition: the statement contains exactly one such read.
void replaceStmtRegRead(Stmt& stmt, uint32_t r, const ExprPtr& repl, const ArchInfo& arch) {
    switch (stmt.kind) {
        case StmtKind::Assign: stmt.value = replaceRegReads(stmt.value, r, repl, arch); break;
        case StmtKind::Store:
            stmt.addr = replaceRegReads(stmt.addr, r, repl, arch);
            stmt.value = replaceRegReads(stmt.value, r, repl, arch);
            stmt.mask = replaceRegReads(stmt.mask, r, repl, arch);
            break;
        case StmtKind::Call:
            stmt.callee = replaceRegReads(stmt.callee, r, repl, arch);
            for (auto& a : stmt.args) a = replaceRegReads(a, r, repl, arch);
            break;
        case StmtKind::Syscall: break;
    }
}

void replaceTermRegRead(Terminator& term, uint32_t r, const ExprPtr& repl, const ArchInfo& arch) {
    term.cond = replaceRegReads(term.cond, r, repl, arch);
    term.targetExpr = replaceRegReads(term.targetExpr, r, repl, arch);
    term.retVal = replaceRegReads(term.retVal, r, repl, arch);
    term.switchIndex = replaceRegReads(term.switchIndex, r, repl, arch);
    for (auto& a : term.tailArgs) a = replaceRegReads(a, r, repl, arch);
}

int countTermRegReads(const Terminator& term, uint32_t r, const ArchInfo& arch) {
    int n = countRegReads(term.cond, r, arch) + countRegReads(term.targetExpr, r, arch) +
            countRegReads(term.retVal, r, arch) + countRegReads(term.switchIndex, r, arch);
    for (const auto& a : term.tailArgs) n += countRegReads(a, r, arch);
    // Implicit ABI reads with no expression slot: a bare `return` reads the
    // result register (a0 for integer, fa0 for FP returns — report both),
    // and a tail call (or CondJump marked as a conditional tail call via
    // argCount >= 0) reads the ABI argument registers — or argCount
    // registers when the arity is known, all eight when it is not. FP args
    // read fa0..fa{fpArgCount-1} implicitly.
    if (term.kind == TermKind::Return && !term.retVal &&
        (r == arch.conv.retReg || r == arch.conv.fpRetReg)) ++n;
    const bool tailish = term.kind == TermKind::TailCall ||
        (term.kind == TermKind::CondJump && term.argCount >= 0);
    if (tailish && term.tailArgs.empty()) {
        const int count = term.argCount >= 0 ? std::min(term.argCount, 8) : 8;
        if (r >= arch.conv.retReg && r < arch.conv.retReg + count) ++n;
        const int fcount = term.fpArgCount >= 0 ? std::min(term.fpArgCount, 8) : 0;
        if (r >= arch.conv.fpRetReg && r < arch.conv.fpRetReg + fcount) ++n;
    } else if (tailish && !term.tailArgs.empty()) {
        // Folded integer args are explicit exprs; FP args stay implicit.
        const int fcount = term.fpArgCount >= 0 ? std::min(term.fpArgCount, 8) : 0;
        if (r >= arch.conv.fpRetReg && r < arch.conv.fpRetReg + fcount) ++n;
    }
    return n;
}

// Per-block live-out register sets: registers read on some path after the
// block before being redefined. Models the same read/def scan as
// analyzeSignature — terminator exprs count as reads, assigns and
// call/syscall clobbers as defs.
std::vector<std::set<uint32_t>> liveOutSets(const Function& fn, const ArchInfo& arch) {
    const size_t n = fn.blocks.size();
    std::unordered_set<Addr> blockStarts;
    for (const auto& b : fn.blocks) blockStarts.insert(b.start);
    std::vector<std::set<uint32_t>> use(n), blkDef(n), liveIn(n), liveOut(n);
    for (size_t i = 0; i < n; ++i) {
        std::set<uint32_t> defined;
        const auto noteReads = [&](const ExprPtr& e) {
            std::unordered_set<uint32_t> rs;
            collectReads(e, rs);
            for (uint32_t r : rs) {
                if (!defined.count(r)) use[i].insert(r);
            }
        };
        for (const auto& s : fn.blocks[i].stmts) {
            // ABI-complete reads: Syscall consumes a0..a7 and a Call reads
            // uncovered/null argument slots implicitly — both before the
            // statement's clobbers, so they count as upward-exposed uses.
            std::unordered_set<uint32_t> stmtReads;
            collectStmtReadsAll(s, stmtReads, arch);
            for (uint32_t r : stmtReads) {
                if (!defined.count(r)) use[i].insert(r);
            }
            switch (s.kind) {
                case StmtKind::Assign:
                    defined.insert(s.dst);
                    blkDef[i].insert(s.dst);
                    break;
                case StmtKind::Store:
                    break;
                case StmtKind::Call: {
                    for (uint32_t r : arch.regs.intIds())
                        if (isCallerSaved(r, arch)) defined.insert(r), blkDef[i].insert(r);
                    for (uint32_t r : arch.regs.fpIds())
                        if (isCallerSaved(r, arch)) defined.insert(r), blkDef[i].insert(r);
                    break;
                }
                case StmtKind::Syscall:
                    if (s.syscallNum <= 1) {
                        // Match collectStmtDefs: ecall/ebreak define only
                        // a0..a7 and t0..t6 — not ra or other caller-saved
                        // registers the ABI model doesn't clobber here.
                        for (uint32_t r : arch.conv.intArgRegs)
                            defined.insert(r), blkDef[i].insert(r);
                        for (uint32_t r : arch.conv.scratchRegs)
                            defined.insert(r), blkDef[i].insert(r);
                    }
                    // ecall preserves FP registers (the kernel saves them),
                    // matching collectStmtDefs which leaves them untouched.
                    break;
            }
        }
        const Terminator& t = fn.blocks[i].term;
        for (const ExprPtr& e : {t.cond, t.targetExpr, t.retVal, t.switchIndex})
            noteReads(e);
        for (const auto& a : t.tailArgs) noteReads(a);
        // Implicit ABI reads with no expression slot (see countTermRegReads):
        // a bare `return` reads a0 and fa0 (the result register depends on
        // the function's return type); a tail call / conditional tail call
        // with no folded tailArgs reads a0..a7 (or argCount registers) plus
        // fa0..fa{fpArgCount-1}.
        if (t.kind == TermKind::Return && !t.retVal &&
            (!defined.count(arch.conv.retReg) || !defined.count(arch.conv.fpRetReg))) {
            if (!defined.count(arch.conv.retReg)) use[i].insert(arch.conv.retReg);
            if (!defined.count(arch.conv.fpRetReg)) use[i].insert(arch.conv.fpRetReg);
        }
        if ((t.kind == TermKind::TailCall ||
             (t.kind == TermKind::CondJump && t.tailArgs.empty() &&
              (!blockStarts.count(t.target) || !blockStarts.count(t.fallthrough)))) &&
            t.tailArgs.empty()) {
            const int count = t.argCount >= 0 ? std::min(t.argCount, 8) : 8;
            for (int j = 0; j < count; ++j) {
                const uint32_t r = arch.conv.intArgRegAt(j);
                if (!defined.count(r)) use[i].insert(r);
            }
            const int fcount = t.fpArgCount >= 0 ? std::min(t.fpArgCount, 8) : 0;
            for (int j = 0; j < fcount; ++j) {
                const uint32_t r = arch.conv.fpArgRegAt(static_cast<uint32_t>(j));
                if (!defined.count(r)) use[i].insert(r);
            }
        } else if ((t.kind == TermKind::TailCall ||
                    (t.kind == TermKind::CondJump &&
                     (!blockStarts.count(t.target) ||
                      !blockStarts.count(t.fallthrough)))) &&
                   !t.tailArgs.empty()) {
            // Folded integer args are explicit exprs; FP args stay implicit.
            const int fcount = t.fpArgCount >= 0 ? std::min(t.fpArgCount, 8) : 0;
            for (int j = 0; j < fcount; ++j) {
                const uint32_t r = arch.conv.fpArgRegAt(static_cast<uint32_t>(j));
                if (!defined.count(r)) use[i].insert(r);
            }
        }
    }
    bool changed = true;
    while (changed) {
        changed = false;
        for (size_t i = n; i-- > 0;) {
            liveOut[i].clear();
            for (int succ : fn.blocks[i].succ) {
                if (succ >= 0 && static_cast<size_t>(succ) < n)
                    liveOut[i].insert(liveIn[succ].begin(), liveIn[succ].end());
            }
            std::set<uint32_t> newIn = use[i];
            for (uint32_t r : liveOut[i])
                if (!blkDef[i].count(r)) newIn.insert(r);
            if (newIn != liveIn[i]) {
                liveIn[i] = std::move(newIn);
                changed = true;
            }
        }
    }
    return liveOut;
}

// Post-fixpoint self-referential inlining. `r = E` where E reads r can fold
// into a later same-block use only outside the SSA fixpoint: the Reg(r)
// reads left inside E mean the pre-definition value, which is exactly what
// the emitted C variable holds at the use site provided no redefinition of
// r intervenes — the scan below guarantees that. Inside substituteSsa the
// leftover reads would re-resolve to the same def on the next round.
void inlineSelfRefAssigns(Function& fn, const ArchInfo& arch) {
    const size_t n = fn.blocks.size();
    // A self-ref def may only inline when its register is not live-out —
    // otherwise successor blocks read the same version and the same-block
    // use scan would miss them.
    const auto liveOut = liveOutSets(fn, arch);
    for (size_t bi = 0; bi < n; ++bi) {
        auto& block = fn.blocks[bi];
        auto& stmts = block.stmts;
        for (size_t i = 0; i < stmts.size(); ++i) {
            Stmt& def = stmts[i];
            if (def.kind != StmtKind::Assign || !def.value ||
                !exprReadsReg(def.value, def.dst) || def.dst == arch.conv.stackPointer ||
                def.dst == arch.conv.zeroReg || liveOut[bi].count(def.dst)) {
                continue;
            }
            const uint32_t r = def.dst;
            const ExprPtr sub = def.value;
            const bool impure = !isPure(sub);
            // Operand registers E reads (other than r itself) must be
            // unchanged between the def and the use.
            std::unordered_set<uint32_t> operands;
            collectReads(sub, operands);
            operands.erase(r);
            // Scan forward until r's version dies: reads inside a redefining
            // stmt's value still belong to the old version; a call/syscall
            // clobbering r ends it; the terminator is the last chance.
            int uses = 0;
            for (size_t j = i + 1; j <= stmts.size(); ++j) {
                if (j == stmts.size()) {
                    uses += countTermRegReads(block.term, r, arch);
                    break;
                }
                const Stmt& s = stmts[j];
                uses += countStmtRegReads(s, r, arch);
                // Implicit ABI reads (syscall a0..a7, uncovered call arg
                // slots) observe r but have no expression slot to substitute
                // — folding would erase the def and leave them stale.
                if (stmtImplicitRegRead(s, r, arch)) uses = 2;
                if (uses > 1) break;
                if (s.kind == StmtKind::Assign && s.dst == r) break;
                if ((s.kind == StmtKind::Call || s.kind == StmtKind::Syscall) &&
                    isCallerSaved(r, arch)) {
                    break;
                }
            }
            if (uses != 1) continue;
            // Locate the use: the first stmt after i still holding a Reg(r)
            // read, or the terminator when none do.
            size_t j = i + 1;
            for (; j < stmts.size(); ++j) {
                if (countStmtRegReads(stmts[j], r, arch) > 0) break;
            }
            const bool inTerm = j == stmts.size();
            const size_t betweenEnd = inTerm ? stmts.size() : j;
            // Operand safety: nothing strictly between def and use may
            // redefine an operand, clobber one via call/syscall, or act as
            // a memory barrier for an impure E.
            bool blocked = false;
            for (size_t k = i + 1; k < betweenEnd && !blocked; ++k) {
                const Stmt& s = stmts[k];
                if (s.kind == StmtKind::Assign && operands.count(s.dst)) {
                    blocked = true;
                } else if (s.kind == StmtKind::Call || s.kind == StmtKind::Syscall) {
                    for (uint32_t x : operands) {
                        if (isCallerSaved(x, arch)) { blocked = true; break; }
                    }
                    if (impure) blocked = true;
                } else if (impure && s.kind == StmtKind::Store) {
                    blocked = true;
                }
            }
            if (blocked) continue;
            if (inTerm) {
                // countTermRegReads also counts implicit ABI reads (bare
                // `return` a0, unfolded tail-call arg registers) that
                // replaceTermRegRead cannot rewrite — folding there would
                // erase the def and leave the implicit reader stale.
                int explicitReads =
                    countRegReads(block.term.cond, r, arch) +
                    countRegReads(block.term.targetExpr, r, arch) +
                    countRegReads(block.term.retVal, r, arch) +
                    countRegReads(block.term.switchIndex, r, arch);
                for (const auto& a : block.term.tailArgs)
                    explicitReads += countRegReads(a, r, arch);
                if (explicitReads == 0) continue;
                replaceTermRegRead(block.term, r, sub, arch);
            } else {
                replaceStmtRegRead(stmts[j], r, sub, arch);
            }
            stmts.erase(stmts.begin() + static_cast<long>(i));
            --i;  // rescan the same slot: chains like a=f(a, arch); a=g(a) collapse
        }
    }
}



// Path-sensitive condition folding. Facts are per-register signed
// comparisons `reg <op> imm` (Eq/Ne/Lt/Le/Gt/Ge). A CondJump's taken edge
// contributes its condition, the not-taken edge its negation; a recovered
// switch's case edges contribute `index == case` and the default edge
// `index != case` for every case. Facts are intersected across predecessors
// (must-analysis: a fact survives only when every path agrees), killed by
// redefinition of the register, and call/syscall results kill a0..a7/t-regs
// as modeled by stmtDefs. A CondJump whose condition evaluates definitively
// under the block's exit facts becomes an unconditional Jump.


BinOp negateCmp(BinOp op, const ArchInfo& arch) {
    switch (op) {
        case BinOp::Eq: return BinOp::Ne;
        case BinOp::Ne: return BinOp::Eq;
        case BinOp::Lt: return BinOp::Ge;
        case BinOp::Le: return BinOp::Gt;
        case BinOp::Gt: return BinOp::Le;
        case BinOp::Ge: return BinOp::Lt;
        default: return op;
    }
}

BinOp swapCmp(BinOp op, const ArchInfo& arch) {  // for immediates on the left: x < k  ==  k > x
    switch (op) {
        case BinOp::Lt: return BinOp::Gt;
        case BinOp::Le: return BinOp::Ge;
        case BinOp::Gt: return BinOp::Lt;
        case BinOp::Ge: return BinOp::Le;
        default: return op;
    }
}

bool isSignedCmp(BinOp op, const ArchInfo& arch) {
    return op == BinOp::Eq || op == BinOp::Ne || op == BinOp::Lt ||
           op == BinOp::Le || op == BinOp::Gt || op == BinOp::Ge;
}

// Facts implied by taking (polarity=true) or not taking a branch on `cond`.
void condFacts(const ExprPtr& e, bool polarity,
               std::vector<std::tuple<uint32_t, BinOp, int64_t>>& out, const ArchInfo& arch) {
    if (!e) return;
    if (e->kind == Expr::Kind::Un && e->unOp == UnOp::LogNot) {
        condFacts(e->lhs, !polarity, out);
        return;
    }
    if (e->kind == Expr::Kind::Reg) {  // `if (r)` means r != 0
        if (polarity) out.emplace_back(e->reg, BinOp::Ne, 0);
        else out.emplace_back(e->reg, BinOp::Eq, 0);
        return;
    }
    if (e->kind != Expr::Kind::Bin || !isSignedCmp(e->binOp, arch)) return;
    BinOp op = polarity ? e->binOp : negateCmp(e->binOp, arch);
    const ExprPtr* regSide = nullptr;
    const ExprPtr* immSide = nullptr;
    if (e->lhs->kind == Expr::Kind::Reg && e->rhs->kind == Expr::Kind::Imm) {
        regSide = &e->lhs;
        immSide = &e->rhs;
    } else if (e->lhs->kind == Expr::Kind::Imm && e->rhs->kind == Expr::Kind::Reg) {
        regSide = &e->rhs;
        immSide = &e->lhs;
        op = swapCmp(op, arch);
    } else {
        return;
    }
    out.emplace_back((*regSide)->reg, op, (*immSide)->imm);
}

// Facts contributed by the edge from `term`'s block to successor `succId`.
void edgeFacts(const Terminator& term, int succId,
               const std::unordered_map<Addr, int>& blockAt,
               std::vector<std::tuple<uint32_t, BinOp, int64_t>>& out, const ArchInfo& arch) {
    if (term.kind == TermKind::CondJump) {
        if (blockAt.count(term.target) && blockAt.at(term.target) == succId) {
            condFacts(term.cond, true, out, arch);
        } else if (blockAt.count(term.fallthrough) &&
                   blockAt.at(term.fallthrough) == succId) {
            condFacts(term.cond, false, out, arch);
        }
        return;
    }
    if (term.kind == TermKind::IndirectJump && term.isSwitch &&
        term.switchIndex && term.switchIndex->kind == Expr::Kind::Reg) {
        const uint32_t r = term.switchIndex->reg;
        // Partition case values by whether their target is this successor.
        // A multi-value disjunction (several cases -> one block) cannot be
        // expressed as RegFacts, and a case+default merge must emit Ne facts
        // only for the cases that do NOT reach this successor — emitting Eq
        // per matching case or Ne for all cases produces contradictions
        // that foldPathConditions resolves on the first (wrong) fact.
        std::vector<int64_t> toSucc, notToSucc;
        bool ambiguous = false;
        {
            std::unordered_set<int64_t> seenVals;
            for (const auto& [val, tgt] : term.switchCases) {
                if (!seenVals.insert(val).second) { ambiguous = true; break; }
                auto it = blockAt.find(tgt);
                if (it != blockAt.end() && it->second == succId)
                    toSucc.push_back(val);
                else
                    notToSucc.push_back(val);
            }
        }
        if (ambiguous) return;
        auto dit = blockAt.find(term.switchDefault);
        const bool defToSucc = dit != blockAt.end() && dit->second == succId;
        if (defToSucc) {
            // Edge = matching cases + every non-case value: r is none of
            // the case values that lead elsewhere.
            for (int64_t v : notToSucc) out.emplace_back(r, BinOp::Ne, v);
        } else if (toSucc.size() == 1) {
            out.emplace_back(r, BinOp::Eq, toSucc.front());
        }
        // toSucc.size() > 1 without the default: an inexpressible
        // disjunction — emit no facts rather than a wrong Eq.
    }
}

// Transfer function: kill facts for redefined registers, then add facts
// established by constant assignments. TOP (nullopt) stays TOP.
std::optional<RegFacts> transferFacts(const std::optional<RegFacts>& in,
                                      const BasicBlock& block, const ArchInfo& arch) {
    if (!in) return std::nullopt;
    RegFacts f = *in;
    const auto kill = [&](uint32_t r) { f.erase(r); };
    for (const auto& s : block.stmts) {
        switch (s.kind) {
            case StmtKind::Assign:
                kill(s.dst);
                if (s.value && s.value->kind == Expr::Kind::Imm)
                    f[s.dst].insert({BinOp::Eq, s.value->imm});
                break;
            case StmtKind::Call:
                // A call clobbers every caller-saved register, not just the
                // a0 result — facts about a1..a7/t0..t6/ra must not survive
                // it or foldPathConditions can fold on a stale value.
                for (uint32_t r : arch.regs.intIds())
                    if (isCallerSaved(r, arch)) kill(r);
                break;
            case StmtKind::Syscall:
                if (s.syscallNum <= 1) {
                    for (uint32_t r : arch.conv.intArgRegs) kill(r);
                    for (uint32_t r : arch.conv.scratchRegs)
                        kill(r);
                }
                break;
            case StmtKind::Store:
                break;
        }
    }
    for (auto it = f.begin(); it != f.end();) {
        if (it->second.empty()) it = f.erase(it);
        else ++it;
    }
    return f;
}

// Evaluate `r <op> k` under the known facts for r. Returns 1 true, -1 false,
// 0 unknown.
int evalRegCmp(uint32_t r, BinOp op, int64_t k, const RegFacts& facts, const ArchInfo& arch) {
    const auto it = facts.find(r);
    if (it == facts.end()) return 0;
    const auto& set = it->second;
    // An equality fact decides every comparison outright.
    for (const auto& [fop, fv] : set) {
        if (fop != BinOp::Eq) continue;
        switch (op) {
            case BinOp::Eq: return fv == k ? 1 : -1;
            case BinOp::Ne: return fv != k ? 1 : -1;
            case BinOp::Lt: return fv < k ? 1 : -1;
            case BinOp::Le: return fv <= k ? 1 : -1;
            case BinOp::Gt: return fv > k ? 1 : -1;
            case BinOp::Ge: return fv >= k ? 1 : -1;
            default: return 0;
        }
    }
    // Interval bounds from range facts plus a not-equal set.
    bool hasLo = false, hasHi = false;
    int64_t lo = 0, hi = 0;
    std::set<int64_t> ne;
    for (const auto& [fop, fv] : set) {
        switch (fop) {
            case BinOp::Lt:
                if (!hasHi || fv - 1 < hi) { hi = fv - 1; hasHi = true; }
                break;
            case BinOp::Le:
                if (!hasHi || fv < hi) { hi = fv; hasHi = true; }
                break;
            case BinOp::Gt:
                if (!hasLo || fv + 1 > lo) { lo = fv + 1; hasLo = true; }
                break;
            case BinOp::Ge:
                if (!hasLo || fv > lo) { lo = fv; hasLo = true; }
                break;
            case BinOp::Ne:
                ne.insert(fv);
                break;
            default:
                break;
        }
    }
    const bool below = hasLo && lo > k;   // r > k certainly
    const bool above = hasHi && hi < k;   // r < k certainly... (strict side)
    const bool atBest = hasLo && hasHi && lo == hi;  // r is a single value
    switch (op) {
        case BinOp::Lt:
            if (hasHi && hi < k) return 1;
            if (hasLo && lo >= k) return -1;
            return 0;
        case BinOp::Le:
            if (hasHi && hi <= k) return 1;
            if (hasLo && lo > k) return -1;
            return 0;
        case BinOp::Gt:
            if (hasLo && lo > k) return 1;
            if (hasHi && hi <= k) return -1;
            return 0;
        case BinOp::Ge:
            if (hasLo && lo >= k) return 1;
            if (hasHi && hi < k) return -1;
            return 0;
        case BinOp::Eq:
            if (atBest) return lo == k ? 1 : -1;
            if (ne.count(k)) return -1;
            if (below || above) return -1;
            return 0;
        case BinOp::Ne:
            if (ne.count(k)) return 1;
            if (atBest) return lo == k ? -1 : 1;
            if (below || above) return 1;
            return 0;
        default:
            return 0;
    }
}

// Boolean-shaped expressions: comparisons and negations thereof — the only
// shapes whose truth value is a clean 0/1.
bool isBoolExpr(const ExprPtr& e, const ArchInfo& arch) {
    if (!e) return false;
    if (e->kind == Expr::Kind::Un && e->unOp == UnOp::LogNot) return isBoolExpr(e->lhs, arch);
    return e->kind == Expr::Kind::Bin && isSignedCmp(e->binOp, arch);
}

bool syscallClobbers(uint32_t r, const ArchInfo& arch) {
    return arch.conv.isArgReg(r) || arch.conv.isScratchReg(r);
}


// Evaluate a register's boolean value through its latest same-block pure
// boolean def (`t = a < b; ...; if (t != 0)`), provided nothing the def
// reads was redefined before the terminator. Returns 1/0/-1 or 0 unknown.
int evalLocalBoolDef(uint32_t reg, const BasicBlock& b, const RegFacts& facts,
                     int depth, const ArchInfo& arch) {
    for (int i = static_cast<int>(b.stmts.size()) - 1; i >= 0; --i) {
        const Stmt& s = b.stmts[i];
        const bool defines =
            (s.kind == StmtKind::Assign && s.dst == reg) ||
            (s.kind == StmtKind::Call && reg == arch.conv.retReg) ||
            (s.kind == StmtKind::Syscall && s.syscallNum <= 1 && syscallClobbers(reg, arch));
        if (!defines) continue;
        if (s.kind != StmtKind::Assign || !s.value || !isPure(s.value) ||
            !isBoolExpr(s.value, arch))
            return 0;
        std::unordered_set<uint32_t> reads;
        collectReads(s.value, reads);
        for (int j = i + 1; j < static_cast<int>(b.stmts.size()); ++j) {
            const Stmt& t = b.stmts[j];
            if (t.kind == StmtKind::Assign && reads.count(t.dst)) return 0;
            // A call clobbers every caller-saved register the def reads —
            // not just a0 (the result register).
            if (t.kind == StmtKind::Call) {
                for (uint32_t r2 : reads)
                    if (arch.regs.isInt(r2) && arch.conv.isCallerSaved(r2)) return 0;
            }
            if (t.kind == StmtKind::Syscall && t.syscallNum <= 1) {
                for (uint32_t r2 : reads)
                    if (syscallClobbers(r2, arch)) return 0;
            }
        }
        return evalBoolExpr(s.value, b, facts, depth + 1, arch);
    }
    return 0;
}

// Three-valued boolean evaluation under facts. Comparisons on plain
// reg-vs-imm operands consult the fact set; a `reg != 0` / bare `reg` read
// whose facts are silent resolves through evalLocalBoolDef.
int evalBoolExpr(const ExprPtr& e, const BasicBlock& b, const RegFacts& facts,
                 int depth, const ArchInfo& arch) {
    if (!e || depth > 12) return 0;
    if (e->kind == Expr::Kind::Un && e->unOp == UnOp::LogNot) {
        const int r = evalBoolExpr(e->lhs, b, facts, depth + 1);
        return r == 0 ? 0 : -r;
    }
    if (e->kind == Expr::Kind::Imm) return e->imm != 0 ? 1 : -1;
    if (e->kind == Expr::Kind::Reg) {
        const int v = evalRegCmp(e->reg, BinOp::Ne, 0, facts);
        if (v != 0) return v;
        return evalLocalBoolDef(e->reg, b, facts, depth);
    }
    if (e->kind != Expr::Kind::Bin) return 0;
    // `boolExpr != 0` / `boolExpr == 0` over a comparison-shaped operand.
    if ((e->binOp == BinOp::Ne || e->binOp == BinOp::Eq) &&
        e->rhs->kind == Expr::Kind::Imm && e->rhs->imm == 0 &&
        isBoolExpr(e->lhs, arch)) {
        const int v = evalBoolExpr(e->lhs, b, facts, depth + 1);
        if (v == 0) return 0;
        return e->binOp == BinOp::Ne ? v : -v;
    }
    if ((e->binOp == BinOp::Ne || e->binOp == BinOp::Eq) &&
        e->lhs->kind == Expr::Kind::Imm && e->lhs->imm == 0 &&
        isBoolExpr(e->rhs, arch)) {
        const int v = evalBoolExpr(e->rhs, b, facts, depth + 1);
        if (v == 0) return 0;
        return e->binOp == BinOp::Ne ? v : -v;
    }
    if (!isSignedCmp(e->binOp, arch)) return 0;
    // Normalize to (reg, op, imm); reg-vs-0 comparisons may also resolve
    // through a local boolean def when facts are silent.
    if (e->lhs->kind == Expr::Kind::Reg && e->rhs->kind == Expr::Kind::Imm) {
        int v = evalRegCmp(e->lhs->reg, e->binOp, e->rhs->imm, facts);
        if (v == 0 && e->rhs->imm == 0 &&
            (e->binOp == BinOp::Ne || e->binOp == BinOp::Eq)) {
            const int d = evalLocalBoolDef(e->lhs->reg, b, facts, depth);
            if (d != 0) v = e->binOp == BinOp::Ne ? d : -d;
        }
        return v;
    }
    if (e->lhs->kind == Expr::Kind::Imm && e->rhs->kind == Expr::Kind::Reg) {
        const BinOp op = swapCmp(e->binOp, arch);
        int v = evalRegCmp(e->rhs->reg, op, e->lhs->imm, facts);
        if (v == 0 && e->lhs->imm == 0 &&
            (op == BinOp::Ne || op == BinOp::Eq)) {
            const int d = evalLocalBoolDef(e->rhs->reg, b, facts, depth);
            if (d != 0) v = op == BinOp::Ne ? d : -d;
        }
        return v;
    }
    if (e->lhs->kind == Expr::Kind::Imm && e->rhs->kind == Expr::Kind::Imm) {
        const int64_t a = e->lhs->imm, b = e->rhs->imm;
        bool r = false;
        switch (e->binOp) {
            case BinOp::Eq: r = a == b; break;
            case BinOp::Ne: r = a != b; break;
            case BinOp::Lt: r = a < b; break;
            case BinOp::Le: r = a <= b; break;
            case BinOp::Gt: r = a > b; break;
            case BinOp::Ge: r = a >= b; break;
            default: return 0;
        }
        return r ? 1 : -1;
    }
    return 0;
}


}  // namespace detail
}  // namespace dc
