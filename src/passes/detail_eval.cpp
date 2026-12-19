#include "passes_internal.hpp"

namespace dc {
namespace detail {


// Constant evaluator for pure leaf callees. `env` maps register number to
// its known 32-bit value; every RV32 arithmetic/logic/shift/compare op is
// modeled with wraparound semantics, and division follows the RISC-V
// specification for the two overflow/divide-by-zero-adjacent cases that C
// cannot express (INT32_MIN / -1, x / 0, x % 0 all fail the fold instead).
bool evalConst(const ExprPtr& e, const std::unordered_map<uint32_t, uint32_t>& env,
               uint32_t& out, const ArchInfo& /*arch*/) {
    if (!e) return false;
    switch (e->kind) {
        case Expr::Kind::Imm:
            out = static_cast<uint32_t>(e->imm);
            return true;
        case Expr::Kind::Reg: {
            const auto it = env.find(e->reg);
            if (it == env.end()) return false;
            out = it->second;
            return true;
        }
        case Expr::Kind::Ssa:
        case Expr::Kind::Opaque:
        case Expr::Kind::Load:
        case Expr::Kind::FImm:
        case Expr::Kind::Fma:
            return false;
        case Expr::Kind::Un: {
            uint32_t v;
            if (!evalConst(e->lhs, env, v)) return false;
            switch (e->unOp) {
                case UnOp::Neg: out = 0u - v; return true;
                case UnOp::LogNot: out = v == 0 ? 1u : 0u; return true;
                case UnOp::BitNot: out = ~v; return true;
                case UnOp::Clz: {
                    // clz(0) is the operand-domain width; legacy nodes in
                    // this RV32 const-folder count over 32 bits.
                    const unsigned w = countOpWidth(e) ? countOpWidth(e) : 32;
                    if (w > 32) return false;  // this evaluator is u32-only
                    const uint32_t m = w >= 32 ? ~0u : ((1u << w) - 1u);
                    const uint32_t x = v & m;
                    int n = 0;
                    for (int i = static_cast<int>(w) - 1;
                         i >= 0 && !((x >> i) & 1u); --i) ++n;
                    out = static_cast<uint32_t>(n);
                    return true;
                }
                case UnOp::Ctz: {
                    const unsigned w = countOpWidth(e) ? countOpWidth(e) : 32;
                    if (w > 32) return false;
                    const uint32_t m = w >= 32 ? ~0u : ((1u << w) - 1u);
                    const uint32_t x = v & m;
                    int n = 0;
                    for (unsigned i = 0; i < w && !((x >> i) & 1u); ++i) ++n;
                    out = static_cast<uint32_t>(n);
                    return true;
                }
                case UnOp::CPop: {
                    const unsigned w = countOpWidth(e) ? countOpWidth(e) : 32;
                    if (w > 32) return false;
                    const uint32_t m = w >= 32 ? ~0u : ((1u << w) - 1u);
                    uint32_t n = 0;
                    for (uint32_t t = v & m; t; t >>= 1) n += t & 1u;
                    out = n;
                    return true;
                }
                case UnOp::Rev8:
                    out = ((v & 0xffu) << 24) | ((v & 0xff00u) << 8) |
                          ((v >> 8) & 0xff00u) | ((v >> 24) & 0xffu);
                    return true;
                // FP/CSR unops never fold to a 32-bit integer constant.
                default: return false;
            }
            return false;
        }
        case Expr::Kind::Bin: {
            uint32_t a, b;
            if (!evalConst(e->lhs, env, a) || !evalConst(e->rhs, env, b)) return false;
            const uint32_t sh = b & 31;
            switch (e->binOp) {
                case BinOp::Add: out = a + b; return true;
                case BinOp::Sub: out = a - b; return true;
                case BinOp::Mul: out = a * b; return true;
                case BinOp::And: out = a & b; return true;
                case BinOp::Or:  out = a | b; return true;
                case BinOp::Xor: out = a ^ b; return true;
                case BinOp::Shl: out = a << sh; return true;
                case BinOp::Shr: out = a >> sh; return true;
                case BinOp::Sar:
                    out = static_cast<uint32_t>(static_cast<int32_t>(a) >> sh);
                    return true;
                case BinOp::Div:
                    if (b == 0) return false;
                    if (a == 0x80000000u && b == 0xFFFFFFFFu) { out = a; return true; }
                    out = static_cast<uint32_t>(static_cast<int32_t>(a) / static_cast<int32_t>(b));
                    return true;
                case BinOp::DivU:
                    if (b == 0) return false;
                    out = a / b;
                    return true;
                case BinOp::Rem:
                    if (b == 0) return false;
                    if (a == 0x80000000u && b == 0xFFFFFFFFu) { out = 0; return true; }
                    out = static_cast<uint32_t>(static_cast<int32_t>(a) % static_cast<int32_t>(b));
                    return true;
                case BinOp::RemU:
                    if (b == 0) return false;
                    out = a % b;
                    return true;
                case BinOp::MulH:
                    out = static_cast<uint32_t>(
                        (static_cast<int64_t>(static_cast<int32_t>(a)) *
                         static_cast<int64_t>(static_cast<int32_t>(b))) >> 32);
                    return true;
                case BinOp::MulHU:
                    out = static_cast<uint32_t>(
                        (static_cast<uint64_t>(a) * static_cast<uint64_t>(b)) >> 32);
                    return true;
                case BinOp::MulHSU:
                    out = static_cast<uint32_t>(
                        (static_cast<int64_t>(static_cast<int32_t>(a)) *
                         static_cast<int64_t>(static_cast<uint32_t>(b))) >> 32);
                    return true;
                case BinOp::Eq: out = a == b ? 1u : 0u; return true;
                case BinOp::Ne: out = a != b ? 1u : 0u; return true;
                case BinOp::Lt: out = static_cast<int32_t>(a) < static_cast<int32_t>(b) ? 1u : 0u; return true;
                case BinOp::Le: out = static_cast<int32_t>(a) <= static_cast<int32_t>(b) ? 1u : 0u; return true;
                case BinOp::Gt: out = static_cast<int32_t>(a) > static_cast<int32_t>(b) ? 1u : 0u; return true;
                case BinOp::Ge: out = static_cast<int32_t>(a) >= static_cast<int32_t>(b) ? 1u : 0u; return true;
                case BinOp::LtU: out = a < b ? 1u : 0u; return true;
                case BinOp::LeU: out = a <= b ? 1u : 0u; return true;
                case BinOp::GtU: out = a > b ? 1u : 0u; return true;
                case BinOp::GeU: out = a >= b ? 1u : 0u; return true;
                // FP arithmetic/minmax/sign ops never fold to uint32;
                // FP compares could in principle but stay conservative.
                default: return false;
            }
            return false;
        }
        case Expr::Kind::Select: {
            uint32_t c;
            if (!evalConst(e->lhs, env, c)) return false;
            return evalConst(c != 0 ? e->rhs : e->selElse, env, out);
        }
    }
    return false;
}

// Evaluates a pure leaf callee under constant arguments by bounded path
// exploration: every block must contain only assigns and end in
// Jump/CondJump/Return — any store, call, syscall, load, switch, indirect
// jump, or tail call rejects the fold, since removing the call must not
// drop an observable effect or a potentially trapping op. CondJump
// conditions that evaluate to a constant prune to the taken edge; unknown
// conditions explore both. Every reachable return must produce the same
// value, so `if (c) return K; else return K` still folds.
bool evalLeafCall(const Function& callee, const std::vector<ExprPtr>& args,
                  uint32_t& out, const ArchInfo& arch) {
    if (callee.blocks.empty()) return false;
    const size_t n = callee.blocks.size();
    std::unordered_map<Addr, size_t> blkAt;
    for (size_t i = 0; i < n; ++i) blkAt[callee.blocks[i].start] = i;
    for (const auto& b : callee.blocks) {
        for (const auto& s : b.stmts) {
            if (s.kind != StmtKind::Assign || !s.value) return false;
        }
        switch (b.term.kind) {
            case TermKind::Jump:
            case TermKind::Fall:
            case TermKind::Return:
                break;
            case TermKind::CondJump:
                if (!isPure(b.term.cond)) return false;
                break;
            default:
                return false;
        }
    }

    using Env = std::unordered_map<uint32_t, uint32_t>;
    Env seed;
    for (size_t i = 0; i < args.size() && i < 8; ++i) {
        if (!args[i] || args[i]->kind != Expr::Kind::Imm) return false;
        seed[arch.conv.intArgRegAt(static_cast<int>(i))] = static_cast<uint32_t>(args[i]->imm);
    }
    const size_t entry =
        (callee.entry >= 0 && static_cast<size_t>(callee.entry) < n)
            ? static_cast<size_t>(callee.entry)
            : 0;

    struct Frame {
        size_t bi;
        Env env;
    };
    std::vector<Frame> stack;
    stack.push_back({entry, std::move(seed)});
    std::optional<uint32_t> result;
    int steps = 0;
    while (!stack.empty()) {
        // Path cap: diamonds and small loops stay cheap, runaway CFGs bail.
        if (++steps > 512) return false;
        Frame f = std::move(stack.back());
        stack.pop_back();
        const BasicBlock& b = callee.blocks[f.bi];
        Env env = std::move(f.env);
        for (const Stmt& s : b.stmts) {
            uint32_t v;
            if (evalConst(s.value, env, v, arch)) env[s.dst] = v;
            else env.erase(s.dst);
        }
        // Successor frames carry a copy of the post-block environment.
        const auto emit = [&](size_t succBi) {
            stack.push_back({succBi, env});
        };
        switch (b.term.kind) {
            case TermKind::Return: {
                uint32_t v = 0;
                bool ok;
                if (b.term.retVal) {
                    ok = evalConst(b.term.retVal, env, v, arch);
                } else {
                    const auto it = env.find(arch.conv.retReg);
                    ok = it != env.end();
                    if (ok) v = it->second;
                }
                if (!ok) return false;
                if (result && *result != v) return false;
                result = v;
                break;
            }
            case TermKind::Jump:
            case TermKind::Fall: {
                Addr next = b.term.kind == TermKind::Jump ? b.term.target : b.end;
                size_t succ = n;
                if (next && blkAt.count(next)) {
                    succ = blkAt[next];
                } else if (b.term.kind == TermKind::Jump && b.succ.size() == 1 &&
                           b.succ[0] >= 0 && static_cast<size_t>(b.succ[0]) < n) {
                    succ = static_cast<size_t>(b.succ[0]);
                }
                if (succ == n) return false;
                emit(succ);
                break;
            }
            case TermKind::CondJump: {
                const auto tit = blkAt.find(b.term.target);
                const auto fit = blkAt.find(b.term.fallthrough);
                if (tit == blkAt.end() || fit == blkAt.end()) return false;
                uint32_t c = 0;
                if (evalConst(b.term.cond, env, c, arch)) {
                    emit(c != 0 ? tit->second : fit->second);
                } else if (tit->second == fit->second) {
                    emit(tit->second);
                } else {
                    emit(tit->second);
                    emit(fit->second);
                }
                break;
            }
            default:
                return false;
        }
    }
    if (!result) return false;
    out = *result;
    return true;
}

// Simultaneous register substitution: every Reg(r) read is replaced by
// env[r] in one pass, and inserted expressions are NOT rescanned — arg
// expressions may legitimately read caller registers that share numbers
// with callee argument registers.
ExprPtr substRegEnv(const ExprPtr& e,
                    const std::unordered_map<uint32_t, ExprPtr>& env, const ArchInfo& /*arch*/) {
    if (!e) return e;
    if (e->kind == Expr::Kind::Reg) {
        const auto it = env.find(e->reg);
        return it != env.end() ? it->second : e;
    }
    if (e->kind == Expr::Kind::Bin)
        return Expr::makeBin(e->binOp, substRegEnv(e->lhs, env),
                             substRegEnv(e->rhs, env));
    if (e->kind == Expr::Kind::Un)
        return remakeUn(e, substRegEnv(e->lhs, env));
    if (e->kind == Expr::Kind::Load)
        return Expr::makeLoad(substRegEnv(e->lhs, env), e->width, e->signExt, e->fpSize);
    if (e->kind == Expr::Kind::Select)
        return Expr::makeSelect(substRegEnv(e->lhs, env), substRegEnv(e->rhs, env),
                                substRegEnv(e->selElse, env));
    if (e->kind == Expr::Kind::Fma)
        return Expr::makeFma(e->fmaOp, e->width, substRegEnv(e->lhs, env),
                             substRegEnv(e->rhs, env), substRegEnv(e->selElse, env));
    return e;
}

namespace {

using SubstRegEnvMemo = std::unordered_map<const Expr*, ExprPtr>;

// Memoized worker. The memo is valid only for one fixed env: expression
// nodes are immutable and hash-consed, so revisiting a DAG node under the
// same environment must produce the same result. Nullptr results are
// cached too — they are taint facts, not missing entries.
ExprPtr substRegEnvTaintedRec(
    const ExprPtr& e, const std::unordered_map<uint32_t, ExprPtr>& env,
    SubstRegEnvMemo& memo, const ArchInfo& arch) {
    if (!e) return nullptr;
    if (const auto it = memo.find(e.get()); it != memo.end()) return it->second;
    ExprPtr out;
    if (e->kind == Expr::Kind::Reg) {
        const auto it = env.find(e->reg);
        out = it == env.end() ? e : it->second;
    } else if (e->kind == Expr::Kind::Bin) {
        ExprPtr l = substRegEnvTaintedRec(e->lhs, env, memo, arch);
        ExprPtr r = substRegEnvTaintedRec(e->rhs, env, memo, arch);
        out = (l && r) ? Expr::makeBin(e->binOp, l, r) : nullptr;
    } else if (e->kind == Expr::Kind::Un) {
        ExprPtr l = substRegEnvTaintedRec(e->lhs, env, memo, arch);
        out = l ? remakeUn(e, l) : nullptr;
    } else if (e->kind == Expr::Kind::Load) {
        ExprPtr l = substRegEnvTaintedRec(e->lhs, env, memo, arch);
        out = l ? Expr::makeLoad(l, e->width, e->signExt, e->fpSize) : nullptr;
    } else if (e->kind == Expr::Kind::Extract) {
        // v2 IR kinds must recurse too: registers inside SignExt/Extract/
        // Concat/Flag wrappers otherwise never resolve, which is what
        // kept the x86-64 movslq jump-table idiom opaque — the table
        // base register inside SignExt(Extract(Load(base+idx*4)))
        // stayed a bare register and matchTableAddr could not prove
        // the constant base.
        ExprPtr l = substRegEnvTaintedRec(e->lhs, env, memo, arch);
        out = l ? Expr::makeExtract(l, e->loBit, e->bits) : nullptr;
    } else if (e->kind == Expr::Kind::ZeroExt) {
        ExprPtr l = substRegEnvTaintedRec(e->lhs, env, memo, arch);
        out = l ? Expr::makeZeroExt(l, e->bits) : nullptr;
    } else if (e->kind == Expr::Kind::SignExt) {
        ExprPtr l = substRegEnvTaintedRec(e->lhs, env, memo, arch);
        out = l ? Expr::makeSignExt(l, e->bits, e->srcBits) : nullptr;
    } else if (e->kind == Expr::Kind::Concat) {
        ExprPtr l = substRegEnvTaintedRec(e->lhs, env, memo, arch);
        ExprPtr r = substRegEnvTaintedRec(e->rhs, env, memo, arch);
        out = (l && r) ? Expr::makeConcat(l, r, e->concatHiBits,
                                          e->concatLoBits)
                       : nullptr;
    } else if (e->kind == Expr::Kind::Flag) {
        ExprPtr l = substRegEnvTaintedRec(e->lhs, env, memo, arch);
        ExprPtr r = substRegEnvTaintedRec(e->rhs, env, memo, arch);
        out = (l && r) ? Expr::makeFlag(static_cast<FlagOp>(e->auxOp), l, r)
                       : nullptr;
    } else if (e->kind == Expr::Kind::Select) {
        ExprPtr c = substRegEnvTaintedRec(e->lhs, env, memo, arch);
        ExprPtr t = substRegEnvTaintedRec(e->rhs, env, memo, arch);
        ExprPtr el = substRegEnvTaintedRec(e->selElse, env, memo, arch);
        out = (c && t && el) ? Expr::makeSelect(c, t, el) : nullptr;
    } else if (e->kind == Expr::Kind::Fma) {
        ExprPtr a = substRegEnvTaintedRec(e->lhs, env, memo, arch);
        ExprPtr b = substRegEnvTaintedRec(e->rhs, env, memo, arch);
        ExprPtr c = substRegEnvTaintedRec(e->selElse, env, memo, arch);
        out = (a && b && c) ? Expr::makeFma(e->fmaOp, e->width, a, b, c) : nullptr;
    } else {
        out = e;
    }
    // Over-budget composed environments are facts the analysis cannot afford
    // to represent. Taint them out (nullptr = unknown), just like a clobbered
    // or memory-invalidated value; callers already treat that as the
    // conservative answer.
    if (!withinInlineExprBudget(out)) out = nullptr;
    memo.emplace(e.get(), out);
    return out;
}

}  // namespace

// Taint-aware variant of substRegEnv for caller-side environments: an env
// entry of nullptr marks a register clobbered by a call/syscall or holding
// an impure value invalidated by a store. Returns nullptr when the
// expression reads such a register, propagating the taint so the register
// itself becomes unknown.
ExprPtr substRegEnvTainted(
    const ExprPtr& e, const std::unordered_map<uint32_t, ExprPtr>& env, const ArchInfo& arch) {
    SubstRegEnvMemo memo;
    return substRegEnvTaintedRec(e, env, memo, arch);
}

// Builds a register->expr environment from a statement list for tail-call
// argument evaluation. Assigns compose expressions; calls/syscalls clobber
// caller-saved registers (nullptr = unknown); stores, calls, and syscalls
// invalidate impure (load-containing) values since memory may have changed.
std::unordered_map<uint32_t, ExprPtr> exprEnvFromStmts(
    const std::vector<Stmt>& stmts, const ArchInfo& arch) {
    std::unordered_map<uint32_t, ExprPtr> env;
    for (const Stmt& s : stmts) {
        if (s.kind == StmtKind::Call || s.kind == StmtKind::Syscall) {
            for (uint32_t r : arch.regs.intIds())
                if (isCallerSaved(r, arch)) env[r] = nullptr;
            for (uint32_t r : arch.regs.fpIds())
                if (isCallerSaved(r, arch)) env[r] = nullptr;
        }
        if (s.kind != StmtKind::Assign) {
            if (s.kind == StmtKind::Store || s.kind == StmtKind::Call ||
                s.kind == StmtKind::Syscall) {
                for (auto& [r, e] : env)
                    if (e && !isPure(e)) env[r] = nullptr;
            }
            continue;
        }
        if (!s.value) continue;
        env[s.dst] = substRegEnvTainted(s.value, env, arch);
    }
    return env;
}

// Symbolic leaf inlining: a single-block callee of pure assigns ending in
// Return maps argument registers to the call's argument expressions and
// yields the return value's expression. The callee may write any register:
// dsts are reported so the caller can verify each non-a0 destination is
// unobservable after the call (no post-call reads, not live-out, not an
// implicit tail-call argument) — dead scratch writes then drop harmlessly.
// Register reads pass through unchanged, evaluating caller register values
// exactly as the machine would.
bool evalLeafExpr(const Function& callee, const std::vector<ExprPtr>& args,
                  ExprPtr& out, std::set<uint32_t>& dsts, const ArchInfo& arch) {
    if (callee.blocks.size() != 1) return false;
    const BasicBlock& b = callee.blocks[0];
    if (b.term.kind != TermKind::Return) return false;
    std::unordered_map<uint32_t, ExprPtr> env;
    for (size_t i = 0; i < args.size() && i < 8; ++i) {
        if (args[i]) env[arch.conv.intArgRegAt(static_cast<int>(i))] = args[i];
    }
    for (const Stmt& s : b.stmts) {
        if (s.kind != StmtKind::Assign || !s.value || s.dst == arch.conv.zeroReg ||
            !isPure(s.value)) {
            return false;
        }
        env[s.dst] = substRegEnv(s.value, env, arch);
        if (!withinInlineExprBudget(env[s.dst])) return false;
        dsts.insert(s.dst);
    }
    if (b.term.retVal) {
        out = substRegEnv(b.term.retVal, env, arch);
    } else {
        const auto it = env.find(arch.conv.retReg);
        if (it == env.end()) return false;
        out = it->second;
    }
    return out != nullptr && withinInlineExprBudget(out);
}

// Negates a branch condition for path-condition accumulation: comparisons
// flip to their inverse op (cleaner than `!(a < b)`), double negation
// cancels, everything else wraps in `!`.
ExprPtr negatePathCond(const ExprPtr& e, const ArchInfo& /*arch*/) {
    if (e && e->kind == Expr::Kind::Bin && isComparison(e->binOp)) {
        BinOp inv = e->binOp;
        switch (e->binOp) {
            case BinOp::Eq: inv = BinOp::Ne; break;
            case BinOp::Ne: inv = BinOp::Eq; break;
            case BinOp::Lt: inv = BinOp::Ge; break;
            case BinOp::Ge: inv = BinOp::Lt; break;
            case BinOp::Gt: inv = BinOp::Le; break;
            case BinOp::Le: inv = BinOp::Gt; break;
            case BinOp::LtU: inv = BinOp::GeU; break;
            case BinOp::GeU: inv = BinOp::LtU; break;
            case BinOp::GtU: inv = BinOp::LeU; break;
            case BinOp::LeU: inv = BinOp::GtU; break;
            default: break;
        }
        return Expr::makeBin(inv, e->lhs, e->rhs);
    }
    if (e && e->kind == Expr::Kind::Un && e->unOp == UnOp::LogNot) return e->lhs;
    return Expr::makeUn(UnOp::LogNot, e);
}

// Multi-block symbolic leaf inlining: bounded path exploration like
// evalLeafCall, but register environments hold expressions instead of
// constants. Argument registers map to the call's argument expressions;
// unmapped reads pass through as caller register reads (machine semantics).
// Every explored path carries a path condition — the conjunction of branch
// literals deciding it — and each Return yields (pathCond, resultExpr).
// Results merge right-to-left into nested Selects: the paths are exhaustive
// and mutually exclusive, so the final arm needs no condition. Cycles are
// rejected implicitly — a back-edge grows env expressions until the cost
// bound or step cap bails. Any store, call, syscall, load, switch, indirect
// jump, tail call, or impure value rejects the fold, matching evalLeafExpr.
bool evalLeafExprMB(const Function& callee, const std::vector<ExprPtr>& args,
                    ExprPtr& out, std::set<uint32_t>& dsts, const ArchInfo& arch) {
    if (callee.blocks.empty()) return false;
    const size_t n = callee.blocks.size();
    std::unordered_map<Addr, size_t> blkAt;
    for (size_t i = 0; i < n; ++i) blkAt[callee.blocks[i].start] = i;
    for (const auto& b : callee.blocks) {
        for (const auto& s : b.stmts) {
            if (s.kind != StmtKind::Assign || !s.value || s.dst == arch.conv.zeroReg ||
                !isPure(s.value)) {
                return false;
            }
        }
        switch (b.term.kind) {
            case TermKind::Jump:
            case TermKind::Fall:
            case TermKind::Return:
                break;
            case TermKind::CondJump:
                if (!isPure(b.term.cond)) return false;
                break;
            default:
                return false;
        }
    }

    using Env = std::unordered_map<uint32_t, ExprPtr>;
    Env seed;
    for (size_t i = 0; i < args.size() && i < 8; ++i) {
        if (args[i]) seed[arch.conv.intArgRegAt(static_cast<int>(i))] = args[i];
    }
    const size_t entry =
        (callee.entry >= 0 && static_cast<size_t>(callee.entry) < n)
            ? static_cast<size_t>(callee.entry)
            : 0;

    struct Frame {
        size_t bi;
        Env env;
        ExprPtr pc;  // null = unconditional (path condition true)
    };
    std::vector<Frame> stack;
    stack.push_back({entry, seed, nullptr});
    std::vector<std::pair<ExprPtr, ExprPtr>> rets;  // (pathCond, value)
    bool pcDepthBad = false;
    int steps = 0;
    while (!stack.empty()) {
        if (++steps > 512 || rets.size() > 32) return false;
        Frame f = std::move(stack.back());
        stack.pop_back();
        const BasicBlock& b = callee.blocks[f.bi];
        Env env = std::move(f.env);
        bool bad = false;
        for (const Stmt& s : b.stmts) {
            ExprPtr v = substRegEnv(s.value, env, arch);
            if (!v || exprCost(v) > 96 || !withinInlineExprBudget(v)) { bad = true; break; }
            env[s.dst] = v;
            dsts.insert(s.dst);
        }
        if (bad) return false;
        const auto emit = [&](size_t succBi, const ExprPtr& pc) {
            stack.push_back({succBi, env, pc});
        };
        const auto withCond = [&](const ExprPtr& lit) {
            if (!f.pc) {
                if (!withinInlineExprBudget(lit)) pcDepthBad = true;
                return lit;
            }
            if (!lit) return f.pc;
            ExprPtr merged = Expr::makeBin(BinOp::And, f.pc, lit);
            if (!withinInlineExprBudget(merged)) pcDepthBad = true;
            return merged;
        };
        switch (b.term.kind) {
            case TermKind::Return: {
                ExprPtr v;
                if (b.term.retVal) {
                    v = substRegEnv(b.term.retVal, env, arch);
                } else {
                    const auto it = env.find(arch.conv.retReg);
                    if (it == env.end()) return false;
                    v = it->second;
                }
                if (!v || exprCost(v) > 400 || !withinInlineExprBudget(v)) return false;
                rets.push_back({f.pc, v});
                break;
            }
            case TermKind::Jump:
            case TermKind::Fall: {
                const Addr next =
                    b.term.kind == TermKind::Jump ? b.term.target : b.end;
                size_t succ = n;
                if (next && blkAt.count(next)) {
                    succ = blkAt[next];
                } else if (b.term.kind == TermKind::Jump && b.succ.size() == 1 &&
                           b.succ[0] >= 0 && static_cast<size_t>(b.succ[0]) < n) {
                    succ = static_cast<size_t>(b.succ[0]);
                }
                if (succ == n) return false;
                emit(succ, f.pc);
                break;
            }
            case TermKind::CondJump: {
                const auto tit = blkAt.find(b.term.target);
                const auto fit = blkAt.find(b.term.fallthrough);
                if (tit == blkAt.end() || fit == blkAt.end()) return false;
                // The path condition is embedded in the caller's result
                // expression, so it must see the same register→argument
                // substitution as stmt values and retVal — a raw callee
                // `a1` here would leak into the caller as a phantom read.
                ExprPtr cond = substRegEnv(b.term.cond, env, arch);
                if (!cond || exprCost(cond) > 96 || !withinInlineExprBudget(cond)) return false;
                // Constant conditions arrive as Imm (makeBin folds at
                // construction) and prune to the taken edge.
                if (cond->kind == Expr::Kind::Imm) {
                    emit(cond->imm != 0 ? tit->second : fit->second, f.pc);
                } else if (tit->second == fit->second) {
                    emit(tit->second, f.pc);
                } else {
                    const ExprPtr takenPc = withCond(cond);
                    const ExprPtr elsePc = withCond(negatePathCond(cond, arch));
                    if (pcDepthBad) return false;
                    emit(tit->second, takenPc);
                    emit(fit->second, elsePc);
                }
                break;
            }
            default:
                return false;
        }
    }
    if (rets.empty()) return false;
    // Right-to-left merge: the last path's condition is the residual else.
    ExprPtr result = rets.back().second;
    for (int i = static_cast<int>(rets.size()) - 2; i >= 0; --i) {
        result = Expr::makeSelect(rets[i].first ? rets[i].first : Expr::makeImm(1),
                                  rets[i].second, result);
        if (exprCost(result) > 600 || !withinInlineExprBudget(result)) return false;
    }
    out = result;
    return out != nullptr;
}

void propagateEntryConsts(Function& fn, const ArchInfo& arch) {
    if (fn.blocks.empty()) return;
    const int entry =
        (fn.entry >= 0 && fn.entry < static_cast<int>(fn.blocks.size())) ? fn.entry : 0;
    BasicBlock& eb = fn.blocks[entry];

    std::unordered_map<uint32_t, int> defs;
    bool hasClobber = false;
    for (const auto& b : fn.blocks) {
        for (const auto& s : b.stmts) {
            if (s.kind == StmtKind::Assign) ++defs[s.dst];
            if (s.kind == StmtKind::Call || s.kind == StmtKind::Syscall) hasClobber = true;
        }
    }

    struct Cand {
        uint32_t reg;
        uint32_t val;
        int stmtIdx;
    };
    std::vector<Cand> cands;
    std::unordered_map<uint32_t, uint32_t> env;
    for (int i = 0; i < static_cast<int>(eb.stmts.size()); ++i) {
        const Stmt& s = eb.stmts[i];
        if (s.kind == StmtKind::Call || s.kind == StmtKind::Syscall) {
            // A clobber invalidates every caller-saved env entry: later
            // assigns can no longer assume those registers held constants.
            for (uint32_t r : arch.regs.intIds())
                if (isCallerSaved(r, arch)) env.erase(r);
            continue;
        }
        if (s.kind != StmtKind::Assign || s.dst == arch.conv.zeroReg || s.dst == arch.conv.stackPointer ||
            s.dst == arch.conv.linkRegister)
            continue;
        const auto it = defs.find(s.dst);
        if (it == defs.end() || it->second != 1) continue;
        uint32_t v;
        if (!evalConst(s.value, env, v, arch)) continue;
        env[s.dst] = v;  // later entry assigns may chain off this constant
        if (s.dst >= arch.conv.retReg && s.dst < arch.conv.retReg + 8) continue;
        if (hasClobber && isCallerSaved(s.dst, arch)) continue;
        cands.push_back({s.dst, v, i});
    }
    if (cands.empty()) return;

    for (const Cand& c : cands) {
        const ExprPtr imm = Expr::makeImm(static_cast<int32_t>(c.val));
        for (size_t bi = 0; bi < fn.blocks.size(); ++bi) {
            BasicBlock& b = fn.blocks[bi];
            const int start = static_cast<int>(bi) == entry ? c.stmtIdx + 1 : 0;
            for (int j = start; j < static_cast<int>(b.stmts.size()); ++j)
                replaceStmtRegRead(b.stmts[j], c.reg, imm, arch);
            replaceTermRegRead(b.term, c.reg, imm, arch);
        }
    }
}



// Set-valued constant environment for multi-target call resolution. Each
// register maps to the sorted set of values it may hold on some incoming
// path; absence means unconstrained (the analysis top). Joins union the
// sets, so a register defined as &f on one arm and &g on another carries
// {f, g} into the merge — generalizing the old must-single-constant env,
// which is exactly the size-1 case. Sets are capped: overflow degrades the
// register to unconstrained rather than growing without bound.


// Unions `b` into sorted-unique `a`; false when the union would exceed
// kMaxCallTargetSet — the caller then drops the register to unconstrained.
bool mergeCallTargetSets(CallTargetSet& a, const CallTargetSet& b, const ArchInfo& /*arch*/) {
    CallTargetSet out;
    out.reserve(a.size() + b.size());
    std::set_union(a.begin(), a.end(), b.begin(), b.end(),
                   std::back_inserter(out));
    if (out.size() > kMaxCallTargetSet) return false;
    a = std::move(out);
    return true;
}

// Over-approximates the value set of `e` under `env`: every runtime value
// is guaranteed to be a member of the returned set. Returns false when the
// set cannot be bounded (unconstrained read, load, set overflow). Selects
// with a multi-valued condition union both arms — a superset of the actual
// outcomes, which is the safe direction for target collection.
bool evalCallTargetSet(const ExprPtr& e, const CallTargetEnv& env,
                       CallTargetSet& out, const ArchInfo& arch,
                       const ProgramView* elf,
                       const CallTargetMemEnv* mem) {
    if (!e) return false;
    switch (e->kind) {
        case Expr::Kind::Imm:
            // Address-width truncation: 32-bit targets wrap at 4 GiB,
            // 64-bit targets keep the full immediate.
            out = {maskAddr(static_cast<Addr>(e->imm), arch.addrBits)};
            return true;
        case Expr::Kind::Reg: {
            if (e->reg == arch.conv.zeroReg) {
                out = {0};
                return true;
            }
            const auto it = env.find(e->reg);
            if (it == env.end() || it->second.empty()) return false;
            out = it->second;
            return true;
        }
        case Expr::Kind::Load: {
            // Memory-aware proof (see passes_internal.hpp): singleton
            // constant address only. FP loads are not integer targets and
            // wide vector loads never form code pointers.
            if ((!elf && !mem) || e->fpSize != 0) return false;
            if (e->width == 0 || e->width > 8) return false;
            CallTargetSet addrs;
            if (!evalCallTargetSet(e->lhs, env, addrs, arch, elf, mem) ||
                addrs.size() != 1)
                return false;
            const Addr a = addrs[0];
            std::optional<uint64_t> raw;
            if (mem) {
                const auto it = mem->find(a);
                // Exact (addr, width) match only: a narrower/wider read
                // of a written range is not a truncation or shift of the
                // stored may-set (the high bytes could mix written and
                // unwritten content), so it stays unknown.
                if (it != mem->end() && it->second.width == e->width) {
                    if (it->second.vals.empty()) return false;
                    out = it->second.vals;
                    return true;
                }
                // No tracked slot: the bytes still hold whatever the
                // image carried IF the range is immutable — fall through
                // to the read-only image probe. A slot that overlaps but
                // mismatches does NOT veto the image probe: overlapping
                // stores erase the slots they touch (see the transfer),
                // so a surviving mismatch means no recorded write covers
                // this exact range — but a partial overlap does make the
                // image content unreliable, so veto on any overlap.
                for (const auto& [sa, slot] : *mem) {
                    const uint64_t slo = sa, shi = sa + slot.width;
                    const uint64_t llo = a, lhi = a + static_cast<uint64_t>(e->width);
                    if (slo < lhi && llo < shi) return false;
                }
            }
            if (!elf || !elf->isReadOnlyData(a, e->width)) return false;
            const auto bytes = elf->view(a, e->width);
            if (!bytes) return false;
            uint64_t v = 0;
            for (uint32_t i = 0; i < e->width; ++i)
                v |= static_cast<uint64_t>((*bytes)[i]) << (8 * i);
            const uint32_t bits = e->width * 8;
            if (e->signExt && bits < 64 && (v >> (bits - 1)) & 1)
                v |= ~uint64_t{0} << bits;
            out = {maskAddr(static_cast<Addr>(v), arch.addrBits)};
            return true;
        }
        case Expr::Kind::Select: {
            // The result is always one of the two arms, so an unproven or
            // multi-valued condition still yields the union of the arm
            // sets; only a proven singleton condition selects one arm.
            CallTargetSet cond;
            if (evalCallTargetSet(e->lhs, env, cond, arch, elf, mem) &&
                cond.size() == 1)
                return evalCallTargetSet(cond[0] != 0 ? e->rhs : e->selElse,
                                         env, out, arch, elf, mem);
            CallTargetSet thenSet, elseSet;
            if (!evalCallTargetSet(e->rhs, env, thenSet, arch, elf, mem) ||
                !evalCallTargetSet(e->selElse, env, elseSet, arch, elf, mem))
                return false;
            out = std::move(thenSet);
            return mergeCallTargetSets(out, elseSet, arch);
        }
        default:
            break;
    }
    // Bin/Un and the remaining kinds: provable only when every register
    // read is a known singleton, reducing the expression to evalConst.
    std::unordered_set<uint32_t> reads;
    collectReads(e, reads);
    std::unordered_map<uint32_t, uint32_t> scalar;
    for (uint32_t r : reads) {
        if (r == arch.conv.zeroReg) {
            scalar[r] = 0;
            continue;
        }
        const auto it = env.find(r);
        if (it == env.end() || it->second.size() != 1) return false;
        // evalConst below is a 32-bit evaluator: on 64-bit targets a
        // wider singleton would truncate into a wrong (not merely
        // imprecise) value set, so reject instead.
        if (arch.addrBits > 32 && it->second[0] > 0xFFFFFFFFull) return false;
        scalar[r] = static_cast<uint32_t>(it->second[0]);
    }
    uint32_t v;
    if (!evalConst(e, scalar, v, arch)) return false;
    // Same width caveat: a 64-bit add/sub/mul can carry past 32 bits
    // where the evaluator wraps, so only 32-bit targets may fold Bin/Un
    // shapes through evalConst.
    if (arch.addrBits > 32) return false;
    out = {v};
    return true;
}

// Mask-bounded index proof for table-mediated calls: `x & m` provably
// lands in [0, m] for any x — the result's set bits are a subset of m's,
// so it can never exceed m — giving an inclusive slot range with no
// dominating range check required. Returns the mask when `e` has that
// shape (exactly one Imm side, 0 <= m <= 1023).
bool callTableMaskBound(const ExprPtr& e, int64_t& m, const ArchInfo& /*arch*/) {
    if (!e || e->kind != Expr::Kind::Bin || e->binOp != BinOp::And)
        return false;
    const ExprPtr* immSide = nullptr;
    const bool rhsImm = e->rhs && e->rhs->kind == Expr::Kind::Imm;
    const bool lhsImm = e->lhs && e->lhs->kind == Expr::Kind::Imm;
    if (rhsImm && !lhsImm) immSide = &e->rhs;
    else if (lhsImm && !rhsImm) immSide = &e->lhs;
    if (!immSide) return false;
    m = (*immSide)->imm;
    return m >= 0 && m <= 1023;
}

// Reads one little-endian table entry through the image view. ProgramView's
// readU32 helper is word-specific; table entries may be either 32-bit
// offsets/indices or architecture-word absolute pointers.
std::optional<uint64_t> readTableWord(const ProgramView& elf, Addr addr,
                                      uint32_t width) {
    if (width == 0 || width > 8) return std::nullopt;
    const auto bytes = elf.view(addr, width);
    if (!bytes) return std::nullopt;
    uint64_t out = 0;
    for (uint32_t i = 0; i < width; ++i)
        out |= static_cast<uint64_t>((*bytes)[i]) << (8 * i);
    return out;
}

// Table-mediated indirect-call target resolution: when an assignment's
// value is a table load (`*(base + idx*entryBytes)`, or the PIC/offset
// form `anchor + *(base + idx*entryBytes)`) and the index is provably
// bounded — either an
// env-proven value set (constants, merged singletons) or a mask-bounded
// `x & m` index covering [0, m] — every slot in the proven range is read
// and the resulting target set over-approximates the register. Returns
// false (leave the register unconstrained) whenever the index range is
// unproven, any needed slot cannot be read, the slot address would wrap
// the 32-bit space, or the unique target count would exceed
// kMaxCallTargetSet: enumeration is all-or-nothing because a partial set
// would not over-approximate the runtime values.
bool evalTableCallTargets(const ExprPtr& value, const CallTargetEnv& env,
                          const std::unordered_map<uint32_t, ExprPtr>& defs,
                          const ProgramView& elf, CallTargetSet& out, const ArchInfo& arch) {
    // Inline same-block register defs so load chains split across assigns
    // (`t = *(...); u = anchor + t`) and register indices classify.
    const ExprPtr resolved = resolveRegExprs(value, defs);
    TableDispatch td;
    if (!classifyTableTarget(resolved, td, arch)) return false;

    // Proven index candidates: prefer the env's exact value set (covers
    // constants and merged singletons); fall back to the mask range.
    CallTargetSet idxSet;
    int64_t mask = -1;
    const bool haveSet =
        evalCallTargetSet(td.idx, env, idxSet, arch) && !idxSet.empty();
    const bool haveMask = !haveSet && callTableMaskBound(td.idx, mask, arch);
    if (!haveSet && !haveMask) return false;

    CallTargetSet targets;  // sorted unique
    const auto addSlot = [&](Addr idx) -> bool {
        // 64-bit slot address: a `base` near the top of the 32-bit space
        // must not wrap into a readable address (same rule as
        // recoverSwitches).
        const uint64_t entryAddr =
            static_cast<uint64_t>(td.base) +
                           static_cast<uint64_t>(idx) * td.entryBytes;
        // The slot address must fit the image's address space (32-bit
        // tables reject entries past 4 GiB; RV64 allows the full range).
        if (arch.addrBits < 64 && (entryAddr >> arch.addrBits) != 0)
            return false;
        const auto word = readTableWord(elf, entryAddr, td.entryBytes);
        if (!word) return false;
        // Address-width wrap: anchor+entry was machine-word arithmetic.
        uint64_t entry = *word;
        if (td.signEntries && td.entryBytes < 8) {
            const unsigned sb = td.entryBytes * 8;
            if (entry & (1ull << (sb - 1))) entry |= ~0ull << sb;
        }
        const Addr t =
            td.offsetTable
                ? maskAddr(td.anchor + static_cast<Addr>(entry), arch.addrBits)
                : maskAddr(static_cast<Addr>(entry), arch.addrBits);
        const auto it =
            std::lower_bound(targets.begin(), targets.end(), t);
        if (it != targets.end() && *it == t) return true;
        if (targets.size() >= kMaxCallTargetSet) return false;
        targets.insert(it, t);
        return true;
    };

    if (haveSet) {
        for (Addr idx : idxSet)
            if (!addSlot(idx)) return false;
    } else {
        for (int64_t i = 0; i <= mask; ++i)
            if (!addSlot(static_cast<uint32_t>(i))) return false;
    }
    if (targets.empty()) return false;
    out = std::move(targets);
    return true;
}


}  // namespace detail
}  // namespace dc
