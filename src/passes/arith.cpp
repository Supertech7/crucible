#include "passes_internal.hpp"

#include "dc/smt.hpp"
#include "dc/smt_expr.hpp"

#include <map>
#include <memory>
#include <optional>
#include <unordered_map>
#include <unordered_set>

namespace dc {
using namespace detail;


// ---------------------------------------------------------------------------
// RulePool: priority worklist of pure Expr->Expr rewrite rules.
//
// The traversal is bottom-up with per-call memoization (the Expr DAG is
// hash-consed, so shared subtrees rewrite once). Parents are rebuilt by
// shallow copy + Expr::intern — NEVER through the Expr::makeX factories —
// so a rule's raw result (e.g. a recovered Div node) cannot be
// canonicalized back into the pattern it just escaped. Rules run in
// (priority, registration) order at each node; a fired rule restarts the
// scan at the highest priority, and `fuel` bounds accepted rewrites so
// non-idempotent rule pairs cannot loop forever.
// ---------------------------------------------------------------------------

struct RulePool::RewriteState {
    int fuel = 0;
    std::unordered_map<const Expr*, ExprPtr> memo;
};

void RulePool::addRule(ExprRewriteRule rule) {
    // rules_ stays sorted by (priority, insertion order): insert before the
    // first strictly-higher-priority rule so equal priorities keep FIFO.
    auto it = rules_.begin();
    while (it != rules_.end() && it->priority <= rule.priority) ++it;
    rules_.insert(it, std::move(rule));
}

ExprPtr RulePool::rewrite(const ExprPtr& e, const ArchInfo& arch,
                          int fuel) const {
    RewriteState st;
    st.fuel = fuel;
    return rewriteNode(e, st, 0, arch);
}

ExprPtr RulePool::rewriteNode(const ExprPtr& e, RewriteState& st, int depth,
                              const ArchInfo& arch) const {
    if (!e || depth > kMaxDepth || st.fuel <= 0) return e;
    if (const auto it = st.memo.find(e.get()); it != st.memo.end())
        return it->second;

    const auto child = [&](const ExprPtr& c) {
        return rewriteNode(c, st, depth + 1, arch);
    };

    ExprPtr cur = e;
    ExprPtr l, r, se;
    std::vector<ExprPtr> newArgs;
    bool childrenChanged = false;
    switch (cur->kind) {
        case Expr::Kind::Bin:
            l = child(cur->lhs);
            r = child(cur->rhs);
            childrenChanged = (l != cur->lhs || r != cur->rhs);
            break;
        case Expr::Kind::Un:
        case Expr::Kind::Load:
        case Expr::Kind::Extract:
        case Expr::Kind::ZeroExt:
        case Expr::Kind::SignExt:
            l = child(cur->lhs);
            childrenChanged = (l != cur->lhs);
            break;
        case Expr::Kind::Concat:
        case Expr::Kind::Flag:
            l = child(cur->lhs);
            r = child(cur->rhs);
            childrenChanged = (l != cur->lhs || r != cur->rhs);
            break;
        case Expr::Kind::Select:
        case Expr::Kind::Fma:
            l = child(cur->lhs);
            r = child(cur->rhs);
            se = child(cur->selElse);
            childrenChanged = (l != cur->lhs || r != cur->rhs ||
                               se != cur->selElse);
            break;
        case Expr::Kind::Intrinsic:
            newArgs.reserve(cur->args.size());
            for (const auto& a : cur->args) newArgs.push_back(child(a));
            for (size_t i = 0; i < newArgs.size(); ++i)
                if (newArgs[i] != cur->args[i]) {
                    childrenChanged = true;
                    break;
                }
            break;
        default:
            break;  // Imm/Reg/Ssa/Opaque/FImm: leaves
    }
    if (childrenChanged) {
        Expr m(*cur);
        m.lhs = std::move(l);
        m.rhs = std::move(r);
        m.selElse = std::move(se);
        if (cur->kind == Expr::Kind::Intrinsic) m.args = std::move(newArgs);
        cur = Expr::intern(std::move(m));
    }

    // Rule fixpoint at this node: lowest priority first; a fired rule
    // restarts the scan so higher-priority rules see the new shape.
    for (;;) {
        bool fired = false;
        for (const auto& rule : rules_) {
            if (st.fuel <= 0) break;
            ExprPtr out = rule.apply(cur, arch);
            if (out && out.get() != cur.get()) {
                --st.fuel;
                cur = out;
                fired = true;
                break;
            }
        }
        if (!fired || st.fuel <= 0) break;
    }

    st.memo[e.get()] = cur;
    return cur;
}

// ---------------------------------------------------------------------------
// Migrated fold rules — shared bodies used by defaultRulePool() AND the
// legacy ad-hoc call sites (recoverArithIdioms, foldDivRemExpr) so the two
// paths cannot diverge. Internal (detail) helpers; the pool registers them
// below.
// ---------------------------------------------------------------------------

namespace detail {

// ---- lazy-flag unsigned comparison recovery ----------------------------
//
// x64 branches arrive as boolean algebra over the individual flags of one
// cmp/sub. After SSA propagation the common 64-bit unsigned shape is
//   Or(Flag(CarrySub, a, b), Eq(Sub(a, b), 0))
// (with Sub often canonicalized to Add when b is a negative immediate).
// The first atom is unsigned `<`, the second is equality, so the union is
// unsigned `<=`. These rules are deliberately narrower than the switch
// guard normalizer: they only accept an unwrapped subtraction, where the
// compare and equality domains are the same bitvector width by construction.
// Masked/extracted narrow-width zero tests need a width proof and are left
// for a follow-up rather than guessed. This is intentionally separate from
// normalizeUnsignedGuardCmp: that helper performs guard-specific narrow-width
// wrapper convergence for switch recovery, while these rules are general
// expression-display rewrites and only accept a domain-identical subtraction.

static bool unsignedBorrowOperands(const ExprPtr& e, ExprPtr& a, ExprPtr& b) {
    if (!e) return false;
    if (e->kind == Expr::Kind::Flag &&
        e->auxOp == static_cast<uint32_t>(FlagOp::CarrySub) && e->lhs && e->rhs) {
        a = e->lhs;
        b = e->rhs;
        return true;
    }
    if (e->kind != Expr::Kind::Bin || !e->lhs || !e->rhs) return false;
    // Expr::makeBin canonicalizes comparisons so immediates sit on the
    // right; that can express the original borrow either as a <u b or as
    // b >u a. Normalize both orientations back to the subtraction operands.
    if (e->binOp == BinOp::LtU) {
        a = e->lhs;
        b = e->rhs;
        return true;
    }
    if (e->binOp == BinOp::GtU) {
        a = e->rhs;
        b = e->lhs;
        return true;
    }
    return false;
}

static bool isZeroImm(const ExprPtr& e) {
    return e && e->kind == Expr::Kind::Imm && e->imm == 0;
}

// True when `diff` is the unwrapped modular subtraction `a - b`. The IR
// canonicalizer rewrites subtraction of a negative immediate as addition
// of its negation, so accept that equivalent immediate form too. Positive
// or non-immediate subtrahends remain in direct Sub form.
static bool matchUnwrappedSub(const ExprPtr& diff, const ExprPtr& a,
                              const ExprPtr& b) {
    if (!diff || diff->kind != Expr::Kind::Bin || !a || !b) return false;
    if (diff->binOp == BinOp::Sub && diff->lhs && diff->rhs &&
        sameExpr(diff->lhs, a) && sameExpr(diff->rhs, b))
        return true;
    if (diff->binOp == BinOp::Add && b->kind == Expr::Kind::Imm) {
        const uint64_t bu = static_cast<uint64_t>(b->imm);
        for (int ord = 0; ord < 2; ++ord) {
            const ExprPtr& x = ord ? diff->rhs : diff->lhs;
            const ExprPtr& k = ord ? diff->lhs : diff->rhs;
            if (!x || !k || k->kind != Expr::Kind::Imm || !sameExpr(x, a))
                continue;
            const uint64_t ku = static_cast<uint64_t>(k->imm);
            if (bu + ku == 0) return true;  // mod-2^64 additive inverse
        }
    }
    return false;
}

static bool zeroEqualityOfSub(const ExprPtr& e, const ExprPtr& a,
                              const ExprPtr& b) {
    if (!e || e->kind != Expr::Kind::Bin || e->binOp != BinOp::Eq ||
        !e->lhs || !e->rhs)
        return false;
    const ExprPtr* diff = nullptr;
    if (isZeroImm(e->rhs)) diff = &e->lhs;
    else if (isZeroImm(e->lhs)) diff = &e->rhs;
    return diff && matchUnwrappedSub(*diff, a, b);
}

// `carry_sub(a,b)` is exactly `a <u b` at the enclosing bitvector width.
// Narrow IR values are zero-extended when used at a wider width, so the
// conversion is width-preserving even though the Flag evaluator always
// materializes a machine-word comparison.
ExprPtr ruleCarrySubCompare(const ExprPtr& e, const ArchInfo& arch) {
    (void)arch;
    ExprPtr a, b;
    if (!e || e->kind != Expr::Kind::Flag ||
        e->auxOp != static_cast<uint32_t>(FlagOp::CarrySub))
        return nullptr;
    a = e->lhs;
    b = e->rhs;
    if (!a || !b) return nullptr;
    return Expr::makeBin(BinOp::LtU, a, b);
}

// `(a <u b) | ((a - b) == 0)` ==> `a <=u b`, either operand order.
// The duplicate a/b operands collapse to one evaluation each, so they must
// be pure (the same discipline as the boolean factorization rules).
ExprPtr ruleBorrowOrEqualCompare(const ExprPtr& e, const ArchInfo& arch) {
    (void)arch;
    if (!e || e->kind != Expr::Kind::Bin || e->binOp != BinOp::Or ||
        !e->lhs || !e->rhs)
        return nullptr;
    for (int ord = 0; ord < 2; ++ord) {
        const ExprPtr& bor = ord ? e->rhs : e->lhs;
        const ExprPtr& zf = ord ? e->lhs : e->rhs;
        ExprPtr a, b;
        if (!unsignedBorrowOperands(bor, a, b)) continue;
        if (!zeroEqualityOfSub(zf, a, b)) continue;
        if (!isPure(a) || !isPure(b)) continue;
        return Expr::makeBin(BinOp::LeU, a, b);
    }
    return nullptr;
}

static BinOp invertCmpOp(BinOp op) {
    switch (op) {
        case BinOp::Eq: return BinOp::Ne;
        case BinOp::Ne: return BinOp::Eq;
        case BinOp::Lt: return BinOp::Ge;
        case BinOp::Le: return BinOp::Gt;
        case BinOp::Gt: return BinOp::Le;
        case BinOp::Ge: return BinOp::Lt;
        case BinOp::LtU: return BinOp::GeU;
        case BinOp::LeU: return BinOp::GtU;
        case BinOp::GtU: return BinOp::LeU;
        case BinOp::GeU: return BinOp::LtU;
        default: return op;
    }
}

// RulePool rebuilds parents with raw interning, so the `(cmp) == 0` fold
// inside Expr::makeBin does not re-fire after a child comparison rewrite.
// Keep the same exact boolean inverse available at pool level.
ExprPtr ruleCompareEqZero(const ExprPtr& e, const ArchInfo& arch) {
    (void)arch;
    if (!e || e->kind != Expr::Kind::Bin ||
        (e->binOp != BinOp::Eq && e->binOp != BinOp::Ne) || !e->lhs || !e->rhs)
        return nullptr;
    const ExprPtr* cmp = nullptr;
    if (isZeroImm(e->rhs) && e->lhs->kind == Expr::Kind::Bin &&
        isComparison(e->lhs->binOp)) {
        cmp = &e->lhs;
    } else if (isZeroImm(e->lhs) && e->rhs->kind == Expr::Kind::Bin &&
               isComparison(e->rhs->binOp)) {
        cmp = &e->rhs;
    }
    if (!cmp) return nullptr;
    if (e->binOp == BinOp::Ne) return *cmp;
    return Expr::makeBin(invertCmpOp((*cmp)->binOp), (*cmp)->lhs, (*cmp)->rhs);
}

// Logical negation of a comparison is the exact inverse comparison. The
// emitter's condition tidying often constructs LogNot around the lazy-flag
// Or before the printer can see the recovered comparison; keep this
// display-only inverse in the same pool so `!(a <=u b)` prints as `a >u b`.
ExprPtr ruleLogNotCompare(const ExprPtr& e, const ArchInfo& arch) {
    (void)arch;
    if (!e || e->kind != Expr::Kind::Un || e->unOp != UnOp::LogNot ||
        !e->lhs || e->lhs->kind != Expr::Kind::Bin ||
        !isComparison(e->lhs->binOp))
        return nullptr;
    return Expr::makeBin(invertCmpOp(e->lhs->binOp), e->lhs->lhs, e->lhs->rhs);
}

// `(x << k) + x`  ==>  `x * (2^k + 1)`   (either operand order, k in [1,4]).
// Migrated verbatim from recoverArithIdioms' inline Add match: the
// multiplier 2^k+1 is never a power of two, so Expr::makeBin keeps the Mul.
ExprPtr ruleMulShiftAdd(const ExprPtr& e, const ArchInfo& arch) {
    (void)arch;
    if (!e || e->kind != Expr::Kind::Bin || e->binOp != BinOp::Add)
        return nullptr;
    for (int o = 0; o < 2; ++o) {
        const ExprPtr& s = o ? e->rhs : e->lhs;
        const ExprPtr& x = o ? e->lhs : e->rhs;
        if (x && s && s->kind == Expr::Kind::Bin &&
            s->binOp == BinOp::Shl && s->rhs &&
            s->rhs->kind == Expr::Kind::Imm &&
            s->rhs->imm >= 1 && s->rhs->imm <= 4 && s->lhs &&
            sameExpr(s->lhs, x)) {
            return Expr::makeBin(BinOp::Mul, x,
                Expr::makeImm((int64_t(1) << s->rhs->imm) + 1));
        }
    }
    return nullptr;
}

// `(x + ((x >>s 31) & (2^k - 1))) >>s k`  ==>  raw `Div(x, 2^k)`.
// Migrated verbatim from foldDivRemExpr's matchSarDivPow2 call site; the
// result MUST be a raw Bin node — Expr::makeBin would re-expand x / 2^k
// into the shift idiom this rule exists to undo.
ExprPtr ruleSarDivPow2ToDiv(const ExprPtr& e, const ArchInfo& arch) {
    ExprPtr dividend;
    int k = 0;
    if (!matchSarDivPow2(e, dividend, k, arch)) return nullptr;
    return makeRawBin(BinOp::Div, dividend,
        Expr::makeImm(static_cast<int64_t>(
            static_cast<int32_t>(1u << k))), arch);
}

// `x - ((x /s 2^k) << k)`  ==>  raw `x %s 2^k`.
// This is the inline-quotient half of foldDivRemExpr's rem match: when the
// shifted operand IS a Div node on the same dividend (a raw node this pool
// or makeRawDivPow2 produced — makeBin never leaves Div(x, 2^k) unexpanded),
// no def/use gap check is needed because the quotient is evaluated at the
// use point. Quotients hidden behind a same-block register stay with the
// ad-hoc pass, which resolves them through DivRemDef. The result MUST be a
// raw Rem node — Expr::makeBin would re-expand x % 2^k into the very
// shift tree this rule exists to undo.
ExprPtr ruleSubDivRemPow2(const ExprPtr& e, const ArchInfo& arch) {
    if (!e || e->kind != Expr::Kind::Bin || e->binOp != BinOp::Sub)
        return nullptr;
    const ExprPtr& shl = e->rhs;
    if (!shl || shl->kind != Expr::Kind::Bin || shl->binOp != BinOp::Shl ||
        !shl->rhs || shl->rhs->kind != Expr::Kind::Imm)
        return nullptr;
    const int64_t k = shl->rhs->imm;
    if (k < 1 || k > 31) return nullptr;
    const ExprPtr& q = shl->lhs;
    if (!q || q->kind != Expr::Kind::Bin || q->binOp != BinOp::Div ||
        !q->lhs || !q->rhs || q->rhs->kind != Expr::Kind::Imm)
        return nullptr;
    const int64_t d = q->rhs->imm;
    if (d < 2 || d > (int64_t{1} << 31) || (d & (d - 1)) != 0) return nullptr;
    int lz = 0;
    while ((d >> lz) > 1) ++lz;
    if (lz != k) return nullptr;
    if (!sameExpr(e->lhs, q->lhs)) return nullptr;
    return makeRawBin(BinOp::Rem, e->lhs, Expr::makeImm(d), arch);
}

// Boolean factorization: `outer(inner(x, a), inner(x, b))`  ==>
// `inner(x, outer(a, b))` for the distributive (outer, inner) pairs
// (Or,And), (And,Or), (Xor,And) and the idempotent reassociations
// (And,And), (Or,Or) — all exact bitwise identities on 32-bit values.
// The common operand x occurs twice in the input and once in the output,
// so it must be pure (the same convention makeBin uses for its
// self-operand folds: dropping a duplicated load would remove a read).
// Children ops must match exactly, so at most one (outer, inner) pair can
// apply at a node; operand-order variants are tried in a fixed order.
ExprPtr ruleBoolFactor(const ExprPtr& e, const ArchInfo& /*arch*/) {
    static const struct { BinOp outer, inner; } kPairs[] = {
        {BinOp::Or, BinOp::And},
        {BinOp::And, BinOp::Or},
        {BinOp::Xor, BinOp::And},
        {BinOp::And, BinOp::And},
        {BinOp::Or, BinOp::Or},
    };
    // Both children must be Bin nodes with the same op, and that op must
    // be a legal `inner` (And or Or — Xor never appears as inner).
    if (!e || e->kind != Expr::Kind::Bin ||
        (e->binOp != BinOp::Or && e->binOp != BinOp::And &&
         e->binOp != BinOp::Xor) ||
        !e->lhs || !e->rhs ||
        e->lhs->kind != Expr::Kind::Bin || e->rhs->kind != Expr::Kind::Bin ||
        e->lhs->binOp != e->rhs->binOp ||
        (e->lhs->binOp != BinOp::And && e->lhs->binOp != BinOp::Or))
        return nullptr;
    for (const auto& p : kPairs) {
        if (e->binOp != p.outer || e->lhs->binOp != p.inner) continue;
        const ExprPtr* lops[2] = {&e->lhs->lhs, &e->lhs->rhs};
        const ExprPtr* rops[2] = {&e->rhs->lhs, &e->rhs->rhs};
        for (int i = 0; i < 2; ++i) {
            for (int j = 0; j < 2; ++j) {
                const ExprPtr& x = *lops[i];
                const ExprPtr& y = *lops[1 - i];
                const ExprPtr& z = *rops[j];
                const ExprPtr& w = *rops[1 - j];
                if (!x || !y || !z || !w) continue;
                if (!sameExpr(x, z) || !isPure(x)) continue;
                return Expr::makeBin(p.inner, x,
                                     Expr::makeBin(p.outer, y, w));
            }
        }
    }
    return nullptr;
}

// `x % x` and `x %u x`  ==>  `0`. RV32M defines remainder-by-zero as the
// dividend, and when x == 0 the dividend is 0 anyway, so the result is
// always 0. Both operand evaluations disappear, so x must be pure.
// (x / x is NOT folded: x == 0 yields quotient -1, not 1.)
ExprPtr ruleRemSelf(const ExprPtr& e, const ArchInfo& arch) {
    (void)arch;
    if (!e || e->kind != Expr::Kind::Bin ||
        (e->binOp != BinOp::Rem && e->binOp != BinOp::RemU))
        return nullptr;
    if (!e->lhs || !e->rhs || !sameExpr(e->lhs, e->rhs) || !isPure(e->lhs))
        return nullptr;
    return Expr::makeImm(0);
}

// Redundant extension pairs: `ZeroExt(ZeroExt(x, a), b)` and
// `SignExt(SignExt(x, a), b)` with b >= a collapse to the single outer
// extension `ZeroExt(x, b)` / `SignExt(x, b)`. Extending x to a bits and
// then to b >= a bits extends x to b bits directly — the intermediate
// width only re-replicates (zero or sign) bits the outer extension
// reproduces anyway. NOT folded: mixed sign/zero pairs (SignExt of a
// zero-extended value reads the inner top bit, which is data, not the
// original sign) and narrowing outers (b < a is not an extension).
// `bits` is the node's target width; a known operand width wider than the
// inner target means the inner node is not a pure extension, so those
// are rejected too. No RV32 producer builds these nodes yet, so the rule
// cannot alter current fixture output.
ExprPtr ruleExtCollapse(const ExprPtr& e, const ArchInfo& arch) {
    (void)arch;
    if (!e || (e->kind != Expr::Kind::ZeroExt &&
               e->kind != Expr::Kind::SignExt))
        return nullptr;
    const ExprPtr& inner = e->lhs;
    if (!inner || inner->kind != e->kind) return nullptr;
    if (e->bits == 0 || inner->bits == 0 || e->bits < inner->bits)
        return nullptr;
    const ExprPtr& x = inner->lhs;
    if (!x) return nullptr;
    if (x->bits != 0 && x->bits > inner->bits) return nullptr;
    return e->kind == Expr::Kind::ZeroExt
               ? Expr::makeZeroExt(x, e->bits)
               : Expr::makeSignExt(x, e->bits, signExtSourceWidth(inner));
}

// ---------------------------------------------------------------------------
// Bit-slice algebra over the IR v2 node kinds (Extract/Concat/ZeroExt/
// SignExt). Like ext_collapse, no RV32 producer builds these nodes, so the
// rules cannot alter current fixture output; they exist so future lifters
// get canonical forms. Every fold preserves the operand's evaluation count
// (concat_extract is the only deduplicating one and gates on isPure).
// ---------------------------------------------------------------------------

// `ZeroExt(x,to)` / `SignExt(x,to)` / `Extract(x,0,w)` where the target
// width equals the operand's declared `bits` is the operand itself.
ExprPtr ruleSliceIdentity(const ExprPtr& e, const ArchInfo& arch) {
    (void)arch;
    if (!e || e->bits == 0 || !e->lhs || e->lhs->bits == 0 ||
        e->bits != e->lhs->bits)
        return nullptr;
    if (e->kind == Expr::Kind::ZeroExt || e->kind == Expr::Kind::SignExt)
        return e->lhs;
    if (e->kind == Expr::Kind::Extract && e->loBit == 0) return e->lhs;
    return nullptr;
}

// `SignExt(ZeroExt(x,a),b)` with b >= a > x->bits  ==>  `ZeroExt(x,b)`.
// A zero-extended value whose source is narrower than the inner target
// has a 0 sign bit at position a-1, so the outer sign extension
// replicates zeros — exactly a zero extension of x to b bits. The mixed
// pair `ZeroExt(SignExt(x,a),b)` is NOT folded: the inner top bit is sign
// data, and clearing it would need an And node, not a single extension.
ExprPtr ruleExtMixed(const ExprPtr& e, const ArchInfo& arch) {
    (void)arch;
    if (!e || e->kind != Expr::Kind::SignExt || e->bits == 0) return nullptr;
    const ExprPtr& inner = e->lhs;
    if (!inner || inner->kind != Expr::Kind::ZeroExt || inner->bits == 0 ||
        e->bits < inner->bits)
        return nullptr;
    const ExprPtr& x = inner->lhs;
    if (!x || x->bits == 0 || x->bits >= inner->bits) return nullptr;
    return Expr::makeZeroExt(x, e->bits);
}

// `Extract(Extract(x, lo1, w1), lo2, w2)`  ==>  `Extract(x, lo1+lo2, w2)`
// when the outer window [lo2, lo2+w2) lies inside the inner window
// (lo2 + w2 <= w1). Bit-slice composition is exact; x occurs once in both
// forms so no purity requirement.
ExprPtr ruleExtractCompose(const ExprPtr& e, const ArchInfo& arch) {
    (void)arch;
    if (!e || e->kind != Expr::Kind::Extract || e->bits == 0) return nullptr;
    const ExprPtr& inner = e->lhs;
    if (!inner || inner->kind != Expr::Kind::Extract || inner->bits == 0)
        return nullptr;
    if (static_cast<int>(e->loBit) + e->bits > inner->bits) return nullptr;
    const int lo = inner->loBit + e->loBit;
    if (lo > 0xffff) return nullptr;
    return Expr::makeExtract(inner->lhs, lo, e->bits);
}

// `Extract(ZeroExt(x,to), lo, w)` / `Extract(SignExt(x,to), lo, w)`
//   ==>  `Extract(x, lo, w)`   when the window [lo, lo+w) lies inside x's
//   own width (lo + w <= x->bits <= to): the extended high bits — zeros
//   for ZeroExt, sign replicas for SignExt — are never read. A ZeroExt
//   window entirely above x->bits reads only zero-filled bits  ==>
//   `0`. Mixed windows and SignExt high windows are rejected.
ExprPtr ruleExtractExt(const ExprPtr& e, const ArchInfo& arch) {
    (void)arch;
    if (!e || e->kind != Expr::Kind::Extract || e->bits == 0) return nullptr;
    const ExprPtr& ext = e->lhs;
    if (!ext || (ext->kind != Expr::Kind::ZeroExt &&
                 ext->kind != Expr::Kind::SignExt) || ext->bits == 0)
        return nullptr;
    const ExprPtr& x = ext->lhs;
    if (!x || x->bits == 0 || x->bits > ext->bits) return nullptr;
    if (static_cast<int>(e->loBit) + e->bits > ext->bits) return nullptr;
    if (static_cast<int>(e->loBit) + e->bits <= x->bits)
        return Expr::makeExtract(x, e->loBit, e->bits);
    if (ext->kind == Expr::Kind::ZeroExt && e->loBit >= x->bits)
        return Expr::makeImm(0);
    return nullptr;
}

// `Concat(Extract(x, hiLo, whi), Extract(x, loLo, wlo))` with adjacent
// windows on the same source (hiLo == loLo + wlo)  ==>  `Extract(x,
// loLo, whi + wlo)`. The two reads of x collapse to one, so x must be
// pure — the same convention as the other deduplicating rules.
ExprPtr ruleConcatExtract(const ExprPtr& e, const ArchInfo& arch) {
    (void)arch;
    if (!e || e->kind != Expr::Kind::Concat) return nullptr;
    const ExprPtr& hi = e->lhs;
    const ExprPtr& lo = e->rhs;
    if (!hi || !lo || hi->kind != Expr::Kind::Extract ||
        lo->kind != Expr::Kind::Extract || hi->bits == 0 || lo->bits == 0)
        return nullptr;
    if (!hi->lhs || !sameExpr(hi->lhs, lo->lhs) || !isPure(hi->lhs))
        return nullptr;
    if (hi->loBit != lo->loBit + lo->bits) return nullptr;
    const int w = hi->bits + lo->bits;
    if (w > 0xffff) return nullptr;
    return Expr::makeExtract(hi->lhs, lo->loBit, w);
}

// ---------------------------------------------------------------------------
// Provable-range mask folding ("possible ones" analysis).
//
// possOnes(e) over-approximates the bit positions that may be 1 in e's
// value inside the arch's value domain: every bit NOT in the returned mask
// is provably 0. It powers folds that are exact only when the range proof
// holds:
//   (x & imm) -> x                     possOnes(x) has no bit outside imm
//   x & domainMask -> x                all-ones mask in the value domain
//   (x & c1) & c2 -> x & (c1 & c2)      constant-mask merge (always exact)
//   ZeroExt(x, w) / Extract(x, 0, w) -> x   when x's ones fit w bits
// Reg/Ssa/Opaque leaves are full-domain and the analysis is
// intra-expression only; it is budget/depth capped, and exhaustion degrades
// to the full domain — losing folds, never correctness. Signedness is
// respected: SignExt is only folded through its own (conservative) rules,
// never rewritten into a ZeroExt or dropped on a zero-range proof.
// ---------------------------------------------------------------------------

namespace {

constexpr int kPossMaxDepth = 96;
constexpr int kPossBudget = 8192;

// Value-domain width in bits. SLEIGH varnodes carry per-operand sizes the
// typeless IR does not record on Reg/Ssa leaves, so unknowns there get the
// full 64-bit domain — only structurally provable folds fire. RV32 wraps
// at 32 bits, RV64/X64/AArch64 at 64.
int possDomainBits(const ArchInfo& arch) {
    if (arch.id == ArchId::SLEIGH || arch.addrBits >= 64) return 64;
    return arch.addrBits > 0 ? arch.addrBits : 32;
}

uint64_t possDomainMask(int bits) {
    return bits >= 64 ? ~uint64_t{0} : ((uint64_t{1} << bits) - 1);
}

// Contiguous low mask covering every bit position at or below v's
// most-significant set bit (v == 0 -> 0): the tightest "value <= v"
// superset expressible as a bitmask.
uint64_t possFill(uint64_t v) {
    v |= v >> 1;
    v |= v >> 2;
    v |= v >> 4;
    v |= v >> 8;
    v |= v >> 16;
    v |= v >> 32;
    return v;
}

uint64_t possWidthMask(int bits) {
    return possDomainMask(bits < 0 ? 0 : bits > 64 ? 64 : bits);
}

uint64_t possOnesImpl(const ExprPtr& e, int dbits, uint64_t domain,
                      std::unordered_map<const Expr*, uint64_t>& memo,
                      int depth, int& budget) {
    if (!e || depth > kPossMaxDepth) return domain;
    if (const auto it = memo.find(e.get()); it != memo.end())
        return it->second;
    if (budget-- <= 0) return domain;
    uint64_t r = domain;
    const auto sub = [&](const ExprPtr& c) {
        return possOnesImpl(c, dbits, domain, memo, depth + 1, budget);
    };
    switch (e->kind) {
        case Expr::Kind::Imm:
        case Expr::Kind::FImm:
            // Raw bit pattern is fully known.
            r = static_cast<uint64_t>(e->imm) & domain;
            break;
        case Expr::Kind::Reg:
        case Expr::Kind::Ssa:
        case Expr::Kind::Opaque:
            break;  // r = domain
        case Expr::Kind::Load:
            // Unsigned sub-word loads provably occupy width*8 bits;
            // sign-extended and FP-typed loads can set every domain bit.
            if (!e->signExt && !e->fpSize && e->width > 0 && e->width < 8)
                r = possWidthMask(static_cast<int>(e->width) * 8) & domain;
            break;
        case Expr::Kind::Bin: {
            const uint64_t l = sub(e->lhs);
            const uint64_t rr = sub(e->rhs);
            switch (e->binOp) {
                case BinOp::And: r = l & rr; break;
                case BinOp::Or:  r = l | rr; break;
                case BinOp::Xor: r = l | rr; break;
                case BinOp::Shl:
                    if (e->rhs->kind == Expr::Kind::Imm) {
                        const int64_t k = e->rhs->imm;
                        r = k <= 0 ? l
                            : k >= dbits ? 0
                                         : (l << k) & domain;
                    } else {
                        r = l == 0 ? 0 : domain;
                    }
                    break;
                case BinOp::Shr:
                    if (e->rhs->kind == Expr::Kind::Imm) {
                        const int64_t k = e->rhs->imm;
                        r = k <= 0 ? l
                            : k >= dbits ? 0
                                         : l >> k;
                    } else {
                        // Union over shift amounts 0..dbits-1: result bit i
                        // is reachable iff some bit >= i of l may be set.
                        r = l ? possFill(l) & domain : 0;
                    }
                    break;
                case BinOp::Sar: {
                    const uint64_t signBit = dbits >= 64
                        ? (uint64_t{1} << 63)
                        : (uint64_t{1} << (dbits - 1));
                    const bool signOpen = (l & signBit) != 0;
                    if (e->rhs->kind == Expr::Kind::Imm) {
                        const int64_t k = e->rhs->imm;
                        if (k <= 0) r = l;
                        else if (k >= dbits) r = signOpen ? domain : 0;
                        else r = signOpen ? domain : (l >> k);
                    } else {
                        r = signOpen ? domain
                                     : (l ? possFill(l) & domain : 0);
                    }
                    break;
                }
                case BinOp::Add: {
                    // Each operand's value is <= its possible-ones mask, so
                    // the sum is <= l + rr; usable only while it stays
                    // inside the domain (no wraparound).
                    if (rr > domain - l) {
                        r = domain;
                    } else {
                        r = possFill(l + rr) & domain;
                    }
                    break;
                }
                case BinOp::Sub:
                    // a - b wraps negative for unknown b; only a
                    // provably-zero subtrahend keeps the minuend's range.
                    r = rr == 0 ? l : domain;
                    break;
                case BinOp::Mul: {
                    // Same bound argument as Add on the unsigned product;
                    // the domain check rejects wraps.
                    if (l != 0 && rr > domain / l) {
                        r = domain;
                    } else {
                        r = possFill(l * rr) & domain;
                    }
                    break;
                }
                default:
                    // Comparisons (int and FP) yield exactly 0/1; every
                    // other op (div/rem/mul-high/clmul/FP arithmetic)
                    // gets the full domain.
                    r = (isComparison(e->binOp) || isFpCompare(e->binOp))
                            ? 1
                            : domain;
                    break;
            }
            break;
        }
        case Expr::Kind::Un: {
            const uint64_t l = sub(e->lhs);
            switch (e->unOp) {
                case UnOp::LogNot: r = 1; break;
                // clz/ctz/cpop results range from 0 through their operand
                // domain width. Values are dense in that interval, so the
                // possible-one mask is every bit below the next power of
                // two above the maximum.
                case UnOp::Clz: case UnOp::Ctz: case UnOp::CPop: {
                    const unsigned w =
                        countOpWidth(e) ? countOpWidth(e) : dbits;
                    uint64_t mask = 0;
                    for (unsigned v = 0; v <= w && v <= 64; ++v)
                        mask |= static_cast<uint64_t>(v);
                    r = mask & domain;
                    break;
                }
                case UnOp::Neg: r = l == 0 ? 0 : domain; break;
                default: r = domain; break;
            }
            break;
        }
        case Expr::Kind::Select:
            // The condition contributes no value bits; either arm may win.
            r = sub(e->rhs) | sub(e->selElse);
            break;
        case Expr::Kind::Extract: {
            const uint64_t l = sub(e->lhs);
            // Boundary correctness: the domain model only tracks bits
            // [0, dbits), but vector pseudo-registers are 128-bit
            // containers and wide loads/concats wider still -- bits at or
            // past dbits genuinely exist and are simply invisible here.
            // Reporting zero for a window touching the boundary claimed
            // those bits were clear, which is exactly backwards for
            // vector extractions: possOnes(Extract(xmm,120,8)) = 0 made
            // the pshufb And(byte,0xF) index mask look redundant to
            // foldRedundantMasks, dropping it and miscompiling mask
            // bytes in [16,127]. A window entirely inside the domain is
            // exact; anything crossing it must over-approximate.
            if (e->loBit + static_cast<int64_t>(e->bits) > dbits &&
                e->lhs && (e->lhs->kind == Expr::Kind::Reg ||
                           e->lhs->kind == Expr::Kind::Ssa ||
                           e->lhs->kind == Expr::Kind::Opaque)) {
                // Leaf containers may be wider than the domain (vector
                // pseudos are 128-bit), so the out-of-domain window bits
                // are genuinely unknowable here. Computed sources, by
                // contrast, ARE domain-width values: their out-of-domain
                // bits are definitionally zero and the exact shift logic
                // below remains correct for them (e.g. scalar bitfield
                // idioms like (x >> 60) & 0xFF keep their precision).
                r = domain;
            } else {
                r = e->loBit >= dbits
                        ? 0
                        : ((l >> e->loBit) & possWidthMask(e->bits)) & domain;
            }
            break;
        }
        case Expr::Kind::Concat: {
            const uint64_t hi = sub(e->lhs);
            const uint64_t lo = sub(e->rhs);
            unsigned loW = concatLoWidth(e);
            if (loW == 0 && e->rhs) loW = e->rhs->bits;  // legacy fallback
            unsigned hiW = concatHiWidth(e);
            if (hiW == 0 && e->bits != 0 && loW != 0 && e->bits > loW)
                hiW = e->bits - loW;
            if (e->bits != 0 && loW != 0 && loW < 64) {
                // Only the lane-width-low bits of each operand participate.
                // This matters after rewrites remove a width-carrying child:
                // the child's broader possible-one bits are outside the
                // concatenated lane, not inside the result.
                const uint64_t hiLane =
                    hiW == 0 ? hi : (hi & possWidthMask(hiW));
                const uint64_t loLane = lo & possWidthMask(loW);
                r = (((hiLane << loW) | loLane) &
                     possWidthMask(e->bits)) & domain;
            } else {
                r = domain;
            }
            break;
        }
        case Expr::Kind::ZeroExt: {
            // Result occupies `bits` low bits; bits above are cleared.
            const uint64_t l = sub(e->lhs);
            r = e->bits == 0 ? l
                : (l & possWidthMask(e->bits)) & domain;
            break;
        }
        case Expr::Kind::SignExt: {
            // Sign-extends from the operand's declared width; without one
            // the sign position is unknown -> full domain. A provably-clear
            // sign bit makes it a plain narrow value.
            const uint64_t l = sub(e->lhs);
            const int sw = signExtSourceWidth(e);
            if (sw <= 0 || sw >= dbits) {
                r = domain;
            } else {
                const uint64_t signBit = uint64_t{1} << (sw - 1);
                r = (l & signBit) ? domain
                                  : (l & possWidthMask(sw)) & domain;
            }
            break;
        }
        case Expr::Kind::Flag:
            r = 1;  // flag ops yield a single 0/1 bit
            break;
        case Expr::Kind::Intrinsic:
        case Expr::Kind::Fma:
        default:
            r = domain;
            break;
    }
    r &= domain;
    memo[e.get()] = r;
    return r;
}

uint64_t possOnes(const ExprPtr& e, const ArchInfo& arch) {
    if (!e) return 0;
    const int dbits = possDomainBits(arch);
    const uint64_t domain = possDomainMask(dbits);
    std::unordered_map<const Expr*, uint64_t> memo;
    int budget = kPossBudget;
    return possOnesImpl(e, dbits, domain, memo, 0, budget);
}

// Splits `base & imm` / `imm & base` into (base, domain-masked imm);
// false unless the node is an And with exactly one immediate side.
bool maskAndParts(const ExprPtr& e, ExprPtr& base, uint64_t& mask,
                  uint64_t domain) {
    if (!e || e->kind != Expr::Kind::Bin || e->binOp != BinOp::And)
        return false;
    if (e->rhs && e->rhs->kind == Expr::Kind::Imm &&
        e->lhs && e->lhs->kind != Expr::Kind::Imm) {
        base = e->lhs;
        mask = static_cast<uint64_t>(e->rhs->imm) & domain;
        return true;
    }
    if (e->lhs && e->lhs->kind == Expr::Kind::Imm &&
        e->rhs && e->rhs->kind != Expr::Kind::Imm) {
        base = e->rhs;
        mask = static_cast<uint64_t>(e->lhs->imm) & domain;
        return true;
    }
    return false;
}

// Sign-extend a dbits-wide mask pattern into the int64 imm convention the
// IR uses (32-bit domains keep values sign-extended from bit 31).
int64_t maskToImm(uint64_t mask, int dbits, uint64_t domain) {
    if (dbits >= 64) return static_cast<int64_t>(mask);
    const uint64_t sign = uint64_t{1} << (dbits - 1);
    return (mask & sign) != 0
               ? static_cast<int64_t>(mask | ~domain)
               : static_cast<int64_t>(mask);
}

}  // namespace

// `x & imm` -> `x` when every possibly-set bit of x lies inside imm;
// `x & domainMask` -> `x`; `(x & c1) & c2` -> `x & (c1 & c2)`.
ExprPtr ruleMaskRange(const ExprPtr& e, const ArchInfo& arch) {
    if (!e || e->kind != Expr::Kind::Bin || e->binOp != BinOp::And)
        return nullptr;
    const int dbits = possDomainBits(arch);
    const uint64_t domain = possDomainMask(dbits);
    ExprPtr base;
    uint64_t mask = 0;
    if (!maskAndParts(e, base, mask, domain)) return nullptr;
    if (mask == domain) return base;
    if (mask == 0) return nullptr;     // x & 0 -> 0 would drop x's eval
    const uint64_t p = possOnes(base, arch);
    if ((p & ~mask) == 0) {
        return base;
    }
    // Constant-mask merge: (x & c1) & c2 == x & (c1 & c2). Reaching here
    // means the outer mask is not fully redundant, so the merge strictly
    // narrows the inner mask (or equals the outer one).
    ExprPtr innerBase;
    uint64_t innerMask = 0;
    if (maskAndParts(base, innerBase, innerMask, domain)) {
        const uint64_t merged = mask & innerMask;
        if (merged != innerMask) {
            return Expr::makeBin(BinOp::And, innerBase,
                                 Expr::makeImm(maskToImm(merged, dbits,
                                                         domain)));
        }
    }
    return nullptr;
}

// `ZeroExt(x, w)` and `Extract(x, 0, w)` -> `x` when x's possible-one bits
// already fit the w-bit slice (or w covers the whole value domain).
// SignExt is deliberately absent: its result depends on the sign bit,
// which a zero-range proof does not settle.
ExprPtr ruleSliceRange(const ExprPtr& e, const ArchInfo& arch) {
    if (!e || !e->lhs) return nullptr;
    int w = 0;
    if (e->kind == Expr::Kind::ZeroExt) {
        w = e->bits;
    } else if (e->kind == Expr::Kind::Extract && e->loBit == 0) {
        w = e->bits;
    } else {
        return nullptr;
    }
    if (w <= 0) return nullptr;
    const int dbits = possDomainBits(arch);
    if (w >= dbits) return e->lhs;  // slice covers the whole domain
    if ((possOnes(e->lhs, arch) & ~possWidthMask(w)) == 0) return e->lhs;
    return nullptr;
}

void rewriteFunctionExprs(Function& fn, const RulePool& pool,
                          const ArchInfo& arch) {
    const auto rw = [&](ExprPtr& e) { e = pool.rewrite(e, arch); };
    for (auto& block : fn.blocks) {
        for (auto& s : block.stmts) {
            switch (s.kind) {
                case StmtKind::Assign:
                    rw(s.value);
                    break;
                case StmtKind::Store:
                    rw(s.addr);
                    rw(s.value);
                    rw(s.mask);
                    break;
                case StmtKind::Call:
                    rw(s.callee);
                    rw(s.cond);
                    for (auto& a : s.args) rw(a);
                    break;
                case StmtKind::Syscall:
                    break;
            }
        }
        Terminator& t = block.term;
        rw(t.cond);
        rw(t.targetExpr);
        rw(t.retVal);
        rw(t.switchIndex);
        for (auto& a : t.tailArgs) rw(a);
    }
}

}  // namespace detail

const RulePool& defaultRulePool() {
    static const RulePool pool = [] {
        RulePool p;
        // Priority order is the fixpoint priority: cheaper/local rewrites
        // first so their results are visible to later rules in the same
        // node scan.
        p.addRule({"mul_shift_add", 10, ruleMulShiftAdd});
        p.addRule({"sub_divrem_pow2", 15, ruleSubDivRemPow2});
        p.addRule({"sar_div_pow2", 20, ruleSarDivPow2ToDiv});
        p.addRule({"bool_factor", 30, ruleBoolFactor});
        p.addRule({"rem_self", 40, ruleRemSelf});
        p.addRule({"ext_collapse", 50, ruleExtCollapse});
        // Bit-slice algebra (IR v2 kinds; no RV32 producers): identity
        // ext/extract first so the composed rules see canonical operands.
        p.addRule({"slice_identity", 55, ruleSliceIdentity});
        p.addRule({"ext_mixed", 56, ruleExtMixed});
        p.addRule({"extract_compose", 57, ruleExtractCompose});
        p.addRule({"extract_ext", 58, ruleExtractExt});
        p.addRule({"concat_extract", 59, ruleConcatExtract});
        return p;
    }();
    return pool;
}


ExprPtr normalizeUnsignedFlagCompareText(const ExprPtr& e, const ArchInfo& arch) {
    // Dedicated display pool. These rules are deliberately NOT in
    // defaultRulePool: canonicalizing lazy flags in the IR makes opaque
    // branch conditions visible to the structurer, where the known
    // tail-duplication/join-consumption artifacts can duplicate large
    // shared regions (observed in __libc_start_main_impl). The rewrite is
    // semantics-preserving and valuable as pseudo-C notation, so emission
    // applies it to a display copy of each expression instead.
    static const RulePool pool = [] {
        RulePool p;
        p.addRule({"carrysub_compare", 5, ruleCarrySubCompare});
        p.addRule({"borrow_or_equal_compare", 6, ruleBorrowOrEqualCompare});
        p.addRule({"compare_eq_zero", 7, ruleCompareEqZero});
        p.addRule({"lognot_compare", 8, ruleLogNotCompare});
        return p;
    }();
    return pool.rewrite(e, arch);
}

void foldRedundantMasks(Function& fn, const ArchInfo& arch) {
    // Dedicated pool: the range rules are emission-prep cleanups, kept out
    // of defaultRulePool so simplifyFunction's fixpoint output is
    // unchanged for passes that pattern-match mask shapes.
    static const RulePool pool = [] {
        RulePool p;
        p.addRule({"mask_range", 70, ruleMaskRange});
        p.addRule({"slice_range", 71, ruleSliceRange});
        return p;
    }();
    rewriteFunctionExprs(fn, pool, arch);
    // Solver-verified equivalence folds share this emit-prep sweep: they
    // only fire on a Z3 UNSAT proof of disequality, so they cannot disturb
    // the CFG/shape work the mask rules above preserve. One pass per
    // function, budgeted inside solverDeobfuscateFunction.
    solverDeobfuscateFunction(fn, arch);
}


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
        const auto rw =
            [&](const auto& self, const ExprPtr& e, int at) -> ExprPtr {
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
                    Expr m(*e);
                    m.lhs = self(self, e->lhs, at);
                    m.rhs = self(self, e->rhs, at);
                    out = Expr::intern(std::move(m));
                    break;
                }
                case Expr::Kind::Un: {
                    Expr m(*e);
                    m.lhs = self(self, e->lhs, at);
                    out = Expr::intern(std::move(m));
                    break;
                }
                case Expr::Kind::Load: {
                    Expr m(*e);
                    m.lhs = self(self, e->lhs, at);
                    out = Expr::intern(std::move(m));
                    break;
                }
                case Expr::Kind::Select:
                case Expr::Kind::Fma: {
                    Expr m(*e);
                    m.lhs = self(self, e->lhs, at);
                    m.rhs = self(self, e->rhs, at);
                    m.selElse = self(self, e->selElse, at);
                    out = Expr::intern(std::move(m));
                    break;
                }
                default:
                    break;
            }
            if (!out || out->kind != Expr::Kind::Bin) return out;
            // `(x << k) + x`  ==>  `x * (2^k + 1)` — shared RulePool rule
            // (detail::ruleMulShiftAdd); kept as a direct call because this
            // traversal already rebuilt the children.
            if (out->binOp == BinOp::Add) {
                if (ExprPtr r = ruleMulShiftAdd(out, arch)) return r;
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
                    stmt.value = rw(rw, stmt.value, i);
                    break;
                case StmtKind::Store:
                    stmt.addr = rw(rw, stmt.addr, i);
                    stmt.value = rw(rw, stmt.value, i);
                    stmt.mask = rw(rw, stmt.mask, i);
                    break;
                case StmtKind::Call:
                    stmt.callee = rw(rw, stmt.callee, i);
                    stmt.cond = rw(rw, stmt.cond, i);
                    for (auto& a : stmt.args) a = rw(rw, a, i);
                    break;
                case StmtKind::Syscall:
                    break;
            }
        }
        Terminator& t = b.term;
        t.cond = rw(rw, t.cond, n);
        t.targetExpr = rw(rw, t.targetExpr, n);
        t.switchIndex = rw(rw, t.switchIndex, n);
        t.retVal = rw(rw, t.retVal, n);
        for (auto& a : t.tailArgs) a = rw(rw, a, n);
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
        if (t.kind == TermKind::Return && !t.retVal && !t.trap) {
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
                    collectReads(s.mask, live);
                    break;
                case StmtKind::Call:
                case StmtKind::Syscall: {
                    // Canonical models: defs clobber first, then ALL reads
                    // count — explicit args plus implicit ABI slots
                    // (uncovered/null call args, syscall a0..a7). Using
                    // collectStmtReadsAll keeps implicit-read-only values
                    // live; collectStmtDefs avoids over-erasing regs the
                    // statement does not actually write (e.g. ra on syscall).
                    std::unordered_set<uint32_t> callDefs;
                    collectStmtDefs(s, callDefs, arch);
                    for (uint32_t r : callDefs) live.erase(r);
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
                    s.mask = foldDivRemExpr(s.mask, defs, i, block.stmts, 0, arch);
                    break;
                case StmtKind::Call:
                    s.callee = foldDivRemExpr(s.callee, defs, i, block.stmts, 0, arch);
                    s.cond = foldDivRemExpr(s.cond, defs, i, block.stmts, 0, arch);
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

// ---------------------------------------------------------------------------
// Solver-verified equivalence folding ("solver deobfuscation").
//
// Generalizes the syntactic MBA identities in mbam.cpp: rather than
// matching one template, this pass asks Z3 whether a complex expression
// is PROVABLY equal to a simpler candidate for every input, and folds
// only on an UNSAT proof of disequality (`a != b` unsatisfiable means
// a == b for all inputs). Sat, Unknown (timeout), and untranslatable
// shapes all keep the original — the pass is honest by construction.
//
// Fragment discipline: a node is eligible only when its ENTIRE subtree
// uses {Imm, Reg, Ssa, Bin, Un, Select} with whitelisted ops. On that
// fragment every node is exactly wordBits(arch) wide, so
// SmtExprTranslator's width model is exact — no Extract/Concat/ext
// nodes means no extension ambiguity, and no Load means no unmodeled
// memory. Reg/Ssa leaves become one fresh solver variable per id.
//
// Two proof modes per node:
//   * UNCONDITIONAL (default): no path condition is asserted, so a
//     proof holds for ALL inputs — the original semantics, unchanged.
//   * PATH-SENSITIVE retry (new, mirrors foldOpaquePredicates): when
//     every unconditional candidate fails (Sat counterexample or
//     Unknown), the pass retries under the PATH CONDITION — the
//     conjunction of the continue-edge polarities of the CondJump
//     guard chain dominating the expression's block, collected by
//     collectGuardChainDeep (the same machinery switch.cpp Attempt D
//     and opaque_predicates use). Soundness: the IR is per-block and an
//     expression only evaluates when its block executes, and every
//     execution reaching the block satisfies the asserted guard
//     polarities — so `path => e == cand` licenses the fold. Off-path
//     executions never reach the node. Path-conditional folds carry
//     no IR provenance mark (there is no per-expression field for
//     one); they are reported only through the shared solver budget
//     accounting, exactly like opaque_predicates' "FOLD-PATH" debug
//     line which likewise has no IR-level trace.
//
// Register-environment discipline (identical to Attempt D /
// opaque_predicates): guard conditions and candidate expressions are
// composed through per-block register environments into CHAIN-ENTRY
// register space before translation, so a Reg leaf denotes the same
// value on both sides of the proof. The per-statement environment is
// maintained incrementally with exprEnvFromStmts' exact semantics, so
// expressions inside a block read the values live at their own
// program point — not the block-exit values opaque_predicates needs
// for terminator conditions.
//
// Honesty rules: only UNSAT counts as proof. A path fold requires
// `path ∧ (e != cand)` UNSAT **and** `path` SAT — the second check
// rejects vacuous (contradictory) guard chains, where every disequality
// would be vacuously UNSAT. Sat means a counterexample execution
// exists; Unknown and untranslatable shapes leave the expression
// untouched. Blocks without a dominating guard chain, irreducible
// CFGs, and untranslatable guard conditions stay unconditional-only.
//
// Memoization is context-keyed: an unconditional result is reused
// everywhere; a path-conditional result is reused ONLY at the same
// program point (same dominating path). Nodes whose children folded
// under a path are themselves path-contaminated — unconditional
// proofs on the rebuilt node would not transfer to the original —
// so their unconditional candidate phase is skipped.
//
// Candidates per node (bounded, simplest-first):
//   * every proper subexpression, smallest first — catches "the whole
//     obfuscated tree equals one of its own leaves/terms", e.g.
//     (x&y)|(~x&y) == y;
//   * left-folded Add and Xor chains over the 3 smallest atoms —
//     catches n-ary linear MBA such as (x^y^z)+2*(...) == x+y+z;
//   * pairwise Add/Sub/Xor/And/Or combos of the 3 smallest atoms —
//     the 2-variable MBA family generalized beyond the mbam templates;
//   * Neg/BitNot wraps of the 3 smallest atoms.
// A candidate is only tried when its node count is strictly below the
// original's; the first UNSAT proof wins.
//
// Budgets, all per Function: one lazily-created SmtSolver reused for
// every check (destroyed with the function sweep), <= kSmtMaxChecks
// check() calls at kSmtTimeoutMs each — unconditional proofs AND
// path-sensitive retries share this single counter, and a path retry
// only starts with at least two checks of headroom (one disequality
// check plus the vacuous-path satisfiability check) — <= kSmtMaxCand
// candidate attempts per node, and nodes must count 8..kSmtMaxNodes
// nodes. On exhaustion the remaining expressions are skipped silently —
// every accepted fold is semantics-preserving, so truncation is sound.
// Typical cost is zero: functions without a qualifying expression never
// create the solver, and blocks without a dominating guard chain never
// pay for path-condition collection.
// ---------------------------------------------------------------------------

// Defined in src/passes/switch.cpp: Attempt D's dominating guard-chain
// collector. It walks CondJump predecessors that share one default-side
// successor and proves (sole-predecessor domination) that every path to
// `dispatch` traverses each guard's continue edge — returning the guards
// outermost-first with the polarity of the edge toward `dispatch`.
// Reused verbatim so the path-sensitive retry below asserts exactly the
// conditions switch recovery and foldOpaquePredicates already rely on,
// with the identical polarity encoding. Returns false on
// irreducible/ambiguous CFGs; callers must then discard any partial
// output and stay unconditional-only.
bool collectGuardChainDeep(Function& fn, BasicBlock& dispatch,
                           const std::unordered_map<Addr, int>& blockAt,
                           std::vector<GuardStep>& guards,
                           Addr& defaultAddr, const ArchInfo& arch);

namespace {

// Per-check solver timeout and per-function check budget.
constexpr unsigned kSmtTimeoutMs = 100;
constexpr int kSmtMaxChecks = 64;
// Complexity gate: below kSmtMinNodes the syntactic rules already own
// the node; above kSmtMaxNodes translation cost dominates any win.
constexpr int kSmtMinNodes = 8;
constexpr int kSmtMaxNodes = 384;
constexpr int kSmtMaxDepth = 64;
constexpr int kSmtSubKeep = 12;    // proper-subexpr candidates kept
constexpr int kSmtAtomKeep = 3;    // atoms for generated combos
constexpr int kSmtMaxCand = 40;    // candidate attempts per node

// Whitelisted BinOps: exactly the set SmtExprTranslator::natBin lowers
// at uniform width with no architecture edge semantics. Div/rem/mul-high/
// clmul/MulHSU/FP ops are excluded on purpose — division corner cases
// (div-by-zero, signed overflow) are where a wrong proof would hurt, and
// MBA deobfuscation does not need them.
bool smtBinOk(BinOp op) {
    switch (op) {
        case BinOp::Add:
        case BinOp::Sub:
        case BinOp::Mul:
        case BinOp::And:
        case BinOp::Or:
        case BinOp::Xor:
        case BinOp::Shl:
        case BinOp::Shr:
        case BinOp::Sar:
        case BinOp::Eq:
        case BinOp::Ne:
        case BinOp::Lt:
        case BinOp::Le:
        case BinOp::Gt:
        case BinOp::Ge:
        case BinOp::LtU:
        case BinOp::LeU:
        case BinOp::GtU:
        case BinOp::GeU:
            return true;
        default:
            return false;
    }
}
bool smtUnOk(UnOp op) {
    return op == UnOp::Neg || op == UnOp::LogNot || op == UnOp::BitNot;
}

// Per-node eligibility for the uniform-width fragment. Select is allowed:
// its arms are word values and its condition lowers through toBool's
// "!= 0" truthiness, which is the machine semantics. Every other kind
// (Load/Opaque/Intrinsic/Fma/FImm/width nodes/Flag/CSR) makes the whole
// expression untranslatable or width-ambiguous, so stat.ok = false.
bool smtSelfOk(const Expr& e) {
    switch (e.kind) {
        case Expr::Kind::Imm:
        case Expr::Kind::Reg:
        case Expr::Kind::Ssa:
            return true;
        case Expr::Kind::Bin:
            return smtBinOk(e.binOp);
        case Expr::Kind::Un:
            return smtUnOk(e.unOp);
        case Expr::Kind::Select:
            return true;
        default:
            return false;
    }
}

struct SmtStat {
    int count = 0;    // tree-count of nodes, capped at kSmtMaxNodes + 1
    bool ok = false;  // whole subtree inside the uniform fragment
};

// Concrete evaluator for the uniform-width SMT fragment above. It is
// used exclusively to REFUTE candidate equalities before paying for a
// solver check: a concrete sample on which the two sides differ is exact
// proof that they are not universally equal. Failure to find a sample
// changes nothing — the solver still performs the authoritative proof.
uint64_t smtWordMask(unsigned word) {
    return word >= 64 ? ~0ull : ((1ull << word) - 1);
}

uint64_t smtSplitmix64(uint64_t x) {
    x += 0x9e3779b97f4a7c15ull;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ull;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebull;
    return x ^ (x >> 31);
}

bool smtSignedLess(uint64_t a, uint64_t b, unsigned word) {
    const uint64_t sign = word == 64 ? 1ull << 63 : 1ull << (word - 1);
    const bool sa = (a & sign) != 0, sb = (b & sign) != 0;
    if (sa != sb) return sa;  // negative values sort before nonnegative ones
    return (a & smtWordMask(word)) < (b & smtWordMask(word));
}

struct SmtConcreteEval {
    unsigned word = 0;
    uint64_t mask = 0;
    int sample = 0;
    std::unordered_map<const Expr*, uint64_t> memo;
    std::unordered_set<const Expr*> bad;

    uint64_t leafValue(uint64_t key) const {
        switch (sample) {
            case 0: return 0;
            case 1: return mask;
            case 2: return 1;
            case 3: return (word == 64 ? 1ull << 63 : 1ull << (word - 1));
            default:
                return smtSplitmix64(key ^ (0x517cc1b727220a95ull *
                                            static_cast<uint64_t>(sample))) & mask;
        }
    }

    std::optional<uint64_t> eval(const ExprPtr& e) {
        if (!e) return std::nullopt;
        if (const auto it = memo.find(e.get()); it != memo.end())
            return it->second;
        if (bad.find(e.get()) != bad.end()) return std::nullopt;
        std::optional<uint64_t> out;
        const auto child = [&](const ExprPtr& x) -> std::optional<uint64_t> {
            return eval(x);
        };
        switch (e->kind) {
            case Expr::Kind::Imm:
                out = static_cast<uint64_t>(e->imm) & mask;
                break;
            case Expr::Kind::Reg:
                out = leafValue(SmtExprEnv::regKey(e->reg));
                break;
            case Expr::Kind::Ssa:
                out = leafValue(SmtExprEnv::ssaKey(e->ssa));
                break;
            case Expr::Kind::Un: {
                const auto a = child(e->lhs);
                if (!a) break;
                switch (e->unOp) {
                    case UnOp::Neg: out = (0ull - *a) & mask; break;
                    case UnOp::BitNot: out = ~*a & mask; break;
                    case UnOp::LogNot: out = *a == 0 ? 1 : 0; break;
                    default: break;
                }
                break;
            }
            case Expr::Kind::Bin: {
                const auto la = child(e->lhs), ra = child(e->rhs);
                if (!la || !ra) break;
                const uint64_t a = *la & mask, b = *ra & mask;
                switch (e->binOp) {
                    case BinOp::Add: out = (a + b) & mask; break;
                    case BinOp::Sub: out = (a - b) & mask; break;
                    case BinOp::Mul: out = (a * b) & mask; break;
                    case BinOp::And: out = a & b; break;
                    case BinOp::Or: out = a | b; break;
                    case BinOp::Xor: out = a ^ b; break;
                    case BinOp::Eq: out = a == b ? 1 : 0; break;
                    case BinOp::Ne: out = a != b ? 1 : 0; break;
                    case BinOp::LtU: out = a < b ? 1 : 0; break;
                    case BinOp::LeU: out = a <= b ? 1 : 0; break;
                    case BinOp::GtU: out = a > b ? 1 : 0; break;
                    case BinOp::GeU: out = a >= b ? 1 : 0; break;
                    case BinOp::Lt:
                        out = smtSignedLess(a, b, word) ? 1 : 0;
                        break;
                    case BinOp::Le:
                        out = (a == b || smtSignedLess(a, b, word)) ? 1 : 0;
                        break;
                    case BinOp::Gt:
                        out = smtSignedLess(b, a, word) ? 1 : 0;
                        break;
                    case BinOp::Ge:
                        out = (a == b || smtSignedLess(b, a, word)) ? 1 : 0;
                        break;
                    case BinOp::Shl:
                    case BinOp::Shr:
                    case BinOp::Sar: {
                        // The translator models machine shifts by masking
                        // the amount at power-of-two word widths.
                        const unsigned amt = static_cast<unsigned>(b) & (word - 1);
                        if (e->binOp == BinOp::Shl) {
                            out = (a << amt) & mask;
                        } else if (e->binOp == BinOp::Shr) {
                            out = a >> amt;
                        } else {
                            uint64_t r = a >> amt;
                            const uint64_t sign = word == 64 ? 1ull << 63
                                                             : 1ull << (word - 1);
                            if ((a & sign) && amt != 0)
                                r |= (mask << (word - amt)) & mask;
                            out = r & mask;
                        }
                        break;
                    }
                    default:
                        break;
                }
                break;
            }
            case Expr::Kind::Select: {
                const auto cond = child(e->lhs);
                if (!cond) break;
                out = child(*cond != 0 ? e->rhs : e->selElse);
                break;
            }
            default:
                break;
        }
        if (out)
            memo.emplace(e.get(), *out & mask);
        else
            bad.insert(e.get());
        return out;
    }
};

// Returns true only with a concrete input witness for e != cand. Eight
// samples mix edge cases (zero/all-ones/one/sign-bit) with deterministic
// pseudo-random leaf values. This is a refutation filter only: equality
// still requires the solver's UNSAT proof.
bool smtConcreteDisequality(const ExprPtr& a, const ExprPtr& b,
                            unsigned word) {
    if (!a || !b || word == 0 || word > 64 || (word & (word - 1)) != 0)
        return false;
    for (int sample = 0; sample < 8; ++sample) {
        SmtConcreteEval ev;
        ev.word = word;
        ev.mask = smtWordMask(word);
        ev.sample = sample;
        const auto av = ev.eval(a);
        const auto bv = ev.eval(b);
        if (!av || !bv) return false;  // outside the exact fragment: no filtering
        if ((*av & ev.mask) != (*bv & ev.mask)) return true;
    }
    return false;
}

// Lazy per-block path context for the path-sensitive retry, owned by
// the solverDeobfuscateFunction sweep (one per block). Filled on first
// use; `state` 0 = untried, 1 = ready, 2 = unusable (no dominating
// guard chain / untranslatable guard / degenerate env).
struct SmtPathScope {
    int state = 0;
    Function* fn = nullptr;
    BasicBlock* block = nullptr;
    std::vector<GuardStep> guards;
    Addr defaultAddr = 0;
    // Register env at this block's ENTRY expressed over chain-entry
    // registers (nullptr = clobbered/unknown): the guard-chain
    // composition result, identical discipline to switch.cpp Attempt D.
    std::unordered_map<uint32_t, ExprPtr> acc;
    // Guard conditions already substituted into chain-entry register
    // space, paired with the polarity of the edge continuing toward
    // this block (true = assert cond, false = assert !cond).
    std::vector<std::pair<ExprPtr, bool>> conds;
    std::vector<Z3_ast> assumes;  // path formulas, built lazily
    bool assumesDone = false;
};

struct SmtFoldCtx {
    const ArchInfo* arch = nullptr;
    unsigned word = 0;
    std::optional<SmtSolver> smt;
    std::unique_ptr<SmtExprTranslator> tr;
    std::unordered_map<const Expr*, Z3_ast> z3;  // expr -> word-width BV
    std::unordered_map<const Expr*, SmtStat> stats;
    // Rewrite memo keyed by (expr, validity context): context 0 means
    // the rewrite was proven without path assumptions and is valid in
    // EVERY context; context > 0 is the solverDeobfuscateFunction
    // program-point id whose dominating guard chain licensed the fold.
    // A path-conditional result is never reused under a different
    // position — that would apply a proof outside its path.
    std::map<std::pair<const Expr*, uint64_t>, ExprPtr> memo;
    // Nodes whose unconditional candidate phase already ran to
    // completion without a proof. The outcome is deterministic (the
    // candidate set, stats, and solver are all stable), so later
    // positions skip straight to the path retry instead of re-spending
    // solver checks on a proof that cannot succeed.
    std::unordered_set<const Expr*> uncondFail;
    int statBudget = 1 << 16;  // node visits across all stat queries
    int checksLeft = kSmtMaxChecks;
    bool smtDead = false;      // SmtSolver::create() failed; don't retry
    // Path-retry context, set by solverDeobfuscateFunction at each
    // program point: stmtPos is the index of the statement currently
    // being rewritten inside pathScope->block (stmts.size() for the
    // terminator), so the register environment at that point can be
    // rebuilt lazily as exprEnvFromStmts(stmts[0, stmtPos)) composed
    // through the guard-chain env — paying the env cost only when a
    // path retry actually fires; ctxId is a per-position nonce (0
    // disables the path retry entirely); blockAt serves
    // collectGuardChainDeep's predecessor walk.
    SmtPathScope* pathScope = nullptr;
    const std::unordered_map<Addr, int>* blockAt = nullptr;
    uint64_t ctxId = 0;
    size_t stmtPos = 0;
};

// Size/eligibility stat for one expression, memoized per function.
// `count` is a tree-count (shared DAG children count once per parent —
// a size heuristic, not a uniqueness measure); `ok` requires every node
// to be in the uniform-width fragment. Early-outs are conservative:
// over-budget or untranslatable subtrees report {CAP, false}, which only
// ever loses folds.
SmtStat smtStatRec(const ExprPtr& e, int depth, SmtFoldCtx& c) {
    if (!e || depth > kSmtMaxDepth || c.statBudget-- <= 0)
        return {kSmtMaxNodes + 1, false};
    if (const auto it = c.stats.find(e.get()); it != c.stats.end())
        return it->second;
    if (!smtSelfOk(*e)) {
        const SmtStat bad{1, false};
        c.stats.emplace(e.get(), bad);
        return bad;
    }
    SmtStat s{1, true};
    const auto acc = [&](const ExprPtr& ch) {
        if (!ch) return;
        const SmtStat cs = smtStatRec(ch, depth + 1, c);
        s.count += cs.count;
        s.ok = s.ok && cs.ok;
    };
    switch (e->kind) {
        case Expr::Kind::Bin:
        case Expr::Kind::Concat:
        case Expr::Kind::Flag:
            acc(e->lhs);
            acc(e->rhs);
            break;
        case Expr::Kind::Select:
        case Expr::Kind::Fma:
            acc(e->lhs);
            acc(e->rhs);
            acc(e->selElse);
            break;
        case Expr::Kind::Un:
        case Expr::Kind::Load:
        case Expr::Kind::Extract:
        case Expr::Kind::ZeroExt:
        case Expr::Kind::SignExt:
            acc(e->lhs);
            break;
        case Expr::Kind::Intrinsic:
            for (const auto& a : e->args) acc(a);
            break;
        default:
            break;
    }
    if (s.count > kSmtMaxNodes) {
        s.count = kSmtMaxNodes + 1;
        s.ok = false;  // over budget: ineligible regardless of ok
    }
    c.stats.emplace(e.get(), s);
    return s;
}

// Lazily create the per-function solver + translator (one word width).
bool smtEnsure(SmtFoldCtx& c) {
    if (c.smt) return true;
    if (c.smtDead) return false;
    auto sr = SmtSolver::create();
    if (!sr.ok) {
        c.smtDead = true;
        return false;
    }
    sr.value.setTimeoutMs(solverTimeoutMs(kSmtTimeoutMs));
    c.smt.emplace(std::move(sr.value));
    c.tr = std::make_unique<SmtExprTranslator>(*c.smt, c.word);
    return c.tr != nullptr;
}

// Word-width BV term for `e`, cached per function. nullptr when any
// node is untranslatable (should not happen for stat.ok expressions,
// but the translator stays the authority — honest failure, no proof).
Z3_ast smtBv(const ExprPtr& e, SmtFoldCtx& c) {
    if (const auto it = c.z3.find(e.get()); it != c.z3.end())
        return it->second;
    Z3_ast a = c.tr ? c.tr->toBv(e) : nullptr;
    c.z3.emplace(e.get(), a);
    return a;
}

// composeThrough equivalent (switch.cpp Attempt D / opaque_predicates):
// `inner` maps reg -> expr over outer-space registers (nullptr =
// clobbered/unknown); the result maps every inner-defined reg to its
// outer-space expression while regs the inner map does not mention keep
// their outer value.
std::unordered_map<uint32_t, ExprPtr> smtComposeEnv(
    const std::unordered_map<uint32_t, ExprPtr>& inner,
    const std::unordered_map<uint32_t, ExprPtr>& outer,
    const ArchInfo& arch) {
    auto out = outer;
    for (const auto& [r, v] : inner)
        out[r] = v ? substRegEnvTainted(v, outer, arch) : nullptr;
    return out;
}

// Lazily collect the dominating guard chain for ps.block and compose
// the register environment at the block's entry into chain-entry
// register space. Pure CFG/expression work — no solver checks. Any
// structural failure marks the scope unusable and every position in
// this block stays unconditional-only.
void smtInitPath(SmtFoldCtx& c, SmtPathScope& ps) {
    ps.state = 2;
    if (!ps.fn || !ps.block || !c.blockAt) return;
    if (!collectGuardChainDeep(*ps.fn, *ps.block, *c.blockAt, ps.guards,
                               ps.defaultAddr, *c.arch)) {
        ps.guards.clear();
        ps.defaultAddr = 0;
        return;
    }
    // Guards are outermost-first: fold each block's statement env into
    // `acc` (chain-entry space), then snapshot the guard condition —
    // which reads post-statement values — substituted through `acc`,
    // exactly like opaque_predicates' execBlock.
    std::unordered_map<uint32_t, ExprPtr> acc;
    for (const GuardStep& gs : ps.guards) {
        acc = smtComposeEnv(exprEnvFromStmts(gs.block->stmts, *c.arch), acc,
                            *c.arch);
        if (!gs.block->term.cond) return;  // stay unusable
        ExprPtr cc =
            substRegEnvTainted(gs.block->term.cond, acc, *c.arch);
        if (!cc) return;
        ps.conds.emplace_back(std::move(cc), gs.continueOnTaken);
    }
    ps.acc = std::move(acc);
    ps.state = 1;
}

// Translate the collected guard polarities into solver formulas, once
// per block. Any untranslatable condition marks the scope unusable —
// the path retry then never fires for this block.
bool smtPathAssumes(SmtFoldCtx& c, SmtPathScope& ps) {
    if (ps.assumesDone) return ps.state == 1 && !ps.assumes.empty();
    ps.assumesDone = true;
    if (ps.state != 1 || !c.tr) return false;
    for (const auto& [ce, taken] : ps.conds) {
        Z3_ast g = c.tr->toBool(ce);
        if (!g) {
            ps.state = 2;
            ps.assumes.clear();
            return false;
        }
        ps.assumes.push_back(taken ? g : c.smt->booleanNot(g));
    }
    return !ps.assumes.empty();
}

// Returns `cand` only when `e != cand` is UNSAT — i.e. e and cand are
// equal for EVERY input. Sat/Unknown/untranslatable all yield nullptr.
ExprPtr smtProveEq(const ExprPtr& e, const ExprPtr& cand, SmtFoldCtx& c) {
    // Most generated candidates are simply unequal. A concrete diverging
    // input is exact refutation, so skip the solver check in that case;
    // samples that all agree tell nothing and still fall through to Z3.
    if (detail::concreteSampleFilterEnabled(1) &&
        smtConcreteDisequality(e, cand, c.word)) {
        // Preserve the pass's proof-attempt budget exactly: the concrete
        // witness replaces one solver check() that would certainly have
        // been Sat, it does not make the attempt free for budget purposes.
        --c.checksLeft;
        return nullptr;
    }
    Z3_ast a = smtBv(e, c);
    Z3_ast b = smtBv(cand, c);
    if (!a || !b) return nullptr;
    c.smt->push();
    c.smt->assertFormula(c.smt->distinct(a, b));
    --c.checksLeft;
    const SmtSolver::Status r = c.smt->check();
    c.smt->pop();
    return r == SmtSolver::Status::Unsat ? cand : nullptr;
}

// Collect proper subexpressions of `e` (pre-order, deduped by pointer —
// Expr is hash-consed so structural duplicates share one node).
void smtCollectSubs(const ExprPtr& e, std::vector<ExprPtr>& out,
                    std::unordered_set<const Expr*>& seen, int depth) {
    if (!e || depth > kSmtMaxDepth) return;
    const auto visit = [&](const ExprPtr& ch) {
        if (!ch || ch.get() == e.get() ||
            !seen.insert(ch.get()).second)
            return;
        out.push_back(ch);
        smtCollectSubs(ch, out, seen, depth + 1);
    };
    switch (e->kind) {
        case Expr::Kind::Bin:
        case Expr::Kind::Concat:
        case Expr::Kind::Flag:
            visit(e->lhs);
            visit(e->rhs);
            break;
        case Expr::Kind::Select:
        case Expr::Kind::Fma:
            visit(e->lhs);
            visit(e->rhs);
            visit(e->selElse);
            break;
        case Expr::Kind::Un:
        case Expr::Kind::Load:
        case Expr::Kind::Extract:
        case Expr::Kind::ZeroExt:
        case Expr::Kind::SignExt:
            visit(e->lhs);
            break;
        case Expr::Kind::Intrinsic:
            for (const auto& a : e->args) visit(a);
            break;
        default:
            break;
    }
}

// One solver-backed fold attempt at node `e`; returns the proven-equal
// simpler expression or nullptr. `contaminated` tells whether any
// descendant already folded under a path condition — in that case the
// rebuilt node is only path-equivalent to the original, so unconditional
// candidate proofs (valid for the rebuilt node, not the original) are
// skipped and only the path phase may fire. `proofCtx` receives 0 for
// an unconditional proof or c.ctxId for a path-conditional one.
ExprPtr smtTryFold(const ExprPtr& e, SmtFoldCtx& c, bool contaminated,
                   uint64_t& proofCtx) {
    proofCtx = 0;
    if (!e || (e->kind != Expr::Kind::Bin &&
               e->kind != Expr::Kind::Un))
        return nullptr;
    if (c.checksLeft <= 0) return nullptr;
    // Purity: the fold drops every subexpression outside the candidate,
    // so the whole node must be side-effect free (same convention as the
    // RulePool dedup rules — Load/Opaque/Intrinsic disqualify it here,
    // redundantly with stat.ok).
    if (!isPure(e)) return nullptr;
    const SmtStat whole = smtStatRec(e, 0, c);
    if (!whole.ok || whole.count < kSmtMinNodes ||
        whole.count > kSmtMaxNodes)
        return nullptr;
    if (!smtEnsure(c)) return nullptr;

    std::vector<ExprPtr> subs;
    std::unordered_set<const Expr*> seen;
    seen.insert(e.get());
    smtCollectSubs(e, subs, seen, 0);
    // Score by node count; stable sort keeps DFS discovery order on ties.
    std::vector<std::pair<int, ExprPtr>> scored;
    scored.reserve(subs.size());
    for (const auto& s : subs)
        scored.emplace_back(smtStatRec(s, 0, c).count, s);
    std::stable_sort(scored.begin(), scored.end(),
                     [](const auto& a, const auto& b) {
                         return a.first < b.first;
                     });

    std::vector<ExprPtr> cands;
    std::unordered_set<const Expr*> candSeen;
    candSeen.insert(e.get());
    const auto addCand = [&](const ExprPtr& cand) {
        if (cand && cand.get() != e.get() &&
            candSeen.insert(cand.get()).second)
            cands.push_back(cand);
    };
    // 1. Proper subexpressions, smallest first.
    const int subKeep = std::min<int>(kSmtSubKeep,
                                      static_cast<int>(scored.size()));
    for (int i = 0; i < subKeep; ++i) addCand(scored[i].second);
    // Atoms for generated combos: the smallest few subexpressions.
    const int na = std::min<int>(kSmtAtomKeep,
                                 static_cast<int>(scored.size()));
    // 2. Left-folded Add and Xor chains over the atoms (n-ary linear MBA).
    for (int k = 0; k < 2; ++k) {
        const BinOp bo = k == 0 ? BinOp::Add : BinOp::Xor;
        ExprPtr acc = scored.empty() ? nullptr : scored[0].second;
        for (int i = 1; i < na && acc; ++i)
            acc = Expr::makeBin(bo, acc, scored[i].second);
        if (acc) addCand(acc);
    }
    // 3. Pairwise combos of atom pairs.
    static const BinOp kPairOps[] = {BinOp::Add, BinOp::Xor, BinOp::Sub,
                                      BinOp::And,  BinOp::Or};
    for (int i = 0; i < na; ++i) {
        for (int j = i + 1; j < na; ++j) {
            for (BinOp bo : kPairOps)
                addCand(Expr::makeBin(bo, scored[i].second,
                                       scored[j].second));
        }
    }
    // 4. Neg/BitNot wraps of the atoms.
    for (int i = 0; i < na; ++i) {
        addCand(Expr::makeUn(UnOp::Neg, scored[i].second));
        addCand(Expr::makeUn(UnOp::BitNot, scored[i].second));
    }

    // Phase 1 — unconditional proof (the original semantics). Skipped
    // for path-contaminated nodes (a descendant already folded under a
    // path: the rebuilt node is not unconditionally equivalent to the
    // original, so an unconditional proof of `cur == cand` would not
    // license replacing the original) and for nodes already proven to
    // fail unconditionally at an earlier program point.
    if (!contaminated &&
        c.uncondFail.find(e.get()) == c.uncondFail.end()) {
        int tried = 0;
        for (const ExprPtr& cand : cands) {
            if (tried >= kSmtMaxCand || c.checksLeft <= 0) break;
            const SmtStat cs = smtStatRec(cand, 0, c);
            if (!cs.ok || cs.count >= whole.count) continue;
            ++tried;
            if (ExprPtr r = smtProveEq(e, cand, c)) return r;
        }
        // Deterministic failure (candidate set, stats, and solver are
        // all stable): record it so other program points do not
        // re-spend checks on the same unconditional proof.
        c.uncondFail.insert(e.get());
    }

    // Phase 2 — path-sensitive retry, mirroring foldOpaquePredicates:
    // only under a nonempty dominating guard chain, only with at least
    // two checks of headroom (one disequality check plus the
    // vacuous-path satisfiability check). Both `e` and each candidate
    // are rewritten into chain-entry register space — the per-statement
    // blkEnv composed through the guard-chain env — so every solver
    // leaf denotes one value on both sides of the proof. The asserted
    // conditions are EXACTLY the guard polarities on the edges that
    // reach this block; no other assumptions are invented.
    if (c.ctxId == 0 || !c.pathScope || c.checksLeft < 2)
        return nullptr;
    SmtPathScope& ps = *c.pathScope;
    if (ps.state == 0) smtInitPath(c, ps);
    if (ps.state != 1 || !smtPathAssumes(c, ps)) return nullptr;

    // Register env at THIS program point, in block-entry space, lifted
    // to chain-entry space through the guard-chain composition —
    // Attempt D's discipline. exprEnvFromStmts over the statement
    // prefix gives exactly the env an incremental per-statement walk
    // would, computed only on the (rare) path-retry path.
    const auto& stmts = ps.block->stmts;
    const size_t upto =
        c.stmtPos < stmts.size() ? c.stmtPos : stmts.size();
    std::vector<Stmt> pre(stmts.begin(), stmts.begin() +
                                       static_cast<std::ptrdiff_t>(upto));
    const auto envFull =
        smtComposeEnv(exprEnvFromStmts(pre, *c.arch), ps.acc, *c.arch);
    ExprPtr es = substRegEnvTainted(e, envFull, *c.arch);
    if (!es) return nullptr;
    const SmtStat ess = smtStatRec(es, 0, c);
    if (!ess.ok || ess.count > kSmtMaxNodes) return nullptr;
    Z3_ast a = smtBv(es, c);
    if (!a) return nullptr;

    // Path formulas are asserted once for the whole candidate scan.
    // Each candidate costs one disequality check; a candidate whose
    // disequality is UNSAT costs one more check() of the path itself
    // (vacuous-path honesty, below).
    c.smt->push();
    for (Z3_ast f : ps.assumes) c.smt->assertFormula(f);
    for (const ExprPtr& cand : cands) {
        if (c.checksLeft < 2) break;
        ExprPtr cs = substRegEnvTainted(cand, envFull, *c.arch);
        if (!cs) continue;
        const SmtStat cst = smtStatRec(cs, 0, c);
        if (!cst.ok || cst.count >= ess.count) continue;
        Z3_ast b = smtBv(cs, c);
        if (!b) continue;
        c.smt->push();
        c.smt->assertFormula(c.smt->distinct(a, b));
        --c.checksLeft;
        const SmtSolver::Status r = c.smt->check();
        c.smt->pop();
        if (r != SmtSolver::Status::Unsat) continue;  // Sat/Unknown: honest
        // path ∧ (es != cs) is UNSAT. Two readings remain: es == cs on
        // every path-reaching execution (the fold we want), or the path
        // itself is contradictory — a vacuous guard chain, under which
        // EVERY disequality is vacuously UNSAT and the "proof" means
        // nothing. One extra check() with only the path asserted
        // separates them, exactly like switch.cpp Attempt D's pathSat
        // gate and opaque_predicates' both-polarities check.
        if (c.checksLeft <= 0) {
            c.smt->pop();
            return nullptr;
        }
        --c.checksLeft;
        const SmtSolver::Status psat = c.smt->check();
        c.smt->pop();
        if (psat == SmtSolver::Status::Sat) {
            // Non-vacuous path + equality on every path-reaching
            // execution -> path-conditional fold. The IR node only
            // evaluates when this block executes, so replacing `e`
            // with `cand` is sound.
            proofCtx = c.ctxId;
            return cand;
        }
        // Unsat: the guard chain is contradictory — every candidate
        // would "prove" vacuously, so the whole node stays untouched.
        // Unknown: undecided — honest abort either way.
        return nullptr;
    }
    c.smt->pop();
    return nullptr;
}

// Bottom-up rewrite over the hash-consed DAG, same traversal discipline
// as mbaRewrite: children first (memoized), then one fold attempt per
// node. A successful fold returns an already-final subexpression, so no
// per-node fixpoint is needed; parents see the folded child when they
// are visited. `outCtx` reports the validity context of the returned
// rewrite: 0 = equivalent to `e` for every input, otherwise the
// program-point id whose path condition licensed the (possibly
// path-conditional) result. The memo is keyed by that context so a
// path-conditional rewrite is never reused where its path does not
// hold.
ExprPtr smtRewrite(const ExprPtr& e, SmtFoldCtx& c, int depth,
                   uint64_t& outCtx) {
    outCtx = 0;
    if (!e || depth > kSmtMaxDepth) return e;
    if (const auto it = c.memo.find({e.get(), uint64_t{0}});
        it != c.memo.end()) {
        return it->second;  // unconditional rewrite: valid everywhere
    }
    if (c.ctxId != 0) {
        if (const auto it = c.memo.find({e.get(), c.ctxId});
            it != c.memo.end()) {
            outCtx = c.ctxId;
            return it->second;
        }
    }

    // Any child rewritten under a path condition contaminates this
    // node: the rebuilt expression is only path-equivalent to the
    // original, so unconditional proofs must not run on it.
    uint64_t childCtx = 0;
    const auto child = [&](const ExprPtr& ch) {
        uint64_t cc = 0;
        ExprPtr r = smtRewrite(ch, c, depth + 1, cc);
        if (cc != 0) childCtx = cc;
        return r;
    };
    ExprPtr cur = e;
    ExprPtr l, r, se;
    std::vector<ExprPtr> newArgs;
    bool childrenChanged = false;
    switch (cur->kind) {
        case Expr::Kind::Bin:
            l = child(cur->lhs);
            r = child(cur->rhs);
            childrenChanged = (l != cur->lhs || r != cur->rhs);
            break;
        case Expr::Kind::Un:
        case Expr::Kind::Load:
        case Expr::Kind::Extract:
        case Expr::Kind::ZeroExt:
        case Expr::Kind::SignExt:
            l = child(cur->lhs);
            childrenChanged = (l != cur->lhs);
            break;
        case Expr::Kind::Concat:
        case Expr::Kind::Flag:
            l = child(cur->lhs);
            r = child(cur->rhs);
            childrenChanged = (l != cur->lhs || r != cur->rhs);
            break;
        case Expr::Kind::Select:
        case Expr::Kind::Fma:
            l = child(cur->lhs);
            r = child(cur->rhs);
            se = child(cur->selElse);
            childrenChanged = (l != cur->lhs || r != cur->rhs ||
                               se != cur->selElse);
            break;
        case Expr::Kind::Intrinsic:
            newArgs.reserve(cur->args.size());
            for (const auto& a : cur->args) newArgs.push_back(child(a));
            for (size_t i = 0; i < newArgs.size(); ++i)
                if (newArgs[i] != cur->args[i]) {
                    childrenChanged = true;
                    break;
                }
            break;
        default:
            break;  // Imm/Reg/Ssa/Opaque/FImm: leaves
    }
    if (childrenChanged) {
        Expr m(*cur);
        m.lhs = std::move(l);
        m.rhs = std::move(r);
        m.selElse = std::move(se);
        if (cur->kind == Expr::Kind::Intrinsic) m.args = std::move(newArgs);
        cur = Expr::intern(std::move(m));
    }

    uint64_t foldCtx = 0;
    if (ExprPtr f = smtTryFold(cur, c, childCtx != 0, foldCtx)) {
        cur = f;
        outCtx = foldCtx;
    } else {
        // No fold here, but path-folded descendants still make the
        // rebuilt node path-conditional.
        outCtx = childCtx;
    }

    c.memo[{e.get(), outCtx}] = cur;
    return cur;
}

}  // namespace

namespace detail {

bool concreteBoolBothSatisfiable(
    const ExprPtr& cond,
    const std::vector<std::pair<ExprPtr, bool>>& path, unsigned word) {
    if (!cond || word == 0 || word > 64 || (word & (word - 1)) != 0)
        return false;
    bool sawTrue = false, sawFalse = false;
    // Four edge assignments plus four deterministic pseudo-random ones.
    // Evaluation is far cheaper than one solver check; the samples are a
    // refutation filter only, never a positive proof of equality/constancy.
    for (int sample = 0; sample < 8; ++sample) {
        SmtConcreteEval ev;
        ev.word = word;
        ev.mask = smtWordMask(word);
        ev.sample = sample;
        bool pathOk = true;
        for (const auto& [pe, taken] : path) {
            const auto pv = ev.eval(pe);
            if (!pv) return false;  // outside the exact fragment: no filtering
            if ((*pv != 0) != taken) {
                pathOk = false;
                break;
            }
        }
        if (!pathOk) continue;
        const auto cv = ev.eval(cond);
        if (!cv) return false;
        if (*cv != 0)
            sawTrue = true;
        else
            sawFalse = true;
        if (sawTrue && sawFalse) return true;
    }
    return false;
}

}  // namespace detail

void solverDeobfuscateFunction(Function& fn, const ArchInfo& arch) {
    const unsigned word = wordBits(arch);
    // The translator's machine-shift masking and Imm width assume a
    // power-of-two word no wider than 64 bits; anything else is skipped.
    if (word == 0 || word > 64 || (word & (word - 1)) != 0) return;
    SmtFoldCtx c;
    c.arch = &arch;
    c.word = word;
    // Block-start -> id map for collectGuardChainDeep's predecessor
    // walk, built once per function (same convention as
    // foldOpaquePredicates).
    std::unordered_map<Addr, int> blockAt;
    for (const auto& b : fn.blocks) blockAt[b.start] = b.id;
    c.blockAt = &blockAt;
    std::vector<SmtPathScope> scopes(fn.blocks.size());
    uint64_t posSeq = 0;
    const auto rw = [&](ExprPtr& e) {
        uint64_t oc = 0;
        e = smtRewrite(e, c, 0, oc);
    };
    for (size_t bi = 0; bi < fn.blocks.size(); ++bi) {
        auto& block = fn.blocks[bi];
        SmtPathScope& ps = scopes[bi];
        ps.fn = &fn;
        ps.block = &block;
        c.pathScope = &ps;
        for (size_t si = 0; si < block.stmts.size(); ++si) {
            c.ctxId = ++posSeq;
            c.stmtPos = si;
            auto& s = block.stmts[si];
            switch (s.kind) {
                case StmtKind::Assign:
                    rw(s.value);
                    break;
                case StmtKind::Store:
                    rw(s.addr);
                    rw(s.value);
                    rw(s.mask);
                    break;
                case StmtKind::Call:
                    rw(s.callee);
                    rw(s.cond);
                    for (auto& a : s.args) rw(a);
                    break;
                case StmtKind::Syscall:
                    break;
            }
        }
        c.ctxId = ++posSeq;
        c.stmtPos = block.stmts.size();  // terminator: post-block env
        Terminator& t = block.term;
        rw(t.cond);
        rw(t.targetExpr);
        rw(t.retVal);
        rw(t.switchIndex);
        for (auto& a : t.tailArgs) rw(a);
    }
}

}  // namespace dc
