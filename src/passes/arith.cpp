#include "passes_internal.hpp"

#include <unordered_map>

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
ExprPtr ruleBoolFactor(const ExprPtr& e, const ArchInfo& arch) {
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
               : Expr::makeSignExt(x, e->bits);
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
                // clz/ctz/cpop results are <= dbits <= 64 -> 7 bits.
                case UnOp::Clz: case UnOp::Ctz: case UnOp::CPop:
                    r = 0x7f & domain;
                    break;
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
            r = e->loBit >= dbits
                    ? 0
                    : ((l >> e->loBit) & possWidthMask(e->bits)) & domain;
            break;
        }
        case Expr::Kind::Concat: {
            const uint64_t hi = sub(e->lhs);
            const uint64_t lo = sub(e->rhs);
            if (e->bits != 0 && e->rhs->bits != 0 &&
                e->bits > e->rhs->bits && e->bits - e->rhs->bits < 64) {
                const int sh = e->bits - e->rhs->bits;
                r = (((hi << sh) | lo) & possWidthMask(e->bits)) & domain;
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
            const int sw = e->lhs ? e->lhs->bits : 0;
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
                    Expr m(*e);
                    m.lhs = rw(e->lhs, at);
                    m.rhs = rw(e->rhs, at);
                    out = Expr::intern(std::move(m));
                    break;
                }
                case Expr::Kind::Un: {
                    Expr m(*e);
                    m.lhs = rw(e->lhs, at);
                    out = Expr::intern(std::move(m));
                    break;
                }
                case Expr::Kind::Load: {
                    Expr m(*e);
                    m.lhs = rw(e->lhs, at);
                    out = Expr::intern(std::move(m));
                    break;
                }
                case Expr::Kind::Select:
                case Expr::Kind::Fma: {
                    Expr m(*e);
                    m.lhs = rw(e->lhs, at);
                    m.rhs = rw(e->rhs, at);
                    m.selElse = rw(e->selElse, at);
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
                    stmt.value = rw(stmt.value, i);
                    break;
                case StmtKind::Store:
                    stmt.addr = rw(stmt.addr, i);
                    stmt.value = rw(stmt.value, i);
                    stmt.mask = rw(stmt.mask, i);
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
                    s.mask = foldDivRemExpr(s.mask, defs, i, block.stmts, 0, arch);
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
