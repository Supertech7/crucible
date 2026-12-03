#include "passes_internal.hpp"

namespace dc {
namespace {

// ---------------------------------------------------------------------------
// MBA (mixed boolean-arithmetic) deobfuscation.
//
// Bounded, memoized, fuel-limited bottom-up rewriter over the hash-consed
// Expr DAG. Every rule is an exact identity in Z/(2^w)Z — or a per-bit
// boolean identity, which is width-independent — so each rewrite is sound
// for ALL inputs at the node's bit width. Widths follow analyzeInv's model
// (detail_facts.cpp): on non-X64 targets every Bin/Un evaluates at the
// machine word width (wordBits(arch)); on X64 the width is the max explicit
// operand width carried by Extract/ZeroExt/SignExt/Concat/Load/Flag nodes.
//
// Rewrites NEVER go through Expr::makeBin/makeUn: those canonicalizers are
// 32-bit-centric (wrap32, isImm(-1) all-ones tests, 31-bit shift bounds) and
// would fold or re-expand results incorrectly at 64-bit widths. Results are
// raw interned nodes, exactly like detail::makeRawBin.
//
// Purity convention (same as makeBin and the RulePool rules): a rewrite
// that evaluates any subexpression fewer times than the input requires
// isPure() on every operand whose evaluation count drops. Rules that
// preserve the operand multiset need no check.
//
// Implemented identities (w = node width in bits, all arithmetic mod 2^w;
// x|y = (x^y) + (x&y) holds as an exact INTEGER equality because x^y and
// x&y have disjoint set bits, and x+y = (x^y) + 2*(x&y) likewise):
//
//   (x^y) + 2*(x&y)  ->  x + y        [x+y = (x^y)+2(x&y) in Z, hence mod 2^w]
//   (x|y) + (x&y)    ->  x + y        [(x|y)+(x&y) = (x^y)+2(x&y) = x+y in Z]
//   (x|y) - (x&y)    ->  x ^ y        [x|y - x&y = x^y in Z]
//   (x&y) - (x|y)    ->  -(x ^ y)     [negation of the above]
//   opE(op1(x,y),op2(x,y)) -> single bitwise op/const on {x,y}
//                          [And/Or/Xor compose bitwise; a 4-case truth table
//                           decides the result — exact per bit, any w]
//   x + ~y + 1        ->  x - y       [~y = -y-1 mod 2^w, so ~y+1 = -y]
//   ~b + 1            ->  -b
//   x + (-y)          ->  x - y ;  x - (-y) -> x + y
//   (-x) + y          ->  y - x ;  (-x) - y -> -(x + y)
//   (-x) + (-y)       ->  -(x + y) ;  (-x) - (-y) -> y - x
//   -(~x)             ->  x + 1      [~x = -x-1, so -(~x) = x+1]
//   ~(-x)             ->  x - 1      [~(-x) = x-1 mod 2^w]
//   --x / ~~x         ->  x
//   -(a - b)          ->  b - a
//   ~x ^ ~y           ->  x ^ y      [complement bits cancel: (x^M)^(y^M)=x^y]
//   ~x & ~y           ->  ~(x | y)   [De Morgan; ~x & ~y = ~(x|y) per bit]
//   ~x | ~y           ->  ~(x & y)
//   x op ~x (Or/Xor/Add) -> allOnes ; x & ~x -> 0   [needs isPure(x)]
//   immediate identities: x+0/x-0/x^0/x|0 -> x, x&-1 -> x, x*1 -> x,
//   x*0 -> 0, x*(-1) -> -x, x&0 -> 0, x|-1 -> -1, x^(-1) -> ~x, x<<0 etc -> x,
//   0 - x -> -x, compared modulo 2^w so both imm representations
//   (sign-extended -1 and zero-extended mask) match.
//   x * 2^k           ->  x << k      [k < w; exact mod 2^w]
//   constant folding for Add/Sub/Mul/And/Or/Xor/shifts/Sar, Eq/Ne and the
//   signed/unsigned ordered compares, Neg/BitNot/LogNot — width-aware,
//   unlike the 32-bit evalBin.
//
// NOT implemented (deliberately):
//   (x|y) + (x&y) -> x+y IS implemented — see the proof above; it is exact
//   for all inputs, not merely carry-free ones.
//   (x & m) | (~x & n) bitwise-mux forms: for a scalar boolean x in {0,1}
//   the result is n when x=0 but m | (n & ~1) when x=1 — NOT a clean
//   Select, so no rewrite.
//   De Morgan inward (~(x&y) -> ~x|~y) and other node-count-neutral or
//   growing forms; div/rem/mul-high algebra; Select/Extract rewriting.
// ---------------------------------------------------------------------------

constexpr int kMbaMaxDepth = 40;
constexpr int kMbaFuel = 1024;

uint64_t mbaMask(unsigned w) {
    return w >= 64 ? ~0ull : ((1ull << w) - 1);
}
// Sign-extend a w-bit value to int64 — the wrap32 convention generalized.
int64_t mbaSext(uint64_t v, unsigned w) {
    if (w >= 64) return static_cast<int64_t>(v);
    v &= mbaMask(w);
    const uint64_t s = 1ull << (w - 1);
    return static_cast<int64_t>((v ^ s) - s);
}
ExprPtr mbaImm(uint64_t v, unsigned w) {
    return Expr::makeImm(mbaSext(v, w));
}
// Imm equality modulo 2^w: accepts both sign-extended (-1) and
// zero-extended (0xFFFF...) representations of the same w-bit constant.
bool mbaImmIs(const ExprPtr& e, uint64_t v, unsigned w) {
    return e && e->kind == Expr::Kind::Imm &&
           (static_cast<uint64_t>(e->imm) & mbaMask(w)) ==
               (v & mbaMask(w));
}

// Raw node builders: no Expr::makeBin/makeUn canonicalization (see header
// comment — the makers are 32-bit-centric).
ExprPtr rawBin(BinOp op, ExprPtr lhs, ExprPtr rhs) {
    Expr e;
    e.kind = Expr::Kind::Bin;
    e.binOp = op;
    e.lhs = std::move(lhs);
    e.rhs = std::move(rhs);
    return Expr::intern(std::move(e));
}
ExprPtr rawUn(UnOp op, ExprPtr a) {
    Expr e;
    e.kind = Expr::Kind::Un;
    e.unOp = op;
    e.lhs = std::move(a);
    return Expr::intern(std::move(e));
}
ExprPtr rawNot(ExprPtr a) { return rawUn(UnOp::BitNot, std::move(a)); }

// Value width in bits for MBA reasoning, mirroring analyzeInv's model:
// non-X64 Bin/Un/Select evaluate at the machine word width; X64 takes the
// max explicit operand width (0 = unknown -> rules bail). Imm/Reg/Ssa are
// word-width values even though the factories stamp bits=32.
unsigned mbaWidth(const ExprPtr& e, const ArchInfo& arch, int depth) {
    if (!e || depth > 24) return 0;
    if (arch.id != ArchId::X64) {
        switch (e->kind) {
            case Expr::Kind::Bin:
            case Expr::Kind::Un:
            case Expr::Kind::Select:
            case Expr::Kind::Fma:
                return wordBits(arch);
            default:
                break;
        }
    }
    switch (e->kind) {
        case Expr::Kind::Imm:
        case Expr::Kind::Reg:
        case Expr::Kind::Ssa:
            return wordBits(arch);
        case Expr::Kind::Bin: {
            const unsigned a = mbaWidth(e->lhs, arch, depth + 1);
            const unsigned b = mbaWidth(e->rhs, arch, depth + 1);
            if (!a || !b) return 0;
            return a > b ? a : b;
        }
        case Expr::Kind::Un:
            return mbaWidth(e->lhs, arch, depth + 1);
        case Expr::Kind::Select: {
            const unsigned a = mbaWidth(e->rhs, arch, depth + 1);
            const unsigned b = mbaWidth(e->selElse, arch, depth + 1);
            if (!a || !b) return 0;
            return a > b ? a : b;
        }
        case Expr::Kind::Extract:
        case Expr::Kind::ZeroExt:
        case Expr::Kind::SignExt:
        case Expr::Kind::Concat:
        case Expr::Kind::Flag:
            return e->bits;  // 0 = unspecified -> unknown
        case Expr::Kind::Load:
            return e->fpSize ? 0u : e->bits;
        default:
            return 0;
    }
}

// Width-aware constant fold for the integer ops an MBA tree can produce.
// Div/rem/mul-high/FP/clmul keep their architectural edge semantics and
// are left unfolded. Comparisons yield 0/1.
bool mbaFoldBinConst(BinOp op, uint64_t a, uint64_t b, unsigned w,
                     uint64_t& out) {
    const uint64_t m = mbaMask(w);
    a &= m;
    b &= m;
    const unsigned sh = static_cast<unsigned>(b % w);
    switch (op) {
        case BinOp::Add: out = (a + b) & m; return true;
        case BinOp::Sub: out = (a - b) & m; return true;
        case BinOp::Mul:
            // uint64 multiply wraps mod 2^64, which is exact for w = 64;
            // for w <= 32 (or operands fitting 32 bits) the product cannot
            // overflow 64 bits before masking.
            if (w <= 32 || ((a | b) >> 32) == 0) {
                out = (a * b) & m;
                return true;
            }
            return false;
        case BinOp::And: out = a & b; return true;
        case BinOp::Or:  out = a | b; return true;
        case BinOp::Xor: out = a ^ b; return true;
        case BinOp::Shl: out = (a << sh) & m; return true;
        case BinOp::Shr: out = (a >> sh) & m; return true;
        case BinOp::Sar: {
            const int64_t sv = mbaSext(a, w);
            out = static_cast<uint64_t>(sv >> sh) & m;
            return true;
        }
        case BinOp::Eq: out = a == b; return true;
        case BinOp::Ne: out = a != b; return true;
        case BinOp::Lt: case BinOp::Le: case BinOp::Gt: case BinOp::Ge: {
            const int64_t sa = mbaSext(a, w);
            const int64_t sb = mbaSext(b, w);
            bool r = false;
            switch (op) {
                case BinOp::Lt: r = sa < sb; break;
                case BinOp::Le: r = sa <= sb; break;
                case BinOp::Gt: r = sa > sb; break;
                default:        r = sa >= sb; break;
            }
            out = r ? 1 : 0;
            return true;
        }
        case BinOp::LtU: out = a < b; return true;
        case BinOp::LeU: out = a <= b; return true;
        case BinOp::GtU: out = a > b; return true;
        case BinOp::GeU: out = a >= b; return true;
        default: return false;
    }
}

// Structural helpers -------------------------------------------------------

// Inner operand when e is `~x` (UnOp::BitNot), else nullptr.
ExprPtr bitNotOperand(const ExprPtr& e) {
    if (e && e->kind == Expr::Kind::Un && e->unOp == UnOp::BitNot)
        return e->lhs;
    return nullptr;
}
ExprPtr negOperand(const ExprPtr& e) {
    if (e && e->kind == Expr::Kind::Un && e->unOp == UnOp::Neg)
        return e->lhs;
    return nullptr;
}
// q when p is exactly `~q`, else nullptr.
ExprPtr complementOf(const ExprPtr& p, const ExprPtr& q) {
    ExprPtr inner = bitNotOperand(p);
    if (inner && q && sameExpr(inner, q)) return q;
    return nullptr;
}

// Unordered operand-pair equality between two Bin nodes: succeeds when
// {p->lhs, p->rhs} == {q->lhs, q->rhs} under sameExpr (commutative ops).
bool samePair(const ExprPtr& p, const ExprPtr& q, ExprPtr& x, ExprPtr& y) {
    if (!p || !q || p->kind != Expr::Kind::Bin ||
        q->kind != Expr::Kind::Bin)
        return false;
    const ExprPtr& a = p->lhs;
    const ExprPtr& b = p->rhs;
    const ExprPtr& c = q->lhs;
    const ExprPtr& d = q->rhs;
    if (!a || !b || !c || !d) return false;
    if ((sameExpr(a, c) && sameExpr(b, d)) ||
        (sameExpr(a, d) && sameExpr(b, c))) {
        x = a;
        y = b;
        return true;
    }
    return false;
}
bool samePairOp(const ExprPtr& p, BinOp po, const ExprPtr& q, BinOp qo,
                ExprPtr& x, ExprPtr& y) {
    if (!p || !q || p->kind != Expr::Kind::Bin || p->binOp != po ||
        q->kind != Expr::Kind::Bin || q->binOp != qo)
        return false;
    return samePair(p, q, x, y);
}

// ---------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------

// Boolean triangle: `opE(g1(x,y), g2(x,y))` with opE,g1,g2 in {And,Or,Xor}.
// All three ops act independently per bit, so the composition is a fixed
// 2-input boolean function f(a,b); the 4-case truth table below decides it
// exactly for every bit position at any width. x and y each appear twice in
// the input and at most once in the result, so both must be pure.
int mbaBit(BinOp op, int a, int b) {
    switch (op) {
        case BinOp::And: return a & b;
        case BinOp::Or:  return a | b;
        case BinOp::Xor: return a ^ b;
        default:         return 0;
    }
}
bool mbaBitOp(BinOp op) {
    return op == BinOp::And || op == BinOp::Or || op == BinOp::Xor;
}
bool mbaTableEq(const int* f, const int* t) {
    return f[0] == t[0] && f[1] == t[1] && f[2] == t[2] && f[3] == t[3];
}

ExprPtr mbaTriangle(const ExprPtr& e, BinOp opE, unsigned w) {
    const ExprPtr& c1 = e->lhs;
    const ExprPtr& c2 = e->rhs;
    if (!c1 || !c2 || c1->kind != Expr::Kind::Bin ||
        c2->kind != Expr::Kind::Bin || !mbaBitOp(c1->binOp) ||
        !mbaBitOp(c2->binOp))
        return nullptr;
    ExprPtr x, y;
    if (!samePair(c1, c2, x, y)) return nullptr;
    if (!isPure(x) || !isPure(y)) return nullptr;

    // Index order: (a,b) = (0,0), (0,1), (1,0), (1,1).
    static const int kIdx[4][2] = {{0, 0}, {0, 1}, {1, 0}, {1, 1}};
    int f[4];
    for (int i = 0; i < 4; ++i)
        f[i] = mbaBit(opE, mbaBit(c1->binOp, kIdx[i][0], kIdx[i][1]),
                      mbaBit(c2->binOp, kIdx[i][0], kIdx[i][1]));

    static const int kAnd[4]  = {0, 0, 0, 1};
    static const int kOr[4]   = {0, 1, 1, 1};
    static const int kXor[4]  = {0, 1, 1, 0};
    static const int kNAnd[4] = {1, 1, 1, 0};
    static const int kNOr[4]  = {1, 0, 0, 0};
    static const int kNXor[4] = {1, 0, 0, 1};
    static const int kZero[4] = {0, 0, 0, 0};
    static const int kOnes[4] = {1, 1, 1, 1};
    static const int kA[4]    = {0, 0, 1, 1};
    static const int kB[4]    = {0, 1, 0, 1};
    static const int kNA[4]   = {1, 1, 0, 0};
    static const int kNB[4]   = {1, 0, 1, 0};
    const uint64_t allOnes = mbaMask(w);

    if (mbaTableEq(f, kAnd))  return rawBin(BinOp::And, x, y);
    if (mbaTableEq(f, kOr))   return rawBin(BinOp::Or, x, y);
    if (mbaTableEq(f, kXor))  return rawBin(BinOp::Xor, x, y);
    if (mbaTableEq(f, kNAnd)) return rawNot(rawBin(BinOp::And, x, y));
    if (mbaTableEq(f, kNOr))  return rawNot(rawBin(BinOp::Or, x, y));
    if (mbaTableEq(f, kNXor)) return rawNot(rawBin(BinOp::Xor, x, y));
    if (mbaTableEq(f, kZero)) return mbaImm(0, w);
    if (mbaTableEq(f, kOnes)) return mbaImm(allOnes, w);
    if (mbaTableEq(f, kA))    return x;
    if (mbaTableEq(f, kB))    return y;
    if (mbaTableEq(f, kNA))   return rawNot(x);
    if (mbaTableEq(f, kNB))   return rawNot(y);
    return nullptr;
}

// The And(x,y) node inside a `2 * (x & y)` term: Shl(t,1), Mul(t,2)/Mul(2,t),
// or Add(t,t). Returns the candidate inner node; the caller verifies it is
// an And over the xor's operand pair. Requires w >= 2 (a 1-bit shift amount
// is only `<<1` when w > 1).
ExprPtr mbaDoubleAndOperand(const ExprPtr& dn, unsigned w) {
    if (!dn || dn->kind != Expr::Kind::Bin) return nullptr;
    if (w < 2) return nullptr;
    if (dn->binOp == BinOp::Shl && mbaImmIs(dn->rhs, 1, w))
        return dn->lhs;
    if (dn->binOp == BinOp::Mul) {
        if (mbaImmIs(dn->rhs, 2, w) && dn->lhs->kind != Expr::Kind::Imm)
            return dn->lhs;
        if (mbaImmIs(dn->lhs, 2, w) && dn->rhs->kind != Expr::Kind::Imm)
            return dn->rhs;
    }
    if (dn->binOp == BinOp::Add && dn->lhs && dn->rhs &&
        sameExpr(dn->lhs, dn->rhs))
        return dn->lhs;
    return nullptr;
}

// `(x^y) + 2*(x&y)` in either operand order -> x + y.
bool mbaCarryAdd(const ExprPtr& e, unsigned w, ExprPtr& x, ExprPtr& y) {
    for (int s = 0; s < 2; ++s) {
        const ExprPtr& xn = s ? e->rhs : e->lhs;
        const ExprPtr& dn = s ? e->lhs : e->rhs;
        if (!xn || xn->kind != Expr::Kind::Bin || xn->binOp != BinOp::Xor)
            continue;
        const ExprPtr an = mbaDoubleAndOperand(dn, w);
        if (!an || an->kind != Expr::Kind::Bin || an->binOp != BinOp::And)
            continue;
        if (samePair(xn, an, x, y)) return true;
    }
    return false;
}

ExprPtr mbaBinRule(const ExprPtr& e, unsigned w) {
    const BinOp op = e->binOp;
    const ExprPtr& L = e->lhs;
    const ExprPtr& R = e->rhs;
    if (!L || !R) return nullptr;
    const uint64_t allOnes = mbaMask(w);

    // 1. Constant fold (width-aware; see mbaFoldBinConst).
    if (L->kind == Expr::Kind::Imm && R->kind == Expr::Kind::Imm) {
        uint64_t v = 0;
        if (mbaFoldBinConst(op, L->imm, R->imm, w, v))
            return mbaImm(v, w);
        return nullptr;
    }

    // 2. Same operands: x&x = x|x = x, x^x = x-x = 0. Dropping one
    //    evaluation requires purity (makeBin's convention).
    if (sameExpr(L, R) && isPure(L)) {
        if (op == BinOp::And || op == BinOp::Or) return L;
        if (op == BinOp::Xor || op == BinOp::Sub) return mbaImm(0, w);
    }

    // 3. Immediate identities / annihilators, all exact mod 2^w. The
    //    absorbing folds (x*0, x&0, x|-1) discard an operand without a
    //    purity check, matching Expr::makeBin's precedent.
    switch (op) {
        case BinOp::Add:
            if (mbaImmIs(R, 0, w)) return L;
            if (mbaImmIs(L, 0, w)) return R;
            break;
        case BinOp::Sub:
            if (mbaImmIs(R, 0, w)) return L;
            if (mbaImmIs(L, 0, w)) return rawUn(UnOp::Neg, R);
            break;
        case BinOp::Mul: {
            // x*0 = 0, x*1 = x, x*allOnes = -x (x*(2^w-1) == -x mod 2^w).
            const ExprPtr* xs = nullptr;
            uint64_t mv = 0;
            if (R->kind == Expr::Kind::Imm && L->kind != Expr::Kind::Imm) {
                xs = &L;
                mv = static_cast<uint64_t>(R->imm) & allOnes;
            } else if (L->kind == Expr::Kind::Imm &&
                       R->kind != Expr::Kind::Imm) {
                xs = &R;
                mv = static_cast<uint64_t>(L->imm) & allOnes;
            }
            if (xs) {
                if (mv == 0) return mbaImm(0, w);
                if (mv == 1) return *xs;
                if (mv == allOnes) return rawUn(UnOp::Neg, *xs);
            }
            break;
        }
        case BinOp::And:
            if (mbaImmIs(R, 0, w) || mbaImmIs(L, 0, w)) return mbaImm(0, w);
            if (mbaImmIs(R, allOnes, w)) return L;
            if (mbaImmIs(L, allOnes, w)) return R;
            break;
        case BinOp::Or:
            if (mbaImmIs(R, 0, w)) return L;
            if (mbaImmIs(L, 0, w)) return R;
            if (mbaImmIs(R, allOnes, w) || mbaImmIs(L, allOnes, w))
                return mbaImm(allOnes, w);
            break;
        case BinOp::Xor:
            if (mbaImmIs(R, 0, w)) return L;
            if (mbaImmIs(L, 0, w)) return R;
            if (mbaImmIs(R, allOnes, w)) return rawNot(L);
            if (mbaImmIs(L, allOnes, w)) return rawNot(R);
            break;
        case BinOp::Shl:
        case BinOp::Shr:
        case BinOp::Sar:
            if (mbaImmIs(R, 0, w)) return L;
            break;
        default:
            break;
    }

    // 4. `x + ~y + 1` == `x - y` and Neg canonical forms. Every rewrite
    //    preserves the operand multiset — each subexpression is still
    //    evaluated exactly once — so no purity check is needed.
    //    (~y = -y-1 mod 2^w, hence ~y+1 = -y and a+~b+1 = a-b.)
    if (op == BinOp::Add) {
        for (int s = 0; s < 2; ++s) {
            const ExprPtr& one = s ? L : R;
            const ExprPtr& u = s ? R : L;
            if (!mbaImmIs(one, 1, w)) continue;
            if (ExprPtr b = bitNotOperand(u))
                return rawUn(UnOp::Neg, b);                    // ~b + 1 = -b
            if (u->kind == Expr::Kind::Bin && u->binOp == BinOp::Add) {
                ExprPtr b1 = bitNotOperand(u->lhs);
                ExprPtr b2 = bitNotOperand(u->rhs);
                if (b1 && !b2) return rawBin(BinOp::Sub, u->rhs, b1);
                if (b2 && !b1) return rawBin(BinOp::Sub, u->lhs, b2);
                // ~p + ~q + 1 == ~(p+q): same node count, not simpler.
            }
        }
        // (-x)+y = y-x ; x+(-y) = x-y ; (-x)+(-y) = -(x+y).
        if (ExprPtr nx = negOperand(L)) {
            if (ExprPtr ny = negOperand(R))
                return rawUn(UnOp::Neg, rawBin(BinOp::Add, nx, ny));
            return rawBin(BinOp::Sub, R, nx);
        }
        if (ExprPtr ny = negOperand(R))
            return rawBin(BinOp::Sub, L, ny);
    }
    if (op == BinOp::Sub) {
        // x-(-y) = x+y ; (-x)-(-y) = y-x ; (-x)-y = -(x+y).
        if (ExprPtr ny = negOperand(R)) {
            if (ExprPtr nx = negOperand(L))
                return rawBin(BinOp::Sub, ny, nx);
            return rawBin(BinOp::Add, L, ny);
        }
        if (ExprPtr nx = negOperand(L))
            return rawUn(UnOp::Neg, rawBin(BinOp::Add, nx, R));
    }

    // 5. `x` vs `~x` complements. Or/Xor/Add of complements yield allOnes,
    //    And yields 0; both evaluations of x disappear, so x must be pure.
    if (op == BinOp::Or || op == BinOp::And || op == BinOp::Xor ||
        op == BinOp::Add) {
        ExprPtr a = complementOf(L, R);
        if (!a) a = complementOf(R, L);
        if (a && isPure(a)) {
            if (op == BinOp::And) return mbaImm(0, w);
            return mbaImm(allOnes, w);
        }
    }

    // 6. `~x ^ ~y` == `x ^ y`; De Morgan outward: `~x & ~y` == `~(x|y)`,
    //    `~x | ~y` == `~(x & y)`. Operand multisets are preserved — no
    //    purity requirement. Identical bases are excluded: the
    //    self-operand rules above already cover them.
    if (op == BinOp::Xor) {
        ExprPtr x = bitNotOperand(L);
        ExprPtr y = bitNotOperand(R);
        if (x && y && !sameExpr(x, y))
            return rawBin(BinOp::Xor, x, y);
    }
    if (op == BinOp::And || op == BinOp::Or) {
        ExprPtr x = bitNotOperand(L);
        ExprPtr y = bitNotOperand(R);
        if (x && y && !sameExpr(x, y)) {
            const BinOp inner = op == BinOp::And ? BinOp::Or : BinOp::And;
            return rawNot(rawBin(inner, x, y));
        }
    }

    // 7. Boolean triangle over a shared operand pair (see mbaTriangle).
    if (op == BinOp::And || op == BinOp::Or || op == BinOp::Xor) {
        if (ExprPtr r = mbaTriangle(e, op, w)) return r;
    }

    // 8. Pair decompositions, exact in Z hence mod 2^w:
    //    (x|y) + (x&y) = (x^y) + 2(x&y) = x + y
    //    (x|y) - (x&y) = x ^ y ;  (x&y) - (x|y) = -(x ^ y)
    //    x and y appear twice in the input, once in the output: both pure.
    if (op == BinOp::Add) {
        ExprPtr x, y;
        if ((samePairOp(L, BinOp::Or, R, BinOp::And, x, y) ||
             samePairOp(L, BinOp::And, R, BinOp::Or, x, y)) &&
            isPure(x) && isPure(y))
            return rawBin(BinOp::Add, x, y);
        if (mbaCarryAdd(e, w, x, y) && isPure(x) && isPure(y))
            return rawBin(BinOp::Add, x, y);
    }
    if (op == BinOp::Sub) {
        ExprPtr x, y;
        if (samePairOp(L, BinOp::Or, R, BinOp::And, x, y) &&
            isPure(x) && isPure(y))
            return rawBin(BinOp::Xor, x, y);
        if (samePairOp(L, BinOp::And, R, BinOp::Or, x, y) &&
            isPure(x) && isPure(y))
            return rawUn(UnOp::Neg, rawBin(BinOp::Xor, x, y));
    }

    // 9. `x * 2^k` == `x << k` for k < w (exact mod 2^w; k == 0 was an
    //    identity above). The masked constant must be a power of two.
    if (op == BinOp::Mul) {
        for (int s = 0; s < 2; ++s) {
            const ExprPtr& iv = s ? L : R;
            const ExprPtr& xv = s ? R : L;
            if (iv->kind != Expr::Kind::Imm ||
                xv->kind == Expr::Kind::Imm)
                continue;
            const uint64_t m =
                static_cast<uint64_t>(iv->imm) & allOnes;
            if (m == 0 || (m & (m - 1)) != 0) continue;
            int k = 0;
            while ((m >> k) > 1) ++k;
            if (k == 0 || k >= static_cast<int>(w)) continue;
            return rawBin(BinOp::Shl, xv, mbaImm(k, w));
        }
    }

    return nullptr;
}

ExprPtr mbaUnRule(const ExprPtr& e, unsigned w) {
    const ExprPtr& a = e->lhs;
    if (!a) return nullptr;
    const uint64_t m = mbaMask(w);

    // Constant fold for the modeled unary ops.
    if (a->kind == Expr::Kind::Imm) {
        const uint64_t v = static_cast<uint64_t>(a->imm) & m;
        switch (e->unOp) {
            case UnOp::Neg:     return mbaImm((0ull - v) & m, w);
            case UnOp::BitNot:  return mbaImm(~v & m, w);
            case UnOp::LogNot:  return mbaImm(v == 0 ? 1 : 0, w);
            default:            return nullptr;
        }
    }

    // Multiset-preserving canonical forms — no purity requirement.
    switch (e->unOp) {
        case UnOp::Neg:
            if (a->kind == Expr::Kind::Un && a->unOp == UnOp::Neg)
                return a->lhs;                                   // --x = x
            if (a->kind == Expr::Kind::Bin && a->binOp == BinOp::Sub)
                return rawBin(BinOp::Sub, a->rhs, a->lhs);       // -(a-b)=b-a
            if (a->kind == Expr::Kind::Un && a->unOp == UnOp::BitNot)
                return rawBin(BinOp::Add, a->lhs, mbaImm(1, w)); // -(~x)=x+1
            break;
        case UnOp::BitNot:
            if (a->kind == Expr::Kind::Un && a->unOp == UnOp::BitNot)
                return a->lhs;                                   // ~~x = x
            if (a->kind == Expr::Kind::Un && a->unOp == UnOp::Neg)
                return rawBin(BinOp::Sub, a->lhs, mbaImm(1, w));  // ~(-x)=x-1
            break;
        default:
            break;
    }
    return nullptr;
}

ExprPtr mbaRuleOnce(const ExprPtr& e, unsigned w) {
    if (!e || w == 0 || w > 64) return nullptr;
    if (e->kind == Expr::Kind::Bin) return mbaBinRule(e, w);
    if (e->kind == Expr::Kind::Un) return mbaUnRule(e, w);
    return nullptr;
}

// ---------------------------------------------------------------------------
// Traversal: bottom-up over the DAG with per-call memoization (Expr is
// immutable and hash-consed, so shared subtrees rewrite once) and a fuel
// bound on accepted rewrites — same discipline as RulePool::rewriteNode.
// ---------------------------------------------------------------------------

struct MbaState {
    int fuel = 0;
    std::unordered_map<const Expr*, ExprPtr> memo;
};

ExprPtr mbaRewrite(const ExprPtr& e, const ArchInfo& arch, int depth,
                   MbaState& st) {
    if (!e || depth > kMbaMaxDepth || st.fuel <= 0) return e;
    if (const auto it = st.memo.find(e.get()); it != st.memo.end())
        return it->second;

    const auto child = [&](const ExprPtr& c) {
        return mbaRewrite(c, arch, depth + 1, st);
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

    // Rule fixpoint at this node: a fired rule restarts the scan so cascades
    // (e.g. De Morgan feeding a complement fold) converge. Fuel bounds the
    // total accepted rewrites; exhaustion returns the last stable form,
    // which is sound because every rule preserves semantics.
    for (;;) {
        if (st.fuel <= 0) break;
        const unsigned w = mbaWidth(cur, arch, 0);
        ExprPtr next = mbaRuleOnce(cur, w);
        if (!next || next.get() == cur.get()) break;
        --st.fuel;
        cur = next;
    }

    st.memo[e.get()] = cur;
    return cur;
}

}  // namespace

ExprPtr mbaSimplifyExpr(const ExprPtr& e, const ArchInfo& arch, int depth) {
    if (!e || depth > kMbaMaxDepth) return e;
    MbaState st;
    st.fuel = kMbaFuel;
    return mbaRewrite(e, arch, depth, st);
}

void mbaSimplifyFunction(Function& fn, const ArchInfo& arch) {
    for (auto& block : fn.blocks) {
        for (auto& s : block.stmts) {
            switch (s.kind) {
                case StmtKind::Assign:
                    s.value = mbaSimplifyExpr(s.value, arch);
                    break;
                case StmtKind::Store:
                    s.addr = mbaSimplifyExpr(s.addr, arch);
                    s.value = mbaSimplifyExpr(s.value, arch);
                    s.mask = mbaSimplifyExpr(s.mask, arch);
                    break;
                case StmtKind::Call:
                    s.callee = mbaSimplifyExpr(s.callee, arch);
                    s.cond = mbaSimplifyExpr(s.cond, arch);
                    for (auto& a : s.args) a = mbaSimplifyExpr(a, arch);
                    break;
                case StmtKind::Syscall:
                    break;
            }
        }
        Terminator& t = block.term;
        t.cond = mbaSimplifyExpr(t.cond, arch);
        t.targetExpr = mbaSimplifyExpr(t.targetExpr, arch);
        t.retVal = mbaSimplifyExpr(t.retVal, arch);
        t.switchIndex = mbaSimplifyExpr(t.switchIndex, arch);
        for (auto& a : t.tailArgs) a = mbaSimplifyExpr(a, arch);
    }
}

}  // namespace dc
