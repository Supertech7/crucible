// IR expression-folder and core-pass unit tests. Exercises Expr::makeBin
// constant folding (evalBin/evalFpBin edge cases), algebraic fold
// identities including the isPure negative controls, Expr::intern
// hash-consing pointer identity, and a couple of simplifyFunction
// pass-level checks on hand-built Functions. Self-contained executable
// (dc_ir_fold_tests), mirroring dc_ir_path_switch_tests.

#include "dc/ir.hpp"
#include "dc/passes.hpp"

#include <cstdint>
#include <cstdio>
#include <string>

namespace {

int failures = 0;

#define CHECK(condition, ...)                                                          \
    do {                                                                          \
        if (!(condition)) {                                                       \
            std::fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__,           \
                         __LINE__, #condition);                                   \
            ++failures;                                                           \
        }                                                                         \
    } while (false)

using namespace dc;

const ExprPtr x = Expr::makeReg(rv::A0);
const ExprPtr y = Expr::makeReg(rv::A1);
// A Load is impure (isPure == false): folding rules that would drop or
// duplicate it must not fire.
const ExprPtr ld = Expr::makeLoad(Expr::makeReg(rv::A0), 4, true);

bool isImm(const ExprPtr& e, int64_t v) {
    return e && e->kind == Expr::Kind::Imm && e->imm == v;
}
bool isBin(const ExprPtr& e, BinOp op) {
    return e && e->kind == Expr::Kind::Bin && e->binOp == op;
}

// ---------------------------------------------------------------------------
// evalBin edge cases (reached through makeBin on two Imm operands, or via
// the symbolic identities for non-Imm divisors).
// ---------------------------------------------------------------------------

void testEvalBinDivRem() {
    // INT32_MIN / -1 wraps to INT32_MIN (RV32M: no trap).
    CHECK(isImm(Expr::makeBin(BinOp::Div, Expr::makeImm(INT32_MIN),
                              Expr::makeImm(-1)),
                INT32_MIN));
    // INT32_MIN % -1 == 0.
    CHECK(isImm(Expr::makeBin(BinOp::Rem, Expr::makeImm(INT32_MIN),
                              Expr::makeImm(-1)), 0));
    // x / 0 == -1 for both signed and unsigned division.
    CHECK(isImm(Expr::makeBin(BinOp::Div, x, Expr::makeImm(0)), -1));
    CHECK(isImm(Expr::makeBin(BinOp::DivU, x, Expr::makeImm(0)), -1));
    CHECK(isImm(Expr::makeBin(BinOp::Div, Expr::makeImm(7),
                              Expr::makeImm(0)), -1));
    // x % 0 == x (the dividend), signed and unsigned.
    CHECK(Expr::makeBin(BinOp::Rem, x, Expr::makeImm(0)) == x);
    CHECK(Expr::makeBin(BinOp::RemU, x, Expr::makeImm(0)) == x);
    CHECK(isImm(Expr::makeBin(BinOp::Rem, Expr::makeImm(7),
                              Expr::makeImm(0)), 7));
    // Truncation toward zero and unsigned reinterpretation.
    CHECK(isImm(Expr::makeBin(BinOp::Div, Expr::makeImm(-7),
                              Expr::makeImm(2)), -3));
    CHECK(isImm(Expr::makeBin(BinOp::DivU, Expr::makeImm(-1),
                              Expr::makeImm(2)), 0x7fffffff));
    CHECK(isImm(Expr::makeBin(BinOp::Rem, Expr::makeImm(-7),
                              Expr::makeImm(2)), -1));
    CHECK(isImm(Expr::makeBin(BinOp::RemU, Expr::makeImm(-1),
                              Expr::makeImm(8)), 7));
}

void testEvalBinShifts() {
    // Shift amounts outside [0,31] do not fold: the raw Bin node survives
    // (the emulator masks the amount at execution time).
    CHECK(isBin(Expr::makeBin(BinOp::Shl, Expr::makeImm(1),
                              Expr::makeImm(32)), BinOp::Shl));
    CHECK(isBin(Expr::makeBin(BinOp::Shr, Expr::makeImm(8),
                              Expr::makeImm(-1)), BinOp::Shr));
    CHECK(isBin(Expr::makeBin(BinOp::Sar, x, Expr::makeImm(32)),
                BinOp::Sar));
    // In-range folds: wrap32 arithmetic, logical vs arithmetic right shift.
    CHECK(isImm(Expr::makeBin(BinOp::Shl, Expr::makeImm(1),
                              Expr::makeImm(31)), INT32_MIN));
    CHECK(isImm(Expr::makeBin(BinOp::Shr, Expr::makeImm(-1),
                              Expr::makeImm(4)), 0x0fffffff));
    CHECK(isImm(Expr::makeBin(BinOp::Sar, Expr::makeImm(-8),
                              Expr::makeImm(1)), -4));
    CHECK(isImm(Expr::makeBin(BinOp::Sar, Expr::makeImm(-1),
                              Expr::makeImm(31)), -1));
}

void testEvalBinMulHighClmul() {
    // High-word multiplies fold on Imm pairs.
    CHECK(isImm(Expr::makeBin(BinOp::MulH, Expr::makeImm(0x7fffffff),
                              Expr::makeImm(2)), 0));
    // MulHU: (uint32)-1 * 2 = 0x1fffffffe -> high word 1.
    CHECK(isImm(Expr::makeBin(BinOp::MulHU, Expr::makeImm(-1),
                              Expr::makeImm(2)), 1));
    // MulHSU: signed -2 * unsigned 0x80000000 -> high word of
    // -2 * 2147483648 = -4294967296 -> -1.
    CHECK(isImm(Expr::makeBin(BinOp::MulHSU, Expr::makeImm(-2),
                              Expr::makeImm(INT32_MIN)), -1));
    // Non-Imm operands stay symbolic.
    CHECK(isBin(Expr::makeBin(BinOp::MulH, x, Expr::makeImm(3)),
                BinOp::MulH));
    // Zbc carry-less multiply windows (values verified against a
    // shift-and-xor GF(2) reference).
    CHECK(isImm(Expr::makeBin(BinOp::Clmul, Expr::makeImm(3),
                              Expr::makeImm(5)), 0xf));
    CHECK(isImm(Expr::makeBin(BinOp::ClmulH, Expr::makeImm(0x12345678),
                              Expr::makeImm(0x9abcdef0)), 0x8860e94));
    CHECK(isImm(Expr::makeBin(BinOp::ClmulR, Expr::makeImm(0x12345678),
                              Expr::makeImm(0x9abcdef0)), 0x110c1d28));
    CHECK(isBin(Expr::makeBin(BinOp::Clmul, x, Expr::makeImm(5)),
                BinOp::Clmul));
}

void testEvalFpBin() {
    // fp::doubleToBits produces the raw IEEE pattern for width 4/8.
    const ExprPtr one = Expr::makeFImm(fp::doubleToBits(1.0, 4), 4);
    const ExprPtr two = Expr::makeFImm(fp::doubleToBits(2.0, 4), 4);
    const ExprPtr three = Expr::makeBin(BinOp::FAddS, one, two);
    CHECK(three->kind == Expr::Kind::FImm && three->width == 4);
    CHECK(three->imm == fp::doubleToBits(3.0, 4));
    // 0.0f / 0.0f folds to the canonical single-precision NaN.
    const ExprPtr zero = Expr::makeFImm(fp::doubleToBits(0.0, 4), 4);
    const ExprPtr nan = Expr::makeBin(BinOp::FDivS, zero, zero);
    CHECK(nan->kind == Expr::Kind::FImm);
    CHECK(nan->imm == fp::canonicalNan(4));
    // Ordered compares with a NaN operand are false; eq is false too.
    const ExprPtr nanF = Expr::makeFImm(fp::canonicalNan(4), 4);
    CHECK(isImm(Expr::makeBin(BinOp::FEqS, nanF, one), 0));
    CHECK(isImm(Expr::makeBin(BinOp::FLtS, nanF, one), 0));
    CHECK(isImm(Expr::makeBin(BinOp::FLeS, one, nanF), 0));
    CHECK(isImm(Expr::makeBin(BinOp::FEqS, one, one), 1));
    CHECK(isImm(Expr::makeBin(BinOp::FLtS, one, two), 1));
    // Double-precision fold agrees.
    const ExprPtr d1 = Expr::makeFImm(fp::doubleToBits(1.5, 8), 8);
    const ExprPtr d2 = Expr::makeFImm(fp::doubleToBits(0.5, 8), 8);
    const ExprPtr dsum = Expr::makeBin(BinOp::FAddD, d1, d2);
    CHECK(dsum->kind == Expr::Kind::FImm && dsum->width == 8);
    CHECK(dsum->imm == fp::doubleToBits(2.0, 8));
    // Non-FImm operands stay symbolic.
    CHECK(isBin(Expr::makeBin(BinOp::FAddS, x, one), BinOp::FAddS));
}

// ---------------------------------------------------------------------------
// makeBin algebraic identities.
// ---------------------------------------------------------------------------

void testAddSubIdentities() {
    CHECK(Expr::makeBin(BinOp::Add, x, Expr::makeImm(0)) == x);
    CHECK(Expr::makeBin(BinOp::Add, Expr::makeImm(0), x) == x);
    CHECK(Expr::makeBin(BinOp::Sub, x, Expr::makeImm(0)) == x);
    // 0 - x -> -(x)
    const ExprPtr negX = Expr::makeBin(BinOp::Sub, Expr::makeImm(0), x);
    CHECK(negX->kind == Expr::Kind::Un && negX->unOp == UnOp::Neg &&
          negX->lhs == x);
    // Negative constants canonicalize to the opposite op.
    CHECK(isBin(Expr::makeBin(BinOp::Add, x, Expr::makeImm(-5)),
                BinOp::Sub));
    CHECK(Expr::makeBin(BinOp::Add, x, Expr::makeImm(-5))->rhs->imm == 5);
    CHECK(isBin(Expr::makeBin(BinOp::Sub, x, Expr::makeImm(-5)),
                BinOp::Add));
    // Constant regrouping: (x + 3) + 4 -> x + 7; (x + 3) - 4 -> x - 1.
    const ExprPtr x3 = Expr::makeBin(BinOp::Add, x, Expr::makeImm(3));
    const ExprPtr folded = Expr::makeBin(BinOp::Add, x3, Expr::makeImm(4));
    CHECK(isBin(folded, BinOp::Add) && folded->lhs == x &&
          folded->rhs->imm == 7);
    const ExprPtr foldedSub =
        Expr::makeBin(BinOp::Sub, x3, Expr::makeImm(4));
    CHECK(isBin(foldedSub, BinOp::Sub) && foldedSub->lhs == x &&
          foldedSub->rhs->imm == 1);
    // Doubling idiom on a pure operand: x + x -> x << 1 (x * 2 folds on to
    // the shift). Impure operands must not fold.
    CHECK(isBin(Expr::makeBin(BinOp::Add, x, x), BinOp::Shl) &&
          Expr::makeBin(BinOp::Add, x, x)->rhs->imm == 1);
    CHECK(isBin(Expr::makeBin(BinOp::Add, ld, ld), BinOp::Add));
    CHECK(isImm(Expr::makeBin(BinOp::Sub, x, x), 0));
    // Impure x - x must NOT fold to 0.
    CHECK(isBin(Expr::makeBin(BinOp::Sub, ld, ld), BinOp::Sub));
    CHECK(!isImm(Expr::makeBin(BinOp::Sub, ld, ld), 0));
}

void testMulDivIdentities() {
    CHECK(Expr::makeBin(BinOp::Mul, x, Expr::makeImm(1)) == x);
    CHECK(Expr::makeBin(BinOp::Mul, Expr::makeImm(1), x) == x);
    CHECK(isImm(Expr::makeBin(BinOp::Mul, x, Expr::makeImm(0)), 0));
    // x * 0 folds even for an impure operand: the folder treats loads as
    // non-trapping, so dropping the read is sound here.
    CHECK(isImm(Expr::makeBin(BinOp::Mul, ld, Expr::makeImm(0)), 0));
    // Power-of-two multiply -> shift.
    CHECK(isBin(Expr::makeBin(BinOp::Mul, x, Expr::makeImm(4)),
                BinOp::Shl));
    CHECK(Expr::makeBin(BinOp::Mul, x, Expr::makeImm(4))->rhs->imm == 2);
    // x * -1 -> -x.
    CHECK(Expr::makeBin(BinOp::Mul, x, Expr::makeImm(-1))->kind ==
          Expr::Kind::Un);
    CHECK(Expr::makeBin(BinOp::Mul, x, Expr::makeImm(-1))->unOp ==
          UnOp::Neg);
    // Division identities.
    CHECK(Expr::makeBin(BinOp::Div, x, Expr::makeImm(1)) == x);
    CHECK(Expr::makeBin(BinOp::Div, x, Expr::makeImm(0)) &&
          isImm(Expr::makeBin(BinOp::Div, x, Expr::makeImm(0)), -1));
    CHECK(Expr::makeBin(BinOp::Div, x, Expr::makeImm(-1))->kind ==
          Expr::Kind::Un);
    // Signed div by a positive power of two expands to the
    // round-toward-zero shift+bias sequence: (x + ((x >> 31) & (d-1))) >> k.
    const ExprPtr d4 = Expr::makeBin(BinOp::Div, x, Expr::makeImm(4));
    CHECK(isBin(d4, BinOp::Sar) && d4->rhs->imm == 2);
    CHECK(d4->lhs->kind == Expr::Kind::Bin &&
          d4->lhs->binOp == BinOp::Add);
    // Unsigned div by a power of two is a plain logical shift.
    const ExprPtr du8 = Expr::makeBin(BinOp::DivU, x, Expr::makeImm(8));
    CHECK(isBin(du8, BinOp::Shr) && du8->rhs->imm == 3 && du8->lhs == x);
    // DivU by 0xFFFFFFFF (-1) is x == 0xFFFFFFFF.
    CHECK(isBin(Expr::makeBin(BinOp::DivU, x, Expr::makeImm(-1)),
                BinOp::Eq));
    // A NEGATIVE power-of-two divisor must not take the bias path:
    // 0x80000000 == INT32_MIN, where x / d is 0 or 1, not a shift.
    CHECK(isBin(Expr::makeBin(BinOp::Div, x, Expr::makeImm(INT32_MIN)),
                BinOp::Div));
    // The signed-div pow2 expansion requires a pure lhs (it duplicates
    // x); a load must stay a Div.
    CHECK(isBin(Expr::makeBin(BinOp::Div, ld, Expr::makeImm(4)),
                BinOp::Div));
    // Remainder identities.
    CHECK(isImm(Expr::makeBin(BinOp::Rem, x, Expr::makeImm(1)), 0));
    CHECK(Expr::makeBin(BinOp::Rem, x, Expr::makeImm(0)) == x);
    CHECK(isImm(Expr::makeBin(BinOp::Rem, x, Expr::makeImm(-1)), 0));
    CHECK(Expr::makeBin(BinOp::RemU, x, Expr::makeImm(0)) == x);
    // Unsigned rem by a power of two is a mask.
    const ExprPtr ru8 = Expr::makeBin(BinOp::RemU, x, Expr::makeImm(8));
    CHECK(isBin(ru8, BinOp::And) && ru8->rhs->imm == 7 && ru8->lhs == x);
    // Signed rem by a power of two expands through the div fixup; the
    // top node is x - (quotient * d).
    CHECK(isBin(Expr::makeBin(BinOp::Rem, x, Expr::makeImm(4)),
                BinOp::Sub));
}

void testLogicIdentities() {
    CHECK(isImm(Expr::makeBin(BinOp::And, x, Expr::makeImm(0)), 0));
    CHECK(Expr::makeBin(BinOp::And, x, Expr::makeImm(-1)) == x);
    CHECK(Expr::makeBin(BinOp::And, x, x) == x);
    // Impure x & x must NOT fold to x.
    CHECK(isBin(Expr::makeBin(BinOp::And, ld, ld), BinOp::And));
    CHECK(Expr::makeBin(BinOp::Or, x, Expr::makeImm(0)) == x);
    CHECK(isImm(Expr::makeBin(BinOp::Or, x, Expr::makeImm(-1)), -1));
    CHECK(Expr::makeBin(BinOp::Or, x, x) == x);
    CHECK(isBin(Expr::makeBin(BinOp::Or, ld, ld), BinOp::Or));
    CHECK(Expr::makeBin(BinOp::Xor, x, Expr::makeImm(0)) == x);
    CHECK(isImm(Expr::makeBin(BinOp::Xor, x, x), 0));
    CHECK(isBin(Expr::makeBin(BinOp::Xor, ld, ld), BinOp::Xor));
    // All-ones mask is bitwise complement.
    CHECK(Expr::makeBin(BinOp::Xor, x, Expr::makeImm(-1))->kind ==
          Expr::Kind::Un);
    CHECK(Expr::makeBin(BinOp::Xor, x, Expr::makeImm(-1))->unOp ==
          UnOp::BitNot);
}

void testShiftMaskIdentities() {
    // Shift by zero is the identity.
    CHECK(Expr::makeBin(BinOp::Shl, x, Expr::makeImm(0)) == x);
    CHECK(Expr::makeBin(BinOp::Shr, x, Expr::makeImm(0)) == x);
    CHECK(Expr::makeBin(BinOp::Sar, x, Expr::makeImm(0)) == x);
    // (x << k) >>u k keeps the low 32-k bits -> x & ((1 << (32-k)) - 1).
    const ExprPtr m1 = Expr::makeBin(
        BinOp::Shr, Expr::makeBin(BinOp::Shl, x, Expr::makeImm(4)),
        Expr::makeImm(4));
    CHECK(isBin(m1, BinOp::And) && m1->rhs->imm == 0x0fffffff &&
          m1->lhs == x);
    // ((x >>u k) & M) << k re-seats the masked field -> x & (M << k).
    const ExprPtr field =
        Expr::makeBin(BinOp::And,
                      Expr::makeBin(BinOp::Shr, x, Expr::makeImm(4)),
                      Expr::makeImm(0xff));
    const ExprPtr m2 = Expr::makeBin(BinOp::Shl, field, Expr::makeImm(4));
    CHECK(isBin(m2, BinOp::And) && m2->rhs->imm == 0xff0 && m2->lhs == x);
}

void testComparisonIdentities() {
    CHECK(isImm(Expr::makeBin(BinOp::Eq, x, x), 1));
    CHECK(isImm(Expr::makeBin(BinOp::Ne, x, x), 0));
    CHECK(isImm(Expr::makeBin(BinOp::Lt, x, x), 0));
    CHECK(isImm(Expr::makeBin(BinOp::Le, x, x), 1));
    CHECK(isImm(Expr::makeBin(BinOp::Gt, x, x), 0));
    CHECK(isImm(Expr::makeBin(BinOp::Ge, x, x), 1));
    CHECK(isImm(Expr::makeBin(BinOp::LtU, x, x), 0));
    CHECK(isImm(Expr::makeBin(BinOp::LeU, x, x), 1));
    CHECK(isImm(Expr::makeBin(BinOp::GtU, x, x), 0));
    CHECK(isImm(Expr::makeBin(BinOp::GeU, x, x), 1));
    // Impure comparisons must not fold.
    CHECK(isBin(Expr::makeBin(BinOp::Eq, ld, ld), BinOp::Eq));
    CHECK(isBin(Expr::makeBin(BinOp::Lt, ld, ld), BinOp::Lt));
    // Signed extremes.
    CHECK(isImm(Expr::makeBin(BinOp::Lt, x, Expr::makeImm(INT32_MIN)), 0));
    CHECK(isImm(Expr::makeBin(BinOp::Gt, x,
                              Expr::makeImm(INT32_MAX)), 0));
    CHECK(isImm(Expr::makeBin(BinOp::Le, x,
                              Expr::makeImm(INT32_MAX)), 1));
    CHECK(isImm(Expr::makeBin(BinOp::Ge, x,
                              Expr::makeImm(INT32_MIN)), 1));
    // Unsigned boundary idioms.
    CHECK(isImm(Expr::makeBin(BinOp::LtU, x, Expr::makeImm(0)), 0));
    CHECK(isBin(Expr::makeBin(BinOp::LtU, x, Expr::makeImm(1)),
                BinOp::Eq));
    CHECK(isBin(Expr::makeBin(BinOp::GtU, x, Expr::makeImm(0)),
                BinOp::Ne));
    CHECK(isImm(Expr::makeBin(BinOp::GtU, x, Expr::makeImm(-1)), 0));
    CHECK(isBin(Expr::makeBin(BinOp::LeU, x, Expr::makeImm(0)),
                BinOp::Eq));
    CHECK(isImm(Expr::makeBin(BinOp::LeU, x, Expr::makeImm(-1)), 1));
    CHECK(isImm(Expr::makeBin(BinOp::GeU, x, Expr::makeImm(0)), 1));
    CHECK(isBin(Expr::makeBin(BinOp::GeU, x, Expr::makeImm(-1)),
                BinOp::Eq));
    // Immediate-on-the-left canonicalization: 0 < x -> x > 0.
    const ExprPtr canon =
        Expr::makeBin(BinOp::Lt, Expr::makeImm(0), x);
    CHECK(isBin(canon, BinOp::Gt) && canon->lhs == x &&
          canon->rhs->imm == 0);
    // Compare-against-zero boundary moves: x >= 1 -> x > 0, x <= -1 -> x < 0.
    const ExprPtr ge1 = Expr::makeBin(BinOp::Ge, x, Expr::makeImm(1));
    CHECK(isBin(ge1, BinOp::Gt) && ge1->rhs->imm == 0);
    const ExprPtr leNeg =
        Expr::makeBin(BinOp::Le, x, Expr::makeImm(-1));
    CHECK(isBin(leNeg, BinOp::Lt) && leNeg->rhs->imm == 0);
    // (a < b) == 0 -> a >= b; != 0 -> a < b.
    const ExprPtr lt = Expr::makeBin(BinOp::Lt, x, y);
    CHECK(isBin(Expr::makeBin(BinOp::Eq, lt, Expr::makeImm(0)),
                BinOp::Ge));
    CHECK(Expr::makeBin(BinOp::Ne, lt, Expr::makeImm(0)) == lt);
}

// ---------------------------------------------------------------------------
// Expr::intern hash-consing.
// ---------------------------------------------------------------------------

void testIntern() {
    // Structurally identical exprs share one canonical object.
    CHECK(Expr::makeImm(42) == Expr::makeImm(42));
    const ExprPtr a1 = Expr::makeBin(BinOp::Add, x, Expr::makeImm(1));
    const ExprPtr a2 = Expr::makeBin(BinOp::Add, x, Expr::makeImm(1));
    CHECK(a1 == a2);
    CHECK(sameExpr(a1, a2));
    // Commutative canonicalization lands both spellings on the same node.
    CHECK(Expr::makeBin(BinOp::Add, Expr::makeImm(2), x) ==
          Expr::makeBin(BinOp::Add, x, Expr::makeImm(2)));
    // Different structure -> different objects.
    CHECK(Expr::makeBin(BinOp::Add, x, Expr::makeImm(1)) !=
          Expr::makeBin(BinOp::Add, x, Expr::makeImm(2)));
    CHECK(Expr::makeBin(BinOp::Add, x, Expr::makeImm(1)) !=
          Expr::makeBin(BinOp::Sub, x, Expr::makeImm(1)));
    // Opaque is never interned: two opaques are distinct unknowns.
    CHECK(Expr::makeOpaque() != Expr::makeOpaque());
    CHECK(!sameExpr(Expr::makeOpaque(), Expr::makeOpaque()));
    // Null operands degrade to Opaque.
    CHECK(Expr::makeBin(BinOp::Add, nullptr, x)->kind ==
          Expr::Kind::Opaque);
    CHECK(Expr::makeBin(BinOp::Add, x, nullptr)->kind ==
          Expr::Kind::Opaque);
}

// ---------------------------------------------------------------------------
// simplifyFunction pass-level checks on hand-built Functions.
// ---------------------------------------------------------------------------

void testSimplifyFunction() {
    // Single block: dead assign to T0, constant-foldable a0 = 20 + 22,
    // copy a1 = a0, then return.
    Function fn;
    fn.name = "foldme";
    fn.address = 0x1000;
    fn.size = 0x20;
    fn.entry = 0;
    BasicBlock b;
    b.id = 0;
    b.start = 0x1000;
    b.end = 0x1020;
    b.stmts.push_back(Stmt::makeAssign(rv::T0, Expr::makeImm(7)));
    b.stmts.push_back(Stmt::makeAssign(
        rv::A0, Expr::makeBin(BinOp::Add, Expr::makeImm(20),
                              Expr::makeImm(22))));
    b.stmts.push_back(Stmt::makeAssign(rv::A1, Expr::makeReg(rv::A0)));
    b.term.kind = TermKind::Return;
    fn.blocks.push_back(b);

    simplifyFunction(fn);

    // simplifyFunction folds the whole sequence: the dead T0 assign is
    // swept, const-prop collapses a0 = 20 + 22 and the a1 = a0 copy, and
    // the trailing a0 definition folds into the Return's retVal — the
    // block emits `return 42` with no statements left.
    bool sawT0 = false;
    for (const Stmt& s : fn.blocks[0].stmts) {
        if (s.kind == StmtKind::Assign && s.dst == rv::T0) sawT0 = true;
    }
    CHECK(!sawT0);
    CHECK(fn.blocks[0].term.kind == TermKind::Return);
    CHECK(fn.blocks[0].term.retVal &&
          fn.blocks[0].term.retVal->kind == Expr::Kind::Imm &&
          fn.blocks[0].term.retVal->imm == 42);
}

void testSimplifyFunctionConstBranch() {
    // Diamond: head CondJumps on a constant-true condition (folds to Imm 1
    // at makeBin time); both arms return. simplifyFunction's path-condition
    // fold must turn the CondJump into an unconditional Jump to the taken
    // arm.
    Function fn;
    fn.name = "constbranch";
    fn.address = 0x1000;
    fn.size = 0x30;
    fn.entry = 0;
    BasicBlock head;
    head.id = 0;
    head.start = 0x1000;
    head.end = 0x1004;
    head.term.kind = TermKind::CondJump;
    head.term.target = 0x2000;
    head.term.fallthrough = 0x3000;
    head.term.cond =
        Expr::makeBin(BinOp::Lt, Expr::makeImm(1), Expr::makeImm(2));
    head.succ = {1, 2};
    BasicBlock taken, notTaken;
    taken.id = 1;
    taken.start = 0x2000;
    taken.end = 0x2004;
    taken.term.kind = TermKind::Return;
    taken.succ = {};
    notTaken.id = 2;
    notTaken.start = 0x3000;
    notTaken.end = 0x3004;
    notTaken.term.kind = TermKind::Return;
    notTaken.succ = {};
    fn.blocks = {head, taken, notTaken};

    simplifyFunction(fn);

    CHECK(fn.blocks[0].term.kind == TermKind::Jump);
    CHECK(fn.blocks[0].term.target == 0x2000);
}

}  // namespace

int main() {
    testEvalBinDivRem();
    testEvalBinShifts();
    testEvalBinMulHighClmul();
    testEvalFpBin();
    testAddSubIdentities();
    testMulDivIdentities();
    testLogicIdentities();
    testShiftMaskIdentities();
    testComparisonIdentities();
    testIntern();
    testSimplifyFunction();
    testSimplifyFunctionConstBranch();
    if (failures == 0) {
        std::printf("ir_fold_tests: all checks passed\n");
        return 0;
    }
    std::fprintf(stderr, "ir_fold_tests: %d check(s) failed\n", failures);
    return 1;
}
