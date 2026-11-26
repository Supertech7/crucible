// RulePool unit tests (BUILD_PLAN Phase 3): verifies the priority worklist
// engine — ordering, bottom-up fixpoint, memoization, fuel-bounded
// termination — and the two migrated fold rules (mul_shift_add,
// sar_div_pow2) plus their negative cases. Self-contained executable
// (dc_rulepool_tests) so it does not disturb the shared dc_tests harness.

#include "dc/passes.hpp"
#include "dc/ir.hpp"

#include <cstdint>
#include <cstdio>

namespace {

int failures = 0;

#define CHECK(condition)                                                          \
    do {                                                                          \
        if (!(condition)) {                                                       \
            std::fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__,           \
                         __LINE__, #condition);                                   \
            ++failures;                                                           \
        }                                                                         \
    } while (false)

using dc::ArchInfo;
using dc::BinOp;
using dc::Expr;
using dc::ExprPtr;
using dc::RulePool;
using dc::rv32Arch;

const ArchInfo& arch = rv32Arch();

ExprPtr reg(uint32_t r) { return Expr::makeReg(r); }
ExprPtr imm(int64_t v) { return Expr::makeImm(v); }

// Raw (non-canonicalizing) Bin node — mirrors detail::makeRawBin, which is
// internal to the pass TUs. Used to build shapes the makers would fold.
ExprPtr rawBin(dc::BinOp op, ExprPtr lhs, ExprPtr rhs) {
    Expr e;
    e.kind = Expr::Kind::Bin;
    e.binOp = op;
    e.lhs = std::move(lhs);
    e.rhs = std::move(rhs);
    return Expr::intern(std::move(e));
}

// Counts the depth of a left-leaning Bin::Add spine (fuel test helper).
int addSpineDepth(const ExprPtr& e) {
    int n = 0;
    ExprPtr cur = e;
    while (cur && cur->kind == Expr::Kind::Bin && cur->binOp == BinOp::Add) {
        ++n;
        cur = cur->lhs;
    }
    return n;
}

void testRuleOrdering() {
    RulePool p;
    CHECK(p.rules().empty());
    // Insert out of order: equal priorities must keep FIFO, higher
    // priority numbers sort later regardless of insertion order.
    p.addRule({"late", 20, [](const ExprPtr&, const ArchInfo&) -> ExprPtr { return nullptr; }});
    p.addRule({"early", 5, [](const ExprPtr&, const ArchInfo&) -> ExprPtr { return nullptr; }});
    p.addRule({"mid-a", 10, [](const ExprPtr&, const ArchInfo&) -> ExprPtr { return nullptr; }});
    p.addRule({"mid-b", 10, [](const ExprPtr&, const ArchInfo&) -> ExprPtr { return nullptr; }});
    CHECK(p.rules().size() == 4);
    CHECK(p.rules()[0].name == "early");
    CHECK(p.rules()[1].name == "mid-a");
    CHECK(p.rules()[2].name == "mid-b");
    CHECK(p.rules()[3].name == "late");
}

void testEmptyPoolIdentity() {
    RulePool p;
    ExprPtr e = Expr::makeBin(BinOp::Add, reg(10), imm(5));
    ExprPtr out = p.rewrite(e, arch);
    CHECK(out.get() == e.get());  // no rules -> same interned node back
}

void testCascadeAndPriority() {
    // prio 1: Imm 0 -> Imm 1; prio 2: Imm 1 -> Imm 2. A fired rule restarts
    // the scan, so the cascade must reach Imm 2 regardless of registration
    // order.
    RulePool p;
    p.addRule({"one_to_two", 2, [](const ExprPtr& e, const ArchInfo&) -> ExprPtr {
        if (e->kind == Expr::Kind::Imm && e->imm == 1) return imm(2);
        return nullptr;
    }});
    p.addRule({"zero_to_one", 1, [](const ExprPtr& e, const ArchInfo&) -> ExprPtr {
        if (e->kind == Expr::Kind::Imm && e->imm == 0) return imm(1);
        return nullptr;
    }});
    ExprPtr out = p.rewrite(imm(0), arch);
    CHECK(out->kind == Expr::Kind::Imm);
    CHECK(out->imm == 2);
}

void testEqualPriorityFifo() {
    // Two rules matching Imm 0 at the same priority: the first registered
    // wins because its result no longer matches its own pattern.
    RulePool p;
    p.addRule({"first", 0, [](const ExprPtr& e, const ArchInfo&) -> ExprPtr {
        if (e->kind == Expr::Kind::Imm && e->imm == 0) return imm(1);
        return nullptr;
    }});
    p.addRule({"second", 0, [](const ExprPtr& e, const ArchInfo&) -> ExprPtr {
        if (e->kind == Expr::Kind::Imm && e->imm == 0) return imm(7);
        return nullptr;
    }});
    ExprPtr out = p.rewrite(imm(0), arch);
    CHECK(out->imm == 1);
}

void testFuelBoundsRewrites() {
    // A non-idempotent rule that wraps its input in `+ 1` forever; fuel=3
    // must cap it at exactly 3 accepted rewrites and still terminate.
    RulePool p;
    p.addRule({"wrap_add", 0, [](const ExprPtr& e, const ArchInfo&) -> ExprPtr {
        if (!e || e->kind == Expr::Kind::Imm) return nullptr;
        return rawBin(BinOp::Add, e, imm(1));
    }});
    ExprPtr out = p.rewrite(reg(10), arch, 3);
    CHECK(addSpineDepth(out) == 3);
}

void testDefaultPoolRules() {
    const RulePool& pool = dc::defaultRulePool();
    CHECK(pool.rules().size() == 6);
    CHECK(pool.rules()[0].name == "mul_shift_add");
    CHECK(pool.rules()[1].name == "sub_divrem_pow2");
    CHECK(pool.rules()[2].name == "sar_div_pow2");
    CHECK(pool.rules()[3].name == "bool_factor");
    CHECK(pool.rules()[4].name == "rem_self");
    CHECK(pool.rules()[5].name == "ext_collapse");
}

void testMulShiftAdd() {
    const ExprPtr x = reg(11);  // a1
    // (x << 2) + x  ->  x * 5
    ExprPtr e = Expr::makeBin(BinOp::Add,
        Expr::makeBin(BinOp::Shl, x, imm(2)), x);
    ExprPtr out = dc::defaultRulePool().rewrite(e, arch);
    CHECK(out->kind == Expr::Kind::Bin);
    CHECK(out->binOp == BinOp::Mul);
    CHECK(out->rhs->kind == Expr::Kind::Imm);
    CHECK(out->rhs->imm == 5);
    CHECK(dc::sameExpr(out->lhs, x));
    // Idempotent: a second pass changes nothing.
    CHECK(dc::defaultRulePool().rewrite(out, arch).get() == out.get());

    // Commuted operand order: x + (x << 3) -> x * 9.
    ExprPtr e2 = Expr::makeBin(BinOp::Add, x,
        Expr::makeBin(BinOp::Shl, x, imm(3)));
    ExprPtr out2 = dc::defaultRulePool().rewrite(e2, arch);
    CHECK(out2->binOp == BinOp::Mul);
    CHECK(out2->rhs->imm == 9);

    // Negative: shift count outside [1,4] must not fire.
    ExprPtr e3 = Expr::makeBin(BinOp::Add,
        Expr::makeBin(BinOp::Shl, x, imm(5)), x);
    CHECK(dc::defaultRulePool().rewrite(e3, arch).get() == e3.get());

    // Negative: different bases must not fire.
    ExprPtr e4 = Expr::makeBin(BinOp::Add,
        Expr::makeBin(BinOp::Shl, x, imm(2)), reg(12));
    CHECK(dc::defaultRulePool().rewrite(e4, arch).get() == e4.get());
}

void testSarDivPow2() {
    const ExprPtr x = reg(13);  // a3
    // Expr::makeBin expands signed x / 4 into the bias+shift tree; the
    // pool's sar_div_pow2 rule must recover a raw Div node.
    ExprPtr tree = Expr::makeBin(BinOp::Div, x, imm(4));
    CHECK(tree->kind == Expr::Kind::Bin);
    CHECK(tree->binOp == BinOp::Sar);  // sanity: canonicalized form
    ExprPtr out = dc::defaultRulePool().rewrite(tree, arch);
    CHECK(out->kind == Expr::Kind::Bin);
    CHECK(out->binOp == BinOp::Div);
    CHECK(out->rhs->kind == Expr::Kind::Imm);
    CHECK(out->rhs->imm == 4);
    CHECK(dc::sameExpr(out->lhs, x));
    // Idempotent: the raw Div is stable under the pool.
    CHECK(dc::defaultRulePool().rewrite(out, arch).get() == out.get());

    // x / 2 -> raw Div(x, 2).
    ExprPtr tree2 = Expr::makeBin(BinOp::Div, x, imm(2));
    ExprPtr out2 = dc::defaultRulePool().rewrite(tree2, arch);
    CHECK(out2->binOp == BinOp::Div);
    CHECK(out2->rhs->imm == 2);

    // Negative: a bare shift is not the div-by-pow2 fingerprint.
    ExprPtr e3 = Expr::makeBin(BinOp::Sar, x, imm(2));
    CHECK(dc::defaultRulePool().rewrite(e3, arch).get() == e3.get());

    // Negative: unsigned division expands differently (plain Shr) and
    // must not be rewritten.
    ExprPtr tree4 = Expr::makeBin(BinOp::DivU, x, imm(4));
    CHECK(tree4->binOp == BinOp::Shr);
    CHECK(dc::defaultRulePool().rewrite(tree4, arch).get() == tree4.get());
}

void testSubDivRemPow2() {
    const ExprPtr x = reg(15);
    // makeBin expands x % 4 into `x - ((x + bias) >>s 2 << 2)`; bottom-up
    // rewriting turns the inner Sar into raw Div(x,4), then the Sub rule
    // must recover a raw Rem(x,4).
    ExprPtr tree = Expr::makeBin(BinOp::Rem, x, imm(4));
    CHECK(tree->kind == Expr::Kind::Bin);
    CHECK(tree->binOp == BinOp::Sub);
    ExprPtr out = dc::defaultRulePool().rewrite(tree, arch);
    CHECK(out->kind == Expr::Kind::Bin);
    CHECK(out->binOp == BinOp::Rem);
    CHECK(out->rhs->kind == Expr::Kind::Imm);
    CHECK(out->rhs->imm == 4);
    CHECK(dc::sameExpr(out->lhs, x));
    // Idempotent: the raw Rem is stable under the pool.
    CHECK(dc::defaultRulePool().rewrite(out, arch).get() == out.get());

    // x % 2 -> raw Rem(x, 2).
    ExprPtr tree2 = Expr::makeBin(BinOp::Rem, x, imm(2));
    ExprPtr out2 = dc::defaultRulePool().rewrite(tree2, arch);
    CHECK(out2->binOp == BinOp::Rem);
    CHECK(out2->rhs->imm == 2);

    // Negative: k must equal log2(d) — build the raw Div the way the pool
    // itself would (makeBin would re-expand Div(x,4) into the shift tree).
    ExprPtr rawDiv = rawBin(BinOp::Div, x, imm(4));
    ExprPtr e4 = Expr::makeBin(BinOp::Sub, x,
        Expr::makeBin(BinOp::Shl, rawDiv, imm(3)));  // k=3 != lz(4)=2
    CHECK(dc::defaultRulePool().rewrite(e4, arch).get() == e4.get());

    // Negative: mismatched dividends must not fire.
    ExprPtr e5 = Expr::makeBin(BinOp::Sub, reg(16),
        Expr::makeBin(BinOp::Shl, rawDiv, imm(2)));
    CHECK(dc::defaultRulePool().rewrite(e5, arch).get() == e5.get());
}

void testBoolFactor() {
    const ExprPtr x = reg(17), a = reg(18), b = reg(19);
    // (x & a) | (x & b)  ->  x & (a | b)
    ExprPtr e = Expr::makeBin(BinOp::Or,
        Expr::makeBin(BinOp::And, x, a),
        Expr::makeBin(BinOp::And, x, b));
    ExprPtr out = dc::defaultRulePool().rewrite(e, arch);
    CHECK(out->kind == Expr::Kind::Bin);
    CHECK(out->binOp == BinOp::And);
    // One side is x; the other is (a | b) in either order.
    const bool xLeft = dc::sameExpr(out->lhs, x);
    const ExprPtr comb = xLeft ? out->rhs : out->lhs;
    CHECK(xLeft || dc::sameExpr(out->rhs, x));
    CHECK(comb->kind == Expr::Kind::Bin);
    CHECK(comb->binOp == BinOp::Or);
    CHECK((dc::sameExpr(comb->lhs, a) && dc::sameExpr(comb->rhs, b)) ||
          (dc::sameExpr(comb->lhs, b) && dc::sameExpr(comb->rhs, a)));
    // Idempotent.
    CHECK(dc::defaultRulePool().rewrite(out, arch).get() == out.get());

    // Mirrored operand order: (a & x) | (b & x) -> same result.
    ExprPtr e2 = Expr::makeBin(BinOp::Or,
        Expr::makeBin(BinOp::And, a, x),
        Expr::makeBin(BinOp::And, b, x));
    ExprPtr out2 = dc::defaultRulePool().rewrite(e2, arch);
    CHECK(out2->binOp == BinOp::And);
    CHECK(dc::sameExpr(out2, out));

    // (x | a) & (x | b)  ->  x | (a & b)
    ExprPtr e3 = Expr::makeBin(BinOp::And,
        Expr::makeBin(BinOp::Or, x, a),
        Expr::makeBin(BinOp::Or, x, b));
    ExprPtr out3 = dc::defaultRulePool().rewrite(e3, arch);
    CHECK(out3->binOp == BinOp::Or);

    // Negative: no common operand.
    ExprPtr e4 = Expr::makeBin(BinOp::Or,
        Expr::makeBin(BinOp::And, x, a),
        Expr::makeBin(BinOp::And, b, reg(20)));
    CHECK(dc::defaultRulePool().rewrite(e4, arch).get() == e4.get());

    // Negative: impure common operand (a load) must not be deduplicated.
    ExprPtr ld = Expr::makeLoad(reg(21), 4, true);
    ExprPtr e5 = Expr::makeBin(BinOp::Or,
        Expr::makeBin(BinOp::And, ld, a),
        Expr::makeBin(BinOp::And, ld, b));
    CHECK(dc::defaultRulePool().rewrite(e5, arch).get() == e5.get());
}

void testRemSelf() {
    const ExprPtr x = reg(22);
    // x % x -> 0; x %u x -> 0.
    ExprPtr e = Expr::makeBin(BinOp::Rem, x, x);
    CHECK(e->binOp == BinOp::Rem);  // makeBin does not self-fold Rem
    ExprPtr out = dc::defaultRulePool().rewrite(e, arch);
    CHECK(out->kind == Expr::Kind::Imm);
    CHECK(out->imm == 0);

    ExprPtr e2 = Expr::makeBin(BinOp::RemU, x, x);
    ExprPtr out2 = dc::defaultRulePool().rewrite(e2, arch);
    CHECK(out2->kind == Expr::Kind::Imm);
    CHECK(out2->imm == 0);

    // Negative: different operands.
    ExprPtr e3 = Expr::makeBin(BinOp::Rem, x, reg(23));
    CHECK(dc::defaultRulePool().rewrite(e3, arch).get() == e3.get());

    // Negative: impure operand — both load evaluations would be dropped.
    ExprPtr ld = Expr::makeLoad(reg(24), 4, true);
    ExprPtr e4 = Expr::makeBin(BinOp::Rem, ld, ld);
    CHECK(dc::defaultRulePool().rewrite(e4, arch).get() == e4.get());

    // Negative: x / x is NOT 1 (x == 0 yields -1 on RV32M).
    ExprPtr e5 = Expr::makeBin(BinOp::Div, x, x);
    CHECK(dc::defaultRulePool().rewrite(e5, arch).get() == e5.get());
}

void testExtCollapse() {
    const ExprPtr x = reg(25);
    const ExprPtr byte = Expr::makeExtract(x, 0, 8);  // bits = 8
    // ZeroExt(ZeroExt(byte,16),32) -> ZeroExt(byte,32)
    ExprPtr e = Expr::makeZeroExt(Expr::makeZeroExt(byte, 16), 32);
    ExprPtr out = dc::defaultRulePool().rewrite(e, arch);
    CHECK(out->kind == Expr::Kind::ZeroExt);
    CHECK(out->bits == 32);
    CHECK(dc::sameExpr(out->lhs, byte));
    // Idempotent: the collapsed node is stable under the pool.
    CHECK(dc::defaultRulePool().rewrite(out, arch).get() == out.get());

    // SignExt(SignExt(byte,16),64) -> SignExt(byte,64)
    ExprPtr e2 = Expr::makeSignExt(Expr::makeSignExt(byte, 16), 64);
    ExprPtr out2 = dc::defaultRulePool().rewrite(e2, arch);
    CHECK(out2->kind == Expr::Kind::SignExt);
    CHECK(out2->bits == 64);
    CHECK(dc::sameExpr(out2->lhs, byte));

    // Triple nesting collapses bottom-up to the widest extension.
    ExprPtr e3 = Expr::makeZeroExt(
        Expr::makeZeroExt(Expr::makeZeroExt(byte, 16), 32), 64);
    ExprPtr out3 = dc::defaultRulePool().rewrite(e3, arch);
    CHECK(out3->kind == Expr::Kind::ZeroExt);
    CHECK(out3->bits == 64);
    CHECK(dc::sameExpr(out3->lhs, byte));

    // Negative: a narrowing outer (64 -> 32) is not an extension.
    ExprPtr e4 = Expr::makeZeroExt(Expr::makeZeroExt(byte, 64), 32);
    CHECK(dc::defaultRulePool().rewrite(e4, arch).get() == e4.get());

    // Negative: mixed sign/zero pairs are not redundant — SignExt of a
    // zero-extended value reads the inner top bit as data.
    ExprPtr e5 = Expr::makeSignExt(Expr::makeZeroExt(byte, 16), 32);
    CHECK(dc::defaultRulePool().rewrite(e5, arch).get() == e5.get());
    ExprPtr e6 = Expr::makeZeroExt(Expr::makeSignExt(byte, 16), 32);
    CHECK(dc::defaultRulePool().rewrite(e6, arch).get() == e6.get());

    // Negative: an operand wider than the inner target is not a pure
    // extension (a 32-bit reg "extended to 16 bits" truncates).
    ExprPtr e7 = Expr::makeZeroExt(Expr::makeZeroExt(x, 16), 32);
    CHECK(dc::defaultRulePool().rewrite(e7, arch).get() == e7.get());

    // Negative: a single extension has no inner pair to collapse.
    ExprPtr e8 = Expr::makeZeroExt(byte, 32);
    CHECK(dc::defaultRulePool().rewrite(e8, arch).get() == e8.get());
}

void testNestedRewrite() {
    // Rules must fire at every depth, not just the root: the mul_shift_add
    // pattern nested inside a larger expression rewrites bottom-up.
    const ExprPtr x = reg(14);
    ExprPtr inner = Expr::makeBin(BinOp::Add,
        Expr::makeBin(BinOp::Shl, x, imm(1)), x);   // x*3 after rewrite
    ExprPtr outer = Expr::makeBin(BinOp::Add, inner, imm(7));
    ExprPtr out = dc::defaultRulePool().rewrite(outer, arch);
    // outer = (x*3) + 7; makeBin may reassociate constants — just verify
    // the inner Mul node exists somewhere and no Shl-of-x remains at the
    // Add's left operand.
    CHECK(out->kind == Expr::Kind::Bin);
    CHECK(out->binOp == BinOp::Add);
    CHECK(out->lhs->binOp == BinOp::Mul);
    CHECK(out->lhs->rhs->imm == 3);
}

}  // namespace

int main() {
    testRuleOrdering();
    testEmptyPoolIdentity();
    testCascadeAndPriority();
    testEqualPriorityFifo();
    testFuelBoundsRewrites();
    testDefaultPoolRules();
    testMulShiftAdd();
    testSarDivPow2();
    testSubDivRemPow2();
    testBoolFactor();
    testRemSelf();
    testExtCollapse();
    testNestedRewrite();
    if (failures == 0) {
        std::puts("dc_rulepool_tests: all checks passed");
        return 0;
    }
    std::fprintf(stderr, "dc_rulepool_tests: %d check(s) failed\n", failures);
    return 1;
}
