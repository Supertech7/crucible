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
    CHECK(pool.rules().size() == 2);
    CHECK(pool.rules()[0].name == "mul_shift_add");
    CHECK(pool.rules()[1].name == "sar_div_pow2");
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
    testNestedRewrite();
    if (failures == 0) {
        std::puts("dc_rulepool_tests: all checks passed");
        return 0;
    }
    std::fprintf(stderr, "dc_rulepool_tests: %d check(s) failed\n", failures);
    return 1;
}
