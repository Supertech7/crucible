// SmtSolver unit tests (include/dc/smt.hpp over vendored third_party/z3):
// proves the solver round-trip on bitvector constraint shapes a
// decompiler path analysis would emit — mask bounds, jump-table index
// proofs, and model reads. Separate executable like dc_arch_tests so it
// does not disturb the shared dc_tests harness.

#include "dc/smt.hpp"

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

using dc::SmtSolver;
using Status = SmtSolver::Status;

// Fresh solver or hard-fail the test binary (a missing libz3 is a build
// problem, not an assertion).
SmtSolver makeSolver() {
    auto s = SmtSolver::create();
    CHECK(s.ok);
    if (!s.ok) std::fprintf(stderr, "  create failed: %s\n", s.error.c_str());
    return std::move(s.value);
}

// "x & 7 < 8 is always true": assert the negation, expect Unsat.
void testMaskBoundAlwaysTrue() {
    SmtSolver s = makeSolver();
    Z3_ast x = s.bvVar("x", 32);
    Z3_ast seven = s.bvConst(7, 32);
    Z3_ast eight = s.bvConst(8, 32);
    Z3_ast masked = s.bvAnd(x, seven);
    Z3_ast bound = s.bvUlt(masked, eight);
    // Assert NOT(bound) — must be unsatisfiable.
    s.assertFormula(s.booleanNot(bound));
    CHECK(s.check() == Status::Unsat);
}

// Same mask, but bound tightened to 7: `x & 7 < 7` IS satisfiable
// (e.g. x = 0). Model read must produce a concrete x.
void testMaskBoundSatWithModel() {
    SmtSolver s = makeSolver();
    Z3_ast x = s.bvVar("x", 32);
    Z3_ast masked = s.bvAnd(x, s.bvConst(7, 32));
    s.assertFormula(s.bvUlt(masked, s.bvConst(7, 32)));
    CHECK(s.check() == Status::Sat);
    auto v = s.modelBvU64(x);
    CHECK(v.ok);
    if (v.ok) {
        CHECK((v.value & 7u) < 7u);
    }
}

// Jump-table proof shape: index = (x & 3); table has 4 entries.
// Prove `index < 4` always holds -> negation unsat.
void testJumpTableBound() {
    SmtSolver s = makeSolver();
    Z3_ast idx = s.bvVar("idx_raw", 32);
    Z3_ast index = s.bvAnd(idx, s.bvConst(3, 32));  // idx & 3
    s.assertFormula(s.booleanNot(s.bvUlt(index, s.bvConst(4, 32))));
    CHECK(s.check() == Status::Unsat);
}

// Unsat core shape: two contradictory equalities.
void testContradiction() {
    SmtSolver s = makeSolver();
    Z3_ast x = s.bvVar("x", 8);
    s.assertFormula(s.eq(x, s.bvConst(42, 8)));
    s.assertFormula(s.distinct(x, s.bvConst(42, 8)));
    CHECK(s.check() == Status::Unsat);
}

// Incremental push/pop: base assertion x == 5, then under a scope
// x == 6 is unsat; after pop it is sat again with x = 5.
void testPushPop() {
    SmtSolver s = makeSolver();
    Z3_ast x = s.bvVar("x", 32);
    s.assertFormula(s.eq(x, s.bvConst(5, 32)));
    CHECK(s.check() == Status::Sat);

    s.push();
    s.assertFormula(s.eq(x, s.bvConst(6, 32)));
    CHECK(s.check() == Status::Unsat);
    s.pop();

    CHECK(s.check() == Status::Sat);
    auto v = s.modelBvU64(x);
    CHECK(v.ok && v.value == 5);
}

// Wide bitvector (>64 bits) via bvConstStr: prove top bit of a 128-bit
// value is unreachable under a mask — bvConstStr round-trips a numeral.
void testWideBitvector() {
    SmtSolver s = makeSolver();
    Z3_ast hi = s.bvVar("hi", 128);
    // hi & 0xFFFF...FFFF (low 64 bits set, top 64 clear) must have
    // extract[127:64] == 0; assert the negation -> unsat.
    Z3_ast mask = s.bvConstStr("18446744073709551615", 128);  // 2^64-1
    Z3_ast masked = s.bvAnd(hi, mask);
    Z3_ast top = s.bvExtract(127, 64, masked);
    Z3_ast zero64 = s.bvConst(0, 64);
    s.assertFormula(s.booleanNot(s.eq(top, zero64)));
    CHECK(s.check() == Status::Unsat);
}

// ite + concat/extract composition: a 16-bit value assembled from two
// bytes must satisfy its own low-byte extraction.
void testStructuralOps() {
    SmtSolver s = makeSolver();
    Z3_ast lo = s.bvVar("lo", 8);
    Z3_ast hi = s.bvVar("hi", 8);
    Z3_ast word = s.bvConcat(hi, lo);          // 16 bits
    Z3_ast lowByte = s.bvExtract(7, 0, word);  // back to lo
    s.assertFormula(s.booleanNot(s.eq(lowByte, lo)));
    CHECK(s.check() == Status::Unsat);
}

// Version string pins the vendored artifact (5.4.1).
void testVersionPin() {
    const std::string v = SmtSolver::version();
    CHECK(v.find("5.4.1") != std::string::npos);
    if (v.find("5.4.1") == std::string::npos) {
        std::fprintf(stderr, "  unexpected Z3 version: %s\n", v.c_str());
    }
}

}  // namespace

int main() {
    testVersionPin();
    testMaskBoundAlwaysTrue();
    testMaskBoundSatWithModel();
    testJumpTableBound();
    testContradiction();
    testPushPop();
    testWideBitvector();
    testStructuralOps();

    if (failures == 0) {
        std::printf("smt_tests: all checks passed (Z3 %s)\n",
                    SmtSolver::version());
        return 0;
    }
    std::fprintf(stderr, "smt_tests: %d check(s) failed\n", failures);
    return 1;
}
