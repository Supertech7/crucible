// Alias-lite points-to must-analysis unit tests (src/passes/alias.cpp).
// Hand-built Functions exercising: sp-frame slot tracking through reg
// copies, arg-pointer propagation, must-meet intersection at joins,
// caller-saved clobber + escape on call, Global (constant) locations,
// and the resolved-alias load dedup consumer. Self-contained executable
// (dc_alias_tests), mirroring dc_ir_fold_tests.

#include "dc/ir.hpp"
#include "dc/passes.hpp"

#include <cstdint>
#include <cstdio>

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

ExprPtr reg(uint32_t r) { return Expr::makeReg(r); }
ExprPtr imm(int64_t v) { return Expr::makeImm(v); }
ExprPtr add(ExprPtr a, ExprPtr b) { return Expr::makeBin(BinOp::Add, a, b); }
ExprPtr sub(ExprPtr a, ExprPtr b) { return Expr::makeBin(BinOp::Sub, a, b); }
ExprPtr loadAt(ExprPtr addr) { return Expr::makeLoad(addr, 4, true); }

BasicBlock mkBlock(int id, Addr start, TermKind kind) {
    BasicBlock b;
    b.id = id;
    b.start = start;
    b.end = start + 0x10;
    b.term.kind = kind;
    return b;
}

bool isLoad(const Stmt& s) {
    return s.kind == StmtKind::Assign && s.value &&
           s.value->kind == Expr::Kind::Load;
}
bool isRegRead(const Stmt& s, uint32_t r) {
    return s.kind == StmtKind::Assign && s.value &&
           s.value->kind == Expr::Kind::Reg && s.value->reg == r;
}

// ---------------------------------------------------------------------------
// sp-frame tracking: `t0 = sp + 8` then `*(t0 + 4)` and `*(sp + 12)` are the
// same stack slot — the second load dedups to the first's destination even
// though the address expressions differ syntactically. A leading
// `sp = sp - 64` prologue adjust exercises the Stack-fact rebasing.
// ---------------------------------------------------------------------------
void testStackSlotTracking() {
    Function fn;
    fn.name = "alias_stack";
    fn.address = 0x1000;
    fn.size = 0x40;
    fn.entry = 0;
    BasicBlock b = mkBlock(0, 0x1000, TermKind::Return);
    b.stmts.push_back(Stmt::makeAssign(rv::SP, sub(reg(rv::SP), imm(64))));
    b.stmts.push_back(Stmt::makeAssign(rv::T0, add(reg(rv::SP), imm(8))));
    b.stmts.push_back(Stmt::makeAssign(rv::A0, loadAt(add(reg(rv::T0), imm(4)))));
    b.stmts.push_back(Stmt::makeAssign(rv::A1, loadAt(add(reg(rv::SP), imm(12)))));
    fn.blocks.push_back(b);

    AliasStats st = aliasLite(fn);
    CHECK(st.nonConverged == 0);
    CHECK(st.resolvedAddrs == 1);
    CHECK(isRegRead(fn.blocks[0].stmts[3], rv::A0));
}

// ---------------------------------------------------------------------------
// Arg-pointer propagation: `t0 = a0` copies the Arg(0) fact, so `*(t0)` and
// `*(a0)` resolve to the same location and dedup.
// ---------------------------------------------------------------------------
void testArgPointerPropagation() {
    Function fn;
    fn.name = "alias_arg";
    fn.address = 0x2000;
    fn.size = 0x40;
    fn.entry = 0;
    BasicBlock b = mkBlock(0, 0x2000, TermKind::Return);
    b.stmts.push_back(Stmt::makeAssign(rv::T0, reg(rv::A0)));
    b.stmts.push_back(Stmt::makeAssign(rv::T1, loadAt(reg(rv::T0))));
    b.stmts.push_back(Stmt::makeAssign(rv::T2, loadAt(reg(rv::A0))));
    fn.blocks.push_back(b);

    AliasStats st = aliasLite(fn);
    CHECK(st.nonConverged == 0);
    CHECK(st.resolvedAddrs == 1);
    CHECK(isRegRead(fn.blocks[0].stmts[2], rv::T1));
}

// ---------------------------------------------------------------------------
// Global (constant) locations: `t0 = 0x2000` makes `*(t0)` and `*(0x2000)`
// the same access.
// ---------------------------------------------------------------------------
void testGlobalLocation() {
    Function fn;
    fn.name = "alias_global";
    fn.address = 0x3000;
    fn.size = 0x40;
    fn.entry = 0;
    BasicBlock b = mkBlock(0, 0x3000, TermKind::Return);
    b.stmts.push_back(Stmt::makeAssign(rv::T0, imm(0x2000)));
    b.stmts.push_back(Stmt::makeAssign(rv::T1, loadAt(reg(rv::T0))));
    b.stmts.push_back(Stmt::makeAssign(rv::T2, loadAt(imm(0x2000))));
    fn.blocks.push_back(b);

    AliasStats st = aliasLite(fn);
    CHECK(st.nonConverged == 0);
    CHECK(st.resolvedAddrs == 1);
    CHECK(isRegRead(fn.blocks[0].stmts[2], rv::T1));
}

// ---------------------------------------------------------------------------
// Meet intersection: when one predecessor leaves t0 = sp + 8 and the other
// leaves t0 = 0x1000, no must-fact survives at the join — `*(t0 + 4)` must
// NOT dedup against `*(sp + 12)`. When both predecessors agree on
// sp + 8 (one directly, one through a copy), the fact survives and the
// dedup fires.
// ---------------------------------------------------------------------------
void testMeetIntersection() {
    // Divergent predecessors.
    Function fn;
    fn.name = "alias_meet_diff";
    fn.address = 0x4000;
    fn.size = 0x60;
    fn.entry = 0;
    {
        BasicBlock head = mkBlock(0, 0x4000, TermKind::CondJump);
        head.term.target = 0x5000;
        head.term.fallthrough = 0x6000;
        head.term.cond = reg(rv::A0);
        head.succ = {1, 2};
        BasicBlock b1 = mkBlock(1, 0x5000, TermKind::Jump);
        b1.stmts.push_back(Stmt::makeAssign(rv::T0, add(reg(rv::SP), imm(8))));
        b1.term.target = 0x7000;
        b1.succ = {3};
        BasicBlock b2 = mkBlock(2, 0x6000, TermKind::Jump);
        b2.stmts.push_back(Stmt::makeAssign(rv::T0, imm(0x1000)));
        b2.term.target = 0x7000;
        b2.succ = {3};
        BasicBlock b3 = mkBlock(3, 0x7000, TermKind::Return);
        b3.stmts.push_back(Stmt::makeAssign(rv::A0, loadAt(add(reg(rv::SP), imm(12)))));
        b3.stmts.push_back(Stmt::makeAssign(rv::A1, loadAt(add(reg(rv::T0), imm(4)))));
        fn.blocks = {head, b1, b2, b3};
    }
    AliasStats st = aliasLite(fn);
    CHECK(st.nonConverged == 0);
    CHECK(st.resolvedAddrs == 0);
    CHECK(isLoad(fn.blocks[3].stmts[1]));

    // Agreeing predecessors (b2 reaches sp + 8 through a copy).
    Function fn2;
    fn2.name = "alias_meet_same";
    fn2.address = 0x8000;
    fn2.size = 0x60;
    fn2.entry = 0;
    {
        BasicBlock head = mkBlock(0, 0x8000, TermKind::CondJump);
        head.term.target = 0x9000;
        head.term.fallthrough = 0xA000;
        head.term.cond = reg(rv::A0);
        head.succ = {1, 2};
        BasicBlock b1 = mkBlock(1, 0x9000, TermKind::Jump);
        b1.stmts.push_back(Stmt::makeAssign(rv::T0, add(reg(rv::SP), imm(8))));
        b1.term.target = 0xB000;
        b1.succ = {3};
        BasicBlock b2 = mkBlock(2, 0xA000, TermKind::Jump);
        b2.stmts.push_back(Stmt::makeAssign(rv::T1, add(reg(rv::SP), imm(8))));
        b2.stmts.push_back(Stmt::makeAssign(rv::T0, reg(rv::T1)));
        b2.term.target = 0xB000;
        b2.succ = {3};
        BasicBlock b3 = mkBlock(3, 0xB000, TermKind::Return);
        b3.stmts.push_back(Stmt::makeAssign(rv::A0, loadAt(add(reg(rv::SP), imm(12)))));
        b3.stmts.push_back(Stmt::makeAssign(rv::A1, loadAt(add(reg(rv::T0), imm(4)))));
        fn2.blocks = {head, b1, b2, b3};
    }
    AliasStats st2 = aliasLite(fn2);
    CHECK(st2.nonConverged == 0);
    CHECK(st2.resolvedAddrs == 1);
    CHECK(isRegRead(fn2.blocks[3].stmts[1], rv::A0));
}

// ---------------------------------------------------------------------------
// Escape + clobber on call: `s0 = a0` keeps its Arg(0) fact across the call
// (s0 is callee-saved) but the pointee is marked escaped; the stored/load
// facts are cleared by the call so the post-call load stays a Load.
// Caller-saved copies lose their facts entirely.
// ---------------------------------------------------------------------------
void testCallEscapeAndClobber() {
    Function fn;
    fn.name = "alias_call";
    fn.address = 0xC000;
    fn.size = 0x60;
    fn.entry = 0;
    BasicBlock b = mkBlock(0, 0xC000, TermKind::Return);
    b.stmts.push_back(Stmt::makeAssign(rv::S0, reg(rv::A0)));       // s0 -> Arg(0)
    b.stmts.push_back(Stmt::makeAssign(rv::T0, reg(rv::A0)));       // t0 -> Arg(0)
    b.stmts.push_back(Stmt::makeAssign(rv::T1, loadAt(reg(rv::S0))));  // *(a0)
    b.stmts.push_back(Stmt::makeCall(imm(0x5000), {reg(rv::S0), reg(rv::T0)}));
    // Post-call: s0 still -> Arg(0) but memory facts cleared, so this
    // load cannot dedup against the pre-call one.
    b.stmts.push_back(Stmt::makeAssign(rv::T2, loadAt(reg(rv::S0))));
    // t0 was caller-saved: clobbered by the call, so even two identical
    // post-call loads through it must NOT dedup (no must-fact).
    b.stmts.push_back(Stmt::makeAssign(rv::T3, loadAt(reg(rv::T0))));
    b.stmts.push_back(Stmt::makeAssign(rv::T4, loadAt(reg(rv::T0))));
    fn.blocks.push_back(b);

    AliasStats st = aliasLite(fn);
    CHECK(st.nonConverged == 0);
    CHECK(st.escaped >= 1);          // Arg(0) escaped through the call args
    CHECK(st.resolvedAddrs == 0);    // call cleared the load facts
    CHECK(isLoad(fn.blocks[0].stmts[4]));
    CHECK(isLoad(fn.blocks[0].stmts[5]));
    CHECK(isLoad(fn.blocks[0].stmts[6]));
}

// ---------------------------------------------------------------------------
// Store barrier: a store between two loads to the same resolved location
// must block the dedup (conservative — any store may write any slot).
// ---------------------------------------------------------------------------
void testStoreBarrier() {
    Function fn;
    fn.name = "alias_store";
    fn.address = 0xD000;
    fn.size = 0x40;
    fn.entry = 0;
    BasicBlock b = mkBlock(0, 0xD000, TermKind::Return);
    b.stmts.push_back(Stmt::makeAssign(rv::T0, add(reg(rv::SP), imm(8))));
    b.stmts.push_back(Stmt::makeAssign(rv::A0, loadAt(add(reg(rv::T0), imm(4)))));
    // Store through an unrelated global address: still clears the facts.
    b.stmts.push_back(Stmt::makeStore(imm(0x9000), imm(1), 4));
    b.stmts.push_back(Stmt::makeAssign(rv::A1, loadAt(add(reg(rv::SP), imm(12)))));
    fn.blocks.push_back(b);

    AliasStats st = aliasLite(fn);
    CHECK(st.nonConverged == 0);
    CHECK(st.resolvedAddrs == 0);
    CHECK(isLoad(fn.blocks[0].stmts[3]));
}

// ---------------------------------------------------------------------------
// Backedge meet: a loop where t0 = sp + 8 is re-established each iteration
// keeps the fact (both the entry edge and the back edge agree), so the
// dedup inside the loop body still fires.
// ---------------------------------------------------------------------------
void testLoopBackedge() {
    Function fn;
    fn.name = "alias_loop";
    fn.address = 0xE000;
    fn.size = 0x60;
    fn.entry = 0;
    BasicBlock head = mkBlock(0, 0xE000, TermKind::CondJump);
    head.term.target = 0xF000;
    head.term.fallthrough = 0x10000;
    head.term.cond = reg(rv::A0);
    head.succ = {1, 2};
    BasicBlock body = mkBlock(1, 0xF000, TermKind::Jump);
    body.stmts.push_back(Stmt::makeAssign(rv::T0, add(reg(rv::SP), imm(8))));
    body.stmts.push_back(Stmt::makeAssign(rv::A0, loadAt(add(reg(rv::T0), imm(4)))));
    body.stmts.push_back(Stmt::makeAssign(rv::A1, loadAt(add(reg(rv::SP), imm(12)))));
    body.term.target = 0xE000;
    body.succ = {0};
    BasicBlock exit = mkBlock(2, 0x10000, TermKind::Return);
    fn.blocks = {head, body, exit};

    AliasStats st = aliasLite(fn);
    CHECK(st.nonConverged == 0);
    CHECK(st.resolvedAddrs == 1);
    CHECK(isRegRead(fn.blocks[1].stmts[2], rv::A0));
}

// ---------------------------------------------------------------------------
// Refined store barrier — disjoint resolved ranges survive. A store whose
// address resolves to the same abstract base but a provably non-overlapping
// byte range must NOT clear the recorded load fact: Stack offsets are
// sp-relative on a mod-2^32 circle, Arg facts share the slot's entry-value
// base only at equal idx, and Globals compare absolute addresses.
// ---------------------------------------------------------------------------
void testDisjointStoreKeepsFacts() {
    // Stack: `*(sp + 12)` w4 covers [12,16); `*(sp)` w4 covers [0,4) —
    // disjoint, so the second `*(sp + 12)` still dedups to the first.
    {
        Function fn;
        fn.name = "alias_disjoint_stack";
        fn.address = 0x11000;
        fn.size = 0x40;
        fn.entry = 0;
        BasicBlock b = mkBlock(0, 0x11000, TermKind::Return);
        b.stmts.push_back(Stmt::makeAssign(rv::T0, add(reg(rv::SP), imm(8))));
        b.stmts.push_back(Stmt::makeAssign(rv::A0, loadAt(add(reg(rv::T0), imm(4)))));
        b.stmts.push_back(Stmt::makeStore(reg(rv::SP), imm(7), 4));
        b.stmts.push_back(Stmt::makeAssign(rv::A1, loadAt(add(reg(rv::SP), imm(12)))));
        fn.blocks.push_back(b);

        AliasStats st = aliasLite(fn);
        CHECK(st.nonConverged == 0);
        CHECK(st.resolvedAddrs == 1);
        CHECK(isRegRead(fn.blocks[0].stmts[3], rv::A0));
    }
    // Arg, same slot: `*(a0)` w4 covers Arg(0)+[0,4); `*(a0 + 8)` w4 covers
    // Arg(0)+[8,12) — disjoint, dedup fires.
    {
        Function fn;
        fn.name = "alias_disjoint_arg";
        fn.address = 0x12000;
        fn.size = 0x40;
        fn.entry = 0;
        BasicBlock b = mkBlock(0, 0x12000, TermKind::Return);
        b.stmts.push_back(Stmt::makeAssign(rv::T0, loadAt(reg(rv::A0))));
        b.stmts.push_back(Stmt::makeStore(add(reg(rv::A0), imm(8)), imm(7), 4));
        b.stmts.push_back(Stmt::makeAssign(rv::T1, loadAt(reg(rv::A0))));
        fn.blocks.push_back(b);

        AliasStats st = aliasLite(fn);
        CHECK(st.nonConverged == 0);
        CHECK(st.resolvedAddrs == 1);
        CHECK(isRegRead(fn.blocks[0].stmts[2], rv::T0));
    }
    // Global: `*(0x2000)` w4 vs store `*(0x2008)` w4 — disjoint absolutes.
    {
        Function fn;
        fn.name = "alias_disjoint_global";
        fn.address = 0x13000;
        fn.size = 0x40;
        fn.entry = 0;
        BasicBlock b = mkBlock(0, 0x13000, TermKind::Return);
        b.stmts.push_back(Stmt::makeAssign(rv::T0, loadAt(imm(0x2000))));
        b.stmts.push_back(Stmt::makeStore(imm(0x2008), imm(7), 4));
        b.stmts.push_back(Stmt::makeAssign(rv::T1, loadAt(imm(0x2000))));
        fn.blocks.push_back(b);

        AliasStats st = aliasLite(fn);
        CHECK(st.nonConverged == 0);
        CHECK(st.resolvedAddrs == 1);
        CHECK(isRegRead(fn.blocks[0].stmts[2], rv::T0));
    }
}

// ---------------------------------------------------------------------------
// Refined store barrier — overlapping or unprovable ranges still kill.
// A store overlapping the fact's bytes clobbers it; a store through a
// DIFFERENT Arg slot index may alias (two arg registers can hold equal
// pointers); an unresolved store address clears everything.
// ---------------------------------------------------------------------------
void testOverlappingStoreKillsFacts() {
    // Stack overlap: `*(sp + 12)` w4 = [12,16); `*(sp + 14)` w4 = [14,18)
    // shares bytes 14-15 -> no dedup.
    {
        Function fn;
        fn.name = "alias_overlap_stack";
        fn.address = 0x14000;
        fn.size = 0x40;
        fn.entry = 0;
        BasicBlock b = mkBlock(0, 0x14000, TermKind::Return);
        b.stmts.push_back(Stmt::makeAssign(rv::A0, loadAt(add(reg(rv::SP), imm(12)))));
        b.stmts.push_back(Stmt::makeStore(add(reg(rv::SP), imm(14)), imm(7), 4));
        b.stmts.push_back(Stmt::makeAssign(rv::A1, loadAt(add(reg(rv::SP), imm(12)))));
        fn.blocks.push_back(b);

        AliasStats st = aliasLite(fn);
        CHECK(st.nonConverged == 0);
        CHECK(st.resolvedAddrs == 0);
        CHECK(isLoad(fn.blocks[0].stmts[2]));
    }
    // Arg different index: `*(a0)` fact vs store `*(a1 + 8)` — a0/a1 may
    // hold the same pointer, so the fact dies.
    {
        Function fn;
        fn.name = "alias_arg_idx";
        fn.address = 0x15000;
        fn.size = 0x40;
        fn.entry = 0;
        BasicBlock b = mkBlock(0, 0x15000, TermKind::Return);
        b.stmts.push_back(Stmt::makeAssign(rv::T0, loadAt(reg(rv::A0))));
        b.stmts.push_back(Stmt::makeStore(add(reg(rv::A1), imm(8)), imm(7), 4));
        b.stmts.push_back(Stmt::makeAssign(rv::T1, loadAt(reg(rv::A0))));
        fn.blocks.push_back(b);

        AliasStats st = aliasLite(fn);
        CHECK(st.nonConverged == 0);
        CHECK(st.resolvedAddrs == 0);
        CHECK(isLoad(fn.blocks[0].stmts[2]));
    }
    // Global overlap: `*(0x2000)` w4 vs store `*(0x2002)` w4 share bytes.
    {
        Function fn;
        fn.name = "alias_overlap_global";
        fn.address = 0x16000;
        fn.size = 0x40;
        fn.entry = 0;
        BasicBlock b = mkBlock(0, 0x16000, TermKind::Return);
        b.stmts.push_back(Stmt::makeAssign(rv::T0, loadAt(imm(0x2000))));
        b.stmts.push_back(Stmt::makeStore(imm(0x2002), imm(7), 4));
        b.stmts.push_back(Stmt::makeAssign(rv::T1, loadAt(imm(0x2000))));
        fn.blocks.push_back(b);

        AliasStats st = aliasLite(fn);
        CHECK(st.nonConverged == 0);
        CHECK(st.resolvedAddrs == 0);
        CHECK(isLoad(fn.blocks[0].stmts[2]));
    }
    // Cross-kind: Stack fact vs Global store may alias (sp's absolute
    // value is unknown) -> fact dies.
    {
        Function fn;
        fn.name = "alias_cross_kind";
        fn.address = 0x17000;
        fn.size = 0x40;
        fn.entry = 0;
        BasicBlock b = mkBlock(0, 0x17000, TermKind::Return);
        b.stmts.push_back(Stmt::makeAssign(rv::A0, loadAt(add(reg(rv::SP), imm(12)))));
        b.stmts.push_back(Stmt::makeStore(imm(0x9000), imm(7), 4));
        b.stmts.push_back(Stmt::makeAssign(rv::A1, loadAt(add(reg(rv::SP), imm(12)))));
        fn.blocks.push_back(b);

        AliasStats st = aliasLite(fn);
        CHECK(st.nonConverged == 0);
        CHECK(st.resolvedAddrs == 0);
        CHECK(isLoad(fn.blocks[0].stmts[2]));
    }
}

}  // namespace

int main() {
    testStackSlotTracking();
    testArgPointerPropagation();
    testGlobalLocation();
    testMeetIntersection();
    testCallEscapeAndClobber();
    testStoreBarrier();
    testLoopBackedge();
    testDisjointStoreKeepsFacts();
    testOverlappingStoreKillsFacts();
    if (failures == 0) {
        std::printf("alias_tests: all checks passed\n");
        return 0;
    }
    std::fprintf(stderr, "alias_tests: %d check(s) failed\n", failures);
    return 1;
}
