// TraceDAG bad-edge selection tests: irreducible CFGs (cycles with more
// than one entry, or cycles no dominating header covers) must emit the
// minimal set of `goto`s — structured code for the reducible remainder —
// instead of degrading to flat goto chains. Reducible fixtures pin that
// the selector changes nothing when the graph is already reducible.
// Built as its own executable (dc_badedge_tests) like dc_gopcln_tests.

#include "dc/elf.hpp"
#include "dc/emit.hpp"
#include "dc/ir.hpp"
#include "dc/riscv.hpp"

#include <cstdint>
#include <cstdio>
#include <string>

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

using dc::Addr;
using dc::BasicBlock;
using dc::BinOp;
using dc::ElfFile;
using dc::Expr;
using dc::ExprPtr;
using dc::Function;
using dc::Stmt;
using dc::TermKind;

BasicBlock blk(int id, Addr start, Addr end) {
    BasicBlock b;
    b.id = id;
    b.start = start;
    b.end = end;
    return b;
}

ExprPtr reg(uint32_t r) { return Expr::makeReg(r); }
ExprPtr imm(int64_t v) { return Expr::makeImm(v); }
ExprPtr gt0(uint32_t r) {
    return Expr::makeBin(BinOp::Gt, reg(r), imm(0));
}

void addTo(uint32_t r, int64_t v) {
    // helper not needed; stmts built inline
    (void)r;
    (void)v;
}

// ---------------------------------------------------------------------------
// Fixture 1: irreducible loop — a cycle whose nodes are entered both at the
// header and mid-body, so no single dominator covers the cycle.
//
//   b0 entry:  if (a0 > 0) goto b1 else goto b4
//   b1:        if (a1 > 0) goto b2 else goto b5
//   b2:        t0 += 1; goto b3
//   b3:        if (a2 > 0) goto b4 else goto b2     // back edge into b2
//   b4:        t1 += 1; if (a3 > 0) goto b3 else goto b5  // second entry at b3
//   b5:        return
//
// The cycle b2 -> b3 -> b4 -> b3 ... has entries at b2 (via b1) and at b3
// (via b4, which is itself only reachable through the cycle or b0->b4).
// Without bad-edge selection findLoops finds no usable natural loop and the
// output is flat gotos; with it, one edge is cut and the reducible remainder
// structures.
// ---------------------------------------------------------------------------
std::string emitIrreducible() {
    ElfFile elf;
    Function fn;
    fn.name = "irr";
    fn.address = 0x1000;
    fn.entry = 0;

    auto b0 = blk(0, 0x1000, 0x1004);
    b0.term.kind = TermKind::CondJump;
    b0.term.cond = gt0(dc::rv::A0);
    b0.term.target = 0x1004;      // b1
    b0.term.fallthrough = 0x1010; // b4
    b0.succ = {1, 4};

    auto b1 = blk(1, 0x1004, 0x1008);
    b1.term.kind = TermKind::CondJump;
    b1.term.cond = gt0(dc::rv::A1);
    b1.term.target = 0x1008;      // b2
    b1.term.fallthrough = 0x1014; // b5
    b1.succ = {2, 5};

    auto b2 = blk(2, 0x1008, 0x100c);
    b2.stmts.push_back(Stmt::makeAssign(
        dc::rv::T0, Expr::makeBin(BinOp::Add, reg(dc::rv::T0), imm(1))));
    b2.term.kind = TermKind::Jump;
    b2.term.target = 0x100c;  // b3
    b2.succ = {3};

    auto b3 = blk(3, 0x100c, 0x1010);
    b3.term.kind = TermKind::CondJump;
    b3.term.cond = gt0(dc::rv::A2);
    b3.term.target = 0x1010;      // b4
    b3.term.fallthrough = 0x1008; // b2 (back edge)
    b3.succ = {4, 2};

    auto b4 = blk(4, 0x1010, 0x1014);
    b4.stmts.push_back(Stmt::makeAssign(
        dc::rv::T1, Expr::makeBin(BinOp::Add, reg(dc::rv::T1), imm(1))));
    b4.term.kind = TermKind::CondJump;
    b4.term.cond = gt0(dc::rv::A3);
    b4.term.target = 0x100c;      // b3 (second entry into the cycle)
    b4.term.fallthrough = 0x1014; // b5
    b4.succ = {3, 5};

    auto b5 = blk(5, 0x1014, 0x1018);
    b5.term.kind = TermKind::Return;

    fn.blocks = {b0, b1, b2, b3, b4, b5};
    return dc::emitFunction(fn, elf).text;
}

// ---------------------------------------------------------------------------
// Fixture 2: reducible nested-loop CFG — the selector must not fire and the
// output must be identical to a plain structured emission (no stray gotos).
// ---------------------------------------------------------------------------
std::string emitReducible() {
    ElfFile elf;
    Function fn;
    fn.name = "red";
    fn.address = 0x1000;
    fn.entry = 0;

    auto b0 = blk(0, 0x1000, 0x1004);
    b0.term.kind = TermKind::Jump;
    b0.term.target = 0x1004;
    b0.succ = {1};

    auto b1 = blk(1, 0x1004, 0x1008);  // outer header
    b1.term.kind = TermKind::CondJump;
    b1.term.cond = gt0(dc::rv::A0);
    b1.term.target = 0x1008;      // inner pre-header b2
    b1.term.fallthrough = 0x1014; // exit b5
    b1.succ = {2, 5};

    auto b2 = blk(2, 0x1008, 0x100c);  // inner init
    b2.stmts.push_back(Stmt::makeAssign(dc::rv::T0, imm(0)));
    b2.term.kind = TermKind::Jump;
    b2.term.target = 0x100c;
    b2.succ = {3};

    auto b3 = blk(3, 0x100c, 0x1010);  // inner header
    b3.term.kind = TermKind::CondJump;
    b3.term.cond = gt0(dc::rv::A1);
    b3.term.target = 0x1010;      // inner body b4
    b3.term.fallthrough = 0x1014; // outer latch b5? -> use b5 as outer latch
    b3.succ = {4, 5};

    auto b4 = blk(4, 0x1010, 0x1014);  // inner body
    b4.stmts.push_back(Stmt::makeAssign(
        dc::rv::T1, Expr::makeBin(BinOp::Add, reg(dc::rv::T1), imm(1))));
    b4.term.kind = TermKind::Jump;
    b4.term.target = 0x1018;  // inner latch b6 -- fix addrs below
    b4.succ = {6};

    // Rework addresses: keep it simple — inner latch at 0x1018, outer exit 0x101c.
    // (Blocks are addressed by start; ids are positional.)
    auto b5 = blk(5, 0x1014, 0x1018);  // outer latch / inner exit join
    b5.stmts.push_back(Stmt::makeAssign(
        dc::rv::A2, Expr::makeBin(BinOp::Add, reg(dc::rv::A2), imm(1))));
    b5.term.kind = TermKind::Jump;
    b5.term.target = 0x1004;  // outer header b1
    b5.succ = {1};

    auto b6 = blk(6, 0x1018, 0x101c);  // inner latch
    b6.stmts.push_back(Stmt::makeAssign(
        dc::rv::T0, Expr::makeBin(BinOp::Add, reg(dc::rv::T0), imm(1))));
    b6.term.kind = TermKind::Jump;
    b6.term.target = 0x100c;  // inner header b3
    b6.succ = {3};

    auto b7 = blk(7, 0x101c, 0x1020);  // outer exit
    b7.term.kind = TermKind::Return;

    // Fix terminators to the real addresses.
    b1.term.fallthrough = 0x101c;  // b7 outer exit
    b1.succ = {2, 7};
    b3.term.fallthrough = 0x1014;  // b5 outer latch
    b3.succ = {4, 5};
    b4.term.target = 0x1018;
    b4.succ = {6};

    fn.blocks = {b0, b1, b2, b3, b4, b5, b6, b7};
    return dc::emitFunction(fn, elf).text;
}

}  // namespace

int main() {
    // Fixture 1: the irreducible loop must not emit flat goto soup. The
    // reducible remainder should structure into a loop (while/for/do) and
    // only the selected bad edge(s) may appear as goto.
    const std::string irr = emitIrreducible();
    std::fprintf(stderr, "=== irreducible ===\n%s\n", irr.c_str());
    CHECK(irr.find("while") != std::string::npos ||
          irr.find("for (") != std::string::npos ||
          irr.find("do {") != std::string::npos);
    // At most a couple of goto labels: one bad edge plus possibly the
    // re-entry edge — far fewer than the ~6 a flat emission needs.
    int gotos = 0;
    for (size_t p = irr.find("goto L_"); p != std::string::npos;
         p = irr.find("goto L_", p + 1))
        ++gotos;
    CHECK(gotos <= 3);

    // Fixture 2: reducible CFG — no bad edges, fully structured, no gotos.
    const std::string red = emitReducible();
    std::fprintf(stderr, "=== reducible ===\n%s\n", red.c_str());
    CHECK(red.find("goto L_") == std::string::npos);
    CHECK(red.find("while") != std::string::npos ||
          red.find("for (") != std::string::npos);

    if (failures == 0) std::printf("dc_badedge_tests: all checks passed\n");
    return failures == 0 ? 0 : 1;
}
