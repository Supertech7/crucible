// TraceDAG bad-edge selection tests: irreducible CFGs (cycles with more
// than one entry, or cycles no dominating header covers) must emit the
// minimal set of `goto`s — structured code for the reducible remainder —
// instead of degrading to flat goto chains. Reducible fixtures pin that
// the selector changes nothing when the graph is already reducible.
// Built as its own executable (dc_badedge_tests) like dc_gopcln_tests.

#include "dc/elf.hpp"
#include "dc/emit.hpp"
#include "dc/ir.hpp"
#include "dc/passes.hpp"
#include "dc/riscv.hpp"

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
Function irreducibleFn() {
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
    return fn;
}

std::string emitIrreducible() {
    ElfFile elf;
    Function fn = irreducibleFn();
    return dc::emitFunction(fn, elf).text;
}

// ---------------------------------------------------------------------------
// Fixtures 7/8: irreducible loops in functions with hasIndirectJump set.
// Fixture 7's extra cycle entries are a RESOLVED switch dispatch
// (isSwitch — enumerable target set): splitIrreducibleEntries must still
// remove the irreducible entries, retargeting the switch's case arms into
// private copies when the switch block is the bad edge's source.
// Fixture 8 carries an UNRELATED unresolved computed goto (!isSwitch):
// the target set is unknowable, so the pass must keep the honest `goto`
// fallback and leave the irreducible-entry gotos in place.
// ---------------------------------------------------------------------------
// Fixture-1 cycle, but b0's else edge goes straight to the exit (b5) so
// the ONLY entries into the {b2,b3,b4} cycle are b1->b2 (clean) and the
// dispatch block's case arms — the irreducible entries the switch
// retarget must absorb. b6: case 0 -> b3 (0x100c), case 1 -> b4 (0x1010),
// default -> b5 (0x1014).
Function irreducibleSwitchFn(bool resolved) {
    Function fn = irreducibleFn();
    fn.name = "irrsw";
    fn.hasIndirectJump = true;
    // b0: else -> b5 instead of b4 (0x1010 -> 0x1014); b1: else -> the
    // dispatch block b6 (0x1014 -> 0x1018) so it sits in the main flow.
    fn.blocks[0].term.fallthrough = 0x1014;
    fn.blocks[0].succ = {1, 5};
    fn.blocks[1].term.fallthrough = 0x1018;
    fn.blocks[1].succ = {2, 6};

    BasicBlock b = blk(6, 0x1018, 0x101c);
    b.term.kind = TermKind::IndirectJump;
    b.term.isSwitch = resolved;
    if (resolved) {
        b.term.switchIndex = reg(dc::rv::A0);
        b.term.switchCases = {{0, 0x100c}, {1, 0x1010}};
        b.term.switchDefault = 0x1014;
        b.succ = {3, 4, 5};  // jump-table style: arms wired as successors
    } else {
        b.term.targetExpr = reg(dc::rv::A0);
        b.succ = {};
    }
    fn.blocks.push_back(b);
    return fn;
}

std::string emitIrreducibleSwitch(bool resolved) {
    ElfFile elf;
    Function fn = irreducibleSwitchFn(resolved);
    return dc::emitFunction(fn, elf).text;
}

// Fixture 8 is the fixture-1 loop plus an UNRELATED unresolved computed
// goto (invisible edges, succ empty — the veto must be function-wide):
// hasIndirectJump with an unenumerable target set keeps the honest `goto`
// fallback, so the irreducible-entry gotos fixture 7 removes stay.
std::string emitIrreducibleComputedGoto() {
    ElfFile elf;
    Function fn = irreducibleFn();
    fn.hasIndirectJump = true;
    BasicBlock b = blk(6, 0x1018, 0x101c);
    b.term.kind = TermKind::IndirectJump;
    b.term.targetExpr = reg(dc::rv::A0);
    fn.blocks.push_back(b);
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

// ---------------------------------------------------------------------------
// Fixture 3: dense forward-branch "soup" — the fuzzer-found emitProgram
// hang (x64 `jcc`-only mutant stream). Dozens of statement-free CondJump
// blocks whose two arms overlap heavily and whose immediate postdominator
// is the virtual exit: the return-ternary speculation (probeRet) used to
// re-emit nested arm regions transactionally with no bound, multiplying
// into exponential work. The speculation bounds must make emission
// terminate; the output degrades to ordinary if/goto structuring.
//
//   b0..b31:   if (a0 > 0) goto b[k+32] else goto b[k+1]   (both in range)
//   b32..b70:  if (a1 > 0) goto <outside> else goto b[k+1] (exit edge ->
//              virtual-exit postdominator for the whole prefix)
//   b71:       return a0
// ---------------------------------------------------------------------------
std::string emitDenseBranchSoup() {
    ElfFile elf;
    Function fn;
    fn.name = "soup";
    fn.address = 0x1000;
    fn.size = 0x200;
    fn.entry = 0;
    constexpr int kBranch = 32;  // leading overlapping CondJump blocks
    constexpr int kChain = 40;   // trailing chain links carrying exit edges
    const int n = kBranch + kChain;
    for (int k = 0; k < n; ++k) {
        BasicBlock b = blk(k, 0x1000 + 4 * k, 0x1004 + 4 * k);
        if (k < kBranch) {
            b.term.kind = TermKind::CondJump;
            b.term.cond = gt0(dc::rv::A0);
            b.term.target = 0x1000 + 4 * (k + kBranch);
            b.term.fallthrough = 0x1000 + 4 * (k + 1);
            b.succ = {k + kBranch, k + 1};
        } else if (k + 1 < n) {
            b.term.kind = TermKind::CondJump;
            b.term.cond = gt0(dc::rv::A1);
            b.term.target = 0xF000 + 4 * k;  // outside the function
            b.term.fallthrough = 0x1000 + 4 * (k + 1);
            b.succ = {k + 1};
        } else {
            b.term.kind = TermKind::Return;
            b.term.retVal = reg(dc::rv::A0);
        }
        fn.blocks.push_back(b);
    }
    return dc::emitFunction(fn, elf).text;
}

// ---------------------------------------------------------------------------
// Fixture 4: nested return diamond — the speculation the bounds must NOT
// break. Every path returns, so each CondJump's postdominator is the
// virtual exit and the ternary probe is the intended path:
//
//   b0: if (a0 > 0) goto b1 else goto b4
//   b1: if (a1 > 0) goto b2 else goto b3
//   b2: return 1        b3: return 2        b4: return 3
//
// Expect a single `return c ? (c1 ? 1 : 2) : 3;`-style line.
// ---------------------------------------------------------------------------
std::string emitNestedReturnTernary() {
    ElfFile elf;
    Function fn;
    fn.name = "tern";
    fn.address = 0x2000;
    fn.size = 0x40;
    fn.entry = 0;

    auto b0 = blk(0, 0x2000, 0x2004);
    b0.term.kind = TermKind::CondJump;
    b0.term.cond = gt0(dc::rv::A0);
    b0.term.target = 0x2004;      // b1
    b0.term.fallthrough = 0x2010; // b4
    b0.succ = {1, 4};

    auto b1 = blk(1, 0x2004, 0x2008);
    b1.term.kind = TermKind::CondJump;
    b1.term.cond = gt0(dc::rv::A1);
    b1.term.target = 0x2008;      // b2
    b1.term.fallthrough = 0x200c; // b3
    b1.succ = {2, 3};

    auto b2 = blk(2, 0x2008, 0x200c);
    b2.term.kind = TermKind::Return;
    b2.term.retVal = imm(1);

    auto b3 = blk(3, 0x200c, 0x2010);
    b3.term.kind = TermKind::Return;
    b3.term.retVal = imm(2);

    auto b4 = blk(4, 0x2010, 0x2014);
    b4.term.kind = TermKind::Return;
    b4.term.retVal = imm(3);

    fn.blocks = {b0, b1, b2, b3, b4};
    return dc::emitFunction(fn, elf).text;
}

// ---------------------------------------------------------------------------
// Fixture 5: reducible loop with TWO preheaders (if/else diamond feeding one
// header). Reducible — the header is the single entry node — so node
// splitting must not fire: the loop body may be emitted only once and no
// gotos may appear.
//
//   b0: if (a0 > 0) goto b1 else goto b2
//   b1: t2 = 1; goto b3
//   b2: t2 = 2; goto b3
//   b3: if (a1 > 0) goto b4 else goto b5     // header, two preds
//   b4: t0 += 1; goto b3                     // latch
//   b5: return
// ---------------------------------------------------------------------------
std::string emitTwoPreheaders() {
    ElfFile elf;
    Function fn;
    fn.name = "pre2";
    fn.address = 0x3000;
    fn.entry = 0;

    auto b0 = blk(0, 0x3000, 0x3004);
    b0.term.kind = TermKind::CondJump;
    b0.term.cond = gt0(dc::rv::A0);
    b0.term.target = 0x3004;      // b1
    b0.term.fallthrough = 0x300c; // b2
    b0.succ = {1, 2};

    auto b1 = blk(1, 0x3004, 0x3008);
    b1.stmts.push_back(Stmt::makeAssign(dc::rv::T2, imm(1)));
    b1.term.kind = TermKind::Jump;
    b1.term.target = 0x3014;
    b1.succ = {3};

    auto b2 = blk(2, 0x300c, 0x3010);
    // pad to 0x3014 via a second stmt-free block? keep addresses dense:
    b2.stmts.push_back(Stmt::makeAssign(dc::rv::T2, imm(2)));
    b2.term.kind = TermKind::Jump;
    b2.term.target = 0x3014;
    b2.succ = {3};

    auto b3 = blk(3, 0x3014, 0x3018);  // loop header
    b3.term.kind = TermKind::CondJump;
    b3.term.cond = gt0(dc::rv::A1);
    b3.term.target = 0x3018;      // b4 body
    b3.term.fallthrough = 0x301c; // b5 exit
    b3.succ = {4, 5};

    auto b4 = blk(4, 0x3018, 0x301c);  // latch
    b4.stmts.push_back(Stmt::makeAssign(
        dc::rv::T0, Expr::makeBin(BinOp::Add, reg(dc::rv::T0), imm(1))));
    b4.term.kind = TermKind::Jump;
    b4.term.target = 0x3014;
    b4.succ = {3};

    auto b5 = blk(5, 0x301c, 0x3020);
    b5.term.kind = TermKind::Return;

    fn.blocks = {b0, b1, b2, b3, b4, b5};
    return dc::emitFunction(fn, elf).text;
}

// ---------------------------------------------------------------------------
// Fixture 6: irreducible loop entered from INSIDE an outer loop — the
// realistic shape (a latch block of the outer loop jumps into the middle of
// the inner cycle). Node splitting should still remove the irreducible
// entry: the inner SCC gets a private copy for the outer-latch edge.
//
//   b0:  -> b1
//   b1:  if (a0 > 0) goto b2 else goto b9        // outer header
//   b2:  if (a1 > 0) goto b3 else goto b8        // -> inner pre-header / outer latch
//   b3:  t0 += 1; goto b4                        // inner body A
//   b4:  if (a2 > 0) goto b5 else goto b3        // inner cond / back edge
//   b5:  t1 += 1; if (a3 > 0) goto b4 else goto b6  // inner body B / 2nd entry
//   b6:  goto b7
//   b7:  if (a4 > 0) goto b1 else goto b5        // outer latch; else -> b5 (2nd entry!)
//   b8:  goto b1                                 // outer latch (a1 <= 0 path)
//   b9:  return
//
// Inner SCC {b3,b4,b5}: entries b2->b3 and b7->b5 — irreducible.
// ---------------------------------------------------------------------------
std::string emitNestedIrreducible() {
    ElfFile elf;
    Function fn;
    fn.name = "nirr";
    fn.address = 0x4000;
    fn.entry = 0;

    auto b0 = blk(0, 0x4000, 0x4004);
    b0.term.kind = TermKind::Jump;
    b0.term.target = 0x4004;
    b0.succ = {1};

    auto b1 = blk(1, 0x4004, 0x4008);  // outer header
    b1.term.kind = TermKind::CondJump;
    b1.term.cond = gt0(dc::rv::A0);
    b1.term.target = 0x4008;      // b2
    b1.term.fallthrough = 0x4030; // b9
    b1.succ = {2, 9};

    auto b2 = blk(2, 0x4008, 0x400c);
    b2.term.kind = TermKind::CondJump;
    b2.term.cond = gt0(dc::rv::A1);
    b2.term.target = 0x400c;      // b3 inner pre-header
    b2.term.fallthrough = 0x4028; // b8 outer latch
    b2.succ = {3, 8};

    auto b3 = blk(3, 0x400c, 0x4010);  // inner body A
    b3.stmts.push_back(Stmt::makeAssign(
        dc::rv::T0, Expr::makeBin(BinOp::Add, reg(dc::rv::T0), imm(1))));
    b3.term.kind = TermKind::Jump;
    b3.term.target = 0x4010;
    b3.succ = {4};

    auto b4 = blk(4, 0x4010, 0x4014);  // inner cond
    b4.term.kind = TermKind::CondJump;
    b4.term.cond = gt0(dc::rv::A2);
    b4.term.target = 0x4014;      // b5
    b4.term.fallthrough = 0x400c; // b3 back edge
    b4.succ = {5, 3};

    auto b5 = blk(5, 0x4014, 0x4018);  // inner body B / second entry
    b5.stmts.push_back(Stmt::makeAssign(
        dc::rv::T1, Expr::makeBin(BinOp::Add, reg(dc::rv::T1), imm(1))));
    b5.term.kind = TermKind::CondJump;
    b5.term.cond = gt0(dc::rv::A3);
    b5.term.target = 0x4010;      // b4
    b5.term.fallthrough = 0x4018; // b6
    b5.succ = {4, 6};

    auto b6 = blk(6, 0x4018, 0x401c);
    b6.term.kind = TermKind::Jump;
    b6.term.target = 0x401c;
    b6.succ = {7};

    auto b7 = blk(7, 0x401c, 0x4020);  // outer latch / second entry src
    b7.term.kind = TermKind::CondJump;
    b7.term.cond = gt0(dc::rv::A4);
    b7.term.target = 0x4004;      // b1 outer back edge
    b7.term.fallthrough = 0x4014; // b5 second entry into inner SCC
    b7.succ = {1, 5};

    auto b8 = blk(8, 0x4028, 0x402c);
    b8.term.kind = TermKind::Jump;
    b8.term.target = 0x4004;  // b1
    b8.succ = {1};

    auto b9 = blk(9, 0x4030, 0x4034);
    b9.term.kind = TermKind::Return;

    fn.blocks = {b0, b1, b2, b3, b4, b5, b6, b7, b8, b9};
    return dc::emitFunction(fn, elf).text;
}

// ---------------------------------------------------------------------------
// Fixture 9: jump-threaded switch — gcc's classic shared case tails. Two
// case arms enter a shared continuation chain at DIFFERENT depths:
//
//   b0:  switch (a0): 1 -> P1, 2 -> P2, 3 -> A3, default -> J
//   P1:  t0 = 1; goto B1          // case 1 enters the chain at its head
//   P2:  t0 = 2; goto B2          // case 2 enters mid-chain (threading!)
//   A3:  t0 = 3; goto J           // case 3 private, straight to the join
//   B1:  t1 += 1; goto B2
//   B2:  t2 += 1; goto B3         // shared by cases 1 and 2
//   B3:  t3 += 1; goto J          // shared by cases 1 and 2
//   J:   return                   // universal join — must emit exactly once
//
// Without tail duplication B2/B3 belong to two case cones at once and the
// structurer falls back to goto arms. duplicateThreadedTails gives case 2
// private copies so both arms can structure inline.
// ---------------------------------------------------------------------------
std::string emitThreadedTailSwitch() {
    ElfFile elf;
    Function fn;
    fn.name = "threaded";
    fn.address = 0x4000;
    fn.entry = 0;
    fn.hasIndirectJump = true;

    auto b0 = blk(0, 0x4000, 0x4004);  // dispatch
    b0.term.kind = TermKind::IndirectJump;
    b0.term.isSwitch = true;
    b0.term.switchIndex = reg(dc::rv::A0);
    b0.term.switchCases = {{1, 0x4010}, {2, 0x4020}, {3, 0x4030}};
    b0.term.switchDefault = 0x4100;
    b0.succ = {1, 2, 3, 7};

    auto b1 = blk(1, 0x4010, 0x4014);  // P1
    b1.stmts.push_back(Stmt::makeAssign(dc::rv::T0, imm(1)));
    b1.term.kind = TermKind::Jump;
    b1.term.target = 0x4040;
    b1.succ = {4};

    auto b2 = blk(2, 0x4020, 0x4024);  // P2
    b2.stmts.push_back(Stmt::makeAssign(dc::rv::T0, imm(2)));
    b2.term.kind = TermKind::Jump;
    b2.term.target = 0x4050;
    b2.succ = {5};

    auto b3 = blk(3, 0x4030, 0x4034);  // A3
    b3.stmts.push_back(Stmt::makeAssign(dc::rv::T0, imm(3)));
    b3.term.kind = TermKind::Jump;
    b3.term.target = 0x4100;
    b3.succ = {7};

    auto b4 = blk(4, 0x4040, 0x4044);  // B1 chain head
    b4.stmts.push_back(Stmt::makeAssign(
        dc::rv::T1, Expr::makeBin(BinOp::Add, reg(dc::rv::T1), imm(1))));
    b4.term.kind = TermKind::Jump;
    b4.term.target = 0x4050;
    b4.succ = {5};

    auto b5 = blk(5, 0x4050, 0x4054);  // B2 shared mid-chain
    b5.stmts.push_back(Stmt::makeAssign(
        dc::rv::T2, Expr::makeBin(BinOp::Add, reg(dc::rv::T2), imm(1))));
    b5.term.kind = TermKind::Jump;
    b5.term.target = 0x4060;
    b5.succ = {6};

    auto b6 = blk(6, 0x4060, 0x4064);  // B3 shared tail
    b6.stmts.push_back(Stmt::makeAssign(
        dc::rv::T3, Expr::makeBin(BinOp::Add, reg(dc::rv::T3), imm(1))));
    b6.term.kind = TermKind::Jump;
    b6.term.target = 0x4100;
    b6.succ = {7};

    auto b7 = blk(7, 0x4100, 0x4104);  // J join
    b7.term.kind = TermKind::Return;

    fn.blocks = {b0, b1, b2, b3, b4, b5, b6, b7};
    return dc::emitFunction(fn, elf).text;
}

// ---------------------------------------------------------------------------
// Fixture 10: corpus-shaped threaded switch — like fixture 9 but the
// DEFAULT arm does real work before joining (the dominant corpus shape:
// default is not a bare jump to the continuation, so no trampoline
// applies and the join must establish purely through cone reasoning).
//
//   b0:  switch (a0): 1 -> P1, 2 -> P2, 3 -> A3, default -> DW
//   P1:  t0 = 1; goto B1
//   P2:  t0 = 2; goto B2
//   A3:  t0 = 3; goto J
//   DW:  t4 = 5; goto J            // default WORKS then joins
//   B1:  t1 += 1; goto B2
//   B2:  t2 += 1; goto B3
//   B3:  t3 += 1; goto J
//   J:   return
// ---------------------------------------------------------------------------
std::string emitWorkingDefaultSwitch() {
    ElfFile elf;
    Function fn;
    fn.name = "workdef";
    fn.address = 0x4000;
    fn.entry = 0;
    fn.hasIndirectJump = true;

    auto b0 = blk(0, 0x4000, 0x4004);  // dispatch
    b0.term.kind = TermKind::IndirectJump;
    b0.term.isSwitch = true;
    b0.term.switchIndex = reg(dc::rv::A0);
    b0.term.switchCases = {{1, 0x4010}, {2, 0x4020}, {3, 0x4030}};
    b0.term.switchDefault = 0x4080;
    b0.succ = {1, 2, 3, 4};

    auto b1 = blk(1, 0x4010, 0x4014);  // P1
    b1.stmts.push_back(Stmt::makeAssign(dc::rv::T0, imm(1)));
    b1.term.kind = TermKind::Jump;
    b1.term.target = 0x4040;
    b1.succ = {5};

    auto b2 = blk(2, 0x4020, 0x4024);  // P2
    b2.stmts.push_back(Stmt::makeAssign(dc::rv::T0, imm(2)));
    b2.term.kind = TermKind::Jump;
    b2.term.target = 0x4050;
    b2.succ = {6};

    auto b3 = blk(3, 0x4030, 0x4034);  // A3
    b3.stmts.push_back(Stmt::makeAssign(dc::rv::T0, imm(3)));
    b3.term.kind = TermKind::Jump;
    b3.term.target = 0x4100;
    b3.succ = {8};

    auto b4 = blk(4, 0x4080, 0x4084);  // DW — working default
    b4.stmts.push_back(Stmt::makeAssign(dc::rv::T4, imm(5)));
    b4.term.kind = TermKind::Jump;
    b4.term.target = 0x4100;
    b4.succ = {8};

    auto b5 = blk(5, 0x4040, 0x4044);  // B1 chain head
    b5.stmts.push_back(Stmt::makeAssign(
        dc::rv::T1, Expr::makeBin(BinOp::Add, reg(dc::rv::T1), imm(1))));
    b5.term.kind = TermKind::Jump;
    b5.term.target = 0x4050;
    b5.succ = {6};

    auto b6 = blk(6, 0x4050, 0x4054);  // B2 shared mid-chain
    b6.stmts.push_back(Stmt::makeAssign(
        dc::rv::T2, Expr::makeBin(BinOp::Add, reg(dc::rv::T2), imm(1))));
    b6.term.kind = TermKind::Jump;
    b6.term.target = 0x4060;
    b6.succ = {7};

    auto b7 = blk(7, 0x4060, 0x4064);  // B3 shared tail
    b7.stmts.push_back(Stmt::makeAssign(
        dc::rv::T3, Expr::makeBin(BinOp::Add, reg(dc::rv::T3), imm(1))));
    b7.term.kind = TermKind::Jump;
    b7.term.target = 0x4100;
    b7.succ = {8};

    auto b8 = blk(8, 0x4100, 0x4104);  // J join
    b8.term.kind = TermKind::Return;

    fn.blocks = {b0, b1, b2, b3, b4, b5, b6, b7, b8};
    return dc::emitFunction(fn, elf).text;
}

// ---------------------------------------------------------------------------
// Fixture 11: corpus compounding shape — a nested inner switch inside one
// outer arm whose inner arms have MIXED exits: some converge at the inner
// join, one bypasses it straight to the outer continuation. The inner join
// therefore cannot postdominate the inner dispatch (no trampoline, no
// joinG), reproducing the exact corpus artifact in miniature.
//
//   b0:  outer switch (a0): 1 -> P1, 2 -> P2, default -> DW
//   P1:  t0 = 1; goto J
//   P2:  inner switch (a1): 10 -> I1, 20 -> I2, default -> ID
//   I1:  t1 += 1; goto IJ
//   I2:  t2 += 1; goto J          // MIXED EXIT — bypasses the inner join
//   ID:  t3 += 1; goto IJ
//   IJ:  t4 += 1; goto J          // inner join — does not postdominate
//   DW:  t5 = 5; goto J
//   J:   return
// ---------------------------------------------------------------------------
std::string emitNestedMixedSwitch() {
    ElfFile elf;
    Function fn;
    fn.name = "nestedmix";
    fn.address = 0x4000;
    fn.entry = 0;
    fn.hasIndirectJump = true;

    auto b0 = blk(0, 0x4000, 0x4004);  // outer dispatch
    b0.term.kind = TermKind::IndirectJump;
    b0.term.isSwitch = true;
    b0.term.switchIndex = reg(dc::rv::A0);
    b0.term.switchCases = {{1, 0x4010}, {2, 0x4020}};
    b0.term.switchDefault = 0x4080;
    b0.succ = {1, 2, 7};

    auto b1 = blk(1, 0x4010, 0x4014);  // P1 — simple outer arm
    b1.stmts.push_back(Stmt::makeAssign(dc::rv::T0, imm(1)));
    b1.term.kind = TermKind::Jump;
    b1.term.target = 0x4100;
    b1.succ = {8};

    auto b2 = blk(2, 0x4020, 0x4024);  // P2 — inner dispatch
    b2.term.kind = TermKind::IndirectJump;
    b2.term.isSwitch = true;
    b2.term.switchIndex = reg(dc::rv::A1);
    b2.term.switchCases = {{10, 0x4030}, {20, 0x4040}};
    b2.term.switchDefault = 0x4050;
    b2.succ = {3, 4, 5};

    auto b3 = blk(3, 0x4030, 0x4034);  // I1 — inner arm to inner join
    b3.stmts.push_back(Stmt::makeAssign(
        dc::rv::T1, Expr::makeBin(BinOp::Add, reg(dc::rv::T1), imm(1))));
    b3.term.kind = TermKind::Jump;
    b3.term.target = 0x4060;
    b3.succ = {6};

    auto b4 = blk(4, 0x4040, 0x4044);  // I2 — MIXED EXIT straight to outer J
    b4.stmts.push_back(Stmt::makeAssign(
        dc::rv::T2, Expr::makeBin(BinOp::Add, reg(dc::rv::T2), imm(1))));
    b4.term.kind = TermKind::Jump;
    b4.term.target = 0x4100;
    b4.succ = {8};

    auto b5 = blk(5, 0x4050, 0x4054);  // ID — inner default to inner join
    b5.stmts.push_back(Stmt::makeAssign(
        dc::rv::T3, Expr::makeBin(BinOp::Add, reg(dc::rv::T3), imm(1))));
    b5.term.kind = TermKind::Jump;
    b5.term.target = 0x4060;
    b5.succ = {6};

    auto b6 = blk(6, 0x4060, 0x4064);  // IJ — inner join
    b6.stmts.push_back(Stmt::makeAssign(
        dc::rv::T4, Expr::makeBin(BinOp::Add, reg(dc::rv::T4), imm(1))));
    b6.term.kind = TermKind::Jump;
    b6.term.target = 0x4100;
    b6.succ = {8};

    auto b7 = blk(7, 0x4080, 0x4084);  // DW — outer working default
    b7.stmts.push_back(Stmt::makeAssign(dc::rv::T5, imm(5)));
    b7.term.kind = TermKind::Jump;
    b7.term.target = 0x4100;
    b7.succ = {8};

    auto b8 = blk(8, 0x4100, 0x4104);  // J — outer join
    b8.term.kind = TermKind::Return;

    fn.blocks = {b0, b1, b2, b3, b4, b5, b6, b7, b8};
    return dc::emitFunction(fn, elf).text;
}

// ---------------------------------------------------------------------------
// Fixture 12: switch-arm shared cycle — case 1 and default both enter a
// shared test/escape diamond whose failing arm re-enters the default body:
//
//   b0:  switch (a0): 0 -> C0, 1 -> C1, 2 -> C2, default -> D
//   C0/C2: private prefixes -> J
//   C1:  a0 += 1; goto S
//   S:   if (t0 > 0) goto DT else DE
//   DE:  a0 -= 1; goto D          // escape into ANOTHER arm entry
//   DT:  a0 += 10; goto J
//   D:   a0 = -1; goto S
//   J:   return
//
// The S/DE/DT slice is partially shared, but it is NOT an acyclic threaded
// tail: D flows back into S. Duplicating the slice for case 1 splits the
// cycle at an arbitrary point, and irreducible-entry splitting then copies
// case bodies into synthetic loop fragments; both degrade the arm to a
// goto. The passes must decline this shape so the shared diamond emits once
// after the switch and each arm inlines only its private prefix.
// ---------------------------------------------------------------------------
std::string emitSwitchEscapeCycle() {
    ElfFile elf;
    Function fn;
    fn.name = "swescycle";
    fn.address = 0x4000;
    fn.entry = 0;
    fn.hasIndirectJump = true;

    auto b0 = blk(0, 0x4000, 0x4004);  // dispatch
    b0.term.kind = TermKind::IndirectJump;
    b0.term.isSwitch = true;
    b0.term.switchIndex = reg(dc::rv::A0);
    b0.term.switchCases = {{0, 0x4010}, {1, 0x4020}, {2, 0x4030}};
    b0.term.switchDefault = 0x4070;
    // Default-first successor order reproduces the real fixture's DFS
    // orientation: the case-1 edge into the shared cycle is the bad entry.
    b0.succ = {7, 3, 2, 1};

    auto b1 = blk(1, 0x4010, 0x4014);  // C0
    b1.stmts.push_back(Stmt::makeAssign(
        dc::rv::A0, Expr::makeBin(BinOp::Add, reg(dc::rv::A0), imm(2))));
    b1.term.kind = TermKind::Jump;
    b1.term.target = 0x4080;
    b1.succ = {8};

    auto b2 = blk(2, 0x4020, 0x4024);  // C1 private prefix
    b2.stmts.push_back(Stmt::makeAssign(
        dc::rv::A0, Expr::makeBin(BinOp::Add, reg(dc::rv::A0), imm(1))));
    b2.term.kind = TermKind::Jump;
    b2.term.target = 0x4040;
    b2.succ = {4};

    auto b3 = blk(3, 0x4030, 0x4034);  // C2
    b3.stmts.push_back(Stmt::makeAssign(
        dc::rv::A0, Expr::makeBin(BinOp::Add, reg(dc::rv::A0), imm(4))));
    b3.term.kind = TermKind::Jump;
    b3.term.target = 0x4080;
    b3.succ = {8};

    auto b4 = blk(4, 0x4040, 0x4044);  // S shared test
    b4.term.kind = TermKind::CondJump;
    b4.term.cond = gt0(dc::rv::T0);
    b4.term.target = 0x4060;      // DT
    b4.term.fallthrough = 0x4050; // DE
    b4.succ = {6, 5};

    auto b5 = blk(5, 0x4050, 0x4054);  // DE: escape into default
    b5.stmts.push_back(Stmt::makeAssign(
        dc::rv::A0, Expr::makeBin(BinOp::Sub, reg(dc::rv::A0), imm(1))));
    b5.term.kind = TermKind::Jump;
    b5.term.target = 0x4070;
    b5.succ = {7};

    auto b6 = blk(6, 0x4060, 0x4064);  // DT: path to join
    b6.stmts.push_back(Stmt::makeAssign(
        dc::rv::A0, Expr::makeBin(BinOp::Add, reg(dc::rv::A0), imm(10))));
    b6.term.kind = TermKind::Jump;
    b6.term.target = 0x4080;
    b6.succ = {8};

    auto b7 = blk(7, 0x4070, 0x4074);  // D default body
    b7.stmts.push_back(Stmt::makeAssign(dc::rv::A0, imm(-1)));
    b7.term.kind = TermKind::Jump;
    b7.term.target = 0x4040;
    b7.succ = {4};

    auto b8 = blk(8, 0x4080, 0x4084);  // J join
    b8.term.kind = TermKind::Return;

    fn.blocks = {b0, b1, b2, b3, b4, b5, b6, b7, b8};
    return dc::emitFunction(fn, elf).text;
}


// ---------------------------------------------------------------------------
// Fixture 13: non-postdominating default-entry merge — the exact residual
// shape exposed by the x64 PIC-table cascades. Cases 1 and 2 merge into the
// DEFAULT arm's entry block D, while case 0 bypasses D entirely. D therefore
// cannot be split into a post-switch join trampoline (not every switch path
// reaches it), but leaving it shared forces the merging cases to print
// `goto L_D` from inside the switch.
//
//   b0:  switch (a0): 0 -> C0, 1 -> P1, 2 -> P2, default -> D
//   C0:  t0 = 0; goto J           // bypasses D — D does not postdominate
//   P1:  t0 = 1; goto D
//   P2:  t0 = 2; goto D
//   D:   t4 = 5; goto J           // default-entry tail shared by cases 1/2
//   J:   t5 = 6; return           // common continuation — never duplicated
//
// The correct reversal is selective tail duplication: P1/P2 receive private
// copies of D's tail while the original D remains the default arm's body.
// ---------------------------------------------------------------------------
Function defaultEntryMergeFn() {
    Function fn;
    fn.name = "defentrymerge";
    fn.address = 0x4000;
    fn.entry = 0;
    fn.hasIndirectJump = true;

    auto b0 = blk(0, 0x4000, 0x4004);  // dispatch
    b0.term.kind = TermKind::IndirectJump;
    b0.term.isSwitch = true;
    b0.term.switchIndex = reg(dc::rv::A0);
    b0.term.switchCases = {{0, 0x4010}, {1, 0x4020}, {2, 0x4030}};
    b0.term.switchDefault = 0x4040;
    b0.succ = {1, 2, 3, 4};

    auto b1 = blk(1, 0x4010, 0x4014);  // C0 — bypasses D
    b1.stmts.push_back(Stmt::makeAssign(dc::rv::T0, imm(0)));
    b1.term.kind = TermKind::Jump;
    b1.term.target = 0x4050;
    b1.succ = {5};

    auto b2 = blk(2, 0x4020, 0x4024);  // P1
    b2.stmts.push_back(Stmt::makeAssign(dc::rv::T0, imm(1)));
    b2.term.kind = TermKind::Jump;
    b2.term.target = 0x4040;
    b2.succ = {4};

    auto b3 = blk(3, 0x4030, 0x4034);  // P2
    b3.stmts.push_back(Stmt::makeAssign(dc::rv::T0, imm(2)));
    b3.term.kind = TermKind::Jump;
    b3.term.target = 0x4040;
    b3.succ = {4};

    auto b4 = blk(4, 0x4040, 0x4044);  // D — default-entry tail
    b4.stmts.push_back(Stmt::makeAssign(dc::rv::T4, imm(5)));
    b4.term.kind = TermKind::Jump;
    b4.term.target = 0x4050;
    b4.succ = {5};

    auto b5 = blk(5, 0x4050, 0x4054);  // J join continuation
    b5.stmts.push_back(Stmt::makeAssign(dc::rv::T5, imm(6)));
    b5.term.kind = TermKind::Return;

    fn.blocks = {b0, b1, b2, b3, b4, b5};
    return fn;
}

std::string emitDefaultEntryMergeSwitch() {
    ElfFile elf;
    Function fn = defaultEntryMergeFn();
    return dc::emitFunction(fn, elf).text;
}

// ---------------------------------------------------------------------------
// Fixture 14: out-of-switch entry into a non-postdominating default arm.
// This is the generalized x64 mode-cascade shape: a pre-switch special-case
// path and a case arm both merge into the small default-entry tail D, while
// case 0 bypasses D entirely. The intra-switch merge is handled by threaded
// tail duplication; the external edge needs the same one-block tail copy or
// it prints `goto L_D` even though its path is otherwise structurable.
//
//   b0:  if (a1 > 0) goto X else dispatch
//   X:   t0 = 7; goto D              // external special-case path
//   dsp: switch (a0): 0 -> C0, 1 -> P1, default -> D
//   C0:  t0 = 0; goto J              // bypasses D
//   P1:  t0 = 1; goto D              // threaded intra-switch merge
//   D:   t4 = 5; goto J              // one-statement shared arm-entry tail
//   J:   t5 = 6; return
// ---------------------------------------------------------------------------
Function externalArmEntryMergeFn() {
    Function fn;
    fn.name = "externentrymerge";
    fn.address = 0x4000;
    fn.entry = 0;
    fn.hasIndirectJump = true;

    auto b0 = blk(0, 0x4000, 0x4004);  // pre-switch guard
    b0.term.kind = TermKind::CondJump;
    b0.term.cond = gt0(dc::rv::A1);
    b0.term.target = 0x4010;
    b0.term.fallthrough = 0x4020;
    b0.succ = {1, 2};

    auto b1 = blk(1, 0x4010, 0x4014);  // X external special-case path
    b1.stmts.push_back(Stmt::makeAssign(dc::rv::T0, imm(7)));
    b1.term.kind = TermKind::Jump;
    b1.term.target = 0x4060;
    b1.succ = {5};

    auto b2 = blk(2, 0x4020, 0x4024);  // dispatch
    b2.term.kind = TermKind::IndirectJump;
    b2.term.isSwitch = true;
    b2.term.switchIndex = reg(dc::rv::A0);
    b2.term.switchCases = {{0, 0x4030}, {1, 0x4040}};
    b2.term.switchDefault = 0x4060;
    b2.succ = {3, 4, 5};

    auto b3 = blk(3, 0x4030, 0x4034);  // C0 — bypasses D
    b3.stmts.push_back(Stmt::makeAssign(dc::rv::T0, imm(0)));
    b3.term.kind = TermKind::Jump;
    b3.term.target = 0x4070;
    b3.succ = {6};

    auto b4 = blk(4, 0x4040, 0x4044);  // P1
    b4.stmts.push_back(Stmt::makeAssign(dc::rv::T0, imm(1)));
    b4.term.kind = TermKind::Jump;
    b4.term.target = 0x4060;
    b4.succ = {5};

    auto b5 = blk(5, 0x4060, 0x4064);  // D — default-entry tail
    b5.stmts.push_back(Stmt::makeAssign(dc::rv::T4, imm(5)));
    b5.term.kind = TermKind::Jump;
    b5.term.target = 0x4070;
    b5.succ = {6};

    auto b6 = blk(6, 0x4070, 0x4074);  // J join continuation
    b6.stmts.push_back(Stmt::makeAssign(dc::rv::T5, imm(6)));
    b6.term.kind = TermKind::Return;

    fn.blocks = {b0, b1, b2, b3, b4, b5, b6};
    return fn;
}

std::string emitExternalArmEntryMergeSwitch() {
    ElfFile elf;
    Function fn = externalArmEntryMergeFn();
    return dc::emitFunction(fn, elf).text;
}

// ---------------------------------------------------------------------------
// Fixture 16: bounded multi-block acyclic DAG arm-entry tail entered from an
// external pre-switch path.
//
//   b0:  if (a1 > 0) goto X else goto SW
//   X:   t0 = 7; goto D
//   SW:  switch (a0) { case 0: C0; default: D }
//   C0:  t0 = 0; goto J
//   D:   if (a2 > 0) goto DT else goto DF   (multi-block diamond head)
//   DT:  t4 = 8; goto J  (actually Return or CondJump so it joins cleanly)
//   DF:  t4 = 9; goto J
//   J:   t5 = 6; return
// ---------------------------------------------------------------------------
Function externalDagArmEntryFn(bool multiExit) {
    Function fn;
    fn.name = multiExit ? "externdagsplit" : "externdagmerge";
    fn.address = 0x6000;
    fn.entry = 0;
    fn.hasIndirectJump = true;

    auto b0 = blk(0, 0x6000, 0x6004);  // pre-switch guard
    b0.term.kind = TermKind::CondJump;
    b0.term.cond = gt0(dc::rv::A1);
    b0.term.target = 0x6010;
    b0.term.fallthrough = 0x6020;
    b0.succ = {1, 2};

    auto b1 = blk(1, 0x6010, 0x6014);  // X external special-case path
    b1.stmts.push_back(Stmt::makeAssign(dc::rv::T0, imm(7)));
    b1.term.kind = TermKind::Jump;
    b1.term.target = 0x6040;
    b1.succ = {4};

    auto b2 = blk(2, 0x6020, 0x6024);  // dispatch
    b2.term.kind = TermKind::IndirectJump;
    b2.term.isSwitch = true;
    b2.term.switchIndex = reg(dc::rv::A0);
    b2.term.switchCases = {{0, 0x6030}};
    b2.term.switchDefault = 0x6040;
    b2.succ = {3, 4};

    auto b3 = blk(3, 0x6030, 0x6034);  // C0 — bypasses D
    b3.stmts.push_back(Stmt::makeAssign(dc::rv::T0, imm(0)));
    b3.term.kind = TermKind::Jump;
    b3.term.target = 0x6070;
    b3.succ = {7};

    auto b4 = blk(4, 0x6040, 0x6044);  // D — CondJump cascade head
    b4.stmts.push_back(Stmt::makeAssign(dc::rv::T4, imm(5)));
    b4.term.kind = TermKind::CondJump;
    b4.term.cond = gt0(dc::rv::A2);
    b4.term.target = 0x6050;
    b4.term.fallthrough = 0x6060;
    b4.succ = {5, 6};

    auto b5 = blk(5, 0x6050, 0x6054);  // DT — Return so it is inside DAG
    b5.stmts.push_back(Stmt::makeAssign(dc::rv::T4, imm(8)));
    b5.term.kind = TermKind::Return;

    auto b6 = blk(6, 0x6060, 0x6064);  // DF — CondJump to J (or J2)
    b6.stmts.push_back(Stmt::makeAssign(dc::rv::T4, imm(9)));
    b6.term.kind = TermKind::Jump;
    b6.term.target = multiExit ? 0x6080 : 0x6070;
    b6.succ = {multiExit ? 8 : 7};

    auto b7 = blk(7, 0x6070, 0x6074);  // J shared continuation
    b7.stmts.push_back(Stmt::makeAssign(dc::rv::T5, imm(6)));
    b7.term.kind = TermKind::Return;

    fn.blocks = {b0, b1, b2, b3, b4, b5, b6, b7};
    if (multiExit) {
        auto b8 = blk(8, 0x6080, 0x6084);  // J2 distinct exit
        b8.stmts.push_back(Stmt::makeAssign(dc::rv::T5, imm(99)));
        b8.term.kind = TermKind::Return;
        fn.blocks.push_back(b8);
    }
    return fn;
}

// ---------------------------------------------------------------------------
// Fixture 15: inverted guard whose guarded region leaves through a goto to
// code that was already emitted.
//
//   b0: if (a0 > 0) goto b2 else b1
//   b1: t0 = 1; return                 // emitted first, inside `if (!c)`
//   b2: if (a1 > 0) goto b4 else b3
//   b3: t1 = 2; goto b1                // exits to the already-emitted b1
//   b4: t2 = 3; return
//
// b2's fall-through region {b3} reaches the consumed b1. That exit is an
// ordinary `goto L_<b1>` inside the guard body, so b2 must print as
// `if (!(a1 > 0)) { t1 = 2; goto L_...; }` followed by b4, not as
// `if (a1 > 0) goto L_<b4>;` with a flat fall-through.
// ---------------------------------------------------------------------------
std::string emitGuardExitToEmitted() {
    ElfFile elf;
    Function fn;
    fn.name = "guard_exit";
    fn.address = 0x5000;
    fn.entry = 0;

    auto b0 = blk(0, 0x5000, 0x5004);
    b0.term.kind = TermKind::CondJump;
    b0.term.cond = gt0(dc::rv::A0);
    b0.term.target = 0x5008;
    b0.term.fallthrough = 0x5004;
    b0.succ = {2, 1};

    auto b1 = blk(1, 0x5004, 0x5008);
    b1.stmts.push_back(Stmt::makeAssign(dc::rv::T0, imm(1)));
    b1.term.kind = TermKind::Return;

    auto b2 = blk(2, 0x5008, 0x500c);
    b2.term.kind = TermKind::CondJump;
    b2.term.cond = gt0(dc::rv::A1);
    b2.term.target = 0x5010;
    b2.term.fallthrough = 0x500c;
    b2.succ = {4, 3};

    auto b3 = blk(3, 0x500c, 0x5010);
    b3.stmts.push_back(Stmt::makeAssign(dc::rv::T1, imm(2)));
    b3.term.kind = TermKind::Jump;
    b3.term.target = 0x5004;
    b3.succ = {1};

    auto b4 = blk(4, 0x5010, 0x5014);
    b4.stmts.push_back(Stmt::makeAssign(dc::rv::T2, imm(3)));
    b4.term.kind = TermKind::Return;

    fn.blocks = {b0, b1, b2, b3, b4};
    return dc::emitFunction(fn, elf).text;
}

int countImmAssigns(const Function& fn, uint32_t r, int64_t v) {
    int count = 0;
    for (const auto& b : fn.blocks)
        for (const auto& s : b.stmts)
            if (s.kind == dc::StmtKind::Assign && s.dst == r && s.value &&
                s.value->kind == Expr::Kind::Imm && s.value->imm == v)
                ++count;
    return count;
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
    // Bounded node splitting (splitIrreducibleEntries) gives the bad edge's
    // target loop a private single-entry copy, so the irreducible-entry goto
    // is gone entirely; only the multi-exit loop's `goto L_<exit>` remains.
    int gotos = 0;
    for (size_t p = irr.find("goto L_"); p != std::string::npos;
         p = irr.find("goto L_", p + 1))
        ++gotos;
    CHECK(gotos <= 1);

    // Fixture 2: reducible CFG — no bad edges, fully structured, no gotos.
    const std::string red = emitReducible();
    std::fprintf(stderr, "=== reducible ===\n%s\n", red.c_str());
    CHECK(red.find("goto L_") == std::string::npos);
    CHECK(red.find("while") != std::string::npos ||
          red.find("for (") != std::string::npos);

    // Fixture 3: the dense branch soup must terminate (pre-fix this spun
    // forever in the structurer's ternary speculation) and still emit a
    // body containing the return.
    const std::string soup = emitDenseBranchSoup();
    std::fprintf(stderr, "=== dense branch soup (%zu bytes) ===\n%.600s\n",
                 soup.size(), soup.c_str());
    CHECK(!soup.empty());
    CHECK(soup.find("return") != std::string::npos);

    // Fixture 4: small nested return diamond — speculation still applies,
    // collapsing the whole function to a single ternary return.
    const std::string tern = emitNestedReturnTernary();
    std::fprintf(stderr, "=== nested ternary ===\n%s\n", tern.c_str());
    CHECK(tern.find("return") != std::string::npos);
    CHECK(tern.find('?') != std::string::npos);
    int returns = 0;
    for (size_t p = tern.find("return"); p != std::string::npos;
         p = tern.find("return", p + 1))
        ++returns;
    CHECK(returns == 1);

    // Fixture 5: reducible two-preheader loop — splitting must not fire.
    // The latch body (`t0 += 1`) may be emitted exactly once and no goto
    // labels may appear.
    const std::string pre2 = emitTwoPreheaders();
    std::fprintf(stderr, "=== two preheaders ===\n%s\n", pre2.c_str());
    CHECK(pre2.find("goto L_") == std::string::npos);
    CHECK(pre2.find("while") != std::string::npos ||
          pre2.find("for (") != std::string::npos);
    int bodyStmts = 0;
    for (size_t p = pre2.find("t0 += 1"); p != std::string::npos;
         p = pre2.find("t0 += 1", p + 1))
        ++bodyStmts;
    CHECK(bodyStmts == 1);

    // Fixture 6: irreducible inner loop entered from the outer latch —
    // the split must still remove the irreducible entry (few gotos, loop
    // structure present).
    const std::string nirr = emitNestedIrreducible();
    std::fprintf(stderr, "=== nested irreducible ===\n%s\n", nirr.c_str());
    CHECK(nirr.find("while") != std::string::npos ||
          nirr.find("for (") != std::string::npos ||
          nirr.find("do {") != std::string::npos);
    int ngotos = 0;
    for (size_t p = nirr.find("goto L_"); p != std::string::npos;
         p = nirr.find("goto L_", p + 1))
        ++ngotos;
    CHECK(ngotos <= 3);

    // Fixture 7: irreducible loop whose extra entries are a RESOLVED switch
    // dispatch (hasIndirectJump with an enumerable target set). The split
    // must still fire: the switch prints as `switch`, its mid-cycle case
    // arms are retargeted into private copies, and no computed `goto *`
    // appears.
    const std::string swirr = emitIrreducibleSwitch(true);
    std::fprintf(stderr, "=== irreducible + resolved switch ===\n%s\n",
                 swirr.c_str());
    CHECK(swirr.find("switch (") != std::string::npos);
    CHECK(swirr.find("goto *") == std::string::npos);
    CHECK(swirr.find("while") != std::string::npos);
    // The irreducible-entry gotos are gone: no arm jumps into the middle of
    // the shared loop (L_100c / L_1010 are the cycle's mid-body leaders).
    // Remaining `goto L_` are ordinary loop-exit edges plus the retargeted
    // case-1 arm onto its private copy (L_efff…).
    CHECK(swirr.find("goto L_100c") == std::string::npos);
    CHECK(swirr.find("goto L_1010") == std::string::npos);

    // Fixture 8: identical loop but an unresolved computed goto anywhere in
    // the function vetoes the whole pass — the irreducible-entry gotos
    // remain, so this emits strictly more `goto L_` than fixture 7.
    const std::string cgirr = emitIrreducibleComputedGoto();
    std::fprintf(stderr, "=== irreducible + computed goto ===\n%s\n",
                 cgirr.c_str());
    CHECK(cgirr.find("goto *") != std::string::npos);
    // Vetoed: the unsplit irreducible entry survives as a mid-loop goto.
    CHECK(cgirr.find("goto L_1010") != std::string::npos ||
          cgirr.find("goto L_100c") != std::string::npos);

    // Fixture 9: jump-threaded switch — case arms sharing tail blocks at
    // different depths must structure after tail duplication. Evidence:
    // the shared-tail statements (`t2 += 1` / `t3 += 1`) appear twice —
    // once in the keeper arm's originals, once in case 2's private copies —
    // and the threading goto chain into mid-chain blocks is gone.
    const std::string thr = emitThreadedTailSwitch();
    std::fprintf(stderr, "=== threaded tail switch ===\n%s\n", thr.c_str());
    CHECK(thr.find("switch (") != std::string::npos);
    CHECK(thr.find("goto *") == std::string::npos);
    int t2copies = 0;
    for (size_t p = thr.find("t2 += 1"); p != std::string::npos;
         p = thr.find("t2 += 1", p + 1))
        ++t2copies;
    CHECK(t2copies == 2);
    int t3copies = 0;
    for (size_t p = thr.find("t3 += 1"); p != std::string::npos;
         p = thr.find("t3 += 1", p + 1))
        ++t3copies;
    CHECK(t3copies == 2);
    // The join (return) still emits exactly once — duplication never
    // crosses into universal blocks.
    int rets = 0;
    for (size_t p = thr.find("return"); p != std::string::npos;
         p = thr.find("return", p + 1))
        ++rets;
    CHECK(rets == 1);
    // Join-arm splitting: the default edge targeted the convergence block
    // directly, so after trampoline insertion the join establishes AFTER
    // the switch and arms exit with `break` — no arm jumps to the join
    // label inside the switch.
    CHECK(thr.find("goto L_4100") == std::string::npos);
    CHECK(thr.find("break;") != std::string::npos);

    // Fixture 10: corpus shape — working default. Diagnostic: report how
    // the arms terminate so the join-establishment gap is visible in test
    // output (no hard assertions yet — the corpus vetoes are uncharacterized).
    const std::string wd = emitWorkingDefaultSwitch();
    std::fprintf(stderr, "=== working default switch ===\n%s\n", wd.c_str());
    CHECK(wd.find("switch (") != std::string::npos);
    CHECK(wd.find("goto *") == std::string::npos);

    // Fixture 11: nested inner switch with mixed exits — the exact corpus
    // compounding shape. The break-cascade must hold: inner arms break out
    // of the inner switch, the outer case breaks too, and control converges
    // at the shared continuation emitted exactly once after the outer
    // switch — no goto labels anywhere.
    const std::string nm = emitNestedMixedSwitch();
    std::fprintf(stderr, "=== nested mixed switch ===\n%s\n", nm.c_str());
    CHECK(nm.find("switch (") != std::string::npos);
    CHECK(nm.find("goto *") == std::string::npos);
    CHECK(nm.find("goto L_") == std::string::npos);
    // Mixed exits are semantically exact: case 20 bypasses the inner join
    // work (t4), while case 10 and the default include it.
    CHECK(nm.find("return") != std::string::npos);
    int nmbreaks = 0;
    for (size_t p = nm.find("break;"); p != std::string::npos;
         p = nm.find("break;", p + 1))
        ++nmbreaks;
    CHECK(nmbreaks == 6);  // 3 inner + case2 cascade + case1 + outer default

    // Fixture 12: cross-arm shared cycles must stay shared. Neither
    // jump-thread reversal nor irreducible-entry splitting may duplicate
    // the cycle across case boundaries; case 1 inlines its private prefix
    // and then jumps to the single shared diamond.
    const std::string sec = emitSwitchEscapeCycle();
    std::fprintf(stderr, "=== switch escape cycle ===\n%s\n", sec.c_str());
    CHECK(sec.find("switch (") != std::string::npos);
    CHECK(sec.find("case 1: goto") == std::string::npos);
    const size_t c1pos = sec.find("case 1:");
    const size_t incPos = c1pos == std::string::npos
                              ? std::string::npos
                              : sec.find("a0 += 1;", c1pos);
    const size_t sharedPos = incPos == std::string::npos
                                 ? std::string::npos
                                 : sec.find("goto L_4040;", incPos);
    CHECK(c1pos != std::string::npos && incPos != std::string::npos &&
          sharedPos != std::string::npos);
    const auto countOccur = [](const std::string& hay, const std::string& needle) {
        int count = 0;
        for (size_t p = hay.find(needle); p != std::string::npos;
             p = hay.find(needle, p + 1))
            ++count;
        return count;
    };
    CHECK(countOccur(sec, "a0 -= 1;") == 1);
    CHECK(countOccur(sec, "a0 = -1;") == 1);
    CHECK(countOccur(sec, "t0 > 0") == 1);

    // Fixture 13: cases merging into a non-postdominating default-entry
    // tail must not jump back into the default arm. Tail duplication gives
    // each merging case its own copy of D's one-statement tail (plus the
    // original default copy), so the whole switch structures with breaks.
    const std::string dem = emitDefaultEntryMergeSwitch();
    std::fprintf(stderr, "=== default-entry merge switch ===\n%s\n", dem.c_str());
    CHECK(dem.find("switch (") != std::string::npos);
    CHECK(dem.find("goto *") == std::string::npos);
    CHECK(dem.find("goto L_4040") == std::string::npos);
    CHECK(countOccur(dem, "t4 = 5;") == 3);
    CHECK(dem.find("goto L_") == std::string::npos);

    // CFG-level pinning: only the non-postdominating default-entry block D
    // is duplicated (one private copy for each merging case). The common
    // post-switch continuation must remain single even though terminal
    // reach clipping initially makes it look partially shared; copying that
    // continuation is what turned real x64 cascades into 90+-block copies
    // of entire downstream dispatch chains.
    Function demCfg = defaultEntryMergeFn();
    dc::duplicateThreadedTails(demCfg);
    CHECK(countImmAssigns(demCfg, dc::rv::T4, 5) == 3);
    CHECK(countImmAssigns(demCfg, dc::rv::T5, 6) == 1);

    // Fixture 14: the same small default-entry tail shared by an
    // out-of-switch special-case path. Every entrant needs a private tail
    // copy (external path, threaded case arm, original default), or the
    // external edge strands the whole shape on `goto L_4060`.
    const std::string eem = emitExternalArmEntryMergeSwitch();
    std::fprintf(stderr, "=== external arm-entry merge switch ===\n%s\n", eem.c_str());
    CHECK(eem.find("switch (") != std::string::npos);
    CHECK(eem.find("goto *") == std::string::npos);
    CHECK(eem.find("goto L_4060") == std::string::npos);
    CHECK(countOccur(eem, "t4 = 5;") == 3);
    CHECK(eem.find("goto L_") == std::string::npos);

    // CFG-level pinning: the intra-switch and external passes each add one
    // private copy of D; the continuation remains single. An unresolved
    // computed goto anywhere in the function vetoes the external pass.
    Function eemCfg = externalArmEntryMergeFn();
    dc::duplicateThreadedTails(eemCfg);
    dc::duplicateExternalArmEntryTails(eemCfg);
    CHECK(countImmAssigns(eemCfg, dc::rv::T4, 5) == 3);
    CHECK(countImmAssigns(eemCfg, dc::rv::T5, 6) == 1);
    // The external pass alone duplicates only the out-of-dispatch edge:
    // the dispatch edge itself and the intra-switch threaded predecessor
    // are inside the dispatch's forward arm region and must be left for
    // duplicateThreadedTails.
    Function eemExternalOnly = externalArmEntryMergeFn();
    dc::duplicateExternalArmEntryTails(eemExternalOnly);
    CHECK(countImmAssigns(eemExternalOnly, dc::rv::T4, 5) == 2);
    CHECK(countImmAssigns(eemExternalOnly, dc::rv::T5, 6) == 1);
    Function eemVeto = externalArmEntryMergeFn();
    auto cg = blk(7, 0x4080, 0x4084);
    cg.term.kind = TermKind::IndirectJump;
    cg.term.targetExpr = reg(dc::rv::A0);
    eemVeto.blocks.push_back(cg);
    dc::duplicateExternalArmEntryTails(eemVeto);
    CHECK(countImmAssigns(eemVeto, dc::rv::T4, 5) == 1);

    // Fixture 15: a guarded region may leave through a goto to code that
    // was already emitted; only that one backward goto remains.
    const std::string gex = emitGuardExitToEmitted();
    std::fprintf(stderr, "=== guard exit to emitted ===\n%s\n", gex.c_str());
    CHECK(countOccur(gex, "goto L_") == 1);
    CHECK(gex.find("goto L_5004;") != std::string::npos);
    CHECK(gex.find("goto L_5010") == std::string::npos);
    CHECK(countOccur(gex, "t0 = 1;") == 1);
    CHECK(countOccur(gex, "t1 = 2;") == 1);
    CHECK(countOccur(gex, "t2 = 3;") == 1);

    // Fixture 16: bounded multi-block acyclic DAG arm-entry tail entered from
    // an external pre-switch path. {D, DT} is duplicated once for X while the
    // single shared continuation J stays single; a multi-exit cascade with two
    // distinct external continuations is declined.
    Function edagCfg = externalDagArmEntryFn(false);
    dc::duplicateExternalArmEntryTails(edagCfg);
    CHECK(countImmAssigns(edagCfg, dc::rv::T4, 5) == 2);
    CHECK(countImmAssigns(edagCfg, dc::rv::T4, 8) == 2);
    CHECK(countImmAssigns(edagCfg, dc::rv::T5, 6) == 1);
    Function edagVeto = externalDagArmEntryFn(false);
    auto edagCg = blk(8, 0x6080, 0x6084);
    edagCg.term.kind = TermKind::IndirectJump;
    edagCg.term.targetExpr = reg(dc::rv::A0);
    edagVeto.blocks.push_back(edagCg);
    dc::duplicateExternalArmEntryTails(edagVeto);
    CHECK(countImmAssigns(edagVeto, dc::rv::T4, 5) == 1);
    // Multi-exit veto: make DT a CondJump with two distinct external Jump
    // continuations (b7 and b8 both Jump to b9), so {D, DT} has multiple
    // external exits ({DF, b7, b8}) and must be declined.
    Function edagMultiExit = externalDagArmEntryFn(true);
    auto b9 = blk(9, 0x6090, 0x6094);
    b9.term.kind = TermKind::Return;
    edagMultiExit.blocks.push_back(b9);
    edagMultiExit.blocks[5].term.kind = TermKind::CondJump;
    edagMultiExit.blocks[5].term.cond = gt0(dc::rv::A1);
    edagMultiExit.blocks[5].term.target = 0x6070;
    edagMultiExit.blocks[5].term.fallthrough = 0x6080;
    edagMultiExit.blocks[5].succ = {7, 8};
    edagMultiExit.blocks[7].term.kind = TermKind::Jump;
    edagMultiExit.blocks[7].term.target = 0x6090;
    edagMultiExit.blocks[7].succ = {9};
    edagMultiExit.blocks[8].term.kind = TermKind::Jump;
    edagMultiExit.blocks[8].term.target = 0x6090;
    edagMultiExit.blocks[8].succ = {9};
    dc::duplicateExternalArmEntryTails(edagMultiExit);
    CHECK(countImmAssigns(edagMultiExit, dc::rv::T4, 5) == 1);

    if (failures == 0) std::printf("dc_badedge_tests: all checks passed\n");
    return failures == 0 ? 0 : 1;
}
