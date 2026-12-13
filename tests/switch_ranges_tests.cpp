// Disjoint proven-range switch recovery tests (src/passes/switch.cpp
// Attempt B): guard conditions in disjunctive normal form prove UNION
// sets like [0,3] U [8,11], which recover as sparse case labels over only
// the proven table slots — unproven gap indices must fall to default and
// must never be claimed as cases. Self-contained CHECK harness; built as
// its own executable (dc_switch_ranges_tests).

#include "dc/elf.hpp"
#include "dc/ir.hpp"
#include "dc/passes.hpp"

#include <cstdint>
#include <cstdio>
#include <fstream>
#include <set>
#include <utility>
#include <vector>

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

// Minimal ELF with a single allocated .rodata section holding the jump
// table (same shape as tests/switch_tests.cpp's makeTableElf).
ElfFile makeTableElf(uint32_t base, const std::vector<uint32_t>& words) {
    const size_t rosize = words.size() * 4;
    const size_t shstr_off = 52 + rosize;
    const char* names = "\0.rodata\0.shstrtab\0";  // 19 bytes
    const size_t shoff = (shstr_off + 19 + 3) & ~static_cast<size_t>(3);
    std::vector<uint8_t> bytes(shoff + 120, 0);
    const auto put16 = [&](size_t off, uint16_t v) {
        bytes[off] = static_cast<uint8_t>(v);
        bytes[off + 1] = static_cast<uint8_t>(v >> 8);
    };
    const auto put32 = [&](size_t off, uint32_t v) {
        for (int i = 0; i < 4; ++i)
            bytes[off + i] = static_cast<uint8_t>(v >> (8 * i));
    };
    bytes[0] = 0x7f; bytes[1] = 'E'; bytes[2] = 'L'; bytes[3] = 'F';
    bytes[4] = 1; bytes[5] = 1; bytes[6] = 1;
    put16(16, 2);     // ET_EXEC
    put16(18, 243);   // EM_RISCV
    put32(20, 1);
    put32(32, static_cast<uint32_t>(shoff));
    put16(40, 52);
    put16(46, 40);
    put16(48, 3);     // shnum
    put16(50, 2);     // shstrndx
    for (size_t i = 0; i < words.size(); ++i) put32(52 + 4 * i, words[i]);
    for (int i = 0; i < 19; ++i) bytes[shstr_off + i] = static_cast<uint8_t>(names[i]);
    // .rodata shdr: name=1 PROGBITS ALLOC addr=base off=52 size=rosize
    put32(shoff + 40 + 0, 1); put32(shoff + 40 + 4, 1); put32(shoff + 40 + 8, 2);
    put32(shoff + 40 + 12, base); put32(shoff + 40 + 16, 52);
    put32(shoff + 40 + 20, static_cast<uint32_t>(rosize));
    // .shstrtab shdr: name=9 STRTAB off=shstr_off size=19
    put32(shoff + 80 + 0, 9); put32(shoff + 80 + 4, 3);
    put32(shoff + 80 + 16, static_cast<uint32_t>(shstr_off));
    put32(shoff + 80 + 20, 19);

    const char* path = "dc_test_sw_ranges.elf";
    {
        std::ofstream out(path, std::ios::binary);
        out.write(reinterpret_cast<const char*>(bytes.data()),
                  static_cast<std::streamsize>(bytes.size()));
    }
    auto elfRes = ElfFile::load(path);
    std::remove(path);
    if (!elfRes)
        std::fprintf(stderr, "makeTableElf load failed: %s\n",
                     elfRes.error.c_str());
    return elfRes.ok ? std::move(elfRes.value) : ElfFile{};
}

BasicBlock retBlock(int id, uint32_t start) {
    BasicBlock b;
    b.id = id;
    b.start = start;
    b.end = start + 8;
    b.term.kind = TermKind::Return;
    b.term.retVal = Expr::makeImm(0);
    return b;
}

BasicBlock condBlock(int id, uint32_t start, ExprPtr cond, uint32_t target,
                     uint32_t fallthrough, std::vector<int> succ) {
    BasicBlock b;
    b.id = id;
    b.start = start;
    b.end = start + 0x10;
    b.term.kind = TermKind::CondJump;
    b.term.cond = std::move(cond);
    b.term.target = target;
    b.term.fallthrough = fallthrough;
    b.succ = std::move(succ);
    return b;
}

// Dispatch block: `t3 = *(0x2000 + a0*4); goto *t3`.
BasicBlock dispatchBlock(int id, uint32_t start, uint32_t end) {
    BasicBlock b;
    b.id = id;
    b.start = start;
    b.end = end;
    ExprPtr addr = Expr::makeBin(
        BinOp::Add, Expr::makeImm(0x2000),
        Expr::makeBin(BinOp::Shl, Expr::makeReg(rv::A0), Expr::makeImm(2)));
    b.stmts.push_back(Stmt::makeAssign(rv::T3, Expr::makeLoad(addr, 4, true)));
    b.term.kind = TermKind::IndirectJump;
    b.term.targetExpr = Expr::makeReg(rv::T3);
    return b;
}

ExprPtr cmp(BinOp op, int64_t imm) {
    return Expr::makeBin(op, Expr::makeReg(rv::A0), Expr::makeImm(imm));
}

ExprPtr andE(const ExprPtr& a, const ExprPtr& b) {
    return Expr::makeBin(BinOp::And, a, b);
}

ExprPtr orE(const ExprPtr& a, const ExprPtr& b) {
    return Expr::makeBin(BinOp::Or, a, b);
}

std::set<int64_t> caseValues(const Terminator& t) {
    std::set<int64_t> s;
    for (const auto& c : t.switchCases) s.insert(c.first);
    return s;
}

// ---------------------------------------------------------------------------
// Fixture 1: single disjunctive guard proving [0,3] U [8,11].
//
//   G:  if (a0 <=u 3 || (a0 >=u 8 && a0 <=u 11)) goto D; else goto DEF
//   D:  t3 = *(0x2000 + a0*4); goto *t3
//
// Table (12 slots): 0-3 -> case blocks C0..C3, 4-7 -> GAPX (a real block
// leader that is NOT the default — a buggy contiguous read would claim
// these as cases), 8-11 -> case blocks C8..C11.
// ---------------------------------------------------------------------------
Function makeDisjointFn() {
    Function fn;
    fn.name = "swdisjoint";
    fn.address = 0x1000;
    fn.size = 0x90;
    fn.hasIndirectJump = true;

    constexpr uint32_t G = 0x1000, D = 0x1010, DEF = 0x1060, GAPX = 0x1070;
    constexpr uint32_t caseAddr[8] = {0x1020, 0x1028, 0x1030, 0x1038,
                                      0x1040, 0x1048, 0x1050, 0x1058};

    // a0 <=u 3  ||  (a0 >=u 8 && a0 <=u 11)
    ExprPtr cond = orE(
        cmp(BinOp::LeU, 3),
        andE(cmp(BinOp::GeU, 8), cmp(BinOp::LeU, 11)));
    fn.blocks.push_back(condBlock(0, G, cond, D, DEF, {1, 7}));
    fn.blocks.push_back(dispatchBlock(1, D, 0x1020));
    for (int i = 0; i < 8; ++i)
        fn.blocks.push_back(retBlock(2 + i, caseAddr[i]));
    fn.blocks.push_back(retBlock(10, DEF));
    fn.blocks.push_back(retBlock(11, GAPX));
    fn.entry = 0;
    return fn;
}

void testDisjointRangesRecover() {
    // Slots 0-3 and 8-11 hold the eight case bodies; gap slots 4-7 hold
    // GAPX (0x1070), which must NOT become a case.
    const std::vector<uint32_t> words = {
        0x1020, 0x1028, 0x1030, 0x1038,   // cases 0-3
        0x1070, 0x1070, 0x1070, 0x1070,   // gap -> non-default leader
        0x1040, 0x1048, 0x1050, 0x1058,   // cases 8-11
    };
    auto elf = makeTableElf(0x2000, words);
    auto fn = makeDisjointFn();
    recoverSwitches(fn, elf);

    const Terminator& t = fn.blocks[1].term;
    CHECK(t.isSwitch);
    CHECK(t.switchIndex && t.switchIndex->kind == Expr::Kind::Reg &&
          t.switchIndex->reg == rv::A0);
    CHECK(t.switchCases.size() == 8);
    CHECK(t.switchDefault == 0x1060);
    // Exactly the two proven runs: {0,1,2,3} and {8,9,10,11}.
    CHECK(caseValues(t) ==
          (std::set<int64_t>{0, 1, 2, 3, 8, 9, 10, 11}));
    // No gap value is claimed and GAPX never appears as a target.
    for (const auto& c : t.switchCases) {
        CHECK(c.first < 4 || c.first > 7);
        CHECK(c.second != 0x1070);
    }
    // The guard collapsed into an unconditional jump toward the dispatch.
    CHECK(fn.blocks[0].term.kind == TermKind::Jump &&
          fn.blocks[0].term.target == 0x1010);
    // Idempotent.
    recoverSwitches(fn, elf);
    CHECK(fn.blocks[1].term.switchCases.size() == 8);
}

// Same fixture but the gap slots point at the DEFAULT arm: recovery must
// still emit exactly the eight proven cases.
void testDisjointRangesDefaultFilledGap() {
    const std::vector<uint32_t> words = {
        0x1020, 0x1028, 0x1030, 0x1038,
        0x1060, 0x1060, 0x1060, 0x1060,   // gap -> default
        0x1040, 0x1048, 0x1050, 0x1058,
    };
    auto elf = makeTableElf(0x2000, words);
    auto fn = makeDisjointFn();
    recoverSwitches(fn, elf);
    const Terminator& t = fn.blocks[1].term;
    CHECK(t.isSwitch);
    CHECK(t.switchCases.size() == 8);
    CHECK(caseValues(t) ==
          (std::set<int64_t>{0, 1, 2, 3, 8, 9, 10, 11}));
    CHECK(t.switchDefault == 0x1060);
}

// ---------------------------------------------------------------------------
// Fixture 2: two-guard chain proving a contiguous interval — the classic
// shape must keep working through the new interval-set path.
//   G0: if (a0 <s 5) goto DEF;  G1: if (a0 >=s 9) goto DEF;  D: table[a0-5]
// ---------------------------------------------------------------------------
Function makeChainFn() {
    Function fn;
    fn.name = "swchain";
    fn.address = 0x1000;
    fn.size = 0x70;
    fn.hasIndirectJump = true;

    constexpr uint32_t G0 = 0x1000, G1 = 0x1010, D = 0x1020, DEF = 0x1050;
    constexpr uint32_t caseAddr[4] = {0x1030, 0x1038, 0x1040, 0x1048};

    fn.blocks.push_back(condBlock(0, G0, cmp(BinOp::Lt, 5), DEF, G1, {7, 1}));
    fn.blocks.push_back(condBlock(1, G1, cmp(BinOp::Ge, 9), DEF, D, {7, 2}));

    BasicBlock d = dispatchBlock(2, D, 0x1030);
    // Rebuild the address with the biased index `a0 - 5`.
    const ExprPtr idx = Expr::makeBin(BinOp::Sub, Expr::makeReg(rv::A0),
                                    Expr::makeImm(5));
    ExprPtr addr = Expr::makeBin(
        BinOp::Add, Expr::makeImm(0x2000),
        Expr::makeBin(BinOp::Shl, idx, Expr::makeImm(2)));
    d.stmts.clear();
    d.stmts.push_back(Stmt::makeAssign(rv::T3, Expr::makeLoad(addr, 4, true)));
    fn.blocks.push_back(d);

    for (int i = 0; i < 4; ++i)
        fn.blocks.push_back(retBlock(3 + i, caseAddr[i]));
    fn.blocks.push_back(retBlock(7, DEF));
    fn.entry = 0;
    return fn;
}

void testContiguousChainBaseline() {
    const std::vector<uint32_t> words = {0x1030, 0x1038, 0x1040, 0x1048};
    auto elf = makeTableElf(0x2000, words);
    auto fn = makeChainFn();
    recoverSwitches(fn, elf);
    const Terminator& t = fn.blocks[2].term;
    CHECK(t.isSwitch);
    CHECK(t.switchCases.size() == 4);
    CHECK(caseValues(t) == (std::set<int64_t>{5, 6, 7, 8}));
    CHECK(t.switchDefault == 0x1050);
    CHECK(fn.blocks[0].term.kind == TermKind::Jump &&
          fn.blocks[0].term.target == 0x1010);
    CHECK(fn.blocks[1].term.kind == TermKind::Jump &&
          fn.blocks[1].term.target == 0x1020);
}

// ---------------------------------------------------------------------------
// Reject paths: the proven set must stay all-or-nothing.
// ---------------------------------------------------------------------------
void testUnprovenRejects() {
    const std::vector<uint32_t> words = {
        0x1020, 0x1028, 0x1030, 0x1038,
        0x1070, 0x1070, 0x1070, 0x1070,
        0x1040, 0x1048, 0x1050, 0x1058,
    };
    // Guard constrains an unrelated register: proves nothing about a0.
    {
        auto elf = makeTableElf(0x2000, words);
        auto fn = makeDisjointFn();
        fn.blocks[0].term.cond = orE(
            Expr::makeBin(BinOp::LeU, Expr::makeReg(rv::A1),
                          Expr::makeImm(3)),
            andE(Expr::makeBin(BinOp::GeU, Expr::makeReg(rv::A1),
                               Expr::makeImm(8)),
                 Expr::makeBin(BinOp::LeU, Expr::makeReg(rv::A1),
                               Expr::makeImm(11))));
        recoverSwitches(fn, elf);
        CHECK(!fn.blocks[1].term.isSwitch);
    }
    // No guard at all: the dispatch has no conditional predecessor.
    {
        auto elf = makeTableElf(0x2000, words);
        auto fn = makeDisjointFn();
        fn.blocks.erase(fn.blocks.begin());
        fn.blocks[0].id = 0;
        recoverSwitches(fn, elf);
        CHECK(!fn.blocks[0].term.isSwitch);
    }
    // Guard proves only a partial bound that leaves most of the table
    // unproven AND the condition itself is not index-related at all
    // (bare truthy test): still rejects.
    {
        auto elf = makeTableElf(0x2000, words);
        auto fn = makeDisjointFn();
        fn.blocks[0].term.cond = Expr::makeReg(rv::A1);
        recoverSwitches(fn, elf);
        CHECK(!fn.blocks[1].term.isSwitch);
    }
}

// A disjunction where one alternative is unbounded above produces a
// proven set too large to enumerate (>1024 slots): must reject rather
// than claim the whole table.
void testOversizedProvenSetRejects() {
    auto elf = makeTableElf(0x2000, {0x1020});
    auto fn = makeDisjointFn();
    // a0 <=u 3 || a0 >=u 8  ->  [0,3] U [8, 0xFFFFFFFF]
    fn.blocks[0].term.cond = orE(cmp(BinOp::LeU, 3), cmp(BinOp::GeU, 8));
    recoverSwitches(fn, elf);
    CHECK(!fn.blocks[1].term.isSwitch);
}

// ---------------------------------------------------------------------------
// Fixture 3: freshness-window precision on the guard chain (Attempt B).
//
// Two-guard chain proving [5,8] like makeChainFn, but the index def sits in
// the DISPATCH block (`t1 = a0 - 5` right before the table load) and the
// INNER guard carries a legitimate statement `a0 = a1` — a setup write the
// index def then reads. Both the def-read and the terminator-read of a0
// observe the post-guard value, so recovery is sound; the old window
// (every guard + dispatch from stmt 0) falsely rejected it.
// ---------------------------------------------------------------------------
Function makeWideBodyFn() {
    Function fn;
    fn.name = "swwide";
    fn.address = 0x1000;
    fn.size = 0x70;
    fn.hasIndirectJump = true;

    constexpr uint32_t G0 = 0x1000, G1 = 0x1010, D = 0x1020, DEF = 0x1050;
    constexpr uint32_t caseAddr[4] = {0x1030, 0x1038, 0x1040, 0x1048};

    fn.blocks.push_back(condBlock(0, G0, cmp(BinOp::Lt, 5), DEF, G1, {7, 1}));

    // Inner guard: sets a0 = a1 (a leaf write the dispatch index def
    // legitimately reads AFTER), then proves a0 <s 9 on the continue edge.
    BasicBlock g1;
    g1.id = 1; g1.start = G1; g1.end = D;
    g1.stmts.push_back(Stmt::makeAssign(rv::A0, Expr::makeReg(rv::A1)));
    g1.term.kind = TermKind::CondJump;
    g1.term.cond = cmp(BinOp::Ge, 9);
    g1.term.target = DEF;
    g1.term.fallthrough = D;
    g1.succ = {7, 2};
    fn.blocks.push_back(g1);

    BasicBlock d;
    d.id = 2; d.start = D; d.end = 0x1030;
    // Index computed HERE, after both guards ran: t1 = a0 - 5.
    d.stmts.push_back(Stmt::makeAssign(
        rv::T1, Expr::makeBin(BinOp::Sub, Expr::makeReg(rv::A0),
                              Expr::makeImm(5))));
    ExprPtr addr = Expr::makeBin(
        BinOp::Add, Expr::makeImm(0x2000),
        Expr::makeBin(BinOp::Shl, Expr::makeReg(rv::T1), Expr::makeImm(2)));
    d.stmts.push_back(Stmt::makeAssign(rv::T3, Expr::makeLoad(addr, 4, true)));
    d.term.kind = TermKind::IndirectJump;
    d.term.targetExpr = Expr::makeReg(rv::T3);
    fn.blocks.push_back(d);

    for (int i = 0; i < 4; ++i)
        fn.blocks.push_back(retBlock(3 + i, caseAddr[i]));
    fn.blocks.push_back(retBlock(7, DEF));
    fn.entry = 0;
    return fn;
}

void testGuardStmtBeforeIndexDefRecovers() {
    const std::vector<uint32_t> words = {0x1030, 0x1038, 0x1040, 0x1048};
    auto elf = makeTableElf(0x2000, words);
    auto fn = makeWideBodyFn();
    recoverSwitches(fn, elf);
    const Terminator& t = fn.blocks[2].term;
    CHECK(t.isSwitch);
    CHECK(t.switchCases.size() == 4);
    CHECK(caseValues(t) == (std::set<int64_t>{5, 6, 7, 8}));
    CHECK(t.switchDefault == 0x1050);
}

// ---------------------------------------------------------------------------
// Fixture 4: stale-index reject — the mirror-image hole the precise window
// closes. The index def `t1 = a0 - 5` sits in the OUTERMOST guard, and a
// LATER statement in that same guard rewrites a0 (`a0 = a1`). The guard
// condition then proves bounds on the NEW a0 while the table index still
// uses the OLD a0: printing `switch (a0)` at the dispatch would dispatch on
// the wrong value, so recovery must refuse.
// ---------------------------------------------------------------------------
Function makeStaleIdxFn() {
    Function fn;
    fn.name = "swstale";
    fn.address = 0x1000;
    fn.size = 0x70;
    fn.hasIndirectJump = true;

    constexpr uint32_t G0 = 0x1000, G1 = 0x1010, D = 0x1020, DEF = 0x1050;
    constexpr uint32_t caseAddr[4] = {0x1030, 0x1038, 0x1040, 0x1048};

    // Outermost guard: index def FIRST, leaf clobber SECOND, then the
    // bounds condition reads the clobbered a0.
    BasicBlock g0;
    g0.id = 0; g0.start = G0; g0.end = G1;
    g0.stmts.push_back(Stmt::makeAssign(
        rv::T1, Expr::makeBin(BinOp::Sub, Expr::makeReg(rv::A0),
                              Expr::makeImm(5))));
    g0.stmts.push_back(Stmt::makeAssign(rv::A0, Expr::makeReg(rv::A1)));
    g0.term.kind = TermKind::CondJump;
    g0.term.cond = cmp(BinOp::Lt, 5);
    g0.term.target = DEF;
    g0.term.fallthrough = G1;
    g0.succ = {7, 1};
    fn.blocks.push_back(g0);

    fn.blocks.push_back(condBlock(1, G1, cmp(BinOp::Ge, 9), DEF, D, {7, 2}));

    BasicBlock d;
    d.id = 2; d.start = D; d.end = 0x1030;
    ExprPtr addr = Expr::makeBin(
        BinOp::Add, Expr::makeImm(0x2000),
        Expr::makeBin(BinOp::Shl, Expr::makeReg(rv::T1), Expr::makeImm(2)));
    d.stmts.push_back(Stmt::makeAssign(rv::T3, Expr::makeLoad(addr, 4, true)));
    d.term.kind = TermKind::IndirectJump;
    d.term.targetExpr = Expr::makeReg(rv::T3);
    fn.blocks.push_back(d);

    for (int i = 0; i < 4; ++i)
        fn.blocks.push_back(retBlock(3 + i, caseAddr[i]));
    fn.blocks.push_back(retBlock(7, DEF));
    fn.entry = 0;
    return fn;
}

void testStaleIndexInOuterGuardRejects() {
    const std::vector<uint32_t> words = {0x1030, 0x1038, 0x1040, 0x1048};
    auto elf = makeTableElf(0x2000, words);
    auto fn = makeStaleIdxFn();
    recoverSwitches(fn, elf);
    CHECK(!fn.blocks[2].term.isSwitch);
}

// ---------------------------------------------------------------------------
// Fixture 5: six-link guard chain — beyond the old fixed 4-link cap.
//
//   G0: if (a0 <s 0)   goto DEF    (continue: a0 >= 0)
//   G1: if (a0 <s 1)   goto DEF    (continue: a0 >= 1)
//   G2: if (a0 >=s 9)  goto DEF    (continue: a0 <= 8)
//   G3: if (a0 >=s 8)  goto DEF    (continue: a0 <= 7)
//   G4: if (a0 >=s 7)  goto DEF    (continue: a0 <= 6)
//   G5: if (a0 >=s 100) goto DEF   (continue: a0 <= 99)
//   D:  t1 = a0 - 1; t3 = *(0x2000 + t1*4); goto *t3
//
// Only the full six-link intersection proves [1,6]; any truncation leaves
// one side unbounded (boundsToIndexRange rejects), so the old 4-link walk
// could never recover this shape.
// ---------------------------------------------------------------------------
Function makeDeepChainFn() {
    Function fn;
    fn.name = "swdeep";
    fn.address = 0x1000;
    fn.size = 0xB0;
    fn.hasIndirectJump = true;

    constexpr uint32_t G[6] = {0x1000, 0x1010, 0x1020,
                               0x1030, 0x1040, 0x1050};
    constexpr uint32_t D = 0x1060, DEF = 0x10A0;
    constexpr uint32_t caseAddr[6] = {0x1070, 0x1078, 0x1080,
                                      0x1088, 0x1090, 0x1098};
    // (op, imm): the two lower bounds then four upper bounds.
    const std::pair<BinOp, int64_t> bounds[6] = {
        {BinOp::Lt, 0}, {BinOp::Lt, 1}, {BinOp::Ge, 9},
        {BinOp::Ge, 8}, {BinOp::Ge, 7}, {BinOp::Ge, 100}};

    for (int i = 0; i < 6; ++i) {
        const uint32_t next = i < 5 ? G[i + 1] : D;
        const int nextId = i < 5 ? i + 1 : 6;
        fn.blocks.push_back(condBlock(i, G[i], cmp(bounds[i].first, bounds[i].second),
                                      DEF, next, {13, nextId}));
    }

    BasicBlock d = dispatchBlock(6, D, 0x1070);
    const ExprPtr idx = Expr::makeBin(BinOp::Sub, Expr::makeReg(rv::A0),
                                    Expr::makeImm(1));
    ExprPtr addr = Expr::makeBin(
        BinOp::Add, Expr::makeImm(0x2000),
        Expr::makeBin(BinOp::Shl, idx, Expr::makeImm(2)));
    d.stmts.clear();
    d.stmts.push_back(Stmt::makeAssign(rv::T3, Expr::makeLoad(addr, 4, true)));
    fn.blocks.push_back(d);

    for (int i = 0; i < 6; ++i)
        fn.blocks.push_back(retBlock(7 + i, caseAddr[i]));
    fn.blocks.push_back(retBlock(13, DEF));
    fn.entry = 0;
    return fn;
}

void testDeepGuardChainRecovers() {
    const std::vector<uint32_t> words = {0x1070, 0x1078, 0x1080,
                                         0x1088, 0x1090, 0x1098};
    auto elf = makeTableElf(0x2000, words);
    auto fn = makeDeepChainFn();
    recoverSwitches(fn, elf);
    const Terminator& t = fn.blocks[6].term;
    CHECK(t.isSwitch);
    CHECK(t.switchCases.size() == 6);
    CHECK(caseValues(t) == (std::set<int64_t>{1, 2, 3, 4, 5, 6}));
    CHECK(t.switchDefault == 0x10A0);
    // Every guard collapsed into an unconditional jump toward the next.
    for (int i = 0; i < 6; ++i) {
        CHECK(fn.blocks[i].term.kind == TermKind::Jump);
        CHECK(fn.blocks[i].term.target ==
              (i < 5 ? 0x1000 + (i + 1) * 0x10 : 0x1060));
    }
    // Idempotent.
    recoverSwitches(fn, elf);
    CHECK(fn.blocks[6].term.switchCases.size() == 6);
}

// Near-miss turned solver win: the third guard constrains a1, not a0,
// so the DNF proof still fails — but the SMT prover reads the whole
// path condition and proves the a0 bound anyway (the unrelated a1
// constraint only shrinks the model set). Recovery is sound precisely
// because Attempt D leaves every guard in place as a CondJump: the
// a1-guard's reject edge still routes to DEF.
void testDeepChainWrongRegSolverRecovers() {
    const std::vector<uint32_t> words = {0x1070, 0x1078, 0x1080,
                                         0x1088, 0x1090, 0x1098};
    auto elf = makeTableElf(0x2000, words);
    auto fn = makeDeepChainFn();
    fn.blocks[2].term.cond = Expr::makeBin(
        BinOp::Ge, Expr::makeReg(rv::A1), Expr::makeImm(9));
    recoverSwitches(fn, elf);
    CHECK(fn.blocks[6].term.isSwitch);
    CHECK(fn.blocks[6].term.switchCases.size() == 6);
    // The a1-guard (block 2) must survive as a conditional branch: Attempt D
    // proved the bound under the WHOLE path condition but must not collapse
    // a guard on an unrelated register — its reject edge is still the only
    // thing routing a1>=9 executions to the default arm. (simplifyFunction
    // may legitimately fold other guards whose reject edge the earlier
    // guards already make unreachable, and may merge the identical `return
    // 0` bodies, so only this guard's survival is asserted.)
    CHECK(fn.blocks[2].term.kind == TermKind::CondJump);
    CHECK(fn.blocks[2].term.cond != nullptr);
}

// Near-miss: the third guard's far edge leaves the shared default, so the
// walk stops early. The surviving prefix proves only upper bounds — an
// unbounded-below set that must still reject.
void testDeepChainBrokenDefaultRejects() {
    const std::vector<uint32_t> words = {0x1070, 0x1078, 0x1080,
                                         0x1088, 0x1090, 0x1098};
    auto elf = makeTableElf(0x2000, words);
    auto fn = makeDeepChainFn();
    fn.blocks[3].term.target = 0x1070;  // was DEF (0x10A0)
    recoverSwitches(fn, elf);
    CHECK(!fn.blocks[6].term.isSwitch);
}

// Near-miss: the adaptive cost budget. Guard G1 carries 40 statements, so
// the walk ends before it; the collected prefix again proves only upper
// bounds and must reject — deep chains stay cheap-or-veto, never
// miscompile.
void testDeepChainHeavyGuardRejects() {
    const std::vector<uint32_t> words = {0x1070, 0x1078, 0x1080,
                                         0x1088, 0x1090, 0x1098};
    auto elf = makeTableElf(0x2000, words);
    auto fn = makeDeepChainFn();
    for (int i = 0; i < 70; ++i)
        fn.blocks[1].stmts.push_back(
            Stmt::makeAssign(rv::T0, Expr::makeImm(i)));
    recoverSwitches(fn, elf);
    CHECK(!fn.blocks[6].term.isSwitch);
}

// ---------------------------------------------------------------------------
// Fixture 6: non-leader table target — slot 1 points strictly inside the
// "fat" block at 0x1034, an instruction boundary between two of its
// statements (the shared-tail/fallthrough-into-case shape). The mask-
// bounded index needs no guard proof, so commitSwitch runs and the
// leader split must promote 0x1034 to a real case arm.
//
//   D  @0x1000: t1 = a0 & 3; t3 = *(0x2000 + t1*4); goto *t3
//   FAT@0x1030: three assigns (insnAddr 0x1030/0x1034/0x1038) -> j JOIN
//   B2 @0x1040: return block      DEF @0x1050: return block
//   JOIN@0x1060: return block
// Table @0x2000: {DEF, 0x1034, B2, DEF} — DEF is the modal default.
// ---------------------------------------------------------------------------
Function makeMidBlockFn(bool withInsnAddr) {
    Function fn;
    fn.name = "swmid";
    fn.address = 0x1000;
    fn.size = 0x80;
    fn.hasIndirectJump = true;

    constexpr uint32_t D = 0x1000, FAT = 0x1030, B2 = 0x1040, DEF = 0x1050,
                       JOIN = 0x1060;

    // Dispatch: mask-bounded index `a0 & 3` (Attempt C, autoDefault).
    BasicBlock d;
    d.id = 0; d.start = D; d.end = 0x1010;
    d.stmts.push_back(Stmt::makeAssign(
        rv::T1, Expr::makeBin(BinOp::And, Expr::makeReg(rv::A0),
                              Expr::makeImm(3))));
    ExprPtr addr = Expr::makeBin(
        BinOp::Add, Expr::makeImm(0x2000),
        Expr::makeBin(BinOp::Shl, Expr::makeReg(rv::T1), Expr::makeImm(2)));
    d.stmts.push_back(Stmt::makeAssign(rv::T3, Expr::makeLoad(addr, 4, true)));
    d.term.kind = TermKind::IndirectJump;
    d.term.targetExpr = Expr::makeReg(rv::T3);
    fn.blocks.push_back(d);

    // The fat block: three straight-line assigns then an unconditional
    // jump to JOIN. 0x1034 is an instruction boundary mid-block.
    BasicBlock fat;
    fat.id = 1; fat.start = FAT; fat.end = B2;
    for (int i = 0; i < 3; ++i) {
        Stmt s = Stmt::makeAssign(rv::T0, Expr::makeImm(i));
        if (withInsnAddr) s.insnAddr = FAT + 4 * i;
        fat.stmts.push_back(s);
    }
    fat.term.kind = TermKind::Jump;
    fat.term.target = JOIN;
    fat.succ = {4};
    fn.blocks.push_back(fat);

    fn.blocks.push_back(retBlock(2, B2));
    fn.blocks.push_back(retBlock(3, DEF));
    fn.blocks.push_back(retBlock(4, JOIN));
    fn.entry = 0;
    return fn;
}

void testMidBlockTargetSplits() {
    const std::vector<uint32_t> words = {0x1050, 0x1034, 0x1040, 0x1050};
    auto elf = makeTableElf(0x2000, words);
    auto fn = makeMidBlockFn(true);
    recoverSwitches(fn, elf);

    const Terminator& t = fn.blocks[0].term;
    CHECK(t.isSwitch);
    CHECK(t.switchCases.size() == 2);
    CHECK(caseValues(t) == (std::set<int64_t>{1, 2}));
    CHECK(t.switchDefault == 0x1050);
    // The mid-block target became a real leader: a tail block starts at
    // 0x1034 and the head ends in an unconditional jump to it.
    bool foundTail = false;
    for (const auto& b : fn.blocks)
        if (b.start == 0x1034) foundTail = true;
    CHECK(foundTail);
    // (The head's synthetic Jump may be folded away by simplifyFunction's
    // dead-store/jump-to-return passes — the leader itself is the proof.)
    // The case-1 arm targets the tail block.
    bool case1Tail = false;
    for (const auto& c : t.switchCases)
        if (c.first == 1 && c.second == 0x1034) case1Tail = true;
    CHECK(case1Tail);
    // Idempotent.
    recoverSwitches(fn, elf);
    CHECK(fn.blocks[0].term.switchCases.size() == 2);
}

// Near-miss: identical layout but the fat block's statements carry no
// insnAddr provenance — the instruction boundary is unproven, so the
// split must veto and the whole recovery stays a computed goto.
void testMidBlockNoProvenanceRejects() {
    const std::vector<uint32_t> words = {0x1050, 0x1034, 0x1040, 0x1050};
    auto elf = makeTableElf(0x2000, words);
    auto fn = makeMidBlockFn(false);
    recoverSwitches(fn, elf);
    CHECK(!fn.blocks[0].term.isSwitch);
}

// Near-miss: the mid-block target lands inside the DISPATCH block
// itself — the one block a commit can never split (its stmt vectors
// back the freshness windows). Recovery must veto.
void testMidBlockProtectedHostRejects() {
    const std::vector<uint32_t> words = {0x1050, 0x1008, 0x1040, 0x1050};
    auto elf = makeTableElf(0x2000, words);
    auto fn = makeMidBlockFn(true);
    recoverSwitches(fn, elf);
    CHECK(!fn.blocks[0].term.isSwitch);
}

// ---------------------------------------------------------------------------
// Fixture 7: SMT prover gain — a multi-variable bound no syntactic proof
// can read.
//
//   G:  if (a0 >=u 4 || a1 >=u 4) goto DEF;  else fall through to D
//   D:  t3 = *(0x2000 + (a0 + a1)*4);  goto *t3
//
// The continue edge proves a0 <u 4 AND a1 <u 4, hence a0+a1 <= 6 — a
// relation between TWO registers that collectBoundsDnf cannot express
// (its bounds must bind to the index expression itself). Z3 proves
// `a0+a1 < 7`, recovering all seven slots.
// ---------------------------------------------------------------------------
ExprPtr cmpReg(BinOp op, uint32_t reg, int64_t imm) {
    return Expr::makeBin(op, Expr::makeReg(reg), Expr::makeImm(imm));
}

Function makeMultiVarFn() {
    Function fn;
    fn.name = "swmulti";
    fn.address = 0x1000;
    fn.size = 0x80;
    fn.hasIndirectJump = true;

    constexpr uint32_t G = 0x1000, D = 0x1010, DEF = 0x1060;
    constexpr uint32_t caseAddr[7] = {0x1020, 0x1028, 0x1030, 0x1038,
                                      0x1040, 0x1048, 0x1050};

    // Out-of-range guard: a0 >=u 4 || a1 >=u 4 -> DEF.
    ExprPtr cond = orE(cmpReg(BinOp::GeU, rv::A0, 4),
                       cmpReg(BinOp::GeU, rv::A1, 4));
    fn.blocks.push_back(condBlock(0, G, cond, DEF, D, {7, 1}));

    BasicBlock d;
    d.id = 1; d.start = D; d.end = 0x1020;
    const ExprPtr idx = Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0),
                                      Expr::makeReg(rv::A1));
    ExprPtr addr = Expr::makeBin(
        BinOp::Add, Expr::makeImm(0x2000),
        Expr::makeBin(BinOp::Shl, idx, Expr::makeImm(2)));
    d.stmts.push_back(Stmt::makeAssign(rv::T3, Expr::makeLoad(addr, 4, true)));
    d.term.kind = TermKind::IndirectJump;
    d.term.targetExpr = Expr::makeReg(rv::T3);
    fn.blocks.push_back(d);

    for (int i = 0; i < 7; ++i)
        fn.blocks.push_back(retBlock(2 + i, caseAddr[i]));
    fn.blocks.push_back(retBlock(9, DEF));
    fn.entry = 0;
    return fn;
}

void testMultiVarBoundRecovers() {
    const std::vector<uint32_t> words = {0x1020, 0x1028, 0x1030, 0x1038,
                                         0x1040, 0x1048, 0x1050};
    auto elf = makeTableElf(0x2000, words);
    auto fn = makeMultiVarFn();
    recoverSwitches(fn, elf);
    const Terminator& t = fn.blocks[1].term;
    CHECK(t.isSwitch);
    CHECK(t.switchCases.size() == 7);
    CHECK(caseValues(t) ==
          (std::set<int64_t>{0, 1, 2, 3, 4, 5, 6}));
    CHECK(t.switchDefault == 0x1060);
    // Attempt D never collapses guards: the a0/a1 bound guard stays a
    // CondJump (its rejection must keep routing to DEF — only the
    // solver's path condition made the bound provable).
    CHECK(fn.blocks[0].term.kind == TermKind::CondJump);
    // Idempotent.
    recoverSwitches(fn, elf);
    CHECK(fn.blocks[1].term.switchCases.size() == 7);
}

// ---------------------------------------------------------------------------
// Fixture 8: genuinely unbounded index still falls back. Same shape as
// Fixture 7 but the guard constrains only a0 — a1 (and hence a0+a1) is
// free, so no K <= 1024 is provable and recovery must refuse.
// ---------------------------------------------------------------------------
void testMultiVarUnboundedRejects() {
    const std::vector<uint32_t> words = {0x1020, 0x1028, 0x1030, 0x1038,
                                         0x1040, 0x1048, 0x1050};
    auto elf = makeTableElf(0x2000, words);
    auto fn = makeMultiVarFn();
    fn.blocks[0].term.cond = cmpReg(BinOp::GeU, rv::A0, 4);
    recoverSwitches(fn, elf);
    CHECK(!fn.blocks[1].term.isSwitch);
}

// ---------------------------------------------------------------------------
// Fixture 9: intrinsic bound with NO guard at all — `idx = a0 %u 8` is
// below 8 for every input, a fact only the solver sees (Attempt C only
// knows `x & m`). The dispatch is the entry block; the default arm is
// the modal table target, exactly like the mask path.
//
//   D:  t1 = a0 %u 8; t3 = *(0x2000 + t1*4); goto *t3
// Table: slots 0-3 -> case blocks, slots 4-7 -> DEF (modal default).
// ---------------------------------------------------------------------------
Function makeRemFn() {
    Function fn;
    fn.name = "swrem";
    fn.address = 0x1000;
    fn.size = 0x60;
    fn.hasIndirectJump = true;

    constexpr uint32_t D = 0x1000, DEF = 0x1050;
    constexpr uint32_t caseAddr[4] = {0x1010, 0x1018, 0x1020, 0x1028};

    BasicBlock d;
    d.id = 0; d.start = D; d.end = 0x1010;
    d.stmts.push_back(Stmt::makeAssign(
        rv::T1, Expr::makeBin(BinOp::RemU, Expr::makeReg(rv::A0),
                              Expr::makeImm(8))));
    ExprPtr addr = Expr::makeBin(
        BinOp::Add, Expr::makeImm(0x2000),
        Expr::makeBin(BinOp::Shl, Expr::makeReg(rv::T1), Expr::makeImm(2)));
    d.stmts.push_back(Stmt::makeAssign(rv::T3, Expr::makeLoad(addr, 4, true)));
    d.term.kind = TermKind::IndirectJump;
    d.term.targetExpr = Expr::makeReg(rv::T3);
    fn.blocks.push_back(d);

    for (int i = 0; i < 4; ++i)
        fn.blocks.push_back(retBlock(1 + i, caseAddr[i]));
    fn.blocks.push_back(retBlock(5, DEF));
    fn.entry = 0;
    return fn;
}

void testIntrinsicRemBoundRecovers() {
    const std::vector<uint32_t> words = {0x1010, 0x1018, 0x1020, 0x1028,
                                         0x1050, 0x1050, 0x1050, 0x1050};
    auto elf = makeTableElf(0x2000, words);
    auto fn = makeRemFn();
    recoverSwitches(fn, elf);
    const Terminator& t = fn.blocks[0].term;
    CHECK(t.isSwitch);
    CHECK(t.switchCases.size() == 4);
    CHECK(caseValues(t) == (std::set<int64_t>{0, 1, 2, 3}));
    CHECK(t.switchDefault == 0x1050);
}

// ---------------------------------------------------------------------------
// Fixture 10: translation failure degrades honestly. The guard condition
// reads memory (`*(0x3000) <u 4`), which the translator refuses (no memory
// theory) — the whole Attempt-D proof must bail out and leave the
// computed goto untouched.
// ---------------------------------------------------------------------------
void testSmtLoadCondRejects() {
    const std::vector<uint32_t> words = {0x1020, 0x1028, 0x1030, 0x1038,
                                         0x1040, 0x1048, 0x1050};
    auto elf = makeTableElf(0x2000, words);
    auto fn = makeMultiVarFn();
    fn.blocks[0].term.cond = Expr::makeBin(
        BinOp::LtU,
        Expr::makeLoad(Expr::makeImm(0x3000), 4, true),
        Expr::makeImm(4));
    recoverSwitches(fn, elf);
    CHECK(!fn.blocks[1].term.isSwitch);
}

}  // namespace

int main() {
#define T(name) do { name(); } while (0)
    T(testDisjointRangesRecover);
    T(testDisjointRangesDefaultFilledGap);
    T(testContiguousChainBaseline);
    T(testUnprovenRejects);
    T(testOversizedProvenSetRejects);
    T(testGuardStmtBeforeIndexDefRecovers);
    T(testStaleIndexInOuterGuardRejects);
    T(testDeepGuardChainRecovers);
    T(testDeepChainWrongRegSolverRecovers);
    T(testDeepChainBrokenDefaultRejects);
    T(testDeepChainHeavyGuardRejects);
    T(testMidBlockTargetSplits);
    T(testMidBlockNoProvenanceRejects);
    T(testMidBlockProtectedHostRejects);
    T(testMultiVarBoundRecovers);
    T(testMultiVarUnboundedRejects);
    T(testIntrinsicRemBoundRecovers);
    T(testSmtLoadCondRejects);
#undef T
    if (failures != 0) {
        std::fprintf(stderr, "%d switch-ranges test(s) failed\n", failures);
        return 1;
    }
    std::printf("switch_ranges_tests: all checks passed\n");
    return 0;
}
