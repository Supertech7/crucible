// Unit tests for switch/jump-table recovery.
// This file is owned by the switch-recovery workstream; add tests here,
// not in tests/tests.cpp. runSwitchTests() returns the failure count.
#include "dc/elf.hpp"
#include "dc/emit.hpp"
#include "dc/ir.hpp"
#include "dc/passes.hpp"

#include <cstdint>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <utility>
#include <vector>

namespace {
int failures = 0;
#define CHECK(condition, ...)                                                          \
    do {                                                                          \
        if (!(condition)) {                                                       \
            std::cerr << __FILE__ << ':' << __LINE__ << ": check failed: "        \
                      << #condition << "\n";                                      \
            ++failures;                                                           \
        }                                                                         \
    } while (false)

// Minimal ELF with a single allocated .rodata section holding the jump table.
dc::ElfFile makeTableElf(uint32_t base, const std::vector<uint32_t>& words) {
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
        for (int i = 0; i < 4; ++i) bytes[off + i] = static_cast<uint8_t>(v >> (8 * i));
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
    put32(shoff + 80 + 16, static_cast<uint32_t>(shstr_off)); put32(shoff + 80 + 20, 19);

    const char* path = "dc_test_switch.elf";
    {
        std::ofstream out(path, std::ios::binary);
        out.write(reinterpret_cast<const char*>(bytes.data()),
                  static_cast<std::streamsize>(bytes.size()));
    }
    auto elfRes = dc::ElfFile::load(path);
    std::remove(path);
    if (!elfRes) std::cerr << "makeTableElf load failed: " << elfRes.error << "\n";
    return elfRes.ok ? std::move(elfRes.value) : dc::ElfFile{};
}

// Post-simplify shape of the fixture switchfn: guard block, table-load block
// whose IndirectJump targetExpr is a bare register defined by a Load, four
// case blocks and a default block (all Return).
dc::Function makeSwitchFn() {
    using namespace dc;
    Function fn;
    fn.name = "switchfn";
    fn.address = 0x124a;
    fn.size = 0x44;
    fn.hasIndirectJump = true;

    BasicBlock b0;
    b0.id = 0; b0.start = 0x124a; b0.end = 0x1252;
    b0.term.kind = TermKind::CondJump;
    b0.term.cond = Expr::makeBin(
        BinOp::Eq,
        Expr::makeBin(BinOp::LtU, Expr::makeReg(rv::A0), Expr::makeImm(4)),
        Expr::makeImm(0));
    b0.term.target = 0x1286;
    b0.term.fallthrough = 0x1252;
    b0.succ = {6, 1};

    BasicBlock b1;
    b1.id = 1; b1.start = 0x1252; b1.end = 0x1266;
    ExprPtr addr = Expr::makeBin(
        BinOp::Add,
        Expr::makeBin(BinOp::Shl, Expr::makeReg(rv::A0), Expr::makeImm(2)),
        Expr::makeImm(0x2000));
    b1.stmts.push_back(Stmt::makeAssign(rv::T3, Expr::makeLoad(addr, 4, true)));
    b1.term.kind = TermKind::IndirectJump;
    b1.term.targetExpr = Expr::makeReg(rv::T3);

    const uint32_t starts[5] = {0x1266, 0x126e, 0x1276, 0x127e, 0x1286};
    fn.blocks.push_back(b0);
    fn.blocks.push_back(b1);
    for (int i = 0; i < 5; ++i) {
        BasicBlock b;
        b.id = i + 2;
        b.start = starts[i];
        b.end = starts[i] + 8;
        b.term.kind = TermKind::Return;
        fn.blocks.push_back(b);
    }
    fn.entry = 0;
    return fn;
}

void testSwitchRecovery() {
    auto elf = makeTableElf(0x2000, {0x1266, 0x126e, 0x1276, 0x127e});
    auto fn = makeSwitchFn();
    dc::recoverSwitches(fn, elf);
    const auto& t = fn.blocks[1].term;
    CHECK(t.isSwitch);
    CHECK(t.switchCases.size() == 4);
    CHECK(t.switchDefault == 0x1286);
    if (t.switchCases.size() == 4) {
        CHECK(t.switchCases[0].first == 0 && t.switchCases[0].second == 0x1266);
        CHECK(t.switchCases[3].first == 3 && t.switchCases[3].second == 0x127e);
    }
    CHECK(fn.blocks[1].succ.size() == 5);  // 4 distinct cases + default
    // Idempotent: a second run must not duplicate cases or edges.
    dc::recoverSwitches(fn, elf);
    CHECK(fn.blocks[1].term.switchCases.size() == 4);
    CHECK(fn.blocks[1].succ.size() == 5);
}

void testSwitchRecoveryAborts() {
    // Entry that is not a block leader.
    {
        auto elf = makeTableElf(0x2000, {0x1267, 0x126e, 0x1276, 0x127e});
        auto fn = makeSwitchFn();
        dc::recoverSwitches(fn, elf);
        CHECK(!fn.blocks[1].term.isSwitch);
    }
    // Entry outside the function.
    {
        auto elf = makeTableElf(0x2000, {0x1266, 0x9999, 0x1276, 0x127e});
        auto fn = makeSwitchFn();
        dc::recoverSwitches(fn, elf);
        CHECK(!fn.blocks[1].term.isSwitch);
    }
    // Truncated table: bound says 4 but only 3 words are readable.
    {
        auto elf = makeTableElf(0x2000, {0x1266, 0x126e, 0x1276});
        auto fn = makeSwitchFn();
        dc::recoverSwitches(fn, elf);
        CHECK(!fn.blocks[1].term.isSwitch);
    }
    // No guarding conditional branch.
    {
        auto elf = makeTableElf(0x2000, {0x1266, 0x126e, 0x1276, 0x127e});
        auto fn = makeSwitchFn();
        fn.blocks[0].term.kind = dc::TermKind::Fall;
        dc::recoverSwitches(fn, elf);
        CHECK(!fn.blocks[1].term.isSwitch);
    }
    // Computed target with no Load (the `indirect` fixture shape).
    {
        auto elf = makeTableElf(0x2000, {0x1266, 0x126e, 0x1276, 0x127e});
        auto fn = makeSwitchFn();
        fn.blocks[1].stmts.clear();
        fn.blocks[1].term.targetExpr = dc::Expr::makeBin(
            dc::BinOp::Add,
            dc::Expr::makeBin(dc::BinOp::Shl, dc::Expr::makeReg(dc::rv::A0), dc::Expr::makeImm(3)),
            dc::Expr::makeImm(0x12a6));
        dc::recoverSwitches(fn, elf);
        CHECK(!fn.blocks[1].term.isSwitch);
    }
}

void testSwitchRepeatedEntries() {
    // Two cases share one body: both table entries are the same leader. The
    // case list keeps both values; the CFG edge to the shared body is deduped.
    auto elf = makeTableElf(0x2000, {0x1266, 0x1266, 0x1276, 0x127e});
    auto fn = makeSwitchFn();
    dc::recoverSwitches(fn, elf);
    const auto& t = fn.blocks[1].term;
    CHECK(t.isSwitch);
    CHECK(t.switchCases.size() == 4);
    if (t.switchCases.size() == 4) {
        CHECK(t.switchCases[0].second == 0x1266);
        CHECK(t.switchCases[1].second == 0x1266);
    }
    CHECK(fn.blocks[1].succ.size() == 4);  // shared body deduped: 3 bodies + default
}

void testSwitchSparseDefault() {
    // Sparse/ranged table: slots 1 and 3 point back at the default arm, so
    // only the two real case bodies should become switch cases.
    auto elf = makeTableElf(0x2000, {0x1266, 0x1286, 0x1276, 0x1286});
    auto fn = makeSwitchFn();
    dc::recoverSwitches(fn, elf);
    const auto& t = fn.blocks[1].term;
    CHECK(t.isSwitch);
    CHECK(t.switchCases.size() == 2);
    if (t.switchCases.size() == 2) {
        CHECK(t.switchCases[0].first == 0 && t.switchCases[0].second == 0x1266);
        CHECK(t.switchCases[1].first == 2 && t.switchCases[1].second == 0x1276);
    }
    CHECK(t.switchDefault == 0x1286);
    CHECK(fn.blocks[1].succ.size() == 3);  // 2 cases + default
}

// Offset switch: the table index is `a0 - 5`, so the emitted switch should
// dispatch on `a0` and label the four slots 5..8 rather than 0..3.
dc::Function makeSwitchFnOffset() {
    using namespace dc;
    Function fn = makeSwitchFn();
    fn.name = "swoff";
    fn.address = 0x1586;
    fn.size = 0x4c;

    const ExprPtr idx = Expr::makeBin(
        BinOp::Sub, Expr::makeReg(rv::A0), Expr::makeImm(5));
    BasicBlock& guard = fn.blocks[0];
    guard.term.cond = Expr::makeBin(
        BinOp::Eq,
        Expr::makeBin(BinOp::LtU, idx, Expr::makeImm(4)),
        Expr::makeImm(0));

    BasicBlock& dispatch = fn.blocks[1];
    ExprPtr addr = Expr::makeBin(
        BinOp::Add,
        Expr::makeBin(BinOp::Shl, idx, Expr::makeImm(2)),
        Expr::makeImm(0x2030));
    dispatch.stmts.clear();
    dispatch.stmts.push_back(Stmt::makeAssign(rv::T3, Expr::makeLoad(addr, 4, true)));
    dispatch.term.targetExpr = Expr::makeReg(rv::T3);
    return fn;
}

void testSwitchOffsetRecovery() {
    auto elf = makeTableElf(0x2030, {0x1266, 0x126e, 0x1276, 0x127e});
    auto fn = makeSwitchFnOffset();
    dc::recoverSwitches(fn, elf);
    const auto& t = fn.blocks[1].term;
    CHECK(t.isSwitch);
    CHECK(t.switchIndex && t.switchIndex->kind == dc::Expr::Kind::Reg &&
          t.switchIndex->reg == dc::rv::A0);
    CHECK(t.switchCases.size() == 4);
    if (t.switchCases.size() == 4) {
        CHECK(t.switchCases[0].first == 5 && t.switchCases[0].second == 0x1266);
        CHECK(t.switchCases[3].first == 8 && t.switchCases[3].second == 0x127e);
    }
    CHECK(t.switchDefault == 0x1286);
}

// Tableless affine dispatch (the `computed` fixture shape):
// `jr base + (a0 & 1) * 8` with two return-arm blocks at base and base+8.
dc::Function makeAffineFn() {
    using namespace dc;
    Function fn;
    fn.name = "computed";
    fn.address = 0x128e;
    fn.size = 0x28;
    fn.hasIndirectJump = true;

    BasicBlock b0;
    b0.id = 0; b0.start = 0x128e; b0.end = 0x12a6;
    b0.term.kind = TermKind::IndirectJump;
    b0.term.targetExpr = Expr::makeBin(
        BinOp::Add,
        Expr::makeBin(
            BinOp::Shl,
            Expr::makeBin(BinOp::And, Expr::makeReg(rv::A0), Expr::makeImm(1)),
            Expr::makeImm(3)),
        Expr::makeImm(0x12a6));

    BasicBlock b1;
    b1.id = 1; b1.start = 0x12a6; b1.end = 0x12ae;
    b1.term.kind = TermKind::Return;
    BasicBlock b2;
    b2.id = 2; b2.start = 0x12ae; b2.end = 0x12b6;
    b2.term.kind = TermKind::Return;

    fn.blocks = {b0, b1, b2};
    fn.entry = 0;
    return fn;
}

void testAffineSwitchRecovery() {
    auto elf = dc::ElfFile{};
    auto fn = makeAffineFn();
    dc::recoverSwitches(fn, elf);
    const auto& t = fn.blocks[0].term;
    CHECK(t.isSwitch);
    CHECK(t.switchIndex && t.switchIndex->kind == dc::Expr::Kind::Bin &&
          t.switchIndex->binOp == dc::BinOp::And);
    CHECK(t.switchCases.size() == 1);
    if (t.switchCases.size() == 1) {
        CHECK(t.switchCases[0].first == 0 && t.switchCases[0].second == 0x12a6);
    }
    CHECK(t.switchDefault == 0x12ae);
    CHECK(fn.blocks[0].succ.size() == 2);
    CHECK(!t.targetExpr);
}

void testAffineSwitchAborts() {
    // Unbounded index (bare a0, no mask): stays a computed goto.
    {
        auto elf = dc::ElfFile{};
        auto fn = makeAffineFn();
        fn.blocks[0].term.targetExpr = dc::Expr::makeBin(
            dc::BinOp::Add,
            dc::Expr::makeBin(dc::BinOp::Shl, dc::Expr::makeReg(dc::rv::A0),
                              dc::Expr::makeImm(3)),
            dc::Expr::makeImm(0x12a6));
        dc::recoverSwitches(fn, elf);
        CHECK(!fn.blocks[0].term.isSwitch);
    }
    // Mask too wide (m = 16 -> 17 arms exceeds the bound).
    {
        auto elf = dc::ElfFile{};
        auto fn = makeAffineFn();
        fn.blocks[0].term.targetExpr = dc::Expr::makeBin(
            dc::BinOp::Add,
            dc::Expr::makeBin(
                dc::BinOp::Shl,
                dc::Expr::makeBin(dc::BinOp::And, dc::Expr::makeReg(dc::rv::A0),
                                  dc::Expr::makeImm(16)),
                dc::Expr::makeImm(3)),
            dc::Expr::makeImm(0x12a6));
        dc::recoverSwitches(fn, elf);
        CHECK(!fn.blocks[0].term.isSwitch);
    }
    // A computed target that is not a block leader.
    {
        auto elf = dc::ElfFile{};
        auto fn = makeAffineFn();
        fn.blocks[2].start = 0x12b0;  // arm1 no longer at base + 8
        dc::recoverSwitches(fn, elf);
        CHECK(!fn.blocks[0].term.isSwitch);
    }
}

void testFoldTwoArmSwitches() {
    // The affine fixture recovers as a one-case switch; folding it to a
    // CondJump must pick the truthy-test polarity for case value 0.
    {
        auto elf = dc::ElfFile{};
        auto fn = makeAffineFn();
        dc::recoverSwitches(fn, elf);
        dc::foldTwoArmSwitches(fn);
        const auto& t = fn.blocks[0].term;
        CHECK(t.kind == dc::TermKind::CondJump);
        CHECK(!t.isSwitch);
        CHECK(t.target == 0x12ae);        // default arm on the true edge
        CHECK(t.fallthrough == 0x12a6);   // case arm on the false edge
        CHECK(t.cond && t.cond->kind == dc::Expr::Kind::Bin &&
              t.cond->binOp == dc::BinOp::And);  // bare `a0 & 1` truthy test
        CHECK(fn.blocks[0].succ.size() == 2);
    }
    // A nonzero case value keeps the `idx == caseVal` form.
    {
        auto elf = dc::ElfFile{};
        auto fn = makeAffineFn();
        dc::recoverSwitches(fn, elf);
        fn.blocks[0].term.isSwitch = true;
        fn.blocks[0].term.switchCases = {{5, 0x12a6}};
        fn.blocks[0].term.switchDefault = 0x12ae;
        dc::foldTwoArmSwitches(fn);
        const auto& t = fn.blocks[0].term;
        CHECK(t.kind == dc::TermKind::CondJump);
        CHECK(t.target == 0x12a6);
        CHECK(t.fallthrough == 0x12ae);
        CHECK(t.cond && t.cond->kind == dc::Expr::Kind::Bin &&
              t.cond->binOp == dc::BinOp::Eq);
    }
    // Three-target switches are untouched.
    {
        auto elf = makeTableElf(0x2000, {0x1266, 0x126e, 0x1276, 0x127e});
        auto fn = makeSwitchFn();
        dc::recoverSwitches(fn, elf);
        dc::foldTwoArmSwitches(fn);
        CHECK(fn.blocks[1].term.isSwitch);
        CHECK(fn.blocks[1].term.kind == dc::TermKind::IndirectJump);
    }
    // Two cases mapping to the two targets is not a one-case switch — the
    // cond would need a disjunction, so it stays a switch.
    {
        auto elf = dc::ElfFile{};
        auto fn = makeAffineFn();
        dc::recoverSwitches(fn, elf);
        fn.blocks[0].term.switchCases = {{0, 0x12a6}, {1, 0x12ae}};
        fn.blocks[0].term.switchDefault = 0x12ae;
        dc::foldTwoArmSwitches(fn);
        CHECK(fn.blocks[0].term.isSwitch);
    }
    // Case and default sharing one target is not a two-way dispatch.
    {
        auto elf = dc::ElfFile{};
        auto fn = makeAffineFn();
        dc::recoverSwitches(fn, elf);
        fn.blocks[0].term.switchCases = {{0, 0x12a6}};
        fn.blocks[0].term.switchDefault = 0x12a6;
        dc::foldTwoArmSwitches(fn);
        CHECK(fn.blocks[0].term.isSwitch);
    }
}

// PIC/offset jump table: `anchor + *(base + idx*4)` where the table entries
// are offsets relative to an auipc anchor rather than absolute addresses.
dc::Function makeSwitchFnOffsetTable(dc::Addr anchor = 0x1200,
                                     bool loadSignExt = true) {
    using namespace dc;
    Function fn = makeSwitchFn();
    fn.name = "swpic";
    fn.address = 0x1b0c;
    fn.size = 0x50;

    BasicBlock& dispatch = fn.blocks[1];
    ExprPtr addr = Expr::makeBin(
        BinOp::Add,
        Expr::makeBin(BinOp::Shl, Expr::makeReg(rv::A0), Expr::makeImm(2)),
        Expr::makeImm(0x2000));
    ExprPtr load = Expr::makeLoad(addr, 4, loadSignExt);
    dispatch.stmts.clear();
    dispatch.stmts.push_back(Stmt::makeAssign(
        rv::T4, Expr::makeBin(BinOp::Add, Expr::makeImm(anchor), load)));
    dispatch.term.targetExpr = Expr::makeReg(rv::T4);
    return fn;
}

void testSwitchOffsetTableRecovery() {
    // Entries 0x66/0x6e/0x76/0x7e + anchor 0x1200 -> the four case blocks.
    auto elf = makeTableElf(0x2000, {0x66, 0x6e, 0x76, 0x7e});
    auto fn = makeSwitchFnOffsetTable();
    dc::recoverSwitches(fn, elf);
    const auto& t = fn.blocks[1].term;
    CHECK(t.isSwitch);
    CHECK(t.switchCases.size() == 4);
    CHECK(t.switchDefault == 0x1286);
    if (t.switchCases.size() == 4) {
        CHECK(t.switchCases[0].first == 0 && t.switchCases[0].second == 0x1266);
        CHECK(t.switchCases[3].first == 3 && t.switchCases[3].second == 0x127e);
    }
    // An offset entry resolving to the default arm is filtered, not a case.
    auto elf2 = makeTableElf(0x2000, {0x66, 0x86, 0x76, 0x86});
    auto fn2 = makeSwitchFnOffsetTable();
    dc::recoverSwitches(fn2, elf2);
    CHECK(fn2.blocks[1].term.isSwitch);
    CHECK(fn2.blocks[1].term.switchCases.size() == 2);
    CHECK(fn2.blocks[1].term.switchDefault == 0x1286);
}

// RV64 lw/AArch64 ldrsw PIC tables use a bare sign-extending 32-bit load:
// there is no x64-style SignExt wrapper in the target expression. The load
// metadata must still make table slots sign-extended before the anchor add;
// backward offsets are negative and zero-extension lands above the 4GiB
// wrap instead of on the case blocks.
void testSwitchSignExtendingOffsetLoadRecovery() {
    const std::vector<uint32_t> words = {
        0xffffff66, 0xffffff6e, 0xffffff76, 0xffffff7e};
    auto elf = makeTableElf(0x2000, words);
    auto fn = makeSwitchFnOffsetTable(0x1300, true);
    dc::recoverSwitches(fn, elf, dc::rv64Arch());
    const auto& t = fn.blocks[1].term;
    CHECK(t.isSwitch);
    CHECK(t.switchCases.size() == 4);
    if (t.switchCases.size() == 4) {
        CHECK(t.switchCases[0].first == 0 && t.switchCases[0].second == 0x1266);
        CHECK(t.switchCases[3].first == 3 && t.switchCases[3].second == 0x127e);
    }
    CHECK(t.switchDefault == 0x1286);

    // Negative control: a zero-extending load really would target the
    // high-memory wrap, so the same table must not validate as this switch.
    auto zeroFn = makeSwitchFnOffsetTable(0x1300, false);
    dc::recoverSwitches(zeroFn, elf, dc::rv64Arch());
    CHECK(!zeroFn.blocks[1].term.isSwitch);
}

// Two-guard range proof: `a0 <s 5 -> D` then `a0 >=s 9 -> D` jointly prove
// a0 in [5,8]; the biased index `a0 - 5` covers table slots [0,3].
dc::Function makeSwitchFnGuardChain() {
    using namespace dc;
    Function fn;
    fn.name = "swgrange";
    fn.address = 0x1000;
    fn.size = 0x60;
    fn.hasIndirectJump = true;

    const uint32_t G0 = 0x1000, G1 = 0x1010, D = 0x1020, DEF = 0x1050;
    const uint32_t caseAddr[4] = {0x1030, 0x1038, 0x1040, 0x1048};

    BasicBlock g0;
    g0.id = 0; g0.start = G0; g0.end = G1;
    g0.term.kind = TermKind::CondJump;
    g0.term.cond = Expr::makeBin(BinOp::Lt, Expr::makeReg(rv::A0), Expr::makeImm(5));
    g0.term.target = DEF;          // a0 < 5  -> default
    g0.term.fallthrough = G1;
    g0.succ = {7, 1};

    BasicBlock g1;
    g1.id = 1; g1.start = G1; g1.end = D;
    g1.term.kind = TermKind::CondJump;
    g1.term.cond = Expr::makeBin(BinOp::Ge, Expr::makeReg(rv::A0), Expr::makeImm(9));
    g1.term.target = DEF;          // a0 >= 9 -> default
    g1.term.fallthrough = D;
    g1.succ = {7, 2};

    BasicBlock d;
    d.id = 2; d.start = D; d.end = 0x1030;
    const ExprPtr idx = Expr::makeBin(BinOp::Sub, Expr::makeReg(rv::A0),
                                    Expr::makeImm(5));
    ExprPtr addr = Expr::makeBin(
        BinOp::Add,
        Expr::makeBin(BinOp::Shl, idx, Expr::makeImm(2)),
        Expr::makeImm(0x2000));
    d.stmts.push_back(Stmt::makeAssign(rv::T3, Expr::makeLoad(addr, 4, true)));
    d.term.kind = TermKind::IndirectJump;
    d.term.targetExpr = Expr::makeReg(rv::T3);

    fn.blocks = {g0, g1, d};
    for (int i = 0; i < 4; ++i) {
        BasicBlock b;
        b.id = 3 + i; b.start = caseAddr[i]; b.end = caseAddr[i] + 8;
        b.term.kind = TermKind::Return;
        fn.blocks.push_back(b);
    }
    BasicBlock df;
    df.id = 7; df.start = DEF; df.end = DEF + 8;
    df.term.kind = TermKind::Return;
    fn.blocks.push_back(df);
    fn.entry = 0;
    return fn;
}

void testSwitchGuardChainRecovery() {
    auto elf = makeTableElf(0x2000, {0x1030, 0x1038, 0x1040, 0x1048});
    auto fn = makeSwitchFnGuardChain();
    dc::recoverSwitches(fn, elf);
    const auto& t = fn.blocks[2].term;
    CHECK(t.isSwitch);
    CHECK(t.switchIndex && t.switchIndex->kind == dc::Expr::Kind::Reg &&
          t.switchIndex->reg == dc::rv::A0);
    CHECK(t.switchCases.size() == 4);
    if (t.switchCases.size() == 4) {
        CHECK(t.switchCases[0].first == 5 && t.switchCases[0].second == 0x1030);
        CHECK(t.switchCases[3].first == 8 && t.switchCases[3].second == 0x1048);
    }
    CHECK(t.switchDefault == 0x1050);
    // Both guards collapsed into unconditional jumps toward the dispatch.
    CHECK(fn.blocks[0].term.kind == dc::TermKind::Jump &&
          fn.blocks[0].term.target == 0x1010);
    CHECK(fn.blocks[1].term.kind == dc::TermKind::Jump &&
          fn.blocks[1].term.target == 0x1020);
}

void testSwitchGuardChainAborts() {
    // Guards with different default edges are not one chain: the outer guard
    // becomes an unrelated predecessor and the single remaining bound
    // (`a0 <s 9`) cannot prove a contiguous index interval.
    {
        auto elf = makeTableElf(0x2000, {0x1030, 0x1038, 0x1040, 0x1048});
        auto fn = makeSwitchFnGuardChain();
        fn.blocks[0].term.target = 0x1060;  // G0 defaults elsewhere
        dc::recoverSwitches(fn, elf);
        CHECK(!fn.blocks[2].term.isSwitch);
    }
    // Guards bounding an unrelated register prove nothing about the index.
    {
        auto elf = makeTableElf(0x2000, {0x1030, 0x1038, 0x1040, 0x1048});
        auto fn = makeSwitchFnGuardChain();
        fn.blocks[0].term.cond = dc::Expr::makeBin(
            dc::BinOp::Lt, dc::Expr::makeReg(dc::rv::A1), dc::Expr::makeImm(5));
        fn.blocks[1].term.cond = dc::Expr::makeBin(
            dc::BinOp::Ge, dc::Expr::makeReg(dc::rv::A1), dc::Expr::makeImm(9));
        dc::recoverSwitches(fn, elf);
        CHECK(!fn.blocks[2].term.isSwitch);
    }
    // An extra Jump predecessor of the inner guard bypasses the outer bound:
    // the chain is not a proven domination, so recovery must abort.
    {
        auto elf = makeTableElf(0x2000, {0x1030, 0x1038, 0x1040, 0x1048});
        auto fn = makeSwitchFnGuardChain();
        dc::BasicBlock j;
        j.id = 8; j.start = 0x1070; j.end = 0x1074;
        j.term.kind = dc::TermKind::Jump;
        j.term.target = 0x1010;
        fn.blocks.push_back(j);
        dc::recoverSwitches(fn, elf);
        CHECK(!fn.blocks[2].term.isSwitch);
    }
}

// Mask-bounded index `a0 & 7`: the index provably lands in [0,7], so an
// eight-slot table recovers with no range proof and no guard at all. With
// all-distinct entries the modal target becomes the default arm.
dc::Function makeSwitchFnMask() {
    using namespace dc;
    Function fn;
    fn.name = "swmask";
    fn.address = 0x2000;
    fn.size = 0x60;
    fn.hasIndirectJump = true;

    BasicBlock d;
    d.id = 0; d.start = 0x2000; d.end = 0x2010;
    const ExprPtr idx = Expr::makeBin(BinOp::And, Expr::makeReg(rv::A0),
                                    Expr::makeImm(7));
    ExprPtr addr = Expr::makeBin(
        BinOp::Add,
        Expr::makeBin(BinOp::Shl, idx, Expr::makeImm(2)),
        Expr::makeImm(0x3000));
    d.stmts.push_back(Stmt::makeAssign(rv::T3, Expr::makeLoad(addr, 4, true)));
    d.term.kind = TermKind::IndirectJump;
    d.term.targetExpr = Expr::makeReg(rv::T3);

    fn.blocks.push_back(d);
    for (int i = 0; i < 8; ++i) {
        BasicBlock b;
        b.id = 1 + i; b.start = 0x2010 + i * 8; b.end = 0x2018 + i * 8;
        b.term.kind = TermKind::Return;
        fn.blocks.push_back(b);
    }
    fn.entry = 0;
    return fn;
}

// Width-bounded byte-extraction index with the movzbl in-block rebase
// idiom: the dispatch block first rewrites a0 = zext32(extract(a0,0,3)),
// so every a0-referencing index form is leaf-clobbered in-block and naive
// freshness rejects. Recovery must recognise Extract/Zext(Extract) as
// bounded in [0, 2^w) without any And mask, and must accept the rebase
// because it is idempotent on the extracted value (composing the index
// through the block env canonicalizes back to the same expression).
dc::Function makeSwitchFnWidth() {
    using namespace dc;
    Function fn;
    fn.name = "swwidth";
    fn.address = 0x2000;
    fn.size = 0x60;
    fn.hasIndirectJump = true;

    BasicBlock d;
    d.id = 0; d.start = 0x2000; d.end = 0x2010;
    const ExprPtr rebase = Expr::makeZeroExt(
        Expr::makeExtract(Expr::makeReg(rv::A0), 0, 3), 32);
    d.stmts.push_back(Stmt::makeAssign(rv::A0, rebase));
    ExprPtr addr = Expr::makeBin(
        BinOp::Add,
        Expr::makeBin(BinOp::Shl, Expr::makeReg(rv::A0), Expr::makeImm(2)),
        Expr::makeImm(0x3000));
    d.stmts.push_back(Stmt::makeAssign(rv::T3, Expr::makeLoad(addr, 4, true)));
    d.term.kind = TermKind::IndirectJump;
    d.term.targetExpr = Expr::makeReg(rv::T3);

    fn.blocks.push_back(d);
    for (int i = 0; i < 8; ++i) {
        BasicBlock b;
        b.id = 1 + i; b.start = 0x2010 + i * 8; b.end = 0x2018 + i * 8;
        b.term.kind = TermKind::Return;
        fn.blocks.push_back(b);
    }
    fn.entry = 0;
    return fn;
}

void testSwitchWidthRecovery() {
    const std::vector<uint32_t> words = {
        0x2010, 0x2018, 0x2020, 0x2028, 0x2030, 0x2038, 0x2040, 0x2048};
    auto elf = makeTableElf(0x3000, words);
    auto fn = makeSwitchFnWidth();
    dc::recoverSwitches(fn, elf);
    const auto& t = fn.blocks[0].term;
    CHECK(t.isSwitch);
    // Slot 0's target is the modal default; cases 1..7 remain.
    CHECK(t.switchCases.size() == 7);
    if (t.switchCases.size() == 7) {
        CHECK(t.switchCases[0].first == 1 && t.switchCases[0].second == 0x2018);
        CHECK(t.switchCases[6].first == 7 && t.switchCases[6].second == 0x2048);
    }
    CHECK(t.switchDefault == 0x2010);
}

void testSwitchWidthNonIdempotentAborts() {
    // The in-block rebase perturbs the value (a0 + 1): no width proof
    // exists for the perturbed form and the freshness exception must not
    // fire either — composing the raw index through the block env yields
    // extract(a0,0,3)+1, which does not canonicalize back. Recovery must
    // NOT happen: a wrong rebase acceptance would miscompile the dispatch.
    const std::vector<uint32_t> words = {
        0x2010, 0x2018, 0x2020, 0x2028, 0x2030, 0x2038, 0x2040, 0x2048};
    auto elf = makeTableElf(0x3000, words);
    auto fn = makeSwitchFnWidth();
    fn.blocks[0].stmts[0] = dc::Stmt::makeAssign(dc::rv::A0,
        dc::Expr::makeBin(dc::BinOp::Add,
            dc::Expr::makeZeroExt(
                dc::Expr::makeExtract(dc::Expr::makeReg(dc::rv::A0), 0, 3), 32),
            dc::Expr::makeImm(1)));
    dc::recoverSwitches(fn, elf);
    CHECK(!fn.blocks[0].term.isSwitch);
    // Note: a NARROWING rebase (3-bit index through a 2-bit movzbl-style
    // rebase) does not belong in this negative test — it recovers
    // CORRECTLY through the narrower width proof: the index genuinely is
    // bounded in [0,3], the four validated slots commit, and the result
    // is a sound smaller switch. That is a feature of the width proof,
    // not a freshness violation.
}

// The movzbl/movslq/add x86-64 PIC-table sequence often reuses the index
// GPR as the jump-target scratch. After the add, no terminator expression
// naming that GPR denotes the index any longer. When the table target was
// classified through the block-entry-composed environment, recovery must
// snapshot the entry-valued index into a fresh tmp_N instead of rejecting
// the dispatch (or, worse, printing the stale register).
dc::Function makeSwitchFnWidthTargetScratch() {
    using namespace dc;
    Function fn;
    fn.name = "swwidthscratch";
    fn.address = 0x2000;
    fn.size = 0x60;
    fn.hasIndirectJump = true;

    BasicBlock d;
    d.id = 0; d.start = 0x2000; d.end = 0x2010;
    d.stmts.push_back(Stmt::makeAssign(
        rv::A0, Expr::makeZeroExt(
            Expr::makeExtract(Expr::makeReg(rv::A0), 0, 3), 32)));
    d.stmts.push_back(Stmt::makeAssign(rv::T4, Expr::makeImm(0x1000)));
    ExprPtr addr = Expr::makeBin(
        BinOp::Add,
        Expr::makeBin(BinOp::Shl, Expr::makeReg(rv::A0), Expr::makeImm(2)),
        Expr::makeReg(rv::T4));
    d.stmts.push_back(Stmt::makeAssign(rv::T3, Expr::makeLoad(addr, 4, true)));
    d.stmts.push_back(Stmt::makeAssign(
        rv::A0, Expr::makeBin(BinOp::Add, Expr::makeReg(rv::T3),
                              Expr::makeReg(rv::T4))));
    d.term.kind = TermKind::IndirectJump;
    d.term.targetExpr = Expr::makeReg(rv::A0);

    fn.blocks.push_back(d);
    for (int i = 0; i < 8; ++i) {
        BasicBlock b;
        b.id = 1 + i; b.start = 0x3010 + i * 8; b.end = 0x3018 + i * 8;
        b.term.kind = TermKind::Return;
        fn.blocks.push_back(b);
    }
    fn.entry = 0;
    return fn;
}

void testSwitchWidthTargetScratchRecovery() {
    const std::vector<uint32_t> words = {
        0x2010, 0x2018, 0x2020, 0x2028, 0x2030, 0x2038, 0x2040, 0x2048};
    auto elf = makeTableElf(0x1000, words);
    auto fn = makeSwitchFnWidthTargetScratch();
    dc::recoverSwitches(fn, elf);
    const auto& d = fn.blocks[0];
    const auto& t = d.term;
    CHECK(t.isSwitch);
    CHECK(t.switchIndex && t.switchIndex->kind == dc::Expr::Kind::Reg &&
          t.switchIndex->reg >= 0x1000 && t.switchIndex->reg < 0x1100);
    CHECK(!d.stmts.empty() && d.stmts.front().kind == dc::StmtKind::Assign &&
          t.switchIndex && d.stmts.front().dst == t.switchIndex->reg);
    CHECK(!d.stmts.empty() && d.stmts.front().value &&
          d.stmts.front().value->kind == dc::Expr::Kind::Extract);
    CHECK(t.switchCases.size() == 7);
    if (t.switchCases.size() == 7) {
        CHECK(t.switchCases[0].first == 1 && t.switchCases[0].second == 0x3018);
        CHECK(t.switchCases[6].first == 7 && t.switchCases[6].second == 0x3048);
    }
    CHECK(t.switchDefault == 0x3010);
}

void testSwitchMaskRecovery() {
    const std::vector<uint32_t> words = {
        0x2010, 0x2018, 0x2020, 0x2028, 0x2030, 0x2038, 0x2040, 0x2048};
    auto elf = makeTableElf(0x3000, words);
    auto fn = makeSwitchFnMask();
    dc::recoverSwitches(fn, elf);
    const auto& t = fn.blocks[0].term;
    CHECK(t.isSwitch);
    CHECK(t.switchIndex && t.switchIndex->kind == dc::Expr::Kind::Bin &&
          t.switchIndex->binOp == dc::BinOp::And);
    // Slot 0's target is the modal default; cases 1..7 remain.
    CHECK(t.switchCases.size() == 7);
    if (t.switchCases.size() == 7) {
        CHECK(t.switchCases[0].first == 1 && t.switchCases[0].second == 0x2018);
        CHECK(t.switchCases[6].first == 7 && t.switchCases[6].second == 0x2048);
    }
    CHECK(t.switchDefault == 0x2010);
}
// Compare-chain switch recovery with looser link shapes: non-constant key
// expressions chained by sameExpr, and `(cmp) == 0` / `(cmp) != 0` /
// `!` wrappers around Eq/Ne compares. recoverCompareSwitches is not
// exported, so these go through emitFunction like testCompareChainSwitch
// in tests.cpp.
namespace {

// Builds head+3 compare links, four case bodies and a default. `conds[i]`
// is link i's branch condition; `caseOnTarget[i]` says whether the case
// body sits on the CondJump target edge (must match the cond's polarity —
// a wrong edge layout is exactly what recovery must reject).
dc::Function makeCmpChain(const std::vector<dc::ExprPtr>& conds,
                          const std::vector<bool>& caseOnTarget) {
    using namespace dc;
    Function fn;
    fn.name = "swcmpx";
    fn.address = 0x1000;
    fn.entry = 0;
    const int nlinks = static_cast<int>(conds.size());
    for (int i = 0; i < nlinks; ++i) {
        const uint32_t start = 0x1000 + 8 * i;
        const uint32_t caseAddr = 0x1040 + 8 * i;
        const uint32_t nextAddr =
            (i + 1 < nlinks) ? 0x1000 + 8 * (i + 1) : 0x1060;
        const bool cot = caseOnTarget[i];
        BasicBlock b;
        b.id = i;
        b.start = start;
        b.end = start + 8;
        b.term.kind = TermKind::CondJump;
        b.term.cond = conds[i];
        b.term.target = cot ? caseAddr : nextAddr;
        b.term.fallthrough = cot ? nextAddr : caseAddr;
        b.succ = cot ? std::vector<int>{4 + i, i + 1}
                     : std::vector<int>{i + 1, 4 + i};
        if (i + 1 == nlinks) b.succ = cot ? std::vector<int>{4 + i, 8}
                                         : std::vector<int>{8, 4 + i};
        fn.blocks.push_back(b);
    }
    for (int i = 0; i < nlinks; ++i) {
        BasicBlock b;
        b.id = 4 + i;
        b.start = 0x1040 + 8 * i;
        b.end = 0x1048 + 8 * i;
        b.stmts.push_back(Stmt::makeAssign(rv::A0, Expr::makeImm(50 + 10 * i)));
        b.term.kind = TermKind::Return;
        b.term.retVal = Expr::makeImm(50 + 10 * i);
        fn.blocks.push_back(b);
    }
    BasicBlock d;
    d.id = 8;
    d.start = 0x1060;
    d.end = 0x1068;
    d.stmts.push_back(Stmt::makeAssign(rv::A0, Expr::makeImm(-1)));
    d.term.kind = TermKind::Return;
    d.term.retVal = Expr::makeImm(-1);
    fn.blocks.push_back(d);
    return fn;
}

const dc::ExprPtr reg(uint32_t r) { return dc::Expr::makeReg(r); }
const dc::ExprPtr imm(int64_t v) { return dc::Expr::makeImm(v); }

dc::ExprPtr cmp(dc::BinOp op, const dc::ExprPtr& k, int64_t v) {
    return dc::Expr::makeBin(op, k, dc::Expr::makeImm(v));
}

void testCompareChainExprKey() {
    dc::ElfFile emptyElf;
    // All four links compare the SAME pure non-Reg key `a0 + 1` — mixed
    // key exprs are fine as long as sameExpr holds.
    const dc::ExprPtr key = dc::Expr::makeBin(dc::BinOp::Add, reg(dc::rv::A0), imm(1));
    auto fn = makeCmpChain(
        {cmp(dc::BinOp::Eq, key, 5), cmp(dc::BinOp::Ne, key, 6),
         cmp(dc::BinOp::Eq, key, 7), cmp(dc::BinOp::Ne, key, 8)},
        {true, false, true, false});
    const std::string out = dc::emitFunction(fn, emptyElf);
    CHECK(out.find("switch (") != std::string::npos);
    CHECK(out.find("a0 + 1") != std::string::npos);
    CHECK(out.find("case 5:") != std::string::npos);
    CHECK(out.find("case 8:") != std::string::npos);
    CHECK(out.find("default:") != std::string::npos);
    CHECK(fn.blocks.size() == 6);  // head + 4 bodies + default
}

void testCompareChainWrappers() {
    dc::ElfFile emptyElf;
    const dc::ExprPtr key = reg(dc::rv::A0);
    auto wrap = [](dc::BinOp inner, dc::BinOp outer, int64_t v) {
        return dc::Expr::makeBin(
            outer, dc::Expr::makeBin(inner, reg(dc::rv::A0), dc::Expr::makeImm(v)),
            dc::Expr::makeImm(0));
    };
    // (a0==5)!=0 -> case on taken; (a0==6)==0 -> case on fallthrough;
    // (a0!=7)==0 -> case on taken; (a0!=8)!=0 -> case on fallthrough.
    // All normalize to key=a0, values 5..8.
    auto fn = makeCmpChain(
        {wrap(dc::BinOp::Eq, dc::BinOp::Ne, 5),
         wrap(dc::BinOp::Eq, dc::BinOp::Eq, 6),
         wrap(dc::BinOp::Ne, dc::BinOp::Eq, 7),
         wrap(dc::BinOp::Ne, dc::BinOp::Ne, 8)},
        {true, false, true, false});
    const std::string out = dc::emitFunction(fn, emptyElf);
    CHECK(out.find("switch (a0)") != std::string::npos);
    CHECK(out.find("case 5:") != std::string::npos);
    CHECK(out.find("case 6:") != std::string::npos);
    CHECK(out.find("case 7:") != std::string::npos);
    CHECK(out.find("case 8:") != std::string::npos);
    CHECK(fn.blocks.size() == 6);
}

void testCompareChainLooserRejects() {
    dc::ElfFile emptyElf;
    // Impure key (a Load): even when structurally identical in every
    // link the key cannot print once as the switch index.
    {
        const dc::ExprPtr load = dc::Expr::makeLoad(reg(dc::rv::A0), 4, true);
        auto fn = makeCmpChain(
            {cmp(dc::BinOp::Eq, load, 5), cmp(dc::BinOp::Ne, load, 6),
             cmp(dc::BinOp::Eq, load, 7), cmp(dc::BinOp::Ne, load, 8)},
            {true, false, true, false});
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("switch (") == std::string::npos);
    }
    // Structurally different key exprs do not chain.
    {
        const dc::ExprPtr k1 = dc::Expr::makeBin(dc::BinOp::Add, reg(dc::rv::A0), imm(1));
        const dc::ExprPtr k2 = dc::Expr::makeBin(dc::BinOp::Add, reg(dc::rv::A0), imm(2));
        auto fn = makeCmpChain(
            {cmp(dc::BinOp::Eq, k1, 5), cmp(dc::BinOp::Ne, k1, 6),
             cmp(dc::BinOp::Eq, k2, 7), cmp(dc::BinOp::Ne, k2, 8)},
            {true, false, true, false});
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("switch (") == std::string::npos);
    }
    // Same registers, different structure: `a0 + 1` vs `1 + a0` is NOT
    // sameExpr (operands are positional), so the chain must not form —
    // unless the folder canonicalized it, in which case recovery is fine.
    // Skip that ambiguity; instead check a genuinely different expr:
    // `a0 + 1` vs `a0 - 1`.
    {
        const dc::ExprPtr k1 = dc::Expr::makeBin(dc::BinOp::Add, reg(dc::rv::A0), imm(1));
        const dc::ExprPtr k2 = dc::Expr::makeBin(dc::BinOp::Sub, reg(dc::rv::A0), imm(1));
        auto fn = makeCmpChain(
            {cmp(dc::BinOp::Eq, k1, 5), cmp(dc::BinOp::Ne, k1, 6),
             cmp(dc::BinOp::Eq, k2, 7), cmp(dc::BinOp::Ne, k2, 8)},
            {true, false, true, false});
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("switch (") == std::string::npos);
    }
    // Wrapper polarity must match the edge layout: `(a0==5)==0` means the
    // case body is on the FALSE edge. Laying it out on the target edge
    // makes the "case" successor the next compare — inside the removable
    // tail — so recovery must refuse rather than emit a wrong switch.
    {
        auto bad = [](dc::BinOp inner, dc::BinOp outer, int64_t v) {
            return dc::Expr::makeBin(
                outer, dc::Expr::makeBin(inner, reg(dc::rv::A0),
                                         dc::Expr::makeImm(v)),
                dc::Expr::makeImm(0));
        };
        // All four say "case on fallthrough" but we wire case on target.
        auto fn = makeCmpChain(
            {bad(dc::BinOp::Eq, dc::BinOp::Eq, 5),
             bad(dc::BinOp::Eq, dc::BinOp::Eq, 6),
             bad(dc::BinOp::Eq, dc::BinOp::Eq, 7),
             bad(dc::BinOp::Eq, dc::BinOp::Eq, 8)},
            {true, true, true, true});
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("switch (") == std::string::npos);
    }
}

}  // namespace

}  // namespace

int runSwitchTests() {
    failures = 0;
    testSwitchRecovery();
    testSwitchRecoveryAborts();
    testSwitchRepeatedEntries();
    testSwitchSparseDefault();
    testSwitchOffsetRecovery();
    testAffineSwitchRecovery();
    testAffineSwitchAborts();
    testFoldTwoArmSwitches();
    testSwitchOffsetTableRecovery();
    testSwitchSignExtendingOffsetLoadRecovery();
    testSwitchGuardChainRecovery();
    testSwitchGuardChainAborts();
    testSwitchMaskRecovery();
    testSwitchWidthRecovery();
    testSwitchWidthNonIdempotentAborts();
    testSwitchWidthTargetScratchRecovery();
    testCompareChainExprKey();
    testCompareChainWrappers();
    testCompareChainLooserRejects();
    if (failures != 0) std::cerr << failures << " switch test(s) failed\n";
    return failures;
}
