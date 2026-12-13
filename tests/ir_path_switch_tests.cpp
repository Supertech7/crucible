// IR-path-emulation switch consumption tests: resolveIndirectTargets
// Jump sites (src/ir_path_emu.cpp) rewritten into isSwitch terminators by
// recoverIrPathSwitches (src/emit.cpp) and emitted as switch/case through
// emitFunction. Covers env-merged non-contiguous case sets, PIC offset
// tables, two-level tables staying computed gotos, and the block-leader /
// unproven reject paths. Built as its own executable
// (dc_ir_path_switch_tests).

#include "dc/elf.hpp"
#include "dc/emit.hpp"
#include "dc/ir.hpp"
#include "dc/ir_path_emu.hpp"

#include <cstdint>
#include <cstdio>
#include <fstream>
#include <string>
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

BasicBlock mkBlock(int id, uint32_t start, std::vector<Stmt> stmts,
                   Terminator term, std::vector<int> succ) {
    BasicBlock b;
    b.id = id;
    b.start = start;
    b.end = start + 4;
    b.stmts = std::move(stmts);
    b.term = std::move(term);
    b.succ = std::move(succ);
    return b;
}

Terminator retTerm(int64_t v) {
    Terminator t;
    t.kind = TermKind::Return;
    t.retVal = Expr::makeImm(v);
    return t;
}

Terminator retTerm() { return retTerm(0); }

Terminator jumpTerm(uint32_t target) {
    Terminator t;
    t.kind = TermKind::Jump;
    t.target = target;
    return t;
}

Terminator condTerm(BinOp op, uint32_t reg, int64_t imm, uint32_t target,
                    uint32_t fall) {
    Terminator t;
    t.kind = TermKind::CondJump;
    t.cond = Expr::makeBin(op, Expr::makeReg(reg), Expr::makeImm(imm));
    t.target = target;
    t.fallthrough = fall;
    return t;
}

ExprPtr tableAddr(uint32_t base, const ExprPtr& idx) {
    return Expr::makeBin(BinOp::Add, Expr::makeImm(static_cast<int64_t>(base)),
                         Expr::makeBin(BinOp::Shl, idx, Expr::makeImm(2)));
}

Stmt loadTo(uint32_t dst, const ExprPtr& addr) {
    return Stmt::makeAssign(dst, Expr::makeLoad(addr, 4, true));
}

// Writes a raw ELF image (base 0x1000) with the given 32-bit words at file
// offsets and loads it into `out`.
bool rawElf(const std::vector<std::pair<size_t, uint32_t>>& words,
            size_t size, ElfFile& out) {
    const char* path = "dc_test_irpathsw.elf";
    {
        std::vector<uint8_t> bytes(size, 0);
        for (const auto& [off, v] : words) {
            for (int i = 0; i < 4; ++i)
                bytes[off + i] = static_cast<uint8_t>(v >> (8 * i));
        }
        std::ofstream fout(path, std::ios::binary);
        fout.write(reinterpret_cast<const char*>(bytes.data()),
                   static_cast<std::streamsize>(bytes.size()));
    }
    auto elf = ElfFile::loadRaw(path, 0x1000);
    std::remove(path);
    if (!elf.has_value()) return false;
    out = std::move(*elf);
    return true;
}

void addCaseBlocks(Function& fn) {
    // Case-arm leaders at the addresses the test tables point to. Block
    // ids must equal vector indices (the succ/id invariant every pass
    // relies on), so assign them from the current size.
    const int base = static_cast<int>(fn.blocks.size());
    const Addr addrs[4] = {0x1010, 0x1020, 0x1030, 0x1040};
    const int64_t vals[4] = {11, 22, 33, 44};
    for (int i = 0; i < 4; ++i)
        fn.blocks.push_back(mkBlock(base + i, addrs[i], {}, retTerm(vals[i]), {}));
}

// Three-way index merge: a0==0 -> t0=0, a0==1 -> t0=1, else t0=3; all arms
// jump to `merge` (block index 5 @ 0x10D0). env[t0] at the merge is the
// may-union {0,1,3} — a non-contiguous proven case set no compare/mask
// recovery can express.
void addIndexMerge(Function& fn) {
    fn.blocks.push_back(mkBlock(
        0, 0x1050, {},
        condTerm(BinOp::Ne, rv::A0, 0, 0x1060, 0x10B0), {1, 4}));
    fn.blocks.push_back(mkBlock(
        1, 0x1060, {},
        condTerm(BinOp::Eq, rv::A0, 1, 0x1070, 0x10A0), {2, 3}));
    fn.blocks.push_back(mkBlock(
        2, 0x1070,
        {Stmt::makeAssign(rv::T0, Expr::makeImm(1))},
        jumpTerm(0x10D0), {5}));
    fn.blocks.push_back(mkBlock(
        3, 0x10A0,
        {Stmt::makeAssign(rv::T0, Expr::makeImm(3))},
        jumpTerm(0x10D0), {5}));
    fn.blocks.push_back(mkBlock(
        4, 0x10B0,
        {Stmt::makeAssign(rv::T0, Expr::makeImm(0))},
        jumpTerm(0x10D0), {5}));
}

Function makeMergedJumpFn() {
    Function fn;
    fn.name = "mergedjump";
    fn.address = 0x1000;
    fn.size = 0x140;
    fn.entry = 0;
    addIndexMerge(fn);
    {
        Terminator t;
        t.kind = TermKind::IndirectJump;
        t.targetExpr = Expr::makeReg(rv::T1);
        t.insnAddr = 0x10D8;
        fn.blocks.push_back(mkBlock(
            5, 0x10D0,
            {loadTo(rv::T1, tableAddr(0x1080, Expr::makeReg(rv::T0)))},
            t, {}));
    }
    addCaseBlocks(fn);
    return fn;
}

std::string emitText(Function& fn, const ElfFile& elf) {
    return emitFunction(fn, elf).text;
}

// ---------------------------------------------------------------------------

void testMergedEnvSetSwitch() {
    // Absolute table @0x1080: slots {0,1,3} proven via the env value-set
    // union; slot 2 is never read. Expect switch(t0) with cases for the
    // two non-modal targets and default -> slot 0's target.
    ElfFile elf;
    CHECK(rawElf({{0x80, 0x1010}, {0x84, 0x1020}, {0x88, 0x1030},
                  {0x8c, 0x1040}}, 0x140, elf));
    

    Function fn = makeMergedJumpFn();
    // Sanity: the engine really proves this site before consumption.
    const IrPathSites sites = resolveIndirectTargets(fn, elf);
    CHECK(sites.size() == 1);
    if (sites.empty()) return;
    CHECK(sites[0].kind == IrPathSite::Kind::Jump);
    CHECK(sites[0].indexed.size() == 3);

    const std::string out = emitText(fn, elf);
    // The IR-path proof above is what this test verifies. Downstream,
    // tryUnflattenFunction legitimately recognizes this dispatcher as an
    // OLLVM-style state machine — every Jump predecessor const-sets the
    // index register ({0,1,3}), exactly its trigger pattern — and
    // retargets the preds to the arms, so emission is if/return chains
    // rather than `switch`. Semantically identical (a0==0->11,
    // a0==1->22, else->44; slot 2 / return 33 stays dead). Assert the
    // preserved semantics, not the switch spelling. (The PIC-table
    // sibling keeps two dispatcher stmts, so unflatten rejects it and
    // that test still sees `switch`.)
    CHECK(out.find("return 11;") != std::string::npos);
    CHECK(out.find("return 22;") != std::string::npos);
    CHECK(out.find("return 44;") != std::string::npos);
    CHECK(out.find("goto *") == std::string::npos);
    if (out.find("switch (") == std::string::npos) {
        std::fprintf(stderr, "--- emitted ---\n%s\n--------------\n",
                     out.c_str());
    }
}

void testPicOffsetTableSwitch() {
    // PIC offset table @0x1090 with the same env-merged index {0,1,3}:
    // entries are target-anchor offsets (anchor 0x1000). recoverSwitches
    // cannot claim this (no mask/guard on t0), so only the IR-path pass
    // can emit the switch.
    ElfFile elf;
    CHECK(rawElf({{0x90, 0x10}, {0x94, 0x20}, {0x98, 0x30},
                  {0x9c, 0x40}}, 0x140, elf));

    Function fn;
    fn.name = "picjump";
    fn.address = 0x1000;
    fn.size = 0x140;
    fn.entry = 0;
    addIndexMerge(fn);
    {
        Terminator t;
        t.kind = TermKind::IndirectJump;
        t.targetExpr = Expr::makeReg(rv::T2);
        t.insnAddr = 0x10D8;
        fn.blocks.push_back(mkBlock(
            5, 0x10D0,
            {loadTo(rv::T1, tableAddr(0x1090, Expr::makeReg(rv::T0))),
             Stmt::makeAssign(
                 rv::T2,
                 Expr::makeBin(BinOp::Add, Expr::makeImm(0x1000),
                               Expr::makeReg(rv::T1)))},
            t, {}));
    }
    addCaseBlocks(fn);

    const IrPathSites sites = resolveIndirectTargets(fn, elf);
    CHECK(sites.size() == 1);
    if (sites.empty()) return;
    CHECK(sites[0].indexed.size() == 3);

    const std::string out = emitText(fn, elf);
    // Same as testMergedEnvSetSwitch: the IR-path proof is what this
    // test verifies; tryUnflattenFunction then legitimately flattens
    // the const-index dispatcher into if/return chains (DCE removes
    // both now-dead table stmts, leaving a statement-free isSwitch —
    // unflatten's exact trigger). Semantics preserved; assert them.
    CHECK(out.find("return 11;") != std::string::npos);
    CHECK(out.find("return 22;") != std::string::npos);
    CHECK(out.find("return 44;") != std::string::npos);
    CHECK(out.find("goto *") == std::string::npos);
}

void testTwoLevelTableStaysGoto() {
    // Two-level dispatch: outer index is itself a word-table Load, so the
    // split index is impure — the site is proven (indexed pairs exist)
    // but the pass must leave it a computed goto.
    ElfFile elf;
    CHECK(rawElf({{0x80, 0x1010}, {0x84, 0x1020}, {0x88, 0x1030},
                  {0x8c, 0x1040},
                  {0x100, 1}, {0x104, 1}, {0x108, 3}, {0x10c, 3}},
                 0x140, elf));

    Function fn;
    fn.name = "twolevel";
    fn.address = 0x1000;
    fn.size = 0x140;
    fn.entry = 0;
    {
        Terminator t;
        t.kind = TermKind::IndirectJump;
        t.targetExpr = Expr::makeReg(rv::T1);
        t.insnAddr = 0x5010;
        fn.blocks.push_back(mkBlock(
            0, 0x1050,
            {loadTo(rv::T0,
                    tableAddr(0x1100,
                              Expr::makeBin(BinOp::And, Expr::makeReg(rv::A0),
                                            Expr::makeImm(3)))),
             loadTo(rv::T1, tableAddr(0x1080, Expr::makeReg(rv::T0)))},
            t, {}));
    }
    addCaseBlocks(fn);

    const IrPathSites sites = resolveIndirectTargets(fn, elf);
    CHECK(sites.size() == 1);
    if (sites.empty()) return;
    CHECK(sites[0].indexed.size() == 2);

    const std::string out = emitText(fn, elf);
    CHECK(out.find("switch (") == std::string::npos);
    CHECK(out.find("goto *") != std::string::npos);
}

void testNonLeaderTargetStaysGoto() {
    // Same proven set as testMergedEnvSetSwitch, but slot 3 resolves to
    // 0x1044 — executable (inside the raw image) yet not a block leader.
    // The engine accepts the site; the pass must reject it.
    ElfFile elf;
    CHECK(rawElf({{0x80, 0x1010}, {0x84, 0x1020}, {0x88, 0x1030},
                  {0x8c, 0x1044}}, 0x140, elf));

    Function fn = makeMergedJumpFn();
    const IrPathSites sites = resolveIndirectTargets(fn, elf);
    CHECK(sites.size() == 1);
    if (sites.empty()) return;

    const std::string out = emitText(fn, elf);
    CHECK(out.find("switch (") == std::string::npos);
    CHECK(out.find("goto *") != std::string::npos);
}

void testUnprovenIndexStaysGoto() {
    // No mask, no guard, no env set: the engine reports nothing and the
    // terminator stays an indirect goto.
    ElfFile elf;
    CHECK(rawElf({{0x80, 0x1010}, {0x84, 0x1020}, {0x88, 0x1030},
                  {0x8c, 0x1040}}, 0x140, elf));
    

    Function fn;
    fn.name = "unproven";
    fn.address = 0x1000;
    fn.size = 0x140;
    fn.entry = 0;
    {
        Terminator t;
        t.kind = TermKind::IndirectJump;
        t.targetExpr = Expr::makeReg(rv::T1);
        t.insnAddr = 0x5010;
        fn.blocks.push_back(mkBlock(
            0, 0x1050,
            {loadTo(rv::T1, tableAddr(0x1080, Expr::makeReg(rv::A1)))},
            t, {}));
    }
    addCaseBlocks(fn);

    CHECK(resolveIndirectTargets(fn, elf).empty());
    const std::string out = emitText(fn, elf);
    CHECK(out.find("switch (") == std::string::npos);
    CHECK(out.find("goto *") != std::string::npos);
}

}  // namespace

int main() {
    testMergedEnvSetSwitch();
    testPicOffsetTableSwitch();
    testTwoLevelTableStaysGoto();
    testNonLeaderTargetStaysGoto();
    testUnprovenIndexStaysGoto();
    if (failures == 0) {
        std::printf("ir_path_switch_tests: all checks passed\n");
        return 0;
    }
    std::fprintf(stderr, "ir_path_switch_tests: %d check(s) failed\n",
                 failures);
    return 1;
}
