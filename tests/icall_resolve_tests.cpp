// Indirect-call target-set resolution + emitter display tests:
// resolveIndirectTargets Call sites (src/ir_path_emu.cpp — env value
// sets, `x & m` mask bounds, and dominating CondJump guard ranges)
// annotated onto Stmt::callTargets by annotateIndirectCallTargets
// (src/emit/emit_recover.cpp) and rendered as `/* targets: ... */`
// comments by stmtText (src/emit/emit_print.cpp). Built as its own
// executable (dc_icall_resolve_tests).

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

#define CHECK(condition)                                                          \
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

Terminator retTerm() {
    Terminator t;
    t.kind = TermKind::Return;
    t.retVal = Expr::makeImm(0);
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

Terminator condTermExpr(ExprPtr cond, uint32_t target, uint32_t fall) {
    Terminator t;
    t.kind = TermKind::CondJump;
    t.cond = std::move(cond);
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
// offsets and loads it into `out` (same helper as ir_path_switch_tests).
bool rawElf(const std::vector<std::pair<size_t, uint32_t>>& words,
            size_t size, ElfFile& out) {
    const char* path = "dc_test_icallres.elf";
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

// ---------------------------------------------------------------------------
// Mask-bounded index: `t0 = a0 & 3` confines the table index to slots
// 0..3, so the indirect call through the loaded word has a proven
// 4-target set. The engine proves it via callTableMaskBound (no guard
// needed); annotateIndirectCallTargets must land it on the Call stmt and
// stmtText must print the `/* targets: ... */` comment.
// ---------------------------------------------------------------------------
void testMaskBoundTargetsComment() {
    ElfFile elf;
    CHECK(rawElf({{0x80, 0x1030}, {0x84, 0x1040}, {0x88, 0x1050},
                  {0x8c, 0x1060}},
                 0x140, elf));

    Function fn;
    fn.name = "maskcall";
    fn.address = 0x1000;
    fn.size = 0x40;
    fn.entry = 0;
    fn.blocks.push_back(mkBlock(
        0, 0x1000,
        {Stmt::makeAssign(rv::T0,
                          Expr::makeBin(BinOp::And, Expr::makeReg(rv::A0),
                                        Expr::makeImm(3))),
         loadTo(rv::T1, tableAddr(0x1080, Expr::makeReg(rv::T0))),
         Stmt::makeCall(Expr::makeReg(rv::T1), {Expr::makeReg(rv::A1)})},
        retTerm(), {}));

    // Sanity: the engine really proves this Call site.
    const IrPathSites sites = resolveIndirectTargets(fn, elf);
    CHECK(sites.size() == 1);
    if (sites.empty()) return;
    CHECK(sites[0].kind == IrPathSite::Kind::Call);
    CHECK(sites[0].targets.size() == 4);

    const std::string out = emitFunction(fn, elf).text;
    CHECK(out.find("targets:") != std::string::npos);
    CHECK(out.find("sub_1030") != std::string::npos);
    CHECK(out.find("sub_1040") != std::string::npos);
    CHECK(out.find("sub_1050") != std::string::npos);
    CHECK(out.find("sub_1060") != std::string::npos);
    if (out.find("targets:") == std::string::npos) {
        std::fprintf(stderr, "--- emitted ---\n%s\n--------------\n",
                     out.c_str());
    }
}

// ---------------------------------------------------------------------------
// Guard-range proof: block 0's `a0 <u 2` CondJump forces the call block's
// index into {0,1}; the fallthrough block cannot reach the call block, so
// the guard edge is forced and the range is a must-fact.
// ---------------------------------------------------------------------------
void testGuardRangeTargetsComment() {
    ElfFile elf;
    CHECK(rawElf({{0x80, 0x1030}, {0x84, 0x1040}, {0x88, 0x1050},
                  {0x8c, 0x1060}},
                 0x140, elf));

    Function fn;
    fn.name = "guardcall";
    fn.address = 0x1000;
    fn.size = 0x40;
    fn.entry = 0;
    // block 0: if (a0 <u 2) goto call-block else return-block.
    fn.blocks.push_back(mkBlock(
        0, 0x1000, {},
        condTerm(BinOp::LtU, rv::A0, 2, 0x1010, 0x1020), {1, 2}));
    // block 1 (true edge): index is a0, proven in [0,1] by the guard.
    fn.blocks.push_back(mkBlock(
        1, 0x1010,
        {loadTo(rv::T1, tableAddr(0x1080, Expr::makeReg(rv::A0))),
         Stmt::makeCall(Expr::makeReg(rv::T1), {Expr::makeReg(rv::A1)})},
        retTerm(), {}));
    // block 2 (false edge): plain return — cannot reach block 1.
    fn.blocks.push_back(mkBlock(2, 0x1020, {}, retTerm(), {}));

    const IrPathSites sites = resolveIndirectTargets(fn, elf);
    CHECK(sites.size() == 1);
    if (sites.empty()) return;
    CHECK(sites[0].kind == IrPathSite::Kind::Call);
    CHECK(sites[0].targets.size() == 2);
    if (sites[0].targets.size() == 2) {
        CHECK(sites[0].targets[0] == 0x1030);
        CHECK(sites[0].targets[1] == 0x1040);
    }

    const std::string out = emitFunction(fn, elf).text;
    CHECK(out.find("targets:") != std::string::npos);
    CHECK(out.find("sub_1030") != std::string::npos);
    CHECK(out.find("sub_1040") != std::string::npos);
    // Slots 2/3 are outside the proven range: never claimed.
    CHECK(out.find("sub_1050") == std::string::npos);
    CHECK(out.find("sub_1060") == std::string::npos);
    if (out.find("targets:") == std::string::npos) {
        std::fprintf(stderr, "--- emitted ---\n%s\n--------------\n",
                     out.c_str());
    }
}

// ---------------------------------------------------------------------------
// Guard-chain proof: two dominating CondJumps (`a0 <u 2` -> def,
// `a0 >=u 4` -> def) jointly confine the call-block index to [2,3], so only
// table slots 2 and 3 are claimed — slots 0/1 stay unproven.
// ---------------------------------------------------------------------------
void testGuardChainRangeTargets() {
    ElfFile elf;
    CHECK(rawElf({{0x80, 0x1030}, {0x84, 0x1040}, {0x88, 0x1050},
                  {0x8c, 0x1060}},
                 0x140, elf));

    Function fn;
    fn.name = "guardchain";
    fn.address = 0x1000;
    fn.size = 0x40;
    fn.entry = 0;
    // block 0: if (a0 <u 2) goto def else goto guard1.
    fn.blocks.push_back(mkBlock(
        0, 0x1000, {},
        condTerm(BinOp::LtU, rv::A0, 2, 0x1040, 0x1010), {1, 3}));
    // block 1: if (a0 >=u 4) goto def else goto call.
    fn.blocks.push_back(mkBlock(
        1, 0x1010, {},
        condTerm(BinOp::GeU, rv::A0, 4, 0x1040, 0x1020), {2, 3}));
    // block 2 (call): index is a0, proven in [2,3] by the guard chain.
    fn.blocks.push_back(mkBlock(
        2, 0x1020,
        {loadTo(rv::T1, tableAddr(0x1080, Expr::makeReg(rv::A0))),
         Stmt::makeCall(Expr::makeReg(rv::T1), {Expr::makeReg(rv::A1)})},
        retTerm(), {}));
    // block 3 (def): plain return — cannot reach the call block.
    fn.blocks.push_back(mkBlock(3, 0x1040, {}, retTerm(), {}));

    const IrPathSites sites = resolveIndirectTargets(fn, elf);
    CHECK(sites.size() == 1);
    if (sites.empty()) return;
    CHECK(sites[0].kind == IrPathSite::Kind::Call);
    CHECK(sites[0].targets.size() == 2);
    if (sites[0].targets.size() == 2) {
        CHECK(sites[0].targets[0] == 0x1050);
        CHECK(sites[0].targets[1] == 0x1060);
    }

    const std::string out = emitFunction(fn, elf).text;
    CHECK(out.find("targets:") != std::string::npos);
    CHECK(out.find("sub_1050") != std::string::npos);
    CHECK(out.find("sub_1060") != std::string::npos);
    // Slots 0/1 are outside the proven intersection: never claimed.
    CHECK(out.find("sub_1030") == std::string::npos);
    CHECK(out.find("sub_1040") == std::string::npos);
}

// ---------------------------------------------------------------------------
// Register-materialized guard constants: real `bltu a0, t0` lifts to
// LtU(a0, t0) with `t0 = 2` as a same-block assign — the shape raw
// buildFunction IR actually carries. The engine must resolve the proven
// singleton through the value-set env before bound extraction.
// ---------------------------------------------------------------------------
void testGuardChainRegConstTargets() {
    ElfFile elf;
    CHECK(rawElf({{0x80, 0x1030}, {0x84, 0x1040}, {0x88, 0x1050},
                  {0x8c, 0x1060}},
                 0x140, elf));

    Function fn;
    fn.name = "guardreg";
    fn.address = 0x1000;
    fn.size = 0x40;
    fn.entry = 0;
    const ExprPtr a0 = Expr::makeReg(rv::A0);
    // block 0: t0 = 2; if (a0 <u t0) goto def else goto guard1.
    fn.blocks.push_back(mkBlock(
        0, 0x1000,
        {Stmt::makeAssign(rv::T0, Expr::makeImm(2))},
        condTermExpr(Expr::makeBin(BinOp::LtU, a0, Expr::makeReg(rv::T0)),
                     0x1040, 0x1010),
        {1, 3}));
    // block 1: t1 = 4; if (a0 >=u t1) goto def else goto call.
    fn.blocks.push_back(mkBlock(
        1, 0x1010,
        {Stmt::makeAssign(rv::T1, Expr::makeImm(4))},
        condTermExpr(Expr::makeBin(BinOp::GeU, a0, Expr::makeReg(rv::T1)),
                     0x1040, 0x1020),
        {2, 3}));
    fn.blocks.push_back(mkBlock(
        2, 0x1020,
        {loadTo(rv::T1, tableAddr(0x1080, Expr::makeReg(rv::A0))),
         Stmt::makeCall(Expr::makeReg(rv::T1), {Expr::makeReg(rv::A1)})},
        retTerm(), {}));
    fn.blocks.push_back(mkBlock(3, 0x1040, {}, retTerm(), {}));

    const IrPathSites sites = resolveIndirectTargets(fn, elf);
    CHECK(sites.size() == 1);
    if (sites.empty()) return;
    CHECK(sites[0].kind == IrPathSite::Kind::Call);
    CHECK(sites[0].targets.size() == 2);
    if (sites[0].targets.size() == 2) {
        CHECK(sites[0].targets[0] == 0x1050);
        CHECK(sites[0].targets[1] == 0x1060);
    }
}

// ---------------------------------------------------------------------------
// Disjunctive guard proof: `a0 <=u 1 || a0 ==u 3` proves the UNION
// [0,1] U {3}, so slots 0, 1 and 3 resolve while slot 2 — inside neither
// alternative — stays unproven. This is the range-set shape the conjunctive
// collectBounds could not express.
// ---------------------------------------------------------------------------
void testDisjunctiveGuardTargets() {
    ElfFile elf;
    CHECK(rawElf({{0x80, 0x1030}, {0x84, 0x1040}, {0x88, 0x1050},
                  {0x8c, 0x1060}},
                 0x140, elf));

    Function fn;
    fn.name = "guardor";
    fn.address = 0x1000;
    fn.size = 0x40;
    fn.entry = 0;
    const ExprPtr a0 = Expr::makeReg(rv::A0);
    const ExprPtr cond = Expr::makeBin(
        BinOp::Or,
        Expr::makeBin(BinOp::LeU, a0, Expr::makeImm(1)),
        Expr::makeBin(BinOp::Eq, a0, Expr::makeImm(3)));
    // block 0: if (a0 <=u 1 || a0 ==u 3) goto call else goto def.
    fn.blocks.push_back(mkBlock(
        0, 0x1000, {}, condTermExpr(cond, 0x1010, 0x1020), {1, 2}));
    // block 1 (call): proven index set {0,1,3}.
    fn.blocks.push_back(mkBlock(
        1, 0x1010,
        {loadTo(rv::T1, tableAddr(0x1080, Expr::makeReg(rv::A0))),
         Stmt::makeCall(Expr::makeReg(rv::T1), {Expr::makeReg(rv::A1)})},
        retTerm(), {}));
    // block 2 (def): cannot reach the call block.
    fn.blocks.push_back(mkBlock(2, 0x1020, {}, retTerm(), {}));

    const IrPathSites sites = resolveIndirectTargets(fn, elf);
    CHECK(sites.size() == 1);
    if (sites.empty()) return;
    CHECK(sites[0].kind == IrPathSite::Kind::Call);
    CHECK(sites[0].targets.size() == 3);
    if (sites[0].targets.size() == 3) {
        CHECK(sites[0].targets[0] == 0x1030);
        CHECK(sites[0].targets[1] == 0x1040);
        CHECK(sites[0].targets[2] == 0x1060);
    }

    const std::string out = emitFunction(fn, elf).text;
    CHECK(out.find("targets:") != std::string::npos);
    CHECK(out.find("sub_1030") != std::string::npos);
    CHECK(out.find("sub_1040") != std::string::npos);
    CHECK(out.find("sub_1060") != std::string::npos);
    // Slot 2 is in the unproven gap of the union: never claimed.
    CHECK(out.find("sub_1050") == std::string::npos);
}

// ---------------------------------------------------------------------------
// Point guard: `a0 ==u 2` proves the singleton index {2}; the site records
// exactly one target (callers fold it to a direct call downstream).
// ---------------------------------------------------------------------------
void testGuardPointTarget() {
    ElfFile elf;
    CHECK(rawElf({{0x80, 0x1030}, {0x84, 0x1040}, {0x88, 0x1050},
                  {0x8c, 0x1060}},
                 0x140, elf));

    Function fn;
    fn.name = "guardpoint";
    fn.address = 0x1000;
    fn.size = 0x40;
    fn.entry = 0;
    // block 0: if (a0 ==u 2) goto call else goto def.
    fn.blocks.push_back(mkBlock(
        0, 0x1000, {},
        condTerm(BinOp::Eq, rv::A0, 2, 0x1010, 0x1020), {1, 2}));
    fn.blocks.push_back(mkBlock(
        1, 0x1010,
        {loadTo(rv::T1, tableAddr(0x1080, Expr::makeReg(rv::A0))),
         Stmt::makeCall(Expr::makeReg(rv::T1), {Expr::makeReg(rv::A1)})},
        retTerm(), {}));
    fn.blocks.push_back(mkBlock(2, 0x1020, {}, retTerm(), {}));

    const IrPathSites sites = resolveIndirectTargets(fn, elf);
    CHECK(sites.size() == 1);
    if (sites.empty()) return;
    CHECK(sites[0].kind == IrPathSite::Kind::Call);
    CHECK(sites[0].targets.size() == 1);
    if (!sites[0].targets.empty())
        CHECK(sites[0].targets[0] == 0x1050);
}

// ---------------------------------------------------------------------------
// Guard on the wrong register: `a1 <u 2` says nothing about the a0 index —
// the call stays unproven (no site, no targets comment).
// ---------------------------------------------------------------------------
void testGuardWrongRegisterUnproven() {
    ElfFile elf;
    CHECK(rawElf({{0x80, 0x1030}, {0x84, 0x1040}, {0x88, 0x1050},
                  {0x8c, 0x1060}},
                 0x140, elf));

    Function fn;
    fn.name = "guardwrong";
    fn.address = 0x1000;
    fn.size = 0x40;
    fn.entry = 0;
    fn.blocks.push_back(mkBlock(
        0, 0x1000, {},
        condTerm(BinOp::LtU, rv::A1, 2, 0x1010, 0x1020), {1, 2}));
    fn.blocks.push_back(mkBlock(
        1, 0x1010,
        {loadTo(rv::T1, tableAddr(0x1080, Expr::makeReg(rv::A0))),
         Stmt::makeCall(Expr::makeReg(rv::T1), {Expr::makeReg(rv::A1)})},
        retTerm(), {}));
    fn.blocks.push_back(mkBlock(2, 0x1020, {}, retTerm(), {}));

    CHECK(resolveIndirectTargets(fn, elf).empty());
    const std::string out = emitFunction(fn, elf).text;
    CHECK(out.find("targets:") == std::string::npos);
}

// ---------------------------------------------------------------------------
// Oversized proven range: `a0 <u 300` proves [0,299] — over the 256-slot
// enumeration cap, so the site is rejected rather than partially claimed.
// ---------------------------------------------------------------------------
void testGuardOversizedRangeRejects() {
    ElfFile elf;
    CHECK(rawElf({{0x80, 0x1030}, {0x84, 0x1040}, {0x88, 0x1050},
                  {0x8c, 0x1060}},
                 0x140, elf));

    Function fn;
    fn.name = "guardbig";
    fn.address = 0x1000;
    fn.size = 0x40;
    fn.entry = 0;
    fn.blocks.push_back(mkBlock(
        0, 0x1000, {},
        condTerm(BinOp::LtU, rv::A0, 300, 0x1010, 0x1020), {1, 2}));
    fn.blocks.push_back(mkBlock(
        1, 0x1010,
        {loadTo(rv::T1, tableAddr(0x1080, Expr::makeReg(rv::A0))),
         Stmt::makeCall(Expr::makeReg(rv::T1), {Expr::makeReg(rv::A1)})},
        retTerm(), {}));
    fn.blocks.push_back(mkBlock(2, 0x1020, {}, retTerm(), {}));

    CHECK(resolveIndirectTargets(fn, elf).empty());
    const std::string out = emitFunction(fn, elf).text;
    CHECK(out.find("targets:") == std::string::npos);
}

// ---------------------------------------------------------------------------
// Unproven index: no mask, no guard, no env set — the call stays an opaque
// indirect invocation with NO targets comment.
// ---------------------------------------------------------------------------
void testUnprovenIndexNoComment() {
    ElfFile elf;
    CHECK(rawElf({{0x80, 0x1030}, {0x84, 0x1040}, {0x88, 0x1050},
                  {0x8c, 0x1060}},
                 0x140, elf));

    Function fn;
    fn.name = "rawcall";
    fn.address = 0x1000;
    fn.size = 0x40;
    fn.entry = 0;
    fn.blocks.push_back(mkBlock(
        0, 0x1000,
        {loadTo(rv::T1, tableAddr(0x1080, Expr::makeReg(rv::A1))),
         Stmt::makeCall(Expr::makeReg(rv::T1), {Expr::makeReg(rv::A1)})},
        retTerm(), {}));

    CHECK(resolveIndirectTargets(fn, elf).empty());
    const std::string out = emitFunction(fn, elf).text;
    CHECK(out.find("targets:") == std::string::npos);
    // Still an indirect call through the function-pointer cast.
    CHECK(out.find("(*)") != std::string::npos ||
          out.find("(*)(") != std::string::npos);
}

// ---------------------------------------------------------------------------
// Direct Imm callee: never annotated, never commented.
// ---------------------------------------------------------------------------
void testDirectCallNoComment() {
    ElfFile elf;
    CHECK(rawElf({}, 0x40, elf));

    Function fn;
    fn.name = "directcall";
    fn.address = 0x1000;
    fn.size = 0x40;
    fn.entry = 0;
    fn.blocks.push_back(mkBlock(
        0, 0x1000,
        {Stmt::makeCall(Expr::makeImm(0x2000), {Expr::makeReg(rv::A0)})},
        retTerm(), {}));

    const std::string out = emitFunction(fn, elf).text;
    CHECK(out.find("targets:") == std::string::npos);
}

}  // namespace

int main() {
    testMaskBoundTargetsComment();
    testGuardRangeTargetsComment();
    testGuardChainRangeTargets();
    testGuardChainRegConstTargets();
    testDisjunctiveGuardTargets();
    testGuardPointTarget();
    testGuardWrongRegisterUnproven();
    testGuardOversizedRangeRejects();
    testUnprovenIndexNoComment();
    testDirectCallNoComment();
    if (failures == 0) {
        std::printf("icall_resolve_tests: all checks passed\n");
        return 0;
    }
    std::fprintf(stderr, "icall_resolve_tests: %d check(s) failed\n",
                 failures);
    return 1;
}
