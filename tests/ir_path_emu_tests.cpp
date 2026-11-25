// Standalone IrPathEmulator tests (src/ir_path_emu.cpp): guard-range-bounded
// table indices, env-merged non-contiguous case sets, two-level tables,
// PIC offset tables, and the all-or-nothing reject cases. Built as its own
// executable (dc_ir_path_emu_tests).

#include "dc/elf.hpp"
#include "dc/ir_path_emu.hpp"
#include "dc/passes.hpp"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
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
    return t;
}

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

ExprPtr maskIdx(uint32_t reg, int64_t m) {
    return Expr::makeBin(BinOp::And, Expr::makeReg(reg), Expr::makeImm(m));
}

Stmt loadTo(uint32_t dst, const ExprPtr& addr) {
    return Stmt::makeAssign(dst, Expr::makeLoad(addr, 4, true));
}

Stmt callReg(uint32_t reg, Addr insnAddr = 0) {
    Stmt s = Stmt::makeCall(Expr::makeReg(reg), {});
    s.insnAddr = insnAddr;
    return s;
}

// Finds the single reported site (or nullptr).
const IrPathSite* onlySite(const IrPathSites& sites) {
    return sites.size() == 1 ? &sites[0] : nullptr;
}

void expectTargets(const IrPathSite& site,
                   std::vector<Addr> want) {
    CHECK(site.targets == want);
}

// ---------------------------------------------------------------------------

void testGuardBoundedCall() {
    // Guard-chain-bounded index for an indirect CALL — the shape
    // resolveIndirectCallTargets cannot prove (no mask, no env set):
    //   if (a0 <u 4) goto dispatch; else return;
    //   dispatch: t = *(0x1080 + a0*4); call t;
    const char* path = "dc_test_irpathemu_a.elf";
    {
        std::vector<uint8_t> bytes(0x140, 0);
        const auto put32 = [&](size_t off, uint32_t v) {
            for (int i = 0; i < 4; ++i)
                bytes[off + i] = static_cast<uint8_t>(v >> (8 * i));
        };
        put32(0x80, 0x1010);
        put32(0x84, 0x1020);
        put32(0x88, 0x1030);
        put32(0x8c, 0x1040);
        std::ofstream out(path, std::ios::binary);
        out.write(reinterpret_cast<const char*>(bytes.data()),
                  static_cast<std::streamsize>(bytes.size()));
    }
    auto elfR = ElfFile::loadRaw(path, 0x1000);
    std::remove(path);
    CHECK(elfR.has_value());
    if (!elfR) return;
    auto& elf = *elfR;

    Function fn;
    fn.name = "guardcall";
    fn.address = 0x5000;
    fn.entry = 0;
    fn.blocks.push_back(mkBlock(
        0, 0x5000, {},
        condTerm(BinOp::LtU, rv::A0, 4, 0x5010, 0x5020), {1, 2}));
    fn.blocks.push_back(mkBlock(
        1, 0x5010,
        {loadTo(rv::T1, tableAddr(0x1080, Expr::makeReg(rv::A0))),
         callReg(rv::T1, 0x5018)},
        retTerm(), {}));
    fn.blocks.push_back(mkBlock(2, 0x5020, {}, retTerm(), {}));

    const IrPathSites sites = resolveIndirectTargets(fn, elf);
    const IrPathSite* site = onlySite(sites);
    CHECK(site != nullptr);
    if (!site) return;
    CHECK(site->kind == IrPathSite::Kind::Call);
    CHECK(site->siteAddr == 0x5018);
    expectTargets(*site, {0x1010, 0x1020, 0x1030, 0x1040});
    CHECK(site->indexed.size() == 4);

    // Integration: resolveIndirectCallTargets must surface the same set
    // through its multi-target out-map (and must not fold — 4 targets).
    Function fn2 = fn;
    IndirectCallTargets multi;
    resolveIndirectCallTargets(fn2, elf, &multi);
    CHECK(multi.size() == 1);
    if (!multi.empty()) {
        CHECK(multi.begin()->second ==
              std::vector<Addr>({0x1010, 0x1020, 0x1030, 0x1040}));
    }
}

void testMergedCaseSetJump() {
    // Non-contiguous proven case set through a multi-path merge
    // (PathMeld): i is 1 on one arm, 3 on the other; the env value-set
    // union {1,3} bounds the table index. Jump site — beyond calls.cpp,
    // which only handles Call stmts.
    const char* path = "dc_test_irpathemu_b.elf";
    {
        std::vector<uint8_t> bytes(0x140, 0);
        const auto put32 = [&](size_t off, uint32_t v) {
            for (int i = 0; i < 4; ++i)
                bytes[off + i] = static_cast<uint8_t>(v >> (8 * i));
        };
        put32(0x80, 0x1010);
        put32(0x84, 0x1020);
        put32(0x88, 0x1030);
        put32(0x8c, 0x1040);
        std::ofstream out(path, std::ios::binary);
        out.write(reinterpret_cast<const char*>(bytes.data()),
                  static_cast<std::streamsize>(bytes.size()));
    }
    auto elfR = ElfFile::loadRaw(path, 0x1000);
    std::remove(path);
    CHECK(elfR.has_value());
    if (!elfR) return;
    auto& elf = *elfR;

    Function fn;
    fn.name = "mergedjump";
    fn.address = 0x5000;
    fn.entry = 0;
    fn.blocks.push_back(mkBlock(
        0, 0x5000, {},
        condTerm(BinOp::Ne, rv::A0, 0, 0x5010, 0x5020), {1, 2}));
    fn.blocks.push_back(mkBlock(
        1, 0x5010,
        {Stmt::makeAssign(rv::T0, Expr::makeImm(1))},
        jumpTerm(0x5030), {3}));
    fn.blocks.push_back(mkBlock(
        2, 0x5020,
        {Stmt::makeAssign(rv::T0, Expr::makeImm(3))},
        jumpTerm(0x5030), {3}));
    {
        Terminator t;
        t.kind = TermKind::IndirectJump;
        t.targetExpr = Expr::makeReg(rv::T1);
        t.insnAddr = 0x5038;
        fn.blocks.push_back(mkBlock(
            3, 0x5030,
            {loadTo(rv::T1, tableAddr(0x1080, Expr::makeReg(rv::T0)))},
            t, {}));
    }

    const IrPathSites sites = resolveIndirectTargets(fn, elf);
    const IrPathSite* site = onlySite(sites);
    CHECK(site != nullptr);
    if (!site) return;
    CHECK(site->kind == IrPathSite::Kind::Jump);
    CHECK(site->siteAddr == 0x5038);
    // Only slots 1 and 3 are proven — a non-contiguous case set.
    expectTargets(*site, {0x1020, 0x1040});
    CHECK(site->indexed.size() == 2);
    if (site->indexed.size() == 2) {
        CHECK(site->indexed[0].first == 1);
        CHECK(site->indexed[0].second == 0x1020);
        CHECK(site->indexed[1].first == 3);
        CHECK(site->indexed[1].second == 0x1040);
    }
}

void testTwoLevelTable() {
    // Two-level dispatch: the outer table index is itself a word-table
    // load. Inner table @0x1100 yields indices {1,1,3,3}; the outer
    // table @0x1080 then resolves slots 1 and 3 only.
    const char* path = "dc_test_irpathemu_c.elf";
    {
        std::vector<uint8_t> bytes(0x140, 0);
        const auto put32 = [&](size_t off, uint32_t v) {
            for (int i = 0; i < 4; ++i)
                bytes[off + i] = static_cast<uint8_t>(v >> (8 * i));
        };
        put32(0x80, 0x1010);
        put32(0x84, 0x1020);
        put32(0x88, 0x1030);
        put32(0x8c, 0x1040);
        put32(0x100, 1);
        put32(0x104, 1);
        put32(0x108, 3);
        put32(0x10c, 3);
        std::ofstream out(path, std::ios::binary);
        out.write(reinterpret_cast<const char*>(bytes.data()),
                  static_cast<std::streamsize>(bytes.size()));
    }
    auto elfR = ElfFile::loadRaw(path, 0x1000);
    std::remove(path);
    CHECK(elfR.has_value());
    if (!elfR) return;
    auto& elf = *elfR;

    Function fn;
    fn.name = "twolevel";
    fn.address = 0x5000;
    fn.entry = 0;
    fn.blocks.push_back(mkBlock(
        0, 0x5000,
        {loadTo(rv::T0, tableAddr(0x1100, maskIdx(rv::A0, 3))),
         loadTo(rv::T1, tableAddr(0x1080, Expr::makeReg(rv::T0))),
         callReg(rv::T1, 0x5010)},
        retTerm(), {}));

    const IrPathSites sites = resolveIndirectTargets(fn, elf);
    const IrPathSite* site = onlySite(sites);
    CHECK(site != nullptr);
    if (!site) return;
    CHECK(site->kind == IrPathSite::Kind::Call);
    expectTargets(*site, {0x1020, 0x1040});
}

void testPicOffsetJump() {
    // PIC/offset table on an IndirectJump site: anchor + *(base + idx*4)
    // with a mask-bounded index — the switch-side analogue of the call
    // coverage in testTableCallTargets.
    const char* path = "dc_test_irpathemu_d.elf";
    {
        std::vector<uint8_t> bytes(0x140, 0);
        const auto put32 = [&](size_t off, uint32_t v) {
            for (int i = 0; i < 4; ++i)
                bytes[off + i] = static_cast<uint8_t>(v >> (8 * i));
        };
        put32(0x90, 0x10);
        put32(0x94, 0x20);
        put32(0x98, 0x30);
        put32(0x9c, 0x40);
        std::ofstream out(path, std::ios::binary);
        out.write(reinterpret_cast<const char*>(bytes.data()),
                  static_cast<std::streamsize>(bytes.size()));
    }
    auto elfR = ElfFile::loadRaw(path, 0x1000);
    std::remove(path);
    CHECK(elfR.has_value());
    if (!elfR) return;
    auto& elf = *elfR;

    Function fn;
    fn.name = "picjump";
    fn.address = 0x5000;
    fn.entry = 0;
    {
        Terminator t;
        t.kind = TermKind::IndirectJump;
        t.targetExpr = Expr::makeReg(rv::T2);
        t.insnAddr = 0x5010;
        fn.blocks.push_back(mkBlock(
            0, 0x5000,
            {loadTo(rv::T1, tableAddr(0x1090, maskIdx(rv::A0, 3))),
             Stmt::makeAssign(
                 rv::T2,
                 Expr::makeBin(BinOp::Add, Expr::makeImm(0x1000),
                               Expr::makeReg(rv::T1)))},
            t, {}));
    }

    const IrPathSites sites = resolveIndirectTargets(fn, elf);
    const IrPathSite* site = onlySite(sites);
    CHECK(site != nullptr);
    if (!site) return;
    CHECK(site->kind == IrPathSite::Kind::Jump);
    expectTargets(*site, {0x1010, 0x1020, 0x1030, 0x1040});
}

void testRejects() {
    const char* path = "dc_test_irpathemu_e.elf";
    {
        std::vector<uint8_t> bytes(0x140, 0);
        const auto put32 = [&](size_t off, uint32_t v) {
            for (int i = 0; i < 4; ++i)
                bytes[off + i] = static_cast<uint8_t>(v >> (8 * i));
        };
        put32(0x80, 0x1010);
        put32(0x84, 0x1020);
        put32(0x88, 0x1030);
        put32(0x8c, 0x1040);
        // OOB table @0x1130: mask-8 index reads past the image end.
        put32(0x130, 0x1010);
        put32(0x134, 0x1020);
        put32(0x138, 0x1030);
        put32(0x13c, 0x1040);
        std::ofstream out(path, std::ios::binary);
        out.write(reinterpret_cast<const char*>(bytes.data()),
                  static_cast<std::streamsize>(bytes.size()));
    }
    auto elfR = ElfFile::loadRaw(path, 0x1000);
    std::remove(path);
    CHECK(elfR.has_value());
    if (!elfR) return;
    auto& elf = *elfR;

    const auto oneBlockCall = [](std::vector<Stmt> stmts) {
        Function fn;
        fn.name = "reject";
        fn.address = 0x5000;
        fn.entry = 0;
        fn.blocks.push_back(mkBlock(0, 0x5000, std::move(stmts),
                                     retTerm(), {}));
        return fn;
    };

    {   // Unproven index: no mask, no guard, no env set.
        Function fn = oneBlockCall(
            {loadTo(rv::T1, tableAddr(0x1080, Expr::makeReg(rv::A1))),
             callReg(rv::T1)});
        CHECK(resolveIndirectTargets(fn, elf).empty());
    }
    {   // OOB slot: `a0 & 7` proves 8 slots but the table at 0x1130 has
        // only 4 readable words — all-or-nothing rejects the site.
        Function fn = oneBlockCall(
            {loadTo(rv::T1, tableAddr(0x1130, maskIdx(rv::A0, 7))),
             callReg(rv::T1)});
        CHECK(resolveIndirectTargets(fn, elf).empty());
    }
    {   // Candidate cap: `a0 & 1023` proves 1024 slots > 256.
        Function fn = oneBlockCall(
            {loadTo(rv::T1, tableAddr(0x1080, maskIdx(rv::A0, 1023))),
             callReg(rv::T1)});
        CHECK(resolveIndirectTargets(fn, elf).empty());
    }
    {   // Conflicting dominating guards: `a0 <u 2` and `a0 >u 5` both
        // forced toward the dispatch intersect to the empty range.
        Function fn;
        fn.name = "conflict";
        fn.address = 0x5000;
        fn.entry = 0;
        fn.blocks.push_back(mkBlock(
            0, 0x5000, {},
            condTerm(BinOp::LtU, rv::A0, 2, 0x5010, 0x5030), {1, 3}));
        fn.blocks.push_back(mkBlock(
            1, 0x5010, {},
            condTerm(BinOp::GtU, rv::A0, 5, 0x5020, 0x5040), {2, 4}));
        fn.blocks.push_back(mkBlock(
            2, 0x5020,
            {loadTo(rv::T1, tableAddr(0x1080, Expr::makeReg(rv::A0))),
             callReg(rv::T1)},
            retTerm(), {}));
        fn.blocks.push_back(mkBlock(3, 0x5030, {}, retTerm(), {}));
        fn.blocks.push_back(mkBlock(4, 0x5040, {}, retTerm(), {}));
        CHECK(resolveIndirectTargets(fn, elf).empty());
    }
    {   // Non-executable slots: the zero-filled tail at 0x1110 resolves
        // every slot to address 0 — not executable, so the whole site
        // is dropped rather than reported partially.
        Function fn = oneBlockCall(
            {loadTo(rv::T1, tableAddr(0x1110, maskIdx(rv::A0, 3))),
             callReg(rv::T1)});
        CHECK(resolveIndirectTargets(fn, elf).empty());
    }
}

}  // namespace

int main() {
    testGuardBoundedCall();
    testMergedCaseSetJump();
    testTwoLevelTable();
    testPicOffsetJump();
    testRejects();
    if (failures == 0) {
        std::printf("dc_ir_path_emu_tests: all checks passed\n");
        return 0;
    }
    std::fprintf(stderr, "dc_ir_path_emu_tests: %d check(s) failed\n",
                 failures);
    return 1;
}
