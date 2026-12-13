// Standalone IrPathEmulator tests (src/ir_path_emu.cpp): guard-range-bounded
// table indices, env-merged non-contiguous case sets, two-level tables,
// PIC offset tables, and the all-or-nothing reject cases. Built as its own
// executable (dc_ir_path_emu_tests).

#include "dc/elf.hpp"
#include "dc/image.hpp"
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

Terminator condExprTerm(ExprPtr cond, uint32_t target, uint32_t fall) {
    Terminator t;
    t.kind = TermKind::CondJump;
    t.cond = std::move(cond);
    t.target = target;
    t.fallthrough = fall;
    return t;
}

Terminator condTerm(BinOp op, uint32_t reg, int64_t imm, uint32_t target,
                    uint32_t fall) {
    return condExprTerm(
        Expr::makeBin(op, Expr::makeReg(reg), Expr::makeImm(imm)),
        target, fall);
}

ExprPtr tableAddr(uint32_t base, const ExprPtr& idx) {
    return Expr::makeBin(BinOp::Add, Expr::makeImm(static_cast<int64_t>(base)),
                         Expr::makeBin(BinOp::Shl, idx, Expr::makeImm(2)));
}

ExprPtr tableAddrWidth(uint32_t base, const ExprPtr& idx, unsigned bytes) {
    unsigned shift = bytes == 8 ? 3 : bytes == 4 ? 2 : bytes == 2 ? 1 : 0;
    return Expr::makeBin(BinOp::Add, Expr::makeImm(static_cast<int64_t>(base)),
                         Expr::makeBin(BinOp::Shl, idx,
                                       Expr::makeImm(shift)));
}

ExprPtr maskIdx(uint32_t reg, int64_t m) {
    return Expr::makeBin(BinOp::And, Expr::makeReg(reg), Expr::makeImm(m));
}

Stmt loadTo(uint32_t dst, const ExprPtr& addr) {
    return Stmt::makeAssign(dst, Expr::makeLoad(addr, 4, true));
}

Stmt loadToWidth(uint32_t dst, const ExprPtr& addr, unsigned bytes) {
    return Stmt::makeAssign(dst, Expr::makeLoad(addr, bytes, true));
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

void testGuardBoundedCallX64WordTable() {
    // Same guard-chain proof through an architecture-word-sized x64 table:
    //   if (rdi <u 4) dispatch else return;
    //   dispatch: rax = *(0x1080 + rdi*8); call rax;
    // Absolute function-pointer tables on 64-bit targets use 8-byte
    // slots, unlike the RV32 word-table form.
    const char* path = "dc_test_irpathemu_x64.elf";
    {
        std::vector<uint8_t> bytes(0x140, 0);
        const auto put64 = [&](size_t off, uint64_t v) {
            for (int i = 0; i < 8; ++i)
                bytes[off + i] = static_cast<uint8_t>(v >> (8 * i));
        };
        put64(0x80, 0x1010);
        put64(0x88, 0x1020);
        put64(0x90, 0x1030);
        put64(0x98, 0x1040);
        std::ofstream out(path, std::ios::binary);
        out.write(reinterpret_cast<const char*>(bytes.data()),
                  static_cast<std::streamsize>(bytes.size()));
    }
    auto elfR = ElfFile::loadRaw(path, 0x1000);
    std::remove(path);
    CHECK(elfR.has_value());
    if (!elfR) return;
    auto& elf = *elfR;

    constexpr uint32_t xRax = 1;
    constexpr uint32_t xRdi = 8;
    Function fn;
    fn.name = "guardcall64";
    fn.address = 0x5000;
    fn.entry = 0;
    fn.blocks.push_back(mkBlock(
        0, 0x5000, {},
        condTerm(BinOp::LtU, xRdi, 4, 0x5010, 0x5020), {1, 2}));
    fn.blocks.push_back(mkBlock(
        1, 0x5010,
        {loadToWidth(xRax, tableAddrWidth(0x1080, Expr::makeReg(xRdi), 8), 8),
         callReg(xRax, 0x5018)},
        retTerm(), {}));
    fn.blocks.push_back(mkBlock(2, 0x5020, {}, retTerm(), {}));

    const IrPathSites sites = resolveIndirectTargets(fn, elf, x64Arch());
    const IrPathSite* site = onlySite(sites);
    CHECK(site != nullptr);
    if (!site) return;
    CHECK(site->kind == IrPathSite::Kind::Call);
    expectTargets(*site, {0x1010, 0x1020, 0x1030, 0x1040});
    CHECK(site->indexed.size() == 4);

    Function fn2 = fn;
    IndirectCallTargets multi;
    resolveIndirectCallTargets(fn2, elf, &multi, x64Arch());
    CHECK(multi.size() == 1);
    if (!multi.empty()) {
        CHECK(multi.begin()->second ==
              std::vector<Addr>({0x1010, 0x1020, 0x1030, 0x1040}));
    }
}

void testGuardChainFormsAndFreshness() {
    // Positive guard forms required for table-mediated calls: signed chains,
    // unsigned lower/upper chains, disjoint DNF ranges, and negated
    // comparisons. The final case is negative: rewriting the index register
    // after the guard must invalidate the proof.
    const char* path = "dc_test_irpathemu_forms.elf";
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

    const auto dispatchStmts = [] {
        return std::vector<Stmt>{
            loadTo(rv::T1, tableAddr(0x1080, Expr::makeReg(rv::A0))),
            callReg(rv::T1)};
    };
    const auto expectSite = [&](const Function& fn,
                                std::vector<Addr> want) {
        const IrPathSites sites = resolveIndirectTargets(fn, elf);
        const IrPathSite* site = onlySite(sites);
        CHECK(site != nullptr);
        if (site) expectTargets(*site, std::move(want));
    };

    {   // Signed chain: 0 <= a0 < 4 (signed comparisons).
        Function fn;
        fn.name = "signedchain";
        fn.address = 0x5000;
        fn.entry = 0;
        fn.blocks.push_back(mkBlock(
            0, 0x5000, {},
            condTerm(BinOp::Ge, rv::A0, 0, 0x5010, 0x5040), {1, 3}));
        fn.blocks.push_back(mkBlock(
            1, 0x5010, {},
            condTerm(BinOp::Lt, rv::A0, 4, 0x5020, 0x5040), {2, 3}));
        fn.blocks.push_back(mkBlock(2, 0x5020, dispatchStmts(), retTerm(), {}));
        fn.blocks.push_back(mkBlock(3, 0x5040, {}, retTerm(), {}));
        expectSite(fn, {0x1010, 0x1020, 0x1030, 0x1040});
    }
    {   // Unsigned lower+upper chain: 2 <=u a0 <=u 3.
        Function fn;
        fn.name = "unsignedwindow";
        fn.address = 0x5000;
        fn.entry = 0;
        fn.blocks.push_back(mkBlock(
            0, 0x5000, {},
            condTerm(BinOp::GeU, rv::A0, 2, 0x5010, 0x5040), {1, 3}));
        fn.blocks.push_back(mkBlock(
            1, 0x5010, {},
            condTerm(BinOp::LeU, rv::A0, 3, 0x5020, 0x5040), {2, 3}));
        fn.blocks.push_back(mkBlock(2, 0x5020, dispatchStmts(), retTerm(), {}));
        fn.blocks.push_back(mkBlock(3, 0x5040, {}, retTerm(), {}));
        expectSite(fn, {0x1030, 0x1040});
    }
    {   // Disjoint unsigned ranges plus an upper bound:
        //   (a0 <=u 1 || a0 >=u 3) && a0 <=u 3  =>  {0,1,3}.
        const ExprPtr inLowOrHigh = Expr::makeBin(
            BinOp::Or,
            Expr::makeBin(BinOp::LeU, Expr::makeReg(rv::A0), Expr::makeImm(1)),
            Expr::makeBin(BinOp::GeU, Expr::makeReg(rv::A0), Expr::makeImm(3)));
        Function fn;
        fn.name = "disjointranges";
        fn.address = 0x5000;
        fn.entry = 0;
        fn.blocks.push_back(mkBlock(
            0, 0x5000, {},
            condExprTerm(inLowOrHigh, 0x5010, 0x5040), {1, 3}));
        fn.blocks.push_back(mkBlock(
            1, 0x5010, {},
            condTerm(BinOp::LeU, rv::A0, 3, 0x5020, 0x5040), {2, 3}));
        fn.blocks.push_back(mkBlock(2, 0x5020, dispatchStmts(), retTerm(), {}));
        fn.blocks.push_back(mkBlock(3, 0x5040, {}, retTerm(), {}));
        expectSite(fn, {0x1010, 0x1020, 0x1040});
    }
    {   // Negated comparison: !(a0 >u 3) is equivalent to a0 <=u 3.
        const ExprPtr negated = Expr::makeUn(
            UnOp::LogNot,
            Expr::makeBin(BinOp::GtU, Expr::makeReg(rv::A0), Expr::makeImm(3)));
        Function fn;
        fn.name = "negatedguard";
        fn.address = 0x5000;
        fn.entry = 0;
        fn.blocks.push_back(mkBlock(
            0, 0x5000, {},
            condExprTerm(negated, 0x5010, 0x5020), {1, 2}));
        fn.blocks.push_back(mkBlock(1, 0x5010, dispatchStmts(), retTerm(), {}));
        fn.blocks.push_back(mkBlock(2, 0x5020, {}, retTerm(), {}));
        expectSite(fn, {0x1010, 0x1020, 0x1030, 0x1040});
    }
    {   // Freshness negative: redefining a0 after the dominating guard
        // invalidates the measured range, even though the same leaf register
        // still occurs in the table index.
        Function fn;
        fn.name = "clobberedindex";
        fn.address = 0x5000;
        fn.entry = 0;
        fn.blocks.push_back(mkBlock(
            0, 0x5000, {},
            condTerm(BinOp::LtU, rv::A0, 4, 0x5010, 0x5020), {1, 2}));
        fn.blocks.push_back(mkBlock(
            1, 0x5010,
            {Stmt::makeAssign(
                 rv::A0,
                 Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0),
                               Expr::makeImm(8))),
             loadTo(rv::T1, tableAddr(0x1080, Expr::makeReg(rv::A0))),
             callReg(rv::T1)},
            retTerm(), {}));
        fn.blocks.push_back(mkBlock(2, 0x5020, {}, retTerm(), {}));
        CHECK(resolveIndirectTargets(fn, elf).empty());
    }
}

void testX64CmpZeroExtensionGuard() {
    // Final x64 compare shape: `cmp edi,3; ja` becomes the unsigned
    // boolean decomposition `(edi <u 3) || ((edi - 3) == 0)`, while the
    // qword table index is zext64(edi). The proof must see through the
    // no-op zero extension and decode the subtraction-equality edge so
    // slot 3 is not omitted.
    const char* path = "dc_test_irpathemu_x64cmp.elf";
    {
        std::vector<uint8_t> bytes(0x140, 0);
        const auto put64 = [&](size_t off, uint64_t v) {
            for (int i = 0; i < 8; ++i)
                bytes[off + i] = static_cast<uint8_t>(v >> (8 * i));
        };
        put64(0x80, 0x1010);
        put64(0x88, 0x1020);
        put64(0x90, 0x1030);
        put64(0x98, 0x1040);
        std::ofstream out(path, std::ios::binary);
        out.write(reinterpret_cast<const char*>(bytes.data()),
                  static_cast<std::streamsize>(bytes.size()));
    }
    auto elfR = ElfFile::loadRaw(path, 0x1000);
    std::remove(path);
    CHECK(elfR.has_value());
    if (!elfR) return;
    auto& elf = *elfR;

    constexpr uint32_t xRax = 1;
    constexpr uint32_t xRdi = 8;
    const ExprPtr edi = Expr::makeExtract(Expr::makeReg(xRdi), 0, 32);
    const ExprPtr idx64 = Expr::makeZeroExt(edi, 64);
    const ExprPtr below =
        Expr::makeBin(BinOp::LtU, edi, Expr::makeImm(3));
    const ExprPtr diffZero = Expr::makeBin(
        BinOp::Eq,
        Expr::makeExtract(
            Expr::makeBin(BinOp::Sub, edi, Expr::makeImm(3)), 0, 32),
        Expr::makeImm(0));
    const ExprPtr unsignedBelowOrEqual =
        Expr::makeBin(BinOp::Or, below, diffZero);
    const ExprPtr above =
        Expr::makeBin(BinOp::Eq, unsignedBelowOrEqual, Expr::makeImm(0));

    Function fn;
    fn.name = "x64cmpguard";
    fn.address = 0x5000;
    fn.entry = 0;
    fn.blocks.push_back(mkBlock(0, 0x5000, {},
                                condExprTerm(above, 0x5020, 0x5010),
                                {2, 1}));
    fn.blocks.push_back(mkBlock(
        1, 0x5010,
        {loadToWidth(xRax, tableAddrWidth(0x1080, idx64, 8), 8),
         callReg(xRax, 0x5018)},
        retTerm(), {}));
    fn.blocks.push_back(mkBlock(2, 0x5020, {}, retTerm(), {}));

    const IrPathSites sites = resolveIndirectTargets(fn, elf, x64Arch());
    const IrPathSite* site = onlySite(sites);
    CHECK(site != nullptr);
    if (!site) return;
    expectTargets(*site, {0x1010, 0x1020, 0x1030, 0x1040});
    CHECK(site->indexed.size() == 4);

    // Signed-index form (`movslq`): the same small unsigned guard proves
    // the sign extension is non-negative, so it is the identity on every
    // enumerable slot. This is the shape x64 emits for a signed table
    // index after `movslq %edi,%rax`.
    Function signedFn;
    signedFn.name = "x64signedcmpguard";
    signedFn.address = 0x5000;
    signedFn.entry = 0;
    const ExprPtr belowRaw = Expr::makeBin(
        BinOp::LtU, Expr::makeReg(xRdi), Expr::makeImm(3));
    const ExprPtr diffZeroRaw = Expr::makeBin(
        BinOp::Eq,
        Expr::makeExtract(
            Expr::makeBin(BinOp::Sub, Expr::makeReg(xRdi),
                          Expr::makeImm(3)), 0, 32),
        Expr::makeImm(0));
    const ExprPtr aboveRaw = Expr::makeBin(
        BinOp::Eq, Expr::makeBin(BinOp::Or, belowRaw, diffZeroRaw),
        Expr::makeImm(0));
    signedFn.blocks.push_back(mkBlock(0, 0x5000, {},
                                      condExprTerm(aboveRaw, 0x5020, 0x5010),
                                      {2, 1}));
    const ExprPtr signedIdx =
        Expr::makeSignExt(Expr::makeReg(xRdi), 64, 32);
    signedFn.blocks.push_back(mkBlock(
        1, 0x5010,
        {loadToWidth(xRax, tableAddrWidth(0x1080, signedIdx, 8), 8),
         callReg(xRax, 0x5018)},
        retTerm(), {}));
    signedFn.blocks.push_back(mkBlock(2, 0x5020, {}, retTerm(), {}));
    const IrPathSites signedSites =
        resolveIndirectTargets(signedFn, elf, x64Arch());
    const IrPathSite* signedSite = onlySite(signedSites);
    CHECK(signedSite != nullptr);
    if (signedSite) {
        expectTargets(*signedSite, {0x1010, 0x1020, 0x1030, 0x1040});
        CHECK(signedSite->indexed.size() == 4);
    }

    // Integration: the indirect-call rewrite pass consumes the same
    // path-emulator proof for the realistic cmp/subtraction-equality shape.
    Function integrated = signedFn;
    IndirectCallTargets integratedMulti;
    resolveIndirectCallTargets(integrated, elf, &integratedMulti, x64Arch());
    CHECK(integratedMulti.size() == 1);
    if (!integratedMulti.empty()) {
        CHECK(integratedMulti.begin()->second ==
              std::vector<Addr>({0x1010, 0x1020, 0x1030, 0x1040}));
    }

    // Soundness negative on a 64-bit index domain: equality to an index
    // outside the uint32 slot-proof domain must not truncate to slot 0.
    Function highFn;
    highFn.name = "x64highpoint";
    highFn.address = 0x5000;
    highFn.entry = 0;
    const ExprPtr highEq = Expr::makeBin(
        BinOp::Eq, Expr::makeReg(xRdi), Expr::makeImm(0x100000000ll));
    highFn.blocks.push_back(mkBlock(0, 0x5000, {},
                                    condExprTerm(highEq, 0x5010, 0x5020),
                                    {1, 2}));
    highFn.blocks.push_back(mkBlock(
        1, 0x5010,
        {loadToWidth(xRax,
                     tableAddrWidth(0x1080, Expr::makeReg(xRdi), 8), 8),
         callReg(xRax)},
        retTerm(), {}));
    highFn.blocks.push_back(mkBlock(2, 0x5020, {}, retTerm(), {}));
    CHECK(resolveIndirectTargets(highFn, elf, x64Arch()).empty());
}


void testX64RawFlagGuardPipelineSequence() {
    // Pipeline-composition regression: RAW x64 IR keeps the cmp results
    // in flag pseudo-registers, so the guard terminator reads
    // `(cf | zf) == 0` with the comparison expressions in same-block
    // assigns. resolveIndirectCallTargets cannot parse that shape
    // directly; after simplifyFunction copy-propagates the flag defs
    // into the terminator, the rerun resolves the table — the sequence
    // the build pipelines now rely on.
    const char* path = "dc_test_irpathemu_x64raw.elf";
    {
        std::vector<uint8_t> bytes(0x140, 0);
        const auto put64 = [&](size_t off, uint64_t v) {
            for (int i = 0; i < 8; ++i)
                bytes[off + i] = static_cast<uint8_t>(v >> (8 * i));
        };
        put64(0x80, 0x1010);
        put64(0x88, 0x1020);
        put64(0x90, 0x1030);
        put64(0x98, 0x1040);
        std::ofstream out(path, std::ios::binary);
        out.write(reinterpret_cast<const char*>(bytes.data()),
                  static_cast<std::streamsize>(bytes.size()));
    }
    auto elfR = ElfFile::loadRaw(path, 0x1000);
    std::remove(path);
    CHECK(elfR.has_value());
    if (!elfR) return;
    auto& elf = *elfR;

    constexpr uint32_t xRax = 1;
    constexpr uint32_t xRdi = 8;
    constexpr uint32_t xCf = 0x600;   // x64 flag pseudo-regs (kFlagCF/ZF)
    constexpr uint32_t xZf = 0x601;
    const ExprPtr edi32 =
        Expr::makeZeroExt(Expr::makeExtract(Expr::makeReg(xRdi), 0, 32), 64);
    // ja out_of_range  <=>  (cf | zf) == 0 with cf = edi <u 3 borrow and
    // zf = (edi - 3) == 0 — the lifter's w<64 flag shapes.
    const ExprPtr cfVal =
        Expr::makeBin(BinOp::LtU, edi32, Expr::makeImm(3));
    const ExprPtr zfVal = Expr::makeBin(
        BinOp::Eq,
        Expr::makeExtract(
            Expr::makeBin(BinOp::Sub, edi32, Expr::makeImm(3)), 0, 32),
        Expr::makeImm(0));
    const ExprPtr guard = Expr::makeBin(
        BinOp::Eq,
        Expr::makeBin(BinOp::Or, Expr::makeReg(xCf), Expr::makeReg(xZf)),
        Expr::makeImm(0));

    Function fn;
    fn.name = "x64rawflags";
    fn.address = 0x5000;
    fn.entry = 0;
    fn.blocks.push_back(mkBlock(
        0, 0x5000,
        {Stmt::makeAssign(xCf, cfVal), Stmt::makeAssign(xZf, zfVal)},
        condExprTerm(guard, 0x5020, 0x5010), {2, 1}));
    fn.blocks.push_back(mkBlock(
        1, 0x5010,
        {loadToWidth(xRax,
                     tableAddrWidth(0x1080, edi32, 8), 8),
         callReg(xRax, 0x5018)},
        retTerm(), {}));
    fn.blocks.push_back(mkBlock(2, 0x5020, {}, retTerm(), {}));

    // Raw shape: unsubstituted flag reads do not parse as bounds.
    {
        Function raw = fn;
        IndirectCallTargets rawMulti;
        resolveIndirectCallTargets(raw, elf, &rawMulti, x64Arch());
        CHECK(rawMulti.empty());
    }

    // The pipeline composition: simplify propagates the flag defs into
    // the terminator, after which the rerun resolves the full set.
    Function simplified = fn;
    simplifyFunction(simplified, x64Arch());
    IndirectCallTargets multi;
    resolveIndirectCallTargets(simplified, elf, &multi, x64Arch());
    CHECK(multi.size() == 1);
    if (!multi.empty()) {
        CHECK(multi.begin()->second ==
              std::vector<Addr>({0x1010, 0x1020, 0x1030, 0x1040}));
    }
    const IrPathSites sites = resolveIndirectTargets(simplified, elf, x64Arch());
    CHECK(onlySite(sites) != nullptr);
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

// ---------------------------------------------------------------------------
// Memory-aware indirect resolution: read-only image constants and the
// mutable store-tracking slot model.
// ---------------------------------------------------------------------------

// Three-region image: RX .text at 0x1000 (targets live at 0x1010..0x1040),
// R-only .rodata at 0x2000 carrying `ro` bytes, RW .data at 0x3000.
BinaryImage makeMemImage(const std::vector<uint8_t>& ro) {
    BinaryImage img;
    img.setArch(ArchId::RV32);
    img.setImageBase(0x1000);
    img.entryPoints.push_back(0x1000);
    const auto addRegion = [&](Addr at, const char* name, size_t size,
                               Perm perms, const std::vector<uint8_t>* bytes) {
        std::vector<uint8_t> zero;
        const std::vector<uint8_t>* data = bytes;
        if (!data) {
            zero.assign(size, 0);
            data = &zero;
        } else {
            size = data->size();
        }
        ImageSegment seg;
        seg.vaddr = at;
        seg.memsz = size;
        seg.filesz = size;
        seg.perms = perms;
        seg.space = AddrSpace::Ram;
        img.addSegment(seg, std::span<const uint8_t>(data->data(), size));
        ImageSection sec;
        sec.name = name;
        sec.addr = at;
        sec.size = size;
        sec.perms = perms;
        sec.fileBacked = true;
        img.sections.push_back(sec);
    };
    addRegion(0x1000, ".text", 0x100, Perm::Read | Perm::Exec, nullptr);
    addRegion(0x2000, ".rodata", ro.size(), Perm::Read, &ro);
    addRegion(0x3000, ".data", 0x100, Perm::Read | Perm::Write, nullptr);
    return img;
}

std::vector<uint8_t> le32bytes(std::initializer_list<uint32_t> vals) {
    std::vector<uint8_t> out;
    for (uint32_t v : vals)
        for (int i = 0; i < 4; ++i)
            out.push_back(static_cast<uint8_t>(v >> (8 * i)));
    return out;
}

ExprPtr immAddr(uint32_t a) { return Expr::makeImm(static_cast<int64_t>(a)); }

void testReadOnlyConstantIndirectCall() {
    // t1 = *(0x2000); call t1 — the classic constant-global indirect call.
    // The .rodata bytes hold 0x1010 (inside .text): the image bytes are
    // immutable, so the load folds to a singleton.
    BinaryImage img = makeMemImage(le32bytes({0x1010}));
    ImageProgramView view(img);

    Function fn;
    fn.name = "rocall";
    fn.address = 0x5000;
    fn.entry = 0;
    fn.blocks.push_back(mkBlock(
        0, 0x5000,
        {loadTo(rv::T1, immAddr(0x2000)), callReg(rv::T1, 0x5008)},
        retTerm(), {}));
    const IrPathSites sites = resolveIndirectTargets(fn, view);
    const IrPathSite* site = onlySite(sites);
    CHECK(site != nullptr);
    if (site) expectTargets(*site, {0x1010});
}

void testWritableMemoryNotFolded() {
    // Negative control: the same load from WRITABLE memory must stay
    // unresolved — the pre-entry content of mutable memory is unknown.
    BinaryImage img;
    img.setArch(ArchId::RV32);
    img.setImageBase(0x1000);
    img.entryPoints.push_back(0x1000);
    const auto addRegion = [&](Addr at, const char* name,
                               const std::vector<uint8_t>& bytes, Perm perms) {
        ImageSegment seg;
        seg.vaddr = at;
        seg.memsz = bytes.size();
        seg.filesz = bytes.size();
        seg.perms = perms;
        seg.space = AddrSpace::Ram;
        img.addSegment(seg,
                       std::span<const uint8_t>(bytes.data(), bytes.size()));
        ImageSection sec;
        sec.name = name;
        sec.addr = at;
        sec.size = bytes.size();
        sec.perms = perms;
        sec.fileBacked = true;
        img.sections.push_back(sec);
    };
    addRegion(0x1000, ".text", std::vector<uint8_t>(0x100, 0),
              Perm::Read | Perm::Exec);
    addRegion(0x2000, ".data", le32bytes({0x1010}),
              Perm::Read | Perm::Write);
    ImageProgramView view(img);

    Function fn;
    fn.name = "wcall";
    fn.address = 0x5000;
    fn.entry = 0;
    fn.blocks.push_back(mkBlock(
        0, 0x5000,
        {loadTo(rv::T1, immAddr(0x2000)), callReg(rv::T1, 0x5008)},
        retTerm(), {}));
    CHECK(resolveIndirectTargets(fn, view).empty());
}

void testStoreLoadMemoryFlow() {
    // store *(0x3000) = 0x1010; t1 = *(0x3000); call t1 — the tracked slot
    // resolves the reload even though 0x3000 is writable memory.
    BinaryImage img = makeMemImage(le32bytes({0}));
    ImageProgramView view(img);

    Function fn;
    fn.name = "memflow";
    fn.address = 0x5000;
    fn.entry = 0;
    fn.blocks.push_back(mkBlock(
        0, 0x5000,
        {Stmt::makeStore(immAddr(0x3000), Expr::makeImm(0x1010), 4),
         loadTo(rv::T1, immAddr(0x3000)), callReg(rv::T1, 0x5010)},
        retTerm(), {}));
    const IrPathSites sites = resolveIndirectTargets(fn, view);
    const IrPathSite* site = onlySite(sites);
    CHECK(site != nullptr);
    if (site) expectTargets(*site, {0x1010});
}

void testMemoryKillRules() {
    BinaryImage img = makeMemImage(le32bytes({0}));
    ImageProgramView view(img);
    const auto build = [&](std::vector<Stmt> stmts) {
        stmts.push_back(loadTo(rv::T1, immAddr(0x3000)));
        stmts.push_back(callReg(rv::T1, 0x5100));
        Function fn;
        fn.name = "killtest";
        fn.address = 0x5000;
        fn.entry = 0;
        fn.blocks.push_back(
            mkBlock(0, 0x5000, std::move(stmts), retTerm(), {}));
        return fn;
    };
    // Killed by an intervening call (the callee may write memory).
    {
        Function fn = build({
            Stmt::makeStore(immAddr(0x3000), Expr::makeImm(0x1010), 4),
            Stmt::makeCall(Expr::makeImm(0x1020), {}),
        });
        CHECK(resolveIndirectTargets(fn, view).empty());
    }
    // Killed by a store through an unknown address.
    {
        Function fn = build({
            Stmt::makeStore(immAddr(0x3000), Expr::makeImm(0x1010), 4),
            Stmt::makeStore(Expr::makeReg(rv::A0), Expr::makeImm(0), 4),
        });
        CHECK(resolveIndirectTargets(fn, view).empty());
    }
    // Killed by an overlapping partial rewrite.
    {
        Function fn = build({
            Stmt::makeStore(immAddr(0x3000), Expr::makeImm(0x1010), 4),
            Stmt::makeStore(immAddr(0x3002), Expr::makeImm(0), 4),
        });
        CHECK(resolveIndirectTargets(fn, view).empty());
    }
    // Non-overlapping stores do NOT disturb the slot.
    {
        Function fn = build({
            Stmt::makeStore(immAddr(0x3000), Expr::makeImm(0x1010), 4),
            Stmt::makeStore(immAddr(0x3008), Expr::makeImm(0), 4),
        });
        const IrPathSites sites = resolveIndirectTargets(fn, view);
        const IrPathSite* site = onlySite(sites);
        CHECK(site != nullptr);
        if (site) expectTargets(*site, {0x1010});
    }
}

void testMemoryMergeUnion() {
    // Branchy write: one path stores 0x1010, the other 0x1020 — at the
    // join the slot's may-set unions and the indirect call proves both.
    BinaryImage img = makeMemImage(le32bytes({0}));
    ImageProgramView view(img);

    Function fn;
    fn.name = "memmerge";
    fn.address = 0x5000;
    fn.entry = 0;
    fn.blocks.push_back(mkBlock(
        0, 0x5000, {},
        condTerm(BinOp::Eq, rv::A0, 0, 0x5010, 0x5020), {1, 2}));
    fn.blocks.push_back(mkBlock(
        1, 0x5010,
        {Stmt::makeStore(immAddr(0x3000), Expr::makeImm(0x1010), 4)},
        jumpTerm(0x5030), {3}));
    fn.blocks.push_back(mkBlock(
        2, 0x5020,
        {Stmt::makeStore(immAddr(0x3000), Expr::makeImm(0x1020), 4)},
        jumpTerm(0x5030), {3}));
    fn.blocks.push_back(mkBlock(
        3, 0x5030,
        {loadTo(rv::T1, immAddr(0x3000)), callReg(rv::T1, 0x5038)},
        retTerm(), {}));
    const IrPathSites sites = resolveIndirectTargets(fn, view);
    const IrPathSite* site = onlySite(sites);
    CHECK(site != nullptr);
    if (site) expectTargets(*site, {0x1010, 0x1020});

    // Written on only one path: the join cannot know the other path's
    // memory content, so the slot drops and the call stays unresolved.
    Function fn2 = fn;
    fn2.blocks[1].stmts.clear();
    CHECK(resolveIndirectTargets(fn2, view).empty());
}

void testIndexThroughMemory() {
    // Index value through memory: store idx=2, reload, use as a table
    // index into the .rodata table at 0x2000 — entries 0x1010..0x1040.
    BinaryImage img =
        makeMemImage(le32bytes({0x1010, 0x1020, 0x1030, 0x1040}));
    ImageProgramView view(img);

    Function fn;
    fn.name = "memidx";
    fn.address = 0x5000;
    fn.entry = 0;
    fn.blocks.push_back(mkBlock(
        0, 0x5000,
        {Stmt::makeStore(immAddr(0x3000), Expr::makeImm(2), 4),
         loadTo(rv::T0, immAddr(0x3000)),
         loadTo(rv::T1, tableAddr(0x2000, Expr::makeReg(rv::T0))),
         callReg(rv::T1, 0x5018)},
        retTerm(), {}));
    const IrPathSites sites = resolveIndirectTargets(fn, view);
    const IrPathSite* site = onlySite(sites);
    CHECK(site != nullptr);
    if (site) expectTargets(*site, {0x1030});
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
    testGuardBoundedCallX64WordTable();
    testGuardChainFormsAndFreshness();
    testX64CmpZeroExtensionGuard();
    testX64RawFlagGuardPipelineSequence();
    testMergedCaseSetJump();
    testTwoLevelTable();
    testPicOffsetJump();
    testReadOnlyConstantIndirectCall();
    testWritableMemoryNotFolded();
    testStoreLoadMemoryFlow();
    testMemoryKillRules();
    testMemoryMergeUnion();
    testIndexThroughMemory();
    testRejects();
    if (failures == 0) {
        std::printf("dc_ir_path_emu_tests: all checks passed\n");
        return 0;
    }
    std::fprintf(stderr, "dc_ir_path_emu_tests: %d check(s) failed\n",
                 failures);
    return 1;
}
