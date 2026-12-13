// Indirect-call target-set resolution + emitter display tests:
// resolveIndirectTargets Call sites (src/ir_path_emu.cpp — env value
// sets, `x & m` mask bounds, and dominating CondJump guard ranges)
// annotated onto Stmt::callTargets by annotateIndirectCallTargets
// (src/emit/emit_recover.cpp) and rendered as `/* targets: ... */`
// comments by stmtText (src/emit/emit_print.cpp). Built as its own
// executable (dc_icall_resolve_tests).

#include "dc/elf.hpp"
#include "dc/emit.hpp"
#include "dc/image.hpp"
#include "dc/ir.hpp"
#include "dc/ir_path_emu.hpp"
#include "dc/vtable.hpp"

#include <cstdint>
#include <cstdio>
#include <fstream>
#include <string>
#include <utility>
#include <vector>

namespace dc {
// Defined in src/emit/emit_recover.cpp (emit-internal, not public API).
// Declared here so the v3 tests can inspect Stmt::vcallTargets directly
// instead of only the emitted `/* vcall: */` spelling.
void annotateVtableCalls(Function& fn, const ProgramView& elf,
                         const std::vector<VtableInfo>& vtables,
                         const ArchInfo& arch);
}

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

// Defined in the v3 section below; the v5 hoisted-this tests use them.
const VcallTarget* onlyVcall(const Function& fn);
void annotate(Function& fn, const ProgramView& view,
              const std::vector<VtableInfo>& vts);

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

// ---------------------------------------------------------------------------
// Vtable devirtualization annotation (annotateVtableCalls): a Call whose
// callee register resolves to `*(vptr + slotOff)` where the vptr word is
// read from READ-ONLY image data holding a discovered vtable address
// point must print `/* vcall: A__vfunc1? */`. Hand-built IR + a
// BinaryImage/ImageProgramView with RX .text, R .rodata (vtable + object)
// and RW .data (decoy object with the same vptr bytes).
// ---------------------------------------------------------------------------

void put32(std::vector<uint8_t>& v, size_t off, uint32_t x) {
    for (int i = 0; i < 4; ++i)
        v[off + i] = static_cast<uint8_t>(x >> (8 * i));
}

// RX .text @ 0x1000, R .rodata @ 0x8000, RW .data @ 0x9000.
BinaryImage makeVcallImage() {
    BinaryImage img;
    img.setArch(ArchId::RV32);
    img.setImageBase(0x1000);
    img.entryPoints.push_back(0x1000);
    const auto addSeg = [&](Addr va, Perm perms, const std::vector<uint8_t>& bytes,
                            const char* name) {
        ImageSegment seg;
        seg.vaddr = va;
        seg.memsz = bytes.size();
        seg.filesz = bytes.size();
        seg.perms = perms;
        seg.space = AddrSpace::Ram;
        img.addSegment(seg, std::span<const uint8_t>(bytes.data(), bytes.size()));
        ImageSection sec;
        sec.name = name;
        sec.addr = va;
        sec.size = bytes.size();
        sec.perms = perms;
        sec.fileBacked = true;
        img.sections.push_back(sec);
    };
    std::vector<uint8_t> text(0x100, 0);   // exec range covering 0x1030/0x1040
    std::vector<uint8_t> ro(0x100, 0);
    std::vector<uint8_t> data(0x100, 0);
    put32(ro, 0x000, 0x8040);              // rodata "object" @ 0x8000: vptr
    put32(ro, 0x040, 0x1030);              // vtable slot 0 @ 0x8040
    put32(ro, 0x044, 0x1040);              // vtable slot 1 @ 0x8044
    put32(data, 0x000, 0x8040);            // .data decoy @ 0x9000: same vptr
    addSeg(0x1000, Perm::Read | Perm::Exec, text, ".text");
    addSeg(0x8000, Perm::Read, ro, ".rodata");
    addSeg(0x9000, Perm::Read | Perm::Write, data, ".data");
    return img;
}

std::vector<VtableInfo> makeVtables() {
    VtableInfo vt;
    vt.addressPoint = 0x8040;
    vt.className = "A";
    VtableInfo::Method m0;
    m0.slotAddr = 0x8040;
    m0.slot = 0;
    m0.target = 0x1030;
    m0.heuristic = true;
    VtableInfo::Method m1;
    m1.slotAddr = 0x8044;
    m1.slot = 1;
    m1.target = 0x1040;
    m1.heuristic = true;
    vt.methods = {m0, m1};
    return {vt};
}

// `t0 = *(obj); t1 = *(t0 + 4); call t1` — the classic vtable-slot call
// shape. `objAddr` selects which image word supplies the vptr.
Function vcallFunction(Addr objAddr) {
    Function fn;
    fn.name = "vcallfn";
    fn.address = 0x1000;
    fn.size = 0x40;
    fn.entry = 0;
    fn.blocks.push_back(mkBlock(
        0, 0x1000,
        {loadTo(rv::T0, Expr::makeImm(static_cast<int64_t>(objAddr))),
         loadTo(rv::T1,
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::T0),
                              Expr::makeImm(4))),
         Stmt::makeCall(Expr::makeReg(rv::T1), {Expr::makeReg(rv::A1)})},
        retTerm(), {}));
    return fn;
}

std::string emitWithVtables(Function& fn, const ProgramView& view,
                            const std::vector<VtableInfo>& vts) {
    return emitFunction(fn, view, true, nullptr, nullptr, nullptr, nullptr,
                        nullptr, nullptr, nullptr, nullptr, nullptr,
                        rv32Arch(), nullptr, nullptr, nullptr, nullptr,
                        nullptr, &vts)
        .text;
}

void testVtableCallAnnotation() {
    BinaryImage img = makeVcallImage();
    ImageProgramView view(img);
    const std::vector<VtableInfo> vts = makeVtables();

    Function fn = vcallFunction(0x8000);  // vptr word in read-only .rodata
    const std::string out = emitWithVtables(fn, view, vts);
    CHECK(out.find("vcall:") != std::string::npos);
    CHECK(out.find("A__vfunc1") != std::string::npos);
    // Proven tier: no candidate marker.
    CHECK(out.find("vcall?:") == std::string::npos);
    if (out.find("vcall:") == std::string::npos) {
        std::fprintf(stderr, "--- emitted ---\n%s\n--------------\n",
                     out.c_str());
    }
}

void testVtableCallWritableObjectCandidate() {
    BinaryImage img = makeVcallImage();
    ImageProgramView view(img);
    const std::vector<VtableInfo> vts = makeVtables();

    // Same vptr bytes, but the object word lives in writable .data: a
    // constructor or store could have changed it before the call, so the
    // recovery is only a CANDIDATE — it must print under `vcall?:` and
    // never under the proven `vcall:` tag.
    Function fn = vcallFunction(0x9000);
    const std::string out = emitWithVtables(fn, view, vts);
    CHECK(out.find("vcall?:") != std::string::npos);
    CHECK(out.find("vcall:") == std::string::npos);
    CHECK(out.find("A__vfunc1?") != std::string::npos);
}

void testVtableCallParamThisUnproven() {
    BinaryImage img = makeVcallImage();
    ImageProgramView view(img);
    const std::vector<VtableInfo> vts = makeVtables();

    // vptr loaded through the entry this-pointer (a0): the function is
    // NOT a decoded vtable method target, so there is no class
    // attribution for `this` — must stay unannotated at both tiers.
    Function fn;
    fn.name = "vcallparam";
    fn.address = 0x1000;
    fn.size = 0x40;
    fn.entry = 0;
    fn.blocks.push_back(mkBlock(
        0, 0x1000,
        {loadTo(rv::T0, Expr::makeReg(rv::A0)),
         loadTo(rv::T1,
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::T0),
                              Expr::makeImm(4))),
         Stmt::makeCall(Expr::makeReg(rv::T1), {Expr::makeReg(rv::A1)})},
        retTerm(), {}));
    const std::string out = emitWithVtables(fn, view, vts);
    CHECK(out.find("vcall:") == std::string::npos);
    CHECK(out.find("vcall?:") == std::string::npos);
}

// ---------------------------------------------------------------------------
// This-param attribution (annotateVtableCalls v2): when the function
// itself is a decoded vtable method target (fn.address == a method
// target in the supplied VtableInfo list), `this` provably belongs to
// that class, so `call *(*this + slotOff)` annotates as a CANDIDATE —
// the dynamic type may be a subclass overriding the slot.
// ---------------------------------------------------------------------------

Terminator jumpTerm(uint32_t target) {
    Terminator t;
    t.kind = TermKind::Jump;
    t.target = target;
    return t;
}

// `t0 = *(this); t1 = *(t0 + 4); call t1` in a single block.
Function thisVcallFunction(Addr fnAddr) {
    Function fn;
    fn.name = "thisvcall";
    fn.address = fnAddr;
    fn.size = 0x40;
    fn.entry = 0;
    fn.blocks.push_back(mkBlock(
        0, 0x1000,
        {loadTo(rv::T0, Expr::makeReg(rv::A0)),
         loadTo(rv::T1,
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::T0),
                              Expr::makeImm(4))),
         Stmt::makeCall(Expr::makeReg(rv::T1), {Expr::makeReg(rv::A1)})},
        retTerm(), {}));
    return fn;
}

void testThisParamVcallCandidate() {
    BinaryImage img = makeVcallImage();
    ImageProgramView view(img);
    const std::vector<VtableInfo> vts = makeVtables();

    // fn.address == vtable slot-0 target: this function IS A::vfunc0, so
    // its `this` is an A (or subclass). The slot-1 load must annotate as
    // a candidate — never proven (subclass override is possible).
    Function fn = thisVcallFunction(0x1030);
    const std::string out = emitWithVtables(fn, view, vts);
    CHECK(out.find("vcall?:") != std::string::npos);
    CHECK(out.find("A__vfunc1?") != std::string::npos);
    CHECK(out.find("vcall:") == std::string::npos);
    if (out.find("vcall?:") == std::string::npos) {
        std::fprintf(stderr, "--- emitted ---\n%s\n--------------\n",
                     out.c_str());
    }
}

void testThisParamWrongSlotUnproven() {
    BinaryImage img = makeVcallImage();
    ImageProgramView view(img);
    const std::vector<VtableInfo> vts = makeVtables();

    // Same shape but the slot offset (8) matches no decoded method
    // slot — the vtable has only slots 0 and 1 (offsets 0 and 4).
    Function fn;
    fn.name = "thisvcallbad";
    fn.address = 0x1030;
    fn.size = 0x40;
    fn.entry = 0;
    fn.blocks.push_back(mkBlock(
        0, 0x1000,
        {loadTo(rv::T0, Expr::makeReg(rv::A0)),
         loadTo(rv::T1,
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::T0),
                              Expr::makeImm(8))),
         Stmt::makeCall(Expr::makeReg(rv::T1), {Expr::makeReg(rv::A1)})},
        retTerm(), {}));
    const std::string out = emitWithVtables(fn, view, vts);
    CHECK(out.find("vcall:") == std::string::npos);
    CHECK(out.find("vcall?:") == std::string::npos);
}

void testThisParamClobberedByEarlierCall() {
    BinaryImage img = makeVcallImage();
    ImageProgramView view(img);
    const std::vector<VtableInfo> vts = makeVtables();

    // block0 makes a direct call (clobbers caller-saved a0), then
    // block1 loads the vptr through a0 and dispatches. a0 can no longer
    // be proven to hold `this` — must stay unannotated even though the
    // function is a vtable method.
    Function fn;
    fn.name = "thisvcallclob";
    fn.address = 0x1030;
    fn.size = 0x40;
    fn.entry = 0;
    fn.blocks.push_back(mkBlock(
        0, 0x1000,
        {Stmt::makeCall(Expr::makeImm(0x2000), {Expr::makeReg(rv::A0)})},
        jumpTerm(0x1010), {1}));
    fn.blocks.push_back(mkBlock(
        1, 0x1010,
        {loadTo(rv::T0, Expr::makeReg(rv::A0)),
         loadTo(rv::T1,
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::T0),
                              Expr::makeImm(4))),
         Stmt::makeCall(Expr::makeReg(rv::T1), {Expr::makeReg(rv::A1)})},
        retTerm(), {}));
    const std::string out = emitWithVtables(fn, view, vts);
    CHECK(out.find("vcall:") == std::string::npos);
    CHECK(out.find("vcall?:") == std::string::npos);
    if (out.find("vcall:") != std::string::npos ||
        out.find("vcall?:") != std::string::npos) {
        std::fprintf(stderr, "--- emitted ---\n%s\n--------------\n",
                     out.c_str());
    }
}

void testThisParamThisRedefined() {
    BinaryImage img = makeVcallImage();
    ImageProgramView view(img);
    const std::vector<VtableInfo> vts = makeVtables();

    // a0 is reassigned inside the function — it is no longer provably
    // the entry `this`, so the this-param proof must not fire.
    Function fn;
    fn.name = "thisvcallredef";
    fn.address = 0x1030;
    fn.size = 0x40;
    fn.entry = 0;
    fn.blocks.push_back(mkBlock(
        0, 0x1000,
        {Stmt::makeAssign(rv::A0, Expr::makeReg(rv::A1)),
         loadTo(rv::T0, Expr::makeReg(rv::A0)),
         loadTo(rv::T1,
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::T0),
                              Expr::makeImm(4))),
         Stmt::makeCall(Expr::makeReg(rv::T1), {Expr::makeReg(rv::A1)})},
        retTerm(), {}));
    const std::string out = emitWithVtables(fn, view, vts);
    CHECK(out.find("vcall:") == std::string::npos);
    CHECK(out.find("vcall?:") == std::string::npos);
}

// ---------------------------------------------------------------------------
// Cross-block certified defs: a vptr (or object pointer) loaded in a
// dominating block resolves through VcallFlow::certifyReg when exactly
// one reaching assign exists and nothing clobbers it between.
// ---------------------------------------------------------------------------

void testCrossBlockConstantVcallProven() {
    BinaryImage img = makeVcallImage();
    ImageProgramView view(img);
    const std::vector<VtableInfo> vts = makeVtables();

    // block0 loads the vptr word from the read-only object at 0x8000;
    // block1 loads the slot and calls. The def crosses a block boundary
    // — certified single-reaching-def must recover the PROVEN tier.
    Function fn;
    fn.name = "xcbconst";
    fn.address = 0x1000;
    fn.size = 0x40;
    fn.entry = 0;
    fn.blocks.push_back(mkBlock(
        0, 0x1000,
        {loadTo(rv::T0, Expr::makeImm(0x8000))},
        jumpTerm(0x1010), {1}));
    fn.blocks.push_back(mkBlock(
        1, 0x1010,
        {loadTo(rv::T1,
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::T0),
                              Expr::makeImm(4))),
         Stmt::makeCall(Expr::makeReg(rv::T1), {Expr::makeReg(rv::A1)})},
        retTerm(), {}));
    const std::string out = emitWithVtables(fn, view, vts);
    CHECK(out.find("vcall:") != std::string::npos);
    CHECK(out.find("A__vfunc1") != std::string::npos);
    CHECK(out.find("vcall?:") == std::string::npos);
    if (out.find("vcall:") == std::string::npos) {
        std::fprintf(stderr, "--- emitted ---\n%s\n--------------\n",
                     out.c_str());
    }
}

void testCrossBlockThisParamVcall() {
    BinaryImage img = makeVcallImage();
    ImageProgramView view(img);
    const std::vector<VtableInfo> vts = makeVtables();

    // block0 loads the vptr through `this`; block1 dispatches through
    // the certified cross-block def — the this-param candidate tier.
    Function fn;
    fn.name = "xcbthis";
    fn.address = 0x1030;
    fn.size = 0x40;
    fn.entry = 0;
    fn.blocks.push_back(mkBlock(
        0, 0x1000,
        {loadTo(rv::T0, Expr::makeReg(rv::A0))},
        jumpTerm(0x1010), {1}));
    fn.blocks.push_back(mkBlock(
        1, 0x1010,
        {loadTo(rv::T1,
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::T0),
                              Expr::makeImm(4))),
         Stmt::makeCall(Expr::makeReg(rv::T1), {Expr::makeReg(rv::A1)})},
        retTerm(), {}));
    const std::string out = emitWithVtables(fn, view, vts);
    CHECK(out.find("vcall?:") != std::string::npos);
    CHECK(out.find("A__vfunc1?") != std::string::npos);
    if (out.find("vcall?:") == std::string::npos) {
        std::fprintf(stderr, "--- emitted ---\n%s\n--------------\n",
                     out.c_str());
    }
}

void testCrossBlockClobberedDefUnproven() {
    BinaryImage img = makeVcallImage();
    ImageProgramView view(img);
    const std::vector<VtableInfo> vts = makeVtables();

    // block0 defines t0 (the vptr), block1 makes a call that clobbers
    // caller-saved t0, block2 uses it — the reaching def is killed
    // between def and use, so no annotation may appear.
    Function fn;
    fn.name = "xcbclob";
    fn.address = 0x1000;
    fn.size = 0x40;
    fn.entry = 0;
    fn.blocks.push_back(mkBlock(
        0, 0x1000,
        {loadTo(rv::T0, Expr::makeImm(0x8000))},
        jumpTerm(0x1010), {1}));
    fn.blocks.push_back(mkBlock(
        1, 0x1010,
        {Stmt::makeCall(Expr::makeImm(0x2000), {Expr::makeReg(rv::A0)})},
        jumpTerm(0x1020), {2}));
    fn.blocks.push_back(mkBlock(
        2, 0x1020,
        {loadTo(rv::T1,
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::T0),
                              Expr::makeImm(4))),
         Stmt::makeCall(Expr::makeReg(rv::T1), {Expr::makeReg(rv::A1)})},
        retTerm(), {}));
    const std::string out = emitWithVtables(fn, view, vts);
    CHECK(out.find("vcall:") == std::string::npos);
    CHECK(out.find("vcall?:") == std::string::npos);
}

void testCrossBlockAmbiguousDefUnproven() {
    BinaryImage img = makeVcallImage();
    ImageProgramView view(img);
    const std::vector<VtableInfo> vts = makeVtables();

    // Two reaching assigns to t0 on different paths — no unique
    // reaching def, so the cross-block proof must refuse.
    Function fn;
    fn.name = "xcamb";
    fn.address = 0x1000;
    fn.size = 0x40;
    fn.entry = 0;
    fn.blocks.push_back(mkBlock(
        0, 0x1000, {},
        condTermExpr(Expr::makeBin(BinOp::Eq, Expr::makeReg(rv::A0),
                                   Expr::makeImm(0)),
                     0x1010, 0x1020),
        {1, 2}));
    fn.blocks.push_back(mkBlock(
        1, 0x1010,
        {loadTo(rv::T0, Expr::makeImm(0x8000))},
        jumpTerm(0x1030), {3}));
    fn.blocks.push_back(mkBlock(
        2, 0x1020,
        {loadTo(rv::T0, Expr::makeImm(0x9000))},
        jumpTerm(0x1030), {3}));
    fn.blocks.push_back(mkBlock(
        3, 0x1030,
        {loadTo(rv::T1,
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::T0),
                              Expr::makeImm(4))),
         Stmt::makeCall(Expr::makeReg(rv::T1), {Expr::makeReg(rv::A1)})},
        retTerm(), {}));
    const std::string out = emitWithVtables(fn, view, vts);
    CHECK(out.find("vcall:") == std::string::npos);
    CHECK(out.find("vcall?:") == std::string::npos);
}

void testThisParamHoistedVptrLoadCandidate() {
    BinaryImage img = makeVcallImage();
    ImageProgramView view(img);
    const std::vector<VtableInfo> vts = makeVtables();

    // The vptr is loaded into callee-saved s0 BEFORE an intervening
    // call. v5 hoisted-this: the vptr LOAD executed while `this` was
    // still live, so the dispatch is a candidate even though a
    // clobbering call sits between the def and the use — the old
    // call-site-granular thisOk test could not see this.
    Function fn;
    fn.name = "thisvcallhoist";
    fn.address = 0x1030;
    fn.size = 0x40;
    fn.entry = 0;
    fn.blocks.push_back(mkBlock(
        0, 0x1000,
        {loadTo(rv::S0, Expr::makeReg(rv::A0))},
        jumpTerm(0x1010), {1}));
    fn.blocks.push_back(mkBlock(
        1, 0x1010,
        {Stmt::makeCall(Expr::makeImm(0x2000), {Expr::makeReg(rv::A0)})},
        jumpTerm(0x1020), {2}));
    fn.blocks.push_back(mkBlock(
        2, 0x1020,
        {loadTo(rv::T1,
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::S0),
                              Expr::makeImm(4))),
         Stmt::makeCall(Expr::makeReg(rv::T1), {Expr::makeReg(rv::A1)})},
        retTerm(), {}));
    const std::string out = emitWithVtables(fn, view, vts);
    CHECK(out.find("vcall?:") != std::string::npos);
    CHECK(out.find("A__vfunc1?") != std::string::npos);
    CHECK(out.find("vcall:") == std::string::npos);
    if (out.find("vcall?:") == std::string::npos) {
        std::fprintf(stderr, "--- emitted ---\n%s\n--------------\n",
                     out.c_str());
    }
}

// ---------------------------------------------------------------------------
// v5 hoisted-this: `this` copied to a callee-saved register before a
// clobbering call; the vptr load through the copy still proves the
// this-param candidate because the entry this-pointer was live at the
// READ points, not the call site.
// ---------------------------------------------------------------------------

// `s0 = a0; call clobber; t0 = *(s0); t1 = *(t0 + 4); call t1` — all in
// one block. The call-site thisOk test fails (a0 is caller-saved and a
// Call precedes the vcall), but s0 sampled a0 before the clobber.
Function hoistedThisVcallFunction() {
    Function fn;
    fn.name = "hoistedthis";
    fn.address = 0x1030;  // vtable slot0 target -> fnVts = {A}
    fn.size = 0x40;
    fn.entry = 0;
    fn.blocks.push_back(mkBlock(
        0, 0x1000,
        {Stmt::makeAssign(rv::S0, Expr::makeReg(rv::A0)),
         Stmt::makeCall(Expr::makeImm(0x2000), {Expr::makeReg(rv::A1)}),
         loadTo(rv::T0, Expr::makeReg(rv::S0)),
         loadTo(rv::T1,
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::T0),
                              Expr::makeImm(4))),
         Stmt::makeCall(Expr::makeReg(rv::T1), {Expr::makeReg(rv::A1)})},
        retTerm(), {}));
    return fn;
}

void testHoistedThisSameBlockCandidate() {
    BinaryImage img = makeVcallImage();
    ImageProgramView view(img);
    const std::vector<VtableInfo> vts = makeVtables();

    Function fn = hoistedThisVcallFunction();
    annotate(fn, view, vts);
    const VcallTarget* t = onlyVcall(fn);
    CHECK(t != nullptr);
    if (t) {
        CHECK(t->proven == false);
        CHECK(t->target == 0x1040);
        CHECK(t->name == "A::vfunc1");
    }
    Function fn2 = hoistedThisVcallFunction();
    const std::string out = emitWithVtables(fn2, view, vts);
    CHECK(out.find("vcall?:") != std::string::npos);
    CHECK(out.find("A__vfunc1?") != std::string::npos);
    if (out.find("vcall?:") == std::string::npos) {
        std::fprintf(stderr, "--- emitted ---\n%s\n--------------\n",
                     out.c_str());
    }
}

// Cross-block variant: `s0 = a0` in dominating block0; the clobbering
// call and the whole vptr/slot load chain in block1. The only thisReg
// read is in block0 — reachable by no clobber — so the candidate
// annotates even though block1's call can reach the call site.
void testHoistedThisCrossBlockCandidate() {
    BinaryImage img = makeVcallImage();
    ImageProgramView view(img);
    const std::vector<VtableInfo> vts = makeVtables();

    Function fn;
    fn.name = "hoistedthisxb";
    fn.address = 0x1030;
    fn.size = 0x40;
    fn.entry = 0;
    fn.blocks.push_back(mkBlock(
        0, 0x1000,
        {Stmt::makeAssign(rv::S0, Expr::makeReg(rv::A0))},
        jumpTerm(0x1010), {1}));
    fn.blocks.push_back(mkBlock(
        1, 0x1010,
        {Stmt::makeCall(Expr::makeImm(0x2000), {Expr::makeReg(rv::A1)}),
         loadTo(rv::T0, Expr::makeReg(rv::S0)),
         loadTo(rv::T1,
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::T0),
                              Expr::makeImm(4))),
         Stmt::makeCall(Expr::makeReg(rv::T1), {Expr::makeReg(rv::A1)})},
        retTerm(), {}));
    const std::string out = emitWithVtables(fn, view, vts);
    CHECK(out.find("vcall?:") != std::string::npos);
    CHECK(out.find("A__vfunc1?") != std::string::npos);
    CHECK(out.find("vcall:") == std::string::npos);
    if (out.find("vcall?:") == std::string::npos) {
        std::fprintf(stderr, "--- emitted ---\n%s\n--------------\n",
                     out.c_str());
    }
}

// Negative: the this-copy happens AFTER the clobbering call, so the
// thisReg read point has a clobber before it — s0 captured a
// caller-saved-clobbered a0. Must stay unannotated.
void testHoistedThisLateCopyUnproven() {
    BinaryImage img = makeVcallImage();
    ImageProgramView view(img);
    const std::vector<VtableInfo> vts = makeVtables();

    Function fn;
    fn.name = "hoistedthislate";
    fn.address = 0x1030;
    fn.size = 0x40;
    fn.entry = 0;
    fn.blocks.push_back(mkBlock(
        0, 0x1000,
        {Stmt::makeCall(Expr::makeImm(0x2000), {Expr::makeReg(rv::A1)}),
         Stmt::makeAssign(rv::S0, Expr::makeReg(rv::A0)),
         loadTo(rv::T0, Expr::makeReg(rv::S0)),
         loadTo(rv::T1,
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::T0),
                              Expr::makeImm(4))),
         Stmt::makeCall(Expr::makeReg(rv::T1), {Expr::makeReg(rv::A1)})},
        retTerm(), {}));
    annotate(fn, view, vts);
    CHECK(onlyVcall(fn) == nullptr);
    Function fn2;
    fn2.name = "hoistedthislate";
    fn2.address = 0x1030;
    fn2.size = 0x40;
    fn2.entry = 0;
    fn2.blocks.push_back(mkBlock(
        0, 0x1000,
        {Stmt::makeCall(Expr::makeImm(0x2000), {Expr::makeReg(rv::A1)}),
         Stmt::makeAssign(rv::S0, Expr::makeReg(rv::A0)),
         loadTo(rv::T0, Expr::makeReg(rv::S0)),
         loadTo(rv::T1,
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::T0),
                              Expr::makeImm(4))),
         Stmt::makeCall(Expr::makeReg(rv::T1), {Expr::makeReg(rv::A1)})},
        retTerm(), {}));
    const std::string out = emitWithVtables(fn2, view, vts);
    CHECK(out.find("vcall:") == std::string::npos);
    CHECK(out.find("vcall?:") == std::string::npos);
}

// Merge case: `s0 = a0` in block0 before a branch; one arm makes a
// clobbering call. The only thisReg read is in block0 — reachable by
// no clobber — so the candidate still annotates: s0 sampled `this`
// before the branch, and s0 is callee-saved across the call.
void testHoistedThisMergeCandidate() {
    BinaryImage img = makeVcallImage();
    ImageProgramView view(img);
    const std::vector<VtableInfo> vts = makeVtables();

    // block0: s0 = a0; cond -> block1 (clobber path) or block2 (clean).
    // block3 merges; block4 loads vptr through s0 and dispatches. The
    // clobbering call in block1 can reach block3/block4 — but does it
    // reach the READ point (block0)? No: the read is in block0, before
    // the branch. postClobber[0] stays clear, so this still annotates —
    // s0 was sampled before the branch. This is the POSITIVE merge
    // case; the negative variant below puts the copy after the merge.
    Function fn;
    fn.name = "hoistedthismerge";
    fn.address = 0x1030;
    fn.size = 0x40;
    fn.entry = 0;
    fn.blocks.push_back(mkBlock(
        0, 0x1000,
        {Stmt::makeAssign(rv::S0, Expr::makeReg(rv::A0))},
        condTermExpr(Expr::makeBin(BinOp::Eq, Expr::makeReg(rv::A0),
                                   Expr::makeImm(0)),
                     0x1010, 0x1020),
        {1, 2}));
    fn.blocks.push_back(mkBlock(
        1, 0x1010,
        {Stmt::makeCall(Expr::makeImm(0x2000), {Expr::makeReg(rv::A1)})},
        jumpTerm(0x1030), {3}));
    fn.blocks.push_back(mkBlock(2, 0x1020, {}, jumpTerm(0x1030), {3}));
    fn.blocks.push_back(mkBlock(
        3, 0x1030,
        {loadTo(rv::T0, Expr::makeReg(rv::S0)),
         loadTo(rv::T1,
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::T0),
                              Expr::makeImm(4))),
         Stmt::makeCall(Expr::makeReg(rv::T1), {Expr::makeReg(rv::A1)})},
        retTerm(), {}));
    const std::string out = emitWithVtables(fn, view, vts);
    CHECK(out.find("vcall?:") != std::string::npos);
    CHECK(out.find("A__vfunc1?") != std::string::npos);
}

// Negative merge: the this-copy sits AFTER the merge, so a clobbering
// call on one incoming arm can reach the read point — a0 may already
// be dead when s0 samples it. Must stay unannotated.
void testHoistedThisMergeClobberUnproven() {
    BinaryImage img = makeVcallImage();
    ImageProgramView view(img);
    const std::vector<VtableInfo> vts = makeVtables();

    // block0: cond -> block1 (clobber arm) or block2 (clean arm).
    // block3 merges and copies this; block4 dispatches through s0.
    Function fn;
    fn.name = "hoistedthismergeclob";
    fn.address = 0x1030;
    fn.size = 0x40;
    fn.entry = 0;
    fn.blocks.push_back(mkBlock(
        0, 0x1000, {},
        condTermExpr(Expr::makeBin(BinOp::Eq, Expr::makeReg(rv::A0),
                                   Expr::makeImm(0)),
                     0x1010, 0x1020),
        {1, 2}));
    fn.blocks.push_back(mkBlock(
        1, 0x1010,
        {Stmt::makeCall(Expr::makeImm(0x2000), {Expr::makeReg(rv::A1)})},
        jumpTerm(0x1030), {3}));
    fn.blocks.push_back(mkBlock(2, 0x1020, {}, jumpTerm(0x1030), {3}));
    fn.blocks.push_back(mkBlock(
        3, 0x1030,
        {Stmt::makeAssign(rv::S0, Expr::makeReg(rv::A0))},
        jumpTerm(0x1040), {4}));
    fn.blocks.push_back(mkBlock(
        4, 0x1040,
        {loadTo(rv::T0, Expr::makeReg(rv::S0)),
         loadTo(rv::T1,
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::T0),
                              Expr::makeImm(4))),
         Stmt::makeCall(Expr::makeReg(rv::T1), {Expr::makeReg(rv::A1)})},
        retTerm(), {}));
    annotate(fn, view, vts);
    CHECK(onlyVcall(fn) == nullptr);
    const std::string out = emitWithVtables(fn, view, vts);
    CHECK(out.find("vcall:") == std::string::npos);
    CHECK(out.find("vcall?:") == std::string::npos);
}

// ---------------------------------------------------------------------------
// v3 devirtualization: secondary vptrs (this + K), this-adjustment thunk
// resolution, and vptr-store promotion. The promotion tests call
// annotateVtableCalls directly so Stmt::vcallTargets' proven flag and
// resolved target/name are inspectable without emit-pass interference.
// ---------------------------------------------------------------------------

// The single VcallTarget a Call stmt carries, or nullptr when the count
// is not exactly one (also fails the test via the caller's CHECK).
const VcallTarget* onlyVcall(const Function& fn) {
    const VcallTarget* found = nullptr;
    size_t n = 0;
    for (const auto& b : fn.blocks)
        for (const auto& s : b.stmts)
            if (s.kind == StmtKind::Call)
                for (const auto& t : s.vcallTargets) {
                    found = &t;
                    ++n;
                }
    return n == 1 ? found : nullptr;
}

void annotate(Function& fn, const ProgramView& view,
              const std::vector<VtableInfo>& vts) {
    annotateVtableCalls(fn, view, vts, rv32Arch());
}

// Same segment layout as makeVcallImage plus a SECONDARY vtable group
// for class D at 0x8060: offset-to-top -8 @ 0x8058, typeinfo 0x7000 @
// 0x805C, slot0 -> 0x1050 @ 0x8060 (.text is executable through 0x1100).
BinaryImage makeSecondaryImage() {
    BinaryImage img;
    img.setArch(ArchId::RV32);
    img.setImageBase(0x1000);
    img.entryPoints.push_back(0x1000);
    const auto addSeg = [&](Addr va, Perm perms,
                            const std::vector<uint8_t>& bytes,
                            const char* name) {
        ImageSegment seg;
        seg.vaddr = va;
        seg.memsz = bytes.size();
        seg.filesz = bytes.size();
        seg.perms = perms;
        seg.space = AddrSpace::Ram;
        img.addSegment(seg, std::span<const uint8_t>(bytes.data(),
                                                   bytes.size()));
        ImageSection sec;
        sec.name = name;
        sec.addr = va;
        sec.size = bytes.size();
        sec.perms = perms;
        sec.fileBacked = true;
        img.sections.push_back(sec);
    };
    std::vector<uint8_t> text(0x100, 0);
    std::vector<uint8_t> ro(0x100, 0);
    std::vector<uint8_t> data(0x100, 0);
    put32(ro, 0x000, 0x8040);              // object @ 0x8000: vptr -> 0x8040
    put32(ro, 0x040, 0x1030);              // primary slot0 @ 0x8040
    put32(ro, 0x044, 0x1040);              // primary slot1 @ 0x8044
    put32(ro, 0x058, 0xFFFFFFF8u);         // secondary ott = -8 @ 0x8058
    put32(ro, 0x05C, 0x7000);              // secondary typeinfo @ 0x805C
    put32(ro, 0x060, 0x1050);              // secondary slot0 @ 0x8060
    put32(data, 0x000, 0x8040);            // .data decoy @ 0x9000
    addSeg(0x1000, Perm::Read | Perm::Exec, text, ".text");
    addSeg(0x8000, Perm::Read, ro, ".rodata");
    addSeg(0x9000, Perm::Read | Perm::Write, data, ".data");
    return img;
}

// Class D's vtable group: primary at 0x8040 (methods -> 0x1030/0x1040)
// and secondary at 0x8060 (slot0 -> 0x1050), both naming typeinfo 0x7000.
std::vector<VtableInfo> makeDGroupVtables() {
    VtableInfo p;
    p.addressPoint = 0x8040;
    p.typeInfoAddr = 0x7000;
    p.className = "D";
    VtableInfo::Method m0;
    m0.slotAddr = 0x8040;
    m0.slot = 0;
    m0.target = 0x1030;
    m0.heuristic = true;
    VtableInfo::Method m1;
    m1.slotAddr = 0x8044;
    m1.slot = 1;
    m1.target = 0x1040;
    m1.heuristic = true;
    p.methods = {m0, m1};
    VtableInfo s;
    s.addressPoint = 0x8060;
    s.typeInfoAddr = 0x7000;
    s.className = "D";
    VtableInfo::Method s0;
    s0.slotAddr = 0x8060;
    s0.slot = 0;
    s0.target = 0x1050;
    s0.heuristic = true;
    s.methods = {s0};
    return {p, s};
}

// `t0 = *(this + vptrOff); t1 = *(t0); call t1` — slot-0 dispatch through
// a secondary (or primary, when vptrOff == 0) vptr. fn.address is a
// primary-vtable method target so `this` is class-attributed.
Function secondaryVcallFunction(int64_t vptrOff) {
    Function fn;
    fn.name = "secvcall";
    fn.address = 0x1030;  // primary slot0 target -> fnVts = {primary}
    fn.size = 0x40;
    fn.entry = 0;
    fn.blocks.push_back(mkBlock(
        0, 0x1000,
        {loadTo(rv::T0,
               Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0),
                             Expr::makeImm(vptrOff))),
         loadTo(rv::T1, Expr::makeReg(rv::T0)),
         Stmt::makeCall(Expr::makeReg(rv::T1), {Expr::makeReg(rv::A1)})},
        retTerm(), {}));
    return fn;
}

void testSecondaryVptrThisParamCandidate() {
    BinaryImage img = makeSecondaryImage();
    ImageProgramView view(img);
    const std::vector<VtableInfo> vts = makeDGroupVtables();

    // vptr at this+8: the secondary vtable's offset-to-top (-8) proves
    // the subobject layout; slot 0 of the secondary group is D's method
    // at 0x1050. Candidate tier — a subclass may override.
    Function fn = secondaryVcallFunction(8);
    annotate(fn, view, vts);
    const VcallTarget* t = onlyVcall(fn);
    CHECK(t != nullptr);
    if (t) {
        CHECK(t->proven == false);
        CHECK(t->target == 0x1050);
        CHECK(t->name == "D::vfunc0");
    }
    // End-to-end spelling check as well.
    Function fn2 = secondaryVcallFunction(8);
    const std::string out = emitWithVtables(fn2, view, vts);
    CHECK(out.find("vcall?:") != std::string::npos);
    CHECK(out.find("D__vfunc0?") != std::string::npos);
    if (out.find("vcall?:") == std::string::npos) {
        std::fprintf(stderr, "--- emitted ---\n%s\n--------------\n",
                     out.c_str());
    }
}

void testSecondaryVptrOffsetMismatchUnproven() {
    BinaryImage img = makeSecondaryImage();
    ImageProgramView view(img);
    const std::vector<VtableInfo> vts = makeDGroupVtables();

    // this+4 does not match the secondary group's offset-to-top (-8):
    // no sibling vtable proves the layout, so nothing may annotate.
    Function fn = secondaryVcallFunction(4);
    annotate(fn, view, vts);
    CHECK(onlyVcall(fn) == nullptr);
    Function fn2 = secondaryVcallFunction(4);
    const std::string out = emitWithVtables(fn2, view, vts);
    CHECK(out.find("vcall:") == std::string::npos);
    CHECK(out.find("vcall?:") == std::string::npos);
}

void testSecondaryVptrForeignGroupUnproven() {
    BinaryImage img = makeSecondaryImage();
    ImageProgramView view(img);
    std::vector<VtableInfo> vts = makeDGroupVtables();
    // Break the group link: different typeinfo AND different class.
    vts[1].typeInfoAddr = 0x9999;
    vts[1].className = "E";

    Function fn = secondaryVcallFunction(8);
    annotate(fn, view, vts);
    CHECK(onlyVcall(fn) == nullptr);
}

// RV32 thunk machine code. thunkA @0x1050: `addi a0,a0,-8` then
// `jal x0 -> 0x1100`; wrapA @0x1060: `addi a1,a1,4` then
// `jal x0 -> 0x1100`; badA @0x1070: `add a1,a1,a0` (not a self-
// adjustment) then `jal x0 -> 0x1100`; the real method @0x1100 is
// `_ZN1A3fooEv`. (The multi-block/jalr thunk forms live in
// makeV4ThunkImage below.)
//   addi a0,a0,-8 = 0xFF850513        jal @0x1054 -> 0x1100 = 0x0AC0006F
//   addi a1,a1,4  = 0x00458593        jal @0x1064 -> 0x1100 = 0x09C0006F
//   add a1,a1,a0  = 0x00A585B3        jal @0x1074 -> 0x1100 = 0x08C0006F
BinaryImage makeThunkImage() {
    BinaryImage img;
    img.setArch(ArchId::RV32);
    img.setImageBase(0x1000);
    img.entryPoints.push_back(0x1000);
    const auto addSeg = [&](Addr va, Perm perms,
                            const std::vector<uint8_t>& bytes,
                            const char* name) {
        ImageSegment seg;
        seg.vaddr = va;
        seg.memsz = bytes.size();
        seg.filesz = bytes.size();
        seg.perms = perms;
        seg.space = AddrSpace::Ram;
        img.addSegment(seg, std::span<const uint8_t>(bytes.data(),
                                                   bytes.size()));
        ImageSection sec;
        sec.name = name;
        sec.addr = va;
        sec.size = bytes.size();
        sec.perms = perms;
        sec.fileBacked = true;
        img.sections.push_back(sec);
    };
    std::vector<uint8_t> text(0x200, 0);
    put32(text, 0x050, 0xFF850513u);   // 0x1050 thunkA: addi a0,a0,-8
    put32(text, 0x054, 0x0AC0006Fu);   // 0x1054: jal x0 -> 0x1100
    put32(text, 0x060, 0x00458593u);   // 0x1060 wrapA: addi a1,a1,4
    put32(text, 0x064, 0x09C0006Fu);   // 0x1064: jal x0 -> 0x1100
    put32(text, 0x070, 0x00A585B3u);   // 0x1070 badA: add a1,a1,a0
    put32(text, 0x074, 0x08C0006Fu);   // 0x1074: jal x0 -> 0x1100
    put32(text, 0x100, 0x00000073u);   // 0x1100: ecall (never decoded)
    std::vector<uint8_t> ro(0x100, 0);
    std::vector<uint8_t> data(0x100, 0);
    put32(ro, 0x000, 0x8040);          // object @ 0x8000: vptr -> 0x8040
    put32(ro, 0x040, 0x1050);          // vtable slot0 bytes (unused)
    put32(data, 0x000, 0x8040);
    addSeg(0x1000, Perm::Read | Perm::Exec, text, ".text");
    addSeg(0x8000, Perm::Read, ro, ".rodata");
    addSeg(0x9000, Perm::Read | Perm::Write, data, ".data");
    const auto fnSym = [](const char* n, Addr v, Addr sz) {
        ImageSymbol s;
        s.kind = SymbolKind::Function;
        s.name = n;
        s.value = v;
        s.size = sz;
        return s;
    };
    img.symbols.push_back(fnSym("thunkA", 0x1050, 8));
    img.symbols.push_back(fnSym("wrapA", 0x1060, 8));
    img.symbols.push_back(fnSym("badA", 0x1070, 8));
    img.symbols.push_back(fnSym("_ZN1A3fooEv", 0x1100, 4));
    return img;
}

// Vtable whose slot0 target is `slotTarget` (a thunk or plain function).
std::vector<VtableInfo> makeThunkVtables(Addr slotTarget) {
    VtableInfo vt;
    vt.addressPoint = 0x8040;
    vt.className = "A";
    VtableInfo::Method m0;
    m0.slotAddr = 0x8040;
    m0.slot = 0;
    m0.target = slotTarget;
    m0.heuristic = true;  // no symbol name on the slot record itself
    vt.methods = {m0};
    return {vt};
}

// `t0 = *(0x8000); t1 = *(t0); call t1` — read-only object, slot 0.
Function thunkVcallFunction() {
    Function fn;
    fn.name = "thunkvcall";
    fn.address = 0x1000;
    fn.size = 0x40;
    fn.entry = 0;
    fn.blocks.push_back(mkBlock(
        0, 0x1000,
        {loadTo(rv::T0, Expr::makeImm(0x8000)),
         loadTo(rv::T1, Expr::makeReg(rv::T0)),
         Stmt::makeCall(Expr::makeReg(rv::T1), {Expr::makeReg(rv::A1)})},
        retTerm(), {}));
    return fn;
}

void testThisAdjustmentThunkResolves() {
    BinaryImage img = makeThunkImage();
    ImageProgramView view(img);
    const std::vector<VtableInfo> vts = makeThunkVtables(0x1050);

    // Slot target 0x1050 is `addi a0,a0,-8; jal 0x1100` — a this-
    // adjustment thunk. The annotation must name/target the REAL method
    // `_ZN1A3fooEv` @ 0x1100 ("A::foo"), not the positional vfunc0.
    Function fn = thunkVcallFunction();
    annotate(fn, view, vts);
    const VcallTarget* t = onlyVcall(fn);
    CHECK(t != nullptr);
    if (t) {
        CHECK(t->proven == true);
        CHECK(t->target == 0x1100);
        CHECK(t->name == "A::foo");
    }
    Function fn2 = thunkVcallFunction();
    const std::string out = emitWithVtables(fn2, view, vts);
    CHECK(out.find("vcall:") != std::string::npos);
    CHECK(out.find("A__foo") != std::string::npos);
    CHECK(out.find("vfunc0") == std::string::npos);
    if (out.find("A__foo") == std::string::npos) {
        std::fprintf(stderr, "--- emitted ---\n%s\n--------------\n",
                     out.c_str());
    }
}

void testNonThisArgAdjustThunkResolves() {
    BinaryImage img = makeThunkImage();
    ImageProgramView view(img);
    // wrapA @0x1060 writes a1 (an argument register other than this)
    // before tail-jumping. v4: a pure `a1 = a1 +/- const` self-
    // adjustment is a legitimate adjusting thunk — the slot still
    // dispatches through to the real method.
    const std::vector<VtableInfo> vts = makeThunkVtables(0x1060);
    Function fn = thunkVcallFunction();
    annotate(fn, view, vts);
    const VcallTarget* t = onlyVcall(fn);
    CHECK(t != nullptr);
    if (t) {
        CHECK(t->proven == true);
        CHECK(t->target == 0x1100);
        CHECK(t->name == "A::foo");
    }
}

void testNonThisArgNonSelfWriteRejected() {
    BinaryImage img = makeThunkImage();
    ImageProgramView view(img);
    // badA @0x1070: `add a1, a1, a0` — an argument-register write that
    // is NOT a self-relative constant adjustment, then tail-jump.
    // Not a clean thunk: the slot spelling must stand.
    const std::vector<VtableInfo> vts = makeThunkVtables(0x1070);
    Function fn = thunkVcallFunction();
    annotate(fn, view, vts);
    const VcallTarget* t = onlyVcall(fn);
    CHECK(t != nullptr);
    if (t) {
        CHECK(t->proven == true);
        CHECK(t->target == 0x1070);
        CHECK(t->name == "A::vfunc0");
    }
}

// ---------------------------------------------------------------------------
// v4 thunk forms: multi-block thunk bodies, jalr-terminated thunks
// (GOT-style constant loads, this-relative virtual dispatches, and
// the rejected shapes), and non-this argument self-adjustments.
// ---------------------------------------------------------------------------

// RV32I encoders for hand-built thunk machine code. insnLui takes the
// 20-bit immediate FIELD (the loaded value is field << 12).
uint32_t insnAddi(uint32_t rd, uint32_t rs1, int32_t imm) {
    return ((static_cast<uint32_t>(imm) & 0xFFFu) << 20) |
           (rs1 << 15) | (rd << 7) | 0x13u;
}
uint32_t insnAdd(uint32_t rd, uint32_t rs1, uint32_t rs2) {
    return (rs2 << 20) | (rs1 << 15) | (rd << 7) | 0x33u;
}
uint32_t insnLui(uint32_t rd, uint32_t imm20) {
    return ((imm20 & 0xFFFFFu) << 12) | (rd << 7) | 0x37u;
}
uint32_t insnLw(uint32_t rd, uint32_t rs1, int32_t imm) {
    return ((static_cast<uint32_t>(imm) & 0xFFFu) << 20) |
           (rs1 << 15) | (2u << 12) | (rd << 7) | 0x03u;
}
uint32_t insnSw(uint32_t rs2, uint32_t rs1, int32_t imm) {
    const uint32_t u = static_cast<uint32_t>(imm);
    return (((u >> 7) & 0x1Fu) << 25) | (rs2 << 20) | (rs1 << 15) |
           (2u << 12) | ((u & 0x1Fu) << 7) | 0x23u;
}
uint32_t insnJal(uint32_t rd, int32_t off) {
    const uint32_t u = static_cast<uint32_t>(off);
    return (((u >> 20) & 1u) << 31) | (((u >> 1) & 0x3FFu) << 21) |
           (((u >> 11) & 1u) << 20) | (((u >> 12) & 0xFFu) << 12) |
           (rd << 7) | 0x6Fu;
}
uint32_t insnJalr(uint32_t rd, uint32_t rs1, int32_t imm) {
    return ((static_cast<uint32_t>(imm) & 0xFFFu) << 20) |
           (rs1 << 15) | (rd << 7) | 0x67u;
}

// v4 thunk image. .text @0x1000 (RX, 0x200 bytes), .rodata @0x8000 (R),
// .data @0x9000 (RW). Thunks:
//   thunkMB    @0x1050 sz12: addi a0,a0,-8; jal +4 (0x1058);
//                          jal -> 0x1100           (multi-block)
//   thunkJalr  @0x1060 sz16: addi a0,a0,-8; lui t0,0x8;
//                          lw t0,0x50(t0); jalr x0,t0  (GOT ptr ->0x1100)
//   thunkVirt  @0x1070 sz12: lw t0,0(a0); lw t0,4(t0); jalr x0,t0
//                          (vcall slot1 -> 0x1040)
//   thunkBadMB @0x1080 sz16: addi a0,a0,-8; jal +4; sw a1,0(a0);
//                          jal -> 0x1100           (store veto)
//   thunkJThis @0x1090 sz 8: lw t0,0(a0); jalr x0,t0   (this load: no)
//   thunkJBad  @0x10A0 sz12: lui t0,0x8; lw t0,0x60(t0);
//                          jalr x0,t0   (word @0x8060 = 0x9000: no)
//   _ZN1A6vfunc1Ev @0x1040: ret          _ZN1A3fooEv @0x1100: ecall
//   GOT word @0x8050 = 0x1100; object @0x8000 vptr -> 0x8040.
BinaryImage makeV4ThunkImage() {
    BinaryImage img;
    img.setArch(ArchId::RV32);
    img.setImageBase(0x1000);
    img.entryPoints.push_back(0x1000);
    const auto addSeg = [&](Addr va, Perm perms,
                            const std::vector<uint8_t>& bytes,
                            const char* name) {
        ImageSegment seg;
        seg.vaddr = va;
        seg.memsz = bytes.size();
        seg.filesz = bytes.size();
        seg.perms = perms;
        seg.space = AddrSpace::Ram;
        img.addSegment(seg, std::span<const uint8_t>(bytes.data(),
                                                   bytes.size()));
        ImageSection sec;
        sec.name = name;
        sec.addr = va;
        sec.size = bytes.size();
        sec.perms = perms;
        sec.fileBacked = true;
        img.sections.push_back(sec);
    };
    std::vector<uint8_t> text(0x200, 0);
    put32(text, 0x040, insnJalr(rv::RA, rv::RA, 0));        // 0x1040 ret
    put32(text, 0x050, insnAddi(rv::A0, rv::A0, -8));       // 0x1050
    put32(text, 0x054, insnJal(rv::X0, 4));                 // -> 0x1058
    put32(text, 0x058, insnJal(rv::X0, 0x1100 - 0x1058));   // -> 0x1100
    put32(text, 0x060, insnAddi(rv::A0, rv::A0, -8));       // 0x1060
    put32(text, 0x064, insnLui(rv::T0, 0x8));               // t0 = 0x8000
    put32(text, 0x068, insnLw(rv::T0, rv::T0, 0x50));       // t0 = *0x8050
    put32(text, 0x06C, insnJalr(rv::X0, rv::T0, 0));        // jalr t0
    put32(text, 0x070, insnLw(rv::T0, rv::A0, 0));          // 0x1070
    put32(text, 0x074, insnLw(rv::T0, rv::T0, 4));          // t0 = *(*a0+4)
    put32(text, 0x078, insnJalr(rv::X0, rv::T0, 0));
    put32(text, 0x080, insnAddi(rv::A0, rv::A0, -8));       // 0x1080
    put32(text, 0x084, insnJal(rv::X0, 4));                 // -> 0x1088
    put32(text, 0x088, insnSw(rv::A1, rv::A0, 0));          // store veto
    put32(text, 0x08C, insnJal(rv::X0, 0x1100 - 0x108C));   // -> 0x1100
    put32(text, 0x090, insnLw(rv::T0, rv::A0, 0));          // 0x1090
    put32(text, 0x094, insnJalr(rv::X0, rv::T0, 0));
    put32(text, 0x0A0, insnLui(rv::T0, 0x8));               // 0x10A0
    put32(text, 0x0A4, insnLw(rv::T0, rv::T0, 0x60));       // t0 = *0x8060
    put32(text, 0x0A8, insnJalr(rv::X0, rv::T0, 0));
    put32(text, 0x100, 0x00000073u);                        // 0x1100 ecall
    std::vector<uint8_t> ro(0x100, 0);
    std::vector<uint8_t> data(0x100, 0);
    put32(ro, 0x000, 0x8040);          // object @0x8000: vptr -> 0x8040
    put32(ro, 0x050, 0x1100);          // GOT word @0x8050 -> _ZN1A3fooEv
    put32(ro, 0x060, 0x9000);          // bad GOT word @0x8060 -> .data
    put32(data, 0x000, 0x8040);        // .data decoy @0x9000
    addSeg(0x1000, Perm::Read | Perm::Exec, text, ".text");
    addSeg(0x8000, Perm::Read, ro, ".rodata");
    addSeg(0x9000, Perm::Read | Perm::Write, data, ".data");
    const auto fnSym = [](const char* n, Addr v, Addr sz) {
        ImageSymbol s;
        s.kind = SymbolKind::Function;
        s.name = n;
        s.value = v;
        s.size = sz;
        return s;
    };
    img.symbols.push_back(fnSym("thunkMB", 0x1050, 12));
    img.symbols.push_back(fnSym("thunkJalr", 0x1060, 16));
    img.symbols.push_back(fnSym("thunkVirt", 0x1070, 12));
    img.symbols.push_back(fnSym("thunkBadMB", 0x1080, 16));
    img.symbols.push_back(fnSym("thunkJThis", 0x1090, 8));
    img.symbols.push_back(fnSym("thunkJBad", 0x10A0, 12));
    img.symbols.push_back(fnSym("_ZN1A6vfunc1Ev", 0x1040, 4));
    img.symbols.push_back(fnSym("_ZN1A3fooEv", 0x1100, 4));
    return img;
}

void testMultiBlockThunkResolves() {
    BinaryImage img = makeV4ThunkImage();
    ImageProgramView view(img);
    const std::vector<VtableInfo> vts = makeThunkVtables(0x1050);

    // thunkMB adjusts a0 in block 0x1050 then tail-jumps from block
    // 0x1058 — a two-block thunk body. Must resolve through to
    // _ZN1A3fooEv @ 0x1100.
    Function fn = thunkVcallFunction();
    annotate(fn, view, vts);
    const VcallTarget* t = onlyVcall(fn);
    CHECK(t != nullptr);
    if (t) {
        CHECK(t->proven == true);
        CHECK(t->target == 0x1100);
        CHECK(t->name == "A::foo");
    }
}

void testMultiBlockThunkStoreVeto() {
    BinaryImage img = makeV4ThunkImage();
    ImageProgramView view(img);
    const std::vector<VtableInfo> vts = makeThunkVtables(0x1080);

    // thunkBadMB writes memory (sw) mid-chain — a side effect the
    // strict thunk shape forbids, so the slot spelling must stand.
    Function fn = thunkVcallFunction();
    annotate(fn, view, vts);
    const VcallTarget* t = onlyVcall(fn);
    CHECK(t != nullptr);
    if (t) {
        CHECK(t->proven == true);
        CHECK(t->target == 0x1080);
        CHECK(t->name == "A::vfunc0");
    }
}

void testJalrGotThunkResolves() {
    BinaryImage img = makeV4ThunkImage();
    ImageProgramView view(img);
    const std::vector<VtableInfo> vts = makeThunkVtables(0x1060);

    // thunkJalr ends `jalr x0, t0` with t0 = *0x8050 = 0x1100 — a
    // constant-address function pointer (GOT style). Resolves to the
    // discovered function _ZN1A3fooEv.
    Function fn = thunkVcallFunction();
    annotate(fn, view, vts);
    const VcallTarget* t = onlyVcall(fn);
    CHECK(t != nullptr);
    if (t) {
        CHECK(t->proven == true);
        CHECK(t->target == 0x1100);
        CHECK(t->name == "A::foo");
    }
}

void testJalrVirtualThunkResolves() {
    BinaryImage img = makeV4ThunkImage();
    ImageProgramView view(img);
    // Owner vtable: slot0 -> thunkVirt @0x1070, slot1 -> _ZN1A6vfunc1Ev.
    // thunkVirt does `*(*(a0) + 4)` then jalr — a virtual dispatch at
    // slot offset 4 of the primary vtable (offset-to-top 0).
    VtableInfo vt;
    vt.addressPoint = 0x8040;
    vt.className = "A";
    VtableInfo::Method m0;
    m0.slotAddr = 0x8040;
    m0.slot = 0;
    m0.target = 0x1070;
    m0.heuristic = true;
    VtableInfo::Method m1;
    m1.slotAddr = 0x8044;
    m1.slot = 1;
    m1.target = 0x1040;
    m1.heuristic = true;
    vt.methods = {m0, m1};
    const std::vector<VtableInfo> vts = {vt};

    Function fn = thunkVcallFunction();
    annotate(fn, view, vts);
    const VcallTarget* t = onlyVcall(fn);
    CHECK(t != nullptr);
    if (t) {
        CHECK(t->proven == true);
        CHECK(t->target == 0x1040);
        CHECK(t->name == "A::vfunc1");
    }
}

void testJalrThisLoadRejected() {
    BinaryImage img = makeV4ThunkImage();
    ImageProgramView view(img);
    const std::vector<VtableInfo> vts = makeThunkVtables(0x1090);

    // thunkJThis ends `lw t0, 0(a0); jalr x0, t0` — the loaded word is
    // a this-relative DATA load (the vptr), not a provable target.
    // Must stay the slot spelling.
    Function fn = thunkVcallFunction();
    annotate(fn, view, vts);
    const VcallTarget* t = onlyVcall(fn);
    CHECK(t != nullptr);
    if (t) {
        CHECK(t->proven == true);
        CHECK(t->target == 0x1090);
        CHECK(t->name == "A::vfunc0");
    }
}

void testJalrBadTargetRejected() {
    BinaryImage img = makeV4ThunkImage();
    ImageProgramView view(img);
    const std::vector<VtableInfo> vts = makeThunkVtables(0x10A0);

    // thunkJBad loads *0x8060 = 0x9000 — a data address, not a
    // discovered function or vtable slot target. Rejected.
    Function fn = thunkVcallFunction();
    annotate(fn, view, vts);
    const VcallTarget* t = onlyVcall(fn);
    CHECK(t != nullptr);
    if (t) {
        CHECK(t->proven == true);
        CHECK(t->target == 0x10A0);
        CHECK(t->name == "A::vfunc0");
    }
}

// ---------------------------------------------------------------------------
// Vptr-store promotion: `*(this) = &vtable` (or `*(obj) = &vtable`)
// proven to execute before the vptr LOAD upgrades the site to proven.
// ---------------------------------------------------------------------------

// `*(a0) = 0x8040; t0 = *(a0); t1 = *(t0 + 4); call t1` — constructor-
// style vptr store then dispatch, all in one block.
Function thisStoreVcallFunction() {
    Function fn;
    fn.name = "ctorvcall";
    fn.address = 0x2000;  // not a vtable method: no this-param proof
    fn.size = 0x40;
    fn.entry = 0;
    fn.blocks.push_back(mkBlock(
        0, 0x1000,
        {Stmt::makeStore(Expr::makeReg(rv::A0), Expr::makeImm(0x8040), 4),
         loadTo(rv::T0, Expr::makeReg(rv::A0)),
         loadTo(rv::T1,
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::T0),
                              Expr::makeImm(4))),
         Stmt::makeCall(Expr::makeReg(rv::T1), {Expr::makeReg(rv::A1)})},
        retTerm(), {}));
    return fn;
}

void testVptrStorePromotionThisProven() {
    BinaryImage img = makeVcallImage();
    ImageProgramView view(img);
    const std::vector<VtableInfo> vts = makeVtables();

    Function fn = thisStoreVcallFunction();
    annotate(fn, view, vts);
    const VcallTarget* t = onlyVcall(fn);
    CHECK(t != nullptr);
    if (t) {
        CHECK(t->proven == true);
        CHECK(t->target == 0x1040);
        CHECK(t->name == "A::vfunc1");
    }
}

// `*(0x9000) = 0x8040; t0 = *(0x9000); t1 = *(t0 + 4); call t1` — the
// object lives in writable .data, so the static image-byte proof is
// only a candidate; the dominating store upgrades it to proven.
Function immStoreVcallFunction() {
    Function fn;
    fn.name = "ctorvcallabs";
    fn.address = 0x2000;
    fn.size = 0x40;
    fn.entry = 0;
    fn.blocks.push_back(mkBlock(
        0, 0x1000,
        {Stmt::makeStore(Expr::makeImm(0x9000), Expr::makeImm(0x8040), 4),
         loadTo(rv::T0, Expr::makeImm(0x9000)),
         loadTo(rv::T1,
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::T0),
                              Expr::makeImm(4))),
         Stmt::makeCall(Expr::makeReg(rv::T1), {Expr::makeReg(rv::A1)})},
        retTerm(), {}));
    return fn;
}

void testVptrStorePromotionImmObjUpgrades() {
    BinaryImage img = makeVcallImage();
    ImageProgramView view(img);
    const std::vector<VtableInfo> vts = makeVtables();

    Function fn = immStoreVcallFunction();
    annotate(fn, view, vts);
    const VcallTarget* t = onlyVcall(fn);
    CHECK(t != nullptr);
    if (t) {
        // Exactly one hit and it is PROVEN — the candidate from the
        // writable-object image-byte proof must be superseded.
        CHECK(t->proven == true);
        CHECK(t->target == 0x1040);
        CHECK(t->name == "A::vfunc1");
    }
}

// `*(a0) = *srcObj; t0 = *(a0); t1 = *(t0 + 4); call t1` — the stored
// vptr word is itself loaded from `srcObj`. v4: when srcObj's bytes
// are read-only image data holding the vtable address point, the
// stored value is a must-fact and promotion applies.
Function thisStoreLoadVcallFunction(Addr srcObj) {
    Function fn;
    fn.name = "ctorvcallload";
    fn.address = 0x2000;  // not a vtable method: no this-param proof
    fn.size = 0x40;
    fn.entry = 0;
    fn.blocks.push_back(mkBlock(
        0, 0x1000,
        {Stmt::makeStore(Expr::makeReg(rv::A0),
                         Expr::makeLoad(Expr::makeImm(
                                           static_cast<int64_t>(srcObj)),
                                         4, true),
                         4),
         loadTo(rv::T0, Expr::makeReg(rv::A0)),
         loadTo(rv::T1,
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::T0),
                              Expr::makeImm(4))),
         Stmt::makeCall(Expr::makeReg(rv::T1), {Expr::makeReg(rv::A1)})},
        retTerm(), {}));
    return fn;
}

void testVptrStorePromotionRoLoadProven() {
    BinaryImage img = makeVcallImage();
    ImageProgramView view(img);
    const std::vector<VtableInfo> vts = makeVtables();

    // srcObj = 0x8000 (.rodata): *(0x8000) is the constant vtable
    // address point 0x8040 — a must-fact, so the store proves the
    // vptr word and the site promotes to PROVEN.
    Function fn = thisStoreLoadVcallFunction(0x8000);
    annotate(fn, view, vts);
    const VcallTarget* t = onlyVcall(fn);
    CHECK(t != nullptr);
    if (t) {
        CHECK(t->proven == true);
        CHECK(t->target == 0x1040);
        CHECK(t->name == "A::vfunc1");
    }
}

void testVptrStorePromotionRwLoadRejected() {
    BinaryImage img = makeVcallImage();
    ImageProgramView view(img);
    const std::vector<VtableInfo> vts = makeVtables();

    // srcObj = 0x9000 (.data): the same vptr bytes but writable — a
    // store could have changed them, so the loaded value is only a
    // candidate and cannot promote. No other proof applies (the vptr
    // load goes through a0 in a non-method function): unannotated.
    Function fn = thisStoreLoadVcallFunction(0x9000);
    annotate(fn, view, vts);
    CHECK(onlyVcall(fn) == nullptr);
}

void testVptrStorePromotionClobberBetween() {
    BinaryImage img = makeVcallImage();
    ImageProgramView view(img);
    const std::vector<VtableInfo> vts = makeVtables();

    // A call between the vptr store and the vptr load could write
    // through an escaped pointer — the window is not clean.
    Function fn;
    fn.name = "ctorvcallclob";
    fn.address = 0x2000;
    fn.size = 0x40;
    fn.entry = 0;
    fn.blocks.push_back(mkBlock(
        0, 0x1000,
        {Stmt::makeStore(Expr::makeReg(rv::A0), Expr::makeImm(0x8040), 4),
         Stmt::makeCall(Expr::makeImm(0x2000), {Expr::makeReg(rv::A1)}),
         loadTo(rv::T0, Expr::makeReg(rv::A0)),
         loadTo(rv::T1,
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::T0),
                              Expr::makeImm(4))),
         Stmt::makeCall(Expr::makeReg(rv::T1), {Expr::makeReg(rv::A1)})},
        retTerm(), {}));
    annotate(fn, view, vts);
    CHECK(onlyVcall(fn) == nullptr);
}

void testVptrStorePromotionStoreAfterLoad() {
    BinaryImage img = makeVcallImage();
    ImageProgramView view(img);
    const std::vector<VtableInfo> vts = makeVtables();

    // The store executes AFTER the vptr word is read — it cannot be
    // the value the load observed.
    Function fn;
    fn.name = "ctorvcalllate";
    fn.address = 0x2000;
    fn.size = 0x40;
    fn.entry = 0;
    fn.blocks.push_back(mkBlock(
        0, 0x1000,
        {loadTo(rv::T0, Expr::makeReg(rv::A0)),
         Stmt::makeStore(Expr::makeReg(rv::A0), Expr::makeImm(0x8040), 4),
         loadTo(rv::T1,
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::T0),
                              Expr::makeImm(4))),
         Stmt::makeCall(Expr::makeReg(rv::T1), {Expr::makeReg(rv::A1)})},
        retTerm(), {}));
    annotate(fn, view, vts);
    CHECK(onlyVcall(fn) == nullptr);
}

void testVptrStorePromotionAmbiguousStores() {
    BinaryImage img = makeVcallImage();
    ImageProgramView view(img);
    const std::vector<VtableInfo> vts = makeVtables();

    // Two stores to the same vptr word: the reaching value is
    // ambiguous, so no promotion.
    Function fn;
    fn.name = "ctorvcallamb";
    fn.address = 0x2000;
    fn.size = 0x40;
    fn.entry = 0;
    fn.blocks.push_back(mkBlock(
        0, 0x1000,
        {Stmt::makeStore(Expr::makeReg(rv::A0), Expr::makeImm(0x8040), 4),
         Stmt::makeStore(Expr::makeReg(rv::A0), Expr::makeImm(0x8040), 4),
         loadTo(rv::T0, Expr::makeReg(rv::A0)),
         loadTo(rv::T1,
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::T0),
                              Expr::makeImm(4))),
         Stmt::makeCall(Expr::makeReg(rv::T1), {Expr::makeReg(rv::A1)})},
        retTerm(), {}));
    annotate(fn, view, vts);
    CHECK(onlyVcall(fn) == nullptr);
}

void testVptrStorePromotionNonVtableValue() {
    BinaryImage img = makeVcallImage();
    ImageProgramView view(img);
    const std::vector<VtableInfo> vts = makeVtables();

    // The stored word is not a discovered vtable address point.
    Function fn;
    fn.name = "ctorvcallbad";
    fn.address = 0x2000;
    fn.size = 0x40;
    fn.entry = 0;
    fn.blocks.push_back(mkBlock(
        0, 0x1000,
        {Stmt::makeStore(Expr::makeReg(rv::A0), Expr::makeImm(0x9999), 4),
         loadTo(rv::T0, Expr::makeReg(rv::A0)),
         loadTo(rv::T1,
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::T0),
                              Expr::makeImm(4))),
         Stmt::makeCall(Expr::makeReg(rv::T1), {Expr::makeReg(rv::A1)})},
        retTerm(), {}));
    annotate(fn, view, vts);
    CHECK(onlyVcall(fn) == nullptr);
}

void testVptrStorePromotionCrossBlock() {
    BinaryImage img = makeVcallImage();
    ImageProgramView view(img);
    const std::vector<VtableInfo> vts = makeVtables();

    // Store in dominating block0; vptr load + dispatch in block1.
    Function fn;
    fn.name = "ctorvcallxb";
    fn.address = 0x2000;
    fn.size = 0x40;
    fn.entry = 0;
    fn.blocks.push_back(mkBlock(
        0, 0x1000,
        {Stmt::makeStore(Expr::makeReg(rv::A0), Expr::makeImm(0x8040), 4)},
        jumpTerm(0x1010), {1}));
    fn.blocks.push_back(mkBlock(
        1, 0x1010,
        {loadTo(rv::T0, Expr::makeReg(rv::A0)),
         loadTo(rv::T1,
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::T0),
                              Expr::makeImm(4))),
         Stmt::makeCall(Expr::makeReg(rv::T1), {Expr::makeReg(rv::A1)})},
        retTerm(), {}));
    annotate(fn, view, vts);
    const VcallTarget* t = onlyVcall(fn);
    CHECK(t != nullptr);
    if (t) {
        CHECK(t->proven == true);
        CHECK(t->target == 0x1040);
        CHECK(t->name == "A::vfunc1");
    }
}

void testVptrStorePromotionCrossBlockClobber() {
    BinaryImage img = makeVcallImage();
    ImageProgramView view(img);
    const std::vector<VtableInfo> vts = makeVtables();

    // block0 stores, block1 makes a call (may write through an escaped
    // pointer), block2 loads + dispatches — window not clean.
    Function fn;
    fn.name = "ctorvcallxbclob";
    fn.address = 0x2000;
    fn.size = 0x40;
    fn.entry = 0;
    fn.blocks.push_back(mkBlock(
        0, 0x1000,
        {Stmt::makeStore(Expr::makeReg(rv::A0), Expr::makeImm(0x8040), 4)},
        jumpTerm(0x1010), {1}));
    fn.blocks.push_back(mkBlock(
        1, 0x1010,
        {Stmt::makeCall(Expr::makeImm(0x2000), {Expr::makeReg(rv::A1)})},
        jumpTerm(0x1020), {2}));
    fn.blocks.push_back(mkBlock(
        2, 0x1020,
        {loadTo(rv::T0, Expr::makeReg(rv::A0)),
         loadTo(rv::T1,
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::T0),
                              Expr::makeImm(4))),
         Stmt::makeCall(Expr::makeReg(rv::T1), {Expr::makeReg(rv::A1)})},
        retTerm(), {}));
    annotate(fn, view, vts);
    CHECK(onlyVcall(fn) == nullptr);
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
    testVtableCallAnnotation();
    testVtableCallWritableObjectCandidate();
    testVtableCallParamThisUnproven();
    testThisParamVcallCandidate();
    testThisParamWrongSlotUnproven();
    testThisParamClobberedByEarlierCall();
    testThisParamThisRedefined();
    testCrossBlockConstantVcallProven();
    testCrossBlockThisParamVcall();
    testCrossBlockClobberedDefUnproven();
    testCrossBlockAmbiguousDefUnproven();
    testThisParamHoistedVptrLoadCandidate();
    testHoistedThisSameBlockCandidate();
    testHoistedThisCrossBlockCandidate();
    testHoistedThisLateCopyUnproven();
    testHoistedThisMergeCandidate();
    testHoistedThisMergeClobberUnproven();
    testSecondaryVptrThisParamCandidate();
    testSecondaryVptrOffsetMismatchUnproven();
    testSecondaryVptrForeignGroupUnproven();
    testThisAdjustmentThunkResolves();
    testNonThisArgAdjustThunkResolves();
    testNonThisArgNonSelfWriteRejected();
    testMultiBlockThunkResolves();
    testMultiBlockThunkStoreVeto();
    testJalrGotThunkResolves();
    testJalrVirtualThunkResolves();
    testJalrThisLoadRejected();
    testJalrBadTargetRejected();
    testVptrStorePromotionThisProven();
    testVptrStorePromotionImmObjUpgrades();
    testVptrStorePromotionRoLoadProven();
    testVptrStorePromotionRwLoadRejected();
    testVptrStorePromotionClobberBetween();
    testVptrStorePromotionStoreAfterLoad();
    testVptrStorePromotionAmbiguousStores();
    testVptrStorePromotionNonVtableValue();
    testVptrStorePromotionCrossBlock();
    testVptrStorePromotionCrossBlockClobber();
    if (failures == 0) {
        std::printf("icall_resolve_tests: all checks passed\n");
        return 0;
    }
    std::fprintf(stderr, "icall_resolve_tests: %d check(s) failed\n",
                 failures);
    return 1;
}
