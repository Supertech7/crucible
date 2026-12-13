// Bitfield recovery — multi-store insert sequences: register-chained
// read-modify-write updates (`t0 = *p; r1 = (t0 & ~m1) | i1; *p = r1;
// r2 = (r1 & ~m2) | i2; *p = r2`) where each commit store writes the whole
// running word. The chain temps join the bitfield temp lookup so extracts
// and later inserts still print as bitfield members, commit stores keep
// their raw full-word form, and unsafe uses (extracting a still-pending
// field, foreign stores, cross-block uses) conservatively veto recovery.
// Also covers value-temp splitting: `t = x & mask` / `t = w & maskAtN`
// defined by a separate statement and seen through by the insert and
// extract matchers, with the same barrier discipline (an intervening
// memory write or cross-block use vetoes the temp and the container).
// Self-contained CHECK harness; see the CMakeLists.txt dc_bitfield_tests
// block for the build wiring.

#include "dc/elf.hpp"
#include "dc/emit.hpp"
#include "dc/ir.hpp"

#include <cstdint>
#include <cstdio>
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

using dc::BinOp;
using dc::Expr;
using dc::ExprPtr;
using dc::Stmt;

ExprPtr addrOf(uint32_t base, int64_t off) {
    return off == 0
               ? Expr::makeReg(base)
               : Expr::makeBin(BinOp::Add, Expr::makeReg(base),
                                Expr::makeImm(off));
}
ExprPtr load4Of(ExprPtr a) {
    return Expr::makeLoad(std::move(a), 4, true);
}

// Builds a one-block (or explicit-blocks) RV32 function and emits it.
// Same hand-rolled IR style as tests.cpp's bitfield cases.
struct Fixture {
    dc::ElfFile emptyElf;
    // Neighboring byte field keeps the aggregate a struct (two offsets).
    std::vector<Stmt> secondField() {
        return {Stmt::makeStore(addrOf(dc::rv::A1, 4),
                                 Expr::makeReg(dc::rv::A2), 2),
                Stmt::makeAssign(dc::rv::A4,
                                 Expr::makeLoad(addrOf(dc::rv::A1, 4), 2,
                                                 true))};
    }
    dc::Function oneBlock(std::vector<Stmt> stmts, ExprPtr retVal) {
        dc::Function fn;
        fn.name = "bf";
        fn.address = 0x1000;
        fn.entry = 0;
        dc::BasicBlock b;
        b.id = 0;
        b.start = 0x1000;
        b.end = 0x1008;
        b.stmts = std::move(stmts);
        b.term.kind = dc::TermKind::Return;
        b.term.retVal = std::move(retVal);
        fn.blocks.push_back(b);
        return fn;
    }
    std::string emit(dc::Function& fn) {
        return dc::emitFunction(fn, emptyElf).text;
    }
    std::string emitSlots(dc::Function fn, dc::FnFrameSlots& fs) {
        return dc::emitFunction(fn, emptyElf, true, nullptr, nullptr,
                                nullptr, nullptr, nullptr, nullptr, &fs)
            .text;
    }
};

// `(base & preserveMask) | insert` update expression.
ExprPtr upd(uint32_t baseReg, uint32_t preserveMask, ExprPtr insert) {
    return Expr::makeBin(BinOp::Or,
                         Expr::makeBin(BinOp::And, Expr::makeReg(baseReg),
                                       Expr::makeImm(
                                           static_cast<int64_t>(
                                               preserveMask))),
                         std::move(insert));
}
// `(v & fieldMask) << n` insert value.
ExprPtr insMasked(uint32_t vreg, uint32_t fieldMask, int n) {
    return Expr::makeBin(
        BinOp::Shl,
        Expr::makeBin(BinOp::And, Expr::makeReg(vreg),
                      Expr::makeImm(fieldMask)),
        Expr::makeImm(n));
}
// `(v << n) & maskAtN` insert value.
ExprPtr insAt(uint32_t vreg, int n, uint32_t maskAtN) {
    return Expr::makeBin(
        BinOp::And,
        Expr::makeBin(BinOp::Shl, Expr::makeReg(vreg), Expr::makeImm(n)),
        Expr::makeImm(static_cast<int64_t>(maskAtN)));
}

void testChainBasic() {
    // t0 = *a1; t1 = (t0 & ~0x38) | ((a2 & 7) << 3); *a1 = t1;
    // t2 = (t1 & ~0xF00) | ((a2 << 8) & 0xF00); *a1 = t2;
    // a0 = (t2 >> 3) & 7  — extract AFTER both commits: safe.
    Fixture f;
    std::vector<Stmt> stmts{
        Stmt::makeAssign(dc::rv::T0, load4Of(addrOf(dc::rv::A1, 0))),
        Stmt::makeAssign(dc::rv::T1,
                         upd(dc::rv::T0, 0xFFFFFFC7u,
                             insMasked(dc::rv::A2, 7, 3))),
        Stmt::makeStore(addrOf(dc::rv::A1, 0), Expr::makeReg(dc::rv::T1),
                        4),
        Stmt::makeAssign(dc::rv::T2,
                         upd(dc::rv::T1, 0xFFFFF0FFu,
                             insAt(dc::rv::A2, 8, 0xF00))),
        Stmt::makeStore(addrOf(dc::rv::A1, 0), Expr::makeReg(dc::rv::T2),
                        4),
        Stmt::makeAssign(
            dc::rv::A0,
            Expr::makeBin(BinOp::And,
                          Expr::makeBin(BinOp::Shr,
                                        Expr::makeReg(dc::rv::T2),
                                        Expr::makeImm(3)),
                          Expr::makeImm(7)))};
    for (auto& s : f.secondField()) stmts.push_back(std::move(s));
    auto fn = f.oneBlock(std::move(stmts), Expr::makeReg(dc::rv::A0));
    const std::string out = f.emit(fn);
    CHECK(out.find("struct __attribute__((packed)) S_a1") !=
          std::string::npos);
    CHECK(out.find("f_0_b3_5 : 3;") != std::string::npos);
    CHECK(out.find("f_0_b8_11 : 4;") != std::string::npos);
    // The post-commit extract prints the bitfield member.
    CHECK(out.find("->f_0_b3_5") != std::string::npos);
    // The raw extract form must not survive.
    CHECK(out.find(">> 3) & 7") == std::string::npos);
}

void testPendingExtractVetoes() {
    // Same chain, but the extract of the JUST-written field happens while
    // it is still pending (before the commit store): the register holds
    // the inserted value but memory does not — member access would read
    // stale bits, so the temp must be rejected and the whole offset vetoed.
    Fixture f;
    std::vector<Stmt> stmts{
        Stmt::makeAssign(dc::rv::T0, load4Of(addrOf(dc::rv::A1, 0))),
        Stmt::makeAssign(dc::rv::T1,
                         upd(dc::rv::T0, 0xFFFFFFC7u,
                             insMasked(dc::rv::A2, 7, 3))),
        // Unsafe: extracts t1's pending [3,5] before *a1 = t1 commits it.
        Stmt::makeAssign(
            dc::rv::A0,
            Expr::makeBin(BinOp::And,
                          Expr::makeBin(BinOp::Shr,
                                        Expr::makeReg(dc::rv::T1),
                                        Expr::makeImm(3)),
                          Expr::makeImm(7))),
        Stmt::makeStore(addrOf(dc::rv::A1, 0), Expr::makeReg(dc::rv::T1),
                        4)};
    for (auto& s : f.secondField()) stmts.push_back(std::move(s));
    auto fn = f.oneBlock(std::move(stmts), Expr::makeReg(dc::rv::A0));
    const std::string out = f.emit(fn);
    CHECK(out.find("_b3_5") == std::string::npos);
    CHECK(out.find("int32_t f_0;") != std::string::npos);
}

void testInsertStoreThroughChainTemp() {
    // After the commit publishes t1, a DIRECT insert store
    // `*a1 = (t1 & ~0xF00) | ((a2 << 8) & 0xF00)` uses t1 in preserve
    // position — pending is empty so it is safe, and the emitter prints a
    // real bitfield member store.
    Fixture f;
    std::vector<Stmt> stmts{
        Stmt::makeAssign(dc::rv::T0, load4Of(addrOf(dc::rv::A1, 0))),
        Stmt::makeAssign(dc::rv::T1,
                         upd(dc::rv::T0, 0xFFFFFFC7u,
                             insMasked(dc::rv::A2, 7, 3))),
        Stmt::makeStore(addrOf(dc::rv::A1, 0), Expr::makeReg(dc::rv::T1),
                        4),
        Stmt::makeStore(
            addrOf(dc::rv::A1, 0),
            upd(dc::rv::T1, 0xFFFFF0FFu, insAt(dc::rv::A2, 8, 0xF00)), 4)};
    for (auto& s : f.secondField()) stmts.push_back(std::move(s));
    auto fn = f.oneBlock(std::move(stmts), Expr::makeReg(dc::rv::A0));
    const std::string out = f.emit(fn);
    CHECK(out.find("f_0_b3_5 : 3;") != std::string::npos);
    CHECK(out.find("f_0_b8_11 : 4;") != std::string::npos);
    CHECK(out.find("->f_0_b8_11 = a2 & 15;") != std::string::npos);
}

void testForeignStoreKillsChain() {
    // A foreign full-word store between two commits kills the chain
    // temps; the second `*a1 = t1` is then an unrecognized plain store
    // and vetoes the offset back to the byte field.
    Fixture f;
    std::vector<Stmt> stmts{
        Stmt::makeAssign(dc::rv::T0, load4Of(addrOf(dc::rv::A1, 0))),
        Stmt::makeAssign(dc::rv::T1,
                         upd(dc::rv::T0, 0xFFFFFFC7u,
                             insMasked(dc::rv::A2, 7, 3))),
        Stmt::makeStore(addrOf(dc::rv::A1, 0), Expr::makeReg(dc::rv::T1),
                        4),
        // Plain full-word store to the SAME container: kills the chain
        // temps (memory no longer tracks any register value).
        Stmt::makeStore(addrOf(dc::rv::A1, 0), Expr::makeReg(dc::rv::A2),
                        4),
        Stmt::makeStore(addrOf(dc::rv::A1, 0), Expr::makeReg(dc::rv::T1),
                        4)};
    for (auto& s : f.secondField()) stmts.push_back(std::move(s));
    auto fn = f.oneBlock(std::move(stmts), Expr::makeReg(dc::rv::A0));
    const std::string out = f.emit(fn);
    CHECK(out.find("_b3_5") == std::string::npos);
    CHECK(out.find("int32_t f_0;") != std::string::npos);
}

void testCrossBlockVetoes() {
    // The update def lives in block 0 but the commit store and an exposed
    // extract live in block 1: cross-block container temps are never
    // qualified, the commit store stays a plain store, and the offset
    // vetoes back to the byte field.
    Fixture f;
    dc::Function fn;
    fn.name = "bf";
    fn.address = 0x1000;
    fn.entry = 0;
    dc::BasicBlock b0;
    b0.id = 0;
    b0.start = 0x1000;
    b0.end = 0x1008;
    b0.stmts = {
        Stmt::makeAssign(dc::rv::T0, load4Of(addrOf(dc::rv::A1, 0))),
        Stmt::makeAssign(dc::rv::T1,
                         upd(dc::rv::T0, 0xFFFFFFC7u,
                             insMasked(dc::rv::A2, 7, 3)))};
    b0.term.kind = dc::TermKind::Jump;
    b0.term.target = 0x1008;
    dc::BasicBlock b1;
    b1.id = 1;
    b1.start = 0x1008;
    b1.end = 0x1010;
    b1.stmts = {
        Stmt::makeStore(addrOf(dc::rv::A1, 0), Expr::makeReg(dc::rv::T1),
                        4),
        Stmt::makeAssign(
            dc::rv::A0,
            Expr::makeBin(BinOp::And,
                          Expr::makeBin(BinOp::Shr,
                                        Expr::makeReg(dc::rv::T1),
                                        Expr::makeImm(3)),
                          Expr::makeImm(7)))};
    for (auto& s : f.secondField()) b1.stmts.push_back(std::move(s));
    b1.term.kind = dc::TermKind::Return;
    b1.term.retVal = Expr::makeReg(dc::rv::A0);
    fn.blocks = {b0, b1};
    const std::string out = f.emit(fn);
    CHECK(out.find("_b3_5") == std::string::npos);
    CHECK(out.find("int32_t f_0;") != std::string::npos);
}

void testDisjointPendingInsertStore() {
    // An insert store through a chain temp whose pending field is NOT
    // covered by the store's own field must be rejected: the machine
    // preserve side reads the register (with the pending insert) while a
    // bitfield member store would preserve stale memory bits.
    Fixture f;
    std::vector<Stmt> stmts{
        Stmt::makeAssign(dc::rv::T0, load4Of(addrOf(dc::rv::A1, 0))),
        Stmt::makeAssign(dc::rv::T1,
                         upd(dc::rv::T0, 0xFFFFFFC7u,
                             insMasked(dc::rv::A2, 7, 3))),
        // NO commit store: t1 still pending [3,5].
        // Insert into DISJOINT field [8,11]: preserve reads ~0xF00 which
        // includes pending [3,5] -> unsafe -> t1 rejected -> plain store
        // vetoes the offset.
        Stmt::makeStore(
            addrOf(dc::rv::A1, 0),
            upd(dc::rv::T1, 0xFFFFF0FFu, insAt(dc::rv::A2, 8, 0xF00)), 4)};
    for (auto& s : f.secondField()) stmts.push_back(std::move(s));
    auto fn = f.oneBlock(std::move(stmts), Expr::makeReg(dc::rv::A0));
    const std::string out = f.emit(fn);
    CHECK(out.find("_b8_11") == std::string::npos);
    CHECK(out.find("int32_t f_0;") != std::string::npos);
}

void testValueTempInsert() {
    // Value temps on the insert side, two shapes in one function:
    //   t1 = a2 & 7;              // bare `t1 << 3` needs the temp's def
    //   *a1 = (w & ~0x38) | (t1 << 3);          // to prove the value fits
    //   t2 = (a2 & 15) << 8;      // whole insert expr through the temp
    //   *a1 = (w & ~0xF00) | t2;                // inserted side is bare Reg
    Fixture f;
    std::vector<Stmt> stmts{
        Stmt::makeAssign(dc::rv::T0, Expr::makeBin(BinOp::And,
                                                 Expr::makeReg(dc::rv::A2),
                                                 Expr::makeImm(7))),
        Stmt::makeStore(
            addrOf(dc::rv::A1, 0),
            Expr::makeBin(
                BinOp::Or,
                Expr::makeBin(BinOp::And, load4Of(addrOf(dc::rv::A1, 0)),
                              Expr::makeImm(-57)),  // ~0x38
                Expr::makeBin(BinOp::Shl, Expr::makeReg(dc::rv::T0),
                              Expr::makeImm(3))),
            4),
        Stmt::makeAssign(dc::rv::T1,
                         Expr::makeBin(
                             BinOp::Shl,
                             Expr::makeBin(BinOp::And,
                                           Expr::makeReg(dc::rv::A2),
                                           Expr::makeImm(15)),
                             Expr::makeImm(8))),
        Stmt::makeStore(
            addrOf(dc::rv::A1, 0),
            Expr::makeBin(
                BinOp::Or,
                Expr::makeBin(BinOp::And, load4Of(addrOf(dc::rv::A1, 0)),
                              Expr::makeImm(-3841)),  // ~0xF00
                Expr::makeReg(dc::rv::T1)),
            4)};
    for (auto& s : f.secondField()) stmts.push_back(std::move(s));
    auto fn = f.oneBlock(std::move(stmts), Expr::makeReg(dc::rv::A0));
    const std::string out = f.emit(fn);
    CHECK(out.find("struct __attribute__((packed)) S_a1") !=
          std::string::npos);
    CHECK(out.find("f_0_b3_5 : 3;") != std::string::npos);
    CHECK(out.find("f_0_b8_11 : 4;") != std::string::npos);
    // First store: the temp register is the printed value.
    CHECK(out.find("->f_0_b3_5 = t0 & 7;") != std::string::npos);
    // Second store: the temp's defining expr supplies the value, unwrapped
    // to `a2` by the redundant `& 15`.
    CHECK(out.find("->f_0_b8_11 = a2 & 15;") != std::string::npos);
}

void testValueTempExtract() {
    // Temp-split extract: `t0 = w & 0x38` captures the masked container;
    // `(t0 >> 3) & 7` at the use site is bits [3,5] of w. The temp's
    // defining load is consumed (tempDef), the use prints the member.
    Fixture f;
    std::vector<Stmt> stmts{
        Stmt::makeAssign(dc::rv::T0,
                         Expr::makeBin(BinOp::And, load4Of(addrOf(dc::rv::A1, 0)),
                                       Expr::makeImm(0x38))),
        Stmt::makeAssign(
            dc::rv::A0,
            Expr::makeBin(BinOp::And,
                          Expr::makeBin(BinOp::Shr,
                                        Expr::makeReg(dc::rv::T0),
                                        Expr::makeImm(3)),
                          Expr::makeImm(7)))};
    for (auto& s : f.secondField()) stmts.push_back(std::move(s));
    auto fn = f.oneBlock(std::move(stmts), Expr::makeReg(dc::rv::A0));
    const std::string out = f.emit(fn);
    CHECK(out.find("f_0_b3_5 : 3;") != std::string::npos);
    CHECK(out.find("->f_0_b3_5") != std::string::npos);
    CHECK(out.find(">> 3) & 7") == std::string::npos);
}

void testValueTempBarrierVetoes() {
    // Same temp-split extract, but a store to unrelated memory sits
    // between the temp's definition and its exposed use: the member
    // access would re-read memory the register snapshot may not match,
    // so the temp is rejected, its defining load counts as plain, and
    // the offset vetoes back to the byte field.
    Fixture f;
    std::vector<Stmt> stmts{
        Stmt::makeAssign(dc::rv::T0,
                         Expr::makeBin(BinOp::And, load4Of(addrOf(dc::rv::A1, 0)),
                                       Expr::makeImm(0x38))),
        // Full-word store to the SAME container: a memory barrier for
        // the temp (stores resolving to disjoint containers are excused).
        Stmt::makeStore(addrOf(dc::rv::A1, 0), Expr::makeReg(dc::rv::A2),
                        4),
        Stmt::makeAssign(
            dc::rv::A0,
            Expr::makeBin(BinOp::And,
                          Expr::makeBin(BinOp::Shr,
                                        Expr::makeReg(dc::rv::T0),
                                        Expr::makeImm(3)),
                          Expr::makeImm(7)))};
    for (auto& s : f.secondField()) stmts.push_back(std::move(s));
    auto fn = f.oneBlock(std::move(stmts), Expr::makeReg(dc::rv::A0));
    const std::string out = f.emit(fn);
    CHECK(out.find("_b3_5") == std::string::npos);
    CHECK(out.find("int32_t f_0;") != std::string::npos);
}

void testValueTempCrossBlockVetoes() {
    // The temp is defined in block 0 but its exposed extract use lives in
    // block 1: cross-block value temps are never qualified, so the
    // extract stays raw and the defining load vetoes the offset.
    Fixture f;
    dc::Function fn;
    fn.name = "bf";
    fn.address = 0x1000;
    fn.entry = 0;
    dc::BasicBlock b0;
    b0.id = 0;
    b0.start = 0x1000;
    b0.end = 0x1008;
    b0.stmts = {Stmt::makeAssign(
        dc::rv::T0,
        Expr::makeBin(BinOp::And, load4Of(addrOf(dc::rv::A1, 0)),
                      Expr::makeImm(0x38)))};
    b0.term.kind = dc::TermKind::Jump;
    b0.term.target = 0x1008;
    dc::BasicBlock b1;
    b1.id = 1;
    b1.start = 0x1008;
    b1.end = 0x1010;
    b1.stmts = {
        Stmt::makeAssign(
            dc::rv::A0,
            Expr::makeBin(BinOp::And,
                          Expr::makeBin(BinOp::Shr,
                                        Expr::makeReg(dc::rv::T0),
                                        Expr::makeImm(3)),
                          Expr::makeImm(7)))};
    for (auto& s : f.secondField()) b1.stmts.push_back(std::move(s));
    b1.term.kind = dc::TermKind::Return;
    b1.term.retVal = Expr::makeReg(dc::rv::A0);
    fn.blocks = {b0, b1};
    const std::string out = f.emit(fn);
    CHECK(out.find("_b3_5") == std::string::npos);
    CHECK(out.find("int32_t f_0;") != std::string::npos);
}

void testValueTempChainExtract() {
    // Temp-of-temp chain on the extract side:
    //   t0 = *a1 & 0x38;   t1 = t0 >> 1;   a0 = (t1 >> 2) & 7
    // resolves through two value-temp layers to container bits [3,5].
    Fixture f;
    std::vector<Stmt> stmts{
        Stmt::makeAssign(dc::rv::T0,
                         Expr::makeBin(BinOp::And,
                                       load4Of(addrOf(dc::rv::A1, 0)),
                                       Expr::makeImm(0x38))),
        Stmt::makeAssign(dc::rv::T1,
                         Expr::makeBin(BinOp::Shr,
                                       Expr::makeReg(dc::rv::T0),
                                       Expr::makeImm(1))),
        Stmt::makeAssign(
            dc::rv::A0,
            Expr::makeBin(BinOp::And,
                          Expr::makeBin(BinOp::Shr,
                                        Expr::makeReg(dc::rv::T1),
                                        Expr::makeImm(2)),
                          Expr::makeImm(7)))};
    for (auto& s : f.secondField()) stmts.push_back(std::move(s));
    auto fn = f.oneBlock(std::move(stmts), Expr::makeReg(dc::rv::A0));
    const std::string out = f.emit(fn);
    CHECK(out.find("f_0_b3_5 : 3;") != std::string::npos);
    CHECK(out.find("->f_0_b3_5") != std::string::npos);
    CHECK(out.find(">> 2) & 7") == std::string::npos);
}

void testValueTempChainInsert() {
    // Temp-of-temp chain on the insert side:
    //   t0 = a2 & 7;   t1 = (t0 & 7) << 3;
    //   *a1 = (*a1 & ~0x38) | t1
    Fixture f;
    std::vector<Stmt> stmts{
        Stmt::makeAssign(dc::rv::T0,
                         Expr::makeBin(BinOp::And,
                                       Expr::makeReg(dc::rv::A2),
                                       Expr::makeImm(7))),
        Stmt::makeAssign(dc::rv::T1,
                         Expr::makeBin(
                             BinOp::Shl,
                             Expr::makeBin(BinOp::And,
                                           Expr::makeReg(dc::rv::T0),
                                           Expr::makeImm(7)),
                             Expr::makeImm(3))),
        Stmt::makeStore(
            addrOf(dc::rv::A1, 0),
            Expr::makeBin(
                BinOp::Or,
                Expr::makeBin(BinOp::And, load4Of(addrOf(dc::rv::A1, 0)),
                              Expr::makeImm(-57)),  // ~0x38
                Expr::makeReg(dc::rv::T1)),
            4)};
    for (auto& s : f.secondField()) stmts.push_back(std::move(s));
    auto fn = f.oneBlock(std::move(stmts), Expr::makeReg(dc::rv::A0));
    const std::string out = f.emit(fn);
    CHECK(out.find("f_0_b3_5 : 3;") != std::string::npos);
    CHECK(out.find("->f_0_b3_5 = t0 & 7;") != std::string::npos);
}

void testValueTempChainBarrierVetoes() {
    // Same chain shape, but a foreign store sits BETWEEN the two temp
    // definitions: the outer temp's window reaches back to the innermost
    // def, sees the barrier, and vetoes — the extract stays raw and the
    // container keeps its byte field.
    Fixture f;
    std::vector<Stmt> stmts{
        Stmt::makeAssign(dc::rv::T0,
                         Expr::makeBin(BinOp::And,
                                       load4Of(addrOf(dc::rv::A1, 0)),
                                       Expr::makeImm(0x38))),
        // Full-word store to the SAME container: a memory barrier for
        // the whole chain window (disjoint-container stores are excused).
        Stmt::makeStore(addrOf(dc::rv::A1, 0), Expr::makeReg(dc::rv::A2),
                        4),
        Stmt::makeAssign(dc::rv::T1,
                         Expr::makeBin(BinOp::Shr,
                                       Expr::makeReg(dc::rv::T0),
                                       Expr::makeImm(1))),
        Stmt::makeAssign(
            dc::rv::A0,
            Expr::makeBin(BinOp::And,
                          Expr::makeBin(BinOp::Shr,
                                        Expr::makeReg(dc::rv::T1),
                                        Expr::makeImm(2)),
                          Expr::makeImm(7)))};
    for (auto& s : f.secondField()) stmts.push_back(std::move(s));
    auto fn = f.oneBlock(std::move(stmts), Expr::makeReg(dc::rv::A0));
    const std::string out = f.emit(fn);
    CHECK(out.find("_b3_5") == std::string::npos);
    CHECK(out.find("int32_t f_0;") != std::string::npos);
}

void testValueTempChainMultiDefVetoes() {
    // "Branching" temp def: t0 is defined twice (two paths merged), so it
    // is not a single-definition temp and t1 = t0 >> 1 cannot resolve
    // through it. The raw container loads count as plain accesses and
    // veto the offset back to the byte field.
    Fixture f;
    std::vector<Stmt> stmts{
        Stmt::makeAssign(dc::rv::T0,
                         Expr::makeBin(BinOp::And,
                                       load4Of(addrOf(dc::rv::A1, 0)),
                                       Expr::makeImm(0x38))),
        Stmt::makeAssign(dc::rv::T0,
                         Expr::makeBin(BinOp::And,
                                       load4Of(addrOf(dc::rv::A1, 0)),
                                       Expr::makeImm(0x38))),
        Stmt::makeAssign(dc::rv::T1,
                         Expr::makeBin(BinOp::Shr,
                                       Expr::makeReg(dc::rv::T0),
                                       Expr::makeImm(1))),
        Stmt::makeAssign(
            dc::rv::A0,
            Expr::makeBin(BinOp::And,
                          Expr::makeBin(BinOp::Shr,
                                        Expr::makeReg(dc::rv::T1),
                                        Expr::makeImm(2)),
                          Expr::makeImm(7)))};
    for (auto& s : f.secondField()) stmts.push_back(std::move(s));
    auto fn = f.oneBlock(std::move(stmts), Expr::makeReg(dc::rv::A0));
    const std::string out = f.emit(fn);
    CHECK(out.find("_b3_5") == std::string::npos);
    CHECK(out.find("int32_t f_0;") != std::string::npos);
}

void testValueTempSignExtract() {
    // Sign-extended extract through a value temp:
    //   t0 = *a1 & 0x17F   (covers bits [0,6] but is not a low-ones mask,
    //                      so the def itself is not an extract idiom)
    //   a0 = (t0 << 25) >>s 25   -> signed field [0,6]
    Fixture f;
    std::vector<Stmt> stmts{
        Stmt::makeAssign(dc::rv::T0,
                         Expr::makeBin(BinOp::And,
                                       load4Of(addrOf(dc::rv::A1, 0)),
                                       Expr::makeImm(0x17F))),
        Stmt::makeAssign(
            dc::rv::A0,
            Expr::makeBin(
                BinOp::Sar,
                Expr::makeBin(BinOp::Shl, Expr::makeReg(dc::rv::T0),
                              Expr::makeImm(25)),
                Expr::makeImm(25)))};
    for (auto& s : f.secondField()) stmts.push_back(std::move(s));
    auto fn = f.oneBlock(std::move(stmts), Expr::makeReg(dc::rv::A0));
    const std::string out = f.emit(fn);
    CHECK(out.find("f_0_b0_6 : 7;") != std::string::npos);
    CHECK(out.find("->f_0_b0_6") != std::string::npos);
}

void testValueTempSignExtractMaskVetoes() {
    // Same sign idiom but the temp's mask (0x5F) leaves bit 5 clear:
    // `(w & 0x5F) << 25 >>s 25` would read 0 where the container has a
    // possibly-set bit, so it is NOT the signed field [0,6] — veto.
    Fixture f;
    std::vector<Stmt> stmts{
        Stmt::makeAssign(dc::rv::T0,
                         Expr::makeBin(BinOp::And,
                                       load4Of(addrOf(dc::rv::A1, 0)),
                                       Expr::makeImm(0x5F))),
        Stmt::makeAssign(
            dc::rv::A0,
            Expr::makeBin(
                BinOp::Sar,
                Expr::makeBin(BinOp::Shl, Expr::makeReg(dc::rv::T0),
                              Expr::makeImm(25)),
                Expr::makeImm(25)))};
    for (auto& s : f.secondField()) stmts.push_back(std::move(s));
    auto fn = f.oneBlock(std::move(stmts), Expr::makeReg(dc::rv::A0));
    const std::string out = f.emit(fn);
    CHECK(out.find("_b0_6") == std::string::npos);
    CHECK(out.find("int32_t f_0;") != std::string::npos);
}

void testValueTempLoadTempExtract() {
    // Load temp inside a value temp, extract side:
    //   t0 = *a1;          (qualified load temp)
    //   t1 = t0 & 0x38;    (value temp whose def expr mentions the load
    //                       temp — resolves to the container word)
    //   a0 = (t1 >> 3) & 7 -> container bits [3,5]
    // The load temp's def->use window (stmt 0 -> stmt 2) is barrier-free,
    // so the temp qualifies and the extract prints the member.
    Fixture f;
    std::vector<Stmt> stmts{
        Stmt::makeAssign(dc::rv::T0, load4Of(addrOf(dc::rv::A1, 0))),
        Stmt::makeAssign(dc::rv::T1,
                         Expr::makeBin(BinOp::And, Expr::makeReg(dc::rv::T0),
                                       Expr::makeImm(0x38))),
        Stmt::makeAssign(
            dc::rv::A0,
            Expr::makeBin(BinOp::And,
                          Expr::makeBin(BinOp::Shr,
                                        Expr::makeReg(dc::rv::T1),
                                        Expr::makeImm(3)),
                          Expr::makeImm(7)))};
    for (auto& s : f.secondField()) stmts.push_back(std::move(s));
    auto fn = f.oneBlock(std::move(stmts), Expr::makeReg(dc::rv::A0));
    const std::string out = f.emit(fn);
    CHECK(out.find("f_0_b3_5 : 3;") != std::string::npos);
    CHECK(out.find("->f_0_b3_5") != std::string::npos);
    CHECK(out.find(">> 3) & 7") == std::string::npos);
}

void testValueTempLoadTempInsert() {
    // Load temp inside a value temp feeding an insert store:
    //   t0 = *a1;
    //   t1 = (t0 >> 3) & 7;   (extract bits [3,5] through two temp layers)
    //   *a1 = (*a1 & ~0xF00) | (t1 << 8)  -> insert field [8,11]
    // The def's own extract records [3,5]; the store records the [8,11]
    // insert — disjoint ranges, both recover.
    Fixture f;
    std::vector<Stmt> stmts{
        Stmt::makeAssign(dc::rv::T0, load4Of(addrOf(dc::rv::A1, 0))),
        Stmt::makeAssign(
            dc::rv::T1,
            Expr::makeBin(BinOp::And,
                          Expr::makeBin(BinOp::Shr,
                                        Expr::makeReg(dc::rv::T0),
                                        Expr::makeImm(3)),
                          Expr::makeImm(7))),
        Stmt::makeStore(
            addrOf(dc::rv::A1, 0),
            Expr::makeBin(
                BinOp::Or,
                Expr::makeBin(BinOp::And, load4Of(addrOf(dc::rv::A1, 0)),
                              Expr::makeImm(-3841)),  // ~0xF00
                Expr::makeBin(BinOp::Shl, Expr::makeReg(dc::rv::T1),
                              Expr::makeImm(8))),
            4)};
    for (auto& s : f.secondField()) stmts.push_back(std::move(s));
    auto fn = f.oneBlock(std::move(stmts), Expr::makeReg(dc::rv::A0));
    const std::string out = f.emit(fn);
    CHECK(out.find("f_0_b3_5 : 3;") != std::string::npos);
    CHECK(out.find("f_0_b8_11 : 4;") != std::string::npos);
    CHECK(out.find("->f_0_b8_11 = t1 & 15;") != std::string::npos);
}

void testValueTempLoadTempBarrierVetoes() {
    // Same load-temp-in-value-temp extract, but a foreign store sits
    // between the LOAD temp's definition and the value temp's use: the
    // member access printed at the use site would re-read memory the
    // load-temp snapshot may not match, so the value temp is rejected.
    // The load temp itself stays qualified (its own uses are plain),
    // leaving only tempDef marks — the offset keeps its byte field.
    Fixture f;
    std::vector<Stmt> stmts{
        Stmt::makeAssign(dc::rv::T0, load4Of(addrOf(dc::rv::A1, 0))),
        // Full-word store to the SAME container: a memory barrier inside
        // the load-temp -> use window.
        Stmt::makeStore(addrOf(dc::rv::A1, 0), Expr::makeReg(dc::rv::A2),
                        4),
        Stmt::makeAssign(dc::rv::T1,
                         Expr::makeBin(BinOp::And, Expr::makeReg(dc::rv::T0),
                                       Expr::makeImm(0x38))),
        Stmt::makeAssign(
            dc::rv::A0,
            Expr::makeBin(BinOp::And,
                          Expr::makeBin(BinOp::Shr,
                                        Expr::makeReg(dc::rv::T1),
                                        Expr::makeImm(3)),
                          Expr::makeImm(7)))};
    for (auto& s : f.secondField()) stmts.push_back(std::move(s));
    auto fn = f.oneBlock(std::move(stmts), Expr::makeReg(dc::rv::A0));
    const std::string out = f.emit(fn);
    CHECK(out.find("_b3_5") == std::string::npos);
    CHECK(out.find("int32_t f_0;") != std::string::npos);
}

void testValueTempLoadTempCrossBlockVetoes() {
    // The load temp is defined in block 0 while the value temp (and its
    // use) live in block 1: the load temp's window cannot be proven
    // barrier-free across the block boundary, so the mention vetoes.
    Fixture f;
    dc::Function fn;
    fn.name = "bf";
    fn.address = 0x1000;
    fn.entry = 0;
    dc::BasicBlock b0;
    b0.id = 0;
    b0.start = 0x1000;
    b0.end = 0x1008;
    b0.stmts = {Stmt::makeAssign(dc::rv::T0,
                                 load4Of(addrOf(dc::rv::A1, 0)))};
    b0.term.kind = dc::TermKind::Jump;
    b0.term.target = 0x1008;
    dc::BasicBlock b1;
    b1.id = 1;
    b1.start = 0x1008;
    b1.end = 0x1010;
    b1.stmts = {
        Stmt::makeAssign(dc::rv::T1,
                         Expr::makeBin(BinOp::And,
                                       Expr::makeReg(dc::rv::T0),
                                       Expr::makeImm(0x38))),
        Stmt::makeAssign(
            dc::rv::A0,
            Expr::makeBin(BinOp::And,
                          Expr::makeBin(BinOp::Shr,
                                        Expr::makeReg(dc::rv::T1),
                                        Expr::makeImm(3)),
                          Expr::makeImm(7)))};
    for (auto& s : f.secondField()) b1.stmts.push_back(std::move(s));
    b1.term.kind = dc::TermKind::Return;
    b1.term.retVal = Expr::makeReg(dc::rv::A0);
    fn.blocks = {b0, b1};
    const std::string out = f.emit(fn);
    CHECK(out.find("_b3_5") == std::string::npos);
    CHECK(out.find("int32_t f_0;") != std::string::npos);
}

void testValueTempChainTempMentionVetoes() {
    // Chain update temp inside a value temp still vetoes: u1's register
    // carries the pending insert bits (memory does not have them yet),
    // and collectValueTemps has no per-use pending state to prove the
    // member access printed through v1 would observe the same bits.
    //   t0 = *a1;
    //   u1 = (t0 & ~0x38) | ((a2 & 7) << 3);   (chain update temp)
    //   v1 = u1 & 0x38;                        (value temp mentioning u1)
    //   a0 = (v1 >> 3) & 7
    Fixture f;
    std::vector<Stmt> stmts{
        Stmt::makeAssign(dc::rv::T0, load4Of(addrOf(dc::rv::A1, 0))),
        Stmt::makeAssign(dc::rv::T1,
                         upd(dc::rv::T0, 0xFFFFFFC7u,
                             insMasked(dc::rv::A2, 7, 3))),
        Stmt::makeAssign(dc::rv::T2,
                         Expr::makeBin(BinOp::And,
                                       Expr::makeReg(dc::rv::T1),
                                       Expr::makeImm(0x38))),
        Stmt::makeAssign(
            dc::rv::A0,
            Expr::makeBin(BinOp::And,
                          Expr::makeBin(BinOp::Shr,
                                        Expr::makeReg(dc::rv::T2),
                                        Expr::makeImm(3)),
                          Expr::makeImm(7)))};
    for (auto& s : f.secondField()) stmts.push_back(std::move(s));
    auto fn = f.oneBlock(std::move(stmts), Expr::makeReg(dc::rv::A0));
    const std::string out = f.emit(fn);
    CHECK(out.find("_b3_5") == std::string::npos);
    CHECK(out.find("int32_t f_0;") != std::string::npos);
}

void testValueTempChainTempExtract() {
    // Pending-state threading, extract side: a value temp over a chain
    // update temp may recover when every exposed access avoids the
    // dep's pending bits.
    //   t0 = *a1;
    //   u1 = (t0 & ~0x38) | ((a2 & 7) << 3);   (chain temp, pending [3,5])
    //   v1 = u1 & 0xF00;                        (value temp over u1)
    //   a0 = (v1 >> 8) & 15                     -> container bits [8,11],
    //                                            disjoint from pending
    //   *a1 = u1;                               (commit: records [3,5])
    // The member access reads memory bits [8,11], which the pending
    // insert never touched — safe, so both members recover.
    Fixture f;
    std::vector<Stmt> stmts{
        Stmt::makeAssign(dc::rv::T0, load4Of(addrOf(dc::rv::A1, 0))),
        Stmt::makeAssign(dc::rv::T1,
                         upd(dc::rv::T0, 0xFFFFFFC7u,
                             insMasked(dc::rv::A2, 7, 3))),
        Stmt::makeAssign(dc::rv::T2,
                         Expr::makeBin(BinOp::And,
                                       Expr::makeReg(dc::rv::T1),
                                       Expr::makeImm(0xF00))),
        Stmt::makeAssign(
            dc::rv::A0,
            Expr::makeBin(BinOp::And,
                          Expr::makeBin(BinOp::Shr,
                                        Expr::makeReg(dc::rv::T2),
                                        Expr::makeImm(8)),
                          Expr::makeImm(15))),
        Stmt::makeStore(addrOf(dc::rv::A1, 0), Expr::makeReg(dc::rv::T1),
                        4)};
    for (auto& s : f.secondField()) stmts.push_back(std::move(s));
    auto fn = f.oneBlock(std::move(stmts), Expr::makeReg(dc::rv::A0));
    const std::string out = f.emit(fn);
    CHECK(out.find("f_0_b3_5 : 3;") != std::string::npos);
    CHECK(out.find("f_0_b8_11 : 4;") != std::string::npos);
    CHECK(out.find("->f_0_b8_11") != std::string::npos);
    CHECK(out.find(">> 8) & 15") == std::string::npos);
}

void testValueTempChainTempInsert() {
    // Pending-state threading, insert side: an insert store whose value
    // resolves through a value temp over a chain temp is safe when the
    // dep's pending ranges sit inside the overwritten field.
    //   t0 = *a1;
    //   u1 = (t0 & ~0x38) | ((a2 & 7) << 3);   (pending [3,5])
    //   v1 = u1 & 0xFF;                        (value temp over u1)
    //   *a1 = (*a1 & ~0xFF) | (v1 & 0xFF);     insert field [0,7] —
    //                                        pending [3,5] ⊆ [0,7]
    Fixture f;
    std::vector<Stmt> stmts{
        Stmt::makeAssign(dc::rv::T0, load4Of(addrOf(dc::rv::A1, 0))),
        Stmt::makeAssign(dc::rv::T1,
                         upd(dc::rv::T0, 0xFFFFFFC7u,
                             insMasked(dc::rv::A2, 7, 3))),
        Stmt::makeAssign(dc::rv::T2,
                         Expr::makeBin(BinOp::And,
                                       Expr::makeReg(dc::rv::T1),
                                       Expr::makeImm(0xFF))),
        // `(v1 << 0)` is the inserted side: a bare shift whose value
        // provably fits the field through the temp chain.
        Stmt::makeStore(
            addrOf(dc::rv::A1, 0),
            Expr::makeBin(
                BinOp::Or,
                Expr::makeBin(BinOp::And, load4Of(addrOf(dc::rv::A1, 0)),
                              Expr::makeImm(-256)),  // ~0xFF
                Expr::makeBin(BinOp::Shl, Expr::makeReg(dc::rv::T2),
                              Expr::makeImm(0))),
            4)};
    for (auto& s : f.secondField()) stmts.push_back(std::move(s));
    auto fn = f.oneBlock(std::move(stmts), Expr::makeReg(dc::rv::A0));
    const std::string out = f.emit(fn);
    CHECK(out.find("f_0_b0_7 : 8;") != std::string::npos);
    // The insert value resolves through the value temp to the chain
    // temp's register — pending bits are read from the register, which
    // holds the inserted value, so the member store is faithful.
    CHECK(out.find("->f_0_b0_7 = t1 & 255;") != std::string::npos);
}

void testValueTempChainTempBarrierVetoes() {
    // Same pending-safe extract shape, but a foreign store sits between
    // the chain temp's definition and the value temp's use: the window
    // reaches back to the seed load, sees the barrier, and vetoes —
    // pending state could no longer be proven fixed.
    Fixture f;
    std::vector<Stmt> stmts{
        Stmt::makeAssign(dc::rv::T0, load4Of(addrOf(dc::rv::A1, 0))),
        Stmt::makeAssign(dc::rv::T1,
                         upd(dc::rv::T0, 0xFFFFFFC7u,
                             insMasked(dc::rv::A2, 7, 3))),
        // Full-word store to the SAME container: memory barrier inside
        // the window.
        Stmt::makeStore(addrOf(dc::rv::A1, 0), Expr::makeReg(dc::rv::A2),
                        4),
        Stmt::makeAssign(dc::rv::T2,
                         Expr::makeBin(BinOp::And,
                                       Expr::makeReg(dc::rv::T1),
                                       Expr::makeImm(0xF00))),
        Stmt::makeAssign(
            dc::rv::A0,
            Expr::makeBin(BinOp::And,
                          Expr::makeBin(BinOp::Shr,
                                        Expr::makeReg(dc::rv::T2),
                                        Expr::makeImm(8)),
                          Expr::makeImm(15)))};
    for (auto& s : f.secondField()) stmts.push_back(std::move(s));
    auto fn = f.oneBlock(std::move(stmts), Expr::makeReg(dc::rv::A0));
    const std::string out = f.emit(fn);
    CHECK(out.find("_b8_11") == std::string::npos);
    CHECK(out.find("int32_t f_0;") != std::string::npos);
}

void testValueTempChainTempPostCommitExtract() {
    // Same pending-safe extract shape, but the use sits AFTER the chain
    // temp's commit store and a disjoint foreign store sits in between:
    // the commit resyncs the dep's pending state (memory becomes the
    // register value), and the foreign store resolves to a different
    // container key, so neither blocks qualification.
    //   t0 = *a1;
    //   u1 = (t0 & ~0x38) | ((a2 & 7) << 3);   (chain temp, pending [3,5])
    //   v1 = u1 & 0xFF00;                       (value temp over u1)
    //   *a1 = u1;                               (commit: resyncs pending)
    //   *(a1 + 8) = a2;                         (disjoint container store)
    //   a0 = ((v1 >> 8) & 15) + ((v1 >> 12) & 15)
    //                                        -> container bits [8,11] and
    //                                           [12,15], both safe
    Fixture f;
    std::vector<Stmt> stmts{
        Stmt::makeAssign(dc::rv::T0, load4Of(addrOf(dc::rv::A1, 0))),
        Stmt::makeAssign(dc::rv::T1,
                         upd(dc::rv::T0, 0xFFFFFFC7u,
                             insMasked(dc::rv::A2, 7, 3))),
        Stmt::makeAssign(dc::rv::T2,
                         Expr::makeBin(BinOp::And,
                                       Expr::makeReg(dc::rv::T1),
                                       Expr::makeImm(0xFF00))),
        Stmt::makeStore(addrOf(dc::rv::A1, 0), Expr::makeReg(dc::rv::T1),
                        4),
        Stmt::makeStore(addrOf(dc::rv::A1, 8), Expr::makeReg(dc::rv::A2),
                        4),
        Stmt::makeAssign(
            dc::rv::A0,
            Expr::makeBin(
                BinOp::Add,
                Expr::makeBin(BinOp::And,
                              Expr::makeBin(BinOp::Shr,
                                            Expr::makeReg(dc::rv::T2),
                                            Expr::makeImm(8)),
                              Expr::makeImm(15)),
                Expr::makeBin(BinOp::And,
                              Expr::makeBin(BinOp::Shr,
                                            Expr::makeReg(dc::rv::T2),
                                            Expr::makeImm(12)),
                              Expr::makeImm(15))))};
    for (auto& s : f.secondField()) stmts.push_back(std::move(s));
    auto fn = f.oneBlock(std::move(stmts), Expr::makeReg(dc::rv::A0));
    const std::string out = f.emit(fn);
    CHECK(out.find("f_0_b3_5 : 3;") != std::string::npos);
    CHECK(out.find("f_0_b8_11 : 4;") != std::string::npos);
    CHECK(out.find("f_0_b12_15 : 4;") != std::string::npos);
    CHECK(out.find("->f_0_b8_11") != std::string::npos);
    CHECK(out.find("->f_0_b12_15") != std::string::npos);
    CHECK(out.find(">> 8) & 15") == std::string::npos);
}

void testValueTempChainTempWideExtractVetoes() {
    // An extract whose range merely OVERLAPS the dep's pending bits is
    // still unsafe: `v1 = u1 & 0xFF` then `(v1 >> 0) & 0xFF` reads
    // container bits [0,7], which include pending [3,5] — the register
    // holds the inserted value but memory does not. Veto.
    Fixture f;
    std::vector<Stmt> stmts{
        Stmt::makeAssign(dc::rv::T0, load4Of(addrOf(dc::rv::A1, 0))),
        Stmt::makeAssign(dc::rv::T1,
                         upd(dc::rv::T0, 0xFFFFFFC7u,
                             insMasked(dc::rv::A2, 7, 3))),
        Stmt::makeAssign(dc::rv::T2,
                         Expr::makeBin(BinOp::And,
                                       Expr::makeReg(dc::rv::T1),
                                       Expr::makeImm(0xFF))),
        // `a0 = v1 & 0xFF` is an extract idiom on container bits [0,7],
        // which overlap pending [3,5].
        Stmt::makeAssign(
            dc::rv::A0,
            Expr::makeBin(BinOp::And, Expr::makeReg(dc::rv::T2),
                          Expr::makeImm(0xFF)))};
    for (auto& s : f.secondField()) stmts.push_back(std::move(s));
    auto fn = f.oneBlock(std::move(stmts), Expr::makeReg(dc::rv::A0));
    const std::string out = f.emit(fn);
    CHECK(out.find("_b0_7") == std::string::npos);
    CHECK(out.find("int32_t f_0;") != std::string::npos);
}

void testFrameSlotMemberNames() {
    // DWARF scalar frame slots name synthesized frame bitfield members:
    // a container fully inside `unsigned flags` prints `flags_b<abs>`
    // with LSB-first bit positions absolute within the slot; a wider
    // slot keeps absolute numbering; a container only partially covered
    // by a slot keeps synthesized `f_<off>_b<lo>_<hi>` names. DWARF
    // aggregate slots keep their `slot.member` naming (no synthesized
    // group competes for their bytes).
    Fixture f;
    const auto s0m = [](int64_t off) {
        return Expr::makeBin(BinOp::Sub, Expr::makeReg(dc::rv::S0),
                             Expr::makeImm(off));
    };
    // Extract `(w >> 3) & 7` plus the `(w & ~0x38) | ((a2 & 7) << 3)`
    // insert on `s0 - 20` — the same idiom pair the frame recovery tests
    // in tests.cpp exercise.
    const auto makeFn = [&]() {
        std::vector<Stmt> stmts{
            Stmt::makeAssign(
                dc::rv::A0,
                Expr::makeBin(
                    BinOp::And,
                    Expr::makeBin(BinOp::Shr, load4Of(s0m(20)),
                                  Expr::makeImm(3)),
                    Expr::makeImm(7))),
            Stmt::makeStore(
                s0m(20),
                Expr::makeBin(
                    BinOp::Or,
                    Expr::makeBin(BinOp::And, load4Of(s0m(20)),
                                  Expr::makeImm(-57)),  // ~0x38
                    Expr::makeBin(
                        BinOp::Shl,
                        Expr::makeBin(BinOp::And,
                                      Expr::makeReg(dc::rv::A2),
                                      Expr::makeImm(7)),
                        Expr::makeImm(3))),
                4)};
        return f.oneBlock(std::move(stmts), Expr::makeReg(dc::rv::A0));
    };
    {   // Exact scalar slot: `unsigned flags` at fbreg -20.
        dc::FnFrameSlots fs;
        fs[0x1000] = {dc::FrameSlot{-20, "flags", "uint32_t", 4, false}};
        const std::string out = f.emitSlots(makeFn(), fs);
        CHECK(out.find("S_frame_s0_m20") != std::string::npos);
        CHECK(out.find("flags_b3_5 : 3;") != std::string::npos);
        CHECK(out.find("->flags_b3_5") != std::string::npos);
        CHECK(out.find("->flags_b3_5 = a2 & 7;") != std::string::npos);
        CHECK(out.find("f_0_b3_5") == std::string::npos);
    }
    {   // Wider slot: the container covers flags' high word, so member
        // names carry absolute bit positions (32 + lo/hi).
        dc::FnFrameSlots fs;
        fs[0x1000] = {dc::FrameSlot{-24, "big", "uint64_t", 8, false}};
        const std::string out = f.emitSlots(makeFn(), fs);
        CHECK(out.find("big_b35_37 : 3;") != std::string::npos);
        CHECK(out.find("->big_b35_37") != std::string::npos);
        CHECK(out.find("f_0_b3_5") == std::string::npos);
    }
    {   // Partial coverage: a uint16_t slot cannot name a 4-byte
        // container — synthesized names stay.
        dc::FnFrameSlots fs;
        fs[0x1000] = {dc::FrameSlot{-20, "half", "uint16_t", 2, false}};
        const std::string out = f.emitSlots(makeFn(), fs);
        CHECK(out.find("f_0_b3_5 : 3;") != std::string::npos);
        CHECK(out.find("half_b") == std::string::npos);
    }
    {   // Aggregate slot: the DWARF member name wins and no synthesized
        // frame group forms for the covered bytes.
        dc::FnFrameSlots fs;
        dc::FrameSlot p{-20, "p", "struct bf", 4, false, "bf", {}};
        p.structMembers = {
            {"x", 0, 4, "uint32_t", 3, 3},
        };
        p.structSize = 4;
        fs[0x1000] = {p};
        const std::string out = f.emitSlots(makeFn(), fs);
        CHECK(out.find("p.x") != std::string::npos);
        CHECK(out.find("S_frame") == std::string::npos);
        CHECK(out.find("flags_b") == std::string::npos);
    }
}

}  // namespace

// Program-scope aggregate dedup: two functions recovering the SAME
// aggregate layout through different base registers (a0 vs a1) must
// share one file-scope packed-struct declaration under emitProgram —
// the second function's `struct S_a1` references reprint as `S_a0`.
void testProgramStructDedup() {
    Fixture fx;
    const auto structFn = [](const char* name, dc::Addr addr, uint32_t base,
                             uint32_t val) {
        dc::Function fn;
        fn.name = name;
        fn.address = addr;
        fn.entry = 0;
        dc::BasicBlock b;
        b.id = 0;
        b.start = addr;
        b.end = addr + 0x20;
        // p[0] = v; *(uint8_t *)(p + 4) = v; return *(int16_t *)(p + 6) + p[0];
        b.stmts = {
            Stmt::makeStore(addrOf(base, 0), Expr::makeReg(val), 4),
            Stmt::makeStore(addrOf(base, 4), Expr::makeReg(val), 1),
            Stmt::makeAssign(dc::rv::T0,
                             Expr::makeLoad(addrOf(base, 6), 2, true)),
            Stmt::makeAssign(dc::rv::T1,
                             Expr::makeLoad(addrOf(base, 0), 4, true)),
            Stmt::makeAssign(dc::rv::A0,
                             Expr::makeBin(BinOp::Add, Expr::makeReg(dc::rv::T0),
                                           Expr::makeReg(dc::rv::T1))),
        };
        b.term.kind = dc::TermKind::Return;
        b.term.retVal = Expr::makeReg(dc::rv::A0);
        fn.blocks.push_back(b);
        return fn;
    };
    std::vector<dc::Function> fns;
    fns.push_back(structFn("share_a", 0x1000, dc::rv::A0, dc::rv::A1));
    fns.push_back(structFn("share_b", 0x2000, dc::rv::A1, dc::rv::A0));

    const std::string prog = dc::emitProgram(fns, fx.emptyElf).text;
    // Exactly one file-scope declaration (column 0 — not the two-space
    // block-scope indent) carries the shared layout.
    const std::string fileDecl =
        "\nstruct __attribute__((packed)) S_a0 {";
    size_t count = 0, pos = 0;
    while ((pos = prog.find(fileDecl, pos)) != std::string::npos) {
        ++count;
        ++pos;
    }
    CHECK(count == 1);
    CHECK(prog.find("struct __attribute__((packed)) S_a1 {") ==
          std::string::npos);
    // Both bodies reference the canonical tag through their own base reg
    // (pointer-typed bases cast directly, scalar bases via intptr_t).
    CHECK(prog.find("(struct S_a0 *)(a0)") != std::string::npos ||
          prog.find("(struct S_a0 *)(intptr_t)(a0)") != std::string::npos);
    CHECK(prog.find("(struct S_a0 *)(a1)") != std::string::npos ||
          prog.find("(struct S_a0 *)(intptr_t)(a1)") != std::string::npos);
    // The second function's original tag is gone entirely.
    CHECK(prog.find("S_a1") == std::string::npos);
    // The shared decl precedes the first function body (the prototype
    // legitimately sits earlier in the program text).
    const size_t declPos = prog.find(fileDecl);
    const size_t bodyPos =
        declPos == std::string::npos
            ? std::string::npos
            : prog.find("share_a(", declPos);
    CHECK(declPos != std::string::npos && bodyPos != std::string::npos &&
          declPos < bodyPos);
}

// Struct inference v2: FP accesses (flw/fld/fsw/fsd) form float/double
// members instead of integer fields; integer+FP accesses at one offset
// are a union-shaped conflict that vetoes the field; and 64-bit integer
// accesses become int64_t/uint64_t members on 64-bit targets.
void testStructInferenceV2() {
    Fixture f;
    {   // Mixed integer + FP fields through one base: each access kind
        // types its own member and every access prints as ->f_<off>.
        auto fn = f.oneBlock(
            {Stmt::makeAssign(dc::rv::A0, load4Of(addrOf(dc::rv::A1, 0))),
             Stmt::makeAssign(
                 dc::rv::A2,
                 Expr::makeLoad(addrOf(dc::rv::A1, 4), 4, false, 4)),
             Stmt::makeAssign(
                 dc::rv::A3,
                 Expr::makeLoad(addrOf(dc::rv::A1, 8), 8, false, 8)),
             // Store-only FP field at offset 16 (past the double@8).
             Stmt::makeStore(addrOf(dc::rv::A1, 16), Expr::makeReg(dc::rv::A2),
                             4, 4)},
            Expr::makeReg(dc::rv::A0));
        const std::string out = f.emit(fn);
        CHECK(out.find("struct __attribute__((packed)) S_a1") !=
              std::string::npos);
        CHECK(out.find("float f_4;") != std::string::npos);
        CHECK(out.find("double f_8;") != std::string::npos);
        CHECK(out.find("float f_16;") != std::string::npos);
        CHECK(out.find("->f_0") != std::string::npos);
        CHECK(out.find("->f_4") != std::string::npos);
        CHECK(out.find("->f_8") != std::string::npos);
        CHECK(out.find("->f_16") != std::string::npos);
    }
    {   // Integer + FP accesses at the SAME offset: union-shaped, the
        // field is vetoed and both accesses keep raw casts; the other
        // offsets still form fields.
        auto fn = f.oneBlock(
            {Stmt::makeAssign(dc::rv::A0, load4Of(addrOf(dc::rv::A1, 0))),
             Stmt::makeAssign(
                 dc::rv::A2,
                 Expr::makeLoad(addrOf(dc::rv::A1, 0), 4, false, 4)),
             Stmt::makeAssign(dc::rv::A3, load4Of(addrOf(dc::rv::A1, 4))),
             Stmt::makeStore(addrOf(dc::rv::A1, 8), Expr::makeReg(dc::rv::A2),
                             2)},
            Expr::makeReg(dc::rv::A0));
        const std::string out = f.emit(fn);
        CHECK(out.find("struct __attribute__((packed)) S_a1") !=
              std::string::npos);
        CHECK(out.find("->f_0") == std::string::npos);
        CHECK(out.find("f_0;") == std::string::npos);
        CHECK(out.find("->f_4") != std::string::npos);
        CHECK(out.find("*(float *)(intptr_t)") != std::string::npos);
    }
    {   // 64-bit integer accesses become int64_t members on RV64 (the
        // width-8 field was previously dropped, losing the struct).
        auto fn = f.oneBlock(
            {Stmt::makeAssign(
                 dc::rv::A0,
                 Expr::makeLoad(addrOf(dc::rv::A1, 0), 8, true)),
             Stmt::makeAssign(
                 dc::rv::A2,
                 Expr::makeLoad(addrOf(dc::rv::A1, 8), 8, true)),
             // Narrow store keeps the layout non-uniform.
             Stmt::makeStore(addrOf(dc::rv::A1, 16), Expr::makeReg(dc::rv::A2),
                             4)},
            Expr::makeReg(dc::rv::A0));
        const std::string out =
            dc::emitFunction(fn, f.emptyElf, true, nullptr, nullptr, nullptr,
                             nullptr, nullptr, nullptr, nullptr, nullptr,
                             nullptr, dc::rv64Arch())
                .text;
        CHECK(out.find("struct __attribute__((packed)) S_a1") !=
              std::string::npos);
        CHECK(out.find("int64_t f_0;") != std::string::npos);
        CHECK(out.find("int64_t f_8;") != std::string::npos);
        CHECK(out.find("->f_0") != std::string::npos);
        CHECK(out.find("->f_8") != std::string::npos);
    }
}

int main() {
    testChainBasic();
    testPendingExtractVetoes();
    testInsertStoreThroughChainTemp();
    testForeignStoreKillsChain();
    testCrossBlockVetoes();
    testDisjointPendingInsertStore();
    testValueTempInsert();
    testValueTempExtract();
    testValueTempBarrierVetoes();
    testValueTempCrossBlockVetoes();
    testValueTempChainExtract();
    testValueTempChainInsert();
    testValueTempChainBarrierVetoes();
    testValueTempChainMultiDefVetoes();
    testValueTempSignExtract();
    testValueTempSignExtractMaskVetoes();
    testValueTempLoadTempExtract();
    testValueTempLoadTempInsert();
    testValueTempLoadTempBarrierVetoes();
    testValueTempLoadTempCrossBlockVetoes();
    testValueTempChainTempMentionVetoes();
    testValueTempChainTempExtract();
    testValueTempChainTempInsert();
    testValueTempChainTempBarrierVetoes();
    testValueTempChainTempPostCommitExtract();
    testValueTempChainTempWideExtractVetoes();
    testFrameSlotMemberNames();
    testProgramStructDedup();
    testStructInferenceV2();
    if (failures == 0) {
        std::printf("dc_bitfield_tests: all checks passed\n");
        return 0;
    }
    std::fprintf(stderr, "dc_bitfield_tests: %d check(s) failed\n",
                 failures);
    return 1;
}
