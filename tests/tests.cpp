#include "dc/cfg.hpp"
#include "dc/db.hpp"
#include "dc/dwarf.hpp"
#include "dc/elf.hpp"
#include "dc/entropy.hpp"
#include "dc/image.hpp"
#include "dc/emit.hpp"
#include "dc/interp.hpp"
#include "dc/ir.hpp"
#include "dc/passes.hpp"
#include "dc/project.hpp"
#include "dc/rust.hpp"
#include "dc/riscv.hpp"
#include "dc/riscv_asm.hpp"
#include "dc/ssa.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <set>
#include <span>
#include <string>
#include <vector>

namespace dc::detail {
// Private emitter implementation linked from the dc library; tested here to
// pin the object/scalar recovery contract for string-backed STT_OBJECTs.
ScalarObjectMap scalarObjectTypes(const std::vector<Function>& functions,
                                  const ProgramView& elf,
                                  const ObjectAccessWidths* preFold,
                                  const ArchInfo& arch);
}

// Per-feature unit test suites (owned by their workstreams).
int runStrippedTests();
int runSwitchTests();
int runDbTests();

namespace {

int failures = 0;

#define CHECK(condition)                                                          \
    do {                                                                          \
        if (!(condition)) {                                                       \
            std::cerr << __FILE__ << ':' << __LINE__ << ": check failed: "        \
                      << #condition << "\n";                                      \
            ++failures;                                                           \
        }                                                                         \
    } while (false)

void testDecode() {
    dc::Insn insn;
    std::string error;

    CHECK(dc::decodeInsn(0x1000, 0x00b50533, insn));
    CHECK(insn.id == dc::InsnId::Add);
    CHECK(insn.rd == dc::rv::A0);
    CHECK(insn.rs1 == dc::rv::A0);
    CHECK(insn.rs2 == dc::rv::A1);

    CHECK(dc::decodeInsn(0x1000, 0xff010113, insn));
    CHECK(insn.id == dc::InsnId::Addi);
    CHECK(insn.rd == dc::rv::SP);
    CHECK(insn.rs1 == dc::rv::SP);
    CHECK(insn.imm == -16);

    CHECK(dc::decodeInsn(0x1000, 0x00112623, insn));
    CHECK(insn.id == dc::InsnId::Sw);
    CHECK(insn.rs1 == dc::rv::SP);
    CHECK(insn.rs2 == dc::rv::RA);
    CHECK(insn.imm == 12);

    CHECK(dc::decodeInsn(0x1000, 0x00c12083, insn));
    CHECK(insn.id == dc::InsnId::Lw);
    CHECK(insn.rd == dc::rv::RA);
    CHECK(insn.imm == 12);

    CHECK(dc::decodeInsn(0x1000, 0x00050463, insn));
    CHECK(insn.id == dc::InsnId::Beq);
    CHECK(insn.rs1 == dc::rv::A0);
    CHECK(insn.rs2 == dc::rv::X0);
    CHECK(insn.imm == 8);

    CHECK(dc::decodeInsn(0x1000, 0x008000ef, insn));
    CHECK(insn.id == dc::InsnId::Jal);
    CHECK(insn.rd == dc::rv::RA);
    CHECK(insn.imm == 8);

    CHECK(dc::decodeInsn(0x1000, 0x00008067, insn));
    CHECK(insn.id == dc::InsnId::Jalr);
    CHECK(insn.rd == dc::rv::X0);
    CHECK(insn.rs1 == dc::rv::RA);
    CHECK(insn.imm == 0);

    CHECK(dc::decodeInsn(0x1000, 0x12345537, insn));
    CHECK(insn.id == dc::InsnId::Lui);
    CHECK(insn.imm == 0x12345000);

    CHECK(dc::decodeInsn(0x1000, 0x40355513, insn));
    CHECK(insn.id == dc::InsnId::Srai);
    CHECK(insn.rd == dc::rv::A0);
    CHECK(insn.rs1 == dc::rv::A0);
    CHECK((insn.imm & 0x1f) == 3);

    CHECK(!dc::decodeInsn(0x1000, 0xffffffff, insn));
}

void testLift() {
    dc::Insn insn;
    std::string error;

    CHECK(dc::decodeInsn(0x1000, 0xff010113, insn));
    auto lifted = dc::liftInsn(insn);
    CHECK(lifted.stmts.size() == 1);
    if (lifted.stmts.size() == 1) {
        const auto& stmt = lifted.stmts[0];
        CHECK(stmt.kind == dc::StmtKind::Assign);
        CHECK(stmt.dst == dc::rv::SP);
        CHECK(stmt.value && stmt.value->kind == dc::Expr::Kind::Bin);
        // `addi sp, sp, -16` canonicalizes to `sp - 16`.
        CHECK(stmt.value->binOp == dc::BinOp::Sub);
        CHECK(stmt.value->rhs && stmt.value->rhs->kind == dc::Expr::Kind::Imm);
        CHECK(stmt.value->rhs->imm == 16);
    }

    CHECK(dc::decodeInsn(0x1000, 0x00050463, insn));
    lifted = dc::liftInsn(insn);
    CHECK(lifted.term.kind == dc::TermKind::CondJump);
    CHECK(lifted.term.target == 0x1008);
    CHECK(lifted.term.fallthrough == 0x1004);
    CHECK(lifted.term.cond && lifted.term.cond->kind == dc::Expr::Kind::Bin);
    CHECK(lifted.term.cond->binOp == dc::BinOp::Eq);

    CHECK(dc::decodeInsn(0x1000, 0x00008067, insn));
    lifted = dc::liftInsn(insn);
    CHECK(lifted.term.kind == dc::TermKind::Return);

    CHECK(dc::decodeInsn(0x1000, 0x008000ef, insn));
    lifted = dc::liftInsn(insn);
    CHECK(lifted.stmts.size() == 1);
    CHECK(lifted.stmts[0].kind == dc::StmtKind::Call);
    CHECK(lifted.stmts[0].callee->kind == dc::Expr::Kind::Imm);
    CHECK(lifted.stmts[0].callee->imm == 0x1008);
    CHECK(lifted.term.kind == dc::TermKind::Fall);

    CHECK(dc::decodeInsn(0x1000, 0x12345537, insn));
    lifted = dc::liftInsn(insn);
    CHECK(lifted.stmts.size() == 1);
    CHECK(lifted.stmts[0].value->kind == dc::Expr::Kind::Imm);
    CHECK(lifted.stmts[0].value->imm == 0x12345000);
}

void testInsnAddr() {
    dc::Insn insn;

    // Single-stmt instruction: the Assign carries the instruction pc.
    CHECK(dc::decodeInsn(0x1000, 0xff010113, insn));
    auto lifted = dc::liftInsn(insn);
    CHECK(lifted.stmts.size() == 1);
    CHECK(lifted.stmts[0].insnAddr == 0x1000);
    CHECK(lifted.term.insnAddr == 0x1000);

    // Branch: the CondJump terminator carries the branch address.
    CHECK(dc::decodeInsn(0x2000, 0x00050463, insn));
    lifted = dc::liftInsn(insn);
    CHECK(lifted.term.kind == dc::TermKind::CondJump);
    CHECK(lifted.term.insnAddr == 0x2000);

    // jal ra: the Call stmt and the (Fall) terminator share the pc.
    CHECK(dc::decodeInsn(0x3000, 0x008000ef, insn));
    lifted = dc::liftInsn(insn);
    CHECK(lifted.stmts.size() == 1);
    CHECK(lifted.stmts[0].insnAddr == 0x3000);
    CHECK(lifted.term.insnAddr == 0x3000);

    // lr.w a0, (a1): expands to load-assign + atomic store — both share
    // the instruction address.
    CHECK(dc::decodeInsn(0x4000, 0x0805a52f, insn));
    lifted = dc::liftInsn(insn);
    CHECK(lifted.stmts.size() == 2);
    for (const auto& s : lifted.stmts) CHECK(s.insnAddr == 0x4000);

    // Factory-built (pass-synthesized) nodes have no provenance.
    dc::Stmt synth = dc::Stmt::makeAssign(dc::rv::A0, dc::Expr::makeImm(1));
    CHECK(synth.insnAddr == 0);
    dc::Terminator synthTerm;
    CHECK(synthTerm.insnAddr == 0);
}

void testExpressions() {
    using dc::BinOp;
    using dc::Expr;

    auto folded = Expr::makeBin(BinOp::Add, Expr::makeImm(2), Expr::makeImm(3));
    CHECK(folded->kind == Expr::Kind::Imm);
    CHECK(folded->imm == 5);

    auto reg = Expr::makeReg(dc::rv::A0);
    auto plusZero = Expr::makeBin(BinOp::Add, reg, Expr::makeImm(0));
    CHECK(dc::sameExpr(plusZero, reg));

    auto selfSub = Expr::makeBin(BinOp::Sub, reg, reg);
    CHECK(selfSub->kind == Expr::Kind::Imm);
    CHECK(selfSub->imm == 0);

    auto unsignedCmp = Expr::makeBin(BinOp::LtU, Expr::makeImm(1), Expr::makeImm(2));
    CHECK(unsignedCmp->kind == Expr::Kind::Imm);
    CHECK(unsignedCmp->imm == 1);

    auto load = Expr::makeLoad(Expr::makeBin(BinOp::Add, Expr::makeReg(dc::rv::SP), Expr::makeImm(12)), 4, true);
    CHECK(!dc::isPure(load));
    CHECK(dc::exprReadsReg(load, dc::rv::SP));

    // Count operations carry an explicit operand-domain width. In
    // particular, RV64/x64 ctz(0) is 64, not the legacy RV32 answer 32,
    // and narrow x86 counts ignore bits above their machine operand width.
    auto ctz64Zero = Expr::makeUn(dc::UnOp::Ctz, Expr::makeImm(0), 64);
    CHECK(ctz64Zero->kind == Expr::Kind::Imm && ctz64Zero->imm == 64);
    auto ctz64Bit33 = Expr::makeUn(dc::UnOp::Ctz,
                                   Expr::makeImm(1ull << 33), 64);
    CHECK(ctz64Bit33->kind == Expr::Kind::Imm && ctz64Bit33->imm == 33);
    auto clz64Bit32 = Expr::makeUn(dc::UnOp::Clz,
                                   Expr::makeImm(1ll << 32), 64);
    CHECK(clz64Bit32->kind == Expr::Kind::Imm && clz64Bit32->imm == 31);
    auto ctz16ZeroLow = Expr::makeUn(dc::UnOp::Ctz,
                                     Expr::makeImm(1ll << 16), 16);
    CHECK(ctz16ZeroLow->kind == Expr::Kind::Imm && ctz16ZeroLow->imm == 16);
    auto cpop64High = Expr::makeUn(dc::UnOp::CPop,
                                   Expr::makeImm(1ll << 63), 64);
    CHECK(cpop64High->kind == Expr::Kind::Imm && cpop64High->imm == 1);

    // Width-carrying operands seed the metadata automatically; distinct
    // count domains must remain distinct under hash-consing.
    auto c16 = Expr::makeUn(dc::UnOp::Ctz,
                            Expr::makeExtract(reg, 0, 16));
    auto c16b = Expr::makeUn(dc::UnOp::Ctz,
                             Expr::makeExtract(reg, 0, 16));
    auto c32 = Expr::makeUn(dc::UnOp::Ctz,
                            Expr::makeExtract(reg, 0, 32));
    CHECK(dc::countOpWidth(c16) == 16);
    CHECK(c16.get() == c16b.get());
    CHECK(!dc::sameExpr(c16, c32));
    auto rebuilt = dc::remakeUn(c16, Expr::makeReg(dc::rv::A1));
    CHECK(dc::countOpWidth(rebuilt) == 16);
}

// IR v2 node kinds (Extract/Concat/ZeroExt/SignExt/Intrinsic/Flag):
// additive infrastructure for future lifters — verify interning, purity,
// read collection, and that the printer renders them without crashing.
void testIrV2Nodes() {
    using dc::Expr;
    auto x = Expr::makeReg(dc::rv::A0);
    auto y = Expr::makeReg(dc::rv::A1);

    auto ex1 = Expr::makeExtract(x, 3, 8);
    auto ex2 = Expr::makeExtract(x, 3, 8);
    CHECK(ex1->kind == Expr::Kind::Extract);
    CHECK(ex1->loBit == 3 && ex1->bits == 8);
    CHECK(dc::sameExpr(ex1, ex2));
    CHECK(ex1.get() == ex2.get());  // hash-consed to one canonical node
    CHECK(!dc::sameExpr(ex1, Expr::makeExtract(x, 4, 8)));
    CHECK(!dc::sameExpr(ex1, Expr::makeExtract(x, 3, 4)));
    CHECK(dc::isPure(ex1));
    CHECK(dc::exprReadsReg(ex1, dc::rv::A0));
    CHECK(!dc::exprReadsReg(ex1, dc::rv::A2));

    auto zx = Expr::makeZeroExt(x, 64);
    CHECK(zx->kind == Expr::Kind::ZeroExt && zx->bits == 64);
    CHECK(dc::isPure(zx));
    auto sx = Expr::makeSignExt(x, 16);
    CHECK(sx->kind == Expr::Kind::SignExt && sx->bits == 16);
    CHECK(dc::isPure(sx));
    // Width-node constructors constant-fold Imm operands at construction:
    // the wrapper is pure width metadata on a constant, and surviving
    // wrappers block algebraic folds on the enclosing expression.
    auto sxImm = Expr::makeSignExt(Expr::makeImm(0xFF), 64);
    CHECK(sxImm->kind == Expr::Kind::Imm);
    CHECK(sxImm->imm == 0xFF);  // bit 31 clear → zero-extend behaviour
    auto sxNeg = Expr::makeSignExt(Expr::makeImm(-1), 64);
    CHECK(sxNeg->kind == Expr::Kind::Imm && sxNeg->imm == -1);
    auto exImm = Expr::makeExtract(Expr::makeImm(0x1F0), 4, 8);
    CHECK(exImm->kind == Expr::Kind::Imm && exImm->imm == 0x1F);
    auto zxImm = Expr::makeZeroExt(Expr::makeImm(0xFF), 64);
    CHECK(zxImm->kind == Expr::Kind::Imm && zxImm->imm == 0xFF);

    auto cc = Expr::makeConcat(Expr::makeImm(0x12), Expr::makeImm(0x34));
    CHECK(cc->kind == Expr::Kind::Concat);
    CHECK(cc->bits == 64);  // 32 + 32 from the operand widths
    CHECK(dc::isPure(cc));
    CHECK(dc::sameExpr(cc, Expr::makeConcat(Expr::makeImm(0x12),
                                            Expr::makeImm(0x34))));
    CHECK(!dc::sameExpr(cc, Expr::makeConcat(Expr::makeImm(0x12),
                                             Expr::makeImm(0x35))));

    auto intr = Expr::makeIntrinsic(42, {x, y});
    CHECK(intr->kind == Expr::Kind::Intrinsic && intr->auxOp == 42);
    CHECK(intr->args.size() == 2);
    CHECK(!dc::isPure(intr));  // intrinsics are conservatively impure
    CHECK(dc::exprReadsReg(intr, dc::rv::A0));
    CHECK(dc::exprReadsReg(intr, dc::rv::A1));
    CHECK(!dc::exprReadsReg(intr, dc::rv::A2));
    CHECK(dc::sameExpr(intr, Expr::makeIntrinsic(42, {x, y})));
    CHECK(!dc::sameExpr(intr, Expr::makeIntrinsic(43, {x, y})));
    CHECK(!dc::sameExpr(intr, Expr::makeIntrinsic(42, {x})));
    CHECK(!dc::sameExpr(intr, Expr::makeIntrinsic(42, {y, x})));

    auto fl = Expr::makeFlag(dc::FlagOp::CarryAdd, x, y);
    CHECK(fl->kind == Expr::Kind::Flag);
    CHECK(fl->bits == 1);
    CHECK(fl->auxOp == static_cast<uint32_t>(dc::FlagOp::CarryAdd));
    CHECK(dc::isPure(fl));
    CHECK(dc::exprReadsReg(fl, dc::rv::A1));
    CHECK(dc::sameExpr(fl, Expr::makeFlag(dc::FlagOp::CarryAdd, x, y)));
    CHECK(!dc::sameExpr(fl, Expr::makeFlag(dc::FlagOp::OverflowSub, x, y)));

    // collectReads sees children of every new kind, including Intrinsic's
    // args vector.
    std::unordered_set<uint32_t> reads;
    dc::collectReads(Expr::makeConcat(Expr::makeExtract(x, 0, 8), y), reads);
    CHECK(reads.count(dc::rv::A0) && reads.count(dc::rv::A1));
    reads.clear();
    dc::collectReads(Expr::makeFlag(dc::FlagOp::OverflowAdd, x, y), reads);
    CHECK(reads.count(dc::rv::A0) && reads.count(dc::rv::A1));
    reads.clear();
    dc::collectReads(intr, reads);
    CHECK(reads.count(dc::rv::A0) && reads.count(dc::rv::A1));

    // The printer renders every new kind without crashing.
    CHECK(!dc::formatExpr(ex1).empty());
    CHECK(!dc::formatExpr(zx).empty());
    CHECK(!dc::formatExpr(sx).empty());
    CHECK(!dc::formatExpr(cc).empty());
    CHECK(!dc::formatExpr(intr).empty());
    CHECK(!dc::formatExpr(fl).empty());

    // `bits` is populated on the legacy kinds where unambiguous.
    CHECK(Expr::makeImm(1)->bits == 32);
    CHECK(Expr::makeReg(dc::rv::A0)->bits == 32);
    CHECK(Expr::makeSsa(7)->bits == 32);
    CHECK(Expr::makeLoad(Expr::makeReg(dc::rv::SP), 4, true)->bits == 32);
    CHECK(Expr::makeFImm(0, 8)->bits == 64);
    CHECK(Expr::makeFma(0, 4, Expr::makeReg(dc::rv::F0),
                        Expr::makeReg(dc::rv::fpRegAt(1)),
                        Expr::makeReg(dc::rv::fpRegAt(2)))->bits == 32);
}

// Expr::intern's process-wide hash-cons table must index LIVE exprs
// without owning them. A strong-ref table retains every expression ever
// built — unbounded growth on long fuzz runs / large binaries. Verify:
//  (a) live exprs still hash-cons to one canonical object (pointer
//      identity feeds sameExpr's fast path and CSE);
//  (b) an expr whose last ExprPtr drops is actually freed — observable
//      via a weak_ptr probe expiring (a strong-ref arena would pin it);
//  (c) after enough distinct exprs to trigger the arena's dead-entry
//      sweeps, live exprs remain canonical and dead ones stay reclaimed.
void testExprInternReclaimsDead() {
    using dc::BinOp;
    using dc::Expr;

    // (a) canonical identity while the expr is alive.
    auto keep = Expr::makeBin(BinOp::Add, Expr::makeReg(dc::rv::A0),
                              Expr::makeImm(0x51A7));
    auto again = Expr::makeBin(BinOp::Add, Expr::makeReg(dc::rv::A0),
                               Expr::makeImm(0x51A7));
    CHECK(again.get() == keep.get());

    // (b) dead exprs are reclaimed, not pinned by the arena.
    std::weak_ptr<const Expr> probe;
    {
        auto dead = Expr::makeBin(BinOp::Sub, Expr::makeReg(dc::rv::A1),
                                  Expr::makeImm(0x6D00ED));
        probe = dead;
    }
    CHECK(probe.expired());

    // (c) stress past the per-shard sweep threshold (~4096 buckets x 64
    // shards), dropping every expr. Exercises sweepExprShard and the
    // lazy expired-entry probe path.
    for (int i = 0; i < 400000; ++i) {
        auto tmp = Expr::makeBin(BinOp::Add, Expr::makeReg(dc::rv::A0),
                                 Expr::makeImm(0x100000 + i));
        (void)tmp;
    }
    // `keep` was interned before the sweeps; it must still be canonical.
    auto keepAgain = Expr::makeBin(BinOp::Add, Expr::makeReg(dc::rv::A0),
                                   Expr::makeImm(0x51A7));
    CHECK(keepAgain.get() == keep.get());

    // And an expr dropped after the sweeps is still reclaimed.
    std::weak_ptr<const Expr> probe2;
    {
        auto dead2 = Expr::makeBin(BinOp::Xor, Expr::makeReg(dc::rv::A2),
                                   Expr::makeImm(0xBEEF01));
        probe2 = dead2;
    }
    CHECK(probe2.expired());
}

void testRv32Wrap() {
    using dc::BinOp;
    using dc::Expr;
    const int64_t min32 = -2147483647LL - 1;
    const int64_t max32 = 2147483647LL;

    // RV32I arithmetic wraps at 32 bits.
    auto add = Expr::makeBin(BinOp::Add, Expr::makeImm(min32), Expr::makeImm(-1));
    CHECK(add->kind == Expr::Kind::Imm);
    CHECK(add->imm == max32);

    auto mul = Expr::makeBin(BinOp::Mul, Expr::makeImm(min32), Expr::makeImm(2));
    CHECK(mul->kind == Expr::Kind::Imm);
    CHECK(mul->imm == 0);

    auto shl = Expr::makeBin(BinOp::Shl, Expr::makeImm(1), Expr::makeImm(31));
    CHECK(shl->kind == Expr::Kind::Imm);
    CHECK(shl->imm == min32);

    auto shr = Expr::makeBin(BinOp::Shr, Expr::makeImm(min32), Expr::makeImm(1));
    CHECK(shr->kind == Expr::Kind::Imm);
    CHECK(shr->imm == 0x40000000LL);

    auto neg = Expr::makeUn(dc::UnOp::Neg, Expr::makeImm(min32));
    CHECK(neg->kind == Expr::Kind::Imm);
    CHECK(neg->imm == min32);

    // Reassociated constants must wrap too: (x + INT32_MIN) + -1 -> x + INT32_MAX.
    auto x = Expr::makeReg(dc::rv::A0);
    auto reassoc = Expr::makeBin(
        BinOp::Add, Expr::makeBin(BinOp::Add, x, Expr::makeImm(min32)), Expr::makeImm(-1));
    CHECK(reassoc->kind == Expr::Kind::Bin);
    CHECK(reassoc->rhs && reassoc->rhs->kind == Expr::Kind::Imm);
    CHECK(reassoc->rhs->imm == max32);

    // Comparisons interpret operands as 32-bit, even when an immediate (e.g. an
    // address) was constructed outside the signed range.
    auto lt = Expr::makeBin(BinOp::Lt, Expr::makeImm(0x80000000LL), Expr::makeImm(1));
    CHECK(lt->kind == Expr::Kind::Imm);
    CHECK(lt->imm == 1);
    auto ltu = Expr::makeBin(BinOp::LtU, Expr::makeImm(max32), Expr::makeImm(min32));
    CHECK(ltu->kind == Expr::Kind::Imm);
    CHECK(ltu->imm == 1);
}

void testRv32DivRem() {
    using dc::BinOp;
    using dc::Expr;
    const int64_t min32 = -2147483647LL - 1;

    // RV32M defines the edge cases instead of trapping:
    // division by zero -> quotient -1, remainder = dividend;
    // INT32_MIN / -1 -> quotient INT32_MIN, remainder 0.
    auto divZero = Expr::makeBin(BinOp::Div, Expr::makeImm(5), Expr::makeImm(0));
    CHECK(divZero->kind == Expr::Kind::Imm);
    CHECK(divZero->imm == -1);
    auto divuZero = Expr::makeBin(BinOp::DivU, Expr::makeImm(5), Expr::makeImm(0));
    CHECK(divuZero->kind == Expr::Kind::Imm);
    CHECK(divuZero->imm == -1);
    auto remZero = Expr::makeBin(BinOp::Rem, Expr::makeImm(5), Expr::makeImm(0));
    CHECK(remZero->kind == Expr::Kind::Imm);
    CHECK(remZero->imm == 5);
    auto remuZero = Expr::makeBin(BinOp::RemU, Expr::makeImm(5), Expr::makeImm(0));
    CHECK(remuZero->kind == Expr::Kind::Imm);
    CHECK(remuZero->imm == 5);
    auto divOverflow = Expr::makeBin(BinOp::Div, Expr::makeImm(min32), Expr::makeImm(-1));
    CHECK(divOverflow->kind == Expr::Kind::Imm);
    CHECK(divOverflow->imm == min32);
    auto remOverflow = Expr::makeBin(BinOp::Rem, Expr::makeImm(min32), Expr::makeImm(-1));
    CHECK(remOverflow->kind == Expr::Kind::Imm);
    CHECK(remOverflow->imm == 0);

    // A zero divisor folds even when the dividend is not constant.
    auto x = Expr::makeReg(dc::rv::A0);
    auto dynDiv = Expr::makeBin(BinOp::Div, x, Expr::makeImm(0));
    CHECK(dynDiv->kind == Expr::Kind::Imm);
    CHECK(dynDiv->imm == -1);
    auto dynRem = Expr::makeBin(BinOp::Rem, x, Expr::makeImm(0));
    CHECK(dc::sameExpr(dynRem, x));

    // Select construction: constant condition and identical arms collapse.
    auto cond = Expr::makeBin(BinOp::Lt, x, Expr::makeImm(3));
    auto selConst = Expr::makeSelect(Expr::makeImm(1), Expr::makeImm(7), Expr::makeImm(8));
    CHECK(selConst->kind == Expr::Kind::Imm && selConst->imm == 7);
    auto selSame = Expr::makeSelect(cond, x, x);
    CHECK(dc::sameExpr(selSame, x));
    auto sel = Expr::makeSelect(cond, Expr::makeImm(7), Expr::makeImm(8));
    CHECK(sel->kind == Expr::Kind::Select);
    CHECK(dc::exprReadsReg(sel, dc::rv::A0));
    CHECK(!dc::exprReadsReg(sel, dc::rv::A1));
    CHECK(dc::isPure(sel));
    CHECK(!dc::sameExpr(sel, Expr::makeSelect(cond, Expr::makeImm(8), Expr::makeImm(7))));

    // `cmp ? 1 : 0` collapses to the comparison; `cmp ? 0 : 1` inverts it.
    auto selCmp = Expr::makeSelect(cond, Expr::makeImm(1), Expr::makeImm(0));
    CHECK(dc::sameExpr(selCmp, cond));
    auto selCmpInv = Expr::makeSelect(cond, Expr::makeImm(0), Expr::makeImm(1));
    CHECK(selCmpInv->kind == Expr::Kind::Bin);
    CHECK(selCmpInv->binOp == BinOp::Ge);
    // Non-comparison conditions and non-0/1 arms keep the select.
    auto selArms = Expr::makeSelect(cond, Expr::makeImm(5), Expr::makeImm(0));
    CHECK(selArms->kind == Expr::Kind::Select);
    auto selNonCmp = Expr::makeSelect(x, Expr::makeImm(1), Expr::makeImm(0));
    CHECK(selNonCmp->kind == Expr::Kind::Select);
}

void testMulHigh() {
    using dc::BinOp;
    using dc::Expr;
    const int64_t min32 = -2147483647LL - 1;

    auto mulh = Expr::makeBin(BinOp::MulH, Expr::makeImm(min32), Expr::makeImm(min32));
    CHECK(mulh->kind == Expr::Kind::Imm);
    CHECK(mulh->imm == 0x40000000LL);

    auto mulhu = Expr::makeBin(BinOp::MulHU, Expr::makeImm(-1), Expr::makeImm(-1));
    CHECK(mulhu->kind == Expr::Kind::Imm);
    CHECK(mulhu->imm == -2);  // high word of 0xfffffffe00000001

    auto mulhsu = Expr::makeBin(BinOp::MulHSU, Expr::makeImm(-1), Expr::makeImm(2));
    CHECK(mulhsu->kind == Expr::Kind::Imm);
    CHECK(mulhsu->imm == -1);

    auto small = Expr::makeBin(BinOp::MulH, Expr::makeImm(2), Expr::makeImm(3));
    CHECK(small->kind == Expr::Kind::Imm);
    CHECK(small->imm == 0);

    // mulh must lift to a real operation, not Opaque.
    dc::Insn insn;
    std::string error;
    CHECK(dc::decodeInsn(0x1000, 0x02b51533, insn));  // mulh a0, a0, a1
    CHECK(insn.id == dc::InsnId::Mulh);
    auto lifted = dc::liftInsn(insn);
    CHECK(lifted.stmts.size() == 1);
    if (lifted.stmts.size() == 1) {
        CHECK(lifted.stmts[0].value->kind == dc::Expr::Kind::Bin);
        CHECK(lifted.stmts[0].value->binOp == dc::BinOp::MulH);
    }
}

void testIdiomFolds() {
    using dc::BinOp;
    using dc::Expr;
    auto x = Expr::makeReg(dc::rv::A0);

    // x + x -> x * 2 -> x << 1 (doubling idiom, then pow2 strength reduction).
    auto dbl = Expr::makeBin(BinOp::Add, x, x);
    CHECK(dbl->kind == Expr::Kind::Bin);
    CHECK(dbl->binOp == BinOp::Shl);
    CHECK(dc::sameExpr(dbl->lhs, x));
    CHECK(dbl->rhs && dbl->rhs->kind == Expr::Kind::Imm);
    CHECK(dbl->rhs->imm == 1);

    // Impure operands must not be duplicated: load + load stays an add.
    auto load = Expr::makeLoad(Expr::makeReg(dc::rv::A1), 4, true);
    auto loadDbl = Expr::makeBin(BinOp::Add, load, load);
    CHECK(loadDbl->kind == Expr::Kind::Bin);
    CHECK(loadDbl->binOp == BinOp::Add);

    // 0 - x -> -x.
    auto neg = Expr::makeBin(BinOp::Sub, Expr::makeImm(0), x);
    CHECK(neg->kind == Expr::Kind::Un);
    CHECK(neg->unOp == dc::UnOp::Neg);
    CHECK(dc::sameExpr(neg->lhs, x));

    // x - (-c) -> x + c (no double-negative printing).
    auto subNeg = Expr::makeBin(BinOp::Sub, x, Expr::makeImm(-5));
    CHECK(subNeg->kind == Expr::Kind::Bin);
    CHECK(subNeg->binOp == BinOp::Add);
    CHECK(subNeg->rhs && subNeg->rhs->kind == Expr::Kind::Imm);
    CHECK(subNeg->rhs->imm == 5);

    // x * -1 -> -x (both operand orders).
    auto mulNeg = Expr::makeBin(BinOp::Mul, x, Expr::makeImm(-1));
    CHECK(mulNeg->kind == Expr::Kind::Un);
    CHECK(mulNeg->unOp == dc::UnOp::Neg);
    auto mulNegL = Expr::makeBin(BinOp::Mul, Expr::makeImm(-1), x);
    CHECK(mulNegL->kind == Expr::Kind::Un);
    CHECK(mulNegL->unOp == dc::UnOp::Neg);

    // x ^ -1 -> ~x (both operand orders).
    auto xorOnes = Expr::makeBin(BinOp::Xor, x, Expr::makeImm(-1));
    CHECK(xorOnes->kind == Expr::Kind::Un);
    CHECK(xorOnes->unOp == dc::UnOp::BitNot);
    auto xorOnesL = Expr::makeBin(BinOp::Xor, Expr::makeImm(-1), x);
    CHECK(xorOnesL->kind == Expr::Kind::Un);
    CHECK(xorOnesL->unOp == dc::UnOp::BitNot);

    // x | -1 -> -1 (both operand orders).
    auto orOnes = Expr::makeBin(BinOp::Or, x, Expr::makeImm(-1));
    CHECK(orOnes->kind == Expr::Kind::Imm);
    CHECK(orOnes->imm == -1);
    auto orOnesL = Expr::makeBin(BinOp::Or, Expr::makeImm(-1), x);
    CHECK(orOnesL->kind == Expr::Kind::Imm);
    CHECK(orOnesL->imm == -1);

    // x % 1 -> 0, signed and unsigned.
    auto remOne = Expr::makeBin(BinOp::Rem, x, Expr::makeImm(1));
    CHECK(remOne->kind == Expr::Kind::Imm);
    CHECK(remOne->imm == 0);
    auto remuOne = Expr::makeBin(BinOp::RemU, x, Expr::makeImm(1));
    CHECK(remuOne->kind == Expr::Kind::Imm);
    CHECK(remuOne->imm == 0);

    // Power-of-two multiply -> shift (both operand orders).
    auto mul4 = Expr::makeBin(BinOp::Mul, x, Expr::makeImm(4));
    CHECK(mul4->kind == Expr::Kind::Bin);
    CHECK(mul4->binOp == BinOp::Shl);
    CHECK(mul4->rhs && mul4->rhs->imm == 2);
    auto mul4L = Expr::makeBin(BinOp::Mul, Expr::makeImm(8), x);
    CHECK(mul4L->kind == Expr::Kind::Bin);
    CHECK(mul4L->binOp == BinOp::Shl);
    CHECK(mul4L->rhs && mul4L->rhs->imm == 3);
    // Non-power-of-two stays a multiply.
    auto mul6 = Expr::makeBin(BinOp::Mul, x, Expr::makeImm(6));
    CHECK(mul6->kind == Expr::Kind::Bin);
    CHECK(mul6->binOp == BinOp::Mul);

    // Unsigned div/rem by a power of two -> shift/mask.
    auto divu8 = Expr::makeBin(BinOp::DivU, x, Expr::makeImm(8));
    CHECK(divu8->kind == Expr::Kind::Bin);
    CHECK(divu8->binOp == BinOp::Shr);
    CHECK(divu8->rhs && divu8->rhs->imm == 3);
    auto remu16 = Expr::makeBin(BinOp::RemU, x, Expr::makeImm(16));
    CHECK(remu16->kind == Expr::Kind::Bin);
    CHECK(remu16->binOp == BinOp::And);
    CHECK(remu16->rhs && remu16->rhs->imm == 15);
    // Signed div/rem by a power of two fold through the rounding fixup
    // (top node is the final arithmetic shift / the remainder subtract);
    // non-powers of two and impure dividends stay unfolded.
    auto div8 = Expr::makeBin(BinOp::Div, x, Expr::makeImm(8));
    CHECK(div8->kind == Expr::Kind::Bin);
    CHECK(div8->binOp == BinOp::Sar);
    CHECK(div8->rhs && div8->rhs->imm == 3);
    auto rem8 = Expr::makeBin(BinOp::Rem, x, Expr::makeImm(8));
    CHECK(rem8->kind == Expr::Kind::Bin);
    CHECK(rem8->binOp == BinOp::Sub);
    auto div6 = Expr::makeBin(BinOp::Div, x, Expr::makeImm(6));
    CHECK(div6->kind == Expr::Kind::Bin);
    CHECK(div6->binOp == BinOp::Div);
    auto loadX = Expr::makeLoad(Expr::makeReg(dc::rv::A1), 4, true);
    auto divLoad = Expr::makeBin(BinOp::Div, loadX, Expr::makeImm(8));
    CHECK(divLoad->kind == Expr::Kind::Bin);
    CHECK(divLoad->binOp == BinOp::Div);

    // x + (-c) -> x - c, mirroring x - (-c) -> x + c.
    auto addNeg = Expr::makeBin(BinOp::Add, x, Expr::makeImm(-5));
    CHECK(addNeg->kind == Expr::Kind::Bin);
    CHECK(addNeg->binOp == BinOp::Sub);
    CHECK(addNeg->rhs && addNeg->rhs->imm == 5);

    // x / -1 -> -x; x % -1 -> 0 (RV32M gives 0 even for INT32_MIN).
    auto divNeg1 = Expr::makeBin(BinOp::Div, x, Expr::makeImm(-1));
    CHECK(divNeg1->kind == Expr::Kind::Un);
    CHECK(divNeg1->unOp == dc::UnOp::Neg);
    auto remNeg1 = Expr::makeBin(BinOp::Rem, x, Expr::makeImm(-1));
    CHECK(remNeg1->kind == Expr::Kind::Imm);
    CHECK(remNeg1->imm == 0);

    // x /u 0xFFFFFFFF == (x == 0xFFFFFFFF).
    auto divuMax = Expr::makeBin(BinOp::DivU, x, Expr::makeImm(-1));
    CHECK(divuMax->kind == Expr::Kind::Bin);
    CHECK(divuMax->binOp == BinOp::Eq);

    // (x >>u k) << k -> x & ~((1<<k)-1); (x << k) >>u k -> x & ((1<<(32-k))-1).
    auto shrShl = Expr::makeBin(BinOp::Shl,
        Expr::makeBin(BinOp::Shr, x, Expr::makeImm(16)), Expr::makeImm(16));
    CHECK(shrShl->kind == Expr::Kind::Bin);
    CHECK(shrShl->binOp == BinOp::And);
    CHECK(shrShl->rhs && shrShl->rhs->kind == Expr::Kind::Imm);
    CHECK(shrShl->rhs->imm == -65536);  // 0xffff0000 sign-extended
    auto shlShr = Expr::makeBin(BinOp::Shr,
        Expr::makeBin(BinOp::Shl, x, Expr::makeImm(8)), Expr::makeImm(8));
    CHECK(shlShr->kind == Expr::Kind::Bin);
    CHECK(shlShr->binOp == BinOp::And);
    CHECK(shlShr->rhs && shlShr->rhs->imm == 0xffffff);

    // Mismatched amounts and arithmetic shifts must not fold.
    auto mismatched = Expr::makeBin(BinOp::Shl,
        Expr::makeBin(BinOp::Shr, x, Expr::makeImm(8)), Expr::makeImm(4));
    CHECK(mismatched->kind == Expr::Kind::Bin);
    CHECK(mismatched->binOp == BinOp::Shl);
    auto sarShl = Expr::makeBin(BinOp::Shl,
        Expr::makeBin(BinOp::Sar, x, Expr::makeImm(16)), Expr::makeImm(16));
    CHECK(sarShl->kind == Expr::Kind::Bin);
    CHECK(sarShl->binOp == BinOp::Shl);

    // ((x >>u k) & M) << k -> x & (M << k): masked field re-seated at its
    // original bit positions.
    auto field = Expr::makeBin(BinOp::Shl,
        Expr::makeBin(BinOp::And,
            Expr::makeBin(BinOp::Shr, x, Expr::makeImm(8)), Expr::makeImm(255)),
        Expr::makeImm(8));
    CHECK(field->kind == Expr::Kind::Bin);
    CHECK(field->binOp == BinOp::And);
    CHECK(dc::sameExpr(field->lhs, x));
    CHECK(field->rhs && field->rhs->kind == Expr::Kind::Imm);
    CHECK(field->rhs->imm == 0xff00);
    // Mismatched inner shift amount must not fold.
    auto fieldBad = Expr::makeBin(BinOp::Shl,
        Expr::makeBin(BinOp::And,
            Expr::makeBin(BinOp::Shr, x, Expr::makeImm(4)), Expr::makeImm(255)),
        Expr::makeImm(8));
    CHECK(fieldBad->kind == Expr::Kind::Bin);
    CHECK(fieldBad->binOp == BinOp::Shl);

    // (x & a) | (x & b) -> x & (a | b).
    auto maskOr = Expr::makeBin(BinOp::Or,
        Expr::makeBin(BinOp::And, x, Expr::makeImm(255)),
        Expr::makeBin(BinOp::And, x, Expr::makeImm(0xff00)));
    CHECK(maskOr->kind == Expr::Kind::Bin);
    CHECK(maskOr->binOp == BinOp::And);
    CHECK(dc::sameExpr(maskOr->lhs, x));
    CHECK(maskOr->rhs && maskOr->rhs->kind == Expr::Kind::Imm);
    CHECK(maskOr->rhs->imm == 0xffff);
    // Different bases must not merge.
    auto y = Expr::makeReg(dc::rv::A1);
    auto maskOrBad = Expr::makeBin(BinOp::Or,
        Expr::makeBin(BinOp::And, x, Expr::makeImm(255)),
        Expr::makeBin(BinOp::And, y, Expr::makeImm(0xff00)));
    CHECK(maskOrBad->kind == Expr::Kind::Bin);
    CHECK(maskOrBad->binOp == BinOp::Or);

    // (x & M) >> k -> x >> k when M keeps every bit >= k (both shift kinds).
    auto sarMask = Expr::makeBin(BinOp::Sar,
        Expr::makeBin(BinOp::And, x, Expr::makeImm(-65536)), Expr::makeImm(16));
    CHECK(sarMask->kind == Expr::Kind::Bin);
    CHECK(sarMask->binOp == BinOp::Sar);
    CHECK(dc::sameExpr(sarMask->lhs, x));
    CHECK(sarMask->rhs && sarMask->rhs->imm == 16);
    auto shrMask = Expr::makeBin(BinOp::Shr,
        Expr::makeBin(BinOp::And, x, Expr::makeImm(-256)), Expr::makeImm(8));
    CHECK(shrMask->kind == Expr::Kind::Bin);
    CHECK(shrMask->binOp == BinOp::Shr);
    CHECK(dc::sameExpr(shrMask->lhs, x));
    // A mask that drops high bits must survive the shift.
    auto maskKeep = Expr::makeBin(BinOp::Sar,
        Expr::makeBin(BinOp::And, x, Expr::makeImm(0xff)), Expr::makeImm(4));
    CHECK(maskKeep->kind == Expr::Kind::Bin);
    CHECK(maskKeep->binOp == BinOp::Sar);
    CHECK(maskKeep->lhs->kind == Expr::Kind::Bin);
    CHECK(maskKeep->lhs->binOp == BinOp::And);

    // (x >>u k) & M -> x >>u k when M covers all 32-k result bits; the mask
    // may carry extra high bits harmlessly. (x << k) & M dual.
    auto shrRedundant = Expr::makeBin(BinOp::And,
        Expr::makeBin(BinOp::Shr, x, Expr::makeImm(24)), Expr::makeImm(255));
    CHECK(shrRedundant->kind == Expr::Kind::Bin);
    CHECK(shrRedundant->binOp == BinOp::Shr);
    CHECK(dc::sameExpr(shrRedundant->lhs, x));
    CHECK(shrRedundant->rhs && shrRedundant->rhs->imm == 24);
    auto shrRedundantWide = Expr::makeBin(BinOp::And,
        Expr::makeBin(BinOp::Shr, x, Expr::makeImm(24)), Expr::makeImm(0xffff));
    CHECK(shrRedundantWide->kind == Expr::Kind::Bin);
    CHECK(shrRedundantWide->binOp == BinOp::Shr);
    auto shlRedundant = Expr::makeBin(BinOp::And,
        Expr::makeBin(BinOp::Shl, x, Expr::makeImm(8)), Expr::makeImm(-256));
    CHECK(shlRedundant->kind == Expr::Kind::Bin);
    CHECK(shlRedundant->binOp == BinOp::Shl);
    CHECK(dc::sameExpr(shlRedundant->lhs, x));
    // A mask narrower than the shift's reach must survive.
    auto shrKeep = Expr::makeBin(BinOp::And,
        Expr::makeBin(BinOp::Shr, x, Expr::makeImm(24)), Expr::makeImm(15));
    CHECK(shrKeep->kind == Expr::Kind::Bin);
    CHECK(shrKeep->binOp == BinOp::And);
    auto shlKeep = Expr::makeBin(BinOp::And,
        Expr::makeBin(BinOp::Shl, x, Expr::makeImm(8)), Expr::makeImm(0xff00));
    CHECK(shlKeep->kind == Expr::Kind::Bin);
    CHECK(shlKeep->binOp == BinOp::And);
    // Arithmetic shift sign-extends into every bit — never redundant.
    auto sarKeep = Expr::makeBin(BinOp::And,
        Expr::makeBin(BinOp::Sar, x, Expr::makeImm(24)), Expr::makeImm(255));
    CHECK(sarKeep->kind == Expr::Kind::Bin);
    CHECK(sarKeep->binOp == BinOp::And);

    // Unsigned comparison boundaries: x <u 0 is false, x >=u 0 is true,
    // x <=u max is true, x >u max is false.
    auto ltu0 = Expr::makeBin(BinOp::LtU, x, Expr::makeImm(0));
    CHECK(ltu0->kind == Expr::Kind::Imm && ltu0->imm == 0);
    auto geu0 = Expr::makeBin(BinOp::GeU, x, Expr::makeImm(0));
    CHECK(geu0->kind == Expr::Kind::Imm && geu0->imm == 1);
    auto leuMax = Expr::makeBin(BinOp::LeU, x, Expr::makeImm(-1));
    CHECK(leuMax->kind == Expr::Kind::Imm && leuMax->imm == 1);
    auto gtuMax = Expr::makeBin(BinOp::GtU, x, Expr::makeImm(-1));
    CHECK(gtuMax->kind == Expr::Kind::Imm && gtuMax->imm == 0);

    // Unsigned zero/max idioms: x <u 1 -> x == 0, x >u 0 -> x != 0,
    // x <=u 0 -> x == 0, x >=u max -> x == max.
    auto ltu1 = Expr::makeBin(BinOp::LtU, x, Expr::makeImm(1));
    CHECK(ltu1->kind == Expr::Kind::Bin && ltu1->binOp == BinOp::Eq);
    CHECK(ltu1->rhs && ltu1->rhs->imm == 0);
    auto gtu0 = Expr::makeBin(BinOp::GtU, x, Expr::makeImm(0));
    CHECK(gtu0->kind == Expr::Kind::Bin && gtu0->binOp == BinOp::Ne);
    CHECK(gtu0->rhs && gtu0->rhs->imm == 0);
    auto leu0 = Expr::makeBin(BinOp::LeU, x, Expr::makeImm(0));
    CHECK(leu0->kind == Expr::Kind::Bin && leu0->binOp == BinOp::Eq);
    auto geuMax = Expr::makeBin(BinOp::GeU, x, Expr::makeImm(-1));
    CHECK(geuMax->kind == Expr::Kind::Bin && geuMax->binOp == BinOp::Eq);
    CHECK(geuMax->rhs && geuMax->rhs->imm == -1);
    // The GeU(x,1) -> GtU(x,0) canonicalization chains into != 0.
    auto geu1 = Expr::makeBin(BinOp::GeU, x, Expr::makeImm(1));
    CHECK(geu1->kind == Expr::Kind::Bin && geu1->binOp == BinOp::Ne);

    // Signed extremes: x < INT32_MIN and x > INT32_MAX are false;
    // x <= INT32_MAX and x >= INT32_MIN are true.
    const int64_t min32 = -2147483647LL - 1;
    const int64_t max32 = 2147483647LL;
    auto ltMin = Expr::makeBin(BinOp::Lt, x, Expr::makeImm(min32));
    CHECK(ltMin->kind == Expr::Kind::Imm && ltMin->imm == 0);
    auto gtMax = Expr::makeBin(BinOp::Gt, x, Expr::makeImm(max32));
    CHECK(gtMax->kind == Expr::Kind::Imm && gtMax->imm == 0);
    auto leMax = Expr::makeBin(BinOp::Le, x, Expr::makeImm(max32));
    CHECK(leMax->kind == Expr::Kind::Imm && leMax->imm == 1);
    auto geMin = Expr::makeBin(BinOp::Ge, x, Expr::makeImm(min32));
    CHECK(geMin->kind == Expr::Kind::Imm && geMin->imm == 1);

    // (a < b) == 0 -> a >= b and (a < b) != 0 -> a < b in value position,
    // with the zero on either side.
    auto lt = Expr::makeBin(BinOp::Lt, x, Expr::makeImm(10));
    auto eq0 = Expr::makeBin(BinOp::Eq, lt, Expr::makeImm(0));
    CHECK(eq0->kind == Expr::Kind::Bin && eq0->binOp == BinOp::Ge);
    auto lt2 = Expr::makeBin(BinOp::Lt, x, Expr::makeImm(10));
    auto ne0 = Expr::makeBin(BinOp::Ne, Expr::makeImm(0), lt2);
    CHECK(ne0->kind == Expr::Kind::Bin && ne0->binOp == BinOp::Lt);
    // Non-comparison == 0 must not fold.
    auto plainEq = Expr::makeBin(BinOp::Eq, x, Expr::makeImm(0));
    CHECK(plainEq->kind == Expr::Kind::Bin && plainEq->binOp == BinOp::Eq);
    // Unsigned comparisons invert to unsigned inverses.
    auto ltu = Expr::makeBin(BinOp::LtU, x, Expr::makeImm(10));
    auto eq0u = Expr::makeBin(BinOp::Eq, ltu, Expr::makeImm(0));
    CHECK(eq0u->kind == Expr::Kind::Bin && eq0u->binOp == BinOp::GeU);

    // !(a < b) -> a >= b at construction.
    auto notLt = Expr::makeUn(dc::UnOp::LogNot,
        Expr::makeBin(BinOp::Lt, x, Expr::makeImm(10)));
    CHECK(notLt->kind == Expr::Kind::Bin && notLt->binOp == BinOp::Ge);
    // !(x) on a non-comparison stays a logical not.
    auto notX = Expr::makeUn(dc::UnOp::LogNot, x);
    CHECK(notX->kind == Expr::Kind::Un && notX->unOp == dc::UnOp::LogNot);

    // Neg-operand algebra: x + (-y) -> x - y, x - (-y) -> x + y,
    // (-x) - y -> -(x + y), (-x) - (-y) -> y - x, -(a - b) -> b - a.
    auto negX = Expr::makeUn(dc::UnOp::Neg, x);
    auto negY = Expr::makeUn(dc::UnOp::Neg, y);
    auto addNegExpr = Expr::makeBin(BinOp::Add, x, negY);
    CHECK(addNegExpr->kind == Expr::Kind::Bin && addNegExpr->binOp == BinOp::Sub);
    auto subNegExpr = Expr::makeBin(BinOp::Sub, x, negY);
    CHECK(subNegExpr->kind == Expr::Kind::Bin && subNegExpr->binOp == BinOp::Add);
    auto negSubExpr = Expr::makeBin(BinOp::Sub, negX, y);
    CHECK(negSubExpr->kind == Expr::Kind::Un && negSubExpr->unOp == dc::UnOp::Neg);
    CHECK(negSubExpr->lhs->kind == Expr::Kind::Bin &&
          negSubExpr->lhs->binOp == BinOp::Add);
    auto negNegSubExpr = Expr::makeBin(BinOp::Sub, negX, negY);
    CHECK(negNegSubExpr->kind == Expr::Kind::Bin &&
          negNegSubExpr->binOp == BinOp::Sub);
    auto negAddExpr = Expr::makeBin(BinOp::Add, negX, negY);
    CHECK(negAddExpr->kind == Expr::Kind::Un && negAddExpr->unOp == dc::UnOp::Neg);
    auto negOfSubExpr = Expr::makeUn(dc::UnOp::Neg,
        Expr::makeBin(BinOp::Sub, x, y));
    CHECK(negOfSubExpr->kind == Expr::Kind::Bin && negOfSubExpr->binOp == BinOp::Sub);
    CHECK(sameExpr(negOfSubExpr->lhs, y) && sameExpr(negOfSubExpr->rhs, x));

    // Absorption: x | (x & y) -> x and x & (x | y) -> x, both operand
    // orders; impure duplicated/dropped operands must block the fold.
    auto orAbsorb = Expr::makeBin(BinOp::Or, x,
        Expr::makeBin(BinOp::And, x, y));
    CHECK(orAbsorb->kind == Expr::Kind::Reg);
    auto orAbsorbMir = Expr::makeBin(BinOp::Or,
        Expr::makeBin(BinOp::And, x, y), x);
    CHECK(orAbsorbMir->kind == Expr::Kind::Reg);
    auto andAbsorb = Expr::makeBin(BinOp::And, x,
        Expr::makeBin(BinOp::Or, x, y));
    CHECK(andAbsorb->kind == Expr::Kind::Reg);
    auto andAbsorbMir = Expr::makeBin(BinOp::And,
        Expr::makeBin(BinOp::Or, x, y), x);
    CHECK(andAbsorbMir->kind == Expr::Kind::Reg);
    // Impure dropped operand: x | (x & load) must keep the load.
    auto impureY = Expr::makeLoad(Expr::makeReg(dc::rv::A2), 4, true);
    auto orImpure = Expr::makeBin(BinOp::Or, x,
        Expr::makeBin(BinOp::And, x, impureY));
    CHECK(orImpure->kind == Expr::Kind::Bin && orImpure->binOp == BinOp::Or);
    // Non-matching operand must not fold.
    auto orNoMatch = Expr::makeBin(BinOp::Or, x,
        Expr::makeBin(BinOp::And, y, Expr::makeReg(dc::rv::A2)));
    CHECK(orNoMatch->kind == Expr::Kind::Bin && orNoMatch->binOp == BinOp::Or);
}

void testFoldRedundantMasks() {
    // foldRedundantMasks: provably-redundant mask/extension removal.
    // Helper: one-block function whose single Assign carries `value`.
    const auto fnWith = [](dc::ExprPtr value) {
        dc::Function fn;
        fn.name = "f";
        fn.address = 0x1000;
        dc::BasicBlock block;
        block.id = 0;
        block.start = 0x1000;
        block.end = 0x1010;
        block.stmts.push_back(
            dc::Stmt::makeAssign(dc::rv::A0, std::move(value)));
        block.term.kind = dc::TermKind::Return;
        fn.blocks.push_back(block);
        return fn;
    };
    const auto folded = [](dc::Function& fn) -> dc::ExprPtr {
        dc::foldRedundantMasks(fn);
        return fn.blocks[0].stmts[0].value;
    };

    // (u8 load) & 0xff -> the load itself: a byte load's ones fit the mask.
    {
        auto ld = dc::Expr::makeLoad(dc::Expr::makeReg(dc::rv::A0), 1, false);
        auto fn = fnWith(dc::Expr::makeBin(dc::BinOp::And, ld,
                                         dc::Expr::makeImm(0xff)));
        auto out = folded(fn);
        CHECK(out->kind == dc::Expr::Kind::Load);
    }
    // ((u8 load) & 0xff) & 0xff -> the load: nested redundant masks collapse.
    {
        auto ld = dc::Expr::makeLoad(dc::Expr::makeReg(dc::rv::A0), 1, false);
        auto inner = dc::Expr::makeBin(dc::BinOp::And, ld,
                                     dc::Expr::makeImm(0xff));
        auto fn = fnWith(dc::Expr::makeBin(dc::BinOp::And, inner,
                                         dc::Expr::makeImm(0xff)));
        auto out = folded(fn);
        CHECK(out->kind == dc::Expr::Kind::Load);
    }
    // (u8 load + 1) & 0xff must SURVIVE: the sum reaches 0x100.
    {
        auto ld = dc::Expr::makeLoad(dc::Expr::makeReg(dc::rv::A0), 1, false);
        auto sum = dc::Expr::makeBin(dc::BinOp::Add, ld, dc::Expr::makeImm(1));
        auto fn = fnWith(dc::Expr::makeBin(dc::BinOp::And, sum,
                                         dc::Expr::makeImm(0xff)));
        auto out = folded(fn);
        CHECK(out->kind == dc::Expr::Kind::Bin && out->binOp == dc::BinOp::And);
    }
    // ((u16zext << 7) & 0xffff + 0x100) & 0xffff must SURVIVE: the sum can
    // reach 0x10080. This is the PIC16 address-mask shape.
    {
        auto z = dc::Expr::makeZeroExt(dc::Expr::makeSsa(512), 16);
        auto shl = dc::Expr::makeBin(dc::BinOp::Shl, z, dc::Expr::makeImm(7));
        auto masked = dc::Expr::makeBin(dc::BinOp::And, shl,
                                      dc::Expr::makeImm(0xffff));
        auto sum = dc::Expr::makeBin(dc::BinOp::Add, masked,
                                   dc::Expr::makeImm(0x100));
        auto fn = fnWith(dc::Expr::makeBin(dc::BinOp::And, sum,
                                         dc::Expr::makeImm(0xffff)));
        auto out = folded(fn);
        CHECK(out->kind == dc::Expr::Kind::Bin && out->binOp == dc::BinOp::And);
        CHECK(out->rhs && out->rhs->kind == dc::Expr::Kind::Imm &&
              out->rhs->imm == 0xffff);
    }
    // ((u16zext << 7) & 0xffff + 64) & 0xffff must FOLD: the inner mask caps
    // the sum at 0xff80 + 0x40 = 0xffc0 < 0x10000, so the outer mask is
    // provably redundant.
    {
        auto z = dc::Expr::makeZeroExt(dc::Expr::makeSsa(512), 16);
        auto shl = dc::Expr::makeBin(dc::BinOp::Shl, z, dc::Expr::makeImm(7));
        auto masked = dc::Expr::makeBin(dc::BinOp::And, shl,
                                      dc::Expr::makeImm(0xffff));
        auto sum = dc::Expr::makeBin(dc::BinOp::Add, masked,
                                   dc::Expr::makeImm(64));
        auto fn = fnWith(dc::Expr::makeBin(dc::BinOp::And, sum,
                                         dc::Expr::makeImm(0xffff)));
        auto out = folded(fn);
        CHECK(out->kind == dc::Expr::Kind::Bin && out->binOp == dc::BinOp::Add);
    }
    // Bare register & 0xffff must SURVIVE: register range is unproven.
    {
        auto x = dc::Expr::makeReg(dc::rv::A0);
        auto fn = fnWith(dc::Expr::makeBin(dc::BinOp::And, x,
                                         dc::Expr::makeImm(0xffff)));
        auto out = folded(fn);
        CHECK(out->kind == dc::Expr::Kind::Bin && out->binOp == dc::BinOp::And);
    }
    // (x & 0xff00) & 0x0ff0 -> x & 0x0f00: constant masks merge.
    {
        auto x = dc::Expr::makeReg(dc::rv::A0);
        auto inner = dc::Expr::makeBin(dc::BinOp::And, x,
                                     dc::Expr::makeImm(0xff00));
        auto fn = fnWith(dc::Expr::makeBin(dc::BinOp::And, inner,
                                         dc::Expr::makeImm(0x0ff0)));
        auto out = folded(fn);
        CHECK(out->kind == dc::Expr::Kind::Bin && out->binOp == dc::BinOp::And);
        CHECK(out->rhs && out->rhs->kind == dc::Expr::Kind::Imm &&
              out->rhs->imm == 0x0f00);
    }
    // ZeroExt(u16 load, 16) -> the load: ones already fit the slice.
    {
        auto ld = dc::Expr::makeLoad(dc::Expr::makeReg(dc::rv::A0), 2, false);
        auto fn = fnWith(dc::Expr::makeZeroExt(ld, 16));
        auto out = folded(fn);
        CHECK(out->kind == dc::Expr::Kind::Load);
    }
    // ZeroExt(reg, 16) must SURVIVE: range unproven.
    {
        auto fn = fnWith(dc::Expr::makeZeroExt(dc::Expr::makeReg(dc::rv::A0),
                                             16));
        auto out = folded(fn);
        CHECK(out->kind == dc::Expr::Kind::ZeroExt);
    }
    // SignExt is never range-folded: sign bit makes the proof unsafe.
    {
        auto ld = dc::Expr::makeLoad(dc::Expr::makeReg(dc::rv::A0), 2, false);
        auto fn = fnWith(dc::Expr::makeSignExt(ld, 16));
        auto out = folded(fn);
        CHECK(out->kind == dc::Expr::Kind::SignExt);
    }
}

void testFoldOpaquePredicates() {
    // foldOpaquePredicates: Z3-proven constant CondJump conditions fold to
    // unconditional edges; everything else survives.
    // Three-block diamond: block0 CondJumps to block1 (taken, 0x2000) or
    // block2 (fallthrough, 0x3000); both arms Return.
    const auto makeFn = [](dc::ExprPtr cond) {
        dc::Function fn;
        fn.name = "f";
        fn.address = 0x1000;
        fn.entry = 0;
        dc::BasicBlock head;
        head.id = 0;
        head.start = 0x1000;
        head.end = 0x1004;
        head.term.kind = dc::TermKind::CondJump;
        head.term.target = 0x2000;
        head.term.fallthrough = 0x3000;
        head.term.cond = std::move(cond);
        head.succ = {1, 2};
        dc::BasicBlock t, f;
        t.id = 1; t.start = 0x2000; t.end = 0x2004;
        t.term.kind = dc::TermKind::Return;
        t.succ = {};
        f.id = 2; f.start = 0x3000; f.end = 0x3004;
        f.term.kind = dc::TermKind::Return;
        f.succ = {};
        fn.blocks = {head, t, f};
        return fn;
    };
    const dc::ExprPtr x = dc::Expr::makeReg(dc::rv::A0);
    const dc::ExprPtr y = dc::Expr::makeReg(dc::rv::A1);
    // (x|y) - (x&y) == x^y is an exact BV identity (x|y = x^y + (x&y)).
    const auto lhsId = [&]() {
        return dc::Expr::makeBin(dc::BinOp::Sub,
            dc::Expr::makeBin(dc::BinOp::Or, x, y),
            dc::Expr::makeBin(dc::BinOp::And, x, y));
    };
    const auto rhsXor = [&]() {
        return dc::Expr::makeBin(dc::BinOp::Xor, x, y);
    };

    // Always-true: Eq(identity, x^y) is 1 for every input -> taken edge.
    {
        auto fn = makeFn(dc::Expr::makeBin(dc::BinOp::Eq, lhsId(), rhsXor()));
        dc::foldOpaquePredicates(fn);
        CHECK(fn.blocks[0].term.kind == dc::TermKind::Jump);
        CHECK(fn.blocks[0].term.target == 0x2000);
        CHECK(!fn.blocks[0].term.cond);
        CHECK(fn.blocks[0].succ == std::vector<int>{1});
    }
    // Always-false: Ne(same identity) is 0 for every input -> fallthrough.
    {
        auto fn = makeFn(dc::Expr::makeBin(dc::BinOp::Ne, lhsId(), rhsXor()));
        dc::foldOpaquePredicates(fn);
        CHECK(fn.blocks[0].term.kind == dc::TermKind::Jump);
        CHECK(fn.blocks[0].term.target == 0x3000);
        CHECK(!fn.blocks[0].term.cond);
        CHECK(fn.blocks[0].succ == std::vector<int>{2});
    }
    // Non-constant: x != 5 has models on both sides -> survives.
    {
        auto fn = makeFn(dc::Expr::makeBin(dc::BinOp::Ne, x,
                                         dc::Expr::makeImm(5)));
        dc::foldOpaquePredicates(fn);
        CHECK(fn.blocks[0].term.kind == dc::TermKind::CondJump);
        CHECK(fn.blocks[0].term.cond != nullptr);
    }
    // Untranslatable: a Load inside the condition fails honestly -> survives.
    {
        auto ld = dc::Expr::makeLoad(x, 4, false);
        auto fn = makeFn(dc::Expr::makeBin(dc::BinOp::Ne, ld,
                                         dc::Expr::makeImm(0)));
        dc::foldOpaquePredicates(fn);
        CHECK(fn.blocks[0].term.kind == dc::TermKind::CondJump);
        CHECK(fn.blocks[0].term.cond != nullptr);
    }
    // Constant-folded shapes the solver also proves: (x & 0) == 0 is
    // always true even though it still contains a register leaf.
    {
        auto masked = dc::Expr::makeBin(dc::BinOp::And, x,
                                      dc::Expr::makeImm(0));
        auto fn = makeFn(dc::Expr::makeBin(dc::BinOp::Eq, masked,
                                         dc::Expr::makeImm(0)));
        dc::foldOpaquePredicates(fn);
        CHECK(fn.blocks[0].term.kind == dc::TermKind::Jump);
        CHECK(fn.blocks[0].term.target == 0x2000);
    }
}

void testFoldOpaquePredicatesPath() {
    // Path-sensitive retry in foldOpaquePredicates: a CondJump condition
    // provable constant ONLY under the dominating guard chain folds;
    // unconditional folds are unchanged; genuinely-conditional predicates
    // survive; budget exhaustion leaves the predicate untouched.
    using namespace dc;
    const auto rv = rv32Arch();
    const auto a0 = [] { return Expr::makeReg(rv::A0); };
    const auto a1 = [] { return Expr::makeReg(rv::A1); };

    // CFG:  G(0x1000) --guard--> D(0x2000) --inner--> {T1 0x4000, T2 0x5000}
    //                     \--else--> E(0x3000)
    // G's continue edge is its `target` (0x2000), so continueOnTaken=true
    // and the asserted path polarity is the guard condition itself.
    const auto makePathFn = [&](ExprPtr guard, ExprPtr inner) {
        Function fn;
        fn.name = "pf";
        fn.address = 0x1000;
        fn.entry = 0;
        BasicBlock g;
        g.id = 0; g.start = 0x1000; g.end = 0x1004;
        g.term.kind = TermKind::CondJump;
        g.term.target = 0x2000;
        g.term.fallthrough = 0x3000;
        g.term.cond = std::move(guard);
        g.succ = {1, 2};
        BasicBlock d;
        d.id = 1; d.start = 0x2000; d.end = 0x2004;
        d.term.kind = TermKind::CondJump;
        d.term.target = 0x4000;
        d.term.fallthrough = 0x5000;
        d.term.cond = std::move(inner);
        d.succ = {3, 4};
        BasicBlock e;
        e.id = 2; e.start = 0x3000; e.end = 0x3004;
        e.term.kind = TermKind::Return;
        BasicBlock t1;
        t1.id = 3; t1.start = 0x4000; t1.end = 0x4004;
        t1.term.kind = TermKind::Return;
        BasicBlock t2;
        t2.id = 4; t2.start = 0x5000; t2.end = 0x5004;
        t2.term.kind = TermKind::Return;
        fn.blocks = {g, d, e, t1, t2};
        return fn;
    };
    const auto gtZero = [&] {
        return Expr::makeBin(BinOp::Gt, a0(), Expr::makeImm(0));
    };
    const auto geZero = [&] {
        return Expr::makeBin(BinOp::Ge, a0(), Expr::makeImm(0));
    };

    // Path-only proof: `a0 >=s 0` is NOT constant unconditionally
    // (a0 = -1 falsifies it), but under the dominating guard `a0 >s 0`
    // it holds on every reaching execution -> fold to the taken edge.
    {
        auto fn = makePathFn(gtZero(), geZero());
        foldOpaquePredicates(fn, rv);
        const Terminator& t = fn.blocks[1].term;
        CHECK(t.kind == TermKind::Jump);
        CHECK(t.target == 0x4000);
        CHECK(!t.cond);
        CHECK(fn.blocks[1].succ == std::vector<int>{3});
        // The guard itself is genuinely conditional: untouched.
        CHECK(fn.blocks[0].term.kind == TermKind::CondJump);
        CHECK(fn.blocks[0].term.cond != nullptr);
    }
    // Opposite polarity: `a0 <s 0` is false on every execution reaching
    // D (the guard proved `a0 >s 0`) -> fold to the fallthrough edge.
    {
        auto fn = makePathFn(gtZero(),
            Expr::makeBin(BinOp::Lt, a0(), Expr::makeImm(0)));
        foldOpaquePredicates(fn, rv);
        const Terminator& t = fn.blocks[1].term;
        CHECK(t.kind == TermKind::Jump);
        CHECK(t.target == 0x5000);
        CHECK(!t.cond);
        CHECK(fn.blocks[1].succ == std::vector<int>{4});
    }
    // Unconditional predicate inside a guarded region still folds
    // identically (the unconditional proof fires before any retry):
    // (x|y) - (x&y) == x^y is a BV identity -> taken edge.
    {
        const ExprPtr x = a0();
        const ExprPtr y = a1();
        auto ident = Expr::makeBin(BinOp::Eq,
            Expr::makeBin(BinOp::Sub,
                Expr::makeBin(BinOp::Or, x, y),
                Expr::makeBin(BinOp::And, x, y)),
            Expr::makeBin(BinOp::Xor, x, y));
        auto fn = makePathFn(gtZero(), ident);
        foldOpaquePredicates(fn, rv);
        const Terminator& t = fn.blocks[1].term;
        CHECK(t.kind == TermKind::Jump);
        CHECK(t.target == 0x4000);
        CHECK(!t.cond);
    }
    // Genuinely conditional under the path: `a1 != 0` stays Sat on both
    // polarities even with `a0 >s 0` asserted -> survives untouched.
    {
        auto fn = makePathFn(gtZero(),
            Expr::makeBin(BinOp::Ne, a1(), Expr::makeImm(0)));
        foldOpaquePredicates(fn, rv);
        const Terminator& t = fn.blocks[1].term;
        CHECK(t.kind == TermKind::CondJump);
        CHECK(t.cond != nullptr);
        CHECK(t.target == 0x4000);
        CHECK(t.fallthrough == 0x5000);
    }
    // Budget exhaustion: 30 two-check dummy predicates (62 checks) + the
    // guard (2 checks) leave zero headroom; the path-foldable inner
    // predicate's unconditional attempt spends the last two checks and
    // the path retry is skipped -> it survives as a CondJump.
    {
        Function fn;
        fn.name = "budget";
        fn.address = 0x1000;
        fn.entry = 0;
        std::vector<BasicBlock> bs;
        int id = 0;
        for (int i = 0; i < 30; ++i, ++id) {
            BasicBlock b;
            b.id = id;
            // Dummy addresses live at 0x10000+ so they cannot collide
            // with the guard/inner/return blocks below.
            b.start = 0x10000 + static_cast<Addr>(i) * 0x100;
            b.end = b.start + 4;
            b.term.kind = TermKind::CondJump;
            b.term.target = 0x9000;    // shared return A
            b.term.fallthrough = 0xa000;  // shared return B
            // `a1 != 0`: Sat on both polarities -> 2 checks, no fold.
            b.term.cond = Expr::makeBin(BinOp::Ne, a1(), Expr::makeImm(0));
            b.succ = {};  // fixed to {rAId, rBId} once all ids are known
            bs.push_back(std::move(b));
        }
        // Guard G + inner D + else E appended after the dummies.
        const int gId = id++;
        const int dId = id++;
        const int eId = id++;
        const int t1Id = id++;
        const int t2Id = id++;
        const int rAId = id++;
        const int rBId = id++;
        for (auto& b : bs) {  // fix succ ids now that all ids are known
            b.succ = {rAId, rBId};
        }
        BasicBlock g;
        g.id = gId; g.start = 0x2000; g.end = 0x2004;
        g.term.kind = TermKind::CondJump;
        g.term.target = 0x3000;
        g.term.fallthrough = 0x4000;
        g.term.cond = gtZero();
        g.succ = {dId, eId};
        BasicBlock d;
        d.id = dId; d.start = 0x3000; d.end = 0x3004;
        d.term.kind = TermKind::CondJump;
        d.term.target = 0x5000;
        d.term.fallthrough = 0x6000;
        d.term.cond = geZero();   // folds only under `a0 >s 0`
        d.succ = {t1Id, t2Id};
        BasicBlock e;
        e.id = eId; e.start = 0x4000; e.end = 0x4004;
        e.term.kind = TermKind::Return;
        BasicBlock t1;
        t1.id = t1Id; t1.start = 0x5000; t1.end = 0x5004;
        t1.term.kind = TermKind::Return;
        BasicBlock t2;
        t2.id = t2Id; t2.start = 0x6000; t2.end = 0x6004;
        t2.term.kind = TermKind::Return;
        BasicBlock rA;
        rA.id = rAId; rA.start = 0x9000; rA.end = 0x9004;
        rA.term.kind = TermKind::Return;
        BasicBlock rB;
        rB.id = rBId; rB.start = 0xa000; rB.end = 0xa004;
        rB.term.kind = TermKind::Return;
        bs.push_back(std::move(g));
        bs.push_back(std::move(d));
        bs.push_back(std::move(e));
        bs.push_back(std::move(t1));
        bs.push_back(std::move(t2));
        bs.push_back(std::move(rA));
        bs.push_back(std::move(rB));
        fn.blocks = std::move(bs);
        // Sanity on the block layout the proof relies on.
        CHECK(fn.blocks.size() == 37);
        foldOpaquePredicates(fn, rv);
        // D is block index 31 (30 dummies + G). With the 64-check budget
        // spent (30*2 + 2 guard + 2 unconditional on D = 64), the path
        // retry is skipped and D remains a CondJump.
        const Terminator& t = fn.blocks[31].term;
        CHECK(t.kind == TermKind::CondJump);
        CHECK(t.cond != nullptr);
    }
}

void testTailCallArgsKept() {
    // Argument setup for a tail call must survive dead-assignment elimination.
    dc::Function fn;
    fn.name = "f";
    fn.address = 0x1000;
    dc::BasicBlock block;
    block.id = 0;
    block.start = 0x1000;
    block.end = 0x100c;
    block.stmts.push_back(dc::Stmt::makeAssign(dc::rv::A0, dc::Expr::makeImm(5)));
    block.stmts.push_back(dc::Stmt::makeAssign(dc::rv::A1, dc::Expr::makeImm(7)));
    block.term.kind = dc::TermKind::TailCall;
    block.term.target = 0x2000;
    block.term.argCount = 2;
    fn.blocks.push_back(block);

    dc::simplifyFunction(fn);
    CHECK(fn.blocks[0].stmts.size() == 2);
}

void testPrepareCallsTrimsArgs() {
    dc::Function fn;
    fn.name = "f";
    fn.address = 0x1000;
    dc::BasicBlock block;
    block.id = 0;
    block.start = 0x1000;
    block.end = 0x1010;
    block.stmts.push_back(dc::Stmt::makeAssign(dc::rv::A0, dc::Expr::makeImm(1)));
    std::vector<dc::ExprPtr> args;
    for (uint32_t r = dc::rv::A0; r <= dc::rv::A7; ++r) args.push_back(dc::Expr::makeReg(r));
    block.stmts.push_back(dc::Stmt::makeCall(dc::Expr::makeImm(0x9000), args));
    // Second call with no new argument setup: only a0 (the previous return value).
    block.stmts.push_back(dc::Stmt::makeCall(dc::Expr::makeImm(0x9000), args));
    block.term.kind = dc::TermKind::Return;
    fn.blocks.push_back(block);

    dc::ElfFile elf;  // empty: callee unknown, heuristic counts apply
    dc::prepareCalls(fn, elf);
    CHECK(fn.blocks[0].stmts[1].argCount == 1);
    CHECK(fn.blocks[0].stmts[1].args.size() == 1);
    CHECK(fn.blocks[0].stmts[2].argCount == 1);
    CHECK(fn.blocks[0].stmts[2].args.size() == 1);
}

void testCallArgSetupSurvivesPropagation() {
    // Propagation folds call arguments to constants; since the emitter prints
    // the argument expressions, the assignments that produced them are dead
    // and dead-assignment elimination removes them.
    dc::Function fn;
    fn.name = "f";
    fn.address = 0x1000;
    dc::BasicBlock block;
    block.id = 0;
    block.start = 0x1000;
    block.end = 0x1010;
    block.stmts.push_back(dc::Stmt::makeAssign(dc::rv::A0, dc::Expr::makeImm(2)));
    block.stmts.push_back(dc::Stmt::makeAssign(dc::rv::A1, dc::Expr::makeImm(3)));
    std::vector<dc::ExprPtr> args;
    for (uint32_t r = dc::rv::A0; r <= dc::rv::A7; ++r) args.push_back(dc::Expr::makeReg(r));
    auto call = dc::Stmt::makeCall(dc::Expr::makeImm(0x9000), args);
    call.argCount = 2;
    block.stmts.push_back(call);
    block.term.kind = dc::TermKind::Return;
    fn.blocks.push_back(block);

    dc::simplifyFunction(fn);
    CHECK(fn.blocks[0].stmts.size() == 1);
    const auto& callStmt = fn.blocks[0].stmts[0];
    CHECK(callStmt.kind == dc::StmtKind::Call);
    CHECK(callStmt.args.size() >= 2);
    CHECK(callStmt.args[0]->kind == dc::Expr::Kind::Imm && callStmt.args[0]->imm == 2);
    CHECK(callStmt.args[1]->kind == dc::Expr::Kind::Imm && callStmt.args[1]->imm == 3);
}

void testDeadStoreSweep() {
    // Memory-store DCE: a store whose bytes are fully overwritten by a later
    // store in the same block, with no intervening memory read, call, or
    // address-register redefinition, is dead. Final memory is unchanged.
    const auto oneBlock = [](std::vector<dc::Stmt> stmts) {
        dc::Function fn;
        fn.name = "f";
        fn.address = 0x1000;
        dc::BasicBlock block;
        block.id = 0;
        block.start = 0x1000;
        block.end = 0x1000 + 4 * static_cast<uint32_t>(stmts.size() + 1);
        block.stmts = std::move(stmts);
        block.term.kind = dc::TermKind::Return;
        fn.blocks.push_back(block);
        return fn;
    };
    const auto store = [](dc::ExprPtr addr, int64_t v, uint32_t width = 4) {
        return dc::Stmt::makeStore(std::move(addr), dc::Expr::makeImm(v), width);
    };
    const auto countStores = [](const dc::Function& fn) {
        size_t n = 0;
        for (const auto& s : fn.blocks[0].stmts) {
            if (s.kind == dc::StmtKind::Store) ++n;
        }
        return n;
    };
    const auto a0 = [] { return dc::Expr::makeReg(dc::rv::A0); };

    // Overwritten store disappears; the covering store (value 222) survives.
    {
        auto fn = oneBlock({store(a0(), 111), store(a0(), 222)});
        dc::simplifyFunction(fn);
        CHECK(countStores(fn) == 1);
        if (countStores(fn) == 1) {
            const auto& s = fn.blocks[0].stmts[0];
            CHECK(s.value && s.value->kind == dc::Expr::Kind::Imm && s.value->imm == 222);
        }
    }
    // A wider store fully covers a narrower one at the same address.
    {
        auto fn = oneBlock({store(a0(), 111, 1), store(a0(), 222, 4)});
        dc::simplifyFunction(fn);
        CHECK(countStores(fn) == 1);
    }
    // A narrower store does NOT cover a wider one: bytes remain observable.
    {
        auto fn = oneBlock({store(a0(), 111, 4), store(a0(), 222, 1)});
        dc::simplifyFunction(fn);
        CHECK(countStores(fn) == 2);
    }
    // An intervening load observes the first store: both survive. The a0
    // redefinition kills the forwarding fact, so the byte load cannot be
    // replaced by the stored value and stays a genuine memory read.
    {
        auto fn = oneBlock({store(a0(), 111),
                            dc::Stmt::makeAssign(dc::rv::A0, dc::Expr::makeBin(dc::BinOp::Add, a0(), dc::Expr::makeImm(1))),
                            dc::Stmt::makeAssign(dc::rv::T1, dc::Expr::makeLoad(a0(), 1, true)),
                            store(a0(), 222)});
        dc::simplifyFunction(fn);
        CHECK(countStores(fn) == 2);
    }
    // An intervening call may read memory: both survive.
    {
        auto call = dc::Stmt::makeCall(dc::Expr::makeImm(0x9000),
                                       std::vector<dc::ExprPtr>{a0(), dc::Expr::makeReg(dc::rv::A1)});
        call.argCount = 2;
        auto fn = oneBlock({store(a0(), 111), call, store(a0(), 222)});
        dc::simplifyFunction(fn);
        CHECK(countStores(fn) == 2);
    }
    // The covering store's own value computation reads memory after the
    // first write: the first store is observable and must survive. The a0
    // redefinition kills the forwarding fact so the byte load stays a real
    // memory read inside the covering store's value.
    {
        auto fn = oneBlock({store(a0(), 111),
                            dc::Stmt::makeAssign(dc::rv::A0, dc::Expr::makeBin(dc::BinOp::Add, a0(), dc::Expr::makeImm(1))),
                            dc::Stmt::makeStore(a0(), dc::Expr::makeLoad(a0(), 1, true), 4)});
        dc::simplifyFunction(fn);
        CHECK(countStores(fn) == 2);
    }
    // Address register redefined between the stores (self-referential def
    // that propagation cannot inline): same expression, different address.
    {
        auto t0 = [] { return dc::Expr::makeReg(dc::rv::T0); };
        auto fn = oneBlock({store(t0(), 111),
                            dc::Stmt::makeAssign(dc::rv::T0, dc::Expr::makeBin(dc::BinOp::Add, t0(), dc::Expr::makeImm(1))),
                            store(t0(), 222)});
        dc::simplifyFunction(fn);
        CHECK(countStores(fn) == 2);
    }
    // Different addresses: no overwrite relationship.
    {
        auto fn = oneBlock({store(a0(), 111), store(dc::Expr::makeReg(dc::rv::A1), 222)});
        dc::simplifyFunction(fn);
        CHECK(countStores(fn) == 2);
    }
    // Elimination cascades: the dead store's value setup (an impure def
    // propagation cannot inline) becomes dead and is swept afterwards. An
    // unrelated pure assignment between the stores does not block the sweep.
    {
        auto fn = oneBlock({dc::Stmt::makeAssign(dc::rv::T0, dc::Expr::makeLoad(dc::Expr::makeReg(dc::rv::A1), 4, true)),
                            dc::Stmt::makeStore(a0(), dc::Expr::makeReg(dc::rv::T0), 4),
                            dc::Stmt::makeAssign(dc::rv::T1, dc::Expr::makeBin(dc::BinOp::Add, a0(), dc::Expr::makeImm(5))),
                            store(a0(), 222)});
        dc::simplifyFunction(fn);
        CHECK(countStores(fn) == 1);
        CHECK(fn.blocks[0].stmts.size() == 1);
    }
}

void testStoreLoadForwarding() {
    // Store-to-load forwarding: a word load from an address with a preceding
    // pure word store to the same address reads the stored value directly.
    const auto oneBlock = [](std::vector<dc::Stmt> stmts) {
        dc::Function fn;
        fn.name = "f";
        fn.address = 0x1000;
        dc::BasicBlock block;
        block.id = 0;
        block.start = 0x1000;
        block.end = 0x1000 + 4 * static_cast<uint32_t>(stmts.size() + 1);
        block.stmts = std::move(stmts);
        block.term.kind = dc::TermKind::Return;
        fn.blocks.push_back(block);
        return fn;
    };
    const auto a0 = [] { return dc::Expr::makeReg(dc::rv::A0); };
    const auto a1 = [] { return dc::Expr::makeReg(dc::rv::A1); };
    const auto load = [](dc::ExprPtr addr) { return dc::Expr::makeLoad(std::move(addr), 4, true); };
    const auto store = [](dc::ExprPtr addr, dc::ExprPtr v) {
        return dc::Stmt::makeStore(std::move(addr), std::move(v), 4);
    };

    // Loads land in a0 so the result is live at the return (dead assigns to
    // scratch registers would be swept by DCE before we can inspect them).
    // Return-value folding moves the final `a0 = expr` into term.retVal.
    const auto loadIntoA0 = [&] { return dc::Stmt::makeAssign(dc::rv::A0, load(a0())); };
    const auto retVal = [](const dc::Function& fn) -> const dc::Expr* {
        if (fn.blocks[0].term.retVal) return fn.blocks[0].term.retVal.get();
        return fn.blocks[0].stmts.empty() ? nullptr
                                          : fn.blocks[0].stmts.back().value.get();
    };

    // Basic: *p = 7; a0 = *p  ->  return 7 (the load disappears).
    {
        auto fn = oneBlock({store(a0(), dc::Expr::makeImm(7)), loadIntoA0()});
        dc::simplifyFunction(fn);
        const dc::Expr* v = retVal(fn);
        CHECK(v && v->kind == dc::Expr::Kind::Imm && v->imm == 7);
    }
    // Latest store wins: *p = 1; *p = 2; a0 = *p  ->  return 2.
    {
        auto fn = oneBlock({store(a0(), dc::Expr::makeImm(1)),
                            store(a0(), dc::Expr::makeImm(2)),
                            loadIntoA0()});
        dc::simplifyFunction(fn);
        const dc::Expr* v = retVal(fn);
        CHECK(v && v->kind == dc::Expr::Kind::Imm && v->imm == 2);
    }
    // A call clobbers memory: the load must NOT be forwarded.
    {
        auto call = dc::Stmt::makeCall(dc::Expr::makeImm(0x9000),
                                       std::vector<dc::ExprPtr>{a0(), a1()});
        call.argCount = 2;
        auto fn = oneBlock({store(a0(), dc::Expr::makeImm(7)), call, loadIntoA0()});
        dc::simplifyFunction(fn);
        const dc::Expr* v = retVal(fn);
        CHECK(v && v->kind == dc::Expr::Kind::Load);
    }
    // Redefining a register the address reads invalidates the fact:
    // *t0 = 7; t0 = t0 + 1; a0 = *t0 must stay a load.
    {
        auto t0 = [] { return dc::Expr::makeReg(dc::rv::T0); };
        auto fn = oneBlock({store(t0(), dc::Expr::makeImm(7)),
                            dc::Stmt::makeAssign(dc::rv::T0,
                                                 dc::Expr::makeBin(dc::BinOp::Add, t0(), dc::Expr::makeImm(1))),
                            dc::Stmt::makeAssign(dc::rv::A0, load(t0()))});
        dc::simplifyFunction(fn);
        const dc::Expr* v = retVal(fn);
        CHECK(v && v->kind == dc::Expr::Kind::Load);
    }
    // Different address: no forwarding.
    {
        auto fn = oneBlock({store(a0(), dc::Expr::makeImm(7)),
                            dc::Stmt::makeAssign(dc::rv::A0, load(a1()))});
        dc::simplifyFunction(fn);
        const dc::Expr* v = retVal(fn);
        CHECK(v && v->kind == dc::Expr::Kind::Load);
    }
    // Impure stored value (it contains a load) is not forwarded:
    // *p = *q + 1; a0 = *p keeps the load.
    {
        auto fn = oneBlock({store(a0(), dc::Expr::makeBin(dc::BinOp::Add, load(a1()), dc::Expr::makeImm(1))),
                            loadIntoA0()});
        dc::simplifyFunction(fn);
        const dc::Expr* v = retVal(fn);
        CHECK(v && v->kind == dc::Expr::Kind::Load);
    }
    // May-alias kill: *a0 = 7; *a1 = 9; a0 = *a0 — the a1 store can alias
    // a0's fact (a0 == a1 at runtime), so the load must NOT forward 7.
    {
        auto fn = oneBlock({store(a0(), dc::Expr::makeImm(7)),
                            store(a1(), dc::Expr::makeImm(9)),
                            loadIntoA0()});
        dc::simplifyFunction(fn);
        const dc::Expr* v = retVal(fn);
        CHECK(v && v->kind == dc::Expr::Kind::Load);
    }
    // Provably disjoint absolute addresses keep their facts:
    // *(int*)0x2000 = 7; *(int*)0x3000 = 9; a0 = *(int*)0x2000 -> 7.
    {
        const auto immAddr = [](uint32_t a) { return dc::Expr::makeImm(a); };
        auto fn = oneBlock({dc::Stmt::makeStore(immAddr(0x2000), dc::Expr::makeImm(7), 4),
                            dc::Stmt::makeStore(immAddr(0x3000), dc::Expr::makeImm(9), 4),
                            dc::Stmt::makeAssign(dc::rv::A0,
                                dc::Expr::makeLoad(immAddr(0x2000), 4, true))});
        dc::simplifyFunction(fn);
        const dc::Expr* v = retVal(fn);
        CHECK(v && v->kind == dc::Expr::Kind::Imm && v->imm == 7);
    }
    // Overlapping absolute addresses DO alias-kill: *(int*)0x2004 store
    // must not leave the 0x2000 word fact forwarding a stale low half.
    {
        const auto immAddr = [](uint32_t a) { return dc::Expr::makeImm(a); };
        auto fn = oneBlock({dc::Stmt::makeStore(immAddr(0x2000), dc::Expr::makeImm(7), 4),
                            dc::Stmt::makeStore(immAddr(0x2002), dc::Expr::makeImm(9), 2),
                            dc::Stmt::makeAssign(dc::rv::A0,
                                dc::Expr::makeLoad(immAddr(0x2000), 4, true))});
        dc::simplifyFunction(fn);
        const dc::Expr* v = retVal(fn);
        CHECK(v && v->kind == dc::Expr::Kind::Load);
    }
}

void testNarrowStoreLoadForwarding() {
    // Narrow store-to-load forwarding: a load narrower than (or equal to) the
    // stored width observes the low bytes of the stored value, extended per
    // the load's signedness. A wider load than the store must NOT forward.
    const auto oneBlock = [](std::vector<dc::Stmt> stmts) {
        dc::Function fn;
        fn.name = "f";
        fn.address = 0x1000;
        dc::BasicBlock block;
        block.id = 0;
        block.start = 0x1000;
        block.end = 0x1000 + 4 * static_cast<uint32_t>(stmts.size() + 1);
        block.stmts = std::move(stmts);
        block.term.kind = dc::TermKind::Return;
        fn.blocks.push_back(block);
        return fn;
    };
    const auto a0 = [] { return dc::Expr::makeReg(dc::rv::A0); };
    const auto storeN = [](dc::ExprPtr addr, dc::ExprPtr v, uint32_t w) {
        return dc::Stmt::makeStore(std::move(addr), std::move(v), w);
    };
    const auto loadN = [](dc::ExprPtr addr, uint32_t w, bool se) {
        return dc::Stmt::makeAssign(dc::rv::A0, dc::Expr::makeLoad(std::move(addr), w, se));
    };
    const auto lastValue = [](const dc::Function& fn) -> const dc::Expr* {
        if (fn.blocks[0].term.retVal) return fn.blocks[0].term.retVal.get();
        const auto& s = fn.blocks[0].stmts.back();
        return s.value.get();
    };

    // *p = 0x41 (byte); a0 = *(uint8_t*)p  ->  return 0x41 (folded)
    {
        auto fn = oneBlock({storeN(a0(), dc::Expr::makeImm(0x41), 1), loadN(a0(), 1, false)});
        dc::simplifyFunction(fn);
        const dc::Expr* v = lastValue(fn);
        CHECK(v && v->kind == dc::Expr::Kind::Imm && v->imm == 0x41);
    }
    // *p = -1 (byte); a0 = *(int8_t*)p  ->  sign-extended -1
    {
        auto fn = oneBlock({storeN(a0(), dc::Expr::makeImm(-1), 1), loadN(a0(), 1, true)});
        dc::simplifyFunction(fn);
        const dc::Expr* v = lastValue(fn);
        CHECK(v && v->kind == dc::Expr::Kind::Imm && v->imm == -1);
    }
    // *p = 0x12345678 (word); a0 = *(int16_t*)(p)  ->  sign-extended 0x5678
    {
        auto fn = oneBlock({storeN(a0(), dc::Expr::makeImm(0x12345678), 4), loadN(a0(), 2, true)});
        dc::simplifyFunction(fn);
        const dc::Expr* v = lastValue(fn);
        CHECK(v && v->kind == dc::Expr::Kind::Imm && v->imm == 0x5678);
    }
    // *p = 0x12345678 (word); a0 = *(uint16_t*)(p)  ->  masked 0x5678
    {
        auto fn = oneBlock({storeN(a0(), dc::Expr::makeImm(0x12345678), 4), loadN(a0(), 2, false)});
        dc::simplifyFunction(fn);
        const dc::Expr* v = lastValue(fn);
        CHECK(v && v->kind == dc::Expr::Kind::Imm && v->imm == 0x5678);
    }
    // A byte store does NOT cover a word load: stays a Load.
    {
        auto fn = oneBlock({storeN(a0(), dc::Expr::makeImm(0x41), 1), loadN(a0(), 4, true)});
        dc::simplifyFunction(fn);
        const dc::Expr* v = lastValue(fn);
        CHECK(v && v->kind == dc::Expr::Kind::Load);
    }
    // Adjacent-but-different address (p + 1): no forwarding.
    {
        auto p1 = [&] { return dc::Expr::makeBin(dc::BinOp::Add, a0(), dc::Expr::makeImm(1)); };
        auto fn = oneBlock({storeN(a0(), dc::Expr::makeImm(0x41), 1), loadN(p1(), 1, false)});
        dc::simplifyFunction(fn);
        const dc::Expr* v = lastValue(fn);
        CHECK(v && v->kind == dc::Expr::Kind::Load);
    }
    // Overwriting store kills the earlier fact: byte 1 then byte 2 -> 2.
    {
        auto fn = oneBlock({storeN(a0(), dc::Expr::makeImm(1), 1),
                            storeN(a0(), dc::Expr::makeImm(2), 1),
                            loadN(a0(), 1, false)});
        dc::simplifyFunction(fn);
        const dc::Expr* v = lastValue(fn);
        CHECK(v && v->kind == dc::Expr::Kind::Imm && v->imm == 2);
    }
}

void testOffsetStoreLoadForwarding() {
    // Offset store-to-load forwarding: facts are keyed on (root, byte
    // offset) so a word store covers narrow loads at p+1/p+2/p+3, and an
    // overlapping store splits surviving byte ranges instead of killing
    // the whole fact.
    const auto oneBlock = [](std::vector<dc::Stmt> stmts) {
        dc::Function fn;
        fn.name = "f";
        fn.address = 0x1000;
        dc::BasicBlock block;
        block.id = 0;
        block.start = 0x1000;
        block.end = 0x1000 + 4 * static_cast<uint32_t>(stmts.size() + 1);
        block.stmts = std::move(stmts);
        block.term.kind = dc::TermKind::Return;
        fn.blocks.push_back(block);
        return fn;
    };
    const auto a0 = [] { return dc::Expr::makeReg(dc::rv::A0); };
    const auto pOff = [&](int64_t off) {
        return dc::Expr::makeBin(dc::BinOp::Add, a0(), dc::Expr::makeImm(off));
    };
    const auto storeN = [](dc::ExprPtr addr, dc::ExprPtr v, uint32_t w) {
        return dc::Stmt::makeStore(std::move(addr), std::move(v), w);
    };
    const auto loadN = [](dc::ExprPtr addr, uint32_t w, bool se) {
        return dc::Stmt::makeAssign(dc::rv::A0, dc::Expr::makeLoad(std::move(addr), w, se));
    };
    const auto lastValue = [](const dc::Function& fn) -> const dc::Expr* {
        if (fn.blocks[0].term.retVal) return fn.blocks[0].term.retVal.get();
        return fn.blocks[0].stmts.back().value.get();
    };

    // *p = 0xAABBCCDD (word, little-endian bytes DD CC BB AA);
    // a0 = *(int16_t*)(p + 2)  ->  bytes BB AA = 0xAABB sign-extended.
    {
        auto fn = oneBlock({storeN(a0(), dc::Expr::makeImm(0xAABBCCDD), 4),
                            loadN(pOff(2), 2, true)});
        dc::simplifyFunction(fn);
        const dc::Expr* v = lastValue(fn);
        CHECK(v && v->kind == dc::Expr::Kind::Imm && v->imm == (int64_t)(int32_t)0xFFFFAABB);
    }
    // a0 = *(uint8_t*)(p + 3)  ->  top byte 0xAA.
    {
        auto fn = oneBlock({storeN(a0(), dc::Expr::makeImm(0xAABBCCDD), 4),
                            loadN(pOff(3), 1, false)});
        dc::simplifyFunction(fn);
        const dc::Expr* v = lastValue(fn);
        CHECK(v && v->kind == dc::Expr::Kind::Imm && v->imm == 0xAA);
    }
    // Overwrite the middle byte: *p = V (word); *(p + 2) = W (byte).
    // The prefix [p, p+2) survives -> a0 = *(uint16_t*)p yields V's low half.
    {
        auto fn = oneBlock({storeN(a0(), dc::Expr::makeImm(0xAABBCCDD), 4),
                            storeN(pOff(2), dc::Expr::makeImm(0x55), 1),
                            loadN(a0(), 2, false)});
        dc::simplifyFunction(fn);
        const dc::Expr* v = lastValue(fn);
        CHECK(v && v->kind == dc::Expr::Kind::Imm && v->imm == 0xCCDD);
    }
    // The suffix [p+3, p+4) also survives -> a0 = *(uint8_t*)(p + 3) = 0xAA.
    {
        auto fn = oneBlock({storeN(a0(), dc::Expr::makeImm(0xAABBCCDD), 4),
                            storeN(pOff(2), dc::Expr::makeImm(0x55), 1),
                            loadN(pOff(3), 1, false)});
        dc::simplifyFunction(fn);
        const dc::Expr* v = lastValue(fn);
        CHECK(v && v->kind == dc::Expr::Kind::Imm && v->imm == 0xAA);
    }
    // The overwritten byte itself forwards the NEW value: *(p + 2) = 0x55.
    {
        auto fn = oneBlock({storeN(a0(), dc::Expr::makeImm(0xAABBCCDD), 4),
                            storeN(pOff(2), dc::Expr::makeImm(0x55), 1),
                            loadN(pOff(2), 1, false)});
        dc::simplifyFunction(fn);
        const dc::Expr* v = lastValue(fn);
        CHECK(v && v->kind == dc::Expr::Kind::Imm && v->imm == 0x55);
    }
    // Two adjacent byte stores concatenate into a word load:
    // *(uint8_t*)p = 1; *(uint8_t*)(p + 1) = 2; a0 = *(uint16_t*)p -> 0x0201.
    {
        auto fn = oneBlock({storeN(a0(), dc::Expr::makeImm(1), 1),
                            storeN(pOff(1), dc::Expr::makeImm(2), 1),
                            loadN(a0(), 2, false)});
        dc::simplifyFunction(fn);
        const dc::Expr* v = lastValue(fn);
        CHECK(v && v->kind == dc::Expr::Kind::Imm && v->imm == 0x0201);
    }
    // A word load tiled by two halfword stores: low half from p, high half
    // from p+2 -> (2 << 16) | 1.
    {
        auto fn = oneBlock({storeN(a0(), dc::Expr::makeImm(1), 2),
                            storeN(pOff(2), dc::Expr::makeImm(2), 2),
                            loadN(a0(), 4, false)});
        dc::simplifyFunction(fn);
        const dc::Expr* v = lastValue(fn);
        CHECK(v && v->kind == dc::Expr::Kind::Imm && v->imm == 0x00020001);
    }
    // Load spanning a gap between two facts: p byte + p+2 byte, load w2 at p+1
    // covers p+1 (unknown) and p+2 -> not fully tiled, stays a Load.
    {
        auto fn = oneBlock({storeN(a0(), dc::Expr::makeImm(1), 1),
                            storeN(pOff(2), dc::Expr::makeImm(2), 1),
                            loadN(pOff(1), 2, false)});
        dc::simplifyFunction(fn);
        const dc::Expr* v = lastValue(fn);
        CHECK(v && v->kind == dc::Expr::Kind::Load);
    }
    // Concat respects signedness: two bytes 0xFF,0xFF as int16_t -> -1.
    {
        auto fn = oneBlock({storeN(a0(), dc::Expr::makeImm(0xFF), 1),
                            storeN(pOff(1), dc::Expr::makeImm(0xFF), 1),
                            loadN(a0(), 2, true)});
        dc::simplifyFunction(fn);
        const dc::Expr* v = lastValue(fn);
        CHECK(v && v->kind == dc::Expr::Kind::Imm && v->imm == -1);
    }
    // Negative offset: store through p - 4, load through p - 4 forwards.
    {
        const auto pm4 = [&] {
            return dc::Expr::makeBin(dc::BinOp::Sub, a0(), dc::Expr::makeImm(4));
        };
        auto fn = oneBlock({storeN(pm4(), dc::Expr::makeImm(0x1234), 4),
                            loadN(pm4(), 4, true)});
        dc::simplifyFunction(fn);
        const dc::Expr* v = lastValue(fn);
        CHECK(v && v->kind == dc::Expr::Kind::Imm && v->imm == 0x1234);
    }
    // Commutative forms agree: store through 4 + p, load through p + 4.
    {
        const auto c4p = [&] {
            return dc::Expr::makeBin(dc::BinOp::Add, dc::Expr::makeImm(4), a0());
        };
        auto fn = oneBlock({storeN(c4p(), dc::Expr::makeImm(0xBEEF), 4),
                            loadN(pOff(4), 4, true)});
        dc::simplifyFunction(fn);
        const dc::Expr* v = lastValue(fn);
        CHECK(v && v->kind == dc::Expr::Kind::Imm && v->imm == 0xBEEF);
    }
}

void testCrossBlockStoreLoadForwarding() {
    // Cross-block store-to-load forwarding: a store in a dominating block
    // reaches a load in a dominated successor when every predecessor agrees.
    using namespace dc;
    const auto p0 = [] { return Expr::makeReg(rv::A0); };

    // Diamond: entry stores *p = 7 unconditionally, both arms join at b3
    // which loads *p. The load must be forwarded to 7.
    {
        Function fn;
        fn.name = "f";
        fn.address = 0x1000;
        fn.entry = 0;
        BasicBlock b0;
        b0.id = 0; b0.start = 0x1000; b0.end = 0x100c;
        b0.stmts.push_back(Stmt::makeStore(p0(), Expr::makeImm(7), 4));
        b0.term.kind = TermKind::CondJump;
        b0.term.cond = Expr::makeReg(rv::A1);
        b0.term.target = 0x100c; b0.term.fallthrough = 0x1008;
        b0.succ = {1, 2};
        BasicBlock b1;
        b1.id = 1; b1.start = 0x1008; b1.end = 0x100c;
        b1.term.kind = TermKind::Jump; b1.term.target = 0x1014; b1.succ = {3};
        BasicBlock b2;
        b2.id = 2; b2.start = 0x100c; b2.end = 0x1010;
        b2.term.kind = TermKind::Jump; b2.term.target = 0x1014; b2.succ = {3};
        BasicBlock b3;
        b3.id = 3; b3.start = 0x1014; b3.end = 0x1018;
        b3.stmts.push_back(Stmt::makeAssign(rv::A0,
            Expr::makeLoad(p0(), 4, true)));
        b3.term.kind = TermKind::Return;
        fn.blocks = {b0, b1, b2, b3};
        simplifyFunction(fn);
        const dc::Expr* v = fn.blocks[3].term.retVal ? fn.blocks[3].term.retVal.get()
            : (fn.blocks[3].stmts.empty() ? nullptr : fn.blocks[3].stmts.back().value.get());
        CHECK(v && v->kind == Expr::Kind::Imm && v->imm == 7);
    }
    // Same shape but the store lives in only ONE arm: the join's predecessors
    // disagree, so the load must stay a Load.
    {
        Function fn;
        fn.name = "f";
        fn.address = 0x1000;
        fn.entry = 0;
        BasicBlock b0;
        b0.id = 0; b0.start = 0x1000; b0.end = 0x1008;
        b0.term.kind = TermKind::CondJump;
        b0.term.cond = Expr::makeReg(rv::A1);
        b0.term.target = 0x1008; b0.term.fallthrough = 0x100c;
        b0.succ = {1, 2};
        BasicBlock b1;
        b1.id = 1; b1.start = 0x1008; b1.end = 0x100c;
        b1.stmts.push_back(Stmt::makeStore(p0(), Expr::makeImm(7), 4));
        b1.term.kind = TermKind::Jump; b1.term.target = 0x1014; b1.succ = {3};
        BasicBlock b2;
        b2.id = 2; b2.start = 0x100c; b2.end = 0x1010;
        b2.term.kind = TermKind::Jump; b2.term.target = 0x1014; b2.succ = {3};
        BasicBlock b3;
        b3.id = 3; b3.start = 0x1014; b3.end = 0x1018;
        b3.stmts.push_back(Stmt::makeAssign(rv::A0,
            Expr::makeLoad(p0(), 4, true)));
        b3.term.kind = TermKind::Return;
        fn.blocks = {b0, b1, b2, b3};
        simplifyFunction(fn);
        const dc::Expr* v = fn.blocks[3].term.retVal ? fn.blocks[3].term.retVal.get()
            : (fn.blocks[3].stmts.empty() ? nullptr : fn.blocks[3].stmts.back().value.get());
        CHECK(v && v->kind == Expr::Kind::Load);
    }
    // Two predecessors store DIFFERENT values: the meet must not forward.
    {
        Function fn;
        fn.name = "f";
        fn.address = 0x1000;
        fn.entry = 0;
        BasicBlock b0;
        b0.id = 0; b0.start = 0x1000; b0.end = 0x1008;
        b0.term.kind = TermKind::CondJump;
        b0.term.cond = Expr::makeReg(rv::A1);
        b0.term.target = 0x1008; b0.term.fallthrough = 0x100c;
        b0.succ = {1, 2};
        BasicBlock b1;
        b1.id = 1; b1.start = 0x1008; b1.end = 0x100c;
        b1.stmts.push_back(Stmt::makeStore(p0(), Expr::makeImm(7), 4));
        b1.term.kind = TermKind::Jump; b1.term.target = 0x1014; b1.succ = {3};
        BasicBlock b2;
        b2.id = 2; b2.start = 0x100c; b2.end = 0x1010;
        b2.stmts.push_back(Stmt::makeStore(p0(), Expr::makeImm(9), 4));
        b2.term.kind = TermKind::Jump; b2.term.target = 0x1014; b2.succ = {3};
        BasicBlock b3;
        b3.id = 3; b3.start = 0x1014; b3.end = 0x1018;
        b3.stmts.push_back(Stmt::makeAssign(rv::A0,
            Expr::makeLoad(p0(), 4, true)));
        b3.term.kind = TermKind::Return;
        fn.blocks = {b0, b1, b2, b3};
        simplifyFunction(fn);
        const dc::Expr* v = fn.blocks[3].term.retVal ? fn.blocks[3].term.retVal.get()
            : (fn.blocks[3].stmts.empty() ? nullptr : fn.blocks[3].stmts.back().value.get());
        CHECK(v && v->kind == Expr::Kind::Load);
    }
    // Two predecessors store the SAME value: facts agree, forward.
    {
        Function fn;
        fn.name = "f";
        fn.address = 0x1000;
        fn.entry = 0;
        BasicBlock b0;
        b0.id = 0; b0.start = 0x1000; b0.end = 0x1008;
        b0.term.kind = TermKind::CondJump;
        b0.term.cond = Expr::makeReg(rv::A1);
        b0.term.target = 0x1008; b0.term.fallthrough = 0x100c;
        b0.succ = {1, 2};
        BasicBlock b1;
        b1.id = 1; b1.start = 0x1008; b1.end = 0x100c;
        b1.stmts.push_back(Stmt::makeStore(p0(), Expr::makeImm(7), 4));
        b1.term.kind = TermKind::Jump; b1.term.target = 0x1014; b1.succ = {3};
        BasicBlock b2;
        b2.id = 2; b2.start = 0x100c; b2.end = 0x1010;
        b2.stmts.push_back(Stmt::makeStore(p0(), Expr::makeImm(7), 4));
        b2.term.kind = TermKind::Jump; b2.term.target = 0x1014; b2.succ = {3};
        BasicBlock b3;
        b3.id = 3; b3.start = 0x1014; b3.end = 0x1018;
        b3.stmts.push_back(Stmt::makeAssign(rv::A0,
            Expr::makeLoad(p0(), 4, true)));
        b3.term.kind = TermKind::Return;
        fn.blocks = {b0, b1, b2, b3};
        simplifyFunction(fn);
        const dc::Expr* v = fn.blocks[3].term.retVal ? fn.blocks[3].term.retVal.get()
            : (fn.blocks[3].stmts.empty() ? nullptr : fn.blocks[3].stmts.back().value.get());
        CHECK(v && v->kind == Expr::Kind::Imm && v->imm == 7);
    }
}

void testAbiReadWriteModels() {
    // Shared ABI-complete read/write models (ir.cpp): every pass that
    // enumerates register reads or defs must see implicit ABI semantics —
    // exact syscall inputs/results, uncovered/null call arg slots, full call
    // clobber sets, and terminator implicit reads.
    using namespace dc;
    const auto has = [](const std::unordered_set<uint32_t>& s, uint32_t r) {
        return s.count(r) != 0;
    };

    // An unknown-number ecall conservatively reads nr a7 plus syscall
    // inputs a0..a5. a6 belongs only to the ordinary function-call ABI.
    {
        Stmt sc = Stmt::makeSyscall(kScRvEcall);
        std::unordered_set<uint32_t> r;
        collectStmtReadsAll(sc, r);
        for (uint32_t i = rv::A0; i <= rv::A5; ++i) CHECK(has(r, i));
        CHECK(has(r, rv::A7));
        CHECK(!has(r, rv::A6));
        CHECK(!has(r, rv::T0));
    }
    // Call argCount=3 with one arg expr: a1/a2 read implicitly.
    {
        auto call = Stmt::makeCall(Expr::makeImm(0x900),
                                   {Expr::makeReg(rv::A0)});
        call.argCount = 3;
        std::unordered_set<uint32_t> r;
        collectStmtReadsAll(call, r);
        CHECK(has(r, rv::A0));   // explicit arg expr
        CHECK(has(r, rv::A1));   // uncovered slot
        CHECK(has(r, rv::A2));   // uncovered slot
        CHECK(!has(r, rv::A3));
    }
    // Call with a null arg expr inside the covered range reads that slot.
    {
        auto call = Stmt::makeCall(Expr::makeImm(0x900),
                                   {Expr::makeReg(rv::A0), nullptr});
        call.argCount = 2;
        std::unordered_set<uint32_t> r;
        collectStmtReadsAll(call, r);
        CHECK(has(r, rv::A1));
    }
    // collectStmtDefs: Call clobbers ALL caller-saved regs (incl. t0),
    // while Linux ecall clobbers only the a0 result register. The kernel
    // preserves ordinary argument/scratch/saved registers.
    {
        auto call = Stmt::makeCall(Expr::makeImm(0x900), {});
        std::unordered_set<uint32_t> d;
        collectStmtDefs(call, d);
        CHECK(has(d, rv::T0));
        CHECK(has(d, rv::RA));
        CHECK(!has(d, rv::S0));
        auto sc = Stmt::makeSyscall(kScRvEcall);
        d.clear();
        collectStmtDefs(sc, d);
        CHECK(has(d, rv::A0));
        CHECK(!has(d, rv::A1));
        CHECK(!has(d, rv::A7));
        CHECK(!has(d, rv::T6));
        CHECK(!has(d, rv::S0));
        CHECK(!has(d, rv::RA));
        // Privileged pseudo-syscalls (mret/sret/uret/wfi/sfence/fence.i,
        // numbers 2-7) preserve every register — no defs at all.
        auto ps = Stmt::makeSyscall(kScWfi);
        d.clear();
        collectStmtDefs(ps, d);
        CHECK(d.empty());
        std::unordered_set<uint32_t> pr;
        collectStmtReadsAll(ps, pr);
        CHECK(pr.empty());
    }
    // Terminator implicit reads: bare return reads a0; a function-leaving
    // CondJump reads a0..a7 (unknown arity); an internal CondJump does not.
    {
        Terminator t;
        t.kind = TermKind::Return;
        std::unordered_set<uint32_t> r;
        collectTermReadsAll(t, r, false);
        CHECK(has(r, rv::A0));
        CHECK(!has(r, rv::A1));

        t = Terminator{};
        t.kind = TermKind::CondJump;
        t.target = 0x2000; t.fallthrough = 0x3000;  // neither is a block start
        t.argCount = -1;
        r.clear();
        collectTermReadsAll(t, r, true);
        for (uint32_t i = rv::A0; i <= rv::A7; ++i) CHECK(has(r, i));
        r.clear();
        collectTermReadsAll(t, r, false);  // internal: no implicit reads
        CHECK(r.empty());

        t = Terminator{};
        t.kind = TermKind::TailCall;
        t.argCount = 2;  // known arity: only a0..a1
        r.clear();
        collectTermReadsAll(t, r, false);
        CHECK(has(r, rv::A0) && has(r, rv::A1));
        CHECK(!has(r, rv::A2));
    }
    // Conditional call (Stmt::cond, SLEIGH CCALL/CCALLIND — e.g. PPC
    // bclrl/bcctrl): the condition is a value-position read like
    // callee/args — collectors must see it, defs still clobber (the
    // call is a may-call), and formatStmt renders the `if (c)` guard.
    {
        auto call = Stmt::makeCall(Expr::makeReg(rv::T0),
                                   {Expr::makeReg(rv::A0)});
        call.cond = Expr::makeBin(BinOp::Ne, Expr::makeReg(rv::A1),
                                  Expr::makeImm(0));
        std::unordered_set<uint32_t> r;
        collectStmtReads(call, r);
        CHECK(has(r, rv::T0));   // callee
        CHECK(has(r, rv::A0));   // arg
        CHECK(has(r, rv::A1));   // cond
        std::unordered_set<Addr> imms;
        collectStmtImms(call, imms);
        CHECK(imms.count(0) == 1);
        // A conditional call is still a may-call: full clobber set.
        std::unordered_set<uint32_t> d;
        collectStmtDefs(call, d);
        CHECK(has(d, rv::T0) || has(d, rv::RA));
        const std::string fs = formatStmt(call);
        CHECK(fs.rfind("if (", 0) == 0);
        CHECK(fs.find("call ") != std::string::npos);
        // A null cond leaves the statement unconditional.
        call.cond.reset();
        CHECK(formatStmt(call).rfind("if (", 0) != 0);
    }
}

void testInferRegTypes() {
    // Per-register type recovery: narrow loads recover narrow types, an
    // unsigned-only definition recovers uint32_t, and a register used only as
    // a whole-word load/store address recovers a pointer type.
    using namespace dc;
    const auto oneBlock = [](std::string name, std::vector<Stmt> stmts) {
        Function fn;
        fn.name = std::move(name);
        fn.address = 0x1000;
        fn.blocks.push_back(BasicBlock{});
        fn.blocks[0].id = 0;
        fn.blocks[0].start = 0x1000;
        fn.blocks[0].end = 0x1000 + 4 * static_cast<uint32_t>(stmts.size() + 1);
        fn.blocks[0].stmts = std::move(stmts);
        fn.blocks[0].term.kind = TermKind::Return;
        return fn;
    };

    // int8_t local from lb; uint8_t local from lbu.
    {
        auto fn = oneBlock("f", {
            Stmt::makeAssign(rv::T0, Expr::makeLoad(Expr::makeReg(rv::A1), 1, true)),
            Stmt::makeAssign(rv::T1, Expr::makeLoad(Expr::makeReg(rv::A1), 1, false)),
            Stmt::makeAssign(rv::A0,
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::T0), Expr::makeReg(rv::T1))),
        });
        const auto types = inferRegTypes(fn);
        auto it0 = types.find(rv::T0), it1 = types.find(rv::T1);
        CHECK(it0 != types.end() && it0->second == "int8_t");
        CHECK(it1 != types.end() && it1->second == "uint8_t");
        // a1 is only ever a byte load address -> byte pointer.
        auto itP = types.find(rv::A1);
        CHECK(itP != types.end() && itP->second == "uint8_t *");
    }
    // Mixed-width address uses stay int32_t * (byte offsets need casts).
    {
        auto fn = oneBlock("f", {
            Stmt::makeAssign(rv::T0, Expr::makeLoad(Expr::makeReg(rv::A1), 1, false)),
            Stmt::makeAssign(rv::T1, Expr::makeLoad(Expr::makeReg(rv::A1), 4, true)),
            Stmt::makeAssign(rv::A0,
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::T0), Expr::makeReg(rv::T1))),
        });
        const auto types = inferRegTypes(fn);
        auto itP = types.find(rv::A1);
        CHECK(itP != types.end() && itP->second == "int32_t *");
    }
    // All-halfword address uses recover uint16_t *; element-aligned offsets
    // print as halfword indexing.
    {
        auto fn = oneBlock("f", {
            Stmt::makeStore(
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A1), Expr::makeImm(2)),
                Expr::makeReg(rv::A0), 2),
            Stmt::makeAssign(rv::A0, Expr::makeLoad(
                Expr::makeReg(rv::A1), 2, false)),
        });
        const auto types = inferRegTypes(fn);
        auto itP = types.find(rv::A1);
        CHECK(itP != types.end() && itP->second == "uint16_t *");
        dc::ElfFile emptyElf;
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("uint16_t * a1") != std::string::npos);
        CHECK(out.find("a1[1]") != std::string::npos);
    }
    // divu-only definition recovers uint32_t.
    {
        auto fn = oneBlock("f", {
            Stmt::makeAssign(rv::A0,
                Expr::makeBin(BinOp::DivU, Expr::makeReg(rv::A0), Expr::makeReg(rv::A1))),
        });
        const auto types = inferRegTypes(fn);
        auto it = types.find(rv::A0);
        CHECK(it != types.end() && it->second == "uint32_t");
    }
    // Signed-sensitive use demotes uint32_t to int32_t: a0 = divu then a signed compare.
    {
        auto fn = oneBlock("f", {
            Stmt::makeAssign(rv::T0,
                Expr::makeBin(BinOp::DivU, Expr::makeReg(rv::A0), Expr::makeReg(rv::A1))),
        });
        fn.blocks[0].term.kind = TermKind::CondJump;
        fn.blocks[0].term.cond = Expr::makeBin(BinOp::Lt,
            Expr::makeReg(rv::T0), Expr::makeImm(0));
        const auto types = inferRegTypes(fn);
        auto it = types.find(rv::T0);
        CHECK(it != types.end() && it->second == "int32_t");
    }
    // Constant-offset address: *(p + 4) still makes p a pointer.
    {
        auto fn = oneBlock("f", {
            Stmt::makeAssign(rv::T0, Expr::makeLoad(
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A1), Expr::makeImm(4)),
                4, true)),
        });
        const auto types = inferRegTypes(fn);
        auto it = types.find(rv::A1);
        CHECK(it != types.end() && it->second == "int32_t *");
    }
    // Scaled-index address: p + (i << 2) -> p pointer, i stays int32_t.
    {
        auto fn = oneBlock("f", {
            Stmt::makeAssign(rv::T0, Expr::makeLoad(
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A1),
                    Expr::makeBin(BinOp::Shl, Expr::makeReg(rv::A2), Expr::makeImm(2))),
                4, true)),
        });
        const auto types = inferRegTypes(fn);
        auto itP = types.find(rv::A1), itI = types.find(rv::A2);
        CHECK(itP != types.end() && itP->second == "int32_t *");
        CHECK(itI != types.end() && itI->second == "int32_t");
    }
    // Two bare registers added: p + q is not a clean offset -> neither is a
    // pointer (the emitter could not render it as byte arithmetic).
    {
        auto fn = oneBlock("f", {
            Stmt::makeAssign(rv::T0, Expr::makeLoad(
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A1), Expr::makeReg(rv::A2)),
                4, true)),
        });
        const auto types = inferRegTypes(fn);
        auto itP = types.find(rv::A1), itQ = types.find(rv::A2);
        CHECK(itP != types.end() && itP->second == "int32_t");
        CHECK(itQ != types.end() && itQ->second == "int32_t");
    }
    // The same bare-register sum at byte width is the `p[i]` idiom for
    // char pointers: the left operand is the base, the right a byte-offset
    // index that stays scalar.
    {
        auto fn = oneBlock("f", {
            Stmt::makeAssign(rv::T0, Expr::makeLoad(
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A1), Expr::makeReg(rv::A2)),
                1, false)),
        });
        const auto types = inferRegTypes(fn);
        auto itP = types.find(rv::A1), itI = types.find(rv::A2);
        CHECK(itP != types.end() && itP->second == "uint8_t *");
        CHECK(itI != types.end() && itI->second == "int32_t");
    }
    // An unrenderable node inside the address (a nested load) makes the
    // whole address unclean: the base register stays int32_t.
    {
        auto fn = oneBlock("f", {
            Stmt::makeAssign(rv::T0, Expr::makeLoad(
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A1),
                    Expr::makeLoad(Expr::makeReg(rv::A2), 4, true)),
                4, true)),
        });
        const auto types = inferRegTypes(fn);
        auto it = types.find(rv::A1);
        CHECK(it != types.end() && it->second == "int32_t");
    }
    // Store addresses count too: *(p - 8) = v keeps p a pointer.
    {
        auto fn = oneBlock("f", {
            Stmt::makeStore(
                Expr::makeBin(BinOp::Sub, Expr::makeReg(rv::A1), Expr::makeImm(8)),
                Expr::makeImm(1), 4),
        });
        const auto types = inferRegTypes(fn);
        auto it = types.find(rv::A1);
        CHECK(it != types.end() && it->second == "int32_t *");
    }
    // Interprocedural return types: a0 after a direct call takes the callee's
    // recovered return type; unknown callees and mixed wide defs stay i32.
    {
        const auto callFn = [&]() {
            return oneBlock("f", {
                Stmt::makeCall(Expr::makeImm(0x9000), {}),
            });
        };
        std::unordered_map<dc::Addr, std::string> rets;
        rets[0x9000] = "uint32_t";
        auto types = inferRegTypes(callFn(), &rets);
        CHECK(types.at(rv::A0) == "uint32_t");
        rets[0x9000] = "uint8_t";
        types = inferRegTypes(callFn(), &rets);
        CHECK(types.at(rv::A0) == "uint8_t");
        // No map / unknown target: conservative int32_t.
        types = inferRegTypes(callFn());
        CHECK(types.at(rv::A0) == "int32_t");
        rets[0x9000] = "int32_t";
        types = inferRegTypes(callFn(), &rets);
        CHECK(types.at(rv::A0) == "int32_t");
        // A wide assign def joins with the call result -> int32_t.
        auto mixed = oneBlock("f", {
            Stmt::makeCall(Expr::makeImm(0x9000), {}),
            Stmt::makeAssign(rv::A0,
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0), Expr::makeImm(1))),
        });
        rets[0x9000] = "uint32_t";
        types = inferRegTypes(mixed, &rets);
        CHECK(types.at(rv::A0) == "int32_t");
    }
    // Interprocedural argument types: a bare-Reg argument to a callee whose
    // param recovered uint32_t pulls U32 back onto the source register;
    // signed-sensitive uses still demote it, and non-uint32_t params do not.
    {
        const auto passthrough = [&]() {
            return oneBlock("f", {
                Stmt::makeCall(Expr::makeImm(0x9000),
                               {Expr::makeReg(rv::A0), Expr::makeReg(rv::A1)}),
            });
        };
        std::unordered_map<dc::Addr, std::unordered_map<uint32_t, std::string>> params;
        params[0x9000] = {{rv::A0, "uint32_t"}, {rv::A1, "int32_t"}};
        auto types = inferRegTypes(passthrough(), nullptr, &params);
        CHECK(types.at(rv::A0) == "uint32_t");
        CHECK(types.at(rv::A1) == "int32_t");
        // A signed-sensitive use of the same register demotes the feedback.
        auto signedUse = oneBlock("f", {
            Stmt::makeCall(Expr::makeImm(0x9000), {Expr::makeReg(rv::A0)}),
            Stmt::makeAssign(rv::T0,
                Expr::makeBin(BinOp::Lt,
                    Expr::makeReg(rv::A0), Expr::makeImm(3))),
        });
        types = inferRegTypes(signedUse, nullptr, &params);
        CHECK(types.at(rv::A0) == "int32_t");
        // No map / non-uint32_t callee param: conservative int32_t.
        types = inferRegTypes(passthrough());
        CHECK(types.at(rv::A0) == "int32_t");
        // Pointer-typed callee params propagate backward through the call:
        // a bare-Reg argument recovers the callee's pointer type even though
        // the call clobber-veto would normally reject candidacy (a1 is not
        // the return register — its emitted local survives the call).
        params[0x9000] = {{rv::A0, "int32_t"}, {rv::A1, "int32_t *"}};
        types = inferRegTypes(passthrough(), nullptr, &params);
        CHECK(types.at(rv::A1) == "int32_t *");
        // The return register is the exception: the call genuinely
        // overwrites a0 with the callee's result, so pre-call pointer
        // evidence cannot type architectural a0 — only split-off SSA
        // versions may carry that pointer type.
        params[0x9000][rv::A0] = "int32_t *";
        types = inferRegTypes(passthrough(), nullptr, &params);
        CHECK(types.at(rv::A0) != "int32_t *");
        // Pointer feedback is not a blind override: a non-pointer-producing
        // arithmetic redefinition keeps the register scalar before
        // splitting, but marks it as a dual-use split candidate; after the
        // split the live-in parameter version recovers the pointer type.
        auto reused = oneBlock("f", {
            Stmt::makeCall(Expr::makeImm(0x9000),
                           {Expr::makeReg(rv::A0), Expr::makeReg(rv::A1)}),
            Stmt::makeAssign(rv::A1,
                Expr::makeBin(BinOp::Mul,
                    Expr::makeReg(rv::A2), Expr::makeImm(3))),
        });
        std::unordered_set<uint32_t> blocked;
        types = inferRegTypes(reused, nullptr, &params, &blocked);
        CHECK(types.at(rv::A1) == "int32_t");
        CHECK(blocked.count(rv::A1) == 1);
        splitRegVersions(reused, blocked);
        types = inferRegTypes(reused, nullptr, &params);
        CHECK(types.at(rv::A1) == "int32_t *");
    }
    // Tail-call argument feedback: implicit ABI args (empty tailArgs) read
    // Reg(A0+i) at position i, so the callee's uint32_t param flows back the
    // same way — for TailCall terminators and leaving CondJumps alike.
    {
        std::unordered_map<dc::Addr, std::unordered_map<uint32_t, std::string>> params;
        params[0x9000] = {{rv::A0, "uint32_t"}, {rv::A1, "int32_t"}};
        const auto tailFn = [&](TermKind kind) {
            Function fn;
            fn.name = "f"; fn.address = 0x1000;
            fn.blocks.push_back(BasicBlock{});
            fn.blocks[0].id = 0;
            fn.blocks[0].start = 0x1000;
            fn.blocks[0].end = 0x1004;
            fn.blocks[0].term.kind = kind;
            fn.blocks[0].term.target = 0x9000;
            fn.blocks[0].term.argCount = 2;
            return fn;
        };
        auto types = inferRegTypes(tailFn(TermKind::TailCall), nullptr, &params);
        CHECK(types.at(rv::A0) == "uint32_t");
        CHECK(types.at(rv::A0 + 1) == "int32_t");
        types = inferRegTypes(tailFn(TermKind::CondJump), nullptr, &params);
        CHECK(types.at(rv::A0) == "uint32_t");
        // An internal CondJump (target is a block start, argCount unset) is
        // a normal branch, not a tail call — no feedback.
        auto internal = tailFn(TermKind::CondJump);
        internal.blocks[0].term.target = 0x1000;
        internal.blocks[0].term.argCount = -1;
        internal.blocks.push_back(BasicBlock{});
        internal.blocks[1].id = 1;
        internal.blocks[1].start = 0x1000;
        internal.blocks[1].end = 0x1004;
        types = inferRegTypes(internal, nullptr, &params);
        CHECK(types.at(rv::A0) == "int32_t");
    }
}

void testInferRegTypesRustNiche() {
    // Rust niche-enum naming (Phase 3 WS5): inferRegTypes' optional
    // RustFingerprint hook renames null-tested pointer registers to the
    // Option<&T> niche-layout spelling and byte registers tested against
    // niche value 2 to Option<bool>. A null or non-Rust fingerprint
    // leaves the map byte-identical.
    using namespace dc;
    const ArchInfo& a64 = rv64Arch();
    RustFingerprint rust;
    rust.isRust = true;
    RustFingerprint notRust;  // isRust == false

    const auto oneBlock = [](std::string name, std::vector<Stmt> stmts) {
        Function fn;
        fn.name = std::move(name);
        fn.address = 0x1000;
        fn.blocks.push_back(BasicBlock{});
        fn.blocks[0].id = 0;
        fn.blocks[0].start = 0x1000;
        fn.blocks[0].end = 0x1000 + 4 * static_cast<uint32_t>(stmts.size() + 1);
        fn.blocks[0].stmts = std::move(stmts);
        fn.blocks[0].term.kind = TermKind::Return;
        return fn;
    };

    // Option<&T> shape: pointer param a1 dereferenced once (keeps it
    // pointer-typed) and null-tested by an internal CondJump — the
    // `opt != 0` is_none() check.
    const auto optFn = [&]() {
        Function fn;
        fn.name = "opt";
        fn.address = 0x1000;
        BasicBlock b0;
        b0.id = 0;
        b0.start = 0x1000;
        b0.end = 0x1004;
        b0.stmts.push_back(Stmt::makeAssign(rv::T0,
            Expr::makeLoad(Expr::makeReg(rv::A1), 8, true)));
        b0.term.kind = TermKind::CondJump;
        b0.term.cond = Expr::makeBin(BinOp::Ne, Expr::makeReg(rv::A1),
                                     Expr::makeImm(0));
        b0.term.target = 0x2000;
        b0.term.fallthrough = 0x3000;
        b0.succ = {1, 2};
        BasicBlock b1;
        b1.id = 1;
        b1.start = 0x2000;
        b1.end = 0x2004;
        b1.term.kind = TermKind::Return;
        BasicBlock b2;
        b2.id = 2;
        b2.start = 0x3000;
        b2.end = 0x3004;
        b2.term.kind = TermKind::Return;
        fn.blocks = {b0, b1, b2};
        return fn;
    };

    {
        const auto plain = inferRegTypes(optFn(), nullptr, nullptr, nullptr, a64);
        CHECK(plain.at(rv::A1) == "int64_t *");
        // No fingerprint -> identical to plain.
        const auto noFp = inferRegTypes(optFn(), nullptr, nullptr, nullptr, a64,
                                        nullptr);
        CHECK(noFp.at(rv::A1) == "int64_t *");
        // Non-Rust fingerprint -> identical.
        const auto notRustFp = inferRegTypes(optFn(), nullptr, nullptr, nullptr,
                                             a64, &notRust);
        CHECK(notRustFp.at(rv::A1) == "int64_t *");
        // Rust fingerprint -> Option<&T> niche name.
        const auto rustFp = inferRegTypes(optFn(), nullptr, nullptr, nullptr,
                                          a64, &rust);
        CHECK(rustFp.at(rv::A1) == "Option<&int64_t>");
        // The deref temp keeps its scalar type — only the niche-tested
        // pointer register is renamed.
        CHECK(rustFp.at(rv::T0) == "int64_t");
    }
    // Same shape on RV32: the published Option<&T> layout is 8 bytes and
    // does not fit a 4-byte pointer, so no rename fires.
    {
        const auto t32 = inferRegTypes(optFn(), nullptr, nullptr, nullptr,
                                       rv32Arch(), &rust);
        CHECK(t32.at(rv::A1) == "int32_t *");
    }
    // Pointer tested against a nonzero constant is not a niche check.
    {
        auto fn = optFn();
        fn.blocks[0].term.cond = Expr::makeBin(BinOp::Ne,
            Expr::makeReg(rv::A1), Expr::makeImm(8));
        const auto types = inferRegTypes(fn, nullptr, nullptr, nullptr, a64,
                                         &rust);
        CHECK(types.at(rv::A1) == "int64_t *");
    }
    // Option<bool>: a byte register compared against niche value 2.
    {
        auto fn = oneBlock("b", {
            Stmt::makeAssign(rv::T0,
                Expr::makeLoad(Expr::makeReg(rv::A1), 1, false)),
            Stmt::makeAssign(rv::T1,
                Expr::makeBin(BinOp::Ne, Expr::makeReg(rv::T0),
                              Expr::makeImm(2))),
            Stmt::makeAssign(rv::A0, Expr::makeReg(rv::T0)),
        });
        const auto plain = inferRegTypes(fn, nullptr, nullptr, nullptr, a64);
        CHECK(plain.at(rv::T0) == "uint8_t");
        const auto rustFp = inferRegTypes(fn, nullptr, nullptr, nullptr, a64,
                                          &rust);
        CHECK(rustFp.at(rv::T0) == "Option<bool>");
        // Niche value other than 2 (or a wider int) does not rename.
        auto fn2 = oneBlock("b2", {
            Stmt::makeAssign(rv::T0,
                Expr::makeLoad(Expr::makeReg(rv::A1), 1, false)),
            Stmt::makeAssign(rv::T1,
                Expr::makeBin(BinOp::Ne, Expr::makeReg(rv::T0),
                              Expr::makeImm(3))),
        });
        const auto still = inferRegTypes(fn2, nullptr, nullptr, nullptr, a64,
                                         &rust);
        CHECK(still.at(rv::T0) == "uint8_t");
    }
}

void testWordTypeNames64() {
    // 64-bit targets: full-register ("word") values name int64_t/uint64_t
    // and word pointers int64_t *, while sub-word and width-4 accesses keep
    // their data widths (a 4-byte load is int32_t even on RV64). The same
    // shapes on RV32 keep the historical int32_t/uint32_t spellings.
    using namespace dc;
    const auto oneBlock = [](std::string name, std::vector<Stmt> stmts) {
        Function fn;
        fn.name = std::move(name);
        fn.address = 0x1000;
        fn.blocks.push_back(BasicBlock{});
        fn.blocks[0].id = 0;
        fn.blocks[0].start = 0x1000;
        fn.blocks[0].end = 0x1000 + 8 * static_cast<uint32_t>(stmts.size() + 1);
        fn.blocks[0].stmts = std::move(stmts);
        fn.blocks[0].term.kind = TermKind::Return;
        return fn;
    };
    ElfFile emptyElf;
    const ArchInfo& a64 = rv64Arch();

    // Width helpers: the <stdint.h> vocabulary is width-driven; the word
    // names key off addrBits.
    CHECK(std::string(wordIntType(rv32Arch())) == "int32_t");
    CHECK(std::string(wordUintType(rv32Arch())) == "uint32_t");
    CHECK(std::string(wordIntType(a64)) == "int64_t");
    CHECK(std::string(wordUintType(a64)) == "uint64_t");
    CHECK(std::string(intTypeForWidth(8)) == "int8_t");
    CHECK(std::string(intTypeForWidth(16)) == "int16_t");
    CHECK(std::string(intTypeForWidth(32)) == "int32_t");
    CHECK(std::string(intTypeForWidth(64)) == "int64_t");
    CHECK(std::string(uintTypeForWidth(64)) == "uint64_t");
    CHECK(std::string(uintTypeForWidth(1)) == "uint8_t");

    // Word-width load -> int64_t; width-4 load -> int32_t (data width, not
    // register width). A1 sees mixed address widths -> word pointer.
    {
        auto fn = oneBlock("f", {
            Stmt::makeAssign(rv::T0,
                Expr::makeLoad(Expr::makeReg(rv::A1), 8, true)),
            Stmt::makeAssign(rv::T1,
                Expr::makeLoad(Expr::makeReg(rv::A1), 4, true)),
            Stmt::makeAssign(rv::A0,
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::T0),
                              Expr::makeReg(rv::T1))),
        });
        const auto types = inferRegTypes(fn, nullptr, nullptr, nullptr, a64);
        CHECK(types.at(rv::T0) == "int64_t");
        CHECK(types.at(rv::T1) == "int32_t");
        CHECK(types.at(rv::A1) == "int64_t *");
        // The same shapes on RV32 keep the 32-bit spellings.
        const auto t32 = inferRegTypes(fn);
        CHECK(t32.at(rv::T0) == "int32_t");
        CHECK(t32.at(rv::T1) == "int32_t");
        CHECK(t32.at(rv::A1) == "int32_t *");
    }
    // Uniform width-8 address uses recover the 64-bit word pointer; uniform
    // width-4 uses recover int32_t * (element type, not register width).
    {
        auto fn = oneBlock("f", {
            Stmt::makeStore(Expr::makeReg(rv::A1), Expr::makeReg(rv::A0), 8),
            Stmt::makeAssign(rv::A0,
                Expr::makeLoad(Expr::makeReg(rv::A1), 8, true)),
        });
        const auto types = inferRegTypes(fn, nullptr, nullptr, nullptr, a64);
        CHECK(types.at(rv::A1) == "int64_t *");
    }
    {
        auto fn = oneBlock("f", {
            Stmt::makeStore(Expr::makeReg(rv::A1), Expr::makeReg(rv::A0), 4),
            Stmt::makeAssign(rv::A0,
                Expr::makeLoad(Expr::makeReg(rv::A1), 4, true)),
        });
        const auto types = inferRegTypes(fn, nullptr, nullptr, nullptr, a64);
        CHECK(types.at(rv::A1) == "int32_t *");
    }
    // divu-only definition recovers the unsigned word: uint64_t on RV64.
    {
        auto fn = oneBlock("f", {
            Stmt::makeAssign(rv::A0,
                Expr::makeBin(BinOp::DivU, Expr::makeReg(rv::A0),
                              Expr::makeReg(rv::A1))),
        });
        const auto types = inferRegTypes(fn, nullptr, nullptr, nullptr, a64);
        CHECK(types.at(rv::A0) == "uint64_t");
        // Signed-sensitive use demotes to the signed word.
        fn.blocks[0].term.kind = TermKind::CondJump;
        fn.blocks[0].term.cond = Expr::makeBin(BinOp::Lt,
            Expr::makeReg(rv::A0), Expr::makeImm(0));
        const auto t2 = inferRegTypes(fn, nullptr, nullptr, nullptr, a64);
        CHECK(t2.at(rv::A0) == "int64_t");
    }
    // Interprocedural feedback: a callee "uint64_t" param pulls the unsigned
    // word type back through the argument register.
    {
        auto fn = oneBlock("f", {
            Stmt::makeCall(Expr::makeImm(0x9000),
                           {Expr::makeReg(rv::T0)}),
        });
        std::unordered_map<Addr, std::unordered_map<uint32_t, std::string>> params;
        params[0x9000][rv::A0] = "uint64_t";
        const auto types = inferRegTypes(fn, nullptr, &params, nullptr, a64);
        CHECK(types.at(rv::T0) == "uint64_t");
    }
    // Emission: the signature and the word load print 64-bit spellings.
    {
        auto fn = oneBlock("f", {
            Stmt::makeAssign(rv::A0,
                Expr::makeLoad(Expr::makeReg(rv::A1), 8, true)),
        });
        const std::string out = emitFunction(
            fn, emptyElf, true, nullptr, nullptr, nullptr, nullptr,
            nullptr, nullptr, nullptr, nullptr, nullptr, a64);
        CHECK(out.find("int64_t") != std::string::npos);
        CHECK(out.find("int64_t *") != std::string::npos);
        CHECK(out.find("int32_t") == std::string::npos);
    }
}

void testDeadCallResults() {
    dc::ElfFile emptyElf;
    const auto callStmt = [] {
        std::vector<dc::ExprPtr> args;
        for (uint32_t r = dc::rv::A0; r <= dc::rv::A7; ++r) args.push_back(dc::Expr::makeReg(r));
        return dc::Stmt::makeCall(dc::Expr::makeImm(0x9000), args);
    };
    const auto baseFn = [] {
        dc::Function fn;
        fn.name = "f";
        fn.address = 0x1000;
        return fn;
    };

    // Result overwritten before any read: emit a bare call, not `a0 = ...`.
    {
        auto fn = baseFn();
        dc::BasicBlock b;
        b.id = 0;
        b.start = 0x1000;
        b.end = 0x1010;
        b.stmts.push_back(callStmt());
        b.stmts.push_back(dc::Stmt::makeAssign(dc::rv::A0, dc::Expr::makeImm(5)));
        b.term.kind = dc::TermKind::Return;
        fn.blocks.push_back(b);
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("a0 = sub_9000") == std::string::npos);
        CHECK(out.find("sub_9000(") != std::string::npos);
    }
    // Result returned: the assignment must stay.
    {
        auto fn = baseFn();
        dc::BasicBlock b;
        b.id = 0;
        b.start = 0x1000;
        b.end = 0x1008;
        b.stmts.push_back(callStmt());
        b.term.kind = dc::TermKind::Return;
        fn.blocks.push_back(b);
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("a0 = sub_9000") != std::string::npos);
    }
    // Result read in a successor block: the assignment must stay.
    {
        auto fn = baseFn();
        dc::BasicBlock b0;
        b0.id = 0;
        b0.start = 0x1000;
        b0.end = 0x1004;
        b0.stmts.push_back(callStmt());
        b0.term.kind = dc::TermKind::Jump;
        b0.term.target = 0x1010;
        b0.succ = {1};
        dc::BasicBlock b1;
        b1.id = 1;
        b1.start = 0x1010;
        b1.end = 0x1018;
        b1.stmts.push_back(dc::Stmt::makeAssign(
            dc::rv::A0, dc::Expr::makeBin(dc::BinOp::Add, dc::Expr::makeReg(dc::rv::A0),
                                          dc::Expr::makeImm(1))));
        b1.term.kind = dc::TermKind::Return;
        fn.blocks = {b0, b1};
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("a0 = sub_9000") != std::string::npos);
    }
    // Loop whose body overwrites a0 every iteration and never reads it:
    // liveness must reach the fixpoint over the backedge and mark it dead.
    {
        auto fn = baseFn();
        dc::BasicBlock b0;
        b0.id = 0;
        b0.start = 0x1000;
        b0.end = 0x1004;
        b0.stmts.push_back(callStmt());
        b0.term.kind = dc::TermKind::Jump;
        b0.term.target = 0x1010;
        b0.succ = {1};
        dc::BasicBlock b1;
        b1.id = 1;
        b1.start = 0x1010;
        b1.end = 0x1018;
        b1.stmts.push_back(dc::Stmt::makeAssign(dc::rv::A0, dc::Expr::makeImm(5)));
        b1.term.kind = dc::TermKind::Jump;
        b1.term.target = 0x1000;
        b1.succ = {0};
        fn.blocks = {b0, b1};
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("a0 = sub_9000") == std::string::npos);
        CHECK(out.find("sub_9000(") != std::string::npos);
    }
    // First call's result is consumed before the second call: both stay.
    // (An explicit read is used because the known-arity cache flattens the
    // heuristic counts of unknown callees to the first call site's count.)
    {
        auto fn = baseFn();
        dc::BasicBlock b;
        b.id = 0;
        b.start = 0x1000;
        b.end = 0x1010;
        b.stmts.push_back(callStmt());
        b.stmts.push_back(dc::Stmt::makeAssign(
            dc::rv::A0, dc::Expr::makeBin(dc::BinOp::Add, dc::Expr::makeReg(dc::rv::A0),
                                          dc::Expr::makeImm(1))));
        b.stmts.push_back(callStmt());
        b.term.kind = dc::TermKind::Return;
        fn.blocks.push_back(b);
        const std::string out = dc::emitFunction(fn, emptyElf);
        size_t first = out.find("a0 = sub_9000");
        CHECK(first != std::string::npos);
        if (first != std::string::npos) {
            CHECK(out.find("a0 = sub_9000", first + 1) != std::string::npos);
        }
    }
    // Direct pass contract: the first call's result feeds the second call's
    // a0 argument (argCount finalized by hand, no arity cache involved).
    {
        auto fn = baseFn();
        dc::BasicBlock b;
        b.id = 0;
        b.start = 0x1000;
        b.end = 0x1010;
        auto c1 = callStmt();
        c1.argCount = 0;
        auto c2 = callStmt();
        c2.argCount = 1;
        b.stmts.push_back(c1);
        b.stmts.push_back(c2);
        b.term.kind = dc::TermKind::Return;
        fn.blocks.push_back(b);
        dc::markCallResults(fn);
        CHECK(fn.blocks[0].stmts[0].resultUsed);
        CHECK(fn.blocks[0].stmts[1].resultUsed);
    }
}

void testEmitForLoop() {
    // Classic for-loop CFG: preheader init -> header cond -> body -> latch
    // step -> header, with a single exit. The structurer should fold the
    // init/step into a `for (...)` header and the body's jump to the latch
    // into the (stripped) trailing continue.
    dc::ElfFile emptyElf;
    dc::Function fn;
    fn.name = "f";
    fn.address = 0x1000;
    fn.entry = 0;

    const auto blk = [](int id, uint32_t start, uint32_t end) {
        dc::BasicBlock b;
        b.id = id;
        b.start = start;
        b.end = end;
        return b;
    };
    const auto reg = [](uint32_t r) { return dc::Expr::makeReg(r); };
    const auto imm = [](int64_t v) { return dc::Expr::makeImm(v); };

    auto b0 = blk(0, 0x1000, 0x1004);  // t0 = 0; goto header
    b0.stmts.push_back(dc::Stmt::makeAssign(dc::rv::T0, imm(0)));
    b0.term.kind = dc::TermKind::Jump;
    b0.term.target = 0x1004;
    b0.succ = {1};

    auto b1 = blk(1, 0x1004, 0x1008);  // header: if (t0 < a0) body else exit
    b1.term.kind = dc::TermKind::CondJump;
    b1.term.cond = dc::Expr::makeBin(dc::BinOp::Lt, reg(dc::rv::T0), reg(dc::rv::A0));
    b1.term.target = 0x100c;
    b1.term.fallthrough = 0x1014;
    b1.succ = {2, 4};

    auto b2 = blk(2, 0x100c, 0x1010);  // body: a1 = a1 + t0; goto latch
    b2.stmts.push_back(dc::Stmt::makeAssign(
        dc::rv::A1, dc::Expr::makeBin(dc::BinOp::Add, reg(dc::rv::A1), reg(dc::rv::T0))));
    b2.term.kind = dc::TermKind::Jump;
    b2.term.target = 0x1010;
    b2.succ = {3};

    auto b3 = blk(3, 0x1010, 0x1014);  // latch: t0 = t0 + 1; goto header
    b3.stmts.push_back(dc::Stmt::makeAssign(
        dc::rv::T0, dc::Expr::makeBin(dc::BinOp::Add, reg(dc::rv::T0), imm(1))));
    b3.term.kind = dc::TermKind::Jump;
    b3.term.target = 0x1004;
    b3.succ = {1};

    auto b4 = blk(4, 0x1014, 0x1018);  // exit
    b4.term.kind = dc::TermKind::Return;

    fn.blocks = {b0, b1, b2, b3, b4};
    const std::string out = dc::emitFunction(fn, emptyElf);
    CHECK(out.find("for (") != std::string::npos);
    CHECK(out.find("while (") == std::string::npos);
    // The body's jump to the consumed latch must not leak a goto to a label
    // placed before the `for` (that would re-run the init: an infinite loop).
    CHECK(out.find("goto L_") == std::string::npos);
}

void testEmitForInitFold() {
    // Decl-init -> for-init folding (planForInits): a local whose entry
    // first-def folded into `int32_t t0 = 0;` moves into the for clause when
    // every read/write stays inside the loop body. Two polarities:
    //  - t0 unread after the loop  -> `for (t0 = 0; ...)`, decl uninitialized
    //  - t0 read by the exit block -> decl keeps `= 0`, `for (; ...)`
    dc::ElfFile emptyElf;
    const auto reg = [](uint32_t r) { return dc::Expr::makeReg(r); };
    const auto imm = [](int64_t v) { return dc::Expr::makeImm(v); };
    const auto blk = [](int id, uint32_t start, uint32_t end) {
        dc::BasicBlock b;
        b.id = id;
        b.start = start;
        b.end = end;
        return b;
    };
    // initKind: 0 = `t0 = 0`, 1 = `t0 = a0` (param read), 2 = `t0 = a1`
    // (a1 is written by the exit block, outside the loop body).
    // exitMode: 0 = bare return, 1 = `a0 = t0; return` (reads t0 post-loop).
    const auto build = [&](int initKind, int exitMode) {
        dc::Function fn;
        fn.name = "f";
        fn.address = 0x1000;
        fn.entry = 0;

        auto b0 = blk(0, 0x1000, 0x1004);  // init; goto header
        dc::ExprPtr initVal = imm(0);
        if (initKind == 1) initVal = reg(dc::rv::A0);
        if (initKind == 2) initVal = reg(dc::rv::A1);
        b0.stmts.push_back(dc::Stmt::makeAssign(dc::rv::T0, initVal));
        b0.term.kind = dc::TermKind::Jump;
        b0.term.target = 0x1004;
        b0.succ = {1};

        auto b1 = blk(1, 0x1004, 0x1008);  // header: if (t0 < a0) body else exit
        b1.term.kind = dc::TermKind::CondJump;
        b1.term.cond = dc::Expr::makeBin(dc::BinOp::Lt, reg(dc::rv::T0), reg(dc::rv::A0));
        b1.term.target = 0x100c;
        b1.term.fallthrough = 0x1014;
        b1.succ = {2, 4};

        auto b2 = blk(2, 0x100c, 0x1010);  // body: a1 += t0; goto latch
        b2.stmts.push_back(dc::Stmt::makeAssign(
            dc::rv::A1, dc::Expr::makeBin(dc::BinOp::Add, reg(dc::rv::A1), reg(dc::rv::T0))));
        b2.term.kind = dc::TermKind::Jump;
        b2.term.target = 0x1010;
        b2.succ = {3};

        auto b3 = blk(3, 0x1010, 0x1014);  // latch: t0 += 1; goto header
        b3.stmts.push_back(dc::Stmt::makeAssign(
            dc::rv::T0, dc::Expr::makeBin(dc::BinOp::Add, reg(dc::rv::T0), imm(1))));
        b3.term.kind = dc::TermKind::Jump;
        b3.term.target = 0x1004;
        b3.succ = {1};

        auto b4 = blk(4, 0x1014, 0x1018);  // exit
        if (exitMode == 1)
            b4.stmts.push_back(dc::Stmt::makeAssign(dc::rv::A0, reg(dc::rv::T0)));
        if (initKind == 2)
            b4.stmts.push_back(dc::Stmt::makeAssign(dc::rv::A1, imm(7)));
        b4.term.kind = dc::TermKind::Return;

        fn.blocks = {b0, b1, b2, b3, b4};
        return fn;
    };

    {
        auto fn = build(0, 0);
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("for (int32_t t0 = 0;") != std::string::npos);
        CHECK(out.find("int32_t t0;") == std::string::npos);
    }
    {
        auto fn = build(0, 1);
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("for (;") != std::string::npos);
        CHECK(out.find("int32_t t0 = 0;") != std::string::npos);
    }
    // Register-read init: a0 is never written, so `t0 = a0` folds too.
    {
        auto fn = build(1, 0);
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("for (int32_t t0 = a0;") != std::string::npos);
        CHECK(out.find("int32_t t0;") == std::string::npos);
    }
    // a1 is written by the exit block (outside the loop), so its value at
    // the for-init would differ from the decl-init point — no fold.
    {
        auto fn = build(2, 0);
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("for (;") != std::string::npos);
        CHECK(out.find("int32_t t0 = a1;") != std::string::npos);
    }

    // Dead `= 0` suppression (zeroDrops): t1 has no entry assign, so it would
    // fall back to `int32_t t1 = 0;` — but its only outside-body write is the
    // loop pre-header `t1 = 0`, which dominates every read. exitMode 1 adds a
    // post-loop read of t1 (still inside no body) which keeps the `= 0`.
    //   b0 entry:    goto preheader
    //   b1 prehead:  t1 = 0; goto header
    //   b2 header:   if (t1 < a0) body else exit
    //   b3 body:     a1 += t1; goto latch
    //   b4 latch:    t1 += 1; goto header
    //   b5 exit:     [a0 = t1;] return
    const auto buildZero = [&](int exitMode) {
        dc::Function fn;
        fn.name = "f";
        fn.address = 0x1000;
        fn.entry = 0;

        auto b0 = blk(0, 0x1000, 0x1004);
        b0.term.kind = dc::TermKind::Jump;
        b0.term.target = 0x1008;
        b0.succ = {1};

        auto b1 = blk(1, 0x1008, 0x100c);  // preheader
        b1.stmts.push_back(dc::Stmt::makeAssign(dc::rv::T1, imm(0)));
        b1.term.kind = dc::TermKind::Jump;
        b1.term.target = 0x1010;
        b1.succ = {2};

        auto b2 = blk(2, 0x1010, 0x1014);  // header
        b2.term.kind = dc::TermKind::CondJump;
        b2.term.cond = dc::Expr::makeBin(dc::BinOp::Lt, reg(dc::rv::T1), reg(dc::rv::A0));
        b2.term.target = 0x1018;
        b2.term.fallthrough = 0x1020;
        b2.succ = {3, 5};

        auto b3 = blk(3, 0x1018, 0x101c);  // body
        b3.stmts.push_back(dc::Stmt::makeAssign(
            dc::rv::A1, dc::Expr::makeBin(dc::BinOp::Add, reg(dc::rv::A1), reg(dc::rv::T1))));
        b3.term.kind = dc::TermKind::Jump;
        b3.term.target = 0x1020 - 4;
        b3.succ = {4};

        auto b4 = blk(4, 0x101c, 0x1020);  // latch
        b4.stmts.push_back(dc::Stmt::makeAssign(
            dc::rv::T1, dc::Expr::makeBin(dc::BinOp::Add, reg(dc::rv::T1), imm(1))));
        b4.term.kind = dc::TermKind::Jump;
        b4.term.target = 0x1010;
        b4.succ = {2};

        auto b5 = blk(5, 0x1020, 0x1024);  // exit
        if (exitMode == 1)
            b5.stmts.push_back(dc::Stmt::makeAssign(dc::rv::A0, reg(dc::rv::T1)));
        b5.term.kind = dc::TermKind::Return;

        fn.blocks = {b0, b1, b2, b3, b4, b5};
        return fn;
    };
    {
        auto fn = buildZero(0);
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("int32_t t1;") != std::string::npos);
        CHECK(out.find("int32_t t1 = 0;") == std::string::npos);
    }
    {
        auto fn = buildZero(1);
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("int32_t t1 = 0;") != std::string::npos);
    }
}

void testEmitDoWhile() {
    // Rotated bottom-tested loop: the header carries body statements and ends
    // in `if (a0 >= 1) goto latch; <fallthrough exit>`. The fallthrough edge
    // is the exit, so the continue condition prints unnegated.
    //   b0: goto header
    //   b1 (header): t0 += a0; a0 -= 1; if (a0 >= 1) goto b3 else b2
    //   b2 (exit):  a0 = t0; return
    //   b3 (latch): goto header
    dc::ElfFile emptyElf;
    dc::Function fn;
    fn.name = "f";
    fn.address = 0x1000;
    fn.entry = 0;

    const auto blk = [](int id, uint32_t start, uint32_t end) {
        dc::BasicBlock b;
        b.id = id;
        b.start = start;
        b.end = end;
        return b;
    };
    const auto reg = [](uint32_t r) { return dc::Expr::makeReg(r); };
    const auto imm = [](int64_t v) { return dc::Expr::makeImm(v); };

    auto b0 = blk(0, 0x1000, 0x1004);
    b0.term.kind = dc::TermKind::Jump;
    b0.term.target = 0x1004;
    b0.succ = {1};

    auto b1 = blk(1, 0x1004, 0x1010);
    b1.stmts.push_back(dc::Stmt::makeAssign(
        dc::rv::T0, dc::Expr::makeBin(dc::BinOp::Add, reg(dc::rv::T0), reg(dc::rv::A0))));
    b1.stmts.push_back(dc::Stmt::makeAssign(
        dc::rv::A0, dc::Expr::makeBin(dc::BinOp::Sub, reg(dc::rv::A0), imm(1))));
    b1.term.kind = dc::TermKind::CondJump;
    b1.term.cond = dc::Expr::makeBin(dc::BinOp::Ge, reg(dc::rv::A0), imm(1));
    b1.term.target = 0x1010;      // latch (continue edge)
    b1.term.fallthrough = 0x100c; // exit
    b1.succ = {2, 3};

    auto b2 = blk(2, 0x100c, 0x1010);
    b2.stmts.push_back(dc::Stmt::makeAssign(dc::rv::A0, reg(dc::rv::T0)));
    b2.term.kind = dc::TermKind::Return;

    auto b3 = blk(3, 0x1010, 0x1014);
    b3.term.kind = dc::TermKind::Jump;
    b3.term.target = 0x1004;
    b3.succ = {1};

    fn.blocks = {b0, b1, b2, b3};
    const std::string out = dc::emitFunction(fn, emptyElf);
    CHECK(out.find("do {") != std::string::npos);
    CHECK(out.find("} while (a0 > 0);") != std::string::npos);
    CHECK(out.find("t0 += a0") != std::string::npos);
    CHECK(out.find("while (1)") == std::string::npos);
    CHECK(out.find("break;") == std::string::npos);
}

void testEmitDoWhileBodyGuard() {
    // Rotated-loop soundness guard: the header carries the exit test AND
    // real body statements live in a separate block (f0.elf's `fill` —
    // `while (n-- != 0) { *p++ = b }`). Emitting `do { header; body } while
    // (cond)` would move the check after the body: it gates the wrong
    // iteration and reads post-body register values (`while (ptr)` never
    // terminates). Must fall back to `while (1) { ... if (!c) break; ... }`.
    //   b0 entry:  goto header
    //   b1 header: a5 = t0; t0 -= 1; if (a5 != 0) goto body else exit
    //   b2 exit:   return
    //   b3 body:   a5 = s0; s0 += 1; goto header
    dc::ElfFile emptyElf;
    dc::Function fn;
    fn.name = "f";
    fn.address = 0x1000;
    fn.entry = 0;

    const auto blk = [](int id, uint32_t start, uint32_t end) {
        dc::BasicBlock b;
        b.id = id;
        b.start = start;
        b.end = end;
        return b;
    };
    const auto reg = [](uint32_t r) { return dc::Expr::makeReg(r); };
    const auto imm = [](int64_t v) { return dc::Expr::makeImm(v); };

    auto b0 = blk(0, 0x1000, 0x1004);
    b0.term.kind = dc::TermKind::Jump;
    b0.term.target = 0x1008;
    b0.succ = {1};

    auto b1 = blk(1, 0x1008, 0x1014);
    b1.stmts.push_back(dc::Stmt::makeAssign(dc::rv::A5, reg(dc::rv::T0)));
    b1.stmts.push_back(dc::Stmt::makeAssign(
        dc::rv::T0, dc::Expr::makeBin(dc::BinOp::Sub, reg(dc::rv::T0), imm(1))));
    b1.term.kind = dc::TermKind::CondJump;
    b1.term.cond = dc::Expr::makeBin(dc::BinOp::Ne, reg(dc::rv::A5), imm(0));
    b1.term.target = 0x1014;      // body (continue edge)
    b1.term.fallthrough = 0x1010; // exit
    b1.succ = {3, 2};

    auto b2 = blk(2, 0x1010, 0x1014);
    b2.term.kind = dc::TermKind::Return;

    auto b3 = blk(3, 0x1014, 0x101c);
    b3.stmts.push_back(dc::Stmt::makeAssign(dc::rv::A5, reg(dc::rv::S0)));
    b3.stmts.push_back(dc::Stmt::makeAssign(
        dc::rv::S0, dc::Expr::makeBin(dc::BinOp::Add, reg(dc::rv::S0), imm(1))));
    b3.term.kind = dc::TermKind::Jump;
    b3.term.target = 0x1008;
    b3.succ = {1};

    fn.blocks = {b0, b1, b2, b3};
    const std::string out = dc::emitFunction(fn, emptyElf);
    CHECK(out.find("do {") == std::string::npos);
    CHECK(out.find("while (1)") != std::string::npos);
    CHECK(out.find("break;") != std::string::npos);
    // The exit test must precede the body statements.
    const size_t checkPos = out.find("if (!a5) break");
    const size_t bodyPos = out.find("a5 = s0");
    CHECK(checkPos != std::string::npos);
    CHECK(bodyPos != std::string::npos);
    CHECK(checkPos < bodyPos);
}

void testEmitGuardedWhileCondReads() {
    // Guarded-while absorption rotates the header test to the loop top:
    // `if (c) h: {S; if (c) body else exit}` becomes `while (c) {S; body}`.
    // The machine tests c after S but before the body path; the emitted
    // while re-tests after the whole body. The rotation is only faithful
    // when the body path does not redefine a register c reads.
    //   unsafe: body does `a0 -= 1` (a0 is read by `a0 > 0`) -> must not
    //           become `while (a0 > 0) {`.
    //   safe:   body writes t2 only -> absorption allowed.
    dc::ElfFile emptyElf;
    const auto blk = [](int id, uint32_t start, uint32_t end) {
        dc::BasicBlock b;
        b.id = id;
        b.start = start;
        b.end = end;
        return b;
    };
    const auto reg = [](uint32_t r) { return dc::Expr::makeReg(r); };
    const auto imm = [](int64_t v) { return dc::Expr::makeImm(v); };
    const auto gt0 = [&] {
        return dc::Expr::makeBin(dc::BinOp::Gt, reg(dc::rv::A0), imm(0));
    };

    const auto build = [&](const std::vector<dc::Stmt>& headerStmts,
                           const std::vector<dc::Stmt>& bodyStmts) {
        dc::Function fn;
        fn.name = "f";
        fn.address = 0x1000;
        fn.entry = 0;

        auto b0 = blk(0, 0x1000, 0x1008);
        b0.term.kind = dc::TermKind::CondJump;
        b0.term.cond = gt0();
        b0.term.target = 0x1008;      // header
        b0.term.fallthrough = 0x1030; // exit
        b0.succ = {3, 1};

        auto b1 = blk(1, 0x1008, 0x1010);
        b1.stmts = headerStmts;
        b1.term.kind = dc::TermKind::CondJump;
        b1.term.cond = gt0();
        b1.term.target = 0x1010;      // body
        b1.term.fallthrough = 0x1030; // exit
        b1.succ = {3, 2};

        auto b2 = blk(2, 0x1010, 0x1018);
        b2.stmts = bodyStmts;
        b2.term.kind = dc::TermKind::Jump;
        b2.term.target = 0x1008;
        b2.succ = {1};

        auto b3 = blk(3, 0x1030, 0x1034);
        b3.term.kind = dc::TermKind::Return;

        fn.blocks = {b0, b1, b2, b3};
        return fn;
    };
    const auto addTo = [](uint32_t r, int64_t v) {
        return dc::Stmt::makeAssign(
            r, dc::Expr::makeBin(dc::BinOp::Add, dc::Expr::makeReg(r),
                                 dc::Expr::makeImm(v)));
    };

    // Body path redefines a0 (read by `a0 > 0`): the rotated test would
    // observe the post-body value — must not absorb.
    dc::Function unsafeFn = build({addTo(dc::rv::T0, 1)}, {addTo(dc::rv::A0, 1)});
    const std::string unsafe = dc::emitFunction(unsafeFn, emptyElf);
    CHECK(unsafe.find("while (a0 > 0) {") == std::string::npos);

    // Body writes only t2: condition reads stay stable — absorb.
    dc::Function safeFn = build({addTo(dc::rv::T0, 1)}, {addTo(dc::rv::T2, 1)});
    const std::string safe = dc::emitFunction(safeFn, emptyElf);
    CHECK(safe.find("while (a0 > 0) {") != std::string::npos);

    // Header redefines a0 AND the body has effects: the machine tests the
    // decremented value before the body, C would test before the header
    // stmt — the failing iteration's body effects differ. Must not absorb.
    dc::Function hdrClobberFn =
        build({addTo(dc::rv::A0, 1)}, {addTo(dc::rv::T2, 1)});
    const std::string hdrClobber = dc::emitFunction(hdrClobberFn, emptyElf);
    CHECK(hdrClobber.find("while (a0 > 0) {") == std::string::npos);

    // Header redefines a0 but the body path is statement-free (loopexit's
    // empty-latch shape): the extra run is unobservable — absorb.
    // deobfuscateControlFlow's trampoline collapse retargets the body's
    // Jump-only latch block into a self-edge on the header, so the
    // structurer sees a single-block loop and emits the faithful
    // do-while form instead of the two-block while.
    dc::Function emptyLatchFn = build({addTo(dc::rv::A0, -1)}, {});
    const std::string emptyLatch = dc::emitFunction(emptyLatchFn, emptyElf);
    CHECK(emptyLatch.find("if (a0 > 0) {") != std::string::npos);
    CHECK(emptyLatch.find("} while (a0 > 0);") != std::string::npos);
}

void testEmitMultiExitLoop() {
    // Multi-exit loops (exits.size() > 1) used to bail to flat
    // `L_h: ... goto L_h` spaghetti because findLoops only marked
    // single-exit loops structurable. They now emit a normal loop
    // wrapper: one canonical exit becomes `break` (or the while
    // condition when it is a header successor) and every sibling exit
    // emits `goto L_<addr>`.
    //
    // Scenario A — header-conditional exit plus an interior exit:
    //   b0 entry -> h
    //   b1 h:     if (a0 > 0) goto body else goto E1
    //   b2 body:  t0 += 1; if (a1 > 0) goto E2 else goto h
    //   b3 E1:    a0 = 1; goto J
    //   b4 E2:    a0 = 2; goto J
    //   b5 J:     return
    // E1 is a header successor -> canonical exit -> `while (a0 > 0)`.
    // E2 is a sibling exit -> `goto L_1024` inside the body.
    dc::ElfFile emptyElf;
    const auto blk = [](int id, uint32_t start, uint32_t end) {
        dc::BasicBlock b;
        b.id = id;
        b.start = start;
        b.end = end;
        return b;
    };
    const auto reg = [](uint32_t r) { return dc::Expr::makeReg(r); };
    const auto imm = [](int64_t v) { return dc::Expr::makeImm(v); };
    const auto gt = [&](uint32_t r, int64_t v) {
        return dc::Expr::makeBin(dc::BinOp::Gt, reg(r), imm(v));
    };

    {
        dc::Function fn;
        fn.name = "f";
        fn.address = 0x1000;
        fn.entry = 0;

        auto b0 = blk(0, 0x1000, 0x1004);
        b0.term.kind = dc::TermKind::Jump;
        b0.term.target = 0x1004;
        b0.succ = {1};

        auto b1 = blk(1, 0x1004, 0x1008);  // header
        b1.term.kind = dc::TermKind::CondJump;
        b1.term.cond = gt(dc::rv::A0, 0);
        b1.term.target = 0x100c;      // body
        b1.term.fallthrough = 0x1020; // E1 (exit)
        b1.succ = {2, 3};

        auto b2 = blk(2, 0x100c, 0x1010);  // body
        b2.stmts.push_back(dc::Stmt::makeAssign(
            dc::rv::T0, dc::Expr::makeBin(dc::BinOp::Add, reg(dc::rv::T0), imm(1))));
        b2.term.kind = dc::TermKind::CondJump;
        b2.term.cond = gt(dc::rv::A1, 0);
        b2.term.target = 0x1024;      // E2 (sibling exit)
        b2.term.fallthrough = 0x1004; // header (backedge)
        b2.succ = {4, 1};

        auto b3 = blk(3, 0x1020, 0x1024);  // E1
        b3.stmts.push_back(dc::Stmt::makeAssign(dc::rv::A0, imm(1)));
        b3.term.kind = dc::TermKind::Jump;
        b3.term.target = 0x1028;
        b3.succ = {5};

        auto b4 = blk(4, 0x1024, 0x1028);  // E2
        b4.stmts.push_back(dc::Stmt::makeAssign(dc::rv::A0, imm(2)));
        b4.term.kind = dc::TermKind::Jump;
        b4.term.target = 0x1028;
        b4.succ = {5};

        auto b5 = blk(5, 0x1028, 0x102c);  // join
        b5.term.kind = dc::TermKind::Return;

        fn.blocks = {b0, b1, b2, b3, b4, b5};
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("while (a0 > 0) {") != std::string::npos);
        CHECK(out.find("while (1)") == std::string::npos);
        // The sibling exit keeps a goto (C has no break-to-arbitrary-block);
        // the back-edge must NOT leak a `goto` to the header label.
        CHECK(out.find("goto L_1004") == std::string::npos);
        CHECK(out.find("goto L_1024") != std::string::npos);
        CHECK(out.find("break;") == std::string::npos);
    }

    // Scenario B — no header successor is an exit: unconditional header,
    // two interior exits. Smallest-id exit becomes the `break` target,
    // the other stays a `goto`. Must emit `while (1)` — never flat gotos.
    //   b0 entry -> h
    //   b1 h:     t0 += 1; goto chk
    //   b2 chk:   if (a0 > 0) goto E1 else goto chk2
    //   b3 chk2:  if (a1 > 0) goto E2 else goto h
    //   b4 E1:    a0 = 1; goto J
    //   b5 E2:    a0 = 2; goto J
    //   b6 J:     return
    {
        dc::Function fn;
        fn.name = "f";
        fn.address = 0x1000;
        fn.entry = 0;

        auto b0 = blk(0, 0x1000, 0x1004);
        b0.term.kind = dc::TermKind::Jump;
        b0.term.target = 0x1008;
        b0.succ = {1};

        auto b1 = blk(1, 0x1008, 0x100c);  // header (statements, unconditional)
        b1.stmts.push_back(dc::Stmt::makeAssign(
            dc::rv::T0, dc::Expr::makeBin(dc::BinOp::Add, reg(dc::rv::T0), imm(1))));
        b1.term.kind = dc::TermKind::Jump;
        b1.term.target = 0x100c;
        b1.succ = {2};

        auto b2 = blk(2, 0x100c, 0x1010);  // chk
        b2.term.kind = dc::TermKind::CondJump;
        b2.term.cond = gt(dc::rv::A0, 0);
        b2.term.target = 0x1018;      // E1 (exit)
        b2.term.fallthrough = 0x1014; // chk2
        b2.succ = {4, 3};

        auto b3 = blk(3, 0x1014, 0x1018);  // chk2
        b3.term.kind = dc::TermKind::CondJump;
        b3.term.cond = gt(dc::rv::A1, 0);
        b3.term.target = 0x101c;      // E2 (sibling exit)
        b3.term.fallthrough = 0x1008; // header (backedge)
        b3.succ = {5, 1};

        auto b4 = blk(4, 0x1018, 0x101c);  // E1 (canonical exit: smallest id)
        b4.stmts.push_back(dc::Stmt::makeAssign(dc::rv::A0, imm(1)));
        b4.term.kind = dc::TermKind::Jump;
        b4.term.target = 0x1020;
        b4.succ = {6};

        auto b5 = blk(5, 0x101c, 0x1020);  // E2
        b5.stmts.push_back(dc::Stmt::makeAssign(dc::rv::A0, imm(2)));
        b5.term.kind = dc::TermKind::Jump;
        b5.term.target = 0x1020;
        b5.succ = {6};

        auto b6 = blk(6, 0x1020, 0x1024);  // join
        b6.term.kind = dc::TermKind::Return;

        fn.blocks = {b0, b1, b2, b3, b4, b5, b6};
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("while (1) {") != std::string::npos);
        CHECK(out.find("break;") != std::string::npos);
        CHECK(out.find("goto L_1008") == std::string::npos);
        CHECK(out.find("goto L_101c") != std::string::npos);
    }
}

void testVoidReturns() {
    dc::ElfFile emptyElf;
    const auto baseFn = [] {
        dc::Function fn;
        fn.name = "f";
        fn.address = 0x1000;
        return fn;
    };
    const auto storeBlock = [] {
        dc::BasicBlock b;
        b.id = 0;
        b.start = 0x1000;
        b.end = 0x1008;
        b.stmts.push_back(dc::Stmt::makeStore(dc::Expr::makeReg(dc::rv::A1),
                                              dc::Expr::makeReg(dc::rv::A2), 4));
        return b;
    };

    // Never touches a0: void prototype. The trailing `return;` is redundant
    // and stripped in both emitters; no `return a0;` anywhere.
    {
        auto fn = baseFn();
        auto b = storeBlock();
        b.term.kind = dc::TermKind::Return;
        fn.blocks.push_back(b);
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("void f(") != std::string::npos);
        CHECK(out.find("return;") == std::string::npos);
        CHECK(out.find("return a0;") == std::string::npos);
        const std::string flat = dc::emitFunction(fn, emptyElf, false);
        CHECK(flat.find("void f(") != std::string::npos);
        CHECK(flat.find("return;") == std::string::npos);
        std::vector<dc::Function> fns;
        fns.push_back(fn);
        const std::string prog = dc::emitProgram(fns, emptyElf);
        CHECK(prog.find("void f(int32_t * a1, int32_t a2);") != std::string::npos);
    }
    // Falling off the end of a void function needs no return at all.
    {
        auto fn = baseFn();
        auto b = storeBlock();
        b.term.kind = dc::TermKind::Fall;
        fn.blocks.push_back(b);
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("void f(") != std::string::npos);
        CHECK(out.find("return;") == std::string::npos);
        CHECK(out.find("return a0;") == std::string::npos);
    }
    // a0 explicitly written: the return value is meaningful.
    {
        auto fn = baseFn();
        dc::BasicBlock b;
        b.id = 0;
        b.start = 0x1000;
        b.end = 0x1008;
        b.stmts.push_back(dc::Stmt::makeAssign(dc::rv::A0, dc::Expr::makeImm(5)));
        b.term.kind = dc::TermKind::Return;
        fn.blocks.push_back(b);
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("int32_t f(") != std::string::npos);
        CHECK(out.find("return a0;") != std::string::npos);
    }
    // a0 live-in at entry (returned parameter): not void.
    {
        auto fn = baseFn();
        dc::BasicBlock b;
        b.id = 0;
        b.start = 0x1000;
        b.end = 0x1008;
        b.stmts.push_back(dc::Stmt::makeAssign(
            dc::rv::A0, dc::Expr::makeBin(dc::BinOp::Add, dc::Expr::makeReg(dc::rv::A0),
                                          dc::Expr::makeImm(1))));
        b.term.kind = dc::TermKind::Return;
        fn.blocks.push_back(b);
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("int32_t f(") != std::string::npos);
    }
    // A call defines a0 (its result may be returned): stay conservative.
    {
        auto fn = baseFn();
        dc::BasicBlock b;
        b.id = 0;
        b.start = 0x1000;
        b.end = 0x1008;
        std::vector<dc::ExprPtr> args;
        for (uint32_t r = dc::rv::A0; r <= dc::rv::A7; ++r) args.push_back(dc::Expr::makeReg(r));
        b.stmts.push_back(dc::Stmt::makeCall(dc::Expr::makeImm(0x9000), args));
        b.term.kind = dc::TermKind::Return;
        fn.blocks.push_back(b);
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("int32_t f(") != std::string::npos);
    }
    // Tail call returns the callee's result: not void.
    {
        auto fn = baseFn();
        dc::BasicBlock b;
        b.id = 0;
        b.start = 0x1000;
        b.end = 0x1004;
        b.term.kind = dc::TermKind::TailCall;
        b.term.target = 0x9000;
        b.term.argCount = 0;
        fn.blocks.push_back(b);
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("int32_t f(") != std::string::npos);
    }
}

void testEntryConstProp() {
    const auto ltA0T1 = [] {
        return dc::Expr::makeBin(dc::BinOp::Lt, dc::Expr::makeReg(dc::rv::A0),
                                 dc::Expr::makeReg(dc::rv::T1));
    };
    const auto twoBlock = [&](dc::Function& fn, const std::vector<dc::Stmt>& entryStmts,
                              const dc::ExprPtr& retVal) {
        fn.name = "f";
        fn.address = 0x1000;
        dc::BasicBlock b0;
        b0.id = 0; b0.start = 0x1000; b0.end = 0x1008;
        b0.stmts = entryStmts;
        b0.term.kind = dc::TermKind::Jump;
        b0.term.target = 0x1008;
        b0.succ = {1};
        dc::BasicBlock b1;
        b1.id = 1; b1.start = 0x1008; b1.end = 0x100c;
        b1.term.kind = dc::TermKind::Return;
        b1.term.retVal = retVal;
        fn.blocks = {b0, b1};
        fn.entry = 0;
    };

    // Entry constant reaches a successor's terminator: `t1 = 1` folds into
    // the return expression and the dead assign is swept.
    {
        dc::Function fn;
        twoBlock(fn, {dc::Stmt::makeAssign(dc::rv::T1, dc::Expr::makeImm(1))}, ltA0T1());
        dc::simplifyFunction(fn);
        CHECK(fn.blocks[0].stmts.empty());
        const dc::ExprPtr& rv = fn.blocks[1].term.retVal;
        // `a0 < 1` canonicalizes to `a0 <= 0` at construction.
        CHECK(rv && rv->kind == dc::Expr::Kind::Bin);
        CHECK(rv->binOp == dc::BinOp::Le);
        CHECK(rv->rhs && rv->rhs->kind == dc::Expr::Kind::Imm && rv->rhs->imm == 0);
    }

    // A second definition anywhere disqualifies the register.
    {
        dc::Function fn;
        twoBlock(fn, {dc::Stmt::makeAssign(dc::rv::T1, dc::Expr::makeImm(1))}, ltA0T1());
        fn.blocks[1].stmts.push_back(
            dc::Stmt::makeAssign(dc::rv::T1, dc::Expr::makeImm(2)));
        fn.blocks.push_back(dc::BasicBlock{});
        fn.blocks[2].id = 2; fn.blocks[2].start = 0x100c; fn.blocks[2].end = 0x1010;
        fn.blocks[2].term.kind = dc::TermKind::Return;
        fn.blocks[2].term.retVal = ltA0T1();
        fn.blocks[1].term.kind = dc::TermKind::Jump;
        fn.blocks[1].term.target = 0x100c;
        fn.blocks[1].succ = {2};
        fn.blocks[1].term.retVal.reset();
        dc::simplifyFunction(fn);
        const dc::ExprPtr& rv = fn.blocks[2].term.retVal;
        CHECK(rv && dc::exprReadsReg(rv, dc::rv::T1));
    }

    // A call anywhere in the function clobbers caller-saved t1: no prop.
    {
        dc::Function fn;
        twoBlock(fn,
                 {dc::Stmt::makeAssign(dc::rv::T1, dc::Expr::makeImm(1)),
                  dc::Stmt::makeCall(dc::Expr::makeImm(0x9000), {})},
                 ltA0T1());
        fn.blocks[0].term.kind = dc::TermKind::Jump;
        dc::simplifyFunction(fn);
        const dc::ExprPtr& rv = fn.blocks[1].term.retVal;
        CHECK(rv && dc::exprReadsReg(rv, dc::rv::T1));
    }

    // Callee-saved s0 survives calls: it still propagates.
    {
        dc::Function fn;
        twoBlock(fn,
                 {dc::Stmt::makeAssign(dc::rv::S0, dc::Expr::makeImm(7)),
                  dc::Stmt::makeCall(dc::Expr::makeImm(0x9000), {})},
                 dc::Expr::makeBin(dc::BinOp::Lt, dc::Expr::makeReg(dc::rv::A0),
                                   dc::Expr::makeReg(dc::rv::S0)));
        dc::simplifyFunction(fn);
        const dc::ExprPtr& rv = fn.blocks[1].term.retVal;
        CHECK(rv && rv->kind == dc::Expr::Kind::Bin);
        CHECK(rv->rhs && rv->rhs->kind == dc::Expr::Kind::Imm && rv->rhs->imm == 7);
    }

    // Reads before the definition in the entry block keep the old value.
    {
        dc::Function fn;
        twoBlock(fn,
                 {dc::Stmt::makeAssign(dc::rv::T0, dc::Expr::makeReg(dc::rv::T1)),
                  dc::Stmt::makeAssign(dc::rv::T1, dc::Expr::makeImm(1))},
                 dc::Expr::makeBin(dc::BinOp::Add, dc::Expr::makeReg(dc::rv::T0),
                                   dc::Expr::makeReg(dc::rv::T1)));
        dc::simplifyFunction(fn);
        CHECK(fn.blocks[0].stmts.size() >= 1);
        CHECK(dc::exprReadsReg(fn.blocks[0].stmts[0].value, dc::rv::T1));
        const dc::ExprPtr& rv = fn.blocks[1].term.retVal;
        CHECK(rv && rv->kind == dc::Expr::Kind::Bin);
        CHECK(rv->rhs && rv->rhs->kind == dc::Expr::Kind::Imm && rv->rhs->imm == 1);
    }
}

void testLivenessParams() {
    // a1 is written only on the taken branch and read at the join, so it is
    // live-in at entry (a parameter) even though a block-order scan sees the
    // write before the read.
    dc::Function fn;
    fn.name = "f";
    fn.address = 0x1000;

    dc::BasicBlock b0;
    b0.id = 0;
    b0.start = 0x1000;
    b0.end = 0x1004;
    b0.term.kind = dc::TermKind::CondJump;
    b0.term.cond = dc::Expr::makeBin(dc::BinOp::Ne, dc::Expr::makeReg(dc::rv::A0), dc::Expr::makeImm(0));
    b0.term.target = 0x1008;
    b0.term.fallthrough = 0x100c;
    b0.succ = {1, 2};

    dc::BasicBlock b1;
    b1.id = 1;
    b1.start = 0x1008;
    b1.end = 0x100c;
    b1.stmts.push_back(dc::Stmt::makeAssign(dc::rv::A1, dc::Expr::makeImm(5)));
    b1.succ = {3};

    dc::BasicBlock b2;
    b2.id = 2;
    b2.start = 0x100c;
    b2.end = 0x1010;
    b2.succ = {3};

    dc::BasicBlock b3;
    b3.id = 3;
    b3.start = 0x1010;
    b3.end = 0x1014;
    b3.stmts.push_back(dc::Stmt::makeAssign(dc::rv::A0, dc::Expr::makeReg(dc::rv::A1)));
    b3.term.kind = dc::TermKind::Return;

    fn.blocks = {b0, b1, b2, b3};
    fn.entry = 0;

    const auto sig = dc::analyzeSignature(fn);
    bool hasA0 = false;
    bool hasA1 = false;
    for (uint32_t p : sig.params) {
        if (p == dc::rv::A0) hasA0 = true;
        if (p == dc::rv::A1) hasA1 = true;
    }
    CHECK(hasA0);
    CHECK(hasA1);
}

void testCallArgsLoop() {
    // The call's argument register is written on the loop backedge. An
    // address-order scan visits the header first and misses it; a CFG-aware
    // fixpoint must count it.
    dc::Function fn;
    fn.name = "f";
    fn.address = 0x1000;

    std::vector<dc::ExprPtr> args;
    for (uint32_t r = dc::rv::A0; r <= dc::rv::A7; ++r) args.push_back(dc::Expr::makeReg(r));

    dc::BasicBlock b0;
    b0.id = 0;
    b0.start = 0x1000;
    b0.end = 0x1004;
    b0.stmts.push_back(dc::Stmt::makeCall(dc::Expr::makeImm(0x9000), args));
    b0.succ = {1};

    dc::BasicBlock b1;
    b1.id = 1;
    b1.start = 0x1004;
    b1.end = 0x1008;
    b1.stmts.push_back(dc::Stmt::makeAssign(
        dc::rv::A0, dc::Expr::makeBin(dc::BinOp::Add, dc::Expr::makeReg(dc::rv::A0), dc::Expr::makeImm(1))));
    b1.term.kind = dc::TermKind::Jump;
    b1.term.target = 0x1000;
    b1.succ = {0};

    fn.blocks = {b0, b1};
    fn.entry = 0;

    dc::annotateCallArgs(fn);
    CHECK(fn.blocks[0].stmts[0].argCount == 1);
}

void testDecodeRvc() {
    // c.nop expands to addi x0, x0, 0 and decodes as a 2-byte instruction.
    dc::Insn insn;
    std::string error;
    CHECK(dc::decodeInsn(0x1000, 0x0001, insn));
    CHECK(insn.id == dc::InsnId::Addi);
    CHECK(insn.length == 2);
    CHECK(insn.rd == 0 && insn.rs1 == 0 && insn.imm == 0);

    // Reserved / RV64-only compressed encodings must still be rejected.
    CHECK(!dc::decodeInsn(0x1000, 0x0000, insn));  // c.addi4spn, imm = 0
    CHECK(!dc::decodeInsn(0x1000, 0x8000, insn));  // quadrant 0, funct3 = 100 (reserved)
    CHECK(!dc::decodeInsn(0x1000, 0x4002, insn));  // c.lwsp rd = 0
}

void testRvcExpand() {
    // Hand-checked vectors: each compressed halfword must decode to the
    // fields of its 32-bit equivalent. Several match the plain RV32I test
    // words above (c.lwsp ra,12 == lw ra,12(sp), etc.). Only the fields that
    // are architecturally meaningful for the format are checked (the decoder
    // fills rd/rs1/rs2 from fixed bit positions regardless of format).
    struct Vec { uint32_t hw; dc::InsnId id; char fmt; uint32_t rd, rs1, rs2; int32_t imm; };
    const Vec vecs[] = {
        {0x0505, dc::InsnId::Addi, 'I', dc::rv::A0, dc::rv::A0, 0, 1},    // c.addi a0, 1
        {0x5529, dc::InsnId::Addi, 'I', dc::rv::A0, dc::rv::X0, 0, -22},  // c.li a0, -22
        {0x852e, dc::InsnId::Add, 'R', dc::rv::A0, dc::rv::X0, dc::rv::A1, 0},  // c.mv a0, a1
        {0x952e, dc::InsnId::Add, 'R', dc::rv::A0, dc::rv::A0, dc::rv::A1, 0},  // c.add a0, a1
        {0x8082, dc::InsnId::Jalr, 'I', dc::rv::X0, dc::rv::RA, 0, 0},    // c.jr ra
        {0x9082, dc::InsnId::Jalr, 'I', dc::rv::RA, dc::rv::RA, 0, 0},    // c.jalr ra
        {0x9002, dc::InsnId::Ebreak, 'X', 0, 0, 0, 0},                    // c.ebreak
        {0x0506, dc::InsnId::Slli, 'I', dc::rv::A0, dc::rv::A0, 0, 1},    // c.slli a0, 1
        {0x717d, dc::InsnId::Addi, 'I', dc::rv::SP, dc::rv::SP, 0, -16},  // c.addi16sp -16
        {0x40b2, dc::InsnId::Lw, 'I', dc::rv::RA, dc::rv::SP, 0, 12},     // c.lwsp ra, 12
        {0xc606, dc::InsnId::Sw, 'S', 0, dc::rv::SP, dc::rv::RA, 12},     // c.swsp ra, 12
        {0x0050, dc::InsnId::Addi, 'I', 12, dc::rv::SP, 0, 4},            // c.addi4spn a2, 4
        {0x4208, dc::InsnId::Lw, 'I', dc::rv::A0, 12, 0, 0},              // c.lw a0, 0(a2)
        {0xc20c, dc::InsnId::Sw, 'S', 0, 12, dc::rv::A1, 0},              // c.sw a1, 0(a2)
        {0xc501, dc::InsnId::Beq, 'B', 0, dc::rv::A0, dc::rv::X0, 8},     // c.beqz a0, 8
        {0xa021, dc::InsnId::Jal, 'J', dc::rv::X0, 0, 0, 8},              // c.j 8
        {0x8905, dc::InsnId::Andi, 'I', dc::rv::A0, dc::rv::A0, 0, 1},    // c.andi a0, 1
    };
    for (const auto& v : vecs) {
        dc::Insn insn;
        std::string error;
        CHECK(dc::decodeInsn(0x1000, v.hw, insn));
        CHECK(insn.id == v.id);
        CHECK(insn.length == 2);
        if (v.fmt == 'R' || v.fmt == 'I' || v.fmt == 'J') CHECK(insn.rd == v.rd);
        if (v.fmt == 'R' || v.fmt == 'I' || v.fmt == 'S' || v.fmt == 'B') CHECK(insn.rs1 == v.rs1);
        if (v.fmt == 'R' || v.fmt == 'S' || v.fmt == 'B') CHECK(insn.rs2 == v.rs2);
        if (v.fmt != 'R' && v.fmt != 'X') CHECK(insn.imm == v.imm);
    }

    // Negative jump offsets sign-extend.
    dc::Insn insn;
    std::string error;
    // c.j -2: imm = 0xFFE -> imm[11]=1,imm[4]=1,imm[9:8]=11,imm[10]=1,
    // imm[6]=1,imm[7]=1,imm[3:1]=111,imm[5]=1 -> 101 1 1 11 1 1 1 111 1 01
    CHECK(dc::decodeInsn(0x1000, 0xbffd, insn));
    CHECK(insn.id == dc::InsnId::Jal);
    CHECK(insn.imm == -2);
}

void testRvcEmuParity() {
    // The emulator's expandCompressed and the decoder's expandRvc are two
    // parallel RVC expansions; they must accept/reject and produce identical
    // 32-bit words for every possible halfword (reserved encodings included).
    int accepted = 0;
    for (uint32_t hw = 0; hw < 0x10000; ++hw) {
        uint32_t emu = 0, dec = 0;
        std::string error;
        const bool emuOk = dc::expandCompressed(static_cast<uint16_t>(hw), emu);
        const bool decOk = dc::expandRvc(0x1000, static_cast<uint16_t>(hw), dec).ok;
        CHECK(emuOk == decOk);
        if (emuOk && decOk) CHECK(emu == dec);
        if (emuOk) ++accepted;
    }
    CHECK(accepted > 0);
}

void testElfLoader() {
    // Minimal ELF32: header + two PT_LOAD phdrs (vaddr 0 and 0x10000) + one
    // null section. imageBase must be the minimum load address, including 0.
    std::vector<uint8_t> bytes(52 + 2 * 32 + 40, 0);
    const auto put16 = [&](size_t off, uint16_t v) {
        bytes[off] = static_cast<uint8_t>(v);
        bytes[off + 1] = static_cast<uint8_t>(v >> 8);
    };
    const auto put32 = [&](size_t off, uint32_t v) {
        for (int i = 0; i < 4; ++i) bytes[off + i] = static_cast<uint8_t>(v >> (8 * i));
    };
    bytes[0] = 0x7f;
    bytes[1] = 'E';
    bytes[2] = 'L';
    bytes[3] = 'F';
    bytes[4] = 1;  // ELFCLASS32
    bytes[5] = 1;  // ELFDATA2LSB
    bytes[6] = 1;  // EV_CURRENT
    put16(16, 2);    // ET_EXEC
    put16(18, 243);  // EM_RISCV
    put32(20, 1);
    put32(28, 52);   // phoff
    put32(32, 52 + 64);  // shoff
    put16(40, 52);   // ehsize
    put16(42, 32);   // phentsize
    put16(44, 2);    // phnum
    put16(46, 40);   // shentsize
    put16(48, 1);    // shnum
    put16(50, 0);    // shstrndx
    for (int i = 0; i < 2; ++i) {
        const size_t p = 52 + static_cast<size_t>(i) * 32;
        put32(p, 1);  // PT_LOAD
        put32(p + 8, i == 0 ? 0u : 0x10000u);   // vaddr
        put32(p + 16, 0x100);                   // filesz
        put32(p + 20, 0x100);                   // memsz
        put32(p + 24, 5);                       // flags R+X
    }

    const char* path = "dc_test_loader.elf";
    {
        std::ofstream out(path, std::ios::binary);
        out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    }
    std::string error;
    auto elf = dc::ElfFile::load(path);
    CHECK(elf.has_value());
    if (elf) CHECK(elf->imageBase() == 0);

    // ET_REL (relocatable) objects are accepted: sections get synthetic
    // addresses (see testRelocatable for the full layout scheme).
    put16(16, 1);  // ET_REL
    {
        std::ofstream out(path, std::ios::binary);
        out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    }
    elf = dc::ElfFile::load(path);
    CHECK(elf.has_value());
    std::remove(path);
}

void testElfRelocations() {
    // Synthetic ET_DYN (PIE) image with .rela.dyn (SHT_RELA) and .rel.dyn
    // (SHT_REL) fixups. Verifies that ElfFile::load() patches data_ in place
    // so readU32()/view() expose relocated addresses.
    //
    // Layout: ehdr(52) .text(4) .data(32) .dynstr(16) .dynsym(64)
    //         .rela.dyn(60) .rel.dyn(8) .shstrtab(58) pad shdrs(8*40)
    size_t off = 52;
    const size_t textOff = off; off += 4;
    const size_t dataOff = off; off += 32;
    const size_t dynstrOff = off; off += 16;
    const size_t dynsymOff = off; off += 64;
    const size_t relaOff = off; off += 60;
    const size_t relOff = off; off += 8;
    const size_t shstrOff = off; off += 58;
    const size_t shoff = (off + 3) & ~static_cast<size_t>(3);
    std::vector<uint8_t> bytes(shoff + 8 * 40, 0);
    const auto put16 = [&](size_t o, uint16_t v) {
        bytes[o] = static_cast<uint8_t>(v);
        bytes[o + 1] = static_cast<uint8_t>(v >> 8);
    };
    const auto put32 = [&](size_t o, uint32_t v) {
        for (int i = 0; i < 4; ++i) bytes[o + i] = static_cast<uint8_t>(v >> (8 * i));
    };

    // ELF header: ET_DYN, EM_RISCV, entry 0x1000, no program headers
    // (imageBase stays 0, matching a base-0 PIE).
    bytes[0] = 0x7f; bytes[1] = 'E'; bytes[2] = 'L'; bytes[3] = 'F';
    bytes[4] = 1; bytes[5] = 1; bytes[6] = 1;
    put16(16, 3);      // ET_DYN
    put16(18, 243);    // EM_RISCV
    put32(20, 1);
    put32(24, 0x1000); // entry
    put32(32, static_cast<uint32_t>(shoff));
    put16(40, 52);
    put16(46, 40);
    put16(48, 8);      // shnum
    put16(50, 7);      // shstrndx

    put32(textOff, 0x00008067u);  // .text: ret
    // .data at vaddr 0x2000: slot 0x18 holds the REL in-place addend 0x100.
    put32(dataOff + 0x18, 0x100u);

    // .dynstr: "\0func\0obj\0undef\0" — name offsets 1, 6, 10.
    const char* dynstr = "\0func\0obj\0undef\0";
    for (size_t i = 0; i < 16; ++i) bytes[dynstrOff + i] = static_cast<uint8_t>(dynstr[i]);

    // .dynsym (4 x 16-byte Elf32_Sym): null, func, obj, undef.
    const auto putSym = [&](uint32_t idx, uint32_t name, uint32_t value,
                            uint32_t size, uint8_t info, uint16_t shndx) {
        const size_t o = dynsymOff + idx * 16;
        put32(o + 0, name);
        put32(o + 4, value);
        put32(o + 8, size);
        bytes[o + 12] = info;
        bytes[o + 13] = 0;
        put16(o + 14, shndx);
    };
    putSym(1, 1, 0x1040, 4, 0x12, 1);  // func: STB_GLOBAL|STT_FUNC in .text
    putSym(2, 6, 0x2000, 4, 0x11, 2);  // obj:  STB_GLOBAL|STT_OBJECT in .data
    putSym(3, 10, 0, 0, 0x12, 0);      // undef: global func, SHN_UNDEF

    // .rela.dyn (5 x 12-byte Elf32_Rela): r_offset, r_info=(sym<<8)|type, addend.
    const auto putRela = [&](uint32_t i, uint32_t rOffset, uint32_t sym,
                             uint32_t type, int32_t addend) {
        const size_t o = relaOff + i * 12;
        put32(o + 0, rOffset);
        put32(o + 4, (sym << 8) | type);
        put32(o + 8, static_cast<uint32_t>(addend));
    };
    putRela(0, 0x2000, 2, 1, 8);    // R_RISCV_32       -> obj + 8  = 0x2008
    putRela(1, 0x2004, 0, 3, 0x1050);  // R_RISCV_RELATIVE -> addend   = 0x1050
    putRela(2, 0x2008, 3, 5, 0);    // R_RISCV_JUMP_SLOT-> undef S=0  = 0
    putRela(3, 0x200C, 1, 2, 0);    // R_RISCV_64       -> func      = 0x1040 (8 bytes)
    putRela(4, 0x2014, 1, 57, 0);   // R_RISCV_32_PCREL -> func - P   = 0x1040-0x2014

    // .rel.dyn (1 x 8-byte Elf32_Rel): in-place addend 0x100 + obj 0x2000.
    const size_t ro = relOff;
    put32(ro + 0, 0x2018);
    put32(ro + 4, (2u << 8) | 1u);  // R_RISCV_32, sym=obj

    // .shstrtab: "\0.text\0.data\0.dynstr\0.dynsym\0.rela.dyn\0.rel.dyn\0.shstrtab\0"
    const char* shstr =
        "\0.text\0.data\0.dynstr\0.dynsym\0.rela.dyn\0.rel.dyn\0.shstrtab\0";
    for (size_t i = 0; i < 58; ++i) bytes[shstrOff + i] = static_cast<uint8_t>(shstr[i]);

    const auto putShdr = [&](uint32_t idx, uint32_t name, uint32_t type,
                             uint32_t flags, uint32_t addr, uint32_t offset,
                             uint32_t size, uint32_t link, uint32_t entsize) {
        const size_t o = shoff + idx * 40;
        put32(o + 0, name);
        put32(o + 4, type);
        put32(o + 8, flags);
        put32(o + 12, addr);
        put32(o + 16, offset);
        put32(o + 20, size);
        put32(o + 24, link);
        put32(o + 36, entsize);
    };
    putShdr(1, 1, 1, 0x6, 0x1000, static_cast<uint32_t>(textOff), 4, 0, 0);
    putShdr(2, 7, 1, 0x3, 0x2000, static_cast<uint32_t>(dataOff), 32, 0, 0);
    putShdr(3, 13, 3, 0, 0, static_cast<uint32_t>(dynstrOff), 16, 0, 0);
    putShdr(4, 21, 11, 0, 0, static_cast<uint32_t>(dynsymOff), 64, 3, 16);
    putShdr(5, 29, 4, 0, 0, static_cast<uint32_t>(relaOff), 60, 4, 12);
    putShdr(6, 39, 9, 0, 0, static_cast<uint32_t>(relOff), 8, 4, 8);
    putShdr(7, 48, 3, 0, 0, static_cast<uint32_t>(shstrOff), 58, 0, 0);

    const char* path = "dc_test_reloc.elf";
    {
        std::ofstream out(path, std::ios::binary);
        out.write(reinterpret_cast<const char*>(bytes.data()),
                  static_cast<std::streamsize>(bytes.size()));
    }
    std::string error;
    auto elf = dc::ElfFile::load(path);
    std::remove(path);
    CHECK(elf.has_value());
    if (!elf) {
        std::cerr << "testElfRelocations load failed: " << elf.error << "\n";
        return;
    }
    CHECK(elf->type() == 3);  // ET_DYN accepted

    auto u32 = [&](uint32_t addr) {
        auto v = elf->readU32(addr);
        CHECK(v.has_value());
        return v.value_or(0);
    };
    CHECK(u32(0x2000) == 0x2008);              // R_RISCV_32: obj(0x2000)+8
    CHECK(u32(0x2004) == 0x1050);              // R_RISCV_RELATIVE: addend
    CHECK(u32(0x2008) == 0);                    // JUMP_SLOT to undef: S=0
    CHECK(u32(0x200C) == 0x1040);               // R_RISCV_64 low word
    CHECK(u32(0x2010) == 0);                    // R_RISCV_64 high word
    CHECK(u32(0x2014) == (0x1040u - 0x2014u));  // 32_PCREL wraps mod 2^32
    CHECK(u32(0x2018) == 0x2100);               // REL: in-place 0x100 + obj
}

void testRelocatable() {
    // Minimal ELF32 ET_REL (relocatable object) with a .text/.data pair,
    // a .symtab (FUNC foo, OBJECT bar, undefined ext) and a .rel.data
    // (SHT_REL) fixup section whose sh_info targets .data. Exercises the
    // synthetic address layout: alloc sections are laid out consecutively
    // from base 0 in section-header order (.text -> 0, .data -> 8),
    // st_value is rebased by the section base, and section-relative
    // r_offset is mapped through sh_info before patching.
    //
    // Layout: ehdr(52) .text(8) .data(8) .symtab(64) .strtab(13)
    //         pad .rel.data(16) .shstrtab(49) pad shdrs(7*40)
    size_t off = 52;
    const size_t textOff = off; off += 8;
    const size_t dataOff = off; off += 8;
    const size_t symtabOff = off; off += 64;
    const size_t strtabOff = off; off += 13;
    off = (off + 3) & ~static_cast<size_t>(3);
    const size_t relOff = off; off += 16;
    const size_t shstrOff = off; off += 49;
    const size_t shoff = (off + 3) & ~static_cast<size_t>(3);
    std::vector<uint8_t> bytes(shoff + 7 * 40, 0);
    const auto put16 = [&](size_t o, uint16_t v) {
        bytes[o] = static_cast<uint8_t>(v);
        bytes[o + 1] = static_cast<uint8_t>(v >> 8);
    };
    const auto put32 = [&](size_t o, uint32_t v) {
        for (int i = 0; i < 4; ++i) bytes[o + i] = static_cast<uint8_t>(v >> (8 * i));
    };

    // ELF header: ET_REL, EM_RISCV, no entry/phdrs.
    bytes[0] = 0x7f; bytes[1] = 'E'; bytes[2] = 'L'; bytes[3] = 'F';
    bytes[4] = 1; bytes[5] = 1; bytes[6] = 1;
    put16(16, 1);       // ET_REL
    put16(18, 243);     // EM_RISCV
    put32(20, 1);
    put32(32, static_cast<uint32_t>(shoff));
    put16(40, 52);
    put16(46, 40);
    put16(48, 7);       // shnum
    put16(50, 6);       // shstrndx -> .shstrtab

    put32(textOff, 0x00008067u);  // .text: ret
    put32(textOff + 4, 0x00000013u);  // nop
    put32(dataOff + 4, 0x20u);    // REL in-place addend for entry 2

    // .strtab: "\0foo\0bar\0ext\0" — name offsets 1, 5, 9.
    const char* strtab = "\0foo\0bar\0ext\0";
    for (size_t i = 0; i < 13; ++i)
        bytes[strtabOff + i] = static_cast<uint8_t>(strtab[i]);

    // .symtab (4 x 16-byte Elf32_Sym): null, foo (FUNC @.text+0),
    // bar (OBJECT @.data+4), ext (undefined FUNC).
    const auto putSym = [&](uint32_t idx, uint32_t name, uint32_t value,
                            uint32_t size, uint8_t info, uint16_t shndx) {
        const size_t o = symtabOff + idx * 16;
        put32(o + 0, name);
        put32(o + 4, value);
        put32(o + 8, size);
        bytes[o + 12] = info;
        bytes[o + 13] = 0;
        put16(o + 14, shndx);
    };
    putSym(1, 1, 0, 8, 0x12, 1);    // foo: global FUNC, st_value = .text offset 0
    putSym(2, 5, 4, 4, 0x11, 2);    // bar: global OBJECT, st_value = .data offset 4
    putSym(3, 9, 0, 0, 0x12, 0);    // ext: global FUNC, SHN_UNDEF

    // .rel.data (2 x 8-byte Elf32_Rel), sh_info = .data (section 2):
    // r_offset is a .data-relative offset, not a virtual address.
    put32(relOff + 0, 0);                    // -> .data+0
    put32(relOff + 4, (2u << 8) | 1u);       // R_RISCV_32, sym=bar
    put32(relOff + 8, 4);                    // -> .data+4
    put32(relOff + 12, (3u << 8) | 1u);      // R_RISCV_32, sym=ext (undef)

    // .shstrtab: "\0.text\0.data\0.symtab\0.strtab\0.rel.data\0.shstrtab\0"
    // name offsets: .text=1 .data=7 .symtab=13 .strtab=21 .rel.data=29
    //               .shstrtab=39
    const char* shstr =
        "\0.text\0.data\0.symtab\0.strtab\0.rel.data\0.shstrtab\0";
    for (size_t i = 0; i < 49; ++i)
        bytes[shstrOff + i] = static_cast<uint8_t>(shstr[i]);

    const auto putShdr = [&](uint32_t idx, uint32_t name, uint32_t type,
                             uint32_t flags, uint32_t addr, uint32_t offset,
                             uint32_t size, uint32_t link, uint32_t info,
                             uint32_t entsize) {
        const size_t o = shoff + idx * 40;
        put32(o + 0, name);
        put32(o + 4, type);
        put32(o + 8, flags);
        put32(o + 12, addr);
        put32(o + 16, offset);
        put32(o + 20, size);
        put32(o + 24, link);
        put32(o + 28, info);
        put32(o + 32, 4);   // addralign
        put32(o + 36, entsize);
    };
    // All sh_addr fields are 0, as in a real relocatable object.
    putShdr(1, 1, 1, 0x6, 0, static_cast<uint32_t>(textOff), 8, 0, 0, 0);
    putShdr(2, 7, 1, 0x3, 0, static_cast<uint32_t>(dataOff), 8, 0, 0, 0);
    putShdr(3, 13, 2, 0, 0, static_cast<uint32_t>(symtabOff), 64, 4, 1, 16);
    putShdr(4, 21, 3, 0, 0, static_cast<uint32_t>(strtabOff), 13, 0, 0, 0);
    putShdr(5, 29, 9, 0, 0, static_cast<uint32_t>(relOff), 16, 3, 2, 8);
    putShdr(6, 39, 3, 0, 0, static_cast<uint32_t>(shstrOff), 49, 0, 0, 0);

    const char* path = "dc_test_relocatable.o";
    {
        std::ofstream out(path, std::ios::binary);
        out.write(reinterpret_cast<const char*>(bytes.data()),
                  static_cast<std::streamsize>(bytes.size()));
    }
    std::string error;
    auto elf = dc::ElfFile::load(path);
    std::remove(path);
    CHECK(elf.has_value());
    if (!elf) {
        std::cerr << "testRelocatable load failed: " << elf.error << "\n";
        return;
    }
    CHECK(elf->type() == 1);  // ET_REL accepted
    CHECK(elf->entry() == 0); // ET_REL has no entry point

    // Synthetic layout: .text at 0x1000 (8 bytes), .data right after.
    // The base is nonzero so functions at section offset 0 don't land
    // on the pipeline-wide addr==0 invalid sentinel.
    const dc::ElfSection* textSec = nullptr;
    const dc::ElfSection* dataSec = nullptr;
    for (const auto& s : elf->sections()) {
        if (s.name == ".text") textSec = &s;
        if (s.name == ".data") dataSec = &s;
    }
    CHECK(textSec != nullptr);
    CHECK(dataSec != nullptr);
    if (!textSec || !dataSec) return;
    CHECK(textSec->addr == 0x1000);
    CHECK(dataSec->addr == textSec->addr + textSec->size);
    CHECK(dataSec->addr + dataSec->size <=
          static_cast<dc::Addr>(0xffffffffu));  // stays in 32-bit space

    // view()/readU32() serve the section bytes at the synthetic address.
    auto bytesAt = elf->view(textSec->addr, 4);
    CHECK(bytesAt.has_value());
    if (bytesAt && bytesAt->size() >= 4) {
        const auto& b = *bytesAt;
        CHECK(static_cast<uint32_t>(b[0]) |
                  (static_cast<uint32_t>(b[1]) << 8) |
                  (static_cast<uint32_t>(b[2]) << 16) |
                  (static_cast<uint32_t>(b[3]) << 24) == 0x00008067u);
    } else {
        CHECK(false);
    }
    CHECK(elf->readU32(textSec->addr).value_or(0) == 0x00008067u);
    CHECK(elf->isExecutableAddress(textSec->addr));
    CHECK(elf->sectionEnd(textSec->addr) == textSec->addr + textSec->size);

    // Symbols are rebased: foo -> .text+0, bar -> .data+4.
    const dc::ElfSymbol* foo = nullptr;
    for (const auto* f : elf->functions())
        if (f->name == "foo") foo = f;
    CHECK(foo != nullptr);
    if (foo) CHECK(foo->value == textSec->addr);
    const dc::ElfSymbol* bar = nullptr;
    for (const auto& o : elf->objects())
        if (o.name == "bar") bar = &o;
    CHECK(bar != nullptr);
    if (bar) CHECK(bar->value == dataSec->addr + 4);

    // .rel.data applied through the synthetic layout:
    //   .data+0 <- bar (.data+4) + in-place addend 0  => dataAddr + 4
    //   .data+4 <- ext (undef -> 0) + in-place 0x20   => 0x20, records extern
    CHECK(elf->readU32(dataSec->addr).value_or(0) == dataSec->addr + 4);
    CHECK(elf->readU32(dataSec->addr + 4).value_or(0) == 0x20u);
    CHECK(elf->externals().size() == 1);
    if (!elf->externals().empty()) CHECK(elf->externals()[0].name == "ext");
    const dc::ElfExternal* ext = elf->externAt(dataSec->addr + 4);
    CHECK(ext != nullptr);
    if (ext) CHECK(ext->name == "ext");
}

void testBinaryImage() {
    // Synthetic ET_EXEC with two PT_LOAD segments (RX .text, RW .data+.bss)
    // and a .symtab holding one function and one object. Exercises
    // BinaryImage::fromElf end to end: segment bytes, BSS zero-fill,
    // unified symbols/imports/exports, hashing, and the patch layer.
    //
    // Layout: ehdr(52) phdrs(2*32) .text(8) .data(16) .strtab(10)
    //         .symtab(48) .shstrtab(44) pad shdrs(7*40)
    size_t off = 52 + 2 * 32;
    const size_t textOff = off; off += 8;
    const size_t dataOff = off; off += 16;
    const size_t strtabOff = off; off += 10;
    const size_t symtabOff = off; off += 48;
    const size_t shstrOff = off; off += 44;
    const size_t shoff = (off + 3) & ~static_cast<size_t>(3);
    std::vector<uint8_t> bytes(shoff + 7 * 40, 0);
    const auto put16 = [&](size_t o, uint16_t v) {
        bytes[o] = static_cast<uint8_t>(v);
        bytes[o + 1] = static_cast<uint8_t>(v >> 8);
    };
    const auto put32 = [&](size_t o, uint32_t v) {
        for (int i = 0; i < 4; ++i) bytes[o + i] = static_cast<uint8_t>(v >> (8 * i));
    };

    // ELF header: ET_EXEC, EM_RISCV, entry 0x1000.
    bytes[0] = 0x7f; bytes[1] = 'E'; bytes[2] = 'L'; bytes[3] = 'F';
    bytes[4] = 1; bytes[5] = 1; bytes[6] = 1;
    put16(16, 2);       // ET_EXEC
    put16(18, 243);     // EM_RISCV
    put32(20, 1);
    put32(24, 0x1000);  // entry -> .text
    put32(28, 52);      // phoff
    put32(32, static_cast<uint32_t>(shoff));
    put16(40, 52);
    put16(42, 32);      // phentsize
    put16(44, 2);       // phnum
    put16(46, 40);      // shentsize
    put16(48, 7);       // shnum
    put16(50, 6);       // shstrndx

    // PT_LOAD 1: RX, .text only. PT_LOAD 2: RW, .data + 8-byte BSS tail.
    const auto putPh = [&](uint32_t idx, uint32_t offset, uint32_t vaddr,
                           uint32_t filesz, uint32_t memsz, uint32_t flags) {
        const size_t p = 52 + static_cast<size_t>(idx) * 32;
        put32(p + 0, 1);  // PT_LOAD
        put32(p + 4, offset);
        put32(p + 8, vaddr);
        put32(p + 16, filesz);
        put32(p + 20, memsz);
        put32(p + 24, flags);
    };
    putPh(0, static_cast<uint32_t>(textOff), 0x1000, 8, 8, 5);    // R+X
    putPh(1, static_cast<uint32_t>(dataOff), 0x1010, 16, 24, 6);  // R+W

    put32(textOff, 0x00000013u);      // nop
    put32(textOff + 4, 0x00000013u);  // nop
    put32(dataOff, 42u);              // gvar = 42 (.data @ 0x1010)

    // .strtab: "\0add\0gvar\0" — name offsets 1 and 5.
    const char* strtab = "\0add\0gvar\0";
    for (size_t i = 0; i < 10; ++i)
        bytes[strtabOff + i] = static_cast<uint8_t>(strtab[i]);

    // .symtab (3 x 16-byte Elf32_Sym): null, add (FUNC in .text),
    // gvar (OBJECT in .data).
    const auto putSym = [&](uint32_t idx, uint32_t name, uint32_t value,
                            uint32_t size, uint8_t info, uint16_t shndx) {
        const size_t o = symtabOff + idx * 16;
        put32(o + 0, name);
        put32(o + 4, value);
        put32(o + 8, size);
        bytes[o + 12] = info;
        bytes[o + 13] = 0;
        put16(o + 14, shndx);
    };
    putSym(1, 1, 0x1000, 8, 0x12, 1);   // add: STB_GLOBAL|STT_FUNC -> .text
    putSym(2, 5, 0x1010, 4, 0x11, 2);   // gvar: STB_GLOBAL|STT_OBJECT -> .data

    // .shstrtab name offsets: .text=1 .data=7 .bss=13 .strtab=18
    //                        .symtab=26 .shstrtab=34
    const char* shstr =
        "\0.text\0.data\0.bss\0.strtab\0.symtab\0.shstrtab\0";
    for (size_t i = 0; i < 44; ++i)
        bytes[shstrOff + i] = static_cast<uint8_t>(shstr[i]);

    const auto putShdr = [&](uint32_t idx, uint32_t name, uint32_t type,
                             uint32_t flags, uint32_t addr, uint32_t offset,
                             uint32_t size, uint32_t link, uint32_t entsize) {
        const size_t o = shoff + idx * 40;
        put32(o + 0, name);
        put32(o + 4, type);
        put32(o + 8, flags);
        put32(o + 12, addr);
        put32(o + 16, offset);
        put32(o + 20, size);
        put32(o + 24, link);
        put32(o + 36, entsize);
    };
    putShdr(1, 1, 1, 0x6, 0x1000, static_cast<uint32_t>(textOff), 8, 0, 0);
    putShdr(2, 7, 1, 0x3, 0x1010, static_cast<uint32_t>(dataOff), 16, 0, 0);
    putShdr(3, 13, 8, 0x3, 0x1020, 0, 8, 0, 0);  // .bss: SHT_NOBITS
    putShdr(4, 18, 3, 0, 0, static_cast<uint32_t>(strtabOff), 10, 0, 0);
    putShdr(5, 26, 2, 0, 0, static_cast<uint32_t>(symtabOff), 48, 4, 16);
    putShdr(6, 34, 3, 0, 0, static_cast<uint32_t>(shstrOff), 44, 0, 0);

    const char* path = "dc_test_image.elf";
    {
        std::ofstream out(path, std::ios::binary);
        out.write(reinterpret_cast<const char*>(bytes.data()),
                  static_cast<std::streamsize>(bytes.size()));
    }
    auto elf = dc::ElfFile::load(path);
    std::remove(path);
    CHECK(elf.has_value());
    if (!elf) {
        std::cerr << "testBinaryImage load failed: " << elf.error << "\n";
        return;
    }

    dc::BinaryImage img = dc::BinaryImage::fromElf(*elf);

    // Scalar properties.
    CHECK(img.entry() == 0x1000);
    CHECK(img.entryPoints.size() == 1 && img.entryPoints[0] == 0x1000);
    CHECK(img.imageBase() == 0x1000);
    CHECK(img.arch() == dc::ArchId::RV32);
    CHECK(img.segments.size() == 2);
    CHECK(img.relocations.empty());  // ElfFile applies relocs during load

    // Section metadata: perms and NOBITS flag.
    const dc::ImageSection* text = img.sectionAt(0x1000);
    CHECK(text && text->name == ".text");
    if (text) {
        CHECK(dc::hasPerm(text->perms, dc::Perm::Read));
        CHECK(dc::hasPerm(text->perms, dc::Perm::Exec));
        CHECK(!dc::hasPerm(text->perms, dc::Perm::Write));
    }
    const dc::ImageSection* bss = img.sectionAt(0x1020);
    CHECK(bss && bss->name == ".bss");
    if (bss) CHECK(dc::hasPerm(bss->perms, dc::Perm::Nobits));

    // view() agrees with ElfFile::view() on file-backed bytes.
    auto elfView = elf->view(0x1000, 8);
    auto imgView = img.view(0x1000, 8);
    CHECK(elfView.has_value() && imgView.has_value());
    if (elfView && imgView) {
        CHECK(elfView->size() == imgView->size());
        CHECK(std::equal(elfView->begin(), elfView->end(), imgView->begin()));
    }
    CHECK(img.readU32(0x1010).value_or(0) == 42);
    CHECK(img.readU16(0x1000).value_or(0) == 0x0013);

    // BSS tail reads as zeros through the materialized segment storage.
    auto bssBytes = img.view(0x1020, 8);
    CHECK(bssBytes.has_value() && bssBytes->size() == 8);
    if (bssBytes) {
        for (uint8_t b : *bssBytes) CHECK(b == 0);
    }
    CHECK(!img.view(0x9000, 4).has_value());

    // Permission queries track the PT_LOAD flags.
    CHECK(img.isExecutable(0x1000, 8));
    CHECK(!img.isWritable(0x1000, 8));
    CHECK(img.isWritable(0x1010, 16));
    CHECK(img.isReadable(0x1020, 8));
    CHECK(img.segmentAt(0x1018) != nullptr);

    // Unified symbols: add=Function, gvar=Object; both are global exports.
    const dc::ImageSymbol* add = nullptr;
    const dc::ImageSymbol* gvar = nullptr;
    for (const auto& s : img.symbols) {
        if (s.name == "add") add = &s;
        if (s.name == "gvar") gvar = &s;
    }
    CHECK(add && add->kind == dc::SymbolKind::Function && add->value == 0x1000);
    CHECK(gvar && gvar->kind == dc::SymbolKind::Object && gvar->value == 0x1010);
    CHECK(img.imports.empty());
    CHECK(img.exports.size() == 2);

    // SHA-256: known-answer vectors plus image-level stability.
    const std::string abc = "abc";
    CHECK(dc::BinaryImage::sha256Hex(
              std::span<const uint8_t>(
                  reinterpret_cast<const uint8_t*>(abc.data()), abc.size())) ==
          "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    CHECK(dc::BinaryImage::sha256Hex({}) ==
          "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    CHECK(img.sha256().size() == 64);
    CHECK(img.sha256() == dc::BinaryImage::fromElf(*elf).sha256());
    CHECK(img.sectionHash(".text") ==
          dc::BinaryImage::sha256Hex(*imgView));

    // FNV fingerprint is stable across identical adaptations.
    CHECK(img.fingerprint() == dc::BinaryImage::fromElf(*elf).fingerprint());

    // Patch layer: patch .data, observe via view(), revert via the
    // returned original bytes. Patching RX storage is allowed.
    const uint8_t newWord[4] = {0x13, 0x00, 0x00, 0x00};
    auto orig = img.patchBytes(0x1010, std::span<const uint8_t>(newWord, 4));
    CHECK(orig.has_value() && orig->size() == 4);
    if (orig) CHECK((*orig)[0] == 42 && (*orig)[1] == 0);
    auto patched = img.view(0x1010, 4);
    CHECK(patched.has_value() && (*patched)[0] == 0x13);
    CHECK(img.readU32(0x1010).value_or(0) == 0x13);

    // RX segment storage is patchable too (analysis-side edits).
    auto origText = img.patchBytes(0x1000, std::span<const uint8_t>(newWord, 4));
    CHECK(origText.has_value());

    // Revert both patches; unmapped addresses refuse.
    CHECK(img.restoreBytes(0x1010, *orig));
    if (origText) CHECK(img.restoreBytes(0x1000, *origText));
    CHECK(img.readU32(0x1010).value_or(0) == 42);
    CHECK(img.readU32(0x1000).value_or(0) == 0x13);
    CHECK(!img.patchBytes(0x9000, std::span<const uint8_t>(newWord, 4)).has_value());
    CHECK(img.patches().size() == 4);
    CHECK(img.exportPatched().size() == 4);
}

void testBinaryImageElf64() {
    // Synthetic little-endian ELF64 (EM_RISCV, ET_EXEC) exercising
    // BinaryImage::loadElf64 end to end: two PT_LOAD segments (RX .text,
    // RW .data + BSS tail), section headers with names, .symtab holding
    // FUNC/OBJECT/local/UNDEF symbols, and a .rela.dyn table recorded
    // into relocations (application deferred). No ELF64 fixtures or
    // 64-bit toolchain exist, so the bytes are built in-code.
    //
    // Layout: ehdr(64) phdrs(2*56) .text(8) .data(32) .strtab(24)
    //         .symtab(5*24) .rela.dyn(3*24) .shstrtab(66) .debug_info(16)
    //         pad shdrs(9*64)
    size_t off = 64 + 2 * 56;
    const size_t textOff = off; off += 8;
    const size_t dataOff = off; off += 32;
    const size_t strtabOff = off; off += 24;
    const size_t symtabOff = off; off += 5 * 24;
    const size_t relaOff = off; off += 3 * 24;
    const size_t shstrOff = off; off += 66;
    const size_t dbgOff = off; off += 16;   // non-alloc .debug_info payload
    const size_t shoff = (off + 7) & ~static_cast<size_t>(7);
    const size_t total = shoff + 9 * 64;
    std::vector<uint8_t> bytes(total, 0);
    const auto put16 = [&](size_t o, uint16_t v) {
        bytes[o] = static_cast<uint8_t>(v);
        bytes[o + 1] = static_cast<uint8_t>(v >> 8);
    };
    const auto put32 = [&](size_t o, uint32_t v) {
        for (int i = 0; i < 4; ++i) bytes[o + i] = static_cast<uint8_t>(v >> (8 * i));
    };
    const auto put64 = [&](size_t o, uint64_t v) {
        for (int i = 0; i < 8; ++i) bytes[o + i] = static_cast<uint8_t>(v >> (8 * i));
    };

    // ELF64 header: ET_EXEC, EM_RISCV, entry 0x1000.
    bytes[0] = 0x7f; bytes[1] = 'E'; bytes[2] = 'L'; bytes[3] = 'F';
    bytes[4] = 2;  // ELFCLASS64
    bytes[5] = 1;  // ELFDATA2LSB
    bytes[6] = 1;  // EV_CURRENT
    put16(16, 2);        // ET_EXEC
    put16(18, 243);      // EM_RISCV
    put32(20, 1);
    put64(24, 0x1000);   // e_entry -> .text
    put64(32, 64);       // e_phoff
    put64(40, shoff);    // e_shoff
    put16(52, 64);       // e_ehsize
    put16(54, 56);       // e_phentsize
    put16(56, 2);        // e_phnum
    put16(58, 64);       // e_shentsize
    put16(60, 9);        // e_shnum
    put16(62, 7);        // e_shstrndx

    // Program headers (Elf64_Phdr): p_type, p_flags, p_offset, p_vaddr,
    // p_paddr, p_filesz, p_memsz, p_align.
    const auto putPh = [&](uint32_t idx, uint32_t ptype, uint32_t flags,
                           uint64_t offset, uint64_t vaddr,
                           uint64_t filesz, uint64_t memsz) {
        const size_t p = 64 + static_cast<size_t>(idx) * 56;
        put32(p + 0, ptype);
        put32(p + 4, flags);
        put64(p + 8, offset);
        put64(p + 16, vaddr);
        put64(p + 24, vaddr);  // p_paddr
        put64(p + 32, filesz);
        put64(p + 40, memsz);
        put64(p + 48, 0x1000); // p_align
    };
    putPh(0, 1, 5, textOff, 0x1000, 8, 8);     // PT_LOAD R+X .text
    putPh(1, 1, 6, dataOff, 0x2000, 32, 48);   // PT_LOAD R+W .data + 16B BSS

    put32(textOff, 0x00000013u);       // nop
    put32(textOff + 4, 0x00008067u);   // ret (bytes only; RV64 not lifted)
    put32(dataOff, 0x11223344u);       // gvar = 0x11223344 (.data @ 0x2000)

    // .strtab: "\0add\0gvar\0extfn\0localfn\0" — name offsets 1, 5, 10, 16.
    const char* strtab = "\0add\0gvar\0extfn\0localfn\0";
    for (size_t i = 0; i < 24; ++i)
        bytes[strtabOff + i] = static_cast<uint8_t>(strtab[i]);

    // .symtab (5 x 24-byte Elf64_Sym): null, add (FUNC global .text),
    // gvar (OBJECT global .data), extfn (FUNC global UNDEF),
    // localfn (FUNC local .text).
    const auto putSym = [&](uint32_t idx, uint32_t name, uint8_t info,
                            uint16_t shndx, uint64_t value, uint64_t size) {
        const size_t o = symtabOff + idx * 24;
        put32(o + 0, name);
        bytes[o + 4] = info;
        bytes[o + 5] = 0;  // st_other
        put16(o + 6, shndx);
        put64(o + 8, value);
        put64(o + 16, size);
    };
    putSym(1, 1, 0x12, 1, 0x1000, 8);   // add: STB_GLOBAL|STT_FUNC
    putSym(2, 5, 0x11, 2, 0x2000, 4);   // gvar: STB_GLOBAL|STT_OBJECT
    putSym(3, 10, 0x12, 0, 0, 0);       // extfn: STB_GLOBAL|STT_FUNC UNDEF
    putSym(4, 16, 0x02, 1, 0x1004, 4);  // localfn: STB_LOCAL|STT_FUNC

    // .rela.dyn (3 x 24-byte Elf64_Rela): r_offset, r_info=(sym<<32)|type,
    // r_addend. Recorded only — relocations are not applied.
    const auto putRela = [&](uint32_t idx, uint64_t rOffset, uint64_t sym,
                             uint32_t type, int64_t addend) {
        const size_t o = relaOff + idx * 24;
        put64(o + 0, rOffset);
        put64(o + 8, (sym << 32) | type);
        put64(o + 16, static_cast<uint64_t>(addend));
    };
    putRela(0, 0x2008, 1, 2, 0);        // R_RISCV_64        -> add (0x1000)
    putRela(1, 0x2010, 0, 3, 0x1050);   // R_RISCV_RELATIVE  -> addend 0x1050
    putRela(2, 0x2018, 3, 5, 0);        // R_RISCV_JUMP_SLOT -> extfn (undef)

    // .shstrtab name offsets: .text=1 .data=7 .bss=13 .symtab=18
    //                        .strtab=26 .rela.dyn=34 .shstrtab=44
    //                        .debug_info=54
    const char* shstr =
        "\0.text\0.data\0.bss\0.symtab\0.strtab\0.rela.dyn\0.shstrtab\0"
        ".debug_info\0";
    for (size_t i = 0; i < 66; ++i)
        bytes[shstrOff + i] = static_cast<uint8_t>(shstr[i]);

    // .debug_info: arbitrary non-alloc PROGBITS payload (the loader does
    // not parse DWARF; sectionBytes() must still slice it by file offset).
    for (size_t i = 0; i < 16; ++i)
        bytes[dbgOff + i] = static_cast<uint8_t>(0xD0 + i);

    // Section headers (Elf64_Shdr): name,type,flags,addr,offset,size,
    // link,info,addralign,entsize.
    const auto putShdr = [&](uint32_t idx, uint32_t name, uint32_t type,
                             uint64_t flags, uint64_t addr, uint64_t offset,
                             uint64_t size, uint32_t link, uint64_t entsize) {
        const size_t o = shoff + idx * 64;
        put32(o + 0, name);
        put32(o + 4, type);
        put64(o + 8, flags);
        put64(o + 16, addr);
        put64(o + 24, offset);
        put64(o + 32, size);
        put32(o + 40, link);
        put32(o + 44, 0);  // sh_info
        put64(o + 48, 8);  // sh_addralign
        put64(o + 56, entsize);
    };
    putShdr(1, 1, 1, 0x6, 0x1000, textOff, 8, 0, 0);       // .text AX
    putShdr(2, 7, 1, 0x3, 0x2000, dataOff, 32, 0, 0);     // .data WA
    putShdr(3, 13, 8, 0x3, 0x2020, 0, 16, 0, 0);          // .bss NOBITS WA
    putShdr(4, 18, 2, 0, 0, symtabOff, 5 * 24, 5, 24);    // .symtab
    putShdr(5, 26, 3, 0, 0, strtabOff, 24, 0, 0);         // .strtab
    putShdr(6, 34, 4, 0, 0, relaOff, 3 * 24, 4, 24);      // .rela.dyn
    putShdr(7, 44, 3, 0, 0, shstrOff, 66, 0, 0);          // .shstrtab
    putShdr(8, 54, 1, 0, 0, dbgOff, 16, 0, 0);           // .debug_info PROGBITS

    const char* path = "dc_test_image64.elf";
    const auto writeFile = [&](const std::vector<uint8_t>& data, size_t len) {
        std::ofstream out(path, std::ios::binary);
        out.write(reinterpret_cast<const char*>(data.data()),
                  static_cast<std::streamsize>(len));
    };
    writeFile(bytes, total);

    auto imgRes = dc::BinaryImage::loadElf64(path);
    CHECK(imgRes.has_value());
    if (!imgRes) {
        std::cerr << "testBinaryImageElf64 load failed: " << imgRes.error
                  << "\n";
        std::remove(path);
        return;
    }
    dc::BinaryImage& img = *imgRes;  // non-const: patch layer mutates

    // Scalar properties.
    CHECK(img.arch() == dc::ArchId::RV64);
    CHECK(img.imageBase() == 0x1000);
    CHECK(img.entry() == 0x1000);
    CHECK(img.entryPoints.size() == 1 && img.entryPoints[0] == 0x1000);

    // Segments: PT_LOAD order preserved, perms from p_flags, memsz >
    // filesz zero-fill on the second.
    CHECK(img.segments.size() == 2);
    if (img.segments.size() == 2) {
        const auto& s0 = img.segments[0];
        CHECK(s0.vaddr == 0x1000 && s0.filesz == 8 && s0.memsz == 8);
        CHECK(dc::hasPerm(s0.perms, dc::Perm::Read));
        CHECK(dc::hasPerm(s0.perms, dc::Perm::Exec));
        CHECK(!dc::hasPerm(s0.perms, dc::Perm::Write));
        const auto& s1 = img.segments[1];
        CHECK(s1.vaddr == 0x2000 && s1.filesz == 32 && s1.memsz == 48);
        CHECK(dc::hasPerm(s1.perms, dc::Perm::Read));
        CHECK(dc::hasPerm(s1.perms, dc::Perm::Write));
        CHECK(!dc::hasPerm(s1.perms, dc::Perm::Exec));
    }

    // view()/readU32 over file-backed and zero-filled bytes.
    auto textView = img.view(0x1000, 8);
    CHECK(textView.has_value() && textView->size() == 8);
    if (textView) {
        CHECK((*textView)[0] == 0x13 && (*textView)[4] == 0x67);
    }
    CHECK(img.readU32(0x2000).value_or(0) == 0x11223344u);
    auto bssView = img.view(0x2028, 8);  // inside memsz tail, past filesz
    CHECK(bssView.has_value() && bssView->size() == 8);
    if (bssView) {
        for (uint8_t b : *bssView) CHECK(b == 0);
    }
    CHECK(!img.view(0x9000, 4).has_value());

    // Permission queries track the PT_LOAD flags.
    CHECK(img.isExecutable(0x1000, 8));
    CHECK(!img.isWritable(0x1000, 8));
    CHECK(img.isWritable(0x2000, 32));
    CHECK(img.isReadable(0x2030 - 1, 1));

    // Sections: names via shstrtab, SHF->Perms, SHT_NOBITS->Nobits.
    const dc::ImageSection* text = img.sectionAt(0x1000);
    CHECK(text && text->name == ".text");
    if (text) {
        CHECK(dc::hasPerm(text->perms, dc::Perm::Exec));
        CHECK(text->fileBacked);
    }
    const dc::ImageSection* data = img.sectionAt(0x2010);
    CHECK(data && data->name == ".data");
    const dc::ImageSection* bss = img.sectionAt(0x2024);
    CHECK(bss && bss->name == ".bss");
    if (bss) {
        CHECK(dc::hasPerm(bss->perms, dc::Perm::Nobits));
        CHECK(!bss->fileBacked);
    }
    CHECK(img.sections.size() == 9);

    // Symbols: add=Function, gvar=Object, localfn=Function (local, still
    // in symbols), extfn=External import.
    const dc::ImageSymbol* add = nullptr;
    const dc::ImageSymbol* gvar = nullptr;
    const dc::ImageSymbol* localfn = nullptr;
    const dc::ImageSymbol* extfn = nullptr;
    for (const auto& s : img.symbols) {
        if (s.name == "add") add = &s;
        if (s.name == "gvar") gvar = &s;
        if (s.name == "localfn") localfn = &s;
        if (s.name == "extfn") extfn = &s;
    }
    CHECK(add && add->kind == dc::SymbolKind::Function && add->value == 0x1000);
    CHECK(gvar && gvar->kind == dc::SymbolKind::Object && gvar->value == 0x2000);
    CHECK(localfn && localfn->kind == dc::SymbolKind::Function &&
          localfn->value == 0x1004);
    CHECK(extfn && extfn->kind == dc::SymbolKind::External);
    CHECK(img.imports.size() == 1 && img.imports[0].name == "extfn");
    // Exports = defined non-local: add + gvar (localfn is STB_LOCAL,
    // extfn is UNDEF).
    CHECK(img.exports.size() == 2);

    // Relocations recorded, not applied: kinds, offsets, addends,
    // resolved targets, symbol names.
    CHECK(img.relocations.size() == 3);
    if (img.relocations.size() == 3) {
        CHECK(img.relocations[0].offset == 0x2008);
        CHECK(img.relocations[0].kind == dc::RelocKind::Absolute64);
        CHECK(img.relocations[0].target == 0x1000);
        CHECK(img.relocations[0].symbol == "add");
        CHECK(img.relocations[1].offset == 0x2010);
        CHECK(img.relocations[1].kind == dc::RelocKind::Relative);
        CHECK(img.relocations[1].addend == 0x1050);
        CHECK(img.relocations[1].target == 0x1050);
        CHECK(img.relocations[2].offset == 0x2018);
        CHECK(img.relocations[2].kind == dc::RelocKind::JumpSlot);
        CHECK(img.relocations[2].symbol == "extfn");
    }
    // Relocation application deferred: .data bytes are the file bytes,
    // not fixup results.
    CHECK(img.readU32(0x2008).value_or(0) == 0);

    // sectionBytes(): file-backed non-alloc .debug_info slices the
    // retained source image; alloc .text does too (fileOffset path);
    // .bss is NOBITS -> view() fallback; unknown names -> nullopt.
    {
        auto dbg = img.sectionBytes(".debug_info");
        CHECK(dbg.has_value() && dbg->size() == 16);
        if (dbg) {
            CHECK((*dbg)[0] == 0xD0 && (*dbg)[15] == 0xDF);
        }
        auto txt = img.sectionBytes(".text");
        CHECK(txt.has_value() && txt->size() == 8 &&
              (*txt)[0] == 0x13 && (*txt)[4] == 0x67);
        auto bssBytes = img.sectionBytes(".bss");
        CHECK(bssBytes.has_value() && bssBytes->size() == 16);
        if (bssBytes) {
            for (uint8_t b : *bssBytes) CHECK(b == 0);
        }
        CHECK(!img.sectionBytes(".nonexistent").has_value());
    }

    // Hashing is deterministic across loads of the same file.
    CHECK(img.sha256().size() == 64);
    writeFile(bytes, total);
    auto img2 = dc::BinaryImage::loadElf64(path);
    CHECK(img2.has_value());
    if (img2) {
        CHECK(img2->sha256() == img.sha256());
        CHECK(img2->fingerprint() == img.fingerprint());
    }

    // Patch layer works on ELF64-backed segments.
    const uint8_t patchWord[4] = {0x44, 0x33, 0x22, 0x11};
    auto orig = img.patchBytes(0x2004, std::span<const uint8_t>(patchWord, 4));
    CHECK(orig.has_value());
    if (orig) CHECK(img.restoreBytes(0x2004, *orig));
    CHECK(img.readU32(0x2004).value_or(0) == 0);

    // Format dispatcher: EI_CLASS=2 routes to the ELF64 loader.
    auto viaLoad = dc::BinaryImage::load(path);
    CHECK(viaLoad.has_value());
    if (viaLoad) CHECK(viaLoad->arch() == dc::ArchId::RV64);

    // ---- robustness: malformed inputs fail cleanly, never crash ----
    // Truncations at every structural boundary must produce a Result
    // failure (or, where the truncated prefix still forms a valid image,
    // are simply not exercised — all cuts below precede the section
    // table tail or cut inside required tables).
    const size_t cuts[] = {16, 63, 100, textOff, textOff + 4, dataOff + 8,
                           strtabOff + 4, symtabOff + 10, relaOff + 20,
                           shoff, shoff + 300, total - 1};
    for (size_t cut : cuts) {
        writeFile(bytes, cut);
        auto bad = dc::BinaryImage::loadElf64(path);
        CHECK(!bad.has_value());
    }

    // Header mutations: wrong class, wrong endianness, wrong machine.
    {
        std::vector<uint8_t> m = bytes;
        m[4] = 1;  // EI_CLASS=ELFCLASS32 -> loadElf64 must refuse
        writeFile(m, total);
        CHECK(!dc::BinaryImage::loadElf64(path).has_value());
        m = bytes;
        m[5] = 2;  // ELFDATA2MSB -> big-endian unsupported
        writeFile(m, total);
        CHECK(!dc::BinaryImage::loadElf64(path).has_value());
        m = bytes;
        m[18] = 8;  // e_machine low byte -> EM_MIPS (unsupported)
        writeFile(m, total);
        CHECK(!dc::BinaryImage::loadElf64(path).has_value());
    }

    // Machine -> arch mapping: the same ELF64 container loads as X64 /
    // AARCH64 when e_machine is EM_X86_64 / EM_AARCH64 (the .text bytes
    // are RISC-V encodings — the loader is arch-agnostic until decode).
    for (const auto& [machine, want] :
         {std::pair<uint16_t, dc::ArchId>{62, dc::ArchId::X64},
          {183, dc::ArchId::AARCH64}}) {
        std::vector<uint8_t> m = bytes;
        m[18] = static_cast<uint8_t>(machine);
        m[19] = static_cast<uint8_t>(machine >> 8);
        writeFile(m, total);
        auto res = dc::BinaryImage::loadElf64(path);
        CHECK(res.has_value());
        if (res) CHECK(res->arch() == want);
    }
    // Relocation kinds are per-machine: the same r_info type numbers map
    // differently under EM_X86_64 (2=PC32, 3=GOT32, 5=COPY->Other).
    {
        std::vector<uint8_t> m = bytes;
        m[18] = 62;  // EM_X86_64
        writeFile(m, total);
        auto res = dc::BinaryImage::loadElf64(path);
        CHECK(res.has_value());
        if (res && res->relocations.size() == 3) {
            CHECK(res->relocations[0].kind == dc::RelocKind::PCRelative32);
            CHECK(res->relocations[1].kind == dc::RelocKind::PCRelative32);
            CHECK(res->relocations[2].kind == dc::RelocKind::Other);
        }
    }

    // Hostile sizes: oversized p_memsz trips the segment-byte cap, and
    // p_filesz beyond EOF fails the file-range check.
    {
        std::vector<uint8_t> m = bytes;
        const size_t p = 64 + 56;  // phdr 1
        for (int i = 0; i < 8; ++i)
            m[p + 40 + i] = static_cast<uint8_t>(
                (1ull << 32) >> (8 * i));  // memsz = 4 GiB > 1 GiB cap
        writeFile(m, total);
        CHECK(!dc::BinaryImage::loadElf64(path).has_value());
        m = bytes;
        for (int i = 0; i < 8; ++i)
            m[64 + 32 + i] = static_cast<uint8_t>(0x10000ull >> (8 * i));
        // phdr 0 filesz = 0x10000 >> file size -> out of bounds
        writeFile(m, total);
        CHECK(!dc::BinaryImage::loadElf64(path).has_value());
    }

    // Dispatcher rejects non-ELF input.
    {
        std::vector<uint8_t> junk = {'n', 'o', 't', ' ', 'e', 'l', 'f'};
        writeFile(junk, junk.size());
        CHECK(!dc::BinaryImage::load(path).has_value());
    }
    std::remove(path);
}

void testBinaryImageFirmware() {
    // Phase 1 WS1: Intel HEX, Motorola S-Record, and raw-binary loaders.
    // All inputs are synthesized in-code (no fixtures).
    const auto writeText = [](const char* path, const std::string& s) {
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        out << s;
    };
    const auto writeBin = [](const char* path,
                             const std::vector<uint8_t>& v) {
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        out.write(reinterpret_cast<const char*>(v.data()),
                  static_cast<std::streamsize>(v.size()));
    };

    // Intel HEX record builder: count = DATA bytes only; checksum makes
    // the sum of every record byte (count..checksum) == 0 mod 256.
    const auto ihexRec = [](uint8_t type, uint16_t addr,
                            const std::vector<uint8_t>& data) {
        std::vector<uint8_t> r;
        r.push_back(static_cast<uint8_t>(data.size()));
        r.push_back(static_cast<uint8_t>(addr >> 8));
        r.push_back(static_cast<uint8_t>(addr & 0xff));
        r.push_back(type);
        r.insert(r.end(), data.begin(), data.end());
        uint32_t sum = 0;
        for (uint8_t b : r) sum += b;
        r.push_back(static_cast<uint8_t>((0x100 - (sum & 0xff)) & 0xff));
        std::string s = ":";
        static constexpr char kHex[] = "0123456789ABCDEF";
        for (uint8_t b : r) {
            s.push_back(kHex[b >> 4]);
            s.push_back(kHex[b & 0xf]);
        }
        s.push_back('\n');
        return s;
    };
    // S-Record builder: count = addr + data + checksum bytes (excludes
    // the count byte itself); same complement checksum rule.
    const auto srecRec = [](char type, const std::vector<uint8_t>& addr,
                            const std::vector<uint8_t>& data) {
        std::vector<uint8_t> body = addr;
        body.insert(body.end(), data.begin(), data.end());
        const uint8_t count = static_cast<uint8_t>(body.size() + 1);
        uint32_t sum = count;
        for (uint8_t b : body) sum += b;
        body.push_back(static_cast<uint8_t>((0x100 - (sum & 0xff)) & 0xff));
        std::string s = "S";
        s.push_back(type);
        static constexpr char kHex[] = "0123456789ABCDEF";
        auto emit = [&](uint8_t b) {
            s.push_back(kHex[b >> 4]);
            s.push_back(kHex[b & 0xf]);
        };
        emit(count);
        for (uint8_t b : body) emit(b);
        s.push_back('\n');
        return s;
    };

    // ---- Intel HEX: ext-linear base + data + start-linear entry ----
    {
        const char* path = "dc_test_fw.hex";
        std::string text;
        text += ihexRec(0x04, 0x0800, {0x08, 0x00});   // base 0x08000000
        text += ihexRec(0x00, 0x0000, {0x01, 0x02, 0x03, 0x04});
        text += ihexRec(0x00, 0x0004, {0x05, 0x06});
        text += ihexRec(0x05, 0, {0x08, 0x00, 0x00, 0x00});  // entry
        text += ":00000001FF\n";
        writeText(path, text);

        auto res = dc::BinaryImage::loadIntelHex(path);
        CHECK(res.has_value());
        if (res) {
            const dc::BinaryImage& img = *res;
            CHECK(img.arch() == dc::ArchId::RV32);
            CHECK(img.imageBase() == 0x08000000);
            CHECK(img.entry() == 0x08000000);
            CHECK(img.segments.size() == 1);
            if (img.segments.size() == 1) {
                CHECK(img.segments[0].vaddr == 0x08000000);
                CHECK(img.segments[0].memsz == 6);
                CHECK(dc::hasPerm(img.segments[0].perms, dc::Perm::Read));
                CHECK(dc::hasPerm(img.segments[0].perms, dc::Perm::Exec));
                CHECK(!dc::hasPerm(img.segments[0].perms, dc::Perm::Write));
            }
            auto v = img.view(0x08000000, 6);
            CHECK(v.has_value());
            if (v) {
                CHECK((*v)[0] == 0x01 && (*v)[5] == 0x06);
            }
            CHECK(img.sections.size() == 1);
            if (!img.sections.empty()) {
                CHECK(img.sections[0].name == ".text");
                CHECK(img.sections[0].addr == 0x08000000);
            }
        }
        // Dispatcher routes ':' files to the IHex loader.
        auto viaLoad = dc::BinaryImage::load(path);
        CHECK(viaLoad.has_value());
        if (viaLoad) CHECK(viaLoad->entry() == 0x08000000);
        std::remove(path);
    }

    // ---- Intel HEX: gap -> two segments; overlap -> later wins ----
    {
        const char* path = "dc_test_fw_gap.hex";
        std::string text;
        text += ihexRec(0x04, 0x0800, {0x08, 0x00});
        text += ihexRec(0x00, 0x0000, {0xAA, 0xBB});
        text += ihexRec(0x00, 0x0100, {0xCC, 0xDD});   // 256-byte gap
        // Overlapping record at 0x08000001: last write wins -> 0xEE.
        text += ihexRec(0x00, 0x0001, {0xEE});
        text += ":00000001FF\n";
        writeText(path, text);

        auto res = dc::BinaryImage::loadIntelHex(path);
        CHECK(res.has_value());
        if (res) {
            CHECK(res->segments.size() == 2);
            if (res->segments.size() == 2) {
                CHECK(res->segments[0].vaddr == 0x08000000);
                CHECK(res->segments[0].memsz == 2);
                CHECK(res->segments[1].vaddr == 0x08000100);
                CHECK(res->segments[1].memsz == 2);
            }
            auto v0 = res->view(0x08000000, 2);
            CHECK(v0.has_value());
            if (v0) {
                CHECK((*v0)[0] == 0xAA && (*v0)[1] == 0xEE);
            }
            auto v1 = res->view(0x08000100, 2);
            CHECK(v1.has_value());
            if (v1) CHECK((*v1)[0] == 0xCC && (*v1)[1] == 0xDD);
            // No entry record -> entry() is 0.
            CHECK(res->entry() == 0);
            // Per-segment sections: ".text" then ".data1".
            CHECK(res->sections.size() == 2);
            if (res->sections.size() == 2) {
                CHECK(res->sections[0].name == ".text");
                CHECK(res->sections[1].name == ".data1");
            }
        }
        std::remove(path);
    }

    // ---- Intel HEX: extended segment address (type 02) ----
    {
        const char* path = "dc_test_fw_seg.hex";
        std::string text;
        text += ihexRec(0x02, 0x0000, {0x12, 0x34});  // base = 0x1234<<4
        text += ihexRec(0x00, 0x0005, {0x7F});
        text += ":00000001FF\n";
        writeText(path, text);
        auto res = dc::BinaryImage::loadIntelHex(path);
        CHECK(res.has_value());
        if (res) {
            CHECK(res->imageBase() == 0x12345);
            auto v = res->view(0x12345, 1);
            CHECK(v.has_value());
            if (v) CHECK((*v)[0] == 0x7F);
        }
        std::remove(path);
    }

    // ---- Intel HEX robustness ----
    {
        const char* path = "dc_test_fw_bad.hex";
        // Bad checksum: flip a data byte without fixing the checksum.
        writeText(path, ":0400000001020304FB\n:00000001FF\n");
        CHECK(!dc::BinaryImage::loadIntelHex(path).has_value());
        // Odd hex digit count.
        writeText(path, ":0400000001020\n");
        CHECK(!dc::BinaryImage::loadIntelHex(path).has_value());
        // Byte count mismatch (claims 5 data bytes, record has 4).
        writeText(path, ":050000000102030400\n");
        CHECK(!dc::BinaryImage::loadIntelHex(path).has_value());
        // Non-hex garbage.
        writeText(path, ":04000000ZZZZ0000\n");
        CHECK(!dc::BinaryImage::loadIntelHex(path).has_value());
        // No data records (EOF only).
        writeText(path, ":00000001FF\n");
        auto r = dc::BinaryImage::loadIntelHex(path);
        CHECK(!r.has_value());
        if (!r) CHECK(r.error.find("no data records") != std::string::npos);
        // Empty file.
        writeText(path, "");
        CHECK(!dc::BinaryImage::loadIntelHex(path).has_value());
        // Unsupported record type (checksum valid so the type check is hit).
        writeText(path, ":00000006FA\n");
        CHECK(!dc::BinaryImage::loadIntelHex(path).has_value());
        std::remove(path);
    }

    // ---- Motorola S-Record: S0 header + S3 data + gap + S9 entry ----
    {
        const char* path = "dc_test_fw.srec";
        std::string text;
        const std::vector<uint8_t> a0 = {0x08, 0x00, 0x00, 0x00};
        text += srecRec('0', {0x00, 0x00}, {'H', 'D', 'R'});
        text += srecRec('3', a0, {0x11, 0x22, 0x33});
        const std::vector<uint8_t> a1 = {0x08, 0x00, 0x10, 0x00};
        text += srecRec('3', a1, {0x44});
        // S9: 4-byte entry + 2-byte record count.
        {
            std::vector<uint8_t> body = a0;
            body.push_back(0x00);
            body.push_back(0x03);
            const uint8_t count = static_cast<uint8_t>(body.size() + 1);
            uint32_t sum = count;
            for (uint8_t b : body) sum += b;
            body.push_back(
                static_cast<uint8_t>((0x100 - (sum & 0xff)) & 0xff));
            text += "S9";
            static constexpr char kHex[] = "0123456789ABCDEF";
            auto emit = [&](uint8_t b) {
                text.push_back(kHex[b >> 4]);
                text.push_back(kHex[b & 0xf]);
            };
            emit(count);
            for (uint8_t b : body) emit(b);
        }
        text += "\n";
        writeText(path, text);

        auto res = dc::BinaryImage::loadSRecord(path);
        CHECK(res.has_value());
        if (res) {
            const dc::BinaryImage& img = *res;
            CHECK(img.arch() == dc::ArchId::RV32);
            CHECK(img.imageBase() == 0x08000000);
            CHECK(img.entry() == 0x08000000);
            CHECK(img.segments.size() == 2);
            if (img.segments.size() == 2) {
                CHECK(img.segments[0].vaddr == 0x08000000);
                CHECK(img.segments[0].memsz == 3);
                CHECK(img.segments[1].vaddr == 0x08001000);
                CHECK(img.segments[1].memsz == 1);
            }
            auto v0 = img.view(0x08000000, 3);
            CHECK(v0.has_value());
            if (v0) {
                CHECK((*v0)[0] == 0x11 && (*v0)[2] == 0x33);
            }
            auto v1 = img.view(0x08001000, 1);
            CHECK(v1.has_value());
            if (v1) CHECK((*v1)[0] == 0x44);
        }
        // Dispatcher routes 'S' files to the S-Record loader.
        auto viaLoad = dc::BinaryImage::load(path);
        CHECK(viaLoad.has_value());
        if (viaLoad) CHECK(viaLoad->entry() == 0x08000000);
        std::remove(path);
    }

    // ---- Motorola S-Record: 16/24-bit records + robustness ----
    {
        const char* path = "dc_test_fw16.srec";
        std::string text;
        text += srecRec('1', {0x00, 0x10}, {0x01, 0x02});   // 16-bit addr
        text += srecRec('2', {0x01, 0x00, 0x20}, {0x03});   // 24-bit addr
        text += "\n";
        writeText(path, text);
        auto res = dc::BinaryImage::loadSRecord(path);
        CHECK(res.has_value());
        if (res) {
            CHECK(res->segments.size() == 2);
            if (res->segments.size() == 2) {
                CHECK(res->segments[0].vaddr == 0x0010);
                CHECK(res->segments[1].vaddr == 0x010020);
            }
            // No entry record -> entry() is 0.
            CHECK(res->entry() == 0);
        }
        std::remove(path);

        // Bad checksum (well-formed S1 record, wrong checksum byte).
        writeText(path, "S1070000AABBCCDD00\n");
        CHECK(!dc::BinaryImage::loadSRecord(path).has_value());
        // Non-S line.
        writeText(path, "hello world\n");
        CHECK(!dc::BinaryImage::loadSRecord(path).has_value());
        // Unsupported record type 'X' (non-hex type char).
        writeText(path, "SX23000011223344\n");
        CHECK(!dc::BinaryImage::loadSRecord(path).has_value());
        // Count/length mismatch.
        writeText(path, "S10700001122\n");
        CHECK(!dc::BinaryImage::loadSRecord(path).has_value());
        // Empty file.
        writeText(path, "");
        CHECK(!dc::BinaryImage::loadSRecord(path).has_value());
        // Valid record but no data (S0 header only) -> error.
        writeText(path, srecRec('0', {0x00, 0x00}, {'H'}) + "\n");
        CHECK(!dc::BinaryImage::loadSRecord(path).has_value());
        std::remove(path);
    }

    // ---- Raw binary loader ----
    {
        const char* path = "dc_test_fw.bin";
        writeBin(path, {0x01, 0x02, 0x03, 0x04, 0x05});
        dc::RawImageOptions opts;
        opts.base = 0x8000;
        auto res = dc::BinaryImage::loadRawImage(path, opts);
        CHECK(res.has_value());
        if (res) {
            const dc::BinaryImage& img = *res;
            CHECK(img.arch() == dc::ArchId::RV32);
            CHECK(img.imageBase() == 0x8000);
            CHECK(img.entry() == 0x8000);   // defaults to base
            CHECK(img.segments.size() == 1);
            if (img.segments.size() == 1) {
                CHECK(img.segments[0].vaddr == 0x8000);
                CHECK(img.segments[0].memsz == 5);
                CHECK(img.segments[0].filesz == 5);
                CHECK(dc::hasPerm(img.segments[0].perms, dc::Perm::Read));
                CHECK(dc::hasPerm(img.segments[0].perms, dc::Perm::Exec));
                CHECK(!dc::hasPerm(img.segments[0].perms, dc::Perm::Write));
            }
            auto v = img.view(0x8000, 5);
            CHECK(v.has_value());
            if (v) CHECK((*v)[4] == 0x05);
            CHECK(!img.sections.empty());
            if (!img.sections.empty()) CHECK(img.sections[0].name == ".text");
        }

        // Entry override + arch hint.
        opts.entry = 0x8002;
        opts.arch = dc::ArchId::RV64;
        auto res2 = dc::BinaryImage::loadRawImage(path, opts);
        CHECK(res2.has_value());
        if (res2) {
            CHECK(res2->entry() == 0x8002);
            CHECK(res2->arch() == dc::ArchId::RV64);
        }

        // Big-endian: each 32-bit word is byte-reversed on load so the
        // stored image reads as little-endian words.
        writeBin(path, {0x01, 0x02, 0x03, 0x04, 0xAA});
        dc::RawImageOptions be;
        be.base = 0x1000;
        be.endian = dc::ImageEndian::Big;
        auto res3 = dc::BinaryImage::loadRawImage(path, be);
        CHECK(res3.has_value());
        if (res3) {
            // BE word 0x01020304 -> stored LE bytes {4,3,2,1} -> readU32
            // returns the original BE value 0x01020304.
            CHECK(res3->readU32(0x1000).value_or(0) == 0x01020304u);
            auto v = res3->view(0x1004, 1);   // partial-word tail verbatim
            CHECK(v.has_value());
            if (v) CHECK((*v)[0] == 0xAA);
        }

        // Empty raw file -> error.
        writeBin(path, {});
        CHECK(!dc::BinaryImage::loadRawImage(path, opts).has_value());
        std::remove(path);
    }

    // ---- Dispatcher: bare binary is rejected with guidance ----
    {
        const char* path = "dc_test_fw_raw.bin";
        writeBin(path, {0x13, 0x05, 0xA0, 0x02});  // looks like code bytes
        auto res = dc::BinaryImage::load(path);
        CHECK(!res.has_value());
        if (!res) {
            CHECK(res.error.find("loadRawImage") != std::string::npos ||
                  res.error.find("--raw") != std::string::npos);
        }
        std::remove(path);
    }
}

void testBinaryImagePe() {
    // Phase 1 WS1: PE32/PE32+ loader. All inputs are synthesized in-code
    // (no PE fixtures or toolchain guaranteed). The main fixture is a
    // PE32+ (x64) image exercising sections, entry, exports, imports and
    // base relocations end to end; a second minimal PE32 (i386) image
    // pins the 32-bit optional-header layout and X86 arch mapping.
    const auto writeBin = [](const char* path,
                             const std::vector<uint8_t>& v) {
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        out.write(reinterpret_cast<const char*>(v.data()),
                  static_cast<std::streamsize>(v.size()));
    };

    // ---- PE32+ (x64) fixture ----
    // Layout: DOS hdr(0x80) | PE sig+COFF+opt(0xF0)+sectbl -> 0x1D8
    //         pad to 0x200 | .text raw 0x200 @0x200 | .data raw 0x400 @0x400
    // .data holds: export dir @RVA 0x2000, import dir @0x2100,
    //              reloc block @0x2200 (all inside the 0x400 raw span).
    {
        std::vector<uint8_t> b(0x800, 0);
        const auto put16 = [&](size_t o, uint16_t v) {
            b[o] = static_cast<uint8_t>(v);
            b[o + 1] = static_cast<uint8_t>(v >> 8);
        };
        const auto put32 = [&](size_t o, uint32_t v) {
            for (int i = 0; i < 4; ++i)
                b[o + i] = static_cast<uint8_t>(v >> (8 * i));
        };
        const auto put64 = [&](size_t o, uint64_t v) {
            for (int i = 0; i < 8; ++i)
                b[o + i] = static_cast<uint8_t>(v >> (8 * i));
        };
        const auto putStr = [&](size_t o, const char* s) {
            for (size_t i = 0; s[i]; ++i)
                b[o + i] = static_cast<uint8_t>(s[i]);
            b[o + std::strlen(s)] = 0;
        };

        // DOS header: 'MZ' + e_lfanew -> 0x80.
        b[0] = 'M'; b[1] = 'Z';
        put32(0x3c, 0x80);
        // PE signature + COFF header @0x84.
        b[0x80] = 'P'; b[0x81] = 'E'; b[0x82] = 0; b[0x83] = 0;
        put16(0x84, 0x8664);   // Machine = AMD64
        put16(0x86, 2);        // NumberOfSections
        put16(0x94, 0xF0);     // SizeOfOptionalHeader (PE32+ = 240)
        put16(0x96, 0x0002);   // Characteristics: EXECUTABLE_IMAGE

        // Optional header @0x98 (PE32+).
        const size_t oh = 0x98;
        put16(oh + 0, 0x20b);              // Magic PE32+
        put32(oh + 16, 0x1000);            // AddressOfEntryPoint (RVA)
        put64(oh + 24, 0x140000000ull);    // ImageBase
        put32(oh + 32, 0x1000);            // SectionAlignment
        put32(oh + 36, 0x200);             // FileAlignment
        put32(oh + 56, 0x3000);            // SizeOfImage
        put32(oh + 60, 0x200);             // SizeOfHeaders
        put32(oh + 108, 16);               // NumberOfRvaAndSizes
        const size_t dd = oh + 112;        // DataDirectory[0]
        put32(dd + 0 * 8, 0x2000);         // [0] export -> .data+0x00
        put32(dd + 0 * 8 + 4, 40);
        put32(dd + 1 * 8, 0x2100);         // [1] import -> .data+0x100
        put32(dd + 1 * 8 + 4, 40);
        put32(dd + 5 * 8, 0x2200);         // [5] reloc  -> .data+0x200
        put32(dd + 5 * 8 + 4, 14);
        put32(dd + 13 * 8, 0x2300);        // [13] delay-import
        put32(dd + 13 * 8 + 4, 32);

        // Section table @0x188 (2 x 40 bytes).
        const size_t st = 0x188;
        // .text: vsize 0x10, RVA 0x1000, raw 0x200 @0x200, RX+code.
        std::memcpy(&b[st], ".text", 6);
        put32(st + 8, 0x10);               // VirtualSize
        put32(st + 12, 0x1000);            // VirtualAddress (RVA)
        put32(st + 16, 0x200);             // SizeOfRawData
        put32(st + 20, 0x200);             // PointerToRawData
        put32(st + 36, 0x60000020);        // CNT_CODE|MEM_EXECUTE|MEM_READ
        // .data: vsize/raw 0x400, RVA 0x2000, raw 0x400 @0x400, RW+init.
        std::memcpy(&b[st + 40], ".data", 6);
        put32(st + 40 + 8, 0x400);
        put32(st + 40 + 12, 0x2000);
        put32(st + 40 + 16, 0x400);
        put32(st + 40 + 20, 0x400);
        put32(st + 40 + 36, 0xC0000040);   // CNT_INIT_DATA|MEM_READ|MEM_WRITE

        // .text raw: a lone `ret` (0xC3) as recognizable content.
        b[0x200] = 0xC3;

        // .data raw @0x400 == RVA 0x2000 (delta = file - rva = -0x1C00).
        const auto dataOff = [](uint32_t rva) { return 0x400 + (rva - 0x2000); };
        // Export directory @RVA 0x2000: one name "myfunc" -> funcs[0]=0x1000.
        put32(dataOff(0x2000) + 12, 0x2060);  // Name -> "test.dll"
        put32(dataOff(0x2000) + 16, 1);       // Base
        put32(dataOff(0x2000) + 20, 1);       // NumberOfFunctions
        put32(dataOff(0x2000) + 24, 1);       // NumberOfNames
        put32(dataOff(0x2000) + 28, 0x2070);  // AddressOfFunctions
        put32(dataOff(0x2000) + 32, 0x2074);  // AddressOfNames
        put32(dataOff(0x2000) + 36, 0x2078);  // AddressOfNameOrdinals
        put32(dataOff(0x2070), 0x1000);       // funcs[0] -> .text entry
        put32(dataOff(0x2074), 0x2068);       // names[0] -> "myfunc"
        put16(dataOff(0x2078), 0);            // ords[0] = 0
        putStr(dataOff(0x2060), "test.dll");
        putStr(dataOff(0x2068), "myfunc");

        // Import directory @RVA 0x2100: one descriptor for KERNEL32.dll.
        put32(dataOff(0x2100) + 0, 0x2140);   // OriginalFirstThunk (ILT)
        put32(dataOff(0x2100) + 12, 0x2160);  // Name -> "KERNEL32.dll"
        put32(dataOff(0x2100) + 16, 0x2150);  // FirstThunk (IAT)
        // ILT @0x2140 / IAT @0x2150: one thunk -> hint/name @0x2180, then 0.
        put64(dataOff(0x2140), 0x2180);
        put64(dataOff(0x2148), 0);
        put64(dataOff(0x2150), 0x2180);
        put64(dataOff(0x2158), 0);
        putStr(dataOff(0x2160), "KERNEL32.dll");
        put16(dataOff(0x2180), 0);            // hint
        putStr(dataOff(0x2182), "ExitProcess");

        // Base relocation block @RVA 0x2200: PageRVA 0x2000, 3 entries
        // (DIR64@+0x10, HIGHLOW@+0x08, ABSOLUTE padding@+0x20).
        put32(dataOff(0x2200), 0x2000);       // PageRVA
        put32(dataOff(0x2200) + 4, 14);       // BlockSize = 8 + 3*2
        put16(dataOff(0x2200) + 8, (10u << 12) | 0x10);  // DIR64
        put16(dataOff(0x2200) + 10, (3u << 12) | 0x08);  // HIGHLOW
        put16(dataOff(0x2200) + 12, (0u << 12) | 0x20);  // ABSOLUTE (skip)

        // Delay-import descriptor @RVA 0x2300 (ImgDelayDescr, 32 bytes):
        // grAttrs=1 (RVA fields), name -> "ntdll.dll", pINT -> 0x2350,
        // pIAT -> 0x2360.
        put32(dataOff(0x2300) + 0, 1);        // grAttrs: dlattrRva
        put32(dataOff(0x2300) + 4, 0x2340);   // szName
        put32(dataOff(0x2300) + 12, 0x2360);  // pIAT
        put32(dataOff(0x2300) + 16, 0x2350);  // pINT
        // INT @0x2350 / delay-IAT @0x2360: one thunk -> hint/name
        // @0x2380, then 0.
        put64(dataOff(0x2350), 0x2380);
        put64(dataOff(0x2358), 0);
        put64(dataOff(0x2360), 0x2380);
        put64(dataOff(0x2368), 0);
        putStr(dataOff(0x2340), "ntdll.dll");
        put16(dataOff(0x2380), 0);            // hint
        putStr(dataOff(0x2382), "NtDelayExecution");

        const char* path = "dc_test_pe64.exe";
        writeBin(path, b);

        auto res = dc::BinaryImage::loadPe(path);
        CHECK(res.has_value());
        if (!res) {
            std::cerr << "testBinaryImagePe load failed: " << res.error
                      << "\n";
            std::remove(path);
            return;
        }
        const dc::BinaryImage& img = *res;

        // Scalars.
        CHECK(img.arch() == dc::ArchId::X64);
        CHECK(img.imageBase() == 0x140000000ull);
        CHECK(img.entry() == 0x140001000ull);
        CHECK(img.entryPoints.size() == 1);

        // Segments: one per section, ImageBase+RVA, perms from MEM_*.
        CHECK(img.segments.size() == 2);
        if (img.segments.size() == 2) {
            const auto& t = img.segments[0];
            CHECK(t.vaddr == 0x140001000ull);
            CHECK(t.memsz == 0x200 && t.filesz == 0x200);
            CHECK(dc::hasPerm(t.perms, dc::Perm::Read));
            CHECK(dc::hasPerm(t.perms, dc::Perm::Exec));
            CHECK(!dc::hasPerm(t.perms, dc::Perm::Write));
            const auto& d = img.segments[1];
            CHECK(d.vaddr == 0x140002000ull);
            CHECK(d.memsz == 0x400 && d.filesz == 0x400);
            CHECK(dc::hasPerm(d.perms, dc::Perm::Read));
            CHECK(dc::hasPerm(d.perms, dc::Perm::Write));
            CHECK(!dc::hasPerm(d.perms, dc::Perm::Exec));
        }
        // Section bytes readable; .text holds the 0xC3 byte.
        auto tv = img.view(0x140001000ull, 1);
        CHECK(tv.has_value());
        if (tv) CHECK((*tv)[0] == 0xC3);
        CHECK(img.isExecutable(0x140001000ull, 4));
        CHECK(img.isWritable(0x140002000ull, 4));

        // Sections keep PE names/perms.
        const dc::ImageSection* text = img.sectionAt(0x140001000ull);
        CHECK(text && text->name == ".text");
        if (text) CHECK(dc::hasPerm(text->perms, dc::Perm::Exec));
        const dc::ImageSection* data = img.sectionAt(0x140002100ull);
        CHECK(data && data->name == ".data");
        if (data) CHECK(data->fileBacked);

        // Export: "myfunc" -> imageBase+0x1000, Function kind (.text exec).
        CHECK(img.exports.size() == 1);
        if (!img.exports.empty()) {
            CHECK(img.exports[0].name == "myfunc");
            CHECK(img.exports[0].value == 0x140001000ull);
            CHECK(img.exports[0].kind == dc::SymbolKind::Function);
        }
        bool symMyfunc = false;
        for (const auto& s : img.symbols) {
            if (s.name == "myfunc") {
                symMyfunc = true;
                CHECK(s.value == 0x140001000ull);
            }
        }
        CHECK(symMyfunc);

        // Imports: KERNEL32.dll!ExitProcess (dir 1) and
        // ntdll.dll!NtDelayExecution (dir 13 delay-import) as
        // "dll.func" Externals; External symbols carry no address.
        CHECK(img.imports.size() == 2);
        bool impExit = false, impDelay = false;
        for (const auto& s : img.imports) {
            if (s.name == "KERNEL32.dll.ExitProcess" &&
                s.kind == dc::SymbolKind::External && s.value == 0)
                impExit = true;
            if (s.name == "ntdll.dll.NtDelayExecution" &&
                s.kind == dc::SymbolKind::External && s.value == 0)
                impDelay = true;
        }
        CHECK(impExit);
        CHECK(impDelay);
        for (const auto& s : img.symbols) {
            if (s.name == "KERNEL32.dll.ExitProcess" &&
                s.kind == dc::SymbolKind::External)
                impExit = true;  // also present in symbols[]
            if (s.name == "ntdll.dll.NtDelayExecution" &&
                s.kind == dc::SymbolKind::External)
                impDelay = true;
        }
        CHECK(impExit);
        CHECK(impDelay);

        // Relocations recorded, not applied. Import walks emit a
        // JumpSlot per IAT slot first (imageBase + FirstThunk), then
        // the base-relocation directory: DIR64 + HIGHLOW kept,
        // ABSOLUTE padding skipped; offsets are preferred-base VMAs.
        CHECK(img.relocations.size() == 4);
        if (img.relocations.size() == 4) {
            CHECK(img.relocations[0].offset == 0x140002150ull);
            CHECK(img.relocations[0].kind == dc::RelocKind::JumpSlot);
            CHECK(img.relocations[0].symbol ==
                  "KERNEL32.dll.ExitProcess");
            CHECK(img.relocations[1].offset == 0x140002360ull);
            CHECK(img.relocations[1].kind == dc::RelocKind::JumpSlot);
            CHECK(img.relocations[1].symbol ==
                  "ntdll.dll.NtDelayExecution");
            CHECK(img.relocations[2].offset == 0x140002010ull);
            CHECK(img.relocations[2].kind == dc::RelocKind::Absolute64);
            CHECK(img.relocations[3].offset == 0x140002008ull);
            CHECK(img.relocations[3].kind == dc::RelocKind::Absolute32);
        }

        // Dispatcher routes 'MZ' to the PE loader.
        auto viaLoad = dc::BinaryImage::load(path);
        CHECK(viaLoad.has_value());
        if (viaLoad) {
            CHECK(viaLoad->arch() == dc::ArchId::X64);
            CHECK(viaLoad->entry() == 0x140001000ull);
        }

        // ---- malformed inputs fail cleanly ----
        const std::vector<uint8_t> good = b;  // pristine copy for mutants
        // Not MZ at all.
        {
            std::vector<uint8_t> junk = {'n', 'o', 't', 'p', 'e'};
            writeBin("dc_test_pe_bad.exe", junk);
            CHECK(!dc::BinaryImage::loadPe("dc_test_pe_bad.exe")
                       .has_value());
            std::remove("dc_test_pe_bad.exe");
        }
        // MZ but e_lfanew out of bounds.
        {
            b = good;
            put32(0x3c, 0xfffff000u);
            writeBin("dc_test_pe_bad.exe", b);
            CHECK(!dc::BinaryImage::loadPe("dc_test_pe_bad.exe")
                       .has_value());
            std::remove("dc_test_pe_bad.exe");
        }
        // Truncations at structural boundaries.
        const size_t cuts[] = {0x10, 0x80, 0x98, 0x188, 0x1d8, 0x500};
        for (size_t cut : cuts) {
            writeBin("dc_test_pe_bad.exe",
                     std::vector<uint8_t>(good.begin(),
                                          good.begin() + cut));
            CHECK(!dc::BinaryImage::loadPe("dc_test_pe_bad.exe")
                       .has_value());
        }
        std::remove("dc_test_pe_bad.exe");

        // Mutations: bad opt magic, bad section count, bad import name
        // RVA, oversized reloc block.
        {
            b = good;
            put16(0x98, 0x107);  // neither PE32 nor PE32+
            writeBin("dc_test_pe_bad.exe", b);
            CHECK(!dc::BinaryImage::loadPe("dc_test_pe_bad.exe")
                       .has_value());

            b = good;
            put16(0x86, 0);      // zero sections
            writeBin("dc_test_pe_bad.exe", b);
            CHECK(!dc::BinaryImage::loadPe("dc_test_pe_bad.exe")
                       .has_value());

            b = good;
            put32(dataOff(0x2100) + 12, 0xfffff000u);  // name RVA wild
            writeBin("dc_test_pe_bad.exe", b);
            CHECK(!dc::BinaryImage::loadPe("dc_test_pe_bad.exe")
                       .has_value());

            b = good;
            put32(dd + 5 * 8 + 4, 4);   // reloc dir size < block header
            writeBin("dc_test_pe_bad.exe", b);
            CHECK(!dc::BinaryImage::loadPe("dc_test_pe_bad.exe")
                       .has_value());
            std::remove("dc_test_pe_bad.exe");
        }
        // A wild delay-import directory RVA is skipped gracefully
        // (best-effort metadata) — the load still succeeds with only
        // the regular KERNEL32 import.
        {
            b = good;
            put32(dd + 13 * 8, 0xfffff000u);
            writeBin("dc_test_pe_bad.exe", b);
            auto r = dc::BinaryImage::loadPe("dc_test_pe_bad.exe");
            CHECK(r.has_value());
            if (r) {
                CHECK(r->imports.size() == 1);
                CHECK(r->imports[0].name ==
                      "KERNEL32.dll.ExitProcess");
            }
            std::remove("dc_test_pe_bad.exe");
        }
        b = good;
        std::remove(path);
    }

    // ---- PE32 (i386) minimal fixture: headers + one RX section ----
    {
        std::vector<uint8_t> b(0x400, 0);
        const auto put16 = [&](size_t o, uint16_t v) {
            b[o] = static_cast<uint8_t>(v);
            b[o + 1] = static_cast<uint8_t>(v >> 8);
        };
        const auto put32 = [&](size_t o, uint32_t v) {
            for (int i = 0; i < 4; ++i)
                b[o + i] = static_cast<uint8_t>(v >> (8 * i));
        };
        b[0] = 'M'; b[1] = 'Z';
        put32(0x3c, 0x80);
        b[0x80] = 'P'; b[0x81] = 'E'; b[0x82] = 0; b[0x83] = 0;
        put16(0x84, 0x14c);   // Machine = i386
        put16(0x86, 1);       // one section
        put16(0x94, 0xE0);    // SizeOfOptionalHeader (PE32 = 224)
        put16(0x96, 0x0002);
        const size_t oh = 0x98;
        put16(oh + 0, 0x10b);        // Magic PE32
        put32(oh + 16, 0x1000);      // AddressOfEntryPoint
        put32(oh + 28, 0x400000);    // ImageBase (u32)
        put32(oh + 32, 0x1000);
        put32(oh + 36, 0x200);
        put32(oh + 56, 0x2000);
        put32(oh + 60, 0x200);
        put32(oh + 92, 16);          // NumberOfRvaAndSizes
        // No data directories populated.
        const size_t st = 0x98 + 0xE0;  // 0x178
        std::memcpy(&b[st], ".text", 6);
        put32(st + 8, 0x10);
        put32(st + 12, 0x1000);
        put32(st + 16, 0x200);
        put32(st + 20, 0x200);
        put32(st + 36, 0x60000020);
        b[0x200] = 0xC3;  // ret

        const char* path = "dc_test_pe32.exe";
        writeBin(path, b);
        auto res = dc::BinaryImage::loadPe(path);
        CHECK(res.has_value());
        if (res) {
            CHECK(res->arch() == dc::ArchId::X86);
            CHECK(res->imageBase() == 0x400000);
            CHECK(res->entry() == 0x401000);
            CHECK(res->segments.size() == 1);
            if (res->segments.size() == 1) {
                CHECK(res->segments[0].vaddr == 0x401000);
                CHECK(dc::hasPerm(res->segments[0].perms, dc::Perm::Exec));
            }
            CHECK(res->imports.empty());
            CHECK(res->exports.empty());
            CHECK(res->relocations.empty());
        }
        std::remove(path);
    }

    // Unknown machine -> arch stays RV32 (no "unknown" ArchId exists).
    {
        std::vector<uint8_t> b(0x400, 0);
        const auto put16 = [&](size_t o, uint16_t v) {
            b[o] = static_cast<uint8_t>(v);
            b[o + 1] = static_cast<uint8_t>(v >> 8);
        };
        const auto put32 = [&](size_t o, uint32_t v) {
            for (int i = 0; i < 4; ++i)
                b[o + i] = static_cast<uint8_t>(v >> (8 * i));
        };
        b[0] = 'M'; b[1] = 'Z';
        put32(0x3c, 0x80);
        b[0x80] = 'P'; b[0x81] = 'E'; b[0x82] = 0; b[0x83] = 0;
        put16(0x84, 0x200);   // machine 0x200: not a known arch
        put16(0x86, 1);
        put16(0x94, 0xE0);
        const size_t oh = 0x98;
        put16(oh + 0, 0x10b);
        put32(oh + 28, 0x400000);
        put32(oh + 92, 0);
        const size_t st = 0x178;
        std::memcpy(&b[st], ".text", 6);
        put32(st + 8, 0x10);
        put32(st + 12, 0x1000);
        put32(st + 16, 0x200);
        put32(st + 20, 0x200);
        put32(st + 36, 0x60000020);

        const char* path = "dc_test_pe_mips.exe";
        writeBin(path, b);
        auto res = dc::BinaryImage::loadPe(path);
        CHECK(res.has_value());
        if (res) CHECK(res->arch() == dc::ArchId::RV32);
        std::remove(path);
    }

    // ---- PE32+ fixture: TLS callbacks, bound imports, forwarded
    // export, ordinal + bound-IAT import thunks ----
    // Same skeleton as the main fixture: .text RX @RVA 0x1000 (raw
    // 0x200 @0x200), .data RW @RVA 0x2000 (raw 0x400 @0x400, vsize
    // 0x500 so RVA 0x23C0 stays file-backed). All directories live in
    // .data:
    //   [0] export @0x2000 size 0x100: "fwd" -> funcs[0]=0x20C0 which
    //       points inside the export dir at "NTDLL.RtlFoo" (forward).
    //   [1] import @0x2100 size 0x140: desc0 has OFT=0 -> bound IAT of
    //       absolute VAs (skipped, not fatal); desc1 ILT/IAT with an
    //       ordinal thunk and a hint/name thunk for KERNEL32.dll.
    //   [9] TLS @0x2300 size 40: AddressOfCallBacks -> VA array @0x23C0
    //       (exec .text callback + .data callback + NUL).
    //   [11] bound @0x2340 size 16: one descriptor naming "BINDTEST.dll".
    {
        std::vector<uint8_t> b(0x800, 0);
        const auto put16 = [&](size_t o, uint16_t v) {
            b[o] = static_cast<uint8_t>(v);
            b[o + 1] = static_cast<uint8_t>(v >> 8);
        };
        const auto put32 = [&](size_t o, uint32_t v) {
            for (int i = 0; i < 4; ++i)
                b[o + i] = static_cast<uint8_t>(v >> (8 * i));
        };
        const auto put64 = [&](size_t o, uint64_t v) {
            for (int i = 0; i < 8; ++i)
                b[o + i] = static_cast<uint8_t>(v >> (8 * i));
        };
        const auto putStr = [&](size_t o, const char* s) {
            for (size_t i = 0; s[i]; ++i)
                b[o + i] = static_cast<uint8_t>(s[i]);
            b[o + std::strlen(s)] = 0;
        };

        b[0] = 'M'; b[1] = 'Z';
        put32(0x3c, 0x80);
        b[0x80] = 'P'; b[0x81] = 'E'; b[0x82] = 0; b[0x83] = 0;
        put16(0x84, 0x8664);
        put16(0x86, 2);
        put16(0x94, 0xF0);
        put16(0x96, 0x0002);
        const size_t oh = 0x98;
        put16(oh + 0, 0x20b);
        put32(oh + 16, 0x1000);
        put64(oh + 24, 0x140000000ull);
        put32(oh + 32, 0x1000);
        put32(oh + 36, 0x200);
        put32(oh + 56, 0x3000);
        put32(oh + 60, 0x200);
        put32(oh + 108, 16);
        const size_t dd = oh + 112;
        put32(dd + 0 * 8, 0x2000);   // [0] export
        put32(dd + 0 * 8 + 4, 0x100);
        put32(dd + 1 * 8, 0x2100);   // [1] import
        put32(dd + 1 * 8 + 4, 0x140);
        put32(dd + 9 * 8, 0x2300);   // [9] TLS
        put32(dd + 9 * 8 + 4, 40);
        put32(dd + 11 * 8, 0x2340);  // [11] bound imports
        put32(dd + 11 * 8 + 4, 16);

        const size_t st = 0x188;
        std::memcpy(&b[st], ".text", 6);
        put32(st + 8, 0x10);
        put32(st + 12, 0x1000);
        put32(st + 16, 0x200);
        put32(st + 20, 0x200);
        put32(st + 36, 0x60000020);
        std::memcpy(&b[st + 40], ".data", 6);
        put32(st + 40 + 8, 0x500);   // VirtualSize covers to RVA 0x2500
        put32(st + 40 + 12, 0x2000);
        put32(st + 40 + 16, 0x400);
        put32(st + 40 + 20, 0x400);
        put32(st + 40 + 36, 0xC0000040);
        b[0x200] = 0xC3;

        // .data raw @0x400 == RVA 0x2000.
        const auto dataOff = [](uint32_t rva) {
            return 0x400 + (rva - 0x2000);
        };
        // Export dir @0x2000 (dirSize 0x100 covers the forward string
        // at 0x20C0).
        put32(dataOff(0x2000) + 12, 0x2090);  // Name -> "fwdtest.dll"
        put32(dataOff(0x2000) + 16, 1);
        put32(dataOff(0x2000) + 20, 1);
        put32(dataOff(0x2000) + 24, 1);
        put32(dataOff(0x2000) + 28, 0x2070);  // AddressOfFunctions
        put32(dataOff(0x2000) + 32, 0x2074);  // AddressOfNames
        put32(dataOff(0x2000) + 36, 0x2078);  // AddressOfNameOrdinals
        put32(dataOff(0x2070), 0x20C0);       // funcs[0] -> forwarder str
        put32(dataOff(0x2074), 0x2088);       // names[0] -> "fwd"
        put16(dataOff(0x2078), 0);
        putStr(dataOff(0x2088), "fwd");
        putStr(dataOff(0x2090), "fwdtest.dll");
        putStr(dataOff(0x20C0), "NTDLL.RtlFoo");

        // Import dir @0x2100: desc0 = bound IAT (OFT=0, IAT of absolute
        // VAs -> skipped gracefully); desc1 = KERNEL32 with ordinal +
        // hint/name thunks.
        // desc0 @0x2100: OFT=0, Name=0x2140, FT=0x2180.
        put32(dataOff(0x2100) + 12, 0x2140);
        put32(dataOff(0x2100) + 16, 0x2180);
        put64(dataOff(0x2180), 0x00007ff800001234ull);
        put64(dataOff(0x2188), 0x00007ff800005678ull);
        put64(dataOff(0x2190), 0);
        putStr(dataOff(0x2140), "OLE32.dll");
        // desc1 @0x2114: OFT=0x21A0, Name=0x2160, FT=0x21C0.
        put32(dataOff(0x2114) + 0, 0x21A0);
        put32(dataOff(0x2114) + 12, 0x2160);
        put32(dataOff(0x2114) + 16, 0x21C0);
        // ILT @0x21A0: ordinal 5, hint/name @0x2200, terminator.
        put64(dataOff(0x21A0), 0x8000000000000005ull);
        put64(dataOff(0x21A8), 0x2200);
        put64(dataOff(0x21B0), 0);
        put64(dataOff(0x21C0), 0x8000000000000005ull);
        put64(dataOff(0x21C8), 0x2200);
        put64(dataOff(0x21D0), 0);
        putStr(dataOff(0x2160), "KERNEL32.dll");
        put16(dataOff(0x2200), 0);
        putStr(dataOff(0x2202), "ExitProcess");

        // TLS dir @0x2300 (IMAGE_TLS_DIRECTORY64, 40 bytes): only
        // AddressOfCallBacks @+24 matters -> VA 0x1400023C0 (RVA
        // 0x23C0). Callback array: exec .text VA, .data VA, NUL.
        put64(dataOff(0x2300) + 24, 0x1400023C0ull);
        put64(dataOff(0x23C0), 0x140001000ull);
        put64(dataOff(0x23C8), 0x140002100ull);
        put64(dataOff(0x23D0), 0);

        // Bound-import dir @0x2340: {TimeDateStamp, NameOff=0x10,
        // NumFwd=0} then zero terminator; name at dirRva+0x10=0x2350.
        put32(dataOff(0x2340) + 0, 0x11223344u);
        put16(dataOff(0x2340) + 4, 0x10);
        put16(dataOff(0x2340) + 6, 0);
        putStr(dataOff(0x2350), "BINDTEST.dll");

        const char* path = "dc_test_pe_tls.exe";
        writeBin(path, b);
        auto res = dc::BinaryImage::loadPe(path);
        CHECK(res.has_value());
        if (!res) {
            std::cerr << "testBinaryImagePe tls/bound load failed: "
                      << res.error << "\n";
            std::remove(path);
            return;
        }
        const dc::BinaryImage& img = *res;

        // Forwarded export: "fwd" is External (no local address) and
        // the forwarder target appears as an External import.
        bool fwdExp = false;
        for (const auto& s : img.exports) {
            if (s.name == "fwd" &&
                s.kind == dc::SymbolKind::External && s.value == 0)
                fwdExp = true;
        }
        CHECK(fwdExp);
        bool fwdImp = false;
        for (const auto& s : img.imports) {
            if (s.name == "NTDLL.RtlFoo" &&
                s.kind == dc::SymbolKind::External)
                fwdImp = true;
        }
        CHECK(fwdImp);

        // Imports: ordinal + named KERNEL32 thunks; the bound OLE32
        // IAT produced no "dll.func" symbols; bound dir added the
        // bare "BINDTEST.dll" dependency name (imports[] only).
        bool impOrd = false, impExit = false, impOle = false,
             impBind = false, bindInSymbols = false;
        for (const auto& s : img.imports) {
            if (s.name == "KERNEL32.dll.#5" &&
                s.kind == dc::SymbolKind::External)
                impOrd = true;
            if (s.name == "KERNEL32.dll.ExitProcess" &&
                s.kind == dc::SymbolKind::External)
                impExit = true;
            if (s.name.find("OLE32.dll.") == 0) impOle = true;
            if (s.name == "BINDTEST.dll" &&
                s.kind == dc::SymbolKind::External)
                impBind = true;
        }
        CHECK(impOrd);
        CHECK(impExit);
        CHECK(!impOle);
        CHECK(impBind);
        for (const auto& s : img.symbols) {
            if (s.name == "BINDTEST.dll") bindInSymbols = true;
        }
        CHECK(!bindInSymbols);

        // TLS callbacks: .text VA -> Function, .data VA -> Object.
        bool cbFn = false, cbObj = false;
        for (const auto& s : img.symbols) {
            if (s.name == ".tls_callback.0" &&
                s.kind == dc::SymbolKind::Function &&
                s.value == 0x140001000ull)
                cbFn = true;
            if (s.name == ".tls_callback.1" &&
                s.kind == dc::SymbolKind::Object &&
                s.value == 0x140002100ull)
                cbObj = true;
        }
        CHECK(cbFn);
        CHECK(cbObj);
        std::remove(path);
    }

    // ---- PE32+ fixture: exception directory (.pdata) ----
    // Minimal stripped-style image: one RX .text section (code +
    // embedded pdata), no symbol/export tables. Data directory 3
    // points at an IMAGE_RUNTIME_FUNCTION_ENTRY array; each entry
    // becomes an "fn_<hex>" Function symbol with size = End-Begin.
    // Bogus entries (empty range, unmapped begin, non-exec begin)
    // must be skipped without failing the load.
    {
        std::vector<uint8_t> b(0x400, 0);
        const auto put16 = [&](size_t o, uint16_t v) {
            b[o] = static_cast<uint8_t>(v);
            b[o + 1] = static_cast<uint8_t>(v >> 8);
        };
        const auto put32 = [&](size_t o, uint32_t v) {
            for (int i = 0; i < 4; ++i)
                b[o + i] = static_cast<uint8_t>(v >> (8 * i));
        };
        const auto put64 = [&](size_t o, uint64_t v) {
            for (int i = 0; i < 8; ++i)
                b[o + i] = static_cast<uint8_t>(v >> (8 * i));
        };

        b[0] = 'M'; b[1] = 'Z';
        put32(0x3c, 0x80);
        b[0x80] = 'P'; b[0x81] = 'E'; b[0x82] = 0; b[0x83] = 0;
        put16(0x84, 0x8664);   // Machine = AMD64
        put16(0x86, 1);        // one section
        put16(0x94, 0xF0);     // SizeOfOptionalHeader (PE32+)
        put16(0x96, 0x0002);
        const size_t oh = 0x98;
        put16(oh + 0, 0x20b);              // Magic PE32+
        put32(oh + 16, 0x1000);            // AddressOfEntryPoint
        put64(oh + 24, 0x140000000ull);    // ImageBase
        put32(oh + 32, 0x1000);
        put32(oh + 36, 0x200);
        put32(oh + 56, 0x2000);            // SizeOfImage
        put32(oh + 60, 0x200);             // SizeOfHeaders
        put32(oh + 108, 16);               // NumberOfRvaAndSizes
        const size_t dd = oh + 112;
        put32(dd + 3 * 8, 0x1010);         // [3] exception -> .text+0x10
        put32(dd + 3 * 8 + 4, 60);         // 5 RUNTIME_FUNCTION entries

        const size_t st = 0x188;
        std::memcpy(&b[st], ".text", 6);
        put32(st + 8, 0x100);              // VirtualSize
        put32(st + 12, 0x1000);            // VirtualAddress (RVA)
        put32(st + 16, 0x200);             // SizeOfRawData
        put32(st + 20, 0x200);             // PointerToRawData
        put32(st + 36, 0x60000020);        // CNT_CODE|MEM_EXECUTE|MEM_READ

        // .text raw @0x200 == RVA 0x1000. fn1: mov eax,1; ret; pads.
        // fn2: xor eax,eax; ret; pads.
        const uint8_t code[] = {
            0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3, 0x90, 0x90,
            0x31, 0xC0, 0xC3, 0x90, 0x90, 0x90, 0x90, 0x90,
        };
        std::memcpy(&b[0x200], code, sizeof(code));

        // pdata @RVA 0x1010 -> file 0x210: two valid entries plus
        // three skipped ones (all-zero, end<=begin, unmapped begin).
        const auto pdata = [&](size_t o, uint32_t begin, uint32_t end,
                               uint32_t unwind) {
            put32(o, begin);
            put32(o + 4, end);
            put32(o + 8, unwind);
        };
        pdata(0x210, 0x1000, 0x1008, 0);
        pdata(0x21C, 0x1008, 0x1010, 0);
        pdata(0x228, 0, 0, 0);
        pdata(0x234, 0x1008, 0x1008, 0);   // empty range
        pdata(0x240, 0x1500, 0x1510, 0);   // unmapped begin

        const char* path = "dc_test_pe_pdata.exe";
        writeBin(path, b);
        auto res = dc::BinaryImage::loadPe(path);
        CHECK(res.has_value());
        if (!res) {
            std::cerr << "testBinaryImagePe pdata load failed: "
                      << res.error << "\n";
            std::remove(path);
            return;
        }
        const dc::BinaryImage& img = *res;
        CHECK(img.arch() == dc::ArchId::X64);
        CHECK(img.entry() == 0x140001000ull);

        bool fn1 = false, fn2 = false;
        for (const auto& s : img.symbols) {
            if (s.name == "fn_140001000" &&
                s.kind == dc::SymbolKind::Function &&
                s.value == 0x140001000ull && s.size == 8)
                fn1 = true;
            if (s.name == "fn_140001008" &&
                s.kind == dc::SymbolKind::Function &&
                s.value == 0x140001008ull && s.size == 8)
                fn2 = true;
        }
        CHECK(fn1);
        CHECK(fn2);
        // pdata is inventory metadata only — not exports.
        CHECK(img.exports.empty());
        std::remove(path);
    }

    // ---- PE32+ fixture: .xdata unwind info + load-config dir ----
    // Same skeleton as the .pdata fixture (one RX .text @RVA 0x1000,
    // raw 0x200 @0x200, imageBase 0x140000000). Data directory 3
    // entries carry UnwindInfoAddress -> .xdata UNWIND_INFO records:
    // fn1 -> UHANDLER flags, fn2 -> CHAININFO flags whose chained
    // RUNTIME_FUNCTION covers a secondary range @0x1010. Data
    // directory 10 points at an IMAGE_LOAD_CONFIG_DIRECTORY64 whose
    // SafeSEH table, Guard CF function table and CFG check/dispatch
    // pointers yield extra fn_<hex> candidates (deduped against
    // pdata — the Guard CF entry 0x1000 must not duplicate).
    {
        std::vector<uint8_t> b(0x400, 0);
        const auto put16 = [&](size_t o, uint16_t v) {
            b[o] = static_cast<uint8_t>(v);
            b[o + 1] = static_cast<uint8_t>(v >> 8);
        };
        const auto put32 = [&](size_t o, uint32_t v) {
            for (int i = 0; i < 4; ++i)
                b[o + i] = static_cast<uint8_t>(v >> (8 * i));
        };
        const auto put64 = [&](size_t o, uint64_t v) {
            for (int i = 0; i < 8; ++i)
                b[o + i] = static_cast<uint8_t>(v >> (8 * i));
        };
        const auto rva2off = [](uint32_t rva) {
            return 0x200 + (rva - 0x1000);
        };

        b[0] = 'M'; b[1] = 'Z';
        put32(0x3c, 0x80);
        b[0x80] = 'P'; b[0x81] = 'E'; b[0x82] = 0; b[0x83] = 0;
        put16(0x84, 0x8664);
        put16(0x86, 1);
        put16(0x94, 0xF0);
        put16(0x96, 0x0002);
        const size_t oh = 0x98;
        put16(oh + 0, 0x20b);
        put32(oh + 16, 0x1000);
        put64(oh + 24, 0x140000000ull);
        put32(oh + 32, 0x1000);
        put32(oh + 36, 0x200);
        put32(oh + 56, 0x2000);
        put32(oh + 60, 0x200);
        put32(oh + 108, 16);
        const size_t dd = oh + 112;
        put32(dd + 3 * 8, 0x1020);          // [3] exception
        put32(dd + 3 * 8 + 4, 36);         // 3 RUNTIME_FUNCTION entries
        put32(dd + 10 * 8, 0x1080);        // [10] load-config
        put32(dd + 10 * 8 + 4, 0xA0);

        const size_t st = 0x188;
        std::memcpy(&b[st], ".text", 6);
        put32(st + 8, 0x200);
        put32(st + 12, 0x1000);
        put32(st + 16, 0x200);
        put32(st + 20, 0x200);
        put32(st + 36, 0x60000020);

        // Code: mov eax,imm; ret; nop; nop at each function start.
        const auto emitCode = [&](uint32_t rva, uint32_t imm) {
            const size_t o = rva2off(rva);
            b[o] = 0xB8;
            put32(o + 1, imm);
            b[o + 5] = 0xC3;
            b[o + 6] = 0x90;
            b[o + 7] = 0x90;
        };
        emitCode(0x1000, 1);   // fn1
        emitCode(0x1008, 0);   // fn2
        emitCode(0x1010, 3);   // CHAININFO secondary range
        emitCode(0x1160, 4);   // SafeSEH handler candidate
        emitCode(0x1170, 5);   // GuardCFCheckFunctionPointer
        emitCode(0x1180, 6);   // GuardCFDispatchFunctionPointer
        emitCode(0x11B0, 7);   // GuardCFFunctionTable entry

        // pdata @RVA 0x1020: two entries with unwind RVAs + zero pad.
        const auto pdata = [&](size_t o, uint32_t begin, uint32_t end,
                               uint32_t unwind) {
            put32(o, begin);
            put32(o + 4, end);
            put32(o + 8, unwind);
        };
        pdata(rva2off(0x1020), 0x1000, 0x1008, 0x1060);
        pdata(rva2off(0x102C), 0x1008, 0x1010, 0x1068);
        pdata(rva2off(0x1038), 0, 0, 0);

        // .xdata @RVA 0x1060: UNWIND_INFO records.
        // unwind1 @0x1060: VersionFlags 0x11 (v1|UHANDLER), prolog 0,
        // codes 0, handler RVA 0x1000.
        {
            const size_t o = rva2off(0x1060);
            b[o] = 0x11; b[o + 1] = 0; b[o + 2] = 0; b[o + 3] = 0;
            put32(o + 4, 0x1000);
        }
        // unwind2 @0x1068: VersionFlags 0x21 (v1|CHAININFO), codes 0
        // -> chained RUNTIME_FUNCTION @+4 {0x1010,0x1018,0x1078}.
        {
            const size_t o = rva2off(0x1068);
            b[o] = 0x21; b[o + 1] = 0; b[o + 2] = 0; b[o + 3] = 0;
            put32(o + 4, 0x1010);
            put32(o + 8, 0x1018);
            put32(o + 12, 0x1078);
        }
        // unwind3 @0x1078: v1, no flags.
        {
            const size_t o = rva2off(0x1078);
            b[o] = 0x01; b[o + 1] = 0; b[o + 2] = 0; b[o + 3] = 0;
        }

        // load-config @RVA 0x1080 (IMAGE_LOAD_CONFIG_DIRECTORY64,
        // Size=0xA0 covers GuardFlags@144).
        {
            const size_t lc = rva2off(0x1080);
            put32(lc + 0, 0xA0);
            put64(lc + 96, 0x140001120ull);   // SEHandlerTable (VA)
            put64(lc + 104, 1);               // SEHandlerCount
            put64(lc + 112, 0x140001170ull);  // GuardCFCheckFunctionPtr
            put64(lc + 120, 0x140001180ull);  // GuardCFDispatchFnPtr
            put64(lc + 128, 0x1400011A0ull);  // GuardCFFunctionTable
            put64(lc + 136, 2);               // GuardCFFunctionCount
            put64(lc + 144, 0x100);           // GuardFlags
        }
        // SafeSEH table @0x1120: one u32 RVA.
        put32(rva2off(0x1120), 0x1160);
        // Guard CF table @0x11A0: u32 RVAs {0x1000 dup, 0x11B0 new}.
        put32(rva2off(0x11A0), 0x1000);
        put32(rva2off(0x11A4), 0x11B0);

        const char* path = "dc_test_pe_xdata.exe";
        writeBin(path, b);
        auto res = dc::BinaryImage::loadPe(path);
        CHECK(res.has_value());
        if (!res) {
            std::cerr << "testBinaryImagePe xdata/loadcfg load failed: "
                      << res.error << "\n";
            std::remove(path);
            return;
        }
        const dc::BinaryImage& img = *res;

        // fn_<hex> inventory: pdata (2) + CHAININFO range (1) +
        // load-config candidates (4) = 7 unique function symbols.
        const std::set<std::string> want = {
            "fn_140001000", "fn_140001008", "fn_140001010",
            "fn_140001160", "fn_140001170", "fn_140001180",
            "fn_1400011b0",
        };
        std::map<std::string, const dc::ImageSymbol*> byName;
        for (const auto& s : img.symbols) {
            if (s.kind == dc::SymbolKind::Function)
                byName[s.name] = &s;
        }
        for (const auto& n : want) {
            CHECK(byName.count(n) == 1);
        }
        // Sizes: pdata/chained entries carry End-Begin; load-config
        // candidates have unknown extents (size 0).
        CHECK(byName["fn_140001000"]->size == 8);
        CHECK(byName["fn_140001008"]->size == 8);
        CHECK(byName["fn_140001010"]->size == 8);   // chained range
        CHECK(byName["fn_140001160"]->size == 0);
        CHECK(byName["fn_1400011b0"]->size == 0);
        // The Guard CF table's 0x1000 entry must not duplicate the
        // pdata symbol.
        int fn1Count = 0;
        for (const auto& s : img.symbols) {
            if (s.name == "fn_140001000") ++fn1Count;
        }
        CHECK(fn1Count == 1);

        // unwindFlags: decoded UNWIND_INFO VersionFlags bits per
        // function VA — UHANDLER(2), CHAININFO(4), none(0).
        CHECK(img.unwindFlags.size() == 3);
        CHECK(img.unwindFlags.at(0x140001000ull) == 2);
        CHECK(img.unwindFlags.at(0x140001008ull) == 4);
        CHECK(img.unwindFlags.at(0x140001010ull) == 0);

        // Best-effort degradation: an undersized load-config Size
        // skips the field walk without failing the load, and a wild
        // dir-10 RVA is skipped the same way.
        {
            auto bad = b;
            const auto bp32 = [&](size_t o, uint32_t v) {
                for (int i = 0; i < 4; ++i)
                    bad[o + i] = static_cast<uint8_t>(v >> (8 * i));
            };
            // Size=0x20 covers none of the fields we read.
            bp32(rva2off(0x1080) + 0, 0x20);
            writeBin("dc_test_pe_bad.exe", bad);
            auto r = dc::BinaryImage::loadPe("dc_test_pe_bad.exe");
            CHECK(r.has_value());
            if (r) {
                // Only pdata + chained-range symbols survive.
                int nfn = 0;
                for (const auto& s : r->symbols) {
                    if (s.kind == dc::SymbolKind::Function) ++nfn;
                }
                CHECK(nfn == 3);
            }
            // Wild dir-10 RVA: the whole directory is skipped, leaving
            // only the pdata + chained-range symbols.
            bad = b;
            const size_t bdd = 0x98 + 112 + 10 * 8;
            bp32(bdd, 0xfffff000u);
            writeBin("dc_test_pe_bad.exe", bad);
            r = dc::BinaryImage::loadPe("dc_test_pe_bad.exe");
            CHECK(r.has_value());
            if (r) {
                int nfn = 0;
                for (const auto& s : r->symbols) {
                    if (s.kind == dc::SymbolKind::Function) ++nfn;
                }
                CHECK(nfn == 3);
            }
            // Wild GuardCFFunctionTable VA: that table walk stops but
            // the SafeSEH table and CFG pointers still contribute.
            bad = b;
            {
                const size_t tva = rva2off(0x1080) + 128;
                const uint64_t wild = 0x7fff00000000ull;
                for (int i = 0; i < 8; ++i)
                    bad[tva + i] =
                        static_cast<uint8_t>(wild >> (8 * i));
            }
            writeBin("dc_test_pe_bad.exe", bad);
            r = dc::BinaryImage::loadPe("dc_test_pe_bad.exe");
            CHECK(r.has_value());
            if (r) {
                int nfn = 0;
                for (const auto& s : r->symbols) {
                    if (s.kind == dc::SymbolKind::Function) ++nfn;
                }
                CHECK(nfn == 6);   // 3 pdata-side + SEH + 2 CFG ptrs
            }
            std::remove("dc_test_pe_bad.exe");
        }
        std::remove(path);
    }
}

void testBinaryImageMachO() {
    // Phase 1 WS1: Mach-O loader. All inputs are synthesized in-code.
    // Main fixture: thin Mach-O-64 little-endian (arm64 cputype) with one
    // LC_SEGMENT_64 (__TEXT, 2 sections), LC_SYMTAB (defined+undefined
    // nlist_64 records), LC_MAIN and LC_LOAD_DYLIB. A fat wrapper with
    // x86_64 listed FIRST pins the arm64 > x86_64 slice preference; a
    // minimal big-endian thin image pins the CIGAM path; malformed
    // variants must fail cleanly.
    const auto writeBin = [](const char* path,
                             const std::vector<uint8_t>& v) {
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        out.write(reinterpret_cast<const char*>(v.data()),
                  static_cast<std::streamsize>(v.size()));
    };

    // Builds the thin LE Mach-O-64 fixture; only cputype varies so the
    // same bytes serve as both fat slices.
    // Layout: header(0x20) | cmds(0x1E0) -> 0x200 | __TEXT file
    // 0x200-0x2FF | __DATA file 0x300-0x3FF | symtab 0x400 | strtab 0x440.
    const auto buildThin64 = [&](uint32_t cputype) {
        std::vector<uint8_t> b(0x600, 0);
        const auto put16 = [&](size_t o, uint16_t v) {
            b[o] = static_cast<uint8_t>(v);
            b[o + 1] = static_cast<uint8_t>(v >> 8);
        };
        const auto put32 = [&](size_t o, uint32_t v) {
            for (int i = 0; i < 4; ++i)
                b[o + i] = static_cast<uint8_t>(v >> (8 * i));
        };
        const auto put64 = [&](size_t o, uint64_t v) {
            for (int i = 0; i < 8; ++i)
                b[o + i] = static_cast<uint8_t>(v >> (8 * i));
        };
        const auto putStr = [&](size_t o, const char* s) {
            for (size_t i = 0; s[i]; ++i)
                b[o + i] = static_cast<uint8_t>(s[i]);
            b[o + std::strlen(s)] = 0;
        };

        // mach_header_64 @0: magic CF FA ED FE (LE), cputype, cpusubtype,
        // filetype=MH_EXECUTE(2), ncmds=5, sizeofcmds=480.
        b[0] = 0xcf; b[1] = 0xfa; b[2] = 0xed; b[3] = 0xfe;
        put32(4, cputype);
        put32(8, 0);
        put32(12, 2);
        put32(16, 5);
        put32(20, 232 + 152 + 24 + 24 + 48);
        put32(24, 0);   // flags
        put32(28, 0);   // reserved

        // LC_SEGMENT_64 @0x20, cmdsize = 72 + 2*80 = 232.
        size_t c = 0x20;
        put32(c + 0, 0x19);
        put32(c + 4, 232);
        std::memcpy(&b[c + 8], "__TEXT", 6);
        put64(c + 24, 0x100000000ull);  // vmaddr
        put64(c + 32, 0x100);           // vmsize
        put64(c + 40, 0x200);           // fileoff
        put64(c + 48, 0x100);           // filesize
        put32(c + 56, 5);               // maxprot  r-x
        put32(c + 60, 5);               // initprot r-x
        put32(c + 64, 2);               // nsects
        put32(c + 68, 0);               // flags
        // section 1 @c+72: __text, addr=base, size=0x40, offset=0x200,
        // flags = S_ATTR_PURE_INSTRUCTIONS.
        size_t s = c + 72;
        std::memcpy(&b[s], "__text", 6);
        std::memcpy(&b[s + 16], "__TEXT", 6);
        put64(s + 32, 0x100000000ull);
        put64(s + 40, 0x40);
        put32(s + 48, 0x200);
        put32(s + 64, 0x80000000u);
        // section 2 @s+80: __cstring, addr=base+0x40, size=8,
        // offset=0x240, flags=0 (regular).
        s += 80;
        std::memcpy(&b[s], "__cstring", 9);
        std::memcpy(&b[s + 16], "__TEXT", 6);
        put64(s + 32, 0x100000040ull);
        put64(s + 40, 8);
        put32(s + 48, 0x240);
        put32(s + 64, 0);

        // LC_SEGMENT_64 __DATA @0x108: cmdsize = 72 + 1*80 = 152,
        // vmaddr=0x100001000, fileoff=0x300, initprot rw- (3).
        c = 0x108;
        put32(c + 0, 0x19);
        put32(c + 4, 152);
        std::memcpy(&b[c + 8], "__DATA", 6);
        put64(c + 24, 0x100001000ull);  // vmaddr
        put64(c + 32, 0x100);           // vmsize
        put64(c + 40, 0x300);           // fileoff
        put64(c + 48, 0x100);           // filesize
        put32(c + 56, 3);               // maxprot  rw-
        put32(c + 60, 3);               // initprot rw-
        put32(c + 64, 1);               // nsects
        put32(c + 68, 0);
        // section @c+72: __data, addr=0x100001000, size=0x40,
        // offset=0x300, flags=0.
        s = c + 72;
        std::memcpy(&b[s], "__data", 6);
        std::memcpy(&b[s + 16], "__DATA", 6);
        put64(s + 32, 0x100001000ull);
        put64(s + 40, 0x40);
        put32(s + 48, 0x300);
        put32(s + 64, 0);

        // LC_SYMTAB @0x1A0: symoff=0x400, nsyms=3, stroff=0x440,
        // strsize=0x20.
        c = 0x1a0;
        put32(c + 0, 2);
        put32(c + 4, 24);
        put32(c + 8, 0x400);
        put32(c + 12, 3);
        put32(c + 16, 0x440);
        put32(c + 20, 0x20);

        // LC_MAIN @0x1B8: entryoff=0x20, stacksize=0.
        c = 0x1b8;
        put32(c + 0, 0x80000028u);
        put32(c + 4, 24);
        put64(c + 8, 0x20);
        put64(c + 16, 0);

        // LC_LOAD_DYLIB @0x1D0: name offset 24, install name
        // "@rpath/libfoo.dylib" padded into cmdsize=48.
        c = 0x1d0;
        put32(c + 0, 0xc);
        put32(c + 4, 48);
        put32(c + 8, 24);
        put32(c + 12, 0);
        put32(c + 16, 0);
        put32(c + 20, 0);
        putStr(c + 24, "@rpath/libfoo.dylib");

        // Segment content @0x200 (maps to vmaddr 0x100000000).
        b[0x200] = 0xc3;              // recognizable __text byte
        putStr(0x240, "hi");          // __cstring content

        // Symtab @0x400: three nlist_64 records (16 bytes each).
        // strtab @0x440: "\0_main\0_somevar\0_printf\0"
        //   -> _main@1, _somevar@7, _printf@16.
        const auto sym = [&](int i, uint32_t strx, uint8_t type,
                             uint8_t sect, uint64_t val) {
            const size_t o = 0x400 + i * 16;
            put32(o, strx);
            b[o + 4] = type;
            b[o + 5] = sect;
            put64(o + 8, val);
        };
        sym(0, 1, 0x0f, 1, 0x100000000ull);  // N_SECT|N_EXT -> export
        sym(1, 7, 0x0e, 2, 0x100001000ull);  // N_SECT -> __data Object
        sym(2, 16, 0x01, 0, 0);              // N_UNDF|N_EXT -> import
        // strtab @0x440: "\0_main\0_somevar\0_printf\0" (24 bytes;
        // strlen() can't be used — the first byte is the NUL).
        const char st[] = "\0_main\0_somevar\0_printf\0";
        std::memcpy(&b[0x440], st, sizeof(st));
        return b;
    };

    // ---- thin Mach-O-64 LE (arm64) end to end ----
    {
        const char* path = "dc_test_macho_arm64";
        writeBin(path, buildThin64(0x0100000c));

        auto res = dc::BinaryImage::loadMachO(path);
        CHECK(res.has_value());
        if (!res) {
            std::cerr << "testBinaryImageMachO load failed: " << res.error
                      << "\n";
            std::remove(path);
            return;
        }
        const dc::BinaryImage& img = *res;

        CHECK(img.arch() == dc::ArchId::AARCH64);
        CHECK(img.imageBase() == 0x100000000ull);
        CHECK(img.entry() == 0x100000020ull);
        CHECK(img.entryPoints.size() == 1);

        // Two materialized segments: __TEXT r-x, __DATA rw-.
        CHECK(img.segments.size() == 2);
        if (img.segments.size() == 2) {
            const auto& s = img.segments[0];
            CHECK(s.vaddr == 0x100000000ull);
            CHECK(s.memsz == 0x100 && s.filesz == 0x100);
            CHECK(dc::hasPerm(s.perms, dc::Perm::Read));
            CHECK(dc::hasPerm(s.perms, dc::Perm::Exec));
            CHECK(!dc::hasPerm(s.perms, dc::Perm::Write));
            const auto& d = img.segments[1];
            CHECK(d.vaddr == 0x100001000ull);
            CHECK(d.memsz == 0x100 && d.filesz == 0x100);
            CHECK(dc::hasPerm(d.perms, dc::Perm::Read));
            CHECK(dc::hasPerm(d.perms, dc::Perm::Write));
            CHECK(!dc::hasPerm(d.perms, dc::Perm::Exec));
        }
        auto tv = img.view(0x100000000ull, 1);
        CHECK(tv.has_value());
        if (tv) CHECK((*tv)[0] == 0xc3);
        auto cv = img.view(0x100000040ull, 2);
        CHECK(cv.has_value());
        if (cv) CHECK((*cv)[0] == 'h' && (*cv)[1] == 'i');
        CHECK(img.isExecutable(0x100000000ull, 4));

        // Sections: __text exec, __cstring non-exec.
        const dc::ImageSection* text = img.sectionAt(0x100000000ull);
        CHECK(text && text->name == "__text");
        if (text) CHECK(dc::hasPerm(text->perms, dc::Perm::Exec));
        const dc::ImageSection* cstr = img.sectionAt(0x100000040ull);
        CHECK(cstr && cstr->name == "__cstring");
        // Mach-O sections inherit segment protection: __cstring lives in
        // the r-x __TEXT segment, so it is readable+executable but not
        // writable (sections carry no independent r-x bits).
        if (cstr) {
            CHECK(dc::hasPerm(cstr->perms, dc::Perm::Read));
            CHECK(!dc::hasPerm(cstr->perms, dc::Perm::Write));
            CHECK(cstr->fileBacked);
        }

        // Symbols: _main exported Function, _somevar local Object,
        // _printf External import.
        bool expMain = false, symMain = false, symVar = false,
             impPrintf = false;
        for (const auto& s : img.exports) {
            if (s.name == "_main") {
                expMain = true;
                CHECK(s.value == 0x100000000ull);
                CHECK(s.kind == dc::SymbolKind::Function);
            }
        }
        for (const auto& s : img.symbols) {
            if (s.name == "_main" &&
                s.kind == dc::SymbolKind::Function)
                symMain = true;
            if (s.name == "_somevar" &&
                s.kind == dc::SymbolKind::Object &&
                s.value == 0x100001000ull)
                symVar = true;
            if (s.name == "_printf" &&
                s.kind == dc::SymbolKind::External)
                impPrintf = true;
        }
        CHECK(expMain);
        CHECK(symMain);
        CHECK(symVar);
        CHECK(impPrintf);
        CHECK(img.imports.size() == 2);  // _printf + install name
        bool dylibImport = false;
        for (const auto& s : img.imports) {
            if (s.name == "@rpath/libfoo.dylib" &&
                s.kind == dc::SymbolKind::External)
                dylibImport = true;
        }
        CHECK(dylibImport);

        // Dispatcher routes the thin magic to the Mach-O loader.
        auto viaLoad = dc::BinaryImage::load(path);
        CHECK(viaLoad.has_value());
        if (viaLoad) {
            CHECK(viaLoad->arch() == dc::ArchId::AARCH64);
            CHECK(viaLoad->entry() == 0x100000020ull);
        }
        std::remove(path);
    }

    // ---- thin Mach-O-64 LE with LC_DYSYMTAB indirect symbols ----
    // __stubs (S_SYMBOL_STUBS) and __la_symbol_ptr
    // (S_LAZY_SYMBOL_POINTERS) sections resolve through the indirect
    // symbol table to nlist names: stubs -> Function symbols at their
    // code addresses, lazy pointers -> Object symbols at the slot.
    {
        std::vector<uint8_t> b(0x600, 0);
        const auto put32 = [&](size_t o, uint32_t v) {
            for (int i = 0; i < 4; ++i)
                b[o + i] = static_cast<uint8_t>(v >> (8 * i));
        };
        const auto put64 = [&](size_t o, uint64_t v) {
            for (int i = 0; i < 8; ++i)
                b[o + i] = static_cast<uint8_t>(v >> (8 * i));
        };

        // mach_header_64 @0: LE64 magic, arm64, MH_EXECUTE, ncmds=4,
        // sizeofcmds = 152 + 152 + 24 + 80 = 408.
        b[0] = 0xcf; b[1] = 0xfa; b[2] = 0xed; b[3] = 0xfe;
        put32(4, 0x0100000c);   // CPU_TYPE_ARM64
        put32(8, 0);
        put32(12, 2);          // MH_EXECUTE
        put32(16, 4);          // ncmds
        put32(20, 408);        // sizeofcmds
        put32(24, 0);
        put32(28, 0);

        // LC_SEGMENT_64 __TEXT @0x20 (cmdsize 152, 1 section __stubs).
        size_t c = 0x20;
        put32(c + 0, 0x19);
        put32(c + 4, 152);
        std::memcpy(&b[c + 8], "__TEXT", 6);
        put64(c + 24, 0x100000000ull);  // vmaddr
        put64(c + 32, 0x100);           // vmsize
        put64(c + 40, 0x200);           // fileoff
        put64(c + 48, 0x40);            // filesize
        put32(c + 56, 5);               // maxprot r-x
        put32(c + 60, 5);               // initprot r-x
        put32(c + 64, 1);               // nsects
        put32(c + 68, 0);
        // section_64 @c+72: __stubs, addr=base, size=16 (2 stubs of 8),
        // offset=0x200, flags=S_SYMBOL_STUBS|S_ATTR_PURE_INSTRUCTIONS,
        // reserved1=0 (first indirect index), reserved2=8 (stride).
        size_t s = c + 72;
        std::memcpy(&b[s], "__stubs", 7);
        std::memcpy(&b[s + 16], "__TEXT", 6);
        put64(s + 32, 0x100000000ull);
        put64(s + 40, 16);
        put32(s + 48, 0x200);
        put32(s + 64, 0x80000008u);
        put32(s + 68, 0);               // reserved1
        put32(s + 72, 8);               // reserved2
        put32(s + 76, 0);               // reserved3

        // LC_SEGMENT_64 __DATA @0xB8 (cmdsize 152, 1 section
        // __la_symbol_ptr).
        c = 0xb8;
        put32(c + 0, 0x19);
        put32(c + 4, 152);
        std::memcpy(&b[c + 8], "__DATA", 6);
        put64(c + 24, 0x100001000ull);  // vmaddr
        put64(c + 32, 0x100);           // vmsize
        put64(c + 40, 0x300);           // fileoff
        put64(c + 48, 0x40);            // filesize
        put32(c + 56, 3);               // maxprot rw-
        put32(c + 60, 3);               // initprot rw-
        put32(c + 64, 1);               // nsects
        put32(c + 68, 0);
        // section_64 @c+72: __la_symbol_ptr, addr=0x100001000, size=8
        // (one 8-byte pointer), offset=0x300, flags=S_LAZY_SYMBOL_
        // POINTERS, reserved1=2, reserved2=8.
        s = c + 72;
        std::memcpy(&b[s], "__la_symbol_ptr", 16);
        std::memcpy(&b[s + 16], "__DATA", 6);
        put64(s + 32, 0x100001000ull);
        put64(s + 40, 8);
        put32(s + 48, 0x300);
        put32(s + 64, 0x7u);
        put32(s + 68, 2);               // reserved1
        put32(s + 72, 8);               // reserved2
        put32(s + 76, 0);               // reserved3

        // LC_SYMTAB @0x150: symoff=0x400, nsyms=2, stroff=0x440,
        // strsize=24.
        c = 0x150;
        put32(c + 0, 2);
        put32(c + 4, 24);
        put32(c + 8, 0x400);
        put32(c + 12, 2);
        put32(c + 16, 0x440);
        put32(c + 20, 24);

        // LC_DYSYMTAB @0x168 (cmdsize 80): only indirectsymoff@56 /
        // nindirectsyms@60 matter.
        c = 0x168;
        put32(c + 0, 0xb);
        put32(c + 4, 80);
        put32(c + 56, 0x460);           // indirectsymoff
        put32(c + 60, 3);               // nindirectsyms

        // Segment bytes (content irrelevant — only addresses matter).
        put32(0x200, 0xd503201f);          // nop
        put64(0x300, 0);                   // lazy pointer slot

        // Symtab @0x400: two nlist_64 records — both N_UNDF|N_EXT
        // imports. strtab @0x440: "\0_printf\0_malloc\0"
        //   -> _printf@1, _malloc@9.
        const auto sym = [&](int i, uint32_t strx, uint8_t type,
                             uint8_t sect, uint64_t val) {
            const size_t o = 0x400 + i * 16;
            put32(o, strx);
            b[o + 4] = type;
            b[o + 5] = sect;
            put64(o + 8, val);
        };
        sym(0, 1, 0x01, 0, 0);           // _printf  N_UNDF|N_EXT
        sym(1, 9, 0x01, 0, 0);           // _malloc  N_UNDF|N_EXT
        const char st[] = "\0_printf\0_malloc\0";
        std::memcpy(&b[0x440], st, sizeof(st));

        // Indirect symbol table @0x460: u32 nlist indices.
        //   stub0 -> sym0 (_printf), stub1 -> sym1 (_malloc),
        //   lazy ptr -> sym1 (_malloc).
        put32(0x460, 0);
        put32(0x464, 1);
        put32(0x468, 1);

        const char* path = "dc_test_macho_dysym";
        writeBin(path, b);
        auto res = dc::BinaryImage::loadMachO(path);
        CHECK(res.has_value());
        if (!res) {
            std::cerr << "testBinaryImageMachO dysymtab load failed: "
                      << res.error << "\n";
            std::remove(path);
            return;
        }
        const dc::BinaryImage& img = *res;

        CHECK(img.arch() == dc::ArchId::AARCH64);
        CHECK(img.imageBase() == 0x100000000ull);

        // Imports still come from the N_UNDF nlist entries.
        CHECK(img.imports.size() == 2);
        bool impPrintf = false, impMalloc = false;
        for (const auto& s : img.imports) {
            if (s.name == "_printf" &&
                s.kind == dc::SymbolKind::External)
                impPrintf = true;
            if (s.name == "_malloc" &&
                s.kind == dc::SymbolKind::External)
                impMalloc = true;
        }
        CHECK(impPrintf);
        CHECK(impMalloc);

        // Indirect symbols: stub slots -> Function at code addresses,
        // lazy-pointer slot -> Object at the pointer address.
        bool stubPrintf = false, stubMalloc = false, ptrMalloc = false;
        for (const auto& s : img.symbols) {
            if (s.name == "_printf" &&
                s.kind == dc::SymbolKind::Function &&
                s.value == 0x100000000ull)
                stubPrintf = true;
            if (s.name == "_malloc" &&
                s.kind == dc::SymbolKind::Function &&
                s.value == 0x100000008ull)
                stubMalloc = true;
            if (s.name == "_malloc" &&
                s.kind == dc::SymbolKind::Object &&
                s.value == 0x100001000ull)
                ptrMalloc = true;
        }
        CHECK(stubPrintf);
        CHECK(stubMalloc);
        CHECK(ptrMalloc);

        // A wild indirectsymoff fails the load (same discipline as
        // the other table walks).
        {
            auto bad = b;
            const uint32_t wild = 0xfffff000u;
            for (int i = 0; i < 4; ++i)
                bad[0x168 + 56 + i] =
                    static_cast<uint8_t>(wild >> (8 * i));
            writeBin("dc_test_macho_bad", bad);
            CHECK(!dc::BinaryImage::loadMachO("dc_test_macho_bad")
                       .has_value());
            std::remove("dc_test_macho_bad");
        }
        std::remove(path);
    }

    // ---- fat/universal: x86_64 listed first, arm64 must win ----
    {
        const auto thinArm = buildThin64(0x0100000c);
        const auto thinX64 = buildThin64(0x01000007);
        // FAT_MAGIC (CA FE BA BE) + nfat_arch=2, all fields big-endian.
        std::vector<uint8_t> f(0x400 + thinArm.size(), 0);
        const auto put32be = [&](size_t o, uint32_t v) {
            for (int i = 0; i < 4; ++i)
                f[o + i] = static_cast<uint8_t>(v >> (24 - 8 * i));
        };
        f[0] = 0xca; f[1] = 0xfe; f[2] = 0xba; f[3] = 0xbe;
        put32be(4, 2);
        // fat_arch[0]: x86_64 @0x100 (lower rank, listed first).
        put32be(8, 0x01000007);
        put32be(12, 0);
        put32be(16, 0x100);
        put32be(20, static_cast<uint32_t>(thinX64.size()));
        put32be(24, 0);
        // fat_arch[1]: arm64 @0x400.
        put32be(28, 0x0100000c);
        put32be(32, 0);
        put32be(36, 0x400);
        put32be(40, static_cast<uint32_t>(thinArm.size()));
        put32be(44, 0);
        std::memcpy(&f[0x100], thinX64.data(), thinX64.size());
        std::memcpy(&f[0x400], thinArm.data(), thinArm.size());

        const char* path = "dc_test_macho_fat";
        writeBin(path, f);
        auto res = dc::BinaryImage::loadMachO(path);
        CHECK(res.has_value());
        if (res) {
            CHECK(res->arch() == dc::ArchId::AARCH64);
            CHECK(res->imageBase() == 0x100000000ull);
            CHECK(res->entry() == 0x100000020ull);
        }
        auto viaLoad = dc::BinaryImage::load(path);
        CHECK(viaLoad.has_value());
        if (viaLoad) CHECK(viaLoad->arch() == dc::ArchId::AARCH64);
        std::remove(path);

        // Single-slice fat uses its only arch (x86_64 -> X64).
        std::vector<uint8_t> f1(0x100 + thinX64.size(), 0);
        f1[0] = 0xca; f1[1] = 0xfe; f1[2] = 0xba; f1[3] = 0xbe;
        const auto put32be1 = [&](size_t o, uint32_t v) {
            for (int i = 0; i < 4; ++i)
                f1[o + i] = static_cast<uint8_t>(v >> (24 - 8 * i));
        };
        put32be1(4, 1);
        put32be1(8, 0x01000007);
        put32be1(12, 0);
        put32be1(16, 0x100);
        put32be1(20, static_cast<uint32_t>(thinX64.size()));
        put32be1(24, 0);
        std::memcpy(&f1[0x100], thinX64.data(), thinX64.size());
        writeBin(path, f1);
        auto res1 = dc::BinaryImage::loadMachO(path);
        CHECK(res1.has_value());
        if (res1) CHECK(res1->arch() == dc::ArchId::X64);
        std::remove(path);
    }

    // ---- thin Mach-O-64 big-endian (MH_CIGAM_64 bytes) ----
    {
        std::vector<uint8_t> b(0x120, 0);
        const auto put32be = [&](size_t o, uint32_t v) {
            for (int i = 0; i < 4; ++i)
                b[o + i] = static_cast<uint8_t>(v >> (24 - 8 * i));
        };
        const auto put64be = [&](size_t o, uint64_t v) {
            for (int i = 0; i < 8; ++i)
                b[o + i] = static_cast<uint8_t>(v >> (56 - 8 * i));
        };
        // mach_header_64 BE: magic FE ED FA CF, arm64, MH_EXECUTE,
        // ncmds=1, sizeofcmds=72.
        b[0] = 0xfe; b[1] = 0xed; b[2] = 0xfa; b[3] = 0xcf;
        put32be(4, 0x0100000c);
        put32be(8, 0);
        put32be(12, 2);
        put32be(16, 1);
        put32be(20, 72);
        put32be(24, 0);
        put32be(28, 0);
        // LC_SEGMENT_64 @0x20, cmdsize=72, nsects=0, __TEXT r-x,
        // vmaddr=0x100000000, vmsize=0x100, fileoff=0x100, filesize=0x10.
        put32be(0x20, 0x19);
        put32be(0x24, 72);
        std::memcpy(&b[0x28], "__TEXT", 6);
        put64be(0x38, 0x100000000ull);  // vmaddr  (@+24)
        put64be(0x40, 0x100);           // vmsize  (@+32)
        put64be(0x48, 0x100);           // fileoff (@+40)
        put64be(0x50, 0x10);            // filesize(@+48)
        put32be(0x58, 5);               // maxprot (@+56)
        put32be(0x5c, 5);               // initprot(@+60)
        put32be(0x60, 0);               // nsects (@+64)
        put32be(0x64, 0);               // flags  (@+68)
        b[0x100] = 0xa5;                // segment content

        const char* path = "dc_test_macho_be";
        writeBin(path, b);
        auto res = dc::BinaryImage::loadMachO(path);
        CHECK(res.has_value());
        if (!res) {
            std::cerr << "testBinaryImageMachO BE load failed: "
                      << res.error << "\n";
            std::remove(path);
            return;
        }
        CHECK(res->arch() == dc::ArchId::AARCH64);
        CHECK(res->imageBase() == 0x100000000ull);
        CHECK(res->entry() == 0);  // no LC_MAIN
        CHECK(res->segments.size() == 1);
        if (res->segments.size() == 1) {
            CHECK(res->segments[0].memsz == 0x100);
            CHECK(res->segments[0].filesz == 0x10);
            CHECK(dc::hasPerm(res->segments[0].perms, dc::Perm::Exec));
        }
        auto v = res->view(0x100000000ull, 1);
        CHECK(v.has_value());
        if (v) CHECK((*v)[0] == 0xa5);
        std::remove(path);
    }

    // ---- thin Mach-O-64 LE: LC_DYLD_INFO_ONLY bind/rebase streams,
    // export trie, LC_FUNCTION_STARTS, LC_SUB_FRAMEWORK ----
    // Layout: header(0x20) | cmds(0x1A0) -> 0x1C0 | __TEXT file
    // 0x200-0x2FF | __DATA file 0x300-0x3FF | dyld payloads 0x400+.
    // No LC_SYMTAB: all names come from the dyld metadata.
    {
        std::vector<uint8_t> b(0x600, 0);
        const auto put16 = [&](size_t o, uint16_t v) {
            b[o] = static_cast<uint8_t>(v);
            b[o + 1] = static_cast<uint8_t>(v >> 8);
        };
        const auto put32 = [&](size_t o, uint32_t v) {
            for (int i = 0; i < 4; ++i)
                b[o + i] = static_cast<uint8_t>(v >> (8 * i));
        };
        const auto put64 = [&](size_t o, uint64_t v) {
            for (int i = 0; i < 8; ++i)
                b[o + i] = static_cast<uint8_t>(v >> (8 * i));
        };
        const auto putStr = [&](size_t o, const char* s) {
            for (size_t i = 0; s[i]; ++i)
                b[o + i] = static_cast<uint8_t>(s[i]);
            b[o + std::strlen(s)] = 0;
        };

        // mach_header_64 @0: LE64 magic, arm64, MH_EXECUTE, ncmds=5,
        // sizeofcmds = seg64(152) + seg64(152) + dyld_info(48) +
        // funcstarts(16) + subframework(72) = 440 = 0x1B8.
        b[0] = 0xcf; b[1] = 0xfa; b[2] = 0xed; b[3] = 0xfe;
        put32(4, 0x0100000c);   // CPU_TYPE_ARM64
        put32(8, 0);
        put32(12, 2);          // MH_EXECUTE
        put32(16, 5);          // ncmds
        put32(20, 440);        // sizeofcmds
        put32(24, 0);
        put32(28, 0);

        // LC_SEGMENT_64 __TEXT @0x20 (cmdsize 152, 1 section __text).
        size_t c = 0x20;
        put32(c + 0, 0x19);
        put32(c + 4, 152);
        std::memcpy(&b[c + 8], "__TEXT", 6);
        put64(c + 24, 0x100000000ull);
        put64(c + 32, 0x100);
        put64(c + 40, 0x200);
        put64(c + 48, 0x100);
        put32(c + 56, 5);
        put32(c + 60, 5);
        put32(c + 64, 1);
        put32(c + 68, 0);
        size_t s = c + 72;
        std::memcpy(&b[s], "__text", 6);
        std::memcpy(&b[s + 16], "__TEXT", 6);
        put64(s + 32, 0x100000000ull);
        put64(s + 40, 0x40);
        put32(s + 48, 0x200);
        put32(s + 64, 0x80000000u);

        // LC_SEGMENT_64 __DATA @0xB8 (cmdsize 152, 1 section __data).
        c = 0xb8;
        put32(c + 0, 0x19);
        put32(c + 4, 152);
        std::memcpy(&b[c + 8], "__DATA", 6);
        put64(c + 24, 0x100001000ull);
        put64(c + 32, 0x100);
        put64(c + 40, 0x300);
        put64(c + 48, 0x100);
        put32(c + 56, 3);
        put32(c + 60, 3);
        put32(c + 64, 1);
        put32(c + 68, 0);
        s = c + 72;
        std::memcpy(&b[s], "__data", 6);
        std::memcpy(&b[s + 16], "__DATA", 6);
        put64(s + 32, 0x100001000ull);
        put64(s + 40, 0x40);
        put32(s + 48, 0x300);
        put32(s + 64, 0);

        // LC_DYLD_INFO_ONLY @0x150 (cmd = 0x80000022 -> masked 0x22,
        // cmdsize 48). Fields: rebase@0x420/4, bind@0x400/24,
        // weak/lazy absent, export trie@0x440/38.
        c = 0x150;
        put32(c + 0, 0x80000022u);
        put32(c + 4, 48);
        put32(c + 8, 0x420);    // rebase_off
        put32(c + 12, 4);       // rebase_size
        put32(c + 16, 0x400);   // bind_off
        put32(c + 24, 0);       // weak_bind_off
        put32(c + 32, 0);       // lazy_bind_off
        put32(c + 40, 0x440);   // export_off
        put32(c + 44, 38);      // export_size
        put32(c + 20, 24);      // bind_size (written out of order)

        // LC_FUNCTION_STARTS @0x180 (linkedit_data_command, cmdsize 16):
        // dataoff=0x480, datasize=2.
        c = 0x180;
        put32(c + 0, 0x26);
        put32(c + 4, 16);
        put32(c + 8, 0x480);
        put32(c + 12, 2);

        // LC_SUB_FRAMEWORK @0x190 (dylib_command, cmdsize 72): name
        // offset 24 -> "@rpath/LibSub.framework/Versions/A/LibSub".
        c = 0x190;
        put32(c + 0, 0x12);
        put32(c + 4, 72);
        put32(c + 8, 24);
        putStr(c + 24, "@rpath/LibSub.framework/Versions/A/LibSub");

        // Segment bytes.
        b[0x200] = 0xd503201f;  // nop

        // Bind stream @0x400 (24 bytes):
        //   SET_SEGMENT_AND_OFFSET_ULEB seg=1 off=0x40
        //   SET_SYMBOL "_printf" ; DO_BIND          -> 0x100001040
        //   SET_SYMBOL "_malloc" ; DO_BIND_ADD_ADDR_ULEB +8 -> 0x100001048
        //   DONE
        {
            const uint8_t bs[] = {
                0x71, 0x40,
                0x40, '_', 'p', 'r', 'i', 'n', 't', 'f', 0,
                0x90,
                0x40, '_', 'm', 'a', 'l', 'l', 'o', 'c', 0,
                0xa0, 0x08,
                0x00};
            std::memcpy(&b[0x400], bs, sizeof(bs));
        }
        // Rebase stream @0x420 (4 bytes): SET_SEGMENT_AND_OFFSET_ULEB
        // seg=0 off=0x10 ; DO_REBASE_IMM_TIMES imm=1 (2 sites at
        // 0x100000010/0x100000018) ; DONE.
        {
            const uint8_t rs[] = {0x70, 0x10, 0x91, 0x00};
            std::memcpy(&b[0x420], rs, sizeof(rs));
        }
        // Export trie @0x440 (38 bytes): root -> "_main" (regular,
        // addr offset 0) and "_reexp" (REEXPORT ordinal 1, name
        // "LibSys._real").
        {
            const uint8_t tr[] = {
                0x00, 0x02,                          // root: term 0, 2 kids
                '_', 'm', 'a', 'i', 'n', 0, 0x11,     // edge "_main" -> 17
                '_', 'r', 'e', 'e', 'x', 'p', 0, 0x15,// edge "_reexp" -> 21
                // node @17 "_main": termSize=2, flags=0, addr=0, kids=0
                0x02, 0x00, 0x00, 0x00,
                // node @21 "_reexp": termSize=15, flags=8, ord=1,
                // "LibSys._real\0", kids=0
                0x0f, 0x08, 0x01,
                'L', 'i', 'b', 'S', 'y', 's', '.', '_',
                'r', 'e', 'a', 'l', 0,
                0x00};
            std::memcpy(&b[0x440], tr, sizeof(tr));
        }
        // Function starts @0x480: deltas 0x20, 0x10 -> fn_...020,
        // fn_...030 (offsets from __TEXT vmaddr).
        b[0x480] = 0x20;
        b[0x481] = 0x10;

        const char* path = "dc_test_macho_dyld";
        writeBin(path, b);
        auto res = dc::BinaryImage::loadMachO(path);
        CHECK(res.has_value());
        if (!res) {
            std::cerr << "testBinaryImageMachO dyld load failed: "
                      << res.error << "\n";
            std::remove(path);
            return;
        }
        const dc::BinaryImage& img = *res;

        CHECK(img.arch() == dc::ArchId::AARCH64);
        CHECK(img.imageBase() == 0x100000000ull);

        // Bind opcodes -> External imports + JumpSlot relocations.
        bool impPrintf = false, impMalloc = false, impSub = false;
        for (const auto& s : img.imports) {
            if (s.name == "_printf" &&
                s.kind == dc::SymbolKind::External)
                impPrintf = true;
            if (s.name == "_malloc" &&
                s.kind == dc::SymbolKind::External)
                impMalloc = true;
            if (s.name == "@rpath/LibSub.framework/Versions/A/LibSub" &&
                s.kind == dc::SymbolKind::External)
                impSub = true;
        }
        CHECK(impPrintf);
        CHECK(impMalloc);
        CHECK(impSub);

        // Relocations: 2 bind JumpSlots + 2 rebase Absolute64.
        bool jsPrintf = false, jsMalloc = false;
        uint32_t abs64 = 0;
        for (const auto& r : img.relocations) {
            if (r.kind == dc::RelocKind::JumpSlot &&
                r.offset == 0x100001040ull && r.symbol == "_printf")
                jsPrintf = true;
            if (r.kind == dc::RelocKind::JumpSlot &&
                r.offset == 0x100001048ull && r.symbol == "_malloc")
                jsMalloc = true;
            if (r.kind == dc::RelocKind::Absolute64) ++abs64;
        }
        CHECK(jsPrintf);
        CHECK(jsMalloc);
        CHECK(abs64 == 2);

        // Export trie: "_main" Function at image base; the reexport
        // surfaces under the imported name as an External export.
        bool expMain = false, expRe = false;
        for (const auto& s : img.exports) {
            if (s.name == "_main" &&
                s.kind == dc::SymbolKind::Function &&
                s.value == 0x100000000ull)
                expMain = true;
            if (s.name == "LibSys._real" &&
                s.kind == dc::SymbolKind::External)
                expRe = true;
        }
        CHECK(expMain);
        CHECK(expRe);

        // Function starts -> Function symbols at __TEXT+delta addresses
        // (Function kind, not Label: ImageProgramView drops Labels, so
        // function-starts inventory only reaches consumers as Functions).
        bool fs1 = false, fs2 = false;
        for (const auto& s : img.symbols) {
            if (s.name == "fn_100000020" &&
                s.kind == dc::SymbolKind::Function &&
                s.value == 0x100000020ull)
                fs1 = true;
            if (s.name == "fn_100000030" &&
                s.kind == dc::SymbolKind::Function &&
                s.value == 0x100000030ull)
                fs2 = true;
        }
        CHECK(fs1);
        CHECK(fs2);
        std::remove(path);
    }

    // ---- thin Mach-O-64 LE: LC_DYLD_CHAINED_FIXUPS ----
    // One __TEXT segment (vmaddr 0x100000000, fileoff 0x200,
    // filesize 0x100) + the fixups blob @0x400: imports table names
    // "_printf"; one page chain holds a bind entry (ordinal 0, next=2)
    // then a rebase entry (target 0x100000100).
    {
        std::vector<uint8_t> b(0x600, 0);
        const auto put16 = [&](size_t o, uint16_t v) {
            b[o] = static_cast<uint8_t>(v);
            b[o + 1] = static_cast<uint8_t>(v >> 8);
        };
        const auto put32 = [&](size_t o, uint32_t v) {
            for (int i = 0; i < 4; ++i)
                b[o + i] = static_cast<uint8_t>(v >> (8 * i));
        };
        const auto put64 = [&](size_t o, uint64_t v) {
            for (int i = 0; i < 8; ++i)
                b[o + i] = static_cast<uint8_t>(v >> (8 * i));
        };

        // mach_header_64: ncmds=2, sizeofcmds=152+16=168.
        b[0] = 0xcf; b[1] = 0xfa; b[2] = 0xed; b[3] = 0xfe;
        put32(4, 0x01000007);   // CPU_TYPE_X86_64
        put32(8, 0);
        put32(12, 2);
        put32(16, 2);
        put32(20, 168);
        put32(24, 0);
        put32(28, 0);

        // LC_SEGMENT_64 __TEXT @0x20 (cmdsize 72, nsects=0).
        size_t c = 0x20;
        put32(c + 0, 0x19);
        put32(c + 4, 72);
        std::memcpy(&b[c + 8], "__TEXT", 6);
        put64(c + 24, 0x100000000ull);
        put64(c + 32, 0x100);
        put64(c + 40, 0x200);
        put64(c + 48, 0x100);
        put32(c + 56, 5);
        put32(c + 60, 5);
        put32(c + 64, 0);
        put32(c + 68, 0);

        // LC_DYLD_CHAINED_FIXUPS @0x68 (linkedit_data_command,
        // cmd = 0x80000034, cmdsize 16): dataoff=0x400, datasize=77
        // (symbols pool's trailing NUL sits at blob offset 76).
        c = 0x68;
        put32(c + 0, 0x80000034u);
        put32(c + 4, 16);
        put32(c + 8, 0x400);
        put32(c + 12, 77);

        // Fixups blob @0x400 (76 bytes):
        //   header: version=0, starts=32, imports=64, symbols=68,
        //           count=1, fmt=1, symfmt=0.
        put32(0x400 + 0, 0);
        put32(0x400 + 4, 32);
        put32(0x400 + 8, 64);
        put32(0x400 + 12, 68);
        put32(0x400 + 16, 1);
        put32(0x400 + 20, 1);
        put32(0x400 + 24, 0);
        // starts_in_image @0x420: seg_count=1, seg_info_offset=8.
        put32(0x420, 1);
        put32(0x424, 8);
        // starts_in_segment @0x428: size=24, page_size=0x1000,
        // ptr_format=2, segment_offset=0x100000000, max_valid=0,
        // page_count=1, page_start=0x40.
        put32(0x428, 24);
        put16(0x42c, 0x1000);
        put16(0x42e, 2);
        put64(0x430, 0x100000000ull);
        put32(0x438, 0);
        put16(0x43c, 1);
        put16(0x43e, 0x40);
        // imports @0x440: w0 = lib_ordinal 1 | name_offset 1 << 9.
        put32(0x440, 1 | (1u << 9));
        // symbols pool @0x444: "\0_printf\0".
        const char ps[] = "\0_printf\0";
        std::memcpy(&b[0x444], ps, sizeof(ps));

        // Chain slots (segment file offset 0x200 + chainPos):
        //   @0x240 chainPos 0x40: bind, ordinal 0, next=2 ->
        //     0x100000040 JumpSlot "_printf".
        //   @0x248 chainPos 0x48: rebase target 0x100000100, next=0.
        put64(0x240, (1ull << 63) | (2ull << 51));
        put64(0x248, 0x100000100ull);

        const char* path = "dc_test_macho_chain";
        writeBin(path, b);
        auto res = dc::BinaryImage::loadMachO(path);
        CHECK(res.has_value());
        if (!res) {
            std::cerr << "testBinaryImageMachO chained load failed: "
                      << res.error << "\n";
            std::remove(path);
            return;
        }
        const dc::BinaryImage& img = *res;

        CHECK(img.arch() == dc::ArchId::X64);
        bool impPrintf = false;
        for (const auto& s : img.imports) {
            if (s.name == "_printf" &&
                s.kind == dc::SymbolKind::External)
                impPrintf = true;
        }
        CHECK(impPrintf);
        bool js = false, reb = false;
        for (const auto& r : img.relocations) {
            if (r.kind == dc::RelocKind::JumpSlot &&
                r.offset == 0x100000040ull && r.symbol == "_printf")
                js = true;
            if (r.kind == dc::RelocKind::Absolute64 &&
                r.offset == 0x100000048ull &&
                r.target == 0x100000100ull)
                reb = true;
        }
        CHECK(js);
        CHECK(reb);
        std::remove(path);
    }

    // ---- LC_THREAD/LC_UNIXTHREAD entry state (no LC_MAIN) ----
    // Minimal thin Mach-O-64 LE: one LC_SEGMENT_64 (empty __TEXT) plus a
    // thread_command whose flavor selects the entry-PC layout. x86_64
    // uses x86_THREAD_STATE64 (flavor 4, count 42, rip at u32 idx 32);
    // arm64 uses ARM_THREAD_STATE64 (flavor 6, count 68, pc at u32 idx
    // 64). The decoded PC is an absolute VA -> entryPoints[0].
    {
        const auto buildThread = [](uint32_t cputype, uint32_t flavor,
                                    uint32_t count, size_t pcWord,
                                    uint64_t pcVal) {
            std::vector<uint8_t> b(0x400, 0);
            const auto put32 = [&](size_t o, uint32_t v) {
                for (int i = 0; i < 4; ++i)
                    b[o + i] = static_cast<uint8_t>(v >> (8 * i));
            };
            const auto put64 = [&](size_t o, uint64_t v) {
                for (int i = 0; i < 8; ++i)
                    b[o + i] = static_cast<uint8_t>(v >> (8 * i));
            };
            b[0] = 0xcf; b[1] = 0xfa; b[2] = 0xed; b[3] = 0xfe;
            put32(4, cputype);
            put32(8, 0);
            put32(12, 2);              // MH_EXECUTE
            put32(16, 2);              // ncmds
            put32(20, 72 + 16 + count * 4);
            // LC_SEGMENT_64 __TEXT @0x20 (nsects=0, empty file range).
            size_t c = 0x20;
            put32(c + 0, 0x19);
            put32(c + 4, 72);
            std::memcpy(&b[c + 8], "__TEXT", 6);
            put64(c + 24, 0x100000000ull);  // vmaddr
            put64(c + 32, 0x1000);          // vmsize
            put64(c + 40, 0);               // fileoff
            put64(c + 48, 0);               // filesize
            put32(c + 56, 5);
            put32(c + 60, 5);
            put32(c + 64, 0);               // nsects
            // LC_UNIXTHREAD @0x68: flavor/count + count u32 state words.
            c = 0x68;
            put32(c + 0, 0x5);
            put32(c + 4, 16 + count * 4);
            put32(c + 8, flavor);
            put32(c + 12, count);
            put64(c + 16 + pcWord * 4, pcVal);
            return b;
        };
        const char* path = "dc_test_macho_thread";
        {
            // x86_64: rip = 0x100000500.
            auto b = buildThread(0x01000007, 4, 42, 32, 0x100000500ull);
            writeBin(path, b);
            auto res = dc::BinaryImage::loadMachO(path);
            CHECK(res.has_value());
            if (res) {
                CHECK(res->entry() == 0x100000500ull);
                CHECK(res->entryPoints.size() == 1);
            }
            std::remove(path);
        }
        {
            // arm64: pc = 0x100000600 (ARM_THREAD_STATE64).
            auto b = buildThread(0x0100000c, 6, 68, 64, 0x100000600ull);
            writeBin(path, b);
            auto res = dc::BinaryImage::loadMachO(path);
            CHECK(res.has_value());
            if (res) {
                CHECK(res->entry() == 0x100000600ull);
                CHECK(res->arch() == dc::ArchId::AARCH64);
            }
            std::remove(path);
        }
        {
            // Unknown flavor: no entry recorded, load still succeeds.
            auto b = buildThread(0x01000007, 9, 42, 32, 0x100000500ull);
            writeBin(path, b);
            auto res = dc::BinaryImage::loadMachO(path);
            CHECK(res.has_value());
            if (res) CHECK(res->entryPoints.empty());
            std::remove(path);
        }
        {
            // Truncated state (count exceeds cmdsize) fails cleanly.
            auto b = buildThread(0x01000007, 4, 42, 32, 0x100000500ull);
            const auto put32m = [&](std::vector<uint8_t>& v, size_t o,
                                    uint32_t x) {
                for (int i = 0; i < 4; ++i)
                    v[o + i] = static_cast<uint8_t>(x >> (8 * i));
            };
            put32m(b, 20, 72 + 24);             // sizeofcmds (2 cmds)
            put32m(b, 0x68 + 4, 24);            // thread cmdsize = 24
            writeBin(path, b);
            CHECK(!dc::BinaryImage::loadMachO(path).has_value());
            std::remove(path);
        }
    }

    // ---- malformed inputs fail cleanly ----
    {
        const auto good = buildThin64(0x0100000c);
        const char* bad = "dc_test_macho_bad";
        // Not Mach-O at all.
        {
            const std::vector<uint8_t> junk = {'n', 'o', 't', 'm', 'o'};
            writeBin(bad, junk);
            CHECK(!dc::BinaryImage::loadMachO(bad).has_value());
        }
        // Truncated header (< 32 bytes for 64-bit).
        {
            writeBin(bad, std::vector<uint8_t>(good.begin(),
                                               good.begin() + 16));
            CHECK(!dc::BinaryImage::loadMachO(bad).has_value());
        }
        // Truncated inside the load-command region.
        {
            writeBin(bad, std::vector<uint8_t>(good.begin(),
                                               good.begin() + 0x100));
            CHECK(!dc::BinaryImage::loadMachO(bad).has_value());
        }
        std::remove(bad);

        const auto put32m = [](std::vector<uint8_t>& b, size_t o,
                               uint32_t v) {
            for (int i = 0; i < 4; ++i)
                b[o + i] = static_cast<uint8_t>(v >> (8 * i));
        };
        // nsects exceeds the segment command's section table.
        {
            auto b = good;
            put32m(b, 0x20 + 64, 5);  // LC_SEGMENT_64.nsects = 5
            writeBin(bad, b);
            CHECK(!dc::BinaryImage::loadMachO(bad).has_value());
        }
        // LC_SYMTAB symoff wild.
        {
            auto b = good;
            put32m(b, 0x1a0 + 8, 0xfffff000u);
            writeBin(bad, b);
            CHECK(!dc::BinaryImage::loadMachO(bad).has_value());
        }
        // LC_MAIN cmdsize too small.
        {
            auto b = good;
            put32m(b, 0x1b8 + 4, 8);
            writeBin(bad, b);
            CHECK(!dc::BinaryImage::loadMachO(bad).has_value());
        }
        // ncmds beyond the command region.
        {
            auto b = good;
            put32m(b, 16, 0x100);
            writeBin(bad, b);
            CHECK(!dc::BinaryImage::loadMachO(bad).has_value());
        }
        std::remove(bad);

        // Fat: nfat_arch absurd; slice offset out of bounds.
        {
            std::vector<uint8_t> f(0x40, 0);
            f[0] = 0xca; f[1] = 0xfe; f[2] = 0xba; f[3] = 0xbe;
            const auto put32be = [&](size_t o, uint32_t v) {
                for (int i = 0; i < 4; ++i)
                    f[o + i] = static_cast<uint8_t>(v >> (24 - 8 * i));
            };
            put32be(4, 0x10000);  // absurd slice count
            writeBin(bad, f);
            CHECK(!dc::BinaryImage::loadMachO(bad).has_value());

            std::vector<uint8_t> f2(0x28, 0);
            f2[0] = 0xca; f2[1] = 0xfe; f2[2] = 0xba; f2[3] = 0xbe;
            const auto put32be2 = [&](size_t o, uint32_t v) {
                for (int i = 0; i < 4; ++i)
                    f2[o + i] = static_cast<uint8_t>(v >> (24 - 8 * i));
            };
            put32be2(4, 1);
            put32be2(8, 0x0100000c);
            put32be2(16, 0xfffff000u);  // slice offset wild
            put32be2(20, 0x100);
            writeBin(bad, f2);
            CHECK(!dc::BinaryImage::loadMachO(bad).has_value());
            std::remove(bad);
        }
    }
}

void testIndirectJumpCfg() {
    // Code after an indirect jump is reachable only through the statically
    // unknown indirect edge (e.g. jump-table case bodies). buildFunction must
    // keep those blocks; without an indirect jump, dead code stays dropped.
    const auto buildElf = [](const uint32_t text[4]) {
        // header(52) + .text(16) + .shstrtab(17) + pad(3) + 3 shdrs(120)
        std::vector<uint8_t> bytes(52 + 16 + 17 + 3 + 120, 0);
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
        put32(24, 0x1000);  // entry
        put32(32, 88);      // shoff
        put16(40, 52);      // ehsize
        put16(46, 40);      // shentsize
        put16(48, 3);       // shnum
        put16(50, 2);       // shstrndx
        for (int i = 0; i < 4; ++i) put32(52 + 4 * i, text[i]);
        const char* names = "\0.text\0.shstrtab\0";
        for (int i = 0; i < 17; ++i) bytes[68 + i] = static_cast<uint8_t>(names[i]);
        // .text shdr at 88+40: name=1 PROGBITS ALLOC|EXEC addr=0x1000 off=52 size=16
        put32(128 + 0, 1); put32(128 + 4, 1); put32(128 + 8, 6);
        put32(128 + 12, 0x1000); put32(128 + 16, 52); put32(128 + 20, 16);
        // .shstrtab shdr at 88+80: name=7 STRTAB off=68 size=17
        put32(168 + 0, 7); put32(168 + 4, 3);
        put32(168 + 16, 68); put32(168 + 20, 17);
        return bytes;
    };
    const auto load = [](const std::vector<uint8_t>& bytes) {
        const char* path = "dc_test_ijcfg.elf";
        {
            std::ofstream out(path, std::ios::binary);
            out.write(reinterpret_cast<const char*>(bytes.data()),
                      static_cast<std::streamsize>(bytes.size()));
        }
        std::string error;
        auto elf = dc::ElfFile::load(path);
        std::remove(path);
        return elf;
    };

    // lui t0,0x1 ; jr t0 ; addi a0,x0,7 ; ret  — case body after the jr.
    const uint32_t indirect[4] = {0x000012b7u, 0x00028067u, 0x00700513u, 0x00008067u};
    auto elf = load(buildElf(indirect));
    CHECK(elf.has_value());
    if (elf) {
        dc::ElfSymbol sym;
        sym.name = "jf";
        sym.value = 0x1000;
        sym.size = 16;
        std::string error;
        auto fn = dc::buildFunction(*elf, sym);
        CHECK(fn.has_value());
        if (fn) {
            CHECK(fn->hasIndirectJump);
            CHECK(fn->blocks.size() == 2);
            if (fn->blocks.size() == 2) {
                CHECK(fn->blocks[0].start == 0x1000);
                CHECK(fn->blocks[0].term.kind == dc::TermKind::IndirectJump);
                CHECK(fn->blocks[1].start == 0x1008);
                CHECK(fn->blocks[1].term.kind == dc::TermKind::Return);
            }
        }
    }

    // addi a0,x0,1 ; ret ; addi a0,x0,7 ; ret — no indirect jump: the trailing
    // dead code must still be dropped (existing behavior unchanged).
    const uint32_t direct[4] = {0x00100513u, 0x00008067u, 0x00700513u, 0x00008067u};
    elf = load(buildElf(direct));
    CHECK(elf.has_value());
    if (elf) {
        dc::ElfSymbol sym;
        sym.name = "df";
        sym.value = 0x1000;
        sym.size = 16;
        std::string error;
        auto fn = dc::buildFunction(*elf, sym);
        CHECK(fn.has_value());
        if (fn) {
            CHECK(!fn->hasIndirectJump);
            CHECK(fn->blocks.size() == 1);
        }
    }
}

void testCondIndirectJump() {
    // Conditional indirect terminator (`if (cond) goto *targetExpr`,
    // else fall through) — the shape SLEIGH CBRANCH produces for PPC
    // bclr/bcctr. The taken edge is dynamic; the not-taken edge is a
    // real CFG edge that must keep its block reachable and emit after
    // the guarded goto.
    dc::Function fn;
    fn.name = "ci";
    fn.address = 0x1000;
    fn.entry = 0;
    fn.hasIndirectJump = true;
    dc::BasicBlock b0;
    b0.id = 0; b0.start = 0x1000; b0.end = 0x1004;
    b0.term.kind = dc::TermKind::IndirectJump;
    b0.term.cond = dc::Expr::makeBin(dc::BinOp::Ne,
        dc::Expr::makeReg(dc::rv::A0), dc::Expr::makeImm(0));
    b0.term.targetExpr = dc::Expr::makeReg(dc::rv::T0);
    b0.term.fallthrough = 0x1004;
    b0.succ = {1};
    dc::BasicBlock b1;
    b1.id = 1; b1.start = 0x1004; b1.end = 0x1008;
    b1.term.kind = dc::TermKind::Return;
    b1.succ = {};
    fn.blocks = {b0, b1};

    dc::ElfFile emptyElf;
    const std::string out = dc::emitFunction(fn, emptyElf);
    CHECK(out.find("goto *((void *)(intptr_t)") != std::string::npos);
    CHECK(out.find("if (") != std::string::npos);
    CHECK(out.find("return") != std::string::npos);
}

void testEmitPolish() {
    // Large immediates print as hex, small ones stay decimal.
    CHECK(dc::formatExpr(dc::Expr::makeImm(0x12345678)) == "0x12345678");
    CHECK(dc::formatExpr(dc::Expr::makeImm(-4096)) == "-0x1000");
    CHECK(dc::formatExpr(dc::Expr::makeImm(4095)) == "4095");
    CHECK(dc::formatExpr(dc::Expr::makeImm(-1)) == "-1");

    // Symbol names that collide with C++ keywords get sanitized.
    dc::Function kw;
    kw.name = "class";
    kw.address = 0x1000;
    dc::ElfFile emptyElf;
    const std::string kwOut = dc::emitFunction(kw, emptyElf);
    CHECK(kwOut.find("class_") != std::string::npos);

    // A conditional branch whose fallthrough leaves the function is a
    // conditional tail call on the not-taken path, not a fabricated return.
    dc::Function fn;
    fn.name = "f";
    fn.address = 0x1000;
    dc::BasicBlock b0;
    b0.id = 0;
    b0.start = 0x1000;
    b0.end = 0x1004;
    b0.term.kind = dc::TermKind::CondJump;
    b0.term.cond = dc::Expr::makeBin(dc::BinOp::Ne, dc::Expr::makeReg(dc::rv::A0), dc::Expr::makeImm(0));
    b0.term.target = 0x1004;
    b0.term.fallthrough = 0x9000;
    b0.succ = {1};
    dc::BasicBlock b1;
    b1.id = 1;
    b1.start = 0x1004;
    b1.end = 0x1008;
    b1.term.kind = dc::TermKind::Return;
    fn.blocks = {b0, b1};
    fn.entry = 0;
    const std::string out = dc::emitFunction(fn, emptyElf);
    CHECK(out.find("sub_9000") != std::string::npos);

    // Both edges external: both paths must call out.
    fn.blocks.resize(1);
    fn.blocks[0].succ.clear();
    fn.blocks[0].term.target = 0x9000;
    fn.blocks[0].term.fallthrough = 0xa000;
    const std::string out2 = dc::emitFunction(fn, emptyElf);
    CHECK(out2.find("sub_9000") != std::string::npos);
    CHECK(out2.find("sub_a000") != std::string::npos);

    // Type-aware cast elision: a provably-int32 composite operand of >> drops
    // the (int32_t) wrap but keeps needed parens; a uint32 load keeps it.
    const auto a0 = dc::Expr::makeReg(dc::rv::A0);
    const auto a1 = dc::Expr::makeReg(dc::rv::A1);
    const auto sarAdd = dc::formatExpr(dc::Expr::makeBin(dc::BinOp::Sar,
        dc::Expr::makeBin(dc::BinOp::Add, a0, dc::Expr::makeImm(7)),
        dc::Expr::makeImm(3)));
    CHECK(sarAdd == "((a0 + 7) >> 3)");
    const auto sarU32 = dc::formatExpr(dc::Expr::makeBin(dc::BinOp::Sar,
        dc::Expr::makeLoad(a1, 4, false), dc::Expr::makeImm(3)));
    CHECK(sarU32.find("(int32_t)") != std::string::npos);
    // Provably-uint32 operands of >>u drop (uint32_t); signed composites keep it.
    const auto shrDivu = dc::formatExpr(dc::Expr::makeBin(dc::BinOp::Shr,
        dc::Expr::makeBin(dc::BinOp::DivU, a0, a1), dc::Expr::makeImm(3)));
    CHECK(shrDivu.find("(uint32_t)(uint32_t)") == std::string::npos);
    const auto shrAdd = dc::formatExpr(dc::Expr::makeBin(dc::BinOp::Shr,
        dc::Expr::makeBin(dc::BinOp::Add, a0, a1), dc::Expr::makeImm(3)));
    CHECK(shrAdd.find("(uint32_t)(a0 + a1)") != std::string::npos);

    // Fma printing: all four sign variants must produce balanced parens.
    // fmaOp 1 (fmsub: a*b-c) regressed by dropping the fma call's closing
    // paren — `fmaf(v0, v1, -(v2)` — so pin the exact spellings.
    const auto fa = dc::Expr::makeSsa(0);
    const auto fb = dc::Expr::makeSsa(1);
    const auto fc = dc::Expr::makeSsa(2);
    {
        CHECK(dc::formatExpr(dc::Expr::makeFma(0, 4, fa, fb, fc)) ==
              "fmaf(v0, v1, v2)");
        CHECK(dc::formatExpr(dc::Expr::makeFma(1, 4, fa, fb, fc)) ==
              "fmaf(v0, v1, -(v2))");
        CHECK(dc::formatExpr(dc::Expr::makeFma(2, 4, fa, fb, fc)) ==
              "fmaf(-v0, v1, v2)");
        CHECK(dc::formatExpr(dc::Expr::makeFma(3, 4, fa, fb, fc)) ==
              "-(fmaf(v0, v1, v2))");
        // Double precision drops the f suffix; the paren fix applies there too.
        CHECK(dc::formatExpr(dc::Expr::makeFma(1, 8, fa, fb, fc)) ==
              "fma(v0, v1, -(v2))");
    }
}

void testFrameRecovery() {
    // sp -= 16; [sp+12] = ra; a0 = 2; ra = [sp+12]; sp += 16; return
    // The closed ra save/restore pair and the frame adjustments must vanish.
    dc::Function fn;
    fn.name = "f";
    fn.address = 0x1000;
    dc::BasicBlock b;
    b.id = 0;
    b.start = 0x1000;
    b.end = 0x1020;
    const auto spPlus = [](int k) {
        return dc::Expr::makeBin(dc::BinOp::Add, dc::Expr::makeReg(dc::rv::SP), dc::Expr::makeImm(k));
    };
    b.stmts.push_back(dc::Stmt::makeAssign(dc::rv::SP, spPlus(-16)));
    b.stmts.push_back(dc::Stmt::makeStore(spPlus(12), dc::Expr::makeReg(dc::rv::RA), 4));
    b.stmts.push_back(dc::Stmt::makeAssign(dc::rv::A0, dc::Expr::makeImm(2)));
    b.stmts.push_back(dc::Stmt::makeAssign(dc::rv::RA, dc::Expr::makeLoad(spPlus(12), 4, true)));
    b.stmts.push_back(dc::Stmt::makeAssign(dc::rv::SP, spPlus(16)));
    b.term.kind = dc::TermKind::Return;
    fn.blocks.push_back(b);

    dc::recoverFrame(fn);

    // `a0 = 2` folds into the return value; nothing else may remain.
    CHECK(fn.blocks[0].stmts.empty());
    CHECK(fn.blocks[0].term.retVal &&
          fn.blocks[0].term.retVal->kind == dc::Expr::Kind::Imm &&
          fn.blocks[0].term.retVal->imm == 2);
    for (const auto& stmt : fn.blocks[0].stmts) {
        CHECK(stmt.kind != dc::StmtKind::Store);
        if (stmt.kind == dc::StmtKind::Assign) {
            CHECK(stmt.dst != dc::rv::SP);
            CHECK(stmt.dst != dc::rv::RA);
            CHECK(!dc::exprReadsReg(stmt.value, dc::rv::SP));
        }
    }
}

void testFrameRecoveryAbort() {
    // Byte-wide stack access: recovery must bail out and leave the IR intact.
    dc::Function fn;
    fn.name = "f";
    fn.address = 0x1000;
    dc::BasicBlock b;
    b.id = 0;
    b.start = 0x1000;
    b.end = 0x1010;
    const auto spPlus = [](int k) {
        return dc::Expr::makeBin(dc::BinOp::Add, dc::Expr::makeReg(dc::rv::SP), dc::Expr::makeImm(k));
    };
    b.stmts.push_back(dc::Stmt::makeAssign(dc::rv::SP, spPlus(-16)));
    b.stmts.push_back(dc::Stmt::makeStore(spPlus(8), dc::Expr::makeImm(65), 1));
    b.stmts.push_back(dc::Stmt::makeAssign(dc::rv::SP, spPlus(16)));
    b.term.kind = dc::TermKind::Return;
    fn.blocks.push_back(b);

    dc::recoverFrame(fn);

    CHECK(fn.blocks[0].stmts.size() == 3);
    if (fn.blocks[0].stmts.size() == 3) {
        CHECK(fn.blocks[0].stmts[1].kind == dc::StmtKind::Store);
    }
}

void testFrameRecoveryOverlapAbort() {
    // Overlapping word accesses at *different* offsets: sw -20(sp) covers
    // [-20,-16) and sw -18(sp) covers [-18,-14). Promoting both to
    // independent slot registers would lose the half-word clobber, so
    // recovery must bail and leave the IR intact.
    dc::Function fn;
    fn.name = "f";
    fn.address = 0x1000;
    dc::BasicBlock b;
    b.id = 0;
    b.start = 0x1000;
    b.end = 0x1010;
    const auto spPlus = [](int k) {
        return dc::Expr::makeBin(dc::BinOp::Add, dc::Expr::makeReg(dc::rv::SP), dc::Expr::makeImm(k));
    };
    b.stmts.push_back(dc::Stmt::makeAssign(dc::rv::SP, spPlus(-32)));
    b.stmts.push_back(dc::Stmt::makeStore(spPlus(12), dc::Expr::makeReg(dc::rv::A0), 4));
    b.stmts.push_back(dc::Stmt::makeStore(spPlus(14), dc::Expr::makeReg(dc::rv::A1), 4));
    b.stmts.push_back(dc::Stmt::makeAssign(dc::rv::A2,
                                           dc::Expr::makeLoad(spPlus(12), 4, true)));
    b.stmts.push_back(dc::Stmt::makeAssign(dc::rv::SP, spPlus(32)));
    b.term.kind = dc::TermKind::Return;
    fn.blocks.push_back(b);

    dc::recoverFrame(fn);

    // Recovery aborted: all five statements survive, stores stay stores.
    CHECK(fn.blocks[0].stmts.size() == 5);
    if (fn.blocks[0].stmts.size() == 5) {
        CHECK(fn.blocks[0].stmts[1].kind == dc::StmtKind::Store);
        CHECK(fn.blocks[0].stmts[2].kind == dc::StmtKind::Store);
        CHECK(fn.blocks[0].stmts[0].dst == dc::rv::SP);
        CHECK(fn.blocks[0].stmts[4].dst == dc::rv::SP);
    }
}

void testFramePointerRecovery() {
    // GCC -O0 shape: sp -= 32; save ra/s0; s0 = sp + 32; locals accessed as
    // s0 - N (word slots promote, the byte slot stays a raw deref).
    dc::Function fn;
    fn.name = "f";
    fn.address = 0x1000;
    dc::BasicBlock b;
    b.id = 0;
    b.start = 0x1000;
    b.end = 0x1040;
    const auto spK = [](int k) {
        return dc::Expr::makeBin(dc::BinOp::Add, dc::Expr::makeReg(dc::rv::SP),
                                 dc::Expr::makeImm(k));
    };
    const auto s0K = [](int k) {
        return dc::Expr::makeBin(dc::BinOp::Sub, dc::Expr::makeReg(dc::rv::S0),
                                 dc::Expr::makeImm(k));
    };
    b.stmts.push_back(dc::Stmt::makeAssign(dc::rv::SP, spK(-32)));
    b.stmts.push_back(dc::Stmt::makeStore(spK(28), dc::Expr::makeReg(dc::rv::RA), 4));
    b.stmts.push_back(dc::Stmt::makeStore(spK(24), dc::Expr::makeReg(dc::rv::S0), 4));
    b.stmts.push_back(dc::Stmt::makeAssign(dc::rv::S0, spK(32)));
    b.stmts.push_back(dc::Stmt::makeStore(s0K(20), dc::Expr::makeReg(dc::rv::A0), 4));
    b.stmts.push_back(dc::Stmt::makeAssign(dc::rv::A2,
                                           dc::Expr::makeLoad(s0K(20), 4, true)));
    b.stmts.push_back(dc::Stmt::makeStore(s0K(21), dc::Expr::makeReg(dc::rv::A2), 1));
    b.stmts.push_back(dc::Stmt::makeAssign(dc::rv::RA,
                                           dc::Expr::makeLoad(spK(28), 4, true)));
    b.stmts.push_back(dc::Stmt::makeAssign(dc::rv::S0,
                                           dc::Expr::makeLoad(spK(24), 4, true)));
    b.stmts.push_back(dc::Stmt::makeAssign(dc::rv::SP, spK(32)));
    b.term.kind = dc::TermKind::Return;
    b.term.retVal = dc::Expr::makeReg(dc::rv::A0);
    fn.blocks.push_back(b);

    dc::recoverFrame(fn);

    const auto& stmts = fn.blocks[0].stmts;
    // No sp adjustments and no surviving fp-setup assign.
    for (const auto& s : stmts) {
        if (s.kind == dc::StmtKind::Assign) {
            CHECK(s.dst != dc::rv::SP);
            CHECK(!(s.dst == dc::rv::S0 && dc::exprReadsReg(s.value, dc::rv::SP)));
        }
    }
    // The frame pointer is fully substituted: nothing reads s0 anymore, and
    // the word slots promoted away — the only memory op left is the raw
    // byte store (its width survives in the dereference).
    bool sawByteStore = false;
    bool sawWideMem = false;
    for (const auto& s : stmts) {
        if (dc::exprReadsReg(s.kind == dc::StmtKind::Assign ? s.value : nullptr, dc::rv::S0))
            CHECK(false);
        if (s.kind == dc::StmtKind::Store) {
            CHECK(!dc::exprReadsReg(s.addr, dc::rv::S0));
            CHECK(!dc::exprReadsReg(s.value, dc::rv::S0));
            if (s.width == 1) sawByteStore = true;
            if (s.width == 4) sawWideMem = true;
        }
        if (s.kind == dc::StmtKind::Assign && s.value &&
            s.value->kind == dc::Expr::Kind::Load)
            sawWideMem = true;
    }
    CHECK(sawByteStore);
    CHECK(!sawWideMem);
}

void testFrameStructRecovery() {
    // Heuristic stack-struct recovery: promoted frame slots (0x100 + depth)
    // at consecutive 4-byte depths group into a packed struct whose members
    // print `s.f_<off>`; gapped and single slots stay scalar `local_N`.
    dc::ElfFile emptyElf;
    const auto slotReg = [](int depth) { return 0x100 + static_cast<uint32_t>(depth); };
    const auto oneBlock = [](std::vector<dc::Stmt> stmts, dc::ExprPtr retVal) {
        dc::Function fn;
        fn.name = "f";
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
    };
    const auto add3 = [](uint32_t a, uint32_t b, uint32_t c) {
        return dc::Expr::makeBin(dc::BinOp::Add,
                                 dc::Expr::makeBin(dc::BinOp::Add,
                                                   dc::Expr::makeReg(a),
                                                   dc::Expr::makeReg(b)),
                                 dc::Expr::makeReg(c));
    };
    {   // Adjacent depths 4/8 form one struct; the gapped depth-16 slot
        // stays a scalar local.
        auto fn = oneBlock(
            {dc::Stmt::makeAssign(slotReg(4), dc::Expr::makeReg(dc::rv::A0)),
             dc::Stmt::makeAssign(slotReg(8), dc::Expr::makeReg(dc::rv::A1)),
             dc::Stmt::makeAssign(slotReg(16), dc::Expr::makeReg(dc::rv::A2))},
            add3(slotReg(4), slotReg(8), slotReg(16)));
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("struct __attribute__((packed)) S_frame_4") != std::string::npos);
        CHECK(out.find("struct S_frame_4 s = {0};") != std::string::npos);
        CHECK(out.find("s.f_0 = a0;") != std::string::npos);
        CHECK(out.find("s.f_4 = a1;") != std::string::npos);
        CHECK(out.find("local_16 = a2;") != std::string::npos ||
              out.find("int32_t local_16 = a2;") != std::string::npos);
        CHECK(out.find("return s.f_0 + s.f_4 + local_16;") != std::string::npos);
        CHECK(out.find("local_4") == std::string::npos);
        CHECK(out.find("local_8") == std::string::npos);
    }
    {   // Gapped slots (depths 4 and 16) never merge: both stay scalar.
        auto fn = oneBlock(
            {dc::Stmt::makeAssign(slotReg(4), dc::Expr::makeReg(dc::rv::A0)),
             dc::Stmt::makeAssign(slotReg(16), dc::Expr::makeReg(dc::rv::A1))},
            dc::Expr::makeBin(dc::BinOp::Add, dc::Expr::makeReg(slotReg(4)),
                              dc::Expr::makeReg(slotReg(16))));
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("S_frame") == std::string::npos);
        CHECK(out.find("local_4") != std::string::npos);
        CHECK(out.find("local_16") != std::string::npos);
    }
    {   // A single slot never forms a struct.
        auto fn = oneBlock(
            {dc::Stmt::makeAssign(slotReg(4), dc::Expr::makeReg(dc::rv::A0))},
            dc::Expr::makeReg(slotReg(4)));
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("S_frame") == std::string::npos);
        CHECK(out.find("local_4") != std::string::npos);
    }
    {   // DWARF frame slots win: the same adjacent slots stay scalar when
        // debug info already names stack accesses for the function.
        auto fn = oneBlock(
            {dc::Stmt::makeAssign(slotReg(4), dc::Expr::makeReg(dc::rv::A0)),
             dc::Stmt::makeAssign(slotReg(8), dc::Expr::makeReg(dc::rv::A1))},
            dc::Expr::makeBin(dc::BinOp::Add, dc::Expr::makeReg(slotReg(4)),
                              dc::Expr::makeReg(slotReg(8))));
        dc::FnFrameSlots fs;
        fs[0x1000] = {dc::FrameSlot{-4, "x", "int32_t", 4, false}};
        const std::string out = dc::emitFunction(
            fn, emptyElf, true, nullptr, nullptr, nullptr, nullptr,
            nullptr, nullptr, &fs);
        CHECK(out.find("S_frame") == std::string::npos);
        CHECK(out.find("s.f_0") == std::string::npos);
        CHECK(out.find("local_4") != std::string::npos);
        CHECK(out.find("local_8") != std::string::npos);
    }
    {   // Three contiguous slots produce f_0/f_4/f_8 in one struct.
        auto fn = oneBlock(
            {dc::Stmt::makeAssign(slotReg(4), dc::Expr::makeReg(dc::rv::A0)),
             dc::Stmt::makeAssign(slotReg(8), dc::Expr::makeReg(dc::rv::A1)),
             dc::Stmt::makeAssign(slotReg(12), dc::Expr::makeReg(dc::rv::A2))},
            add3(slotReg(4), slotReg(8), slotReg(12)));
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("S_frame_4") != std::string::npos);
        CHECK(out.find("s.f_0") != std::string::npos);
        CHECK(out.find("s.f_4") != std::string::npos);
        CHECK(out.find("s.f_8") != std::string::npos);
    }
}

void testSignatureAndSimplify() {
    dc::Function fn;
    fn.name = "f";
    fn.address = 0x1000;
    dc::BasicBlock block;
    block.id = 0;
    block.start = 0x1000;
    block.end = 0x1008;
    block.stmts.push_back(dc::Stmt::makeAssign(
        dc::rv::A0, dc::Expr::makeBin(dc::BinOp::Add, dc::Expr::makeReg(dc::rv::A0),
                                      dc::Expr::makeReg(dc::rv::A1))));
    block.term.kind = dc::TermKind::Return;
    fn.blocks.push_back(block);

    auto sig = dc::analyzeSignature(fn);
    CHECK(sig.params.size() == 2);
    if (sig.params.size() == 2) {
        CHECK(sig.params[0] == dc::rv::A0);
        CHECK(sig.params[1] == dc::rv::A1);
    }

    fn.blocks[0].stmts.clear();
    fn.blocks[0].stmts.push_back(dc::Stmt::makeAssign(dc::rv::A0, dc::Expr::makeImm(2)));
    fn.blocks[0].stmts.push_back(dc::Stmt::makeAssign(dc::rv::A1, dc::Expr::makeImm(3)));
    fn.blocks[0].stmts.push_back(dc::Stmt::makeAssign(
        dc::rv::A0, dc::Expr::makeBin(dc::BinOp::Add, dc::Expr::makeReg(dc::rv::A0),
                                      dc::Expr::makeReg(dc::rv::A1))));
    dc::simplifyFunction(fn);
    CHECK(fn.blocks[0].term.retVal);
    CHECK(fn.blocks[0].term.retVal->kind == dc::Expr::Kind::Imm);
    CHECK(fn.blocks[0].term.retVal->imm == 5);
}

void testSsaStraightLine() {
    using namespace dc;
    Function fn;
    fn.name = "f";
    fn.address = 0x1000;
    BasicBlock b;
    b.id = 0; b.start = 0x1000; b.end = 0x100c;
    b.stmts.push_back(Stmt::makeAssign(rv::A0,
        Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0), Expr::makeReg(rv::A1))));
    b.stmts.push_back(Stmt::makeAssign(rv::A0,
        Expr::makeBin(BinOp::Mul, Expr::makeReg(rv::A0), Expr::makeImm(2))));
    b.term.kind = TermKind::Return;
    fn.blocks.push_back(b);
    fn.entry = 0;

    SsaForm ssa = constructSsa(fn);
    // a0: live-in + two defs = 3 versions; a1: live-in only = 1.
    CHECK(ssa.countVersions(rv::A0) == 3);
    CHECK(ssa.countVersions(rv::A1) == 1);
    // stmt0 reads the live-in a0 (block == -1).
    auto r0 = ssa.readVersion.find(std::make_tuple(0, 0, rv::A0));
    CHECK(r0 != ssa.readVersion.end());
    if (r0 != ssa.readVersion.end()) CHECK(ssa.version(r0->second).block == -1);
    // stmt1 reads the a0 defined by stmt0.
    auto r1 = ssa.readVersion.find(std::make_tuple(0, 1, rv::A0));
    CHECK(r1 != ssa.readVersion.end());
    if (r1 != ssa.readVersion.end()) {
        CHECK(ssa.version(r1->second).block == 0);
        CHECK(ssa.version(r1->second).stmt == 0);
    }
    // terminator reads the a0 defined by stmt1.
    auto rt = ssa.readVersion.find(std::make_tuple(0, 2, rv::A0));
    CHECK(rt != ssa.readVersion.end());
    if (rt != ssa.readVersion.end()) CHECK(ssa.version(rt->second).stmt == 1);
}

void testSsaDiamondPhi() {
    using namespace dc;
    Function fn;
    fn.name = "f";
    fn.address = 0x1000;
    BasicBlock b0;
    b0.id = 0; b0.start = 0x1000; b0.end = 0x1008;
    b0.term.kind = TermKind::CondJump;
    b0.term.cond = Expr::makeBin(BinOp::Lt, Expr::makeReg(rv::A0), Expr::makeReg(rv::A1));
    b0.term.target = 0x1010; b0.term.fallthrough = 0x1008;
    b0.succ = {2, 1};
    BasicBlock b1;
    b1.id = 1; b1.start = 0x1008; b1.end = 0x1010;
    b1.stmts.push_back(Stmt::makeAssign(rv::A0,
        Expr::makeBin(BinOp::Sub, Expr::makeReg(rv::A0), Expr::makeReg(rv::A1))));
    b1.term.kind = TermKind::Jump; b1.term.target = 0x1018; b1.succ = {3};
    BasicBlock b2;
    b2.id = 2; b2.start = 0x1010; b2.end = 0x1018;
    b2.stmts.push_back(Stmt::makeAssign(rv::A0,
        Expr::makeBin(BinOp::Sub, Expr::makeReg(rv::A1), Expr::makeReg(rv::A0))));
    b2.term.kind = TermKind::Jump; b2.term.target = 0x1018; b2.succ = {3};
    BasicBlock b3;
    b3.id = 3; b3.start = 0x1018; b3.end = 0x1020;
    b3.stmts.push_back(Stmt::makeAssign(rv::A0,
        Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0), Expr::makeImm(1))));
    b3.term.kind = TermKind::Return;
    fn.blocks = {b0, b1, b2, b3};
    fn.entry = 0;

    SsaForm ssa = constructSsa(fn);
    int phiId = -1;
    for (const auto& v : ssa.versions)
        if (v.reg == rv::A0 && v.isPhi && v.block == 3) phiId = static_cast<int>(v.id);
    CHECK(phiId >= 0);
    if (phiId >= 0) {
        const auto& phi = ssa.version(static_cast<uint32_t>(phiId));
        CHECK(phi.phiArgs.size() == 2);
        auto r = ssa.readVersion.find(std::make_tuple(3, 0, rv::A0));
        CHECK(r != ssa.readVersion.end());
        if (r != ssa.readVersion.end()) CHECK(r->second == static_cast<uint32_t>(phiId));
        bool sawB1 = false, sawB2 = false;
        for (uint32_t arg : phi.phiArgs) {
            const auto& av = ssa.version(arg);
            if (av.block == 1 && av.stmt == 0) sawB1 = true;
            if (av.block == 2 && av.stmt == 0) sawB2 = true;
        }
        CHECK(sawB1);
        CHECK(sawB2);
    }
}

void testSsaLoopPhi() {
    using namespace dc;
    Function fn;
    fn.name = "sum";
    fn.address = 0x1000;
    BasicBlock b0;
    b0.id = 0; b0.start = 0x1000; b0.end = 0x1008;
    b0.stmts.push_back(Stmt::makeAssign(rv::T0, Expr::makeImm(0)));
    b0.stmts.push_back(Stmt::makeAssign(rv::T1, Expr::makeImm(1)));
    b0.term.kind = TermKind::Jump; b0.term.target = 0x1008; b0.succ = {1};
    BasicBlock b1;
    b1.id = 1; b1.start = 0x1008; b1.end = 0x1010;
    b1.term.kind = TermKind::CondJump;
    b1.term.cond = Expr::makeBin(BinOp::Lt, Expr::makeReg(rv::A0), Expr::makeReg(rv::T1));
    b1.term.target = 0x1018; b1.term.fallthrough = 0x1010;
    b1.succ = {3, 2};
    BasicBlock b2;
    b2.id = 2; b2.start = 0x1010; b2.end = 0x1018;
    b2.stmts.push_back(Stmt::makeAssign(rv::T0,
        Expr::makeBin(BinOp::Add, Expr::makeReg(rv::T0), Expr::makeReg(rv::T1))));
    b2.stmts.push_back(Stmt::makeAssign(rv::T1,
        Expr::makeBin(BinOp::Add, Expr::makeReg(rv::T1), Expr::makeImm(1))));
    b2.term.kind = TermKind::Jump; b2.term.target = 0x1008; b2.succ = {1};
    BasicBlock b3;
    b3.id = 3; b3.start = 0x1018; b3.end = 0x1020;
    b3.stmts.push_back(Stmt::makeAssign(rv::A0, Expr::makeReg(rv::T0)));
    b3.term.kind = TermKind::Return;
    fn.blocks = {b0, b1, b2, b3};
    fn.entry = 0;

    SsaForm ssa = constructSsa(fn);
    int phiT0 = -1, phiT1 = -1;
    for (const auto& v : ssa.versions) {
        if (v.isPhi && v.block == 1) {
            if (v.reg == rv::T0) phiT0 = static_cast<int>(v.id);
            if (v.reg == rv::T1) phiT1 = static_cast<int>(v.id);
        }
    }
    CHECK(phiT0 >= 0);
    CHECK(phiT1 >= 0);
    if (phiT0 >= 0) {
        // The loop body reads t0 through the header phi.
        auto r = ssa.readVersion.find(std::make_tuple(2, 0, rv::T0));
        CHECK(r != ssa.readVersion.end());
        if (r != ssa.readVersion.end()) CHECK(r->second == static_cast<uint32_t>(phiT0));
        // Phi args: preheader init (block0) and backedge update (block2).
        const auto& phi = ssa.version(static_cast<uint32_t>(phiT0));
        CHECK(phi.phiArgs.size() == 2);
        bool sawInit = false, sawBackedge = false;
        for (uint32_t arg : phi.phiArgs) {
            const auto& av = ssa.version(arg);
            if (av.block == 0) sawInit = true;
            if (av.block == 2 && av.stmt == 0) sawBackedge = true;
        }
        CHECK(sawInit);
        CHECK(sawBackedge);
    }
}

void testSsaCallClobber() {
    using namespace dc;
    Function fn;
    fn.name = "f";
    fn.address = 0x1000;
    BasicBlock b;
    b.id = 0; b.start = 0x1000; b.end = 0x1010;
    b.stmts.push_back(Stmt::makeAssign(rv::T0,
        Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0), Expr::makeImm(1))));
    Stmt call = Stmt::makeCall(Expr::makeImm(0x2000), {Expr::makeReg(rv::A0)});
    call.argCount = 1;
    b.stmts.push_back(call);
    b.stmts.push_back(Stmt::makeAssign(rv::A0,
        Expr::makeBin(BinOp::Add, Expr::makeReg(rv::T0), Expr::makeImm(2))));
    b.term.kind = TermKind::Return;
    fn.blocks = {b};
    fn.entry = 0;

    SsaForm ssa = constructSsa(fn);
    // t0 read after the call must be the call's clobber version (stmt1), not
    // the pre-call definition at stmt0.
    auto r = ssa.readVersion.find(std::make_tuple(0, 2, rv::T0));
    CHECK(r != ssa.readVersion.end());
    if (r != ssa.readVersion.end()) {
        CHECK(ssa.version(r->second).block == 0);
        CHECK(ssa.version(r->second).stmt == 1);
    }
    // a0 read as the call argument (stmt1) is the live-in value (no prior def).
    auto ra = ssa.readVersion.find(std::make_tuple(0, 1, rv::A0));
    CHECK(ra != ssa.readVersion.end());
    if (ra != ssa.readVersion.end()) CHECK(ssa.version(ra->second).block == -1);
}

void testSsaPropagation() {
    using namespace dc;
    const auto lastA0Mul = [](const Function& f) -> ExprPtr {
        ExprPtr found;
        for (const auto& b : f.blocks) {
            for (const auto& s : b.stmts)
                if (s.kind == StmtKind::Assign && s.dst == rv::A0 && s.value &&
                    s.value->kind == Expr::Kind::Bin && s.value->binOp == BinOp::Mul)
                    found = s.value;
            if (b.term.retVal && b.term.retVal->kind == Expr::Kind::Bin &&
                b.term.retVal->binOp == BinOp::Mul)
                found = b.term.retVal;
        }
        return found;
    };
    // Positive: t0 = a0+5 inlines into a0 = t0*2 (a0 not redefined between).
    {
        Function fn;
        fn.name = "f";
        fn.address = 0x1000;
        BasicBlock b;
        b.id = 0; b.start = 0x1000; b.end = 0x100c;
        b.stmts.push_back(Stmt::makeAssign(rv::T0,
            Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0), Expr::makeImm(5))));
        b.stmts.push_back(Stmt::makeAssign(rv::A0,
            Expr::makeBin(BinOp::Mul, Expr::makeReg(rv::T0), Expr::makeImm(3))));
        b.term.kind = TermKind::Return;
        fn.blocks = {b};
        fn.entry = 0;
        simplifyFunction(fn);
        ExprPtr v = lastA0Mul(fn);
        CHECK(v != nullptr);
        if (v) CHECK(!exprReadsReg(v, rv::T0));
    }
    // Invalidation: a0 is redefined between t0's def and its use by a value
    // that stays live (an impure load cannot inline), so t0's `a0 + 5` value
    // is stale and must NOT be inlined — `return (a0_new + 5) * a0_new`
    // would observe the wrong a0.
    {
        Function fn;
        fn.name = "f";
        fn.address = 0x1000;
        BasicBlock b;
        b.id = 0; b.start = 0x1000; b.end = 0x1010;
        b.stmts.push_back(Stmt::makeAssign(rv::T0,
            Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0), Expr::makeImm(5))));
        b.stmts.push_back(Stmt::makeAssign(rv::A0,
            Expr::makeLoad(Expr::makeReg(rv::A1), 4, true)));
        b.stmts.push_back(Stmt::makeAssign(rv::A0,
            Expr::makeBin(BinOp::Mul, Expr::makeReg(rv::T0), Expr::makeReg(rv::A0))));
        b.term.kind = TermKind::Return;
        b.term.retVal = Expr::makeReg(rv::A0);
        fn.blocks = {b};
        fn.entry = 0;
        simplifyFunction(fn);
        ExprPtr v = lastA0Mul(fn);
        CHECK(v != nullptr);
        // Adjacent-assign merging absorbs the load into the multiply, and
        // t0 then inlines — the `a0 + 5` operand must still read the
        // PRE-load a0 (a plain Reg), never the load result. Inlining the
        // post-load a0 here would be the stale-value bug.
        if (v && v->kind == Expr::Kind::Bin) {
            const ExprPtr& add =
                (v->lhs && v->lhs->kind == Expr::Kind::Bin) ? v->lhs : v->rhs;
            CHECK(add && add->kind == Expr::Kind::Bin && add->binOp == BinOp::Add);
            if (add && add->kind == Expr::Kind::Bin)
                CHECK(add->lhs && add->lhs->kind == Expr::Kind::Reg &&
                      add->lhs->reg == rv::A0);
        }
    }
    // Multi-use: t0 = a0+5 read twice in one expression keeps its temporary
    // (non-trivial value, uses > 1) instead of being inlined at both sites.
    {
        Function fn;
        fn.name = "f";
        fn.address = 0x1000;
        BasicBlock b;
        b.id = 0; b.start = 0x1000; b.end = 0x1010;
        b.stmts.push_back(Stmt::makeAssign(rv::T0,
            Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0), Expr::makeImm(5))));
        b.stmts.push_back(Stmt::makeAssign(rv::A0,
            Expr::makeBin(BinOp::Add,
                Expr::makeBin(BinOp::Mul, Expr::makeReg(rv::T0), Expr::makeImm(3)),
                Expr::makeReg(rv::T0))));
        b.term.kind = TermKind::Return;
        fn.blocks = {b};
        fn.entry = 0;
        simplifyFunction(fn);
        bool keptDef = false, stillReads = false;
        for (const auto& s : fn.blocks[0].stmts) {
            if (s.kind == StmtKind::Assign && s.dst == rv::T0) keptDef = true;
            if (s.kind == StmtKind::Assign && s.dst == rv::A0 && s.value &&
                exprReadsReg(s.value, rv::T0)) stillReads = true;
        }
        if (fn.blocks[0].term.retVal && exprReadsReg(fn.blocks[0].term.retVal, rv::T0))
            stillReads = true;
        CHECK(keptDef);
        CHECK(stillReads);
    }
    // Multi-use but trivial (a copy): still inlines — only cost >= 3 gates.
    {
        Function fn;
        fn.name = "f";
        fn.address = 0x1000;
        BasicBlock b;
        b.id = 0; b.start = 0x1000; b.end = 0x1010;
        b.stmts.push_back(Stmt::makeAssign(rv::T0, Expr::makeReg(rv::A0)));
        b.stmts.push_back(Stmt::makeAssign(rv::A0,
            Expr::makeBin(BinOp::Add, Expr::makeReg(rv::T0), Expr::makeReg(rv::T0))));
        b.term.kind = TermKind::Return;
        fn.blocks = {b};
        fn.entry = 0;
        simplifyFunction(fn);
        bool stillReads = false;
        for (const auto& s : fn.blocks[0].stmts)
            if (s.kind == StmtKind::Assign && s.dst == rv::A0 && s.value &&
                exprReadsReg(s.value, rv::T0)) stillReads = true;
        CHECK(!stillReads);
    }
    // Self-inverse pairs: adjacent `r = -r` / `r = ~r` assignments cancel.
    {
        Function fn;
        fn.name = "f";
        fn.address = 0x1000;
        BasicBlock b;
        b.id = 0; b.start = 0x1000; b.end = 0x1010;
        auto neg = [] { return Expr::makeUn(UnOp::Neg, Expr::makeReg(rv::A0)); };
        auto bnot = [] { return Expr::makeUn(UnOp::BitNot, Expr::makeReg(rv::A0)); };
        b.stmts.push_back(Stmt::makeAssign(rv::A0, neg()));
        b.stmts.push_back(Stmt::makeAssign(rv::A0, neg()));
        b.stmts.push_back(Stmt::makeAssign(rv::A0, bnot()));
        b.stmts.push_back(Stmt::makeAssign(rv::A0, bnot()));
        b.term.kind = TermKind::Return;
        fn.blocks = {b};
        fn.entry = 0;
        simplifyFunction(fn);
        CHECK(fn.blocks[0].stmts.empty());
    }
    // Self-assignments are no-ops and drop entirely (their self-read must
    // not keep the statement — or an earlier dead def — alive).
    {
        Function fn;
        fn.name = "f";
        fn.address = 0x1000;
        BasicBlock b;
        b.id = 0; b.start = 0x1000; b.end = 0x1010;
        b.stmts.push_back(Stmt::makeAssign(rv::T0, Expr::makeReg(rv::A0)));
        b.stmts.push_back(Stmt::makeAssign(rv::T0, Expr::makeReg(rv::T0)));
        b.term.kind = TermKind::Return;
        fn.blocks = {b};
        fn.entry = 0;
        simplifyFunction(fn);
        CHECK(fn.blocks[0].stmts.empty());
    }
    // Non-cancelling shapes: different registers, mixed ops, and an
    // intervening statement all keep both assignments.
    {
        Function fn;
        fn.name = "f";
        fn.address = 0x1000;
        BasicBlock b;
        b.id = 0; b.start = 0x1000; b.end = 0x1018;
        auto negA0 = [] { return Expr::makeUn(UnOp::Neg, Expr::makeReg(rv::A0)); };
        auto negA1 = [] { return Expr::makeUn(UnOp::Neg, Expr::makeReg(rv::A1)); };
        auto bnotA0 = [] { return Expr::makeUn(UnOp::BitNot, Expr::makeReg(rv::A0)); };
        b.stmts.push_back(Stmt::makeAssign(rv::A0, negA0()));
        b.stmts.push_back(Stmt::makeAssign(rv::A1, negA1()));
        b.stmts.push_back(Stmt::makeAssign(rv::A0, bnotA0()));
        b.stmts.push_back(Stmt::makeAssign(rv::A0, negA0()));
        // Keep a1 live so dead-assign elimination does not confound the count.
        b.stmts.push_back(Stmt::makeAssign(rv::A0,
            Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0), Expr::makeReg(rv::A1))));
        b.term.kind = TermKind::Return;
        fn.blocks = {b};
        fn.entry = 0;
        simplifyFunction(fn);
        // The final a0 = a0 + a1 folds into the return value, the adjacent
        // same-dst assigns compose into it, and the post-fixpoint
        // self-referential inline then folds every remaining self-read def
        // into the return expression — no assigns remain.
        CHECK(fn.blocks[0].stmts.empty());
        CHECK(fn.blocks[0].term.retVal != nullptr);
    }
}

void testCse() {
    using namespace dc;
    const auto cseTemps = [](const Function& f) {
        int n = 0;
        for (const auto& b : f.blocks)
            for (const auto& s : b.stmts)
                if (s.kind == StmtKind::Assign && s.dst >= 0x1000 && s.dst < 0x1100) ++n;
        return n;
    };
    const auto mkFn = [](Stmt s) {
        Function fn;
        fn.name = "f";
        fn.address = 0x1000;
        BasicBlock b;
        b.id = 0; b.start = 0x1000; b.end = 0x100c;
        b.stmts.push_back(std::move(s));
        b.term.kind = TermKind::Return;
        fn.blocks = {b};
        fn.entry = 0;
        return fn;
    };

    // (a0+1) and (a1+2) each occur twice -> two temps, uses become tmp regs.
    {
        auto x = Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0), Expr::makeImm(1));
        auto y = Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A1), Expr::makeImm(2));
        Function fn = mkFn(Stmt::makeAssign(rv::A0,
            Expr::makeBin(BinOp::Sub,
                Expr::makeBin(BinOp::Add,
                    Expr::makeBin(BinOp::Mul, x, y), x),
                y)));
        eliminateCommonSubexprs(fn);
        CHECK(cseTemps(fn) == 2);
        CHECK(fn.blocks[0].stmts.size() == 3);
        const auto& last = fn.blocks[0].stmts.back();
        CHECK(last.dst == rv::A0);
        CHECK(!exprReadsReg(last.value, rv::A0));  // a0 lives only in the temp defs
    }

    // Load addresses are never rewritten: the (a1+4) inside the Load's
    // address does not count, and the single value-side occurrence stays.
    {
        auto addr = Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A1), Expr::makeImm(4));
        Function fn = mkFn(Stmt::makeAssign(rv::A0,
            Expr::makeBin(BinOp::Add,
                Expr::makeLoad(addr, 4, true), addr)));
        eliminateCommonSubexprs(fn);
        CHECK(cseTemps(fn) == 0);
        CHECK(fn.blocks[0].stmts.size() == 1);
    }

    // A single occurrence is not extracted.
    {
        Function fn = mkFn(Stmt::makeAssign(rv::A0,
            Expr::makeBin(BinOp::Add,
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0), Expr::makeImm(1)),
                Expr::makeImm(2))));
        eliminateCommonSubexprs(fn);
        CHECK(cseTemps(fn) == 0);
    }

    // Idempotent: a second run finds nothing left to extract. (x*3)+x keeps
    // two occurrences — x+x would fold to a shift before CSE ever sees it.
    {
        auto x = Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0), Expr::makeImm(1));
        Function fn = mkFn(Stmt::makeAssign(rv::A0,
            Expr::makeBin(BinOp::Add,
                Expr::makeBin(BinOp::Mul, x, Expr::makeImm(3)), x)));
        eliminateCommonSubexprs(fn);
        const int temps = cseTemps(fn);
        CHECK(temps == 1);
        eliminateCommonSubexprs(fn);
        CHECK(cseTemps(fn) == temps);
    }
}

void testVersionDce() {
    using namespace dc;
    const auto mkFn = [](std::vector<Stmt> stmts) {
        Function fn;
        fn.name = "f";
        fn.address = 0x1000;
        BasicBlock b;
        b.id = 0; b.start = 0x1000; b.end = 0x1010;
        b.stmts = std::move(stmts);
        b.term.kind = TermKind::Return;
        fn.blocks = {b};
        fn.entry = 0;
        return fn;
    };
    const auto countDst = [](const Function& f, uint32_t r) {
        int n = 0;
        for (const auto& s : f.blocks[0].stmts)
            if (s.kind == StmtKind::Assign && s.dst == r) ++n;
        return n;
    };

    // A def overwritten before any use is removed even though its register
    // is read later (register-level DCE cannot see this). The surviving def
    // folds into the return value.
    {
        Function fn = mkFn({
            Stmt::makeAssign(rv::T1,
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A1), Expr::makeImm(2))),
            Stmt::makeAssign(rv::T0,
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0), Expr::makeImm(1))),
            Stmt::makeAssign(rv::A0,
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::T0), Expr::makeReg(rv::T1))),
            Stmt::makeAssign(rv::A0,
                Expr::makeBin(BinOp::Add,
                    Expr::makeBin(BinOp::Add, Expr::makeReg(rv::T0), Expr::makeReg(rv::T1)),
                    Expr::makeReg(rv::T0))),
        });
        simplifyFunction(fn);
        CHECK(countDst(fn, rv::A0) == 0);
        CHECK(fn.blocks[0].term.retVal != nullptr);
    }

    // The last def before return folds into retVal (return 2).
    {
        Function fn = mkFn({
            Stmt::makeAssign(rv::A0, Expr::makeImm(1)),
            Stmt::makeAssign(rv::A0, Expr::makeImm(2)),
        });
        simplifyFunction(fn);
        CHECK(countDst(fn, rv::A0) == 0);
        CHECK(fn.blocks[0].term.retVal &&
              fn.blocks[0].term.retVal->kind == Expr::Kind::Imm &&
              fn.blocks[0].term.retVal->imm == 2);
    }

    // A def read after a call resolves through the call's clobber version:
    // locals survive calls in register-IR, so t0 = a0 must be kept.
    {
        auto call = Stmt::makeCall(Expr::makeImm(0x2000),
                                   std::vector<ExprPtr>{Expr::makeReg(rv::A0),
                                                        Expr::makeImm(5)});
        call.argCount = 2;
        Function fn = mkFn({
            Stmt::makeAssign(rv::T0, Expr::makeReg(rv::A0)),
            call,
            Stmt::makeAssign(rv::A0,
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::T0), Expr::makeImm(1))),
        });
        simplifyFunction(fn);
        CHECK(countDst(fn, rv::T0) == 1);
    }

    // A genuinely dead def of a call-clobbered register is still removed:
    // t1 is written, never read, and the call does not observe it.
    {
        auto call = Stmt::makeCall(Expr::makeImm(0x2000),
                                   std::vector<ExprPtr>{Expr::makeReg(rv::A0)});
        call.argCount = 1;
        Function fn = mkFn({
            Stmt::makeAssign(rv::T1, Expr::makeImm(9)),
            call,
            Stmt::makeAssign(rv::A0, Expr::makeImm(3)),
        });
        simplifyFunction(fn);
        CHECK(countDst(fn, rv::T1) == 0);
    }

    // IR-v2 wrappers are transparent to SSA use counting: the x64 r8 def is
    // live because the load-address read sits under Load/ZeroExt/Extract
    // nodes, not directly under the legacy Bin/Un/Select forms. Versioned
    // DCE must not erase the only reaching definition merely because the
    // use is wrapped (x64 bitfields corpus regression).
    {
        constexpr uint32_t kX64Rax = 1;
        constexpr uint32_t kX64R8 = 9;
        Function fn;
        fn.name = "x64_wrapped_use";
        fn.address = 0x1000;
        fn.entry = 0;

        BasicBlock entry;
        entry.id = 0;
        entry.start = 0x1000;
        entry.end = 0x1004;
        entry.term.kind = TermKind::Jump;
        entry.term.target = 0x1004;
        entry.succ = {1};

        BasicBlock def;
        def.id = 1;
        def.start = 0x1004;
        def.end = 0x1008;
        def.stmts.push_back(Stmt::makeAssign(kX64R8, Expr::makeImm(0x402027)));
        def.term.kind = TermKind::Jump;
        def.term.target = 0x1008;
        def.succ = {2};

        BasicBlock use;
        use.id = 2;
        use.start = 0x1008;
        use.end = 0x100c;
        const ExprPtr addr = Expr::makeBin(
            BinOp::Add, Expr::makeReg(kX64R8), Expr::makeReg(kX64Rax));
        const ExprPtr byte = Expr::makeExtract(
            Expr::makeLoad(addr, 1, false), 0, 8);
        use.stmts.push_back(Stmt::makeAssign(
            kX64Rax, Expr::makeZeroExt(byte, 64)));
        use.term.kind = TermKind::Return;

        fn.blocks = {entry, def, use};
        simplifyFunction(fn, x64Arch());
        bool r8DefSurvives = false;
        for (const auto& b : fn.blocks)
            for (const auto& st : b.stmts)
                if (st.kind == StmtKind::Assign && st.dst == kX64R8)
                    r8DefSurvives = true;
        CHECK(r8DefSurvives);
    }
}

void testX64SignatureAbiOrder() {
    using namespace dc;
    // SysV x64 argument order is rdi, rsi, rdx, ... even though the lifter's
    // numeric register ids order rsi before rdi. analyzeSignature must emit
    // parameters in ABI order or calls and prototypes silently transpose.
    Function fn;
    fn.name = "x64_sig_order";
    fn.entry = 0;
    BasicBlock b;
    b.id = 0;
    b.start = 0x1000;
    b.end = 0x1004;
    const auto& arch = x64Arch();
    const uint32_t rdi = arch.conv.intArgRegs[0];
    const uint32_t rsi = arch.conv.intArgRegs[1];
    b.term.kind = TermKind::Return;
    b.term.retVal = Expr::makeBin(BinOp::Add, Expr::makeReg(rdi), Expr::makeReg(rsi));
    fn.blocks.push_back(std::move(b));

    const Signature sig = analyzeSignature(fn, arch);
    CHECK(sig.params.size() == 2);
    CHECK(sig.params.size() == 2 && sig.params[0] == rdi && sig.params[1] == rsi);
}

void testPathConditions() {
    using namespace dc;
    const auto ret = [](uint32_t start) {
        BasicBlock b;
        b.start = start; b.end = start + 4;
        b.term.kind = TermKind::Return;
        return b;
    };
    const auto condJump = [](uint32_t start, ExprPtr cond, uint32_t tgt,
                             uint32_t fall, int tid, int fid) {
        BasicBlock b;
        b.id = tid; b.start = start; b.end = start + 8;
        b.term.kind = TermKind::CondJump;
        b.term.cond = std::move(cond);
        b.term.target = tgt;
        b.term.fallthrough = fall;
        b.succ = {tid, fid};
        (void)fid;
        return b;
    };
    const auto jmp = [](uint32_t start, uint32_t tgt, int id, int tid) {
        BasicBlock b;
        b.id = id; b.start = start; b.end = start + 4;
        b.term.kind = TermKind::Jump;
        b.term.target = tgt;
        b.succ = {tid};
        return b;
    };
    const auto eq0 = [] { return Expr::makeBin(BinOp::Eq, Expr::makeReg(rv::A0),
                                               Expr::makeImm(0)); };

    // Diamond: on the a0==0 edge, `a0 < 6` behind a boolean temp is provably
    // true; on the a0!=0 edge, `a0 == 0` is provably false.
    {
        Function fn;
        fn.name = "f"; fn.address = 0x1000; fn.entry = 0;
        BasicBlock b0 = condJump(0x1000, eq0(), 0x1010, 0x1020, 0, 1);
        b0.succ = {1, 2};
        // B1 @0x1010: a0==0 known. t0 = a0 < 6; if (t0 != 0) -> B3 else B4.
        BasicBlock b1;
        b1.id = 1; b1.start = 0x1010; b1.end = 0x1018;
        b1.stmts = {
            Stmt::makeAssign(rv::T0,
                Expr::makeBin(BinOp::Lt, Expr::makeReg(rv::A0), Expr::makeImm(6))),
        };
        b1.term.kind = TermKind::CondJump;
        b1.term.cond = Expr::makeBin(BinOp::Ne, Expr::makeReg(rv::T0),
                                     Expr::makeImm(0));
        b1.term.target = 0x1030; b1.term.fallthrough = 0x1040;
        b1.succ = {3, 4};
        // B2 @0x1020: a0!=0 known. if (a0 == 0) -> B3 else B5.
        BasicBlock b2 = condJump(0x1020, eq0(), 0x1030, 0x1050, 2, 5);
        b2.succ = {3, 5};
        BasicBlock b3 = ret(0x1030); b3.id = 3;
        BasicBlock b4 = ret(0x1040); b4.id = 4;
        BasicBlock b5 = ret(0x1050); b5.id = 5;
        fn.blocks = {b0, b1, b2, b3, b4, b5};
        foldPathConditions(fn);
        CHECK(fn.blocks[1].term.kind == TermKind::Jump);
        CHECK(fn.blocks[1].term.target == 0x1030);
        CHECK(fn.blocks[2].term.kind == TermKind::Jump);
        CHECK(fn.blocks[2].term.target == 0x1050);
        // Dead arms are unreachable but still present; structuring drops them.
    }

    // Join: a fact true on only one incoming path must not fold.
    {
        Function fn;
        fn.name = "f"; fn.address = 0x1000; fn.entry = 0;
        BasicBlock b0 = condJump(0x1000, eq0(), 0x1010, 0x1020, 0, 0);
        b0.succ = {1, 2};
        BasicBlock b1 = jmp(0x1010, 0x1030, 1, 3);
        BasicBlock b2 = jmp(0x1020, 0x1030, 2, 3);
        // J @0x1030: a0==0 on one path, a0!=0 on the other -> unknown.
        BasicBlock bj = condJump(0x1030,
            Expr::makeBin(BinOp::Ne, Expr::makeReg(rv::A0), Expr::makeImm(0)),
            0x1040, 0x1050, 3, 3);
        bj.succ = {4, 5};
        BasicBlock b4 = ret(0x1040); b4.id = 4;
        BasicBlock b5 = ret(0x1050); b5.id = 5;
        fn.blocks = {b0, b1, b2, bj, b4, b5};
        foldPathConditions(fn);
        CHECK(fn.blocks[3].term.kind == TermKind::CondJump);
    }

    // Redefinition replaces the fact: a0 = 7 makes `a0 == 0` false.
    {
        Function fn;
        fn.name = "f"; fn.address = 0x1000; fn.entry = 0;
        BasicBlock b0 = condJump(0x1000, eq0(), 0x1010, 0x1020, 0, 0);
        b0.succ = {1, 2};
        BasicBlock b1;
        b1.id = 1; b1.start = 0x1010; b1.end = 0x1018;
        b1.stmts = {Stmt::makeAssign(rv::A0, Expr::makeImm(7))};
        b1.term = condJump(0x1010, eq0(), 0x1030, 0x1040, 1, 1).term;
        b1.succ = {3, 4};
        BasicBlock b2 = jmp(0x1020, 0x1040, 2, 4);
        BasicBlock b3 = ret(0x1030); b3.id = 3;
        BasicBlock b4 = ret(0x1040); b4.id = 4;
        fn.blocks = {b0, b1, b2, b3, b4};
        foldPathConditions(fn);
        CHECK(fn.blocks[1].term.kind == TermKind::Jump);
        CHECK(fn.blocks[1].term.target == 0x1040);
    }

    // Reg-vs-reg conditions carry no facts and stay conditional.
    {
        Function fn;
        fn.name = "f"; fn.address = 0x1000; fn.entry = 0;
        BasicBlock b0 = condJump(0x1000, eq0(), 0x1010, 0x1020, 0, 0);
        b0.succ = {1, 2};
        BasicBlock b1;
        b1.id = 1; b1.start = 0x1010; b1.end = 0x1018;
        b1.term.kind = TermKind::CondJump;
        b1.term.cond = Expr::makeBin(BinOp::Lt, Expr::makeReg(rv::A0),
                                     Expr::makeReg(rv::A1));
        b1.term.target = 0x1030; b1.term.fallthrough = 0x1040;
        b1.succ = {3, 4};
        BasicBlock b2 = jmp(0x1020, 0x1040, 2, 4);
        BasicBlock b3 = ret(0x1030); b3.id = 3;
        BasicBlock b4 = ret(0x1040); b4.id = 4;
        fn.blocks = {b0, b1, b2, b3, b4};
        foldPathConditions(fn);
        CHECK(fn.blocks[1].term.kind == TermKind::CondJump);
    }

    // Switch edges: case 0 knows a0==0; default knows a0!=0 and a0!=1.
    {
        Function fn;
        fn.name = "f"; fn.address = 0x1000; fn.entry = 0;
        // Dispatch @0x1030 (entry): indirect jump, switch on a0.
        BasicBlock bd;
        bd.id = 0; bd.start = 0x1030; bd.end = 0x1038;
        bd.term.kind = TermKind::IndirectJump;
        bd.term.isSwitch = true;
        bd.term.switchIndex = Expr::makeReg(rv::A0);
        bd.term.switchCases = {{0, 0x1040}, {1, 0x1060}};
        bd.term.switchDefault = 0x1080;
        bd.succ = {1, 2, 3};
        // Case 0 @0x1040: a0==0 -> `a0 < 6` true.
        BasicBlock bc0;
        bc0.id = 1; bc0.start = 0x1040; bc0.end = 0x1048;
        bc0.term.kind = TermKind::CondJump;
        bc0.term.cond = Expr::makeBin(BinOp::Lt, Expr::makeReg(rv::A0),
                                      Expr::makeImm(6));
        bc0.term.target = 0x1090; bc0.term.fallthrough = 0x10a0;
        bc0.succ = {4, 5};
        // Case 1 @0x1060: a0==1 -> `a0 == 1` true.
        BasicBlock bc1;
        bc1.id = 2; bc1.start = 0x1060; bc1.end = 0x1068;
        bc1.term.kind = TermKind::CondJump;
        bc1.term.cond = Expr::makeBin(BinOp::Eq, Expr::makeReg(rv::A0),
                                      Expr::makeImm(1));
        bc1.term.target = 0x1090; bc1.term.fallthrough = 0x10a0;
        bc1.succ = {4, 5};
        // Default @0x1080: a0!=0,!=1 -> `a0 == 0` false.
        BasicBlock bcd;
        bcd.id = 3; bcd.start = 0x1080; bcd.end = 0x1088;
        bcd.term.kind = TermKind::CondJump;
        bcd.term.cond = eq0();
        bcd.term.target = 0x1090; bcd.term.fallthrough = 0x10a0;
        bcd.succ = {4, 5};
        BasicBlock b4 = ret(0x1090); b4.id = 4;
        BasicBlock b5 = ret(0x10a0); b5.id = 5;
        fn.blocks = {bd, bc0, bc1, bcd, b4, b5};
        foldPathConditions(fn);
        CHECK(fn.blocks[1].term.kind == TermKind::Jump);   // case 0
        CHECK(fn.blocks[1].term.target == 0x1090);
        CHECK(fn.blocks[2].term.kind == TermKind::Jump);   // case 1
        CHECK(fn.blocks[2].term.target == 0x1090);
        CHECK(fn.blocks[3].term.kind == TermKind::Jump);   // default
        CHECK(fn.blocks[3].term.target == 0x10a0);
    }

    // Input-independent predicate proofs: identities/ranges that hold for
    // every register value must fold even with no path facts.
    const auto twoWay = [&](ExprPtr cond) {
        Function fn;
        fn.name = "f"; fn.address = 0x1000; fn.entry = 0;
        BasicBlock b0;
        b0.id = 0; b0.start = 0x1000; b0.end = 0x1008;
        b0.term.kind = TermKind::CondJump;
        b0.term.cond = std::move(cond);
        b0.term.target = 0x2000; b0.term.fallthrough = 0x3000;
        b0.succ = {1, 2};
        BasicBlock b1 = ret(0x2000); b1.id = 1;
        BasicBlock b2 = ret(0x3000); b2.id = 2;
        fn.blocks = {b0, b1, b2};
        return fn;
    };
    const auto a0 = [] { return Expr::makeReg(rv::A0); };
    const auto imm = [](int64_t v) { return Expr::makeImm(v); };

    {   // (a0 & 1) <=u 1 is always true.
        auto fn = twoWay(Expr::makeBin(
            BinOp::LeU,
            Expr::makeBin(BinOp::And, a0(), imm(1)), imm(1)));
        foldPathConditions(fn);
        CHECK(fn.blocks[0].term.kind == TermKind::Jump);
        CHECK(fn.blocks[0].term.target == 0x2000);
    }
    {   // (a0 | 1) != 0 is always true (bit 0 is set).
        auto fn = twoWay(Expr::makeBin(
            BinOp::Ne,
            Expr::makeBin(BinOp::Or, a0(), imm(1)), imm(0)));
        foldPathConditions(fn);
        CHECK(fn.blocks[0].term.kind == TermKind::Jump);
        CHECK(fn.blocks[0].term.target == 0x2000);
    }
    {   // (a0 & 0x7fffffff) <s 0 is always false on rv32.
        auto fn = twoWay(Expr::makeBin(
            BinOp::Lt,
            Expr::makeBin(BinOp::And, a0(), imm(0x7fffffff)), imm(0)));
        foldPathConditions(fn);
        CHECK(fn.blocks[0].term.kind == TermKind::Jump);
        CHECK(fn.blocks[0].term.target == 0x3000);
    }
    {   // (a0 & 3) <=u 2 can be false (a0&3 == 3): must not fold.
        auto fn = twoWay(Expr::makeBin(
            BinOp::LeU,
            Expr::makeBin(BinOp::And, a0(), imm(3)), imm(2)));
        foldPathConditions(fn);
        CHECK(fn.blocks[0].term.kind == TermKind::CondJump);
    }
    {   // Loads are impure: (load | 1) != 0 must not fold away the read.
        auto fn = twoWay(Expr::makeBin(
            BinOp::Ne,
            Expr::makeBin(BinOp::Or,
                          Expr::makeLoad(imm(0x2000), 4, false), imm(1)),
            imm(0)));
        foldPathConditions(fn);
        CHECK(fn.blocks[0].term.kind == TermKind::CondJump);
    }
    {   // Width sensitivity: bit 32 exists on rv64 but masks to 0 on rv32.
        const auto wideCond = [&] {
            return Expr::makeBin(
                BinOp::Ne,
                Expr::makeBin(BinOp::Or, a0(), imm(0x100000000)), imm(0));
        };
        auto fn32 = twoWay(wideCond());
        foldPathConditions(fn32);
        CHECK(fn32.blocks[0].term.kind == TermKind::CondJump);
        auto fn64 = twoWay(wideCond());
        foldPathConditions(fn64, rv64Arch());
        CHECK(fn64.blocks[0].term.kind == TermKind::Jump);
        CHECK(fn64.blocks[0].term.target == 0x2000);
    }
}

void testUnflatten() {
    using namespace dc;
    const auto stateCond = [](uint32_t start, int64_t v, uint32_t tgt,
                              uint32_t fall, int id, int tid, int fid) {
        BasicBlock b;
        b.id = id; b.start = start; b.end = start + 8;
        b.term.kind = TermKind::CondJump;
        b.term.cond = Expr::makeBin(BinOp::Eq, Expr::makeReg(rv::T0),
                                    Expr::makeImm(v));
        b.term.target = tgt; b.term.fallthrough = fall;
        b.succ = {tid, fid};
        return b;
    };
    const auto jmpTo = [](uint32_t start, uint32_t tgt, int id, int tid,
                          std::vector<Stmt> stmts = {}) {
        BasicBlock b;
        b.id = id; b.start = start; b.end = start + 4;
        b.stmts = std::move(stmts);
        b.term.kind = TermKind::Jump;
        b.term.target = tgt; b.succ = {tid};
        return b;
    };
    const auto ret = [](uint32_t start, int id) {
        BasicBlock b; b.id = id; b.start = start; b.end = start + 4;
        b.term.kind = TermKind::Return;
        return b;
    };
    const auto build = [&](const ExprPtr& entryState) {
        Function fn;
        fn.name = "u"; fn.address = 0x1000; fn.entry = 0;
        // ids: 0 entry, 1 dispatch head, 2 chain link, 3 case1, 4 case2,
        // 5 default. The dispatcher is a statement-free compare chain on
        // T0: state 1 -> 0x3000, state 2 -> 0x3010, else -> 0x3020.
        BasicBlock b0 = jmpTo(0x1000, 0x2000, 0, 1,
            {Stmt::makeAssign(rv::T0, entryState)});
        BasicBlock d0 = stateCond(0x2000, 1, 0x3000, 0x2010, 1, 3, 2);
        BasicBlock d1 = stateCond(0x2010, 2, 0x3010, 0x3020, 2, 4, 5);
        BasicBlock c1 = jmpTo(0x3000, 0x2000, 3, 1,
            {Stmt::makeAssign(rv::A0, Expr::makeImm(10)),
             Stmt::makeAssign(rv::T0, Expr::makeReg(rv::A1))});
        BasicBlock c2 = jmpTo(0x3010, 0x2000, 4, 1,
            {Stmt::makeAssign(rv::A0, Expr::makeImm(20)),
             Stmt::makeAssign(rv::T0, Expr::makeReg(rv::A1))});
        BasicBlock dd = ret(0x3020, 5);
        fn.blocks = {b0, d0, d1, c1, c2, dd};
        return fn;
    };

    {   // Constant state 1 at the entry Jump: retarget straight to case1.
        auto fn = build(Expr::makeImm(1));
        CHECK(tryUnflattenFunction(fn));
        CHECK(fn.blocks[0].term.target == 0x3000);
        CHECK(fn.blocks[0].succ.size() == 1 && fn.blocks[0].succ[0] == 3);
        // Case blocks write a non-constant next state: their dispatcher
        // edges must stay put.
        CHECK(fn.blocks[3].term.target == 0x2000);
        CHECK(fn.blocks[4].term.target == 0x2000);
    }
    {   // Non-constant state: nothing is provable, nothing changes.
        auto fn = build(Expr::makeReg(rv::A1));
        CHECK(!tryUnflattenFunction(fn));
        CHECK(fn.blocks[0].term.target == 0x2000);
    }
    {   // Constant state 2 routes to the second arm.
        auto fn = build(Expr::makeImm(2));
        CHECK(tryUnflattenFunction(fn));
        CHECK(fn.blocks[0].term.target == 0x3010);
    }
    {   // Constant state 7 matches no arm: falls to the default target.
        auto fn = build(Expr::makeImm(7));
        CHECK(tryUnflattenFunction(fn));
        CHECK(fn.blocks[0].term.target == 0x3020);
    }
}

void testMbaSimplify() {
    using namespace dc;
    const auto x = [] { return Expr::makeReg(rv::A0); };
    const auto y = [] { return Expr::makeReg(rv::A1); };
    const auto rv = rv32Arch();
    // Commutative-op comparison that ignores operand order.
    const auto isXY = [](const ExprPtr& e, BinOp op, const ExprPtr& a,
                         const ExprPtr& b) {
        if (!e || e->kind != Expr::Kind::Bin || e->binOp != op) return false;
        return (sameExpr(e->lhs, a) && sameExpr(e->rhs, b)) ||
               (sameExpr(e->lhs, b) && sameExpr(e->rhs, a));
    };

    // (x|y) + (x&y) -> x + y  (exact integer identity)
    {
        auto in = Expr::makeBin(BinOp::Add,
            Expr::makeBin(BinOp::Or, x(), y()),
            Expr::makeBin(BinOp::And, x(), y()));
        CHECK(isXY(mbaSimplifyExpr(in, rv), BinOp::Add, x(), y()));
    }
    // (x^y) + 2*(x&y) -> x + y   [makeBin builds 2*t as Shl(t,1)]
    {
        auto in = Expr::makeBin(BinOp::Add,
            Expr::makeBin(BinOp::Xor, x(), y()),
            Expr::makeBin(BinOp::Mul, Expr::makeImm(2),
                          Expr::makeBin(BinOp::And, x(), y())));
        CHECK(isXY(mbaSimplifyExpr(in, rv), BinOp::Add, x(), y()));
    }
    // x + ~y + 1 -> x - y
    {
        auto in = Expr::makeBin(BinOp::Add,
            Expr::makeBin(BinOp::Add, x(),
                          Expr::makeUn(UnOp::BitNot, y())),
            Expr::makeImm(1));
        CHECK(isXY(mbaSimplifyExpr(in, rv), BinOp::Sub, x(), y()));
    }
    // Boolean triangle: (x&y) | (x^y) -> x | y
    {
        auto in = Expr::makeBin(BinOp::Or,
            Expr::makeBin(BinOp::And, x(), y()),
            Expr::makeBin(BinOp::Xor, x(), y()));
        CHECK(isXY(mbaSimplifyExpr(in, rv), BinOp::Or, x(), y()));
    }
    // Complement: x + ~x -> all ones (low 32 bits set)
    {
        auto in = Expr::makeBin(BinOp::Add, x(),
                                Expr::makeUn(UnOp::BitNot, x()));
        auto out = mbaSimplifyExpr(in, rv);
        CHECK(out && out->kind == Expr::Kind::Imm);
        CHECK(static_cast<uint32_t>(out->imm) == 0xFFFFFFFFu);
    }
    // Negative control: an unrelated shape must come back unchanged.
    {
        auto in = Expr::makeBin(BinOp::Add,
            Expr::makeBin(BinOp::Or, x(), y()), Expr::makeReg(rv::A2));
        CHECK(sameExpr(mbaSimplifyExpr(in, rv), in));
    }
    // The identities are width-generic: same rewrite at 64 bits.
    {
        auto in = Expr::makeBin(BinOp::Add,
            Expr::makeBin(BinOp::Or, x(), y()),
            Expr::makeBin(BinOp::And, x(), y()));
        CHECK(isXY(mbaSimplifyExpr(in, rv64Arch()), BinOp::Add, x(), y()));
    }
    // Function-level sweep rewrites assign values in place.
    {
        Function fn;
        fn.name = "mba"; fn.address = 0x1000; fn.entry = 0;
        BasicBlock b; b.id = 0; b.start = 0x1000; b.end = 0x1008;
        b.stmts = {Stmt::makeAssign(rv::A0,
            Expr::makeBin(BinOp::Add,
                Expr::makeBin(BinOp::Or, x(), y()),
                Expr::makeBin(BinOp::And, x(), y())))};
        b.term.kind = TermKind::Return;
        fn.blocks = {b};
        mbaSimplifyFunction(fn, rv);
        CHECK(fn.blocks[0].stmts.size() == 1);
        CHECK(isXY(fn.blocks[0].stmts[0].value, BinOp::Add, x(), y()));
    }
}

void testSolverDeobfuscate() {
    using namespace dc;
    const auto x = [] { return Expr::makeReg(rv::A0); };
    const auto y = [] { return Expr::makeReg(rv::A1); };
    const auto z = [] { return Expr::makeReg(rv::A2); };
    const auto rv = rv32Arch();
    const auto isReg = [](const ExprPtr& e, uint32_t r) {
        return e && e->kind == Expr::Kind::Reg && e->reg == r;
    };
    const auto buildFn = [&](const ExprPtr& v) {
        Function fn;
        fn.name = "smt"; fn.address = 0x1000; fn.entry = 0;
        BasicBlock b; b.id = 0; b.start = 0x1000; b.end = 0x1008;
        b.stmts = {Stmt::makeAssign(rv::A0, v)};
        b.term.kind = TermKind::Return;
        fn.blocks = {b};
        return fn;
    };

    // (x & y) | (~x & y) == y — a mux-shaped MBA the syntactic rules do
    // not cover (triangle needs matching operand pairs; the ~x operand
    // breaks samePair). Result is a leaf subexpression.
    {
        auto in = Expr::makeBin(BinOp::Or,
            Expr::makeBin(BinOp::And, x(), y()),
            Expr::makeBin(BinOp::And,
                Expr::makeUn(UnOp::BitNot, x()), y()));
        CHECK(!isReg(in, rv::A1));  // input really is the obfuscated form
        auto fn = buildFn(in);
        solverDeobfuscateFunction(fn, rv);
        CHECK(isReg(fn.blocks[0].stmts[0].value, rv::A1));
    }
    // (x & y) + (~x & y) == y — the arithmetic (not bitwise) version.
    {
        auto in = Expr::makeBin(BinOp::Add,
            Expr::makeBin(BinOp::And, x(), y()),
            Expr::makeBin(BinOp::And,
                Expr::makeUn(UnOp::BitNot, x()), y()));
        auto fn = buildFn(in);
        solverDeobfuscateFunction(fn, rv);
        CHECK(isReg(fn.blocks[0].stmts[0].value, rv::A1));
    }
    // (x^y) + 2*(x&y) == x + y — result is NOT a subexpression; only the
    // generated pair-combo candidate Add(x,y) proves it. (Built via
    // makeBin so `2 * t` may arrive as Shl or Mul — either way the
    // solver sees the same BV semantics.)
    {
        auto in = Expr::makeBin(BinOp::Add,
            Expr::makeBin(BinOp::Xor, x(), y()),
            Expr::makeBin(BinOp::Mul, Expr::makeImm(2),
                          Expr::makeBin(BinOp::And, x(), y())));
        auto fn = buildFn(in);
        solverDeobfuscateFunction(fn, rv);
        const ExprPtr& out = fn.blocks[0].stmts[0].value;
        CHECK(out && out->kind == Expr::Kind::Bin &&
              out->binOp == BinOp::Add &&
              ((sameExpr(out->lhs, x()) && sameExpr(out->rhs, y())) ||
               (sameExpr(out->lhs, y()) && sameExpr(out->rhs, x()))));
    }
    // (x|y) - (x&y) == x ^ y — pair combo Xor(x,y), result not a
    // subexpression. Padded past the 8-node gate with a `+ z` term is
    // NOT equal, so instead verify the raw 7-node shape is skipped
    // honestly (below threshold) and the bigger equal form folds:
    // ((x|y) - (x&y)) built bigger via an extra xor layer is covered by
    // the (x&y)|(~x&y) cases; here just check the threshold skip.
    {
        auto in = Expr::makeBin(BinOp::Sub,
            Expr::makeBin(BinOp::Or, x(), y()),
            Expr::makeBin(BinOp::And, x(), y()));
        auto fn = buildFn(in);
        solverDeobfuscateFunction(fn, rv);
        CHECK(sameExpr(fn.blocks[0].stmts[0].value, in));
    }
    // Negative control: a genuinely complex non-simplifying expression
    // must come back unchanged (Sat/Unknown never fold).
    {
        auto in = Expr::makeBin(BinOp::Add,
            Expr::makeBin(BinOp::Mul, x(), y()),
            Expr::makeBin(BinOp::Add,
                Expr::makeBin(BinOp::Mul, z(), x()),
                Expr::makeBin(BinOp::And, y(), z())));
        auto fn = buildFn(in);
        solverDeobfuscateFunction(fn, rv);
        CHECK(sameExpr(fn.blocks[0].stmts[0].value, in));
    }
    // Impure/width-fragment exclusion: a tree containing a Load is never
    // touched even when a pure subterm is large enough.
    {
        auto ld = Expr::makeLoad(Expr::makeBin(BinOp::Add, x(),
                                               Expr::makeImm(4)), 4, true);
        auto in = Expr::makeBin(BinOp::Add, ld,
            Expr::makeBin(BinOp::Add,
                Expr::makeBin(BinOp::Mul, x(), y()),
                Expr::makeBin(BinOp::Xor, x(), y())));
        auto fn = buildFn(in);
        solverDeobfuscateFunction(fn, rv);
        // The outer Add contains a Load -> stat.ok false -> unchanged;
        // inner pure Bin nodes are below the size gate anyway.
        CHECK(sameExpr(fn.blocks[0].stmts[0].value, in));
    }
}

void testSolverDeobfuscatePath() {
    // Path-sensitive retry in solverDeobfuscateFunction: an expression
    // provably equal to a simpler candidate ONLY under the dominating
    // guard chain folds; unconditional folds are unchanged;
    // genuinely-conditional expressions survive; a contradictory guard
    // chain (vacuous path) proves nothing; budget exhaustion leaves the
    // expression untouched.
    using namespace dc;
    const auto rv = rv32Arch();
    const auto a0 = [] { return Expr::makeReg(rv::A0); };
    const auto a1 = [] { return Expr::makeReg(rv::A1); };
    const auto a3 = [] { return Expr::makeReg(rv::A3); };
    const auto isReg = [](const ExprPtr& e, uint32_t r) {
        return e && e->kind == Expr::Kind::Reg && e->reg == r;
    };

    // (r ^ (r & 1)) + (r & 1) * a1  ==  r   iff  r & 1 == 0.
    // Unconditionally Sat (r=3, a1=2 gives 4 != 3), so only the path
    // retry under an "r is even" guard can prove it. 11 nodes, past the
    // 8-node gate.
    const auto evenFold = [&](const ExprPtr& r) {
        const auto b = Expr::makeBin(BinOp::And, r, Expr::makeImm(1));
        return Expr::makeBin(BinOp::Add,
            Expr::makeBin(BinOp::Xor, r, b),
            Expr::makeBin(BinOp::Mul, b, a1()));
    };
    const auto evenGuard = [&] {
        return Expr::makeBin(BinOp::Eq,
            Expr::makeBin(BinOp::And, a0(), Expr::makeImm(1)),
            Expr::makeImm(0));
    };

    // CFG: G(0x1000) --guard--> D(0x2000) --return--> ; \--> E(0x3000)
    // D's only predecessor is G's continue (target) edge, so
    // collectGuardChainDeep yields [G] with continueOnTaken=true and
    // the asserted path polarity is the guard condition itself.
    // `stmts` are installed in D; `guarded`=false puts them in E
    // instead (E is dominated by the NEGATED guard).
    const auto makeFn = [&](ExprPtr guard, std::vector<Stmt> stmts,
                            bool inDispatch = true) {
        Function fn;
        fn.name = "ps";
        fn.address = 0x1000;
        fn.entry = 0;
        BasicBlock g;
        g.id = 0; g.start = 0x1000; g.end = 0x1004;
        g.term.kind = TermKind::CondJump;
        g.term.target = 0x2000;
        g.term.fallthrough = 0x3000;
        g.term.cond = std::move(guard);
        g.succ = {1, 2};
        BasicBlock d, e;
        d.id = 1; d.start = 0x2000; d.end = 0x2008;
        d.term.kind = TermKind::Return;
        e.id = 2; e.start = 0x3000; e.end = 0x3008;
        e.term.kind = TermKind::Return;
        if (inDispatch) d.stmts = std::move(stmts);
        else e.stmts = std::move(stmts);
        fn.blocks = {g, d, e};
        return fn;
    };

    // Path-only fold: the even-identity holds on every execution
    // reaching D (guard proved a0 & 1 == 0) -> value becomes `a0`.
    {
        auto fn = makeFn(evenGuard(),
                         {Stmt::makeAssign(rv::A2, evenFold(a0()))});
        solverDeobfuscateFunction(fn, rv);
        CHECK(isReg(fn.blocks[1].stmts[0].value, rv::A0));
        // The guard's own condition is below the size gate: untouched.
        CHECK(fn.blocks[0].term.kind == TermKind::CondJump);
    }
    // Register-environment composition: D first copies a0 into a3,
    // then evaluates the same identity on a3. Without lifting a3's
    // definition into chain-entry space the leaf would be an
    // unconstrained variable and no proof could exist; with it the
    // fold fires and the value becomes `a3` (which holds a0).
    {
        auto fn = makeFn(evenGuard(),
            {Stmt::makeAssign(rv::A3, a0()),
             Stmt::makeAssign(rv::A2, evenFold(a3()))});
        solverDeobfuscateFunction(fn, rv);
        CHECK(isReg(fn.blocks[1].stmts[1].value, rv::A3));
    }
    // Unconditional fold inside a guarded region is unchanged: the
    // (x&y)|(~x&y) == y identity proves without any path assumption.
    {
        const auto x = a0();
        const auto y = a1();
        auto ident = Expr::makeBin(BinOp::Or,
            Expr::makeBin(BinOp::And, x, y),
            Expr::makeBin(BinOp::And,
                Expr::makeUn(UnOp::BitNot, x), y));
        auto fn = makeFn(evenGuard(),
                         {Stmt::makeAssign(rv::A2, ident)});
        solverDeobfuscateFunction(fn, rv);
        CHECK(isReg(fn.blocks[1].stmts[0].value, rv::A1));
    }
    // Genuinely conditional under the path: guard `a0 >s 0` says
    // nothing about bit 0, so the even-identity stays Sat on both
    // polarities even with the path asserted -> survives untouched.
    {
        auto fn = makeFn(Expr::makeBin(BinOp::Gt, a0(), Expr::makeImm(0)),
                         {Stmt::makeAssign(rv::A2, evenFold(a0()))});
        const ExprPtr before = fn.blocks[1].stmts[0].value;
        solverDeobfuscateFunction(fn, rv);
        CHECK(sameExpr(fn.blocks[1].stmts[0].value, before));
    }
    // No dominating chain at all: the same expression in the else-arm
    // block E is dominated only by the NEGATED guard (`a0 & 1 != 0`),
    // which cannot prove the identity either -> survives.
    {
        auto fn = makeFn(evenGuard(),
                         {Stmt::makeAssign(rv::A2, evenFold(a0()))},
                         false);
        const ExprPtr before = fn.blocks[2].stmts[0].value;
        solverDeobfuscateFunction(fn, rv);
        CHECK(sameExpr(fn.blocks[2].stmts[0].value, before));
    }
    // Vacuous path: G1 proves a0 >s 0 on the way down and G2 proves
    // a0 <s 0 — the guard chain reaching D is contradictory, so every
    // disequality is vacuously UNSAT. The pass must NOT fold: the
    // path-satisfiability check rejects the proof.
    {
        Function fn;
        fn.name = "vac";
        fn.address = 0x1000;
        fn.entry = 0;
        BasicBlock g1, g2, d, e;
        g1.id = 0; g1.start = 0x1000; g1.end = 0x1004;
        g1.term.kind = TermKind::CondJump;
        g1.term.target = 0x2000;      // continue -> g2
        g1.term.fallthrough = 0x9000; // shared default -> e
        g1.term.cond = Expr::makeBin(BinOp::Gt, a0(), Expr::makeImm(0));
        g1.succ = {1, 3};
        g2.id = 1; g2.start = 0x2000; g2.end = 0x2004;
        g2.term.kind = TermKind::CondJump;
        g2.term.target = 0x3000;      // continue -> d
        g2.term.fallthrough = 0x9000; // same default -> e
        g2.term.cond = Expr::makeBin(BinOp::Lt, a0(), Expr::makeImm(0));
        g2.succ = {2, 3};
        d.id = 2; d.start = 0x3000; d.end = 0x3008;
        d.stmts = {Stmt::makeAssign(rv::A2, evenFold(a0()))};
        d.term.kind = TermKind::Return;
        e.id = 3; e.start = 0x9000; e.end = 0x9004;
        e.term.kind = TermKind::Return;
        fn.blocks = {g1, g2, d, e};
        const ExprPtr before = fn.blocks[2].stmts[0].value;
        solverDeobfuscateFunction(fn, rv);
        CHECK(sameExpr(fn.blocks[2].stmts[0].value, before));
    }
    // Budget: enough unconditional-failing expressions ahead of the
    // dominated block to exhaust the 64-check budget; the path-foldable
    // expression then cannot even start (checksLeft <= 0) and survives.
    {
        Function fn;
        fn.name = "bud";
        fn.address = 0x1000;
        fn.entry = 0;
        BasicBlock head;
        head.id = 0; head.start = 0x1000; head.end = 0x1008;
        head.term.kind = TermKind::Return;
        // Negative-control shapes (proven non-folding above): each
        // burns its full candidate list against the solver. The leaf
        // register varies per statement so the hash-consed expressions
        // stay DISTINCT nodes — identical burners would share one
        // memo/uncondFail entry and cost ~0 checks after the first.
        const auto a2 = [] { return Expr::makeReg(rv::A2); };
        for (int i = 0; i < 3; ++i) {
            const auto v = Expr::makeReg(rv::S0 +
                                       static_cast<uint32_t>(i));
            head.stmts.push_back(Stmt::makeAssign(
                rv::T0 + static_cast<uint32_t>(i),
                Expr::makeBin(BinOp::Add,
                    Expr::makeBin(BinOp::Mul, a0(), a1()),
                    Expr::makeBin(BinOp::Add,
                        Expr::makeBin(BinOp::Mul, v, a0()),
                        Expr::makeBin(BinOp::And, a1(), v)))));
        }
        BasicBlock g, d, e;
        g.id = 1; g.start = 0x2000; g.end = 0x2004;
        g.term.kind = TermKind::CondJump;
        g.term.target = 0x3000;
        g.term.fallthrough = 0x4000;
        g.term.cond = evenGuard();
        g.succ = {2, 3};
        d.id = 2; d.start = 0x3000; d.end = 0x3008;
        d.stmts = {Stmt::makeAssign(rv::A2, evenFold(a0()))};
        d.term.kind = TermKind::Return;
        e.id = 3; e.start = 0x4000; e.end = 0x4004;
        e.term.kind = TermKind::Return;
        fn.blocks = {head, g, d, e};
        solverDeobfuscateFunction(fn, rv);
        // With the budget spent by the burners, D's expression is
        // skipped entirely -> unchanged.
        CHECK(sameExpr(fn.blocks[2].stmts[0].value, evenFold(a0())));
    }
}

void testEntropy() {
    using namespace dc;

    // shannonEntropy: degenerate and uniform inputs.
    CHECK(shannonEntropy({}) == 0.0);
    {
        std::vector<uint8_t> zeros(256, 0);
        CHECK(shannonEntropy(zeros) == 0.0);
    }
    {
        std::vector<uint8_t> uni(256);
        for (size_t i = 0; i < uni.size(); ++i) uni[i] = static_cast<uint8_t>(i);
        const double h = shannonEntropy(uni);
        CHECK(h > 7.99 && h <= 8.0);
    }
    {   // Two symbols at 50/50 -> exactly 1 bit/byte.
        std::vector<uint8_t> two(256, 0);
        for (size_t i = 128; i < two.size(); ++i) two[i] = 1;
        const double h = shannonEntropy(two);
        CHECK(h > 0.99 && h < 1.01);
    }

    // entropyWindows: scores each window; high-entropy tail detected.
    {
        std::vector<uint8_t> data(1024, 0);
        for (size_t i = 512; i < data.size(); ++i)
            data[i] = static_cast<uint8_t>(i * 37 + 11);  // period-256 cycle
        const auto wins = entropyWindows(data, 256, 256);
        CHECK(wins.size() == 4);
        CHECK(wins[0].entropy == 0.0);
        CHECK(wins[1].entropy == 0.0);
        CHECK(wins[2].entropy > 7.9);
        CHECK(wins[3].entropy > 7.9);
        // Explicit step larger than the window leaves gaps by design.
        CHECK(entropyWindows(data, 256, 512).size() == 2);
    }

    // scanEntropyBytes: low-entropy section produces nothing; a fully
    // packed section merges into one region spanning its windows.
    std::vector<uint8_t> low(2048, 0);
    std::vector<uint8_t> high(2048);
    for (size_t i = 0; i < high.size(); ++i)
        high[i] = static_cast<uint8_t>(i * 37 + 11);
    EntropyScanOptions eo;  // window=256 step=128 threshold=7.0 min=512
    {
        std::vector<EntropySectionInput> secs = {
            {".text", 0x1000, low, true},
            {".packed", 0x2000, high, false},
        };
        const auto regs = scanEntropyBytes(secs, eo);
        CHECK(regs.size() == 1);
        if (!regs.empty()) {
            CHECK(regs[0].section == ".packed");
            CHECK(regs[0].start == 0x2000);
            CHECK(regs[0].size == 2048);
            CHECK(regs[0].peak > 7.9);
            CHECK(!regs[0].executable);
        }
        // Region-size floor filters the same data.
        EntropyScanOptions strict = eo;
        strict.minRegionSize = 4096;
        CHECK(scanEntropyBytes(secs, strict).empty());
        // Impossible threshold -> nothing.
        EntropyScanOptions never = eo;
        never.threshold = 8.5;
        CHECK(scanEntropyBytes(secs, never).empty());
    }

    // A zero-filled gap inside one section splits it into two regions.
    {
        std::vector<uint8_t> mixed(4096);
        for (size_t i = 0; i < 1024; ++i)
            mixed[i] = static_cast<uint8_t>(i * 37 + 11);
        for (size_t i = 3072; i < mixed.size(); ++i)
            mixed[i] = static_cast<uint8_t>((i - 3072) * 53 + 7);
        // [1024,3072) stays zero.
        std::vector<EntropySectionInput> secs = {
            {".data", 0x3000, mixed, false},
        };
        const auto regs = scanEntropyBytes(secs, eo);
        CHECK(regs.size() == 2);
        if (regs.size() == 2) {
            CHECK(regs[0].start < regs[1].start);  // peak tie -> addr asc
            CHECK(regs[0].section == ".data");
            CHECK(regs[1].section == ".data");
        }
    }
}

void testReturnValueFolding() {
    using namespace dc;
    const auto mkFn = [](std::vector<Stmt> stmts) {
        Function fn;
        fn.name = "f";
        fn.address = 0x1000;
        BasicBlock b;
        b.id = 0; b.start = 0x1000; b.end = 0x1010;
        b.stmts = std::move(stmts);
        b.term.kind = TermKind::Return;
        fn.blocks = {b};
        fn.entry = 0;
        return fn;
    };
    const auto a0 = [] { return Expr::makeReg(rv::A0); };
    const auto t0 = [] { return Expr::makeReg(rv::T0); };

    // a0 = a0 + 1; return  ->  return a0 + 1, assign erased.
    {
        Function fn = mkFn({
            Stmt::makeAssign(rv::A0,
                Expr::makeBin(BinOp::Add, a0(), Expr::makeImm(1))),
        });
        simplifyFunction(fn);
        CHECK(fn.blocks[0].term.retVal != nullptr);
        CHECK(fn.blocks[0].term.retVal->kind == Expr::Kind::Bin);
        CHECK(fn.blocks[0].stmts.empty());
    }

    // Hazard resolved across rounds: `t0 = 99` is dead (t0 is never read
    // after it), so version-DCE removes it and the now-safe `a0 = t0 + 1`
    // folds into `return t0 + 1` on the next round.
    {
        Function fn = mkFn({
            Stmt::makeAssign(rv::A0,
                Expr::makeBin(BinOp::Add, t0(), Expr::makeImm(1))),
            Stmt::makeAssign(rv::T0, Expr::makeImm(99)),
        });
        simplifyFunction(fn);
        CHECK(fn.blocks[0].term.retVal != nullptr);
        CHECK(fn.blocks[0].term.retVal->kind == Expr::Kind::Bin);
    }

    // Live hazard: `t0` is redefined after the a0-assign and the new value
    // is observed by a surviving store, so `return t0 + 1` would read the
    // NEW t0 — the fold must not fire.
    {
        Function fn = mkFn({
            Stmt::makeAssign(rv::A0,
                Expr::makeBin(BinOp::Add, t0(), Expr::makeImm(1))),
            Stmt::makeAssign(rv::T0,
                Expr::makeBin(BinOp::Add, t0(), Expr::makeImm(99))),
            Stmt::makeStore(a0(), t0(), 4),
        });
        simplifyFunction(fn);
        CHECK(fn.blocks[0].term.retVal == nullptr);
    }

    // Constant propagation inlines `a0 = 5` into the later read first, so
    // the assign erases cleanly: t0 = 5; return 5.
    {
        Function fn = mkFn({
            Stmt::makeAssign(rv::A0, Expr::makeImm(5)),
            Stmt::makeAssign(rv::T0, a0()),
        });
        simplifyFunction(fn);
        CHECK(fn.blocks[0].term.retVal &&
              fn.blocks[0].term.retVal->kind == Expr::Kind::Imm &&
              fn.blocks[0].term.retVal->imm == 5);
        int a0Defs = 0;
        for (const auto& s : fn.blocks[0].stmts)
            if (s.kind == StmtKind::Assign && s.dst == rv::A0) ++a0Defs;
        CHECK(a0Defs == 0);
    }

    // `call; return` — the call result is returned directly: retResult is
    // set so the emitter prints `return f(...)`, and retVal stays empty.
    {
        auto call = Stmt::makeCall(Expr::makeImm(0x2000),
                                   std::vector<ExprPtr>{a0()});
        call.argCount = 1;
        Function fn = mkFn({call});
        simplifyFunction(fn);
        CHECK(fn.blocks[0].term.retVal == nullptr);
        CHECK(fn.blocks[0].stmts.size() == 1);
        CHECK(fn.blocks[0].stmts[0].retResult);
    }

    // A call NOT in return position (followed by more statements) must not
    // get retResult — `a0 = t0` after the call is live (it becomes the
    // return value), so it cannot be DCE'd away.
    {
        auto call = Stmt::makeCall(Expr::makeImm(0x2000), {});
        call.argCount = 0;
        Function fn = mkFn({call,
                            Stmt::makeAssign(rv::A0, t0())});
        simplifyFunction(fn);
        CHECK(!fn.blocks[0].stmts[0].retResult);
    }

    // Memory hazard: `a0 = *p; *p = k; return` must NOT fold the load into
    // retVal — retVal re-evaluates at the return, after the store, and
    // would return the NEW *p instead of the loaded old value.
    {
        Function fn = mkFn({
            Stmt::makeAssign(rv::A0,
                Expr::makeLoad(Expr::makeReg(rv::A1), 4, true)),
            Stmt::makeStore(Expr::makeReg(rv::A1), Expr::makeImm(9), 4),
        });
        simplifyFunction(fn);
        CHECK(fn.blocks[0].term.retVal == nullptr);
        bool keptLoad = false;
        for (const auto& s : fn.blocks[0].stmts)
            if (s.kind == StmtKind::Assign && s.dst == rv::A0 && s.value &&
                s.value->kind == Expr::Kind::Load) keptLoad = true;
        CHECK(keptLoad);
    }

    // Same shape but the value is pure (no Load): the store cannot affect
    // it, so the fold still fires.
    {
        Function fn = mkFn({
            Stmt::makeAssign(rv::A0,
                Expr::makeBin(BinOp::Add, t0(), Expr::makeImm(1))),
            Stmt::makeStore(Expr::makeReg(rv::A1), Expr::makeImm(9), 4),
        });
        simplifyFunction(fn);
        CHECK(fn.blocks[0].term.retVal != nullptr);
    }
}

void testCrossBlockCse() {
    using namespace dc;
    // (a0 + a1) * (a0 - a1): pure, cost 7 — a cross-block CSE candidate.
    const auto candExpr = [] {
        return Expr::makeBin(BinOp::Mul,
            Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0), Expr::makeReg(rv::A1)),
            Expr::makeBin(BinOp::Sub, Expr::makeReg(rv::A0), Expr::makeReg(rv::A1)));
    };
    const auto useExpr = [&] {
        return Expr::makeBin(BinOp::Mul, candExpr(), Expr::makeImm(2));
    };
    const auto entry = [](std::vector<Stmt> stmts) {
        BasicBlock b;
        b.id = 0; b.start = 0x1000; b.end = 0x1004;
        b.stmts = std::move(stmts);
        b.term.kind = TermKind::Jump;
        b.term.target = 0x1010;
        b.succ = {1};
        return b;
    };
    const auto leaf = [](std::vector<Stmt> stmts) {
        BasicBlock b;
        b.id = 1; b.start = 0x1010; b.end = 0x1014;
        b.stmts = std::move(stmts);
        b.term.kind = TermKind::Return;
        return b;
    };
    const auto lhsIsT2 = [](const ExprPtr& v) {
        // The candidate may appear under any parent op (and *2 folds to <<1).
        return v && exprReadsReg(v, rv::T2);
    };

    // Dominator defines the expr; the use block rewrites to the bound reg.
    {
        Function fn;
        fn.name = "f"; fn.address = 0x1000; fn.entry = 0;
        fn.blocks = {entry({Stmt::makeAssign(rv::T2, candExpr())}),
                     leaf({Stmt::makeAssign(rv::A0, useExpr())})};
        eliminateCrossBlockCse(fn);
        CHECK(lhsIsT2(fn.blocks[1].stmts[0].value));
    }

    // Redefining a register the candidate reads kills the binding.
    {
        Function fn;
        fn.name = "f"; fn.address = 0x1000; fn.entry = 0;
        fn.blocks = {entry({Stmt::makeAssign(rv::T2, candExpr())}),
                     leaf({Stmt::makeAssign(rv::A0, Expr::makeImm(5)),
                           Stmt::makeAssign(rv::A1, useExpr())})};
        eliminateCrossBlockCse(fn);
        CHECK(!lhsIsT2(fn.blocks[1].stmts[1].value));
    }

    // A call clobbers the candidate's argument-register reads.
    {
        Function fn;
        fn.name = "f"; fn.address = 0x1000; fn.entry = 0;
        auto call = Stmt::makeCall(Expr::makeImm(0x2000), {});
        call.argCount = 0;
        fn.blocks = {entry({Stmt::makeAssign(rv::T2, candExpr()), call}),
                     leaf({Stmt::makeAssign(rv::A0, useExpr())})};
        eliminateCrossBlockCse(fn);
        CHECK(!lhsIsT2(fn.blocks[1].stmts[0].value));
    }
}

void testSplitLoopSteps() {
    using namespace dc;
    const auto reg = [](uint32_t r) { return Expr::makeReg(r); };
    const auto imm = [](int64_t v) { return Expr::makeImm(v); };
    const auto blk = [](int id, uint32_t start) {
        BasicBlock b;
        b.id = id; b.start = start; b.end = start + 4;
        return b;
    };

    // Fused body+latch: {t0 += a0; a0 -= 1} -> header must split so the
    // last assign becomes a separate latch block for `for` recovery.
    {
        Function fn;
        fn.name = "f"; fn.address = 0x1000; fn.entry = 0;
        auto b0 = blk(0, 0x1000);
        b0.stmts.push_back(Stmt::makeAssign(rv::T0, imm(0)));
        b0.term.kind = TermKind::Jump; b0.term.target = 0x1010;
        b0.succ = {1};
        auto b1 = blk(1, 0x1010);
        b1.term.kind = TermKind::CondJump;
        b1.term.cond = Expr::makeBin(BinOp::Ge, reg(rv::A0), imm(1));
        b1.term.target = 0x1040;      // exit on cond-true
        b1.term.fallthrough = 0x1020; // body on cond-false
        b1.succ = {3, 2};
        auto b2 = blk(2, 0x1020);
        b2.stmts.push_back(Stmt::makeAssign(
            rv::T0, Expr::makeBin(BinOp::Add, reg(rv::T0), reg(rv::A0))));
        b2.stmts.push_back(Stmt::makeAssign(
            rv::A0, Expr::makeBin(BinOp::Sub, reg(rv::A0), imm(1))));
        b2.term.kind = TermKind::Jump; b2.term.target = 0x1010;
        b2.succ = {1};
        auto b3 = blk(3, 0x1040);
        b3.term.kind = TermKind::Return;
        fn.blocks = {b0, b1, b2, b3};

        splitLoopSteps(fn);
        CHECK(fn.blocks.size() == 5);
        CHECK(fn.blocks[2].stmts.size() == 1);
        CHECK(fn.blocks[2].stmts[0].dst == rv::T0);
        CHECK(fn.blocks[2].term.target == fn.blocks[4].start);
        CHECK(fn.blocks[2].succ == std::vector<int>{4});
        CHECK(fn.blocks[4].stmts.size() == 1);
        CHECK(fn.blocks[4].stmts[0].dst == rv::A0);
        CHECK(fn.blocks[4].term.kind == TermKind::Jump);
        CHECK(fn.blocks[4].term.target == 0x1010);
        CHECK(fn.blocks[4].succ == std::vector<int>{1});
    }

    // Jump to a CondJump that cannot reach back (an entry edge, not a
    // back-edge): no split.
    {
        Function fn;
        fn.name = "f"; fn.address = 0x1000; fn.entry = 0;
        auto b0 = blk(0, 0x1000);
        b0.term.kind = TermKind::Jump; b0.term.target = 0x1050;
        b0.succ = {1};
        auto bx = blk(1, 0x1050);   // jumps into the header but unreachable from it
        bx.stmts.push_back(Stmt::makeAssign(rv::T0, imm(0)));
        bx.stmts.push_back(Stmt::makeAssign(rv::T1, imm(1)));
        bx.term.kind = TermKind::Jump; bx.term.target = 0x1010;
        bx.succ = {2};
        auto b1 = blk(2, 0x1010);
        b1.term.kind = TermKind::CondJump;
        b1.term.cond = reg(rv::A0);
        b1.term.target = 0x1020; b1.term.fallthrough = 0x1030;
        b1.succ = {3, 4};
        auto b2 = blk(3, 0x1020);
        b2.stmts.push_back(Stmt::makeAssign(rv::T0, imm(2)));
        b2.term.kind = TermKind::Jump; b2.term.target = 0x1030;
        b2.succ = {4};
        auto b3 = blk(4, 0x1030);
        b3.term.kind = TermKind::Return;
        fn.blocks = {b0, bx, b1, b2, b3};

        splitLoopSteps(fn);
        CHECK(fn.blocks.size() == 5);
        CHECK(fn.blocks[1].stmts.size() == 2);
    }
}

void testFoldTailCallArgs() {
    using namespace dc;
    const auto reg = [](uint32_t r) { return Expr::makeReg(r); };
    const auto imm = [](int64_t v) { return Expr::makeImm(v); };
    const auto mkFn = [](std::vector<Stmt> stmts) {
        Function fn;
        fn.name = "f"; fn.address = 0x1000; fn.entry = 0;
        BasicBlock b;
        b.id = 0; b.start = 0x1000; b.end = 0x1010;
        b.stmts = std::move(stmts);
        b.term.kind = TermKind::TailCall;
        b.term.target = 0x2000;
        b.term.argCount = 2;
        fn.blocks = {b};
        return fn;
    };
    const auto argIs = [](const Terminator& t, int i, int64_t v) {
        return i < static_cast<int>(t.tailArgs.size()) && t.tailArgs[i] &&
               t.tailArgs[i]->kind == Expr::Kind::Imm && t.tailArgs[i]->imm == v;
    };

    // a0 = 5; a1 = 7; tailcall -> tailArgs {5, 7}, assigns erased.
    {
        Function fn = mkFn({Stmt::makeAssign(rv::A0, imm(5)),
                            Stmt::makeAssign(rv::A1, imm(7))});
        foldTailCallArgs(fn);
        CHECK(fn.blocks[0].stmts.empty());
        CHECK(argIs(fn.blocks[0].term, 0, 5));
        CHECK(argIs(fn.blocks[0].term, 1, 7));
    }

    // Cross-arg dependency: a1 = 7; a0 = a1 + 1 -> arg0 resolves a1 -> 8.
    {
        Function fn = mkFn({Stmt::makeAssign(rv::A1, imm(7)),
                            Stmt::makeAssign(rv::A0,
                                Expr::makeBin(BinOp::Add, reg(rv::A1), imm(1)))});
        foldTailCallArgs(fn);
        CHECK(fn.blocks[0].stmts.empty());
        CHECK(argIs(fn.blocks[0].term, 1, 7));
        const ExprPtr& a0 = fn.blocks[0].term.tailArgs[0];
        CHECK(a0 && a0->kind == Expr::Kind::Imm && a0->imm == 8);
    }

    // Non-trailing setup (a store between the assigns) folds only the run:
    // a1 folds, a0 keeps its Reg since its assign is not trailing.
    {
        Function fn = mkFn({Stmt::makeAssign(rv::A0, imm(5)),
                            Stmt::makeStore(reg(rv::A0), imm(1), 4),
                            Stmt::makeAssign(rv::A1, imm(7))});
        foldTailCallArgs(fn);
        CHECK(fn.blocks[0].stmts.size() == 2);
        CHECK(fn.blocks[0].term.tailArgs.size() == 2);
        CHECK(argIs(fn.blocks[0].term, 1, 7));
        CHECK(fn.blocks[0].term.tailArgs[0]->kind == Expr::Kind::Reg &&
              fn.blocks[0].term.tailArgs[0]->reg == rv::A0);
    }

    // Cyclic arg defs bail: a0 = a1; a1 = a0 cannot resolve.
    {
        Function fn = mkFn({Stmt::makeAssign(rv::A0, reg(rv::A1)),
                            Stmt::makeAssign(rv::A1, reg(rv::A0))});
        foldTailCallArgs(fn);
        CHECK(fn.blocks[0].term.tailArgs.empty());
        CHECK(fn.blocks[0].stmts.size() == 2);
    }

    // Out-of-order read: a0 = a1 + 1 executes BEFORE a1 = 5, so arg0 must
    // observe the pre-run a1 — inexpressible once the assigns are erased.
    // The fold must bail rather than print g(6, 5).
    {
        Function fn = mkFn({Stmt::makeAssign(rv::A0,
                                Expr::makeBin(BinOp::Add, reg(rv::A1), imm(1))),
                            Stmt::makeAssign(rv::A1, imm(5))});
        foldTailCallArgs(fn);
        CHECK(fn.blocks[0].term.tailArgs.empty());
        CHECK(fn.blocks[0].stmts.size() == 2);
    }

    // Same value, safe order: a1 = 5; a0 = a1 + 1 still folds to 6.
    {
        Function fn = mkFn({Stmt::makeAssign(rv::A1, imm(5)),
                            Stmt::makeAssign(rv::A0,
                                Expr::makeBin(BinOp::Add, reg(rv::A1), imm(1)))});
        foldTailCallArgs(fn);
        CHECK(fn.blocks[0].stmts.empty());
        CHECK(argIs(fn.blocks[0].term, 1, 5));
        const ExprPtr& a0 = fn.blocks[0].term.tailArgs[0];
        CHECK(a0 && a0->kind == Expr::Kind::Imm && a0->imm == 6);
    }
}

void testDropRedundantZeroInits() {
    using namespace dc;
    const auto reg = [](uint32_t r) { return Expr::makeReg(r); };
    const auto imm = [](int64_t v) { return Expr::makeImm(v); };
    const auto blk = [](uint32_t start) {
        BasicBlock b;
        b.id = 0; b.start = start; b.end = start + 4;
        return b;
    };
    ElfFile emptyElf;

    // `t0 = 0` as the first def is covered by the `int32_t t0 = 0;` decl.
    {
        Function fn;
        fn.name = "f"; fn.address = 0x1000; fn.entry = 0;
        auto b0 = blk(0x1000);
        b0.stmts.push_back(Stmt::makeAssign(rv::T0, imm(0)));
        b0.stmts.push_back(Stmt::makeAssign(
            rv::T0, Expr::makeBin(BinOp::Add, reg(rv::T0), imm(1))));
        b0.term.kind = TermKind::Return;
        fn.blocks = {b0};
        const std::string out = emitFunction(fn, emptyElf);
        CHECK(out.find("\n  t0 = 0;") == std::string::npos);
        CHECK(out.find("t0 += 1") != std::string::npos);
    }

    // A zero-assign after an earlier definition is a real re-init: kept.
    {
        Function fn;
        fn.name = "f"; fn.address = 0x1000; fn.entry = 0;
        auto b0 = blk(0x1000);
        b0.stmts.push_back(Stmt::makeAssign(rv::T0, imm(5)));
        b0.stmts.push_back(Stmt::makeAssign(rv::T0, imm(0)));
        b0.term.kind = TermKind::Return;
        fn.blocks = {b0};
        const std::string out = emitFunction(fn, emptyElf);
        CHECK(out.find("\n  t0 = 0;") != std::string::npos);
    }

    // A zero-assign whose dst was read before any def is kept too.
    {
        Function fn;
        fn.name = "f"; fn.address = 0x1000; fn.entry = 0;
        auto b0 = blk(0x1000);
        b0.stmts.push_back(Stmt::makeAssign(
            rv::A0, Expr::makeBin(BinOp::Add, reg(rv::T0), imm(1))));
        b0.stmts.push_back(Stmt::makeAssign(rv::T0, imm(0)));
        b0.term.kind = TermKind::Return;
        fn.blocks = {b0};
        const std::string out = emitFunction(fn, emptyElf);
        CHECK(out.find("\n  t0 = 0;") != std::string::npos);
    }

    // Non-zero constants fold into the declaration too: `t1 = 1` becomes
    // `int32_t t1 = 1;` and the assign disappears.
    {
        Function fn;
        fn.name = "f"; fn.address = 0x1000; fn.entry = 0;
        auto b0 = blk(0x1000);
        b0.stmts.push_back(Stmt::makeAssign(rv::T1, imm(1)));
        b0.stmts.push_back(Stmt::makeAssign(
            rv::A0, Expr::makeBin(BinOp::Add, reg(rv::T1), imm(2))));
        b0.term.kind = TermKind::Return;
        fn.blocks = {b0};
        const std::string out = emitFunction(fn, emptyElf);
        CHECK(out.find("int32_t t1 = 1;") != std::string::npos);
        CHECK(out.find("\n  t1 = 1;") == std::string::npos);
    }

    // Non-constant first defs fold too when safe: `t0 = a0 + 1` becomes
    // `int32_t t0 = a0 + 1;`.
    {
        Function fn;
        fn.name = "f"; fn.address = 0x1000; fn.entry = 0;
        auto b0 = blk(0x1000);
        b0.stmts.push_back(Stmt::makeAssign(
            rv::T0, Expr::makeBin(BinOp::Add, reg(rv::A0), imm(1))));
        b0.stmts.push_back(Stmt::makeAssign(
            rv::A0, Expr::makeBin(BinOp::Add, reg(rv::T0), imm(2))));
        b0.term.kind = TermKind::Return;
        fn.blocks = {b0};
        const std::string out = emitFunction(fn, emptyElf);
        CHECK(out.find("int32_t t0 = a0 + 1;") != std::string::npos);
        CHECK(out.find("\n  t0 = a0 + 1;") == std::string::npos);
    }

    // A register the init reads being redefined earlier in the entry block
    // blocks the fold: the decl-init would see the param, the assign saw 5.
    {
        Function fn;
        fn.name = "f"; fn.address = 0x1000; fn.entry = 0;
        auto b0 = blk(0x1000);
        b0.stmts.push_back(Stmt::makeAssign(rv::A0, imm(5)));
        b0.stmts.push_back(Stmt::makeAssign(
            rv::T0, Expr::makeBin(BinOp::Add, reg(rv::A0), imm(1))));
        b0.term.kind = TermKind::Return;
        fn.blocks = {b0};
        const std::string out = emitFunction(fn, emptyElf);
        CHECK(out.find("\n  t0 = a0 + 1;") != std::string::npos);
    }

    // A store before an impure first def is a memory barrier: the load must
    // stay at its original position.
    {
        Function fn;
        fn.name = "f"; fn.address = 0x1000; fn.entry = 0;
        auto b0 = blk(0x1000);
        b0.stmts.push_back(Stmt::makeStore(reg(rv::A0), imm(1), 4));
        b0.stmts.push_back(Stmt::makeAssign(
            rv::T0, Expr::makeLoad(reg(rv::A1), 4, true)));
        b0.term.kind = TermKind::Return;
        fn.blocks = {b0};
        const std::string out = emitFunction(fn, emptyElf);
        CHECK(out.find("= *(") != std::string::npos ||
              out.find("t0 = *") != std::string::npos);
        CHECK(out.find("int32_t t0 = *") == std::string::npos);
    }

    // Self-referential first defs never fold: `t0 = t0 + 1` reads the
    // incoming t0, which a decl-init cannot express.
    {
        Function fn;
        fn.name = "f"; fn.address = 0x1000; fn.entry = 0;
        auto b0 = blk(0x1000);
        b0.stmts.push_back(Stmt::makeAssign(
            rv::T0, Expr::makeBin(BinOp::Add, reg(rv::T0), imm(1))));
        b0.term.kind = TermKind::Return;
        fn.blocks = {b0};
        const std::string out = emitFunction(fn, emptyElf);
        CHECK(out.find("int32_t t0 = t0 + 1;") == std::string::npos);
    }
}

void testJumpToSharedReturn() {
    using namespace dc;
    const auto blkAt = [](int id, uint32_t start) {
        BasicBlock b;
        b.id = id; b.start = start; b.end = start + 4;
        return b;
    };

    // b0: a0 = 10; goto b1 — b1 is a statement-free `return` block, so the
    // fold copies its terminator into b0 and propagation yields return 10.
    {
        Function fn;
        fn.name = "f"; fn.address = 0x1000; fn.entry = 0;
        auto b0 = blkAt(0, 0x1000);
        b0.stmts.push_back(Stmt::makeAssign(rv::A0, Expr::makeImm(10)));
        b0.term.kind = TermKind::Jump; b0.term.target = 0x1004;
        b0.succ = {1};
        auto b1 = blkAt(1, 0x1004);
        b1.term.kind = TermKind::Return;
        b1.term.retVal = Expr::makeReg(rv::A0);
        fn.blocks = {b0, b1};
        simplifyFunction(fn);
        CHECK(fn.blocks[0].term.kind == TermKind::Return);
        CHECK(fn.blocks[0].term.retVal &&
              fn.blocks[0].term.retVal->kind == Expr::Kind::Imm &&
              fn.blocks[0].term.retVal->imm == 10);
    }

    // Fallthrough variant: `a0 = 2; fallthrough` into the same empty return
    // block folds identically (nested's `a0 = 2; return a0` case).
    {
        Function fn;
        fn.name = "f"; fn.address = 0x1000; fn.entry = 0;
        auto b0 = blkAt(0, 0x1000);
        b0.stmts.push_back(Stmt::makeAssign(rv::A0, Expr::makeImm(2)));
        b0.term.kind = TermKind::Fall;
        b0.succ = {1};
        auto b1 = blkAt(1, 0x1004);
        b1.term.kind = TermKind::Return;
        b1.term.retVal = Expr::makeReg(rv::A0);
        fn.blocks = {b0, b1};
        simplifyFunction(fn);
        CHECK(fn.blocks[0].term.kind == TermKind::Return);
        CHECK(fn.blocks[0].term.retVal &&
              fn.blocks[0].term.retVal->kind == Expr::Kind::Imm &&
              fn.blocks[0].term.retVal->imm == 2);
    }

    // Negative: the target has a statement that cannot fold away (a store),
    // so it never becomes statement-free and the jump must be preserved.
    {
        Function fn;
        fn.name = "f"; fn.address = 0x1000; fn.entry = 0;
        auto b0 = blkAt(0, 0x1000);
        b0.term.kind = TermKind::Jump; b0.term.target = 0x1004;
        b0.succ = {1};
        auto b1 = blkAt(1, 0x1004);
        b1.stmts.push_back(Stmt::makeStore(Expr::makeReg(rv::A0),
                                           Expr::makeImm(3), 4));
        b1.term.kind = TermKind::Return;
        fn.blocks = {b0, b1};
        simplifyFunction(fn);
        CHECK(fn.blocks[0].term.kind == TermKind::Jump);
    }
}

}  // namespace

void testStoreAddrInliningRepro() {
    using namespace dc;
    // rvc2 shape: `p = sp + 4; *p = v; x = *p` — the reload forwards to the
    // stored value, leaving `p` single-use, so a second simplify round inlines
    // `sp + 4` into the store address and DCE drops the temp.
    Function fn;
    fn.name = "f";
    fn.address = 0x1000;
    BasicBlock b;
    b.id = 0; b.start = 0x1000; b.end = 0x1018;
    b.stmts.push_back(Stmt::makeAssign(rv::SP,
        Expr::makeBin(BinOp::Sub, Expr::makeReg(rv::SP), Expr::makeImm(16))));
    b.stmts.push_back(Stmt::makeAssign(rv::A0,
        Expr::makeBin(BinOp::Add, Expr::makeReg(rv::SP), Expr::makeImm(4))));
    b.stmts.push_back(Stmt::makeAssign(rv::A1, Expr::makeImm(7)));
    b.stmts.push_back(Stmt::makeStore(Expr::makeReg(rv::A0), Expr::makeReg(rv::A1), 4));
    b.stmts.push_back(Stmt::makeAssign(rv::A0,
        Expr::makeLoad(Expr::makeReg(rv::A0), 4, true)));
    b.term.kind = TermKind::Return;
    b.term.retVal = Expr::makeReg(rv::A0);
    fn.blocks = {b};
    fn.entry = 0;
    simplifyFunction(fn);
    // The store address must be the inlined `sp + 4`, not a bare `a0` reg.
    bool sawInlinedStore = false;
    bool sawSp4Assign = false;
    for (const auto& s : fn.blocks[0].stmts) {
        if (s.kind == StmtKind::Store && s.addr && s.addr->kind == Expr::Kind::Bin)
            sawInlinedStore = true;
        if (s.kind == StmtKind::Assign && s.dst == rv::A0 && s.value &&
            s.value->kind == Expr::Kind::Bin)
            sawSp4Assign = true;
    }
    CHECK(sawInlinedStore);
    CHECK(!sawSp4Assign);
}

void testAdjacentAssignMerge() {
    using namespace dc;
    const auto oneBlock = [](std::vector<Stmt> stmts) {
        Function fn;
        fn.name = "f";
        fn.address = 0x1000;
        BasicBlock b;
        b.id = 0; b.start = 0x1000; b.end = 0x1018;
        b.stmts = std::move(stmts);
        b.term.kind = TermKind::Return;
        b.term.retVal = Expr::makeReg(rv::A0);
        fn.blocks = {b};
        fn.entry = 0;
        return fn;
    };

    // idioms shape: `a0 = a0 << 1; a0 = -a0; a0 = ~a0` composes to a single
    // assign whose value reads the pre-chain a0.
    {
        Function fn = oneBlock({
            Stmt::makeAssign(rv::A0, Expr::makeBin(BinOp::Shl, Expr::makeReg(rv::A0), Expr::makeImm(1))),
            Stmt::makeAssign(rv::A0, Expr::makeUn(UnOp::Neg, Expr::makeReg(rv::A0))),
            Stmt::makeAssign(rv::A0, Expr::makeUn(UnOp::BitNot, Expr::makeReg(rv::A0))),
        });
        simplifyFunction(fn);
        // The three assigns compose into one self-referential def, which the
        // post-fixpoint self-ref inline then folds into the return value.
        CHECK(fn.blocks[0].stmts.empty());
        CHECK(fn.blocks[0].term.retVal != nullptr);
    }

    // Non-adjacent same-dst assigns do not merge: an intervening stmt keeps
    // them separate even though both read/write a0. The first def has two
    // uses (the a1 copy and the second def's self-read), so the self-ref
    // inline leaves it; the second def's only use is the return.
    {
        Function fn;
        fn.name = "f";
        fn.address = 0x1000;
        BasicBlock b;
        b.id = 0; b.start = 0x1000; b.end = 0x1018;
        b.stmts.push_back(Stmt::makeAssign(rv::A0, Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0), Expr::makeImm(1))));
        b.stmts.push_back(Stmt::makeAssign(rv::A1, Expr::makeReg(rv::A0)));
        b.stmts.push_back(Stmt::makeAssign(rv::A0, Expr::makeBin(BinOp::Mul, Expr::makeReg(rv::A0), Expr::makeImm(2))));
        b.term.kind = TermKind::Return;
        b.term.retVal = Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0), Expr::makeReg(rv::A1));
        fn.blocks = {b};
        fn.entry = 0;
        simplifyFunction(fn);
        // The merge must not collapse the two a0 assigns across the a1 stmt,
        // but the self-ref inline does fold the second (`a0 = a0 * 2`, whose
        // only use is the return) into retVal — one a0 def remains.
        int a0Defs = 0;
        for (const auto& s : fn.blocks[0].stmts)
            if (s.kind == StmtKind::Assign && s.dst == rv::A0) ++a0Defs;
        CHECK(a0Defs == 1);
    }

    // sp is excluded: frame recovery needs explicit `sp = sp +/- const`.
    // A trailing store keeps both adjusts live.
    {
        Function fn;
        fn.name = "f";
        fn.address = 0x1000;
        BasicBlock b;
        b.id = 0; b.start = 0x1000; b.end = 0x1018;
        b.stmts.push_back(Stmt::makeAssign(rv::SP, Expr::makeBin(BinOp::Sub, Expr::makeReg(rv::SP), Expr::makeImm(16))));
        b.stmts.push_back(Stmt::makeAssign(rv::SP, Expr::makeBin(BinOp::Add, Expr::makeReg(rv::SP), Expr::makeImm(8))));
        b.stmts.push_back(Stmt::makeStore(Expr::makeReg(rv::SP), Expr::makeImm(1), 4));
        b.term.kind = TermKind::Return;
        b.term.retVal = Expr::makeReg(rv::SP);
        fn.blocks = {b};
        fn.entry = 0;
        simplifyFunction(fn);
        int spDefs = 0;
        for (const auto& s : fn.blocks[0].stmts)
            if (s.kind == StmtKind::Assign && s.dst == rv::SP) ++spDefs;
        CHECK(spDefs == 2);
    }
}

void testImpureSingleUseInline() {
    using namespace dc;
    const auto oneBlock = [](std::vector<Stmt> stmts, ExprPtr retVal) {
        Function fn;
        fn.name = "f";
        fn.address = 0x1000;
        BasicBlock b;
        b.id = 0; b.start = 0x1000; b.end = 0x1018;
        b.stmts = std::move(stmts);
        b.term.kind = TermKind::Return;
        b.term.retVal = std::move(retVal);
        fn.blocks = {b};
        fn.entry = 0;
        return fn;
    };
    const auto loadA1 = [] {
        return Expr::makeLoad(Expr::makeReg(rv::A1), 4, true);
    };

    // Single-use load with no clobber between def and use inlines into the
    // return: `t = *a1; return t + 1` → `return *a1 + 1`.
    {
        Function fn = oneBlock(
            {Stmt::makeAssign(rv::T0, loadA1())},
            Expr::makeBin(BinOp::Add, Expr::makeReg(rv::T0), Expr::makeImm(1)));
        simplifyFunction(fn);
        CHECK(fn.blocks[0].term.retVal &&
              fn.blocks[0].term.retVal->kind == Expr::Kind::Bin);
        if (fn.blocks[0].term.retVal &&
            fn.blocks[0].term.retVal->kind == Expr::Kind::Bin)
            CHECK(fn.blocks[0].term.retVal->lhs &&
                  fn.blocks[0].term.retVal->lhs->kind == Expr::Kind::Load);
        // The dead load assign must be gone.
        for (const auto& s : fn.blocks[0].stmts)
            CHECK(!(s.kind == StmtKind::Assign && s.dst == rv::T0));
    }

    // A store between the def and the use is a memory barrier: the load must
    // stay put so it observes pre-store memory.
    {
        Function fn = oneBlock(
            {Stmt::makeAssign(rv::T0, loadA1()),
             Stmt::makeStore(Expr::makeReg(rv::A0), Expr::makeImm(9), 4)},
            Expr::makeReg(rv::T0));
        simplifyFunction(fn);
        bool sawLoadAssign = false;
        for (const auto& s : fn.blocks[0].stmts)
            if (s.kind == StmtKind::Assign && s.dst == rv::T0 &&
                s.value && s.value->kind == Expr::Kind::Load)
                sawLoadAssign = true;
        CHECK(sawLoadAssign);
    }

    // Multi-use loads keep their temporary (inlining would duplicate the
    // read at every site). `t + (t * 3)` reads t0 twice without folding.
    {
        Function fn = oneBlock(
            {Stmt::makeAssign(rv::T0, loadA1())},
            Expr::makeBin(BinOp::Add, Expr::makeReg(rv::T0),
                          Expr::makeBin(BinOp::Mul, Expr::makeReg(rv::T0), Expr::makeImm(3))));
        simplifyFunction(fn);
        bool sawLoadAssign = false;
        for (const auto& s : fn.blocks[0].stmts)
            if (s.kind == StmtKind::Assign && s.dst == rv::T0 &&
                s.value && s.value->kind == Expr::Kind::Load)
                sawLoadAssign = true;
        CHECK(sawLoadAssign);
    }
}

void testSelfRefInline() {
    using namespace dc;
    const auto oneBlock = [](std::vector<Stmt> stmts, ExprPtr retVal) {
        Function fn;
        fn.name = "f";
        fn.address = 0x1000;
        BasicBlock b;
        b.id = 0; b.start = 0x1000; b.end = 0x1018;
        b.stmts = std::move(stmts);
        b.term.kind = TermKind::Return;
        b.term.retVal = std::move(retVal);
        fn.blocks = {b};
        fn.entry = 0;
        return fn;
    };
    const auto a0DefCount = [](const Function& f) {
        int n = 0;
        for (const auto& s : f.blocks[0].stmts)
            if (s.kind == StmtKind::Assign && s.dst == rv::A0) ++n;
        return n;
    };

    // Positive: `a0 = a0 + 1; return a0 * 2` folds into the return — the
    // Reg(a0) left inside reads the pre-def (parameter) value.
    {
        Function fn = oneBlock(
            {Stmt::makeAssign(rv::A0, Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0),
                                                    Expr::makeImm(1)))},
            Expr::makeBin(BinOp::Mul, Expr::makeReg(rv::A0), Expr::makeImm(2)));
        simplifyFunction(fn);
        CHECK(fn.blocks[0].stmts.empty());
        CHECK(fn.blocks[0].term.retVal && fn.blocks[0].term.retVal->kind == Expr::Kind::Bin);
    }

    // Chain through a redefining stmt: `a0 = a0 + 1; a0 = a0 * 2; return
    // a0 + 7` collapses entirely — the first def's only use is the second
    // def's self-read.
    {
        Function fn = oneBlock(
            {Stmt::makeAssign(rv::A0, Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0),
                                                    Expr::makeImm(1))),
             Stmt::makeAssign(rv::A0, Expr::makeBin(BinOp::Mul, Expr::makeReg(rv::A0),
                                                    Expr::makeImm(2)))},
            Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0), Expr::makeImm(7)));
        simplifyFunction(fn);
        CHECK(fn.blocks[0].stmts.empty());
        CHECK(fn.blocks[0].term.retVal != nullptr);
    }

    // Operand redefined between def and use blocks the inline: `a1 = a1 + 1`
    // (a self-ref def earlier passes cannot fold) changes what `a0 + a1`
    // would read at the return site. retVal reads a1 so it stays live.
    {
        Function fn = oneBlock(
            {Stmt::makeAssign(rv::A0, Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0),
                                                    Expr::makeReg(rv::A1))),
             Stmt::makeAssign(rv::A1, Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A1),
                                                    Expr::makeImm(1)))},
            Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0), Expr::makeReg(rv::A1)));
        simplifyFunction(fn);
        CHECK(a0DefCount(fn) == 1);
    }

    // Impure self-ref value (contains a load) cannot cross a store.
    {
        Function fn = oneBlock(
            {Stmt::makeAssign(rv::A0,
                 Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0),
                               Expr::makeLoad(Expr::makeReg(rv::A1), 4, true))),
             Stmt::makeStore(Expr::makeReg(rv::A2), Expr::makeImm(9), 4)},
            Expr::makeReg(rv::A0));
        simplifyFunction(fn);
        CHECK(a0DefCount(fn) == 1);
    }

    // Multiple reads of the self-def keep the assign: `a0 * 2 + a0` reads
    // a0 twice, so inlining would duplicate the definition.
    {
        Function fn = oneBlock(
            {Stmt::makeAssign(rv::A0, Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0),
                                                    Expr::makeImm(1)))},
            Expr::makeBin(BinOp::Add,
                          Expr::makeBin(BinOp::Mul, Expr::makeReg(rv::A0), Expr::makeImm(2)),
                          Expr::makeReg(rv::A0)));
        simplifyFunction(fn);
        CHECK(a0DefCount(fn) == 1);
    }

    // Implicit ABI reads cannot be substituted: `a0 = a0 + 1` has one
    // explicit use (`a1 = a0 * 2`) but the trailing syscall also consumes
    // a0 implicitly — folding would erase the def and leave ecall reading
    // the stale register.
    {
        Function fn;
        fn.name = "f";
        fn.address = 0x1000;
        BasicBlock b;
        b.id = 0; b.start = 0x1000; b.end = 0x1018;
        b.stmts = {
            Stmt::makeAssign(rv::A0, Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0),
                                                    Expr::makeImm(1))),
            Stmt::makeAssign(rv::A1, Expr::makeBin(BinOp::Mul, Expr::makeReg(rv::A0),
                                                    Expr::makeImm(2))),
            Stmt::makeSyscall(0),
        };
        b.term.kind = TermKind::Return;
        b.term.retVal = Expr::makeReg(rv::A1);
        fn.blocks = {b};
        fn.entry = 0;
        simplifyFunction(fn);
        CHECK(a0DefCount(fn) == 1);
    }

    // Uncovered call argument slot: argCount=2 with a single explicit arg
    // means a1 is read implicitly — the self-ref `a1 = a1 + 1` def must
    // survive even though its only *explicit* use is `a2 = a1 * 3`.
    {
        Function fn;
        fn.name = "f";
        fn.address = 0x1000;
        BasicBlock b;
        b.id = 0; b.start = 0x1000; b.end = 0x1018;
        auto call = Stmt::makeCall(Expr::makeImm(0x3000), {Expr::makeReg(rv::A0)});
        call.argCount = 2;
        call.resultUsed = false;
        b.stmts = {
            Stmt::makeAssign(rv::A1, Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A1),
                                                    Expr::makeImm(1))),
            Stmt::makeAssign(rv::A2, Expr::makeBin(BinOp::Mul, Expr::makeReg(rv::A1),
                                                    Expr::makeImm(3))),
            call,
        };
        b.term.kind = TermKind::Return;
        b.term.retVal = Expr::makeReg(rv::A2);
        fn.blocks = {b};
        fn.entry = 0;
        simplifyFunction(fn);
        int n = 0;
        for (const auto& s : fn.blocks[0].stmts)
            if (s.kind == StmtKind::Assign && s.dst == rv::A1) ++n;
        CHECK(n == 1);
    }

    // Implicit tail-call argument read: `a0 = a0 + 1; goto g` (TailCall,
    // argCount=1, no folded tailArgs) reads a0 implicitly — the def cannot
    // fold into a terminator read that has no expression slot.
    {
        Function fn;
        fn.name = "f";
        fn.address = 0x1000;
        BasicBlock b;
        b.id = 0; b.start = 0x1000; b.end = 0x1018;
        b.stmts = {
            Stmt::makeAssign(rv::A0, Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0),
                                                    Expr::makeImm(1))),
        };
        b.term.kind = TermKind::TailCall;
        b.term.target = 0x3000;
        b.term.argCount = 1;
        fn.blocks = {b};
        fn.entry = 0;
        simplifyFunction(fn);
        CHECK(a0DefCount(fn) == 1);
    }
}

void testFoldConstCalls() {
    using namespace dc;
    const auto leafFn = [](std::vector<Stmt> stmts, ExprPtr retVal, uint32_t addr) {
        Function fn;
        fn.name = "leaf";
        fn.address = addr;
        BasicBlock b;
        b.id = 0; b.start = addr; b.end = addr + 0x10;
        b.stmts = std::move(stmts);
        b.term.kind = TermKind::Return;
        b.term.retVal = std::move(retVal);
        fn.blocks = {b};
        fn.entry = 0;
        return fn;
    };
    const auto callerFn = [](uint32_t calleeAddr, std::vector<ExprPtr> args) {
        Function fn;
        fn.name = "caller";
        fn.address = 0x2000;
        BasicBlock b;
        b.id = 0; b.start = 0x2000; b.end = 0x2010;
        auto call = Stmt::makeCall(Expr::makeImm(calleeAddr), std::move(args));
        call.resultUsed = true;
        b.stmts.push_back(call);
        b.term.kind = TermKind::Return;
        fn.blocks = {b};
        fn.entry = 0;
        return fn;
    };

    // Positive: `return add(2, 3)` where add is `a0 = a0 + a1; return a0`
    // folds to `return 5` — the call disappears and retVal carries the value.
    {
        Function callee = leafFn(
            {Stmt::makeAssign(rv::A0, Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0),
                                                    Expr::makeReg(rv::A1)))},
            nullptr, 0x1000);
        Function caller = callerFn(0x1000, {Expr::makeImm(2), Expr::makeImm(3)});
        std::vector<Function> fns{callee, caller};
        foldConstCalls(fns);
        CHECK(fns[1].blocks[0].stmts.empty());
        CHECK(fns[1].blocks[0].term.retVal &&
              fns[1].blocks[0].term.retVal->kind == Expr::Kind::Imm &&
              fns[1].blocks[0].term.retVal->imm == 5);
        ElfFile emptyElf;
        const std::string out = emitFunction(fns[1], emptyElf);
        CHECK(out.find("return 5;") != std::string::npos);
    }

    // Fixpoint: a folded caller becomes a leaf for its own caller.
    {
        Function inner = leafFn({}, Expr::makeImm(40), 0x1000);
        Function mid = callerFn(0x1000, {Expr::makeImm(2)});
        Function outer = callerFn(0x2000, {Expr::makeImm(9)});
        outer.address = 0x3000;
        std::vector<Function> fns{inner, mid, outer};
        foldConstCalls(fns);
        CHECK(fns[2].blocks[0].term.retVal && fns[2].blocks[0].term.retVal->imm == 40);
    }

    // Rejections: impure callee (store), non-constant argument, and a call
    // whose result feeds more than the return all keep the call.
    {
        Function st = leafFn(
            {Stmt::makeStore(Expr::makeReg(rv::A0), Expr::makeImm(1), 4)},
            Expr::makeImm(7), 0x1000);
        Function caller = callerFn(0x1000, {Expr::makeImm(1)});
        std::vector<Function> fns{st, caller};
        foldConstCalls(fns);
        CHECK(fns[1].blocks[0].stmts.size() == 1);
        CHECK(!fns[1].blocks[0].term.retVal);
    }
    {
        // A non-constant argument no longer blocks the fold when the callee
        // ignores it: symbolic inlining still yields `return 3`.
        Function leaf = leafFn({}, Expr::makeImm(3), 0x1000);
        Function caller = callerFn(0x1000, {Expr::makeReg(rv::A0)});
        std::vector<Function> fns{leaf, caller};
        foldConstCalls(fns);
        CHECK(fns[1].blocks[0].stmts.empty());
        CHECK(fns[1].blocks[0].term.retVal &&
              fns[1].blocks[0].term.retVal->imm == 3);
    }
    {
        // Call result read by a later assign, not just the return: the
        // generalized pass substitutes the constant into the assign and
        // re-simplification folds the whole thing to `return 3`.
        Function leaf = leafFn({}, Expr::makeImm(3), 0x1000);
        Function fn;
        fn.name = "caller"; fn.address = 0x2000;
        BasicBlock b; b.id = 0; b.start = 0x2000; b.end = 0x2010;
        auto call = Stmt::makeCall(Expr::makeImm(0x1000), {Expr::makeImm(1)});
        call.resultUsed = true;
        b.stmts.push_back(call);
        b.stmts.push_back(Stmt::makeAssign(rv::T0, Expr::makeReg(rv::A0)));
        b.stmts.push_back(Stmt::makeAssign(rv::T1,
            Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0), Expr::makeImm(4))));
        b.term.kind = TermKind::Return;
        b.term.retVal = Expr::makeReg(rv::T1);
        fn.blocks = {b}; fn.entry = 0;
        std::vector<Function> fns{leaf, fn};
        foldConstCalls(fns);
        CHECK(fns[1].blocks[0].term.retVal &&
              fns[1].blocks[0].term.retVal->kind == Expr::Kind::Imm &&
              fns[1].blocks[0].term.retVal->imm == 7);
    }
    {
        // But an a0 redefinition between call and use still blocks the fold.
        Function leaf = leafFn({}, Expr::makeImm(3), 0x1000);
        Function fn;
        fn.name = "caller"; fn.address = 0x2000;
        BasicBlock b; b.id = 0; b.start = 0x2000; b.end = 0x2010;
        auto call = Stmt::makeCall(Expr::makeImm(0x1000), {Expr::makeImm(1)});
        call.resultUsed = true;
        b.stmts.push_back(call);
        b.stmts.push_back(Stmt::makeAssign(rv::A0, Expr::makeImm(9)));
        b.term.kind = TermKind::Return;
        fn.blocks = {b}; fn.entry = 0;
        std::vector<Function> fns{leaf, fn};
        foldConstCalls(fns);
        CHECK(fns[1].blocks[0].stmts.size() == 2);
    }

    // Tail call: `a0 = 5; a1 = 7; tailcall add` folds to `return 12` —
    // argument registers are evaluated through the block's assigns.
    {
        Function callee = leafFn(
            {Stmt::makeAssign(rv::A0, Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0),
                                                    Expr::makeReg(rv::A1)))},
            nullptr, 0x1000);
        Function fn;
        fn.name = "caller"; fn.address = 0x2000;
        BasicBlock b; b.id = 0; b.start = 0x2000; b.end = 0x2010;
        b.stmts.push_back(Stmt::makeAssign(rv::A0, Expr::makeImm(5)));
        b.stmts.push_back(Stmt::makeAssign(rv::A1, Expr::makeImm(7)));
        b.term.kind = TermKind::TailCall;
        b.term.target = 0x1000;
        b.term.argCount = 2;
        fn.blocks = {b}; fn.entry = 0;
        std::vector<Function> fns{callee, fn};
        foldConstCalls(fns);
        CHECK(fns[1].blocks[0].term.kind == TermKind::Return);
        CHECK(fns[1].blocks[0].term.retVal &&
              fns[1].blocks[0].term.retVal->kind == Expr::Kind::Imm &&
              fns[1].blocks[0].term.retVal->imm == 12);
    }

    // Tail call through a symbolic argument register still inlines when
    // the callee ignores it: `a0 = a1; tailcall leaf` -> `return 3`.
    {
        Function callee = leafFn({}, Expr::makeImm(3), 0x1000);
        Function fn;
        fn.name = "caller"; fn.address = 0x2000;
        BasicBlock b; b.id = 0; b.start = 0x2000; b.end = 0x2010;
        b.stmts.push_back(Stmt::makeAssign(rv::A0, Expr::makeReg(rv::A1)));
        b.term.kind = TermKind::TailCall;
        b.term.target = 0x1000;
        b.term.argCount = 1;
        fn.blocks = {b}; fn.entry = 0;
        std::vector<Function> fns{callee, fn};
        foldConstCalls(fns);
        CHECK(fns[1].blocks[0].term.kind == TermKind::Return);
        CHECK(fns[1].blocks[0].term.retVal &&
              fns[1].blocks[0].term.retVal->imm == 3);
    }

    // A tail call whose argument register was clobbered by an intervening
    // call stays a tail call — the symbolic env marks it unknown.
    {
        Function callee = leafFn({}, Expr::makeImm(3), 0x1000);
        Function fn;
        fn.name = "caller"; fn.address = 0x2000;
        BasicBlock b; b.id = 0; b.start = 0x2000; b.end = 0x2010;
        auto g = Stmt::makeCall(Expr::makeImm(0x4000), {});
        g.resultUsed = true;
        b.stmts.push_back(g);
        b.term.kind = TermKind::TailCall;
        b.term.target = 0x1000;
        b.term.argCount = 1;  // a0 was clobbered by the call above
        fn.blocks = {b}; fn.entry = 0;
        std::vector<Function> fns{callee, fn};
        foldConstCalls(fns);
        CHECK(fns[1].blocks[0].term.kind == TermKind::TailCall);
    }

    // Multi-block callee: a max-like diamond folds through constant-cond
    // pruning — `max(4, 9)` returns 9, `max(9, 4)` returns 9 via the other arm.
    {
        const auto maxCallee = [] {
            Function fn;
            fn.name = "max"; fn.address = 0x1000; fn.entry = 0;
            BasicBlock b0, b1, b2;
            b0.id = 0; b0.start = 0x1000; b0.end = 0x1008;
            b0.term.kind = TermKind::CondJump;
            b0.term.cond = Expr::makeBin(BinOp::Lt, Expr::makeReg(rv::A0),
                                         Expr::makeReg(rv::A1));
            b0.term.target = 0x1008; b0.term.fallthrough = 0x1010;
            b1.id = 1; b1.start = 0x1008; b1.end = 0x1010;
            b1.term.kind = TermKind::Return;
            b1.term.retVal = Expr::makeReg(rv::A1);
            b2.id = 2; b2.start = 0x1010; b2.end = 0x1018;
            b2.term.kind = TermKind::Return;
            b2.term.retVal = Expr::makeReg(rv::A0);
            fn.blocks = {b0, b1, b2};
            return fn;
        };
        {
            Function caller = callerFn(0x1000, {Expr::makeImm(4), Expr::makeImm(9)});
            std::vector<Function> fns{maxCallee(), caller};
            foldConstCalls(fns);
            CHECK(fns[1].blocks[0].term.retVal &&
                  fns[1].blocks[0].term.retVal->imm == 9);
        }
        {
            Function caller = callerFn(0x1000, {Expr::makeImm(9), Expr::makeImm(4)});
            caller.address = 0x3000;
            std::vector<Function> fns{maxCallee(), caller};
            foldConstCalls(fns);
            CHECK(fns[1].blocks[0].term.retVal &&
                  fns[1].blocks[0].term.retVal->imm == 9);
        }
    }

    // Unknown condition exploring both arms still folds when every reachable
    // return agrees; divergent returns merge into a select (evalLeafExprMB).
    {
        const auto diamond = [](ExprPtr thenVal, ExprPtr elseVal) {
            Function fn;
            fn.name = "d"; fn.address = 0x1000; fn.entry = 0;
            BasicBlock b0, b1, b2;
            b0.id = 0; b0.start = 0x1000; b0.end = 0x1008;
            b0.term.kind = TermKind::CondJump;
            // a2 is never seeded by a two-arg call: the condition is unknown.
            b0.term.cond = Expr::makeReg(rv::A2);
            b0.term.target = 0x1008; b0.term.fallthrough = 0x1010;
            b1.id = 1; b1.start = 0x1008; b1.end = 0x1010;
            b1.term.kind = TermKind::Return; b1.term.retVal = thenVal;
            b2.id = 2; b2.start = 0x1010; b2.end = 0x1018;
            b2.term.kind = TermKind::Return; b2.term.retVal = elseVal;
            fn.blocks = {b0, b1, b2};
            return fn;
        };
        {
            Function caller = callerFn(0x1000, {Expr::makeImm(1), Expr::makeImm(2)});
            std::vector<Function> fns{diamond(Expr::makeImm(7), Expr::makeImm(7)), caller};
            foldConstCalls(fns);
            CHECK(fns[1].blocks[0].term.retVal &&
                  fns[1].blocks[0].term.retVal->imm == 7);
        }
        {
            // Divergent returns no longer reject the fold: the multi-block
            // symbolic evaluator merges them into a select on the unknown
            // condition register (a2 passes through as a caller read).
            Function caller = callerFn(0x1000, {Expr::makeImm(1), Expr::makeImm(2)});
            caller.address = 0x3000;
            std::vector<Function> fns{diamond(Expr::makeImm(7), Expr::makeImm(8)), caller};
            foldConstCalls(fns);
            const ExprPtr& res = fns[1].blocks[0].term.retVal;
            CHECK(res && res->kind == Expr::Kind::Select);
            CHECK(res->lhs && res->lhs->kind == Expr::Kind::Reg && res->lhs->reg == rv::A2);
            CHECK(res->rhs && res->rhs->imm == 7);
            CHECK(res->selElse && res->selElse->imm == 8);
        }
    }

    // Path conditions must see the same arg substitution as return values:
    // `max(a0, 7)` inlined into a caller must not leave a raw callee `a1`
    // read in the Select condition (it would become a phantom caller param
    // and read the wrong value). Regression: evalLeafExprMB pushed
    // b.term.cond into the path condition without substRegEnv.
    {
        const auto maxCallee = [] {
            Function fn;
            fn.name = "max"; fn.address = 0x1000; fn.entry = 0;
            BasicBlock b0, b1, b2;
            b0.id = 0; b0.start = 0x1000; b0.end = 0x1008;
            b0.term.kind = TermKind::CondJump;
            b0.term.cond = Expr::makeBin(BinOp::Lt, Expr::makeReg(rv::A0),
                                         Expr::makeReg(rv::A1));
            b0.term.target = 0x1008; b0.term.fallthrough = 0x1010;
            b1.id = 1; b1.start = 0x1008; b1.end = 0x1010;
            b1.term.kind = TermKind::Return;
            b1.term.retVal = Expr::makeReg(rv::A1);
            b2.id = 2; b2.start = 0x1010; b2.end = 0x1018;
            b2.term.kind = TermKind::Return;
            b2.term.retVal = Expr::makeReg(rv::A0);
            fn.blocks = {b0, b1, b2};
            return fn;
        };
        // Caller passes its own a0 symbolically and constant 7 for a1.
        Function caller = callerFn(0x1000, {Expr::makeReg(rv::A0), Expr::makeImm(7)});
        caller.address = 0x3000;
        std::vector<Function> fns{maxCallee(), caller};
        foldConstCalls(fns);
        const ExprPtr& res = fns[1].blocks[0].term.retVal;
        CHECK(res && res->kind == Expr::Kind::Select);
        // No expression node anywhere may still read callee register a1,
        // and the folded condition must compare against constant 7.
        std::vector<ExprPtr> work{res};
        bool hasA1 = false, sawSeven = false;
        while (!work.empty()) {
            const ExprPtr e = std::move(work.back());
            work.pop_back();
            if (!e) continue;
            if (e->kind == Expr::Kind::Reg && e->reg == rv::A1) hasA1 = true;
            if (e->kind == Expr::Kind::Imm && e->imm == 7) sawSeven = true;
            work.push_back(e->lhs);
            work.push_back(e->rhs);
            work.push_back(e->selElse);
        }
        CHECK(!hasA1);
        CHECK(sawSeven);
        ElfFile emptyElf;
        const std::string out = emitFunction(fns[1], emptyElf);
        CHECK(out.find("a0 >= 7 ? a0 : 7") != std::string::npos);
    }

    // Loop callee: `sum_to(4)` — a1 accumulates while a0 counts down. Each
    // back-edge carries an updated constant env, the header condition stays
    // decidable, and the fold terminates once a0 reaches 0.
    {
        Function fn;
        fn.name = "sum"; fn.address = 0x1000; fn.entry = 0;
        BasicBlock b0, b1, b2, b3;
        b0.id = 0; b0.start = 0x1000; b0.end = 0x1008;
        b0.stmts.push_back(Stmt::makeAssign(rv::A1, Expr::makeImm(0)));
        b0.term.kind = TermKind::Jump; b0.term.target = 0x1010;
        b1.id = 1; b1.start = 0x1010; b1.end = 0x1018;
        b1.term.kind = TermKind::CondJump;
        b1.term.cond = Expr::makeBin(BinOp::Gt, Expr::makeReg(rv::A0),
                                     Expr::makeImm(0));
        b1.term.target = 0x1020; b1.term.fallthrough = 0x1030;
        b2.id = 2; b2.start = 0x1020; b2.end = 0x102c;
        b2.stmts.push_back(Stmt::makeAssign(rv::A1,
            Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A1),
                          Expr::makeReg(rv::A0))));
        b2.stmts.push_back(Stmt::makeAssign(rv::A0,
            Expr::makeBin(BinOp::Sub, Expr::makeReg(rv::A0),
                          Expr::makeImm(1))));
        b2.term.kind = TermKind::Jump; b2.term.target = 0x1010;
        b3.id = 3; b3.start = 0x1030; b3.end = 0x1038;
        b3.term.kind = TermKind::Return;
        b3.term.retVal = Expr::makeReg(rv::A1);
        fn.blocks = {b0, b1, b2, b3};
        Function caller = callerFn(0x1000, {Expr::makeImm(4)});
        std::vector<Function> fns{fn, caller};
        foldConstCalls(fns);
        CHECK(fns[1].blocks[0].term.retVal &&
              fns[1].blocks[0].term.retVal->kind == Expr::Kind::Imm &&
              fns[1].blocks[0].term.retVal->imm == 10);
    }

    // Symbolic leaf inlining: non-constant args inline the callee's pure
    // a0-only body — `call dbl(a0); return a0` becomes `return a0 * 3`
    // (x*2 would strength-reduce to a shift, so use 3 to keep Mul).
    {
        Function callee = leafFn(
            {Stmt::makeAssign(rv::A0, Expr::makeBin(BinOp::Mul,
                                                    Expr::makeReg(rv::A0),
                                                    Expr::makeImm(3)))},
            nullptr, 0x1000);
        Function caller;
        caller.name = "caller"; caller.address = 0x2000;
        BasicBlock b; b.id = 0; b.start = 0x2000; b.end = 0x2010;
        auto call = Stmt::makeCall(Expr::makeImm(0x1000), {Expr::makeReg(rv::A0)});
        call.resultUsed = true;
        b.stmts.push_back(call);
        b.term.kind = TermKind::Return;  // implicit `return a0`
        caller.blocks = {b}; caller.entry = 0;
        std::vector<Function> fns{callee, caller};
        foldConstCalls(fns);
        CHECK(fns[1].blocks[0].stmts.empty());
        CHECK(fns[1].blocks[0].term.retVal &&
              fns[1].blocks[0].term.retVal->kind == Expr::Kind::Bin &&
              fns[1].blocks[0].term.retVal->binOp == BinOp::Mul);
    }

    // A callee writing scratch registers still inlines when those
    // destinations are unobservable after the call: `t0 = 1; a0 = t0`
    // folds to `return 1` — the dead t0 write drops.
    {
        Function callee = leafFn(
            {Stmt::makeAssign(rv::T0, Expr::makeImm(1)),
             Stmt::makeAssign(rv::A0, Expr::makeReg(rv::T0))},
            nullptr, 0x1000);
        Function caller;
        caller.name = "caller"; caller.address = 0x2000;
        BasicBlock b; b.id = 0; b.start = 0x2000; b.end = 0x2010;
        auto call = Stmt::makeCall(Expr::makeImm(0x1000), {Expr::makeReg(rv::A0)});
        call.resultUsed = true;
        b.stmts.push_back(call);
        b.term.kind = TermKind::Return;
        caller.blocks = {b}; caller.entry = 0;
        std::vector<Function> fns{callee, caller};
        foldConstCalls(fns);
        CHECK(fns[1].blocks[0].stmts.empty());
        CHECK(fns[1].blocks[0].term.retVal &&
              fns[1].blocks[0].term.retVal->imm == 1);
    }

    // But a scratch destination the caller reads after the call keeps the
    // call — inlining would lose the callee's leftover register value.
    {
        Function callee = leafFn(
            {Stmt::makeAssign(rv::T0, Expr::makeImm(1)),
             Stmt::makeAssign(rv::A0, Expr::makeReg(rv::T0))},
            nullptr, 0x1000);
        Function caller;
        caller.name = "caller"; caller.address = 0x2000;
        BasicBlock b; b.id = 0; b.start = 0x2000; b.end = 0x2010;
        auto call = Stmt::makeCall(Expr::makeImm(0x1000), {Expr::makeReg(rv::A0)});
        call.resultUsed = true;
        b.stmts.push_back(call);
        b.stmts.push_back(Stmt::makeAssign(rv::T1,
            Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0),
                          Expr::makeReg(rv::T0))));
        b.term.kind = TermKind::Return;
        b.term.retVal = Expr::makeReg(rv::T1);
        caller.blocks = {b}; caller.entry = 0;
        std::vector<Function> fns{callee, caller};
        foldConstCalls(fns);
        CHECK(fns[1].blocks[0].stmts.size() == 2);
    }

    // Dead pure-call elimination: an unused-result call to a pure leaf is
    // erased when every register it writes is unobservable afterwards.
    {
        Function callee = leafFn(
            {Stmt::makeAssign(rv::A0, Expr::makeBin(BinOp::Add,
                                                    Expr::makeReg(rv::A0),
                                                    Expr::makeReg(rv::A1)))},
            nullptr, 0x1000);
        Function caller;
        caller.name = "caller"; caller.address = 0x2000;
        BasicBlock b; b.id = 0; b.start = 0x2000; b.end = 0x2010;
        auto call = Stmt::makeCall(Expr::makeImm(0x1000),
                                   {Expr::makeReg(rv::A0), Expr::makeImm(5)});
        call.resultUsed = false;
        b.stmts.push_back(call);
        b.stmts.push_back(Stmt::makeAssign(rv::T0, Expr::makeReg(rv::A1)));
        b.term.kind = TermKind::Return;
        b.term.retVal = Expr::makeBin(BinOp::Add, Expr::makeReg(rv::T0),
                                      Expr::makeImm(1));
        caller.blocks = {b}; caller.entry = 0;
        std::vector<Function> fns{callee, caller};
        foldConstCalls(fns);
        // simplifyFunction then folds `t0 = a1` into the return value.
        for (const auto& s : fns[1].blocks[0].stmts) {
            CHECK(s.kind != StmtKind::Call);
        }
    }

    // But a dead call whose callee writes a register the caller reads
    // after the call is preserved — the leftover value is observable.
    {
        Function callee = leafFn(
            {Stmt::makeAssign(rv::T0, Expr::makeImm(7)),
             Stmt::makeAssign(rv::A0, Expr::makeReg(rv::T0))},
            nullptr, 0x1000);
        Function caller;
        caller.name = "caller"; caller.address = 0x2000;
        BasicBlock b; b.id = 0; b.start = 0x2000; b.end = 0x2010;
        auto call = Stmt::makeCall(Expr::makeImm(0x1000), {Expr::makeImm(1)});
        call.resultUsed = false;
        b.stmts.push_back(call);
        b.term.kind = TermKind::Return;
        b.term.retVal = Expr::makeReg(rv::T0);  // reads callee's t0 leftover
        caller.blocks = {b}; caller.entry = 0;
        std::vector<Function> fns{callee, caller};
        foldConstCalls(fns);
        CHECK(fns[1].blocks[0].stmts.size() == 1);  // the dead call stays
    }

    // Symbolic inlining embeds caller argument expressions at the result's
    // read sites; those expressions observe call-site register values. A
    // redefinition of any read register between the call and the use must
    // block the fold — `call leaf(t0,t1); t0 = 99; return a0` cannot become
    // `return t0 + t1` (that would read the NEW t0).
    {
        Function callee = leafFn({},
            Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0),
                          Expr::makeReg(rv::A1)), 0x1000);
        const auto callerWith = [&](bool redefine) {
            Function caller;
            caller.name = "caller"; caller.address = 0x2000;
            BasicBlock b; b.id = 0; b.start = 0x2000; b.end = 0x2010;
            auto call = Stmt::makeCall(Expr::makeImm(0x1000),
                                       {Expr::makeReg(rv::T0),
                                        Expr::makeReg(rv::T1)});
            call.resultUsed = true;
            b.stmts.push_back(call);
            // Unrelated redef (safe control) vs t0 redef (must block).
            b.stmts.push_back(Stmt::makeAssign(
                redefine ? rv::T0 : rv::T2, Expr::makeImm(99)));
            b.term.kind = TermKind::Return;  // implicit `return a0`
            caller.blocks = {b}; caller.entry = 0;
            return caller;
        };
        {
            Function caller = callerWith(true);
            std::vector<Function> fns{callee, caller};
            foldConstCalls(fns);
            CHECK(fns[1].blocks[0].stmts.size() == 2);  // call survives
            CHECK(!fns[1].blocks[0].term.retVal);
        }
        {
            Function caller = callerWith(false);
            std::vector<Function> fns{callee, caller};
            foldConstCalls(fns);
            CHECK(fns[1].blocks[0].stmts.empty());  // call folded away
            const ExprPtr& res = fns[1].blocks[0].term.retVal;
            CHECK(res && res->kind == Expr::Kind::Bin &&
                  res->binOp == BinOp::Add);
        }
    }
}

void testFoldPow2DivRem() {
    using namespace dc;
    // makeBin expands `x / 8` into the round-toward-zero bias form; the pass
    // must recognize it (and the matching `x - (q << 3)` remainder shape)
    // and re-materialize Div/Rem nodes.
    const auto div8 = [](const ExprPtr& x) {
        return Expr::makeBin(BinOp::Div, x, Expr::makeImm(8));
    };
    const auto remShape = [](uint32_t qreg) {
        return Expr::makeBin(BinOp::Sub, Expr::makeReg(rv::A0),
                              Expr::makeBin(BinOp::Shl, Expr::makeReg(qreg),
                                            Expr::makeImm(3)));
    };
    const auto makeFn = [&](std::vector<Stmt> stmts) {
        Function fn;
        fn.name = "f";
        fn.address = 0x1000;
        fn.blocks.push_back(BasicBlock{});
        auto& b = fn.blocks[0];
        b.id = 0;
        b.start = 0x1000;
        b.end = 0x1004;
        b.stmts = std::move(stmts);
        b.term.kind = TermKind::Return;
        return fn;
    };
    {   // quotient + remainder both fold
        auto fn = makeFn({Stmt::makeAssign(rv::T0, div8(Expr::makeReg(rv::A0))),
                          Stmt::makeAssign(rv::T1, remShape(rv::T0))});
        foldPow2DivRem(fn);
        CHECK(fn.blocks[0].stmts[0].value->binOp == BinOp::Div);
        CHECK(fn.blocks[0].stmts[0].value->rhs->imm == 8);
        CHECK(fn.blocks[0].stmts[1].value->binOp == BinOp::Rem);
        CHECK(fn.blocks[0].stmts[1].value->rhs->imm == 8);
    }
    {   // dividend redefined between quotient def and use: div folds, rem does not
        auto fn = makeFn({Stmt::makeAssign(rv::T0, div8(Expr::makeReg(rv::A0))),
                          Stmt::makeAssign(rv::A0, Expr::makeImm(7)),
                          Stmt::makeAssign(rv::T1, remShape(rv::T0))});
        foldPow2DivRem(fn);
        CHECK(fn.blocks[0].stmts[0].value->binOp == BinOp::Div);
        CHECK(fn.blocks[0].stmts[2].value->binOp == BinOp::Sub);
    }
    {   // a call in the gap clobbers the quotient reg's provenance: no rem fold
        auto fn = makeFn({Stmt::makeAssign(rv::T0, div8(Expr::makeReg(rv::A0))),
                          Stmt::makeCall(Expr::makeReg(rv::A0), {}),
                          Stmt::makeAssign(rv::T1, remShape(rv::T0))});
        foldPow2DivRem(fn);
        CHECK(fn.blocks[0].stmts[0].value->binOp == BinOp::Div);
        CHECK(fn.blocks[0].stmts[2].value->binOp == BinOp::Sub);
    }
}

void testFoldGuardedElseReturn() {
    using namespace dc;
    // loopexit-shaped CFG: guard -> {loop{body,latch}, else-return-K};
    // loop exit -> return t0 with t0 = 0 at the guard. The else's `return 0`
    // equals `return t0` under the guard env, so the false edge retargets
    // to the exit block.
    const auto makeFn = [](int64_t elseVal) {
        Function fn;
        fn.name = "f";
        fn.address = 0x1000;
        fn.entry = 0;
        const std::vector<uint32_t> starts = {0x1000, 0x1004, 0x1008,
                                              0x1014, 0x1018};
        for (size_t i = 0; i < starts.size(); ++i) {
            BasicBlock b;
            b.id = static_cast<int>(i);
            b.start = starts[i];
            b.end = starts[i] + 4;
            fn.blocks.push_back(b);
        }
        // b0: t0 = 0; if (a0 > 0) goto b2 else goto b1
        fn.blocks[0].stmts.push_back(
            Stmt::makeAssign(rv::T0, Expr::makeImm(0)));
        fn.blocks[0].term.kind = TermKind::CondJump;
        fn.blocks[0].term.cond =
            Expr::makeBin(BinOp::Gt, Expr::makeReg(rv::A0), Expr::makeImm(0));
        fn.blocks[0].term.target = 0x1008;
        fn.blocks[0].term.fallthrough = 0x1004;
        fn.blocks[0].succ = {2, 1};
        // b1: return K (empty stmts)
        fn.blocks[1].term.kind = TermKind::Return;
        fn.blocks[1].term.retVal = Expr::makeImm(elseVal);
        // b2: t0 += a0; a0 -= 1; if (a0 <= 0) goto b4 else goto b3
        fn.blocks[2].stmts.push_back(Stmt::makeAssign(
            rv::T0, Expr::makeBin(BinOp::Add, Expr::makeReg(rv::T0),
                                  Expr::makeReg(rv::A0))));
        fn.blocks[2].stmts.push_back(Stmt::makeAssign(
            rv::A0, Expr::makeBin(BinOp::Sub, Expr::makeReg(rv::A0),
                                  Expr::makeImm(1))));
        fn.blocks[2].term.kind = TermKind::CondJump;
        fn.blocks[2].term.cond =
            Expr::makeBin(BinOp::Le, Expr::makeReg(rv::A0), Expr::makeImm(0));
        fn.blocks[2].term.target = 0x1018;
        fn.blocks[2].term.fallthrough = 0x1014;
        fn.blocks[2].succ = {4, 3};
        // b3: goto b2
        fn.blocks[3].term.kind = TermKind::Jump;
        fn.blocks[3].term.target = 0x1008;
        fn.blocks[3].succ = {2};
        // b4: return t0
        fn.blocks[4].term.kind = TermKind::Return;
        fn.blocks[4].term.retVal = Expr::makeReg(rv::T0);
        return fn;
    };
    {   // K == 0 == t0's guard value -> redirect
        auto fn = makeFn(0);
        foldGuardedElseReturn(fn);
        CHECK(fn.blocks[0].term.fallthrough == 0x1018);
        CHECK(fn.blocks[0].succ == std::vector<int>({2, 4}));
    }
    {   // K != t0's guard value -> no redirect
        auto fn = makeFn(5);
        foldGuardedElseReturn(fn);
        CHECK(fn.blocks[0].term.fallthrough == 0x1004);
    }
    {   // else block with a statement -> no redirect even when values match
        auto fn = makeFn(0);
        fn.blocks[1].stmts.push_back(
            Stmt::makeAssign(rv::T1, Expr::makeImm(9)));
        foldGuardedElseReturn(fn);
        CHECK(fn.blocks[0].term.fallthrough == 0x1004);
    }
}

void testEmitFrameSlots() {
    using namespace dc;
    dc::ElfFile emptyElf;
    const auto slotAddr = [](int64_t off) {
        return Expr::makeBin(BinOp::Sub, Expr::makeReg(rv::S0),
                             Expr::makeImm(off));
    };
    const auto oneBlock = [](std::vector<Stmt> stmts, ExprPtr retVal) {
        Function fn;
        fn.name = "f";
        fn.address = 0x1000;
        fn.entry = 0;
        BasicBlock b;
        b.id = 0;
        b.start = 0x1000;
        b.end = 0x1008;
        b.stmts = std::move(stmts);
        b.term.kind = TermKind::Return;
        b.term.retVal = std::move(retVal);
        fn.blocks.push_back(b);
        return fn;
    };
    {   // `s0 - 20` store/load prints as the DWARF local `s`.
        auto fn = oneBlock(
            {Stmt::makeStore(slotAddr(20), Expr::makeImm(0), 4)},
            Expr::makeLoad(slotAddr(20), 4, true));
        FnFrameSlots fs;
        fs[0x1000] = {FrameSlot{-20, "s", "int32_t", 4, false}};
        const std::string out = emitFunction(
            fn, emptyElf, true, nullptr, nullptr, nullptr, nullptr,
            nullptr, nullptr, &fs);
        CHECK(out.find("int32_t s;") != std::string::npos);
        CHECK(out.find("s = 0;") != std::string::npos);
        CHECK(out.find("return s;") != std::string::npos);
        CHECK(out.find("s0 - 20") == std::string::npos);
    }
    {   // A param home slot reuses the param name; its `p = p` spill is
        // suppressed entirely.
        auto fn = oneBlock(
            {Stmt::makeStore(slotAddr(36), Expr::makeReg(rv::A0), 4)},
            Expr::makeImm(0));
        FnFrameSlots fs;
        fs[0x1000] = {FrameSlot{-36, "p", "int32_t *", 4, true}};
        FnRegNames rn;
        rn[0x1000][rv::A0] = "p";
        const std::string out = emitFunction(
            fn, emptyElf, true, nullptr, nullptr, nullptr, nullptr,
            nullptr, &rn, &fs);
        CHECK(out.find("p = p") == std::string::npos);
        CHECK(out.find("s0 - 36") == std::string::npos);
    }
    {   // Width mismatch keeps the raw dereference: a byte load into a
        // word slot must not print as the int32_t variable.
        auto fn = oneBlock({}, Expr::makeLoad(slotAddr(20), 1, false));
        FnFrameSlots fs;
        fs[0x1000] = {FrameSlot{-20, "s", "int32_t", 4, false}};
        const std::string out = emitFunction(
            fn, emptyElf, true, nullptr, nullptr, nullptr, nullptr,
            nullptr, nullptr, &fs);
        CHECK(out.find("return s;") == std::string::npos);
        // The byte access keeps dereference form (here indexedDeref's
        // `s0[-20]` on the inferred byte pointer) — never the `int32_t s`
        // slot name, which would claim a word read.
        CHECK(out.find("s0[-20]") != std::string::npos);
    }
    {   // A by-value aggregate local: member loads/stores print `p.x` /
        // `p.y`, the base address prints `&p`, and the packed struct is
        // declared before the variable.
        auto fn = oneBlock(
            {Stmt::makeStore(slotAddr(24), Expr::makeImm(2), 4),
             Stmt::makeStore(slotAddr(28), Expr::makeImm(1), 4)},
            Expr::makeLoad(slotAddr(28), 4, true));
        FnFrameSlots fs;
        FrameSlot p{-28, "p", "struct point", 8, false, "point", {}};
        p.structMembers = {{"x", 0, 4, "int32_t"}, {"y", 4, 4, "int32_t"}};
        p.structSize = 8;
        fs[0x1000] = {p};
        const std::string out = emitFunction(
            fn, emptyElf, true, nullptr, nullptr, nullptr, nullptr,
            nullptr, nullptr, &fs);
        CHECK(out.find("struct point p;") != std::string::npos);
        CHECK(out.find("p.x = 1;") != std::string::npos);
        CHECK(out.find("p.y = 2;") != std::string::npos);
        CHECK(out.find("return p.x;") != std::string::npos);
        CHECK(out.find("s0 - 2") == std::string::npos);
    }
    {   // Bogus DWARF member offsets must not corrupt the packed-struct
        // declaration: negative/absurd offsets are skipped, overlapping
        // members keep the pad cursor monotonic, and no `_pad_-N` or
        // giant array can be emitted.
        auto fn = oneBlock(
            {Stmt::makeStore(slotAddr(20), Expr::makeImm(1), 4),
             Stmt::makeStore(slotAddr(24), Expr::makeImm(2), 4)},
            Expr::makeLoad(slotAddr(24), 4, true));
        FnFrameSlots fs;
        FrameSlot p{-28, "p", "struct weird", 16, false, "weird", {}};
        p.structMembers = {
            {"neg", -4, 4, "int32_t"},
            {"a", 0, 4, "int32_t"},
            {"b", 4, 4, "int32_t"},
            {"ovl", 2, 4, "int32_t"},   // overlaps a/b span
            {"huge", int64_t{1} << 40, 4, "int32_t"},
            {"c", 8, 4, "int32_t"},
        };
        p.structSize = 16;
        fs[0x1000] = {p};
        const std::string out = emitFunction(
            fn, emptyElf, true, nullptr, nullptr, nullptr, nullptr,
            nullptr, nullptr, &fs);
        CHECK(out.find("_pad_-") == std::string::npos);
        // Pre-fix the 2^40-offset member emitted `_pad_12[1099511627764]`.
        CHECK(out.find("1099511627764") == std::string::npos);
        CHECK(out.find("neg") == std::string::npos);
        CHECK(out.find("huge") == std::string::npos);
        CHECK(out.find("int32_t a;") != std::string::npos);
        CHECK(out.find("int32_t c;") != std::string::npos);
    }
    {   // Aggregate member address in value position prints `&p.y`.
        auto fn = oneBlock(
            {}, slotAddr(24));
        FnFrameSlots fs;
        FrameSlot p{-28, "p", "struct point", 8, false, "point", {}};
        p.structMembers = {{"x", 0, 4, "int32_t"}, {"y", 4, 4, "int32_t"}};
        p.structSize = 8;
        fs[0x1000] = {p};
        const std::string out = emitFunction(
            fn, emptyElf, true, nullptr, nullptr, nullptr, nullptr,
            nullptr, nullptr, &fs);
        CHECK(out.find("return &p.y;") != std::string::npos);
    }
}

// ---- SSA-version splitting (dual-use registers) ---------------------------

void testSplitRegVersions() {
    using namespace dc;
    dc::ElfFile emptyElf;
    const auto oneBlock = [](std::vector<Stmt> stmts, ExprPtr retVal) {
        Function fn;
        fn.name = "f";
        fn.address = 0x1000;
        fn.entry = 0;
        BasicBlock b;
        b.id = 0;
        b.start = 0x1000;
        b.end = 0x1008;
        b.stmts = std::move(stmts);
        b.term.kind = TermKind::Return;
        b.term.retVal = std::move(retVal);
        fn.blocks.push_back(b);
        return fn;
    };

    // a0 is an address in stmt0 and a scalar afterwards (the `* 3` def is
    // not pointer-arith shape): the probe must flag it, and the split must
    // give the redefined version its own pseudo-register name.
    auto fn = oneBlock(
        {Stmt::makeAssign(rv::T0, Expr::makeLoad(Expr::makeReg(rv::A0), 1, true)),
         Stmt::makeAssign(rv::A0, Expr::makeBin(BinOp::Mul, Expr::makeReg(rv::A0),
                                              Expr::makeImm(3)))},
        Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0), Expr::makeReg(rv::T0)));

    std::unordered_set<uint32_t> blocked;
    inferRegTypes(fn, nullptr, nullptr, &blocked);
    CHECK(blocked.count(rv::A0) == 1);

    splitRegVersions(fn, blocked);
    // The redefined a0 version is a pseudo-register; the live-in param
    // version stays a0.
    bool sawPseudoDef = false, sawPseudoUse = false;
    for (const auto& b : fn.blocks) {
        for (const auto& s : b.stmts) {
            if (s.kind == StmtKind::Assign && s.dst >= 0x2000) sawPseudoDef = true;
            std::unordered_set<uint32_t> rs;
            collectStmtReads(s, rs);
            for (uint32_t r : rs) if (r >= 0x2000) sawPseudoUse = true;
        }
        std::unordered_set<uint32_t> rs;
        collectReads(b.term.retVal, rs);
        collectReads(b.term.cond, rs);
        for (uint32_t r : rs) if (r >= 0x2000) sawPseudoUse = true;
    }
    CHECK(sawPseudoDef);
    CHECK(sawPseudoUse);

    const std::string out = emitFunction(fn, emptyElf);
    CHECK(out.find("a0_0") != std::string::npos);
    // Idempotent: a second probe+split must not grow the function further.
    const size_t stmtsBefore = fn.blocks[0].stmts.size();
    std::unordered_set<uint32_t> blocked2;
    inferRegTypes(fn, nullptr, nullptr, &blocked2);
    splitRegVersions(fn, blocked2);
    CHECK(fn.blocks[0].stmts.size() == stmtsBefore);
}

void testSplitRegVersionsDeadMerge() {
    // a0 is defined on both diamond arms but never read after the join:
    // the phi merge and its edge copies are all dead. The split's
    // post-DCE materialization must sweep them (and the now-unread arm
    // defs) instead of leaving phantom pseudo-register assigns behind.
    using namespace dc;
    Function fn;
    fn.name = "f";
    fn.address = 0x1000;
    fn.entry = 0;
    BasicBlock b0;
    b0.id = 0; b0.start = 0x1000; b0.end = 0x1008;
    b0.term.kind = TermKind::CondJump;
    b0.term.cond = Expr::makeBin(BinOp::Lt, Expr::makeReg(rv::A0), Expr::makeReg(rv::A1));
    b0.term.target = 0x1010; b0.term.fallthrough = 0x1008;
    b0.succ = {2, 1};
    BasicBlock b1;
    b1.id = 1; b1.start = 0x1008; b1.end = 0x1010;
    b1.stmts.push_back(Stmt::makeAssign(rv::A0,
        Expr::makeBin(BinOp::Sub, Expr::makeReg(rv::A0), Expr::makeReg(rv::A1))));
    b1.term.kind = TermKind::Jump; b1.term.target = 0x1018; b1.succ = {3};
    BasicBlock b2;
    b2.id = 2; b2.start = 0x1010; b2.end = 0x1018;
    b2.stmts.push_back(Stmt::makeAssign(rv::A0,
        Expr::makeBin(BinOp::Sub, Expr::makeReg(rv::A1), Expr::makeReg(rv::A0))));
    b2.term.kind = TermKind::Jump; b2.term.target = 0x1018; b2.succ = {3};
    BasicBlock b3;
    b3.id = 3; b3.start = 0x1018; b3.end = 0x1020;
    b3.stmts.push_back(Stmt::makeAssign(rv::A2, Expr::makeImm(7)));
    b3.term.kind = TermKind::Return;
    b3.term.retVal = Expr::makeReg(rv::A2);
    fn.blocks = {b0, b1, b2, b3};

    splitRegVersions(fn, {rv::A0});

    for (const auto& b : fn.blocks) {
        for (const auto& s : b.stmts) {
            if (s.kind == StmtKind::Assign)
                CHECK(s.dst < 0x2000);  // no dead pseudo assigns survive
        }
    }
    CHECK(fn.blocks[1].stmts.empty());
    CHECK(fn.blocks[2].stmts.empty());
    CHECK(fn.blocks[3].stmts.size() == 1);  // `a2 = 7` is the only survivor
}

void testSplitRegVersionsBareReturn() {
    // q.elf `g` shape: `a0 = *a0` redefines the pointer param with a
    // loaded byte, and the loaded version reaches BOTH a bare `return`
    // (implicit a0 read) and an explicit retVal. Pinning the implicit
    // read to architectural a0 glued the scalar version to the pointer
    // param and the split produced nothing. The bare return's read is
    // now materialized as `return <pseudo>` so the versions separate.
    using namespace dc;
    Function fn;
    fn.name = "f";
    fn.address = 0x1000;
    fn.entry = 0;
    BasicBlock b0;
    b0.id = 0; b0.start = 0x1000; b0.end = 0x1008;
    b0.stmts.push_back(Stmt::makeAssign(rv::A0,
        Expr::makeLoad(Expr::makeReg(rv::A0), 1, true)));
    b0.term.kind = TermKind::CondJump;
    b0.term.cond = Expr::makeBin(BinOp::Eq, Expr::makeReg(rv::A1), Expr::makeImm(0));
    b0.term.target = 0x1010; b0.term.fallthrough = 0x1008;
    b0.succ = {2, 1};
    BasicBlock b1;
    b1.id = 1; b1.start = 0x1008; b1.end = 0x1010;
    b1.term.kind = TermKind::Return;  // bare: implicit a0 read
    BasicBlock b2;
    b2.id = 2; b2.start = 0x1010; b2.end = 0x1018;
    b2.term.kind = TermKind::Return;
    b2.term.retVal = Expr::makeBin(BinOp::Shl, Expr::makeReg(rv::A0), Expr::makeImm(1));
    fn.blocks = {b0, b1, b2};

    std::unordered_set<uint32_t> blocked;
    inferRegTypes(fn, nullptr, nullptr, &blocked);
    CHECK(blocked.count(rv::A0) == 1);

    splitRegVersions(fn, blocked);

    // The loaded-byte version is a pseudo-register; the bare return reads
    // it explicitly; the param version keeps only the dereference.
    bool sawPseudo = false, sawMaterialized = false;
    for (const auto& b : fn.blocks) {
        for (const auto& s : b.stmts) {
            if (s.kind == StmtKind::Assign && s.dst >= 0x2000) sawPseudo = true;
        }
        if (b.term.retVal) {
            std::unordered_set<uint32_t> rs;
            collectReads(b.term.retVal, rs);
            for (uint32_t r : rs) if (r >= 0x2000) sawPseudo = true;
            if (b.id == 1 && b.term.retVal->kind == Expr::Kind::Reg &&
                b.term.retVal->reg >= 0x2000)
                sawMaterialized = true;
        }
    }
    CHECK(sawPseudo);
    CHECK(sawMaterialized);

    dc::ElfFile emptyElf;
    const std::string out = emitFunction(fn, emptyElf);
    CHECK(out.find("uint8_t * a0") != std::string::npos);
    CHECK(out.find("intptr_t") == std::string::npos);
}


void testSplitRegVersionsMemcmpShape() {
    // x64 memcmp shape: the incoming rsi pointer is copied to r8, then rsi
    // is reused as the length countdown; rdx is reused as the loaded byte.
    // Version splitting must separate those roles instead of degrading the
    // prototype to `uint8_t rsi, uint8_t rdx`.
    using namespace dc;
    constexpr uint32_t RAX = 1, RCX = 2, RDX = 3, RSI = 7, RDI = 8, R8 = 9;
    const auto reg = [](uint32_t r) { return Expr::makeReg(r); };
    const auto add = [](ExprPtr a, ExprPtr b) {
        return Expr::makeBin(BinOp::Add, std::move(a), std::move(b));
    };
    const auto sub = [](ExprPtr a, ExprPtr b) {
        return Expr::makeBin(BinOp::Sub, std::move(a), std::move(b));
    };
    const auto ne = [](ExprPtr a, ExprPtr b) {
        return Expr::makeBin(BinOp::Ne, std::move(a), std::move(b));
    };
    Function fn;
    fn.name = "memcmp_probe";
    fn.address = 0x1000;
    fn.entry = 0;

    BasicBlock entry;
    entry.id = 0; entry.start = 0x1000; entry.end = 0x1008;
    entry.stmts.push_back(Stmt::makeAssign(R8, reg(RSI)));
    entry.stmts.push_back(Stmt::makeAssign(RSI, reg(RDX)));
    entry.stmts.push_back(Stmt::makeAssign(RAX, Expr::makeImm(0)));
    entry.term.kind = TermKind::CondJump;
    entry.term.cond = ne(reg(RDX), Expr::makeImm(0));
    entry.term.target = 0x1010; entry.term.fallthrough = 0x1008;
    entry.succ = {2, 1};

    BasicBlock zero;
    zero.id = 1; zero.start = 0x1008; zero.end = 0x1010;
    zero.term.kind = TermKind::Return;
    zero.term.retVal = Expr::makeImm(0);

    BasicBlock loop;
    loop.id = 2; loop.start = 0x1010; loop.end = 0x1018;
    loop.stmts.push_back(Stmt::makeAssign(RDX,
        Expr::makeZeroExt(Expr::makeLoad(add(reg(RDI), reg(RAX)), 1, false), 64)));
    loop.stmts.push_back(Stmt::makeAssign(RCX,
        Expr::makeZeroExt(Expr::makeLoad(add(reg(R8), reg(RAX)), 1, false), 64)));
    loop.term.kind = TermKind::CondJump;
    loop.term.cond = ne(sub(reg(RDX), reg(RCX)), Expr::makeImm(0));
    loop.term.target = 0x1020; loop.term.fallthrough = 0x1018;
    loop.succ = {4, 3};

    BasicBlock cont;
    cont.id = 3; cont.start = 0x1018; cont.end = 0x1020;
    cont.stmts.push_back(Stmt::makeAssign(RAX,
        add(reg(RAX), Expr::makeImm(1))));
    cont.term.kind = TermKind::CondJump;
    cont.term.cond = ne(sub(reg(RSI), reg(RAX)), Expr::makeImm(0));
    cont.term.target = 0x1010; cont.term.fallthrough = 0x1008;
    cont.succ = {2, 1};

    BasicBlock diff;
    diff.id = 4; diff.start = 0x1020; diff.end = 0x1028;
    diff.term.kind = TermKind::Return;
    diff.term.retVal = sub(reg(RDX), reg(RCX));
    fn.blocks = {entry, zero, loop, cont, diff};

    std::unordered_set<uint32_t> blocked;
    inferRegTypes(fn, nullptr, nullptr, &blocked, x64Arch());
    const bool rsiBlocked = blocked.count(RSI) != 0;
    CHECK(rsiBlocked);
    if (rsiBlocked) {
        splitRegVersions(fn, blocked, false, x64Arch());
        const auto after = inferRegTypes(fn, nullptr, nullptr, nullptr, x64Arch());
        const auto itSi = after.find(RSI);
        CHECK(itSi != after.end() && itSi->second == "uint8_t *");
        bool pointerCopyVersion = false;
        for (const auto& b : fn.blocks) {
            for (const auto& st : b.stmts) {
                if (st.kind == StmtKind::Assign &&
                    st.value && st.value->kind == Expr::Kind::Reg) {
                    const auto src = after.find(st.value->reg);
                    const auto dst = after.find(st.dst);
                    if (src != after.end() && dst != after.end() &&
                        src->second == "uint8_t *" && dst->second == "uint8_t *")
                        pointerCopyVersion = true;
                }
            }
        }
        CHECK(pointerCopyVersion);
    }
}

void testSplitRegVersionsIRv2Rewrite() {
    // replaceRegReads must recurse through IR-v2 Concat/Flag nodes: reads of
    // a blocked register's assign-defined SSA version inside those nodes
    // rewrite to the version's pseudo-register. Without the recursion the
    // architectural read survives the split and the versions stay merged.
    using namespace dc;
    Function fn;
    fn.name = "f";
    fn.address = 0x1000;
    fn.entry = 0;
    BasicBlock b0;
    b0.id = 0; b0.start = 0x1000; b0.end = 0x1008;
    b0.stmts.push_back(Stmt::makeAssign(rv::A0,
        Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A1), Expr::makeImm(4))));
    b0.stmts.push_back(Stmt::makeAssign(rv::T0,
        Expr::makeConcat(Expr::makeReg(rv::A0), Expr::makeReg(rv::A0))));
    b0.term.kind = TermKind::CondJump;
    b0.term.cond = Expr::makeFlag(FlagOp::CarrySub,
                                  Expr::makeReg(rv::A0), Expr::makeImm(5));
    b0.term.target = 0x1010; b0.term.fallthrough = 0x1010;
    b0.succ = {1};
    BasicBlock b1;
    b1.id = 1; b1.start = 0x1010; b1.end = 0x1014;
    b1.term.kind = TermKind::Return;
    fn.blocks = {b0, b1};

    splitRegVersions(fn, {rv::A0});
    const auto isPseudo = [](const ExprPtr& e) {
        return e && e->kind == Expr::Kind::Reg && e->reg >= 0x2000;
    };
    const ExprPtr& concat = fn.blocks[0].stmts[1].value;
    CHECK(concat && concat->kind == Expr::Kind::Concat);
    if (concat && concat->kind == Expr::Kind::Concat) {
        CHECK(isPseudo(concat->lhs));
        CHECK(isPseudo(concat->rhs));
    }
    const ExprPtr& cond = fn.blocks[0].term.cond;
    CHECK(cond && cond->kind == Expr::Kind::Flag);
    if (cond && cond->kind == Expr::Kind::Flag)
        CHECK(isPseudo(cond->lhs));
    // Control: a1 is not blocked — its architectural read is untouched.
    const ExprPtr& addv = fn.blocks[0].stmts[0].value;
    CHECK(addv && addv->kind == Expr::Kind::Bin &&
          addv->lhs->kind == Expr::Kind::Reg && addv->lhs->reg == rv::A1);
}

void testFlagCarrySubPointerCompare() {
    // x64 memmove shape: `cmp`+`jb` surfaces as Flag(CarrySub, rdi, rsi) —
    // an unsigned pointer comparison, not a scalar use. Both operands keep
    // byte-indexed address uses, so both must recover uint8_t * and the
    // return type must follow rdi. CarryAdd is arithmetic evidence instead
    // and must NOT count as a covered comparison read.
    using namespace dc;
    constexpr uint32_t RAX = 1, RDX = 3, RSI = 7, RDI = 8;
    const auto reg = [](uint32_t r) { return Expr::makeReg(r); };
    const auto add = [](ExprPtr a, ExprPtr b) {
        return Expr::makeBin(BinOp::Add, std::move(a), std::move(b));
    };
    const auto copyLoop = [&](FlagOp op) {
        Function fn;
        fn.name = "memmove_probe";
        fn.address = 0x1000;
        fn.entry = 0;
        BasicBlock entry;
        entry.id = 0; entry.start = 0x1000; entry.end = 0x1008;
        entry.term.kind = TermKind::CondJump;
        entry.term.cond = Expr::makeFlag(op, reg(RDI), reg(RSI));
        entry.term.target = 0x1010; entry.term.fallthrough = 0x1008;
        entry.succ = {2, 1};
        BasicBlock done;
        done.id = 1; done.start = 0x1008; done.end = 0x1010;
        done.term.kind = TermKind::Return;
        done.term.retVal = reg(RDI);
        BasicBlock loop;
        loop.id = 2; loop.start = 0x1010; loop.end = 0x1018;
        loop.stmts.push_back(Stmt::makeAssign(RAX,
            Expr::makeZeroExt(Expr::makeLoad(add(reg(RSI), reg(RDX)), 1, false), 64)));
        loop.stmts.push_back(Stmt::makeStore(add(reg(RDI), reg(RDX)), reg(RAX), 1));
        loop.term.kind = TermKind::Jump;
        loop.term.target = 0x1008;
        loop.succ = {1};
        fn.blocks = {entry, done, loop};
        return fn;
    };
    {
        Function fn = copyLoop(FlagOp::CarrySub);
        const auto types = inferRegTypes(fn, nullptr, nullptr, nullptr, x64Arch());
        const auto itDi = types.find(RDI), itSi = types.find(RSI);
        CHECK(itDi != types.end() && itDi->second == "uint8_t *");
        CHECK(itSi != types.end() && itSi->second == "uint8_t *");
    }
    {
        // Negative control: CarryAdd is not a comparison — the flag read is
        // an uncovered scalar use and candidacy must fail.
        Function fn = copyLoop(FlagOp::CarryAdd);
        const auto types = inferRegTypes(fn, nullptr, nullptr, nullptr, x64Arch());
        const auto itDi = types.find(RDI);
        CHECK(itDi != types.end() && itDi->second != "uint8_t *");
    }
}

void testPtrPtrArith() {
    // `a1 = a1 + a0` where both registers infer as pointers must not emit
    // `a1 += a0` — pointer+pointer is invalid C. The emitter spells the
    // machine add through intptr_t instead (zap6/zap7 shape).
    using namespace dc;
    dc::ElfFile emptyElf;
    Function fn;
    fn.name = "f";
    fn.address = 0x1000;
    fn.entry = 0;
    BasicBlock b;
    b.id = 0;
    b.start = 0x1000;
    b.end = 0x1008;
    // Address uses give both registers pointer candidacy; the self-add is
    // then a pointer+pointer machine add.
    b.stmts.push_back(Stmt::makeAssign(
        rv::T0, Expr::makeLoad(Expr::makeReg(rv::A0), 1, true)));
    b.stmts.push_back(Stmt::makeAssign(
        rv::T1, Expr::makeLoad(Expr::makeReg(rv::A1), 1, true)));
    b.stmts.push_back(Stmt::makeAssign(
        rv::A1, Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A1),
                              Expr::makeReg(rv::A0))));
    b.term.kind = TermKind::Return;
    b.term.retVal = Expr::makeReg(rv::A1);
    fn.blocks.push_back(b);

    const std::string out = emitFunction(fn, emptyElf);
    CHECK(out.find("(intptr_t)a0") != std::string::npos);
    CHECK(out.find("a1 += a0") == std::string::npos);
}

void testPtrDifference() {
    // `end - start` pointer difference: two registers in a reg-reg Sub
    // inside a pure Add/Sub tree get mutual diffDeps. They recover pointer
    // types only when anchored — an address-width immediate def (`start =
    // 0x10190`) and a copy chain to a dereferenced pointer (`end = p`).
    // The distance result itself stays int32_t.
    using namespace dc;
    dc::ElfFile emptyElf;
    {
        Function fn;
        fn.name = "len";
        fn.address = 0x1000;
        fn.entry = 0;
        BasicBlock b;
        b.id = 0; b.start = 0x1000; b.end = 0x1008;
        // a5 is a live-in pointer param: the byte load anchors it.
        b.stmts.push_back(Stmt::makeAssign(
            rv::T0, Expr::makeLoad(Expr::makeReg(rv::A5), 1, true)));
        b.stmts.push_back(Stmt::makeAssign(
            rv::A3, Expr::makeReg(rv::A5)));              // end = p
        b.stmts.push_back(Stmt::makeAssign(
            rv::A2, Expr::makeImm(0x10190)));             // start = "lit"
        b.term.kind = TermKind::Return;
        b.term.retVal = Expr::makeBin(BinOp::Sub,
            Expr::makeReg(rv::A3), Expr::makeReg(rv::A2));
        fn.blocks.push_back(b);
        const std::string out = emitFunction(fn, emptyElf);
        CHECK(out.find("uint8_t * a5") != std::string::npos);
        // Copy + diffDeps width propagation gives both difference operands
        // the walked array's uint8 element type.
        CHECK(out.find("uint8_t * a3") != std::string::npos);
        CHECK(out.find("uint8_t * a2") != std::string::npos);
        // Byte-pointer difference prints as C ptrdiff (`a3 - a2`), which is
        // element-count == byte count for uint8_t* — the intptr_t casts are
        // redundant and omitted.
        CHECK(out.find("a3 - a2") != std::string::npos);
        CHECK(out.find("(intptr_t)a3 - (intptr_t)a2") == std::string::npos);
        CHECK(out.find("int32_t len(") != std::string::npos);
    }
    // Two unanchored int params in `a0 - a1` must NOT bootstrap pointers.
    {
        Function fn;
        fn.name = "sub";
        fn.address = 0x2000;
        fn.entry = 0;
        BasicBlock b;
        b.id = 0; b.start = 0x2000; b.end = 0x2008;
        b.term.kind = TermKind::Return;
        b.term.retVal = Expr::makeBin(BinOp::Sub,
            Expr::makeReg(rv::A0), Expr::makeReg(rv::A1));
        fn.blocks.push_back(b);
        const std::string out = emitFunction(fn, emptyElf);
        CHECK(out.find("int32_t sub(int32_t a0, int32_t a1)") != std::string::npos);
        CHECK(out.find("return a0 - a1") != std::string::npos);
    }
}

void testSignedComparisonScalarTypes() {
    using namespace dc;
    dc::ElfFile emptyElf;
    Function fn;
    fn.name = "imaxcmp";
    fn.address = 0x2000;
    fn.entry = 0;
    BasicBlock b0;
    b0.id = 0; b0.start = 0x2000; b0.end = 0x2008;
    b0.stmts.push_back(Stmt::makeAssign(rv::A0, Expr::makeReg(rv::A4)));
    b0.term.kind = TermKind::CondJump;
    b0.term.cond = Expr::makeBin(BinOp::And,
        Expr::makeBin(BinOp::Ge, Expr::makeReg(rv::A1), Expr::makeReg(rv::A2)),
        Expr::makeBin(BinOp::Ge, Expr::makeReg(rv::A3), Expr::makeReg(rv::A0)));
    b0.term.target = 0x2000;
    b0.term.fallthrough = 0x2008;
    b0.succ = {0, 1};
    BasicBlock b1;
    b1.id = 1; b1.start = 0x2008; b1.end = 0x200c;
    b1.term.kind = TermKind::Return;
    b1.term.retVal = Expr::makeReg(rv::A0);
    fn.blocks = {b0, b1};

    const auto types = inferRegTypes(fn);
    for (uint32_t r : {rv::A0, rv::A1, rv::A2, rv::A3, rv::A4}) {
        const auto it = types.find(r);
        CHECK(it != types.end());
        if (it != types.end()) CHECK(it->second.find(" *") == std::string::npos);
    }
    const std::string out = emitFunction(fn, emptyElf);
    CHECK(out.find("int32_t imaxcmp(") != std::string::npos);
}

void testSplitRegVersionsCopySource() {
    // f1.elf `collect` shape: `a5 = a0` copies the pointer param into a
    // byte-walking register, but a0 is also reused as an integer checksum
    // accumulator (`a0 = (a0 + *p) & 255`). The dereference reads the
    // *incremented* walker version (`*(a5 - 1)` after `a5 += 1`), so the
    // merged phi version's only pointer evidence is its derived-def
    // operand read — it must still seed candidacy or the whole split
    // collapses (after=0).
    using namespace dc;
    dc::ElfFile emptyElf;
    Function fn;
    fn.name = "collect";
    fn.address = 0x1000;
    fn.entry = 0;
    BasicBlock b0;
    b0.id = 0; b0.start = 0x1000; b0.end = 0x1008;
    b0.stmts.push_back(Stmt::makeAssign(rv::A5, Expr::makeReg(rv::A0)));
    // `end = len + base` — a1 becomes the end pointer compared against
    // the walker; the self-arith step source a0 propagates element width.
    b0.stmts.push_back(Stmt::makeAssign(rv::A1,
        Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A1), Expr::makeReg(rv::A0))));
    b0.stmts.push_back(Stmt::makeAssign(rv::A0, Expr::makeImm(0)));
    b0.term.kind = TermKind::Jump;
    b0.term.target = 0x1010;
    b0.succ = {1};
    BasicBlock b1;
    b1.id = 1; b1.start = 0x1010; b1.end = 0x1020;
    // f1 order: increment first, then dereference `a5 - 1`.
    b1.stmts.push_back(Stmt::makeAssign(rv::A5,
        Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A5), Expr::makeImm(1))));
    b1.stmts.push_back(Stmt::makeAssign(rv::T0,
        Expr::makeLoad(
            Expr::makeBin(BinOp::Sub, Expr::makeReg(rv::A5), Expr::makeImm(1)),
            1, true)));
    b1.stmts.push_back(Stmt::makeAssign(rv::A0,
        Expr::makeBin(BinOp::And,
            Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0), Expr::makeReg(rv::T0)),
            Expr::makeImm(255))));
    b1.term.kind = TermKind::CondJump;
    b1.term.cond = Expr::makeBin(BinOp::Ne, Expr::makeReg(rv::A1), Expr::makeReg(rv::A5));
    b1.term.target = 0x1010; b1.term.fallthrough = 0x1020;
    b1.succ = {1, 2};
    BasicBlock b2;
    b2.id = 2; b2.start = 0x1020; b2.end = 0x1028;
    b2.term.kind = TermKind::Return;
    b2.term.retVal = Expr::makeReg(rv::A0);
    b2.succ = {};
    fn.blocks = {b0, b1, b2};

    std::unordered_set<uint32_t> blocked;
    inferRegTypes(fn, nullptr, nullptr, &blocked);
    // a0 is split-worthy: its copy feeds the address-used walker a5 even
    // though a0 itself has no address use.
    CHECK(blocked.count(rv::A0) == 1);

    const std::string out = emitFunction(fn, emptyElf);
    // The pointer version of a0 and the walker versions recover pointer
    // types; the checksum accumulator versions stay scalar. The uint8
    // dereference width propagates backward through the derived-def
    // operand edge (`phi + 1`) and copy chains to the param.
    CHECK(out.find("uint8_t * a0") != std::string::npos);
    CHECK(out.find("uint8_t * a1") != std::string::npos);
    CHECK(out.find("intptr_t)(a5") == std::string::npos);
}

void testSplitRegVersionsCounterPointer() {
    // str_len shape (t/real/rt .elf): the pointer param `a0` is copied into
    // a walking register `a4`, dereferenced once (`*a0` NUL check), and
    // then reused as an integer counter — `a0 = 0; a0 += 1` feeding both
    // the `a4[a0]` byte-index reads and the return value. Without a split
    // the borrowed pointer candidacy types the whole register `uint8_t *`
    // and the function returns a pointer. The weak-candidate rule admits
    // a0 to `blocked` (copy reads + self-arith + small Imm def) and the
    // return-type tiebreak keeps the split: pointer count is unchanged
    // but the return improves from `uint8_t *` to `int32_t`.
    using namespace dc;
    dc::ElfFile emptyElf;
    Function fn;
    fn.name = "f";
    fn.address = 0x1000;
    fn.entry = 0;
    BasicBlock b0;
    b0.id = 0; b0.start = 0x1000; b0.end = 0x1008;
    // `a5 = *a0` — the initial dereference gives a0 real address evidence.
    b0.stmts.push_back(Stmt::makeAssign(
        rv::A5, Expr::makeLoad(Expr::makeReg(rv::A0), 1, true)));
    // `a4 = a0` — the walker borrows the pointer param.
    b0.stmts.push_back(Stmt::makeAssign(rv::A4, Expr::makeReg(rv::A0)));
    // `a0 = 0` — counter reset (small Imm def).
    b0.stmts.push_back(Stmt::makeAssign(rv::A0, Expr::makeImm(0)));
    b0.term.kind = TermKind::Jump;
    b0.term.target = 0x1010;
    b0.succ = {1};
    BasicBlock b1;
    b1.id = 1; b1.start = 0x1010; b1.end = 0x1020;
    // `a0 += 1; a5 = a4[a0]` — counter self-arith plus indexed byte load.
    b1.stmts.push_back(Stmt::makeAssign(rv::A0,
        Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0), Expr::makeImm(1))));
    b1.stmts.push_back(Stmt::makeAssign(rv::A5,
        Expr::makeLoad(Expr::makeBin(BinOp::Add,
            Expr::makeReg(rv::A4), Expr::makeReg(rv::A0)), 1, true)));
    b1.term.kind = TermKind::CondJump;
    b1.term.cond = Expr::makeBin(BinOp::Ne, Expr::makeReg(rv::A5), Expr::makeImm(0));
    b1.term.target = 0x1010; b1.term.fallthrough = 0x1020;
    b1.succ = {1, 2};
    BasicBlock b2;
    b2.id = 2; b2.start = 0x1020; b2.end = 0x1028;
    b2.term.kind = TermKind::Return;
    b2.term.retVal = Expr::makeReg(rv::A0);   // returns the counter
    b2.succ = {};
    fn.blocks = {b0, b1, b2};

    std::unordered_set<uint32_t> blocked;
    inferRegTypes(fn, nullptr, nullptr, &blocked);
    CHECK(blocked.count(rv::A0) == 1);

    const std::string out = emitFunction(fn, emptyElf);
    // Pointer param + walker stay pointers; the counter versions are int.
    CHECK(out.find("int32_t f(uint8_t * a0)") != std::string::npos);
    CHECK(out.find("uint8_t * a4") != std::string::npos);
    CHECK(out.find("int32_t a0_") != std::string::npos);
    CHECK(out.find("uint8_t * f(") == std::string::npos);
}

void testRedundantLoadElim() {
    // `t0 = *a1; t1 = *a1; return t0 + t1` — the second load reuses t0, so
    // t0 ends up multi-use and survives inlining: exactly one Load remains.
    // A store between the loads is a memory barrier and keeps both.
    using namespace dc;
    const auto countLoads = [](const ExprPtr& e, auto&& self) -> int {
        if (!e) return 0;
        int n = e->kind == Expr::Kind::Load ? 1 : 0;
        n += self(e->lhs, self) + self(e->rhs, self) + self(e->selElse, self);
        return n;
    };
    const auto totalLoads = [&](const Function& fn) {
        int n = 0;
        for (const auto& b : fn.blocks) {
            for (const auto& s : b.stmts) {
                n += countLoads(s.value, countLoads);
                n += countLoads(s.addr, countLoads);
                n += countLoads(s.callee, countLoads);
                for (const auto& a : s.args) n += countLoads(a, countLoads);
            }
            n += countLoads(b.term.cond, countLoads);
            n += countLoads(b.term.retVal, countLoads);
            n += countLoads(b.term.targetExpr, countLoads);
            n += countLoads(b.term.switchIndex, countLoads);
            for (const auto& a : b.term.tailArgs) n += countLoads(a, countLoads);
        }
        return n;
    };
    const auto oneBlock = [](std::vector<Stmt> stmts, ExprPtr retVal) {
        Function fn;
        fn.name = "f";
        fn.address = 0x1000;
        fn.entry = 0;
        BasicBlock b;
        b.id = 0; b.start = 0x1000; b.end = 0x1018;
        b.stmts = std::move(stmts);
        b.term.kind = TermKind::Return;
        b.term.retVal = std::move(retVal);
        fn.blocks = {b};
        return fn;
    };
    const auto loadA1 = [] {
        return Expr::makeLoad(Expr::makeReg(rv::A1), 4, true);
    };

    {
        Function fn = oneBlock(
            {Stmt::makeAssign(rv::T0, loadA1()),
             Stmt::makeAssign(rv::T1, loadA1())},
            Expr::makeBin(BinOp::Add, Expr::makeReg(rv::T0),
                          Expr::makeReg(rv::T1)));
        simplifyFunction(fn);
        CHECK(totalLoads(fn) == 1);
    }
    {
        Function fn = oneBlock(
            {Stmt::makeAssign(rv::T0, loadA1()),
             Stmt::makeStore(Expr::makeReg(rv::A2), Expr::makeImm(1), 4),
             Stmt::makeAssign(rv::T1, loadA1())},
            Expr::makeBin(BinOp::Add, Expr::makeReg(rv::T0),
                          Expr::makeReg(rv::T1)));
        simplifyFunction(fn);
        CHECK(totalLoads(fn) == 2);
    }
    {
        // Post-fixpoint dedup (str_len in t/real/rt .elf): substituteSsa
        // inlines the single-use load into the branch condition after the
        // last in-loop dedup pass — the fixpoint only re-runs while the
        // statement count shrinks. The final sweep folds it back:
        // `a5 = *p; if (*p != 0)` -> `a5 = *p; if (a5 != 0)`.
        // str_len shape: entry guard `if (*a0 == 0) return 0`, then a
        // self-loop `a5 = *(a4 + a0); if (a5 != 0) continue`.
        const auto byteLoad = [](ExprPtr addr) {
            return Expr::makeLoad(std::move(addr), 1, false);
        };
        Function fn;
        fn.name = "f"; fn.address = 0x1000; fn.entry = 0;
        BasicBlock b0;
        b0.id = 0; b0.start = 0x1000; b0.end = 0x1008;
        b0.stmts = {
            Stmt::makeAssign(rv::A5, byteLoad(Expr::makeReg(rv::A0))),
            Stmt::makeAssign(rv::A4, Expr::makeReg(rv::A0)),
            Stmt::makeAssign(rv::A0, Expr::makeImm(0))};
        b0.term.kind = TermKind::CondJump;
        b0.term.cond = Expr::makeBin(BinOp::Eq, Expr::makeReg(rv::A5),
                                     Expr::makeImm(0));
        b0.term.target = 0x1020; b0.term.fallthrough = 0x1010;
        b0.succ = {2, 1};
        BasicBlock b1;
        b1.id = 1; b1.start = 0x1010; b1.end = 0x1018;
        b1.stmts = {
            Stmt::makeAssign(rv::A0,
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0),
                              Expr::makeImm(1))),
            Stmt::makeAssign(rv::A5,
                byteLoad(Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A4),
                                       Expr::makeReg(rv::A0))))};
        b1.term.kind = TermKind::CondJump;
        b1.term.cond = Expr::makeBin(BinOp::Ne, Expr::makeReg(rv::A5),
                                     Expr::makeImm(0));
        b1.term.target = 0x1010; b1.term.fallthrough = 0x1020;
        b1.succ = {1, 2};
        BasicBlock b2;
        b2.id = 2; b2.start = 0x1020; b2.end = 0x1028;
        b2.term.kind = TermKind::Return;
        b2.term.retVal = Expr::makeReg(rv::A0);
        fn.blocks = {b0, b1, b2};
        simplifyFunction(fn);
        CHECK(countLoads(fn.blocks[1].term.cond, countLoads) == 0);
        CHECK(totalLoads(fn) == 2);
    }
}

void testCoalescePseudoRegs() {
    // Phi-copy noise from splitRegVersions: versions of the same arch reg
    // with disjoint live ranges share one name; overlapping ones stay split.
    using namespace dc;
    const uint32_t P1 = 0x2000 + 10;      // slot 0, base a0
    const uint32_t P2 = 0x2000 + 64 + 10; // slot 1, base a0
    const auto pseudosIn = [](const Function& fn) {
        std::set<uint32_t> out;
        auto add = [&](uint32_t r) { if (r >= 0x2000) out.insert(r); };
        for (const auto& b : fn.blocks) {
            for (const auto& s : b.stmts) {
                add(s.dst);
                std::unordered_set<uint32_t> rs;
                collectStmtReads(s, rs);
                for (uint32_t r : rs) add(r);
            }
            std::unordered_set<uint32_t> rs;
            collectReads(b.term.cond, rs);
            collectReads(b.term.retVal, rs);
            for (uint32_t r : rs) add(r);
        }
        return out;
    };

    {
        // Disjoint lives: P1 dies in block 0, P2 is born in block 1.
        Function fn;
        fn.name = "f"; fn.address = 0x1000; fn.entry = 0;
        BasicBlock b0;
        b0.id = 0; b0.start = 0x1000; b0.end = 0x1008;
        b0.stmts = {Stmt::makeAssign(P1, Expr::makeImm(5)),
                    Stmt::makeAssign(rv::A0, Expr::makeReg(P1))};
        b0.term.kind = TermKind::Jump; b0.term.target = 0x1010; b0.succ = {1};
        BasicBlock b1;
        b1.id = 1; b1.start = 0x1010; b1.end = 0x1018;
        b1.stmts = {Stmt::makeAssign(P2, Expr::makeImm(9)),
                    Stmt::makeAssign(rv::A0, Expr::makeReg(P2))};
        b1.term.kind = TermKind::Return; b1.term.retVal = Expr::makeReg(rv::A0);
        fn.blocks = {b0, b1};
        coalescePseudoRegs(fn);
        const auto ps = pseudosIn(fn);
        CHECK(ps.size() == 1 && ps.count(P1) == 1);
        CHECK(fn.blocks[1].stmts[0].dst == P1);
        CHECK(fn.blocks[1].stmts[1].value->reg == P1);
    }
    {
        // Overlapping lives: P1 stays live into block 1 where P2 is defined
        // and both are read — they interfere and must not merge.
        Function fn;
        fn.name = "f"; fn.address = 0x1000; fn.entry = 0;
        BasicBlock b0;
        b0.id = 0; b0.start = 0x1000; b0.end = 0x1008;
        b0.stmts = {Stmt::makeAssign(P1, Expr::makeImm(5))};
        b0.term.kind = TermKind::Jump; b0.term.target = 0x1010; b0.succ = {1};
        BasicBlock b1;
        b1.id = 1; b1.start = 0x1010; b1.end = 0x1018;
        b1.stmts = {Stmt::makeAssign(P2, Expr::makeImm(9)),
                    Stmt::makeAssign(rv::A0,
                        Expr::makeBin(BinOp::Add, Expr::makeReg(P1),
                                      Expr::makeReg(P2)))};
        b1.term.kind = TermKind::Return; b1.term.retVal = Expr::makeReg(rv::A0);
        fn.blocks = {b0, b1};
        coalescePseudoRegs(fn);
        const auto ps = pseudosIn(fn);
        CHECK(ps.size() == 2 && ps.count(P1) == 1 && ps.count(P2) == 1);
    }
    {
        // Loop-carried phi copies (f1.collect shape): P1/P2 interfere only
        // through `P2 = P1` / `P1 = P2 + x` copies, so the merged cell always
        // holds the value each read expects — phase 2 merges them and the
        // copies collapse to self-assigns.
        Function fn;
        fn.name = "f"; fn.address = 0x1000; fn.entry = 0;
        BasicBlock b0;
        b0.id = 0; b0.start = 0x1000; b0.end = 0x1008;
        b0.stmts = {Stmt::makeAssign(P1, Expr::makeImm(0)),
                    Stmt::makeAssign(P2, Expr::makeReg(P1))};
        b0.term.kind = TermKind::Jump; b0.term.target = 0x1010; b0.succ = {1};
        BasicBlock b1;
        b1.id = 1; b1.start = 0x1010; b1.end = 0x1018;
        b1.stmts = {Stmt::makeAssign(P1,
                        Expr::makeBin(BinOp::Add, Expr::makeReg(P2),
                                      Expr::makeReg(rv::A1))),
                    Stmt::makeAssign(P2, Expr::makeReg(P1))};
        b1.term.kind = TermKind::CondJump;
        b1.term.cond = Expr::makeBin(BinOp::Ne, Expr::makeReg(P1),
                                     Expr::makeImm(10));
        b1.term.target = 0x1010; b1.term.fallthrough = 0x1020; b1.succ = {1, 2};
        BasicBlock b2;
        b2.id = 2; b2.start = 0x1020; b2.end = 0x1028;
        b2.term.kind = TermKind::Return; b2.term.retVal = Expr::makeReg(P1);
        fn.blocks = {b0, b1, b2};
        coalescePseudoRegs(fn);
        const auto ps = pseudosIn(fn);
        CHECK(ps.size() == 1 && ps.count(P1) == 1);
        CHECK(fn.blocks[1].stmts.size() == 1);
        CHECK(fn.blocks[1].stmts[0].dst == P1);
    }
    {
        // Unsafe pair: P1 and P2 hold different values when both are read —
        // the merged cell cannot satisfy both, so they must stay split.
        Function fn;
        fn.name = "f"; fn.address = 0x1000; fn.entry = 0;
        BasicBlock b0;
        b0.id = 0; b0.start = 0x1000; b0.end = 0x1008;
        b0.stmts = {Stmt::makeAssign(P1, Expr::makeImm(1)),
                    Stmt::makeAssign(P2, Expr::makeImm(2))};
        b0.term.kind = TermKind::Jump; b0.term.target = 0x1010; b0.succ = {1};
        BasicBlock b1;
        b1.id = 1; b1.start = 0x1010; b1.end = 0x1018;
        b1.stmts = {Stmt::makeAssign(rv::A0,
                        Expr::makeBin(BinOp::Add, Expr::makeReg(P1),
                                      Expr::makeReg(P2)))};
        b1.term.kind = TermKind::Return; b1.term.retVal = Expr::makeReg(rv::A0);
        fn.blocks = {b0, b1};
        coalescePseudoRegs(fn);
        const auto ps = pseudosIn(fn);
        CHECK(ps.size() == 2 && ps.count(P1) == 1 && ps.count(P2) == 1);
    }
}

void testAnnotateCallArgsIdempotent() {
    // sample.elf `icall` shape: `t0 = fn; a0 = x; call *t0`. The first
    // annotation records argCount=1; once args are materialized, DCE removes
    // the `a0 = x` setup (the explicit arg expr covers the implicit read), so
    // a second annotation sees no argument-register writes. argCount must be
    // monotone — indirect calls have no callee arity to restore it, and
    // shrinking to 0 resized args away entirely (`fn(x)` printed `fn()`).
    using namespace dc;
    Function fn;
    fn.name = "icall"; fn.address = 0x1000; fn.entry = 0;
    BasicBlock b;
    b.id = 0; b.start = 0x1000; b.end = 0x1008;
    b.stmts = {Stmt::makeAssign(rv::T0, Expr::makeReg(rv::A0)),
               Stmt::makeAssign(rv::A0, Expr::makeReg(rv::A1))};
    auto call = Stmt::makeCall(Expr::makeReg(rv::T0), {});
    for (uint32_t r = rv::A0; r <= rv::A7; ++r)
        call.args.push_back(Expr::makeReg(r));
    call.resultUsed = true;
    b.stmts.push_back(call);
    b.term.kind = TermKind::Return;
    b.term.retVal = Expr::makeReg(rv::A0);
    fn.blocks = {b};

    annotateCallArgs(fn);
    CHECK(fn.blocks[0].stmts[2].argCount == 1);

    // Simulate post-materialization DCE: the a0 setup is gone and args holds
    // only the resolved argument expression.
    auto& stmts = fn.blocks[0].stmts;
    stmts.erase(stmts.begin() + 1);
    auto& c = stmts[1];
    c.args.resize(1);
    c.args[0] = Expr::makeReg(rv::A1);

    annotateCallArgs(fn);
    CHECK(c.argCount == 1);
    CHECK(c.args.size() == 1);
}

void testMergeIdenticalReturns() {
    // collatz_steps shape (rt/real .elf): a guarded body exits to its own
    // bare `return a0` block while the unguarded path has an identical one.
    // mergeIdenticalReturns retargets the body's exit edge to the earlier
    // return block, so the emitter produces `if (c) { ...; } return a0;`
    // instead of `if (c) { ...; return a0; } return a0;`.
    using namespace dc;
    dc::ElfFile emptyElf;
    Function fn;
    fn.name = "f";
    fn.address = 0x1000;
    fn.entry = 0;
    BasicBlock b0;
    b0.id = 0; b0.start = 0x1000; b0.end = 0x1008;
    b0.term.kind = TermKind::CondJump;
    b0.term.cond = Expr::makeBin(BinOp::Ne, Expr::makeReg(rv::A0),
                                 Expr::makeImm(0));
    b0.term.target = 0x1010; b0.term.fallthrough = 0x1020;
    b0.succ = {1, 2};
    BasicBlock b1;
    b1.id = 1; b1.start = 0x1010; b1.end = 0x1018;
    b1.stmts.push_back(Stmt::makeAssign(rv::A1,
        Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A1), Expr::makeImm(1))));
    b1.term.kind = TermKind::Jump; b1.term.target = 0x1030;
    b1.succ = {3};
    BasicBlock b2;
    b2.id = 2; b2.start = 0x1020; b2.end = 0x1028;
    b2.term.kind = TermKind::Return;
    b2.term.retVal = Expr::makeReg(rv::A0);
    b2.succ = {};
    BasicBlock b3;
    b3.id = 3; b3.start = 0x1030; b3.end = 0x1038;
    b3.term.kind = TermKind::Return;
    b3.term.retVal = Expr::makeReg(rv::A0);
    b3.succ = {};
    fn.blocks = {b0, b1, b2, b3};

    simplifyFunction(fn);
    const std::string out = emitFunction(fn, emptyElf);
    const size_t first = out.find("return a0;");
    CHECK(first != std::string::npos);
    CHECK(out.find("return a0;", first + 1) == std::string::npos);
}

void testRecoverArithIdioms() {
    // collatz/main shape (real.elf): `(x << 1) + x` -> `x * 3`, the masked
    // signed-divide bias `(x + ((x >> 31) & 1)) >> 1` -> `x / 2`, the
    // unmasked `srli` bias variant, the same recovery through a temp in
    // the unique predecessor block, and the orphaned-temp sweep.
    using namespace dc;
    const auto imm = [](int64_t v) { return Expr::makeImm(v); };
    const auto reg = [](uint32_t r) { return Expr::makeReg(r); };
    const auto bin = [](BinOp op, ExprPtr a, ExprPtr b) {
        return Expr::makeBin(op, std::move(a), std::move(b));
    };
    const auto isDiv2 = [](const ExprPtr& e, uint32_t x) {
        return e && e->kind == Expr::Kind::Bin && e->binOp == BinOp::Div &&
               e->rhs && e->rhs->kind == Expr::Kind::Imm && e->rhs->imm == 2 &&
               e->lhs && e->lhs->kind == Expr::Kind::Reg && e->lhs->reg == x;
    };

    {
        // Direct masked form in one statement.
        Function fn;
        fn.name = "f"; fn.address = 0x1000; fn.entry = 0;
        BasicBlock b0;
        b0.id = 0; b0.start = 0x1000; b0.end = 0x1008;
        const ExprPtr bias = bin(BinOp::And,
            bin(BinOp::Sar, reg(rv::A0), imm(31)), imm(1));
        b0.stmts = {Stmt::makeAssign(rv::A1,
            bin(BinOp::Sar, bin(BinOp::Add, reg(rv::A0), bias), imm(1)))};
        b0.term.kind = TermKind::Return;
        b0.term.retVal = reg(rv::A1);
        fn.blocks = {b0};
        recoverArithIdioms(fn);
        CHECK(isDiv2(fn.blocks[0].stmts[0].value, rv::A0));
    }
    {
        // (x << 1) + x + 1  ->  x * 3 + 1
        Function fn;
        fn.name = "f"; fn.address = 0x1000; fn.entry = 0;
        BasicBlock b0;
        b0.id = 0; b0.start = 0x1000; b0.end = 0x1008;
        b0.stmts = {Stmt::makeAssign(rv::A1,
            bin(BinOp::Add,
                bin(BinOp::Add,
                    bin(BinOp::Shl, reg(rv::A0), imm(1)), reg(rv::A0)),
                imm(1)))};
        b0.term.kind = TermKind::Return;
        b0.term.retVal = reg(rv::A1);
        fn.blocks = {b0};
        recoverArithIdioms(fn);
        const ExprPtr& v = fn.blocks[0].stmts[0].value;
        CHECK(v && v->kind == Expr::Kind::Bin && v->binOp == BinOp::Add &&
              v->lhs && v->lhs->kind == Expr::Kind::Bin &&
              v->lhs->binOp == BinOp::Mul && v->rhs &&
              v->rhs->kind == Expr::Kind::Imm && v->rhs->imm == 1);
        CHECK(v->lhs->rhs && v->lhs->rhs->kind == Expr::Kind::Imm &&
              v->lhs->rhs->imm == 3);
    }
    {
        // Unmasked logical bias through a unique-predecessor temp:
        // b0: a2 = (a0 >>u 31) + a0; b1: a1 = a2 >>s 1  ->  a1 = a0 / 2,
        // and a2's now-dead architectural def is swept via the orphan set.
        const uint32_t P = rv::A2;
        Function fn;
        fn.name = "f"; fn.address = 0x1000; fn.entry = 0;
        BasicBlock b0;
        b0.id = 0; b0.start = 0x1000; b0.end = 0x1008;
        b0.stmts = {Stmt::makeAssign(P,
            bin(BinOp::Add,
                bin(BinOp::Shr, reg(rv::A0), imm(31)), reg(rv::A0)))};
        b0.term.kind = TermKind::Jump; b0.term.target = 0x1010;
        b0.succ = {1};
        BasicBlock b1;
        b1.id = 1; b1.start = 0x1010; b1.end = 0x1018;
        b1.stmts = {Stmt::makeAssign(rv::A1,
            bin(BinOp::Sar, reg(P), imm(1)))};
        b1.term.kind = TermKind::Return;
        b1.term.retVal = reg(rv::A1);
        b1.succ = {};
        fn.blocks = {b0, b1};
        recoverArithIdioms(fn);
        CHECK(isDiv2(fn.blocks[1].stmts[0].value, rv::A0));
        CHECK(fn.blocks[0].stmts.empty());
    }
    {
        // Unsafe control: a0 is redefined between the bias def and the
        // shift, so the temp's value no longer matches — no fold.
        const uint32_t P = 0x2000;
        Function fn;
        fn.name = "f"; fn.address = 0x1000; fn.entry = 0;
        BasicBlock b0;
        b0.id = 0; b0.start = 0x1000; b0.end = 0x1008;
        b0.stmts = {
            Stmt::makeAssign(P,
                bin(BinOp::Add,
                    bin(BinOp::Shr, reg(rv::A0), imm(31)), reg(rv::A0))),
            Stmt::makeAssign(rv::A0, imm(7))};
        b0.term.kind = TermKind::Jump; b0.term.target = 0x1010;
        b0.succ = {1};
        BasicBlock b1;
        b1.id = 1; b1.start = 0x1010; b1.end = 0x1018;
        b1.stmts = {Stmt::makeAssign(rv::A1,
            bin(BinOp::Sar, reg(P), imm(1)))};
        b1.term.kind = TermKind::Return;
        b1.term.retVal = bin(BinOp::Add, reg(rv::A1), reg(rv::A0));
        b1.succ = {};
        fn.blocks = {b0, b1};
        recoverArithIdioms(fn);
        const ExprPtr& v = fn.blocks[1].stmts[0].value;
        CHECK(v && v->kind == Expr::Kind::Bin && v->binOp == BinOp::Sar);
        CHECK(fn.blocks[0].stmts.size() == 2);
    }
}

void testStructurerSelfLoopDoWhile() {
    // sum_idx shape (idx.elf): a single-block self-loop —
    // `h: stmts; if (cont) goto h; goto exit` — is a do-while. The rotated
    // do-while recovery used to reject bodyNext == h, emitting
    // `while (1) { ...; if (c) continue; break; }` instead.
    using namespace dc;
    dc::ElfFile emptyElf;
    Function fn;
    fn.name = "f";
    fn.address = 0x1000;
    fn.entry = 0;
    BasicBlock b0;
    b0.id = 0; b0.start = 0x1000; b0.end = 0x1008;
    b0.term.kind = TermKind::Jump; b0.term.target = 0x1010;
    b0.succ = {1};
    BasicBlock b1;
    b1.id = 1; b1.start = 0x1010; b1.end = 0x1018;
    b1.stmts.push_back(Stmt::makeAssign(rv::A0,
        Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0), Expr::makeImm(1))));
    b1.term.kind = TermKind::CondJump;
    b1.term.cond = Expr::makeBin(BinOp::Ne, Expr::makeReg(rv::A0),
                                 Expr::makeReg(rv::A1));
    b1.term.target = 0x1010; b1.term.fallthrough = 0x1020;
    b1.succ = {1, 2};
    BasicBlock b2;
    b2.id = 2; b2.start = 0x1020; b2.end = 0x1028;
    b2.term.kind = TermKind::Return;
    b2.term.retVal = Expr::makeReg(rv::A0);
    b2.succ = {};
    fn.blocks = {b0, b1, b2};

    const std::string out = emitFunction(fn, emptyElf);
    CHECK(out.find("do {") != std::string::npos);
    CHECK(out.find("} while (a0 != a1);") != std::string::npos);
    CHECK(out.find("while (1)") == std::string::npos);
}

void testStructurerSplitConditionWhile() {
    // zpend shape (sample/stripped .elf): the loop header performs the
    // zero-trip entry check (`if (a0 == a2) goto latch`) and a dedicated
    // latch block performs the back-edge check (`if (a2 != a0) goto h;
    // goto exit`) — together `while (a0 != a2) { body }`. Used to emit
    // `while (1) { if (a0 != a2) {...} if (a2 != a0) continue; break; }`.
    using namespace dc;
    dc::ElfFile emptyElf;
    Function fn;
    fn.name = "f";
    fn.address = 0x1000;
    fn.entry = 0;
    // b0: preheader -> header
    BasicBlock b0;
    b0.id = 0; b0.start = 0x1000; b0.end = 0x1008;
    b0.term.kind = TermKind::Jump; b0.term.target = 0x1010;
    b0.succ = {1};
    // b1: header — `if (a0 == a2) goto latch else goto body`
    BasicBlock b1;
    b1.id = 1; b1.start = 0x1010; b1.end = 0x1014;
    b1.term.kind = TermKind::CondJump;
    b1.term.cond = Expr::makeBin(BinOp::Eq, Expr::makeReg(rv::A0),
                                Expr::makeReg(rv::A2));
    b1.term.target = 0x1030; b1.term.fallthrough = 0x1020;
    b1.succ = {3, 2};
    // b2: body — `t2 += *a0; a0 += 1` -> latch
    BasicBlock b2;
    b2.id = 2; b2.start = 0x1020; b2.end = 0x102c;
    b2.stmts.push_back(Stmt::makeAssign(rv::T2,
        Expr::makeBin(BinOp::Add, Expr::makeReg(rv::T2),
            Expr::makeLoad(Expr::makeReg(rv::A0), 1, true))));
    b2.stmts.push_back(Stmt::makeAssign(rv::A0,
        Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0), Expr::makeImm(1))));
    b2.term.kind = TermKind::Jump; b2.term.target = 0x1030;
    b2.succ = {3};
    // b3: latch — `if (a2 != a0) goto header else goto exit`
    BasicBlock b3;
    b3.id = 3; b3.start = 0x1030; b3.end = 0x1034;
    b3.term.kind = TermKind::CondJump;
    b3.term.cond = Expr::makeBin(BinOp::Ne, Expr::makeReg(rv::A2),
                                Expr::makeReg(rv::A0));
    b3.term.target = 0x1010; b3.term.fallthrough = 0x1040;
    b3.succ = {1, 4};
    // b4: exit
    BasicBlock b4;
    b4.id = 4; b4.start = 0x1040; b4.end = 0x1048;
    b4.term.kind = TermKind::Return; b4.term.retVal = Expr::makeReg(rv::T2);
    b4.succ = {};
    fn.blocks = {b0, b1, b2, b3, b4};

    const std::string out = emitFunction(fn, emptyElf);
    CHECK(out.find("while (a0 != a2) {") != std::string::npos);
    CHECK(out.find("while (1)") == std::string::npos);
    CHECK(out.find("continue;") == std::string::npos);
}

void testStructurerContinueArm() {
    // collatz_steps shape (rt/real .elf): the loop header's odd-path block
    // sits AFTER the exit block in layout. Its only exit jumps back to the
    // header, so the postdominator join swallows the whole loop and the
    // branch used to fall back to `if (a4 & 1) goto L_x`. A self-contained
    // region exiting only to the header/latch now emits as
    // `if (c) { ...; continue; }` with the other side falling through.
    using namespace dc;
    dc::ElfFile emptyElf;
    Function fn;
    fn.name = "collatz";
    fn.address = 0x1000;
    fn.entry = 0;
    // b0: entry -> header
    BasicBlock b0;
    b0.id = 0; b0.start = 0x1000; b0.end = 0x1010;
    b0.term.kind = TermKind::Jump; b0.term.target = 0x1010;
    b0.succ = {1};
    // b1: header — `if (a4 & 1)` odd -> oddblock, even -> fallthrough
    BasicBlock b1;
    b1.id = 1; b1.start = 0x1010; b1.end = 0x1020;
    b1.term.kind = TermKind::CondJump;
    b1.term.cond = Expr::makeBin(BinOp::And, Expr::makeReg(rv::A4), Expr::makeImm(1));
    b1.term.target = 0x1040; b1.term.fallthrough = 0x1020;
    b1.succ = {4, 2};
    // b2: even path — `if (a4 != 1) continue; break`
    BasicBlock b2;
    b2.id = 2; b2.start = 0x1020; b2.end = 0x1030;
    b2.term.kind = TermKind::CondJump;
    b2.term.cond = Expr::makeBin(BinOp::Ne, Expr::makeReg(rv::A4), Expr::makeImm(1));
    b2.term.target = 0x1010; b2.term.fallthrough = 0x1030;
    b2.succ = {1, 3};
    // b3: exit — return a1 (laid out BEFORE the odd block, like the ELF)
    BasicBlock b3;
    b3.id = 3; b3.start = 0x1030; b3.end = 0x1040;
    b3.term.kind = TermKind::Return;
    b3.term.retVal = Expr::makeReg(rv::A1);
    b3.succ = {};
    // b4: odd block — stmts then back-edge to header (highest address)
    BasicBlock b4;
    b4.id = 4; b4.start = 0x1040; b4.end = 0x1050;
    b4.stmts.push_back(Stmt::makeAssign(rv::A4,
        Expr::makeBin(BinOp::Shr, Expr::makeReg(rv::A4), Expr::makeImm(1))));
    b4.stmts.push_back(Stmt::makeAssign(rv::A1,
        Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A1), Expr::makeImm(2))));
    b4.term.kind = TermKind::Jump; b4.term.target = 0x1010;
    b4.succ = {1};
    fn.blocks = {b0, b1, b2, b3, b4};

    const std::string out = emitFunction(fn, emptyElf);
    CHECK(out.find("while (1) {") != std::string::npos);
    CHECK(out.find("continue;") != std::string::npos);
    CHECK(out.find("goto") == std::string::npos);
    CHECK(out.find("L_") == std::string::npos);
}

void testStructurerRedundantElse() {
    // `if (!a1) return 0; else { a2 = a0 + 1; return a2; }` — both arms
    // are sealed regions ending at the virtual exit, so every path
    // terminates explicitly and the else is redundant. The statement-
    // bearing else arm defeats the ternary probe, exercising the
    // sealed-region if/else path in emitCond.
    using namespace dc;
    dc::ElfFile emptyElf;
    Function fn;
    fn.name = "f";
    fn.address = 0x1000;
    fn.entry = 0;
    BasicBlock b0;
    b0.id = 0; b0.start = 0x1000; b0.end = 0x1010;
    b0.term.kind = TermKind::CondJump;
    b0.term.cond = Expr::makeBin(BinOp::Eq, Expr::makeReg(rv::A1), Expr::makeImm(0));
    b0.term.target = 0x1020; b0.term.fallthrough = 0x1010;
    b0.succ = {2, 1};
    BasicBlock b1;
    b1.id = 1; b1.start = 0x1010; b1.end = 0x1020;
    b1.stmts.push_back(Stmt::makeAssign(rv::A2,
        Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0), Expr::makeImm(1))));
    b1.term.kind = TermKind::Return;
    b1.term.retVal = Expr::makeReg(rv::A2);
    b1.succ = {};
    BasicBlock b2;
    b2.id = 2; b2.start = 0x1020; b2.end = 0x1030;
    b2.term.kind = TermKind::Return;
    b2.term.retVal = Expr::makeImm(0);
    b2.succ = {};
    fn.blocks = {b0, b1, b2};

    const std::string out = emitFunction(fn, emptyElf);
    CHECK(out.find("return 0;") != std::string::npos);
    CHECK(out.find("a2 = a0 + 1") != std::string::npos);
    CHECK(out.find("} else") == std::string::npos);
}

void testStructurerCondChain() {
    // ConditionalJoin fixpoint: `if (a0 > 0 && a1 > 0 && a2 > 0) return 1;
    // return 0;` is a three-link guard chain — each inner guard's only
    // predecessor is the guard folded just before it. The merge loop must
    // accept chain predecessors (not just `cur`) so the whole chain
    // collapses into ONE flat condition instead of `if (a0 > 0 && a1 > 0)
    // { if (a2 > 0) ... }`.
    using namespace dc;
    dc::ElfFile emptyElf;
    Function fn;
    fn.name = "f";
    fn.address = 0x1000;
    fn.entry = 0;
    const auto guard = [&](int id, uint32_t addr, uint32_t reg,
                           uint32_t tAddr, uint32_t fAddr,
                           int tId, int fId) {
        BasicBlock b;
        b.id = id; b.start = addr; b.end = addr + 4;
        b.term.kind = TermKind::CondJump;
        b.term.cond = Expr::makeBin(BinOp::Gt, Expr::makeReg(reg), Expr::makeImm(0));
        b.term.target = tAddr; b.term.fallthrough = fAddr;
        b.succ = {tId, fId};
        return b;
    };
    auto b0 = guard(0, 0x1000, rv::A0, 0x1010, 0x1050, 1, 4);
    auto b1 = guard(1, 0x1010, rv::A1, 0x1020, 0x1050, 2, 4);
    auto b2 = guard(2, 0x1020, rv::A2, 0x1030, 0x1050, 3, 4);
    BasicBlock b3;
    b3.id = 3; b3.start = 0x1030; b3.end = 0x1040;
    b3.term.kind = TermKind::Return; b3.term.retVal = Expr::makeImm(1);
    b3.succ = {};
    BasicBlock b4;
    b4.id = 4; b4.start = 0x1050; b4.end = 0x1060;
    b4.term.kind = TermKind::Return; b4.term.retVal = Expr::makeImm(0);
    b4.succ = {};
    fn.blocks = {b0, b1, b2, b3, b4};

    const std::string out = emitFunction(fn, emptyElf);
    // Both && links folded into the single emitted condition (ternary or
    // if — either way exactly two && operators and no nested guard if).
    size_t first = out.find("&&");
    CHECK(first != std::string::npos);
    CHECK(out.find("&&", first + 1) != std::string::npos);
    CHECK(out.find("&&", out.find("&&", first + 1) + 1) == std::string::npos);
    CHECK(out.find("a0 > 0") != std::string::npos);
    CHECK(out.find("a1 > 0") != std::string::npos);
    CHECK(out.find("a2 > 0") != std::string::npos);
}

void testStructurerCondChainOutsidePred() {
    // Negative control for the chain predecessor relaxation: the second
    // guard (a2 > 0) is ALSO reachable from an unrelated block b4, so it is
    // not single-entry through the condition chain and must NOT merge —
    // exactly one && survives (the a0/a1 link); a2 stays a nested branch.
    using namespace dc;
    dc::ElfFile emptyElf;
    Function fn;
    fn.name = "f";
    fn.address = 0x1000;
    fn.entry = 0;
    const auto guard = [&](int id, uint32_t addr, uint32_t reg,
                           uint32_t tAddr, uint32_t fAddr,
                           int tId, int fId) {
        BasicBlock b;
        b.id = id; b.start = addr; b.end = addr + 4;
        b.term.kind = TermKind::CondJump;
        b.term.cond = Expr::makeBin(BinOp::Gt, Expr::makeReg(reg), Expr::makeImm(0));
        b.term.target = tAddr; b.term.fallthrough = fAddr;
        b.succ = {tId, fId};
        return b;
    };
    // b0: a0 > 0 -> b1 else -> b4; b1: a1 > 0 -> b2 else -> b4 (shared
    // false side so the first && merge fires); b4 jumps into b2, giving
    // the a2 guard an outside predecessor.
    auto b0 = guard(0, 0x1000, rv::A0, 0x1010, 0x1040, 1, 3);
    auto b1 = guard(1, 0x1010, rv::A1, 0x1020, 0x1040, 2, 3);
    auto b2 = guard(2, 0x1020, rv::A2, 0x1030, 0x1050, 4, 5);
    BasicBlock b3;
    b3.id = 3; b3.start = 0x1040; b3.end = 0x1048;
    b3.term.kind = TermKind::Jump; b3.term.target = 0x1020;
    b3.succ = {2};
    BasicBlock b4;
    b4.id = 4; b4.start = 0x1030; b4.end = 0x1040;
    b4.term.kind = TermKind::Return; b4.term.retVal = Expr::makeImm(1);
    b4.succ = {};
    BasicBlock b5;
    b5.id = 5; b5.start = 0x1050; b5.end = 0x1060;
    b5.term.kind = TermKind::Return; b5.term.retVal = Expr::makeImm(0);
    b5.succ = {};
    fn.blocks = {b0, b1, b2, b3, b4, b5};

    const std::string out = emitFunction(fn, emptyElf);
    // Exactly one && — the a2 guard must remain a nested branch (or a
    // goto), never folded into the flat condition.
    const size_t first = out.find("&&");
    CHECK(first != std::string::npos);
    CHECK(out.find("&&", first + 1) == std::string::npos);
    CHECK(out.find("a2 > 0") != std::string::npos);
}

namespace {

// Shared builders for the else-if flattening tests: `elseIfGuard` makes
// a statement-free CondJump block, `elseIfArm` a block assigning T0 and
// jumping to the join.
dc::BasicBlock elseIfGuard(int id, uint32_t addr, uint32_t reg,
                           uint32_t tAddr, uint32_t fAddr, int tId, int fId) {
    dc::BasicBlock b;
    b.id = id; b.start = addr; b.end = addr + 4;
    b.term.kind = dc::TermKind::CondJump;
    b.term.cond = dc::Expr::makeBin(dc::BinOp::Gt, dc::Expr::makeReg(reg),
                                    dc::Expr::makeImm(0));
    b.term.target = tAddr; b.term.fallthrough = fAddr;
    b.succ = {tId, fId};
    return b;
}

dc::BasicBlock elseIfArm(int id, uint32_t addr, int64_t v, uint32_t jAddr,
                         int jId) {
    dc::BasicBlock b;
    b.id = id; b.start = addr; b.end = addr + 8;
    b.stmts.push_back(dc::Stmt::makeAssign(dc::rv::T0, dc::Expr::makeImm(v)));
    b.term.kind = dc::TermKind::Jump; b.term.target = jAddr;
    b.succ = {jId};
    return b;
}

dc::BasicBlock elseIfRet(int id, uint32_t addr) {
    dc::BasicBlock b;
    b.id = id; b.start = addr; b.end = addr + 4;
    b.term.kind = dc::TermKind::Return;
    b.succ = {};
    return b;
}

}  // namespace

void testStructurerElseIf() {
    // Else-if flattening: an else arm that is a lone `if` statement
    // prints `} else if (...)` instead of `} else { if (...) ... }`.
    // CFG: if (a0>0) t0=1 else if (a1>0) t0=2 else t0=3; join returns.
    using namespace dc;
    dc::ElfFile emptyElf;
    Function fn;
    fn.name = "f";
    fn.address = 0x1000;
    fn.entry = 0;
    auto b0 = elseIfGuard(0, 0x1000, rv::A0, 0x1010, 0x1020, 1, 2);
    auto b1 = elseIfArm(1, 0x1010, 1, 0x1050, 5);
    auto b2 = elseIfGuard(2, 0x1020, rv::A1, 0x1030, 0x1040, 3, 4);
    auto b3 = elseIfArm(3, 0x1030, 2, 0x1050, 5);
    auto b4 = elseIfArm(4, 0x1040, 3, 0x1050, 5);
    auto b5 = elseIfRet(5, 0x1050);
    fn.blocks = {b0, b1, b2, b3, b4, b5};

    const std::string out = emitFunction(fn, emptyElf);
    CHECK(out.find("} else if (a1 > 0) {") != std::string::npos);
    // The innermost else keeps its braces; exactly one else-if.
    CHECK(out.find("} else {") != std::string::npos);
    const size_t eii = out.find("} else if");
    CHECK(eii != std::string::npos);
    CHECK(out.find("} else if", eii + 1) == std::string::npos);
}

void testStructurerElseIfChain() {
    // A three-link else-if chain collapses recursively: each level's
    // else body is itself a lone (already flattened) if statement.
    // if (a0) t0=1 else if (a1) t0=2 else if (a2) t0=3 else t0=4.
    using namespace dc;
    dc::ElfFile emptyElf;
    Function fn;
    fn.name = "f";
    fn.address = 0x1000;
    fn.entry = 0;
    auto b0 = elseIfGuard(0, 0x1000, rv::A0, 0x1010, 0x1020, 1, 2);
    auto b1 = elseIfArm(1, 0x1010, 1, 0x1070, 7);
    auto b2 = elseIfGuard(2, 0x1020, rv::A1, 0x1030, 0x1040, 3, 4);
    auto b3 = elseIfArm(3, 0x1030, 2, 0x1070, 7);
    auto b4 = elseIfGuard(4, 0x1040, rv::A2, 0x1050, 0x1060, 5, 6);
    auto b5 = elseIfArm(5, 0x1050, 3, 0x1070, 7);
    auto b6 = elseIfArm(6, 0x1060, 4, 0x1070, 7);
    auto b7 = elseIfRet(7, 0x1070);
    fn.blocks = {b0, b1, b2, b3, b4, b5, b6, b7};

    const std::string out = emitFunction(fn, emptyElf);
    CHECK(out.find("} else if (a1 > 0) {") != std::string::npos);
    CHECK(out.find("} else if (a2 > 0) {") != std::string::npos);
    // Only the final else keeps braces.
    size_t elseIf = 0;
    int elseIfs = 0;
    while ((elseIf = out.find("} else if", elseIf)) != std::string::npos) {
        ++elseIfs;
        ++elseIf;
    }
    CHECK(elseIfs == 2);
    CHECK(out.find("} else {") != std::string::npos);
}

void testStructurerElseIfOutsidePred() {
    // Negative control: an unreachable block also jumps into the middle
    // of the else region (b3 has a second predecessor), so the else arm
    // is not single-entry — flattening would strand that edge's label
    // at the `} else if` seam. The nested `} else { if ... }` must stay.
    using namespace dc;
    dc::ElfFile emptyElf;
    Function fn;
    fn.name = "f";
    fn.address = 0x1000;
    fn.entry = 0;
    auto b0 = elseIfGuard(0, 0x1000, rv::A0, 0x1010, 0x1020, 1, 2);
    auto b1 = elseIfArm(1, 0x1010, 1, 0x1050, 5);
    auto b2 = elseIfGuard(2, 0x1020, rv::A1, 0x1030, 0x1040, 3, 4);
    auto b3 = elseIfArm(3, 0x1030, 2, 0x1050, 5);
    auto b4 = elseIfArm(4, 0x1040, 3, 0x1050, 5);
    auto b5 = elseIfRet(5, 0x1050);
    // b6: unreachable extra predecessor of b3.
    BasicBlock b6;
    b6.id = 6; b6.start = 0x1060; b6.end = 0x1068;
    b6.stmts.push_back(Stmt::makeAssign(rv::T1, Expr::makeImm(9)));
    b6.term.kind = TermKind::Jump; b6.term.target = 0x1030;
    b6.succ = {3};
    fn.blocks = {b0, b1, b2, b3, b4, b5, b6};

    const std::string out = emitFunction(fn, emptyElf);
    CHECK(out.find("} else if") == std::string::npos);
    CHECK(out.find("} else {") != std::string::npos);
    CHECK(out.find("a1 > 0") != std::string::npos);
}

void testStructurerElseIfStmtPrefix() {
    // An else body that emits a statement BEFORE its if is not a lone
    // if statement — `} else t1 = 9; if (...)` would strand the
    // statement outside the else, so the braced form must remain.
    using namespace dc;
    dc::ElfFile emptyElf;
    Function fn;
    fn.name = "f";
    fn.address = 0x1000;
    fn.entry = 0;
    auto b0 = elseIfGuard(0, 0x1000, rv::A0, 0x1010, 0x1020, 1, 2);
    auto b1 = elseIfArm(1, 0x1010, 1, 0x1050, 5);
    // b2: statement then conditional — not flattenable.
    BasicBlock b2;
    b2.id = 2; b2.start = 0x1020; b2.end = 0x102c;
    b2.stmts.push_back(Stmt::makeAssign(rv::T1, Expr::makeImm(9)));
    b2.term.kind = TermKind::CondJump;
    b2.term.cond = Expr::makeBin(BinOp::Gt, Expr::makeReg(rv::A1),
                                 Expr::makeImm(0));
    b2.term.target = 0x1030; b2.term.fallthrough = 0x1040;
    b2.succ = {3, 4};
    auto b3 = elseIfArm(3, 0x1030, 2, 0x1050, 5);
    auto b4 = elseIfArm(4, 0x1040, 3, 0x1050, 5);
    auto b5 = elseIfRet(5, 0x1050);
    fn.blocks = {b0, b1, b2, b3, b4, b5};

    const std::string out = emitFunction(fn, emptyElf);
    CHECK(out.find("} else if") == std::string::npos);
    CHECK(out.find("} else {") != std::string::npos);
    CHECK(out.find("t1 = 9") != std::string::npos);
}

void testPtrObjAssignCast() {
    // `a0 = &str` where a0 recovers a pointer type: the Imm prints
    // `(intptr_t)(str_2000)` in value position, but assigning an integer
    // to a pointer-typed register is inconsistent — the assign/decl-init
    // sites recast it as `(uint8_t *)(str_2000)`. Call arguments to
    // pointer-typed parameters get the same treatment instead of the
    // double wrap `(uint8_t *)((intptr_t)(str_2000))`.
    // ELF layout: ehdr(52) | .text(16)@0x1000 | "hello\0"@0x2000 |
    // shstrtab | 3 shdrs — "hello" clears the 4-char string floor, so it
    // discovers as the str_2000 global.
    std::vector<uint8_t> bytes(104 + 3 * 40, 0);
    const auto put16 = [&](size_t off, uint16_t v) {
        bytes[off] = static_cast<uint8_t>(v);
        bytes[off + 1] = static_cast<uint8_t>(v >> 8);
    };
    const auto put32 = [&](size_t off, uint32_t v) {
        for (int i = 0; i < 4; ++i) bytes[off + i] = static_cast<uint8_t>(v >> (8 * i));
    };
    bytes[0] = 0x7f; bytes[1] = 'E'; bytes[2] = 'L'; bytes[3] = 'F';
    bytes[4] = 1; bytes[5] = 1; bytes[6] = 1;
    put16(16, 2); put16(18, 243); put32(20, 1);
    put32(24, 0x1000); put32(32, 104);
    put16(40, 52); put16(46, 40); put16(48, 3); put16(50, 2);
    put32(52 + 0, 0x00000013u); put32(52 + 4, 0x00000013u);
    put32(52 + 8, 0x00000013u); put32(52 + 12, 0x00000013u);
    const char* msg = "hello";
    for (int i = 0; i <= 5; ++i) bytes[68 + i] = static_cast<uint8_t>(msg[i]);
    const char* names = "\0.text\0.rodata\0.shstrtab\0";
    for (size_t i = 0; i < 25; ++i) bytes[76 + i] = static_cast<uint8_t>(names[i]);
    const auto shdr = [&](int i, uint32_t name, uint32_t type, uint32_t flags,
                          uint32_t addr, uint32_t off, uint32_t size) {
        const size_t p = 104 + static_cast<size_t>(i) * 40;
        put32(p + 0, name); put32(p + 4, type); put32(p + 8, flags);
        put32(p + 12, addr); put32(p + 16, off); put32(p + 20, size);
    };
    shdr(0, 1, 1, 6, 0x1000, 52, 16);
    shdr(1, 7, 1, 2, 0x2000, 68, 6);
    shdr(2, 15, 3, 0, 0, 76, 25);

    const char* path = "dc_test_ptrobj.elf";
    {
        std::ofstream out(path, std::ios::binary);
        out.write(reinterpret_cast<const char*>(bytes.data()),
                  static_cast<std::streamsize>(bytes.size()));
    }
    std::string error;
    auto elf = dc::ElfFile::load(path);
    std::remove(path);
    CHECK(elf.has_value());
    if (!elf) return;

    using namespace dc;
    Function fn;
    fn.name = "f";
    fn.address = 0x1000;
    fn.entry = 0;
    BasicBlock b;
    b.id = 0; b.start = 0x1000; b.end = 0x1008;
    // a0 = &str_2000; the byte deref makes a0 a uint8_t * local.
    b.stmts.push_back(Stmt::makeAssign(rv::A0, Expr::makeImm(0x2000)));
    b.stmts.push_back(Stmt::makeAssign(rv::T0,
        Expr::makeLoad(Expr::makeReg(rv::A0), 1, true)));
    b.term.kind = TermKind::Return;
    b.term.retVal = Expr::makeReg(rv::T0);
    fn.blocks.push_back(b);

    const std::string out = emitFunction(fn, *elf);
    // Base-address uses carry the discovered content as a comment.
    CHECK(out.find("str_2000 /* \"hello\" */") != std::string::npos);
    CHECK(out.find("(uint8_t *)(str_2000 /* \"hello\" */)") != std::string::npos);
    CHECK(out.find("(intptr_t)(str_2000") == std::string::npos);
}

void testStringUseAnnotation() {
    // Use-site annotation: an Imm naming a discovered string's base
    // address prints `str_<addr> /* "..." */`; a long string truncates at
    // 48 chars with an ellipsis; an interior address names the owning
    // string with a byte offset and no comment.
    // ELF layout: ehdr(52) | .text(16)@0x1000 | .rodata@0x2000
    //   "hello\0" + pad + 60*'a' + "\0" | shstrtab | 3 shdrs.
    std::vector<uint8_t> bytes(296, 0);
    const auto put16 = [&](size_t off, uint16_t v) {
        bytes[off] = static_cast<uint8_t>(v);
        bytes[off + 1] = static_cast<uint8_t>(v >> 8);
    };
    const auto put32 = [&](size_t off, uint32_t v) {
        for (int i = 0; i < 4; ++i) bytes[off + i] = static_cast<uint8_t>(v >> (8 * i));
    };
    bytes[0] = 0x7f; bytes[1] = 'E'; bytes[2] = 'L'; bytes[3] = 'F';
    bytes[4] = 1; bytes[5] = 1; bytes[6] = 1;
    put16(16, 2); put16(18, 243); put32(20, 1);
    put32(24, 0x1000); put32(32, 176);
    put16(40, 52); put16(46, 40); put16(48, 3); put16(50, 2);
    put32(52 + 0, 0x00000013u); put32(52 + 4, 0x00000013u);
    put32(52 + 8, 0x00000013u); put32(52 + 12, 0x00000013u);
    const char* msg = "hello";
    for (int i = 0; i <= 5; ++i) bytes[68 + i] = static_cast<uint8_t>(msg[i]);
    for (int i = 0; i < 60; ++i) bytes[84 + i] = static_cast<uint8_t>('a');
    bytes[144] = 0;
    const char* names = "\0.text\0.rodata\0.shstrtab\0";
    for (size_t i = 0; i < 25; ++i) bytes[148 + i] = static_cast<uint8_t>(names[i]);
    const auto shdr = [&](int i, uint32_t name, uint32_t type, uint32_t flags,
                          uint32_t addr, uint32_t off, uint32_t size) {
        const size_t p = 176 + static_cast<size_t>(i) * 40;
        put32(p + 0, name); put32(p + 4, type); put32(p + 8, flags);
        put32(p + 12, addr); put32(p + 16, off); put32(p + 20, size);
    };
    shdr(0, 1, 1, 6, 0x1000, 52, 16);
    shdr(1, 7, 1, 2, 0x2000, 68, 77);   // covers 0x2000..0x204C
    shdr(2, 15, 3, 0, 0, 148, 25);

    const char* path = "dc_test_strcomment.elf";
    {
        std::ofstream out(path, std::ios::binary);
        out.write(reinterpret_cast<const char*>(bytes.data()),
                  static_cast<std::streamsize>(bytes.size()));
    }
    std::string error;
    auto elf = dc::ElfFile::load(path);
    std::remove(path);
    CHECK(elf.has_value());
    if (!elf) return;

    using namespace dc;
    Function fn;
    fn.name = "f";
    fn.address = 0x1000;
    fn.entry = 0;
    BasicBlock b;
    b.id = 0; b.start = 0x1000; b.end = 0x1010;
    b.stmts.push_back(Stmt::makeAssign(rv::A0, Expr::makeImm(0x2000)));
    b.stmts.push_back(Stmt::makeAssign(rv::T0, Expr::makeImm(0x2010)));
    b.stmts.push_back(Stmt::makeAssign(rv::T1, Expr::makeImm(0x2001)));
    b.term.kind = TermKind::Return;
    b.term.retVal = Expr::makeReg(rv::T1);
    fn.blocks.push_back(b);

    const std::string out = emitFunction(fn, *elf);
    // Exact base address: content annotated.
    CHECK(out.find("str_2000 /* \"hello\" */") != std::string::npos);
    // 60-char string: truncated to 48 chars + ellipsis.
    const std::string expectLong =
        "str_2010 /* \"" + std::string(48, 'a') + "...\" */";
    CHECK(out.find(expectLong) != std::string::npos);
    CHECK(out.find(std::string(49, 'a')) == std::string::npos);
    // Interior address 0x2001: owning string + byte offset, no comment.
    CHECK(out.find("str_2000 + 1") != std::string::npos);
    CHECK(out.find("str_2001") == std::string::npos);
    // Exactly one annotated use of str_2000 (the interior use is bare).
    size_t annotated = 0, bare = 0, pos = 0;
    while ((pos = out.find("str_2000", pos)) != std::string::npos) {
        if (out.compare(pos, 11, "str_2000 /*") == 0) ++annotated; else ++bare;
        pos += 7;
    }
    CHECK(annotated == 1);
    CHECK(bare == 1);
}

void testStringLiteralReturnType() {
    // `return "hi"` folds to an Imm retVal that bypasses a0's register
    // typing; the signature must still be a pointer type. Requires a real
    // ElfFile — the literal check scans rodata for the NUL-terminated run.
    // ELF layout: ehdr(52) | .text(16)@0x1000 | "hi\0"@0x2000 | shstrtab | 3 shdrs
    std::vector<uint8_t> bytes(104 + 3 * 40, 0);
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
    put32(24, 0x1000);          // entry
    put32(32, 104);             // shoff
    put16(40, 52);              // ehsize
    put16(46, 40);              // shentsize
    put16(48, 3);               // shnum
    put16(50, 2);               // shstrndx
    // .text @ file 52, vaddr 0x1000: lui a0,0x2 ; ret ; nop ; nop
    put32(52 + 0, 0x00002537u);  // lui a0, 0x2  -> a0 = 0x2000
    put32(52 + 4, 0x00008067u);  // ret
    put32(52 + 8, 0x00000013u);  // nop
    put32(52 + 12, 0x00000013u);
    // .rodata @ file 68, vaddr 0x2000: "hi\0" (below the 4-char discovery
    // floor, so it prints as a literal, not a str_ global)
    bytes[68] = 'h'; bytes[69] = 'i'; bytes[70] = 0;
    const char* names = "\0.text\0.rodata\0.shstrtab\0";
    for (size_t i = 0; i < 25; ++i) bytes[76 + i] = static_cast<uint8_t>(names[i]);
    const auto shdr = [&](int i, uint32_t name, uint32_t type, uint32_t flags,
                          uint32_t addr, uint32_t off, uint32_t size) {
        const size_t p = 104 + static_cast<size_t>(i) * 40;
        put32(p + 0, name); put32(p + 4, type); put32(p + 8, flags);
        put32(p + 12, addr); put32(p + 16, off); put32(p + 20, size);
    };
    shdr(0, 1, 1, 6, 0x1000, 52, 16);    // .text PROGBITS ALLOC|EXEC
    shdr(1, 7, 1, 2, 0x2000, 68, 3);     // .rodata PROGBITS ALLOC
    shdr(2, 15, 3, 0, 0, 76, 25);        // .shstrtab STRTAB

    const char* path = "dc_test_strlit.elf";
    {
        std::ofstream out(path, std::ios::binary);
        out.write(reinterpret_cast<const char*>(bytes.data()),
                  static_cast<std::streamsize>(bytes.size()));
    }
    std::string error;
    auto elf = dc::ElfFile::load(path);
    std::remove(path);
    CHECK(elf.has_value());
    if (!elf) return;

    dc::ElfSymbol sym;
    sym.name = "f";
    sym.value = 0x1000;
    sym.size = 16;
    auto fn = dc::buildFunction(*elf, sym);
    CHECK(fn.has_value());
    if (!fn) return;
    dc::simplifyFunction(*fn);  // main.cpp pipeline step before emit

    const std::string out = emitFunction(*fn, *elf);
    CHECK(out.find("uint8_t * f(void)") != std::string::npos);
    CHECK(out.find("return \"hi\"") != std::string::npos);
}

// ---- DWARF debug-info parsing --------------------------------------------

namespace {

struct DwarfBuf {
    std::vector<uint8_t> b;
    void u8(uint8_t v) { b.push_back(v); }
    void u16(uint16_t v) { u8(static_cast<uint8_t>(v)); u8(static_cast<uint8_t>(v >> 8)); }
    void u32(uint32_t v) {
        for (int i = 0; i < 4; ++i) u8(static_cast<uint8_t>(v >> (8 * i)));
    }
    void uleb(uint64_t v) {
        do {
            uint8_t x = static_cast<uint8_t>(v & 0x7f);
            v >>= 7;
            if (v) x |= 0x80;
            u8(x);
        } while (v);
    }
    size_t tell() const { return b.size(); }
    void patch32(size_t at, uint32_t v) {
        for (int i = 0; i < 4; ++i) b[at + i] = static_cast<uint8_t>(v >> (8 * i));
    }
};

void abbrevPair(DwarfBuf& b, uint64_t attr, uint64_t form) {
    b.uleb(attr);
    b.uleb(form);
}

// .debug_abbrev: CU(1), subprogram-with-type(2), param(3), base_type(4),
// pointer_type(5), void subprogram(6).
std::vector<uint8_t> makeAbbrevSec() {
    DwarfBuf b;
    b.uleb(1); b.uleb(0x11); b.u8(1);              // compile_unit, children
    abbrevPair(b, 0x03, 0x0e); abbrevPair(b, 0x11, 0x01);  // name strp, low_pc addr
    abbrevPair(b, 0x10, 0x17);                     // stmt_list sec_offset
    abbrevPair(b, 0, 0);
    b.uleb(2); b.uleb(0x2e); b.u8(1);              // subprogram, children
    abbrevPair(b, 0x03, 0x0e); abbrevPair(b, 0x11, 0x01);
    abbrevPair(b, 0x12, 0x06); abbrevPair(b, 0x49, 0x13);  // high_pc data4, type ref4
    abbrevPair(b, 0x3a, 0x0b); abbrevPair(b, 0x3b, 0x0b);  // decl_file, decl_line data1
    abbrevPair(b, 0, 0);
    b.uleb(3); b.uleb(0x05); b.u8(0);              // formal_parameter
    abbrevPair(b, 0x03, 0x0e); abbrevPair(b, 0x49, 0x13);
    abbrevPair(b, 0x02, 0x18);                     // location exprloc
    abbrevPair(b, 0, 0);
    b.uleb(4); b.uleb(0x24); b.u8(0);              // base_type
    abbrevPair(b, 0x03, 0x0e); abbrevPair(b, 0x0b, 0x0b); abbrevPair(b, 0x3e, 0x0b);
    abbrevPair(b, 0, 0);
    b.uleb(5); b.uleb(0x0f); b.u8(0);              // pointer_type
    abbrevPair(b, 0x49, 0x13);
    abbrevPair(b, 0, 0);
    b.uleb(6); b.uleb(0x2e); b.u8(0);              // subprogram, no type -> void
    abbrevPair(b, 0x03, 0x0e); abbrevPair(b, 0x11, 0x01);
    abbrevPair(b, 0, 0);
    b.uleb(7); b.uleb(0x13); b.u8(1);              // structure_type, children
    abbrevPair(b, 0x03, 0x0e); abbrevPair(b, 0x0b, 0x0b);  // name, byte_size
    abbrevPair(b, 0, 0);
    b.uleb(8); b.uleb(0x0d); b.u8(0);              // member
    abbrevPair(b, 0x03, 0x0e); abbrevPair(b, 0x38, 0x0b);  // name, member loc
    abbrevPair(b, 0x49, 0x13);                     // type ref4
    abbrevPair(b, 0, 0);
    b.uleb(9); b.uleb(0x34); b.u8(0);              // variable
    abbrevPair(b, 0x03, 0x0e); abbrevPair(b, 0x49, 0x13);
    abbrevPair(b, 0x02, 0x18);                     // location exprloc
    abbrevPair(b, 0, 0);
    b.uleb(10); b.uleb(0x34); b.u8(0);             // variable
    abbrevPair(b, 0x03, 0x0e); abbrevPair(b, 0x49, 0x13);
    abbrevPair(b, 0x02, 0x17);                     // location sec_offset
    abbrevPair(b, 0, 0);
    b.uleb(0);
    return b.b;
}

// .debug_str: "test.c\0int\0unsigned char\0greet\0who\0noop\0".
struct StrSec {
    std::vector<uint8_t> b;
    uint32_t testC = 0, intT = 0, ucharT = 0, greet = 0, who = 0, noop = 0;
    uint32_t point = 0, x = 0, y = 0, sum2 = 0, p = 0, k = 0, total = 0;
    uint32_t spilled = 0;
    StrSec() {
        auto add = [&](const char* s) {
            const uint32_t off = static_cast<uint32_t>(b.size());
            for (const char* p = s; *p; ++p) b.push_back(static_cast<uint8_t>(*p));
            b.push_back(0);
            return off;
        };
        testC = add("test.c"); intT = add("int"); ucharT = add("unsigned char");
        greet = add("greet"); who = add("who"); noop = add("noop");
        point = add("point"); x = add("x"); y = add("y");
        sum2 = add("sum2"); p = add("p"); k = add("k");
        total = add("total"); spilled = add("spilled");
    }
};

// One CU holding: base int/uchar, uchar*, greet(who:int)->uchar*,
// noop()->void. `version` selects the DWARF4 vs DWARF5 header layout.
// DIE offsets (and ref4 targets) are CU-relative including the header.
std::vector<uint8_t> makeInfoSec(uint16_t version, const StrSec& ss) {
    DwarfBuf b;
    const size_t lenAt = b.tell();
    b.u32(0);                                     // unit_length (patched)
    b.u16(version);
    if (version >= 5) {
        b.u8(1);                                  // DW_UT_compile
        b.u8(4);                                  // addr size
        b.u32(0);                                 // abbrev offset
    } else {
        b.u32(0);                                 // abbrev offset
        b.u8(4);                                  // addr size
    }
    b.uleb(1); b.u32(ss.testC); b.u32(0x1000); b.u32(0);  // CU: name, low_pc, stmt_list
    const size_t intDie = b.tell();
    b.uleb(4); b.u32(ss.intT); b.u8(4); b.u8(5);  // int: size 4, signed
    const size_t ucharDie = b.tell();
    b.uleb(4); b.u32(ss.ucharT); b.u8(1); b.u8(8);// unsigned char
    const size_t ptrDie = b.tell();
    b.uleb(5);
    const size_t ptrRef = b.tell();
    b.u32(0);                                   // uchar* (patch ref)
    const size_t pointDie = b.tell();
    b.uleb(7); b.u32(ss.point); b.u8(8);         // struct point { int x, y }
    b.uleb(8); b.u32(ss.x); b.u8(0);             // member x @ 0
    const size_t xTy = b.tell();
    b.u32(0);                                   // (patch ref -> int)
    b.uleb(8); b.u32(ss.y); b.u8(4);             // member y @ 4
    const size_t yTy = b.tell();
    b.u32(0);                                   // (patch ref -> int)
    b.u8(0);                                    // end point's children
    const size_t pointPtrDie = b.tell();
    b.uleb(5);
    const size_t pointPtrRef = b.tell();
    b.u32(0);                                   // point* (patch ref)
    b.uleb(2); b.u32(ss.greet); b.u32(0x2000); b.u32(0x20);
    const size_t greetTy = b.tell();
    b.u32(0);                                     // ret type (patch ref)
    b.u8(1); b.u8(7);                             // decl_file 1, decl_line 7
    b.uleb(3); b.u32(ss.who);                     // param who
    const size_t whoTy = b.tell();
    b.u32(0);                                     // param type (patch ref)
    b.uleb(2); b.u8(0x91); b.u8(0x64);            // loc: fbreg -28
    b.uleb(9); b.u32(ss.total);                   // var total: int
    b.u32(static_cast<uint32_t>(intDie));
    b.uleb(2); b.u8(0x91); b.u8(0x6c);            // loc: fbreg -20
    b.uleb(10); b.u32(ss.spilled);                // var spilled: loclist
    b.u32(static_cast<uint32_t>(intDie));
    b.u32(0xc);                                   // loc: .debug_loclists+0xc
    b.u8(0);                                      // end greet's children
    b.uleb(2); b.u32(ss.sum2); b.u32(0x4000); b.u32(0x10);
    const size_t sum2Ty = b.tell();
    b.u32(0);                                     // ret type -> int
    b.u8(1); b.u8(12);                            // decl_file 1, decl_line 12
    b.uleb(3); b.u32(ss.p);                       // param p: point*
    const size_t pTy = b.tell();
    b.u32(0);                                     // (patch ref)
    b.uleb(2); b.u8(0x91); b.u8(0x5c);            // loc: fbreg -36
    b.uleb(3); b.u32(ss.k);                       // param k: int
    const size_t kTy = b.tell();
    b.u32(0);                                     // (patch ref)
    b.uleb(2); b.u8(0x91); b.u8(0x58);            // loc: fbreg -40
    b.u8(0);                                      // end sum2's children
    b.uleb(6); b.u32(ss.noop); b.u32(0x3000);     // noop: void, no children
    b.u8(0);                                      // end CU's children
    b.patch32(lenAt, static_cast<uint32_t>(b.tell() - lenAt - 4));
    b.patch32(ptrRef, static_cast<uint32_t>(ucharDie));
    b.patch32(pointPtrRef, static_cast<uint32_t>(pointDie));
    b.patch32(xTy, static_cast<uint32_t>(intDie));
    b.patch32(yTy, static_cast<uint32_t>(intDie));
    b.patch32(greetTy, static_cast<uint32_t>(ptrDie));
    b.patch32(whoTy, static_cast<uint32_t>(intDie));
    b.patch32(sum2Ty, static_cast<uint32_t>(intDie));
    b.patch32(pTy, static_cast<uint32_t>(pointPtrDie));
    b.patch32(kTy, static_cast<uint32_t>(intDie));
    return b.b;
}

void checkDwarfResult(const dc::DwarfInfo& info) {
    CHECK(info.ok);
    CHECK(info.funcs.size() == 3);
    const auto gi = info.funcs.find(0x2000);
    CHECK(gi != info.funcs.end());
    if (gi == info.funcs.end()) return;
    const dc::DwarfFunc& g = gi->second;
    CHECK(g.hasRetType);
    CHECK(g.retType == "uint8_t *");
    CHECK(!g.returnsVoid);
    CHECK(g.paramsComplete);
    CHECK(g.params.size() == 1);
    if (!g.params.empty()) {
        CHECK(g.params[0].name == "who");
        CHECK(g.params[0].type == "int32_t");
    }
    // greet's locals: `who` param home slot (fbreg -28), `total` variable
    // (fbreg -20), `spilled` loclist variable (fbreg -24 from the first
    // .debug_loclists entry; its second entry is a sub-90% reg11 range and
    // must not produce a register slot).
    CHECK(g.locals.size() == 3);
    if (g.locals.size() == 3) {
        CHECK(g.locals[0].name == "who");
        CHECK(g.locals[0].isParam);
        CHECK(g.locals[0].paramIndex == 0);
        CHECK(g.locals[0].fbreg == -28);
        CHECK(g.locals[0].type == "int32_t");
        CHECK(g.locals[0].width == 4);
        CHECK(g.locals[1].name == "total");
        CHECK(!g.locals[1].isParam);
        CHECK(g.locals[1].fbreg == -20);
        CHECK(g.locals[1].width == 4);
        CHECK(g.locals[2].name == "spilled");
        CHECK(!g.locals[2].isParam);
        CHECK(g.locals[2].fbreg == -24);
        CHECK(g.locals[2].width == 4);
        CHECK(g.locals[2].reg == -1);
    }
    CHECK(g.srcFile == "test.c");
    CHECK(g.srcLine == 7);
    // Line-program rows clipped to greet's [0x2000,0x2020): three copy rows
    // plus the end_sequence row at the final address.
    CHECK(g.lines.size() == 4);
    if (g.lines.size() == 4) {
        CHECK(g.lines[0].addr == 0x2000 && g.lines[0].file == "test.c" &&
              g.lines[0].line == 5);
        CHECK(g.lines[1].addr == 0x2008 && g.lines[1].line == 9);
        CHECK(g.lines[2].addr == 0x2010 && g.lines[2].line == 12);
        CHECK(g.lines[3].addr == 0x2010 && g.lines[3].line == 12);
    }
    const auto ni = info.funcs.find(0x3000);
    CHECK(ni != info.funcs.end());
    if (ni == info.funcs.end()) return;
    CHECK(ni->second.returnsVoid);
    CHECK(ni->second.srcFile.empty());
    CHECK(!ni->second.hasRetType);
    CHECK(ni->second.paramsComplete);
    CHECK(ni->second.params.empty());
    // sum2(struct point *p, int k): param 0 carries the aggregate layout.
    const auto si = info.funcs.find(0x4000);
    CHECK(si != info.funcs.end());
    if (si == info.funcs.end()) return;
    const dc::DwarfFunc& s = si->second;
    CHECK(s.paramsComplete);
    CHECK(s.params.size() == 2);
    if (s.params.size() != 2) return;
    CHECK(s.params[0].type == "int32_t *");
    CHECK(s.params[0].structName == "point");
    CHECK(s.params[0].structMembers.size() == 2);
    if (s.params[0].structMembers.size() == 2) {
        CHECK(s.params[0].structMembers[0].name == "x");
        CHECK(s.params[0].structMembers[0].offset == 0);
        CHECK(s.params[0].structMembers[0].width == 4);
        CHECK(s.params[0].structMembers[1].name == "y");
        CHECK(s.params[0].structMembers[1].offset == 4);
        CHECK(s.params[0].structMembers[1].width == 4);
    }
    CHECK(s.params[1].name == "k");
    CHECK(s.params[1].type == "int32_t");
    CHECK(s.params[1].structName.empty());
    CHECK(s.srcFile == "test.c");
    CHECK(s.srcLine == 12);
    // sum2's locals are the two param home slots.
    CHECK(s.locals.size() == 2);
    if (s.locals.size() == 2) {
        CHECK(s.locals[0].name == "p");
        CHECK(s.locals[0].isParam);
        CHECK(s.locals[0].fbreg == -36);
        CHECK(s.locals[0].type == "int32_t *");
        CHECK(s.locals[1].name == "k");
        CHECK(s.locals[1].fbreg == -40);
    }
}

}  // namespace

// .debug_line (DWARF5): two file entries so decl_file=1 resolves to "test.c".
std::vector<uint8_t> makeLineSec() {
    DwarfBuf b;
    const size_t lenAt = b.tell();
    b.u32(0);                                     // unit_length (patched)
    b.u16(5);                                     // version
    b.u8(4); b.u8(0);                             // addr size, seg size
    const size_t hdrLenAt = b.tell();
    b.u32(0);                                     // header_length (patched)
    b.u8(1); b.u8(1); b.u8(1);                    // min_inst, max_ops, default_is_stmt
    b.u8(0xfb); b.u8(14);                         // line_base, line_range
    b.u8(13);                                     // opcode_base
    for (int i = 0; i < 12; ++i) b.u8(0);          // std_opcode_lengths
    b.u8(0);                                      // directory_entry_format_count
    b.uleb(0);                                    // directories_count
    b.u8(2);                                      // file_name_entry_format_count
    b.uleb(0x1); b.uleb(0x08);                    // (path, string)
    b.uleb(0x2); b.uleb(0x0f);                    // (directory_index, udata)
    b.uleb(2);                                    // file_names_count
    for (const char* f : {"dummy.c", "test.c"}) { // file 0, file 1
        for (const char* p = f; *p; ++p) b.u8(*p);
        b.u8(0);
        b.uleb(0);                                // directory_index
    }
    // header_length ends at the first program byte.
    const size_t progPos = b.tell();
    b.patch32(hdrLenAt, static_cast<uint32_t>(progPos - hdrLenAt - 4));
    // Line-number program: rows at 0x2000/0x2008/0x2010 (greet's range)
    // on lines 5/9/12 of file 1 ("test.c"), then end_sequence.
    b.u8(0); b.u8(5); b.u8(2);                    // ext: set_address
    b.u32(0x2000);
    b.u8(4); b.u8(1);                             // set_file 1
    b.u8(3); b.u8(4);                             // advance_line +4 (line 5)
    b.u8(1);                                      // copy -> row
    b.u8(2); b.u8(8);                             // advance_pc 8
    b.u8(3); b.u8(4);                             // advance_line +4 (line 9)
    b.u8(1);                                      // copy -> row
    b.u8(2); b.u8(8);                             // advance_pc 8
    b.u8(3); b.u8(3);                             // advance_line +3 (line 12)
    b.u8(1);                                      // copy -> row
    b.u8(0); b.u8(1); b.u8(1);                    // end_sequence
    b.patch32(lenAt, static_cast<uint32_t>(b.tell() - lenAt - 4));
    return b.b;
}

// .debug_loclists (DWARF5): one table whose entries start at offset 0xc.
// `spilled`'s loclist covers greet's range [0x2000,0x2020) with an fbreg
// slot at -24 (0x91 0x68) plus a register-only range that must NOT produce
// a slot (a1 coverage is far below the 90% bar).
std::vector<uint8_t> makeLoclistsSec() {
    DwarfBuf b;
    const size_t lenAt = b.tell();
    b.u32(0);                                     // unit_length (patched)
    b.u16(5);                                     // version
    b.u8(4); b.u8(0);                             // addr size, seg size
    b.u32(0);                                     // offset_entry_count
    // entry @ 0xc: DW_LLE_start_end, [0x2000,0x2010), expr fbreg -24
    b.u8(0x07); b.u32(0x2000); b.u32(0x2010);
    b.uleb(2); b.u8(0x91); b.u8(0x68);
    // entry: DW_LLE_start_end, [0x2010,0x2020), expr DW_OP_reg11 (a1)
    b.u8(0x07); b.u32(0x2010); b.u32(0x2020);
    b.uleb(1); b.u8(0x5b);
    b.u8(0x00);                                   // end_of_list
    b.patch32(lenAt, static_cast<uint32_t>(b.tell() - lenAt - 4));
    return b.b;
}

// .debug_loc (DWARF2-4): {begin,end,exprlen,expr} entries. Padded so the
// CU's loc offset 0xc lands on the first entry, mirroring makeLoclistsSec.
std::vector<uint8_t> makeLocSec() {
    DwarfBuf b;
    for (int i = 0; i < 12; ++i) b.u8(0);
    // [0x2000,0x2010) fbreg -24
    b.u32(0x2000); b.u32(0x2010); b.uleb(2); b.u8(0x91); b.u8(0x68);
    // [0x2010,0x2020) DW_OP_reg11 (a1)
    b.u32(0x2010); b.u32(0x2020); b.uleb(1); b.u8(0x5b);
    b.u32(0); b.u32(0);                        // end of list
    return b.b;
}

void testDwarfParse() {
    using namespace dc;
    const StrSec ss;
    const auto abbrev = makeAbbrevSec();
    const auto line = makeLineSec();
    const auto loclists = makeLoclistsSec();
    const auto loc = makeLocSec();
    {   // DWARF5 header
        const auto info = makeInfoSec(5, ss);
        const DwarfInfo di = parseDwarfSections(
            info, abbrev, ss.b, {}, line, loclists);
        checkDwarfResult(di);
    }
    {   // DWARF4 header (different field order) — reads .debug_loc, not
        // .debug_loclists, even when a loclists section is present.
        const auto info = makeInfoSec(4, ss);
        const DwarfInfo di = parseDwarfSections(
            info, abbrev, ss.b, {}, line, {}, {}, loc);
        checkDwarfResult(di);
        // And with only .debug_loclists present, a v4 CU gets no loclist
        // slots — only the two plain fbreg locals (who, total) survive.
        const DwarfInfo di2 = parseDwarfSections(
            info, abbrev, ss.b, {}, line, loclists);
        const auto it = di2.funcs.find(0x2000);
        CHECK(it != di2.funcs.end());
        if (it != di2.funcs.end()) {
            CHECK(it->second.locals.size() == 2);
            for (const auto& lv : it->second.locals)
                CHECK(lv.name != "spilled");
        }
    }
    {   // Missing sections -> not ok, no funcs.
        const DwarfInfo di = parseDwarfSections({}, {}, {}, {});
        CHECK(!di.ok);
        CHECK(di.funcs.empty());
    }
    {   // Truncated .debug_info -> abandoned CU, not ok.
        const auto info = makeInfoSec(5, ss);
        const DwarfInfo di = parseDwarfSections(
            std::span<const uint8_t>(info.data(), info.size() / 2),
            abbrev, ss.b, {});
        CHECK(di.funcs.empty());
    }
}

// Malformed/adversarial .debug_info handling: the reader must stay inside
// the unit bounds, cap form recursion, and never over-read on huge lengths.
void testDwarfMalformed() {
    using namespace dc;
    const StrSec ss;

    // Minimal abbrev table: CU, void subprogram, int base_type, array_type
    // with a subrange child, and a param carrying an exprloc location.
    DwarfBuf ab;
    ab.uleb(1); ab.uleb(0x11); ab.u8(1);                    // compile_unit
    abbrevPair(ab, 0x03, 0x0e); abbrevPair(ab, 0x11, 0x01); // name, low_pc
    abbrevPair(ab, 0, 0);
    ab.uleb(2); ab.uleb(0x2e); ab.u8(1);                    // subprogram, children
    abbrevPair(ab, 0x11, 0x01); abbrevPair(ab, 0x12, 0x06); // low_pc, high_pc
    abbrevPair(ab, 0, 0);
    ab.uleb(3); ab.uleb(0x24); ab.u8(0);                    // base_type
    abbrevPair(ab, 0x03, 0x0e); abbrevPair(ab, 0x0b, 0x0b);
    abbrevPair(ab, 0x3e, 0x0b);
    abbrevPair(ab, 0, 0);
    ab.uleb(4); ab.uleb(0x01); ab.u8(1);                    // array_type, children
    abbrevPair(ab, 0x49, 0x13);                             // type ref4
    abbrevPair(ab, 0, 0);
    ab.uleb(5); ab.uleb(0x21); ab.u8(0);                    // subrange_type
    abbrevPair(ab, 0, 0);
    ab.uleb(6); ab.uleb(0x05); ab.u8(0);                    // formal_parameter
    abbrevPair(ab, 0x03, 0x0e); abbrevPair(ab, 0x49, 0x13); // name, type ref4
    abbrevPair(ab, 0x02, 0x18);                             // location exprloc
    abbrevPair(ab, 0, 0);
    ab.uleb(0);
    const auto abbrevSec = ab.b;

    const auto cuHead = [&](DwarfBuf& b) {
        const size_t lenAt = b.tell();
        b.u32(0); b.u16(5); b.u8(1); b.u8(4); b.u32(0);      // DWARF5 CU head
        return lenAt;
    };

    {   // Array-typed parameter: element type comes from the array DIE's
        // own DW_AT_type, not its subrange child -> "int32_t *".
        DwarfBuf b;
        const size_t lenAt = cuHead(b);
        b.uleb(1); b.u32(ss.intT); b.u32(0x2000);            // CU DIE
        const size_t intDie = b.tell();
        b.uleb(3); b.u32(ss.intT); b.u8(4); b.u8(5);         // int
        const size_t arrDie = b.tell();
        b.uleb(4);
        const size_t arrRef = b.tell();
        b.u32(0);                                           // -> int (patch)
        b.uleb(5);                                          // subrange child
        b.u8(0);                                            // end array children
        b.uleb(2); b.u32(0x2000); b.u32(0x2010);            // subprogram
        b.uleb(6); b.u32(ss.who);
        const size_t whoTy = b.tell();
        b.u32(0);                                           // -> array (patch)
        b.uleb(2); b.u8(0x91); b.u8(0x60);                  // fbreg -32
        b.u8(0);                                            // end subprogram children
        b.u8(0);                                            // end CU children
        b.patch32(lenAt, static_cast<uint32_t>(b.tell() - lenAt - 4));
        b.patch32(arrRef, static_cast<uint32_t>(intDie));
        b.patch32(whoTy, static_cast<uint32_t>(arrDie));
        const DwarfInfo di = parseDwarfSections(b.b, abbrevSec, ss.b, {});
        CHECK(di.ok);
        const auto it = di.funcs.find(0x2000);
        CHECK(it != di.funcs.end());
        if (it != di.funcs.end()) {
            CHECK(it->second.params.size() == 1);
            if (it->second.params.size() == 1)
                CHECK(it->second.params[0].type == "int32_t *");
        }
    }

    {   // Huge exprloc length: ULEB says ~2^64 bytes, buffer has 4.
        // Must fail the attribute read and abandon the unit, not over-read.
        DwarfBuf b;
        const size_t lenAt = cuHead(b);
        b.uleb(1); b.u32(ss.intT); b.u32(0x2000);
        b.uleb(3); b.u32(ss.intT); b.u8(4); b.u8(5);
        b.uleb(2); b.u32(0x2000); b.u32(0x2010);
        b.uleb(6); b.u32(ss.who);
        b.u32(static_cast<uint32_t>(b.tell() - 4));          // bogus self ref ok
        // exprloc: maximal ULEB length then truncated payload.
        for (int i = 0; i < 9; ++i) b.u8(0xff);
        b.u8(0x01);
        b.u8(0x91); b.u8(0x60); b.u8(0); b.u8(0);
        b.patch32(lenAt, static_cast<uint32_t>(b.tell() - lenAt - 4));
        const DwarfInfo di = parseDwarfSections(b.b, abbrevSec, ss.b, {});
        CHECK(di.funcs.empty());  // malformed unit abandoned; no crash
    }

    {   // DW_FORM_indirect chains: shallow chains resolve; chains deeper
        // than the recursion cap abandon the unit without hanging.
        for (int depth : {3, 20}) {
            DwarfBuf ai;                                       // abbrev w/ indirect name
            ai.uleb(1); ai.uleb(0x11); ai.u8(0);               // CU, no children
            abbrevPair(ai, 0x03, 0x16);                        // name = indirect
            abbrevPair(ai, 0x11, 0x01);                        // low_pc addr
            abbrevPair(ai, 0, 0);
            ai.uleb(0);
            DwarfBuf b;
            const size_t lenAt = cuHead(b);
            b.uleb(1);
            for (int i = 0; i < depth; ++i) b.u8(0x16);        // indirect chain
            b.u8(0x0e);                                        // -> strp
            b.u32(ss.testC);
            b.u32(0x2000);
            b.u8(0);                                           // end CU children
            b.patch32(lenAt, static_cast<uint32_t>(b.tell() - lenAt - 4));
            const DwarfInfo di = parseDwarfSections(b.b, ai.b, ss.b, {});
            if (depth <= 8) CHECK(di.ok);
            else CHECK(di.funcs.empty());                      // cap hit -> unit dropped
        }
    }

    {   // unit_length cutting mid-DIE: reader must not cross unitEnd into
        // the trailing bytes; the truncated unit is abandoned.
        const auto good = makeInfoSec(5, ss);
        DwarfBuf b;
        const size_t lenAt = cuHead(b);
        b.uleb(1); b.u32(ss.testC); b.u32(0x2000);
        const size_t intDie = b.tell();
        b.uleb(3);                                            // base_type abbrev
        b.u32(ss.intT); b.u8(4);                              // name, size -- cut here
        // Patch unit_length to end inside the int DIE's attribute data.
        b.patch32(lenAt, static_cast<uint32_t>(intDie + 2 - (lenAt + 4)));
        // Trailing garbage that a missing unit bound would misparse as DIEs.
        for (int i = 0; i < 32; ++i) b.u8(0xff);
        const DwarfInfo di = parseDwarfSections(b.b, makeAbbrevSec(), ss.b, {});
        CHECK(di.funcs.empty());
        (void)good;
    }
    {   // .debug_line with line_range == 0: the special-opcode advance math
        // divides by line_range — the header must be rejected, not fault.
        const auto info = makeInfoSec(5, ss);
        DwarfBuf lb;
        const size_t llenAt = lb.tell();
        lb.u32(0);                                  // unit_length
        lb.u16(5); lb.u8(4); lb.u8(0);              // version, addr/seg size
        const size_t lhdrAt = lb.tell();
        lb.u32(0);                                  // header_length
        lb.u8(1); lb.u8(1); lb.u8(1);               // min, max_ops, is_stmt
        lb.u8(0xfb); lb.u8(0);                      // line_base, line_range=0
        lb.u8(13);                                  // opcode_base
        for (int i = 0; i < 12; ++i) lb.u8(0);
        lb.u8(0); lb.uleb(0);                       // dir formats, dirs
        lb.u8(0); lb.uleb(0);                       // file formats, files
        const size_t lprog = lb.tell();
        lb.patch32(lhdrAt, static_cast<uint32_t>(lprog - lhdrAt - 4));
        lb.u8(200);                                 // special opcode -> /0 pre-fix
        lb.patch32(llenAt, static_cast<uint32_t>(lb.tell() - llenAt - 4));
        const DwarfInfo di = parseDwarfSections(
            info, makeAbbrevSec(), ss.b, {}, lb.b, {});
        CHECK(!di.funcs.empty());  // funcs survive; only line info is lost
    }
}

// Split-DWARF tolerance + DW_OP_(GNU_)entry_value: a DW_UT_skeleton unit
// surfaces its DW_AT_dwo_name in dwoNames without producing functions;
// DW_OP_entry_value/DW_OP_GNU_entry_value location expressions evaluate
// with DwarfLocValue::entryValue set and are conservatively skipped as
// whole-function local slots (the location describes function entry, not
// the current PC); truncated entry_value payloads degrade to Unknown.
void testDwarfEntryValueAndSplit() {
    using namespace dc;
    const StrSec ss;

    // evalLocExpr: both spellings mark the result entryValue; oversized
    // length prefixes fail cleanly instead of over-reading.
    {
        const DwarfLocValue ev =
            evalLocExpr(std::vector<uint8_t>{0xa3, 0x02, 0x91, 0x64});
        CHECK(ev.kind == DwarfLocKind::FrameSlot && ev.offset == -28 &&
              ev.entryValue);
        const DwarfLocValue gev =
            evalLocExpr(std::vector<uint8_t>{0xf3, 0x01, 0x53});
        CHECK(gev.kind == DwarfLocKind::Register && gev.reg == 3 &&
              gev.entryValue);
        CHECK(evalLocExpr(std::vector<uint8_t>{0xa3, 0x7f, 0x53}).kind ==
              DwarfLocKind::Unknown);
        CHECK(evalLocExpr(std::vector<uint8_t>{0xf3}).kind ==
              DwarfLocKind::Unknown);
    }

    // Minimal abbrev: CU (children), subprogram (children, name/low_pc/
    // high_pc), int base_type, formal_parameter with exprloc location.
    DwarfBuf ab;
    ab.uleb(1); ab.uleb(0x11); ab.u8(1);                    // compile_unit
    abbrevPair(ab, 0x03, 0x0e); abbrevPair(ab, 0x11, 0x01); // name, low_pc
    abbrevPair(ab, 0, 0);
    ab.uleb(2); ab.uleb(0x2e); ab.u8(1);                    // subprogram
    abbrevPair(ab, 0x03, 0x0e); abbrevPair(ab, 0x11, 0x01);
    abbrevPair(ab, 0x12, 0x06);                             // high_pc data4
    abbrevPair(ab, 0, 0);
    ab.uleb(3); ab.uleb(0x24); ab.u8(0);                    // base_type
    abbrevPair(ab, 0x03, 0x0e); abbrevPair(ab, 0x0b, 0x0b);
    abbrevPair(ab, 0x3e, 0x0b);
    abbrevPair(ab, 0, 0);
    ab.uleb(4); ab.uleb(0x05); ab.u8(0);                    // formal_parameter
    abbrevPair(ab, 0x03, 0x0e); abbrevPair(ab, 0x49, 0x13); // name, type ref4
    abbrevPair(ab, 0x02, 0x18);                             // location exprloc
    abbrevPair(ab, 0, 0);
    ab.uleb(0);
    const auto abbrevSec = ab.b;

    {   // CU whose param `who` lives at DW_OP_entry_value(fbreg -28) and
        // param `x` at plain fbreg -32: the entry-value param must not
        // produce a whole-function local slot; the plain one must.
        DwarfBuf b;
        const size_t lenAt = b.tell();
        b.u32(0); b.u16(5); b.u8(1); b.u8(4); b.u32(0);      // DWARF5 CU head
        b.uleb(1); b.u32(ss.testC); b.u32(0x1000);           // CU DIE
        const size_t intDie = b.tell();
        b.uleb(3); b.u32(ss.intT); b.u8(4); b.u8(5);         // int
        b.uleb(2); b.u32(ss.greet); b.u32(0x2000); b.u32(0x20);  // subprogram
        b.uleb(4); b.u32(ss.who);
        const size_t whoTy = b.tell();
        b.u32(0);                                           // -> int (patch)
        b.uleb(4);                                          // exprloc len
        b.u8(0xa3); b.u8(0x02); b.u8(0x91); b.u8(0x64);      // entry_value(fbreg -28)
        b.uleb(4); b.u32(ss.x);
        const size_t xTy = b.tell();
        b.u32(0);                                           // -> int (patch)
        b.uleb(2); b.u8(0x91); b.u8(0x60);                  // fbreg -32
        b.u8(0);                                            // end subprogram children
        b.u8(0);                                            // end CU children
        b.patch32(lenAt, static_cast<uint32_t>(b.tell() - lenAt - 4));
        b.patch32(whoTy, static_cast<uint32_t>(intDie));
        b.patch32(xTy, static_cast<uint32_t>(intDie));
        const DwarfInfo di = parseDwarfSections(b.b, abbrevSec, ss.b, {});
        CHECK(di.ok);
        const auto it = di.funcs.find(0x2000);
        CHECK(it != di.funcs.end());
        if (it != di.funcs.end()) {
            CHECK(it->second.params.size() == 2);
            CHECK(it->second.locals.size() == 1);
            if (it->second.locals.size() == 1) {
                CHECK(it->second.locals[0].name == "x");
                CHECK(it->second.locals[0].isParam);
                CHECK(it->second.locals[0].paramIndex == 1);
                CHECK(it->second.locals[0].fbreg == -32);
            }
        }
    }

    // DWARF5 skeleton CU (DW_UT_skeleton = 4): DW_AT_dwo_name is
    // collected; skeleton DIEs carry no addresses so nothing is harvested.
    {
        DwarfBuf sab;
        sab.uleb(1); sab.uleb(0x11); sab.u8(0);             // compile_unit
        abbrevPair(sab, 0x03, 0x0e);                        // name strp
        abbrevPair(sab, 0x76, 0x0e);                        // dwo_name strp
        abbrevPair(sab, 0, 0);
        sab.uleb(0);
        const auto sabSec = sab.b;
        DwarfBuf strs;
        const auto addStr = [&strs](const char* s) {
            const uint32_t off = static_cast<uint32_t>(strs.tell());
            for (const char* p = s; *p; ++p)
                strs.u8(static_cast<uint8_t>(*p));
            strs.u8(0);
            return off;
        };
        const uint32_t cuName = addStr("cu.c");
        const uint32_t dwoName = addStr("cu.dwo");
        DwarfBuf si;
        const size_t slenAt = si.tell();
        si.u32(0); si.u16(5); si.u8(4); si.u8(4); si.u32(0);  // unit_type=skeleton
        si.uleb(1); si.u32(cuName); si.u32(dwoName);
        si.patch32(slenAt, static_cast<uint32_t>(si.tell() - slenAt - 4));
        const DwarfInfo di =
            parseDwarfSections(si.b, sabSec, strs.b, {});
        CHECK(di.dwoNames.size() == 1);
        if (!di.dwoNames.empty()) CHECK(di.dwoNames[0] == "cu.dwo");
        CHECK(di.funcs.empty());
        CHECK(di.inlineSites.empty());
    }

    // DWARF4 GNU split skeleton: no unit_type field; DW_AT_GNU_dwo_name
    // (0x2130) carries the companion file name instead.
    {
        DwarfBuf gab;
        gab.uleb(1); gab.uleb(0x11); gab.u8(0);             // compile_unit
        abbrevPair(gab, 0x03, 0x0e);                        // name strp
        abbrevPair(gab, 0x2130, 0x0e);                      // GNU_dwo_name strp
        abbrevPair(gab, 0, 0);
        gab.uleb(0);
        const auto gabSec = gab.b;
        DwarfBuf strs;
        const auto addStr = [&strs](const char* s) {
            const uint32_t off = static_cast<uint32_t>(strs.tell());
            for (const char* p = s; *p; ++p)
                strs.u8(static_cast<uint8_t>(*p));
            strs.u8(0);
            return off;
        };
        const uint32_t cuName = addStr("old.c");
        const uint32_t dwoName = addStr("old.dwo");
        DwarfBuf gi;
        const size_t glenAt = gi.tell();
        gi.u32(0); gi.u16(4); gi.u32(0); gi.u8(4);           // DWARF4 CU head
        gi.uleb(1); gi.u32(cuName); gi.u32(dwoName);
        gi.patch32(glenAt, static_cast<uint32_t>(gi.tell() - glenAt - 4));
        const DwarfInfo di =
            parseDwarfSections(gi.b, gabSec, strs.b, {});
        CHECK(di.dwoNames.size() == 1);
        if (!di.dwoNames.empty()) CHECK(di.dwoNames[0] == "old.dwo");
        CHECK(di.funcs.empty());
    }
}

// .debug_cu_index/.debug_tu_index package indexes (DWARF5 v5 header and
// GNU DebugFission v2 header) plus end-to-end split-DWARF resolution: a
// skeleton CU's DW_AT_dwo_id signature keys the cu_index row whose INFO
// column windows the .debug_info.dwo contribution, and the supplied dwo
// section set parses as a second unit stream into the same DwarfInfo.
struct PkgIndexRow {
    uint64_t sig;
    std::vector<uint32_t> offs;    // per-column offsets (section order)
    std::vector<uint32_t> sizes;   // per-column sizes
};

// Emits a .debug_cu_index/.debug_tu_index section. `kinds` are the
// DW_SECT_* column ids (1 = info.dwo, 3 = abbrev.dwo); each row's sig is
// placed in hash slot `i` with a 1-based row index. `slotCount` of 0
// picks the smallest power of two >= row count (producers' convention).
std::vector<uint8_t> makePkgIndex(uint32_t version,
                                  const std::vector<uint32_t>& kinds,
                                  const std::vector<PkgIndexRow>& rows,
                                  uint32_t slotCount = 0) {
    DwarfBuf b;
    if (version == 2) {
        b.u32(2);                                   // GNU fission version
    } else {
        b.u16(static_cast<uint16_t>(version));     // 5
        b.u16(0);                                   // padding
    }
    b.u32(static_cast<uint32_t>(kinds.size()));
    b.u32(static_cast<uint32_t>(rows.size()));
    uint32_t slots = slotCount;
    if (slots == 0) {
        slots = 1;
        while (slots < rows.size()) slots <<= 1;
    }
    b.u32(slots);
    for (uint32_t i = 0; i < slots; ++i)
        for (int k = 0; k < 8; ++k)
            b.u8(static_cast<uint8_t>((i < rows.size() ? rows[i].sig : 0) >>
                                      (8 * k)));
    for (uint32_t i = 0; i < slots; ++i) b.u32(i < rows.size() ? i + 1 : 0);
    for (uint32_t k : kinds) b.u32(k);
    for (const auto& row : rows)
        for (uint32_t c = 0; c < kinds.size(); ++c)
            b.u32(row.offs.empty() ? 0 : row.offs[c]);
    for (const auto& row : rows)
        for (uint32_t c = 0; c < kinds.size(); ++c)
            b.u32(row.sizes.empty() ? 0 : row.sizes[c]);
    return b.b;
}

void testDwarfPackage() {
    using namespace dc;
    const StrSec ss;

    // -- index parsing -------------------------------------------------
    const uint64_t sig = 0x0123456789abcdefull;
    const auto kinds = std::vector<uint32_t>{1, 3};  // INFO, ABBREV
    const auto cuIdx = makePkgIndex(
        5, kinds, {{sig, {0x40, 0x10}, {0x200, 0x40}}});
    const auto tuIdx = makePkgIndex(
        2, kinds, {{0x0fedcba987654321ull, {0x80, 0x20}, {0x100, 0x30}}});
    {
        // Only the index sections: nothing parses as DIEs but the tables
        // must decode and answer signature/offset lookups.
        const DwarfInfo di = parseDwarfSections(
            {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, cuIdx, tuIdx);
        CHECK(di.cuIndex.ok);
        CHECK(di.cuIndex.version == 5);
        CHECK(!di.cuIndex.isTu);
        CHECK(di.cuIndex.unitCount == 1);
        CHECK(di.cuIndex.units.size() == 1);
        const DwarfPkgUnit* u = di.cuIndex.find(sig);
        CHECK(u != nullptr);
        if (u) {
            CHECK(u->signature == sig);
            CHECK(u->sections.size() == 2);
            CHECK(u->sections[0].section == 1 && u->sections[0].offset == 0x40 &&
                  u->sections[0].size == 0x200);
            CHECK(u->sections[1].section == 3 && u->sections[1].offset == 0x10 &&
                  u->sections[1].size == 0x40);
        }
        CHECK(di.cuIndex.find(0xdeadbeef) == nullptr);
        CHECK(di.cuIndex.find(0) == nullptr);
        // Offset-window lookup: [0x40, 0x240) belongs to the row.
        CHECK(di.cuIndex.findByInfoOffset(0x40) == u);
        CHECK(di.cuIndex.findByInfoOffset(0x23f) == u);
        CHECK(di.cuIndex.findByInfoOffset(0x240) == nullptr);
        CHECK(di.cuIndex.findByInfoOffset(0) == nullptr);
        CHECK(di.tuIndex.ok);
        CHECK(di.tuIndex.isTu);
        CHECK(di.tuIndex.version == 2);
        const DwarfPkgUnit* tu = di.tuIndex.find(0x0fedcba987654321ull);
        CHECK(tu != nullptr);
        CHECK(di.tuIndex.findByInfoOffset(0x80) == tu);
        CHECK(di.tuIndex.findByInfoOffset(0x180) == nullptr);
    }
    {   // Malformed indexes are rejected, never misparsed.
        const auto trunc = std::vector<uint8_t>(cuIdx.begin(),
                                                 cuIdx.begin() + cuIdx.size() / 2);
        const auto badVer = makePkgIndex(3, kinds,
                                       {{sig, {0, 0}, {1, 1}}});
        const auto fewSlots = makePkgIndex(5, kinds,
                                         {{sig, {0, 0}, {1, 1}},
                                          {0x1111, {0, 0}, {1, 1}}},
                                         1);  // slot_count < unit_count
        auto badRow = makePkgIndex(5, kinds,
                                 {{sig, {0, 0}, {1, 1}}}, 2);
        badRow[32] = 0x09;  // indices[0] -> row 9 > unit_count: malformed
        const auto zeroSig = makePkgIndex(5, kinds,
                                        {{0, {0, 0}, {1, 1}}});
        const std::vector<uint8_t>* bads[] = {&trunc, &badVer, &fewSlots,
                                              &badRow, &zeroSig};
        for (const auto* bad : bads) {
            const DwarfInfo di = parseDwarfSections(
                {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, *bad, {});
            CHECK(!di.cuIndex.ok);
            CHECK(di.cuIndex.units.empty());
        }
        const DwarfInfo none = parseDwarfSections(
            {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {});
        CHECK(!none.cuIndex.ok && !none.tuIndex.ok);
    }

    // -- end-to-end: skeleton + .dwo stream + cu_index ------------------
    // Skeleton abbrev: CU DIE with name/dwo_name/dwo_id, no children.
    DwarfBuf sab;
    sab.uleb(1); sab.uleb(0x11); sab.u8(0);
    abbrevPair(sab, 0x03, 0x0e);   // name strp
    abbrevPair(sab, 0x76, 0x0e);   // dwo_name strp
    abbrevPair(sab, 0x75, 0x07);   // dwo_id data8
    abbrevPair(sab, 0, 0);
    sab.uleb(0);
    const auto sabSec = sab.b;

    // .dwo abbrev: CU (children, name/low_pc), void subprogram
    // (name/low_pc/high_pc).
    DwarfBuf dab;
    dab.uleb(1); dab.uleb(0x11); dab.u8(1);
    abbrevPair(dab, 0x03, 0x0e); abbrevPair(dab, 0x11, 0x01);
    abbrevPair(dab, 0, 0);
    dab.uleb(2); dab.uleb(0x2e); dab.u8(0);
    abbrevPair(dab, 0x03, 0x0e); abbrevPair(dab, 0x11, 0x01);
    abbrevPair(dab, 0x12, 0x06);
    abbrevPair(dab, 0, 0);
    dab.uleb(0);
    const auto dabSec = dab.b;

    const auto addStr = [](DwarfBuf& b, const char* s) {
        const uint32_t off = static_cast<uint32_t>(b.tell());
        for (const char* p = s; *p; ++p) b.u8(static_cast<uint8_t>(*p));
        b.u8(0);
        return off;
    };
    DwarfBuf sstr;
    const uint32_t cuName = addStr(sstr, "skel.c");
    const uint32_t dwoName = addStr(sstr, "cu.dwo");
    DwarfBuf dstr;
    const uint32_t dwoCuName = addStr(dstr, "dwo.c");
    const uint32_t funcName = addStr(dstr, "dwo_func");

    // Skeleton .debug_info (DWARF5 DW_UT_skeleton): dwo_name + dwo_id.
    DwarfBuf si;
    const size_t slenAt = si.tell();
    si.u32(0); si.u16(5); si.u8(4); si.u8(4); si.u32(0);
    si.uleb(1); si.u32(cuName); si.u32(dwoName);
    for (int i = 0; i < 8; ++i)
        si.u8(static_cast<uint8_t>(sig >> (8 * i)));
    si.patch32(slenAt, static_cast<uint32_t>(si.tell() - slenAt - 4));

    // .debug_info.dwo: one DW_UT_split_compile unit holding dwo_func.
    DwarfBuf di5;
    const size_t dlenAt = di5.tell();
    di5.u32(0); di5.u16(5); di5.u8(5); di5.u8(4); di5.u32(0);
    di5.uleb(1); di5.u32(dwoCuName); di5.u32(0x8000);
    di5.uleb(2); di5.u32(funcName); di5.u32(0x9000); di5.u32(0x20);
    di5.u8(0);                                   // end CU children
    di5.patch32(dlenAt, static_cast<uint32_t>(di5.tell() - dlenAt - 4));

    // cu_index row: signature -> [0, dwoInfo.size) in .debug_info.dwo,
    // [0, abbrev.size) in .debug_abbrev.dwo.
    const auto pkgIdx = makePkgIndex(
        5, kinds,
        {{sig, {0, 0},
              {static_cast<uint32_t>(di5.b.size()),
               static_cast<uint32_t>(dabSec.size())}}});

    const DwarfDwoSections dwo{di5.b, dabSec, dstr.b,
                               {}, {}, {}, {}, {}, {}, {}, {}, {}};
    {   // Full resolution: index + both streams.
        const DwarfInfo di = parseDwarfSections(
            si.b, sabSec, sstr.b, {}, {}, {}, {}, {}, {}, {}, {}, {},
            pkgIdx, {}, dwo);
        CHECK(di.ok);
        CHECK(di.funcs.count(0x9000) == 1);   // harvested from .dwo stream
        // CU -> stream back-pointers: the skeleton CU owns stream 0,
        // the in-image .dwo stream owns stream 1.
        {
            const auto dit = di.funcs.find(0x9000);
            CHECK(dit != di.funcs.end() && dit->second.streamId == 1);
            CHECK(di.cuStreamIds.size() == 2);
        }
        CHECK(di.dwoNames.size() == 1);
        if (!di.dwoNames.empty()) CHECK(di.dwoNames[0] == "cu.dwo");
        CHECK(di.dwoRefs.size() == 1);
        if (!di.dwoRefs.empty()) {
            CHECK(di.dwoRefs[0].name == "cu.dwo");
            CHECK(di.dwoRefs[0].signature == sig);
        }
        CHECK(di.cuIndex.ok);
        CHECK(di.dwoLinks.size() == 1);
        if (!di.dwoLinks.empty()) {
            CHECK(di.dwoLinks[0].name == "cu.dwo");
            CHECK(di.dwoLinks[0].signature == sig);
            CHECK(di.dwoLinks[0].infoOffset == 0);
            CHECK(di.dwoLinks[0].infoSize == di5.b.size());
        }
    }
    {   // No index: the .dwo stream still parses; no links are produced.
        const DwarfInfo di = parseDwarfSections(
            si.b, sabSec, sstr.b, {}, {}, {}, {}, {}, {}, {}, {}, {},
            {}, {}, dwo);
        CHECK(di.ok);
        CHECK(di.funcs.count(0x9000) == 1);
        CHECK(!di.cuIndex.ok);
        CHECK(di.dwoLinks.empty());
    }
    {   // Index but no dwo sections: tables decode, skeleton stays bare.
        const DwarfInfo di = parseDwarfSections(
            si.b, sabSec, sstr.b, {}, {}, {}, {}, {}, {}, {}, {}, {},
            pkgIdx, {}, {});
        CHECK(di.cuIndex.ok);
        CHECK(di.dwoLinks.size() == 1);
        CHECK(di.funcs.empty());
    }
    {   // Unknown signature: index parses, no link for it.
        DwarfBuf si2;
        const size_t slen2 = si2.tell();
        si2.u32(0); si2.u16(5); si2.u8(4); si2.u8(4); si2.u32(0);
        si2.uleb(1); si2.u32(cuName); si2.u32(dwoName);
        for (int i = 0; i < 8; ++i) si2.u8(0x99);  // dwo_id data8 = 0x9999..
        si2.patch32(slen2, static_cast<uint32_t>(si2.tell() - slen2 - 4));
        const DwarfInfo di = parseDwarfSections(
            si2.b, sabSec, sstr.b, {}, {}, {}, {}, {}, {}, {}, {}, {},
            pkgIdx, {}, dwo);
        CHECK(di.funcs.count(0x9000) == 1);
        CHECK(di.dwoRefs.size() == 1);
        if (!di.dwoRefs.empty())
            CHECK(di.dwoRefs[0].signature == 0x9999999999999999ull);
        CHECK(di.dwoLinks.empty());
    }
}

// DWARF source-line emission: SourceLoc prints (file:line) in the function
// header comment and FnLineMarks annotate goto-target labels with the
// line-program row at their block address.
void testSourceLineMarks() {
    using namespace dc;
    ElfFile emptyElf;
    // b0 conditionally jumps to b1, else falls to b2; both arms jump to
    // the b3 join so the flat emitter must label it (the structurer folds
    // the diamond into if/else and needs no label). b1 carries a
    // statement so deobfuscateControlFlow's trampoline collapse cannot
    // retarget both edges straight to the join — the label must survive.
    Function fn;
    fn.name = "f";
    fn.address = 0x1000;
    fn.entry = 0;
    BasicBlock b0;
    b0.id = 0; b0.start = 0x1000; b0.end = 0x1008;
    b0.term.kind = TermKind::CondJump;
    b0.term.cond = Expr::makeReg(rv::A1);
    b0.term.target = 0x1008; b0.term.fallthrough = 0x100c;
    b0.succ = {1, 2};
    BasicBlock b1;
    b1.id = 1; b1.start = 0x1008; b1.end = 0x100c;
    b1.stmts.push_back(Stmt::makeAssign(rv::T0, Expr::makeImm(0)));
    b1.term.kind = TermKind::Jump; b1.term.target = 0x1014; b1.succ = {3};
    BasicBlock b2;
    b2.id = 2; b2.start = 0x100c; b2.end = 0x1010;
    b2.term.kind = TermKind::Jump; b2.term.target = 0x1014; b2.succ = {3};
    BasicBlock b3;
    b3.id = 3; b3.start = 0x1014; b3.end = 0x1018;
    b3.stmts.push_back(Stmt::makeAssign(rv::A0, Expr::makeImm(1)));
    b3.term.kind = TermKind::Return;
    fn.blocks = {b0, b1, b2, b3};

    FnSourceLocs locs;
    SourceLoc loc;
    loc.file = "test.c";
    loc.line = 7;
    locs[0x1000] = loc;
    FnLineMarks marks;
    LineMark m1;
    m1.addr = 0x1004; m1.file = "test.c"; m1.line = 9;
    LineMark m2;
    m2.addr = 0x1014; m2.file = "test.c"; m2.line = 12;
    marks[0x1000] = {m1, m2};

    // Header comment carries the decl file:line in both modes.
    const std::string structured = emitFunction(
        fn, emptyElf, true, nullptr, nullptr, nullptr, nullptr, nullptr,
        nullptr, nullptr, &locs, &marks);
    CHECK(structured.find("/* f @ 0x1000 (test.c:7) */") != std::string::npos);
    // Flat mode (--no-structure): the join label carries the line mark.
    const std::string flat = emitFunction(
        fn, emptyElf, false, nullptr, nullptr, nullptr, nullptr, nullptr,
        nullptr, nullptr, &locs, &marks);
    CHECK(flat.find("/* f @ 0x1000 (test.c:7) */") != std::string::npos);
    CHECK(flat.find("L_1014: ; /* test.c:12 */") != std::string::npos);
    // No marks -> no source comments at all.
    const std::string bare = emitFunction(fn, emptyElf);
    CHECK(bare.find("test.c") == std::string::npos);
}

void testBitmanipDecode() {
    dc::Insn insn;
    std::string error;
    // Encoding helpers mirroring tests/make_fixture.py.
    const auto R = [](uint32_t f7, uint32_t rs2, uint32_t rs1, uint32_t f3, uint32_t rd) {
        return (f7 << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | 0x33u;
    };
    const auto I = [](uint32_t imm12, uint32_t rs1, uint32_t f3, uint32_t rd) {
        return (imm12 << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | 0x13u;
    };
    const auto R32 = [](uint32_t f7, uint32_t rs2, uint32_t rs1, uint32_t f3, uint32_t rd) {
        return (f7 << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | 0x3bu;
    };
    const auto I32 = [](uint32_t imm12, uint32_t rs1, uint32_t f3, uint32_t rd) {
        return (imm12 << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | 0x1bu;
    };
    struct Vec { uint32_t w; dc::InsnId id; };
    const Vec vecs[] = {
        // Zbb
        {R(0x20, 12, 11, 7, 10), dc::InsnId::Andn},   // andn a0,a1,a2
        {R(0x20, 12, 11, 6, 10), dc::InsnId::Orn},    // orn
        {R(0x20, 12, 11, 4, 10), dc::InsnId::Xnor},   // xnor
        {I(0x600, 11, 1, 10), dc::InsnId::Clz},       // clz a0,a1
        {I(0x601, 11, 1, 10), dc::InsnId::Ctz},       // ctz
        {I(0x602, 11, 1, 10), dc::InsnId::CPop},      // cpop
        {I(0x604, 11, 1, 10), dc::InsnId::SextB},     // sext.b
        {I(0x605, 11, 1, 10), dc::InsnId::SextH},     // sext.h
        {R(0x05, 12, 11, 4, 10), dc::InsnId::Min},    // min
        {R(0x05, 12, 11, 5, 10), dc::InsnId::Minu},   // minu
        {R(0x05, 12, 11, 6, 10), dc::InsnId::Max},    // max
        {R(0x05, 12, 11, 7, 10), dc::InsnId::Maxu},   // maxu
        {R(0x04, 0, 11, 4, 10), dc::InsnId::ZextH},   // zext.h (pack rd,rs,x0)
        {R(0x30, 12, 11, 1, 10), dc::InsnId::Rol},    // rol
        {R(0x30, 12, 11, 5, 10), dc::InsnId::Ror},    // ror
        {I(0x605, 11, 5, 10), dc::InsnId::Rori},      // rori a0,a1,5
        {I(0x287, 11, 5, 10), dc::InsnId::Orcb},      // orc.b
        {I(0x698, 11, 5, 10), dc::InsnId::Rev8},      // rev8
        // Zba
        {R(0x10, 12, 11, 2, 10), dc::InsnId::Sh1Add},
        {R(0x10, 12, 11, 4, 10), dc::InsnId::Sh2Add},
        {R(0x10, 12, 11, 6, 10), dc::InsnId::Sh3Add},
        {R32(0x04, 12, 11, 0, 10), dc::InsnId::AddUw},
        {R32(0x10, 12, 11, 2, 10), dc::InsnId::Sh1AddUw},
        {R32(0x10, 12, 11, 4, 10), dc::InsnId::Sh2AddUw},
        {R32(0x10, 12, 11, 6, 10), dc::InsnId::Sh3AddUw},
        {I32(0x83, 11, 1, 10), dc::InsnId::SlliUw},   // slli.uw a0,a1,3
        // Zbs
        {R(0x24, 12, 11, 1, 10), dc::InsnId::Bclr},
        {R(0x24, 12, 11, 5, 10), dc::InsnId::Bext},
        {R(0x34, 12, 11, 1, 10), dc::InsnId::Binv},
        {R(0x14, 12, 11, 1, 10), dc::InsnId::Bset},
        {I(0x487, 11, 1, 10), dc::InsnId::Bclri},     // bclri a0,a1,7
        {I(0x487, 11, 5, 10), dc::InsnId::Bexti},     // bexti a0,a1,7
        {I(0x687, 11, 1, 10), dc::InsnId::Binvi},     // binvi a0,a1,7
        {I(0x287, 11, 1, 10), dc::InsnId::Bseti},     // bseti a0,a1,7
        // Zbkb (RV32 subset)
        {R(0x04, 12, 11, 4, 10), dc::InsnId::Pack},
        {R(0x04, 12, 11, 7, 10), dc::InsnId::Packh},
        {I(0x687, 11, 5, 10), dc::InsnId::Brev8},     // brev8 a0,a1
        {I(0x08f, 11, 1, 10), dc::InsnId::Zip},       // zip a0,a1
        {I(0x08f, 11, 5, 10), dc::InsnId::Unzip},     // unzip a0,a1
        // Zbkx/Zbp crossbar permutations: funct7 = 0x14 (bset row),
        // funct3 2/4/6 select nibble/byte/halfword element sizes.
        {R(0x14, 12, 11, 2, 10), dc::InsnId::XpermN},
        {R(0x14, 12, 11, 4, 10), dc::InsnId::XpermB},
        {R(0x14, 12, 11, 6, 10), dc::InsnId::XpermH},
        // Zbc carry-less multiply: funct7 = 0x05 row (shared with Zbb
        // min/max funct3 4-7), funct3 1/2/3 = clmul/clmulr/clmulh.
        {R(0x05, 12, 11, 1, 10), dc::InsnId::Clmul},
        {R(0x05, 12, 11, 2, 10), dc::InsnId::ClmulR},
        {R(0x05, 12, 11, 3, 10), dc::InsnId::ClmulH},
        // Zicond (OP major, funct7 = 0x07): rs1 = value, rs2 = condition.
        {R(0x07, 12, 11, 5, 10), dc::InsnId::CzeroEqz},  // czero.eqz a0,a1,a2
        {R(0x07, 12, 11, 7, 10), dc::InsnId::CzeroNez},  // czero.nez a0,a1,a2
    };
    for (const auto& v : vecs) {
        CHECK(dc::decodeInsn(0x1000, v.w, insn));
        CHECK(insn.id == v.id);
        CHECK(insn.rd == 10);
        CHECK(insn.rs1 == 11);
        const auto lifted = dc::liftInsn(insn);
        CHECK(lifted.stmts.size() == 1);
        CHECK(lifted.stmts[0].kind == dc::StmtKind::Assign);
        CHECK(lifted.stmts[0].dst == 10);
    }
    // Reserved neighbours must stay undecodable.
    CHECK(!dc::decodeInsn(0x1000, R(0x30, 12, 11, 0, 10), insn));  // f3=0
    CHECK(!dc::decodeInsn(0x1000, I(0x603, 11, 1, 10), insn));     // clz space, sub=3
    CHECK(!dc::decodeInsn(0x1000, I(0x286, 11, 5, 10), insn));     // orc.b space, sub=6
    CHECK(!dc::decodeInsn(0x1000, R(0x05, 12, 11, 0, 10), insn));  // f7=0x05 f3=0 reserved
    CHECK(!dc::decodeInsn(0x1000, R32(0x04, 12, 11, 4, 10), insn)); // packw (RV64)
    CHECK(!dc::decodeInsn(0x1000, I(0x686, 11, 5, 10), insn));     // brev8 space, sub=6
    CHECK(!dc::decodeInsn(0x1000, I(0x08e, 11, 1, 10), insn));     // zip space, sub=14
    CHECK(!dc::decodeInsn(0x1000, I(0x08e, 11, 5, 10), insn));     // unzip space, sub=14
    // xperm disassembly.
    CHECK(dc::decodeInsn(0x1000, R(0x14, 12, 11, 2, 10), insn));
    CHECK(insn.id == dc::InsnId::XpermN);
    CHECK(dc::disasmText(insn) == "xperm.n a0, a1, a2");
    CHECK(dc::decodeInsn(0x1000, R(0x14, 12, 11, 4, 10), insn));
    CHECK(insn.id == dc::InsnId::XpermB);
    CHECK(dc::disasmText(insn) == "xperm.b a0, a1, a2");
    CHECK(dc::decodeInsn(0x1000, R(0x14, 12, 11, 6, 10), insn));
    CHECK(insn.id == dc::InsnId::XpermH);
    CHECK(dc::disasmText(insn) == "xperm.h a0, a1, a2");
    // Zbc disassembly and lift shape: each id maps to its BinOp window.
    CHECK(dc::decodeInsn(0x1000, R(0x05, 12, 11, 1, 10), insn));
    CHECK(insn.id == dc::InsnId::Clmul);
    CHECK(dc::disasmText(insn) == "clmul a0, a1, a2");
    CHECK(dc::decodeInsn(0x1000, R(0x05, 12, 11, 2, 10), insn));
    CHECK(insn.id == dc::InsnId::ClmulR);
    CHECK(dc::disasmText(insn) == "clmulr a0, a1, a2");
    CHECK(dc::decodeInsn(0x1000, R(0x05, 12, 11, 3, 10), insn));
    CHECK(insn.id == dc::InsnId::ClmulH);
    CHECK(dc::disasmText(insn) == "clmulh a0, a1, a2");
    {
        const struct { uint32_t f3; dc::InsnId id; dc::BinOp op; } clmulCases[] = {
            {1, dc::InsnId::Clmul, dc::BinOp::Clmul},
            {2, dc::InsnId::ClmulR, dc::BinOp::ClmulR},
            {3, dc::InsnId::ClmulH, dc::BinOp::ClmulH},
        };
        for (const auto& c : clmulCases) {
            CHECK(dc::decodeInsn(0x1000, R(0x05, 12, 11, c.f3, 10), insn));
            const auto lifted = dc::liftInsn(insn);
            CHECK(lifted.stmts.size() == 1);
            CHECK(lifted.stmts[0].kind == dc::StmtKind::Assign);
            CHECK(lifted.stmts[0].dst == 10);
            CHECK(lifted.stmts[0].value &&
                  lifted.stmts[0].value->kind == dc::Expr::Kind::Bin &&
                  lifted.stmts[0].value->binOp == c.op);
        }
    }
    // Emit smoke: a clmul assign prints through the dc_clmul helper, which
    // emitProgram declares only when used.
    {
        dc::ElfFile emptyElf;
        dc::Function fn;
        fn.name = "clmul_fn";
        fn.address = 0x1000;
        dc::BasicBlock b;
        b.id = 0;
        b.start = 0x1000;
        b.end = 0x1004;
        CHECK(dc::decodeInsn(0x1000, R(0x05, 12, 11, 1, 10), insn));
        b.stmts = dc::liftInsn(insn).stmts;
        b.term.kind = dc::TermKind::Return;
        fn.blocks.push_back(b);
        std::vector<dc::Function> fns;
        fns.push_back(fn);
        const std::string prog = dc::emitProgram(fns, emptyElf);
        CHECK(prog.find("dc_clmul(") != std::string::npos);
        CHECK(prog.find("dc_clmul64") != std::string::npos);
        CHECK(prog.find("dc_clmulh(uint32_t") != std::string::npos);
        CHECK(prog.find("dc_clmulr(uint32_t") != std::string::npos);
    }
    // The remaining funct3 slots in the funct7 = 0x14 row are reserved.
    for (uint32_t f3 = 0; f3 < 8; ++f3) {
        if (f3 == 1 || f3 == 2 || f3 == 4 || f3 == 6) continue;
        CHECK(!dc::decodeInsn(0x1000, R(0x14, 12, 11, f3, 10), insn));
    }
    // Zicond disassembly and lift shape.
    CHECK(dc::decodeInsn(0x1000, R(0x07, 12, 11, 5, 10), insn));
    CHECK(insn.id == dc::InsnId::CzeroEqz);
    CHECK(dc::disasmText(insn) == "czero.eqz a0, a1, a2");
    CHECK(dc::decodeInsn(0x1000, R(0x07, 12, 11, 7, 10), insn));
    CHECK(insn.id == dc::InsnId::CzeroNez);
    CHECK(dc::disasmText(insn) == "czero.nez a0, a1, a2");
    {
        const auto lifted = dc::liftInsn(insn);  // czero.nez a0, a1, a2
        CHECK(lifted.stmts.size() == 1);
        CHECK(lifted.stmts[0].kind == dc::StmtKind::Assign);
        CHECK(lifted.stmts[0].dst == 10);
        CHECK(lifted.stmts[0].value &&
              lifted.stmts[0].value->kind == dc::Expr::Kind::Select);
    }
    // Every other funct3 in the funct7 = 0x07 row is reserved.
    for (uint32_t f3 = 0; f3 < 8; ++f3) {
        if (f3 == 5 || f3 == 7) continue;
        CHECK(!dc::decodeInsn(0x1000, R(0x07, 12, 11, f3, 10), insn));
    }
}

void testBitmanipEmu() {
    // Flat memory stub: instruction word at pc 0x1000, regs preset per case.
    struct FlatMem : dc::MemAccess {
        std::vector<uint8_t> bytes = std::vector<uint8_t>(0x2000, 0);
        bool read(dc::Addr addr, uint32_t size, uint32_t& out) override {
            out = 0;
            for (uint32_t i = 0; i < size; ++i) {
                if (addr + i >= bytes.size()) return false;
                out |= static_cast<uint32_t>(bytes[addr + i]) << (8 * i);
            }
            return true;
        }
        bool write(dc::Addr addr, uint32_t size, uint32_t val) override {
            for (uint32_t i = 0; i < size; ++i) {
                if (addr + i >= bytes.size()) return false;
                bytes[addr + i] = static_cast<uint8_t>(val >> (8 * i));
            }
            return true;
        }
    };
    const auto R = [](uint32_t f7, uint32_t rs2, uint32_t rs1, uint32_t f3, uint32_t rd) {
        return (f7 << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | 0x33u;
    };
    const auto I = [](uint32_t imm12, uint32_t rs1, uint32_t f3, uint32_t rd) {
        return (imm12 << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | 0x13u;
    };
    FlatMem mem;
    auto run = [&](uint32_t w, uint32_t a1, uint32_t a2) -> uint32_t {
        for (int i = 0; i < 4; ++i)
            mem.bytes[0x1000 + i] = static_cast<uint8_t>(w >> (8 * i));
        dc::Sim s;
        s.pc = 0x1000;
        s.regs[11] = a1;  // a1 = rs1
        s.regs[12] = a2;  // a2 = rs2
        CHECK(dc::stepInsn(s, mem) == 0);
        return s.regs[10];  // a0 = rd
    };
    CHECK(run(I(0x600, 11, 1, 10), 0, 0) == 32);            // clz(0) = 32
    CHECK(run(I(0x600, 11, 1, 10), 1u << 31, 0) == 0);      // clz(0x80000000)
    CHECK(run(I(0x601, 11, 1, 10), 0, 0) == 32);            // ctz(0) = 32
    CHECK(run(I(0x601, 11, 1, 10), 0x18, 0) == 3);          // ctz(0x18)
    CHECK(run(I(0x602, 11, 1, 10), 0xF0F0F0F0u, 0) == 16);  // cpop
    CHECK(run(I(0x604, 11, 1, 10), 0xFFFFFF80u, 0) == 0xFFFFFF80u);  // sext.b
    CHECK(run(I(0x605, 11, 1, 10), 0x00008000u, 0) == 0xFFFF8000u);  // sext.h
    CHECK(run(R(0x20, 12, 11, 7, 10), 0xFF00FF00u, 0x0FF00FF0u) ==
          (0xFF00FF00u & ~0x0FF00FF0u));                    // andn
    CHECK(run(R(0x20, 12, 11, 6, 10), 5, 3) == (5u | ~3u)); // orn
    CHECK(run(R(0x20, 12, 11, 4, 10), 5, 3) == ~(5u ^ 3u)); // xnor
    CHECK(run(R(0x05, 12, 11, 6, 10), 0x80000001u, 1) == 1);        // max signed
    CHECK(run(R(0x05, 12, 11, 4, 10), 0x80000001u, 1) == 0x80000001u);// min signed
    CHECK(run(R(0x05, 12, 11, 7, 10), 0x80000001u, 1) == 0x80000001u);// maxu
    CHECK(run(R(0x05, 12, 11, 5, 10), 0x80000001u, 1) == 1);        // minu
    // Zbc clmul/clmulr/clmulh (funct3 1/2/3 on the funct7 = 0x05 row).
    // Expected values are the three XLEN-bit windows of the 64-bit
    // carry-less product, e.g. clmul(3,5): (x+1)(x^2+1) = x^3+x^2+x+1.
    CHECK(run(R(0x05, 12, 11, 1, 10), 3, 5) == 0xFu);               // clmul
    CHECK(run(R(0x05, 12, 11, 3, 10), 3, 5) == 0);                 // clmulh
    CHECK(run(R(0x05, 12, 11, 2, 10), 3, 5) == 0);                 // clmulr
    // x^31 * (x^31 + 1) = x^62 + x^31: lo = 0x80000000, hi = 0x40000000,
    // reversed window bits [62:31] = 0x80000001.
    CHECK(run(R(0x05, 12, 11, 1, 10), 0x80000000u, 0x80000001u) == 0x80000000u);
    CHECK(run(R(0x05, 12, 11, 3, 10), 0x80000000u, 0x80000001u) == 0x40000000u);
    CHECK(run(R(0x05, 12, 11, 2, 10), 0x80000000u, 0x80000001u) == 0x80000001u);
    // Wider vectors (verified against a reference shift-xor model):
    // 0x12345678 * 0x9ABCDEF0 -> product windows.
    CHECK(run(R(0x05, 12, 11, 1, 10), 0x12345678u, 0x9ABCDEF0u) == 0x5CD25A80u);
    CHECK(run(R(0x05, 12, 11, 3, 10), 0x12345678u, 0x9ABCDEF0u) == 0x08860E94u);
    CHECK(run(R(0x05, 12, 11, 2, 10), 0x12345678u, 0x9ABCDEF0u) == 0x110C1D28u);
    // all-ones squared = 0x5555555555555555; reversed window = 0xAAAAAAAA.
    CHECK(run(R(0x05, 12, 11, 1, 10), 0xFFFFFFFFu, 0xFFFFFFFFu) == 0x55555555u);
    CHECK(run(R(0x05, 12, 11, 3, 10), 0xFFFFFFFFu, 0xFFFFFFFFu) == 0x55555555u);
    CHECK(run(R(0x05, 12, 11, 2, 10), 0xFFFFFFFFu, 0xFFFFFFFFu) == 0xAAAAAAAAu);
    // Degenerate: x^31 * x^31 = x^62 -> only the high windows are set.
    CHECK(run(R(0x05, 12, 11, 1, 10), 0x80000000u, 0x80000000u) == 0);
    CHECK(run(R(0x05, 12, 11, 3, 10), 0x80000000u, 0x80000000u) == 0x40000000u);
    CHECK(run(R(0x05, 12, 11, 2, 10), 0x80000000u, 0x80000000u) == 0x80000000u);
    CHECK(run(R(0x05, 12, 11, 1, 10), 0, 0x12345678u) == 0);           // clmul(0,b)
    CHECK(run(R(0x05, 12, 11, 3, 10), 0x12345678u, 0) == 0);           // clmulh(a,0)
    CHECK(run(R(0x05, 12, 11, 2, 10), 0x12345678u, 0) == 0);           // clmulr(a,0)
    CHECK(run(R(0x04, 0, 11, 4, 10), 0x12345678u, 0) == 0x5678);    // zext.h
    CHECK(run(R(0x04, 12, 11, 4, 10), 0x89ABu, 0xCDEFu) ==
          0xCDEF89ABu);                                     // pack
    CHECK(run(R(0x04, 12, 11, 7, 10), 0xABu, 0xCDu) == 0xCDABu);    // packh
    // Zbkx/Zbp xperm.n/b/h: rs1 = a1 (data vector), rs2 = a2 (indices).
    // xperm.b on 0x12345678 (bytes 78 56 34 12, LE):
    CHECK(run(R(0x14, 12, 11, 4, 10), 0x12345678u, 0x00010203u) ==
          0x78563412u);                                     // byte reverse
    CHECK(run(R(0x14, 12, 11, 4, 10), 0x12345678u, 0x03020100u) ==
          0x12345678u);                                     // identity
    CHECK(run(R(0x14, 12, 11, 4, 10), 0x12345678u, 0x05040302u) ==
          0x00001234u);   // indices 4/5 out of range -> 0
    // xperm.n on 0x12345678 (nibbles 8 7 6 5 4 3 2 1, LE):
    CHECK(run(R(0x14, 12, 11, 2, 10), 0x12345678u, 0x01234567u) ==
          0x87654321u);                                     // nibble reverse
    CHECK(run(R(0x14, 12, 11, 2, 10), 0x12345678u, 0x76543210u) ==
          0x12345678u);                                     // identity
    CHECK(run(R(0x14, 12, 11, 2, 10), 0x12345678u, 0x0000000Fu) ==
          0x88888880u);   // index 15 >= 8 -> 0, others pick nibble 0
    // xperm.h on 0x12345678 (halfwords 5678, 1234):
    CHECK(run(R(0x14, 12, 11, 6, 10), 0x12345678u, 0x00000001u) ==
          0x56781234u);                                     // swap halves
    CHECK(run(R(0x14, 12, 11, 6, 10), 0x12345678u, 0x00010000u) ==
          0x12345678u);                                     // identity
    CHECK(run(R(0x14, 12, 11, 6, 10), 0x12345678u, 0x00020000u) ==
          0x00005678u);   // halfword index 2 out of range -> 0
    // rol/ror: k = 5
    CHECK(run(R(0x30, 12, 11, 1, 10), 0x12345678u, 5) ==
          ((0x12345678u << 5) | (0x12345678u >> 27)));
    CHECK(run(R(0x30, 12, 11, 5, 10), 0x12345678u, 5) ==
          ((0x12345678u >> 5) | (0x12345678u << 27)));
    CHECK(run(R(0x30, 12, 11, 1, 10), 0x12345678u, 0) == 0x12345678u);  // rol 0
    CHECK(run(I(0x605, 11, 5, 10), 0x12345678u, 0) ==
          ((0x12345678u >> 5) | (0x12345678u << 27)));      // rori 5
    CHECK(run(I(0x600, 11, 5, 10), 0x12345678u, 0) == 0x12345678u);    // rori 0
    CHECK(run(I(0x287, 11, 5, 10), 0x00FF0001u, 0) == 0x00FF00FFu);   // orc.b
    CHECK(run(I(0x287, 11, 5, 10), 0, 0) == 0);                        // orc.b(0)
    CHECK(run(I(0x698, 11, 5, 10), 0x12345678u, 0) == 0x78563412u);   // rev8
    CHECK(run(R(0x10, 12, 11, 2, 10), 5, 3) == 3 + (5u << 1));        // sh1add
    CHECK(run(R(0x10, 12, 11, 6, 10), 5, 3) == 3 + (5u << 3));        // sh3add
    CHECK(run(R(0x24, 12, 11, 1, 10), 0xFFu, 4) == (0xFFu & ~(1u << 4)));
    CHECK(run(R(0x24, 12, 11, 5, 10), 0xFFu, 4) == 1);
    CHECK(run(R(0x34, 12, 11, 1, 10), 0xFFu, 4) == (0xFFu ^ (1u << 4)));
    CHECK(run(R(0x14, 12, 11, 1, 10), 0x00u, 4) == (1u << 4));
    CHECK(run(I(0x487, 11, 1, 10), 0xFFu, 0) == (0xFFu & ~(1u << 7)));
    CHECK(run(I(0x487, 11, 5, 10), 0xFFu, 0) == 1);
    CHECK(run(I(0x687, 11, 1, 10), 0xFFu, 0) == (0xFFu ^ (1u << 7)));
    CHECK(run(I(0x287, 11, 1, 10), 0x00u, 0) == (1u << 7));
    // Zbkb brev8/zip/unzip (RV32)
    CHECK(run(I(0x687, 11, 5, 10), 0x12345678u, 0) == 0x482C6A1Eu);  // brev8
    CHECK(run(I(0x687, 11, 5, 10), 0, 0) == 0);                      // brev8(0)
    CHECK(run(I(0x08f, 11, 1, 10), 0x0000FFFFu, 0) == 0x55555555u);  // zip lo half
    CHECK(run(I(0x08f, 11, 1, 10), 0xFFFF0000u, 0) == 0xAAAAAAAAu);  // zip hi half
    CHECK(run(I(0x08f, 11, 1, 10), 0x12345678u, 0) == 0x131C1F60u);  // zip
    CHECK(run(I(0x08f, 11, 5, 10), 0x55555555u, 0) == 0x0000FFFFu);  // unzip evens
    CHECK(run(I(0x08f, 11, 5, 10), 0xAAAAAAAAu, 0) == 0xFFFF0000u);  // unzip odds
    CHECK(run(I(0x08f, 11, 5, 10), 0x12345678u, 0) == 0x141646ECu);  // unzip
    CHECK(run(I(0x08f, 11, 5, 10),
              run(I(0x08f, 11, 1, 10), 0x89ABCDEFu, 0), 0) == 0x89ABCDEFu);  // unzip(zip(x))
    // Zicond czero.eqz/nez: a1 = rs1 (value), a2 = rs2 (condition).
    CHECK(run(R(0x07, 12, 11, 5, 10), 0x12345678u, 0) == 0);             // eqz, cond == 0
    CHECK(run(R(0x07, 12, 11, 5, 10), 0x12345678u, 7) == 0x12345678u);    // eqz, cond != 0
    CHECK(run(R(0x07, 12, 11, 7, 10), 0x12345678u, 0) == 0x12345678u);    // nez, cond == 0
    CHECK(run(R(0x07, 12, 11, 7, 10), 0x12345678u, 7) == 0);             // nez, cond != 0
    CHECK(run(R(0x07, 12, 11, 5, 10), 0, 5) == 0);                       // eqz zero value
    // Reserved funct3 in the funct7 = 0x07 row faults like an undecodable insn.
    {
        const uint32_t bad = R(0x07, 12, 11, 0, 10);
        for (int i = 0; i < 4; ++i)
            mem.bytes[0x1000 + i] = static_cast<uint8_t>(bad >> (8 * i));
        dc::Sim s;
        s.pc = 0x1000;
        CHECK(dc::stepInsn(s, mem) == -1);
    }
    // funct3 = 0 in the funct7 = 0x05 row is reserved on both Zbb and Zbc.
    {
        const uint32_t bad = R(0x05, 12, 11, 0, 10);
        for (int i = 0; i < 4; ++i)
            mem.bytes[0x1000 + i] = static_cast<uint8_t>(bad >> (8 * i));
        dc::Sim s;
        s.pc = 0x1000;
        CHECK(dc::stepInsn(s, mem) == -1);
    }
}

void testZicsr() {
    dc::Insn insn;
    std::string error;
    // SYSTEM format: csr[11:0] | rs1[4:0] | funct3 | rd | opcode 0x73.
    const auto CSR = [](uint32_t csr, uint32_t rs1, uint32_t f3, uint32_t rd) {
        return (csr << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | 0x73u;
    };
    const uint32_t MSTATUS = 0x300, MSCRATCH = 0x340, CYCLE = 0xc00;

    // ---- decode ----
    struct Vec { uint32_t w; uint32_t f3; uint32_t csr; uint32_t rs1; uint32_t rd; };
    const Vec vecs[] = {
        {CSR(MSTATUS, 11, 1, 10), 1, MSTATUS, 11, 10},   // csrrw  a0,mstatus,a1
        {CSR(MSTATUS, 11, 2, 10), 2, MSTATUS, 11, 10},   // csrrs
        {CSR(MSTATUS, 11, 3, 10), 3, MSTATUS, 11, 10},   // csrrc
        {CSR(CYCLE, 5, 5, 10), 5, CYCLE, 5, 10},         // csrrwi a0,cycle,5
        {CSR(CYCLE, 5, 6, 10), 6, CYCLE, 5, 10},         // csrrsi
        {CSR(CYCLE, 5, 7, 10), 7, CYCLE, 5, 10},         // csrrci
        {CSR(MSCRATCH, 0, 1, 10), 1, MSCRATCH, 0, 10},   // csrrw a0,mscratch,x0
    };
    for (const auto& v : vecs) {
        CHECK(dc::decodeInsn(0x1000, v.w, insn));
        CHECK(insn.id == dc::InsnId::Csr);
        CHECK(insn.funct3 == v.f3);
        CHECK(insn.imm == static_cast<int32_t>(v.csr));
        CHECK(insn.rs1 == v.rs1);
        CHECK(insn.rd == v.rd);
        CHECK(insn.length == 4);
    }
    // Reserved system forms stay undecodable: funct3 = 4, and funct3 = 0
    // with an unrecognized immediate (mret/sret/uret/wfi/sfence.vma are now
    // supported; other funct12 values remain reserved).
    CHECK(!dc::decodeInsn(0x1000, CSR(MSTATUS, 11, 4, 10), insn));
    CHECK(!dc::decodeInsn(0x1000, CSR(MSTATUS, 11, 0, 10), insn));
    CHECK(!dc::decodeInsn(0x1000, (0x300u << 20) | 0x73u, insn));  // reserved funct12
    CHECK(dc::decodeInsn(0x1000, (0x302u << 20) | 0x73u, insn));   // mret
    CHECK(insn.id == dc::InsnId::Mret);
    // ecall/ebreak still decode as system insns, not CSR ops.
    CHECK(dc::decodeInsn(0x1000, 0x00000073u, insn));
    CHECK(insn.id == dc::InsnId::Ecall);
    CHECK(dc::decodeInsn(0x1000, 0x00100073u, insn));
    CHECK(insn.id == dc::InsnId::Ebreak);

    // ---- lift ----
    auto lifted = dc::liftInsn(insn);
    (void)lifted;
    CHECK(dc::decodeInsn(0x1000, CSR(MSTATUS, 11, 1, 10), insn));
    lifted = dc::liftInsn(insn);
    CHECK(lifted.stmts.size() == 2);
    CHECK(lifted.stmts[0].kind == dc::StmtKind::Assign);
    CHECK(lifted.stmts[0].dst == 10);
    CHECK(lifted.stmts[0].value->kind == dc::Expr::Kind::Un);
    CHECK(lifted.stmts[0].value->unOp == dc::UnOp::CsrRead);
    CHECK(lifted.stmts[0].value->lhs->kind == dc::Expr::Kind::Imm);
    CHECK(lifted.stmts[0].value->lhs->imm == MSTATUS);
    CHECK(lifted.stmts[1].kind == dc::StmtKind::Store);
    CHECK(lifted.stmts[1].addr->kind == dc::Expr::Kind::Un);
    CHECK(lifted.stmts[1].addr->unOp == dc::UnOp::CsrAddr);
    CHECK(lifted.stmts[1].addr->lhs->imm == MSTATUS);
    CHECK(lifted.stmts[1].value->kind == dc::Expr::Kind::Reg);
    CHECK(lifted.stmts[1].value->reg == 11);
    CHECK(!dc::isPure(lifted.stmts[0].value));  // CSR reads observe state

    // csrrs with rs1 = x0 suppresses the write: read-only.
    CHECK(dc::decodeInsn(0x1000, CSR(MSCRATCH, 0, 2, 10), insn));
    lifted = dc::liftInsn(insn);
    CHECK(lifted.stmts.size() == 1);
    CHECK(lifted.stmts[0].kind == dc::StmtKind::Assign);

    // csrrwi: immediate source.
    CHECK(dc::decodeInsn(0x1000, CSR(CYCLE, 5, 5, 10), insn));
    lifted = dc::liftInsn(insn);
    CHECK(lifted.stmts.size() == 2);
    CHECK(lifted.stmts[1].value->kind == dc::Expr::Kind::Imm);
    CHECK(lifted.stmts[1].value->imm == 5);

    // csrrci with uimm = 0 suppresses the write.
    CHECK(dc::decodeInsn(0x1000, CSR(CYCLE, 0, 7, 10), insn));
    lifted = dc::liftInsn(insn);
    CHECK(lifted.stmts.size() == 1);

    // rd = x0: no readback assign, write still happens.
    CHECK(dc::decodeInsn(0x1000, CSR(MSTATUS, 11, 1, 0), insn));
    lifted = dc::liftInsn(insn);
    CHECK(lifted.stmts.size() == 1);
    CHECK(lifted.stmts[0].kind == dc::StmtKind::Store);

    // rd == rs1: the readback and the write source cannot share one
    // register; the CSR read is staged in a temp so the store still sees
    // the old rs1 value.
    CHECK(dc::decodeInsn(0x1000, CSR(MSTATUS, 11, 1, 11), insn));
    lifted = dc::liftInsn(insn);
    CHECK(lifted.stmts.size() == 3);
    CHECK(lifted.stmts[0].dst != 11 && lifted.stmts[0].dst != 0);
    CHECK(lifted.stmts[1].kind == dc::StmtKind::Store);
    CHECK(lifted.stmts[1].value->kind == dc::Expr::Kind::Reg);
    CHECK(lifted.stmts[1].value->reg == 11);
    CHECK(lifted.stmts[2].kind == dc::StmtKind::Assign);
    CHECK(lifted.stmts[2].dst == 11);

    // csrrs read-modify-write: old | src.
    CHECK(dc::decodeInsn(0x1000, CSR(MSTATUS, 11, 2, 10), insn));
    lifted = dc::liftInsn(insn);
    CHECK(lifted.stmts.size() == 2);
    CHECK(lifted.stmts[1].value->kind == dc::Expr::Kind::Bin);
    CHECK(lifted.stmts[1].value->binOp == dc::BinOp::Or);
    CHECK(lifted.stmts[1].value->lhs->unOp == dc::UnOp::CsrRead);

    // csrrc: old & ~src.
    CHECK(dc::decodeInsn(0x1000, CSR(MSTATUS, 11, 3, 10), insn));
    lifted = dc::liftInsn(insn);
    CHECK(lifted.stmts.size() == 2);
    CHECK(lifted.stmts[1].value->kind == dc::Expr::Kind::Bin);
    CHECK(lifted.stmts[1].value->binOp == dc::BinOp::And);
    CHECK(lifted.stmts[1].value->rhs->kind == dc::Expr::Kind::Un);
    CHECK(lifted.stmts[1].value->rhs->unOp == dc::UnOp::BitNot);

    // ---- emission ----
    CHECK(dc::formatExpr(dc::Expr::makeUn(dc::UnOp::CsrRead,
                                          dc::Expr::makeImm(MSTATUS))) ==
          "csr_mstatus");
    CHECK(dc::formatExpr(dc::Expr::makeUn(dc::UnOp::CsrRead,
                                          dc::Expr::makeImm(0x999))) ==
          "csr_0x999");
    const auto storeStmt = dc::Stmt::makeStore(
        dc::Expr::makeUn(dc::UnOp::CsrAddr, dc::Expr::makeImm(MSTATUS)),
        dc::Expr::makeReg(11), 4);
    CHECK(dc::formatStmt(storeStmt) == "csr_mstatus = a1;");

    // ---- interpreter ----
    // CodeMem serves instruction words fetched by stepInsn.
    struct CodeMem : dc::MemAccess {
        std::vector<uint8_t> b = std::vector<uint8_t>(0x2000, 0);
        bool read(dc::Addr addr, uint32_t size, uint32_t& out) override {
            out = 0;
            for (uint32_t i = 0; i < size; ++i)
                out |= static_cast<uint32_t>(b[addr + i]) << (8 * i);
            return true;
        }
        bool write(dc::Addr addr, uint32_t size, uint32_t val) override {
            for (uint32_t i = 0; i < size; ++i)
                b[addr + i] = static_cast<uint8_t>(val >> (8 * i));
            return true;
        }
    } cm;
    dc::Sim s;
    s.pc = 0x1000;
    s.regs[11] = 0xdead;      // a1 = rs1
    auto step = [&](dc::Sim& sim, uint32_t word) {
        for (int i = 0; i < 4; ++i)
            cm.b[static_cast<size_t>(sim.pc) + i] =
                static_cast<uint8_t>(word >> (8 * i));
        return dc::stepInsn(sim, cm);
    };
    CHECK(step(s, CSR(MSCRATCH, 11, 1, 10)) == 0);   // csrrw
    CHECK(s.regs[10] == 0);                          // old mscratch = 0
    CHECK(s.csr[MSCRATCH] == 0xdead);
    CHECK(step(s, CSR(MSCRATCH, 0, 5, 10)) == 0);    // csrrwi a0,mscratch,0
    CHECK(s.regs[10] == 0xdead);                     // readback
    CHECK(s.csr[MSCRATCH] == 0);                      // written 0
    s.regs[11] = 0x0f0f;
    CHECK(step(s, CSR(MSCRATCH, 11, 2, 10)) == 0);   // csrrs: 0 | 0x0f0f
    CHECK(s.csr[MSCRATCH] == 0x0f0f);
    CHECK(step(s, CSR(MSCRATCH, 11, 3, 10)) == 0);   // csrrc: ~0x0f0f & 0x0f0f = 0
    CHECK(s.csr[MSCRATCH] == 0);
    // csrrs with rs1 = x0 leaves the CSR untouched.
    s.csr[MSCRATCH] = 0x55;
    CHECK(step(s, CSR(MSCRATCH, 0, 2, 10)) == 0);
    CHECK(s.regs[10] == 0x55);
    CHECK(s.csr[MSCRATCH] == 0x55);
    // cycle reads as the step counter.
    CHECK(step(s, CSR(CYCLE, 0, 2, 10)) == 0);
    CHECK(s.regs[10] == static_cast<uint32_t>(s.steps));
    // Reserved system forms fault.
    CHECK(step(s, CSR(MSTATUS, 11, 4, 10)) == -1);
    CHECK(step(s, CSR(MSTATUS, 11, 0, 10)) == -1);   // reserved funct12
    // ecall/ebreak halt distinctly (-3): the emulator cannot cross a
    // syscall boundary, but that is not a fault.
    CHECK(step(s, 0x00000073u) == -3);               // ecall
    CHECK(step(s, 0x00100073u) == -3);               // ebreak
}

void testAtomic() {
    dc::Insn insn;
    std::string error;
    // AMO-format word: funct5<<27 | aq<<26 | rl<<25 | rs2<<20 | rs1<<15 |
    // funct3<<12 | rd<<7 | opcode. funct3 == 2 (.w) throughout.
    const auto AMO = [](uint32_t f5, uint32_t rs2, uint32_t rs1, uint32_t rd,
                        uint32_t aqrl = 0, uint32_t f3 = 2) {
        return ((f5 & 0x1f) << 27) | ((aqrl & 3) << 25) | (rs2 << 20) |
               (rs1 << 15) | (f3 << 12) | (rd << 7) | 0x2fu;
    };

    // ---- decode + disassembly ----
    struct Vec { uint32_t w; const char* text; };
    const Vec vecs[] = {
        {AMO(0x02, 0, 11, 10), "lr.w a0, (a1)"},
        {AMO(0x03, 12, 11, 10), "sc.w a0, a2, (a1)"},
        {AMO(0x00, 12, 11, 10), "amoadd.w a0, a2, (a1)"},
        {AMO(0x01, 12, 11, 10), "amoswap.w a0, a2, (a1)"},
        {AMO(0x04, 12, 11, 10), "amoxor.w a0, a2, (a1)"},
        {AMO(0x08, 12, 11, 10), "amoor.w a0, a2, (a1)"},
        {AMO(0x0c, 12, 11, 10), "amoand.w a0, a2, (a1)"},
        {AMO(0x10, 12, 11, 10), "amomin.w a0, a2, (a1)"},
        {AMO(0x14, 12, 11, 10), "amomax.w a0, a2, (a1)"},
        {AMO(0x18, 12, 11, 10), "amominu.w a0, a2, (a1)"},
        {AMO(0x1c, 12, 11, 10), "amomaxu.w a0, a2, (a1)"},
        {AMO(0x02, 0, 11, 10, 3), "lr.w.aqrl a0, (a1)"},
        // aqrl arg lands at bits 26:25: 1 -> rl only, 2 -> aq only.
        {AMO(0x00, 12, 11, 10, 1), "amoadd.w.rl a0, a2, (a1)"},
        {AMO(0x00, 12, 11, 10, 2), "amoadd.w.aq a0, a2, (a1)"},
    };
    for (const auto& v : vecs) {
        CHECK(dc::decodeInsn(0x1000, v.w, insn));
        CHECK(insn.id == dc::InsnId::Atomic);
        CHECK(dc::disasmText(insn) == v.text);
    }
    // .d forms (funct3 == 3) are RV64-only: rejected on RV32.
    CHECK(!dc::decodeInsn(0x1000, AMO(0x02, 0, 11, 10, 0, 3), insn));
    CHECK(!dc::decodeInsn(0x1000, AMO(0x03, 12, 11, 10, 0, 3), insn));
    CHECK(!dc::decodeInsn(0x1000, AMO(0x00, 12, 11, 10, 0, 3), insn));
    // Reserved funct3 values and funct5 holes are rejected.
    CHECK(!dc::decodeInsn(0x1000, AMO(0x02, 0, 11, 10, 0, 0), insn));
    CHECK(!dc::decodeInsn(0x1000, AMO(0x05, 0, 11, 10), insn));
    CHECK(!dc::decodeInsn(0x1000, AMO(0x09, 12, 11, 10), insn));
    CHECK(!dc::decodeInsn(0x1000, AMO(0x0a, 12, 11, 10), insn));  // 0x0a reserved; amoor is 0x08
    CHECK(!dc::decodeInsn(0x1000, AMO(0x1f, 12, 11, 10), insn));
    // lr.w's rs2 field is reserved-zero.
    CHECK(!dc::decodeInsn(0x1000, AMO(0x02, 12, 11, 10), insn));

    // ---- lift ----
    CHECK(dc::decodeInsn(0x1000, AMO(0x00, 12, 11, 10), insn));
    auto lifted = dc::liftInsn(insn);  // amoadd.w a0, a2, (a1)
    CHECK(lifted.stmts.size() == 2);
    if (lifted.stmts.size() == 2) {
        const auto& res = lifted.stmts[0];
        CHECK(res.kind == dc::StmtKind::Assign);
        CHECK(res.dst == 10);
        CHECK(res.value && res.value->kind == dc::Expr::Kind::Load);
        CHECK(res.value->lhs && res.value->lhs->kind == dc::Expr::Kind::Reg &&
              res.value->lhs->reg == 11);
        const auto& st = lifted.stmts[1];
        CHECK(st.kind == dc::StmtKind::Store);
        CHECK(st.atomic);
        CHECK(st.atomicOp == dc::AtomicOp::Add);
        CHECK(st.width == 4);
        CHECK(st.addr && st.addr->kind == dc::Expr::Kind::Reg &&
              st.addr->reg == 11);
        CHECK(st.value && st.value->kind == dc::Expr::Kind::Reg &&
              st.value->reg == 12);
    }
    // lr.w: result is a load; the atomic store carries no rs2 operand.
    CHECK(dc::decodeInsn(0x1000, AMO(0x02, 0, 11, 10), insn));
    lifted = dc::liftInsn(insn);
    CHECK(lifted.stmts.size() == 2);
    if (lifted.stmts.size() == 2) {
        CHECK(lifted.stmts[0].kind == dc::StmtKind::Assign);
        CHECK(lifted.stmts[0].value &&
              lifted.stmts[0].value->kind == dc::Expr::Kind::Load);
        CHECK(lifted.stmts[1].kind == dc::StmtKind::Store);
        CHECK(lifted.stmts[1].atomicOp == dc::AtomicOp::Lr);
        CHECK(!lifted.stmts[1].value);
    }
    // sc.w: the 0/1 result has no IR expression -> Opaque assign.
    CHECK(dc::decodeInsn(0x1000, AMO(0x03, 12, 11, 10), insn));
    lifted = dc::liftInsn(insn);
    CHECK(lifted.stmts.size() == 2);
    if (lifted.stmts.size() == 2) {
        CHECK(lifted.stmts[0].value &&
              lifted.stmts[0].value->kind == dc::Expr::Kind::Opaque);
        CHECK(lifted.stmts[1].atomicOp == dc::AtomicOp::Sc);
        CHECK(lifted.stmts[1].value &&
              lifted.stmts[1].value->kind == dc::Expr::Kind::Reg &&
              lifted.stmts[1].value->reg == 12);
    }
    // rd == rs1 overlap: the result is staged through the lift scratch
    // register so the atomic store still reads the old rs1.
    CHECK(dc::decodeInsn(0x1000, AMO(0x01, 12, 11, 11), insn));
    // amoswap.w a1, a2, (a1)
    lifted = dc::liftInsn(insn);
    CHECK(lifted.stmts.size() == 3);
    if (lifted.stmts.size() == 3) {
        CHECK(lifted.stmts[0].kind == dc::StmtKind::Assign);
        CHECK(lifted.stmts[0].dst == 0x1000);  // kCsrTmp
        CHECK(lifted.stmts[1].kind == dc::StmtKind::Store &&
              lifted.stmts[1].atomicOp == dc::AtomicOp::Swap);
        CHECK(lifted.stmts[2].kind == dc::StmtKind::Assign &&
              lifted.stmts[2].dst == 11);
    }
    // rd == x0: no result assign, only the atomic store.
    CHECK(dc::decodeInsn(0x1000, AMO(0x00, 12, 11, 0), insn));
    lifted = dc::liftInsn(insn);
    CHECK(lifted.stmts.size() == 1);
    CHECK(lifted.stmts[0].kind == dc::StmtKind::Store &&
          lifted.stmts[0].atomicOp == dc::AtomicOp::Add);

    // ---- formatStmt ----
    {
        auto st = dc::Stmt::makeAtomicStore(dc::Expr::makeReg(11),
                                          dc::Expr::makeReg(12),
                                          dc::AtomicOp::Add);
        CHECK(dc::formatStmt(st) == "amoadd.w a1, a2");
        auto lr = dc::Stmt::makeAtomicStore(dc::Expr::makeReg(11), nullptr,
                                            dc::AtomicOp::Lr);
        CHECK(dc::formatStmt(lr) == "lr.w a1");
    }

    // ---- optimization safety ----
    const auto oneBlock = [](std::vector<dc::Stmt> stmts) {
        dc::Function fn;
        fn.name = "f";
        fn.address = 0x1000;
        dc::BasicBlock block;
        block.id = 0;
        block.start = 0x1000;
        block.end = 0x1000 + 4 * static_cast<uint32_t>(stmts.size() + 1);
        block.stmts = std::move(stmts);
        block.term.kind = dc::TermKind::Return;
        fn.blocks.push_back(block);
        return fn;
    };
    const auto t0 = [] { return dc::Expr::makeReg(dc::rv::T0); };
    const auto a1 = [] { return dc::Expr::makeReg(dc::rv::A1); };
    const auto load = [](dc::ExprPtr addr) {
        return dc::Expr::makeLoad(std::move(addr), 4, true);
    };
    const auto retVal = [](const dc::Function& fn) -> const dc::Expr* {
        if (fn.blocks[0].term.retVal) return fn.blocks[0].term.retVal.get();
        return fn.blocks[0].stmts.empty() ? nullptr
                                          : fn.blocks[0].stmts.back().value.get();
    };
    const auto amo = [&] {
        return dc::Stmt::makeAtomicStore(t0(), a1(), dc::AtomicOp::Add);
    };

    // Store-to-load forwarding must not cross an atomic RMW:
    // *t0 = 7; amoadd; a0 = *t0  ->  the load stays a load.
    {
        auto fn = oneBlock({dc::Stmt::makeStore(t0(), dc::Expr::makeImm(7), 4),
                            amo(),
                            dc::Stmt::makeAssign(dc::rv::A0, load(t0()))});
        dc::simplifyFunction(fn);
        const dc::Expr* v = retVal(fn);
        CHECK(v && v->kind == dc::Expr::Kind::Load);
    }
    // Control: without the atomic the same load forwards the stored 7.
    {
        auto fn = oneBlock({dc::Stmt::makeStore(t0(), dc::Expr::makeImm(7), 4),
                            dc::Stmt::makeAssign(dc::rv::A0, load(t0()))});
        dc::simplifyFunction(fn);
        const dc::Expr* v = retVal(fn);
        CHECK(v && v->kind == dc::Expr::Kind::Imm && v->imm == 7);
    }
    // The atomic's own result assign DOES see the pre-atomic store fact:
    // *t0 = 7; a1 = *t0 (amo result); amoadd -> a1 folds to 7.
    {
        auto fn = oneBlock({dc::Stmt::makeStore(t0(), dc::Expr::makeImm(7), 4),
                            dc::Stmt::makeAssign(dc::rv::A1, load(t0())),
                            amo(),
                            dc::Stmt::makeAssign(dc::rv::A0,
                                                 dc::Expr::makeReg(dc::rv::A1))});
        dc::simplifyFunction(fn);
        const dc::Expr* v = retVal(fn);
        CHECK(v && ((v->kind == dc::Expr::Kind::Imm && v->imm == 7) ||
                    (v->kind == dc::Expr::Kind::Reg && v->reg == dc::rv::A1)));
    }
    // Store-DCE: an atomic between two stores to the same address observes
    // memory, so the earlier store must survive (it is not covered).
    {
        auto fn = oneBlock({dc::Stmt::makeStore(t0(), dc::Expr::makeImm(1), 4),
                            amo(),
                            dc::Stmt::makeStore(t0(), dc::Expr::makeImm(2), 4)});
        dc::simplifyFunction(fn);
        int stores = 0, atomics = 0;
        for (const auto& s : fn.blocks[0].stmts) {
            if (s.kind == dc::StmtKind::Store) {
                ++stores;
                if (s.atomic) ++atomics;
            }
        }
        CHECK(stores == 3);
        CHECK(atomics == 1);
    }
    // The atomic itself is never eliminated even when fully "covered".
    {
        auto fn = oneBlock({amo(),
                            dc::Stmt::makeStore(t0(), dc::Expr::makeImm(2), 4)});
        dc::simplifyFunction(fn);
        int atomics = 0;
        for (const auto& s : fn.blocks[0].stmts)
            if (s.kind == dc::StmtKind::Store && s.atomic) ++atomics;
        CHECK(atomics == 1);
    }

    // ---- interpreter ----
    struct FlatMem : dc::MemAccess {
        std::vector<uint8_t> bytes = std::vector<uint8_t>(0x2000, 0);
        bool read(dc::Addr addr, uint32_t size, uint32_t& out) override {
            out = 0;
            for (uint32_t i = 0; i < size; ++i) {
                if (addr + i >= bytes.size()) return false;
                out |= static_cast<uint32_t>(bytes[addr + i]) << (8 * i);
            }
            return true;
        }
        bool write(dc::Addr addr, uint32_t size, uint32_t val) override {
            for (uint32_t i = 0; i < size; ++i) {
                if (addr + i >= bytes.size()) return false;
                bytes[addr + i] = static_cast<uint8_t>(val >> (8 * i));
            }
            return true;
        }
        uint32_t word(uint32_t addr) const {
            return static_cast<uint32_t>(bytes[addr]) |
                   (static_cast<uint32_t>(bytes[addr + 1]) << 8) |
                   (static_cast<uint32_t>(bytes[addr + 2]) << 16) |
                   (static_cast<uint32_t>(bytes[addr + 3]) << 24);
        }
        void setWord(uint32_t addr, uint32_t v) {
            for (int i = 0; i < 4; ++i)
                bytes[addr + i] = static_cast<uint8_t>(v >> (8 * i));
        }
    };
    const uint32_t DATA = 0x1800;
    FlatMem mem;
    auto putInsn = [&](uint32_t pc, uint32_t w) {
        for (int i = 0; i < 4; ++i)
            mem.bytes[pc + i] = static_cast<uint8_t>(w >> (8 * i));
    };
    // Runs `count` instructions starting at 0x1000 with a1 = DATA (address),
    // a2 = operand. Returns the final a0.
    auto runSeq = [&](std::initializer_list<uint32_t> words, uint32_t operand,
                      uint32_t preset) -> dc::Sim {
        dc::Sim s;
        s.pc = 0x1000;
        s.regs[11] = DATA;
        s.regs[12] = operand;
        mem.setWord(DATA, preset);
        uint32_t pc = 0x1000;
        for (uint32_t w : words) {
            putInsn(pc, w);
            pc += 4;
        }
        for (uint32_t i = 0; i < words.size(); ++i) {
            CHECK(dc::stepInsn(s, mem) == 0);
        }
        return s;
    };
    const auto LR = AMO(0x02, 0, 11, 10);
    const auto SC = AMO(0x03, 12, 11, 10);
    const auto SW = [](uint32_t rs2, uint32_t rs1, uint32_t imm) {
        // sw rs2, imm(rs1): imm[11:5]<<25 | rs2<<20 | rs1<<15 | 2<<12 | imm[4:0]<<7 | 0x23
        const uint32_t u = static_cast<uint32_t>(imm) & 0xfff;
        return ((u >> 5) << 25) | (rs2 << 20) | (rs1 << 15) | (2u << 12) |
               ((u & 31) << 7) | 0x23u;
    };

    // lr.w + sc.w success: reservation matches, word is stored, rd = 0.
    {
        dc::Sim s = runSeq({LR, SC}, 0xAABBCCDD, 0x11223344);
        CHECK(s.regs[10] == 0);
        CHECK(mem.word(DATA) == 0xAABBCCDD);
    }
    // sc.w without a reservation fails: rd = 1, memory untouched.
    {
        mem.setWord(DATA, 0x11223344);
        dc::Sim s;
        s.pc = 0x1000;
        s.regs[11] = DATA;
        s.regs[12] = 0xAABBCCDD;
        putInsn(0x1000, SC);
        CHECK(dc::stepInsn(s, mem) == 0);
        CHECK(s.regs[10] == 1);
        CHECK(mem.word(DATA) == 0x11223344);
    }
    // A plain store to the reserved word clears the reservation.
    {
        dc::Sim s = runSeq({LR, SW(12, 11, 0), SC}, 0x55667788, 0x11223344);
        CHECK(s.regs[10] == 1);                    // sc failed
        CHECK(mem.word(DATA) == 0x55667788);       // the sw landed
    }
    // Interval-intersection invalidation: any store whose byte range
    // touches [DATA, DATA+4) clears the reservation — including stores
    // that begin INSIDE the word or overlap only its tail.
    const auto SH = [](uint32_t rs2, uint32_t rs1, uint32_t imm) {
        const uint32_t u = static_cast<uint32_t>(imm) & 0xfff;
        return ((u >> 5) << 25) | (rs2 << 20) | (rs1 << 15) | (1u << 12) |
               ((u & 31) << 7) | 0x23u;
    };
    const auto SB = [](uint32_t rs2, uint32_t rs1, uint32_t imm) {
        const uint32_t u = static_cast<uint32_t>(imm) & 0xfff;
        return ((u >> 5) << 25) | (rs2 << 20) | (rs1 << 15) | (0u << 12) |
               ((u & 31) << 7) | 0x23u;
    };
    const auto FSW = [](uint32_t frs2, uint32_t rs1, uint32_t imm) {
        const uint32_t u = static_cast<uint32_t>(imm) & 0xfff;
        return ((u >> 5) << 25) | (frs2 << 20) | (rs1 << 15) | (2u << 12) |
               ((u & 31) << 7) | 0x27u;
    };
    const auto FSD = [](uint32_t frs2, uint32_t rs1, uint32_t imm) {
        const uint32_t u = static_cast<uint32_t>(imm) & 0xfff;
        return ((u >> 5) << 25) | (frs2 << 20) | (rs1 << 15) | (3u << 12) |
               ((u & 31) << 7) | 0x27u;
    };
    {   // sw at DATA+1: begins inside the reserved word.
        dc::Sim s = runSeq({LR, SW(12, 11, 1), SC}, 0x55667788, 0x11223344);
        CHECK(s.regs[10] == 1);
    }
    {   // sw at DATA+3: overlaps only the word's last byte.
        dc::Sim s = runSeq({LR, SW(12, 11, 3), SC}, 0x55667788, 0x11223344);
        CHECK(s.regs[10] == 1);
    }
    {   // sh at DATA+1 and sb at DATA+2: narrow interior overlaps.
        dc::Sim s = runSeq({LR, SH(12, 11, 1), SC}, 0x5566, 0x11223344);
        CHECK(s.regs[10] == 1);
        dc::Sim s2 = runSeq({LR, SB(12, 11, 2), SC}, 0x55, 0x11223344);
        CHECK(s2.regs[10] == 1);
    }
    {   // fsd at DATA+1: 8-byte FP store starting inside the word.
        dc::Sim s = runSeq({LR, FSD(1, 11, 1), SC}, 0x55667788, 0x11223344);
        CHECK(s.regs[10] == 1);
    }
    {   // fsw at DATA+2: 4-byte FP store overlapping the tail.
        dc::Sim s = runSeq({LR, FSW(1, 11, 2), SC}, 0x55667788, 0x11223344);
        CHECK(s.regs[10] == 1);
    }
    {   // Adjacent non-overlapping stores must NOT invalidate.
        dc::Sim s = runSeq({LR, SW(12, 11, -4), SC}, 0x55667788, 0x11223344);
        CHECK(s.regs[10] == 0);                    // sc succeeded
        dc::Sim s2 = runSeq({LR, SW(12, 11, 4), SC}, 0x55667788, 0x11223344);
        CHECK(s2.regs[10] == 0);
    }
    {   // An AMO beginning inside the reserved word invalidates it.
        mem.setWord(DATA, 0x11223344);
        dc::Sim s;
        s.pc = 0x1000;
        s.regs[11] = DATA;
        s.regs[12] = 5;
        putInsn(0x1000, LR);
        putInsn(0x1004, AMO(0x00, 12, 11, 10));
        putInsn(0x1008, SC);
        CHECK(dc::stepInsn(s, mem) == 0);            // lr.w @ DATA
        CHECK(s.reservationAddr == DATA);
        s.regs[11] = DATA + 1;                       // amoadd @ DATA+1
        CHECK(dc::stepInsn(s, mem) == 0);
        s.regs[11] = DATA;                           // sc.w @ DATA
        CHECK(dc::stepInsn(s, mem) == 0);
        CHECK(s.regs[10] == 1);                      // sc failed
    }
    // lr.w records the reservation; a following sc.w to the same address
    // succeeds and consumes it.
    {
        dc::Sim s;
        s.pc = 0x1000;
        s.regs[11] = DATA;
        s.regs[12] = 0x99;
        mem.setWord(DATA, 0x11223344);
        putInsn(0x1000, LR);
        putInsn(0x1004, SC);
        CHECK(dc::stepInsn(s, mem) == 0);   // lr.w
        CHECK(s.regs[10] == 0x11223344);
        CHECK(s.reservationAddr == DATA);
        CHECK(dc::stepInsn(s, mem) == 0);   // sc.w
        CHECK(s.regs[10] == 0);             // success
        CHECK(s.reservationAddr == dc::Sim::kNoReservation);
        CHECK(mem.word(DATA) == 0x99);
    }

    // Every AMO: rd = old word, memory = f(old, rs2).
    const uint32_t OLD = 0x11223344, VAL = 0x01020304;
    struct Expect { uint32_t f5; uint32_t nw; };
    const Expect cases[] = {
        {0x00, OLD + VAL},   // amoadd
        {0x01, VAL},         // amoswap
        {0x04, OLD ^ VAL},   // amoxor
        {0x0c, OLD & VAL},   // amoand
        {0x08, OLD | VAL},   // amoor
        {0x10, OLD < VAL ? OLD : VAL},  // amomin (signed; OLD>0 here)
        {0x14, OLD < VAL ? VAL : OLD},  // amomax
        {0x18, OLD < VAL ? OLD : VAL},  // amominu
        {0x1c, OLD < VAL ? VAL : OLD},  // amomaxu
    };
    for (const auto& c : cases) {
        mem.setWord(DATA, OLD);
        dc::Sim s;
        s.pc = 0x1000;
        s.regs[11] = DATA;
        s.regs[12] = VAL;
        putInsn(0x1000, AMO(c.f5, 12, 11, 10));
        CHECK(dc::stepInsn(s, mem) == 0);
        CHECK(s.regs[10] == OLD);
        CHECK(mem.word(DATA) == c.nw);
    }
    // Signed min/max edge: OLD = INT32_MIN (negative), VAL = 1.
    {
        const uint32_t NEG = 0x80000001u;
        mem.setWord(DATA, NEG);
        dc::Sim s;
        s.pc = 0x1000;
        s.regs[11] = DATA;
        s.regs[12] = 1;
        putInsn(0x1000, AMO(0x10, 12, 11, 10));  // amomin
        CHECK(dc::stepInsn(s, mem) == 0);
        CHECK(mem.word(DATA) == NEG);           // signed min picks NEG
        mem.setWord(DATA, NEG);
        dc::Sim s2;
        s2.pc = 0x1000;
        s2.regs[11] = DATA;
        s2.regs[12] = 1;
        putInsn(0x1000, AMO(0x14, 12, 11, 10));  // amomax
        CHECK(dc::stepInsn(s2, mem) == 0);
        CHECK(mem.word(DATA) == 1);             // signed max picks 1
        // Unsigned: NEG >u 1 so minu = 1, maxu = NEG.
        mem.setWord(DATA, NEG);
        dc::Sim s3;
        s3.pc = 0x1000;
        s3.regs[11] = DATA;
        s3.regs[12] = 1;
        putInsn(0x1000, AMO(0x18, 12, 11, 10));  // amominu
        CHECK(dc::stepInsn(s3, mem) == 0);
        CHECK(mem.word(DATA) == 1);
        mem.setWord(DATA, NEG);
        dc::Sim s4;
        s4.pc = 0x1000;
        s4.regs[11] = DATA;
        s4.regs[12] = 1;
        putInsn(0x1000, AMO(0x1c, 12, 11, 10));  // amomaxu
        CHECK(dc::stepInsn(s4, mem) == 0);
        CHECK(mem.word(DATA) == NEG);
    }
    // An AMO write clears a reservation on the same address.
    {
        mem.setWord(DATA, 0x11223344);
        dc::Sim s;
        s.pc = 0x1000;
        s.regs[11] = DATA;
        s.regs[12] = 5;
        putInsn(0x1000, LR);
        putInsn(0x1004, AMO(0x00, 12, 11, 10));  // amoadd clears reservation
        putInsn(0x1008, SC);
        CHECK(dc::stepInsn(s, mem) == 0);
        CHECK(dc::stepInsn(s, mem) == 0);
        CHECK(dc::stepInsn(s, mem) == 0);
        CHECK(s.regs[10] == 1);                  // sc failed
    }
    // .d and reserved funct5 fault in the interpreter too.
    {
        dc::Sim s;
        s.pc = 0x1000;
        s.regs[11] = DATA;
        putInsn(0x1000, AMO(0x02, 0, 11, 10, 0, 3));  // lr.d
        CHECK(dc::stepInsn(s, mem) == -1);
        dc::Sim s2;
        s2.pc = 0x1000;
        s2.regs[11] = DATA;
        putInsn(0x1000, AMO(0x05, 0, 11, 10));        // reserved funct5
        CHECK(dc::stepInsn(s2, mem) == -1);
        dc::Sim s3;
        s3.pc = 0x1000;
        s3.regs[11] = DATA;
        putInsn(0x1000, AMO(0x02, 5, 11, 10));        // lr.w rs2 != 0
        CHECK(dc::stepInsn(s3, mem) == -1);
    }
}

// ---- interpreter audit regressions ----------------------------------------

void testInterpAuditFixes() {
    struct FlatMem : dc::MemAccess {
        std::vector<uint8_t> bytes = std::vector<uint8_t>(0x2000, 0);
        bool read(dc::Addr addr, uint32_t size, uint32_t& out) override {
            out = 0;
            for (uint32_t i = 0; i < size; ++i) {
                if (addr + i >= bytes.size()) return false;
                out |= static_cast<uint32_t>(bytes[addr + i]) << (8 * i);
            }
            return true;
        }
        bool write(dc::Addr addr, uint32_t size, uint32_t val) override {
            for (uint32_t i = 0; i < size; ++i) {
                if (addr + i >= bytes.size()) return false;
                bytes[addr + i] = static_cast<uint8_t>(val >> (8 * i));
            }
            return true;
        }
        void setWord(uint32_t addr, uint32_t v) {
            for (int i = 0; i < 4; ++i)
                bytes[addr + i] = static_cast<uint8_t>(v >> (8 * i));
        }
    };
    FlatMem mem;
    const auto putInsn = [&](uint32_t pc, uint32_t w) {
        for (int i = 0; i < 4; ++i)
            mem.bytes[pc + i] = static_cast<uint8_t>(w >> (8 * i));
    };
    // csrw: funct3=1, rd=x0. csrr: funct3=2, rs1=x0.
    const auto CSRRW = [](uint32_t csr, uint32_t rs1) {
        return (csr << 20) | (rs1 << 15) | (1u << 12) | 0x73u;
    };
    const auto CSRRS = [](uint32_t csr, uint32_t rd) {
        return (csr << 20) | (2u << 12) | (rd << 7) | 0x73u;
    };
    // Runs words at 0x1000.. and returns the Sim.
    const auto run = [&](std::initializer_list<uint32_t> words,
                         uint32_t a0 = 0) -> dc::Sim {
        dc::Sim s;
        s.pc = 0x1000;
        s.regs[10] = a0;
        uint32_t pc = 0x1000;
        for (uint32_t w : words) {
            putInsn(pc, w);
            pc += 4;
        }
        for (size_t i = 0; i < words.size(); ++i)
            CHECK(dc::stepInsn(s, mem) == 0);
        return s;
    };

    // NOTE: 32-bit fetch at pc == 2 (mod 4) is intentionally NOT a fault —
    // the emulator is permissive about fetch alignment (documented
    // divergence; the fixture packs functions at unaligned addresses).

    // sstatus is a view of mstatus: csrw sstatus must update the bits
    // sret reads (SIE=1, SPIE=5, SPP=8); csrr sstatus masks mstatus.
    {
        dc::Sim s = run({CSRRW(0x100, 10),          // csrw sstatus, a0
                         CSRRS(0x300, 11)},        // csrr a1, mstatus
                        0x122);                    // SIE|SPIE|SPP
        CHECK(s.regs[11] == 0x122);
    }
    {
        dc::Sim s = run({CSRRW(0x300, 10),          // csrw mstatus, a0
                         CSRRS(0x100, 11)},        // csrr a1, sstatus
                        0x122 | (1u << 20));       // + TVM (not in sstatus)
        CHECK(s.regs[11] == 0x122);
    }

    // Machine-mode counters read the step counter like the user ones, and
    // writes to them are ignored.
    {
        dc::Sim s = run({CSRRS(0xc00, 10),          // csrr a0, cycle
                         CSRRS(0xb00, 11),          // csrr a1, mcycle
                         CSRRW(0xb00, 10),          // csrw mcycle, a0
                         CSRRS(0xb00, 12),          // csrr a2, mcycle
                         CSRRS(0xb80, 13)},        // csrr a3, mcycleh
                        0);
        CHECK(s.regs[10] != 0);
        CHECK(s.regs[11] == s.regs[10] + 1);       // one step later
        CHECK(s.regs[12] == s.regs[11] + 2);       // write was ignored
        CHECK(s.regs[13] == 0);
    }
}

// ---- project save/load ---------------------------------------------------

namespace {

bool sameProjectBytes(const char* a, const char* b) {
    std::ifstream fa(a, std::ios::binary), fb(b, std::ios::binary);
    std::string ba((std::istreambuf_iterator<char>(fa)), std::istreambuf_iterator<char>());
    std::string bb((std::istreambuf_iterator<char>(fb)), std::istreambuf_iterator<char>());
    return ba == bb;
}

void writeRaw(const char* path, const std::vector<uint8_t>& bytes) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(reinterpret_cast<const char*>(bytes.data()),
              static_cast<std::streamsize>(bytes.size()));
}

std::vector<uint8_t> readRaw(const char* path) {
    std::ifstream in(path, std::ios::binary);
    return std::vector<uint8_t>(std::istreambuf_iterator<char>(in),
                                std::istreambuf_iterator<char>());
}

void testProjectSaveLoad() {
    const char* path = "dc_test_project.dcp";
    const char* path2 = "dc_test_project2.dcp";

    dc::ProjectData project;
    // Saved sorted by (addr, name); keep the expected order identical.
    project.symbolNames = {{0x1000, "add"}, {0x1018, "mysum"}, {0x2000, "gvar"}};

    dc::SigOverride sig;
    sig.returnsValue = true;
    sig.hasRetType = true;
    sig.retType = "uint32_t";
    sig.hasParams = true;
    sig.params = {"int32_t", "uint8_t *"};
    project.typeOverrides[0x1018] = sig;
    dc::SigOverride vac;
    vac.returnsValue = false;
    project.typeOverrides[0x1078] = vac;

    dc::StructMemberOverride mem;
    mem.name = "field_";
    mem.offset = -8;
    mem.width = 4;
    mem.type = "int32_t";
    dc::StructOverride so;
    so.name = "Point";
    so.members = {mem};
    dc::StructMemberOverride mem2 = mem;
    mem2.name = "other";
    mem2.offset = 16;
    so.members.push_back(mem2);
    project.structOverrides[0x1018][10] = so;
    project.structOverrides[0x1018][11] = so;

    project.regNames[0x1018][10] = "acc";
    project.regNames[0x1018][11] = "idx";
    project.regNames[0x1078][8] = "spare";

    dc::FrameSlot fs;
    fs.fbreg = -36;
    fs.name = "local_0";
    fs.type = "int32_t";
    fs.width = 4;
    fs.isParam = false;
    fs.structName = "Point";
    fs.structMembers = {mem};
    fs.structSize = 24;
    dc::FrameSlot fsParam;
    fsParam.fbreg = -8;
    fsParam.name = "k";
    fsParam.type = "int32_t";
    fsParam.width = 4;
    fsParam.isParam = true;
    project.frameSlots[0x1018] = {fs, fsParam};

    dc::SourceLoc loc;
    loc.file = "dbg.c";
    loc.line = 42;
    project.sourceLocs[0x1018] = loc;

    dc::LineMark mark;
    mark.addr = 0x1018;
    mark.file = "dbg.c";
    mark.line = 43;
    project.lineMarks[0x1018] = {mark};
    dc::LineMark mark2 = mark;
    mark2.addr = 0x101c;
    mark2.line = 44;
    project.lineMarks[0x1018].push_back(mark2);

    // v2 fields: externals have no address so they persist as an ordered
    // (old, new) rename chain; the fingerprint is an opaque u64 here.
    project.externalRenames = {{"ext_fn", "my_ext_fn"},
                               {"my_ext_fn", "final_ext"},
                               {"ext_obj", "my_ext_obj"}};
    project.elfFingerprint = 0x9e3779b97f4a7c15ull;

    std::string error;
    CHECK(dc::saveProject(path, project));
    CHECK(dc::saveProject(path2, project));
    CHECK(sameProjectBytes(path, path2));  // deterministic

    auto loaded = dc::loadProject(path);
    CHECK(loaded.has_value());
    if (!loaded) return;
    const dc::ProjectData& got = *loaded;

    // Re-saving the loaded project must produce identical bytes: every
    // serialized field round-tripped.
    CHECK(dc::saveProject(path2, got));
    CHECK(sameProjectBytes(path, path2));

    CHECK(got.symbolNames == project.symbolNames);
    CHECK(got.typeOverrides.size() == 2);
    CHECK(got.typeOverrides.at(0x1018).retType == "uint32_t");
    CHECK(got.typeOverrides.at(0x1018).params.size() == 2);
    CHECK(!got.typeOverrides.at(0x1078).returnsValue);
    CHECK(got.structOverrides.at(0x1018).at(10).name == "Point");
    CHECK(got.structOverrides.at(0x1018).at(11).members.size() == 2);
    CHECK(got.structOverrides.at(0x1018).at(10).members[0].offset == -8);
    CHECK(got.regNames.at(0x1018).at(10) == "acc");
    CHECK(got.frameSlots.at(0x1018).size() == 2);
    CHECK(got.frameSlots.at(0x1018)[0].fbreg == -36);
    CHECK(got.frameSlots.at(0x1018)[0].structMembers.size() == 1);
    CHECK(got.frameSlots.at(0x1018)[1].isParam);
    CHECK(got.sourceLocs.at(0x1018).line == 42);
    CHECK(got.lineMarks.at(0x1018).size() == 2);
    CHECK(got.lineMarks.at(0x1018)[1].line == 44);
    CHECK(got.externalRenames == project.externalRenames);
    CHECK(got.elfFingerprint == project.elfFingerprint);

    // Empty project round-trips too.
    dc::ProjectData empty;
    CHECK(dc::saveProject(path, empty));
    auto gotEmpty = dc::loadProject(path);
    CHECK(gotEmpty.has_value());
    if (gotEmpty) {
        CHECK(gotEmpty->symbolNames.empty());
        CHECK(gotEmpty->typeOverrides.empty());
        CHECK(gotEmpty->frameSlots.empty());
        CHECK(gotEmpty->externalRenames.empty());
        CHECK(!gotEmpty->elfFingerprint.has_value());
    }

    // Malformed inputs: every variant must fail cleanly with an error.
    const auto valid = readRaw(path);
    auto expectFail = [&](const std::vector<uint8_t>& bytes, const char* what) {
        writeRaw(path, bytes);
        auto res = dc::loadProject(path);
        CHECK(!res.has_value());
        CHECK(!res.error.empty());
        (void)what;
    };
    expectFail({}, "empty file");
    expectFail({'N', 'O', 'T', 'A', 'P', 'R', 'O', 'J'}, "bad magic");
    {   // bad version
        std::vector<uint8_t> b = {'D', 'C', 'P', 'J', 0, 0, 0, 99};
        expectFail(b, "bad version");
    }
    {   // header only is legal (all sections optional)
        std::vector<uint8_t> b = {'D', 'C', 'P', 'J', 1, 0, 0, 0};
        writeRaw(path, b);
        auto res = dc::loadProject(path);
        CHECK(res.has_value());
    }
    {   // trailing garbage
        std::vector<uint8_t> b = valid;
        b.push_back(0);
        expectFail(b, "trailing byte");
    }
    {   // unknown section tag
        std::vector<uint8_t> b = {'D', 'C', 'P', 'J', 1, 0, 0, 0,
                                  99, 0, 0, 0, 0, 0, 0, 0};
        expectFail(b, "unknown tag");
    }
    {   // duplicate section
        std::vector<uint8_t> b = {'D', 'C', 'P', 'J', 1, 0, 0, 0,
                                  1, 0, 0, 0, 0, 0, 0, 0,
                                  1, 0, 0, 0, 0, 0, 0, 0};
        expectFail(b, "duplicate section");
    }
    {   // absurd record count
        std::vector<uint8_t> b = {'D', 'C', 'P', 'J', 1, 0, 0, 0,
                                  1, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF};
        expectFail(b, "huge count");
    }
    {   // truncated mid-record
        std::vector<uint8_t> b = valid;
        b.resize(b.size() - 3);
        expectFail(b, "truncated tail");
    }
    std::remove(path);
    std::remove(path2);
}

// RV32F/RV32D coverage: decode, lift to FP IR, constant folding, and
// emulator execution for the main opcode groups.
void testFp() {
    dc::Insn insn;
    std::string error;
    const auto R = [](uint32_t f7, uint32_t rs2, uint32_t rs1, uint32_t f3,
                      uint32_t rd, uint32_t op) {
        return (f7 << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | op;
    };
    const auto I = [](uint32_t imm12, uint32_t rs1, uint32_t f3, uint32_t rd,
                      uint32_t op) {
        return (imm12 << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | op;
    };
    const auto S = [](uint32_t imm, uint32_t rs2, uint32_t rs1, uint32_t f3,
                      uint32_t op) {
        return ((imm >> 5) << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) |
               ((imm & 31) << 7) | op;
    };

    // ---- decode ----
    CHECK(dc::decodeInsn(0x1000, I(8, 10, 2, 1, 0x07), insn));   // flw f1,8(a0)
    CHECK(insn.id == dc::InsnId::Flw);
    CHECK(dc::decodeInsn(0x1000, I(16, 11, 3, 2, 0x07), insn));  // fld f2,16(a1)
    CHECK(insn.id == dc::InsnId::Fld);
    CHECK(dc::decodeInsn(0x1000, S(4, 3, 12, 2, 0x27), insn));   // fsw f3,4(a2)
    CHECK(insn.id == dc::InsnId::Fsw);
    CHECK(dc::decodeInsn(0x1000, S(8, 4, 12, 3, 0x27), insn));   // fsd f4,8(a2)
    CHECK(insn.id == dc::InsnId::Fsd);
    CHECK(dc::decodeInsn(0x1000, R(0x00, 3, 2, 0, 1, 0x53), insn));  // fadd.s
    CHECK(insn.id == dc::InsnId::FpArith);
    CHECK(dc::decodeInsn(0x1000, R(0x01, 3, 2, 0, 1, 0x53), insn));  // fadd.d
    CHECK(insn.id == dc::InsnId::FpArith);
    CHECK(dc::decodeInsn(0x1000, R(0x50, 2, 1, 2, 10, 0x53), insn)); // feq.s a0
    CHECK(insn.id == dc::InsnId::FpArith);
    CHECK(dc::decodeInsn(0x1000, R(0x60, 0, 1, 0, 10, 0x53), insn)); // fcvt.w.s
    CHECK(insn.id == dc::InsnId::FpArith);
    CHECK(dc::decodeInsn(0x1000, R(0x70, 0, 1, 0, 10, 0x53), insn)); // fmv.x.w
    CHECK(insn.id == dc::InsnId::FpArith);
    CHECK(dc::decodeInsn(0x1000, R(0x78, 0, 10, 0, 1, 0x53), insn)); // fmv.w.x
    CHECK(insn.id == dc::InsnId::FpArith);
    CHECK(dc::decodeInsn(0x1000, R(0x10, 3, 2, 0, 1, 0x43), insn));  // fmadd.s
    CHECK(insn.id == dc::InsnId::FpFma);
    CHECK(dc::decodeInsn(0x1000, R(0x11, 3, 2, 0, 1, 0x4f), insn));  // fnmadd.d
    CHECK(insn.id == dc::InsnId::FpFma);
    // Reserved: Q fmt, fmv.x.d/fmv.d.x/fcvt.l.* on RV32, bad funct3.
    CHECK(!dc::decodeInsn(0x1000, R(0x03, 3, 2, 0, 1, 0x53), insn));  // fmt=3
    CHECK(!dc::decodeInsn(0x1000, R(0x71, 0, 1, 0, 10, 0x53), insn)); // fmv.x.d
    CHECK(!dc::decodeInsn(0x1000, R(0x72, 0, 10, 0, 1, 0x53), insn)); // fmv.d.x
    CHECK(!dc::decodeInsn(0x1000, R(0x60, 2, 1, 0, 10, 0x53), insn)); // fcvt.l.s
    CHECK(!dc::decodeInsn(0x1000, R(0x00, 3, 2, 5, 1, 0x53), insn)); // rm=5 reserved

    // ---- lift ----
    auto lifted = dc::liftInsn(insn);  // last decode was invalid; re-decode below
    CHECK(dc::decodeInsn(0x1000, R(0x00, 3, 2, 0, 1, 0x53), insn));
    lifted = dc::liftInsn(insn);
    CHECK(lifted.stmts.size() == 1);
    CHECK(lifted.stmts[0].dst == dc::rv::fpRegAt(1));
    CHECK(lifted.stmts[0].value->kind == dc::Expr::Kind::Bin);
    CHECK(lifted.stmts[0].value->binOp == dc::BinOp::FAddS);
    CHECK(lifted.stmts[0].value->width == 4);

    CHECK(dc::decodeInsn(0x1000, R(0x60, 0, 1, 0, 10, 0x53), insn)); // fcvt.w.s
    lifted = dc::liftInsn(insn);
    CHECK(lifted.stmts[0].dst == 10);  // integer rd
    CHECK(lifted.stmts[0].value->kind == dc::Expr::Kind::Un);
    CHECK(lifted.stmts[0].value->unOp == dc::UnOp::FCvtWS);

    CHECK(dc::decodeInsn(0x1000, I(8, 10, 2, 1, 0x07), insn));  // flw
    lifted = dc::liftInsn(insn);
    CHECK(lifted.stmts[0].dst == dc::rv::fpRegAt(1));
    CHECK(lifted.stmts[0].value->kind == dc::Expr::Kind::Load);
    CHECK(lifted.stmts[0].value->fpSize == 4);

    CHECK(dc::decodeInsn(0x1000, S(4, 3, 12, 2, 0x27), insn));  // fsw
    lifted = dc::liftInsn(insn);
    CHECK(lifted.stmts[0].kind == dc::StmtKind::Store);
    CHECK(lifted.stmts[0].fpSize == 4);

    CHECK(dc::decodeInsn(0x1000, R(0x10, 3, 2, 0, 1, 0x43), insn));  // fmadd.s
    lifted = dc::liftInsn(insn);
    CHECK(lifted.stmts[0].value->kind == dc::Expr::Kind::Fma);
    CHECK(lifted.stmts[0].value->fmaOp == 0);
    CHECK(lifted.stmts[0].value->width == 4);

    // ---- IR constant folding ----
    const auto fimm = [](uint32_t bits) { return dc::Expr::makeFImm(bits, 4); };
    // 1.5f + 2.25f = 3.75f = 0x40700000
    auto e = dc::Expr::makeBin(dc::BinOp::FAddS, fimm(0x3fc00000), fimm(0x40100000));
    CHECK(e->kind == dc::Expr::Kind::FImm);
    CHECK(static_cast<uint32_t>(e->imm) == 0x40700000u);
    // feq.s 1.0,1.0 -> Imm 1
    e = dc::Expr::makeBin(dc::BinOp::FEqS, fimm(0x3f800000), fimm(0x3f800000));
    CHECK(e->kind == dc::Expr::Kind::Imm && e->imm == 1);
    // fadd with NaN operand -> canonical NaN 0x7fc00000
    e = dc::Expr::makeBin(dc::BinOp::FAddS, fimm(0x7fc00000), fimm(0x3f800000));
    CHECK(e->kind == dc::Expr::Kind::FImm);
    CHECK(static_cast<uint32_t>(e->imm) == 0x7fc00000u);
    // flt.s with NaN -> 0
    e = dc::Expr::makeBin(dc::BinOp::FLtS, fimm(0x7fc00000), fimm(0x3f800000));
    CHECK(e->kind == dc::Expr::Kind::Imm && e->imm == 0);
    // fmin.s(+0,-0) -> -0 (0x80000000)
    e = dc::Expr::makeBin(dc::BinOp::FMinS, fimm(0x00000000), fimm(0x80000000));
    CHECK(e->kind == dc::Expr::Kind::FImm);
    CHECK(static_cast<uint32_t>(e->imm) == 0x80000000u);
    // fsgnj.s: sign of b onto a: a=1.0(0x3f800000), b=-2.0(0xc0000000) -> -1.0
    e = dc::Expr::makeBin(dc::BinOp::FSGnjS, fimm(0x3f800000), fimm(0xc0000000));
    CHECK(e->kind == dc::Expr::Kind::FImm);
    CHECK(static_cast<uint32_t>(e->imm) == 0xbf800000u);
    // fsqrt.s 4.0 -> 2.0 (0x40000000); fsqrt.s -1 -> canonical NaN
    e = dc::Expr::makeUn(dc::UnOp::FSqrtS, fimm(0x40800000));
    CHECK(e->kind == dc::Expr::Kind::FImm);
    CHECK(static_cast<uint32_t>(e->imm) == 0x40000000u);
    e = dc::Expr::makeUn(dc::UnOp::FSqrtS, fimm(0xbf800000));
    CHECK(e->kind == dc::Expr::Kind::FImm);
    CHECK(static_cast<uint32_t>(e->imm) == 0x7fc00000u);
    // fclass.s +0 -> bit4 (16); -inf -> bit0 (1); qNaN -> bit9 (512)
    e = dc::Expr::makeUn(dc::UnOp::FClassS, fimm(0x00000000));
    CHECK(e->kind == dc::Expr::Kind::Imm && e->imm == 16);
    e = dc::Expr::makeUn(dc::UnOp::FClassS, fimm(0xff800000));
    CHECK(e->kind == dc::Expr::Kind::Imm && e->imm == 1);
    e = dc::Expr::makeUn(dc::UnOp::FClassS, fimm(0x7fc00000));
    CHECK(e->kind == dc::Expr::Kind::Imm && e->imm == 512);
    // fcvt.w.s 2.5 -> 2 (round-to-nearest-even via nearbyint); fcvt.w.s NaN -> INT32_MAX
    e = dc::Expr::makeUn(dc::UnOp::FCvtWS, fimm(0x40200000));
    CHECK(e->kind == dc::Expr::Kind::Imm && e->imm == 2);
    e = dc::Expr::makeUn(dc::UnOp::FCvtWS, fimm(0x7fc00000));
    CHECK(e->kind == dc::Expr::Kind::Imm && e->imm == 2147483647);
    // fcvt.wu.s -1.0 -> 0
    e = dc::Expr::makeUn(dc::UnOp::FCvtWUS, fimm(0xbf800000));
    CHECK(e->kind == dc::Expr::Kind::Imm && e->imm == 0);
    // fcvt.s.w int 3 -> 3.0f (0x40400000)
    e = dc::Expr::makeUn(dc::UnOp::FCvtSW, dc::Expr::makeImm(3));
    CHECK(e->kind == dc::Expr::Kind::FImm);
    CHECK(static_cast<uint32_t>(e->imm) == 0x40400000u);
    // fcvt.s.d: double 1.5 (0x3ff8000000000000) -> float 1.5 (0x3fc00000)
    {
        auto d = dc::Expr::makeFImm(0x3ff8000000000000ll, 8);
        e = dc::Expr::makeUn(dc::UnOp::FCvtSD, d);
        CHECK(e->kind == dc::Expr::Kind::FImm);
        CHECK(static_cast<uint32_t>(e->imm) == 0x3fc00000u);
    }
    // fcvt.s.h: fp16 1.0 (0x3c00) -> float 1.0 (0x3f800000); subnormal
    // fp16 0x0001 (2^-24) -> float 0x33800000.
    e = dc::Expr::makeUn(dc::UnOp::FCvtSH, dc::Expr::makeImm(0x3c00));
    CHECK(e->kind == dc::Expr::Kind::FImm);
    CHECK(static_cast<uint32_t>(e->imm) == 0x3f800000u);
    e = dc::Expr::makeUn(dc::UnOp::FCvtSH, dc::Expr::makeImm(0x0001));
    CHECK(e->kind == dc::Expr::Kind::FImm);
    CHECK(static_cast<uint32_t>(e->imm) == 0x33800000u);
    // fcvt.s.b: bf16 1.0 (0x3f80) -> float 1.0 (0x3f800000).
    e = dc::Expr::makeUn(dc::UnOp::FCvtSB, dc::Expr::makeImm(0x3f80));
    CHECK(e->kind == dc::Expr::Kind::FImm);
    CHECK(static_cast<uint32_t>(e->imm) == 0x3f800000u);
    // fcvt.h.s / fcvt.b.s: fp16/bf16 results have no FImm width -> no fold.
    e = dc::Expr::makeUn(dc::UnOp::FCvtHS, fimm(0x3f800000));
    CHECK(e->kind == dc::Expr::Kind::Un && e->unOp == dc::UnOp::FCvtHS);
    e = dc::Expr::makeUn(dc::UnOp::FCvtBS, fimm(0x3f800000));
    CHECK(e->kind == dc::Expr::Kind::Un && e->unOp == dc::UnOp::FCvtBS);
    // fcvtxn: double 1.5 -> float 1.5 (exact); double 1.0+2^-40 ->
    // round-to-odd float 0x3f800001 (truncated mantissa forced odd).
    {
        auto d = dc::Expr::makeFImm(0x3ff8000000000000ll, 8);
        e = dc::Expr::makeUn(dc::UnOp::FCvtTO, d);
        CHECK(e->kind == dc::Expr::Kind::FImm);
        CHECK(static_cast<uint32_t>(e->imm) == 0x3fc00000u);
        auto d2 = dc::Expr::makeFImm(0x3ff0000000001000ll, 8);
        e = dc::Expr::makeUn(dc::UnOp::FCvtTO, d2);
        CHECK(e->kind == dc::Expr::Kind::FImm);
        CHECK(static_cast<uint32_t>(e->imm) == 0x3f800001u);
    }
    // fmadd.s 2*3+4 = 10.0f (0x41200000)
    e = dc::Expr::makeFma(0, 4, fimm(0x40000000), fimm(0x40400000), fimm(0x40800000));
    CHECK(e->kind == dc::Expr::Kind::FImm);
    CHECK(static_cast<uint32_t>(e->imm) == 0x41200000u);

    // ---- emulator ----
    struct FlatMem : dc::MemAccess {
        std::vector<uint8_t> bytes = std::vector<uint8_t>(0x2000, 0);
        bool read(dc::Addr addr, uint32_t size, uint32_t& out) override {
            out = 0;
            for (uint32_t i = 0; i < size; ++i) {
                if (addr + i >= bytes.size()) return false;
                out |= static_cast<uint32_t>(bytes[addr + i]) << (8 * i);
            }
            return true;
        }
        bool write(dc::Addr addr, uint32_t size, uint32_t val) override {
            for (uint32_t i = 0; i < size; ++i) {
                if (addr + i >= bytes.size()) return false;
                bytes[addr + i] = static_cast<uint8_t>(val >> (8 * i));
            }
            return true;
        }
    };
    FlatMem mem;
    auto runFp = [&](uint32_t w, uint64_t f1, uint64_t f2) -> uint64_t {
        for (int i = 0; i < 4; ++i)
            mem.bytes[0x1000 + i] = static_cast<uint8_t>(w >> (8 * i));
        dc::Sim s;
        s.pc = 0x1000;
        s.fregs[1] = f1;
        s.fregs[2] = f2;
        CHECK(dc::stepInsn(s, mem) == 0);
        return s.fregs[1];
    };
    // fadd.s f1,f1,f2: 1.0f + 2.0f = 3.0f = 0x40400000, NaN-boxed to
    // 0xFFFFFFFF40400000 in the 64-bit f register (FLEN=64 boxing).
    CHECK(runFp(R(0x00, 2, 1, 0, 1, 0x53), 0x3f800000, 0x40000000) ==
          0xFFFFFFFF40400000ull);
    // fmul.d f1,f1,f2: 1.0 * 2.0 = 2.0 = 0x4000000000000000 (f7=0x09).
    CHECK(runFp(R(0x09, 2, 1, 0, 1, 0x53), 0x3ff0000000000000ull,
                0x4000000000000000ull) == 0x4000000000000000ull);
    // fmin.s(+0,-0) -> -0 bits in low word.
    {
        for (int i = 0; i < 4; ++i)
            mem.bytes[0x1000 + i] = static_cast<uint8_t>(
                R(0x05, 2, 1, 0, 1, 0x53) >> (8 * i));
        dc::Sim s;
        s.pc = 0x1000;
        s.fregs[1] = 0;
        s.fregs[2] = 0x80000000ull;
        CHECK(dc::stepInsn(s, mem) == 0);
        CHECK((s.fregs[1] & 0xffffffffull) == 0x80000000ull);
    }
    // fcvt.w.s a0,f1 of 2.5f -> a0 = 2 (f7=0x60, f3=0, rd=10).
    {
        for (int i = 0; i < 4; ++i)
            mem.bytes[0x1000 + i] = static_cast<uint8_t>(
                R(0x60, 0, 1, 0, 10, 0x53) >> (8 * i));
        dc::Sim s;
        s.pc = 0x1000;
        s.fregs[1] = 0x40200000;
        CHECK(dc::stepInsn(s, mem) == 0);
        CHECK(s.regs[10] == 2);
    }
    // fmv.x.w a0,f1 of -1.5f (0xbfc00000) -> raw bits.
    {
        for (int i = 0; i < 4; ++i)
            mem.bytes[0x1000 + i] = static_cast<uint8_t>(
                R(0x70, 0, 1, 0, 10, 0x53) >> (8 * i));
        dc::Sim s;
        s.pc = 0x1000;
        s.fregs[1] = 0xbfc00000;
        CHECK(dc::stepInsn(s, mem) == 0);
        CHECK(s.regs[10] == 0xbfc00000u);
    }
    // fmadd.s f1,f1,f2,f0: 1*2+0 = 2.0f; fnmadd.d variant check skipped.
    {
        // fmadd.s: opcode 0x43, f7 = rs3(0)<<2 | fmt 0 = 0
        const uint32_t w = (0u << 25) | (2u << 20) | (1u << 15) | (0u << 12) |
                           (1u << 7) | 0x43u;
        for (int i = 0; i < 4; ++i)
            mem.bytes[0x1000 + i] = static_cast<uint8_t>(w >> (8 * i));
        dc::Sim s;
        s.pc = 0x1000;
        s.fregs[1] = 0x3f800000;
        s.fregs[2] = 0x40000000;
        CHECK(dc::stepInsn(s, mem) == 0);
        CHECK((s.fregs[1] & 0xffffffffull) == 0x40000000ull);
    }
}

void testIsaDecodeRegressions() {
    // Regression coverage for recently-fixed ISA decode bugs: OP-FP compare
    // funct3 order, fcvt.s.d/fcvt.d.s direction, rounding-mode validation,
    // c.lui with a zero immediate, ecall/ebreak field checks, and the
    // OP-32 add.uw/shNadd.uw encodings.
    dc::Insn insn;
    std::string error;
    const auto R = [](uint32_t f7, uint32_t rs2, uint32_t rs1, uint32_t f3,
                      uint32_t rd, uint32_t op) {
        return (f7 << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) |
               (rd << 7) | op;
    };

    // ---- OP-FP compares: funct3 = 000 FLE, 001 FLT, 010 FEQ ----
    // funct7 = (f5 << 2) | fmt with f5 = 0x14 for compares (f7 = 0x50 for .s,
    // 0x51 for .d); the integer rd receives the 0/1 result.
    struct CmpVec { uint32_t f7, f3; dc::BinOp op; };
    const CmpVec cmps[] = {
        {0x50, 0, dc::BinOp::FLeS}, {0x50, 1, dc::BinOp::FLtS},
        {0x50, 2, dc::BinOp::FEqS},
        {0x51, 0, dc::BinOp::FLeD}, {0x51, 1, dc::BinOp::FLtD},
        {0x51, 2, dc::BinOp::FEqD},
    };
    for (const auto& v : cmps) {
        CHECK(dc::decodeInsn(0x1000, R(v.f7, 2, 1, v.f3, 10, 0x53), insn));
        CHECK(insn.id == dc::InsnId::FpArith);
        const auto lifted = dc::liftInsn(insn);
        CHECK(lifted.stmts.size() == 1);
        CHECK(lifted.stmts[0].dst == 10);  // integer result register
        CHECK(lifted.stmts[0].value->kind == dc::Expr::Kind::Bin);
        CHECK(lifted.stmts[0].value->binOp == v.op);
    }
    // Disassembly spot-checks for the mnemonic order (f-regs print by ABI
    // name: f1 -> ft1, f2 -> ft2).
    CHECK(dc::decodeInsn(0x1000, R(0x50, 2, 1, 0, 10, 0x53), insn));
    CHECK(dc::disasmText(insn) == "fle.s a0, ft1, ft2");
    CHECK(dc::decodeInsn(0x1000, R(0x50, 2, 1, 1, 10, 0x53), insn));
    CHECK(dc::disasmText(insn) == "flt.s a0, ft1, ft2");
    CHECK(dc::decodeInsn(0x1000, R(0x51, 2, 1, 2, 10, 0x53), insn));
    CHECK(dc::disasmText(insn) == "feq.d a0, ft1, ft2");
    // funct3 > 2 is reserved for compares (unlike the rm field elsewhere).
    CHECK(!dc::decodeInsn(0x1000, R(0x50, 2, 1, 3, 10, 0x53), insn));
    CHECK(!dc::decodeInsn(0x1000, R(0x51, 2, 1, 7, 10, 0x53), insn));

    // ---- fcvt float->float: direction from fmt/rs2 ----
    // funct7 = (0x08 << 2) | fmt; fmt is the destination precision and the
    // rs2 field selects the source: fmt=0,rs2=1 -> fcvt.s.d; fmt=1,rs2=0 ->
    // fcvt.d.s. The other two combinations are reserved.
    CHECK(dc::decodeInsn(0x1000, R(0x20, 1, 1, 0, 2, 0x53), insn));
    CHECK(insn.id == dc::InsnId::FpArith);
    CHECK(dc::disasmText(insn) == "fcvt.s.d ft2, ft1");
    auto lifted = dc::liftInsn(insn);
    CHECK(lifted.stmts.size() == 1);
    CHECK(lifted.stmts[0].dst == dc::rv::fpRegAt(2));
    CHECK(lifted.stmts[0].value->kind == dc::Expr::Kind::Un);
    CHECK(lifted.stmts[0].value->unOp == dc::UnOp::FCvtSD);

    CHECK(dc::decodeInsn(0x1000, R(0x21, 0, 1, 0, 2, 0x53), insn));
    CHECK(insn.id == dc::InsnId::FpArith);
    CHECK(dc::disasmText(insn) == "fcvt.d.s ft2, ft1");
    lifted = dc::liftInsn(insn);
    CHECK(lifted.stmts.size() == 1);
    CHECK(lifted.stmts[0].dst == dc::rv::fpRegAt(2));
    CHECK(lifted.stmts[0].value->kind == dc::Expr::Kind::Un);
    CHECK(lifted.stmts[0].value->unOp == dc::UnOp::FCvtDS);

    // Same-precision and mismatched rs2 combinations stay reserved.
    CHECK(!dc::decodeInsn(0x1000, R(0x20, 0, 1, 0, 2, 0x53), insn));
    CHECK(!dc::decodeInsn(0x1000, R(0x21, 1, 1, 0, 2, 0x53), insn));

    // ---- OP-FP rounding modes: rm 0-4 and 7 valid, 5-6 reserved ----
    for (uint32_t rm = 0; rm <= 7; ++rm) {
        const bool ok = dc::decodeInsn(0x1000, R(0x00, 2, 1, rm, 1, 0x53),
                                       insn).ok;  // fadd.s
        CHECK(ok == (rm <= 4 || rm == 7));
    }
    // Same rule for R4 fused multiply-add (opcodes 0x43/0x47/0x4b/0x4f):
    // funct7 = (rs3 << 2) | fmt, so 0x04 is .s with rs3 = x1.
    for (uint32_t op : {0x43u, 0x47u, 0x4bu, 0x4fu}) {
        for (uint32_t rm = 0; rm <= 7; ++rm) {
            const bool ok = dc::decodeInsn(0x1000, R(0x04, 2, 1, rm, 3, op),
                                           insn).ok;
            CHECK(ok == (rm <= 4 || rm == 7));
            if (ok) CHECK(insn.id == dc::InsnId::FpFma);
        }
    }
    // Precision fmt = funct7[1:0] > 1 (Q) remains reserved on FMA.
    CHECK(!dc::decodeInsn(0x1000, R(0x06, 2, 1, 0, 3, 0x43), insn));

    // ---- c.lui with a zero immediate is reserved ----
    // Quadrant 1, funct3 = 011, rd = x1, every immediate bit zero: 0x6081.
    // (Ratified C spec: imm=0 code points are reserved; only rd=x0 with a
    // NONZERO immediate is a HINT.)
    CHECK(!dc::decodeInsn(0x1000, 0x6081, insn));
    // rd = x0 with a nonzero immediate IS a hint: expands to lui x0, imm.
    CHECK(dc::decodeInsn(0x1000, 0x6005, insn));
    CHECK(insn.id == dc::InsnId::Lui);
    CHECK(insn.rd == 0);
    // A nonzero immediate still decodes: imm bit0 -> c.lui x1, 0x1000.
    CHECK(dc::decodeInsn(0x1000, 0x6085, insn));
    CHECK(insn.id == dc::InsnId::Lui);
    CHECK(insn.length == 2);
    CHECK(insn.rd == 1);
    CHECK(insn.imm == 0x1000);

    // ---- fence ignores rs1/rd (finer-grain fence hints per spec) ----
    // funct3 = 0, opcode 0x0f; rs1/rd fields may be nonzero.
    CHECK(dc::decodeInsn(0x1000, 0x0ff0000f, insn));
    CHECK(insn.id == dc::InsnId::Fence);
    CHECK(dc::decodeInsn(0x1000, 0x0ff00f0f, insn));  // rd != 0
    CHECK(insn.id == dc::InsnId::Fence);
    // funct3 != 0 stays reserved (fence.i requires all-zero fields).
    CHECK(!dc::decodeInsn(0x1000, 0x0ff0000f | (1u << 12), insn));

    // ---- c.mv / c.add with rd = x0 are reserved ----
    // Quadrant 2, funct3 = 100, bit12 = 0 (c.mv): rd field = 0, rs2 = x5.
    // Layout: [15:13]=100 [12]=0 [11:7]=rd [6:2]=rs2 [1:0]=10.
    CHECK(!dc::decodeInsn(0x1000, (4u << 13) | (5u << 2) | 2u, insn));
    // Same but bit12 = 1 (c.add): rd = 0, rs2 = x5.
    CHECK(!dc::decodeInsn(0x1000, (4u << 13) | (1u << 12) | (5u << 2) | 2u,
                          insn));
    // rd != 0 still decodes as c.mv / c.add.
    CHECK(dc::decodeInsn(0x1000, (4u << 13) | (3u << 7) | (5u << 2) | 2u,
                         insn));
    CHECK(dc::decodeInsn(0x1000, (4u << 13) | (1u << 12) | (3u << 7) |
                         (5u << 2) | 2u, insn));

    // ---- ecall/ebreak require rs1 == rd == 0 ----
    CHECK(dc::decodeInsn(0x1000, 0x00000073, insn));
    CHECK(insn.id == dc::InsnId::Ecall);
    CHECK(dc::decodeInsn(0x1000, 0x00100073, insn));
    CHECK(insn.id == dc::InsnId::Ebreak);
    // Nonzero rs1 or rd variants are reserved system encodings.
    CHECK(!dc::decodeInsn(0x1000, 0x00000073 | (1u << 15), insn));
    CHECK(!dc::decodeInsn(0x1000, 0x00000073 | (1u << 7), insn));

    // ---- OP-32 add.uw / shNadd.uw ----
    // funct7 = 0x04, funct3 = 0 -> add.uw; funct7 = 0x10 -> shNadd.uw with
    // funct3 2/4/6. Other funct3 holes stay reserved.
    CHECK(dc::decodeInsn(0x1000, R(0x04, 12, 11, 0, 10, 0x3b), insn));
    CHECK(insn.id == dc::InsnId::AddUw);
    CHECK(dc::disasmText(insn) == "add.uw a0, a1, a2");
    CHECK(dc::decodeInsn(0x1000, R(0x10, 12, 11, 2, 10, 0x3b), insn));
    CHECK(insn.id == dc::InsnId::Sh1AddUw);
    CHECK(dc::decodeInsn(0x1000, R(0x10, 12, 11, 4, 10, 0x3b), insn));
    CHECK(insn.id == dc::InsnId::Sh2AddUw);
    CHECK(dc::decodeInsn(0x1000, R(0x10, 12, 11, 6, 10, 0x3b), insn));
    CHECK(insn.id == dc::InsnId::Sh3AddUw);
    CHECK(!dc::decodeInsn(0x1000, R(0x10, 12, 11, 0, 10, 0x3b), insn));
    CHECK(!dc::decodeInsn(0x1000, R(0x10, 12, 11, 1, 10, 0x3b), insn));
    CHECK(!dc::decodeInsn(0x1000, R(0x10, 12, 11, 3, 10, 0x3b), insn));
    CHECK(!dc::decodeInsn(0x1000, R(0x10, 12, 11, 5, 10, 0x3b), insn));
    CHECK(!dc::decodeInsn(0x1000, R(0x10, 12, 11, 7, 10, 0x3b), insn));
    CHECK(!dc::decodeInsn(0x1000, R(0x04, 12, 11, 2, 10, 0x3b), insn));

    // ---- NaN boxing: single-precision FP writes set the upper 32 bits ----
    // flw f1, 0(a0) loads 0x40400000 (3.0f) from address 0; FLEN=64 boxing
    // must produce 0xFFFFFFFF40400000 in the 64-bit f register.
    struct BoxMem : dc::MemAccess {
        std::vector<uint8_t> b = std::vector<uint8_t>(0x100, 0);
        bool read(dc::Addr addr, uint32_t size, uint32_t& out) override {
            out = 0;
            for (uint32_t i = 0; i < size; ++i)
                out |= static_cast<uint32_t>(b[addr + i]) << (8 * i);
            return true;
        }
        bool write(dc::Addr addr, uint32_t size, uint32_t val) override {
            for (uint32_t i = 0; i < size; ++i)
                b[addr + i] = static_cast<uint8_t>(val >> (8 * i));
            return true;
        }
    } bm;
    for (int i = 0; i < 4; ++i)
        bm.b[i] = static_cast<uint8_t>(0x40400000u >> (8 * i));
    // Instruction word at pc = 0x10: flw f1, 0(a0).
    const uint32_t flwWord = (10u << 15) | (2u << 12) | (1u << 7) | 0x07u;
    for (int i = 0; i < 4; ++i)
        bm.b[0x10 + i] = static_cast<uint8_t>(flwWord >> (8 * i));
    dc::Sim sim;
    sim.pc = 0x10;
    CHECK(dc::stepInsn(sim, bm) == 0);
    CHECK(sim.fregs[1] == 0xFFFFFFFF40400000ull);
}

void testDecodeFuzz() {
    // Decode-robustness fuzz: hammers dc::decodeInsn with a deterministic
    // sample of instruction words and asserts structural invariants on every
    // success, catching decoder crashes/asserts/UB and field inconsistencies.
    //
    // Sources (~3.7M decodes total, tuned to run in ~1-2s under MSVC -O2):
    //   - 3,000,000 splitmix64 random 32-bit words.
    //   - Structured sweep: opcode(7b) x funct3(3b) x funct7(7b) = 131072
    //     combos, three register-field fills (all-zero, all-31, rs-only) for
    //     near-complete encoding-table coverage including rd==0/rs==0
    //     reserved-field checks.
    //   - SYSTEM/MISC-MEM mini-sweep: opcodes 0x0f/0x73 x funct3 x full
    //     12-bit funct12 x two rs1/rd fills — covers ecall/ebreak and the
    //     privileged funct12-selected forms the coarse sweep's rs2-only
    //     immediate bits cannot reach.
    //   - All 65536 compressed halfwords with high 16 bits = 0 and = 0xFFFF
    //     (2 x 65536): the decoder keys off (word & 3) and the low halfword.
    //
    // On each successful decode: id valid, pc/word echoed, length in {2,4}
    // (length==2 implies (word&3)!=3), register fields < 32, disasmText
    // non-empty, and imm re-derived from the (expanded) encoding for the
    // U/J/B/S/I immediate classes. Every 64th success is lifted through
    // liftInsn into a single-block Function; every 8th of those also runs
    // simplifyFunction, bounding lifter/pipeline crash coverage at ~20k/~2.5k
    // samples.

    uint32_t successes = 0;
    uint32_t liftSamples = 0;

    const auto checkDecoded = [&](uint32_t pc, uint32_t word) -> bool {
        dc::Insn insn;
        std::string error;
        if (!dc::decodeInsn(pc, word, insn)) return false;

        CHECK(insn.id != dc::InsnId::Invalid);
        CHECK(insn.pc == pc);
        CHECK(insn.word == word);
        CHECK(insn.length == 2 || insn.length == 4);
        if (insn.length == 2) CHECK((word & 3u) != 3u);
        CHECK(insn.rd < 32 && insn.rs1 < 32 && insn.rs2 < 32);
        CHECK(insn.funct3 < 8 && insn.funct7 < 128);
        CHECK(!dc::disasmText(insn).empty());

        // Re-derive the architectural word (RVC expands to its 32-bit
        // equivalent; imm fields are computed from the expanded encoding).
        uint32_t w = word;
        if (insn.length == 2) {
            uint32_t expanded = 0;
            std::string expandError;
            CHECK(dc::expandRvc(pc, static_cast<uint16_t>(word & 0xffffu),
                                expanded));
            w = expanded;
        }
        const auto sext = [](uint32_t v, uint32_t bits) -> int32_t {
            const uint32_t sign = 1u << (bits - 1);
            v &= (1u << bits) - 1u;
            return static_cast<int32_t>((v ^ sign) - sign);
        };
        const int32_t immI = sext(w >> 20, 12);
        switch (insn.id) {
            case dc::InsnId::Lui:
            case dc::InsnId::Auipc:
                CHECK(insn.imm == static_cast<int32_t>(w & 0xfffff000u));
                break;
            case dc::InsnId::Jal: {
                const int32_t immJ = sext(
                    (((w >> 31) & 1u) << 20) | (((w >> 12) & 0xffu) << 12) |
                        (((w >> 20) & 1u) << 11) | (((w >> 21) & 0x3ffu) << 1),
                    21);
                CHECK(insn.imm == immJ);
                CHECK((insn.imm & 1) == 0);
                break;
            }
            case dc::InsnId::Beq:
            case dc::InsnId::Bne:
            case dc::InsnId::Blt:
            case dc::InsnId::Bge:
            case dc::InsnId::Bltu:
            case dc::InsnId::Bgeu: {
                const int32_t immB = sext(
                    (((w >> 31) & 1u) << 12) | (((w >> 7) & 1u) << 11) |
                        (((w >> 25) & 0x3fu) << 5) | (((w >> 8) & 0xfu) << 1),
                    13);
                CHECK(insn.imm == immB);
                CHECK((insn.imm & 1) == 0);
                break;
            }
            case dc::InsnId::Sb:
            case dc::InsnId::Sh:
            case dc::InsnId::Sw:
            case dc::InsnId::Fsw:
            case dc::InsnId::Fsd: {
                const int32_t immS = sext(((w >> 25) << 5) | ((w >> 7) & 0x1fu),
                                          12);
                CHECK(insn.imm == immS);
                break;
            }
            case dc::InsnId::Csr:
                // CSR number is the zero-extended 12-bit funct12 field.
                CHECK(insn.imm >= 0 && insn.imm <= 0xfff);
                break;
            case dc::InsnId::Jalr:
            case dc::InsnId::Lb:
            case dc::InsnId::Lh:
            case dc::InsnId::Lw:
            case dc::InsnId::Lbu:
            case dc::InsnId::Lhu:
            case dc::InsnId::Flw:
            case dc::InsnId::Fld:
            case dc::InsnId::Addi:
            case dc::InsnId::Slti:
            case dc::InsnId::Sltiu:
            case dc::InsnId::Xori:
            case dc::InsnId::Ori:
            case dc::InsnId::Andi:
            case dc::InsnId::Slli:
            case dc::InsnId::Srli:
            case dc::InsnId::Srai:
            case dc::InsnId::Clz:
            case dc::InsnId::Ctz:
            case dc::InsnId::CPop:
            case dc::InsnId::SextB:
            case dc::InsnId::SextH:
            case dc::InsnId::Zip:
            case dc::InsnId::Unzip:
            case dc::InsnId::Orcb:
            case dc::InsnId::Rev8:
            case dc::InsnId::Brev8:
            case dc::InsnId::Rori:
            case dc::InsnId::Bclri:
            case dc::InsnId::Binvi:
            case dc::InsnId::Bseti:
            case dc::InsnId::Bexti:
            case dc::InsnId::SlliUw:
                CHECK(insn.imm == immI);
                break;
            default:
                // R-type, system, fence, FP, and atomic ids do not carry a
                // sign-extended immediate (imm stays 0 or is a raw field).
                break;
        }

        // Sample the decode -> lift -> simplify pipeline for crash/UB
        // coverage. The lifted terminator is kept verbatim; the synthetic
        // single-block Function uses an empty succ list, matching what
        // constructSsa consumes.
        ++successes;
        if ((successes & 63u) == 0 && liftSamples < 20000) {
            ++liftSamples;
            const auto lifted = dc::liftInsn(insn);
            dc::Function fn;
            fn.name = "fuzz";
            fn.address = insn.pc;
            fn.entry = 0;
            dc::BasicBlock block;
            block.id = 0;
            block.start = insn.pc;
            block.end = insn.pc + insn.length;
            block.stmts = lifted.stmts;
            block.term = lifted.term;
            block.disasm.push_back(dc::disasmText(insn));
            fn.blocks.push_back(block);
            if ((liftSamples & 7u) == 0) dc::simplifyFunction(fn);
        }
        return true;
    };

    // ---- deterministic random words (splitmix64) ----
    uint64_t rng = 0x243F6A8885A308D3ull;
    const auto next64 = [&]() {
        rng += 0x9E3779B97F4A7C15ull;
        uint64_t z = rng;
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
        return z ^ (z >> 31);
    };
    for (uint32_t i = 0; i < 3000000u; ++i) {
        const uint32_t word = static_cast<uint32_t>(next64());
        checkDecoded(0x1000 + i * 4u, word);
    }

    // ---- structured encoding-table sweep ----
    // opcode x funct3 x funct7 with three register-field fills. The rs2
    // field doubles as the low 5 bits of I-type immediates, so varying it
    // (0 vs 31) also exercises imm sign/zero patterns; the SYSTEM mini-sweep
    // below covers the remaining imm12 low bits.
    for (uint32_t pass = 0; pass < 3u; ++pass) {
        const uint32_t regs = (pass == 0) ? 0u : 31u;   // rd/rs1/rs2 fill
        const uint32_t rd = (pass == 2) ? 0u : regs;    // pass 2: rs-only
        for (uint32_t op = 0; op < 128u; ++op) {
            for (uint32_t f3 = 0; f3 < 8u; ++f3) {
                for (uint32_t f7 = 0; f7 < 128u; ++f7) {
                    const uint32_t word = (f7 << 25) | (regs << 20) |
                                          (regs << 15) | (f3 << 12) |
                                          (rd << 7) | op;
                    checkDecoded(0x400000 + (op << 12) + (f3 << 7) +
                                     (f7 << 2) + pass,
                                 word);
                }
            }
        }
    }

    // ---- SYSTEM (0x73) / MISC-MEM (0x0f) funct12 sweep ----
    // The coarse sweep only varies rs2 (imm12 bits 4:0); ebreak/uret/sret/
    // wfi/mret and sfence.vma live at specific funct12 values whose low bits
    // sit in rs2 — iterate the full 12-bit immediate instead, with rs1/rd
    // all-zero and all-one fills.
    for (uint32_t op : {0x0fu, 0x73u}) {
        for (uint32_t fill = 0; fill < 2u; ++fill) {
            const uint32_t rs1 = fill ? 31u : 0u;
            const uint32_t rd = fill ? 31u : 0u;
            for (uint32_t f3 = 0; f3 < 8u; ++f3) {
                for (uint32_t imm12 = 0; imm12 < 4096u; ++imm12) {
                    const uint32_t word = (imm12 << 20) | (rs1 << 15) |
                                          (f3 << 12) | (rd << 7) | op;
                    checkDecoded(0x500000 + op * 8u + f3 * 4096u +
                                     imm12 * 2u + fill,
                                 word);
                }
            }
        }
    }

    // ---- compressed halfword sweep ----
    // decodeInsn keys off (word & 3) and expands the low 16 bits; the high
    // half is architecturally ignored. Feed every halfword twice.
    for (uint32_t hw = 0; hw < 65536u; ++hw) {
        checkDecoded(0x6000 + hw * 2u, hw);
        checkDecoded(0x6000 + hw * 2u, 0xffff0000u | hw);
    }
}

void testExternRelocations() {
    // Synthetic ET_DYN with undefined FUNC/OBJECT dynsyms referenced by
    // applied relocations: a JUMP_SLOT GOT entry (ext_fn, also targeted by
    // a PLT stub) and an R_RISCV_32 data slot (ext_obj). Verifies that
    // ElfFile records the externs and that emitProgram renders `extern`
    // decls plus symbol names at call/data reference sites.
    //
    // .text @ 0x1000 (44 bytes):
    //   0x1000 lui t0,0x2        ; t0 = 0x2000 (.got)
    //   0x1004 lw  t1,8(t0)      ; t1 = *(0x2008) -> ext_fn
    //   0x1008 addi a0,x0,42
    //   0x100C jalr ra,t1,0      ; call *t1
    //   0x1010 lui t0,0x2
    //   0x1014 lw  a1,16(t0)     ; a1 = *(0x2010) -> &ext_obj
    //   0x1018 add a0,a0,a1
    //   0x101C jal ra,+4         ; tail call -> PLT stub at 0x1020
    //   0x1020 auipc t1,1        ; PLT stub: pc+0x1000 = 0x2020
    //   0x1024 lw   t1,-24(t1)   ; *(0x2020-24) = *(0x2008) GOT slot
    //   0x1028 jr   t1           ; jalr x0,t1,0
    //
    // Layout: ehdr(52) .text(44) .got(32) .dynstr(24) .dynsym(64)
    //         .rela.dyn(24) .shstrtab(48) pad shdrs(7*40)
    size_t off = 52;
    const size_t textOff = off; off += 44;
    const size_t gotOff = off; off += 32;
    const size_t dynstrOff = off; off += 24;
    const size_t dynsymOff = off; off += 64;
    const size_t relaOff = off; off += 24;
    const size_t shstrOff = off; off += 48;
    const size_t shoff = (off + 3) & ~static_cast<size_t>(3);
    std::vector<uint8_t> bytes(shoff + 7 * 40, 0);
    const auto put16 = [&](size_t o, uint16_t v) {
        bytes[o] = static_cast<uint8_t>(v);
        bytes[o + 1] = static_cast<uint8_t>(v >> 8);
    };
    const auto put32 = [&](size_t o, uint32_t v) {
        for (int i = 0; i < 4; ++i) bytes[o + i] = static_cast<uint8_t>(v >> (8 * i));
    };

    bytes[0] = 0x7f; bytes[1] = 'E'; bytes[2] = 'L'; bytes[3] = 'F';
    bytes[4] = 1; bytes[5] = 1; bytes[6] = 1;
    put16(16, 3);      // ET_DYN
    put16(18, 243);    // EM_RISCV
    put32(20, 1);
    put32(24, 0x1000); // entry
    put32(32, static_cast<uint32_t>(shoff));
    put16(40, 52);
    put16(46, 40);
    put16(48, 7);      // shnum
    put16(50, 6);      // shstrndx

    const uint32_t text[11] = {
        0x000022B7u,  // 0x1000 lui t0,0x2
        0x0082A303u,  // 0x1004 lw  t1,8(t0)
        0x02A00513u,  // 0x1008 addi a0,x0,42
        0x000300E7u,  // 0x100C jalr ra,t1,0
        0x000022B7u,  // 0x1010 lui t0,0x2
        0x0102A583u,  // 0x1014 lw  a1,16(t0)
        0x00B50533u,  // 0x1018 add a0,a0,a1
        0x004000EFu,  // 0x101C jal ra,+4 -> 0x1020
        0x00001317u,  // 0x1020 auipc t1,1
        0xFE832303u,  // 0x1024 lw   t1,-24(t1)
        0x00030067u,  // 0x1028 jr   t1
    };
    for (int i = 0; i < 11; ++i) put32(textOff + i * 4, text[i]);

    // .dynstr: "\0caller\0ext_fn\0ext_obj\0" — name offsets 1, 8, 15.
    const char* dynstr = "\0caller\0ext_fn\0ext_obj\0";
    for (size_t i = 0; i < 24; ++i) bytes[dynstrOff + i] = static_cast<uint8_t>(dynstr[i]);

    // .dynsym (4 x 16-byte Elf32_Sym): null, caller, ext_fn, ext_obj.
    const auto putSym = [&](uint32_t idx, uint32_t name, uint32_t value,
                            uint32_t size, uint8_t info, uint16_t shndx) {
        const size_t o = dynsymOff + idx * 16;
        put32(o + 0, name);
        put32(o + 4, value);
        put32(o + 8, size);
        bytes[o + 12] = info;
        bytes[o + 13] = 0;
        put16(o + 14, shndx);
    };
    putSym(1, 1, 0x1000, 0x20, 0x12, 1);  // caller: STB_GLOBAL|STT_FUNC in .text
    putSym(2, 8, 0, 0, 0x12, 0);          // ext_fn: global FUNC, SHN_UNDEF
    putSym(3, 15, 0, 4, 0x11, 0);         // ext_obj: global OBJECT, SHN_UNDEF

    // .rela.dyn (2 x 12-byte Elf32_Rela).
    const auto putRela = [&](uint32_t i, uint32_t rOffset, uint32_t sym,
                             uint32_t type, int32_t addend) {
        const size_t o = relaOff + i * 12;
        put32(o + 0, rOffset);
        put32(o + 4, (sym << 8) | type);
        put32(o + 8, static_cast<uint32_t>(addend));
    };
    putRela(0, 0x2008, 2, 5, 0);  // JUMP_SLOT -> ext_fn GOT slot
    putRela(1, 0x2010, 3, 1, 0);  // R_RISCV_32  -> ext_obj data slot

    // .shstrtab: "\0.text\0.got\0.dynstr\0.dynsym\0.rela.dyn\0.shstrtab\0"
    const char* shstr =
        "\0.text\0.got\0.dynstr\0.dynsym\0.rela.dyn\0.shstrtab\0";
    for (size_t i = 0; i < 48; ++i) bytes[shstrOff + i] = static_cast<uint8_t>(shstr[i]);

    const auto putShdr = [&](uint32_t idx, uint32_t name, uint32_t type,
                             uint32_t flags, uint32_t addr, uint32_t offset,
                             uint32_t size, uint32_t link, uint32_t entsize) {
        const size_t o = shoff + idx * 40;
        put32(o + 0, name);
        put32(o + 4, type);
        put32(o + 8, flags);
        put32(o + 12, addr);
        put32(o + 16, offset);
        put32(o + 20, size);
        put32(o + 24, link);
        put32(o + 36, entsize);
    };
    putShdr(1, 1, 1, 0x6, 0x1000, static_cast<uint32_t>(textOff), 44, 0, 0);
    putShdr(2, 7, 1, 0x3, 0x2000, static_cast<uint32_t>(gotOff), 32, 0, 0);
    putShdr(3, 12, 3, 0, 0, static_cast<uint32_t>(dynstrOff), 24, 0, 0);
    putShdr(4, 20, 11, 0, 0, static_cast<uint32_t>(dynsymOff), 64, 3, 16);
    putShdr(5, 28, 4, 0, 0, static_cast<uint32_t>(relaOff), 24, 4, 12);
    putShdr(6, 38, 3, 0, 0, static_cast<uint32_t>(shstrOff), 48, 0, 0);

    const char* path = "dc_test_extern.elf";
    {
        std::ofstream out(path, std::ios::binary);
        out.write(reinterpret_cast<const char*>(bytes.data()),
                  static_cast<std::streamsize>(bytes.size()));
    }
    std::string error;
    auto elf = dc::ElfFile::load(path);
    std::remove(path);
    CHECK(elf.has_value());
    if (!elf) {
        std::cerr << "testExternRelocations load failed: " << elf.error << "\n";
        return;
    }

    // Extern tracking: only relocation-referenced undefs are recorded.
    CHECK(elf->externals().size() == 2);
    if (elf->externals().size() == 2) {
        CHECK(elf->externals()[0].name == "ext_fn");
        CHECK(elf->externals()[0].function);
        CHECK(elf->externals()[1].name == "ext_obj");
        CHECK(!elf->externals()[1].function);
    }
    const dc::ElfExternal* fnExt = elf->externAt(0x2008);
    CHECK(fnExt && fnExt->name == "ext_fn" && fnExt->function);
    const dc::ElfExternal* objExt = elf->externAt(0x2010);
    CHECK(objExt && objExt->name == "ext_obj" && !objExt->function);
    CHECK(elf->externAt(0x2000) == nullptr);   // unrelocated slot
    CHECK(elf->externAt(0x1040) == nullptr);   // code address
    const dc::ElfExternal* pltExt = elf->pltExternAt(0x1020);
    CHECK(pltExt && pltExt->name == "ext_fn");
    CHECK(elf->pltExternAt(0x1000) == nullptr);
    CHECK(elf->pltExternAt(0x1024) == nullptr);  // mid-stub is not an entry

    // Lift + emit the caller through the normal pipeline.
    dc::ElfSymbol caller;
    caller.name = "caller";
    caller.value = 0x1000;
    caller.size = 0x20;
    auto fn = dc::buildFunction(*elf, caller);
    CHECK(fn.has_value());
    if (!fn) {
        std::cerr << "testExternRelocations buildFunction failed: " << fn.error << "\n";
        return;
    }
    dc::resolveIndirectCallTargets(*fn, *elf);
    dc::prepareCalls(*fn, *elf);
    dc::simplifyFunction(*fn);
    dc::foldConstDataLoads(*fn, *elf, nullptr);
    dc::recoverFrame(*fn);

    std::vector<dc::Function> fns{std::move(*fn)};
    const std::string out = dc::emitProgram(fns, *elf);
    CHECK(out.find("extern int32_t ext_fn();") != std::string::npos);
    CHECK(out.find("extern int32_t ext_obj;") != std::string::npos);
    CHECK(out.find("ext_fn(") != std::string::npos);
    CHECK(out.find("ext_obj") != std::string::npos);
    CHECK(out.find("sub_1020") == std::string::npos);
    CHECK(out.find("sub_2008") == std::string::npos);

    // Externals carry no address: renameSymbolAt cannot reach them, but
    // renameExternal (the --rename/--load persistence path) can.
    CHECK(elf->renameExternal("ext_fn", "my_ext_fn"));
    CHECK(elf->externals()[0].name == "my_ext_fn");
    CHECK(elf->externals()[0].function);
    CHECK(elf->externAt(0x2008)->name == "my_ext_fn");
    CHECK(!elf->renameExternal("no_such_ext", "x"));
    // renameExternal must not touch defined symbols.
    CHECK(elf->renameExternal("caller", "caller2") == false);

    // Fingerprint: deterministic, nonzero, and sensitive to the image.
    const uint64_t fp1 = elf->fingerprint();
    CHECK(fp1 != 0);
    CHECK(elf->fingerprint() == fp1);
}

void testTrapReturnSignature() {
    using namespace dc;
    const auto makeFn = [](bool trap) {
        Function fn;
        fn.name = trap ? "trap_exit" : "normal_exit";
        fn.address = 0x1000;
        fn.blocks.push_back(BasicBlock{});
        BasicBlock& b = fn.blocks[0];
        b.id = 0;
        b.start = 0x1000;
        b.end = 0x1004;
        b.stmts.push_back(Stmt::makeAssign(rv::A0, Expr::makeOpaque()));
        b.term.kind = TermKind::Return;
        b.term.trap = trap;
        return fn;
    };

    // A trap-flagged structural exit has no normal continuation: internal
    // result-register writes are not evidence of a value return.
    CHECK(!analyzeSignature(makeFn(true)).returnsValue);
    // The same shape with an ordinary Return remains a value return.
    CHECK(analyzeSignature(makeFn(false)).returnsValue);

    ElfFile emptyElf;
    Function trapFn = makeFn(true);
    const std::string out = emitFunction(trapFn, emptyElf);
    CHECK(out.find("__builtin_trap()") != std::string::npos);
    CHECK(out.find("return a0") == std::string::npos);
}

void testA64SyscallArity() {
    using namespace dc;

    // Stable Linux asm-generic ABI facts used by the glibc corpus.
    CHECK(a64LinuxSyscallArgCount(172) == 0);  // getpid
    CHECK(a64LinuxSyscallArgCount(94) == 1);   // exit_group
    CHECK(a64LinuxSyscallArgCount(64) == 3);   // write
    CHECK(a64LinuxSyscallArgCount(222) == 6);  // mmap
    CHECK(a64LinuxSyscallArgCount(293) == 4);  // rseq
    CHECK(a64LinuxSyscallArgCount(294) == 5);  // kexec_file_load
    CHECK(a64LinuxSyscallArgCount(424) == 4);  // pidfd_send_signal
    CHECK(a64LinuxSyscallArgCount(9999) == -1);

    // Explicit arity narrows the implicit input reads but never removes the
    // x8 syscall-number read.
    Stmt sys = Stmt::makeSyscall(kScA64Syscall);
    sys.syscallArgCount = 0;
    std::unordered_set<uint32_t> reads;
    collectStmtReadsAll(sys, reads, arm64Arch());
    CHECK(reads.count(9) == 1);
    CHECK(reads.count(1) == 0);
    sys.syscallArgCount = 3;
    reads.clear();
    collectStmtReadsAll(sys, reads, arm64Arch());
    CHECK(reads.count(1) == 1 && reads.count(3) == 1);
    CHECK(reads.count(4) == 0);

    const auto block = [](int id, Addr start) {
        BasicBlock b;
        b.id = id;
        b.start = start;
        b.end = start + 4;
        return b;
    };

    // A dominating constant write to x8 specializes the svc arity. x0 is a
    // real input to exit_group, while x1..x5 are architectural don't-cares.
    {
        Function fn;
        fn.name = "f_exit";
        fn.address = 0x1000;
        fn.entry = 0;
        fn.blocks.push_back(block(0, 0x1000));
        BasicBlock& b = fn.blocks[0];
        b.stmts.push_back(Stmt::makeAssign(9, Expr::makeImm(94)));
        b.stmts.push_back(Stmt::makeSyscall(kScA64Syscall));
        b.stmts.push_back(Stmt::makeAssign(1, Expr::makeOpaque()));
        b.term.kind = TermKind::Return;
        b.term.trap = true;

        annotateSyscallArgCounts(fn, arm64Arch());
        CHECK(fn.blocks[0].stmts[1].syscallArgCount == 1);

        ElfFile emptyElf;
        Function emitFn = fn;
        const std::string out = emitFunction(
            emitFn, emptyElf, true,
            nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
            nullptr, nullptr, nullptr, arm64Arch());
        CHECK(out.find("void f_exit(int64_t x0)") != std::string::npos);
        CHECK(out.find("dc_a64_syscall(") != std::string::npos);
        CHECK(out.find("(intptr_t)(x0)") != std::string::npos);
        CHECK(out.find("(intptr_t)(x1)") == std::string::npos);
    }

    // Distinct constants on different incoming paths do not prove arity.
    {
        Function fn;
        fn.name = "f_conflict";
        fn.address = 0x1000;
        fn.entry = 0;
        fn.blocks.push_back(block(0, 0x1000));
        fn.blocks.push_back(block(1, 0x1004));
        fn.blocks.push_back(block(2, 0x1008));
        fn.blocks.push_back(block(3, 0x100c));
        fn.blocks[0].term.kind = TermKind::CondJump;
        fn.blocks[0].term.cond = Expr::makeImm(1);
        fn.blocks[0].term.target = 0x1004;
        fn.blocks[0].term.fallthrough = 0x1008;
        fn.blocks[0].succ = {1, 2};
        fn.blocks[1].stmts.push_back(Stmt::makeAssign(9, Expr::makeImm(63)));
        fn.blocks[2].stmts.push_back(Stmt::makeAssign(9, Expr::makeImm(64)));
        for (int id : {1, 2}) {
            fn.blocks[static_cast<size_t>(id)].term.kind = TermKind::Jump;
            fn.blocks[static_cast<size_t>(id)].term.target = 0x100c;
            fn.blocks[static_cast<size_t>(id)].succ = {3};
        }
        fn.blocks[3].stmts.push_back(Stmt::makeSyscall(kScA64Syscall));
        fn.blocks[3].term.kind = TermKind::Return;
        annotateSyscallArgCounts(fn, arm64Arch());
        CHECK(fn.blocks[3].stmts[0].syscallArgCount == -1);
    }

    // The same constant reaching a join from every predecessor is retained.
    {
        Function fn;
        fn.name = "f_join";
        fn.address = 0x1000;
        fn.entry = 0;
        fn.blocks.push_back(block(0, 0x1000));
        fn.blocks.push_back(block(1, 0x1004));
        fn.blocks.push_back(block(2, 0x1008));
        fn.blocks.push_back(block(3, 0x100c));
        fn.blocks[0].stmts.push_back(Stmt::makeAssign(9, Expr::makeImm(64)));
        fn.blocks[0].term.kind = TermKind::CondJump;
        fn.blocks[0].term.cond = Expr::makeImm(1);
        fn.blocks[0].term.target = 0x1004;
        fn.blocks[0].term.fallthrough = 0x1008;
        fn.blocks[0].succ = {1, 2};
        for (int id : {1, 2}) {
            fn.blocks[static_cast<size_t>(id)].term.kind = TermKind::Jump;
            fn.blocks[static_cast<size_t>(id)].term.target = 0x100c;
            fn.blocks[static_cast<size_t>(id)].succ = {3};
        }
        fn.blocks[3].stmts.push_back(Stmt::makeSyscall(kScA64Syscall));
        fn.blocks[3].term.kind = TermKind::Return;
        annotateSyscallArgCounts(fn, arm64Arch());
        CHECK(fn.blocks[3].stmts[0].syscallArgCount == 3);
    }

    // Syscall-number proof is 64-bit: a low32-looking value with nonzero
    // high bits is a different (unknown) Linux syscall number, never nr 94.
    {
        Function fn;
        fn.name = "f_high_nr";
        fn.address = 0x1000;
        fn.entry = 0;
        fn.blocks.push_back(block(0, 0x1000));
        fn.blocks[0].stmts.push_back(Stmt::makeAssign(
            9, Expr::makeImm(static_cast<int64_t>(0x100000000ull + 94))));
        fn.blocks[0].stmts.push_back(Stmt::makeSyscall(kScA64Syscall));
        fn.blocks[0].term.kind = TermKind::Return;
        annotateSyscallArgCounts(fn, arm64Arch());
        CHECK(fn.blocks[0].stmts[1].syscallArgCount == -1);
    }
}

void testX64SyscallArity() {
    using namespace dc;

    CHECK(x64LinuxSyscallArgCount(39) == 0);   // getpid
    CHECK(x64LinuxSyscallArgCount(231) == 1);  // exit_group
    CHECK(x64LinuxSyscallArgCount(1) == 3);    // write
    CHECK(x64LinuxSyscallArgCount(9) == 6);    // mmap
    CHECK(x64LinuxSyscallArgCount(334) == 4);  // rseq
    CHECK(x64LinuxSyscallArgCount(423) == -1); // reserved hole
    CHECK(x64LinuxSyscallArgCount(424) == 4);  // pidfd_send_signal

    Stmt sys = Stmt::makeSyscall(kScX64Syscall);
    sys.syscallArgCount = 0;
    std::unordered_set<uint32_t> reads;
    collectStmtReadsAll(sys, reads, x64Arch());
    CHECK(reads.count(1) == 1);   // rax nr
    CHECK(reads.count(8) == 0);   // rdi is not an input to getpid
    sys.syscallArgCount = 3;
    reads.clear();
    collectStmtReadsAll(sys, reads, x64Arch());
    CHECK(reads.count(8) == 1 && reads.count(7) == 1 && reads.count(3) == 1);
    CHECK(reads.count(11) == 0);

    // A dominating constant rax specializes the syscall. Since rax is also
    // the x64 result register, the value is dead as a syscall number after
    // the boundary; a second syscall without a fresh nr stays conservative.
    Function fn;
    fn.name = "f_x64getpid";
    fn.address = 0x1000;
    fn.entry = 0;
    fn.blocks.push_back(BasicBlock{});
    BasicBlock& b = fn.blocks[0];
    b.id = 0;
    b.start = 0x1000;
    b.end = 0x1010;
    // x64 32-bit mov writes zero-extend into rax; this is the exact shape
    // the lifter emits for `mov eax, 39`.
    b.stmts.push_back(Stmt::makeAssign(
        1, Expr::makeZeroExt(Expr::makeImm(39), 64)));
    b.stmts.push_back(Stmt::makeSyscall(kScX64Syscall));
    b.stmts.push_back(Stmt::makeAssign(1, Expr::makeOpaque()));
    b.stmts.push_back(Stmt::makeSyscall(kScX64Syscall));
    b.term.kind = TermKind::Return;

    annotateSyscallArgCounts(fn, x64Arch());
    CHECK(b.stmts[1].syscallArgCount == 0);
    CHECK(b.stmts[3].syscallArgCount == -1);

    ElfFile emptyElf;
    Function emitFn;
    emitFn.name = "f_x64getpid_emit";
    emitFn.address = 0x1000;
    emitFn.entry = 0;
    emitFn.blocks.push_back(BasicBlock{});
    BasicBlock& eb = emitFn.blocks[0];
    eb.id = 0;
    eb.start = 0x1000;
    eb.end = 0x1008;
    eb.stmts.push_back(Stmt::makeAssign(
        1, Expr::makeZeroExt(Expr::makeImm(39), 64)));
    eb.stmts.push_back(Stmt::makeSyscall(kScX64Syscall));
    eb.stmts.push_back(Stmt::makeAssign(1, Expr::makeOpaque()));
    eb.term.kind = TermKind::Return;
    const std::string out = emitFunction(
        emitFn, emptyElf, true,
        nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
        nullptr, nullptr, nullptr, x64Arch());
    CHECK(out.find("int64_t f_x64getpid_emit(void)") != std::string::npos);
    CHECK(out.find("dc_x64_syscall(") != std::string::npos);
    CHECK(out.find("(intptr_t)(rdi)") == std::string::npos);
}

void testRvSyscallArity() {
    using namespace dc;

    CHECK(rv64LinuxSyscallArgCount(172) == 0);  // getpid
    CHECK(rv64LinuxSyscallArgCount(94) == 1);   // exit_group
    CHECK(rv64LinuxSyscallArgCount(64) == 3);   // write
    CHECK(rv64LinuxSyscallArgCount(222) == 6);  // mmap
    CHECK(rv64LinuxSyscallArgCount(259) == 3);  // riscv_flush_icache
    CHECK(rv64LinuxSyscallArgCount(293) == 4);  // rseq
    CHECK(rv64LinuxSyscallArgCount(294) == 5);  // kexec_file_load
    CHECK(rv64LinuxSyscallArgCount(424) == 4);  // pidfd_send_signal

    Stmt sys = Stmt::makeSyscall(kScRvEcall);
    sys.syscallArgCount = 0;
    std::unordered_set<uint32_t> reads;
    collectStmtReadsAll(sys, reads, rv64Arch());
    CHECK(reads.count(rv::A7) == 1);
    CHECK(reads.count(rv::A0) == 0);  // getpid has no input args
    sys.syscallArgCount = 3;
    reads.clear();
    collectStmtReadsAll(sys, reads, rv64Arch());
    CHECK(reads.count(rv::A0) == 1 && reads.count(rv::A1) == 1 &&
          reads.count(rv::A2) == 1);
    CHECK(reads.count(rv::A3) == 0);
    CHECK(reads.count(rv::A6) == 0);  // never a Linux syscall input

    std::unordered_set<uint32_t> defs;
    collectStmtDefs(sys, defs, rv64Arch());
    CHECK(defs.count(rv::A0) == 1);
    CHECK(defs.count(rv::A1) == 0);
    CHECK(defs.count(rv::T0) == 0);   // kernel preserves ordinary callers' regs

    Stmt brk = Stmt::makeSyscall(kScRvEbreak);
    reads.clear();
    defs.clear();
    collectStmtReadsAll(brk, reads, rv64Arch());
    collectStmtDefs(brk, defs, rv64Arch());
    CHECK(reads.empty());
    CHECK(defs.empty());

    // Both lifters model ecall's honest opaque a0 result; ebreak is a
    // trap-flagged static exit rather than a fallthrough marker.
    Insn insn;
    CHECK(decodeInsn(0x1000, 0x00000073u, insn));
    LiftedInsn l32 = liftInsn(insn);
    CHECK(l32.stmts.size() == 2);
    CHECK(l32.stmts[0].kind == StmtKind::Syscall);
    CHECK(l32.stmts[0].syscallNum == kScRvEcall);
    CHECK(l32.stmts[1].kind == StmtKind::Assign);
    CHECK(l32.stmts[1].dst == rv::A0);
    CHECK(l32.stmts[1].value->kind == Expr::Kind::Opaque);
    CHECK(!l32.term.trap);

    CHECK(decodeInsnRv64(0x1000, 0x00000073u, insn));
    LiftedInsn l64 = liftInsnRv64(insn);
    CHECK(l64.stmts.size() == 2);
    CHECK(l64.stmts[1].kind == StmtKind::Assign);
    CHECK(l64.stmts[1].dst == rv::A0);
    CHECK(l64.stmts[1].value->kind == Expr::Kind::Opaque);

    CHECK(decodeInsn(0x1000, 0x00100073u, insn));
    l32 = liftInsn(insn);
    CHECK(l32.stmts.size() == 1);
    CHECK(l32.stmts[0].syscallNum == kScRvEbreak);
    CHECK(l32.term.kind == TermKind::Return);
    CHECK(l32.term.trap);

    CHECK(decodeInsnRv64(0x1000, 0x00100073u, insn));
    l64 = liftInsnRv64(insn);
    CHECK(l64.stmts.size() == 1);
    CHECK(l64.stmts[0].syscallNum == kScRvEbreak);
    CHECK(l64.term.kind == TermKind::Return);
    CHECK(l64.term.trap);

    // Unlike x64 rax, a7 survives ecall because the result is a separate
    // a0 write. A second syscall therefore keeps the same proven arity
    // unless a7 is rewritten (as the kernel ABI requires).
    Function fn;
    fn.name = "f_rvexit_twice";
    fn.address = 0x1000;
    fn.entry = 0;
    fn.blocks.push_back(BasicBlock{});
    BasicBlock& b = fn.blocks[0];
    b.id = 0;
    b.start = 0x1000;
    b.end = 0x1010;
    b.stmts.push_back(Stmt::makeAssign(rv::A7, Expr::makeImm(94)));
    b.stmts.push_back(Stmt::makeSyscall(kScRvEcall));
    b.stmts.push_back(Stmt::makeAssign(rv::A0, Expr::makeOpaque()));
    b.stmts.push_back(Stmt::makeSyscall(kScRvEcall));
    b.term.kind = TermKind::Return;
    b.term.trap = true;

    annotateSyscallArgCounts(fn, rv64Arch());
    CHECK(b.stmts[1].syscallArgCount == 1);
    CHECK(b.stmts[3].syscallArgCount == 1);

    // RV32 deliberately stays conservative: the LP64 arity table is not a
    // machine-register count table there because 64-bit syscall arguments
    // occupy register pairs.
    Function fn32;
    fn32.name = "f_rv32exit";
    fn32.address = 0x1000;
    fn32.entry = 0;
    fn32.blocks.push_back(BasicBlock{});
    BasicBlock& b32 = fn32.blocks[0];
    b32.id = 0;
    b32.start = 0x1000;
    b32.end = 0x1008;
    b32.stmts.push_back(Stmt::makeAssign(rv::A7, Expr::makeImm(94)));
    b32.stmts.push_back(Stmt::makeSyscall(kScRvEcall));
    b32.term.kind = TermKind::Return;
    annotateSyscallArgCounts(fn32, rv32Arch());
    CHECK(b32.stmts[1].syscallArgCount == -1);

    // A proven zero-argument syscall no longer manufactures a0..a6
    // parameters: getpid has only the a7 number setup and an opaque result.
    Function emitFn;
    emitFn.name = "f_rvgetpid_emit";
    emitFn.address = 0x1000;
    emitFn.entry = 0;
    emitFn.blocks.push_back(BasicBlock{});
    BasicBlock& eb = emitFn.blocks[0];
    eb.id = 0;
    eb.start = 0x1000;
    eb.end = 0x100c;
    eb.stmts.push_back(Stmt::makeAssign(rv::A7, Expr::makeImm(172)));
    eb.stmts.push_back(Stmt::makeSyscall(kScRvEcall));
    eb.stmts.push_back(Stmt::makeAssign(rv::A0, Expr::makeOpaque()));
    eb.term.kind = TermKind::Return;

    ElfFile emptyElf;
    const std::string out = emitFunction(
        emitFn, emptyElf, true,
        nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
        nullptr, nullptr, nullptr, rv64Arch());
    CHECK(out.find("int64_t f_rvgetpid_emit(void)") != std::string::npos);
    const size_t scPos = out.find("dc_ecall(");
    CHECK(scPos != std::string::npos);
    if (scPos != std::string::npos) {
        const size_t end = out.find('\n', scPos);
        const std::string line = out.substr(
            scPos, end == std::string::npos ? end : end - scPos);
        CHECK(line.find("(intptr_t)(a7)") != std::string::npos);
        CHECK(line.find("(intptr_t)(a0)") == std::string::npos);
    }

    // exit_group is arity one: a0 remains a real parameter, a1+ do not,
    // and the trap terminator suppresses the bogus normal return.
    Function exitFn;
    exitFn.name = "f_rvexit_emit";
    exitFn.address = 0x1000;
    exitFn.entry = 0;
    exitFn.blocks.push_back(BasicBlock{});
    BasicBlock& xb = exitFn.blocks[0];
    xb.id = 0;
    xb.start = 0x1000;
    xb.end = 0x100c;
    xb.stmts.push_back(Stmt::makeAssign(rv::A7, Expr::makeImm(94)));
    xb.stmts.push_back(Stmt::makeSyscall(kScRvEcall));
    xb.stmts.push_back(Stmt::makeAssign(rv::A0, Expr::makeOpaque()));
    xb.term.kind = TermKind::Return;
    xb.term.trap = true;
    const std::string xout = emitFunction(
        exitFn, emptyElf, true,
        nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
        nullptr, nullptr, nullptr, rv64Arch());
    CHECK(xout.find("void f_rvexit_emit(int64_t a0)") != std::string::npos);
    CHECK(xout.find("(intptr_t)(a0)") != std::string::npos);
    CHECK(xout.find("(intptr_t)(a1)") == std::string::npos);
    CHECK(xout.find("__builtin_trap()") != std::string::npos);
    CHECK(xout.find("return a0") == std::string::npos);
}

void testSretDetection() {
    // Hidden struct-return pointer: a0 arrives as a pointer argument, is
    // used as a store base, is never clobbered, and the function returns
    // the same pointer value -> `void f(T *sret, ...)`.
    using namespace dc;
    const auto oneBlock = [](std::string name, std::vector<Stmt> stmts,
                             ExprPtr retVal = nullptr) {
        Function fn;
        fn.name = std::move(name);
        fn.address = 0x1000;
        fn.blocks.push_back(BasicBlock{});
        fn.blocks[0].id = 0;
        fn.blocks[0].start = 0x1000;
        fn.blocks[0].end = 0x1000 + 4 * static_cast<uint32_t>(stmts.size() + 1);
        fn.blocks[0].stmts = std::move(stmts);
        fn.blocks[0].term.kind = TermKind::Return;
        fn.blocks[0].term.retVal = std::move(retVal);
        return fn;
    };

    // Positive: *sret = 1; sret[1] = a1; return sret.
    {
        auto fn = oneBlock("sret_fn", {
            Stmt::makeStore(Expr::makeReg(rv::A0), Expr::makeImm(1), 4),
            Stmt::makeStore(
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0),
                              Expr::makeImm(4)),
                Expr::makeReg(rv::A1), 4),
        }, Expr::makeReg(rv::A0));
        const Signature sig = analyzeSignature(fn);
        const auto types = inferRegTypes(fn);
        CHECK(detectSretReturn(fn, sig, &types));
        dc::ElfFile emptyElf;
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("void sret_fn(int32_t * sret") != std::string::npos);
        // Body keeps pointer-deref semantics through the sret name; no
        // value-returning `return a0`/`return sret` survives the flip.
        CHECK(out.find("*sret = 1;") != std::string::npos);
        CHECK(out.find("return sret") == std::string::npos);
        CHECK(out.find("return a0") == std::string::npos);
    }
    // Negative: pointer arg mutated before return (retp shape) — the
    // returned pointer is not the incoming value.
    {
        auto fn = oneBlock("adv_fn", {
            Stmt::makeStore(Expr::makeReg(rv::A0), Expr::makeImm(0), 1),
            Stmt::makeAssign(rv::A0,
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0),
                              Expr::makeImm(1))),
        }, Expr::makeReg(rv::A0));
        const Signature sig = analyzeSignature(fn);
        const auto types = inferRegTypes(fn);
        CHECK(!detectSretReturn(fn, sig, &types));
    }
    // Negative: returns *p (a load), not the pointer.
    {
        auto fn = oneBlock("ld_fn", {
            Stmt::makeStore(Expr::makeReg(rv::A0), Expr::makeImm(7), 4),
        }, Expr::makeLoad(Expr::makeReg(rv::A0), 4, true));
        const Signature sig = analyzeSignature(fn);
        const auto types = inferRegTypes(fn);
        CHECK(!detectSretReturn(fn, sig, &types));
    }
    // Negative: store through a0 but returns a different register.
    {
        auto fn = oneBlock("oth_fn", {
            Stmt::makeStore(Expr::makeReg(rv::A0), Expr::makeImm(1), 4),
        }, Expr::makeReg(rv::A1));
        const Signature sig = analyzeSignature(fn);
        const auto types = inferRegTypes(fn);
        CHECK(!detectSretReturn(fn, sig, &types));
    }
    // Negative: returns a0 but never stores through it.
    {
        auto fn = oneBlock("nop_fn", {}, Expr::makeReg(rv::A0));
        const Signature sig = analyzeSignature(fn);
        const auto types = inferRegTypes(fn);
        CHECK(!detectSretReturn(fn, sig, &types));
    }
}

void testVarArgsDetection() {
    // Variadic prologue: a0..a3 spilled to consecutive sp slots (the
    // register save area) plus a va_list-style walk through a computed
    // frame address -> `...` in the prototype.
    using namespace dc;
    const auto vaFn = [&](int saves, bool walk) {
        Function fn;
        fn.name = "va_fn";
        fn.address = 0x1000;
        fn.blocks.push_back(BasicBlock{});
        fn.blocks[0].id = 0;
        fn.blocks[0].start = 0x1000;
        std::vector<Stmt> stmts;
        for (int i = 0; i < saves; ++i) {
            stmts.push_back(Stmt::makeStore(
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::SP),
                              Expr::makeImm(4 * i)),
                Expr::makeReg(rv::A0 + static_cast<uint32_t>(i)), 4));
        }
        if (walk) {
            // gp = *(sp) — a va_list field load (memory-derived offset);
            // rsa = sp + 32; v = *(rsa + gp) — computed frame address.
            stmts.push_back(Stmt::makeAssign(rv::T2,
                Expr::makeLoad(Expr::makeReg(rv::SP), 4, true)));
            stmts.push_back(Stmt::makeAssign(rv::T0,
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::SP),
                              Expr::makeImm(32))));
            stmts.push_back(Stmt::makeAssign(rv::T1,
                Expr::makeLoad(
                    Expr::makeBin(BinOp::Add, Expr::makeReg(rv::T0),
                                  Expr::makeReg(rv::T2)),
                    4, true)));
        }
        fn.blocks[0].end = 0x1000 + 4 * static_cast<uint32_t>(stmts.size() + 1);
        fn.blocks[0].stmts = std::move(stmts);
        fn.blocks[0].term.kind = TermKind::Return;
        fn.blocks[0].term.retVal = Expr::makeReg(rv::A0);
        return fn;
    };

    {
        auto fn = vaFn(4, true);
        const Signature sig = analyzeSignature(fn);
        CHECK(sig.variadic);
        dc::ElfFile emptyElf;
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("...") != std::string::npos);
    }
    // Save area without a va_list walk: not variadic.
    {
        auto fn = vaFn(8, false);
        CHECK(!analyzeSignature(fn).variadic);
    }
    // Walk without a save run (only 2 spills): not variadic.
    {
        auto fn = vaFn(2, true);
        CHECK(!analyzeSignature(fn).variadic);
    }
    // Non-consecutive spill offsets: not a register save area.
    {
        Function fn;
        fn.name = "va_fn";
        fn.address = 0x1000;
        fn.blocks.push_back(BasicBlock{});
        fn.blocks[0].id = 0;
        fn.blocks[0].start = 0x1000;
        fn.blocks[0].end = 0x1010;
        for (int i = 0; i < 4; ++i) {
            fn.blocks[0].stmts.push_back(Stmt::makeStore(
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::SP),
                              Expr::makeImm(16 * i)),
                Expr::makeReg(rv::A0 + static_cast<uint32_t>(i)), 4));
        }
        fn.blocks[0].term.kind = TermKind::Return;
        fn.blocks[0].term.retVal = Expr::makeReg(rv::A0);
        CHECK(!analyzeSignature(fn).variadic);
    }
}

void testSwitchEnumRecovery() {
    using namespace dc;
    ElfFile emptyElf;
    const auto retBlock = [](int id, uint32_t start, int64_t val) {
        BasicBlock b;
        b.id = id; b.start = start; b.end = start + 8;
        b.stmts.push_back(Stmt::makeAssign(rv::A0, Expr::makeImm(val)));
        b.term.kind = TermKind::Return;
        return b;
    };
    const auto mkFn = [&](const char* name,
                          std::vector<std::pair<int64_t, dc::Addr>> cases,
                          dc::Addr defAddr) {
        Function fn;
        fn.name = name; fn.address = 0x1000; fn.entry = 0;
        BasicBlock d;
        d.id = 0; d.start = 0x1000; d.end = 0x1008;
        d.term.kind = TermKind::IndirectJump;
        d.term.isSwitch = true;
        d.term.switchIndex = Expr::makeReg(rv::A0);
        d.term.switchCases = cases;
        d.term.switchDefault = defAddr;
        fn.blocks.push_back(d);
        int id = 1;
        for (const auto& [v, addr] : cases) {
            fn.blocks.push_back(retBlock(id++, addr, v * 10 + 10));
            d.succ.push_back(id - 1);
        }
        fn.blocks.push_back(retBlock(id, defAddr, -1));
        d.succ.push_back(id);
        fn.blocks[0] = d;
        return fn;
    };

    // Dense 0..4 switch: qualifies — enum decl plus enumerator case labels
    // on both the structured and the flat (--no-structure) paths.
    {
        Function fn = mkFn("sw", {{0, 0x1010}, {1, 0x1020}, {2, 0x1030},
                                  {3, 0x1040}, {4, 0x1050}}, 0x1060);
        const std::string out = emitFunction(fn, emptyElf);
        CHECK(out.find("enum E_sw_0 {") != std::string::npos);
        CHECK(out.find("E_sw_0_0 = 0") != std::string::npos);
        CHECK(out.find("case E_sw_0_3:") != std::string::npos);
        CHECK(out.find("case E_sw_0_4:") != std::string::npos);
        CHECK(out.find("case 3:") == std::string::npos);
        CHECK(out.find("default:") != std::string::npos);
        const std::string flat = emitFunction(fn, emptyElf, false);
        CHECK(flat.find("enum E_sw_0 {") != std::string::npos);
        CHECK(flat.find("case E_sw_0_3:") != std::string::npos);
    }

    // A gap in the range still qualifies: the skipped value gets no
    // enumerator and the member after it carries an explicit `= value`.
    {
        Function fn = mkFn("swg", {{0, 0x1010}, {1, 0x1020}, {2, 0x1030},
                                   {3, 0x1040}, {5, 0x1050}}, 0x1060);
        const std::string out = emitFunction(fn, emptyElf);
        CHECK(out.find("enum E_swg_0 {") != std::string::npos);
        CHECK(out.find("E_swg_0_5 = 5") != std::string::npos);
        CHECK(out.find("E_swg_0_4") == std::string::npos);
        CHECK(out.find("case E_swg_0_5:") != std::string::npos);
    }

    // Four cases is below the admission floor: labels stay bare integers.
    {
        Function fn = mkFn("sw4", {{0, 0x1010}, {1, 0x1020}, {2, 0x1030},
                                   {3, 0x1040}}, 0x1050);
        const std::string out = emitFunction(fn, emptyElf);
        CHECK(out.find("enum E_sw4_0") == std::string::npos);
        CHECK(out.find("case 3:") != std::string::npos);
    }

    // Sparse/out-of-range values (span > 32) stay integers too.
    {
        Function fn = mkFn("sws", {{0, 0x1010}, {10, 0x1020}, {20, 0x1030},
                                   {30, 0x1040}, {40, 0x1050}}, 0x1060);
        const std::string out = emitFunction(fn, emptyElf);
        CHECK(out.find("enum E_sws_0") == std::string::npos);
        CHECK(out.find("case 40:") != std::string::npos);
    }
}

}  // namespace

void testEmitAuditFixes() {
    // Emitter audit regressions: FP operand parenthesization, valid and
    // bit-exact FP immediates, composite pointer arithmetic, ptr+ptr
    // integer results, and the ecall ABI emission.
    using namespace dc;
    dc::ElfFile emptyElf;
    const auto mkFn = [](std::vector<Stmt> stmts, ExprPtr ret) {
        Function fn;
        fn.name = "f";
        fn.address = 0x1000;
        fn.entry = 0;
        BasicBlock b;
        b.id = 0;
        b.start = 0x1000;
        b.end = 0x1000 + 4 * static_cast<uint32_t>(stmts.size() + 1);
        b.stmts = std::move(stmts);
        b.term.kind = TermKind::Return;
        b.term.retVal = std::move(ret);
        fn.blocks.push_back(std::move(b));
        return fn;
    };

    // ecall: the lifter shape is a kernel side-effect sink followed by an
    // honest opaque a0 result. Emission must not resurrect the stale input
    // value through a fake `return a0` helper boundary.
    {
        auto fn = mkFn({Stmt::makeSyscall(kScRvEcall),
                        Stmt::makeAssign(rv::A0, Expr::makeOpaque())},
                       Expr::makeReg(rv::A0));
        const std::string out = emitFunction(fn, emptyElf);
        CHECK(out.find("dc_ecall(") != std::string::npos);
        CHECK(out.find("a0 = dc_ecall(") == std::string::npos);
        CHECK(out.find("a0 = 0 /* unknown */;") != std::string::npos);
    }

    // FP immediates: integral floats need a decimal point (`5f` is not a
    // valid C literal), -0.0 keeps its sign, NaN keeps sign+payload via
    // the bit-exact dc_u32f helper, doubles get ".0" not "f".
    {
        auto fn = mkFn({
            Stmt::makeAssign(rv::fpRegAt(0),
                Expr::makeFImm(dc::fp::doubleToBits(5.0, 4), 4)),
            Stmt::makeAssign(rv::fpRegAt(1),
                Expr::makeFImm(dc::fp::doubleToBits(-0.0, 4), 4)),
            Stmt::makeAssign(rv::fpRegAt(2),
                Expr::makeFImm(0x7fc00001, 4)),
            Stmt::makeAssign(rv::fpRegAt(3),
                Expr::makeBin(BinOp::FAddS, Expr::makeReg(rv::fpRegAt(0)),
                              Expr::makeReg(rv::fpRegAt(1)))),
            Stmt::makeAssign(rv::fpRegAt(4),
                Expr::makeBin(BinOp::FAddS, Expr::makeReg(rv::fpRegAt(3)),
                              Expr::makeReg(rv::fpRegAt(2)))),
            Stmt::makeAssign(rv::fpRegAt(5),
                Expr::makeFImm(dc::fp::doubleToBits(5.0, 8), 8)),
            Stmt::makeAssign(rv::fpRegAt(6),
                Expr::makeBin(BinOp::FAddD, Expr::makeReg(rv::fpRegAt(5)),
                              Expr::makeReg(rv::fpRegAt(4)))),
        }, Expr::makeReg(rv::fpRegAt(6)));
        const std::string out = emitFunction(fn, emptyElf);
        CHECK(out.find("5.0f") != std::string::npos);
        CHECK(out.find("-0.0f") != std::string::npos);
        CHECK(out.find("dc_u32f(0x7fc00001u)") != std::string::npos);
        CHECK(out.find(" = 5.0;") != std::string::npos);
    }

    // A Select operand inside a double-precision FP op must be
    // parenthesized: `(c ? x : y) + z`, not `c ? x : y + z` (the `?:`
    // would swallow the `+`).
    {
        auto sel = Expr::makeSelect(Expr::makeReg(rv::A0),
            Expr::makeReg(rv::fpRegAt(1)), Expr::makeReg(rv::fpRegAt(2)));
        auto fn = mkFn({
            Stmt::makeAssign(rv::fpRegAt(3),
                Expr::makeBin(BinOp::FAddD, sel,
                              Expr::makeReg(rv::fpRegAt(4)))),
        }, Expr::makeReg(rv::fpRegAt(3)));
        const std::string out = emitFunction(fn, emptyElf);
        CHECK(out.find("(a0 ? ft1 : ft2) + ft4") != std::string::npos);
    }

    // Composite pointer arithmetic: `(p + i) + 8` on an int32_t* base is
    // byte arithmetic — the outer +8 must not be rescaled by C pointer
    // arithmetic (the old Reg-only gate let it print `... + 8`, i.e. +32
    // bytes).
    {
        auto fn = mkFn({
            Stmt::makeAssign(rv::A2,
                Expr::makeBin(BinOp::Add,
                    Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0),
                                  Expr::makeReg(rv::A1)),
                    Expr::makeImm(8))),
        }, Expr::makeReg(rv::A2));
        // a0 is an int32_t* parameter via a signature override.
        TypeOverrides ovr;
        ovr[0x1000].hasParams = true;
        ovr[0x1000].params = {"int32_t *", "int32_t"};
        const std::string out =
            emitFunction(fn, emptyElf, true, nullptr, nullptr, &ovr);
        // The +8 must apply to the intptr_t byte address, not scale by
        // the int32_t element size: `(intptr_t)(<ptr expr>) + 8`.
        CHECK(out.find("(intptr_t)a1) + 8") != std::string::npos);
        CHECK(out.find("((intptr_t)a0 + (intptr_t)a1)") != std::string::npos);
    }

    // `cond ? p : 0` + k on a wide pointer: exprPtrType must recover the
    // pointer arm's element size — otherwise the select prints pointer-
    // typed and C rescales k by the element size (4x miscompile).
    {
        auto fn = mkFn({
            Stmt::makeAssign(rv::A2,
                Expr::makeBin(BinOp::Add,
                    Expr::makeSelect(Expr::makeReg(rv::A1),
                                     Expr::makeReg(rv::A0),
                                     Expr::makeImm(0)),
                    Expr::makeImm(8))),
        }, Expr::makeReg(rv::A2));
        TypeOverrides ovr;
        ovr[0x1000].hasParams = true;
        ovr[0x1000].params = {"int32_t *", "int32_t"};
        const std::string out =
            emitFunction(fn, emptyElf, true, nullptr, nullptr, &ovr);
        CHECK(out.find("(intptr_t)(a1 ? a0 : 0) + 8") != std::string::npos);
    }

    // ptr + ptr is machine integer arithmetic: the result prints through
    // intptr_t with no pointer cast, and a scalar destination needs no
    // further wrapping.
    {
        auto fn = mkFn({
            Stmt::makeAssign(rv::T0,
                Expr::makeLoad(Expr::makeReg(rv::A0), 1, true)),
            Stmt::makeAssign(rv::T1,
                Expr::makeLoad(Expr::makeReg(rv::A1), 1, true)),
            Stmt::makeAssign(rv::A2,
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0),
                              Expr::makeReg(rv::A1))),
        }, Expr::makeReg(rv::A2));
        const std::string out = emitFunction(fn, emptyElf);
        CHECK(out.find("((intptr_t)a0 + (intptr_t)a1)") != std::string::npos);
        CHECK(out.find("(uint8_t *)((intptr_t)a0") == std::string::npos);
    }
}

void testFpAbi() {
    using namespace dc;
    ElfFile emptyElf;

    // FP argument registers are tracked independently of a0..a7: two fa
    // setups before a call give fpArgCount=2 while argCount stays 0, and a
    // later fa0 read marks the call's FP result live.
    {
        Function caller;
        caller.name = "caller"; caller.address = 0x1000; caller.entry = 0;
        BasicBlock b;
        b.id = 0; b.start = 0x1000; b.end = 0x100c;
        b.stmts.push_back(Stmt::makeAssign(rv::fpArgRegAt(0),
            Expr::makeFImm(0x3ff0000000000000ULL, 8)));
        b.stmts.push_back(Stmt::makeAssign(rv::fpArgRegAt(1),
            Expr::makeFImm(0x4000000000000000ULL, 8)));
        std::vector<ExprPtr> args;
        for (uint32_t r = rv::A0; r <= rv::A7; ++r)
            args.push_back(Expr::makeReg(r));
        b.stmts.push_back(Stmt::makeCall(Expr::makeImm(0x9000), args));
        // fa0 (the call result) feeds a later FP op.
        b.stmts.push_back(Stmt::makeAssign(rv::fpRegAt(2),
            Expr::makeBin(BinOp::FAddD, Expr::makeReg(rv::FA0),
                          Expr::makeReg(rv::fpArgRegAt(0)))));
        b.term.kind = TermKind::Return;
        b.term.retVal = Expr::makeReg(rv::A0);
        caller.blocks = {b};
        prepareCalls(caller, emptyElf);
        const auto& c = caller.blocks[0].stmts[2];
        CHECK(c.fpArgCount == 2);
        CHECK(c.fpResultUsed);
        CHECK(c.argCount == 0);

        const std::string out = emitFunction(caller, emptyElf);
        CHECK(out.find("fa0") != std::string::npos);
        CHECK(out.find("fa1") != std::string::npos);
    }

    // A function computing into fa0 and returning bare is FP-returning:
    // fa0/fa1 are live-in params, fpReturn is set, and emission spells the
    // result register fa0.
    {
        Function f;
        f.name = "dadd"; f.address = 0x2000; f.entry = 0;
        BasicBlock b;
        b.id = 0; b.start = 0x2000; b.end = 0x2008;
        b.stmts.push_back(Stmt::makeAssign(rv::fpRegAt(2),
            Expr::makeBin(BinOp::FAddD, Expr::makeReg(rv::FA0),
                          Expr::makeReg(rv::fpArgRegAt(1)))));
        b.stmts.push_back(Stmt::makeAssign(rv::FA0,
                                           Expr::makeReg(rv::fpRegAt(2))));
        b.term.kind = TermKind::Return;
        f.blocks = {b};
        simplifyFunction(f);
        const auto sig = analyzeSignature(f);
        CHECK(sig.fpReturn);
        CHECK(sig.returnsValue);
        bool fa0p = false, fa1p = false;
        for (uint32_t p : sig.params) {
            if (p == rv::FA0) fa0p = true;
            if (p == rv::fpArgRegAt(1)) fa1p = true;
        }
        CHECK(fa0p);
        CHECK(fa1p);
        const std::string out = emitFunction(f, emptyElf);
        CHECK(out.find("double") != std::string::npos);
        CHECK(out.find("fa0") != std::string::npos);
    }

    // Mixed signature: a0 (integer) and fa0 (FP) are independent sequences —
    // both appear in params while fpReturn stays false for an a0 result.
    {
        Function f;
        f.name = "mix"; f.address = 0x3000; f.entry = 0;
        BasicBlock b;
        b.id = 0; b.start = 0x3000; b.end = 0x3010;
        b.stmts.push_back(Stmt::makeAssign(rv::A1,
            Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0), Expr::makeImm(1))));
        b.stmts.push_back(Stmt::makeAssign(rv::fpRegAt(2),
            Expr::makeBin(BinOp::FAddD, Expr::makeReg(rv::FA0),
                          Expr::makeFImm(0x3ff0000000000000ULL, 8))));
        // Keep the FP value live so fa0 stays a parameter.
        b.stmts.push_back(Stmt::makeStore(Expr::makeImm(0x8000),
            Expr::makeReg(rv::fpRegAt(2)), 8, 8));
        b.stmts.push_back(Stmt::makeAssign(rv::A0,
                                           Expr::makeReg(rv::A1)));
        b.term.kind = TermKind::Return;
        f.blocks = {b};
        simplifyFunction(f);
        const auto sig = analyzeSignature(f);
        CHECK(!sig.fpReturn);
        bool a0p = false, fa0p = false;
        for (uint32_t p : sig.params) {
            if (p == rv::A0) a0p = true;
            if (p == rv::FA0) fa0p = true;
        }
        CHECK(a0p);
        CHECK(fa0p);
    }

    // A tail call records the FP argument count on the terminator.
    {
        Function t;
        t.name = "t"; t.address = 0x4000; t.entry = 0;
        BasicBlock b;
        b.id = 0; b.start = 0x4000; b.end = 0x4008;
        b.stmts.push_back(Stmt::makeAssign(rv::fpArgRegAt(0),
            Expr::makeFImm(0x3ff0000000000000ULL, 8)));
        b.term.kind = TermKind::TailCall;
        b.term.target = 0x9000;
        t.blocks = {b};
        annotateCallArgs(t);
        CHECK(b.term.fpArgCount == 1 || t.blocks[0].term.fpArgCount == 1);
    }
}

// End-to-end FP ABI coverage: a hand-built RV32D ELF exercises FP-only and
// mixed int+FP signatures, FP returns through fa0, and FP call arguments —
// plus a foldConstCalls regression where an FP-result call must not be
// erased as a dead a0 call.
void testFpCallSignatures() {
    using namespace dc;

    // ---- IR-level regression: foldConstCalls must not erase an FP-result
    // call. The caller's retVal reads fa0 (the call result); the a0 result
    // is dead, so the dead-call path applies — but the callee's implicit
    // fa0 write is not in dsts, so without the FP guard the call would be
    // dropped and fa0's pre-call constant would leak into the result.
    {
        ElfFile emptyElf;
        Function callee;
        callee.name = "dadd"; callee.address = 0x2000; callee.entry = 0;
        BasicBlock cb;
        cb.id = 0; cb.start = 0x2000; cb.end = 0x2008;
        cb.term.kind = TermKind::Return;
        cb.term.retVal = Expr::makeBin(
            BinOp::FAddD, Expr::makeReg(rv::FA0),
            Expr::makeReg(rv::fpArgRegAt(1)));
        callee.blocks = {cb};

        Function caller;
        caller.name = "caller2"; caller.address = 0x1000; caller.entry = 0;
        BasicBlock b;
        b.id = 0; b.start = 0x1000; b.end = 0x1010;
        b.stmts.push_back(Stmt::makeAssign(rv::FA0,
            Expr::makeFImm(0x3ff0000000000000ULL, 8)));  // 1.0
        b.stmts.push_back(Stmt::makeAssign(rv::fpArgRegAt(1),
            Expr::makeFImm(0x4000000000000000ULL, 8)));  // 2.0
        std::vector<ExprPtr> noArgs;
        b.stmts.push_back(Stmt::makeCall(Expr::makeImm(0x2000), noArgs));
        b.term.kind = TermKind::Return;
        // `a0 = fmv.x.w fa0; return a0` folded: the return value reads the
        // FP call result register, not a0.
        b.term.retVal = Expr::makeUn(UnOp::FMvXW, Expr::makeReg(rv::FA0));
        caller.blocks = {b};
        prepareCalls(caller, emptyElf);
        CHECK(caller.blocks[0].stmts[2].fpResultUsed);
        CHECK(!caller.blocks[0].stmts[2].resultUsed);

        std::vector<Function> fns{caller, callee};
        foldConstCalls(fns);
        // The call must survive: erasing it would leave fa0 = 1.0.
        CHECK(fns[0].blocks[0].stmts.size() == 3);
        CHECK(fns[0].blocks[0].stmts[2].kind == StmtKind::Call);
        CHECK(fns[0].blocks[0].term.retVal &&
              fns[0].blocks[0].term.retVal->kind == Expr::Kind::Un);
    }

    // ---- End-to-end: a minimal RV32D ELF with dadd/mix/caller/caller2.
    // Encodings mirror a GCC-style output: fa0/fa1 args, fcvt.d.w setups,
    // jal calls, fmv.x.w result extraction.
    const auto R = [](uint32_t f7, uint32_t rs2, uint32_t rs1, uint32_t f3,
                      uint32_t rd, uint32_t op) {
        return (f7 << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) |
               (rd << 7) | op;
    };
    const auto I = [](uint32_t imm12, uint32_t rs1, uint32_t f3, uint32_t rd,
                      uint32_t op) {
        return ((imm12 & 0xfffu) << 20) | (rs1 << 15) | (f3 << 12) |
               (rd << 7) | op;
    };
    const auto J = [](uint32_t rd, int32_t imm) {
        const uint32_t u = static_cast<uint32_t>(imm) & 0x1fffffu;
        return (((u >> 20) & 1) << 31) | (((u >> 1) & 0x3ff) << 21) |
               (((u >> 11) & 1) << 20) | (((u >> 12) & 0xff) << 12) |
               (rd << 7) | 0x6fu;
    };
    constexpr uint32_t kRet = 0x00008067u;  // jalr zero, 0(ra)
    constexpr uint32_t kDadd = 0x1000, kMix = 0x1008;
    constexpr uint32_t kCaller = 0x1014, kCaller2 = 0x1028;
    const uint32_t text[] = {
        // dadd: fadd.d fa0, fa0, fa1; ret
        R(0x01, 11, 10, 0, 10, 0x53), kRet,
        // mix: fcvt.w.d a2, fa0; add a0, a0, a2; ret  (int a0 + double fa0)
        R(0x61, 0, 10, 0, 12, 0x53), R(0x00, 12, 10, 0, 10, 0x33), kRet,
        // caller: a0=7; a1=4; fa0=(double)a1; call mix; ret
        I(7, 0, 0, 10, 0x13), I(4, 0, 0, 11, 0x13),
        R(0x69, 0, 11, 0, 10, 0x53),
        J(1, static_cast<int32_t>(kMix) - static_cast<int32_t>(kCaller + 12)),
        kRet,
        // caller2: fa0=1.0; fa1=2.0; call dadd; a0=fmv.x.w fa0; ret
        I(1, 0, 0, 10, 0x13), R(0x69, 0, 10, 0, 10, 0x53),
        I(2, 0, 0, 10, 0x13), R(0x69, 0, 10, 0, 11, 0x53),
        J(1, static_cast<int32_t>(kDadd) - static_cast<int32_t>(kCaller2 + 16)),
        R(0x70, 0, 10, 0, 10, 0x53), kRet,
    };

    // ELF: ehdr(52) + pad to .text @ file 0x100, then symtab/strtab/shstrtab.
    const size_t textOff = 0x100;
    const size_t textSize = sizeof(text);
    const size_t symtabOff = (textOff + textSize + 3) & ~size_t(3);
    const size_t strtabOff = symtabOff + 5 * 16;
    const char* strtab = "\0dadd\0mix\0caller\0caller2\0";
    const size_t strtabSize = 25;
    const char* shstr = "\0.text\0.symtab\0.strtab\0.shstrtab\0";
    const size_t shstrOff = strtabOff + strtabSize;
    const size_t shstrSize = 33;
    const size_t shoff = (shstrOff + shstrSize + 3) & ~size_t(3);
    const size_t total = shoff + 5 * 40;
    std::vector<uint8_t> bytes(total, 0);
    const auto put16 = [&](size_t o, uint16_t v) {
        bytes[o] = static_cast<uint8_t>(v);
        bytes[o + 1] = static_cast<uint8_t>(v >> 8);
    };
    const auto put32 = [&](size_t o, uint32_t v) {
        for (int i = 0; i < 4; ++i)
            bytes[o + i] = static_cast<uint8_t>(v >> (8 * i));
    };
    // ELF header: ET_EXEC, EM_RISCV, entry = dadd.
    bytes[0] = 0x7f; bytes[1] = 'E'; bytes[2] = 'L'; bytes[3] = 'F';
    bytes[4] = 1; bytes[5] = 1; bytes[6] = 1;
    put16(16, 2); put16(18, 243); put32(20, 1); put32(24, kDadd);
    put32(32, static_cast<uint32_t>(shoff));
    put16(40, 52); put16(46, 40); put16(48, 5); put16(50, 4);
    for (size_t i = 0; i < textSize; ++i)
        put32(textOff + i * 4, text[i]);
    // symtab: null + 4 STT_FUNC symbols.
    const struct { const char* name; uint32_t value; uint32_t size; } syms[] = {
        {"dadd", kDadd, 8}, {"mix", kMix, 12},
        {"caller", kCaller, 20}, {"caller2", kCaller2, 28},
    };
    uint32_t nameOff = 1;
    for (size_t i = 0; i < 4; ++i) {
        const size_t o = symtabOff + (i + 1) * 16;
        put32(o + 0, nameOff);
        put32(o + 4, syms[i].value);
        put32(o + 8, syms[i].size);
        bytes[o + 12] = 0x12;  // STB_GLOBAL | STT_FUNC
        put16(o + 14, 1);
        nameOff += static_cast<uint32_t>(std::strlen(syms[i].name)) + 1;
    }
    for (size_t i = 0; i < strtabSize; ++i)
        bytes[strtabOff + i] = static_cast<uint8_t>(strtab[i]);
    for (size_t i = 0; i < shstrSize; ++i)
        bytes[shstrOff + i] = static_cast<uint8_t>(shstr[i]);
    const auto putShdr = [&](uint32_t idx, uint32_t name, uint32_t type,
                             uint32_t flags, uint32_t addr, uint32_t offset,
                             uint32_t size, uint32_t link, uint32_t entsize) {
        const size_t o = shoff + idx * 40;
        put32(o + 0, name); put32(o + 4, type); put32(o + 8, flags);
        put32(o + 12, addr); put32(o + 16, offset); put32(o + 20, size);
        put32(o + 24, link); put32(o + 36, entsize);
    };
    putShdr(1, 1, 1, 0x6, 0x1000, static_cast<uint32_t>(textOff),
            static_cast<uint32_t>(textSize), 0, 0);
    putShdr(2, 7, 2, 0, 0, static_cast<uint32_t>(symtabOff), 80, 3, 16);
    putShdr(3, 15, 3, 0, 0, static_cast<uint32_t>(strtabOff),
            static_cast<uint32_t>(strtabSize), 0, 0);
    putShdr(4, 23, 3, 0, 0, static_cast<uint32_t>(shstrOff),
            static_cast<uint32_t>(shstrSize), 0, 0);

    const char* path = "dc_test_fp.elf";
    {
        std::ofstream out(path, std::ios::binary);
        out.write(reinterpret_cast<const char*>(bytes.data()),
                  static_cast<std::streamsize>(bytes.size()));
    }
    std::string error;
    auto elf = ElfFile::load(path);
    std::remove(path);
    CHECK(elf.has_value());
    if (!elf) {
        std::cerr << "testFpCallSignatures load failed: " << elf.error << "\n";
        return;
    }

    std::vector<Function> fns;
    for (const ElfSymbol* sym : elf->functions()) {
        auto fn = buildFunction(*elf, *sym);
        CHECK(fn.has_value());
        if (!fn) continue;
        resolveIndirectCallTargets(*fn, *elf);
        prepareCalls(*fn, *elf);
        simplifyFunction(*fn);
        foldConstDataLoads(*fn, *elf, nullptr);
        recoverFrame(*fn);
        fns.push_back(std::move(*fn));
    }
    CHECK(fns.size() == 4);
    foldConstCalls(fns);
    const std::string out = emitProgram(fns, *elf);

    // FP-only signature: both parameters are doubles in ABI order.
    CHECK(out.find("double dadd(double fa0, double fa1)") != std::string::npos);
    CHECK(out.find("return (fa0 + fa1);") != std::string::npos);
    // Mixed signature: integer a0 sequence and FP fa0 sequence stay
    // independent — a0 is not shifted by the FP argument.
    CHECK(out.find("int32_t mix(int32_t a0, double fa0)") != std::string::npos);
    // FP return: the call result is assigned to fa0, and the prototype
    // reports double.
    CHECK(out.find("fa0 = dadd(fa0, fa1);") != std::string::npos);
    CHECK(out.find("int32_t caller2(void)") != std::string::npos);
}

void testBitfieldRecovery() {
    // Bitfield recovery: mask/shift idioms on a recovered aggregate field
    // synthesize C bitfield members (`s->f_0_b3_5`); any plain access to
    // the same word vetoes the rewrite.
    dc::ElfFile emptyElf;
    const auto oneBlock = [](std::vector<dc::Stmt> stmts, dc::ExprPtr retVal) {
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
    };
    const auto addr = [](uint32_t base, int64_t off) {
        return off == 0
                   ? dc::Expr::makeReg(base)
                   : dc::Expr::makeBin(dc::BinOp::Add, dc::Expr::makeReg(base),
                                        dc::Expr::makeImm(off));
    };
    const auto load4 = [](dc::ExprPtr a) {
        return dc::Expr::makeLoad(std::move(a), 4, true);
    };
    using dc::BinOp;
    using dc::Expr;
    using dc::Stmt;
    {   // Extract `(w >> 3) & 7` plus insert `(w & ~0x38) | ((a2 & 7) << 3)`
        // on the same [3,5] range -> one bitfield member.
        auto fn = oneBlock(
            {Stmt::makeAssign(
                 dc::rv::A0,
                 Expr::makeBin(
                     BinOp::And,
                     Expr::makeBin(BinOp::Shr, load4(addr(dc::rv::A1, 0)),
                                   Expr::makeImm(3)),
                     Expr::makeImm(7))),
             Stmt::makeStore(
                 addr(dc::rv::A1, 0),
                 Expr::makeBin(
                     BinOp::Or,
                     Expr::makeBin(BinOp::And, load4(addr(dc::rv::A1, 0)),
                                   Expr::makeImm(-57)),  // ~0x38
                     Expr::makeBin(
                         BinOp::Shl,
                         Expr::makeBin(BinOp::And, Expr::makeReg(dc::rv::A2),
                                       Expr::makeImm(7)),
                         Expr::makeImm(3))),
                 4),
             // A second, narrower field keeps the aggregate non-uniform so
             // recoverStructs synthesizes a struct rather than a1[i].
             Stmt::makeStore(addr(dc::rv::A1, 4), Expr::makeReg(dc::rv::A2), 2),
             Stmt::makeAssign(dc::rv::A3,
                              Expr::makeLoad(addr(dc::rv::A1, 4), 2, true))},
            Expr::makeReg(dc::rv::A0));
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("struct __attribute__((packed)) S_a1") !=
              std::string::npos);
        CHECK(out.find("f_0_b3_5 : 3;") != std::string::npos);
        CHECK(out.find("->f_0_b3_5") != std::string::npos);
        CHECK(out.find("= a2 & 7;") != std::string::npos);
        // The neighboring byte field is untouched.
        CHECK(out.find("f_4") != std::string::npos);
    }
    {   // Two disjoint ranges plus the `(v << n) & maskAtN` insert variant.
        auto fn = oneBlock(
            {Stmt::makeAssign(
                 dc::rv::A0,
                 Expr::makeBin(BinOp::Add,
                               Expr::makeBin(BinOp::And, load4(addr(dc::rv::A1, 0)),
                                             Expr::makeImm(15)),
                               Expr::makeBin(
                                   BinOp::And,
                                   Expr::makeBin(BinOp::Shr,
                                                 load4(addr(dc::rv::A1, 0)),
                                                 Expr::makeImm(8)),
                                   Expr::makeImm(15)))),
             Stmt::makeStore(
                 addr(dc::rv::A1, 0),
                 Expr::makeBin(
                     BinOp::Or,
                     Expr::makeBin(BinOp::And, load4(addr(dc::rv::A1, 0)),
                                   Expr::makeImm(static_cast<int64_t>(
                                       0xFFFFF0FFu))),  // ~0xF00
                     Expr::makeBin(
                         BinOp::And,
                         Expr::makeBin(BinOp::Shl,
                                       Expr::makeReg(dc::rv::A2),
                                       Expr::makeImm(8)),
                         Expr::makeImm(0xF00))),
                 4),
             Stmt::makeStore(addr(dc::rv::A1, 4), Expr::makeReg(dc::rv::A2), 2),
             Stmt::makeAssign(dc::rv::A3,
                              Expr::makeLoad(addr(dc::rv::A1, 4), 2, true))},
            Expr::makeReg(dc::rv::A0));
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("f_0_b0_3 : 4;") != std::string::npos);
        CHECK(out.find("f_0_b8_11 : 4;") != std::string::npos);
        // The unnamed gap between the two members is spelled out.
        CHECK(out.find("uint32_t : 4;") != std::string::npos);
        CHECK(out.find("->f_0_b0_3") != std::string::npos);
        CHECK(out.find("->f_0_b8_11") != std::string::npos);
        CHECK(out.find("= a2 & 15;") != std::string::npos);
    }
    {   // A plain whole-word access vetoes bitfield synthesis for the
        // offset: the byte field stays and no member is declared.
        auto fn = oneBlock(
            {Stmt::makeAssign(
                 dc::rv::A0,
                 Expr::makeBin(
                     BinOp::And,
                     Expr::makeBin(BinOp::Shr, load4(addr(dc::rv::A1, 0)),
                                   Expr::makeImm(3)),
                     Expr::makeImm(7))),
             Stmt::makeAssign(dc::rv::A3, load4(addr(dc::rv::A1, 0))),
             Stmt::makeStore(addr(dc::rv::A1, 4), Expr::makeReg(dc::rv::A2), 2),
             Stmt::makeAssign(dc::rv::A4,
                              Expr::makeLoad(addr(dc::rv::A1, 4), 2, true))},
            Expr::makeReg(dc::rv::A0));
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("_b3_5") == std::string::npos);
        CHECK(out.find("int32_t f_0;") != std::string::npos);
    }
}

dc::BinaryImage makeObjectAccessImage(const std::vector<uint8_t>& bytes) {
    dc::BinaryImage img;
    img.setArch(dc::ArchId::RV32);
    img.setImageBase(0x1000);

    dc::ImageSegment seg;
    seg.vaddr = 0x8000;
    seg.memsz = bytes.size();
    seg.filesz = bytes.size();
    seg.perms = dc::Perm::Read;
    seg.space = dc::AddrSpace::Ram;
    img.addSegment(seg, std::span<const uint8_t>(bytes.data(), bytes.size()));

    dc::ImageSection sec;
    sec.name = ".rodata";
    sec.addr = 0x8000;
    sec.size = bytes.size();
    sec.perms = dc::Perm::Read;
    sec.fileBacked = true;
    img.sections.push_back(sec);

    dc::ImageSymbol sym;
    sym.name = "obj";
    sym.value = 0x8000;
    sym.size = bytes.size();
    sym.kind = dc::SymbolKind::Object;
    img.symbols.push_back(sym);
    return img;
}

dc::Function makeObjectWordLoadFn() {
    dc::Function fn;
    fn.name = "loadobj";
    fn.address = 0x1000;
    dc::BasicBlock block;
    block.id = 0;
    block.start = 0x1000;
    block.end = 0x1004;
    block.stmts.push_back(dc::Stmt::makeAssign(
        dc::rv::A0,
        dc::Expr::makeLoad(dc::Expr::makeImm(0x8000), 4, false)));
    block.term.kind = dc::TermKind::Return;
    fn.blocks.push_back(block);
    return fn;
}

void testStringObjectNotScalarCollapsed() {
    const dc::Function fn = makeObjectWordLoadFn();

    // A printable NUL-terminated object is declared as `char obj[]`. Even
    // when every access is one base-aligned word load, it must not become a
    // scalar lvalue: printing the load as bare `obj` would substitute the
    // array address for the loaded bytes.
    {
        dc::BinaryImage img = makeObjectAccessImage({'.', 's', 'o', 0});
        dc::ImageProgramView view(img);
        const auto objs = dc::detail::scalarObjectTypes(
            {fn}, view, nullptr, dc::rv32Arch());
        const auto it = objs.find(0x8000);
        CHECK(it != objs.end());
        if (it != objs.end()) {
            CHECK(it->second.isArray);
            CHECK(it->second.type.empty());
        }
    }

    // Negative control: non-string word-sized data with the same uniform
    // access shape still scalar-collapses normally.
    {
        dc::BinaryImage img = makeObjectAccessImage({0x78, 0x56, 0x34, 0x12});
        dc::ImageProgramView view(img);
        const auto objs = dc::detail::scalarObjectTypes(
            {fn}, view, nullptr, dc::rv32Arch());
        const auto it = objs.find(0x8000);
        CHECK(it != objs.end());
        if (it != objs.end()) {
            CHECK(!it->second.isArray);
            CHECK(it->second.type == "uint32_t");
        }
    }
}

void testStructRecovery() {
    // Stripped-binary struct recovery (recoverStructs): consistent
    // load/store offset clusters through one base register synthesize a
    // packed `struct S_<reg>` guess marked as inferred; copy aliases
    // (`t0 = a1`) merge into the provenance root's layout; conflicting
    // widths at one offset, single accesses, and uniform element
    // indexing patterns never produce a struct.
    dc::ElfFile emptyElf;
    const auto oneBlock = [](std::vector<dc::Stmt> stmts, dc::ExprPtr retVal) {
        dc::Function fn;
        fn.name = "sr";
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
    };
    const auto addr = [](uint32_t base, int64_t off) {
        return off == 0
                   ? dc::Expr::makeReg(base)
                   : dc::Expr::makeBin(dc::BinOp::Add, dc::Expr::makeReg(base),
                                        dc::Expr::makeImm(off));
    };
    const auto load4 = [](dc::ExprPtr a) {
        return dc::Expr::makeLoad(std::move(a), 4, true);
    };
    using dc::BinOp;
    using dc::Expr;
    using dc::Stmt;
    {   // Three consistent fields -> one honest heuristic struct guess.
        auto fn = oneBlock(
            {Stmt::makeAssign(dc::rv::A0, load4(addr(dc::rv::A1, 0))),
             Stmt::makeAssign(dc::rv::A2, load4(addr(dc::rv::A1, 4))),
             Stmt::makeAssign(dc::rv::A3,
                              Expr::makeLoad(addr(dc::rv::A1, 8), 1, true)),
             // A narrower store keeps the layout non-uniform.
             Stmt::makeStore(addr(dc::rv::A1, 12), Expr::makeReg(dc::rv::A2),
                             2)},
            Expr::makeReg(dc::rv::A0));
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("struct __attribute__((packed)) S_a1") !=
              std::string::npos);
        // The guess is marked as inferred — never passed off as a real
        // recovered type.
        CHECK(out.find("inferred layout") != std::string::npos);
        CHECK(out.find("->f_0") != std::string::npos);
        CHECK(out.find("->f_12") != std::string::npos);
    }
    {   // Conflicting widths at offset 0 veto only that field; the two
        // consistent fields still form a struct.
        auto fn = oneBlock(
            {Stmt::makeAssign(dc::rv::A0, load4(addr(dc::rv::A1, 0))),
             Stmt::makeAssign(dc::rv::A2,
                              Expr::makeLoad(addr(dc::rv::A1, 0), 2, true)),
             Stmt::makeAssign(dc::rv::A3, load4(addr(dc::rv::A1, 4))),
             // A narrow third field keeps the layout non-uniform so the
             // struct guess is not vetoed as element indexing.
             Stmt::makeAssign(dc::rv::A0,
                              Expr::makeLoad(addr(dc::rv::A1, 8), 2, true))},
            Expr::makeReg(dc::rv::A0));
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("struct __attribute__((packed)) S_a1") !=
              std::string::npos);
        CHECK(out.find("->f_0") == std::string::npos);
        CHECK(out.find("->f_4") != std::string::npos);
    }
    {   // A lone access never justifies a struct.
        auto fn = oneBlock(
            {Stmt::makeAssign(dc::rv::A0, load4(addr(dc::rv::A1, 0)))},
            Expr::makeReg(dc::rv::A0));
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("S_a1") == std::string::npos);
    }
    {   // Copy provenance: `t0 = a1` splits the offset cluster across
        // two registers; the merged layout covers all three fields and
        // the alias gets its own deterministic tag.
        auto fn = oneBlock(
            {Stmt::makeAssign(dc::rv::T0, Expr::makeReg(dc::rv::A1)),
             Stmt::makeAssign(dc::rv::A0, load4(addr(dc::rv::A1, 0))),
             Stmt::makeAssign(dc::rv::A2, load4(addr(dc::rv::T0, 4))),
             Stmt::makeAssign(dc::rv::A3,
                              Expr::makeLoad(addr(dc::rv::T0, 8), 1, true))},
            Expr::makeReg(dc::rv::A0));
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("struct __attribute__((packed)) S_a1") !=
              std::string::npos);
        CHECK(out.find("->f_8") != std::string::npos);
        // The alias register's accesses resolve through its own tag,
        // named deterministically after the provenance root.
        CHECK(out.find("S_a1_t0") != std::string::npos);
    }
    {   // A second definition of the alias (`t0 = t0 + 4`) breaks the
        // copy provenance: t0 keeps only its own accesses.
        auto fn = oneBlock(
            {Stmt::makeAssign(dc::rv::T0, Expr::makeReg(dc::rv::A1)),
             Stmt::makeAssign(dc::rv::T0,
                              Expr::makeBin(BinOp::Add,
                                            Expr::makeReg(dc::rv::T0),
                                            Expr::makeImm(4))),
             Stmt::makeAssign(dc::rv::A0, load4(addr(dc::rv::A1, 0))),
             Stmt::makeAssign(dc::rv::A2, load4(addr(dc::rv::T0, 0))),
             Stmt::makeAssign(dc::rv::A3,
                              Expr::makeLoad(addr(dc::rv::T0, 4), 1, true))},
            Expr::makeReg(dc::rv::A0));
        const std::string out = dc::emitFunction(fn, emptyElf);
        // a1 has a single field -> no struct; t0's two fields form its
        // own S_t0 (never merged into S_a1).
        CHECK(out.find("S_a1_t0") == std::string::npos);
        CHECK(out.find("struct __attribute__((packed)) S_t0") !=
              std::string::npos);
    }
    {   // Uniform element indexing stays array-shaped: three word
        // fields at stride 4 through a pointer-typed base print as
        // indexing, not a struct.
        auto fn = oneBlock(
            {Stmt::makeAssign(dc::rv::A0, load4(addr(dc::rv::A1, 0))),
             Stmt::makeAssign(dc::rv::A2, load4(addr(dc::rv::A1, 4))),
             Stmt::makeAssign(dc::rv::A3, load4(addr(dc::rv::A1, 8)))},
            Expr::makeReg(dc::rv::A0));
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("S_a1") == std::string::npos);
        // ...and the accesses keep their array indexing form.
        CHECK(out.find("a1[") != std::string::npos);
    }
}

void testDwarfBitfieldEmit() {
    // DWARF-declared bitfield members (DwarfMember.bitOffset/bitSize ->
    // StructMemberOverride): the packed decl prints `type name : N;` with
    // unnamed `:k` fillers for gaps, extract/insert idioms print the real
    // member names, and `&s.bitfield` is never produced.
    using namespace dc;
    dc::ElfFile emptyElf;
    const auto oneBlock = [](std::vector<dc::Stmt> stmts, dc::ExprPtr retVal) {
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
    };
    const auto load4 = [](dc::ExprPtr a) {
        return dc::Expr::makeLoad(std::move(a), 4, true);
    };
    using dc::BinOp;
    using dc::Expr;
    using dc::Stmt;
    {   // Frame-slot aggregate local: DWARF bitfields a:1@bit0, b:3@bits1-3
        // and c:4@bits32-35 inside `struct bf`; `tail` is a plain byte
        // member. The extract `(w >> 1) & 7` prints `p.b`; taking the
        // address of bitfield member c's floor byte must not print `&p.c`.
        auto fn = oneBlock(
            {Stmt::makeAssign(
                 dc::rv::A0,
                 Expr::makeBin(
                     BinOp::And,
                     Expr::makeBin(BinOp::Shr,
                                   load4(Expr::makeBin(
                                       BinOp::Sub, Expr::makeReg(dc::rv::S0),
                                       Expr::makeImm(16))),
                                   Expr::makeImm(1)),
                     Expr::makeImm(7)))},
            // s0 - 12 == fbreg+4, the floor byte of bitfield c.
            Expr::makeBin(BinOp::Sub, Expr::makeReg(dc::rv::S0),
                          Expr::makeImm(12)));
        FnFrameSlots fs;
        FrameSlot p{-16, "p", "struct bf", 12, false, "bf", {}};
        p.structMembers = {
            {"a", 0, 4, "uint32_t", 0, 1},
            {"b", 0, 4, "uint32_t", 1, 3},
            {"c", 4, 4, "uint32_t", 32, 4},
            {"tail", 8, 4, "int32_t", -1, 0},
        };
        p.structSize = 12;
        fs[0x1000] = {p};
        const std::string out = emitFunction(
            fn, emptyElf, true, nullptr, nullptr, nullptr, nullptr,
            nullptr, nullptr, &fs);
        CHECK(out.find("uint32_t a : 1;") != std::string::npos);
        CHECK(out.find("uint32_t b : 3;") != std::string::npos);
        CHECK(out.find("uint32_t c : 4;") != std::string::npos);
        CHECK(out.find("int32_t tail;") != std::string::npos);
        CHECK(out.find("p.b") != std::string::npos);
        // `&p.c` is illegal C; the address keeps raw s0-offset form.
        CHECK(out.find("p.c") == std::string::npos);
        CHECK(out.find("&p.c") == std::string::npos);
    }
    {   // Param struct override: mask/shift idioms on `a1` resolve to the
        // DWARF member names (`->b`) instead of synthesized `f_bLo_Hi`.
        auto fn = oneBlock(
            {Stmt::makeAssign(
                 dc::rv::A0,
                 Expr::makeBin(
                     BinOp::And,
                     Expr::makeBin(BinOp::Shr,
                                   load4(Expr::makeBin(
                                       BinOp::Add, Expr::makeReg(dc::rv::A1),
                                       Expr::makeImm(0))),
                                   Expr::makeImm(1)),
                     Expr::makeImm(7))),
             Stmt::makeStore(
                 Expr::makeBin(BinOp::Add, Expr::makeReg(dc::rv::A1),
                               Expr::makeImm(0)),
                 Expr::makeBin(
                     BinOp::Or,
                     Expr::makeBin(BinOp::And,
                                   load4(Expr::makeBin(
                                       BinOp::Add, Expr::makeReg(dc::rv::A1),
                                       Expr::makeImm(0))),
                                   Expr::makeImm(-15)),  // ~0xe
                     Expr::makeBin(
                         BinOp::Shl,
                         Expr::makeBin(BinOp::And, Expr::makeReg(dc::rv::A2),
                                       Expr::makeImm(7)),
                         Expr::makeImm(1))),
                 4),
             // A second, byte-granular field keeps the aggregate a struct.
             Stmt::makeStore(
                 Expr::makeBin(BinOp::Add, Expr::makeReg(dc::rv::A1),
                               Expr::makeImm(4)),
                 Expr::makeReg(dc::rv::A2), 2),
             Stmt::makeAssign(dc::rv::A3,
                              load4(Expr::makeBin(
                                  BinOp::Add, Expr::makeReg(dc::rv::A1),
                                  Expr::makeImm(4))))},
            Expr::makeReg(dc::rv::A0));
        StructOverrides so;
        StructOverride bf;
        bf.name = "bf";
        bf.members = {
            {"a", 0, 4, "uint32_t", 0, 1},
            {"b", 0, 4, "uint32_t", 1, 3},
            {"tail", 4, 2, "int16_t", -1, 0},
        };
        so[0x1000][dc::rv::A1] = bf;
        const std::string out = emitFunction(
            fn, emptyElf, true, nullptr, nullptr, nullptr, nullptr, &so,
            nullptr, nullptr);
        CHECK(out.find("uint32_t a : 1;") != std::string::npos);
        CHECK(out.find("uint32_t b : 3;") != std::string::npos);
        CHECK(out.find("->b") != std::string::npos);
        CHECK(out.find("_b1_3") == std::string::npos);
        CHECK(out.find("= a2 & 7;") != std::string::npos);
    }
}

void testDwarfTypeNames() {
    // DwarfTypes lattice -> emitted type spellings: override params and
    // return types, frame-slot declarations, and aggregate member types
    // that name a DWARF tag print the canonical `struct NAME`/`union
    // NAME` spelling; unknown names and the nullptr path stay verbatim.
    using namespace dc;
    dc::ElfFile emptyElf;
    // Synthetic lattice (no DIE parsing needed): struct Point { int32_t
    // x, y } and union U { int32_t i }.
    dc::DwarfTypes dt;
    const dc::TypeId i32 = dt.tf.getInt(32, true);
    dt.byName["Point"] = dt.tf.getStruct(
        "Point", {dc::StructMember{"x", i32, 0, 0},
                  dc::StructMember{"y", i32, 32, 0}});
    dt.byName["U"] = dt.tf.getUnion(
        "U", {dc::StructMember{"i", i32, 0, 0}});

    dc::Function fn;
    fn.name = "f";
    fn.address = 0x1000;
    fn.entry = 0;
    dc::BasicBlock b;
    b.id = 0;
    b.start = 0x1000;
    b.end = 0x1008;
    b.stmts.push_back(
        dc::Stmt::makeAssign(dc::rv::A0, dc::Expr::makeImm(7)));
    b.term.kind = dc::TermKind::Return;
    b.term.retVal = dc::Expr::makeReg(dc::rv::A0);
    fn.blocks.push_back(b);

    dc::TypeOverrides ov;
    dc::SigOverride so;
    so.returnsValue = true;
    so.hasRetType = true;
    so.retType = "Point *";
    so.hasParams = true;
    so.params = {"Point *"};
    ov[0x1000] = so;

    // Frame slots: a union-typed scalar local and an aggregate local
    // whose pointer member names the same struct.
    dc::FnFrameSlots fs;
    dc::FrameSlot u{-16, "u", "U", 4, false};
    dc::FrameSlot bag{-24, "bag", "Point", 8, false, "Point", {}};
    bag.structMembers = {
        {"next", 0, 4, "Point *", -1, 0},
        {"tag", 4, 4, "int32_t", -1, 0},
    };
    fs[0x1000] = {u, bag};

    const std::string out = dc::emitFunction(
        fn, emptyElf, true, nullptr, nullptr, &ov, nullptr, nullptr,
        nullptr, &fs, nullptr, nullptr, dc::rv32Arch(), nullptr, nullptr,
        nullptr, &dt);
    CHECK(out.find("struct Point * f(struct Point * a0)") !=
          std::string::npos);
    CHECK(out.find("union U u;") != std::string::npos);
    CHECK(out.find("struct Point bag;") != std::string::npos);
    CHECK(out.find("struct Point * next;") != std::string::npos);
    // The packed block-scope decl still prints the bare tag name.
    CHECK(out.find("struct __attribute__((packed)) Point {") !=
          std::string::npos);

    // emitProgram: prototype and definition agree on the canonical
    // spelling.
    std::vector<dc::Function> fns = {fn};
    const std::string prog = dc::emitProgram(
        fns, emptyElf, true, &ov, nullptr, nullptr, &fs, nullptr,
        nullptr, nullptr, dc::rv32Arch(), nullptr, nullptr, nullptr,
        &dt).text;
    CHECK(prog.find("struct Point * f(struct Point * a0);") !=
          std::string::npos);
    CHECK(prog.find("struct Point * f(struct Point * a0) {") !=
          std::string::npos);

    // nullptr lattice: spellings print verbatim (pre-change behavior).
    const std::string plain = dc::emitFunction(
        fn, emptyElf, true, nullptr, nullptr, &ov, nullptr, nullptr,
        nullptr, &fs, nullptr, nullptr, dc::rv32Arch(), nullptr, nullptr,
        nullptr, nullptr);
    CHECK(plain.find("Point * f(Point * a0)") != std::string::npos);
    CHECK(plain.find("U u;") != std::string::npos);
    CHECK(plain.find("Point bag;") != std::string::npos);
    CHECK(plain.find("Point * next;") != std::string::npos);
}

void testBitfieldExtended() {
    // Extended bitfield recovery: qualified load temps (a register defined
    // once by a container load, used both as an extract and as a plain
    // value), non-Or insert combiners (+ and ^), provably-fitting or
    // top-anchored unmasked inserts, and sign-extended (sar) extracts.
    dc::ElfFile emptyElf;
    const auto oneBlock = [](std::vector<dc::Stmt> stmts, dc::ExprPtr retVal) {
        dc::Function fn;
        fn.name = "bfx";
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
    };
    const auto addr = [](uint32_t base, int64_t off) {
        return off == 0
                   ? dc::Expr::makeReg(base)
                   : dc::Expr::makeBin(dc::BinOp::Add, dc::Expr::makeReg(base),
                                        dc::Expr::makeImm(off));
    };
    const auto load4 = [](dc::ExprPtr a) {
        return dc::Expr::makeLoad(std::move(a), 4, true);
    };
    using dc::BinOp;
    using dc::Expr;
    using dc::Stmt;
    const auto secondField = [&]() {
        // A neighboring byte field keeps the aggregate a struct (and gives
        // recoverStructs the two fields it needs).
        return std::vector<Stmt>{
            Stmt::makeStore(addr(dc::rv::A1, 4), Expr::makeReg(dc::rv::A2), 2),
            Stmt::makeAssign(dc::rv::A4,
                             Expr::makeLoad(addr(dc::rv::A1, 4), 2, true))};
    };
    {   // Multi-use load temp: t0 = lw(a1) feeds both the extract
        // `(t0 >> 3) & 7` and a plain `a3 = t0`. The temp's defining load
        // is excused from the plain-access veto; the extract prints the
        // bitfield member while plain uses keep the register.
        std::vector<Stmt> stmts{
            Stmt::makeAssign(dc::rv::T0, load4(addr(dc::rv::A1, 0))),
            Stmt::makeAssign(
                dc::rv::A0,
                Expr::makeBin(BinOp::And,
                              Expr::makeBin(BinOp::Shr,
                                            Expr::makeReg(dc::rv::T0),
                                            Expr::makeImm(3)),
                              Expr::makeImm(7))),
            Stmt::makeAssign(dc::rv::A3, Expr::makeReg(dc::rv::T0))};
        auto extra = secondField();
        stmts.insert(stmts.end(), extra.begin(), extra.end());
        auto fn = oneBlock(std::move(stmts), Expr::makeReg(dc::rv::A0));
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("f_0_b3_5 : 3;") != std::string::npos);
        CHECK(out.find("->f_0_b3_5") != std::string::npos);
        // The raw extract form must not survive anywhere.
        CHECK(out.find(">> 3) & 7") == std::string::npos);
    }
    {   // Unsafe temp: a store between the load and the extract use means
        // the member re-read could observe different memory — the temp is
        // rejected, the extract stays raw, and the plain load vetoes the
        // whole offset back to the byte field. The store hits the SAME
        // container — stores resolving to disjoint containers are excused.
        std::vector<Stmt> stmts{
            Stmt::makeAssign(dc::rv::T0, load4(addr(dc::rv::A1, 0))),
            Stmt::makeStore(addr(dc::rv::A1, 0), Expr::makeReg(dc::rv::A2),
                            4),
            Stmt::makeAssign(
                dc::rv::A0,
                Expr::makeBin(BinOp::And,
                              Expr::makeBin(BinOp::Shr,
                                            Expr::makeReg(dc::rv::T0),
                                            Expr::makeImm(3)),
                              Expr::makeImm(7)))};
        auto extra = secondField();
        stmts.insert(stmts.end(), extra.begin(), extra.end());
        auto fn = oneBlock(std::move(stmts), Expr::makeReg(dc::rv::A0));
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("_b3_5") == std::string::npos);
        CHECK(out.find("int32_t f_0;") != std::string::npos);
    }
    {   // `+` combiner: disjoint preserve/insert bits make it identical
        // to `|`.
        auto fn = oneBlock(
            {Stmt::makeAssign(
                 dc::rv::A0,
                 Expr::makeBin(
                     BinOp::And,
                     Expr::makeBin(BinOp::Shr, load4(addr(dc::rv::A1, 0)),
                                   Expr::makeImm(3)),
                     Expr::makeImm(7))),
             Stmt::makeStore(
                 addr(dc::rv::A1, 0),
                 Expr::makeBin(
                     BinOp::Add,
                     Expr::makeBin(BinOp::And, load4(addr(dc::rv::A1, 0)),
                                   Expr::makeImm(-57)),  // ~0x38
                     Expr::makeBin(BinOp::Shl,
                                   Expr::makeBin(BinOp::And,
                                                 Expr::makeReg(dc::rv::A2),
                                                 Expr::makeImm(7)),
                                   Expr::makeImm(3))),
                 4)},
            Expr::makeReg(dc::rv::A0));
        auto extra = secondField();
        for (auto& s : extra) fn.blocks[0].stmts.push_back(std::move(s));
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("f_0_b3_5 : 3;") != std::string::npos);
        CHECK(out.find("->f_0_b3_5 = a2 & 7;") != std::string::npos);
    }
    {   // `^` combiner: same disjointness argument.
        auto fn = oneBlock(
            {Stmt::makeStore(
                 addr(dc::rv::A1, 0),
                 Expr::makeBin(
                     BinOp::Xor,
                     Expr::makeBin(BinOp::And, load4(addr(dc::rv::A1, 0)),
                                   Expr::makeImm(-57)),
                     Expr::makeBin(BinOp::Shl,
                                   Expr::makeBin(BinOp::And,
                                                 Expr::makeReg(dc::rv::A2),
                                                 Expr::makeImm(7)),
                                   Expr::makeImm(3))),
                 4)},
            Expr::makeReg(dc::rv::A0));
        auto extra = secondField();
        for (auto& s : extra) fn.blocks[0].stmts.push_back(std::move(s));
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("->f_0_b3_5 = a2 & 7;") != std::string::npos);
    }
    {   // Unmasked insert into a field reaching the container's top bit:
    // `(w & 7) | (v << 3)` — v's excess bits shift out of the word exactly
    // like the bitfield assignment's mask.
        auto fn = oneBlock(
            {Stmt::makeAssign(dc::rv::A0,
                              Expr::makeBin(BinOp::Shr,
                                            load4(addr(dc::rv::A1, 0)),
                                            Expr::makeImm(3))),
             Stmt::makeStore(
                 addr(dc::rv::A1, 0),
                 Expr::makeBin(
                     BinOp::Or,
                     Expr::makeBin(BinOp::And, load4(addr(dc::rv::A1, 0)),
                                   Expr::makeImm(7)),
                     Expr::makeBin(BinOp::Shl, Expr::makeReg(dc::rv::A2),
                                   Expr::makeImm(3))),
                 4)},
            Expr::makeReg(dc::rv::A0));
        auto extra = secondField();
        for (auto& s : extra) fn.blocks[0].stmts.push_back(std::move(s));
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("f_0_b3_31 : 29;") != std::string::npos);
        CHECK(out.find("->f_0_b3_31 = a2 &") != std::string::npos);
    }
    {   // Unmasked insert into a NON-top field with an unprovable value:
        // `v << 3` could set bits above the field — must not become a
        // bitfield store; the offset stays a byte field.
        auto fn = oneBlock(
            {Stmt::makeStore(
                 addr(dc::rv::A1, 0),
                 Expr::makeBin(
                     BinOp::Or,
                     Expr::makeBin(BinOp::And, load4(addr(dc::rv::A1, 0)),
                                   Expr::makeImm(-57)),
                     Expr::makeBin(BinOp::Shl, Expr::makeReg(dc::rv::A2),
                                   Expr::makeImm(3))),
                 4)},
            Expr::makeReg(dc::rv::A0));
        auto extra = secondField();
        for (auto& s : extra) fn.blocks[0].stmts.push_back(std::move(s));
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("_b3_5") == std::string::npos);
        CHECK(out.find("int32_t f_0;") != std::string::npos);
    }
    {   // Unmasked insert whose value is provably masked inside the field:
        // `((w2 >> 1) & 7) << 3` fits [3,5] because the value is < 8.
        auto fn = oneBlock(
            {Stmt::makeAssign(
                 dc::rv::A0,
                 Expr::makeBin(
                     BinOp::And,
                     Expr::makeBin(BinOp::Shr, load4(addr(dc::rv::A1, 0)),
                                   Expr::makeImm(3)),
                     Expr::makeImm(7))),
             Stmt::makeStore(
                 addr(dc::rv::A1, 0),
                 Expr::makeBin(
                     BinOp::Or,
                     Expr::makeBin(BinOp::And, load4(addr(dc::rv::A1, 0)),
                                   Expr::makeImm(-57)),
                     Expr::makeBin(
                         BinOp::Shl,
                         Expr::makeBin(
                             BinOp::And,
                             Expr::makeBin(BinOp::Shr,
                                           load4(addr(dc::rv::A1, 8)),
                                           Expr::makeImm(1)),
                             Expr::makeImm(7)),
                         Expr::makeImm(3))),
                 4)},
            Expr::makeReg(dc::rv::A0));
        auto extra = secondField();
        for (auto& s : extra) fn.blocks[0].stmts.push_back(std::move(s));
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("->f_0_b3_5 =") != std::string::npos);
    }
    {   // Sign-extended extract `(x << 24) >>s 24`: bits [0,7] as a signed
        // field — the member must be declared with a signed type.
        auto fn = oneBlock(
            {Stmt::makeAssign(
                 dc::rv::A0,
                 Expr::makeBin(
                     BinOp::Sar,
                     Expr::makeBin(BinOp::Shl, load4(addr(dc::rv::A1, 0)),
                                   Expr::makeImm(24)),
                     Expr::makeImm(24)))},
            Expr::makeReg(dc::rv::A0));
        auto extra = secondField();
        for (auto& s : extra) fn.blocks[0].stmts.push_back(std::move(s));
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("int32_t f_0_b0_7 : 8;") != std::string::npos);
        CHECK(out.find("->f_0_b0_7") != std::string::npos);
    }
    {   // Sign/zero conflict: the same [0,7] range is read both
        // zero-extended (`x & 0xFF`) and sign-extended (`<<24 >>s 24`).
        // One member cannot model both — the offset stays a byte field.
        auto fn = oneBlock(
            {Stmt::makeAssign(dc::rv::A0,
                              Expr::makeBin(BinOp::And,
                                            load4(addr(dc::rv::A1, 0)),
                                            Expr::makeImm(255))),
             Stmt::makeAssign(
                 dc::rv::A3,
                 Expr::makeBin(
                     BinOp::Sar,
                     Expr::makeBin(BinOp::Shl,
                                   load4(addr(dc::rv::A1, 0)),
                                   Expr::makeImm(24)),
                     Expr::makeImm(24)))},
            Expr::makeReg(dc::rv::A0));
        auto extra = secondField();
        for (auto& s : extra) fn.blocks[0].stmts.push_back(std::move(s));
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("_b0_7") == std::string::npos);
        CHECK(out.find("int32_t f_0;") != std::string::npos);
    }
    {   // Plain whole-word store still vetoes: a bitfield member access
        // and an unrelated full-word store cannot share the field.
        auto fn = oneBlock(
            {Stmt::makeAssign(
                 dc::rv::A0,
                 Expr::makeBin(
                     BinOp::And,
                     Expr::makeBin(BinOp::Shr, load4(addr(dc::rv::A1, 0)),
                                   Expr::makeImm(3)),
                     Expr::makeImm(7))),
             Stmt::makeStore(addr(dc::rv::A1, 0), Expr::makeReg(dc::rv::A2),
                             4)},
            Expr::makeReg(dc::rv::A0));
        auto extra = secondField();
        for (auto& s : extra) fn.blocks[0].stmts.push_back(std::move(s));
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("_b3_5") == std::string::npos);
        CHECK(out.find("int32_t f_0;") != std::string::npos);
    }
    {   // Preserve-load through a qualified temp: `t0 = lw(a1)` then
        // `sw a1, (t0 & ~0x38) | ((a2 & 7) << 3)` — the store's preserve
        // side resolves through the temp.
        std::vector<Stmt> stmts{
            Stmt::makeAssign(dc::rv::T0, load4(addr(dc::rv::A1, 0))),
            Stmt::makeStore(
                addr(dc::rv::A1, 0),
                Expr::makeBin(
                    BinOp::Or,
                    Expr::makeBin(BinOp::And, Expr::makeReg(dc::rv::T0),
                                  Expr::makeImm(-57)),
                    Expr::makeBin(
                        BinOp::Shl,
                        Expr::makeBin(BinOp::And, Expr::makeReg(dc::rv::A2),
                                      Expr::makeImm(7)),
                        Expr::makeImm(3))),
                4),
            Stmt::makeAssign(dc::rv::A3, Expr::makeReg(dc::rv::T0))};
        auto extra = secondField();
        stmts.insert(stmts.end(), extra.begin(), extra.end());
        auto fn = oneBlock(std::move(stmts), Expr::makeReg(dc::rv::A0));
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("->f_0_b3_5 = a2 & 7;") != std::string::npos);
    }
}

void testFrameBitfieldRecovery() {
    // Frame-slot (stack object) bitfield recovery: the same mask/shift
    // idioms on `reg + const` memory — the shape stack objects take
    // after recoverFrame — synthesize packed `struct S_frame_<reg>_
    // <anchor>` aggregates whose base sits at `reg + anchor`, and member
    // accesses print through an intptr_t cast so pointer-typed bases
    // (s0/sp) stay byte-faithful. Plain accesses veto per container;
    // DWARF aggregate slots keep their member names.
    dc::ElfFile emptyElf;
    const auto oneBlock = [](std::vector<dc::Stmt> stmts, dc::ExprPtr retVal) {
        dc::Function fn;
        fn.name = "fbf";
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
    };
    const auto s0m = [](int64_t off) {
        return dc::Expr::makeBin(dc::BinOp::Sub, dc::Expr::makeReg(dc::rv::S0),
                                 dc::Expr::makeImm(off));
    };
    const auto spm = [](int64_t off) {
        return dc::Expr::makeBin(dc::BinOp::Sub, dc::Expr::makeReg(dc::rv::SP),
                                 dc::Expr::makeImm(off));
    };
    const auto load4 = [](dc::ExprPtr a) {
        return dc::Expr::makeLoad(std::move(a), 4, true);
    };
    using dc::BinOp;
    using dc::Expr;
    using dc::Stmt;
    {   // s0-relative container: extract `(w >> 3) & 7` plus the
        // `(w & ~0x38) | ((a2 & 7) << 3)` insert on `s0 - 20`.
        auto fn = oneBlock(
            {Stmt::makeAssign(
                 dc::rv::A0,
                 Expr::makeBin(
                     BinOp::And,
                     Expr::makeBin(BinOp::Shr, load4(s0m(20)),
                                   Expr::makeImm(3)),
                     Expr::makeImm(7))),
             Stmt::makeStore(
                 s0m(20),
                 Expr::makeBin(
                     BinOp::Or,
                     Expr::makeBin(BinOp::And, load4(s0m(20)),
                                   Expr::makeImm(-57)),  // ~0x38
                     Expr::makeBin(
                         BinOp::Shl,
                         Expr::makeBin(BinOp::And, Expr::makeReg(dc::rv::A2),
                                       Expr::makeImm(7)),
                         Expr::makeImm(3))),
                 4)},
            Expr::makeReg(dc::rv::A0));
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("struct __attribute__((packed)) S_frame_s0_m20") !=
              std::string::npos);
        CHECK(out.find("uint32_t f_0_b3_5 : 3;") != std::string::npos);
        CHECK(out.find("((struct S_frame_s0_m20 *)((intptr_t)(s0) - 20))"
                       "->f_0_b3_5") != std::string::npos);
        CHECK(out.find("->f_0_b3_5 = a2 & 7;") != std::string::npos);
    }
    {   // Two containers on the same base rebase to one struct: `s0 - 20`
        // anchors at offset 0, `s0 - 16` lands at offset 4.
        auto fn = oneBlock(
            {Stmt::makeAssign(
                 dc::rv::A0,
                 Expr::makeBin(
                     BinOp::And,
                     Expr::makeBin(BinOp::Shr, load4(s0m(20)),
                                   Expr::makeImm(3)),
                     Expr::makeImm(7))),
             Stmt::makeAssign(
                 dc::rv::A1,
                 Expr::makeBin(
                     BinOp::And,
                     Expr::makeBin(BinOp::Shr, load4(s0m(16)),
                                   Expr::makeImm(8)),
                     Expr::makeImm(15))),
             Stmt::makeStore(
                 s0m(16),
                 Expr::makeBin(
                     BinOp::Or,
                     Expr::makeBin(BinOp::And, load4(s0m(16)),
                                   Expr::makeImm(static_cast<int64_t>(
                                       0xFFFFF0FFu))),  // ~0xF00
                     Expr::makeBin(
                         BinOp::And,
                         Expr::makeBin(BinOp::Shl,
                                       Expr::makeReg(dc::rv::A2),
                                       Expr::makeImm(8)),
                         Expr::makeImm(0xF00))),
                 4)},
            Expr::makeReg(dc::rv::A0));
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("S_frame_s0_m20") != std::string::npos);
        CHECK(out.find("f_0_b3_5 : 3;") != std::string::npos);
        CHECK(out.find("f_4_b8_11 : 4;") != std::string::npos);
        CHECK(out.find("->f_4_b8_11") != std::string::npos);
    }
    {   // sp-relative survivor (post-recoverFrame shape): same idioms on
        // `sp - 21` name through `struct S_frame_sp_m21`.
        auto fn = oneBlock(
            {Stmt::makeAssign(
                 dc::rv::A0,
                 Expr::makeBin(
                     BinOp::And,
                     Expr::makeBin(BinOp::Shr, load4(spm(21)),
                                   Expr::makeImm(3)),
                     Expr::makeImm(7))),
             Stmt::makeStore(
                 spm(21),
                 Expr::makeBin(
                     BinOp::Or,
                     Expr::makeBin(BinOp::And, load4(spm(21)),
                                   Expr::makeImm(-57)),
                     Expr::makeBin(
                         BinOp::Shl,
                         Expr::makeBin(BinOp::And, Expr::makeReg(dc::rv::A2),
                                       Expr::makeImm(7)),
                         Expr::makeImm(3))),
                 4)},
            Expr::makeReg(dc::rv::A0));
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("S_frame_sp_m21") != std::string::npos);
        CHECK(out.find("((struct S_frame_sp_m21 *)((intptr_t)(sp) - 21))"
                       "->f_0_b3_5") != std::string::npos);
    }
    {   // Qualified load temp on a frame container: `t0 = *(s0 - 20)`
        // feeds the extract and the preserve load; the member still
        // names and the temp's own plain use keeps the register.
        std::vector<dc::Stmt> stmts{
            Stmt::makeAssign(dc::rv::T0, load4(s0m(20))),
            Stmt::makeAssign(
                dc::rv::A0,
                Expr::makeBin(BinOp::And,
                              Expr::makeBin(BinOp::Shr,
                                            Expr::makeReg(dc::rv::T0),
                                            Expr::makeImm(3)),
                              Expr::makeImm(7))),
            Stmt::makeAssign(dc::rv::A3, Expr::makeReg(dc::rv::T0)),
            Stmt::makeStore(
                s0m(20),
                Expr::makeBin(
                    BinOp::Or,
                    Expr::makeBin(BinOp::And, Expr::makeReg(dc::rv::T0),
                                  Expr::makeImm(-57)),
                    Expr::makeBin(
                        BinOp::Shl,
                        Expr::makeBin(BinOp::And,
                                      Expr::makeReg(dc::rv::A2),
                                      Expr::makeImm(7)),
                        Expr::makeImm(3))),
                4)};
        auto fn = oneBlock(std::move(stmts), Expr::makeReg(dc::rv::A0));
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("S_frame_s0_m20") != std::string::npos);
        CHECK(out.find("->f_0_b3_5") != std::string::npos);
        CHECK(out.find("= a2 & 7;") != std::string::npos);
        CHECK(out.find("a3 = t0;") != std::string::npos);
    }
    {   // Veto: a plain whole-word load at the same container wins — no
        // frame struct, no member names.
        auto fn = oneBlock(
            {Stmt::makeAssign(
                 dc::rv::A0,
                 Expr::makeBin(
                     BinOp::And,
                     Expr::makeBin(BinOp::Shr, load4(s0m(20)),
                                   Expr::makeImm(3)),
                     Expr::makeImm(7))),
             Stmt::makeAssign(dc::rv::A3, load4(s0m(20)))},
            Expr::makeReg(dc::rv::A0));
        const std::string out = dc::emitFunction(fn, emptyElf);
        CHECK(out.find("S_frame") == std::string::npos);
        CHECK(out.find("f_0_b3_5") == std::string::npos);
    }
    {   // DWARF aggregate slot wins: the synthesized frame pass must not
        // compete for bytes a named struct local already covers.
        auto fn = oneBlock(
            {Stmt::makeAssign(
                 dc::rv::A0,
                 Expr::makeBin(
                     BinOp::And,
                     Expr::makeBin(BinOp::Shr, load4(s0m(20)),
                                   Expr::makeImm(3)),
                     Expr::makeImm(7)))},
            Expr::makeReg(dc::rv::A0));
        dc::FnFrameSlots fs;
        dc::FrameSlot p{-20, "p", "struct bf", 4, false, "bf", {}};
        p.structMembers = {
            {"x", 0, 4, "uint32_t", 3, 3},
        };
        p.structSize = 4;
        fs[0x1000] = {p};
        const std::string out = emitFunction(
            fn, emptyElf, true, nullptr, nullptr, nullptr, nullptr,
            nullptr, nullptr, &fs);
        CHECK(out.find("p.x") != std::string::npos);
        CHECK(out.find("S_frame") == std::string::npos);
    }
}

void testIndirectCallTargetSets() {
    // resolveIndirectCallTargets multi-target extension: a callee register
    // proven to hold one of several executable addresses stays indirect but
    // is reported through the optional out-map; single-target folds and the
    // executable-address gate are unchanged.
    using namespace dc;
    const char* path = "dc_test_multitarget.elf";
    {
        std::vector<uint8_t> bytes(0x100, 0);
        std::ofstream out(path, std::ios::binary);
        out.write(reinterpret_cast<const char*>(bytes.data()),
                  static_cast<std::streamsize>(bytes.size()));
    }
    std::string error;
    auto elf = ElfFile::loadRaw(path, 0x1000);
    std::remove(path);
    CHECK(elf.has_value());
    if (!elf) {
        std::cerr << "testIndirectCallTargetSets loadRaw failed: " << elf.error
                  << "\n";
        return;
    }
    // Executable range is [0x1000, 0x1100): 0x1010/0x1020/0x1030/0x1040 are
    // code addresses; 0x2000 is outside the image.
    const auto block = [](int id, uint32_t start, std::vector<Stmt> stmts,
                          Terminator term, std::vector<int> succ) {
        BasicBlock b;
        b.id = id;
        b.start = start;
        b.end = start + 4;
        b.stmts = std::move(stmts);
        b.term = std::move(term);
        b.succ = std::move(succ);
        return b;
    };
    const auto condJump = [](ExprPtr cond, uint32_t target,
                             uint32_t fallthrough) {
        Terminator t;
        t.kind = TermKind::CondJump;
        t.cond = std::move(cond);
        t.target = target;
        t.fallthrough = fallthrough;
        return t;
    };
    const auto jumpTo = [](uint32_t target) {
        Terminator t;
        t.kind = TermKind::Jump;
        t.target = target;
        return t;
    };
    const auto ret = [] {
        Terminator t;
        t.kind = TermKind::Return;
        return t;
    };
    const auto callReg = [](uint32_t reg) {
        return Stmt::makeCall(Expr::makeReg(reg), {});
    };
    // Diamond CFG: entry branches on a0; each arm assigns T0 a different
    // address and jumps to the shared call block.
    const auto diamond = [&](uint32_t addrA, std::vector<Stmt> elseStmts) {
        Function fn;
        fn.name = "diamond";
        fn.address = 0x5000;
        fn.blocks.push_back(
            block(0, 0x5000, {},
                  condJump(Expr::makeReg(rv::A0), 0x5010, 0x5020), {1, 2}));
        fn.blocks.push_back(block(
            1, 0x5010,
            {Stmt::makeAssign(rv::T0, Expr::makeImm(
                                   static_cast<int32_t>(addrA)))},
            jumpTo(0x5030), {3}));
        fn.blocks.push_back(block(2, 0x5020, std::move(elseStmts),
                                  jumpTo(0x5030), {3}));
        fn.blocks.push_back(block(3, 0x5030, {callReg(rv::T0)}, ret(), {}));
        return fn;
    };

    {   // Phi-shaped callee: two executable addresses -> recorded set.
        auto fn = diamond(0x1010,
                          {Stmt::makeAssign(rv::T0, Expr::makeImm(0x1020))});
        IndirectCallTargets targets;
        resolveIndirectCallTargets(fn, *elf, &targets);
        CHECK(targets.size() == 1);
        const Stmt* site = &fn.blocks[3].stmts[0];
        const auto it = targets.find(site);
        CHECK(it != targets.end());
        if (it != targets.end()) {
            CHECK(it->second ==
                  std::vector<dc::Addr>({0x1010, 0x1020}));
        }
        // Still indirect: multi-target calls are not folded to Imm.
        CHECK(fn.blocks[3].stmts[0].callee->kind == Expr::Kind::Reg);
    }
    {   // Select-shaped callee with a runtime condition: the arms union.
        Function fn;
        fn.name = "select";
        fn.address = 0x5000;
        fn.blocks.push_back(block(
            0, 0x5000,
            {Stmt::makeAssign(
                 rv::T0,
                 Expr::makeSelect(
                     Expr::makeBin(BinOp::Ne, Expr::makeReg(rv::A0),
                                   Expr::makeImm(0)),
                     Expr::makeImm(0x1010), Expr::makeImm(0x1020))),
             callReg(rv::T0)},
            ret(), {}));
        IndirectCallTargets targets;
        resolveIndirectCallTargets(fn, *elf, &targets);
        CHECK(targets.size() == 1);
        const Stmt* site = &fn.blocks[0].stmts[1];
        const auto it = targets.find(site);
        CHECK(it != targets.end());
        if (it != targets.end()) {
            CHECK(it->second ==
                  std::vector<dc::Addr>({0x1010, 0x1020}));
        }
    }
    {   // One non-executable candidate vetoes the whole set.
        auto fn = diamond(0x1010,
                          {Stmt::makeAssign(rv::T0, Expr::makeImm(0x2000))});
        IndirectCallTargets targets;
        resolveIndirectCallTargets(fn, *elf, &targets);
        CHECK(targets.empty());
        CHECK(fn.blocks[3].stmts[0].callee->kind == Expr::Kind::Reg);
    }
    {   // An unconstrained arm (load) leaves the callee unproven.
        auto fn = diamond(
            0x1010,
            {Stmt::makeAssign(
                 rv::T0,
                 Expr::makeLoad(Expr::makeReg(rv::A0), 4, true))});
        IndirectCallTargets targets;
        resolveIndirectCallTargets(fn, *elf, &targets);
        CHECK(targets.empty());
    }
    {   // A call between the definition and the indirect call kills the
        // caller-saved callee register.
        Function fn;
        fn.name = "clobber";
        fn.address = 0x5000;
        fn.blocks.push_back(block(
            0, 0x5000,
            {Stmt::makeAssign(rv::T0, Expr::makeImm(0x1010)),
             Stmt::makeCall(Expr::makeImm(0x1040), {}),
             callReg(rv::T0)},
            ret(), {}));
        IndirectCallTargets targets;
        resolveIndirectCallTargets(fn, *elf, &targets);
        CHECK(targets.empty());
    }
    {   // Regression: identical candidates on every path still fold to a
        // single Imm callee and produce no map entry.
        auto fn = diamond(0x1010,
                          {Stmt::makeAssign(rv::T0, Expr::makeImm(0x1010))});
        IndirectCallTargets targets;
        resolveIndirectCallTargets(fn, *elf, &targets);
        CHECK(targets.empty());
        CHECK(fn.blocks[3].stmts[0].callee->kind == Expr::Kind::Imm);
        CHECK(fn.blocks[3].stmts[0].callee->imm == 0x1010);
    }
    {   // Three-way merge stays within the bound and sorts the set.
        // Merge block 4 has three preds carrying 0x1030 / 0x1010 / 0x1020.
        Function fn;
        fn.name = "three";
        fn.address = 0x5000;
        fn.blocks.push_back(
            block(0, 0x5000, {},
                  condJump(Expr::makeReg(rv::A0), 0x5010, 0x5020), {1, 2}));
        fn.blocks.push_back(
            block(1, 0x5010,
                  {Stmt::makeAssign(rv::T0, Expr::makeImm(0x1030))},
                  jumpTo(0x5060), {4}));
        fn.blocks.push_back(
            block(2, 0x5020,
                  {Stmt::makeAssign(rv::T0, Expr::makeImm(0x1010))},
                  condJump(Expr::makeReg(rv::A1), 0x5040, 0x5060), {3, 4}));
        fn.blocks.push_back(
            block(3, 0x5040,
                  {Stmt::makeAssign(rv::T0, Expr::makeImm(0x1020))},
                  jumpTo(0x5060), {4}));
        fn.blocks.push_back(block(4, 0x5060, {callReg(rv::T0)}, ret(), {}));
        IndirectCallTargets targets;
        resolveIndirectCallTargets(fn, *elf, &targets);
        CHECK(targets.size() == 1);
        const auto it = targets.find(&fn.blocks[4].stmts[0]);
        CHECK(it != targets.end());
        if (it != targets.end()) {
            CHECK(it->second == std::vector<dc::Addr>(
                                    {0x1010, 0x1020, 0x1030}));
        }
    }
}

// Table-mediated indirect-call resolution: a call target loaded through a
// word table (`*(base + idx*4)`, absolute or anchor-relative) with a
// provably bounded index enumerates the table slots into the callee
// register's value set — singleton sets fold to Imm, multi-target sets are
// reported through the out-map, and unproven indices stay indirect.
void testTableCallTargets() {
    using namespace dc;
    const char* path = "dc_test_tablecall.elf";
    {
        std::vector<uint8_t> bytes(0x100, 0);
        const auto put32 = [&](size_t off, uint32_t v) {
            bytes[off] = static_cast<uint8_t>(v);
            bytes[off + 1] = static_cast<uint8_t>(v >> 8);
            bytes[off + 2] = static_cast<uint8_t>(v >> 16);
            bytes[off + 3] = static_cast<uint8_t>(v >> 24);
        };
        // Absolute table @0x1080 -> file off 0x80: targets 0x1010..0x1040.
        put32(0x80, 0x1010);
        put32(0x84, 0x1020);
        put32(0x88, 0x1030);
        put32(0x8c, 0x1040);
        // Offset table @0x1090 -> file off 0x90: offsets added to anchor.
        put32(0x90, 0x10);
        put32(0x94, 0x20);
        put32(0x98, 0x30);
        put32(0x9c, 0x40);
        std::ofstream out(path, std::ios::binary);
        out.write(reinterpret_cast<const char*>(bytes.data()),
                  static_cast<std::streamsize>(bytes.size()));
    }
    std::string error;
    auto elf = ElfFile::loadRaw(path, 0x1000);
    std::remove(path);
    CHECK(elf.has_value());
    if (!elf) {
        std::cerr << "testTableCallTargets loadRaw failed: " << elf.error << "\n";
        return;
    }
    // Executable range is [0x1000, 0x1100): every table entry resolves to
    // an executable address.
    const auto ret = [] {
        Terminator t;
        t.kind = TermKind::Return;
        return t;
    };
    const auto callReg = [](uint32_t reg) {
        return Stmt::makeCall(Expr::makeReg(reg), {});
    };
    const auto oneBlock = [&](std::vector<Stmt> stmts) {
        Function fn;
        fn.name = "tablecall";
        fn.address = 0x5000;
        BasicBlock b;
        b.id = 0;
        b.start = 0x5000;
        b.end = 0x5004;
        b.stmts = std::move(stmts);
        b.term = ret();
        fn.blocks.push_back(std::move(b));
        return fn;
    };
    // `base + idx*4` absolute table address.
    const auto tableAddr = [](uint32_t base, const ExprPtr& idx) {
        return Expr::makeBin(
            BinOp::Add, Expr::makeImm(static_cast<int64_t>(base)),
            Expr::makeBin(BinOp::Shl, idx, Expr::makeImm(2)));
    };
    const auto maskIdx = [](uint32_t reg, int64_t m) {
        return Expr::makeBin(BinOp::And, Expr::makeReg(reg),
                             Expr::makeImm(m));
    };

    {   // Mask-bounded index through a split load chain: `i = a0 & 3` then
        // `t = *(0x1080 + i*4)`; `call t` records all four targets.
        auto fn = oneBlock(
            {Stmt::makeAssign(rv::T0, maskIdx(rv::A0, 3)),
             Stmt::makeAssign(rv::T1, Expr::makeLoad(tableAddr(0x1080,
                                                               Expr::makeReg(rv::T0)),
                                                  4, true)),
             callReg(rv::T1)});
        IndirectCallTargets targets;
        resolveIndirectCallTargets(fn, *elf, &targets);
        CHECK(targets.size() == 1);
        const Stmt* site = &fn.blocks[0].stmts[2];
        const auto it = targets.find(site);
        CHECK(it != targets.end());
        if (it != targets.end()) {
            CHECK(it->second == std::vector<dc::Addr>(
                                    {0x1010, 0x1020, 0x1030, 0x1040}));
        }
        CHECK(fn.blocks[0].stmts[2].callee->kind == Expr::Kind::Reg);
    }
    {   // Mask index inlined in the address expression (no separate def).
        auto fn = oneBlock(
            {Stmt::makeAssign(rv::T1, Expr::makeLoad(
                                       tableAddr(0x1080, maskIdx(rv::A0, 3)),
                                       4, true)),
             callReg(rv::T1)});
        IndirectCallTargets targets;
        resolveIndirectCallTargets(fn, *elf, &targets);
        CHECK(targets.size() == 1);
    }
    {   // PIC/offset table: `anchor + *(0x1090 + (a0 & 3)*4)` split across
        // two assigns; entries are offsets added to the anchor 0x1000.
        auto fn = oneBlock(
            {Stmt::makeAssign(rv::T1, Expr::makeLoad(
                                       tableAddr(0x1090, maskIdx(rv::A0, 3)),
                                       4, true)),
             Stmt::makeAssign(
                 rv::A5,
                 Expr::makeBin(BinOp::Add, Expr::makeImm(0x1000),
                               Expr::makeReg(rv::T1))),
             callReg(rv::A5)});
        IndirectCallTargets targets;
        resolveIndirectCallTargets(fn, *elf, &targets);
        CHECK(targets.size() == 1);
        const Stmt* site = &fn.blocks[0].stmts[2];
        const auto it = targets.find(site);
        CHECK(it != targets.end());
        if (it != targets.end()) {
            CHECK(it->second == std::vector<dc::Addr>(
                                    {0x1010, 0x1020, 0x1030, 0x1040}));
        }
    }
    {   // Constant index proven across a block boundary: `i = 2` in the
        // dominator gives env[T0] = {2}; the load block keeps `i` as a Reg
        // (same-block defs cannot see it) and enumerates slot 2 alone ->
        // singleton fold to a direct Imm callee. (A same-block constant
        // index folds the whole address to an Imm and conservatively
        // stays indirect.)
        Function fn;
        fn.name = "tablecall";
        fn.address = 0x5000;
        {
            BasicBlock b;
            b.id = 0;
            b.start = 0x5000;
            b.end = 0x5004;
            b.stmts = {Stmt::makeAssign(rv::T0, Expr::makeImm(2))};
            b.term.kind = TermKind::Jump;
            b.term.target = 0x5010;
            b.succ = {1};
            fn.blocks.push_back(std::move(b));
        }
        {
            BasicBlock b;
            b.id = 1;
            b.start = 0x5010;
            b.end = 0x5014;
            b.stmts = {
                Stmt::makeAssign(rv::T1, Expr::makeLoad(tableAddr(0x1080,
                                                                  Expr::makeReg(rv::T0)),
                                                     4, true)),
                callReg(rv::T1)};
            b.term = ret();
            fn.blocks.push_back(std::move(b));
        }
        IndirectCallTargets targets;
        resolveIndirectCallTargets(fn, *elf, &targets);
        CHECK(targets.empty());
        const Stmt& call = fn.blocks[1].stmts[1];
        CHECK(call.callee->kind == Expr::Kind::Imm);
        CHECK(call.callee->imm == 0x1030);
    }
    {   // Unbounded index stays indirect with no recorded targets.
        auto fn = oneBlock(
            {Stmt::makeAssign(rv::T1, Expr::makeLoad(tableAddr(0x1080,
                                                               Expr::makeReg(rv::A1)),
                                                  4, true)),
             callReg(rv::T1)});
        IndirectCallTargets targets;
        resolveIndirectCallTargets(fn, *elf, &targets);
        CHECK(targets.empty());
        CHECK(fn.blocks[0].stmts[1].callee->kind == Expr::Kind::Reg);
    }
    {   // A call between the load and the indirect call kills the
        // caller-saved target register.
        auto fn = oneBlock(
            {Stmt::makeAssign(rv::T1, Expr::makeLoad(
                                       tableAddr(0x1080, maskIdx(rv::A0, 3)),
                                       4, true)),
             Stmt::makeCall(Expr::makeImm(0x1040), {}),
             callReg(rv::T1)});
        IndirectCallTargets targets;
        resolveIndirectCallTargets(fn, *elf, &targets);
        CHECK(targets.empty());
        CHECK(fn.blocks[0].stmts[2].callee->kind == Expr::Kind::Reg);
    }
}

// Compare-chain switch recovery (recoverCompareSwitches in emit.cpp): a
// linear chain of `key == v` / `key != v` CondJump blocks on one register
// rewrites into the same isSwitch terminator jump-table recovery produces.
void testCompareChainSwitch() {
    using namespace dc;
    ElfFile emptyElf;
    const auto cmpBlock = [](int id, uint32_t start, BinOp op, uint32_t keyReg,
                             int64_t v, uint32_t target, uint32_t fall,
                             std::vector<int> succ, std::vector<Stmt> stmts = {}) {
        BasicBlock b;
        b.id = id;
        b.start = start;
        b.end = start + 8;
        b.stmts = std::move(stmts);
        b.term.kind = TermKind::CondJump;
        b.term.cond = Expr::makeBin(op, Expr::makeReg(keyReg), Expr::makeImm(v));
        b.term.target = target;
        b.term.fallthrough = fall;
        b.succ = std::move(succ);
        return b;
    };
    const auto retBlock = [](int id, uint32_t start, int64_t v) {
        BasicBlock b;
        b.id = id;
        b.start = start;
        b.end = start + 8;
        b.stmts.push_back(Stmt::makeAssign(rv::A0, Expr::makeImm(v)));
        b.term.kind = TermKind::Return;
        b.term.retVal = Expr::makeImm(v);
        return b;
    };
    // Four links mixing polarities: Eq takes the case on the true edge, Ne
    // takes it on the fallthrough edge. Links at 0x1000..0x1018, case bodies
    // at 0x1040..0x1058, default at 0x1060.
    const auto mkChain = [&]() {
        Function fn;
        fn.name = "swcmpu";
        fn.address = 0x1000;
        fn.entry = 0;
        fn.blocks.push_back(cmpBlock(0, 0x1000, BinOp::Eq, rv::A0, 5,
                                     0x1040, 0x1008, {4, 1}));
        fn.blocks.push_back(cmpBlock(1, 0x1008, BinOp::Ne, rv::A0, 6,
                                     0x1010, 0x1048, {2, 5}));
        fn.blocks.push_back(cmpBlock(2, 0x1010, BinOp::Eq, rv::A0, 7,
                                     0x1050, 0x1018, {6, 3}));
        fn.blocks.push_back(cmpBlock(3, 0x1018, BinOp::Ne, rv::A0, 8,
                                     0x1060, 0x1058, {8, 7}));
        fn.blocks.push_back(retBlock(4, 0x1040, 50));
        fn.blocks.push_back(retBlock(5, 0x1048, 60));
        fn.blocks.push_back(retBlock(6, 0x1050, 70));
        fn.blocks.push_back(retBlock(7, 0x1058, 80));
        fn.blocks.push_back(retBlock(8, 0x1060, -1));
        return fn;
    };

    {
        Function fn = mkChain();
        const std::string out = emitFunction(fn, emptyElf);
        CHECK(out.find("switch (a0)") != std::string::npos);
        CHECK(out.find("case 5:") != std::string::npos);
        CHECK(out.find("case 6:") != std::string::npos);
        CHECK(out.find("case 7:") != std::string::npos);
        CHECK(out.find("case 8:") != std::string::npos);
        CHECK(out.find("default:") != std::string::npos);
        CHECK(out.find("return 50") != std::string::npos);
        CHECK(out.find("return -1") != std::string::npos);
        // The three non-head compare blocks are gone: head + 4 bodies +
        // default remain.
        CHECK(fn.blocks.size() == 6);
    }
    // Flat emission prints the same recovered switch as goto arms.
    {
        Function fn = mkChain();
        const std::string out = emitFunction(fn, emptyElf, false);
        CHECK(out.find("switch (a0)") != std::string::npos);
        CHECK(out.find("case 8: goto L_") != std::string::npos);
        CHECK(out.find("default: goto L_") != std::string::npos);
    }
    // A statement inside a non-head compare block disqualifies the chain.
    {
        Function fn = mkChain();
        fn.blocks[1].stmts.push_back(Stmt::makeStore(
            Expr::makeImm(0x2000), Expr::makeImm(22), 4));
        const std::string out = emitFunction(fn, emptyElf);
        CHECK(out.find("switch (") == std::string::npos);
        CHECK(fn.blocks.size() == 9);
    }
    // Mixed compared registers disqualify the chain.
    {
        Function fn = mkChain();
        fn.blocks[2].term.cond = Expr::makeBin(
            BinOp::Eq, Expr::makeReg(rv::A1), Expr::makeImm(7));
        fn.blocks[2].succ = {6, 3};
        const std::string out = emitFunction(fn, emptyElf);
        CHECK(out.find("switch (") == std::string::npos);
    }
    // Three links is below the four-case floor: stays an if-chain.
    {
        Function fn;
        fn.name = "swcmp3";
        fn.address = 0x1000;
        fn.entry = 0;
        fn.blocks.push_back(cmpBlock(0, 0x1000, BinOp::Eq, rv::A0, 5,
                                     0x1020, 0x1008, {2, 1}));
        fn.blocks.push_back(cmpBlock(1, 0x1008, BinOp::Ne, rv::A0, 6,
                                     0x1010, 0x1028, {3, 4}));
        fn.blocks.push_back(cmpBlock(2, 0x1010, BinOp::Eq, rv::A0, 7,
                                     0x1030, 0x1038, {5, 6}));
        fn.blocks.push_back(retBlock(3, 0x1020, 50));
        fn.blocks.push_back(retBlock(4, 0x1028, 60));
        fn.blocks.push_back(retBlock(5, 0x1030, 70));
        fn.blocks.push_back(retBlock(6, 0x1038, -1));
        const std::string out = emitFunction(fn, emptyElf);
        CHECK(out.find("switch (") == std::string::npos);
        CHECK(out.find("if (") != std::string::npos);
    }
}

void testParamRanking() {
    // Ghidra-paramid-inspired param-use classification: forward tracking of
    // each ABI argument register's incoming (entry) value.
    using namespace dc;
    const auto pu = [](const ParamUseMap& m, uint32_t r) -> const ParamUseInfo& {
        const auto it = m.find(r);
        static const ParamUseInfo none;
        CHECK(it != m.end());
        return it == m.end() ? none : it->second;
    };
    const auto imm = [](int64_t v) { return Expr::makeImm(v); };
    const auto reg = [](uint32_t r) { return Expr::makeReg(r); };

    {
        // Read-only param: a0 feeds an internal branch condition only.
        Function fn;
        fn.name = "f"; fn.address = 0x1000; fn.entry = 0;
        BasicBlock b0;
        b0.id = 0; b0.start = 0x1000; b0.end = 0x1008;
        b0.term.kind = TermKind::CondJump;
        b0.term.cond = Expr::makeBin(BinOp::Ne, reg(rv::A0), imm(0));
        b0.term.target = 0x1008; b0.term.fallthrough = 0x1010;
        b0.succ = {1, 2};
        BasicBlock b1;
        b1.id = 1; b1.start = 0x1008; b1.end = 0x100c;
        b1.term.kind = TermKind::Return; b1.term.retVal = imm(0);
        BasicBlock b2;
        b2.id = 2; b2.start = 0x1010; b2.end = 0x1014;
        b2.term.kind = TermKind::Return; b2.term.retVal = imm(1);
        fn.blocks = {b0, b1, b2};

        const ParamUseMap m = classifyParamUses(fn);
        CHECK(m.size() == 16);
        const ParamUseInfo& a0 = pu(m, rv::A0);
        CHECK(a0.input && !a0.output && !a0.address && !a0.escapes);
        CHECK(!pu(m, rv::A1).input && !pu(m, rv::A1).output);
        CHECK(!pu(m, rv::FA0).input);
        const Signature sig = analyzeSignature(fn);
        CHECK(sig.params.size() == 1 && sig.params[0] == rv::A0);
        CHECK(sig.paramUse.count(rv::A0) == 1);
        // Every reported param must have input evidence.
        for (uint32_t p : sig.params)
            CHECK(sig.paramUse.at(p).input);
    }
    {
        // Written-before-read params: a1 and a0 are both overwritten before
        // their incoming values are ever read -> pure output, not params.
        Function fn;
        fn.name = "f"; fn.address = 0x1000; fn.entry = 0;
        BasicBlock b0;
        b0.id = 0; b0.start = 0x1000; b0.end = 0x100c;
        b0.stmts = {Stmt::makeAssign(rv::A1, imm(7)),
                    Stmt::makeAssign(rv::A0, reg(rv::A1))};
        b0.term.kind = TermKind::Return; b0.term.retVal = reg(rv::A0);
        fn.blocks = {b0};

        const ParamUseMap m = classifyParamUses(fn);
        CHECK(pu(m, rv::A1).output && !pu(m, rv::A1).input);
        CHECK(pu(m, rv::A0).output && !pu(m, rv::A0).input);
        const Signature sig = analyzeSignature(fn);
        CHECK(sig.params.empty());
    }
    {
        // Address-taken param: a0 is a load address; a1 takes the store
        // address while a0's value is stored (escapes).
        Function fn;
        fn.name = "f"; fn.address = 0x1000; fn.entry = 0;
        BasicBlock b0;
        b0.id = 0; b0.start = 0x1000; b0.end = 0x100c;
        b0.stmts = {Stmt::makeAssign(rv::A2,
                          Expr::makeLoad(reg(rv::A0), 4, true)),
                    Stmt::makeStore(reg(rv::A1), reg(rv::A0), 4)};
        b0.term.kind = TermKind::Return; b0.term.retVal = imm(0);
        fn.blocks = {b0};

        const ParamUseMap m = classifyParamUses(fn);
        const ParamUseInfo& a0 = pu(m, rv::A0);
        CHECK(a0.input && a0.address);
        const ParamUseInfo& a1 = pu(m, rv::A1);
        CHECK(a1.input && a1.address && !a1.escapes);
        CHECK(pu(m, rv::A0).escapes);   // stored to memory
        CHECK(!pu(m, rv::A0).output);
        const Signature sig = analyzeSignature(fn);
        // a0 and a1 are both live-in params; a2 is written before read.
        CHECK(sig.params.size() == 2);
        CHECK(pu(m, rv::A2).output && !pu(m, rv::A2).input);
    }
    {
        // Read-write param: a1 is written on one branch and read at the
        // join -> both input and output evidence (testLivenessParams shape).
        Function fn;
        fn.name = "f"; fn.address = 0x1000; fn.entry = 0;
        BasicBlock b0;
        b0.id = 0; b0.start = 0x1000; b0.end = 0x1004;
        b0.term.kind = TermKind::CondJump;
        b0.term.cond = Expr::makeBin(BinOp::Ne, reg(rv::A0), imm(0));
        b0.term.target = 0x1008; b0.term.fallthrough = 0x100c;
        b0.succ = {1, 2};
        BasicBlock b1;
        b1.id = 1; b1.start = 0x1008; b1.end = 0x100c;
        b1.stmts.push_back(Stmt::makeAssign(rv::A1, imm(5)));
        b1.term.kind = TermKind::Jump; b1.term.target = 0x1010; b1.succ = {3};
        BasicBlock b2;
        b2.id = 2; b2.start = 0x100c; b2.end = 0x1010;
        b2.term.kind = TermKind::Jump; b2.term.target = 0x1010; b2.succ = {3};
        BasicBlock b3;
        b3.id = 3; b3.start = 0x1010; b3.end = 0x1014;
        b3.stmts.push_back(Stmt::makeAssign(rv::A0, reg(rv::A1)));
        b3.term.kind = TermKind::Return;
        fn.blocks = {b0, b1, b2, b3};

        const ParamUseMap m = classifyParamUses(fn);
        CHECK(pu(m, rv::A1).input && pu(m, rv::A1).output);
        const Signature sig = analyzeSignature(fn);
        CHECK(sig.params.size() == 2);
    }
    {
        // Unused params: only a0 is returned; every other arg register has
        // no flags at all.
        Function fn;
        fn.name = "f"; fn.address = 0x1000; fn.entry = 0;
        BasicBlock b0;
        b0.id = 0; b0.start = 0x1000; b0.end = 0x1008;
        b0.term.kind = TermKind::Return; b0.term.retVal = reg(rv::A0);
        fn.blocks = {b0};

        const ParamUseMap m = classifyParamUses(fn);
        const ParamUseInfo& a0 = pu(m, rv::A0);
        CHECK(a0.input && a0.escapes && !a0.output && !a0.address);
        for (int i = 1; i < 8; ++i) {
            const ParamUseInfo& p = pu(m, rv::A0 + static_cast<uint32_t>(i));
            CHECK(!p.input && !p.output && !p.address && !p.escapes);
        }
        for (int i = 0; i < 8; ++i) {
            const ParamUseInfo& p = pu(m, rv::fpArgRegAt(static_cast<uint32_t>(i)));
            CHECK(!p.input && !p.output && !p.address && !p.escapes);
        }
        const Signature sig = analyzeSignature(fn);
        CHECK(sig.params.size() == 1 && sig.params[0] == rv::A0);
    }
    {
        // Call boundary: a0/a2 are forwarded as call arguments (escape),
        // while arg registers the call clobbers unread are output-only.
        Function fn;
        fn.name = "f"; fn.address = 0x1000; fn.entry = 0;
        BasicBlock b0;
        b0.id = 0; b0.start = 0x1000; b0.end = 0x1008;
        auto call = Stmt::makeCall(imm(0x2000), {reg(rv::A0), reg(rv::A2)});
        call.argCount = 2;
        b0.stmts.push_back(call);
        b0.term.kind = TermKind::Return;
        fn.blocks = {b0};

        const ParamUseMap m = classifyParamUses(fn);
        CHECK(pu(m, rv::A0).input && pu(m, rv::A0).escapes &&
              !pu(m, rv::A0).output);
        CHECK(pu(m, rv::A2).input && pu(m, rv::A2).escapes);
        // a1 is clobbered by the call before ever being read.
        CHECK(pu(m, rv::A1).output && !pu(m, rv::A1).input);
    }
    {
        // Regression: signature output for the classic a0+a1 shape is
        // unchanged — params {a0,a1}, both pure inputs, no output flags.
        Function fn;
        fn.name = "f"; fn.address = 0x1000; fn.entry = 0;
        BasicBlock b0;
        b0.id = 0; b0.start = 0x1000; b0.end = 0x1008;
        b0.stmts.push_back(Stmt::makeAssign(rv::A0,
            Expr::makeBin(BinOp::Add, reg(rv::A0), reg(rv::A1))));
        b0.term.kind = TermKind::Return;
        fn.blocks = {b0};

        const Signature sig = analyzeSignature(fn);
        CHECK(sig.params.size() == 2);
        CHECK(sig.params[0] == rv::A0 && sig.params[1] == rv::A1);
        CHECK(sig.paramUse.at(rv::A0).input && !sig.paramUse.at(rv::A0).output);
        CHECK(sig.paramUse.at(rv::A1).input && !sig.paramUse.at(rv::A1).output);
    }
}

void testConstInitRecovery() {
    // Constant-store-sequence -> aggregate recovery (constseq.cc gap #4):
    // runs of consecutive constant stores / promoted frame-slot assigns
    // that tile a contiguous byte range become ConstInitRegions.
    using namespace dc;
    ElfFile emptyElf;
    const auto imm = [](int64_t v) { return Expr::makeImm(v); };
    const auto reg = [](uint32_t r) { return Expr::makeReg(r); };
    const auto oneBlock = [](std::vector<Stmt> stmts, ExprPtr retVal) {
        Function fn;
        fn.name = "f"; fn.address = 0x1000; fn.entry = 0;
        BasicBlock b;
        b.id = 0; b.start = 0x1000; b.end = 0x2000;
        b.stmts = std::move(stmts);
        b.term.kind = TermKind::Return;
        b.term.retVal = std::move(retVal);
        fn.blocks = {b};
        return fn;
    };
    const auto pStore = [](int64_t off, int64_t v, uint32_t w = 4) {
        return Stmt::makeStore(
            Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0), Expr::makeImm(off)),
            Expr::makeImm(v), w);
    };

    {
        // Positive: four consecutive const stores through p+0..p+12 -> one
        // RegStores region covering a 16-byte image.
        Function fn = oneBlock(
            {pStore(0, 0x11223344), pStore(4, 0x55667788),
             pStore(8, 0x99aabbcc), pStore(12, 0xdeadbeef)},
            imm(0));
        const auto regions = recoverConstInitRegions(fn, emptyElf);
        CHECK(regions.size() == 1);
        CHECK(regions[0].kind == ConstInitKind::RegStores);
        CHECK(regions[0].block == 0);
        CHECK(regions[0].firstStmt == 0);
        CHECK(regions[0].stmtCount == 4);
        CHECK(regions[0].baseOffset == 0);
        CHECK(regions[0].bytes.size() == 16);
        CHECK(regions[0].elems.size() == 4);
        CHECK(regions[0].bytes[0] == 0x44 && regions[0].bytes[1] == 0x33 &&
              regions[0].bytes[2] == 0x22 && regions[0].bytes[3] == 0x11);
        CHECK(regions[0].bytes[12] == 0xef && regions[0].bytes[15] == 0xde);
        // Pure query: the IR is untouched.
        CHECK(fn.blocks[0].stmts.size() == 4);
    }
    {
        // Positive: promoted frame-slot assigns (recoverFrame output shape)
        // -> one SlotAssigns region; the trailing read is dominated by the
        // run so the initializer is faithful.
        Function fn = oneBlock(
            {Stmt::makeAssign(0x104, imm(0x11223344)),
             Stmt::makeAssign(0x108, imm(0x55667788)),
             Stmt::makeAssign(0x10c, imm(0x99aabbcc))},
            Expr::makeBin(BinOp::Add, reg(0x104), reg(0x108)));
        const auto regions = recoverConstInitRegions(fn, emptyElf);
        CHECK(regions.size() == 1);
        CHECK(regions[0].kind == ConstInitKind::SlotAssigns);
        CHECK(regions[0].elems.size() == 3);
        CHECK(regions[0].bytes.size() == 12);
        CHECK(regions[0].elems[0].dst == 0x104);
        CHECK(regions[0].elems[1].dst == 0x108);
        CHECK(regions[0].bytes[0] == 0x44 && regions[0].bytes[4] == 0x88 &&
              regions[0].bytes[7] == 0x55);
        // apply removes the covered assigns.
        auto applied = applyConstInitRecovery(fn, emptyElf);
        CHECK(applied.size() == 1);
        CHECK(fn.blocks[0].stmts.empty());
    }
    {
        // Positive: absolute-address stores -> AbsStores region.
        Function fn = oneBlock(
            {Stmt::makeStore(imm(0x2000), imm(0xaabbccdd), 4),
             Stmt::makeStore(imm(0x2004), imm(0x11223344), 4)},
            imm(0));
        const auto regions = recoverConstInitRegions(fn, emptyElf);
        CHECK(regions.size() == 1);
        CHECK(regions[0].kind == ConstInitKind::AbsStores);
        CHECK(regions[0].baseOffset == 0x2000);
        CHECK(regions[0].bytes.size() == 8);
    }
    {
        // Store-then-load: the run still recovers, and the trailing load
        // keeps its Load expr — an in-place memcpy emits the same bytes at
        // the same program point, so the load observes identical values.
        Function fn = oneBlock(
            {pStore(0, 1), pStore(4, 2), pStore(8, 3),
             Stmt::makeAssign(rv::T0,
                 Expr::makeLoad(Expr::makeBin(BinOp::Add,
                                               Expr::makeReg(rv::A0),
                                               Expr::makeImm(4)),
                                4, true))},
            reg(rv::T0));
        const auto regions = recoverConstInitRegions(fn, emptyElf);
        CHECK(regions.size() == 1);
        CHECK(regions[0].stmtCount == 3);
        CHECK(fn.blocks[0].stmts.size() == 4);
        CHECK(fn.blocks[0].stmts[3].value->kind == Expr::Kind::Load);
    }
    {
        // Negative: gapped offsets do not tile -> no region.
        Function fn = oneBlock(
            {pStore(0, 1), pStore(8, 2), pStore(16, 3)}, imm(0));
        CHECK(recoverConstInitRegions(fn, emptyElf).empty());
    }
    {
        // Negative: an intervening (may-alias) store splits the run into
        // singletons below the threshold.
        Function fn = oneBlock(
            {pStore(0, 1),
             Stmt::makeStore(Expr::makeReg(rv::A1), imm(9), 4),
             pStore(4, 2)}, imm(0));
        CHECK(recoverConstInitRegions(fn, emptyElf).empty());
    }
    {
        // Negative: non-constant stored value breaks the run.
        Function fn = oneBlock(
            {pStore(0, 1),
             Stmt::makeStore(Expr::makeBin(BinOp::Add, reg(rv::A0),
                                           imm(4)),
                             reg(rv::A1), 4),
             pStore(8, 3)}, imm(0));
        CHECK(recoverConstInitRegions(fn, emptyElf).empty());
    }
    {
        // Negative: a single store is below the aggregate threshold; two
        // byte stores span only 2 bytes (< 4).
        Function fn = oneBlock({pStore(0, 1)}, imm(0));
        CHECK(recoverConstInitRegions(fn, emptyElf).empty());
        Function fn2 = oneBlock(
            {Stmt::makeStore(Expr::makeBin(BinOp::Add, reg(rv::A0),
                                           imm(0)), imm('a'), 1),
             Stmt::makeStore(Expr::makeBin(BinOp::Add, reg(rv::A0),
                                           imm(1)), imm('b'), 1)},
            imm(0));
        CHECK(recoverConstInitRegions(fn2, emptyElf).empty());
    }
    {
        // Negative: a read of a member slot before the run would observe
        // the pre-initializer value -> region rejected.
        Function fn = oneBlock(
            {Stmt::makeAssign(rv::T0, reg(0x104)),
             Stmt::makeAssign(0x104, imm(1)),
             Stmt::makeAssign(0x108, imm(2))},
            reg(rv::T0));
        CHECK(recoverConstInitRegions(fn, emptyElf).empty());
    }
    {
        // Positive dominance: slot assigns in the entry block, reads in a
        // dominated successor -> region accepted.
        Function fn;
        fn.name = "f"; fn.address = 0x1000; fn.entry = 0;
        BasicBlock b0;
        b0.id = 0; b0.start = 0x1000; b0.end = 0x1008;
        b0.stmts = {Stmt::makeAssign(0x104, imm(5)),
                    Stmt::makeAssign(0x108, imm(6))};
        b0.term.kind = TermKind::Jump; b0.term.target = 0x1010;
        b0.succ = {1};
        BasicBlock b1;
        b1.id = 1; b1.start = 0x1010; b1.end = 0x1018;
        b1.term.kind = TermKind::Return;
        b1.term.retVal = Expr::makeBin(BinOp::Add, reg(0x104), reg(0x108));
        fn.blocks = {b0, b1};
        const auto regions = recoverConstInitRegions(fn, emptyElf);
        CHECK(regions.size() == 1);
        CHECK(regions[0].kind == ConstInitKind::SlotAssigns);
    }
    {
        // Negative dominance: the same assigns in a non-dominating block
        // while the entry block reads the slot -> rejected.
        Function fn;
        fn.name = "f"; fn.address = 0x1000; fn.entry = 0;
        BasicBlock b0;
        b0.id = 0; b0.start = 0x1000; b0.end = 0x1008;
        b0.stmts = {Stmt::makeAssign(rv::T0, reg(0x104))};
        b0.term.kind = TermKind::CondJump;
        b0.term.cond = imm(1);
        b0.term.target = 0x1010; b0.term.fallthrough = 0x1020;
        b0.succ = {1, 2};
        BasicBlock b1;
        b1.id = 1; b1.start = 0x1010; b1.end = 0x1018;
        b1.stmts = {Stmt::makeAssign(0x104, imm(5)),
                    Stmt::makeAssign(0x108, imm(6))};
        b1.term.kind = TermKind::Return; b1.term.retVal = imm(0);
        BasicBlock b2;
        b2.id = 2; b2.start = 0x1020; b2.end = 0x1028;
        b2.term.kind = TermKind::Return; b2.term.retVal = reg(rv::T0);
        fn.blocks = {b0, b1, b2};
        CHECK(recoverConstInitRegions(fn, emptyElf).empty());
    }
}

// Re-SSA between propagation stages: simplifyFunctionOnce runs the
// substituteSsa/store-forwarding sweep, then cross-block store forwarding,
// then a SECOND sweep on a freshly rebuilt SSA snapshot. The first sweep's
// mutations (inlining, forwarded loads) change which versions are
// single-use, but its useCounts were snapshotted beforehand — the second
// sweep is what lets substituteSsa inline defs that only became
// single-use after forwarding.
void testReSsaFreshSnapshot() {
    using namespace dc;
    const auto mkFn = [](std::vector<Stmt> stmts) {
        Function fn;
        fn.name = "f";
        fn.address = 0x1000;
        BasicBlock b;
        b.id = 0; b.start = 0x1000; b.end = 0x1010;
        b.stmts = std::move(stmts);
        b.term.kind = TermKind::Return;
        fn.blocks = {b};
        fn.entry = 0;
        return fn;
    };
    // exprCost >= 3 so substituteSsa's multi-use guard applies: with two
    // reads the def keeps its temporary; with one read it inlines.
    const auto bigExpr = [] {
        return Expr::makeBin(BinOp::Add,
            Expr::makeBin(BinOp::Mul,
                Expr::makeReg(rv::A0), Expr::makeReg(rv::A1)),
            Expr::makeReg(rv::A2));
    };

    // Positive: `t0 = <big>; *t0 = <big2>; t1 = *t0; call(t1, t1+1)`.
    // The intra-block store-to-load fact forwards the load to the stored
    // expression, eliminating the second read of t0 — but t1 keeps two
    // reads (the call args) so its multi-use def survives and NOTHING in
    // the round shrinks the statement count. The outer simplifyFunction
    // fixpoint therefore stops after this round; only the in-round
    // fresh-SSA second sweep sees t0 as single-use, inlines <big> into the
    // surviving store address, and version-DCE removes the dead `t0 =` def.
    {
        const auto valExpr = [] {
            return Expr::makeBin(BinOp::Add,
                Expr::makeBin(BinOp::Mul,
                    Expr::makeReg(rv::A3), Expr::makeReg(rv::A4)),
                Expr::makeReg(rv::A5));
        };
        auto call = Stmt::makeCall(Expr::makeImm(0x2000),
            std::vector<ExprPtr>{
                Expr::makeReg(rv::T1),
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::T1),
                              Expr::makeImm(1)),
            });
        call.argCount = 2;
        Function fn = mkFn({
            Stmt::makeAssign(rv::T0, bigExpr()),
            Stmt::makeStore(Expr::makeReg(rv::T0), valExpr(), 4),
            Stmt::makeAssign(rv::T1,
                Expr::makeLoad(Expr::makeReg(rv::T0), 4, true)),
            call,
        });
        simplifyFunction(fn);
        bool t0Def = false;
        const Stmt* store = nullptr;
        for (const auto& s : fn.blocks[0].stmts) {
            if (s.kind == StmtKind::Assign && s.dst == rv::T0) t0Def = true;
            if (s.kind == StmtKind::Store) store = &s;
        }
        CHECK(!t0Def);
        CHECK(store != nullptr);
        // The surviving store address is the inlined arithmetic tree, not
        // a bare Reg(t0) read.
        CHECK(store->addr && store->addr->kind == Expr::Kind::Bin);
    }

    // Negative control: same def, but the second read of t0 is a real use
    // (`a0 = t0 + 1`, kept alive by the bare return's implicit a0 read), so
    // no forwarding fires and the fresh snapshot still counts two uses —
    // the multi-use def must NOT be inlined into the store address.
    {
        Function fn = mkFn({
            Stmt::makeAssign(rv::T0, bigExpr()),
            Stmt::makeStore(Expr::makeReg(rv::T0), Expr::makeImm(7), 4),
            Stmt::makeAssign(rv::A0,
                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::T0),
                              Expr::makeImm(1))),
        });
        simplifyFunction(fn);
        bool t0Def = false;
        bool storeRegAddr = false;
        for (const auto& s : fn.blocks[0].stmts) {
            if (s.kind == StmtKind::Assign && s.dst == rv::T0) t0Def = true;
            if (s.kind == StmtKind::Store && s.addr &&
                s.addr->kind == Expr::Kind::Reg && s.addr->reg == rv::T0)
                storeRegAddr = true;
        }
        CHECK(t0Def);
        CHECK(storeRegAddr);
    }
}

// ---------------------------------------------------------------------------
// In-place assembler (dc/riscv_asm.cpp): every emitted word must decode
// cleanly through decodeInsn (RVC halfwords included) with the expected
// fields. Operand convention: branches/jal take absolute target addresses
// (offset = target - pc); lui/auipc take the imm20 field value (the
// shifted multiple-of-0x1000 form is also accepted).
// ---------------------------------------------------------------------------

namespace {

// Assembles `text` at `pc` (default 0x1000, 4-aligned) and requires a
// clean 4-byte result that decodes to `want` fields. wantRd/wantRs1/
// wantRs2 == UINT32_MAX skips that field: decodeInsn echoes the raw
// bit fields, so registers that are really immediate bits (U/J/B/S
// type insns) decode to garbage there.
void checkAsm4(const char* text, dc::InsnId wantId, uint32_t wantRd,
               uint32_t wantRs1, uint32_t wantRs2, int32_t wantImm,
               dc::Addr pc = 0x1000) {
    auto bytes = dc::assembleInsn(text, pc);
    if (!bytes) {
        std::cerr << "asm failed for '" << text << "': " << bytes.error
                  << "\n";
        ++failures;
        return;
    }
    if (bytes->size() != 4) {
        std::cerr << "asm '" << text << "' emitted " << bytes->size()
                  << " bytes, expected 4\n";
        ++failures;
        return;
    }
    const uint32_t w = static_cast<uint32_t>((*bytes)[0]) |
                       (static_cast<uint32_t>((*bytes)[1]) << 8) |
                       (static_cast<uint32_t>((*bytes)[2]) << 16) |
                       (static_cast<uint32_t>((*bytes)[3]) << 24);
    dc::Insn insn;
    if (!dc::decodeInsn(pc, w, insn)) {
        std::cerr << "assembled '" << text << "' -> " << std::hex << w
                  << " does not decode: " << dc::insnName(insn.id) << "\n";
        ++failures;
        return;
    }
    bool ok = insn.id == wantId && insn.imm == wantImm;
    if (wantRd != UINT32_MAX) ok = ok && insn.rd == wantRd;
    if (wantRs1 != UINT32_MAX) ok = ok && insn.rs1 == wantRs1;
    if (wantRs2 != UINT32_MAX) ok = ok && insn.rs2 == wantRs2;
    if (!ok) {
        std::cerr << "asm '" << text << "' decoded mismatch: id="
                  << dc::insnName(insn.id) << " rd=" << insn.rd
                  << " rs1=" << insn.rs1 << " rs2=" << insn.rs2
                  << " imm=" << insn.imm << " (want id="
                  << dc::insnName(wantId) << " rd=" << wantRd
                  << " rs1=" << wantRs1 << " rs2=" << wantRs2
                  << " imm=" << wantImm << ")\n";
        ++failures;
    }
}

// Assembles `text` at `pc` and requires a clean 2-byte (RVC) result whose
// expanded decode has the expected id/imm/rd-ish fields.
void checkAsm2(const char* text, dc::InsnId wantId, int32_t wantImm,
               uint32_t wantRd = 0, dc::Addr pc = 0x1000) {
    auto bytes = dc::assembleInsn(text, pc);
    if (!bytes) {
        std::cerr << "asm failed for '" << text << "': " << bytes.error
                  << "\n";
        ++failures;
        return;
    }
    if (bytes->size() != 2) {
        std::cerr << "asm '" << text << "' emitted " << bytes->size()
                  << " bytes, expected 2 (RVC)\n";
        ++failures;
        return;
    }
    const uint32_t w = static_cast<uint32_t>((*bytes)[0]) |
                       (static_cast<uint32_t>((*bytes)[1]) << 8);
    dc::Insn insn;
    if (!dc::decodeInsn(pc, w, insn)) {
        std::cerr << "assembled '" << text << "' -> halfword " << std::hex
                  << w << " does not decode\n";
        ++failures;
        return;
    }
    if (insn.length != 2) {
        std::cerr << "asm '" << text << "' decoded as 4-byte insn\n";
        ++failures;
        return;
    }
    bool ok = insn.id == wantId;
    if (wantImm != INT32_MIN) ok = ok && insn.imm == wantImm;
    if (wantRd != UINT32_MAX) ok = ok && insn.rd == wantRd;
    if (!ok) {
        std::cerr << "asm '" << text << "' decoded mismatch: id="
                  << dc::insnName(insn.id) << " rd=" << insn.rd
                  << " rs1=" << insn.rs1 << " rs2=" << insn.rs2
                  << " imm=" << insn.imm << "\n";
        ++failures;
    }
}

void checkAsmFail(const char* text, dc::Addr pc = 0x1000) {
    auto bytes = dc::assembleInsn(text, pc);
    if (bytes) {
        std::cerr << "asm '" << text << "' unexpectedly succeeded ("
                  << bytes->size() << " bytes)\n";
        ++failures;
    }
}

}  // namespace

void testRiscvAsm() {
    using namespace dc;
    constexpr Addr P = 0x1000;

    // ---- RV32I: U-type (rs1/rs2 fields are imm bits — skip them) ----
    checkAsm4("lui t0, 0x12345", InsnId::Lui, rv::T0, UINT32_MAX,
              UINT32_MAX, 0x12345000);
    // Same word via the shifted (disasmText-canonical) operand form.
    checkAsm4("lui t0, 305418240", InsnId::Lui, rv::T0, UINT32_MAX,
              UINT32_MAX, 0x12345000);
    checkAsm4("lui a0, -1", InsnId::Lui, rv::A0, UINT32_MAX, UINT32_MAX,
              -0x1000);
    checkAsm4("auipc sp, 0x10", InsnId::Auipc, rv::SP, UINT32_MAX,
              UINT32_MAX, 0x10000);
    checkAsm4("lui x31, 0x7ffff", InsnId::Lui, rv::T6, UINT32_MAX,
              UINT32_MAX, 0x7ffff000);

    // ---- RV32I: jal/jalr + pseudoinstructions ----
    checkAsm4("jal ra, 0x1010", InsnId::Jal, rv::RA, UINT32_MAX,
              UINT32_MAX, 0x10);
    checkAsm4("jal t0, 0x1004", InsnId::Jal, rv::T0, UINT32_MAX,
              UINT32_MAX, 4);
    checkAsm4("jal 0x1008", InsnId::Jal, rv::RA, UINT32_MAX, UINT32_MAX,
              8);  // rd defaults ra
    checkAsm4("j 0x1008", InsnId::Jal, rv::X0, UINT32_MAX, UINT32_MAX, 8);
    checkAsm4("call 0x1010", InsnId::Jal, rv::RA, UINT32_MAX, UINT32_MAX,
              0x10);
    checkAsm4("tail 0x1008", InsnId::Jal, rv::X0, UINT32_MAX, UINT32_MAX,
              8);
    checkAsm4("jalr ra, 0(t0)", InsnId::Jalr, rv::RA, rv::T0, UINT32_MAX,
              0);
    checkAsm4("jalr a0, -8(sp)", InsnId::Jalr, rv::A0, rv::SP, UINT32_MAX,
              -8);
    checkAsm4("jalr ra, ra", InsnId::Jalr, rv::RA, rv::RA, UINT32_MAX, 0);
    checkAsm4("ret", InsnId::Jalr, rv::X0, rv::RA, UINT32_MAX, 0);
    checkAsm4("jr t0", InsnId::Jalr, rv::X0, rv::T0, UINT32_MAX, 0);

    // ---- RV32I: branches (absolute target operands; rd field is imm
    // bits — skip it) ----
    checkAsm4("beq a0, zero, 0x1008", InsnId::Beq, UINT32_MAX, rv::A0,
              rv::X0, 8);
    checkAsm4("bne a1, a2, 0xffc", InsnId::Bne, UINT32_MAX, rv::A1, rv::A2,
              -4);
    checkAsm4("blt t0, t1, 0x1000", InsnId::Blt, UINT32_MAX, rv::T0,
              rv::T1, 0);
    checkAsm4("bge s0, s1, 0x1ffc", InsnId::Bge, UINT32_MAX, rv::S0,
              rv::S1, 0xffc);
    checkAsm4("bltu a0, a1, 0x1400", InsnId::Bltu, UINT32_MAX, rv::A0,
              rv::A1, 0x400);
    checkAsm4("bgeu gp, tp, 0x800", InsnId::Bgeu, UINT32_MAX, rv::GP,
              rv::TP, -0x800);

    // ---- RV32I: loads/stores (rs2 is imm bits on loads, rd on stores) --
    checkAsm4("lb a0, -1(t0)", InsnId::Lb, rv::A0, rv::T0, UINT32_MAX, -1);
    checkAsm4("lh a1, 2(gp)", InsnId::Lh, rv::A1, rv::GP, UINT32_MAX, 2);
    checkAsm4("lw ra, 12(sp)", InsnId::Lw, rv::RA, rv::SP, UINT32_MAX, 12);
    checkAsm4("lbu a2, 0(t2)", InsnId::Lbu, rv::A2, rv::T2, UINT32_MAX, 0);
    checkAsm4("lhu a3, 16(s1)", InsnId::Lhu, rv::A3, rv::S1, UINT32_MAX,
              16);
    checkAsm4("lw a0, (sp)", InsnId::Lw, rv::A0, rv::SP, UINT32_MAX, 0);
    checkAsm4("sb a0, 1(t0)", InsnId::Sb, UINT32_MAX, rv::T0, rv::A0, 1);
    checkAsm4("sh a1, -2(gp)", InsnId::Sh, UINT32_MAX, rv::GP, rv::A1, -2);
    checkAsm4("sw ra, 12(sp)", InsnId::Sw, UINT32_MAX, rv::SP, rv::RA, 12);
    // fp alias = s0 = x8.
    checkAsm4("lw t0, 4(fp)", InsnId::Lw, rv::T0, rv::S0, UINT32_MAX, 4);

    // ---- RV32I: OP-IMM (rs2 field is imm/shamt bits — skip it) ----
    checkAsm4("addi a0, a1, -16", InsnId::Addi, rv::A0, rv::A1, UINT32_MAX,
              -16);
    checkAsm4("addi sp, sp, -32", InsnId::Addi, rv::SP, rv::SP, UINT32_MAX,
              -32);
    checkAsm4("slti a0, a1, 7", InsnId::Slti, rv::A0, rv::A1, UINT32_MAX,
              7);
    checkAsm4("sltiu a0, a1, -1", InsnId::Sltiu, rv::A0, rv::A1,
              UINT32_MAX, -1);
    checkAsm4("xori a0, a1, 0xff", InsnId::Xori, rv::A0, rv::A1,
              UINT32_MAX, 0xff);
    checkAsm4("ori a0, a1, 8", InsnId::Ori, rv::A0, rv::A1, UINT32_MAX, 8);
    checkAsm4("andi a0, a1, 3", InsnId::Andi, rv::A0, rv::A1, UINT32_MAX,
              3);
    checkAsm4("slli a0, a1, 31", InsnId::Slli, rv::A0, rv::A1, UINT32_MAX,
              31);
    checkAsm4("srli a0, a1, 0", InsnId::Srli, rv::A0, rv::A1, UINT32_MAX,
              0);
    // srai's decoded imm carries funct7<<5 (decoder stores immI raw).
    checkAsm4("srai a0, a1, 3", InsnId::Srai, rv::A0, rv::A1, UINT32_MAX,
              0x403);

    // ---- RV32I: OP ----
    checkAsm4("add a0, a1, a2", InsnId::Add, rv::A0, rv::A1, rv::A2, 0);
    checkAsm4("sub a0, a1, a2", InsnId::Sub, rv::A0, rv::A1, rv::A2, 0);
    checkAsm4("sll a0, a1, a2", InsnId::Sll, rv::A0, rv::A1, rv::A2, 0);
    checkAsm4("slt a0, a1, a2", InsnId::Slt, rv::A0, rv::A1, rv::A2, 0);
    checkAsm4("sltu a0, a1, a2", InsnId::Sltu, rv::A0, rv::A1, rv::A2, 0);
    checkAsm4("xor a0, a1, a2", InsnId::Xor, rv::A0, rv::A1, rv::A2, 0);
    checkAsm4("srl a0, a1, a2", InsnId::Srl, rv::A0, rv::A1, rv::A2, 0);
    checkAsm4("sra a0, a1, a2", InsnId::Sra, rv::A0, rv::A1, rv::A2, 0);
    checkAsm4("or a0, a1, a2", InsnId::Or, rv::A0, rv::A1, rv::A2, 0);
    checkAsm4("and a0, a1, a2", InsnId::And, rv::A0, rv::A1, rv::A2, 0);

    // ---- RV32M ----
    checkAsm4("mul a0, a1, a2", InsnId::Mul, rv::A0, rv::A1, rv::A2, 0);
    checkAsm4("mulh a0, a1, a2", InsnId::Mulh, rv::A0, rv::A1, rv::A2, 0);
    checkAsm4("mulhsu a0, a1, a2", InsnId::Mulhsu, rv::A0, rv::A1, rv::A2, 0);
    checkAsm4("mulhu a0, a1, a2", InsnId::Mulhu, rv::A0, rv::A1, rv::A2, 0);
    checkAsm4("div a0, a1, a2", InsnId::Div, rv::A0, rv::A1, rv::A2, 0);
    checkAsm4("divu a0, a1, a2", InsnId::Divu, rv::A0, rv::A1, rv::A2, 0);
    checkAsm4("rem a0, a1, a2", InsnId::Rem, rv::A0, rv::A1, rv::A2, 0);
    checkAsm4("remu a0, a1, a2", InsnId::Remu, rv::A0, rv::A1, rv::A2, 0);

    // ---- pseudoinstructions (rs2 is imm bits on I-type expansions) ----
    checkAsm4("nop", InsnId::Addi, rv::X0, rv::X0, UINT32_MAX, 0);
    checkAsm4("mv a0, a1", InsnId::Addi, rv::A0, rv::A1, UINT32_MAX, 0);
    checkAsm4("neg a0, a1", InsnId::Sub, rv::A0, rv::X0, rv::A1, 0);
    checkAsm4("not a0, a1", InsnId::Xori, rv::A0, rv::A1, UINT32_MAX, -1);
    checkAsm4("seqz a0, a1", InsnId::Sltiu, rv::A0, rv::A1, UINT32_MAX, 1);
    checkAsm4("snez a0, a1", InsnId::Sltu, rv::A0, rv::X0, rv::A1, 0);
    checkAsm4("sltz a0, a1", InsnId::Slt, rv::A0, rv::A1, rv::X0, 0);
    checkAsm4("sgtz a0, a1", InsnId::Slt, rv::A0, rv::X0, rv::A1, 0);

    // li: small -> single addi; large/negative -> lui+addi pair.
    {
        auto small = assembleInsn("li a0, 42", P);
        CHECK(small && small->size() == 4);
        if (small) {
            const uint32_t w = static_cast<uint32_t>((*small)[0]) |
                               (static_cast<uint32_t>((*small)[1]) << 8) |
                               (static_cast<uint32_t>((*small)[2]) << 16) |
                               (static_cast<uint32_t>((*small)[3]) << 24);
            Insn in;
            CHECK(decodeInsn(P, w, in));
            CHECK(in.id == InsnId::Addi && in.rd == rv::A0 && in.rs1 == rv::X0 &&
                  in.imm == 42);
        }
        auto neg = assembleInsn("li a0, -1", P);
        CHECK(neg && neg->size() == 4);
        auto big = assembleInsn("li a0, 0x12345678", P);
        CHECK(big && big->size() == 8);
        if (big) {
            // Decode both words: lui hi + addi lo reconstructs the value.
            const uint32_t w0 = static_cast<uint32_t>((*big)[0]) |
                                (static_cast<uint32_t>((*big)[1]) << 8) |
                                (static_cast<uint32_t>((*big)[2]) << 16) |
                                (static_cast<uint32_t>((*big)[3]) << 24);
            const uint32_t w1 = static_cast<uint32_t>((*big)[4]) |
                                (static_cast<uint32_t>((*big)[5]) << 8) |
                                (static_cast<uint32_t>((*big)[6]) << 16) |
                                (static_cast<uint32_t>((*big)[7]) << 24);
            Insn i0, i1;
            CHECK(decodeInsn(P, w0, i0));
            CHECK(decodeInsn(P + 4, w1, i1));
            CHECK(i0.id == InsnId::Lui && i0.rd == rv::A0);
            CHECK(i1.id == InsnId::Addi && i1.rd == rv::A0 &&
                  i1.rs1 == rv::A0);
            const int32_t val = (i0.imm & ~0xfff) + i1.imm;
            CHECK(val == 0x12345678);
        }
        auto min = assembleInsn("li t0, -2147483648", P);
        CHECK(min && min->size() == 8);
        auto umax = assembleInsn("li t0, 0xdeadbeef", P);
        CHECK(umax && umax->size() == 8);  // 0xdeadbeef is negative as s32
    }

    // ---- Zicsr (rs2 is the immediate field for the *i forms) ----
    checkAsm4("csrrw a0, mstatus, t0", InsnId::Csr, rv::A0, rv::T0,
              UINT32_MAX, 0x300);
    checkAsm4("csrrs a1, 0x304, a2", InsnId::Csr, rv::A1, rv::A2,
              UINT32_MAX, 0x304);
    checkAsm4("csrrc a0, cycle, zero", InsnId::Csr, rv::A0, rv::X0,
              UINT32_MAX, 0xc00);
    checkAsm4("csrrwi a0, mie, 3", InsnId::Csr, rv::A0, 3, UINT32_MAX,
              0x304);
    checkAsm4("csrrsi t0, satp, 1", InsnId::Csr, rv::T0, 1, UINT32_MAX,
              0x180);
    checkAsm4("csrrci a1, fflags, 0", InsnId::Csr, rv::A1, 0, UINT32_MAX,
              0x001);

    // ---- system (register fields hold funct12 bits — skip them) ----
    checkAsm4("ecall", InsnId::Ecall, UINT32_MAX, UINT32_MAX, UINT32_MAX, 0);
    checkAsm4("ebreak", InsnId::Ebreak, UINT32_MAX, UINT32_MAX,
              UINT32_MAX, 0);
    checkAsm4("mret", InsnId::Mret, UINT32_MAX, UINT32_MAX, UINT32_MAX, 0);
    checkAsm4("sret", InsnId::Sret, UINT32_MAX, UINT32_MAX, UINT32_MAX, 0);
    checkAsm4("uret", InsnId::Uret, UINT32_MAX, UINT32_MAX, UINT32_MAX, 0);
    checkAsm4("wfi", InsnId::Wfi, UINT32_MAX, UINT32_MAX, UINT32_MAX, 0);
    checkAsm4("fence.i", InsnId::FenceI, UINT32_MAX, UINT32_MAX,
              UINT32_MAX, 0);
    checkAsm4("pause", InsnId::Fence, UINT32_MAX, UINT32_MAX, UINT32_MAX,
              0);
    checkAsm4("fence", InsnId::Fence, UINT32_MAX, UINT32_MAX, UINT32_MAX,
              0);
    checkAsm4("sfence.vma a0, a1", InsnId::SfenceVma, UINT32_MAX, rv::A0,
              rv::A1, 0);
    checkAsm4("sfence.vma", InsnId::SfenceVma, UINT32_MAX, UINT32_MAX,
              UINT32_MAX, 0);

    // ---- RV32C compressed forms ----
    checkAsm2("c.nop", InsnId::Addi, 0, rv::X0);
    checkAsm2("c.addi a0, 5", InsnId::Addi, 5, rv::A0);
    checkAsm2("c.addi a0, -32", InsnId::Addi, -32, rv::A0);
    checkAsm2("c.li a0, 7", InsnId::Addi, 7, rv::A0);
    checkAsm2("c.li t0, -1", InsnId::Addi, -1, rv::T0);
    checkAsm2("c.lui a0, 1", InsnId::Lui, 0x1000, rv::A0);
    checkAsm2("c.lui a0, -1", InsnId::Lui, -0x1000, rv::A0);
    checkAsm2("c.addi16sp -16", InsnId::Addi, -16, rv::SP);
    checkAsm2("c.addi16sp 496", InsnId::Addi, 496, rv::SP);
    checkAsm2("c.addi4spn a0, 16", InsnId::Addi, 16, rv::A0);
    checkAsm2("c.lw a0, 8(s0)", InsnId::Lw, 8, rv::A0);
    checkAsm2("c.sw a0, 8(s0)", InsnId::Sw, 8, UINT32_MAX);
    checkAsm2("c.slli a0, 3", InsnId::Slli, 3, rv::A0);
    checkAsm2("c.srli s0, 4", InsnId::Srli, 4, rv::S0);
    checkAsm2("c.srai s1, 2", InsnId::Srai, 0x402, rv::S1);
    checkAsm2("c.andi s0, -1", InsnId::Andi, -1, rv::S0);
    // c.sub/c.xor/c.or/c.and are intentionally unsupported: expandRvc
    // rejects the quadrant-1 f3=100 bit12=1 space as RV64-only, so they
    // could never round-trip through decodeInsn.
    checkAsmFail("c.sub s0, s1");
    checkAsmFail("c.xor s0, s1");
    checkAsmFail("c.or s0, s1");
    checkAsmFail("c.and s0, s1");
    checkAsm2("c.j 0x1004", InsnId::Jal, 4, rv::X0);
    checkAsm2("c.jal 0x1008", InsnId::Jal, 8, rv::RA);
    checkAsm2("c.beqz s0, 0x1004", InsnId::Beq, 4, UINT32_MAX);
    checkAsm2("c.bnez s1, 0x0ffc", InsnId::Bne, -4, UINT32_MAX);
    checkAsm2("beqz s0, 0x1004", InsnId::Beq, 4, UINT32_MAX);   // alias
    checkAsm2("bnez s1, 0x0ffc", InsnId::Bne, -4, UINT32_MAX);  // alias
    checkAsm2("c.jr t0", InsnId::Jalr, 0, 0);
    checkAsm2("c.jalr t0", InsnId::Jalr, 0, rv::RA);
    checkAsm2("c.mv a0, a1", InsnId::Add, 0, rv::A0);
    checkAsm2("c.add a0, a1", InsnId::Add, 0, rv::A0);
    checkAsm2("c.ebreak", InsnId::Ebreak, INT32_MIN, UINT32_MAX);
    checkAsm2("c.lwsp a0, 8", InsnId::Lw, 8, rv::A0);
    checkAsm2("c.swsp a0, 8", InsnId::Sw, 8, UINT32_MAX);
    checkAsm2("c.lwsp a0, 8(sp)", InsnId::Lw, 8, rv::A0);  // mem form

    // RVC at a 2-mod-4 pc is legal (compressed alignment).
    {
        auto b = assembleInsn("c.addi a0, 1", 0x1002);
        CHECK(b && b->size() == 2);
    }

    // ---- immediates at boundaries ----
    checkAsm4("addi a0, a1, 2047", InsnId::Addi, rv::A0, rv::A1,
              UINT32_MAX, 2047);
    checkAsm4("addi a0, a1, -2048", InsnId::Addi, rv::A0, rv::A1,
              UINT32_MAX, -2048);
    checkAsmFail("addi a0, a1, 2048");
    checkAsmFail("addi a0, a1, -2049");
    checkAsm4("slli a0, a1, 31", InsnId::Slli, rv::A0, rv::A1, UINT32_MAX,
              31);
    checkAsmFail("slli a0, a1, 32");
    // Field-form operand: 0x80000 is imm20 = -524288 -> loads -0x80000000.
    checkAsm4("lui a0, -524288", InsnId::Lui, rv::A0, UINT32_MAX,
              UINT32_MAX, -0x80000000);
    // 0x100000 is the shifted form of field 0x100 -> loads 0x100000.
    checkAsm4("lui a0, 0x100000", InsnId::Lui, rv::A0, UINT32_MAX,
              UINT32_MAX, 0x100000);
    checkAsmFail("lui a0, 0x80001000");  // shifted field overflows imm20
    checkAsm4("beq a0, a1, 0x1ffc", InsnId::Beq, UINT32_MAX, rv::A0,
              rv::A1, 0xffc);
    checkAsmFail("beq a0, a1, 0x1001");  // odd target offset
    checkAsmFail("beq a0, a1, 0x5000");  // beyond +-4094
    checkAsm4("jal ra, 0x100000", InsnId::Jal, rv::RA, UINT32_MAX,
              UINT32_MAX, 0xff000);
    checkAsmFail("jal ra, 0x1ffffe");    // beyond +-1MiB

    // ---- register aliases / numeric forms ----
    checkAsm4("add x5, x6, x7", InsnId::Add, rv::T0, rv::T1, rv::T2, 0);
    checkAsm4("add zero, ra, sp", InsnId::Add, rv::X0, rv::RA, rv::SP, 0);
    checkAsm4("ADD A0, A1, A2", InsnId::Add, rv::A0, rv::A1, rv::A2, 0);

    // ---- error cases ----
    checkAsmFail("frob a0, a1");
    checkAsmFail("add a0, a1");          // too few operands
    checkAsmFail("add a0, a1, a2, a3");  // too many
    checkAsmFail("lw a0, 4(bogus)");
    checkAsmFail("lw a0, 4(sp");         // malformed mem operand
    checkAsmFail("c.addi4spn a0, 3");    // not mult of 4
    checkAsmFail("c.addi4spn t0, 16");   // rd' must be x8-x15 -> t0 ok? t0=x5 no
    checkAsmFail("c.lw a0, 4(t0)");      // base must be x8-x15
    checkAsmFail("c.li zero, 1");        // rd x0 reserved
    checkAsmFail("c.jalr zero");         // rs1 x0 reserved
    checkAsmFail("csrrw a0, nosuchcsr, t0");
    checkAsmFail("addi a0, a1, 1", 0x1002);  // 4-byte insn at 2-mod-4 pc
    checkAsmFail("");

    // ---- assembleBlock: multi-line, sequential pc, comments ----
    {
        auto bytes = assembleBlock(
            "nop; addi a0, zero, 1 # set a0\nlw a0, 0(sp)\n"
            "beq a0, zero, 0x1010",
            P);
        CHECK(bytes && bytes->size() == 16);
        if (bytes) {
            // Fourth insn at pc=0x100c branches to 0x1010 -> imm 4.
            const uint32_t w3 = static_cast<uint32_t>((*bytes)[12]) |
                                (static_cast<uint32_t>((*bytes)[13]) << 8) |
                                (static_cast<uint32_t>((*bytes)[14]) << 16) |
                                (static_cast<uint32_t>((*bytes)[15]) << 24);
            Insn in;
            CHECK(decodeInsn(P + 12, w3, in));
            CHECK(in.id == InsnId::Beq && in.imm == 4);
        }
        // Line-numbered error reporting.
        auto bad = assembleBlock("nop\nnop\nfrob x, y", P);
        CHECK(!bad);
        if (!bad) CHECK(bad.error.find("line 3") != std::string::npos);
        auto bad2 = assembleBlock("addi a0, a1, 9999", P);
        CHECK(!bad2);
    }

    // ---- assembleHexPatch ----
    {
        auto h1 = assembleHexPatch("DE AD BE EF");
        CHECK(h1 && h1->size() == 4 && (*h1)[0] == 0xde &&
              (*h1)[1] == 0xad && (*h1)[2] == 0xbe && (*h1)[3] == 0xef);
        auto h2 = assembleHexPatch("0xdeadbeef");
        CHECK(h2 && h2->size() == 4 && (*h2)[0] == 0xde);
        auto h3 = assembleHexPatch("0xDE 0xAD 0xBE 0xEF");
        CHECK(h3 && h3->size() == 4);
        auto h4 = assembleHexPatch("deadbeef");
        CHECK(h4 && h4->size() == 4);
        CHECK(!assembleHexPatch("abc"));       // odd digits
        CHECK(!assembleHexPatch("zz"));        // bad chars
        CHECK(!assembleHexPatch(""));          // empty
        CHECK(!assembleHexPatch("   "));       // whitespace only
    }

    // ---- disasmText spot round-trip ----
    {
        auto b = assembleInsn("add a0, a1, a2", P);
        CHECK(b && b->size() == 4);
        if (b) {
            const uint32_t w = static_cast<uint32_t>((*b)[0]) |
                               (static_cast<uint32_t>((*b)[1]) << 8) |
                               (static_cast<uint32_t>((*b)[2]) << 16) |
                               (static_cast<uint32_t>((*b)[3]) << 24);
            Insn in;
            CHECK(decodeInsn(P, w, in));
            CHECK(disasmText(in) == "add a0, a1, a2");
        }
    }
}

void testDeobfuscateControlFlow() {
    // deobfuscateControlFlow: trampoline collapse, edge-fact conditional
    // folds (Z3), and constant-state dispatcher collapse.
    const auto retBlock = [](int id, dc::Addr start) {
        dc::BasicBlock b;
        b.id = id;
        b.start = start;
        b.end = start + 4;
        b.term.kind = dc::TermKind::Return;
        b.succ = {};
        return b;
    };

    // ---- Pass 1: empty Jump-only trampoline collapse ----
    {
        dc::Function fn;
        fn.name = "t";
        fn.address = 0x1000;
        fn.entry = 0;
        dc::BasicBlock b0, b1;
        b0.id = 0; b0.start = 0x1000; b0.end = 0x1004;
        b0.term.kind = dc::TermKind::Jump; b0.term.target = 0x2000;
        b0.succ = {1};
        b1.id = 1; b1.start = 0x2000; b1.end = 0x2004;
        b1.term.kind = dc::TermKind::Jump; b1.term.target = 0x3000;
        b1.succ = {2};
        fn.blocks = {b0, b1, retBlock(2, 0x3000)};
        dc::deobfuscateControlFlow(fn);
        // The dead-end trampoline block is deleted outright: the edge
        // jumps straight to the final target and block ids are compacted.
        CHECK(fn.blocks.size() == 2);
        CHECK(fn.blocks[0].term.kind == dc::TermKind::Jump);
        CHECK(fn.blocks[0].term.target == 0x3000);
        CHECK(fn.blocks[0].succ == std::vector<int>{1});
        CHECK(fn.blocks[1].start == 0x3000);
        CHECK(fn.blocks[1].id == 1);
    }
    // A SHARED trampoline (two predecessors) must NOT be collapsed: it is
    // not bogus, and deleting it would break the other edge.
    {
        dc::Function fn;
        fn.name = "ts2";
        fn.address = 0x1000;
        fn.entry = 0;
        dc::BasicBlock b0, b5, b1;
        b0.id = 0; b0.start = 0x1000; b0.end = 0x1004;
        b0.term.kind = dc::TermKind::Jump; b0.term.target = 0x2000;
        b0.succ = {1};
        b5.id = 3; b5.start = 0x5000; b5.end = 0x5004;
        b5.term.kind = dc::TermKind::Jump; b5.term.target = 0x2000;
        b5.succ = {1};
        b1.id = 1; b1.start = 0x2000; b1.end = 0x2004;
        b1.term.kind = dc::TermKind::Jump; b1.term.target = 0x3000;
        b1.succ = {2};
        fn.blocks = {b0, b1, retBlock(2, 0x3000), b5};
        dc::deobfuscateControlFlow(fn);
        CHECK(fn.blocks.size() == 4);
        CHECK(fn.blocks[0].term.target == 0x2000);
    }
    // Trampoline self-cycle must not be rewritten into anything odd.
    {
        dc::Function fn;
        fn.name = "tc";
        fn.address = 0x1000;
        fn.entry = 0;
        dc::BasicBlock b0, b1;
        b0.id = 0; b0.start = 0x1000; b0.end = 0x1004;
        b0.term.kind = dc::TermKind::Jump; b0.term.target = 0x2000;
        b0.succ = {1};
        b1.id = 1; b1.start = 0x2000; b1.end = 0x2004;
        b1.term.kind = dc::TermKind::Jump; b1.term.target = 0x2000;
        b1.succ = {1};
        fn.blocks = {b0, b1};
        dc::deobfuscateControlFlow(fn);
        CHECK(fn.blocks[0].term.target == 0x2000);
    }
    // A trampoline with statements is NOT collapsed through.
    {
        dc::Function fn;
        fn.name = "ts";
        fn.address = 0x1000;
        fn.entry = 0;
        dc::BasicBlock b0, b1;
        b0.id = 0; b0.start = 0x1000; b0.end = 0x1004;
        b0.term.kind = dc::TermKind::Jump; b0.term.target = 0x2000;
        b0.succ = {1};
        b1.id = 1; b1.start = 0x2000; b1.end = 0x2004;
        b1.stmts.push_back(dc::Stmt::makeAssign(
            dc::rv::A0, dc::Expr::makeImm(7)));
        b1.term.kind = dc::TermKind::Jump; b1.term.target = 0x3000;
        b1.succ = {2};
        fn.blocks = {b0, b1, retBlock(2, 0x3000)};
        dc::deobfuscateControlFlow(fn);
        CHECK(fn.blocks[0].term.target == 0x2000);
    }

    // ---- Pass 2: edge-fact conditional fold ----
    const dc::ExprPtr x = dc::Expr::makeReg(dc::rv::A0);
    const auto eq5 = [&]() {
        return dc::Expr::makeBin(dc::BinOp::Eq, x, dc::Expr::makeImm(5));
    };
    // Diamond: b0 CondJumps (a0==5) to b1(taken)/b2(fall); b1 is a
    // single-predecessor CondJump on the SAME condition -> on the taken
    // edge f2 is provably true -> folds to its taken arm.
    {
        dc::Function fn;
        fn.name = "ef";
        fn.address = 0x1000;
        fn.entry = 0;
        dc::BasicBlock b0;
        b0.id = 0; b0.start = 0x1000; b0.end = 0x1004;
        b0.term.kind = dc::TermKind::CondJump;
        b0.term.target = 0x2000; b0.term.fallthrough = 0x3000;
        b0.term.cond = eq5();
        b0.succ = {1, 2};
        dc::BasicBlock b1;
        b1.id = 1; b1.start = 0x2000; b1.end = 0x2004;
        b1.term.kind = dc::TermKind::CondJump;
        b1.term.target = 0x4000; b1.term.fallthrough = 0x5000;
        b1.term.cond = eq5();
        b1.succ = {3, 4};
        fn.blocks = {b0, b1, retBlock(2, 0x3000), retBlock(3, 0x4000),
                     retBlock(4, 0x5000)};
        dc::deobfuscateControlFlow(fn);
        // Pass 2 folds b1 to its taken arm; the final trampoline sweep
        // then sees b1 is an empty sole-predecessor Jump block and
        // deletes it, retargeting b0's taken edge straight to 0x4000.
        CHECK(fn.blocks.size() == 4);
        for (const auto& b : fn.blocks) CHECK(b.start != 0x2000);
        CHECK(fn.blocks[0].term.kind == dc::TermKind::CondJump);
        CHECK(fn.blocks[0].term.target == 0x4000);
        CHECK(fn.blocks[0].term.fallthrough == 0x3000);
        CHECK(fn.blocks[0].term.cond != nullptr);
    }
    // Same proof, but b1 has a statement: the fold still happens and the
    // (now non-trampoline) block survives as a plain Jump.
    {
        dc::Function fn;
        fn.name = "ef1s";
        fn.address = 0x1000;
        fn.entry = 0;
        dc::BasicBlock b0;
        b0.id = 0; b0.start = 0x1000; b0.end = 0x1004;
        b0.term.kind = dc::TermKind::CondJump;
        b0.term.target = 0x2000; b0.term.fallthrough = 0x3000;
        b0.term.cond = eq5();
        b0.succ = {1, 2};
        dc::BasicBlock b1;
        b1.id = 1; b1.start = 0x2000; b1.end = 0x2004;
        b1.stmts.push_back(dc::Stmt::makeAssign(
            dc::rv::A1, dc::Expr::makeImm(1)));  // unrelated to cond (a0)
        b1.term.kind = dc::TermKind::CondJump;
        b1.term.target = 0x4000; b1.term.fallthrough = 0x5000;
        b1.term.cond = eq5();
        b1.succ = {3, 4};
        fn.blocks = {b0, b1, retBlock(2, 0x3000), retBlock(3, 0x4000),
                     retBlock(4, 0x5000)};
        dc::deobfuscateControlFlow(fn);
        CHECK(fn.blocks.size() == 5);
        CHECK(fn.blocks[1].term.kind == dc::TermKind::Jump);
        CHECK(fn.blocks[1].term.target == 0x4000);
        CHECK(!fn.blocks[1].term.cond);
        CHECK(fn.blocks[1].succ == std::vector<int>{3});
        CHECK(fn.blocks[1].stmts.size() == 1);
    }
    // Fallthrough-edge fact: b1 reached when a0!=5; its condition
    // (a0==5) is provably FALSE there -> folds to its fallthrough arm.
    {
        dc::Function fn;
        fn.name = "ef2";
        fn.address = 0x1000;
        fn.entry = 0;
        dc::BasicBlock b0;
        b0.id = 0; b0.start = 0x1000; b0.end = 0x1004;
        b0.term.kind = dc::TermKind::CondJump;
        b0.term.target = 0x3000; b0.term.fallthrough = 0x2000;
        b0.term.cond = eq5();
        b0.succ = {2, 1};
        dc::BasicBlock b1;
        b1.id = 1; b1.start = 0x2000; b1.end = 0x2004;
        b1.term.kind = dc::TermKind::CondJump;
        b1.term.target = 0x4000; b1.term.fallthrough = 0x5000;
        b1.term.cond = eq5();
        b1.succ = {3, 4};
        fn.blocks = {b0, b1, retBlock(2, 0x3000), retBlock(3, 0x4000),
                     retBlock(4, 0x5000)};
        dc::deobfuscateControlFlow(fn);
        // Fold to fallthrough arm, then the empty sole-pred block is
        // deleted and b0's fallthrough edge retargets to 0x5000.
        CHECK(fn.blocks.size() == 4);
        for (const auto& b : fn.blocks) CHECK(b.start != 0x2000);
        CHECK(fn.blocks[0].term.kind == dc::TermKind::CondJump);
        CHECK(fn.blocks[0].term.target == 0x3000);
        CHECK(fn.blocks[0].term.fallthrough == 0x5000);
    }
    // Genuinely-conditional successor survives: cond on an unrelated reg.
    {
        dc::Function fn;
        fn.name = "es";
        fn.address = 0x1000;
        fn.entry = 0;
        dc::BasicBlock b0;
        b0.id = 0; b0.start = 0x1000; b0.end = 0x1004;
        b0.term.kind = dc::TermKind::CondJump;
        b0.term.target = 0x2000; b0.term.fallthrough = 0x3000;
        b0.term.cond = eq5();
        b0.succ = {1, 2};
        dc::BasicBlock b1;
        b1.id = 1; b1.start = 0x2000; b1.end = 0x2004;
        const dc::ExprPtr y = dc::Expr::makeReg(dc::rv::A1);
        b1.term.kind = dc::TermKind::CondJump;
        b1.term.target = 0x4000; b1.term.fallthrough = 0x5000;
        b1.term.cond = dc::Expr::makeBin(dc::BinOp::Eq, y,
                                       dc::Expr::makeImm(7));
        b1.succ = {3, 4};
        fn.blocks = {b0, b1, retBlock(2, 0x3000), retBlock(3, 0x4000),
                     retBlock(4, 0x5000)};
        dc::deobfuscateControlFlow(fn);
        CHECK(fn.blocks[1].term.kind == dc::TermKind::CondJump);
        CHECK(fn.blocks[1].term.cond != nullptr);
    }
    // Second predecessor -> the edge fact does not hold on every path.
    {
        dc::Function fn;
        fn.name = "em";
        fn.address = 0x1000;
        fn.entry = 0;
        dc::BasicBlock b0;
        b0.id = 0; b0.start = 0x1000; b0.end = 0x1004;
        b0.term.kind = dc::TermKind::CondJump;
        b0.term.target = 0x2000; b0.term.fallthrough = 0x3000;
        b0.term.cond = eq5();
        b0.succ = {1, 2};
        dc::BasicBlock b5;  // extra pred: unconditional jump to b1
        b5.id = 5; b5.start = 0x6000; b5.end = 0x6004;
        b5.term.kind = dc::TermKind::Jump; b5.term.target = 0x2000;
        b5.succ = {1};
        dc::BasicBlock b1;
        b1.id = 1; b1.start = 0x2000; b1.end = 0x2004;
        b1.term.kind = dc::TermKind::CondJump;
        b1.term.target = 0x4000; b1.term.fallthrough = 0x5000;
        b1.term.cond = eq5();
        b1.succ = {3, 4};
        fn.blocks = {b0, b1, retBlock(2, 0x3000), retBlock(3, 0x4000),
                     retBlock(4, 0x5000), b5};
        dc::deobfuscateControlFlow(fn);
        CHECK(fn.blocks[1].term.kind == dc::TermKind::CondJump);
        CHECK(fn.blocks[1].term.cond != nullptr);
    }
    // Successor body clobbers the condition's register -> no fold (the
    // shared solver variable would equate two different runtime values).
    {
        dc::Function fn;
        fn.name = "ec";
        fn.address = 0x1000;
        fn.entry = 0;
        dc::BasicBlock b0;
        b0.id = 0; b0.start = 0x1000; b0.end = 0x1004;
        b0.term.kind = dc::TermKind::CondJump;
        b0.term.target = 0x2000; b0.term.fallthrough = 0x3000;
        b0.term.cond = eq5();
        b0.succ = {1, 2};
        dc::BasicBlock b1;
        b1.id = 1; b1.start = 0x2000; b1.end = 0x2004;
        b1.stmts.push_back(dc::Stmt::makeAssign(
            dc::rv::A0, dc::Expr::makeImm(9)));
        b1.term.kind = dc::TermKind::CondJump;
        b1.term.target = 0x4000; b1.term.fallthrough = 0x5000;
        b1.term.cond = eq5();
        b1.succ = {3, 4};
        fn.blocks = {b0, b1, retBlock(2, 0x3000), retBlock(3, 0x4000),
                     retBlock(4, 0x5000)};
        dc::deobfuscateControlFlow(fn);
        CHECK(fn.blocks[1].term.kind == dc::TermKind::CondJump);
        CHECK(fn.blocks[1].term.cond != nullptr);
    }

    // ---- Pass 3: constant-state dispatcher collapse ----
    // b0 assigns s0=2 and jumps to dispatcher b1 (isSwitch on Reg(s0));
    // b5 assigns s0=a0 (unknown) and also jumps to b1. Only b0's edge
    // resolves, to case 2's target.
    {
        dc::Function fn;
        fn.name = "dp";
        fn.address = 0x1000;
        fn.entry = 0;
        dc::BasicBlock b0;
        b0.id = 0; b0.start = 0x1000; b0.end = 0x1004;
        b0.stmts.push_back(dc::Stmt::makeAssign(
            dc::rv::S0, dc::Expr::makeImm(2)));
        b0.term.kind = dc::TermKind::Jump; b0.term.target = 0x2000;
        b0.succ = {1};
        dc::BasicBlock b1;  // dispatcher: empty body, switch on s0
        b1.id = 1; b1.start = 0x2000; b1.end = 0x2004;
        b1.term.kind = dc::TermKind::IndirectJump;
        b1.term.isSwitch = true;
        b1.term.switchIndex = dc::Expr::makeReg(dc::rv::S0);
        b1.term.switchCases = {{0, 0x3000}, {1, 0x4000}, {2, 0x5000}};
        b1.term.switchDefault = 0x6000;
        b1.succ = {};
        dc::BasicBlock b5;  // unresolved pred: s0 = a0
        b5.id = 5; b5.start = 0x7000; b5.end = 0x7004;
        b5.stmts.push_back(dc::Stmt::makeAssign(
            dc::rv::S0, dc::Expr::makeReg(dc::rv::A0)));
        b5.term.kind = dc::TermKind::Jump; b5.term.target = 0x2000;
        b5.succ = {1};
        fn.blocks = {b0, b1, retBlock(2, 0x3000), retBlock(3, 0x4000),
                     retBlock(4, 0x5000), retBlock(6, 0x6000), b5};
        dc::deobfuscateControlFlow(fn);
        CHECK(fn.blocks[0].term.kind == dc::TermKind::Jump);
        CHECK(fn.blocks[0].term.target == 0x5000);  // case 2
        CHECK(fn.blocks[0].succ == std::vector<int>{4});
        // The non-constant predecessor keeps the dispatcher edge.
        CHECK(fn.blocks[6].term.target == 0x2000);
        CHECK(fn.blocks[6].succ == std::vector<int>{1});
        // Dispatcher itself is untouched.
        CHECK(fn.blocks[1].term.kind == dc::TermKind::IndirectJump);
        CHECK(fn.blocks[1].term.isSwitch);
    }
    // Dispatcher whose body redefines the index register non-constantly
    // is never bypassed: the dispatch value is not a provable Imm.
    // (A body that does NOT touch s0 IS now bypassed — see
    // testDeobfuscateControlFlowRecovery.)
    {
        dc::Function fn;
        fn.name = "dp2";
        fn.address = 0x1000;
        fn.entry = 0;
        dc::BasicBlock b0;
        b0.id = 0; b0.start = 0x1000; b0.end = 0x1004;
        b0.stmts.push_back(dc::Stmt::makeAssign(
            dc::rv::S0, dc::Expr::makeImm(0)));
        b0.term.kind = dc::TermKind::Jump; b0.term.target = 0x2000;
        b0.succ = {1};
        dc::BasicBlock b1;
        b1.id = 1; b1.start = 0x2000; b1.end = 0x2004;
        b1.stmts.push_back(dc::Stmt::makeAssign(
            dc::rv::S0, dc::Expr::makeReg(dc::rv::A0)));  // s0 = a0: unknown
        b1.term.kind = dc::TermKind::IndirectJump;
        b1.term.isSwitch = true;
        b1.term.switchIndex = dc::Expr::makeReg(dc::rv::S0);
        b1.term.switchCases = {{0, 0x3000}};
        b1.term.switchDefault = 0x4000;
        b1.succ = {};
        fn.blocks = {b0, b1, retBlock(2, 0x3000), retBlock(3, 0x4000)};
        dc::deobfuscateControlFlow(fn);
        CHECK(fn.blocks[0].term.target == 0x2000);
        CHECK(fn.blocks[0].succ == std::vector<int>{1});
    }
}

void testDeobfuscateControlFlowRecovery() {
    // Recovery extension of resolveConstantDispatch: non-empty dispatcher
    // bodies (statement copying), switch-source predecessors, and
    // orphaned-dispatcher deletion for flattened state machines.
    const auto retBlock = [](int id, dc::Addr start) {
        dc::BasicBlock b;
        b.id = id;
        b.start = start;
        b.end = start + 4;
        b.term.kind = dc::TermKind::Return;
        b.succ = {};
        return b;
    };
    const auto immAssign = [](uint32_t r, int64_t v) {
        return dc::Stmt::makeAssign(r, dc::Expr::makeImm(v));
    };
    const auto jumpTo = [](dc::Addr target) {
        dc::Terminator t;
        t.kind = dc::TermKind::Jump;
        t.target = target;
        return t;
    };
    const auto swTerm = [](uint32_t r,
                           std::vector<std::pair<int64_t, dc::Addr>> cases,
                           dc::Addr dflt) {
        dc::Terminator t;
        t.kind = dc::TermKind::IndirectJump;
        t.isSwitch = true;
        t.switchIndex = dc::Expr::makeReg(r);
        t.switchCases = std::move(cases);
        t.switchDefault = dflt;
        return t;
    };
    const auto findStart = [](const dc::Function& fn, dc::Addr start)
        -> const dc::BasicBlock* {
        for (const auto& b : fn.blocks)
            if (b.start == start) return &b;
        return nullptr;
    };

    // ---- 2-state flattened loop recovers to direct edges ----
    // entry: s0=0 -> d; arm0(s0=1)->d; arm1(s0=0)->d; default -> ret.
    // Every incoming edge resolves, so the dispatcher is deleted and the
    // arms jump straight to each other.
    {
        dc::Function fn;
        fn.name = "rec2";
        fn.address = 0x1000;
        fn.entry = 0;
        dc::BasicBlock e, d, a0, a1;
        e.id = 0; e.start = 0x1000; e.end = 0x1004;
        e.stmts = {immAssign(dc::rv::S0, 0)};
        e.term = jumpTo(0x2000);
        e.succ = {1};
        d.id = 1; d.start = 0x2000; d.end = 0x2004;
        d.term = swTerm(dc::rv::S0, {{0, 0x3000}, {1, 0x4000}}, 0x5000);
        d.succ = {};
        a0.id = 2; a0.start = 0x3000; a0.end = 0x3004;
        a0.stmts = {immAssign(dc::rv::S0, 1)};
        a0.term = jumpTo(0x2000);
        a0.succ = {1};
        a1.id = 3; a1.start = 0x4000; a1.end = 0x4004;
        a1.stmts = {immAssign(dc::rv::S0, 0)};
        a1.term = jumpTo(0x2000);
        a1.succ = {1};
        fn.blocks = {e, d, a0, a1, retBlock(4, 0x5000)};
        dc::deobfuscateControlFlow(fn);
        CHECK(fn.blocks.size() == 4);
        CHECK(findStart(fn, 0x2000) == nullptr);  // dispatcher deleted
        const dc::BasicBlock* eb = findStart(fn, 0x1000);
        const dc::BasicBlock* p0 = findStart(fn, 0x3000);
        const dc::BasicBlock* p1 = findStart(fn, 0x4000);
        CHECK(eb && eb->term.kind == dc::TermKind::Jump &&
              eb->term.target == 0x3000);
        CHECK(p0 && p0->term.kind == dc::TermKind::Jump &&
              p0->term.target == 0x4000);
        CHECK(p1 && p1->term.kind == dc::TermKind::Jump &&
              p1->term.target == 0x3000);
    }

    // ---- 3-state chain recovering through the default target ----
    // s0: 0->A, 1->B, 2->C; C sets s0=9 -> default D (return).
    {
        dc::Function fn;
        fn.name = "rec3";
        fn.address = 0x1000;
        fn.entry = 0;
        dc::BasicBlock e, d, a, b, c;
        e.id = 0; e.start = 0x1000; e.end = 0x1004;
        e.stmts = {immAssign(dc::rv::S0, 0)};
        e.term = jumpTo(0x2000);
        e.succ = {1};
        d.id = 1; d.start = 0x2000; d.end = 0x2004;
        d.term = swTerm(dc::rv::S0,
                        {{0, 0x3000}, {1, 0x4000}, {2, 0x5000}}, 0x6000);
        d.succ = {};
        a.id = 2; a.start = 0x3000; a.end = 0x3004;
        a.stmts = {immAssign(dc::rv::S0, 1)};
        a.term = jumpTo(0x2000); a.succ = {1};
        b.id = 3; b.start = 0x4000; b.end = 0x4004;
        b.stmts = {immAssign(dc::rv::S0, 2)};
        b.term = jumpTo(0x2000); b.succ = {1};
        c.id = 4; c.start = 0x5000; c.end = 0x5004;
        c.stmts = {immAssign(dc::rv::S0, 9)};
        c.term = jumpTo(0x2000); c.succ = {1};
        fn.blocks = {e, d, a, b, c, retBlock(5, 0x6000)};
        dc::deobfuscateControlFlow(fn);
        CHECK(fn.blocks.size() == 5);
        CHECK(findStart(fn, 0x2000) == nullptr);
        const dc::BasicBlock* eb = findStart(fn, 0x1000);
        const dc::BasicBlock* pb = findStart(fn, 0x3000);
        const dc::BasicBlock* pc = findStart(fn, 0x4000);
        const dc::BasicBlock* qc = findStart(fn, 0x5000);
        CHECK(eb && eb->term.target == 0x3000);
        CHECK(pb && pb->term.target == 0x4000);
        CHECK(pc && pc->term.target == 0x5000);
        CHECK(qc && qc->term.kind == dc::TermKind::Jump &&
              qc->term.target == 0x6000);  // resolved via switchDefault
    }

    // ---- non-constant state: nothing resolves, dispatcher intact ----
    {
        dc::Function fn;
        fn.name = "recNC";
        fn.address = 0x1000;
        fn.entry = 0;
        dc::BasicBlock e, d;
        e.id = 0; e.start = 0x1000; e.end = 0x1004;
        e.stmts = {dc::Stmt::makeAssign(dc::rv::S0,
                                        dc::Expr::makeReg(dc::rv::A0))};
        e.term = jumpTo(0x2000);
        e.succ = {1};
        d.id = 1; d.start = 0x2000; d.end = 0x2004;
        d.term = swTerm(dc::rv::S0, {{0, 0x3000}}, 0x4000);
        d.succ = {};
        fn.blocks = {e, d, retBlock(2, 0x3000), retBlock(3, 0x4000)};
        dc::deobfuscateControlFlow(fn);
        CHECK(fn.blocks.size() == 4);
        const dc::BasicBlock* db = findStart(fn, 0x2000);
        CHECK(db && db->term.kind == dc::TermKind::IndirectJump &&
              db->term.isSwitch);
        const dc::BasicBlock* eb = findStart(fn, 0x1000);
        CHECK(eb && eb->term.target == 0x2000);
    }

    // ---- mixed constant/non-constant preds: per-edge fallback ----
    // The constant edge bypasses; the non-constant one keeps the
    // dispatcher, which therefore survives.
    {
        dc::Function fn;
        fn.name = "recMix";
        fn.address = 0x1000;
        fn.entry = 0;
        dc::BasicBlock e, d, bad;
        e.id = 0; e.start = 0x1000; e.end = 0x1004;
        e.stmts = {immAssign(dc::rv::S0, 0)};
        e.term = jumpTo(0x2000);
        e.succ = {1};
        d.id = 1; d.start = 0x2000; d.end = 0x2004;
        d.term = swTerm(dc::rv::S0, {{0, 0x3000}, {1, 0x4000}}, 0x5000);
        d.succ = {};
        bad.id = 5; bad.start = 0x7000; bad.end = 0x7004;
        bad.stmts = {dc::Stmt::makeAssign(dc::rv::S0,
                                          dc::Expr::makeReg(dc::rv::A0))};
        bad.term = jumpTo(0x2000);
        bad.succ = {1};
        fn.blocks = {e, d, retBlock(2, 0x3000), retBlock(3, 0x4000),
                     retBlock(4, 0x5000), bad};
        dc::deobfuscateControlFlow(fn);
        CHECK(fn.blocks.size() == 6);
        const dc::BasicBlock* eb = findStart(fn, 0x1000);
        CHECK(eb && eb->term.target == 0x3000);   // case 0, bypassed
        const dc::BasicBlock* bb = findStart(fn, 0x7000);
        CHECK(bb && bb->term.target == 0x2000);   // keeps dispatcher
        const dc::BasicBlock* db = findStart(fn, 0x2000);
        CHECK(db && db->term.kind == dc::TermKind::IndirectJump);
    }

    // ---- non-empty dispatcher body (does not define r) recovers ----
    // Body `a1 = 7` is copied into each fully-dispatching predecessor;
    // the state value still comes from the predecessor's last def.
    {
        dc::Function fn;
        fn.name = "recBody";
        fn.address = 0x1000;
        fn.entry = 0;
        dc::BasicBlock e, d, p0, p1;
        e.id = 0; e.start = 0x1000; e.end = 0x1004;
        e.stmts = {immAssign(dc::rv::S0, 0)};
        e.term = jumpTo(0x2000);
        e.succ = {1};
        d.id = 1; d.start = 0x2000; d.end = 0x2004;
        d.stmts = {immAssign(dc::rv::A1, 7)};  // body, no s0 def
        d.term = swTerm(dc::rv::S0, {{0, 0x3000}, {1, 0x4000}}, 0x5000);
        d.succ = {};
        p0.id = 2; p0.start = 0x3000; p0.end = 0x3004;
        p0.stmts = {immAssign(dc::rv::S0, 1)};
        p0.term = jumpTo(0x2000); p0.succ = {1};
        p1.id = 3; p1.start = 0x4000; p1.end = 0x4004;
        p1.stmts = {immAssign(dc::rv::S0, 0)};
        p1.term = jumpTo(0x2000); p1.succ = {1};
        fn.blocks = {e, d, p0, p1, retBlock(4, 0x5000)};
        dc::deobfuscateControlFlow(fn);
        CHECK(fn.blocks.size() == 4);
        CHECK(findStart(fn, 0x2000) == nullptr);
        const dc::BasicBlock* eb = findStart(fn, 0x1000);
        const dc::BasicBlock* q0 = findStart(fn, 0x3000);
        const dc::BasicBlock* q1 = findStart(fn, 0x4000);
        // The dispatcher body was copied into each predecessor.
        CHECK(eb && eb->stmts.size() == 2 &&
              eb->stmts[1].dst == dc::rv::A1);
        CHECK(q0 && q0->stmts.size() == 2 &&
              q0->stmts[1].dst == dc::rv::A1);
        CHECK(q1 && q1->stmts.size() == 2 &&
              q1->stmts[1].dst == dc::rv::A1);
        CHECK(eb && eb->term.target == 0x3000);
        CHECK(q0 && q0->term.target == 0x4000);
        CHECK(q1 && q1->term.target == 0x3000);
    }

    // ---- non-empty body + partial-edge CondJump pred: NOT bypassed ----
    // Only one of the CondJump's edges reaches the dispatcher, so copying
    // the body would wrongly execute it on the other path — the edge
    // keeps going through the dispatcher.
    {
        dc::Function fn;
        fn.name = "recPartial";
        fn.address = 0x1000;
        fn.entry = 0;
        dc::BasicBlock e, d, j;
        e.id = 0; e.start = 0x1000; e.end = 0x1004;
        e.stmts = {immAssign(dc::rv::S0, 0)};
        e.term.kind = dc::TermKind::CondJump;
        e.term.target = 0x2000;      // taken -> dispatcher
        e.term.fallthrough = 0x6000; // fall -> return
        e.term.cond = dc::Expr::makeBin(dc::BinOp::Eq,
                                        dc::Expr::makeReg(dc::rv::A0),
                                        dc::Expr::makeImm(5));
        e.succ = {1, 5};
        d.id = 1; d.start = 0x2000; d.end = 0x2004;
        d.stmts = {immAssign(dc::rv::A1, 7)};
        d.term = swTerm(dc::rv::S0, {{0, 0x3000}}, 0x4000);
        d.succ = {};
        j.id = 2; j.start = 0x7000; j.end = 0x7004;
        j.stmts = {immAssign(dc::rv::S0, 0)};
        j.term = jumpTo(0x2000);
        j.succ = {1};
        fn.blocks = {e, d, j, retBlock(3, 0x3000), retBlock(4, 0x4000),
                     retBlock(5, 0x6000)};
        dc::deobfuscateControlFlow(fn);
        const dc::BasicBlock* eb = findStart(fn, 0x1000);
        CHECK(eb && eb->term.kind == dc::TermKind::CondJump &&
              eb->term.target == 0x2000);   // NOT retargeted
        CHECK(eb && eb->stmts.size() == 1);  // no body copy
        const dc::BasicBlock* jb = findStart(fn, 0x7000);
        CHECK(jb && jb->term.target == 0x3000);  // Jump pred resolved
        CHECK(jb && jb->stmts.size() == 2);      // copy appended
        const dc::BasicBlock* db = findStart(fn, 0x2000);
        CHECK(db && db->term.kind == dc::TermKind::IndirectJump);
    }

    // ---- same partial-edge pred with EMPTY body DOES retarget ----
    {
        dc::Function fn;
        fn.name = "recPartialE";
        fn.address = 0x1000;
        fn.entry = 0;
        dc::BasicBlock e, d;
        e.id = 0; e.start = 0x1000; e.end = 0x1004;
        e.stmts = {immAssign(dc::rv::S0, 0)};
        e.term.kind = dc::TermKind::CondJump;
        e.term.target = 0x2000;
        e.term.fallthrough = 0x4000;
        e.term.cond = dc::Expr::makeBin(dc::BinOp::Eq,
                                        dc::Expr::makeReg(dc::rv::A0),
                                        dc::Expr::makeImm(5));
        e.succ = {1, 3};
        d.id = 1; d.start = 0x2000; d.end = 0x2004;
        d.term = swTerm(dc::rv::S0, {{0, 0x3000}}, 0x5000);
        d.succ = {};
        fn.blocks = {e, d, retBlock(2, 0x3000), retBlock(3, 0x4000),
                     retBlock(4, 0x5000)};
        dc::deobfuscateControlFlow(fn);
        const dc::BasicBlock* eb = findStart(fn, 0x1000);
        CHECK(eb && eb->term.kind == dc::TermKind::CondJump &&
              eb->term.target == 0x3000);   // taken edge resolved
        CHECK(eb && eb->term.fallthrough == 0x4000);
        CHECK(findStart(fn, 0x2000) == nullptr);  // orphaned -> deleted
    }

    // ---- dispatcher body that DEFINES r: all edges resolve to it ----
    // d.stmts `s0 = 2` is the last def for every incoming edge.
    {
        dc::Function fn;
        fn.name = "recDefR";
        fn.address = 0x1000;
        fn.entry = 0;
        dc::BasicBlock e, d, p;
        e.id = 0; e.start = 0x1000; e.end = 0x1004;
        e.stmts = {immAssign(dc::rv::S0, 0)};
        e.term = jumpTo(0x2000); e.succ = {1};
        d.id = 1; d.start = 0x2000; d.end = 0x2004;
        d.stmts = {immAssign(dc::rv::S0, 2)};
        d.term = swTerm(dc::rv::S0, {{0, 0x3000}, {2, 0x4000}}, 0x5000);
        d.succ = {};
        p.id = 2; p.start = 0x6000; p.end = 0x6004;
        p.stmts = {immAssign(dc::rv::S0, 1)};
        p.term = jumpTo(0x2000); p.succ = {1};
        fn.blocks = {e, d, p, retBlock(3, 0x3000), retBlock(4, 0x4000),
                     retBlock(5, 0x5000)};
        dc::deobfuscateControlFlow(fn);
        CHECK(findStart(fn, 0x2000) == nullptr);
        const dc::BasicBlock* eb = findStart(fn, 0x1000);
        const dc::BasicBlock* pb = findStart(fn, 0x6000);
        // Both bypass to case 2 with the body's `s0 = 2` copy appended.
        CHECK(eb && eb->term.target == 0x4000 && eb->stmts.size() == 2);
        CHECK(pb && pb->term.target == 0x4000 && pb->stmts.size() == 2);
    }

    // ---- >64 distinct states: edges still collapse, no deletion ----
    {
        dc::Function fn;
        fn.name = "recMany";
        fn.address = 0x1000;
        fn.entry = 0;
        std::vector<dc::Stmt> noStmts;
        dc::BasicBlock d;
        d.id = 0; d.start = 0x2000; d.end = 0x2004;
        std::vector<std::pair<int64_t, dc::Addr>> cases;
        for (int i = 0; i < 65; ++i)
            cases.push_back({i, dc::Addr(0x4000 + i * 0x10)});
        d.term = swTerm(dc::rv::S0, cases, 0x5000);
        d.succ = {};
        fn.blocks.push_back(d);
        // 65 predecessors, each assigning a distinct state.
        for (int i = 0; i < 65; ++i) {
            dc::BasicBlock p;
            p.id = static_cast<int>(fn.blocks.size());
            p.start = dc::Addr(0x8000 + i * 0x100);
            p.end = p.start + 4;
            p.stmts = {immAssign(dc::rv::S0, i)};
            p.term = jumpTo(0x2000);
            p.succ = {0};
            fn.blocks.push_back(p);
        }
        for (int i = 0; i < 65; ++i)
            fn.blocks.push_back(retBlock(
                static_cast<int>(fn.blocks.size()),
                dc::Addr(0x4000 + i * 0x10)));
        fn.blocks.push_back(retBlock(
            static_cast<int>(fn.blocks.size()), 0x5000));
        fn.entry = 1;  // first predecessor block (index 1)
        dc::deobfuscateControlFlow(fn);
        // Every edge resolved per-edge, but 65 > kMaxDispatchStates so
        // the (now unreachable) dispatcher is NOT deleted.
        const dc::BasicBlock* db = findStart(fn, 0x2000);
        CHECK(db && db->term.kind == dc::TermKind::IndirectJump &&
              db->term.isSwitch);
        const dc::BasicBlock* p0 = findStart(fn, 0x8000);
        CHECK(p0 && p0->term.target == 0x4000);
        const dc::BasicBlock* p64 = findStart(fn, 0x8000 + 64 * 0x100);
        CHECK(p64 && p64->term.target == dc::Addr(0x4000 + 64 * 0x10));
    }

    // ---- 32-state machine: above the old 16-state cap, fully recovers ----
    // Same shape as recMany but within kMaxDispatchStates: every incoming
    // edge resolves, the dispatcher is provably unreachable, and it is
    // deleted — the flattened machine becomes a direct CFG.
    {
        dc::Function fn;
        fn.name = "rec32";
        fn.address = 0x1000;
        fn.entry = 0;
        dc::BasicBlock d;
        d.id = 0; d.start = 0x2000; d.end = 0x2004;
        std::vector<std::pair<int64_t, dc::Addr>> cases;
        for (int i = 0; i < 32; ++i)
            cases.push_back({i, dc::Addr(0x4000 + i * 0x10)});
        d.term = swTerm(dc::rv::S0, cases, 0x5000);
        d.succ = {};
        fn.blocks.push_back(d);
        for (int i = 0; i < 32; ++i) {
            dc::BasicBlock p;
            p.id = static_cast<int>(fn.blocks.size());
            p.start = dc::Addr(0x8000 + i * 0x100);
            p.end = p.start + 4;
            p.stmts = {immAssign(dc::rv::S0, i)};
            p.term = jumpTo(0x2000);
            p.succ = {0};
            fn.blocks.push_back(p);
        }
        for (int i = 0; i < 32; ++i)
            fn.blocks.push_back(retBlock(
                static_cast<int>(fn.blocks.size()),
                dc::Addr(0x4000 + i * 0x10)));
        fn.blocks.push_back(retBlock(
            static_cast<int>(fn.blocks.size()), 0x5000));
        fn.entry = 1;  // first predecessor block (index 1)
        dc::deobfuscateControlFlow(fn);
        // All 32 states resolved and the orphaned dispatcher deleted.
        CHECK(findStart(fn, 0x2000) == nullptr);
        const dc::BasicBlock* p0 = findStart(fn, 0x8000);
        const dc::BasicBlock* p17 = findStart(fn, 0x8000 + 17 * 0x100);
        const dc::BasicBlock* p31 = findStart(fn, 0x8000 + 31 * 0x100);
        CHECK(p0 && p0->term.kind == dc::TermKind::Jump &&
              p0->term.target == 0x4000);
        CHECK(p17 && p17->term.kind == dc::TermKind::Jump &&
              p17->term.target == dc::Addr(0x4000 + 17 * 0x10));
        CHECK(p31 && p31->term.kind == dc::TermKind::Jump &&
              p31->term.target == dc::Addr(0x4000 + 31 * 0x10));
    }

    // ---- masked index And(Reg(s0), 3): state resolves through mask ----
    // switchIndex = s0 & 3; a predecessor assigning s0=5 dispatches on
    // index 1. States {0,1,2} all resolve -> dispatcher deleted.
    {
        dc::Function fn;
        fn.name = "recMask";
        fn.address = 0x1000;
        fn.entry = 0;
        dc::BasicBlock e, d, p;
        e.id = 0; e.start = 0x1000; e.end = 0x1004;
        e.stmts = {immAssign(dc::rv::S0, 0)};
        e.term = jumpTo(0x2000); e.succ = {1};
        d.id = 1; d.start = 0x2000; d.end = 0x2004;
        d.term.kind = dc::TermKind::IndirectJump;
        d.term.isSwitch = true;
        d.term.switchIndex = dc::Expr::makeBin(
            dc::BinOp::And, dc::Expr::makeReg(dc::rv::S0),
            dc::Expr::makeImm(3));
        d.term.switchCases = {{0, 0x3000}, {1, 0x4000}};
        d.term.switchDefault = 0x5000;
        d.succ = {};
        p.id = 2; p.start = 0x6000; p.end = 0x6004;
        p.stmts = {immAssign(dc::rv::S0, 5)};  // 5 & 3 == 1
        p.term = jumpTo(0x2000); p.succ = {1};
        fn.blocks = {e, d, p, retBlock(3, 0x3000), retBlock(4, 0x4000),
                     retBlock(5, 0x5000)};
        dc::deobfuscateControlFlow(fn);
        CHECK(findStart(fn, 0x2000) == nullptr);
        const dc::BasicBlock* eb = findStart(fn, 0x1000);
        const dc::BasicBlock* pb = findStart(fn, 0x6000);
        CHECK(eb && eb->term.target == 0x3000);  // 0 & 3 -> case 0
        CHECK(pb && pb->term.target == 0x4000);  // 5 & 3 -> case 1
    }
}

void testFoldOpaquePredicatesSsa() {
    // Ssa leaves in foldOpaquePredicates: each version id lowers to a
    // distinct solver variable and a version is one immutable value, so
    // unconditional constant proofs are exact; the path-sensitive retry
    // keeps version identity consistent across guard and predicate.
    using namespace dc;
    const auto rv = rv32Arch();
    const auto makeFn = [](ExprPtr cond) {
        Function fn;
        fn.name = "f";
        fn.address = 0x1000;
        fn.entry = 0;
        BasicBlock head;
        head.id = 0;
        head.start = 0x1000;
        head.end = 0x1004;
        head.term.kind = TermKind::CondJump;
        head.term.target = 0x2000;
        head.term.fallthrough = 0x3000;
        head.term.cond = std::move(cond);
        head.succ = {1, 2};
        BasicBlock t, f;
        t.id = 1; t.start = 0x2000; t.end = 0x2004;
        t.term.kind = TermKind::Return;
        t.succ = {};
        f.id = 2; f.start = 0x3000; f.end = 0x3004;
        f.term.kind = TermKind::Return;
        f.succ = {};
        fn.blocks = {head, t, f};
        return fn;
    };
    // (x|y) - (x&y) == x^y is an exact BV identity for ANY leaves.
    const auto ident = [](ExprPtr x, ExprPtr y) {
        return Expr::makeBin(BinOp::Eq,
            Expr::makeBin(BinOp::Sub,
                Expr::makeBin(BinOp::Or, x, y),
                Expr::makeBin(BinOp::And, x, y)),
            Expr::makeBin(BinOp::Xor, x, y));
    };

    // Always-true over two Ssa versions -> taken edge.
    {
        auto fn = makeFn(ident(Expr::makeSsa(20), Expr::makeSsa(21)));
        foldOpaquePredicates(fn, rv);
        CHECK(fn.blocks[0].term.kind == TermKind::Jump);
        CHECK(fn.blocks[0].term.target == 0x2000);
        CHECK(!fn.blocks[0].term.cond);
        CHECK(fn.blocks[0].succ == std::vector<int>{1});
    }
    // Always-false: Ssa(22) != Ssa(22) is 0 on every input -> fallthrough.
    {
        auto fn = makeFn(Expr::makeBin(BinOp::Ne, Expr::makeSsa(22),
                                       Expr::makeSsa(22)));
        foldOpaquePredicates(fn, rv);
        CHECK(fn.blocks[0].term.kind == TermKind::Jump);
        CHECK(fn.blocks[0].term.target == 0x3000);
        CHECK(!fn.blocks[0].term.cond);
        CHECK(fn.blocks[0].succ == std::vector<int>{2});
    }
    // Genuinely conditional Ssa condition survives: v20 != 0 has models
    // on both sides -> untouched.
    {
        auto fn = makeFn(Expr::makeBin(BinOp::Ne, Expr::makeSsa(20),
                                       Expr::makeImm(0)));
        foldOpaquePredicates(fn, rv);
        CHECK(fn.blocks[0].term.kind == TermKind::CondJump);
        CHECK(fn.blocks[0].term.cond != nullptr);
    }

    // Path-sensitive retry with Ssa leaves: same guard->inner CFG shape
    // as testFoldOpaquePredicatesPath, conditions on Ssa versions.
    const auto makePathFn = [&](ExprPtr guard, ExprPtr inner) {
        Function fn;
        fn.name = "pfs";
        fn.address = 0x1000;
        fn.entry = 0;
        BasicBlock g;
        g.id = 0; g.start = 0x1000; g.end = 0x1004;
        g.term.kind = TermKind::CondJump;
        g.term.target = 0x2000;
        g.term.fallthrough = 0x3000;
        g.term.cond = std::move(guard);
        g.succ = {1, 2};
        BasicBlock d;
        d.id = 1; d.start = 0x2000; d.end = 0x2004;
        d.term.kind = TermKind::CondJump;
        d.term.target = 0x4000;
        d.term.fallthrough = 0x5000;
        d.term.cond = std::move(inner);
        d.succ = {3, 4};
        BasicBlock e;
        e.id = 2; e.start = 0x3000; e.end = 0x3004;
        e.term.kind = TermKind::Return;
        BasicBlock t1;
        t1.id = 3; t1.start = 0x4000; t1.end = 0x4004;
        t1.term.kind = TermKind::Return;
        BasicBlock t2;
        t2.id = 4; t2.start = 0x5000; t2.end = 0x5004;
        t2.term.kind = TermKind::Return;
        fn.blocks = {g, d, e, t1, t2};
        return fn;
    };
    // Under the dominating guard `v30 >s 0`, `v30 >=s 0` holds on every
    // reaching execution -> path fold to the taken edge.
    {
        auto fn = makePathFn(
            Expr::makeBin(BinOp::Gt, Expr::makeSsa(30), Expr::makeImm(0)),
            Expr::makeBin(BinOp::Ge, Expr::makeSsa(30), Expr::makeImm(0)));
        foldOpaquePredicates(fn, rv);
        const Terminator& t = fn.blocks[1].term;
        CHECK(t.kind == TermKind::Jump);
        CHECK(t.target == 0x4000);
        CHECK(!t.cond);
        CHECK(fn.blocks[1].succ == std::vector<int>{3});
        CHECK(fn.blocks[0].term.kind == TermKind::CondJump);
    }
    // A DIFFERENT version is unconstrained by the guard: `v31 >=s 0`
    // stays genuinely conditional under `v30 >s 0` -> survives.
    {
        auto fn = makePathFn(
            Expr::makeBin(BinOp::Gt, Expr::makeSsa(30), Expr::makeImm(0)),
            Expr::makeBin(BinOp::Ge, Expr::makeSsa(31), Expr::makeImm(0)));
        foldOpaquePredicates(fn, rv);
        const Terminator& t = fn.blocks[1].term;
        CHECK(t.kind == TermKind::CondJump);
        CHECK(t.cond != nullptr);
        CHECK(t.target == 0x4000);
        CHECK(t.fallthrough == 0x5000);
    }
}

void testDeobfCfgSsaLeaves() {
    // SSA-aware edge-fact folds in deobfuscateControlFlow: an Ssa leaf
    // carries an immutable SSA version id, so the solver variable shared
    // between the predecessor fact and the successor condition is exact
    // — the proof fires through Ssa leaves where the old blanket
    // rejection skipped it. Genuinely-conditional and multi-predecessor
    // cases still survive.
    using namespace dc;
    const auto retBlock = [](int id, dc::Addr start) {
        dc::BasicBlock b;
        b.id = id;
        b.start = start;
        b.end = start + 4;
        b.term.kind = dc::TermKind::Return;
        b.succ = {};
        return b;
    };
    const auto ssaEq5 = [&]() {
        return Expr::makeBin(BinOp::Eq, Expr::makeSsa(10),
                             Expr::makeImm(5));
    };

    // Same-condition diamond as the Reg-leaf edge-fact test, but both
    // conditions read Ssa version 10: on b0's taken edge `v10 == 5`
    // holds, so b1's identical condition is provably true -> folds to
    // its taken arm; the empty sole-pred block is then deleted by the
    // trampoline sweep and b0's edge retargets straight to 0x4000.
    {
        Function fn;
        fn.name = "ssaef";
        fn.address = 0x1000;
        fn.entry = 0;
        BasicBlock b0;
        b0.id = 0; b0.start = 0x1000; b0.end = 0x1004;
        b0.term.kind = TermKind::CondJump;
        b0.term.target = 0x2000; b0.term.fallthrough = 0x3000;
        b0.term.cond = ssaEq5();
        b0.succ = {1, 2};
        BasicBlock b1;
        b1.id = 1; b1.start = 0x2000; b1.end = 0x2004;
        b1.term.kind = TermKind::CondJump;
        b1.term.target = 0x4000; b1.term.fallthrough = 0x5000;
        b1.term.cond = ssaEq5();
        b1.succ = {3, 4};
        fn.blocks = {b0, b1, retBlock(2, 0x3000), retBlock(3, 0x4000),
                     retBlock(4, 0x5000)};
        deobfuscateControlFlow(fn);
        CHECK(fn.blocks.size() == 4);
        for (const auto& b : fn.blocks) CHECK(b.start != 0x2000);
        CHECK(fn.blocks[0].term.kind == TermKind::CondJump);
        CHECK(fn.blocks[0].term.target == 0x4000);
        CHECK(fn.blocks[0].term.fallthrough == 0x3000);
        CHECK(fn.blocks[0].term.cond != nullptr);
    }
    // The successor body redefines an architectural register — harmless
    // for Ssa leaves (a version cannot be clobbered; redefining the
    // underlying register is a different version id), so — unlike the
    // Reg-leaf case — the fold still fires and the statement-bearing
    // block survives as a Jump.
    {
        Function fn;
        fn.name = "ssaefc";
        fn.address = 0x1000;
        fn.entry = 0;
        BasicBlock b0;
        b0.id = 0; b0.start = 0x1000; b0.end = 0x1004;
        b0.term.kind = TermKind::CondJump;
        b0.term.target = 0x2000; b0.term.fallthrough = 0x3000;
        b0.term.cond = ssaEq5();
        b0.succ = {1, 2};
        BasicBlock b1;
        b1.id = 1; b1.start = 0x2000; b1.end = 0x2004;
        b1.stmts.push_back(Stmt::makeAssign(rv::A0, Expr::makeImm(9)));
        b1.term.kind = TermKind::CondJump;
        b1.term.target = 0x4000; b1.term.fallthrough = 0x5000;
        b1.term.cond = ssaEq5();
        b1.succ = {3, 4};
        fn.blocks = {b0, b1, retBlock(2, 0x3000), retBlock(3, 0x4000),
                     retBlock(4, 0x5000)};
        deobfuscateControlFlow(fn);
        CHECK(fn.blocks.size() == 5);
        CHECK(fn.blocks[1].term.kind == TermKind::Jump);
        CHECK(fn.blocks[1].term.target == 0x4000);
        CHECK(!fn.blocks[1].term.cond);
        CHECK(fn.blocks[1].succ == std::vector<int>{3});
        CHECK(fn.blocks[1].stmts.size() == 1);
    }
    // A DIFFERENT version id is an independent value: b1's condition on
    // Ssa(11) shares nothing with the fact on Ssa(10) -> both polarities
    // Sat -> the successor survives as a CondJump.
    {
        Function fn;
        fn.name = "ssaes";
        fn.address = 0x1000;
        fn.entry = 0;
        BasicBlock b0;
        b0.id = 0; b0.start = 0x1000; b0.end = 0x1004;
        b0.term.kind = TermKind::CondJump;
        b0.term.target = 0x2000; b0.term.fallthrough = 0x3000;
        b0.term.cond = ssaEq5();
        b0.succ = {1, 2};
        BasicBlock b1;
        b1.id = 1; b1.start = 0x2000; b1.end = 0x2004;
        b1.term.kind = TermKind::CondJump;
        b1.term.target = 0x4000; b1.term.fallthrough = 0x5000;
        b1.term.cond = Expr::makeBin(BinOp::Eq, Expr::makeSsa(11),
                                     Expr::makeImm(5));
        b1.succ = {3, 4};
        fn.blocks = {b0, b1, retBlock(2, 0x3000), retBlock(3, 0x4000),
                     retBlock(4, 0x5000)};
        deobfuscateControlFlow(fn);
        CHECK(fn.blocks[1].term.kind == TermKind::CondJump);
        CHECK(fn.blocks[1].term.cond != nullptr);
        CHECK(fn.blocks[1].term.target == 0x4000);
        CHECK(fn.blocks[1].term.fallthrough == 0x5000);
    }
    // The single-predecessor requirement is unchanged for Ssa leaves:
    // with a second predecessor the edge fact does not hold on every
    // path -> survives.
    {
        Function fn;
        fn.name = "ssaem";
        fn.address = 0x1000;
        fn.entry = 0;
        BasicBlock b0;
        b0.id = 0; b0.start = 0x1000; b0.end = 0x1004;
        b0.term.kind = TermKind::CondJump;
        b0.term.target = 0x2000; b0.term.fallthrough = 0x3000;
        b0.term.cond = ssaEq5();
        b0.succ = {1, 2};
        BasicBlock b5;  // extra pred: unconditional jump to b1
        b5.id = 5; b5.start = 0x6000; b5.end = 0x6004;
        b5.term.kind = TermKind::Jump; b5.term.target = 0x2000;
        b5.succ = {1};
        BasicBlock b1;
        b1.id = 1; b1.start = 0x2000; b1.end = 0x2004;
        b1.term.kind = TermKind::CondJump;
        b1.term.target = 0x4000; b1.term.fallthrough = 0x5000;
        b1.term.cond = ssaEq5();
        b1.succ = {3, 4};
        fn.blocks = {b0, b1, retBlock(2, 0x3000), retBlock(3, 0x4000),
                     retBlock(4, 0x5000), b5};
        deobfuscateControlFlow(fn);
        CHECK(fn.blocks[1].term.kind == TermKind::CondJump);
        CHECK(fn.blocks[1].term.cond != nullptr);
    }
}

// ---- bounded interprocedural constant propagation (callconsts.cpp) ------
// Direct call sites whose argument slots are all proven constants seed the
// callee's parameter registers; a forward must-analysis rewrites reads only
// while the register still holds its entry value, and the callee's emitted
// signature must survive unchanged or the rewrite is rolled back.
void testPropagateCallConstants() {
    using namespace dc;

    const auto mkBlock = [](int id, Addr start, Addr end,
                            std::vector<Stmt> stmts, Terminator term,
                            std::vector<int> succ) {
        BasicBlock b;
        b.id = id; b.start = start; b.end = end;
        b.stmts = std::move(stmts);
        b.term = std::move(term);
        b.succ = std::move(succ);
        return b;
    };
    const auto jumpTo = [](Addr target) {
        Terminator t; t.kind = TermKind::Jump; t.target = target; return t;
    };
    const auto condNe = [](const ExprPtr& l, const ExprPtr& r) {
        return Expr::makeBin(BinOp::Ne, l, r);
    };
    // Recursive expr scans: does `e` contain an Imm leaf `v` / a Reg leaf
    // `reg`? retValHas requires BOTH on the same return expression.
    const auto exprHasImm = [](const ExprPtr& e, int32_t v,
                               auto&& self) -> bool {
        if (!e) return false;
        if (e->kind == Expr::Kind::Imm && e->imm == v) return true;
        if (e->kind == Expr::Kind::Bin)
            return self(e->lhs, v, self) || self(e->rhs, v, self);
        if (e->kind == Expr::Kind::Un) return self(e->lhs, v, self);
        if (e->kind == Expr::Kind::Select)
            return self(e->lhs, v, self) || self(e->rhs, v, self) ||
                   self(e->selElse, v, self);
        return false;
    };
    const auto exprHasRegR = [](const ExprPtr& e, uint32_t reg,
                                auto&& self) -> bool {
        if (!e) return false;
        if (e->kind == Expr::Kind::Reg && e->reg == reg) return true;
        if (e->kind == Expr::Kind::Bin)
            return self(e->lhs, reg, self) || self(e->rhs, reg, self);
        if (e->kind == Expr::Kind::Un) return self(e->lhs, reg, self);
        if (e->kind == Expr::Kind::Select)
            return self(e->lhs, reg, self) || self(e->rhs, reg, self) ||
                   self(e->selElse, reg, self);
        return false;
    };
    const auto retValHas = [&](const Function& fn, int32_t v, uint32_t reg) {
        for (const auto& b : fn.blocks)
            if (b.term.kind == TermKind::Return && b.term.retVal &&
                exprHasImm(b.term.retVal, v, exprHasImm) &&
                exprHasRegR(b.term.retVal, reg, exprHasRegR))
                return true;
        return false;
    };
    // True when some Assign writes `dst` an Imm `v`.
    const auto assignImm = [&](const Function& fn, uint32_t dst, int32_t v) {
        for (const auto& b : fn.blocks)
            for (const auto& s : b.stmts)
                if (s.kind == StmtKind::Assign && s.dst == dst && s.value &&
                    s.value->kind == Expr::Kind::Imm && s.value->imm == v)
                    return true;
        return false;
    };
    // True when some expression position still reads `reg`.
    const auto readsReg = [&](const Function& fn, uint32_t reg) {
        for (const auto& b : fn.blocks) {
            for (const auto& s : b.stmts) {
                std::unordered_set<uint32_t> r;
                if (s.kind == StmtKind::Assign) collectReads(s.value, r);
                else if (s.kind == StmtKind::Store) {
                    collectReads(s.addr, r); collectReads(s.value, r);
                    collectReads(s.mask, r);
                } else if (s.kind == StmtKind::Call) {
                    collectReads(s.callee, r);
                    for (const auto& a : s.args) collectReads(a, r);
                }
                if (r.count(reg)) return true;
            }
            std::unordered_set<uint32_t> r;
            collectReads(b.term.cond, r); collectReads(b.term.retVal, r);
            collectReads(b.term.targetExpr, r); collectReads(b.term.switchIndex, r);
            for (const auto& a : b.term.tailArgs) collectReads(a, r);
            if (r.count(reg)) return true;
        }
        return false;
    };
    const auto callStmt = [](Addr target, std::vector<ExprPtr> args) {
        auto c = Stmt::makeCall(Expr::makeImm(static_cast<int32_t>(target)),
                                std::move(args));
        c.resultUsed = true;
        return c;
    };

    // Diamond callee preserving a0's liveness: `t0 = a0 + 3` folds under a
    // proven a0, the merge reads a0 on a path where it was NOT redefined
    // (b1 writes a0=99, b2 does not), so a0 stays a live-in parameter and
    // the signature survives — `return a0 + 8` results.
    const auto diamondCallee = [&](Addr addr, uint32_t deadVal) {
        Function g;
        g.name = "g"; g.address = addr; g.entry = 0;
        Terminator cjt; cjt.kind = TermKind::CondJump;
        cjt.target = addr + 0x10; cjt.fallthrough = addr + 0x20;
        cjt.cond = condNe(Expr::makeReg(rv::A1), Expr::makeImm(0));
        g.blocks = {
            mkBlock(0, addr, addr + 4,
                    {Stmt::makeAssign(rv::T0,
                        Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0),
                                      Expr::makeImm(3)))},
                    cjt, {1, 2}),
            mkBlock(1, addr + 0x10, addr + 0x14,
                    {Stmt::makeAssign(rv::A0, Expr::makeImm(deadVal))},
                    jumpTo(addr + 0x30), {3}),
            mkBlock(2, addr + 0x20, addr + 0x24, {},
                    jumpTo(addr + 0x30), {3}),
            mkBlock(3, addr + 0x30, addr + 0x34, {},
                    Terminator{}, {}),
        };
        g.blocks[3].term.kind = TermKind::Return;
        g.blocks[3].term.retVal = Expr::makeBin(
            BinOp::Add, Expr::makeReg(rv::A0), Expr::makeReg(rv::T0));
        return g;
    };
    const auto simpleCaller = [&](Addr self, Addr callee,
                                 std::vector<ExprPtr> args, const char* name) {
        Function f;
        f.name = name; f.address = self; f.entry = 0;
        Terminator t; t.kind = TermKind::Return;
        f.blocks = {mkBlock(0, self, self + 4, {callStmt(callee, std::move(args))},
                            t, {})};
        return f;
    };

    // ---- positive: single caller, agreeing constant --------------------
    {
        Function g = diamondCallee(0x1000, 99);
        Function f = simpleCaller(0x2000, 0x1000,
                                  {Expr::makeImm(5), Expr::makeReg(rv::A0)},
                                  "f");
        std::vector<Function> fns{g, f};
        propagateCallConstants(fns);
        // a0 = 5 reaches `a0 + 3` -> 8; the merge keeps a0 live so the
        // signature is stable and the fold is kept.
        CHECK(retValHas(fns[0], 8, rv::A0) || assignImm(fns[0], rv::T0, 8));
        CHECK(readsReg(fns[0], rv::A0));  // param still genuinely used
    }

    // ---- two callers disagree on a0 -> no propagation ------------------
    {
        Function g = diamondCallee(0x1000, 99);
        Function f1 = simpleCaller(0x2000, 0x1000,
                                   {Expr::makeImm(5), Expr::makeReg(rv::A0)}, "f1");
        Function f2 = simpleCaller(0x3000, 0x1000,
                                   {Expr::makeImm(7), Expr::makeReg(rv::A0)}, "f2");
        std::vector<Function> fns{g, f1, f2};
        propagateCallConstants(fns);
        CHECK(!assignImm(fns[0], rv::T0, 8));
        CHECK(!retValHas(fns[0], 8, rv::A0));
        // The original `a0 + 3` shape survives.
        bool sawA0Plus3 = false;
        for (const auto& b : fns[0].blocks)
            for (const auto& s : b.stmts)
                if (s.kind == StmtKind::Assign && s.dst == rv::T0 && s.value &&
                    s.value->kind == Expr::Kind::Bin)
                    sawA0Plus3 = true;
        CHECK(sawA0Plus3);
    }

    // ---- an indirect call anywhere disables the whole pass -------------
    {
        Function g = diamondCallee(0x1000, 99);
        Function f = simpleCaller(0x2000, 0x1000,
                                  {Expr::makeImm(5), Expr::makeReg(rv::A0)}, "f");
        Function ind;
        ind.name = "ind"; ind.address = 0x4000; ind.entry = 0;
        Terminator t; t.kind = TermKind::Return;
        ind.blocks = {mkBlock(0, 0x4000, 0x4004,
                              {Stmt::makeCall(Expr::makeReg(rv::T0), {})},
                              t, {})};
        std::vector<Function> fns{g, f, ind};
        propagateCallConstants(fns);
        CHECK(!assignImm(fns[0], rv::T0, 8));
        CHECK(!retValHas(fns[0], 8, rv::A0));
    }

    // ---- signature-unstable callee is restored verbatim -----------------
    // Single-block leaf `t0 = a0 + 3; return t0`: propagation would fold
    // and drop a0 from the signature — call-site arity derives from a
    // fresh callee build, so the rewrite must roll back.
    {
        Function h;
        h.name = "h"; h.address = 0x5000; h.entry = 0;
        Terminator t; t.kind = TermKind::Return;
        t.retVal = Expr::makeReg(rv::T0);
        h.blocks = {mkBlock(0, 0x5000, 0x5008,
                            {Stmt::makeAssign(rv::T0,
                                Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0),
                                              Expr::makeImm(3)))},
                            t, {})};
        Function f = simpleCaller(0x6000, 0x5000, {Expr::makeImm(6)}, "f");
        std::vector<Function> fns{h, f};
        propagateCallConstants(fns);
        // Rolled back: the a0 read survives, no Imm(9) folded into t0's def.
        CHECK(!assignImm(fns[0], rv::T0, 9));
        CHECK(readsReg(fns[0], rv::A0));
    }

    // ---- bounded chain: G's folded call arg feeds H's propagation ------
    {
        // G2 keeps a0 live through the merge (same diamond shape) while
        // its call to H2 on the taken arm carries a0.
        Function g2;
        g2.name = "g2"; g2.address = 0x7000; g2.entry = 0;
        Terminator cjt; cjt.kind = TermKind::CondJump;
        cjt.target = 0x7010; cjt.fallthrough = 0x7020;
        cjt.cond = condNe(Expr::makeReg(rv::A1), Expr::makeImm(0));
        Terminator ret; ret.kind = TermKind::Return;
        ret.retVal = Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0),
                                   Expr::makeImm(1));
        g2.blocks = {
            mkBlock(0, 0x7000, 0x7004, {}, cjt, {1, 2}),
            mkBlock(1, 0x7010, 0x7014,
                    {callStmt(0x8000, {Expr::makeReg(rv::A0),
                                       Expr::makeReg(rv::A1)})},
                    jumpTo(0x7030), {3}),
            mkBlock(2, 0x7020, 0x7024, {}, jumpTo(0x7030), {3}),
            mkBlock(3, 0x7030, 0x7034, {}, ret, {}),
        };
        Function h2 = diamondCallee(0x8000, 77);
        Function f = simpleCaller(0x9000, 0x7000,
                                  {Expr::makeImm(5), Expr::makeReg(rv::A0)},
                                  "f");
        std::vector<Function> fns{g2, h2, f};
        propagateCallConstants(fns);
        // Round 1: G2's call arg a0 -> 5. Round 2: H2 sees a0 = 5.
        bool argIs5 = false;
        for (const auto& b : fns[0].blocks)
            for (const auto& s : b.stmts)
                if (s.kind == StmtKind::Call && !s.args.empty() && s.args[0] &&
                    s.args[0]->kind == Expr::Kind::Imm && s.args[0]->imm == 5)
                    argIs5 = true;
        CHECK(argIs5);
        CHECK(retValHas(fns[1], 8, rv::A0) || assignImm(fns[1], rv::T0, 8));
    }
}

// ---- interprocedural return-constant propagation (retconsts.cpp) ------
// Mirror of testPropagateCallConstants: a callee proven to return one
// constant on every path lets callers substitute that constant for
// reads of the return register (a0). The call itself is preserved —
// only result uses fold — and disagreement/recursion/unmodelable exits
// keep the fact UNKNOWN.
void testPropagateReturnConstants() {
    using namespace dc;

    const auto mkBlock = [](int id, Addr start, Addr end,
                            std::vector<Stmt> stmts, Terminator term,
                            std::vector<int> succ) {
        BasicBlock b;
        b.id = id; b.start = start; b.end = end;
        b.stmts = std::move(stmts);
        b.term = std::move(term);
        b.succ = std::move(succ);
        return b;
    };
    const auto callStmt = [](Addr target) {
        auto c = Stmt::makeCall(Expr::makeImm(static_cast<int32_t>(target)),
                                {});
        c.resultUsed = true;
        return c;
    };
    // Recursive expr scans (same shapes as the callconsts test).
    const auto exprHasImm = [](const ExprPtr& e, int32_t v,
                               auto&& self) -> bool {
        if (!e) return false;
        if (e->kind == Expr::Kind::Imm && e->imm == v) return true;
        if (e->kind == Expr::Kind::Bin)
            return self(e->lhs, v, self) || self(e->rhs, v, self);
        if (e->kind == Expr::Kind::Un) return self(e->lhs, v, self);
        if (e->kind == Expr::Kind::Select)
            return self(e->lhs, v, self) || self(e->rhs, v, self) ||
                   self(e->selElse, v, self);
        return false;
    };
    const auto exprHasReg = [](const ExprPtr& e, uint32_t reg,
                               auto&& self) -> bool {
        if (!e) return false;
        if (e->kind == Expr::Kind::Reg && e->reg == reg) return true;
        if (e->kind == Expr::Kind::Bin)
            return self(e->lhs, reg, self) || self(e->rhs, reg, self);
        if (e->kind == Expr::Kind::Un) return self(e->lhs, reg, self);
        if (e->kind == Expr::Kind::Select)
            return self(e->lhs, reg, self) || self(e->rhs, reg, self) ||
                   self(e->selElse, reg, self);
        return false;
    };
    const auto retValHasReg = [&](const Function& fn, uint32_t reg) {
        for (const auto& b : fn.blocks)
            if (b.term.kind == TermKind::Return &&
                exprHasReg(b.term.retVal, reg, exprHasReg))
                return true;
        return false;
    };
    const auto retValIsImm = [&](const Function& fn, int32_t v) {
        for (const auto& b : fn.blocks)
            if (b.term.kind == TermKind::Return && b.term.retVal &&
                b.term.retVal->kind == Expr::Kind::Imm &&
                b.term.retVal->imm == v)
                return true;
        return false;
    };
    const auto hasCallStmt = [&](const Function& fn) {
        for (const auto& b : fn.blocks)
            for (const auto& s : b.stmts)
                if (s.kind == StmtKind::Call) return true;
        return false;
    };
    // Single-exit callee returning a literal constant.
    const auto retFn = [&](Addr addr, int32_t v, const char* name) {
        Function g;
        g.name = name; g.address = addr; g.entry = 0;
        Terminator t; t.kind = TermKind::Return;
        t.retVal = Expr::makeImm(v);
        g.blocks = {mkBlock(0, addr, addr + 4, {}, t, {})};
        return g;
    };
    // Caller whose return expression reads the call result (a0).
    const auto useCaller = [&](Addr self, Addr callee, const char* name) {
        Function f;
        f.name = name; f.address = self; f.entry = 0;
        Terminator t; t.kind = TermKind::Return;
        t.retVal = Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A0),
                                 Expr::makeImm(1));
        f.blocks = {mkBlock(0, self, self + 8, {callStmt(callee)}, t, {})};
        return f;
    };

    // ---- positive: callee returns 7 -> caller's `a0 + 1` folds to 8 ---
    {
        Function g = retFn(0x1000, 7, "g");
        Function f = useCaller(0x2000, 0x1000, "f");
        std::vector<Function> fns{g, f};
        propagateReturnConstants(fns);
        CHECK(!retValHasReg(fns[1], rv::A0));
        CHECK(retValIsImm(fns[1], 8) ||
              exprHasImm(fns[1].blocks[0].term.retVal, 8,
                         exprHasImm));
        CHECK(hasCallStmt(fns[1]));  // side effects: call preserved
    }

    // ---- disagreeing return paths -> no propagation ------------------
    {
        Function g;
        g.name = "g"; g.address = 0x1000; g.entry = 0;
        Terminator cj; cj.kind = TermKind::CondJump;
        cj.target = 0x1010; cj.fallthrough = 0x1020;
        cj.cond = Expr::makeReg(rv::A1);
        Terminator r1; r1.kind = TermKind::Return;
        r1.retVal = Expr::makeImm(5);
        Terminator r2; r2.kind = TermKind::Return;
        r2.retVal = Expr::makeImm(6);
        g.blocks = {
            mkBlock(0, 0x1000, 0x1004, {}, cj, {1, 2}),
            mkBlock(1, 0x1010, 0x1014, {}, r1, {}),
            mkBlock(2, 0x1020, 0x1024, {}, r2, {}),
        };
        Function f = useCaller(0x2000, 0x1000, "f");
        std::vector<Function> fns{g, f};
        propagateReturnConstants(fns);
        CHECK(retValHasReg(fns[1], rv::A0));  // untouched
    }

    // ---- bare return materializes `return <const>`; call preserved ----
    {
        Function g = retFn(0x1000, 9, "g");
        Function f;
        f.name = "f"; f.address = 0x2000; f.entry = 0;
        Terminator t; t.kind = TermKind::Return;  // bare: reads a0
        f.blocks = {mkBlock(0, 0x2000, 0x200c,
                            {callStmt(0x1000),
                             Stmt::makeStore(Expr::makeReg(rv::A1),
                                             Expr::makeImm(0), 4)},
                            t, {})};
        std::vector<Function> fns{g, f};
        propagateReturnConstants(fns);
        CHECK(retValIsImm(fns[1], 9));
        CHECK(fns[1].blocks[0].stmts.size() == 2);
        CHECK(fns[1].blocks[0].stmts[0].kind == StmtKind::Call);
    }

    // ---- a0 redefined after the call: the NEW constant wins -----------
    {
        Function g = retFn(0x1000, 7, "g");
        Function f;
        f.name = "f"; f.address = 0x2000; f.entry = 0;
        Terminator t; t.kind = TermKind::Return;
        t.retVal = Expr::makeReg(rv::A0);
        f.blocks = {mkBlock(0, 0x2000, 0x200c,
                            {callStmt(0x1000),
                             Stmt::makeAssign(rv::A0, Expr::makeImm(42))},
                            t, {})};
        std::vector<Function> fns{g, f};
        propagateReturnConstants(fns);
        CHECK(retValIsImm(fns[1], 42));
        CHECK(!retValIsImm(fns[1], 7));
    }

    // ---- direct recursion stays UNKNOWN -------------------------------
    {
        Function g;
        g.name = "g"; g.address = 0x1000; g.entry = 0;
        Terminator t; t.kind = TermKind::Return;
        t.retVal = Expr::makeReg(rv::A0);
        g.blocks = {mkBlock(0, 0x1000, 0x1008, {callStmt(0x1000)}, t, {})};
        Function f = useCaller(0x2000, 0x1000, "f");
        std::vector<Function> fns{g, f};
        propagateReturnConstants(fns);
        CHECK(retValHasReg(fns[1], rv::A0));  // no fold through recursion
    }

    // ---- tail-call chain: f -> h -(tailcall)-> g ----------------------
    {
        Function g = retFn(0x1000, 3, "g");
        Function h;
        h.name = "h"; h.address = 0x3000; h.entry = 0;
        Terminator t; t.kind = TermKind::TailCall; t.target = 0x1000;
        h.blocks = {mkBlock(0, 0x3000, 0x3004, {}, t, {})};
        Function f;
        f.name = "f"; f.address = 0x2000; f.entry = 0;
        Terminator rt; rt.kind = TermKind::Return;
        rt.retVal = Expr::makeReg(rv::A0);
        f.blocks = {mkBlock(0, 0x2000, 0x2008, {callStmt(0x3000)}, rt, {})};
        std::vector<Function> fns{g, h, f};
        propagateReturnConstants(fns);
        CHECK(retValIsImm(fns[2], 3));
    }

    // ---- retResult `return g()` shape is left to the emitter ----------
    {
        Function g = retFn(0x1000, 7, "g");
        Function f;
        f.name = "f"; f.address = 0x2000; f.entry = 0;
        Terminator t; t.kind = TermKind::Return;  // bare return
        auto c = callStmt(0x1000);
        c.retResult = true;  // `return g()` — emitter prints the call
        f.blocks = {mkBlock(0, 0x2000, 0x2008, {c}, t, {})};
        std::vector<Function> fns{g, f};
        propagateReturnConstants(fns);
        CHECK(!fns[1].blocks[0].term.retVal);  // untouched: `return g()`
        CHECK(fns[1].blocks[0].stmts[0].retResult);
    }
}

// ---- .reproj incremental-invalidation (dirty_functions) ------------------
// Exercises the deepened dependency tracking in ReprojDb: signature
// edits (retype) invalidate callers AND callees; byte/item edits
// invalidate covering functions AND their callers (one hop) but never
// callees or unrelated functions. Uses an in-memory database for the
// graph tests plus a file-backed reopen for the persistence check.
void testReprojDirtyPropagation() {
    auto opened = dc::ReprojDb::open(":memory:");
    CHECK(opened);
    if (!opened) return;
    dc::ReprojDb db = std::move(opened.value);

    // Function graph:
    //   A 0x1000 [0x1000,0x1100) "alpha"      — calls C; self-edge noise
    //   B 0x2000 [0x2000,0x2100) "caller"     — calls A's entry
    //   D 0x4000 [0x4000,0x4100) "interior"  — xref into A+0x50
    //   E 0x9000 [0x9000,0x9100) "unrelated" — no edges at all
    //   C 0x5000 [0x5000,0x5100) "callee"     — called by A
    using FR = dc::FunctionRow;
    CHECK(db.upsertFunction(FR{0x1000, "alpha", 0x1100, 0, 0, {}}));
    CHECK(db.upsertFunction(FR{0x2000, "caller", 0x2100, 0, 0, {}}));
    CHECK(db.upsertFunction(FR{0x4000, "interior", 0x4100, 0, 0, {}}));
    CHECK(db.upsertFunction(FR{0x9000, "unrelated", 0x9100, 0, 0, {}}));
    CHECK(db.upsertFunction(FR{0x5000, "callee", 0x5100, 0, 0, {}}));
    CHECK(db.addXref(0x2004, 0x1000, dc::kXrefCall));  // B -> A entry
    CHECK(db.addXref(0x4004, 0x1050, dc::kXrefCall));  // D -> A interior
    CHECK(db.addXref(0x1010, 0x5000, dc::kXrefCall));  // A -> C
    CHECK(db.addXref(0x1020, 0x1030, dc::kXrefJump));  // A self-edge

    // Parse the persisted dirty_functions set into addresses.
    auto dirtySet = [&db]() {
        std::set<dc::Addr> out;
        auto m = db.getMeta("dirty_functions");
        if (!m || !m->has_value()) return out;
        const std::string& s = **m;
        size_t pos = 0;
        while (pos <= s.size()) {
            const size_t comma = s.find(',', pos);
            const std::string tok = s.substr(
                pos, comma == std::string::npos ? std::string::npos
                                                : comma - pos);
            if (!tok.empty()) {
                char* endp = nullptr;
                const auto v = std::strtoull(tok.c_str(), &endp, 0);
                if (endp && *endp == '\0') out.insert(v);
            }
            if (comma == std::string::npos) break;
            pos = comma + 1;
        }
        return out;
    };
    auto clearDirty = [&db]() {
        return db.setMeta("dirty_functions", "");
    };

    // ---- signature edit (retype): fn + callers + callees -------------
    auto rt = db.retype("0x1000", "int(int)");
    CHECK(rt && *rt == 0x1000);
    {
        const auto d = dirtySet();
        CHECK(d.count(0x1000));   // the edited function itself
        CHECK(d.count(0x2000));   // caller via entry xref
        CHECK(d.count(0x4000));   // caller via INTERIOR xref (new edge)
        CHECK(d.count(0x5000));   // callee (signature flows both ways)
        CHECK(!d.count(0x9000));  // unrelated function untouched
    }

    // ---- byte-range invalidation (markCodeDirty): covering fns +
    //      callers only — callees are NOT marked -----------------------
    CHECK(clearDirty());
    auto n = db.markCodeDirty(0x1000, 0x1004);
    CHECK(n && *n == 1);  // exactly one covering function row
    {
        const auto d = dirtySet();
        CHECK(d.count(0x1000));
        CHECK(d.count(0x2000));
        CHECK(d.count(0x4000));
        CHECK(!d.count(0x5000));  // callee analysis doesn't read A's bytes
        CHECK(!d.count(0x9000));
    }

    // ---- item surgery (undefine/makeData) invalidates the same way ---
    CHECK(clearDirty());
    CHECK(db.undefine(0x1000, 0x100));
    {
        const auto d = dirtySet();
        CHECK(d.count(0x1000) && d.count(0x2000) && d.count(0x4000));
        CHECK(!d.count(0x5000) && !d.count(0x9000));
    }
    // A claim over pure data space touches no function: nothing dirty.
    CHECK(clearDirty());
    CHECK(db.makeData(0x8000, 0x10, -1, 0));
    CHECK(dirtySet().empty());

    // ---- setFunctionEnd: dirty-marks the function and, on shrink,
    //      drops xrefs originating in the removed tail ---------------
    CHECK(db.addXref(0x10F0, 0x6000, dc::kXrefCall));  // A's tail edge
    CHECK(!db.xrefsFrom(0x10F0)->empty());
    CHECK(clearDirty());
    CHECK(db.setFunctionEnd(0x1000, 0x1080));
    CHECK(db.getFunction(0x1000)->value().end == 0x1080);
    CHECK(db.xrefsFrom(0x10F0)->empty());  // tail edge removed
    CHECK(dirtySet().count(0x1000));

    // ---- persistence: dirty set + graph survive close/reopen --------
    // .reproj is a SQLite db — the dirty_functions meta key is additive,
    // so databases written before this change need no migration.
    const char* path = "dc_test_dirty.reproj";
    std::remove(path);
    {
        auto fopened = dc::ReprojDb::open(path);
        CHECK(fopened);
        if (!fopened) return;
        dc::ReprojDb fdb = std::move(fopened.value);
        CHECK(fdb.upsertFunction(FR{0x7000, "persisted", 0x7100, 0, 0, {}}));
        CHECK(fdb.addXref(0x7010, 0x7000, dc::kXrefCall));
        CHECK(fdb.retype("0x7000", "void()"));
        CHECK(fdb.close());
    }
    {
        auto reopened = dc::ReprojDb::open(path);
        CHECK(reopened);
        if (!reopened) { std::remove(path); return; }
        dc::ReprojDb rdb = std::move(reopened.value);
        auto d = rdb.getMeta("dirty_functions");
        CHECK(d && d->has_value() &&
              (**d).find("0x7000") != std::string::npos);
        auto fn = rdb.getFunction(0x7000);
        CHECK(fn && fn->has_value() && fn->value().name == "persisted");
        CHECK(rdb.close());
    }
    std::remove(path);
}

void testVector128Emission() {
    using namespace dc;
    Function fn;
    fn.name = "vec128";
    fn.address = 0x1000;
    fn.entry = 0;
    BasicBlock block;
    block.id = 0;
    block.start = 0x1000;
    block.end = 0x1010;

    // Repeated Concat halves are the shape produced by SSE unpack splats.
    const auto lane = [] {
        return Expr::makeExtract(Expr::makeReg(0x4000), 0, 8);  // xmm0 byte 0
    };
    const ExprPtr b0 = lane();
    const ExprPtr lane32 = Expr::makeExtract(Expr::makeReg(0x4000), 0, 32);
    const ExprPtr pair64 = Expr::makeConcat(lane32, lane32);
    const ExprPtr triple96 = Expr::makeConcat(pair64, lane32);
    // Unbalanced associativity is what the x64 unpack lifter emits.
    const ExprPtr c128 = Expr::makeConcat(triple96, lane32);
    (void)b0;
    block.stmts.push_back(Stmt::makeAssign(0x4000, c128));
    block.stmts.push_back(Stmt::makeStore(
        Expr::makeReg(8), Expr::makeReg(0x4000), 16));  // rdi, xmm0
    block.term.kind = TermKind::Return;
    fn.blocks.push_back(block);

    ElfFile emptyElf;
    const std::string out = emitFunction(
        fn, emptyElf, true,
        nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
        nullptr, nullptr, nullptr, x64Arch());
    CHECK(out.find("uint64_t xmm0_hi") != std::string::npos);
    CHECK(out.find("dc_splat32(") != std::string::npos);
    CHECK(out.find("xmm0_hi = (uint64_t)((vtmp) >> 64)") != std::string::npos);
    CHECK(out.find("dc_store128(") != std::string::npos);
    CHECK(out.find("__dc_wide_vector()") == std::string::npos);

    // Uniform per-lane equality selects recover the compact packed-compare
    // helper instead of expanding all sixteen lanes textually.
    Function eqfn;
    eqfn.name = "veceq";
    eqfn.address = 0x2000;
    eqfn.entry = 0;
    BasicBlock eqblock;
    eqblock.id = 0;
    eqblock.start = 0x2000;
    eqblock.end = 0x2010;
    std::vector<ExprPtr> lanes;
    for (int i = 0; i < 16; ++i) {
        ExprPtr x = Expr::makeExtract(Expr::makeReg(0x4000), i * 8, 8);
        ExprPtr y = Expr::makeExtract(Expr::makeReg(0x4001), i * 8, 8);
        ExprPtr sel = Expr::makeSelect(
            Expr::makeBin(BinOp::Eq, x, y), Expr::makeImm(-1), Expr::makeImm(0));
        lanes.push_back(Expr::makeExtract(sel, 0, 8));
    }
    ExprPtr joined;
    for (size_t i = lanes.size(); i-- > 0;)
        joined = joined ? Expr::makeConcat(joined, lanes[i]) : lanes[i];
    eqblock.stmts.push_back(Stmt::makeAssign(0x4002, joined));
    eqblock.stmts.push_back(Stmt::makeStore(
        Expr::makeReg(8), Expr::makeReg(0x4002), 16));
    eqblock.term.kind = TermKind::Return;
    eqfn.blocks.push_back(eqblock);
    const std::string eqout = emitFunction(
        eqfn, emptyElf, true,
        nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
        nullptr, nullptr, nullptr, x64Arch());
    CHECK(eqout.find("dc_pcmpeq8x128(") != std::string::npos);

    // ymm high-half lane trees extract at uniform positions lane*w+128:
    // the compressed helper must read the high operand slice. Regression
    // for the offset-tolerant lane extraction.
    {
        Function hhfn;
        hhfn.name = "vechh";
        hhfn.address = 0x20c0;
        hhfn.entry = 0;
        BasicBlock hhblock;
        hhblock.id = 0;
        hhblock.start = 0x20c0;
        hhblock.end = 0x20d0;
        // Wide bases: extraction positions in [128,256) must be
        // in-range or the pipeline constant-folds the lanes to zero.
        ExprPtr wide1 = Expr::makeConcat(Expr::makeReg(0x4004),
                                         Expr::makeReg(0x4000), 128, 128);
        ExprPtr wide2 = Expr::makeConcat(Expr::makeReg(0x4005),
                                         Expr::makeReg(0x4001), 128, 128);
        std::vector<ExprPtr> hhlanes;
        for (int i = 0; i < 16; ++i) {
            ExprPtr x = Expr::makeExtract(wide1, i * 8 + 128, 8);
            ExprPtr y = Expr::makeExtract(wide2, i * 8 + 128, 8);
            ExprPtr sel = Expr::makeSelect(
                Expr::makeBin(BinOp::Eq, x, y), Expr::makeImm(-1),
                Expr::makeImm(0));
            hhlanes.push_back(Expr::makeExtract(sel, 0, 8));
        }
        ExprPtr hhjoined;
        for (size_t i = hhlanes.size(); i-- > 0;)
            hhjoined = hhjoined ? Expr::makeConcat(hhjoined, hhlanes[i])
                                : hhlanes[i];
        hhblock.stmts.push_back(Stmt::makeAssign(0x4002, hhjoined));
        hhblock.stmts.push_back(Stmt::makeStore(
            Expr::makeReg(9), Expr::makeReg(0x4002), 16));
        hhblock.term.kind = TermKind::Return;
        hhfn.blocks.push_back(hhblock);
        const std::string hhout = emitFunction(
            hhfn, emptyElf, true,
            nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
            nullptr, nullptr, nullptr, x64Arch());
        CHECK(hhout.find("dc_pcmpeq8x128(") != std::string::npos);
    }
    // High-half add lanes: Extract(Bin(Add, laneA, laneB), 0, 8) at
    // uniform positions lane*8+128 compresses with the operand slice.
    {
        Function hafn;
        hafn.name = "vechha";
        hafn.address = 0x20e0;
        hafn.entry = 0;
        BasicBlock hablock;
        hablock.id = 0;
        hablock.start = 0x20e0;
        hablock.end = 0x20f0;
        ExprPtr hwide1 = Expr::makeConcat(Expr::makeReg(0x4004),
                                          Expr::makeReg(0x4000), 128, 128);
        ExprPtr hwide2 = Expr::makeConcat(Expr::makeReg(0x4005),
                                          Expr::makeReg(0x4001), 128, 128);
        std::vector<ExprPtr> halanes;
        for (int i = 0; i < 16; ++i) {
            ExprPtr x = Expr::makeExtract(hwide1, i * 8 + 128, 8);
            ExprPtr y = Expr::makeExtract(hwide2, i * 8 + 128, 8);
            halanes.push_back(Expr::makeExtract(
                Expr::makeBin(BinOp::Add, x, y), 0, 8));
        }
        ExprPtr hajoined;
        for (size_t i = halanes.size(); i-- > 0;)
            hajoined = hajoined ? Expr::makeConcat(hajoined, halanes[i])
                                : halanes[i];
        hablock.stmts.push_back(Stmt::makeAssign(0x4002, hajoined));
        hablock.stmts.push_back(Stmt::makeStore(
            Expr::makeReg(9), Expr::makeReg(0x4002), 16));
        hablock.term.kind = TermKind::Return;
        hafn.blocks.push_back(hablock);
        const std::string haout = emitFunction(
            hafn, emptyElf, true,
            nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
            nullptr, nullptr, nullptr, x64Arch());
        CHECK(haout.find("dc_padd8x128(") != std::string::npos);
    }
    // Mixed operand offsets: operand A lanes extract the ymm high half
    // (positions +128) while operand B lanes read the low half of a
    // bare xmm (positions +0) — the dominant corpus residual shape.
    // Offsets need not agree; each side slices independently.
    {
        Function mxfn;
        mxfn.name = "vecmx";
        mxfn.address = 0x2100;
        mxfn.entry = 0;
        BasicBlock mxblock;
        mxblock.id = 0;
        mxblock.start = 0x2100;
        mxblock.end = 0x2110;
        ExprPtr mwide = Expr::makeConcat(Expr::makeReg(0x4004),
                                         Expr::makeReg(0x4000), 128, 128);
        std::vector<ExprPtr> mxlanes;
        for (int i = 0; i < 16; ++i) {
            ExprPtr x = Expr::makeExtract(mwide, i * 8 + 128, 8);
            ExprPtr y = Expr::makeExtract(Expr::makeReg(0x4001), i * 8, 8);
            ExprPtr sel = Expr::makeSelect(
                Expr::makeBin(BinOp::Eq, x, y), Expr::makeImm(-1),
                Expr::makeImm(0));
            mxlanes.push_back(Expr::makeExtract(sel, 0, 8));
        }
        ExprPtr mxjoined;
        for (size_t i = mxlanes.size(); i-- > 0;)
            mxjoined = mxjoined ? Expr::makeConcat(mxjoined, mxlanes[i])
                                : mxlanes[i];
        mxblock.stmts.push_back(Stmt::makeAssign(0x4002, mxjoined));
        mxblock.stmts.push_back(Stmt::makeStore(
            Expr::makeReg(9), Expr::makeReg(0x4002), 16));
        mxblock.term.kind = TermKind::Return;
        mxfn.blocks.push_back(mxblock);
        const std::string mxout = emitFunction(
            mxfn, emptyElf, true,
            nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
            nullptr, nullptr, nullptr, x64Arch());
        CHECK(mxout.find("dc_pcmpeq8x128(") != std::string::npos);
    }
    // EVEX writemask merge: per lane Select(Extract(kv, i, 1), newlane,
    // oldlane) compresses to the kmerge helper; zeroing form to kzero.
    {
        Function kmfn;
        kmfn.name = "veckm";
        kmfn.address = 0x2120;
        kmfn.entry = 0;
        BasicBlock kmblock;
        kmblock.id = 0;
        kmblock.start = 0x2120;
        kmblock.end = 0x2130;
        ExprPtr kval = Expr::makeReg(0x7000);  // k-mask pseudo id shape
        std::vector<ExprPtr> kmlanes;
        for (int i = 0; i < 16; ++i) {
            ExprPtr m = Expr::makeExtract(kval, i, 1);
            ExprPtr nw = Expr::makeExtract(Expr::makeReg(0x4000), i * 8, 8);
            ExprPtr keep = Expr::makeExtract(Expr::makeReg(0x4001), i * 8, 8);
            ExprPtr sel = Expr::makeSelect(m, nw, keep);
            kmlanes.push_back(Expr::makeExtract(sel, 0, 8));
        }
        ExprPtr kmjoined;
        for (size_t i = kmlanes.size(); i-- > 0;)
            kmjoined = kmjoined ? Expr::makeConcat(kmjoined, kmlanes[i])
                                : kmlanes[i];
        kmblock.stmts.push_back(Stmt::makeAssign(0x4002, kmjoined));
        kmblock.stmts.push_back(Stmt::makeStore(
            Expr::makeReg(9), Expr::makeReg(0x4002), 16));
        kmblock.term.kind = TermKind::Return;
        kmfn.blocks.push_back(kmblock);
        const std::string kmout = emitFunction(
            kmfn, emptyElf, true,
            nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
            nullptr, nullptr, nullptr, x64Arch());
        CHECK(kmout.find("dc_kmerge8x128(") != std::string::npos);
    }
    // Byte-mask blend: per lane Select(Extract(mv, i*8, 8), x, y).
    {
        Function bbfn;
        bbfn.name = "vecbb";
        bbfn.address = 0x2140;
        bbfn.entry = 0;
        BasicBlock bbblock;
        bbblock.id = 0;
        bbblock.start = 0x2140;
        bbblock.end = 0x2150;
        std::vector<ExprPtr> bblanes;
        for (int i = 0; i < 16; ++i) {
            ExprPtr mm = Expr::makeExtract(Expr::makeReg(0x4003), i * 8, 8);
            ExprPtr x = Expr::makeExtract(Expr::makeReg(0x4000), i * 8, 8);
            ExprPtr y = Expr::makeExtract(Expr::makeReg(0x4001), i * 8, 8);
            ExprPtr sel = Expr::makeSelect(mm, x, y);
            bblanes.push_back(Expr::makeExtract(sel, 0, 8));
        }
        ExprPtr bbjoined;
        for (size_t i = bblanes.size(); i-- > 0;)
            bbjoined = bbjoined ? Expr::makeConcat(bbjoined, bblanes[i])
                                : bblanes[i];
        bbblock.stmts.push_back(Stmt::makeAssign(0x4002, bbjoined));
        bbblock.stmts.push_back(Stmt::makeStore(
            Expr::makeReg(9), Expr::makeReg(0x4002), 16));
        bbblock.term.kind = TermKind::Return;
        bbfn.blocks.push_back(bbblock);
        const std::string bbout = emitFunction(
            bbfn, emptyElf, true,
            nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
            nullptr, nullptr, nullptr, x64Arch());
        CHECK(bbout.find("dc_bblend8x128(") != std::string::npos);
    }
    // Width-fragmentation reproduction probe (documented in AGENTS.md):
    // the same high-half lane tree but the wide base concat is built
    // WITHOUT explicit width metadata — the shape passes produce when
    // they rebuild concat nodes. VERDICT: VERBOSE — pass-side width
    // reasoning treats xmm-class regs as 64-bit scalars, so extraction
    // positions 128+ cannot be proven in-range and the lane structure
    // degrades before emission. This is THE master blocker for the
    // lane-compression residual; the probe stays as the reproduction
    // harness for the width-inference arc. Diagnostic print only.
    {
        Function wffn;
        wffn.name = "vecwf";
        wffn.address = 0x2160;
        wffn.entry = 0;
        BasicBlock wfblock;
        wfblock.id = 0;
        wfblock.start = 0x2160;
        wfblock.end = 0x2170;
        ExprPtr wwide1 = Expr::makeConcat(Expr::makeReg(0x4004),
                                          Expr::makeReg(0x4000));
        ExprPtr wwide2 = Expr::makeConcat(Expr::makeReg(0x4005),
                                          Expr::makeReg(0x4001));
        std::vector<ExprPtr> wflanes;
        for (int i = 0; i < 16; ++i) {
            ExprPtr x = Expr::makeExtract(wwide1, i * 8 + 128, 8);
            ExprPtr y = Expr::makeExtract(wwide2, i * 8 + 128, 8);
            ExprPtr sel = Expr::makeSelect(
                Expr::makeBin(BinOp::Eq, x, y), Expr::makeImm(-1),
                Expr::makeImm(0));
            wflanes.push_back(Expr::makeExtract(sel, 0, 8));
        }
        ExprPtr wfjoined;
        for (size_t i = wflanes.size(); i-- > 0;)
            wfjoined = wfjoined ? Expr::makeConcat(wfjoined, wflanes[i])
                                : wflanes[i];
        wfblock.stmts.push_back(Stmt::makeAssign(0x4002, wfjoined));
        wfblock.stmts.push_back(Stmt::makeStore(
            Expr::makeReg(9), Expr::makeReg(0x4002), 16));
        wfblock.term.kind = TermKind::Return;
        wffn.blocks.push_back(wfblock);
        const std::string wfout = emitFunction(
            wffn, emptyElf, true,
            nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
            nullptr, nullptr, nullptr, x64Arch());
        fprintf(stderr, "WFPROBE[%s]",
                wfout.find("dc_pcmpeq8x128(") != std::string::npos
                    ? "compressed" : "VERBOSE");
        if (FILE* wf = fopen("build-rel/vecwf_emit.txt", "w")) {
            fputs(wfout.c_str(), wf);
            fclose(wf);
        }
    // Splat-constant compare compression: lanes comparing xmm byte
    // extractions against a per-lane immediate (the compare-against-
    // constant-vector shape — string terminator scans, where the
    // constant vector's lane extractions folded at construction).
    {
        Function scfn;
        scfn.name = "vecsc";
        scfn.address = 0x2180;
        scfn.entry = 0;
        BasicBlock scblock;
        scblock.id = 0;
        scblock.start = 0x2180;
        scblock.end = 0x2190;
        std::vector<ExprPtr> sclanes;
        for (int i = 0; i < 16; ++i) {
            ExprPtr x = Expr::makeExtract(Expr::makeReg(0x4000), i * 8, 8);
            ExprPtr sel = Expr::makeSelect(
                Expr::makeBin(BinOp::Eq, x, Expr::makeImm(0)),
                Expr::makeImm(-1), Expr::makeImm(0));
            sclanes.push_back(Expr::makeExtract(sel, 0, 8));
        }
        ExprPtr scjoined;
        for (size_t i = sclanes.size(); i-- > 0;)
            scjoined = scjoined ? Expr::makeConcat(scjoined, sclanes[i])
                                : sclanes[i];
        scblock.stmts.push_back(Stmt::makeAssign(0x4002, scjoined));
        scblock.stmts.push_back(Stmt::makeStore(
            Expr::makeReg(9), Expr::makeReg(0x4002), 16));
        scblock.term.kind = TermKind::Return;
        scfn.blocks.push_back(scblock);
        const std::string scout = emitFunction(
            scfn, emptyElf, true,
            nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
            nullptr, nullptr, nullptr, x64Arch());
        CHECK(scout.find("dc_pcmpeq8x128(") != std::string::npos);
        CHECK(scout.find("<< 64) | 0x") != std::string::npos);
    }
    // Same splat shape but the immediate is the LEFT compare operand
    // (commutative canonicalization order in corpus trees).
    {
        Function slfn;
        slfn.name = "vecscl";
        slfn.address = 0x21a0;
        slfn.entry = 0;
        BasicBlock slblock;
        slblock.id = 0;
        slblock.start = 0x21a0;
        slblock.end = 0x21b0;
        std::vector<ExprPtr> sllanes;
        for (int i = 0; i < 16; ++i) {
            ExprPtr x = Expr::makeExtract(Expr::makeReg(0x4000), i * 8, 8);
            ExprPtr sel = Expr::makeSelect(
                Expr::makeBin(BinOp::Eq, Expr::makeImm(0), x),
                Expr::makeImm(-1), Expr::makeImm(0));
            sllanes.push_back(Expr::makeExtract(sel, 0, 8));
        }
        ExprPtr sljoined;
        for (size_t i = sllanes.size(); i-- > 0;)
            sljoined = sljoined ? Expr::makeConcat(sljoined, sllanes[i])
                                : sllanes[i];
        slblock.stmts.push_back(Stmt::makeAssign(0x4002, sljoined));
        slblock.stmts.push_back(Stmt::makeStore(
            Expr::makeReg(9), Expr::makeReg(0x4002), 16));
        slblock.term.kind = TermKind::Return;
        slfn.blocks.push_back(slblock);
        const std::string slout = emitFunction(
            slfn, emptyElf, true,
            nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
            nullptr, nullptr, nullptr, x64Arch());
        CHECK(slout.find("dc_pcmpeq8x128(") != std::string::npos);
    }
    // Exact corpus-shape reproduction: reg-vs-reg byte compares with the
    // operand nesting depth the corpus carries (doubly-wrapped lane
    // extractions on the compare operands).
    {
        Function rpfn;
        rpfn.name = "vecrp";
        rpfn.address = 0x21c0;
        rpfn.entry = 0;
        BasicBlock rpblock;
        rpblock.id = 0;
        rpblock.start = 0x21c0;
        rpblock.end = 0x21d0;
        std::vector<ExprPtr> rplanes;
        for (int i = 0; i < 16; ++i) {
            ExprPtr xa = Expr::makeExtract(Expr::makeReg(0x4000), i * 8, 8);
            ExprPtr xb = Expr::makeExtract(Expr::makeReg(0x4002), i * 8, 8);
            // corpus carries extra truncation layers on lane operands
            xa = Expr::makeExtract(xa, 0, 8);
            xb = Expr::makeExtract(xb, 0, 8);
            ExprPtr sel = Expr::makeSelect(
                Expr::makeBin(BinOp::Eq, xa, xb), Expr::makeImm(-1),
                Expr::makeImm(0));
            ExprPtr leaf = Expr::makeExtract(sel, 0, 8);
            leaf = Expr::makeExtract(leaf, 0, 8);
            rplanes.push_back(leaf);
        }
        ExprPtr rpjoined;
        for (size_t i = rplanes.size(); i-- > 0;)
            rpjoined = rpjoined ? Expr::makeConcat(rpjoined, rplanes[i])
                                : rplanes[i];
        rpblock.stmts.push_back(Stmt::makeAssign(0x4003, rpjoined));
        rpblock.stmts.push_back(Stmt::makeStore(
            Expr::makeReg(9), Expr::makeReg(0x4003), 16));
        rpblock.term.kind = TermKind::Return;
        rpfn.blocks.push_back(rpblock);
        const std::string rpout = emitFunction(
            rpfn, emptyElf, true,
            nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
            nullptr, nullptr, nullptr, x64Arch());
        CHECK(rpout.find("dc_pcmpeq8x128(") != std::string::npos);
    }
    // Two-source byte-permute compression: lanes are byte-aligned
    // extractions from two uniform register bases in permuted order
    // (vpermt2b/vpunpck byte-gather class).
    {
        Function pmfn;
        pmfn.name = "vecpm";
        pmfn.address = 0x2200;
        pmfn.entry = 0;
        BasicBlock pmblock;
        pmblock.id = 0;
        pmblock.start = 0x2200;
        pmblock.end = 0x2210;
        std::vector<ExprPtr> pmlanes;
        for (int i = 0; i < 16; ++i) {
            // alternate/interleave byte picks across two bases,
            // descending byte indices like a vpunpckhbw-style interleave
            const int srcsel = (i & 1);
            const int byteidx = 8 + (i / 2);
            ExprPtr x = Expr::makeExtract(
                Expr::makeReg(srcsel ? 0x4002 : 0x4000), byteidx * 8, 8);
            pmlanes.push_back(Expr::makeExtract(x, 0, 8));
        }
        ExprPtr pmjoined;
        for (size_t i = pmlanes.size(); i-- > 0;)
            pmjoined = pmjoined ? Expr::makeConcat(pmjoined, pmlanes[i])
                                : pmlanes[i];
        pmblock.stmts.push_back(Stmt::makeAssign(0x4003, pmjoined));
        pmblock.stmts.push_back(Stmt::makeStore(
            Expr::makeReg(9), Expr::makeReg(0x4003), 16));
        pmblock.term.kind = TermKind::Return;
        pmfn.blocks.push_back(pmblock);
        const std::string pmout = emitFunction(
            pmfn, emptyElf, true,
            nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
            nullptr, nullptr, nullptr, x64Arch());
        CHECK(pmout.find("dc_vpermt2w8x128(") != std::string::npos);
    }
    // Word-width permute reproduction: 8 lanes of 16-bit extractions
    // from one xmm-class register in permuted order (the corpus
    // xmm-split residual shape).
    {
        Function w16fn;
        w16fn.name = "vecw16";
        w16fn.address = 0x2240;
        w16fn.entry = 0;
        BasicBlock w16block;
        w16block.id = 0;
        w16block.start = 0x2240;
        w16block.end = 0x2250;
        std::vector<ExprPtr> w16lanes;
        // permuted element order like the corpus sample: 3,1,5,0,7,2,6,4
        const int order[8] = {3, 1, 5, 0, 7, 2, 6, 4};
        for (int i = 0; i < 8; ++i) {
            ExprPtr x = Expr::makeExtract(Expr::makeReg(0x4000),
                                          order[i] * 16, 16);
            w16lanes.push_back(Expr::makeExtract(x, 0, 16));
        }
        ExprPtr w16joined;
        for (size_t i = w16lanes.size(); i-- > 0;)
            w16joined = w16joined ? Expr::makeConcat(w16joined, w16lanes[i])
                                  : w16lanes[i];
        w16block.stmts.push_back(Stmt::makeAssign(0x4003, w16joined));
        w16block.stmts.push_back(Stmt::makeStore(
            Expr::makeReg(9), Expr::makeReg(0x4003), 16));
        w16block.term.kind = TermKind::Return;
        w16fn.blocks.push_back(w16block);
        const std::string w16out = emitFunction(
            w16fn, emptyElf, true,
            nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
            nullptr, nullptr, nullptr, x64Arch());
        CHECK(w16out.find("dc_vpermt2w16x128(") != std::string::npos);
    }
    // pmovmskb compression: the lifter's exact sign-bit gather shape.
    {
        Function mmfn;
        mmfn.name = "vecmm";
        mmfn.address = 0x2280;
        mmfn.entry = 0;
        BasicBlock mmblock;
        mmblock.id = 0;
        mmblock.start = 0x2280;
        mmblock.end = 0x2290;
        ExprPtr v = Expr::makeReg(0x4000);
        ExprPtr acc = Expr::makeImm(0);
        for (int i = 0; i < 16; ++i) {
            ExprPtr bit = Expr::makeExtract(v, i * 8 + 7, 1);
            acc = Expr::makeBin(
                BinOp::Or, acc,
                Expr::makeBin(BinOp::Shl,
                              Expr::makeZeroExt(bit, 64),
                              Expr::makeImm(i)));
        }
        mmblock.stmts.push_back(Stmt::makeAssign(1, acc));
        mmblock.term.kind = TermKind::Return;
        mmfn.blocks.push_back(mmblock);
        const std::string mmout = emitFunction(
            mmfn, emptyElf, true,
            nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
            nullptr, nullptr, nullptr, x64Arch());
        CHECK(mmout.find("dc_pmovmskb8x128(") != std::string::npos);
    }
    // 32-lane ymm movemask: high lanes extract half-local positions from
    // a companion register (the pass-rewritten corpus form).
    {
        Function ymfn;
        ymfn.name = "vecymm";
        ymfn.address = 0x22c0;
        ymfn.entry = 0;
        BasicBlock ymblock;
        ymblock.id = 0;
        ymblock.start = 0x22c0;
        ymblock.end = 0x22d0;
        ExprPtr vlo = Expr::makeReg(0x4000);
        ExprPtr vhi = Expr::makeReg(0x4001);
        ExprPtr yacc = Expr::makeImm(0);
        for (int i = 0; i < 32; ++i) {
            ExprPtr src = i < 16 ? vlo : vhi;
            const int pos = (i & 15) * 8 + 7;
            ExprPtr bit = Expr::makeExtract(src, pos, 1);
            yacc = Expr::makeBin(
                BinOp::Or, yacc,
                Expr::makeBin(BinOp::Shl,
                              Expr::makeZeroExt(bit, 64),
                              Expr::makeImm(i)));
        }
        ymblock.stmts.push_back(Stmt::makeAssign(1, yacc));
        ymblock.term.kind = TermKind::Return;
        ymfn.blocks.push_back(ymblock);
        const std::string ymout = emitFunction(
            ymfn, emptyElf, true,
            nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
            nullptr, nullptr, nullptr, x64Arch());
        CHECK(ymout.find("dc_pmovmskb8x256(") != std::string::npos);
    }
    // 32-lane compare-mask gather: vpcmpb-style bit assembly where bit i
    // is the byte-lane equality of two vectors (memchr scan shape).
    {
        Function cmfn;
        cmfn.name = "veccm";
        cmfn.address = 0x2300;
        cmfn.entry = 0;
        BasicBlock cmblock;
        cmblock.id = 0;
        cmblock.start = 0x2300;
        cmblock.end = 0x2310;
        ExprPtr va = Expr::makeReg(0x4000);
        ExprPtr vb = Expr::makeReg(0x4001);
        ExprPtr vaHi = Expr::makeReg(0x4002);
        ExprPtr vbHi = Expr::makeReg(0x4003);
        ExprPtr cacc = Expr::makeImm(0);
        for (int i = 0; i < 32; ++i) {
            ExprPtr sa = i < 16 ? va : vaHi;
            ExprPtr sb = i < 16 ? vb : vbHi;
            const int pos = (i & 15) * 8;
            ExprPtr la = Expr::makeExtract(sa, pos, 8);
            ExprPtr lb = Expr::makeExtract(sb, pos, 8);
            ExprPtr cmp = Expr::makeSelect(
                Expr::makeBin(BinOp::Eq,
                              Expr::makeSignExt(la, 64),
                              Expr::makeSignExt(lb, 64)),
                Expr::makeImm(1), Expr::makeImm(0));
            cacc = Expr::makeBin(
                BinOp::Or, cacc,
                Expr::makeBin(BinOp::Shl, cmp, Expr::makeImm(i)));
        }
        cmblock.stmts.push_back(Stmt::makeAssign(1, cacc));
        cmblock.term.kind = TermKind::Return;
        cmfn.blocks.push_back(cmblock);
        const std::string cmout = emitFunction(
            cmfn, emptyElf, true,
            nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
            nullptr, nullptr, nullptr, x64Arch());
        CHECK(cmout.find("dc_cmpmaskg8x256(") != std::string::npos);
        CHECK(cmout.find(", 0, 0xffffffffull)") != std::string::npos);
    }
    }
    // Bisection probe for the corpus residual: identical lane tree but
    // the second operand extracts lanes of a wide MEMORY load (the
    // pcmpeq xmm, m128 lifter shape). If this compresses, memory-lane
    // operands are not the residual blocker.
    {
        Function mlfn;
        mlfn.name = "vecml";
        mlfn.address = 0x2080;
        mlfn.entry = 0;
        BasicBlock mlblock;
        mlblock.id = 0;
        mlblock.start = 0x2080;
        mlblock.end = 0x2090;
        ExprPtr memload = Expr::makeLoad(Expr::makeReg(8), 16, false);
        std::vector<ExprPtr> mlanes;
        for (int i = 0; i < 16; ++i) {
            ExprPtr x = Expr::makeExtract(Expr::makeReg(0x4000), i * 8, 8);
            ExprPtr y = Expr::makeExtract(memload, i * 8, 8);
            ExprPtr sel = Expr::makeSelect(
                Expr::makeBin(BinOp::Eq, x, y), Expr::makeImm(-1),
                Expr::makeImm(0));
            mlanes.push_back(Expr::makeExtract(
                Expr::makeExtract(sel, 0, 8), 0, 8));
        }
        ExprPtr mjoined;
        for (size_t i = mlanes.size(); i-- > 0;)
            mjoined = mjoined ? Expr::makeConcat(mjoined, mlanes[i])
                              : mlanes[i];
        mlblock.stmts.push_back(Stmt::makeAssign(0x4002, mjoined));
        mlblock.stmts.push_back(Stmt::makeStore(
            Expr::makeReg(9), Expr::makeReg(0x4002), 16));
        mlblock.term.kind = TermKind::Return;
        mlfn.blocks.push_back(mlblock);
        const std::string mlout = emitFunction(
            mlfn, emptyElf, true,
            nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
            nullptr, nullptr, nullptr, x64Arch());
        CHECK(mlout.find("dc_pcmpeq8x128(") != std::string::npos);
    }
    // Uniform per-lane signed-greater selects (the pcmpgt lifter shape:
    // sign-extended lane extracts feeding Gt) recover the compact helper.
    Function gtfn;
    gtfn.name = "vecgt";
    gtfn.address = 0x2800;
    gtfn.entry = 0;
    BasicBlock gtblock;
    gtblock.id = 0;
    gtblock.start = 0x2800;
    gtblock.end = 0x2810;
    std::vector<ExprPtr> gtlanes;
    for (int i = 0; i < 16; ++i) {
        ExprPtr x = Expr::makeSignExt(
            Expr::makeExtract(Expr::makeReg(0x4000), i * 8, 8), 64);
        ExprPtr y = Expr::makeSignExt(
            Expr::makeExtract(Expr::makeReg(0x4001), i * 8, 8), 64);
        ExprPtr sel = Expr::makeSelect(
            Expr::makeBin(BinOp::Gt, x, y), Expr::makeImm(-1), Expr::makeImm(0));
        gtlanes.push_back(Expr::makeExtract(sel, 0, 8));
    }
    ExprPtr gtjoined;
    for (size_t i = gtlanes.size(); i-- > 0;)
        gtjoined = gtjoined ? Expr::makeConcat(gtjoined, gtlanes[i])
                            : gtlanes[i];
    gtblock.stmts.push_back(Stmt::makeAssign(0x4002, gtjoined));
    gtblock.stmts.push_back(Stmt::makeStore(
        Expr::makeReg(8), Expr::makeReg(0x4002), 16));
    gtblock.term.kind = TermKind::Return;
    gtfn.blocks.push_back(gtblock);
    const std::string gtout = emitFunction(
        gtfn, emptyElf, true,
        nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
        nullptr, nullptr, nullptr, x64Arch());
    CHECK(gtout.find("dc_pcmpgt8x128(") != std::string::npos);

    // Uniform per-lane unsigned-min selects (the pminub lifter shape:
    // Select(LtU(laneA, laneB), laneA, laneB) with raw lane extracts as
    // arms) recover the compact helper.
    Function mnfn;
    mnfn.name = "vecmin";
    mnfn.address = 0x2c00;
    mnfn.entry = 0;
    BasicBlock mnblock;
    mnblock.id = 0;
    mnblock.start = 0x2c00;
    mnblock.end = 0x2c10;
    std::vector<ExprPtr> mnlanes;
    for (int i = 0; i < 16; ++i) {
        ExprPtr x = Expr::makeExtract(Expr::makeReg(0x4000), i * 8, 8);
        ExprPtr y = Expr::makeExtract(Expr::makeReg(0x4001), i * 8, 8);
        ExprPtr sel = Expr::makeSelect(
            Expr::makeBin(BinOp::LtU, x, y), x, y);
        mnlanes.push_back(sel);
    }
    ExprPtr mnjoined;
    uint32_t mnAccBits = 0;
    for (size_t i = mnlanes.size(); i-- > 0;) {
        mnjoined = mnjoined ? Expr::makeConcat(mnjoined, mnlanes[i],
                                               mnAccBits, 8)
                            : mnlanes[i];
        mnAccBits += 8;
    }
    mnblock.stmts.push_back(Stmt::makeAssign(0x4002, mnjoined));
    mnblock.stmts.push_back(Stmt::makeStore(
        Expr::makeReg(8), Expr::makeReg(0x4002), 16));
    mnblock.term.kind = TermKind::Return;
    mnfn.blocks.push_back(mnblock);
    const std::string mnout = emitFunction(
        mnfn, emptyElf, true,
        nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
        nullptr, nullptr, nullptr, x64Arch());
    CHECK(mnout.find("dc_pminu8x128(") != std::string::npos);

    // Uniform per-lane adds (the paddb lifter shape:
    // Extract(Bin(Add, laneA, laneB), 0, 8) reassembled through
    // metadata-stamped concats) recover the compact helper.
    Function adfn;
    adfn.name = "vecadd";
    adfn.address = 0x3000;
    adfn.entry = 0;
    BasicBlock adblock;
    adblock.id = 0;
    adblock.start = 0x3000;
    adblock.end = 0x3010;
    std::vector<ExprPtr> adlanes;
    for (int i = 0; i < 16; ++i) {
        ExprPtr x = Expr::makeExtract(Expr::makeReg(0x4000), i * 8, 8);
        ExprPtr y = Expr::makeExtract(Expr::makeReg(0x4001), i * 8, 8);
        adlanes.push_back(Expr::makeExtract(
            Expr::makeBin(BinOp::Add, x, y), 0, 8));
    }
    ExprPtr adjointed;
    uint32_t adAccBits = 0;
    for (size_t i = adlanes.size(); i-- > 0;) {
        adjointed = adjointed ? Expr::makeConcat(adjointed, adlanes[i],
                                                 adAccBits, 8)
                              : adlanes[i];
        adAccBits += 8;
    }
    adblock.stmts.push_back(Stmt::makeAssign(0x4002, adjointed));
    adblock.stmts.push_back(Stmt::makeStore(
        Expr::makeReg(8), Expr::makeReg(0x4002), 16));
    adblock.term.kind = TermKind::Return;
    adfn.blocks.push_back(adblock);
    const std::string adout = emitFunction(
        adfn, emptyElf, true,
        nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
        nullptr, nullptr, nullptr, x64Arch());
    CHECK(adout.find("dc_padd8x128(") != std::string::npos);

    // The pshufb lifter shape — per-lane high-bit-zeroed nested 16-way
    // Eq-select chains over a uniform table/control pair — collapses to
    // the compact helper. ruleExtractCompose flattens the nested control
    // extractions before printing, so this exercises the flat form.
    Function psfn;
    psfn.name = "vecpshuf";
    psfn.address = 0x3400;
    psfn.entry = 0;
    BasicBlock psblock;
    psblock.id = 0;
    psblock.start = 0x3400;
    psblock.end = 0x3410;
    std::vector<ExprPtr> pslanes;
    for (int i = 0; i < 16; ++i) {
        ExprPtr mb = Expr::makeExtract(Expr::makeReg(0x4001), i * 8, 8);
        ExprPtr idx = Expr::makeExtract(
            Expr::makeBin(BinOp::And, mb, Expr::makeImm(0xF)), 0, 8);
        ExprPtr sel = Expr::makeImm(0);
        for (int j = 15; j >= 0; --j) {
            sel = Expr::makeSelect(
                Expr::makeBin(BinOp::Eq, idx, Expr::makeImm(j)),
                Expr::makeExtract(Expr::makeReg(0x4000), j * 8, 8), sel);
        }
        pslanes.push_back(Expr::makeSelect(
            Expr::makeBin(BinOp::Eq, Expr::makeExtract(mb, 7, 1),
                          Expr::makeImm(0)),
            sel, Expr::makeImm(0)));
    }
    ExprPtr psjoined;
    uint32_t psAccBits = 0;
    for (size_t i = pslanes.size(); i-- > 0;) {
        psjoined = psjoined ? Expr::makeConcat(psjoined, pslanes[i],
                                               psAccBits, 8)
                            : pslanes[i];
        psAccBits += 8;
    }
    psblock.stmts.push_back(Stmt::makeAssign(0x4002, psjoined));
    psblock.stmts.push_back(Stmt::makeStore(
        Expr::makeReg(8), Expr::makeReg(0x4002), 16));
    psblock.term.kind = TermKind::Return;
    psfn.blocks.push_back(psblock);
    const std::string psout = emitFunction(
        psfn, emptyElf, true,
        nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
        nullptr, nullptr, nullptr, x64Arch());
    CHECK(psout.find("dc_pshufb8x128(") != std::string::npos);
    // A non-splat 16-byte concatenation has a 120-bit accumulated high lane
    // at the root. Its mask must be formed in unsigned __int128; masking with
    // only 0xffffffffffffffff would silently discard bytes 8..14.
    Function gfn;
    gfn.name = "vecbytes";
    gfn.address = 0x3000;
    gfn.entry = 0;
    BasicBlock gblock;
    gblock.id = 0;
    gblock.start = 0x3000;
    gblock.end = 0x3010;
    std::vector<ExprPtr> bytes;
    for (int i = 0; i < 16; ++i)
        // Three rotating bases defeat the two-source permute matcher so
        // the tree exercises the intended verbose shift/or fallback path.
        bytes.push_back(Expr::makeExtract(Expr::makeReg(0x4000 + (i % 3)),
                                          i * 8, 8));
    ExprPtr acc;
    uint32_t accBits = 0;
    for (size_t i = bytes.size(); i-- > 0;) {
        if (!acc) {
            acc = bytes[i];
            accBits = 8;
        } else {
            acc = Expr::makeConcat(acc, bytes[i], accBits, 8);
            accBits += 8;
        }
    }
    gblock.stmts.push_back(Stmt::makeAssign(0x4002, acc));
    gblock.stmts.push_back(Stmt::makeStore(
        Expr::makeReg(8), Expr::makeReg(0x4002), 16));
    gblock.term.kind = TermKind::Return;
    gfn.blocks.push_back(gblock);
    const std::string gout = emitFunction(
        gfn, emptyElf, true,
        nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
        nullptr, nullptr, nullptr, x64Arch());
    CHECK(gout.find("__dc_concat") == std::string::npos);
    CHECK(gout.find("<< 120") != std::string::npos);
    CHECK(gout.find("(unsigned __int128)1) << 120") != std::string::npos);
    CHECK(gout.find("0xffffffffffffffffull)) &") == std::string::npos);
}

void testByteSelectChainCompaction() {
    using namespace dc;

    // pshufb-style variable byte extraction: right-nested
    // Select(Eq(idx,K), Extract(src,K*8,8), rest) chains must print as one
    // shift of the reassembled source, not a ternary mux tree. idx masked
    // to [0,7] with an 8-case chain over a 64-bit source is exact
    // coverage, so no range guard is needed.
    {
        Function fn;
        fn.name = "bsel";
        fn.address = 0x1000;
        fn.entry = 0;
        BasicBlock block;
        block.id = 0;
        block.start = 0x1000;
        block.end = 0x1010;
        const ExprPtr vec = Expr::makeReg(9);   // rsi: index vector byte source
        const ExprPtr ssrc = Expr::makeReg(8);  // rdi: byte source
        const ExprPtr idx = Expr::makeBin(
            BinOp::And, Expr::makeExtract(vec, 8, 8), Expr::makeImm(7));
        ExprPtr chain = Expr::makeImm(0);
        for (int j = 7; j >= 0; --j) {
            chain = Expr::makeSelect(
                Expr::makeBin(BinOp::Eq, idx, Expr::makeImm(j)),
                Expr::makeExtract(ssrc, j * 8, 8), chain);
        }
        block.stmts.push_back(Stmt::makeAssign(1, chain));  // rax
        block.term.kind = TermKind::Return;
        block.term.retVal = Expr::makeReg(1);
        fn.blocks.push_back(block);
        ElfFile elf;
        const std::string out = emitFunction(
            fn, elf, true, nullptr, nullptr, nullptr, nullptr, nullptr,
            nullptr, nullptr, nullptr, nullptr, x64Arch());
        // Compact form: one shift of the source by idx*8 -- the chain must
        // not print as nested `== 0 ?` mux levels.
        if (out.find("== 0 ?") != std::string::npos)
            std::fprintf(stderr, "--- bsel emitted ---\n%s\n------------\n",
                         out.c_str());
        CHECK(out.find("== 0 ?") == std::string::npos);
        CHECK(out.find("* 8") != std::string::npos);
    }

    // Wider-than-coverage index: a byte-wide (unmasked) index feeding the
    // same 8-case chain must keep a range guard -- dropping it would
    // miscompile out-of-range values, which fall to the final else.
    {
        Function fn;
        fn.name = "bselg";
        fn.address = 0x1000;
        fn.entry = 0;
        BasicBlock block;
        block.id = 0;
        block.start = 0x1000;
        block.end = 0x1010;
        const ExprPtr vec = Expr::makeReg(9);
        const ExprPtr ssrc = Expr::makeReg(8);
        const ExprPtr idx = Expr::makeExtract(vec, 8, 8);  // byte-wide [0,255]
        ExprPtr chain = Expr::makeImm(0);
        for (int j = 7; j >= 0; --j) {
            chain = Expr::makeSelect(
                Expr::makeBin(BinOp::Eq, idx, Expr::makeImm(j)),
                Expr::makeExtract(ssrc, j * 8, 8), chain);
        }
        block.stmts.push_back(Stmt::makeAssign(1, chain));
        block.term.kind = TermKind::Return;
        block.term.retVal = Expr::makeReg(1);
        fn.blocks.push_back(block);
        ElfFile elf;
        const std::string out = emitFunction(
            fn, elf, true, nullptr, nullptr, nullptr, nullptr, nullptr,
            nullptr, nullptr, nullptr, nullptr, x64Arch());
        // Guarded form required: `< 8 ?` must survive; the mux tree must not.
        if (out.find("== 0 ?") != std::string::npos)
            std::fprintf(stderr, "--- bselg emitted ---\n%s\n------------\n",
                         out.c_str());
        CHECK(out.find("== 0 ?") == std::string::npos);
        CHECK(out.find("< 8 ?") != std::string::npos);
    }
}

void testWideSliceEmission() {
    using namespace dc;

    // 256-bit memcpy shape: ymm load feeding a ymm store. The lifter splits
    // ymm state into xmmN (low 128) and the 0x620+N hi pseudo; the wide
    // store must decompose into two exact dc_store128 chunk stores — never
    // the truncating narrow-store form — and the wide-load slices must
    // re-base into byte-offset dc_load128 windows.
    {
        Function fn;
        fn.name = "wcopy";
        fn.address = 0x1000;
        fn.entry = 0;
        BasicBlock block;
        block.id = 0;
        block.start = 0x1000;
        block.end = 0x1010;
        const auto addrS = [] { return Expr::makeReg(9); };  // rsi
        const auto addrD = [] { return Expr::makeReg(8); };  // rdi
        const ExprPtr ld = Expr::makeLoad(addrS(), 32, false);
        block.stmts.push_back(Stmt::makeAssign(
            0x4000, Expr::makeExtract(ld, 0, 128)));   // xmm0 <- lo128
        block.stmts.push_back(Stmt::makeAssign(
            0x620, Expr::makeExtract(ld, 128, 128)));  // ymmHi0 <- hi128
        const ExprPtr ymm = Expr::makeConcat(Expr::makeReg(0x620),
                                             Expr::makeReg(0x4000), 128, 128);
        block.stmts.push_back(Stmt::makeStore(addrD(), ymm, 32));
        block.term.kind = TermKind::Return;
        fn.blocks.push_back(block);
        ElfFile elf;
        const std::string out = emitFunction(
            fn, elf, true, nullptr, nullptr, nullptr, nullptr, nullptr,
            nullptr, nullptr, nullptr, nullptr, x64Arch());
        // Two chunk stores: bytes [0,16) and [16,32).
        CHECK(out.find("dc_store128((uintptr_t)(rdi)") != std::string::npos);
        CHECK(out.find("+ 16,") != std::string::npos);
        // The hi-half extract of the 256-bit load reads bytes [16,32).
        if (out.find("dc_load128((uintptr_t)(r8) + 16)") == std::string::npos)
            std::fprintf(stderr, "--- wcopy emitted ---\n%s\n------------\n",
                         out.c_str());
        CHECK(out.find("dc_load128((uintptr_t)(r8) + 16)") != std::string::npos);
        // No truncating narrow-store spelling survives for the wide store.
        CHECK(out.find("*(int64_t *)(rdi)") == std::string::npos);
        CHECK(out.find("unsigned __int128") != std::string::npos);
    }

    // Bitwise lane ops distribute over slicing: a 256-bit Or of two wide
    // concats must slice both operands rather than bail out.
    {
        Function fn;
        fn.name = "wor";
        fn.address = 0x2000;
        fn.entry = 0;
        BasicBlock block;
        block.id = 0;
        block.start = 0x2000;
        block.end = 0x2010;
        const auto mkymm = [](uint32_t hiReg, uint32_t loReg) {
            return Expr::makeConcat(Expr::makeReg(hiReg), Expr::makeReg(loReg),
                                    128, 128);
        };
        const ExprPtr orn = Expr::makeBin(BinOp::Or, mkymm(0x620, 0x4000),
                                          mkymm(0x621, 0x4001));
        block.stmts.push_back(
            Stmt::makeStore(Expr::makeReg(8), orn, 32));
        block.term.kind = TermKind::Return;
        fn.blocks.push_back(block);
        ElfFile elf;
        const std::string out = emitFunction(
            fn, elf, true, nullptr, nullptr, nullptr, nullptr, nullptr,
            nullptr, nullptr, nullptr, nullptr, x64Arch());
        CHECK(out.find("dc_store128((uintptr_t)(rdi)") != std::string::npos);
        CHECK(out.find(" | ") != std::string::npos);
    }

    // 512-bit memcpy shape: the zmm lifter split (xmm + three hi pseudo
    // lanes at 0x620/0x640/0x660) reconstructing a 64-byte store. Every
    // lane must slice out of the 64-byte load into its own width-exact
    // dc_load128 window, and the store must decompose into four exact
    // 16-byte chunks.
    {
        Function fn;
        fn.name = "zcopy";
        fn.address = 0x4000;
        fn.entry = 0;
        BasicBlock block;
        block.id = 0;
        block.start = 0x4000;
        block.end = 0x4010;
        const auto addrS = [] { return Expr::makeReg(9); };
        const auto addrD = [] { return Expr::makeReg(8); };
        const ExprPtr ld = Expr::makeLoad(addrS(), 64, false);
        block.stmts.push_back(Stmt::makeAssign(
            0x4000, Expr::makeExtract(ld, 0, 128)));    // xmm0  <- [0,128)
        block.stmts.push_back(Stmt::makeAssign(
            0x620, Expr::makeExtract(ld, 128, 128)));   // lane1 <- [128,256)
        block.stmts.push_back(Stmt::makeAssign(
            0x640, Expr::makeExtract(ld, 256, 128)));   // lane2 <- [256,384)
        block.stmts.push_back(Stmt::makeAssign(
            0x660, Expr::makeExtract(ld, 384, 128)));   // lane3 <- [384,512)
        const auto lane = [](uint32_t hi, uint32_t lo) {
            return Expr::makeConcat(Expr::makeReg(hi), Expr::makeReg(lo),
                                    128, 128);
        };
        const ExprPtr lo256 = lane(0x620, 0x4000);
        const ExprPtr hi256 = lane(0x660, 0x640);
        const ExprPtr zmm = Expr::makeConcat(hi256, lo256, 256, 256);
        block.stmts.push_back(Stmt::makeStore(addrD(), zmm, 64));
        block.term.kind = TermKind::Return;
        fn.blocks.push_back(block);
        ElfFile elf;
        const std::string out = emitFunction(
            fn, elf, true, nullptr, nullptr, nullptr, nullptr, nullptr,
            nullptr, nullptr, nullptr, nullptr, x64Arch());
        if (out.find("+ 48,") == std::string::npos)
            std::fprintf(stderr, "--- zcopy emitted ---\n%s\n------\n",
                         out.c_str());
        // Four exact chunk stores at 16-byte strides.
        CHECK(out.find("+ 48,") != std::string::npos);
        CHECK(out.find("+ 32,") != std::string::npos);
        CHECK(out.find("+ 16,") != std::string::npos);
        // Lane loads re-base to byte-exact windows.
        CHECK(out.find("dc_load128((uintptr_t)(r8) + 48)") != std::string::npos);
        CHECK(out.find("dc_load128((uintptr_t)(r8) + 32)") != std::string::npos);
        CHECK(out.find("__dc_wide_vector()") == std::string::npos);
    }
}


void maskedLoadProbeN(int nlanes, const char* tag) {
    using namespace dc;
    Function fn;
    fn.name = tag;
    fn.address = 0x1000;
    fn.entry = 0;
    BasicBlock block;
    block.id = 0;
    block.start = 0x1000;
    block.end = 0x1010;
    std::vector<ExprPtr> lanes;
    for (int i = 0; i < nlanes; ++i) {
        ExprPtr ld = Expr::makeLoad(Expr::makeReg(6), 32, false);
        ExprPtr lane = Expr::makeExtract(std::move(ld), i * 8, 8);
        ExprPtr zero = Expr::makeExtract(Expr::makeImm(0), 0, 8);
        ExprPtr sel = Expr::makeSelect(
            Expr::makeExtract(Expr::makeReg(0x700), i, 1),
            std::move(lane), std::move(zero));
        lanes.push_back(std::move(sel));
    }
    ExprPtr acc;
    uint32_t accBits = 0;
    for (size_t i = lanes.size(); i-- > 0;) {
        if (!acc) { acc = std::move(lanes[i]); accBits = 8; }
        else {
            acc = Expr::makeConcat(std::move(acc), std::move(lanes[i]),
                                   accBits, 8);
            accBits += 8;
        }
    }
    block.stmts.push_back(Stmt::makeAssign(0x688, std::move(acc)));
    block.term.kind = TermKind::Return;
    fn.blocks.push_back(block);
    ElfFile elf;
    const std::string out = emitFunction(
        fn, elf, true, nullptr, nullptr, nullptr, nullptr, nullptr,
        nullptr, nullptr, nullptr, nullptr, x64Arch());
    const bool placeholder = out.find("__dc_wide_vector") != std::string::npos;
    if (std::string(tag).find("full") != std::string::npos)
        std::fprintf(stderr, "--- %s ---\n%s\n", tag, out.c_str());
    std::fprintf(stderr, "[mlprobe %s lanes=%d] %s len=%zu\n",
                 tag, nlanes, placeholder ? "PLACEHOLDER" : "ok       ",
                 out.size());
}

void testMaskedLoadSliceProbe() {
    // Masked byte-load lane trees (vpternlog-free vmovdqu8 {k}{z} shape)
    // must slice at every width: the folded Imm zero lane is width-
    // polymorphic and must not poison the select tree's width proof.
    for (int n : {2, 8, 16, 17, 20, 24, 32}) {
        const int nlanes = n;
        using namespace dc;
        Function fn;
        fn.name = "mlprobe";
        fn.address = 0x1000;
        fn.entry = 0;
        BasicBlock block;
        block.id = 0;
        block.start = 0x1000;
        block.end = 0x1010;
        std::vector<ExprPtr> lanes;
        for (int i = 0; i < nlanes; ++i) {
            ExprPtr ld = Expr::makeLoad(Expr::makeReg(6), 32, false);
            ExprPtr lane = Expr::makeExtract(std::move(ld), i * 8, 8);
            ExprPtr zero = Expr::makeExtract(Expr::makeImm(0), 0, 8);
            ExprPtr sel = Expr::makeSelect(
                Expr::makeExtract(Expr::makeReg(0x700), i, 1),
                std::move(lane), std::move(zero));
            lanes.push_back(std::move(sel));
        }
        ExprPtr acc;
        uint32_t accBits = 0;
        for (size_t i = lanes.size(); i-- > 0;) {
            if (!acc) { acc = std::move(lanes[i]); accBits = 8; }
            else {
                acc = Expr::makeConcat(std::move(acc), std::move(lanes[i]),
                                       accBits, 8);
                accBits += 8;
            }
        }
        block.stmts.push_back(Stmt::makeAssign(0x688, std::move(acc)));
        block.term.kind = TermKind::Return;
        fn.blocks.push_back(block);
        ElfFile elf;
        const std::string out = emitFunction(
            fn, elf, true, nullptr, nullptr, nullptr, nullptr, nullptr,
            nullptr, nullptr, nullptr, nullptr, x64Arch());
        if (out.find("__dc_wide_vector") != std::string::npos)
            std::fprintf(stderr, "[mlprobe FAIL lanes=%d]\n", nlanes);
        CHECK(out.find("__dc_wide_vector") == std::string::npos);
        CHECK(out.find("xmm16") != std::string::npos);
    }
}

void testLaneInputProbe() {
    using namespace dc;
    // Vector input lanes live in pseudo-registers (ymm/zmm hi lanes) that
    // no ABI argument position covers. A read-before-write lane is genuine
    // input data: it must surface as a properly typed input parameter, not
    // fold into a never-assigned zero temp.
    Function fn;
    fn.name = "lanein";
    fn.address = 0x1000;
    fn.entry = 0;
    BasicBlock block;
    block.id = 0;
    block.start = 0x1000;
    block.end = 0x1010;
    block.stmts.push_back(Stmt::makeAssign(
        9, Expr::makeReg(0x620)));  // rsi <- ymmHi0 (lane input, no def)
    block.term.kind = TermKind::Return;
    fn.blocks.push_back(block);
    ElfFile elf;
    const std::string out = emitFunction(
        fn, elf, true, nullptr, nullptr, nullptr, nullptr, nullptr,
        nullptr, nullptr, nullptr, nullptr, x64Arch());
    if (out.find("ymm0_hi") == std::string::npos)
        std::fprintf(stderr, "--- lanein emitted ---\n%s\n------------\n",
                     out.c_str());
    CHECK(out.find("ymm0_hi") != std::string::npos);
    CHECK(out.find("r8 = ymm0_hi") != std::string::npos);
    CHECK(out.find("= 0;") == std::string::npos);
}

void testVectorReturnClassification() {
    using namespace dc;
    // Void vector-copy functions leave wide memory lanes in xmm0 at exit;
    // classifyExit must not read that as scalar-FP return evidence. The
    // three-way split: pure wide memory shapes disqualify, scalar-FP loads
    // (fpSize) and FP arithmetic keep the FP verdict.
    const auto sigOf = [](const ExprPtr& xmmValue) {
        Function fn;
        fn.name = "cls";
        fn.address = 0x1000;
        fn.entry = 0;
        BasicBlock block;
        block.id = 0;
        block.start = 0x1000;
        block.end = 0x1010;
        block.stmts.push_back(Stmt::makeAssign(0x4000, xmmValue));  // xmm0
        block.term.kind = TermKind::Return;
        fn.blocks.push_back(block);
        return analyzeSignature(fn, x64Arch()).fpReturn;
    };
    const auto addrS = [] { return Expr::makeReg(9); };
    // Vector memcpy lane: extract of a wide plain load � disqualified.
    CHECK(!sigOf(Expr::makeExtract(Expr::makeLoad(addrS(), 32, false), 0, 128)));
    // Bare wide load (the foldRedundantMasks form) � disqualified.
    CHECK(!sigOf(Expr::makeLoad(addrS(), 32, false)));
    // Wide concat of two plain memory lanes � disqualified.
    CHECK(!sigOf(Expr::makeConcat(
        Expr::makeExtract(Expr::makeLoad(addrS(), 16, false), 0, 128),
        Expr::makeImm(0), 128, 64)));
    // Scalar double load with fpSize metadata, zero-extended into the lane
    // (the vmovsd load form): positive FP evidence wins despite width.
    CHECK(sigOf(Expr::makeConcat(
        Expr::makeImm(0),
        Expr::makeLoad(addrS(), 8, false, 8), 64, 64)));
    // FP arithmetic inside a merge structure: positive evidence.
    CHECK(sigOf(Expr::makeConcat(
        Expr::makeExtract(Expr::makeReg(0x4000), 64, 64),
        Expr::makeBin(BinOp::FAddD, Expr::makeReg(0x4000),
                      Expr::makeReg(0x4001)))));
    // Merge shapes reading vector registers are never disqualified (the
    // movsd register-preserving form and xorpd idioms look like this).
    CHECK(sigOf(Expr::makeConcat(
        Expr::makeExtract(Expr::makeReg(0x4000), 64, 64),
        Expr::makeExtract(Expr::makeLoad(addrS(), 8, false), 0, 64))));
}

void testXmmNarrowBisect() {
    using namespace dc;
    // DIAGNOSTIC: the x64 lifter emits xmm0 = Extract(Load32,0,128) for the
    // low half of a ymm load, yet emitted output narrows the low lane to a
    // 64-bit scalar load. Bisect which pass narrows it.
    const auto build = [] {
        Function fn;
        fn.name = "bisect";
        fn.address = 0x1000;
        fn.entry = 0;
        BasicBlock block;
        block.id = 0;
        block.start = 0x1000;
        block.end = 0x1010;
        const auto addrS = [] { return Expr::makeReg(9); };
        const auto addrD = [] { return Expr::makeReg(8); };
        const ExprPtr ld = Expr::makeLoad(addrS(), 32, false);
        block.stmts.push_back(Stmt::makeAssign(
            0x4000, Expr::makeExtract(ld, 0, 128)));
        block.stmts.push_back(Stmt::makeAssign(
            0x620, Expr::makeExtract(ld, 128, 128)));
        const ExprPtr ymm = Expr::makeConcat(Expr::makeReg(0x620),
                                             Expr::makeReg(0x4000), 128, 128);
        block.stmts.push_back(Stmt::makeStore(addrD(), ymm, 32));
        block.term.kind = TermKind::Return;
        fn.blocks.push_back(block);
        return fn;
    };
    // Report: all load widths in the function + whether xmm0 (0x4000)
    // assignment survives and the shape of its value.
    const auto report = [](const Function& fn, const char* stage) {
        std::string widths;
        uint32_t maxw = 0;
        std::string xmmShape = "absent";
        const std::function<void(const ExprPtr&)> scan = [&](const ExprPtr& e) {
            if (!e) return;
            if (e->kind == Expr::Kind::Load) {
                maxw = std::max(maxw, e->width);
                widths += std::to_string(e->width) + ",";
            }
            scan(e->lhs); scan(e->rhs);
        };
        for (const auto& b : fn.blocks) {
            for (const auto& s : b.stmts) {
                scan(s.value); scan(s.addr);
                if (s.kind == StmtKind::Assign && s.dst == 0x4000 && s.value) {
                    const ExprPtr& v = s.value;
                    if (v->kind == Expr::Kind::Extract && v->lhs &&
                        v->lhs->kind == Expr::Kind::Load)
                        xmmShape = "extract(load" + std::to_string(v->lhs->width) +
                                   "," + std::to_string(v->loBit) + "," +
                                   std::to_string(v->bits) + ")";
                    else if (v->kind == Expr::Kind::Load)
                        xmmShape = "load" + std::to_string(v->width);
                    else
                        xmmShape = "kind" + std::to_string((int)v->kind);
                }
            }
            scan(b.term.retVal); scan(b.term.cond); scan(b.term.targetExpr);
        }
        std::fprintf(stderr, "bisect[%s]: maxload=%u widths=[%s] xmm0=%s\n",
                     stage, maxw, widths.c_str(), xmmShape.c_str());
    };
    {
        Function fn = build();
        report(fn, "raw");
        ElfFile elf;
        prepareCalls(fn, elf, x64Arch());
        report(fn, "prepareCalls");
        simplifyFunction(fn, x64Arch());
        report(fn, "simplify");
    }
    // Phase 2: the emitFunction-internal pipeline.
    for (int stage = 0; stage < 6; ++stage) {
        Function fn = build();
        ElfFile elf;
        prepareCalls(fn, elf, x64Arch());
        simplifyFunction(fn, x64Arch());
        if (stage >= 1) foldTailCallArgs(fn, x64Arch());
        if (stage >= 2) splitLoopSteps(fn, x64Arch());
        if (stage >= 3) recoverArithIdioms(fn, x64Arch());
        if (stage >= 4) foldRedundantMasks(fn, x64Arch());
        const char* names[] = {"emit+none", "emit+tailcall", "emit+loopsteps",
                               "emit+arithidioms", "emit+redundantmasks",
                               "emit+full"};
        if (stage == 5) {
            // Regression assertions: the ymm-copy shape must carry exact
            // semantics for every byte of the low xmm lane. The historical
            // bug chain — foldRedundantMasks drops the (genuinely redundant)
            // extract of the 32-byte load, then emission scalarized the
            // 256-bit load to uint64_t and the declaration fold bypassed
            // the companion split — zeroed bits [127:64].
            ElfFile elf2;
            const std::string out = emitFunction(
                fn, elf2, true, nullptr, nullptr, nullptr, nullptr, nullptr,
                nullptr, nullptr, nullptr, nullptr, x64Arch());
            if (out.find("dc_load128((uintptr_t)(r8))") == std::string::npos)
                std::fprintf(stderr, "--- bisect emitted ---\n%s\n------\n",
                             out.c_str());
            // The low 128 bits of the 32-byte load reach the lane split.
            CHECK(out.find("dc_load128((uintptr_t)(r8))") != std::string::npos);
            // Both lanes of xmm0 come from the split, not a zeroed companion.
            CHECK(out.find("xmm0_hi = (uint64_t)((vtmp) >> 64)") !=
                  std::string::npos);
            // The scalarized narrowing form is gone.
            CHECK(out.find("double xmm0 = dc_u64d((uint64_t)(uintptr_t)(*(uint64_t *)") ==
                  std::string::npos);
            continue;
        }
        report(fn, names[stage]);
    }
}

void testPshufbMaskBisect() {
    using namespace dc;
    // DIAGNOSTIC: liftPshufb encodes the byte-permute index as
    // maskTo(And(mb, 0xF), 8) -- hardware uses only the low nibble -- but
    // emission-time IR compares bare byte extractions with no mask. Bisect
    // which pipeline stage drops the And. The mask is semantically
    // required: for mask bytes in [16,127] hardware selects byte (v&0xF)
    // but an unmasked chain yields the final-else zero.
    const auto build = [] {
        Function fn;
        fn.name = "pbisect";
        fn.address = 0x1000;
        fn.entry = 0;
        BasicBlock block;
        block.id = 0;
        block.start = 0x1000;
        block.end = 0x1010;
        const ExprPtr vm = Expr::makeReg(0x4001);   // xmm1 container pseudo
        const ExprPtr vs = Expr::makeReg(0x4000);   // xmm0 container pseudo
        const ExprPtr mb = Expr::makeExtract(vm, 120, 8);  // byte 15
        const ExprPtr idx = Expr::makeExtract(
            Expr::makeBin(BinOp::And, mb, Expr::makeImm(0xF)), 0, 8);
        ExprPtr chain = Expr::makeImm(0);
        for (int j = 15; j >= 0; --j) {
            chain = Expr::makeSelect(
                Expr::makeBin(BinOp::Eq, idx, Expr::makeImm(j)),
                Expr::makeExtract(vs, j * 8, 8), chain);
        }
        block.stmts.push_back(Stmt::makeAssign(1, chain));
        block.term.kind = TermKind::Return;
        block.term.retVal = Expr::makeReg(1);
        fn.blocks.push_back(block);
        return fn;
    };
    // Report whether the chain comparisons still carry the And mask:
    // count Eq operands that are And(x,0xF)-ish vs bare Extracts.
    const auto report = [](const Function& fn, const char* stage) {
        int masked = 0, bare = 0, other = 0;
        const std::function<void(const ExprPtr&)> scan = [&](const ExprPtr& e) {
            if (!e) return;
            if (e->kind == Expr::Kind::Bin && e->binOp == BinOp::Eq) {
                const ExprPtr sides[2] = {e->lhs, e->rhs};
                for (const auto& s : sides) {
                    if (!s || s->kind == Expr::Kind::Imm) continue;
                    if (s->kind == Expr::Kind::Bin && s->binOp == BinOp::And)
                        ++masked;
                    else if (s->kind == Expr::Kind::Extract) {
                        // And-inside-extract still counts as masked.
                        if (s->lhs && s->lhs->kind == Expr::Kind::Bin &&
                            s->lhs->binOp == BinOp::And)
                            ++masked;
                        else
                            ++bare;
                    } else
                        ++other;
                }
            }
            scan(e->lhs); scan(e->rhs); scan(e->selElse);
        };
        for (const auto& b : fn.blocks) {
            for (const auto& s : b.stmts) scan(s.value);
            scan(b.term.retVal);
        }
        std::fprintf(stderr, "pbisect[%s]: masked=%d bare=%d other=%d\n",
                     stage, masked, bare, other);
    };
    {
        Function fn = build();
        report(fn, "raw");
        ElfFile elf;
        prepareCalls(fn, elf, x64Arch());
        report(fn, "prepareCalls");
        simplifyFunction(fn, x64Arch());
        report(fn, "simplify");
        foldTailCallArgs(fn, x64Arch());
        report(fn, "tailcall");
        splitLoopSteps(fn, x64Arch());
        report(fn, "loopsteps");
        recoverArithIdioms(fn, x64Arch());
        report(fn, "arithidioms");
        foldRedundantMasks(fn, x64Arch());
        report(fn, "redundantmasks");
        // Regression: the pshufb index mask is semantically required and
        // must survive the entire emit-prep pipeline. possOnes used to
        // report zero for extractions at bits >= 64 (the 64-bit domain
        // boundary), making the mask look redundant to foldRedundantMasks
        // -- vector pseudo-registers are 128-bit containers, so those
        // extraction windows genuinely carry data.
        int maskedFinal = 0;
        const std::function<void(const ExprPtr&)> scanM = [&](const ExprPtr& e) {
            if (!e) return;
            if (e->kind == Expr::Kind::Bin && e->binOp == BinOp::And &&
                ((e->rhs && e->rhs->kind == Expr::Kind::Imm &&
                  e->rhs->imm == 0xF) ||
                 (e->lhs && e->lhs->kind == Expr::Kind::Imm &&
                  e->lhs->imm == 0xF)))
                ++maskedFinal;
            scanM(e->lhs); scanM(e->rhs); scanM(e->selElse);
        };
        for (const auto& b2 : fn.blocks) {
            for (const auto& s2 : b2.stmts) scanM(s2.value);
            scanM(b2.term.retVal);
        }
        CHECK(maskedFinal == 16);
        if (maskedFinal != 16)
            std::fprintf(stderr, "pshufb mask-drop regression: masked=%d\n",
                         maskedFinal);
    }
}

void testTerminatorSplitEmission() {
    using namespace dc;
    // Scratch repro for the terminator-targeted switch emission issue:
    // case 141 enters a shared tail that is ONLY a return; the head
    // fragment computes rax = rax*3+798 before its own duplicated
    // return. Correct output: case 141 must return the UNMODIFIED input.
    Function fn;
    fn.name = "tsplit"; fn.address = 0x1000; fn.entry = 0;
    BasicBlock bd;
    bd.id = 0; bd.start = 0x1000; bd.end = 0x1010;
    bd.term.kind = TermKind::IndirectJump;
    bd.term.isSwitch = true;
    bd.term.switchIndex = Expr::makeReg(1);
    bd.term.switchCases = {{0, 0x1040}, {141, 0x1043}};
    bd.term.switchDefault = 0x1060;
    bd.succ = {1, 2, 3};
    // head fragment @0x1040: lea arithmetic then its duplicated ret.
    BasicBlock bh;
    bh.id = 1; bh.start = 0x1040; bh.end = 0x1043;
    bh.stmts.push_back(Stmt::makeAssign(
        1, Expr::makeBin(BinOp::Add,
                         Expr::makeBin(BinOp::Mul, Expr::makeReg(1),
                                       Expr::makeImm(3)),
                         Expr::makeImm(798))));
    bh.term.kind = TermKind::Return;
    bh.term.retVal = Expr::makeReg(1);
    // shared tail @0x1043: just the return of the unmodified input.
    BasicBlock bt;
    bt.id = 2; bt.start = 0x1043; bt.end = 0x1044;
    bt.term.kind = TermKind::Return;
    bt.term.retVal = Expr::makeReg(1);
    // default @0x1060.
    BasicBlock bdf;
    bdf.id = 3; bdf.start = 0x1060; bdf.end = 0x1064;
    bdf.term.kind = TermKind::Return;
    bdf.term.retVal = Expr::makeReg(1);
    fn.blocks = {bd, bh, bt, bdf};
    ElfFile elf;
    const std::string out = emitFunction(
        fn, elf, true, nullptr, nullptr, nullptr, nullptr, nullptr,
        nullptr, nullptr, nullptr, nullptr, x64Arch());
    // The terminator-entered arm (case 141) must print the UNMODIFIED
    // input: the head fragment's arithmetic belongs only to case 0.
    // Regression pin for the emission-side case-arm resolution that the
    // splitBlockAtLeader terminator-entry veto historically guarded.
    const std::string headArith = "rax * (int64_t)(3) + 798";
    const size_t c0 = out.find("case 0:");
    const size_t c141 = out.find("case 141:");
    const size_t dflt = out.find("default:");
    CHECK(c0 != std::string::npos && c141 != std::string::npos &&
              dflt != std::string::npos,
          "tsplit: all switch arms present");
    CHECK(out.find(headArith, c0) < c141,
          "tsplit: case 0 computes the lea arithmetic");
    const size_t ret141 = out.find("return rax;", c141);
    CHECK(ret141 != std::string::npos && ret141 < dflt,
          "tsplit: case 141 returns the unmodified input");
    CHECK(out.find(headArith, c141) == std::string::npos ||
              out.find(headArith, c141) > dflt,
          "tsplit: case 141 does NOT print the head arithmetic");
}

void testDagMemoization() {
    using namespace dc;

    // A large pure subtree shared across multiple uses in one statement
    // must hoist into a braced local temp instead of printing inline at
    // every occurrence -- deeply-shared vector shapes printed the same
    // dc_load128 node hundreds of times inside single statements.
    {
        Function fn;
        fn.name = "dagm";
        fn.address = 0x1000;
        fn.entry = 0;
        BasicBlock block;
        block.id = 0;
        block.start = 0x1000;
        block.end = 0x1010;
        const ExprPtr ld = Expr::makeLoad(Expr::makeReg(8), 8, false);
        // shared = ((L << 13) | (L >> 7)) & 0xffff -- big enough to
        // exceed the inline-twice floor, used four times.
        const ExprPtr shared = Expr::makeBin(
            BinOp::And,
            Expr::makeBin(BinOp::Or,
                          Expr::makeBin(BinOp::Shl, ld, Expr::makeImm(13)),
                          Expr::makeBin(BinOp::Shr, ld, Expr::makeImm(7))),
            Expr::makeImm(0xffff));
        ExprPtr acc = shared;
        for (int k = 0; k < 3; ++k)
            acc = Expr::makeBin(BinOp::Add, acc, shared);
        // Second assignment to the same register: first-assignments fold
        // into the declaration path, which bypasses stmtText (and thus the
        // memoization) entirely -- corpus giant-lines are non-folded
        // assignments, the path this test exercises.
        block.stmts.push_back(Stmt::makeAssign(1, Expr::makeImm(0)));
        block.stmts.push_back(Stmt::makeAssign(1, acc));
        block.term.kind = TermKind::Return;
        block.term.retVal = Expr::makeReg(1);
        fn.blocks.push_back(block);
        ElfFile elf;
        const std::string out = emitFunction(
            fn, elf, true, nullptr, nullptr, nullptr, nullptr, nullptr,
            nullptr, nullptr, nullptr, nullptr, x64Arch());
        if (out.find("dcm0") == std::string::npos)
            std::fprintf(stderr, "--- dagm emitted ---\n%s\n------------\n",
                         out.c_str());
        CHECK(out.find("dcm0") != std::string::npos);
        // The shared tree prints once inside the temp declaration; the
        // use sites reference the temp name.
        CHECK(out.find("uint64_t dcm0 = ") != std::string::npos);
    }

    // Soundness: a partial operation (division) shared inside a select
    // ARM must NOT hoist into an unconditional temp -- hoisting would
    // evaluate a division the guard excluded (zero-divisor trap). The
    // select itself is made non-hoistable with a register else-arm, so
    // correct output has no dcm temps at all.
    {
        Function fn;
        fn.name = "dagdiv";
        fn.address = 0x1000;
        fn.entry = 0;
        BasicBlock block;
        block.id = 0;
        block.start = 0x1000;
        block.end = 0x1010;
        const ExprPtr num =
            Expr::makeLoad(Expr::makeReg(8), 8, false);
        const ExprPtr den = Expr::makeLoad(
            Expr::makeBin(BinOp::Add, Expr::makeReg(8), Expr::makeImm(8)),
            8, false);
        // kIntrinsicDivNQ (19): division intrinsics are the regression
        // shape -- plain binop division was always flagged, but an
        // intrinsic division nested inside a hoistable candidate was
        // invisible to the original partial-op scan (no args walk, no
        // intrinsic check). quot is not itself hoistable (intrinsic
        // kind), but the Add wrapping it IS -- the hoisting decision
        // must see the division through the candidate's descendants.
        const ExprPtr quot = Expr::makeIntrinsic(
            19, {num, den, Expr::makeImm(8), Expr::makeImm(0)});
        // shared is the hoistable candidate (integer binop, count 2)
        // with the division intrinsic buried inside it; wrapping it in
        // a second use makes shared itself the shared node.
        const ExprPtr shared = Expr::makeBin(BinOp::Add, quot,
                                             Expr::makeImm(7));
        const ExprPtr arm = Expr::makeBin(BinOp::Mul, shared, shared);
        const ExprPtr sel = Expr::makeSelect(Expr::makeReg(2), arm,
                                             Expr::makeReg(1));
        block.stmts.push_back(Stmt::makeAssign(1, Expr::makeImm(0)));
        block.stmts.push_back(Stmt::makeAssign(1, sel));
        block.term.kind = TermKind::Return;
        block.term.retVal = Expr::makeReg(1);
        fn.blocks.push_back(block);
        ElfFile elf;
        const std::string out = emitFunction(
            fn, elf, true, nullptr, nullptr, nullptr, nullptr, nullptr,
            nullptr, nullptr, nullptr, nullptr, x64Arch());
        if (out.find("dcm") != std::string::npos)
            std::fprintf(stderr, "--- dagdiv emitted ---\n%s\n------\n",
                         out.c_str());
        CHECK(out.find("dcm") == std::string::npos);
    }

    // FP bit-reinterpretation prints through the short dc_d64u helper,
    // not the 65-char inline union pun.
    {
        Function fn;
        fn.name = "fpun";
        fn.address = 0x1000;
        fn.entry = 0;
        BasicBlock block;
        block.id = 0;
        block.start = 0x1000;
        block.end = 0x1010;
        // xmm0 (reg 0x4000-class fp register on x64: use the arch fp
        // reg) byte extraction forces bit-space reinterpretation.
        const ArchInfo& a = x64Arch();
        uint32_t xmm = 0;
        for (uint32_t r = 0; r < 0x8000 && !xmm; ++r)
            if (a.regs.isFp(r)) xmm = r;
        const ExprPtr byteAccess =
            Expr::makeExtract(Expr::makeReg(xmm), 8, 8);
        block.stmts.push_back(Stmt::makeAssign(1, byteAccess));
        block.term.kind = TermKind::Return;
        block.term.retVal = Expr::makeReg(1);
        fn.blocks.push_back(block);
        ElfFile elf;
        const std::string out = emitFunction(
            fn, elf, true, nullptr, nullptr, nullptr, nullptr, nullptr,
            nullptr, nullptr, nullptr, nullptr, x64Arch());
        CHECK(out.find("union { double d; uint64_t u; }") ==
              std::string::npos);
    }
}

void testSignExtHonestPrint() {
    using namespace dc;
    // SignExt with a standard-width source prints the honest signed
    // widening cast chain — the signed-overflow detection idioms the x64
    // lifter emits are wrong under the zero-extending placeholder.
    Function fn;
    fn.name = "sexts";
    fn.address = 0x1000;
    fn.entry = 0;
    BasicBlock block;
    block.id = 0;
    block.start = 0x1000;
    block.end = 0x1010;
    const auto addr = [] { return Expr::makeReg(8); };  // rdi
    const auto w32 = [] { return Expr::makeExtract(Expr::makeReg(3), 0, 32); };
    const auto w8 = [] { return Expr::makeExtract(Expr::makeReg(2), 0, 8); };
    block.stmts.push_back(Stmt::makeStore(
        addr(), Expr::makeSignExt(w32(), 64), 8));
    block.stmts.push_back(Stmt::makeStore(
        addr(), Expr::makeSignExt(w8(), 64), 8));
    // Masked-width operand: `x & (2^24 - 1)` carries only 24 low bits, so
    // the intended sign extension is from bit 23 — honest C renders it
    // with the shift idiom rather than the (zero-extending) placeholder.
    block.stmts.push_back(Stmt::makeStore(
        addr(),
        Expr::makeSignExt(
            Expr::makeBin(BinOp::And,
                          Expr::makeExtract(Expr::makeReg(3), 0, 64),
                          Expr::makeImm(0xFFFFFF)),
            64),
        8));
    // Width-metadata survival regression: emission-prep range folding can
    // prove the count fits in 32 bits and remove the width-carrying Extract
    // child. The SignExt node itself must still remember that its source
    // width is 32; otherwise the printer loses the sign position and falls
    // back to the placeholder even though the lifter's W-op semantics are
    // exact here.
    block.stmts.push_back(Stmt::makeStore(
        addr(),
        Expr::makeSignExt(
            Expr::makeExtract(
                Expr::makeUn(UnOp::Ctz, Expr::makeReg(4)), 0, 32),
            64),
        8));
    block.term.kind = TermKind::Return;
    fn.blocks.push_back(block);

    ElfFile emptyElf;
    const std::string out = emitFunction(
        fn, emptyElf, true,
        nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
        nullptr, nullptr, nullptr, x64Arch());
    size_t i32Casts = 0;
    for (size_t pos = out.find("(int64_t)(int32_t)"); pos != std::string::npos;
         pos = out.find("(int64_t)(int32_t)", pos + 1))
        ++i32Casts;
    CHECK(i32Casts >= 2);  // direct 32-bit source + rewritten ctz source
    CHECK(out.find("(int64_t)(int8_t)") != std::string::npos);
    // 24-bit masked operand: sign extension from bit 23 via the shift
    // idiom — `(int64_t)((uint64_t)(v) << 40) >> 40`.
    CHECK(out.find("<< 40) >> 40") != std::string::npos);
    // Negative control: no placeholder for standard-width or
    // masked-width sources.
    CHECK(out.find("__dc_sext") == std::string::npos);
}

void testCountOpEmission() {
    using namespace dc;
    const auto emitCount = [](const ArchInfo& arch, const ExprPtr& value,
                              uint32_t storeWidth) {
        Function fn;
        fn.name = "countops";
        fn.address = 0x1000;
        fn.entry = 0;
        BasicBlock block;
        block.id = 0;
        block.start = 0x1000;
        block.end = 0x1010;
        block.stmts.push_back(Stmt::makeStore(Expr::makeReg(8), value,
                                              storeWidth));
        block.term.kind = TermKind::Return;
        fn.blocks.push_back(block);
        ElfFile emptyElf;
        return emitFunction(fn, emptyElf, true,
                            nullptr, nullptr, nullptr, nullptr, nullptr,
                            nullptr, nullptr, nullptr, nullptr, arch);
    };

    // RV64 Zbb counts the full XLEN domain even when the low 32 bits are
    // zero. The printer must use the long-long builtin and 64 zero case.
    const std::string rv64Out = emitCount(
        rv64Arch(), Expr::makeUn(UnOp::Ctz, Expr::makeReg(3), 64), 8);
    CHECK(rv64Out.find("__builtin_ctzll") != std::string::npos);
    CHECK(rv64Out.find(": 64)") != std::string::npos);
    CHECK(rv64Out.find("__builtin_ctz((unsigned int)") ==
          std::string::npos);

    // Narrow x86 bit scans count only the low machine operand bits. Range
    // folding is allowed to delete the Extract, but countBits preserves
    // the 16-bit domain for both the zero guard and the fallback.
    const std::string x16Out = emitCount(
        x64Arch(),
        Expr::makeUn(UnOp::Ctz,
                     Expr::makeExtract(Expr::makeReg(3), 0, 16), 16),
        2);
    CHECK(x16Out.find("__builtin_ctz") != std::string::npos);
    CHECK(x16Out.find("0xffffu") != std::string::npos);
    CHECK(x16Out.find(": 16)") != std::string::npos);
    CHECK(x16Out.find("__builtin_ctzll") == std::string::npos);

    // Narrow CLZ shifts the truncated value into the unsigned-int top bit;
    // using the raw 32-bit builtin without the adjustment would count the
    // upper zero padding as machine leading zeros.
    const std::string clz16Out = emitCount(
        x64Arch(),
        Expr::makeUn(UnOp::Clz,
                     Expr::makeExtract(Expr::makeReg(3), 0, 16), 16),
        2);
    CHECK(clz16Out.find("__builtin_clz") != std::string::npos);
    CHECK(clz16Out.find("<< 16") != std::string::npos);
    CHECK(clz16Out.find(": 16)") != std::string::npos);

    // Legacy/RV32-width counts keep the original 32-bit rendering.
    const std::string rv32Out = emitCount(
        rv32Arch(), Expr::makeUn(UnOp::Ctz, Expr::makeReg(3), 32), 4);
    CHECK(rv32Out.find("__builtin_ctz((unsigned int)") !=
          std::string::npos);
    CHECK(rv32Out.find(": 32)") != std::string::npos);
}

void testConcatWidthMetadata() {
    using namespace dc;
    // A 16-bit x86 partial-register write is hi[63:16] : low[15:0].
    // Range folding may delete the low ZeroExt because the masked count
    // already fits in 16 bits; Concat must retain the lane layout itself.
    const ExprPtr hi = Expr::makeExtract(Expr::makeReg(1), 16, 48);  // rax
    const ExprPtr lowBase = Expr::makeBin(
        BinOp::And, Expr::makeReg(8), Expr::makeImm(0xffff));        // rdi
    const ExprPtr lo = Expr::makeZeroExt(lowBase, 16);
    const ExprPtr cat = Expr::makeConcat(hi, lo);
    CHECK(cat->kind == Expr::Kind::Concat);
    CHECK(concatHiWidth(cat) == 48);
    CHECK(concatLoWidth(cat) == 16);
    CHECK(cat->bits == 64);

    Function fn;
    fn.name = "concat16";
    fn.address = 0x1000;
    fn.entry = 0;
    BasicBlock block;
    block.id = 0;
    block.start = 0x1000;
    block.end = 0x1010;
    block.stmts.push_back(Stmt::makeAssign(1, cat));
    block.term.kind = TermKind::Return;
    fn.blocks.push_back(block);

    foldRedundantMasks(fn, x64Arch());
    const ExprPtr& folded = fn.blocks[0].stmts[0].value;
    CHECK(folded && folded->kind == Expr::Kind::Concat);
    if (!folded || folded->kind != Expr::Kind::Concat) return;
    CHECK(folded->rhs != lo);  // slice_range removed the redundant ZeroExt
    CHECK(sameExpr(folded->rhs, lowBase));
    CHECK(concatHiWidth(folded) == 48);
    CHECK(concatLoWidth(folded) == 16);
    CHECK(folded->bits == 64);

    // Reconstruction APIs preserve the same metadata when substituting a
    // register inside either lane.
    std::unordered_map<uint32_t, ExprPtr> defs;
    defs.emplace(8, Expr::makeReg(7));
    const ExprPtr subst = resolveRegExprs(folded, defs);
    CHECK(subst && subst->kind == Expr::Kind::Concat);
    CHECK(concatHiWidth(subst) == 48);
    CHECK(concatLoWidth(subst) == 16);
    CHECK(subst->bits == 64);

    // The printer uses the preserved low-lane width as the shift count and
    // therefore does not fall back to the layout-less placeholder.
    const std::string text = formatExpr(folded, x64Arch());
    CHECK(text.find("__dc_concat") == std::string::npos);
    CHECK(text.find("<< 16") != std::string::npos);
    CHECK(text.find("0xffffull") != std::string::npos);

    // Lane widths are semantic identity: otherwise identical nodes with
    // different low widths must not hash-cons together.
    const ExprPtr a16 = Expr::makeConcat(hi, lowBase, 48, 16);
    const ExprPtr a24 = Expr::makeConcat(hi, lowBase, 40, 24);
    CHECK(!sameExpr(a16, a24));
    CHECK(a16.get() != a24.get());
}

void testExtractPrintCompaction() {
    using namespace dc;
    // Width-exact slices print the idiomatic C form: no zero shift, no
    // redundant mask (the outer cast truncates to the same bits), and no
    // container conversion when no shift remains. Non-exact bitfield
    // widths must keep their mask — dropping it would widen the value.
    Function fn;
    fn.name = "extracts";
    fn.address = 0x1000;
    fn.entry = 0;
    BasicBlock block;
    block.id = 0;
    block.start = 0x1000;
    block.end = 0x1010;
    const auto reg3 = [] { return Expr::makeReg(3); };  // rdx
    const auto addr = [] { return Expr::makeReg(8); };  // rdi
    // Stores are side effects: the extracts must survive to the printer.
    block.stmts.push_back(Stmt::makeStore(
        addr(), Expr::makeExtract(reg3(), 0, 8), 1));  // exact, lo == 0
    block.stmts.push_back(Stmt::makeStore(
        addr(), Expr::makeExtract(reg3(), 8, 8), 1));  // exact, shifted
    block.stmts.push_back(Stmt::makeStore(
        addr(), Expr::makeExtract(reg3(), 0, 3), 1));  // bitfield, lo == 0
    block.stmts.push_back(Stmt::makeStore(
        addr(), Expr::makeExtract(reg3(), 5, 3), 1));  // bitfield, shifted
    block.term.kind = TermKind::Return;
    fn.blocks.push_back(block);

    ElfFile emptyElf;
    const std::string out = emitFunction(
        fn, emptyElf, true,
        nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
        nullptr, nullptr, nullptr, x64Arch());
    // Exact-width compaction: the canonical `(uint8_t)(rdx)` form.
    CHECK(out.find("(uint8_t)(rdx)") != std::string::npos);
    // Shifted exact width drops only the mask — shift and container stay.
    CHECK(out.find("(uint8_t)(((uint64_t)(rdx) >> 8))") != std::string::npos);
    CHECK(out.find(">> 8) & 0xffull") == std::string::npos);
    // Negative controls: bitfield widths keep their masks in both forms.
    CHECK(out.find("& 0x7ull") != std::string::npos);
    CHECK(out.find(">> 5) & 0x7ull") != std::string::npos);
    // The zero shift is gone everywhere.
    CHECK(out.find(">> 0)") == std::string::npos);
}

int main() {
    // Solver-backed passes cap each Z3 check() at ~100ms wall-clock; on an
    // oversubscribed machine (ctest -j) a trivially-provable query can
    // exceed that and flip a pass to its conservative no-fold path,
    // making proof-dependent checks flaky. Give this process a generous
    // budget — the per-function check-count caps still bound total time.
#ifdef _WIN32
    _putenv("DC_SMT_TIMEOUT_MS=2000");
#else
    setenv("DC_SMT_TIMEOUT_MS", "2000", 0);
#endif
    testDecode();
    testLift();
    testInsnAddr();
    testExpressions();
    testIrV2Nodes();
    testExprInternReclaimsDead();
    testRv32Wrap();
    testRv32DivRem();
    testMulHigh();
    testIdiomFolds();
    testFoldRedundantMasks();
    testFoldOpaquePredicates();
    testFoldOpaquePredicatesPath();
    testTailCallArgsKept();
    testPrepareCallsTrimsArgs();
    testCallArgSetupSurvivesPropagation();
    testDeadStoreSweep();
    testStoreLoadForwarding();
    testNarrowStoreLoadForwarding();
    testOffsetStoreLoadForwarding();
    testCrossBlockStoreLoadForwarding();
    testAbiReadWriteModels();
    testInferRegTypes();
    testInferRegTypesRustNiche();
    testWordTypeNames64();
    testDeadCallResults();
    testEmitForLoop();
    testEmitForInitFold();
    testEmitDoWhile();
    testEmitDoWhileBodyGuard();
    testEmitGuardedWhileCondReads();
    testEmitMultiExitLoop();
    testVoidReturns();
    testEntryConstProp();
    testLivenessParams();
    testCallArgsLoop();
    testDecodeRvc();
    testRvcExpand();
    testRvcEmuParity();
    testElfLoader();
    testElfRelocations();
    testRelocatable();
    testBinaryImage();
    testBinaryImageElf64();
    testBinaryImageFirmware();
    testBinaryImagePe();
    testBinaryImageMachO();
    testIndirectJumpCfg();
    testCondIndirectJump();
    testEmitPolish();
    testFrameRecovery();
    testFrameRecoveryAbort();
    testFrameRecoveryOverlapAbort();
    testFramePointerRecovery();
    testFrameStructRecovery();
    testSignatureAndSimplify();
    testSsaStraightLine();
    testSsaDiamondPhi();
    testSsaLoopPhi();
    testSsaCallClobber();
    testSsaPropagation();
    testCse();
    testVersionDce();
    testX64SignatureAbiOrder();
    testPathConditions();
    testUnflatten();
    testMbaSimplify();
    testSolverDeobfuscate();
    testSolverDeobfuscatePath();
    testEntropy();
    testReturnValueFolding();
    testCrossBlockCse();
    testSplitLoopSteps();
    testFoldTailCallArgs();
    testDropRedundantZeroInits();
    testJumpToSharedReturn();
    testStoreAddrInliningRepro();
    testAdjacentAssignMerge();
    testImpureSingleUseInline();
    testSelfRefInline();
    testFoldConstCalls();
    testFoldPow2DivRem();
    testFoldGuardedElseReturn();
    testEmitFrameSlots();
    testSplitRegVersions();
    testSplitRegVersionsDeadMerge();
    testSplitRegVersionsBareReturn();
    testPtrPtrArith();
    testPtrDifference();
    testSignedComparisonScalarTypes();
    testSplitRegVersionsCopySource();
    testSplitRegVersionsCounterPointer();
    testSplitRegVersionsMemcmpShape();
    testSplitRegVersionsIRv2Rewrite();
    testFlagCarrySubPointerCompare();
    testPtrObjAssignCast();
    testStringUseAnnotation();
    testStructurerContinueArm();
    testStructurerRedundantElse();
    testStructurerCondChain();
    testStructurerCondChainOutsidePred();
    testStructurerElseIf();
    testStructurerElseIfChain();
    testStructurerElseIfOutsidePred();
    testStructurerElseIfStmtPrefix();
    testRedundantLoadElim();
    testCoalescePseudoRegs();
    testAnnotateCallArgsIdempotent();
    testMergeIdenticalReturns();
    testRecoverArithIdioms();
    testStructurerSelfLoopDoWhile();
    testStructurerSplitConditionWhile();
    testStringLiteralReturnType();
    testDwarfParse();
    testDwarfMalformed();
    testDwarfEntryValueAndSplit();
    testDwarfPackage();
    testSourceLineMarks();
    testProjectSaveLoad();
    testBitmanipDecode();
    testBitmanipEmu();
    testZicsr();
    testAtomic();
    testInterpAuditFixes();
    testFp();
    testEmitAuditFixes();
    testFpAbi();
    testVector128Emission();
    testTerminatorSplitEmission();
    testDagMemoization();
    testPshufbMaskBisect();
    testByteSelectChainCompaction();
    testWideSliceEmission();
    testMaskedLoadSliceProbe();
    testLaneInputProbe();
    testVectorReturnClassification();
    testXmmNarrowBisect();
    testSignExtHonestPrint();
    testConcatWidthMetadata();
    testCountOpEmission();
    testExtractPrintCompaction();
    testFpCallSignatures();
    testBitfieldRecovery();
    testStringObjectNotScalarCollapsed();
    testStructRecovery();
    testDwarfTypeNames();
    testBitfieldExtended();
    testFrameBitfieldRecovery();
    testIsaDecodeRegressions();
    testDecodeFuzz();
    testExternRelocations();
    testTrapReturnSignature();
    testA64SyscallArity();
    testX64SyscallArity();
    testRvSyscallArity();
    testSretDetection();
    testIndirectCallTargetSets();
    testTableCallTargets();
    testVarArgsDetection();
    testSwitchEnumRecovery();
    testCompareChainSwitch();
    testParamRanking();
    testConstInitRecovery();
    testReSsaFreshSnapshot();
    testRiscvAsm();
    testDeobfuscateControlFlow();
    testDeobfuscateControlFlowRecovery();
    testFoldOpaquePredicatesSsa();
    testDeobfCfgSsaLeaves();
    testPropagateCallConstants();
    testPropagateReturnConstants();
    testReprojDirtyPropagation();
    failures += runStrippedTests();
    failures += runSwitchTests();
    failures += runDbTests();
    if (failures != 0) {
        std::cerr << failures << " test(s) failed\n";
        return 1;
    }
    std::cout << "all tests passed\n";
    return 0;
}
