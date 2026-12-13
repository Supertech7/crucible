// RV64 IR-v2 lifter (BUILD_PLAN Phase 2, RV64 backend).
//
// Mirrors liftInsn (src/riscv.cpp) with 64-bit semantics:
//   * Register values are 64-bit. Immediates sign-extend to XLEN: lui
//     produces sext32(imm20 << 12) (insn.imm already holds the signed
//     32-bit pattern), auipc/jal/branch targets are full 64-bit Addr.
//   * Loads/stores: ld/sd are width-8; lw/lwu keep width-4 with
//     signExt=true/false (the Load node's extension target is the
//     architectural register width — 64 on RV64).
//   * W-suffix ops (addw/subw/sllw/srlw/sraw/mulw/divw/divuw/remw/remuw
//     addiw/slliw/srliw/sraiw and slli.uw/add.uw/shNadd.uw) compute on the low 32 bits and
//     sign-extend (or zero-extend, for the .uw forms) the result to 64.
//     They are expressed with the IR v2 Extract/SignExt/ZeroExt nodes:
//         sext32(e) = SignExt(Extract(e, 0, 32), 64)
//         zext32(e) = ZeroExt(Extract(e, 0, 32), 64)
//     For div/rem the operands are first normalized to canonical 64-bit
//     values (sext for signed, zext for unsigned) so the 64-bit BinOp
//     division yields the same quotient/remainder as the 32-bit machine
//     op; the outer Extract+SignExt then reproduces the spec's
//     sign-extended 32-bit result, including the INT_MIN/-1 overflow
//     case (64-bit quotient 2^31 truncates back to -2^31).
//   * Shifts use a 6-bit amount: register forms mask rs2 with 63,
//     immediate forms carry the raw shamt in insn.imm.
//   * Known IR limitation (documented, not worked around): Expr::makeBin
//     constant-folds Imm+Imm through evalBin, which wraps at 32 bits.
//     On RV64 a folded 64-bit constant expression can therefore wrap
//     early. This is an IR-wide assumption (bits=32 on Imm/Reg nodes)
//     that the Phase-3 type system / arch-aware passes must address;
//     the lifter emits the correct node structure regardless.
//   * Zbb/Zbs bitmanip: widths follow XLEN=64 (sext.b/h shift by 56/48,
//     rotates mask 63, orc.b/rev8 use 64-bit SWAR constants). clz/ctz/
//     cpop and the MulH-family BinOps carry no width tag — their
//     semantics are arch-width-dependent by design (same assumption as
//     the shared BinOp nodes).
//   * Rejected-at-decode encodings (FP, XLEN-dependent bitmanip) never
//     reach this function; the default arm is empty.

#include "dc/riscv.hpp"

#include "dc/arch.hpp"

#include <limits>

namespace dc {
namespace {

// Same CSE-range pseudo-register riscv.cpp uses for CSR/atomic staging.
constexpr uint32_t kCsrTmp = 0x1000;

}  // namespace

LiftedInsn liftInsnRv64(const Insn& insn) {
    LiftedInsn out;

    const auto reg = [](uint32_t r) -> ExprPtr {
        if (r == rv::X0) return Expr::makeImm(0);
        return Expr::makeReg(r);
    };
    const auto imm = [](int64_t v) { return Expr::makeImm(v); };
    const auto addr = [&](uint32_t base, int32_t offset) -> ExprPtr {
        if (offset == 0) return reg(base);
        return Expr::makeBin(BinOp::Add, reg(base), imm(offset));
    };
    const auto assign = [&](uint32_t rd, ExprPtr value) {
        if (rd != rv::X0) out.stmts.push_back(Stmt::makeAssign(rd, std::move(value)));
    };
    const auto args = [&]() {
        std::vector<ExprPtr> list;
        list.reserve(8);
        for (uint32_t r = rv::A0; r <= rv::A7; ++r) list.push_back(reg(r));
        return list;
    };
    const auto alu = [&](BinOp op) { assign(insn.rd, Expr::makeBin(op, reg(insn.rs1), reg(insn.rs2))); };
    // RV64 register shifts mask the amount to 6 bits (shamt = rs2 & 63).
    const auto aluShift = [&](BinOp op) {
        assign(insn.rd, Expr::makeBin(op, reg(insn.rs1),
            Expr::makeBin(BinOp::And, reg(insn.rs2), imm(63))));
    };
    const auto aluImm = [&](BinOp op) { assign(insn.rd, Expr::makeBin(op, reg(insn.rs1), imm(insn.imm))); };

    // ---- 64-bit width helpers (IR v2 nodes) ----
    // Low 32 bits of any expression, as a 32-bit-width node.
    const auto lo32 = [](const ExprPtr& e) { return Expr::makeExtract(e, 0, 32); };
    // Sign-extend the low 32 bits of e to 64 — the W-op result form AND
    // the canonical signed operand form for 32-bit div/rem.
    const auto sext32 = [&](const ExprPtr& e) {
        return Expr::makeSignExt(lo32(e), 64);
    };
    // Zero-extend the low 32 bits of e to 64 — canonical unsigned operand
    // for divuw/remuw and the .uw address forms.
    const auto zext32 = [&](const ExprPtr& e) {
        return Expr::makeZeroExt(lo32(e), 64);
    };
    // W-op result: compute `e` (whose low 32 bits are the machine result),
    // then sign-extend bit 31 into bits [63:32].
    const auto wresult = [&](ExprPtr e) { return sext32(e); };
    // Signed W-op on register operands whose high bits must not leak:
    // div/rem need canonical sext operands; add/sub/mul/shift-left do not
    // (their low 32 result bits depend only on the low 32 input bits).
    const auto waluSigned = [&](BinOp op) {
        assign(insn.rd, wresult(Expr::makeBin(op, sext32(reg(insn.rs1)),
                                              sext32(reg(insn.rs2)))));
    };
    const auto waluUnsigned = [&](BinOp op) {
        assign(insn.rd, wresult(Expr::makeBin(op, zext32(reg(insn.rs1)),
                                              zext32(reg(insn.rs2)))));
    };
    // Bit index for Zbs ops: register form masks to 6 bits (XLEN-1);
    // immediate form uses the raw shamt.
    const auto bitIndex = [&](bool isImm) -> ExprPtr {
        if (isImm) return imm(insn.imm & 0x3f);
        return Expr::makeBin(BinOp::And, reg(insn.rs2), imm(63));
    };
    const auto oneAt = [&](const ExprPtr& idx) {
        return Expr::makeBin(BinOp::Shl, imm(1), idx);
    };

    switch (insn.id) {
        case InsnId::Lui:
            // RV64: imm20 << 12 sign-extended from bit 31. insn.imm is the
            // signed 32-bit pattern already; widening to int64 sign-extends.
            assign(insn.rd, imm(static_cast<int64_t>(insn.imm)));
            break;
        case InsnId::Auipc:
            // pc + sext32(imm20 << 12); 64-bit wrap is natural Addr arith.
            assign(insn.rd, imm(static_cast<int64_t>(
                insn.pc + static_cast<Addr>(insn.imm))));
            break;
        case InsnId::Jal: {
            const Addr target = maskAddr(insn.pc + insn.imm,
                                         rv64Arch().addrBits);
            if (insn.rd == rv::X0) {
                out.term.kind = TermKind::Jump;
                out.term.target = target;
            } else if (insn.rd == rv::RA) {
                out.stmts.push_back(Stmt::makeCall(imm(static_cast<int64_t>(target)), args()));
            } else {
                assign(insn.rd, imm(static_cast<int64_t>(insn.pc + insn.length)));
                out.term.kind = TermKind::Jump;
                out.term.target = target;
            }
            break;
        }
        case InsnId::Jalr: {
            ExprPtr target = addr(insn.rs1, insn.imm);
            if (insn.rd == rv::X0 && insn.rs1 == rv::RA && insn.imm == 0) {
                out.term.kind = TermKind::Return;
            } else if (insn.rd == rv::RA) {
                out.stmts.push_back(Stmt::makeCall(std::move(target), args()));
            } else {
                assign(insn.rd, imm(static_cast<int64_t>(insn.pc + insn.length)));
                out.term.kind = TermKind::IndirectJump;
                out.term.targetExpr = std::move(target);
            }
            break;
        }
        case InsnId::Beq:
        case InsnId::Bne:
        case InsnId::Blt:
        case InsnId::Bge:
        case InsnId::Bltu:
        case InsnId::Bgeu: {
            BinOp op = BinOp::Eq;
            switch (insn.id) {
                case InsnId::Beq: op = BinOp::Eq; break;
                case InsnId::Bne: op = BinOp::Ne; break;
                case InsnId::Blt: op = BinOp::Lt; break;
                case InsnId::Bge: op = BinOp::Ge; break;
                case InsnId::Bltu: op = BinOp::LtU; break;
                case InsnId::Bgeu: op = BinOp::GeU; break;
                default: break;
            }
            out.term.kind = TermKind::CondJump;
            out.term.cond = Expr::makeBin(op, reg(insn.rs1), reg(insn.rs2));
            out.term.target = maskAddr(insn.pc + insn.imm,
                                       rv64Arch().addrBits);
            out.term.fallthrough = maskAddr(insn.pc + insn.length,
                                             rv64Arch().addrBits);
            break;
        }
        case InsnId::Lb:
            assign(insn.rd, Expr::makeLoad(addr(insn.rs1, insn.imm), 1, true));
            break;
        case InsnId::Lh:
            assign(insn.rd, Expr::makeLoad(addr(insn.rs1, insn.imm), 2, true));
            break;
        case InsnId::Lw:
            // lw sign-extends the 32-bit word into the 64-bit register.
            assign(insn.rd, Expr::makeLoad(addr(insn.rs1, insn.imm), 4, true));
            break;
        case InsnId::Ld:
            assign(insn.rd, Expr::makeLoad(addr(insn.rs1, insn.imm), 8, true));
            break;
        case InsnId::Lbu:
            assign(insn.rd, Expr::makeLoad(addr(insn.rs1, insn.imm), 1, false));
            break;
        case InsnId::Lhu:
            assign(insn.rd, Expr::makeLoad(addr(insn.rs1, insn.imm), 2, false));
            break;
        case InsnId::Lwu:
            // lwu zero-extends the 32-bit word into the 64-bit register.
            assign(insn.rd, Expr::makeLoad(addr(insn.rs1, insn.imm), 4, false));
            break;
        case InsnId::Sb:
            out.stmts.push_back(Stmt::makeStore(addr(insn.rs1, insn.imm), reg(insn.rs2), 1));
            break;
        case InsnId::Sh:
            out.stmts.push_back(Stmt::makeStore(addr(insn.rs1, insn.imm), reg(insn.rs2), 2));
            break;
        case InsnId::Sw:
            out.stmts.push_back(Stmt::makeStore(addr(insn.rs1, insn.imm), reg(insn.rs2), 4));
            break;
        case InsnId::Sd:
            out.stmts.push_back(Stmt::makeStore(addr(insn.rs1, insn.imm), reg(insn.rs2), 8));
            break;
        case InsnId::Addi: aluImm(BinOp::Add); break;
        case InsnId::Slti: aluImm(BinOp::Lt); break;
        case InsnId::Sltiu: aluImm(BinOp::LtU); break;
        case InsnId::Xori: aluImm(BinOp::Xor); break;
        case InsnId::Ori: aluImm(BinOp::Or); break;
        case InsnId::Andi: aluImm(BinOp::And); break;
        case InsnId::Slli:
            assign(insn.rd, Expr::makeBin(BinOp::Shl, reg(insn.rs1), imm(insn.imm)));
            break;
        case InsnId::Srli:
            assign(insn.rd, Expr::makeBin(BinOp::Shr, reg(insn.rs1), imm(insn.imm)));
            break;
        case InsnId::Srai:
            assign(insn.rd, Expr::makeBin(BinOp::Sar, reg(insn.rs1), imm(insn.imm)));
            break;
        case InsnId::Add: alu(BinOp::Add); break;
        case InsnId::Sub: alu(BinOp::Sub); break;
        case InsnId::Sll: aluShift(BinOp::Shl); break;
        case InsnId::Slt: alu(BinOp::Lt); break;
        case InsnId::Sltu: alu(BinOp::LtU); break;
        case InsnId::Xor: alu(BinOp::Xor); break;
        case InsnId::Srl: aluShift(BinOp::Shr); break;
        case InsnId::Sra: aluShift(BinOp::Sar); break;
        case InsnId::Or: alu(BinOp::Or); break;
        case InsnId::And: alu(BinOp::And); break;
        case InsnId::Mul: alu(BinOp::Mul); break;
        case InsnId::Div: alu(BinOp::Div); break;
        case InsnId::Divu: alu(BinOp::DivU); break;
        case InsnId::Rem: alu(BinOp::Rem); break;
        case InsnId::Remu: alu(BinOp::RemU); break;
        // RV64M high-half multiplies: BinOp::MulH/MulHSU/MulHU compute the
        // XLEN-bit high half of the 2*XLEN product — 64-bit on this arch
        // (the node carries no width; arch context supplies it).
        case InsnId::Mulh: alu(BinOp::MulH); break;
        case InsnId::Mulhsu: alu(BinOp::MulHSU); break;
        case InsnId::Mulhu: alu(BinOp::MulHU); break;
        // ---- OP-IMM-32 / OP-32 word operations ----
        case InsnId::Addiw:
            // addiw: sext32((rs1[31:0] + sext(imm12)) mod 2^32). The low 32
            // bits of the 64-bit add are all that matter; imm is already a
            // sign-extended int32.
            assign(insn.rd, wresult(Expr::makeBin(BinOp::Add, reg(insn.rs1),
                                                  imm(insn.imm))));
            break;
        case InsnId::Slliw:
            // Like sllw with an immediate amount: only the low 32 input
            // bits can influence the low 32 result.
            assign(insn.rd, wresult(Expr::makeBin(
                BinOp::Shl, reg(insn.rs1), imm(insn.imm))));
            break;
        case InsnId::Srliw:
            assign(insn.rd, wresult(Expr::makeBin(
                BinOp::Shr, zext32(reg(insn.rs1)), imm(insn.imm))));
            break;
        case InsnId::Sraiw:
            assign(insn.rd, wresult(Expr::makeBin(
                BinOp::Sar, sext32(reg(insn.rs1)), imm(insn.imm))));
            break;
        case InsnId::Addw:
            assign(insn.rd, wresult(Expr::makeBin(BinOp::Add, reg(insn.rs1), reg(insn.rs2))));
            break;
        case InsnId::Subw:
            assign(insn.rd, wresult(Expr::makeBin(BinOp::Sub, reg(insn.rs1), reg(insn.rs2))));
            break;
        case InsnId::Sllw:
            // (a[31:0] << (b & 31)) low 32 — high bits of a cannot reach
            // the low result word.
            assign(insn.rd, wresult(Expr::makeBin(BinOp::Shl, reg(insn.rs1),
                Expr::makeBin(BinOp::And, reg(insn.rs2), imm(31)))));
            break;
        case InsnId::Srlw:
            // Logical 32-bit shift right: zero-extend the operand first so
            // bits [63:32] cannot bleed into the low result word.
            assign(insn.rd, wresult(Expr::makeBin(BinOp::Shr, zext32(reg(insn.rs1)),
                Expr::makeBin(BinOp::And, reg(insn.rs2), imm(31)))));
            break;
        case InsnId::Sraw:
            // Arithmetic 32-bit shift right: sign-extend the operand so the
            // 64-bit Sar replicates bit 31.
            assign(insn.rd, wresult(Expr::makeBin(BinOp::Sar, sext32(reg(insn.rs1)),
                Expr::makeBin(BinOp::And, reg(insn.rs2), imm(31)))));
            break;
        case InsnId::Mulw:
            assign(insn.rd, wresult(Expr::makeBin(BinOp::Mul, reg(insn.rs1), reg(insn.rs2))));
            break;
        case InsnId::Divw: waluSigned(BinOp::Div); break;
        case InsnId::Remw: waluSigned(BinOp::Rem); break;
        case InsnId::Divuw: waluUnsigned(BinOp::DivU); break;
        case InsnId::Remuw: waluUnsigned(BinOp::RemU); break;
        // ---- Zba ----
        // shNadd: rd = rs2 + (rs1 << N) — 64-bit add/shift, same shape as RV32.
        case InsnId::Sh1Add:
        case InsnId::Sh2Add:
        case InsnId::Sh3Add: {
            const int n = insn.id == InsnId::Sh1Add ? 1 : insn.id == InsnId::Sh2Add ? 2 : 3;
            assign(insn.rd, Expr::makeBin(BinOp::Add, reg(insn.rs2),
                Expr::makeBin(BinOp::Shl, reg(insn.rs1), imm(n))));
            break;
        }
        case InsnId::AddUw:
            // RV64 add.uw: rd = zext32(rs1) + rs2 (full 64-bit add).
            assign(insn.rd, Expr::makeBin(BinOp::Add, zext32(reg(insn.rs1)), reg(insn.rs2)));
            break;
        case InsnId::Sh1AddUw:
        case InsnId::Sh2AddUw:
        case InsnId::Sh3AddUw: {
            const int n = insn.id == InsnId::Sh1AddUw ? 1
                        : insn.id == InsnId::Sh2AddUw ? 2 : 3;
            assign(insn.rd, Expr::makeBin(BinOp::Add, reg(insn.rs2),
                Expr::makeBin(BinOp::Shl, zext32(reg(insn.rs1)), imm(n))));
            break;
        }
        case InsnId::SlliUw:
            // slli.uw: rd = zext32(rs1) << shamt (64-bit result, NOT
            // sign-extended — the zero-extension makes bit 63 clean).
            assign(insn.rd, Expr::makeBin(BinOp::Shl, zext32(reg(insn.rs1)),
                                          imm(insn.imm)));
            break;
        // ---- Zbb ----
        case InsnId::Andn:
            assign(insn.rd, Expr::makeBin(BinOp::And, reg(insn.rs1),
                Expr::makeUn(UnOp::BitNot, reg(insn.rs2))));
            break;
        case InsnId::Orn:
            assign(insn.rd, Expr::makeBin(BinOp::Or, reg(insn.rs1),
                Expr::makeUn(UnOp::BitNot, reg(insn.rs2))));
            break;
        case InsnId::Xnor:
            assign(insn.rd, Expr::makeUn(UnOp::BitNot,
                Expr::makeBin(BinOp::Xor, reg(insn.rs1), reg(insn.rs2))));
            break;
        case InsnId::Clz:
            // Width is arch-determined (64-bit clz on RV64) and is semantic:
            // countBits preserves it if rewrites change the operand tree.
            assign(insn.rd, Expr::makeUn(UnOp::Clz, reg(insn.rs1), 64));
            break;
        case InsnId::Ctz:
            assign(insn.rd, Expr::makeUn(UnOp::Ctz, reg(insn.rs1), 64));
            break;
        case InsnId::CPop:
            assign(insn.rd, Expr::makeUn(UnOp::CPop, reg(insn.rs1), 64));
            break;
        case InsnId::ClzW:
            // Zbb word forms count in the low 32 bits of rs1; the count
            // (0..32) zero-extends into XLEN, which is exactly what the
            // width-32 count op produces.
            assign(insn.rd, Expr::makeUn(UnOp::Clz, reg(insn.rs1), 32));
            break;
        case InsnId::CtzW:
            assign(insn.rd, Expr::makeUn(UnOp::Ctz, reg(insn.rs1), 32));
            break;
        case InsnId::CPopW:
            assign(insn.rd, Expr::makeUn(UnOp::CPop, reg(insn.rs1), 32));
            break;
        case InsnId::Max:
            assign(insn.rd, Expr::makeSelect(
                Expr::makeBin(BinOp::Gt, reg(insn.rs1), reg(insn.rs2)),
                reg(insn.rs1), reg(insn.rs2)));
            break;
        case InsnId::Maxu:
            assign(insn.rd, Expr::makeSelect(
                Expr::makeBin(BinOp::GtU, reg(insn.rs1), reg(insn.rs2)),
                reg(insn.rs1), reg(insn.rs2)));
            break;
        case InsnId::Min:
            assign(insn.rd, Expr::makeSelect(
                Expr::makeBin(BinOp::Lt, reg(insn.rs1), reg(insn.rs2)),
                reg(insn.rs1), reg(insn.rs2)));
            break;
        case InsnId::Minu:
            assign(insn.rd, Expr::makeSelect(
                Expr::makeBin(BinOp::LtU, reg(insn.rs1), reg(insn.rs2)),
                reg(insn.rs1), reg(insn.rs2)));
            break;
        case InsnId::SextB:
            // sext.b on RV64: move the low byte to the top (bit 56), then
            // arithmetic-shift back down.
            assign(insn.rd, Expr::makeBin(BinOp::Sar,
                Expr::makeBin(BinOp::Shl, reg(insn.rs1), imm(56)), imm(56)));
            break;
        case InsnId::SextH:
            assign(insn.rd, Expr::makeBin(BinOp::Sar,
                Expr::makeBin(BinOp::Shl, reg(insn.rs1), imm(48)), imm(48)));
            break;
        case InsnId::ZextH:
            assign(insn.rd, Expr::makeBin(BinOp::And, reg(insn.rs1), imm(0xffff)));
            break;
        case InsnId::Rol:
        case InsnId::Ror: {
            // 64-bit rotate by k = rs2 & 63; the complementary shift uses
            // (64 - k) & 63 so k == 0 yields x | x == x.
            const ExprPtr k = bitIndex(false);
            const ExprPtr back = Expr::makeBin(BinOp::And,
                Expr::makeBin(BinOp::Sub, imm(64), k), imm(63));
            const ExprPtr x = reg(insn.rs1);
            if (insn.id == InsnId::Rol) {
                assign(insn.rd, Expr::makeBin(BinOp::Or,
                    Expr::makeBin(BinOp::Shl, x, k),
                    Expr::makeBin(BinOp::Shr, x, back)));
            } else {
                assign(insn.rd, Expr::makeBin(BinOp::Or,
                    Expr::makeBin(BinOp::Shr, x, k),
                    Expr::makeBin(BinOp::Shl, x, back)));
            }
            break;
        }
        case InsnId::Rori: {
            const int k = insn.imm & 0x3f;
            if (k == 0) {
                assign(insn.rd, reg(insn.rs1));
            } else {
                const ExprPtr x = reg(insn.rs1);
                assign(insn.rd, Expr::makeBin(BinOp::Or,
                    Expr::makeBin(BinOp::Shr, x, imm(k)),
                    Expr::makeBin(BinOp::Shl, x, imm(64 - k))));
            }
            break;
        }
        case InsnId::Orcb: {
            // 64-bit SWAR variant of the RV32 orc.b reduction: fold each
            // byte's bits into bit 0 with 64-bit nibble/sideways masks,
            // then expand bit0 -> 0xFF via a *0xFF multiply (per-byte
            // lanes cannot carry into each other).
            const ExprPtr x = reg(insn.rs1);
            const ExprPtr nib = Expr::makeBin(BinOp::Or,
                Expr::makeBin(BinOp::And, x, imm(0x0f0f0f0f0f0f0f0fll)),
                Expr::makeBin(BinOp::And,
                    Expr::makeBin(BinOp::Shr, x, imm(4)), imm(0x0f0f0f0f0f0f0f0fll)));
            const ExprPtr p = Expr::makeBin(BinOp::Or, nib,
                Expr::makeBin(BinOp::Shr, nib, imm(1)));
            const ExprPtr q = Expr::makeBin(BinOp::Or, p,
                Expr::makeBin(BinOp::Shr, p, imm(2)));
            assign(insn.rd, Expr::makeBin(BinOp::Mul,
                Expr::makeBin(BinOp::And, q, imm(0x0101010101010101ll)), imm(0xff)));
            break;
        }
        case InsnId::Rev8: {
            // 64-bit byte reverse (bswap64) via three delta swaps —
            // adjacent bytes, then 16-bit units, then 32-bit halves.
            const auto m = [&](const ExprPtr& v, int64_t mask) {
                return Expr::makeBin(BinOp::And, v, imm(mask));
            };
            const auto swp = [&](const ExprPtr& v, int s, int64_t mask) {
                return Expr::makeBin(BinOp::Or,
                    Expr::makeBin(BinOp::Shl, m(v, mask), imm(s)),
                    m(Expr::makeBin(BinOp::Shr, v, imm(s)), mask));
            };
            // Step 1 swaps adjacent bytes inside each 16-bit unit using
            // complementary masks; express it as (hi<<8)|(lo>>8) halves.
            const ExprPtr x = reg(insn.rs1);
            const ExprPtr lo8 = m(x, 0x00ff00ff00ff00ffll);
            const ExprPtr hi8 = m(x, 0xff00ff00ff00ff00ll);
            const ExprPtr t1 = Expr::makeBin(BinOp::Or,
                Expr::makeBin(BinOp::Shl, lo8, imm(8)),
                Expr::makeBin(BinOp::Shr, hi8, imm(8)));
            const ExprPtr t2 = swp(t1, 16, 0x0000ffff0000ffffll);
            // Swap the two 32-bit halves.
            assign(insn.rd, Expr::makeBin(BinOp::Or,
                Expr::makeBin(BinOp::Shl, m(t2, 0xffffffffll), imm(32)),
                Expr::makeBin(BinOp::Shr, m(t2, 0xffffffff00000000ll), imm(32))));
            break;
        }
        // ---- Zbs ----
        case InsnId::Bclr:
        case InsnId::Bclri:
            assign(insn.rd, Expr::makeBin(BinOp::And, reg(insn.rs1),
                Expr::makeUn(UnOp::BitNot,
                    oneAt(bitIndex(insn.id == InsnId::Bclri)))));
            break;
        case InsnId::Bext:
        case InsnId::Bexti:
            assign(insn.rd, Expr::makeBin(BinOp::And,
                Expr::makeBin(BinOp::Shr, reg(insn.rs1),
                    bitIndex(insn.id == InsnId::Bexti)), imm(1)));
            break;
        case InsnId::Binv:
        case InsnId::Binvi:
            assign(insn.rd, Expr::makeBin(BinOp::Xor, reg(insn.rs1),
                oneAt(bitIndex(insn.id == InsnId::Binvi))));
            break;
        case InsnId::Bset:
        case InsnId::Bseti:
            assign(insn.rd, Expr::makeBin(BinOp::Or, reg(insn.rs1),
                oneAt(bitIndex(insn.id == InsnId::Bseti))));
            break;
        // ---- Zicond ----
        case InsnId::CzeroEqz:
            assign(insn.rd, Expr::makeSelect(
                Expr::makeBin(BinOp::Eq, reg(insn.rs2), imm(0)),
                imm(0), reg(insn.rs1)));
            break;
        case InsnId::CzeroNez:
            assign(insn.rd, Expr::makeSelect(
                Expr::makeBin(BinOp::Ne, reg(insn.rs2), imm(0)),
                imm(0), reg(insn.rs1)));
            break;
        // ---- RV64A .w atomics (same shape as the RV32 lifter; .d was
        // rejected at decode) ----
        case InsnId::Atomic: {
            const uint32_t f5 = insn.funct7 >> 2;
            // funct3 == 3 selects the .d forms (width-8 cell); funct3 == 2
            // the .w forms (width-4 cell, sign-extended result).
            const uint32_t cellWidth = insn.funct3 == 3 ? 8 : 4;
            const ExprPtr aexpr = addr(insn.rs1, 0);
            AtomicOp op = AtomicOp::Lr;
            bool hasRs2 = true;
            switch (f5) {
                case 0x02: op = AtomicOp::Lr; hasRs2 = false; break;
                case 0x03: op = AtomicOp::Sc; break;
                case 0x00: op = AtomicOp::Add; break;
                case 0x01: op = AtomicOp::Swap; break;
                case 0x04: op = AtomicOp::Xor; break;
                case 0x08: op = AtomicOp::Or; break;
                case 0x0c: op = AtomicOp::And; break;
                case 0x10: op = AtomicOp::Min; break;
                case 0x14: op = AtomicOp::Max; break;
                case 0x18: op = AtomicOp::MinU; break;
                case 0x1c: op = AtomicOp::MaxU; break;
                default: break;
            }
            ExprPtr result;
            if (op == AtomicOp::Sc) {
                result = Expr::makeOpaque();
            } else {
                // .w atomics return the sign-extended 32-bit word; .d
                // atomics the full width-8 cell.
                result = Expr::makeLoad(aexpr, cellWidth, cellWidth == 4);
            }
            const ExprPtr operand = hasRs2 ? reg(insn.rs2) : nullptr;
            if (insn.rd != rv::X0 &&
                (insn.rd == insn.rs1 || insn.rd == insn.rs2)) {
                out.stmts.push_back(Stmt::makeAssign(kCsrTmp, std::move(result)));
                out.stmts.push_back(Stmt::makeAtomicStore(aexpr, operand, op, cellWidth));
                out.stmts.push_back(
                    Stmt::makeAssign(insn.rd, Expr::makeReg(kCsrTmp)));
            } else {
                if (insn.rd != rv::X0)
                    out.stmts.push_back(Stmt::makeAssign(insn.rd, std::move(result)));
                out.stmts.push_back(Stmt::makeAtomicStore(aexpr, operand, op, cellWidth));
            }
            break;
        }
        case InsnId::Flw:
            out.stmts.push_back(Stmt::makeAssign(rv::fpRegAt(insn.rd),
                Expr::makeLoad(addr(insn.rs1, insn.imm), 4, true, 4)));
            break;
        case InsnId::Fld:
            out.stmts.push_back(Stmt::makeAssign(rv::fpRegAt(insn.rd),
                Expr::makeLoad(addr(insn.rs1, insn.imm), 8, true, 8)));
            break;
        case InsnId::Fsw:
            out.stmts.push_back(Stmt::makeStore(addr(insn.rs1, insn.imm),
                Expr::makeReg(rv::fpRegAt(insn.rs2)), 4, 4));
            break;
        case InsnId::Fsd:
            out.stmts.push_back(Stmt::makeStore(addr(insn.rs1, insn.imm),
                Expr::makeReg(rv::fpRegAt(insn.rs2)), 8, 8));
            break;
        case InsnId::FpArith: {
            const uint32_t f7 = insn.funct7;
            const uint32_t fmt = f7 & 3;
            const uint32_t f5 = f7 >> 2;
            const auto freg = [](uint32_t r) { return Expr::makeReg(rv::fpRegAt(r)); };
            const auto fassign = [&](ExprPtr v) {
                out.stmts.push_back(Stmt::makeAssign(rv::fpRegAt(insn.rd), std::move(v)));
            };
            auto fpBin = [&](BinOp sOp, BinOp dOp) {
                fassign(Expr::makeBin(fmt ? dOp : sOp, freg(insn.rs1), freg(insn.rs2)));
            };
            int sel = -1;
            switch (f5) {
                case 0x00: case 0x01: case 0x02: case 0x03: sel = static_cast<int>(f5); break;
                case 0x0b: sel = 4; break;
                case 0x04: sel = 5; break;
                case 0x05: sel = 6; break;
                case 0x14: sel = 7; break;
                case 0x18: sel = 8; break;
                case 0x1a: sel = 9; break;
                case 0x08: sel = 10; break;
                case 0x1c: sel = 11; break;
                case 0x1e: sel = insn.rs2 == 1 ? 13 : 12; break;
                default: break;
            }
            switch (sel) {
                case 0: fpBin(BinOp::FAddS, BinOp::FAddD); break;
                case 1: fpBin(BinOp::FSubS, BinOp::FSubD); break;
                case 2: fpBin(BinOp::FMulS, BinOp::FMulD); break;
                case 3: fpBin(BinOp::FDivS, BinOp::FDivD); break;
                case 4:
                    fassign(Expr::makeUn(fmt ? UnOp::FSqrtD : UnOp::FSqrtS,
                                         freg(insn.rs1)));
                    break;
                case 5: {
                    const BinOp ops[2][3] = {
                        {BinOp::FSGnjS, BinOp::FSGnjnS, BinOp::FSGnjxS},
                        {BinOp::FSGnjD, BinOp::FSGnjnD, BinOp::FSGnjxD}};
                    fpBin(ops[0][insn.funct3], ops[1][insn.funct3]);
                    break;
                }
                case 6:
                    fpBin(insn.funct3 == 0 ? BinOp::FMinS : BinOp::FMaxS,
                          insn.funct3 == 0 ? BinOp::FMinD : BinOp::FMaxD);
                    break;
                case 7: {
                    const BinOp ops[2][3] = {
                        {BinOp::FLeS, BinOp::FLtS, BinOp::FEqS},
                        {BinOp::FLeD, BinOp::FLtD, BinOp::FEqD}};
                    assign(insn.rd, Expr::makeBin(ops[fmt][insn.funct3],
                                                  freg(insn.rs1), freg(insn.rs2)));
                    break;
                }
                case 8: {
                    const UnOp ops[2][2] = {
                        {UnOp::FCvtWS, UnOp::FCvtWUS},
                        {UnOp::FCvtWD, UnOp::FCvtWUD}};
                    assign(insn.rd, Expr::makeUn(ops[fmt][insn.rs2],
                                                 freg(insn.rs1)));
                    break;
                }
                case 9: {
                    const UnOp ops[2][2] = {
                        {UnOp::FCvtSW, UnOp::FCvtSWU},
                        {UnOp::FCvtDW, UnOp::FCvtDWU}};
                    fassign(Expr::makeUn(ops[fmt][insn.rs2], reg(insn.rs1)));
                    break;
                }
                case 10:
                    fassign(Expr::makeUn(fmt == 0 ? UnOp::FCvtSD : UnOp::FCvtDS,
                                         freg(insn.rs1)));
                    break;
                case 11:
                    if (insn.funct3 == 0) {
                        assign(insn.rd, Expr::makeUn(fmt ? UnOp::FMvXD : UnOp::FMvXW,
                                                     freg(insn.rs1)));
                    } else {
                        assign(insn.rd, Expr::makeUn(fmt ? UnOp::FClassD : UnOp::FClassS,
                                                     freg(insn.rs1)));
                    }
                    break;
                case 12:
                    fassign(Expr::makeUn(fmt ? UnOp::FMvDX : UnOp::FMvWX,
                                         reg(insn.rs1)));
                    break;
                case 13: {
                    static const double kFli[32] = {
                        -1.0, std::numeric_limits<double>::min(),
                        0x1p-16, 0x1p-15, 0x1p-8, 0x1p-7, 0x1p-4, 0x1p-3,
                        0x1p-2, 0x1.4p-2, 0x1.8p-2, 0x1.cp-2,
                        0x1p-1, 0x1.4p-1, 0x1.8p-1, 0x1.cp-1,
                        0x1p+0, 0x1.4p+0, 0x1.8p+0, 0x1.cp+0,
                        0x1p+1, 0x1.4p+1, 0x1.8p+1, 0x1p+2,
                        0x1p+3, 0x1p+4, 0x1p+7, 0x1p+8,
                        0x1p+15, 0x1p+16,
                        std::numeric_limits<double>::infinity(),
                        std::numeric_limits<double>::quiet_NaN(),
                    };
                    const uint32_t width = fmt ? 8u : 4u;
                    const int64_t bits = insn.rs1 == 31
                        ? fp::canonicalNan(width)
                        : fp::doubleToBits(kFli[insn.rs1 & 31], width);
                    fassign(Expr::makeFImm(bits, width));
                    break;
                }
                default:
                    break;
            }
            break;
        }
        case InsnId::FpFma: {
            static const uint32_t kFmaOpc[4] = {0x43, 0x47, 0x4b, 0x4f};
            uint32_t variant = 0;
            for (uint32_t i = 0; i < 4; ++i)
                if ((insn.word & 0x7f) == kFmaOpc[i]) variant = i;
            const uint32_t width = (insn.funct7 & 3) == 0 ? 4 : 8;
            const uint32_t rs3 = insn.funct7 >> 2;
            out.stmts.push_back(Stmt::makeAssign(rv::fpRegAt(insn.rd),
                Expr::makeFma(variant, width,
                    Expr::makeReg(rv::fpRegAt(insn.rs1)),
                    Expr::makeReg(rv::fpRegAt(insn.rs2)),
                    Expr::makeReg(rv::fpRegAt(rs3)))));
            break;
        }
        case InsnId::Vector:
            // vsetvli/vsetivli/vsetvl (funct3 == 7) write the selected VL
            // to a scalar rd. VLMAX is implementation-dependent, so the
            // exact value cannot be recovered statically; keep it opaque
            // rather than inventing zero. Every vector instruction also
            // gets an opaque side-effect marker so unmodeled vector memory
            // operations cannot silently vanish from the emitted CFG.
            out.stmts.push_back(Stmt::makeSyscall(kScVector));
            if (insn.funct3 == 7 && insn.rd != rv::X0)
                assign(insn.rd, Expr::makeOpaque());
            break;
        case InsnId::Unsupported:
            // Valid but unmodeled instruction. Preserve a conservative side
            // effect and make the architectural destination opaque rather
            // than silently truncating the containing CFG at decode time.
            out.stmts.push_back(Stmt::makeSyscall(kScUnsupported));
            if (insn.rd != rv::X0)
                assign(insn.rd, Expr::makeOpaque());
            break;
        case InsnId::Csr: {
            // Zicsr — same structure as the RV32 lifter, except the CSR
            // store is width 8 (CSRs are XLEN=64 bits on RV64).
            const uint32_t csr = static_cast<uint32_t>(insn.imm) & 0xfffu;
            const auto read = [&]() {
                return Expr::makeUn(UnOp::CsrRead, imm(csr));
            };
            const bool immForm = insn.funct3 >= 5;
            const bool zeroSrc = immForm ? (insn.rs1 & 0x1f) == 0
                                        : insn.rs1 == rv::X0;
            const ExprPtr src = immForm ? imm(insn.rs1 & 0x1f) : reg(insn.rs1);
            ExprPtr written;
            switch (insn.funct3) {
                case 1: case 5:
                    written = src;
                    break;
                case 2: case 6:
                    if (!zeroSrc) written = Expr::makeBin(BinOp::Or, read(), src);
                    break;
                case 3: case 7:
                    if (!zeroSrc)
                        written = Expr::makeBin(BinOp::And, read(),
                                                Expr::makeUn(UnOp::BitNot, src));
                    break;
                default:
                    break;
            }
            const auto writeCsr = [&]() {
                out.stmts.push_back(Stmt::makeStore(
                    Expr::makeUn(UnOp::CsrAddr, imm(csr)), written, 8));
            };
            if (insn.rd != rv::X0 && !immForm && insn.rd == insn.rs1) {
                out.stmts.push_back(Stmt::makeAssign(kCsrTmp, read()));
                if (written) writeCsr();
                out.stmts.push_back(Stmt::makeAssign(insn.rd,
                                                     Expr::makeReg(kCsrTmp)));
            } else {
                if (insn.rd != rv::X0) assign(insn.rd, read());
                if (written) writeCsr();
            }
            break;
        }
        case InsnId::Fence:
            break;
        case InsnId::Mret:
        case InsnId::Sret:
        case InsnId::Uret:
        case InsnId::Wfi:
        case InsnId::SfenceVma:
        case InsnId::FenceI: {
            uint32_t num = 0;
            switch (insn.id) {
                case InsnId::Mret: num = kScMret; break;
                case InsnId::Sret: num = kScSret; break;
                case InsnId::Uret: num = kScUret; break;
                case InsnId::Wfi: num = kScWfi; break;
                case InsnId::SfenceVma: num = kScSfenceVma; break;
                case InsnId::FenceI: num = kScFenceI; break;
                default: break;
            }
            out.stmts.push_back(Stmt::makeSyscall(num));
            break;
        }
        case InsnId::Ecall:
            // Same Linux user-space boundary as the RV32 lifter: a7=nr,
            // a0..a5=args, result a0, all other user registers preserved.
            out.stmts.push_back(Stmt::makeSyscall(kScRvEcall));
            out.stmts.push_back(Stmt::makeAssign(rv::A0, Expr::makeOpaque()));
            break;
        case InsnId::Ebreak:
            // Synchronous noreturn trap in the static user-space model;
            // see the RV32 lifter and the AArch64 brk precedent.
            out.stmts.push_back(Stmt::makeSyscall(kScRvEbreak));
            out.term.kind = TermKind::Return;
            out.term.trap = true;
            break;
        default:
            // FP ids and RV32/RV64-shared ids this lifter does not model
            // are unreachable through decodeInsnRv64; stay silent.
            break;
    }

    // Same instruction-address provenance as liftInsn: every produced
    // node shares insn.pc.
    for (auto& s : out.stmts) s.insnAddr = insn.pc;
    out.term.insnAddr = insn.pc;
    return out;
}

}  // namespace dc
