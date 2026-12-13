// RV64 decoder + disassembler (BUILD_PLAN Phase 2, RV64 backend).
//
// Mirrors src/riscv.cpp's decodeInsn/expandRvc/disasmText structure but
// implements the RV64 deltas of the shared RV32I/M/C/Zicsr encoding space.
//
// Supported extensions:
//   RV64I, RV64M, Zicsr (csrrw/s/c + imm forms, sfence.vma, fence.i,
//   ecall/ebreak/mret/sret/uret/wfi), RV64A atomics at both widths
//   (lr/sc/amo*.w funct3 == 2 and lr/sc/amo*.d funct3 == 3 — the IR
//   atomic Store carries the cell width), Zba (shNadd, add.uw, shNadd.uw,
//   slli.uw), Zbb (andn/orn/xnor/clz/ctz/cpop/max/min/sext.b/sext.h/
//   zext.h/rol/ror/rori/orc.b/rev8), Zbs (bclr/bext/binv/bset +
//   immediate forms), Zicond (czero.eqz/nez).
//
// Deliberately REJECTED with clean Result errors (never silently
// mis-decoded):
//   * Compressed FP slots (c.fld/c.fsd/c.fldsp/c.fsdsp and the RV32-only
//     c.flw*/c.fsw* positions, which on RV64 are c.ld*/c.sd*), quad FP,
//     half FP, and RV64 long/unsigned-long FP conversions.
//   * Zbkb pack/packh/zip/unzip/brev8, Zbc clmul/clmulr/clmulh, and the
//     Zbkx/Zbp xperm.n/b/h crossbar permutations: their semantics are
//     XLEN-dependent and the shared IR nodes (BinOp::Clmul*, Pack paths,
//     UnOp::Rev8's 32-bit meaning) are documented 32-bit-only.
//   * Vector arithmetic semantics (accepted only as opaque RVV side
//     effects), crypto (Zk*), Zawrs, and every encoding the RV32
//     decoder also rejects.
//
// Field conventions (same Insn carrier as RV32):
//   * insn.imm on RV64 shift-immediate and Zbs/Zbb immediate forms holds
//     the raw 6-bit shamt/bit-index (0..63), NOT a sign-extended imm12 —
//     bit 25 of the instruction is shamt[5] on RV64.
//   * insn.funct7 keeps the raw bits [31:25]; decode logic uses funct6 =
//     bits [31:26] for OP-IMM/OP-IMM-32 shift decoding.
//   * Compressed instructions expand to their 32-bit equivalents exactly
//     like expandRvc, so decodeInsnRv64 stays a single switch.

#include "dc/riscv.hpp"

#include <cstdint>
#include <iomanip>
#include <sstream>

namespace dc {
namespace {

int32_t signExtend(uint32_t value, int bits) {
    const uint32_t sign = 1u << (bits - 1);
    return static_cast<int32_t>((value ^ sign) - sign);
}

std::string hex(Addr value) {
    std::ostringstream out;
    out << "0x" << std::hex << value;
    return out.str();
}


bool fpRmOkRv64(uint32_t funct3) { return funct3 <= 4 || funct3 == 7; }

int fpArithOpRv64(uint32_t funct7, uint32_t funct3, uint32_t rs2) {
    const uint32_t f5 = funct7 >> 2;
    const uint32_t fmt = funct7 & 3;
    if (fmt > 1) return -1;
    switch (f5) {
        case 0x00: case 0x01: case 0x02: case 0x03:
            return fpRmOkRv64(funct3) ? static_cast<int>(f5) : -1;
        case 0x0b:
            return (rs2 == 0 && fpRmOkRv64(funct3)) ? 4 : -1;
        case 0x04:
            return (funct3 <= 2) ? 5 : -1;
        case 0x05:
            return (funct3 <= 1) ? 6 : -1;
        case 0x14:
            return (funct3 <= 2) ? 7 : -1;
        case 0x18:
            return (fpRmOkRv64(funct3) && rs2 <= 1) ? 8 : -1;
        case 0x1a:
            return (fpRmOkRv64(funct3) && rs2 <= 1) ? 9 : -1;
        case 0x08:
            return (fpRmOkRv64(funct3) &&
                    ((fmt == 0 && rs2 == 1) || (fmt == 1 && rs2 == 0))) ? 10 : -1;
        case 0x1c:
            if (rs2 != 0) return -1;
            if (funct3 == 0 || funct3 == 1) return 11;
            return -1;
        case 0x1e:
            if (funct3 != 0) return -1;
            if (rs2 == 0) return 12;
            if (rs2 == 1) return 13;
            return -1;
        default:
            return -1;
    }
}

bool fpFmaOkRv64(uint32_t opcode, uint32_t funct7, uint32_t funct3) {
    if ((funct7 & 3) > 1) return false;
    if (funct3 == 5 || funct3 == 6) return false;
    switch (opcode) {
        case 0x43: case 0x47: case 0x4b: case 0x4f: return true;
        default: return false;
    }
}

// Disassembly text for RV64A atomics at both widths: funct3 == 2 is the
// .w form, funct3 == 3 the .d form. Identical layout to the RV32 helper
// in riscv.cpp.
std::string atomicDisasmName(const Insn& insn) {
    std::ostringstream out;
    const uint32_t f5 = insn.funct7 >> 2;
    const bool d = insn.funct3 == 3;
    const char* base = nullptr;
    switch (f5) {
        case 0x02: base = d ? "lr.d" : "lr.w"; break;
        case 0x03: base = d ? "sc.d" : "sc.w"; break;
        case 0x00: base = d ? "amoadd.d" : "amoadd.w"; break;
        case 0x01: base = d ? "amoswap.d" : "amoswap.w"; break;
        case 0x04: base = d ? "amoxor.d" : "amoxor.w"; break;
        case 0x08: base = d ? "amoor.d" : "amoor.w"; break;
        case 0x0c: base = d ? "amoand.d" : "amoand.w"; break;
        case 0x10: base = d ? "amomin.d" : "amomin.w"; break;
        case 0x14: base = d ? "amomax.d" : "amomax.w"; break;
        case 0x18: base = d ? "amominu.d" : "amominu.w"; break;
        case 0x1c: base = d ? "amomaxu.d" : "amomaxu.w"; break;
        default: break;
    }
    if (!base) {
        out << "amo." << std::hex << insn.word;
        return out.str();
    }
    out << base;
    const uint32_t aq = (insn.funct7 >> 1) & 1, rl = insn.funct7 & 1;
    if (aq && rl) out << ".aqrl";
    else if (aq) out << ".aq";
    else if (rl) out << ".rl";
    out << ' ' << regName(insn.rd, rv64Arch()) << ", ";
    if (f5 != 0x02) out << regName(insn.rs2, rv64Arch()) << ", ";
    out << '(' << regName(insn.rs1, rv64Arch()) << ')';
    return out.str();
}

}  // namespace

// ---------------------------------------------------------------------------
// RV64C expansion. Differences vs expandRvc (src/riscv.cpp):
//   * Quadrant 0 funct3 011/111 are c.ld/c.sd (RV32's c.flw/c.fsw slots);
//     funct3 001/101 stay FP (c.fld/c.fsd) and are rejected.
//   * Quadrant 1 funct3 001 is c.addiw (RV32's c.jal slot); funct3 101 is
//     c.j on both (RV64 has no compressed jal).
//   * Quadrant 1 funct3 100 with bit12=1 and funct2 00/01 is c.subw/c.addw
//     (RV32 rejected the whole bit12=1 space).
//   * Compressed shifts carry a 6-bit shamt: bit12 is shamt[5] on RV64 and
//     is accepted for c.slli/c.srli/c.srai (RV32 rejected it).
//   * Quadrant 2 funct3 011/111 are c.ldsp/c.sdsp (RV32's c.flwsp/c.fswsp);
//     funct3 001/101 stay FP and are rejected.
// ---------------------------------------------------------------------------
Result<void> expandRvcRv64(Addr pc, uint16_t hw, uint32_t& out) {
    const auto bit = [&](int i) -> uint32_t { return (hw >> i) & 1u; };
    const auto bits = [&](int hi, int lo) -> uint32_t {
        return (hw >> lo) & ((1u << (hi - lo + 1)) - 1u);
    };
    const auto encR = [](uint32_t f7, uint32_t rs2, uint32_t rs1, uint32_t f3, uint32_t rd, uint32_t op) {
        return (f7 << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | op;
    };
    const auto encI = [](int32_t imm, uint32_t rs1, uint32_t f3, uint32_t rd, uint32_t op) {
        return (static_cast<uint32_t>(imm & 0xfff) << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | op;
    };
    const auto encS = [](int32_t imm, uint32_t rs2, uint32_t rs1, uint32_t f3) {
        const uint32_t u = static_cast<uint32_t>(imm) & 0xfff;
        return ((u >> 5) << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) | ((u & 0x1f) << 7) | 0x23;
    };
    const auto encB = [](int32_t imm, uint32_t rs2, uint32_t rs1, uint32_t f3) {
        const uint32_t u = static_cast<uint32_t>(imm) & 0x1fff;
        return (((u >> 12) & 1) << 31) | (((u >> 5) & 0x3f) << 25) | (rs2 << 20) | (rs1 << 15) |
               (f3 << 12) | (((u >> 1) & 0xf) << 8) | (((u >> 11) & 1) << 7) | 0x63;
    };
    const auto encJ = [](int32_t imm, uint32_t rd) {
        const uint32_t u = static_cast<uint32_t>(imm) & 0x1fffff;
        return (((u >> 20) & 1) << 31) | (((u >> 1) & 0x3ff) << 21) | (((u >> 11) & 1) << 20) |
               (((u >> 12) & 0xff) << 12) | (rd << 7) | 0x6f;
    };
    const auto fail = [&](const char* why) {
        return Result<void>::failure("compressed instruction " + hex(hw) +
                                     " at " + hex(pc) + ": " + why);
    };

    const uint32_t quad = hw & 3u;
    const uint32_t f3 = bits(15, 13);
    const uint32_t rd = bits(11, 7);
    const uint32_t rs2 = bits(6, 2);
    const uint32_t rdp = 8u + bits(4, 2);   // rd'/rs2' (x8..x15)
    const uint32_t rs1p = 8u + bits(9, 7);  // rs1'

    if (quad == 0) {
        if (f3 == 0) {  // c.addi4spn — identical to RV32
            const uint32_t imm = (bits(12, 11) << 4) | (bits(10, 7) << 6) | (bit(6) << 2) | (bit(5) << 3);
            if (imm == 0) return fail("reserved c.addi4spn with zero immediate");
            out = encI(static_cast<int32_t>(imm), 2, 0, rdp, 0x13);
            return Result<void>::success();
        }
        if (f3 == 1 || f3 == 5) {  // c.fld / c.fsd — same uimm shape as c.ld/c.sd
            const uint32_t imm = (bits(12, 10) << 3) | (bits(6, 5) << 6);
            out = f3 == 1 ? encI(static_cast<int32_t>(imm), rs1p, 3, rdp, 0x07)
                          : encS(static_cast<int32_t>(imm), rdp, rs1p, 3);
            return Result<void>::success();
        }
        if (f3 == 2 || f3 == 6) {  // c.lw / c.sw — identical to RV32
            const uint32_t imm = (bits(12, 10) << 3) | (bit(6) << 2) | (bit(5) << 6);
            out = f3 == 2 ? encI(static_cast<int32_t>(imm), rs1p, 2, rdp, 0x03)
                          : encS(static_cast<int32_t>(imm), rdp, rs1p, 2);
            return Result<void>::success();
        }
        // f3 == 4 carries the Zcb byte/halfword memory forms.
        if (f3 == 4) {
            const uint32_t zcb = bits(12, 10);
            if (zcb == 0) {  // c.lbu: uimm[1]=inst[5], uimm[0]=inst[6]
                const uint32_t imm = (bit(5) << 1) | bit(6);
                out = encI(static_cast<int32_t>(imm), rs1p, 4, rdp, 0x03);
                return Result<void>::success();
            }
            if (zcb == 1) {  // c.lhu/c.lh: uimm[1]=inst[5], uimm[0]=0
                const uint32_t imm = bit(5) << 1;
                out = encI(static_cast<int32_t>(imm), rs1p,
                           bit(6) ? 1 : 5, rdp, 0x03);
                return Result<void>::success();
            }
            if (zcb == 2) {  // c.sb: same immediate shape as c.lbu
                const uint32_t imm = (bit(5) << 1) | bit(6);
                out = encS(static_cast<int32_t>(imm), rdp, rs1p, 0);
                return Result<void>::success();
            }
            if (zcb == 3 && !bit(6)) {  // c.sh: same immediate shape as c.lhu
                const uint32_t imm = bit(5) << 1;
                out = encS(static_cast<int32_t>(imm), rdp, rs1p, 1);
                return Result<void>::success();
            }
            return fail("reserved Zcb compressed memory encoding");
        }
        if (f3 != 3 && f3 != 7) {
            return fail("reserved quadrant-0 encoding");
        }
        // uimm[5:3] = inst[12:10], uimm[7:6] = inst[6:5]; scaled by 8,
        // byte offset range 0..248.
        const uint32_t imm = (bits(12, 10) << 3) | (bits(6, 5) << 6);
        out = f3 == 3 ? encI(static_cast<int32_t>(imm), rs1p, 3, rdp, 0x03)
                      : encS(static_cast<int32_t>(imm), rdp, rs1p, 3);
        return Result<void>::success();
    }

    if (quad == 1) {
        const int32_t imm6 = signExtend((bit(12) << 5) | bits(6, 2), 6);
        if (f3 == 0) {  // c.addi / c.nop — identical to RV32
            out = encI(imm6, rd, 0, rd, 0x13);
            return Result<void>::success();
        }
        if (f3 == 1) {  // c.addiw — RV64-only (RV32's c.jal slot)
            // Spec: valid for rd != x0, including imm=0 (the sext.w form).
            if (rd == 0) return fail("reserved c.addiw with rd = x0");
            out = encI(imm6, rd, 0, rd, 0x1b);  // addiw rd, rd, imm
            return Result<void>::success();
        }
        if (f3 == 2) {  // c.li — identical to RV32
            out = encI(imm6, 0, 0, rd, 0x13);
            return Result<void>::success();
        }
        if (f3 == 3) {
            if (rd == 2) {  // c.addi16sp — identical to RV32
                const int32_t imm = signExtend(
                    (bit(12) << 9) | (bit(6) << 4) | (bit(5) << 6) | (bits(4, 3) << 7) | (bit(2) << 5), 10);
                if (imm == 0) return fail("reserved c.addi16sp with zero immediate");
                out = encI(imm, 2, 0, 2, 0x13);
                return Result<void>::success();
            }
            // c.lui — identical to RV32 (nzimm == 0 reserved; rd == x0 is
            // a HINT that expands to `lui x0, imm`, matching RV32).
            const int32_t imm = signExtend(
                (bit(12) << 5) | (bit(6) << 4) | (bit(5) << 3) | (bits(4, 3) << 1) | bit(2), 6);
            if (imm == 0) return fail("reserved c.lui with zero immediate");
            out = (static_cast<uint32_t>(imm) << 12) | (rd << 7) | 0x37;
            return Result<void>::success();
        }
        if (f3 == 4) {
            const uint32_t sub = bits(11, 10);
            // RV64: bit12 is shamt[5] — part of the 6-bit shift amount,
            // not a qualifier. shamt = bit12<<5 | bits(6,2).
            const uint32_t shamt = (bit(12) << 5) | bits(6, 2);
            if (sub == 0 || sub == 1) {  // c.srli / c.srai
                out = encI(static_cast<int32_t>(sub == 1 ? (0x400u | shamt) : shamt),
                           rs1p, 5, rs1p, 0x13);
                return Result<void>::success();
            }
            if (sub == 2) {  // c.andi — identical to RV32
                out = encI(imm6, rs1p, 7, rs1p, 0x13);
                return Result<void>::success();
            }
            // sub == 3: bit12 selects the 32-bit (0) vs word (1) ALU ops.
            if (!bit(12)) {
                switch (bits(6, 5)) {
                    case 0: out = encR(0x20, rdp, rs1p, 0, rs1p, 0x33); return Result<void>::success();  // c.sub
                    case 1: out = encR(0, rdp, rs1p, 4, rs1p, 0x33); return Result<void>::success();     // c.xor
                    case 2: out = encR(0, rdp, rs1p, 6, rs1p, 0x33); return Result<void>::success();     // c.or
                    default: out = encR(0, rdp, rs1p, 7, rs1p, 0x33); return Result<void>::success();    // c.and
                }
            }
            // RV64-only c.subw/c.addw use funct2 00/01. funct2=10 is
            // Zcb c.mul; funct2=11 carries the Zcb unary operations.
            switch (bits(6, 5)) {
                case 0:  // c.subw -> subw rd', rd', rs2'
                    out = encR(0x20, rdp, rs1p, 0, rs1p, 0x3b);
                    return Result<void>::success();
                case 1:  // c.addw -> addw rd', rd', rs2'
                    out = encR(0, rdp, rs1p, 0, rs1p, 0x3b);
                    return Result<void>::success();
                case 2:  // c.mul -> mul rsd', rsd', rs2'
                    out = encR(1, rdp, rs1p, 0, rs1p, 0x33);
                    return Result<void>::success();
                default: {
                    switch (bits(4, 2)) {
                        case 0:  // c.zext.b -> andi rsd', rsd', 0xff
                            out = encI(0xff, rs1p, 7, rs1p, 0x13);
                            return Result<void>::success();
                        case 1:  // c.sext.b -> Zbb sext.b rsd', rsd'
                            out = encI(0x604, rs1p, 1, rs1p, 0x13);
                            return Result<void>::success();
                        case 2:  // c.zext.h -> zext.h/pack rsd', rsd', x0
                            out = encR(0x04, 0, rs1p, 4, rs1p, 0x33);
                            return Result<void>::success();
                        case 3:  // c.sext.h -> Zbb sext.h rsd', rsd'
                            out = encI(0x605, rs1p, 1, rs1p, 0x13);
                            return Result<void>::success();
                        case 4:  // c.zext.w -> add.uw rsd', rsd', x0
                            out = encR(0x04, 0, rs1p, 0, rs1p, 0x3b);
                            return Result<void>::success();
                        case 5:  // c.not -> xori rsd', rsd', -1
                            out = encI(-1, rs1p, 4, rs1p, 0x13);
                            return Result<void>::success();
                        default:
                            return fail("reserved Zcb compressed unary encoding");
                    }
                }
            }
        }
        if (f3 == 5) {  // c.j — RV64 has no c.jal (that slot is c.addiw)
            const int32_t imm = signExtend(
                (bit(12) << 11) | (bit(11) << 4) | (bits(10, 9) << 8) | (bit(8) << 10) |
                (bit(7) << 6) | (bit(6) << 7) | (bits(5, 3) << 1) | (bit(2) << 5), 12);
            out = encJ(imm, 0u);
            return Result<void>::success();
        }
        if (f3 == 6 || f3 == 7) {  // c.beqz / c.bnez — identical to RV32
            const int32_t imm = signExtend(
                (bit(12) << 8) | (bits(11, 10) << 3) | (bits(6, 5) << 6) |
                (bits(4, 3) << 1) | (bit(2) << 5), 9);
            out = encB(imm, 0, rs1p, f3 == 6 ? 0 : 1);
            return Result<void>::success();
        }
    }

    if (quad == 2) {
        if (f3 == 0) {  // c.slli — RV64: shamt[5] = bit12 is valid
            const uint32_t shamt = (bit(12) << 5) | bits(6, 2);
            out = encI(static_cast<int32_t>(shamt), rd, 1, rd, 0x13);
            return Result<void>::success();
        }
        if (f3 == 1 || f3 == 5) {  // c.fldsp / c.fsdsp — FP, unsupported
            return fail("floating-point compressed stack load/store (RV64D not supported)");
        }
        if (f3 == 2) {  // c.lwsp — identical to RV32
            if (rd == 0) return fail("reserved c.lwsp with rd = x0");
            const uint32_t imm = (bit(12) << 5) | (bits(6, 4) << 2) | (bits(3, 2) << 6);
            out = encI(static_cast<int32_t>(imm), 2, 2, rd, 0x03);
            return Result<void>::success();
        }
        if (f3 == 3) {  // c.ldsp — RV64-only (RV32's c.flwsp slot)
            if (rd == 0) return fail("reserved c.ldsp with rd = x0");
            // uimm[5] = inst[12], uimm[4:3] = inst[6:5], uimm[8:6] = inst[4:2];
            // scaled by 8, byte offset range 0..504.
            const uint32_t imm = (bit(12) << 5) | (bits(6, 5) << 3) | (bits(4, 2) << 6);
            out = encI(static_cast<int32_t>(imm), 2, 3, rd, 0x03);
            return Result<void>::success();
        }
        if (f3 == 4) {  // c.jr / c.mv / c.ebreak / c.jalr / c.add — same as RV32
            if (!bit(12)) {
                if (rs2 == 0) {  // c.jr
                    if (rd == 0) return fail("reserved c.jr with rs1 = x0");
                    out = encI(0, rd, 0, 0, 0x67);
                    return Result<void>::success();
                }
                if (rd == 0) return fail("reserved c.mv with rd = x0");
                out = encR(0, rs2, 0, 0, rd, 0x33);  // c.mv
                return Result<void>::success();
            }
            if (rd == 0 && rs2 == 0) {  // c.ebreak
                out = 0x00100073;
                return Result<void>::success();
            }
            if (rs2 == 0) {  // c.jalr
                out = encI(0, rd, 0, 1, 0x67);
                return Result<void>::success();
            }
            if (rd == 0) return fail("reserved c.add with rd = x0");
            out = encR(0, rs2, rd, 0, rd, 0x33);  // c.add
            return Result<void>::success();
        }
        if (f3 == 6) {  // c.swsp — identical to RV32
            const uint32_t imm = (bits(12, 9) << 2) | (bits(8, 7) << 6);
            out = encS(static_cast<int32_t>(imm), rs2, 2, 2);
            return Result<void>::success();
        }
        // f3 == 7: c.sdsp — RV64-only (RV32's c.fswsp slot).
        // uimm[5:3] = inst[12:10], uimm[8:6] = inst[9:7]; scaled by 8,
        // byte offset range 0..504. rs2 is the full 5-bit CSS field.
        const uint32_t imm = (bits(12, 10) << 3) | (bits(9, 7) << 6);
        out = encS(static_cast<int32_t>(imm), rs2, 2, 3);
        return Result<void>::success();
    }

    return fail("unknown encoding");
}

// ---------------------------------------------------------------------------
// RV64I/M/A/Zicsr decode. Structure mirrors decodeInsn (src/riscv.cpp);
// differences are marked RV64.
// ---------------------------------------------------------------------------
Result<void> decodeInsnRv64(Addr pc, uint32_t word, Insn& out) {
    out = Insn{};
    out.pc = pc;
    out.word = word;
    if ((word & 3u) != 3u) {
        uint32_t expanded = 0;
        if (auto rvc = expandRvcRv64(pc, static_cast<uint16_t>(word & 0xffffu), expanded);
            !rvc.ok) {
            return rvc;
        }
        out.length = 2;
        word = expanded;
    }
    out.rd = (word >> 7) & 0x1f;
    out.funct3 = (word >> 12) & 0x7;
    out.rs1 = (word >> 15) & 0x1f;
    out.rs2 = (word >> 20) & 0x1f;
    out.funct7 = (word >> 25) & 0x7f;

    const uint32_t opcode = word & 0x7f;
    const int32_t immI = signExtend(word >> 20, 12);
    const int32_t immS = signExtend(((word >> 25) << 5) | ((word >> 7) & 0x1f), 12);
    const int32_t immB = signExtend(
        (((word >> 31) & 1u) << 12) |
            (((word >> 7) & 1u) << 11) |
            (((word >> 25) & 0x3fu) << 5) |
            (((word >> 8) & 0xfu) << 1),
        13);
    const int32_t immU = static_cast<int32_t>(word & 0xfffff000u);
    const int32_t immJ = signExtend(
        (((word >> 31) & 1u) << 20) |
            (((word >> 12) & 0xffu) << 12) |
            (((word >> 20) & 1u) << 11) |
            (((word >> 21) & 0x3ffu) << 1),
        21);
    // RV64 OP-IMM shift space uses a 6-bit shamt at bits [25:20] with
    // funct6 = bits [31:26]. OP-IMM-32 word shifts use only shamt[4:0];
    // their full funct7 selector is checked separately.
    const uint32_t funct6 = (word >> 26) & 0x3f;
    const uint32_t shamt = (word >> 20) & 0x3f;

    switch (opcode) {
        case 0x37:
            out.id = InsnId::Lui;
            out.imm = immU;
            return Result<void>::success();
        case 0x17:
            out.id = InsnId::Auipc;
            out.imm = immU;
            return Result<void>::success();
        case 0x6f:
            out.id = InsnId::Jal;
            out.imm = immJ;
            return Result<void>::success();
        case 0x67:
            if (out.funct3 != 0) break;
            out.id = InsnId::Jalr;
            out.imm = immI;
            return Result<void>::success();
        case 0x63:
            switch (out.funct3) {
                case 0: out.id = InsnId::Beq; break;
                case 1: out.id = InsnId::Bne; break;
                case 4: out.id = InsnId::Blt; break;
                case 5: out.id = InsnId::Bge; break;
                case 6: out.id = InsnId::Bltu; break;
                case 7: out.id = InsnId::Bgeu; break;
                default: break;
            }
            if (out.id != InsnId::Invalid) {
                out.imm = immB;
                return Result<void>::success();
            }
            break;
        case 0x03:
            switch (out.funct3) {
                case 0: out.id = InsnId::Lb; break;
                case 1: out.id = InsnId::Lh; break;
                case 2: out.id = InsnId::Lw; break;
                case 3: out.id = InsnId::Ld; break;    // RV64
                case 4: out.id = InsnId::Lbu; break;
                case 5: out.id = InsnId::Lhu; break;
                case 6: out.id = InsnId::Lwu; break;   // RV64
                default: break;
            }
            if (out.id != InsnId::Invalid) {
                out.imm = immI;
                return Result<void>::success();
            }
            break;
        case 0x07:
            // Vector loads share LOAD-FP and use the same width space.
            if ((out.funct3 == 0 || out.funct3 >= 5) &&
                ((word >> 28) & 1) == 0) {
                out.id = InsnId::Vector;
                return Result<void>::success();
            }
            if (out.funct3 == 2 || out.funct3 == 3) {
                out.id = out.funct3 == 2 ? InsnId::Flw : InsnId::Fld;
                out.imm = immI;
                return Result<void>::success();
            }
            return Result<void>::failure(
                "floating-point load (RV64F/D not supported) at " + hex(pc));
        case 0x23:
            switch (out.funct3) {
                case 0: out.id = InsnId::Sb; break;
                case 1: out.id = InsnId::Sh; break;
                case 2: out.id = InsnId::Sw; break;
                case 3: out.id = InsnId::Sd; break;    // RV64
                default: break;
            }
            if (out.id != InsnId::Invalid) {
                out.imm = immS;
                return Result<void>::success();
            }
            break;
        case 0x27:
            // Vector stores share STORE-FP but use width encodings not
            // claimed by scalar FP: EEW8/16/32/64 are width 0/5/6/7.
            if ((out.funct3 == 0 || out.funct3 >= 5) &&
                ((word >> 28) & 1) == 0) {
                out.id = InsnId::Vector;
                return Result<void>::success();
            }
            if (out.funct3 == 2 || out.funct3 == 3) {
                out.id = out.funct3 == 2 ? InsnId::Fsw : InsnId::Fsd;
                out.imm = immS;
                return Result<void>::success();
            }
            return Result<void>::failure(
                "floating-point store (RV64F/D not supported) at " + hex(pc));
        case 0x53:
            if (fpArithOpRv64(out.funct7, out.funct3, out.rs2) >= 0) {
                out.id = InsnId::FpArith;
                return Result<void>::success();
            }
            break;
        case 0x43: case 0x47: case 0x4b: case 0x4f:
            if (fpFmaOkRv64(opcode, out.funct7, out.funct3)) {
                out.id = InsnId::FpFma;
                return Result<void>::success();
            }
            break;
        case 0x13: {
            // OP-IMM. funct3 0/2/3/4/6/7 are the plain immediate ops;
            // funct3 1 (slli slot) and 5 (srli/srai slot) share the
            // shift-immediate space selected by funct6.
            switch (out.funct3) {
                case 0: out.id = InsnId::Addi; break;
                case 2: out.id = InsnId::Slti; break;
                case 3: out.id = InsnId::Sltiu; break;
                case 4: out.id = InsnId::Xori; break;
                case 6: out.id = InsnId::Ori; break;
                case 7: out.id = InsnId::Andi; break;
                case 1:
                    if (funct6 == 0x00) {
                        out.id = InsnId::Slli;
                        out.imm = static_cast<int32_t>(shamt);
                        return Result<void>::success();
                    }
                    if (funct6 == 0x18) {
                        // Zbb unary ops: the 6-bit shamt field is the op
                        // select (0=clz,1=ctz,2=cpop,4=sext.b,5=sext.h);
                        // shamt[5] must be 0 and other values reserved.
                        if (shamt > 31) break;
                        switch (shamt) {
                            case 0: out.id = InsnId::Clz; break;
                            case 1: out.id = InsnId::Ctz; break;
                            case 2: out.id = InsnId::CPop; break;
                            case 4: out.id = InsnId::SextB; break;
                            case 5: out.id = InsnId::SextH; break;
                            default: break;
                        }
                        if (out.id != InsnId::Invalid) {
                            out.imm = immI;
                            return Result<void>::success();
                        }
                        break;
                    }
                    if (funct6 == 0x12) { out.id = InsnId::Bclri; out.imm = static_cast<int32_t>(shamt); return Result<void>::success(); }
                    if (funct6 == 0x1a) { out.id = InsnId::Binvi;  out.imm = static_cast<int32_t>(shamt); return Result<void>::success(); }
                    if (funct6 == 0x0a) { out.id = InsnId::Bseti; out.imm = static_cast<int32_t>(shamt); return Result<void>::success(); }
                    break;
                case 5:
                    if (funct6 == 0x00) {
                        out.id = InsnId::Srli;
                        out.imm = static_cast<int32_t>(shamt);
                        return Result<void>::success();
                    }
                    if (funct6 == 0x10) {
                        out.id = InsnId::Srai;
                        out.imm = static_cast<int32_t>(shamt);
                        return Result<void>::success();
                    }
                    if (funct6 == 0x18) {
                        out.id = InsnId::Rori;
                        out.imm = static_cast<int32_t>(shamt);
                        return Result<void>::success();
                    }
                    if (funct6 == 0x12) { out.id = InsnId::Bexti; out.imm = static_cast<int32_t>(shamt); return Result<void>::success(); }
                    // Zbb orc.b (funct6 0x0a, shamt 7) and rev8 (funct6
                    // 0x1a, shamt 24). brev8/unzip/zip share neighboring
                    // encodings but are Zbkb — rejected (XLEN-dependent).
                    if (funct6 == 0x0a && shamt == 7) {
                        out.id = InsnId::Orcb;
                        out.imm = immI;
                        return Result<void>::success();
                    }
                    if (funct6 == 0x1a && shamt == 24) {
                        out.id = InsnId::Rev8;
                        out.imm = immI;
                        return Result<void>::success();
                    }
                    break;
                default: break;
            }
            if (out.id != InsnId::Invalid) {
                out.imm = immI;
                return Result<void>::success();
            }
            break;
        }
        case 0x1b: {
            // OP-IMM-32: RV64-only opcode space.
            if (out.funct3 == 0) {  // addiw
                out.id = InsnId::Addiw;
                out.imm = immI;
                return Result<void>::success();
            }
            // W-immediate shifts use a 5-bit shamt and a full funct7
            // selector (unlike the 6-bit shamt/funct6 OP-IMM forms).
            if (out.funct3 == 1) {
                if (out.funct7 == 0x00) {
                    out.id = InsnId::Slliw;
                    out.imm = static_cast<int32_t>(shamt & 0x1f);
                    return Result<void>::success();
                }
                if (out.funct7 == 0x30 && shamt <= 2) {
                    // Zbb clzw/ctzw/cpopw (shamt selects 0/1/2). imm keeps
                    // the raw imm12 selector, same convention as the OP-IMM
                    // clz/ctz/cpop row.
                    switch (shamt) {
                        case 0: out.id = InsnId::ClzW; break;
                        case 1: out.id = InsnId::CtzW; break;
                        case 2: out.id = InsnId::CPopW; break;
                        default: break;
                    }
                    out.imm = immI;
                    return Result<void>::success();
                }
                if (funct6 == 0x02) {  // slli.uw (Zba)
                    out.id = InsnId::SlliUw;
                    out.imm = static_cast<int32_t>(shamt);
                    return Result<void>::success();
                }
            }
            if (out.funct3 == 5) {
                if (out.funct7 == 0x00) {
                    out.id = InsnId::Srliw;
                    out.imm = static_cast<int32_t>(shamt & 0x1f);
                    return Result<void>::success();
                }
                if (out.funct7 == 0x20) {
                    out.id = InsnId::Sraiw;
                    out.imm = static_cast<int32_t>(shamt & 0x1f);
                    return Result<void>::success();
                }
            }
            break;
        }
        case 0x33: {
            if (out.funct7 == 0) {
                switch (out.funct3) {
                    case 0: out.id = InsnId::Add; break;
                    case 1: out.id = InsnId::Sll; break;
                    case 2: out.id = InsnId::Slt; break;
                    case 3: out.id = InsnId::Sltu; break;
                    case 4: out.id = InsnId::Xor; break;
                    case 5: out.id = InsnId::Srl; break;
                    case 6: out.id = InsnId::Or; break;
                    case 7: out.id = InsnId::And; break;
                }
            } else if (out.funct7 == 0x20) {
                switch (out.funct3) {
                    case 0: out.id = InsnId::Sub; break;
                    case 4: out.id = InsnId::Xnor; break;
                    case 5: out.id = InsnId::Sra; break;
                    case 6: out.id = InsnId::Orn; break;
                    case 7: out.id = InsnId::Andn; break;
                    default: break;
                }
            } else if (out.funct7 == 0x01) {
                // RV64M: 64-bit multiply/divide (same ids as RV32; the
                // width is resolved by the lifter).
                switch (out.funct3) {
                    case 0: out.id = InsnId::Mul; break;
                    case 1: out.id = InsnId::Mulh; break;
                    case 2: out.id = InsnId::Mulhsu; break;
                    case 3: out.id = InsnId::Mulhu; break;
                    case 4: out.id = InsnId::Div; break;
                    case 5: out.id = InsnId::Divu; break;
                    case 6: out.id = InsnId::Rem; break;
                    case 7: out.id = InsnId::Remu; break;
                }
            } else if (out.funct7 == 0x05) {
                // Zbb min/max only — funct3 1-3 are Zbc clmul*, which are
                // XLEN-dependent and rejected on this backend.
                switch (out.funct3) {
                    case 4: out.id = InsnId::Min; break;
                    case 5: out.id = InsnId::Minu; break;
                    case 6: out.id = InsnId::Max; break;
                    case 7: out.id = InsnId::Maxu; break;
                    default: break;
                }
            } else if (out.funct7 == 0x10) {
                // Zba shNadd (the .uw forms live under OP-32, 0x3b).
                switch (out.funct3) {
                    case 2: out.id = InsnId::Sh1Add; break;
                    case 4: out.id = InsnId::Sh2Add; break;
                    case 6: out.id = InsnId::Sh3Add; break;
                    default: break;
                }
            } else if (out.funct7 == 0x30) {
                switch (out.funct3) {
                    case 1: out.id = InsnId::Rol; break;
                    case 5: out.id = InsnId::Ror; break;
                    default: break;
                }
            } else if (out.funct7 == 0x24) {
                switch (out.funct3) {
                    case 1: out.id = InsnId::Bclr; break;
                    case 5: out.id = InsnId::Bext; break;
                    default: break;
                }
            } else if (out.funct7 == 0x34) {
                if (out.funct3 == 1) out.id = InsnId::Binv;
            } else if (out.funct7 == 0x14) {
                // Zbs bset only — funct3 2/4/6 are the Zbkx/Zbp xperm
                // permutations (XLEN-dependent, rejected).
                if (out.funct3 == 1) out.id = InsnId::Bset;
            } else if (out.funct7 == 0x04) {
                // Zbkb: only zext.h (pack with rs2 = x0) is XLEN-safe —
                // it is a plain 16-bit zero-extend on both widths.
                // pack/packh produce XLEN-dependent upper bits: rejected.
                if (out.funct3 == 4 && out.rs2 == 0) out.id = InsnId::ZextH;
            } else if (out.funct7 == 0x07) {
                // Zicond czero.eqz/czero.nez.
                switch (out.funct3) {
                    case 5: out.id = InsnId::CzeroEqz; break;
                    case 7: out.id = InsnId::CzeroNez; break;
                    default: break;
                }
            }
            if (out.id != InsnId::Invalid) return Result<void>::success();
            break;
        }
        case 0x3b: {
            // OP-32: RV64 word operations. funct7 is the full 7-bit field
            // (register-register space — no shamt).
            if (out.funct7 == 0x00) {
                switch (out.funct3) {
                    case 0: out.id = InsnId::Addw; break;
                    case 1: out.id = InsnId::Sllw; break;
                    case 5: out.id = InsnId::Srlw; break;
                    default: break;
                }
            } else if (out.funct7 == 0x20) {
                switch (out.funct3) {
                    case 0: out.id = InsnId::Subw; break;
                    case 5: out.id = InsnId::Sraw; break;
                    default: break;
                }
            } else if (out.funct7 == 0x01) {
                // RV64M word multiply/divide (no mulh* in W space).
                switch (out.funct3) {
                    case 0: out.id = InsnId::Mulw; break;
                    case 4: out.id = InsnId::Divw; break;
                    case 5: out.id = InsnId::Divuw; break;
                    case 6: out.id = InsnId::Remw; break;
                    case 7: out.id = InsnId::Remuw; break;
                    default: break;
                }
            } else if (out.funct7 == 0x04 && out.funct3 == 0) {
                out.id = InsnId::AddUw;  // Zba add.uw (64-bit semantics)
            } else if (out.funct7 == 0x10) {
                switch (out.funct3) {
                    case 2: out.id = InsnId::Sh1AddUw; break;
                    case 4: out.id = InsnId::Sh2AddUw; break;
                    case 6: out.id = InsnId::Sh3AddUw; break;
                    default: break;
                }
            }
            if (out.id != InsnId::Invalid) return Result<void>::success();
            break;
        }
        case 0x2f: {
            // RV64A atomics. Both widths are modeled exactly: funct3 == 2
            // is the .w form (width-4 cell, sign-extended result) and
            // funct3 == 3 the .d form (width-8 cell).
            if (out.funct3 == 3) {
                const uint32_t df5 = out.funct7 >> 2;
                if ((df5 == 0x02 && out.rs2 == 0) || df5 == 0x03 || df5 == 0x00 ||
                    df5 == 0x01 || df5 == 0x04 || df5 == 0x08 || df5 == 0x0c ||
                    df5 == 0x10 || df5 == 0x14 || df5 == 0x18 || df5 == 0x1c) {
                    out.id = InsnId::Atomic;
                    return Result<void>::success();
                }
                break;
            }
            if (out.funct3 != 2) break;
            const uint32_t f5 = out.funct7 >> 2;
            switch (f5) {
                case 0x02:  // lr.w — rs2 field is reserved-zero
                    if (out.rs2 != 0) break;
                    out.id = InsnId::Atomic;
                    return Result<void>::success();
                case 0x03:  // sc.w
                case 0x00:  // amoadd.w
                case 0x01:  // amoswap.w
                case 0x04:  // amoxor.w
                case 0x08:  // amoor.w
                case 0x0c:  // amoand.w
                case 0x10:  // amomin.w
                case 0x14:  // amomax.w
                case 0x18:  // amominu.w
                case 0x1c:  // amomaxu.w
                    out.id = InsnId::Atomic;
                    return Result<void>::success();
                default:
                    break;
            }
            break;
        }
        case 0x0f:
            if (out.funct3 == 1 && out.funct7 == 0 && out.rs2 == 0 &&
                out.rs1 == 0 && out.rd == 0) {
                out.id = InsnId::FenceI;
                return Result<void>::success();
            }
            if (out.funct3 != 0) break;
            out.id = InsnId::Fence;
            return Result<void>::success();
        case 0x57:
            // RVV vector major opcode. No vector instruction alters scalar
            // control flow, so accepting the major opcode as an opaque
            // Vector instruction preserves CFG discovery even though the
            // vector semantics themselves are not yet modeled.
            out.id = InsnId::Vector;
            out.imm = immI;
            return Result<void>::success();
        case 0x73:
            if (out.funct3 == 0 && out.rs1 == 0 && out.rd == 0 && immI == 0) {
                out.id = InsnId::Ecall;
                return Result<void>::success();
            }
            if (out.funct3 == 0 && out.rs1 == 0 && out.rd == 0 && immI == 1) {
                out.id = InsnId::Ebreak;
                return Result<void>::success();
            }
            if (out.funct3 == 0 && out.rs1 == 0 && out.rd == 0) {
                switch (immI) {
                    case 0x002: out.id = InsnId::Uret; return Result<void>::success();
                    case 0x102: out.id = InsnId::Sret; return Result<void>::success();
                    case 0x105: out.id = InsnId::Wfi; return Result<void>::success();
                    case 0x302: out.id = InsnId::Mret; return Result<void>::success();
                    default: break;
                }
            }
            if (out.funct3 == 0 && out.rd == 0 && out.funct7 == 0x09) {
                out.id = InsnId::SfenceVma;
                return Result<void>::success();
            }
            if ((out.funct3 >= 1 && out.funct3 <= 3) ||
                (out.funct3 >= 5 && out.funct3 <= 7)) {
                out.id = InsnId::Csr;
                out.imm = static_cast<int32_t>((word >> 20) & 0xfffu);
                return Result<void>::success();
            }
            break;
        default:
            break;
    }

    return Result<void>::failure("unsupported instruction " + hex(word) +
                                 " at " + hex(pc));
}

// ---------------------------------------------------------------------------
// RV64 disassembly text. Mirrors disasmText (src/riscv.cpp) with RV64
// operand forms: 6-bit shift amounts, ld/sd/lwu, and the W-suffix mnemonics.
// ---------------------------------------------------------------------------
std::string disasmTextRv64(const Insn& insn) {
    std::ostringstream out;
    const char* name = insnName(insn.id);
    const auto rn = [](uint32_t r) { return regName(r, rv64Arch()); };
    switch (insn.id) {
        case InsnId::Lui:
        case InsnId::Auipc:
            out << name << ' ' << rn(insn.rd) << ", " << insn.imm;
            break;
        case InsnId::Jal:
            // RV64: pc+imm wraps at 64 bits (maskAddr is a no-op).
            out << name << ' ' << rn(insn.rd) << ", "
                << hex(maskAddr(insn.pc + insn.imm, rv64Arch().addrBits));
            break;
        case InsnId::Jalr:
            out << name << ' ' << rn(insn.rd) << ", " << insn.imm << '(' << rn(insn.rs1) << ')';
            break;
        case InsnId::Beq:
        case InsnId::Bne:
        case InsnId::Blt:
        case InsnId::Bge:
        case InsnId::Bltu:
        case InsnId::Bgeu:
            out << name << ' ' << rn(insn.rs1) << ", " << rn(insn.rs2)
                << ", "
                << hex(maskAddr(insn.pc + insn.imm, rv64Arch().addrBits));
            break;
        case InsnId::Lb:
        case InsnId::Lh:
        case InsnId::Lw:
        case InsnId::Ld:
        case InsnId::Lbu:
        case InsnId::Lhu:
        case InsnId::Lwu:
            out << name << ' ' << rn(insn.rd) << ", " << insn.imm << '(' << rn(insn.rs1) << ')';
            break;
        case InsnId::Sb:
        case InsnId::Sh:
        case InsnId::Sw:
        case InsnId::Sd:
            out << name << ' ' << rn(insn.rs2) << ", " << insn.imm << '(' << rn(insn.rs1) << ')';
            break;
        case InsnId::Addi:
        case InsnId::Addiw:
        case InsnId::Slti:
        case InsnId::Sltiu:
        case InsnId::Xori:
        case InsnId::Ori:
        case InsnId::Andi:
            out << name << ' ' << rn(insn.rd) << ", " << rn(insn.rs1) << ", " << insn.imm;
            break;
        case InsnId::Slli:
        case InsnId::Srli:
        case InsnId::Srai:
        case InsnId::Slliw:
        case InsnId::Srliw:
        case InsnId::Sraiw:
        case InsnId::SlliUw:
        case InsnId::Rori:
        case InsnId::Bclri:
        case InsnId::Bexti:
        case InsnId::Binvi:
        case InsnId::Bseti:
            // RV64: insn.imm already holds the raw 6-bit shamt (0..63).
            out << name << ' ' << rn(insn.rd) << ", " << rn(insn.rs1) << ", "
                << insn.imm;
            break;
        case InsnId::Clz:
        case InsnId::Ctz:
        case InsnId::CPop:
        case InsnId::ClzW:
        case InsnId::CtzW:
        case InsnId::CPopW:
        case InsnId::SextB:
        case InsnId::SextH:
        case InsnId::ZextH:
        case InsnId::Orcb:
        case InsnId::Rev8:
            out << name << ' ' << rn(insn.rd) << ", " << rn(insn.rs1);
            break;
        case InsnId::Add:
        case InsnId::Sub:
        case InsnId::Sll:
        case InsnId::Slt:
        case InsnId::Sltu:
        case InsnId::Xor:
        case InsnId::Srl:
        case InsnId::Sra:
        case InsnId::Or:
        case InsnId::And:
        case InsnId::Mul:
        case InsnId::Mulh:
        case InsnId::Mulhsu:
        case InsnId::Mulhu:
        case InsnId::Div:
        case InsnId::Divu:
        case InsnId::Rem:
        case InsnId::Remu:
        case InsnId::Addw:
        case InsnId::Subw:
        case InsnId::Sllw:
        case InsnId::Srlw:
        case InsnId::Sraw:
        case InsnId::Mulw:
        case InsnId::Divw:
        case InsnId::Divuw:
        case InsnId::Remw:
        case InsnId::Remuw:
        case InsnId::Andn:
        case InsnId::Orn:
        case InsnId::Xnor:
        case InsnId::Max:
        case InsnId::Maxu:
        case InsnId::Min:
        case InsnId::Minu:
        case InsnId::Rol:
        case InsnId::Ror:
        case InsnId::Sh1Add:
        case InsnId::Sh2Add:
        case InsnId::Sh3Add:
        case InsnId::AddUw:
        case InsnId::Sh1AddUw:
        case InsnId::Sh2AddUw:
        case InsnId::Sh3AddUw:
        case InsnId::Bclr:
        case InsnId::Bext:
        case InsnId::Binv:
        case InsnId::Bset:
        case InsnId::CzeroEqz:
        case InsnId::CzeroNez:
            out << name << ' ' << rn(insn.rd) << ", " << rn(insn.rs1) << ", " << rn(insn.rs2);
            break;
        case InsnId::Csr: {
            static const char* const kCsrOps[8] = {
                "", "csrrw", "csrrs", "csrrc", "",
                "csrrwi", "csrrsi", "csrrci"};
            const uint32_t csr = static_cast<uint32_t>(insn.imm) & 0xfffu;
            out << kCsrOps[insn.funct3] << ' ' << rn(insn.rd) << ", "
                << csrName(csr) << ", ";
            if (insn.funct3 <= 3) out << rn(insn.rs1);
            else out << (insn.rs1 & 0x1f);
            break;
        }
        case InsnId::Fence:
            out << (insn.word == 0x0100000fu ? "pause" : name);
            break;
        case InsnId::SfenceVma:
            out << name << ' ' << rn(insn.rs1) << ", " << rn(insn.rs2);
            break;
        case InsnId::Mret:
        case InsnId::Sret:
        case InsnId::Uret:
        case InsnId::Wfi:
        case InsnId::FenceI:
        case InsnId::Ecall:
        case InsnId::Ebreak:
            out << name;
            break;
        case InsnId::Atomic: {
            out << atomicDisasmName(insn);
            break;
        }
        default:
            // FP ids and anything else this decoder never produces.
            out << name << " .word " << std::hex << insn.word;
            break;
    }
    return out.str();
}

}  // namespace dc
