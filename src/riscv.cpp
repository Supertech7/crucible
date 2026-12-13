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

// OP-FP (opcode 0x53) decode table for RV32F/RV32D. funct7 splits into
// fmt = funct7[1:0] (0 = single, 1 = double) and f5 = funct7[6:2].
// Returns the FP operation selector, or -1 for reserved/RV64-only encodings.
// Selectors: 0-3 fadd/fsub/fmul/fdiv, 4 fsqrt, 5 fsgnj family (by funct3),
// 6 fmin/fmax, 7 compares, 8 fcvt float->int, 9 fcvt int->float,
// 10 fcvt float->float, 11 fmv.x/fclass, 12 fmv int->float.
// funct3 is the rm rounding-mode field for OP-FP arithmetic, fsqrt, and
// fcvt ops: 000-100 static modes, 111 = dynamic (frm); 101-110 reserved.
bool fpRmOk(uint32_t funct3) { return funct3 <= 4 || funct3 == 7; }

int fpArithOp(uint32_t funct7, uint32_t funct3, uint32_t rs2) {
    const uint32_t f5 = funct7 >> 2;
    const uint32_t fmt = funct7 & 3;
    if (fmt > 1) return -1;  // Q/RV64 formats unsupported
    switch (f5) {
        case 0x00: case 0x01: case 0x02: case 0x03:
            // fadd/fsub/fmul/fdiv: funct3 is rm.
            return fpRmOk(funct3) ? static_cast<int>(f5) : -1;
        case 0x0b:  // fsqrt: rs2 must be zero, funct3 is rm
            return (rs2 == 0 && fpRmOk(funct3)) ? 4 : -1;
        case 0x04:  // fsgnj/fsgnjn/fsgnjx by funct3
            return (funct3 <= 2) ? 5 : -1;
        case 0x05:  // fmin/fmax by funct3
            return (funct3 <= 1) ? 6 : -1;
        case 0x14:  // compares: funct3 selects FLE/FLT/FEQ
            return (funct3 <= 2) ? 7 : -1;
        case 0x18:  // fcvt float->int: funct3 is rm, rs2 0=w, 1=wu (2/3 RV64 L)
            return (fpRmOk(funct3) && rs2 <= 1) ? 8 : -1;
        case 0x1a:  // fcvt int->float: funct3 is rm, rs2 0=w, 1=wu
            return (fpRmOk(funct3) && rs2 <= 1) ? 9 : -1;
        case 0x08:  // fcvt float->float: funct3 is rm,
                    // only S<->D conversions
            return (fpRmOk(funct3) &&
                    ((fmt == 0 && rs2 == 1) || (fmt == 1 && rs2 == 0))) ? 10 : -1;
        case 0x1c:  // fmv.x.w/fclass.s (fmt0) and fclass.d (fmt1);
                    // fmv.x.d (fmt1,f3=0) is RV64-only.
            if (rs2 != 0) return -1;
            if (funct3 == 0) return fmt == 0 ? 11 : -1;   // fmv.x.w only
            if (funct3 == 1) return 11;                    // fclass.s/d
            return -1;
        case 0x1e:  // fmv.w.x (fmt0); fmv.d.x (fmt1) is RV64-only.
            if (rs2 == 0 && funct3 == 0 && fmt == 0) return 12;
            return -1;
        default:
            return -1;
    }
}

// R4 fused multiply-add opcodes: fmadd=0x43, fmsub=0x47, fnmsub=0x4b,
// fnmadd=0x4f. Precision is funct7[1:0]; rs3 is funct7[6:2]. funct3 is the
// static rounding mode: 0-4 static modes, 7 = dynamic (frm); 5-6 reserved.
bool fpFmaOk(uint32_t opcode, uint32_t funct7, uint32_t funct3) {
    if ((funct7 & 3) > 1) return false;  // only S/D precisions
    if (funct3 == 5 || funct3 == 6) return false;  // rm 5-6 reserved
    switch (opcode) {
        case 0x43: case 0x47: case 0x4b: case 0x4f: return true;
        default: return false;
    }
}

// CSE-range pseudo-register (prints as tmp_0) staging a CSR read when
// `csrr* rd, csr, rd` would otherwise clobber rs1 before the CSR write
// consumes it. Allocators that mint tmp_N temporaries scan for occupied
// slots, so a fixed index cannot collide with them.
constexpr uint32_t kCsrTmp = 0x1000;

}  // namespace

const char* insnName(InsnId id) {
    switch (id) {
        case InsnId::Lui: return "lui";
        case InsnId::Auipc: return "auipc";
        case InsnId::Jal: return "jal";
        case InsnId::Jalr: return "jalr";
        case InsnId::Beq: return "beq";
        case InsnId::Bne: return "bne";
        case InsnId::Blt: return "blt";
        case InsnId::Bge: return "bge";
        case InsnId::Bltu: return "bltu";
        case InsnId::Bgeu: return "bgeu";
        case InsnId::Lb: return "lb";
        case InsnId::Lh: return "lh";
        case InsnId::Lw: return "lw";
        case InsnId::Lbu: return "lbu";
        case InsnId::Lhu: return "lhu";
        case InsnId::Sb: return "sb";
        case InsnId::Sh: return "sh";
        case InsnId::Sw: return "sw";
        case InsnId::Addi: return "addi";
        case InsnId::Slti: return "slti";
        case InsnId::Sltiu: return "sltiu";
        case InsnId::Xori: return "xori";
        case InsnId::Ori: return "ori";
        case InsnId::Andi: return "andi";
        case InsnId::Slli: return "slli";
        case InsnId::Srli: return "srli";
        case InsnId::Srai: return "srai";
        case InsnId::Add: return "add";
        case InsnId::Sub: return "sub";
        case InsnId::Sll: return "sll";
        case InsnId::Slt: return "slt";
        case InsnId::Sltu: return "sltu";
        case InsnId::Xor: return "xor";
        case InsnId::Srl: return "srl";
        case InsnId::Sra: return "sra";
        case InsnId::Or: return "or";
        case InsnId::And: return "and";
        case InsnId::Mul: return "mul";
        case InsnId::Mulh: return "mulh";
        case InsnId::Mulhsu: return "mulhsu";
        case InsnId::Mulhu: return "mulhu";
        case InsnId::Div: return "div";
        case InsnId::Divu: return "divu";
        case InsnId::Rem: return "rem";
        case InsnId::Remu: return "remu";
        case InsnId::Andn: return "andn";
        case InsnId::Orn: return "orn";
        case InsnId::Xnor: return "xnor";
        case InsnId::Clz: return "clz";
        case InsnId::Ctz: return "ctz";
        case InsnId::CPop: return "cpop";
        case InsnId::ClzW: return "clzw";
        case InsnId::CtzW: return "ctzw";
        case InsnId::CPopW: return "cpopw";
        case InsnId::Max: return "max";
        case InsnId::Maxu: return "maxu";
        case InsnId::Min: return "min";
        case InsnId::Minu: return "minu";
        case InsnId::SextB: return "sext.b";
        case InsnId::SextH: return "sext.h";
        case InsnId::ZextH: return "zext.h";
        case InsnId::Rol: return "rol";
        case InsnId::Ror: return "ror";
        case InsnId::Rori: return "rori";
        case InsnId::Orcb: return "orc.b";
        case InsnId::Rev8: return "rev8";
        case InsnId::Sh1Add: return "sh1add";
        case InsnId::Sh2Add: return "sh2add";
        case InsnId::Sh3Add: return "sh3add";
        case InsnId::AddUw: return "add.uw";
        case InsnId::SlliUw: return "slli.uw";
        case InsnId::Sh1AddUw: return "sh1add.uw";
        case InsnId::Sh2AddUw: return "sh2add.uw";
        case InsnId::Sh3AddUw: return "sh3add.uw";
        case InsnId::Bclr: return "bclr";
        case InsnId::Bclri: return "bclri";
        case InsnId::Bext: return "bext";
        case InsnId::Bexti: return "bexti";
        case InsnId::Binv: return "binv";
        case InsnId::Binvi: return "binvi";
        case InsnId::Bset: return "bset";
        case InsnId::Bseti: return "bseti";
        case InsnId::Pack: return "pack";
        case InsnId::Packh: return "packh";
        case InsnId::Brev8: return "brev8";
        case InsnId::XpermN: return "xperm.n";
        case InsnId::XpermB: return "xperm.b";
        case InsnId::XpermH: return "xperm.h";
        case InsnId::Zip: return "zip";
        case InsnId::Unzip: return "unzip";
        case InsnId::Clmul: return "clmul";
        case InsnId::ClmulR: return "clmulr";
        case InsnId::ClmulH: return "clmulh";
        case InsnId::CzeroEqz: return "czero.eqz";
        case InsnId::CzeroNez: return "czero.nez";
        case InsnId::Flw: return "flw";
        case InsnId::Fld: return "fld";
        case InsnId::Fsw: return "fsw";
        case InsnId::Fsd: return "fsd";
        case InsnId::FpArith: return "fp";
        case InsnId::FpFma: return "fma";
        case InsnId::Atomic: return "amo";
        case InsnId::Fence: return "fence";
        case InsnId::Ecall: return "ecall";
        case InsnId::Ebreak: return "ebreak";
        case InsnId::Mret: return "mret";
        case InsnId::Sret: return "sret";
        case InsnId::Uret: return "uret";
        case InsnId::Wfi: return "wfi";
        case InsnId::SfenceVma: return "sfence.vma";
        case InsnId::FenceI: return "fence.i";
        case InsnId::Csr: return "csr";
        // RV64-only ids (decodeInsnRv64 in dc_arch produces these; the
        // RV32 decoder never does). Names are arch-independent.
        case InsnId::Ld: return "ld";
        case InsnId::Lwu: return "lwu";
        case InsnId::Sd: return "sd";
        case InsnId::Addiw: return "addiw";
        case InsnId::Slliw: return "slliw";
        case InsnId::Srliw: return "srliw";
        case InsnId::Sraiw: return "sraiw";
        case InsnId::Addw: return "addw";
        case InsnId::Subw: return "subw";
        case InsnId::Sllw: return "sllw";
        case InsnId::Srlw: return "srlw";
        case InsnId::Sraw: return "sraw";
        case InsnId::Mulw: return "mulw";
        case InsnId::Divw: return "divw";
        case InsnId::Divuw: return "divuw";
        case InsnId::Remw: return "remw";
        case InsnId::Remuw: return "remuw";
        case InsnId::Vector: return "vector";
        case InsnId::Unsupported: return "unsupported";
        case InsnId::Invalid: return "invalid";
    }
    return "invalid";
}

// ---------------------------------------------------------------------------
// RV32C expansion: every compressed instruction maps to a 32-bit equivalent,
// so the decoder/lifter below stay unchanged. FP, RV64-only, and reserved
// encodings are rejected.
// ---------------------------------------------------------------------------
Result<void> expandRvc(Addr pc, uint16_t hw, uint32_t& out) {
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
    const uint32_t rdp = 8u + bits(4, 2);   // rd' / rs2' (x8..x15)
    const uint32_t rs1p = 8u + bits(9, 7);  // rs1'

    if (quad == 0) {
        if (f3 == 0) {  // c.addi4spn
            const uint32_t imm = (bits(12, 11) << 4) | (bits(10, 7) << 6) | (bit(6) << 2) | (bit(5) << 3);
            if (imm == 0) return fail("reserved c.addi4spn with zero immediate");
            out = encI(static_cast<int32_t>(imm), 2, 0, rdp, 0x13);
            return Result<void>::success();
        }
        if (f3 == 2 || f3 == 6) {  // c.lw / c.sw
            const uint32_t imm = (bits(12, 10) << 3) | (bit(6) << 2) | (bit(5) << 6);
            out = f3 == 2 ? encI(static_cast<int32_t>(imm), rs1p, 2, rdp, 0x03)
                          : encS(static_cast<int32_t>(imm), rdp, rs1p, 2);
            return Result<void>::success();
        }
        return fail("floating-point or reserved quadrant-0 encoding");
    }

    if (quad == 1) {
        const int32_t imm6 = signExtend((bit(12) << 5) | bits(6, 2), 6);
        if (f3 == 0) {  // c.addi / c.nop
            out = encI(imm6, rd, 0, rd, 0x13);
            return Result<void>::success();
        }
        if (f3 == 2) {  // c.li
            out = encI(imm6, 0, 0, rd, 0x13);
            return Result<void>::success();
        }
        if (f3 == 1 || f3 == 5) {  // c.jal (RV32) / c.j
            const int32_t imm = signExtend(
                (bit(12) << 11) | (bit(11) << 4) | (bits(10, 9) << 8) | (bit(8) << 10) |
                (bit(7) << 6) | (bit(6) << 7) | (bits(5, 3) << 1) | (bit(2) << 5), 12);
            out = encJ(imm, f3 == 1 ? 1u : 0u);
            return Result<void>::success();
        }
        if (f3 == 3) {
            if (rd == 2) {  // c.addi16sp
                const int32_t imm = signExtend(
                    (bit(12) << 9) | (bit(6) << 4) | (bit(5) << 6) | (bits(4, 3) << 7) | (bit(2) << 5), 10);
                if (imm == 0) return fail("reserved c.addi16sp with zero immediate");
                out = encI(imm, 2, 0, 2, 0x13);
                return Result<void>::success();
            }
            // c.lui: nzimm == 0 is reserved per the ratified C spec (only
            // rd == x0 with a NONZERO immediate is a HINT — that path
            // expands to `lui x0, imm`, a nop). rd == x2 is c.addi16sp,
            // handled above.
            const int32_t imm = signExtend(
                (bit(12) << 5) | (bit(6) << 4) | (bit(5) << 3) | (bits(4, 3) << 1) | bit(2), 6);
            if (imm == 0) return fail("reserved c.lui with zero immediate");
            out = (static_cast<uint32_t>(imm) << 12) | (rd << 7) | 0x37;
            return Result<void>::success();
        }
        if (f3 == 4) {
            const uint32_t sub = bits(11, 10);
            const uint32_t shamt = (bit(12) << 5) | bits(6, 2);
            if (sub == 0 || sub == 1) {  // c.srli / c.srai
                if (bit(12)) return fail("RV64-only compressed shift amount");
                out = encI(static_cast<int32_t>(sub == 1 ? (0x400u | shamt) : shamt), rs1p, 5, rs1p, 0x13);
                return Result<void>::success();
            }
            if (sub == 2) {  // c.andi
                out = encI(imm6, rs1p, 7, rs1p, 0x13);
                return Result<void>::success();
            }
            if (bit(12)) return fail("RV64-only c.subw/c.addw");
            switch (bits(6, 5)) {
                case 0: out = encR(0x20, rdp, rs1p, 0, rs1p, 0x33); return Result<void>::success();  // c.sub
                case 1: out = encR(0, rdp, rs1p, 4, rs1p, 0x33); return Result<void>::success();     // c.xor
                case 2: out = encR(0, rdp, rs1p, 6, rs1p, 0x33); return Result<void>::success();     // c.or
                default: out = encR(0, rdp, rs1p, 7, rs1p, 0x33); return Result<void>::success();    // c.and
            }
        }
        if (f3 == 6 || f3 == 7) {  // c.beqz / c.bnez
            const int32_t imm = signExtend(
                (bit(12) << 8) | (bits(11, 10) << 3) | (bits(6, 5) << 6) |
                (bits(4, 3) << 1) | (bit(2) << 5), 9);
            out = encB(imm, 0, rs1p, f3 == 6 ? 0 : 1);
            return Result<void>::success();
        }
    }

    if (quad == 2) {
        if (f3 == 0) {  // c.slli
            if (bit(12)) return fail("RV64-only c.slli shift amount");
            out = encI(static_cast<int32_t>(bits(6, 2)), rd, 1, rd, 0x13);
            return Result<void>::success();
        }
        if (f3 == 2) {  // c.lwsp
            if (rd == 0) return fail("reserved c.lwsp with rd = x0");
            const uint32_t imm = (bit(12) << 5) | (bits(6, 4) << 2) | (bits(3, 2) << 6);
            out = encI(static_cast<int32_t>(imm), 2, 2, rd, 0x03);
            return Result<void>::success();
        }
        if (f3 == 4) {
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
        if (f3 == 6) {  // c.swsp
            const uint32_t imm = (bits(12, 9) << 2) | (bits(8, 7) << 6);
            out = encS(static_cast<int32_t>(imm), rs2, 2, 2);
            return Result<void>::success();
        }
        return fail("floating-point or reserved quadrant-2 encoding");
    }

    return fail("unknown encoding");
}

Result<void> decodeInsn(Addr pc, uint32_t word, Insn& out) {
    out = Insn{};
    out.pc = pc;
    out.word = word;
    if ((word & 3u) != 3u) {
        uint32_t expanded = 0;
        if (auto rvc = expandRvc(pc, static_cast<uint16_t>(word & 0xffffu), expanded);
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
                case 4: out.id = InsnId::Lbu; break;
                case 5: out.id = InsnId::Lhu; break;
                default: break;
            }
            if (out.id != InsnId::Invalid) {
                out.imm = immI;
                return Result<void>::success();
            }
            break;
        case 0x07:  // FLW/FLD (RV32F/RV32D loads)
            if (out.funct3 == 2) {
                out.id = InsnId::Flw;
                out.imm = immI;
                return Result<void>::success();
            }
            if (out.funct3 == 3) {
                out.id = InsnId::Fld;
                out.imm = immI;
                return Result<void>::success();
            }
            break;
        case 0x23:
            switch (out.funct3) {
                case 0: out.id = InsnId::Sb; break;
                case 1: out.id = InsnId::Sh; break;
                case 2: out.id = InsnId::Sw; break;
                default: break;
            }
            if (out.id != InsnId::Invalid) {
                out.imm = immS;
                return Result<void>::success();
            }
            break;
        case 0x27:  // FSW/FSD (RV32F/RV32D stores)
            if (out.funct3 == 2) {
                out.id = InsnId::Fsw;
                out.imm = immS;
                return Result<void>::success();
            }
            if (out.funct3 == 3) {
                out.id = InsnId::Fsd;
                out.imm = immS;
                return Result<void>::success();
            }
            break;
        case 0x53:  // OP-FP: all RV32F/RV32D non-fused ops
            if (fpArithOp(out.funct7, out.funct3, out.rs2) >= 0) {
                out.id = InsnId::FpArith;
                return Result<void>::success();
            }
            break;
        case 0x43: case 0x47: case 0x4b: case 0x4f:  // R4 fused multiply-add
            if (fpFmaOk(opcode, out.funct7, out.funct3)) {
                out.id = InsnId::FpFma;
                return Result<void>::success();
            }
            break;
        case 0x13: {
            // Zbb/Zbs unary and immediate bitmanip encodings share funct3 1
            // (shift/logic-immediate slot) and funct3 5 (shift-immediate
            // slot); the funct7 + low shamt fields select the operation.
            const uint32_t imm12 = (word >> 20) & 0xfffu;
            const uint32_t sub = imm12 & 0x1fu;  // rs2/shamt field (bits 24:20)
            switch (out.funct3) {
                case 0: out.id = InsnId::Addi; break;
                case 2: out.id = InsnId::Slti; break;
                case 3: out.id = InsnId::Sltiu; break;
                case 4: out.id = InsnId::Xori; break;
                case 6: out.id = InsnId::Ori; break;
                case 7: out.id = InsnId::Andi; break;
                case 1:
                    if (out.funct7 == 0) {
                        out.id = InsnId::Slli;
                    } else if (out.funct7 == 0x30) {
                        // Zbb unary ops: funct6 space with funct3 = 1.
                        switch (sub) {
                            case 0: out.id = InsnId::Clz; break;
                            case 1: out.id = InsnId::Ctz; break;
                            case 2: out.id = InsnId::CPop; break;
                            case 4: out.id = InsnId::SextB; break;
                            case 5: out.id = InsnId::SextH; break;
                            default: break;
                        }
                    } else if (out.funct7 == 0x24) {
                        out.id = InsnId::Bclri;
                    } else if (out.funct7 == 0x34) {
                        out.id = InsnId::Binvi;
                    } else if (out.funct7 == 0x14) {
                        out.id = InsnId::Bseti;
                    } else if (imm12 == 0x08f) {
                        out.id = InsnId::Zip;  // Zbkb zip (RV32 only)
                    }
                    break;
                case 5:
                    if (out.funct7 == 0) {
                        out.id = InsnId::Srli;
                    } else if (out.funct7 == 0x20) {
                        out.id = InsnId::Srai;
                    } else if (out.funct7 == 0x30) {
                        out.id = InsnId::Rori;
                    } else if (out.funct7 == 0x24) {
                        out.id = InsnId::Bexti;
                    } else if (imm12 == 0x287) {
                        out.id = InsnId::Orcb;  // Zbb orc.b
                    } else if (imm12 == 0x698) {
                        out.id = InsnId::Rev8;  // Zbb rev8
                    } else if (imm12 == 0x687) {
                        out.id = InsnId::Brev8;  // Zbkb brev8
                    } else if (imm12 == 0x08f) {
                        out.id = InsnId::Unzip;  // Zbkb unzip (RV32 only)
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
        case 0x1b:
            // OP-IMM-32 is the RV64-only opcode space; on RV32 only
            // slli.uw (funct6 = 0x02, i.e. funct7 = 0x04 with a 5-bit
            // shamt) is reachable, and it is semantically identical to
            // slli because zero-extending a 32-bit value is a no-op.
            if (out.funct3 == 1 && out.funct7 == 0x04) {
                out.id = InsnId::SlliUw;
                out.imm = immI;
                return Result<void>::success();
            }
            break;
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
                // Zbb min/max (funct3 4-7) share the row with Zbc carry-less
                // multiply (funct3 1-3: clmul/clmulr/clmulh); funct3 0 is
                // reserved on both.
                switch (out.funct3) {
                    case 1: out.id = InsnId::Clmul; break;
                    case 2: out.id = InsnId::ClmulR; break;
                    case 3: out.id = InsnId::ClmulH; break;
                    case 4: out.id = InsnId::Min; break;
                    case 5: out.id = InsnId::Minu; break;
                    case 6: out.id = InsnId::Max; break;
                    case 7: out.id = InsnId::Maxu; break;
                    default: break;
                }
            } else if (out.funct7 == 0x10) {
                // Zba shNadd (the .uw forms live under OP-32, opcode 0x3b).
                switch (out.funct3) {
                    case 2: out.id = InsnId::Sh1Add; break;
                    case 4: out.id = InsnId::Sh2Add; break;
                    case 6: out.id = InsnId::Sh3Add; break;
                    default: break;
                }
            } else if (out.funct7 == 0x30) {
                // Zbb rotates.
                switch (out.funct3) {
                    case 1: out.id = InsnId::Rol; break;
                    case 5: out.id = InsnId::Ror; break;
                    default: break;
                }
            } else if (out.funct7 == 0x24) {
                // Zbs bclr/bext.
                switch (out.funct3) {
                    case 1: out.id = InsnId::Bclr; break;
                    case 5: out.id = InsnId::Bext; break;
                    default: break;
                }
            } else if (out.funct7 == 0x34) {
                if (out.funct3 == 1) out.id = InsnId::Binv;
            } else if (out.funct7 == 0x14) {
                // Zbs bset (funct3 1); Zbkx/Zbp crossbar permutations
                // xperm.n/b/h (funct3 2/4/6, element sizes 4/8/16 bits).
                // Ratified Zbkx defines only xperm4/xperm8 (funct3 2/4);
                // funct3 6 (xperm.h) is from the unratified Zbp draft —
                // accepted for coverage since semantics are identical.
                switch (out.funct3) {
                    case 1: out.id = InsnId::Bset; break;
                    case 2: out.id = InsnId::XpermN; break;
                    case 4: out.id = InsnId::XpermB; break;
                    case 6: out.id = InsnId::XpermH; break;
                    default: break;
                }
            } else if (out.funct7 == 0x04) {
                // Zbkb pack/packh; zext.h is pack with rs2 = x0.
                switch (out.funct3) {
                    case 4:
                        out.id = out.rs2 == 0 ? InsnId::ZextH : InsnId::Pack;
                        break;
                    case 7: out.id = InsnId::Packh; break;
                    default: break;
                }
            } else if (out.funct7 == 0x07) {
                // Zicond czero.eqz/czero.nez (funct3 5/7); every other
                // funct3 in this funct7 row is reserved. No field is
                // reserved: rd/rs1/rs2 are all operands.
                switch (out.funct3) {
                    case 5: out.id = InsnId::CzeroEqz; break;
                    case 7: out.id = InsnId::CzeroNez; break;
                    default: break;
                }
            }
            if (out.id != InsnId::Invalid) return Result<void>::success();
            break;
        }
        case 0x3b:
            // OP-32 is the RV64-only opcode space. The Zba .uw forms decode
            // identically on RV32 (zero-extending a 32-bit register is a
            // no-op), so accept them here; other encodings stay reserved.
            // add.uw is funct7=0x04/f3=0; shNadd.uw is funct7=0x10.
            if (out.funct7 == 0x04 && out.funct3 == 0) {
                out.id = InsnId::AddUw;
                return Result<void>::success();
            }
            if (out.funct7 == 0x10) {
                switch (out.funct3) {
                    case 2: out.id = InsnId::Sh1AddUw; break;
                    case 4: out.id = InsnId::Sh2AddUw; break;
                    case 6: out.id = InsnId::Sh3AddUw; break;
                    default: break;
                }
                if (out.id != InsnId::Invalid) return Result<void>::success();
            }
            break;
        case 0x2f: {
            // RV32A atomics. funct3 == 2 selects .w; .d (funct3 == 3) and
            // every other funct3 are RV64-only/reserved on RV32. funct5
            // (funct7 >> 2) selects lr/sc/amo; the aq/rl ordering bits
            // (funct7 & 3) are accepted as-is.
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
            // funct3 == 0 is FENCE (any pred/succ/fm immediate). The rs1/rd
            // fields are architecturally ignored — base implementations
            // shall treat them as finer-grain fence hints — so they are
            // accepted unconditionally. funct3 == 1 with every other field
            // zero is FENCE.I (0x0000100F, Zifencei); all remaining
            // funct3 values are reserved.
            if (out.funct3 == 1 && out.funct7 == 0 && out.rs2 == 0 &&
                out.rs1 == 0 && out.rd == 0) {
                out.id = InsnId::FenceI;
                return Result<void>::success();
            }
            if (out.funct3 != 0) break;
            out.id = InsnId::Fence;
            return Result<void>::success();
        case 0x73:
            // ecall/ebreak require rs1 == rd == 0 (the SYSTEM fields are
            // fixed-zero; nonzero variants are reserved/other system insns).
            if (out.funct3 == 0 && out.rs1 == 0 && out.rd == 0 && immI == 0) {
                out.id = InsnId::Ecall;
                return Result<void>::success();
            }
            if (out.funct3 == 0 && out.rs1 == 0 && out.rd == 0 && immI == 1) {
                out.id = InsnId::Ebreak;
                return Result<void>::success();
            }
            // Privileged SYSTEM forms (funct3 == 0): trap returns and
            // wait-for-interrupt, selected by the 12-bit funct12 (immI)
            // with rs1 == rd == 0. Encodings per the privileged spec /
            // riscv-opcodes: uret=0x002, sret=0x102, wfi=0x105,
            // mret=0x302 (0x00200073/0x10200073/0x10500073/0x30200073).
            if (out.funct3 == 0 && out.rs1 == 0 && out.rd == 0) {
                switch (immI) {
                    case 0x002: out.id = InsnId::Uret; return Result<void>::success();
                    case 0x102: out.id = InsnId::Sret; return Result<void>::success();
                    case 0x105: out.id = InsnId::Wfi; return Result<void>::success();
                    case 0x302: out.id = InsnId::Mret; return Result<void>::success();
                    default: break;
                }
            }
            // sfence.vma: funct12[11:5] = 0x09 (funct7 == 0x09) with the
            // low funct12 bits as the rs2 field — rs1 and rs2 are the
            // address/ASID operands and rd must be x0.
            if (out.funct3 == 0 && out.rd == 0 && out.funct7 == 0x09) {
                out.id = InsnId::SfenceVma;
                return Result<void>::success();
            }
            // Zicsr: funct3 1-3 = csrrw/csrrs/csrrc, 5-7 = the immediate
            // forms; funct3 4 is reserved and funct3 0 stays system-only
            // for any remaining funct12 value.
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

// Full disassembly text for OP-FP and R4-FP instructions, including the
// correct register classes (FP regs for values, integer regs for compare
// results and int<->float conversions).
std::string fpDisasmName(const Insn& insn) {
    std::ostringstream out;
    const auto fn = [&](uint32_t r) { return regName(rv::fpRegAt(r)); };
    if (insn.id == InsnId::FpFma) {
        static const char* kBase[4] = {"fmadd", "fmsub", "fnmsub", "fnmadd"};
        const uint32_t opc = insn.word & 0x7f;
        uint32_t variant = 0;
        for (uint32_t i = 0; i < 4; ++i)
            if (opc == (0x43 + i * 4)) variant = i;
        const char* suf = (insn.funct7 & 3) == 0 ? ".s" : ".d";
        const uint32_t rs3 = insn.funct7 >> 2;
        out << kBase[variant] << suf << ' ' << fn(insn.rd) << ", "
            << fn(insn.rs1) << ", " << fn(insn.rs2) << ", " << fn(rs3);
        return out.str();
    }
    const uint32_t fmt = insn.funct7 & 1;
    const char* suf = fmt == 0 ? ".s" : ".d";
    const int sel = fpArithOp(insn.funct7, insn.funct3, insn.rs2);
    const auto three = [&](const std::string& base) {
        out << base << ' ' << fn(insn.rd) << ", " << fn(insn.rs1) << ", "
            << fn(insn.rs2);
    };
    switch (sel) {
        case 0: case 1: case 2: case 3: {
            static const char* k[4] = {"fadd", "fsub", "fmul", "fdiv"};
            three(std::string(k[sel]) + suf);
            break;
        }
        case 4:
            out << "fsqrt" << suf << ' ' << fn(insn.rd) << ", " << fn(insn.rs1);
            break;
        case 5: {
            static const char* k[3] = {"fsgnj", "fsgnjn", "fsgnjx"};
            three(std::string(k[insn.funct3]) + suf);
            break;
        }
        case 6:
            three(std::string(insn.funct3 == 0 ? "fmin" : "fmax") + suf);
            break;
        case 7: {
            static const char* k[3] = {"fle", "flt", "feq"};
            out << k[insn.funct3] << suf << ' ' << regName(insn.rd) << ", "
                << fn(insn.rs1) << ", " << fn(insn.rs2);
            break;
        }
        case 8: {
            const char* base = insn.rs2 == 0 ? "fcvt.w" : "fcvt.wu";
            out << base << suf << ' ' << regName(insn.rd) << ", " << fn(insn.rs1);
            break;
        }
        case 9: {
            const char* base = insn.rs2 == 0 ? "fcvt.s.w" : "fcvt.s.wu";
            std::string n = fmt == 0 ? base : (insn.rs2 == 0 ? "fcvt.d.w" : "fcvt.d.wu");
            out << n << ' ' << fn(insn.rd) << ", " << regName(insn.rs1);
            break;
        }
        case 10:
            out << (fmt == 0 ? "fcvt.s.d" : "fcvt.d.s") << ' ' << fn(insn.rd)
                << ", " << fn(insn.rs1);
            break;
        case 11:
            if (insn.funct3 == 0)
                out << "fmv.x.w " << regName(insn.rd) << ", " << fn(insn.rs1);
            else
                out << "fclass" << suf << ' ' << regName(insn.rd) << ", "
                    << fn(insn.rs1);
            break;
        case 12:
            out << "fmv.w.x " << fn(insn.rd) << ", " << regName(insn.rs1);
            break;
        default:
            out << "fp." << std::hex << insn.word;
            break;
    }
    return out.str();
}

// Full disassembly text for RV32A atomics: mnemonic selected by funct5,
// with .aq/.rl ordering suffixes when the aq/rl bits are set.
std::string atomicDisasmName(const Insn& insn) {
    std::ostringstream out;
    const uint32_t f5 = insn.funct7 >> 2;
    const char* base = nullptr;
    switch (f5) {
        case 0x02: base = "lr.w"; break;
        case 0x03: base = "sc.w"; break;
        case 0x00: base = "amoadd.w"; break;
        case 0x01: base = "amoswap.w"; break;
        case 0x04: base = "amoxor.w"; break;
        case 0x08: base = "amoor.w"; break;
        case 0x0c: base = "amoand.w"; break;
        case 0x10: base = "amomin.w"; break;
        case 0x14: base = "amomax.w"; break;
        case 0x18: base = "amominu.w"; break;
        case 0x1c: base = "amomaxu.w"; break;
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
    out << ' ' << regName(insn.rd) << ", ";
    if (f5 != 0x02) out << regName(insn.rs2) << ", ";  // lr.w has no rs2
    out << '(' << regName(insn.rs1) << ')';
    return out.str();
}

std::string disasmText(const Insn& insn) {
    std::ostringstream out;
    const char* name = insnName(insn.id);
    switch (insn.id) {
        case InsnId::Lui:
        case InsnId::Auipc:
            out << name << ' ' << regName(insn.rd) << ", " << insn.imm;
            break;
        case InsnId::Jal:
            // RV32 wrap: pc+imm was uint32_t arithmetic (branch targets
            // wrap at the 32-bit address-space top).
            out << name << ' ' << regName(insn.rd) << ", "
                << hex(maskAddr(insn.pc + insn.imm, rv32Arch().addrBits));
            break;
        case InsnId::Jalr:
            out << name << ' ' << regName(insn.rd) << ", " << insn.imm << '(' << regName(insn.rs1) << ')';
            break;
        case InsnId::Beq:
        case InsnId::Bne:
        case InsnId::Blt:
        case InsnId::Bge:
        case InsnId::Bltu:
        case InsnId::Bgeu:
            out << name << ' ' << regName(insn.rs1) << ", " << regName(insn.rs2)
                << ", "
                << hex(maskAddr(insn.pc + insn.imm, rv32Arch().addrBits));
            break;
        case InsnId::Lb:
        case InsnId::Lh:
        case InsnId::Lw:
        case InsnId::Lbu:
        case InsnId::Lhu:
            out << name << ' ' << regName(insn.rd) << ", " << insn.imm << '(' << regName(insn.rs1) << ')';
            break;
        case InsnId::Sb:
        case InsnId::Sh:
        case InsnId::Sw:
            out << name << ' ' << regName(insn.rs2) << ", " << insn.imm << '(' << regName(insn.rs1) << ')';
            break;
        case InsnId::Addi:
        case InsnId::Slti:
        case InsnId::Sltiu:
        case InsnId::Xori:
        case InsnId::Ori:
        case InsnId::Andi:
            out << name << ' ' << regName(insn.rd) << ", " << regName(insn.rs1) << ", " << insn.imm;
            break;
        case InsnId::Slli:
        case InsnId::Srli:
        case InsnId::Srai:
        case InsnId::SlliUw:
        case InsnId::Rori:
        case InsnId::Bclri:
        case InsnId::Bexti:
        case InsnId::Binvi:
        case InsnId::Bseti:
            out << name << ' ' << regName(insn.rd) << ", " << regName(insn.rs1) << ", "
                << (insn.imm & 0x1f);
            break;
        case InsnId::Clz:
        case InsnId::Ctz:
        case InsnId::CPop:
        case InsnId::SextB:
        case InsnId::SextH:
        case InsnId::ZextH:
        case InsnId::Orcb:
        case InsnId::Rev8:
        case InsnId::Brev8:
        case InsnId::Zip:
        case InsnId::Unzip:
            out << name << ' ' << regName(insn.rd) << ", " << regName(insn.rs1);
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
        case InsnId::Pack:
        case InsnId::Packh:
        case InsnId::XpermN:
        case InsnId::XpermB:
        case InsnId::XpermH:
        case InsnId::Clmul:
        case InsnId::ClmulR:
        case InsnId::ClmulH:
        case InsnId::CzeroEqz:
        case InsnId::CzeroNez:
            out << name << ' ' << regName(insn.rd) << ", " << regName(insn.rs1) << ", " << regName(insn.rs2);
            break;
        case InsnId::Flw:
        case InsnId::Fld:
        case InsnId::Fsw:
        case InsnId::Fsd: {
            const bool isLoad = insn.id == InsnId::Flw || insn.id == InsnId::Fld;
            const uint32_t vreg = isLoad ? insn.rd : insn.rs2;
            out << name << ' ' << regName(rv::fpRegAt(vreg)) << ", "
                << insn.imm << '(' << regName(insn.rs1) << ')';
            break;
        }
        case InsnId::FpArith:
        case InsnId::FpFma: {
            out << fpDisasmName(insn);
            break;
        }
        case InsnId::Atomic: {
            out << atomicDisasmName(insn);
            break;
        }
        case InsnId::Csr: {
            static const char* const kCsrOps[8] = {
                "", "csrrw", "csrrs", "csrrc", "",
                "csrrwi", "csrrsi", "csrrci"};
            const uint32_t csr = static_cast<uint32_t>(insn.imm) & 0xfffu;
            out << kCsrOps[insn.funct3] << ' ' << regName(insn.rd) << ", "
                << csrName(csr) << ", ";
            if (insn.funct3 <= 3) out << regName(insn.rs1);
            else out << (insn.rs1 & 0x1f);
            break;
        }
        case InsnId::Fence:
            // Zihintpause `pause` is the specific encoding fence w,0.
            out << (insn.word == 0x0100000fu ? "pause" : name);
            break;
        case InsnId::SfenceVma:
            out << name << ' ' << regName(insn.rs1) << ", " << regName(insn.rs2);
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
        case InsnId::Invalid:
            out << "invalid";
            break;
        default:
            // RV64-only ids: unreachable through decodeInsn (the RV32
            // decoder rejects those encodings); print raw for safety.
            out << name << " .word " << std::hex << insn.word;
            break;
    }
    return out.str();
}

LiftedInsn liftInsn(const Insn& insn) {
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
    // Register shifts mask the amount to 5 bits (RV32 shamt = rs2 & 31);
    // C's << on a >=32 or negative count is UB, so the mask is explicit.
    const auto aluShift = [&](BinOp op) {
        assign(insn.rd, Expr::makeBin(op, reg(insn.rs1),
            Expr::makeBin(BinOp::And, reg(insn.rs2), imm(31))));
    };
    const auto aluImm = [&](BinOp op) { assign(insn.rd, Expr::makeBin(op, reg(insn.rs1), imm(insn.imm))); };
    // Bit index for Zbs ops: register form masks the index to 5 bits
    // (spec: index = X(rs2) & (XLEN-1)); immediate form uses shamt directly.
    const auto bitIndex = [&](bool isImm) -> ExprPtr {
        if (isImm) return imm(insn.imm & 0x1f);
        return Expr::makeBin(BinOp::And, reg(insn.rs2), imm(31));
    };
    const auto oneAt = [&](const ExprPtr& idx) {
        return Expr::makeBin(BinOp::Shl, imm(1), idx);
    };

    switch (insn.id) {
        case InsnId::Lui:
            assign(insn.rd, imm(insn.imm));
            break;
        case InsnId::Auipc:
            // pc + sext(imm) wraps modulo 2^32 on the machine; keep the Imm
            // in canonical sign-extended-int32 form so it can't escape the
            // 32-bit range (e.g. pc near 4 GiB + positive imm).
            assign(insn.rd, imm(static_cast<int32_t>(
                static_cast<uint32_t>(static_cast<int64_t>(insn.pc) + insn.imm))));
            break;
        case InsnId::Jal: {
            // RV32 wrap: pc+imm was uint32_t arithmetic before the Addr
            // migration; maskAddr keeps branch targets inside 32 bits.
            const Addr target = maskAddr(
                insn.pc + static_cast<Addr>(static_cast<uint32_t>(insn.imm)),
                rv32Arch().addrBits);
            if (insn.rd == rv::X0) {
                out.term.kind = TermKind::Jump;
                out.term.target = target;
            } else if (insn.rd == rv::RA) {
                out.stmts.push_back(Stmt::makeCall(imm(static_cast<int32_t>(target)), args()));
            } else {
                assign(insn.rd, imm(static_cast<int32_t>(insn.pc + insn.length)));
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
                assign(insn.rd, imm(static_cast<int32_t>(insn.pc + insn.length)));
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
            // RV32 wrap: branch targets/fallthrough wrapped at 32 bits.
            out.term.target = maskAddr(insn.pc + static_cast<Addr>(
                                            static_cast<uint32_t>(insn.imm)),
                                        rv32Arch().addrBits);
            out.term.fallthrough = maskAddr(insn.pc + insn.length,
                                             rv32Arch().addrBits);
            break;
        }
        case InsnId::Lb:
            assign(insn.rd, Expr::makeLoad(addr(insn.rs1, insn.imm), 1, true));
            break;
        case InsnId::Lh:
            assign(insn.rd, Expr::makeLoad(addr(insn.rs1, insn.imm), 2, true));
            break;
        case InsnId::Lw:
            assign(insn.rd, Expr::makeLoad(addr(insn.rs1, insn.imm), 4, true));
            break;
        case InsnId::Lbu:
            assign(insn.rd, Expr::makeLoad(addr(insn.rs1, insn.imm), 1, false));
            break;
        case InsnId::Lhu:
            assign(insn.rd, Expr::makeLoad(addr(insn.rs1, insn.imm), 2, false));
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
        case InsnId::Addi: aluImm(BinOp::Add); break;
        case InsnId::Slti: aluImm(BinOp::Lt); break;
        case InsnId::Sltiu: aluImm(BinOp::LtU); break;
        case InsnId::Xori: aluImm(BinOp::Xor); break;
        case InsnId::Ori: aluImm(BinOp::Or); break;
        case InsnId::Andi: aluImm(BinOp::And); break;
        case InsnId::Slli:
            assign(insn.rd, Expr::makeBin(BinOp::Shl, reg(insn.rs1), imm(insn.imm & 0x1f)));
            break;
        case InsnId::Srli:
            assign(insn.rd, Expr::makeBin(BinOp::Shr, reg(insn.rs1), imm(insn.imm & 0x1f)));
            break;
        case InsnId::Srai:
            assign(insn.rd, Expr::makeBin(BinOp::Sar, reg(insn.rs1), imm(insn.imm & 0x1f)));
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
        case InsnId::Mulh: alu(BinOp::MulH); break;
        case InsnId::Mulhsu: alu(BinOp::MulHSU); break;
        case InsnId::Mulhu: alu(BinOp::MulHU); break;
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
            assign(insn.rd, Expr::makeUn(UnOp::Clz, reg(insn.rs1), 32));
            break;
        case InsnId::Ctz:
            assign(insn.rd, Expr::makeUn(UnOp::Ctz, reg(insn.rs1), 32));
            break;
        case InsnId::CPop:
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
            // sext.b: move the low byte to the top, sign-extend back down.
            assign(insn.rd, Expr::makeBin(BinOp::Sar,
                Expr::makeBin(BinOp::Shl, reg(insn.rs1), imm(24)), imm(24)));
            break;
        case InsnId::SextH:
            assign(insn.rd, Expr::makeBin(BinOp::Sar,
                Expr::makeBin(BinOp::Shl, reg(insn.rs1), imm(16)), imm(16)));
            break;
        case InsnId::ZextH:
            assign(insn.rd, Expr::makeBin(BinOp::And, reg(insn.rs1), imm(0xffff)));
            break;
        case InsnId::Rol:
        case InsnId::Ror: {
            // Rotate by k = rs2 & 31. The complementary shift uses
            // (32 - k) & 31 so k == 0 yields x | x == x instead of a
            // shift-by-32 (which the IR forbids and C makes UB).
            const ExprPtr k = bitIndex(false);
            const ExprPtr back = Expr::makeBin(BinOp::And,
                Expr::makeBin(BinOp::Sub, imm(32), k), imm(31));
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
            const int k = insn.imm & 0x1f;
            if (k == 0) {
                assign(insn.rd, reg(insn.rs1));
            } else {
                const ExprPtr x = reg(insn.rs1);
                assign(insn.rd, Expr::makeBin(BinOp::Or,
                    Expr::makeBin(BinOp::Shr, x, imm(k)),
                    Expr::makeBin(BinOp::Shl, x, imm(32 - k))));
            }
            break;
        }
        case InsnId::Orcb: {
            // Per-byte "nonzero -> 0xFF" mask. SWAR reduction: fold each
            // byte's bits into its bit 0 (nibble-OR then sideways OR),
            // then expand bit0 -> 0xFF with a *0xFF multiply. Verified:
            // q's bit0 of byte i is the OR of all 8 bits of x's byte i.
            const ExprPtr x = reg(insn.rs1);
            const ExprPtr nib = Expr::makeBin(BinOp::Or,
                Expr::makeBin(BinOp::And, x, imm(0x0f0f0f0f)),
                Expr::makeBin(BinOp::And,
                    Expr::makeBin(BinOp::Shr, x, imm(4)), imm(0x0f0f0f0f)));
            const ExprPtr p = Expr::makeBin(BinOp::Or, nib,
                Expr::makeBin(BinOp::Shr, nib, imm(1)));
            const ExprPtr q = Expr::makeBin(BinOp::Or, p,
                Expr::makeBin(BinOp::Shr, p, imm(2)));
            assign(insn.rd, Expr::makeBin(BinOp::Mul,
                Expr::makeBin(BinOp::And, q, imm(0x01010101)), imm(0xff)));
            break;
        }
        case InsnId::Rev8:
            assign(insn.rd, Expr::makeUn(UnOp::Rev8, reg(insn.rs1)));
            break;
        // ---- Zba ----
        // shNadd: rd = rs2 + (rs1 << N) — rs1 is the shifted index operand.
        case InsnId::Sh1Add:
        case InsnId::Sh1AddUw:
            assign(insn.rd, Expr::makeBin(BinOp::Add, reg(insn.rs2),
                Expr::makeBin(BinOp::Shl, reg(insn.rs1), imm(1))));
            break;
        case InsnId::Sh2Add:
        case InsnId::Sh2AddUw:
            assign(insn.rd, Expr::makeBin(BinOp::Add, reg(insn.rs2),
                Expr::makeBin(BinOp::Shl, reg(insn.rs1), imm(2))));
            break;
        case InsnId::Sh3Add:
        case InsnId::Sh3AddUw:
            assign(insn.rd, Expr::makeBin(BinOp::Add, reg(insn.rs2),
                Expr::makeBin(BinOp::Shl, reg(insn.rs1), imm(3))));
            break;
        case InsnId::AddUw:
            // On RV32 the .uw zero-extension is the identity: plain add.
            alu(BinOp::Add);
            break;
        case InsnId::SlliUw:
            assign(insn.rd, Expr::makeBin(BinOp::Shl, reg(insn.rs1),
                imm(insn.imm & 0x1f)));
            break;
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
        // ---- Zbkb (RV32 subset) ----
        case InsnId::Pack:
            // rd = zext16(rs1) | zext16(rs2) << 16
            assign(insn.rd, Expr::makeBin(BinOp::Or,
                Expr::makeBin(BinOp::And, reg(insn.rs1), imm(0xffff)),
                Expr::makeBin(BinOp::Shl,
                    Expr::makeBin(BinOp::And, reg(insn.rs2), imm(0xffff)), imm(16))));
            break;
        case InsnId::Packh:
            // rd = zext8(rs1) | zext8(rs2) << 8
            assign(insn.rd, Expr::makeBin(BinOp::Or,
                Expr::makeBin(BinOp::And, reg(insn.rs1), imm(0xff)),
                Expr::makeBin(BinOp::Shl,
                    Expr::makeBin(BinOp::And, reg(insn.rs2), imm(0xff)), imm(8))));
            break;
        case InsnId::XpermN:
        case InsnId::XpermB:
        case InsnId::XpermH: {
            // Zbkx/Zbp crossbar permutation: rs1 is a vector of
            // XLEN/sz elements of sz bits (4/8/16); each sz-bit index
            // element of rs2 selects the matching element of rs1, or 0
            // when the index is out of range. The clamped index
            // (idx & (nl-1)) keeps every shift amount below 32 — lanes
            // that fail the range check are discarded by the select.
            const uint32_t szLog2 = insn.id == InsnId::XpermN ? 2
                                 : insn.id == InsnId::XpermB ? 3 : 4;
            const uint32_t sz = 1u << szLog2;
            const uint32_t nl = 32u / sz;
            const int64_t emask = (1ll << sz) - 1;
            const ExprPtr data = reg(insn.rs1);
            const ExprPtr idxs = reg(insn.rs2);
            ExprPtr res;
            for (uint32_t i = 0; i < nl; ++i) {
                const uint32_t off = i * sz;
                const ExprPtr idx = Expr::makeBin(BinOp::And,
                    Expr::makeBin(BinOp::Shr, idxs, imm(off)), imm(emask));
                const ExprPtr inRange =
                    Expr::makeBin(BinOp::LtU, idx, imm(nl));
                const ExprPtr cidx =
                    Expr::makeBin(BinOp::And, idx, imm(nl - 1));
                const ExprPtr elem = Expr::makeSelect(inRange,
                    Expr::makeBin(BinOp::And,
                        Expr::makeBin(BinOp::Shr, data,
                            Expr::makeBin(BinOp::Shl, cidx, imm(szLog2))),
                        imm(emask)),
                    imm(0));
                const ExprPtr placed =
                    Expr::makeBin(BinOp::Shl, elem, imm(off));
                res = res ? Expr::makeBin(BinOp::Or, res, placed) : placed;
            }
            assign(insn.rd, res);
            break;
        }
        case InsnId::Brev8: {
            // Reverse the bits inside each byte: three SWAR swap rounds
            // with per-byte masks (0x55/0x33/0x0f repeated across bytes).
            const auto m = [&](const ExprPtr& v, int64_t mask) {
                return Expr::makeBin(BinOp::And, v, imm(mask));
            };
            const auto step = [&](const ExprPtr& v, int s, int64_t mask) {
                return Expr::makeBin(BinOp::Or,
                    Expr::makeBin(BinOp::Shl, m(v, mask), imm(s)),
                    m(Expr::makeBin(BinOp::Shr, v, imm(s)), mask));
            };
            const ExprPtr t1 = step(reg(insn.rs1), 1, 0x55555555);
            const ExprPtr t2 = step(t1, 2, 0x33333333);
            assign(insn.rd, step(t2, 4, 0x0f0f0f0f));
            break;
        }
        case InsnId::Zip: {
            // RV32 zip: rd[2i] = rs1[i], rd[2i+1] = rs1[i+16]. Spread each
            // 16-bit half into even bit positions (part1by1), then shift
            // the high half's spread left by one into the odd positions.
            const auto spread = [&](ExprPtr v) {
                auto rnd = [&](const ExprPtr& e, int s, int64_t mask) {
                    return Expr::makeBin(BinOp::And,
                        Expr::makeBin(BinOp::Or, e,
                            Expr::makeBin(BinOp::Shl, e, imm(s))),
                        imm(mask));
                };
                v = rnd(v, 8, 0x00ff00ff);
                v = rnd(v, 4, 0x0f0f0f0f);
                v = rnd(v, 2, 0x33333333);
                v = rnd(v, 1, 0x55555555);
                return v;
            };
            const ExprPtr x = reg(insn.rs1);
            const ExprPtr lo = Expr::makeBin(BinOp::And, x, imm(0xffff));
            const ExprPtr hi = Expr::makeBin(BinOp::And,
                Expr::makeBin(BinOp::Shr, x, imm(16)), imm(0xffff));
            assign(insn.rd, Expr::makeBin(BinOp::Or,
                spread(lo),
                Expr::makeBin(BinOp::Shl, spread(hi), imm(1))));
            break;
        }
        case InsnId::Unzip: {
            // RV32 unzip (zip's inverse): rd[i] = rs1[2i],
            // rd[i+16] = rs1[2i+1]. Gather even/odd bit pairs into the
            // low/high halves (part1by2).
            const auto compress = [&](ExprPtr v) {
                auto rnd = [&](const ExprPtr& e, int s, int64_t mask) {
                    return Expr::makeBin(BinOp::And,
                        Expr::makeBin(BinOp::Or, e,
                            Expr::makeBin(BinOp::Shr, e, imm(s))),
                        imm(mask));
                };
                v = rnd(v, 1, 0x33333333);
                v = rnd(v, 2, 0x0f0f0f0f);
                v = rnd(v, 4, 0x00ff00ff);
                v = rnd(v, 8, 0x0000ffff);
                return v;
            };
            const ExprPtr x = reg(insn.rs1);
            const ExprPtr ev = compress(Expr::makeBin(BinOp::And, x, imm(0x55555555)));
            const ExprPtr od = compress(Expr::makeBin(BinOp::And,
                Expr::makeBin(BinOp::Shr, x, imm(1)), imm(0x55555555)));
            assign(insn.rd, Expr::makeBin(BinOp::Or,
                ev, Expr::makeBin(BinOp::Shl, od, imm(16))));
            break;
        }
        // ---- Zbc ----
        // Carry-less multiply over GF(2): the 64-bit carry-less product's
        // bit i is the parity of operand bit pairs summing to i. The three
        // instructions select different XLEN-bit windows of that product:
        // clmul = bits [31:0], clmulh = bits [63:32], clmulr = bits [62:31]
        // (the "reversed" window — not a plain operand swap; the product is
        // commutative, so clmulr differs from clmul only in the window).
        case InsnId::Clmul:
        case InsnId::ClmulR:
        case InsnId::ClmulH: {
            const BinOp op = insn.id == InsnId::Clmul ? BinOp::Clmul
                            : insn.id == InsnId::ClmulH ? BinOp::ClmulH
                                                       : BinOp::ClmulR;
            assign(insn.rd, Expr::makeBin(op, reg(insn.rs1), reg(insn.rs2)));
            break;
        }
        // ---- Zicond ----
        // czero.eqz/nez rd,rs1,rs2: rs2 is the condition, rs1 the value —
        // eqz yields 0 when rs2 == 0, nez when rs2 != 0; otherwise rs1.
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
        // ---- RV32F/RV32D ----
        case InsnId::Flw:
            // FP loads: width 4, fpSize marks the value as single-precision.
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
            const uint32_t fmt = f7 & 1;   // 0 = .s, 1 = .d
            const uint32_t f5 = f7 >> 2;
            const int sel = fpArithOp(f7, insn.funct3, insn.rs2);
            const auto freg = [](uint32_t r) { return Expr::makeReg(rv::fpRegAt(r)); };
            const auto fassign = [&](ExprPtr v) {
                out.stmts.push_back(Stmt::makeAssign(rv::fpRegAt(insn.rd), std::move(v)));
            };
            auto fpBin = [&](BinOp sOp, BinOp dOp) {
                fassign(Expr::makeBin(fmt ? dOp : sOp, freg(insn.rs1), freg(insn.rs2)));
            };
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
                    // Compares write an integer 0/1 to the integer rd.
                    // funct3: 000=FLE, 001=FLT, 010=FEQ (spec OP-FP table).
                    const BinOp ops[2][3] = {
                        {BinOp::FLeS, BinOp::FLtS, BinOp::FEqS},
                        {BinOp::FLeD, BinOp::FLtD, BinOp::FEqD}};
                    assign(insn.rd, Expr::makeBin(ops[fmt][insn.funct3],
                                                  freg(insn.rs1), freg(insn.rs2)));
                    break;
                }
                case 8: {
                    // fcvt float->int: fmt = source precision,
                    // rs2 field = 0 signed (w) / 1 unsigned (wu).
                    const UnOp ops[2][2] = {
                        {UnOp::FCvtWS, UnOp::FCvtWUS},
                        {UnOp::FCvtWD, UnOp::FCvtWUD}};
                    assign(insn.rd, Expr::makeUn(ops[fmt][insn.rs2],
                                                 freg(insn.rs1)));
                    break;
                }
                case 9: {
                    // fcvt int->float: fmt = dest precision,
                    // rs2 field = 0 signed (w) / 1 unsigned (wu).
                    const UnOp ops[2][2] = {
                        {UnOp::FCvtSW, UnOp::FCvtSWU},
                        {UnOp::FCvtDW, UnOp::FCvtDWU}};
                    fassign(Expr::makeUn(ops[fmt][insn.rs2], reg(insn.rs1)));
                    break;
                }
                case 10:
                    // fcvt float->float: fmt = destination precision.
                    // fmt=0,rs2=1 -> fcvt.s.d (d->s); fmt=1,rs2=0 -> fcvt.d.s.
                    fassign(Expr::makeUn(fmt == 0 ? UnOp::FCvtSD : UnOp::FCvtDS,
                                         freg(insn.rs1)));
                    break;
                case 11:
                    if (insn.funct3 == 0) {
                        // fmv.x.w: raw bits of the float reg -> int reg.
                        assign(insn.rd, Expr::makeUn(UnOp::FMvXW, freg(insn.rs1)));
                    } else {
                        // fclass.s / fclass.d -> int bitmask.
                        assign(insn.rd, Expr::makeUn(fmt ? UnOp::FClassD : UnOp::FClassS,
                                                     freg(insn.rs1)));
                    }
                    break;
                case 12:
                    // fmv.w.x: raw int bits -> float reg.
                    fassign(Expr::makeUn(UnOp::FMvWX, reg(insn.rs1)));
                    break;
                default:
                    break;
            }
            (void)f5;
            break;
        }
        case InsnId::FpFma: {
            // R4: rd = ±(rs1 * rs2) ± rs3; rs3 = funct7[6:2], fmt = funct7[1:0].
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
        case InsnId::Csr: {
            // Zicsr: rd receives the old CSR value, then the CSR is updated
            // (csrrw writes the source, csrrs ORs, csrrc ANDs the complement).
            // csrrs/csrrc with a zero source (rs1 = x0 or uimm = 0) leave the
            // CSR unchanged. The write is a Store through a CsrAddr marker so
            // it survives dead-code elimination like any other side effect.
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
                    Expr::makeUn(UnOp::CsrAddr, imm(csr)), written, 4));
            };
            if (insn.rd != rv::X0 && !immForm && insn.rd == insn.rs1) {
                // rd == rs1: the write consumes the old rs1 while rd receives
                // the old CSR — one register cannot hold both, so stage the
                // CSR read in a temporary (the store still reads the old rd).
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
        case InsnId::Atomic: {
            // RV32A atomics. Each op lifts to a result Assign followed by an
            // atomic Store marker: lr.w/AMOs return the pre-access word,
            // modeled as a plain load of the address (the atomic Store is a
            // memory barrier, so no pass may forward a stale value across
            // it); sc.w's 0/1 success code has no IR expression and stays
            // Opaque. The reservation is not modeled in the IR — the
            // interpreter implements it directly.
            const uint32_t f5 = insn.funct7 >> 2;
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
                default: break;  // unreachable: the decoder rejects other funct5
            }
            ExprPtr result;
            if (op == AtomicOp::Sc) {
                result = Expr::makeOpaque();
            } else {
                result = Expr::makeLoad(aexpr, 4, true);
            }
            const ExprPtr operand = hasRs2 ? reg(insn.rs2) : nullptr;
            if (insn.rd != rv::X0 &&
                (insn.rd == insn.rs1 || insn.rd == insn.rs2)) {
                // rd aliases the address or source operand: stage the result
                // in the lift scratch register so the atomic store still
                // reads the old rs1/rs2 (same trick as csrrw rd == rs1).
                out.stmts.push_back(Stmt::makeAssign(kCsrTmp, std::move(result)));
                out.stmts.push_back(Stmt::makeAtomicStore(aexpr, operand, op));
                out.stmts.push_back(
                    Stmt::makeAssign(insn.rd, Expr::makeReg(kCsrTmp)));
            } else {
                if (insn.rd != rv::X0)
                    out.stmts.push_back(Stmt::makeAssign(insn.rd, std::move(result)));
                out.stmts.push_back(Stmt::makeAtomicStore(aexpr, operand, op));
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
            // Privileged system instructions: trap returns redirect pc to
            // a CSR-held address and flip privilege state, sfence.vma
            // invalidates TLB entries — none of that is representable in
            // the IR. Emit an opaque Syscall marker so passes keep them
            // as side effects and the emitter prints a comment.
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
            // Linux user-space syscall boundary: a7 is the syscall number,
            // a0..a5 are inputs, a0 is the result, and every other user
            // register is preserved. The exact input prefix is refined later
            // from constant a7 values; the result itself remains opaque.
            out.stmts.push_back(Stmt::makeSyscall(kScRvEcall));
            out.stmts.push_back(Stmt::makeAssign(rv::A0, Expr::makeOpaque()));
            break;
        case InsnId::Ebreak:
            // Compilers use ebreak as a noreturn trap. A debugger/kernel
            // trap handler can technically resume execution, but static
            // decompiled control flow cannot model that boundary; use the
            // same trap-flagged Return representation as AArch64 brk.
            out.stmts.push_back(Stmt::makeSyscall(kScRvEbreak));
            out.term.kind = TermKind::Return;
            out.term.trap = true;
            break;
        case InsnId::Invalid:
            break;
        default:
            // RV64-only ids never reach the RV32 lifter (decodeInsn
            // rejects their encodings); leave an empty fallthrough lift.
            break;
    }

    // Instruction-address provenance: every node this instruction produced
    // (all stmts plus the terminator) shares the instruction's pc —
    // multi-statement expansions (atomic lr/amo pairs, CSR staging) have no
    // finer attribution. insn.pc is 0 when the decoder left it unset, which
    // matches the "0 = unknown" convention.
    for (auto& s : out.stmts) s.insnAddr = insn.pc;
    out.term.insnAddr = insn.pc;

    return out;
}

}  // namespace dc
