// AArch64 (A64) decoder + disassembler (dc_arm backend).
//
// Hand-rolled decoder for the ARMv8-A A64 encoding — fixed 32-bit
// instructions, dispatched on the ARM ARM top-level decode fields:
//   bits[28:26] == 100 -> Data Processing -- Immediate
//   bits[28:26] == 101 -> Branches, Exception Generation, System
//   bit27 == 1 && bit25 == 0 -> Loads and Stores  (bit26 == 1 -> SIMD: rejected)
//   bit27 == 1 && bit26 == 0 && bit25 == 1 -> Data Processing -- Register
//   bit27 == 1 && bit26 == 1 && bit25 == 1 -> FP/SIMD: rejected
//   everything else (bit28 == 0 non-load/reg spaces) -> SME/SVE/unallocated
//
// Supported coverage (everything below decodes cleanly; anything else is a
// Result::error, never a silent mis-decode):
//   * ADR/ADRP, ADD/SUB (immediate), logical (bitmask) immediate,
//     MOVN/MOVZ/MOVK, SBFM/BFM/UBFM, EXTR.
//   * B/BL/B.cond/CBZ/CBNZ/TBZ/TBNZ, BR/BLR/RET.
//   * Scalar loads/stores: LDR/STR/LDRB/STRB/LDRH/STRH/LDRSB/LDRSH/LDRSW/
//     PRFM in unsigned-immediate, unscaled/post-index/pre-index/
//     unprivileged (imm9), register-offset, and PC-relative literal forms;
//     LDP/STP/LDNP/STNP/LDPSW in all four pair modes. Atomic/exclusive
//     (LDXR/STXR/LSE atomics) and load/store ordered forms are rejected.
//   * ADD/SUB shifted + extended register, ADC/SBC, logical shifted
//     register, CSEL family, CCMN/CCMP, variable shifts, UDIV/SDIV,
//     RBIT/REV*/CLZ/CLS, MUL/MADD/MSUB/MNEG.
//   * Exception generation: SVC/HVC/SMC/BRK/HLT/DCPSn.
//   * System: MRS/MSR (register + immediate forms), HINT (nop/yield/wfe/
//     wfi/sev/sevl/hint #n), DMB/DSB/ISB/CLREX, DAIFSet/DAIFClr, ERET/DRPS.
//   * FP/SIMD (the bit26==1 load/store slot and the scalar-FP/SIMD group):
//     scalar S/D forms only — conversions (integer + fixed-point),
//     fmov, fmul/fdiv/fadd/fsub/fmax/fmin, fabs/fneg/fsqrt/fcvt,
//     fjcvtzs, frint*, fmadd/fmsub/fnmsub/fnmadd, fcmp/fcmpe,
//     fccmp/fccmpe, fcsel. Packed-vector (Q), half-precision (H),
//     bfloat, and all AdvSIMD encodings stay rejected.
//
// Operand/syntax conventions (ARM ARM / GNU style):
//   * Mnemonics are lowercase; operands in assembly order with `#` before
//     immediates and `[xn, #imm]`/`[xn, xm, ext #n]` memory operands.
//   * W/X register width follows the operand size (is64); W-form writes
//     implicitly zero-extend, so `ldrb w0` is the only byte-load form.
//   * Register field 31 is XZR in data-processing contexts and SP in
//     load/store base contexts (and WZR for 32-bit data operands); the
//     decoder leaves the raw field in Insn and the formatter resolves it.
//   * Aliases are preferred where the ARM ARM defines them: `mov`/`mvn`
//     (orr/orn/movn/movz), `neg`, `lsl/lsr/asr/ubfx/sbfx/sxt*/bfi` (bitfield),
//     `ror` (extr), `tst` (ands rd=xzr), `ret` (br x30), the HINT names,
//     and `mov` bitmask (orr imm with rn=xzr).

#include "dc/arm64.hpp"

#include "arm64_common.hpp"
#include "dc/arm64_simd_tables.hpp"

#include <cstdint>
#include <cstring>
#include <iomanip>
#include <sstream>

namespace dc {
namespace arm64 {
namespace {

inline uint32_t bit(uint32_t w, int i) { return (w >> i) & 1u; }
inline uint32_t bits(uint32_t w, int hi, int lo) {
    return (w >> lo) & ((1u << (hi - lo + 1)) - 1u);
}
inline int32_t sext(uint64_t v, int nbits) {
    const uint64_t sign = uint64_t{1} << (nbits - 1);
    return static_cast<int32_t>(((v ^ sign) - sign) & 0xffffffffull);
}
inline int64_t sext64(uint64_t v, int nbits) {
    const uint64_t sign = uint64_t{1} << (nbits - 1);
    return static_cast<int64_t>((v ^ sign) - sign);
}
inline std::string hex(Addr v) {
    std::ostringstream o;
    o << "0x" << std::hex << v;
    return o.str();
}

Result<void> unalloc(Addr pc, uint32_t word, const char* what) {
    return Result<void>::failure(std::string("unallocated ") + what +
                                 " encoding " + hex(word) + " at " + hex(pc));
}
Result<void> failFp(Addr pc) {
    return Result<void>::failure(
        "floating-point/SIMD instruction not supported at " + hex(pc));
}

}  // namespace

// Forward declarations — the top-level dispatcher calls these. Defined
// below at arm64 scope (internal to this TU).
Result<void> decodeDpImm(Addr pc, uint32_t word, Insn& out);
Result<void> decodeBranchSystem(Addr pc, uint32_t word, Insn& out);
Result<void> decodeLoadStore(Addr pc, uint32_t word, Insn& out);
Result<void> decodeDpReg(Addr pc, uint32_t word, Insn& out);
Result<void> decodeFpLoadStore(Addr pc, uint32_t word, Insn& out);
Result<void> decodeFpDataProc(Addr pc, uint32_t word, Insn& out);
Result<void> decodeAdvSimd(Addr pc, uint32_t word, Insn& out);
Result<void> decodeVecLdst(Addr pc, uint32_t word, Insn& out);

// ---------------------------------------------------------------------------
// DecodeBitMasks (ARM ARM): expands the logical-immediate N:imms:immr
// encoding into the element mask replicated across the register. Returns
// false for reserved encodings. is64 selects the 64-bit (immN used) vs
// 32-bit (immN must be 0) variant.
// ---------------------------------------------------------------------------
namespace {

bool decodeBitMasks(bool is64, uint32_t immN, uint32_t imms, uint32_t immr,
                    uint64_t& mask) {
    if (!is64 && immN != 0) return false;
    // len = HighestSetBit(immN : ~imms) over the 7-bit field.
    const uint32_t field = (immN << 6) | (~imms & 0x3f);
    int len = -1;
    for (int i = 6; i >= 0; --i)
        if (field & (1u << i)) { len = i; break; }
    if (len < 1) return false;
    const uint32_t levels = (1u << len) - 1;   // Ones(len), 6 bits
    const uint32_t S = imms & levels;
    const uint32_t R = immr & levels;
    const uint32_t esize = 1u << len;
    // The all-ones element is not encodable (S+1 == esize is reserved).
    if (S + 1 == esize) return false;
    // telem = ROR(Ones(S+1), R) within esize.
    const uint32_t rot = R % esize;
    uint64_t welem = (uint64_t{1} << (S + 1)) - 1;
    const uint64_t emask = esize == 64 ? ~uint64_t{0} : ((uint64_t{1} << esize) - 1);
    welem &= emask;
    uint64_t telem;
    if (rot == 0) {
        telem = welem;
    } else {
        telem = ((welem >> rot) | (welem << (esize - rot))) & emask;
    }
    // Replicate telem across the element size up to the register width.
    mask = 0;
    for (uint32_t pos = 0; pos < (is64 ? 64u : 32u); pos += esize)
        mask |= telem << pos;
    if (!is64) mask &= 0xffffffffull;
    return true;
}

}  // namespace

// ---------------------------------------------------------------------------
// Scalable-vector boundary decode.
// ---------------------------------------------------------------------------
// These encodings are valid SVE/SME instructions but their exact semantics
// depend on the implementation-selected scalable vector length or unmodeled
// predicate state. Decode the small boundary subset commonly emitted around
// vectorized library routines so the containing CFG survives; lifting is
// deliberately opaque. Everything else in the 0010 space remains unallocated.
Result<void> decodeSveBoundary(Addr pc, uint32_t word, Insn& out) {
    // LD1B/ST1B scalar-plus-immediate byte forms. rt2 carries Pg.
    if (bits(word, 31, 20) == 0xa40 &&
        (bits(word, 15, 13) == 0b101 || bits(word, 15, 13) == 0b010)) {
        out.op = Op::Sve; out.aux = 5;
        out.rd = bits(word, 4, 0); out.rn = bits(word, 9, 5);
        out.rt2 = bits(word, 12, 10);
        out.rm = bits(word, 20, 16);
        out.mode = bits(word, 15, 13) == 0b010 ? 1 : 0;
        out.imm = out.mode == 1 ? 0 :
            static_cast<int64_t>(sext(bits(word, 19, 16), 4));
        return Result<void>::success();
    }
    if (bits(word, 31, 20) == 0xe40 &&
        (bits(word, 15, 13) == 0b111 || bits(word, 15, 13) == 0b010)) {
        out.op = Op::Sve; out.aux = 6;
        out.rd = bits(word, 4, 0); out.rn = bits(word, 9, 5);
        out.rt2 = bits(word, 12, 10);
        out.rm = bits(word, 20, 16);
        out.mode = bits(word, 15, 13) == 0b010 ? 1 : 0;
        out.imm = out.mode == 1 ? 0 :
            static_cast<int64_t>(sext(bits(word, 19, 16), 4));
        return Result<void>::success();
    }
    // WHILELO predicate form.
    if (bits(word, 31, 24) == 0x25 && bit(word, 21) &&
        bits(word, 15, 13) == 0 && bit(word, 11) && bit(word, 10) &&
        !bit(word, 4)) {
        out.op = Op::Sve; out.aux = 7;
        out.rd = bits(word, 3, 0); out.rn = bits(word, 9, 5);
        out.rm = bits(word, 20, 16);
        out.size = static_cast<uint8_t>(bits(word, 23, 22));
        out.is64 = bit(word, 12) != 0;
        return Result<void>::success();
    }
    // SME STR ZA[Wv, off].
    if ((word & 0xffff9c10u) == 0xe1200000u) {
        out.op = Op::Sve; out.aux = 8;
        out.rm = 12 + bits(word, 14, 13);
        out.rn = bits(word, 9, 5);
        out.imm = static_cast<int64_t>(bits(word, 3, 0));
        return Result<void>::success();
    }

    // CNTB/CNTH/CNTW/CNTD: size, imm4, pattern, and Rd vary. The exact
    // count is vector-length dependent even for the default ALL pattern.
    if ((word & 0xff30fc00u) == 0x0420e000u) {
        out.op = Op::Sve;
        out.aux = 1;
        out.size = static_cast<uint8_t>(bits(word, 23, 22));
        out.rd = bits(word, 4, 0);
        out.rn = bits(word, 9, 5);       // predicate pattern field
        out.imm = static_cast<int64_t>(bits(word, 19, 16)) + 1;
        return Result<void>::success();
    }
    // ADDSVL (SME): fixed opcode 0x04205800 with Rn/imm6/Rd variable.
    if ((word & 0xffe0f800u) == 0x04205800u) {
        out.op = Op::Sve;
        out.aux = 2;
        out.rd = bits(word, 4, 0);
        out.rn = bits(word, 20, 16);
        out.imm = sext(bits(word, 10, 5), 6);
        out.is64 = true;
        return Result<void>::success();
    }
    // DUP (scalar -> vector), printed as `mov zd.<elem>, w/xn`.
    if ((word & 0xff3ffc00u) == 0x05203800u) {
        out.op = Op::Sve;
        out.aux = 3;
        out.isFp = true;
        out.size = static_cast<uint8_t>(bits(word, 23, 22));
        out.rd = bits(word, 4, 0);
        out.rn = bits(word, 9, 5);
        return Result<void>::success();
    }
    // PTRUE (predicate): bit4 is zero, Pd is only bits[3:0].
    if ((word & 0xff3ffc10u) == 0x2518e000u) {
        out.op = Op::Sve;
        out.aux = 4;
        out.size = static_cast<uint8_t>(bits(word, 23, 22));
        out.rd = bits(word, 3, 0);
        out.rn = bits(word, 9, 5);       // predicate pattern field
        return Result<void>::success();
    }
    return unalloc(pc, word, "SME/SVE/reserved");
}

// ---------------------------------------------------------------------------
// FEAT_MOPS memory copy/set boundary decode.
// ---------------------------------------------------------------------------
// The architecture defines implementation-defined amounts of progress for
// each prologue/main/epilogue instruction. Decode the architected register
// structure exactly; lifting uses explicit opaque side effects and opaque
// writebacks instead of inventing a fixed-size memory algorithm.
Result<void> decodeMops(Addr pc, uint32_t word, Insn& out) {
    const uint32_t group = bits(word, 29, 24);
    if ((group != 0b011001 && group != 0b011101) || bits(word, 31, 30) != 0 ||
        bit(word, 21) || bits(word, 11, 10) != 0b01)
        return unalloc(pc, word, "MOPS memory copy/set");
    const uint32_t op1 = bits(word, 23, 21);
    const uint32_t op2 = bits(word, 15, 12);
    const bool overlap = bit(word, 26) != 0;
    out.op = Op::Mops;
    out.is64 = true;
    out.rd = bits(word, 4, 0);       // destination base, writeback
    out.rm = bits(word, 20, 16);     // copy source base / set value
    out.rn = bits(word, 9, 5);       // byte count, writeback
    if (op1 == 6) {
        // SETP/SETM/SETE encode their stage in op2 bits 3:2. op2 low bits
        // are memory-ordering variants; only the plain forms are needed and
        // accepted here.
        if (overlap || (op2 != 0 && op2 != 4 && op2 != 8))
            return unalloc(pc, word, "MOPS memory set");
        out.aux = static_cast<uint8_t>(7 + op2 / 4);
        return Result<void>::success();
    }
    if ((op1 != 0 && op1 != 2 && op1 != 4) || op2 != 0)
        return unalloc(pc, word, "MOPS memory copy");
    out.aux = static_cast<uint8_t>((overlap ? 1 : 4) + op1 / 2);
    return Result<void>::success();
}

// ---------------------------------------------------------------------------
// Scalar AdvSIMD boundary decode.
// ---------------------------------------------------------------------------
// These forms live in the scalar FP/SIMD encoding space rather than the
// packed-vector 01110/01111 groups. Only the scalar operations observed in
// real optimized library code are decoded here.
Result<void> decodeAdvScalarBoundary(Addr pc, uint32_t word, Insn& out) {
    out.isFp = true;
    out.is64 = true;
    out.size = 3;
    out.rd = bits(word, 4, 0);
    out.rn = bits(word, 9, 5);
    if ((word & 0xff3ffc00u) == 0x5e31b800u) {
        out.op = Op::VecScalar;
        out.aux = 1;                 // addp d, Vn.2d
        return Result<void>::success();
    }
    if ((word & 0xff3ffc00u) == 0x7e208800u &&
        bits(word, 23, 22) == 3) {
        out.op = Op::VecScalar;
        out.aux = 2;                 // cmge d, d, #0
        return Result<void>::success();
    }
    return unalloc(pc, word, "scalar SIMD");
}

// ---------------------------------------------------------------------------
// Top-level decode.
// ---------------------------------------------------------------------------
Result<void> decodeInsn(Addr pc, uint32_t word, Insn& out) {
    out = Insn{};
    out.pc = pc;
    out.word = word;
    out.is64 = bit(word, 31) != 0;

    // Recognize implemented scalable-vector boundary families before the
    // coarse base-ISA dispatch routes their encodings to integer groups.
    const bool sveLdst =
        (bits(word, 31, 20) == 0xa40 &&
         (bits(word, 15, 13) == 0b101 || bits(word, 15, 13) == 0b010)) ||
        (bits(word, 31, 20) == 0xe40 &&
         (bits(word, 15, 13) == 0b111 || bits(word, 15, 13) == 0b010));
    if (sveLdst ||
        (bits(word, 31, 24) == 0x25 && bit(word, 21) &&
         bits(word, 15, 13) == 0 && bit(word, 11) && bit(word, 10) &&
         !bit(word, 4)) ||
        (word & 0xffff9c10u) == 0xe1200000u)
        return decodeSveBoundary(pc, word, out);

    if ((bits(word, 29, 24) == 0b011001 || bits(word, 29, 24) == 0b011101) &&
        bits(word, 31, 30) == 0 && !bit(word, 21) &&
        bits(word, 11, 10) == 0b01)
        return decodeMops(pc, word, out);

    if ((word & 0xff3ffc00u) == 0x5e31b800u ||
        ((word & 0xff3ffc00u) == 0x7e208800u && bits(word, 23, 22) == 3))
        return decodeAdvScalarBoundary(pc, word, out);

    if (bits(word, 28, 26) == 0b100) return decodeDpImm(pc, word, out);
    if (bits(word, 28, 26) == 0b101) return decodeBranchSystem(pc, word, out);
    // 0 Q 001110 / 0 Q 001111: AArch64 AdvSIMD data processing.
    if (!bit(word, 31) && bits(word, 28, 24) >= 0b01110 &&
        bits(word, 28, 24) <= 0b01111)
        return decodeAdvSimd(pc, word, out);
    if (bit(word, 27) && !bit(word, 25)) {
        if (bit(word, 26)) return decodeFpLoadStore(pc, word, out);
        return decodeLoadStore(pc, word, out);
    }
    if (bit(word, 27) && !bit(word, 26) && bit(word, 25))
        return decodeDpReg(pc, word, out);
    if (bit(word, 27) && bit(word, 26) && bit(word, 25))
        return decodeFpDataProc(pc, word, out);
    // bit28 == 0 non-load/register space: SME/SVE/reserved.
    if (bits(word, 28, 25) == 0b0010) return decodeSveBoundary(pc, word, out);
    return unalloc(pc, word, "SME/SVE/reserved");
}

// ---- Data Processing -- Immediate ------------------------------------------
// Keyed on bits[28:23]: 100000/100001 -> ADR/ADRP (bits[28:24]==10000),
// 100010 add/sub imm, 100100 logical imm, 100101 move wide,
// 100110 bitfield, 100111 extract.
Result<void> decodeDpImm(Addr pc, uint32_t word, Insn& out) {
    const bool sf = bit(word, 31) != 0;
    out.is64 = sf;
    const uint32_t opc = bits(word, 30, 29);

    if (bits(word, 28, 24) == 0b10000) {
        // ADR/ADRP: op=bit31, immlo=bits[30:29], immhi=bits[23:5].
        const int32_t immlo = static_cast<int32_t>(opc);
        const int64_t immhi = static_cast<int64_t>(bits(word, 23, 5));
        const int32_t imm21 = static_cast<int32_t>(sext64((immhi << 2) | immlo, 21));
        out.op = bit(word, 31) ? Op::Adrp : Op::Adr;
        out.is64 = true;   // ADR/ADRP always write a 64-bit register
        out.rd = bits(word, 4, 0);
        out.imm = bit(word, 31) ? (static_cast<int64_t>(imm21) << 12) : imm21;
        return Result<void>::success();
    }

    switch (bits(word, 28, 23)) {
        case 0b100010: {  // ADD/SUB immediate: sf op S 100010 sh imm12 Rn Rd
            out.op = Op::AddSubImm;
            out.isSub = bit(word, 30) != 0;
            out.setFlags = bit(word, 29) != 0;
            out.imm = static_cast<int64_t>(bits(word, 21, 10)) <<
                      (bit(word, 22) ? 12 : 0);
            out.rd = bits(word, 4, 0);
            out.rn = bits(word, 9, 5);
            return Result<void>::success();
        }
        case 0b100100: {  // Logical immediate: sf opc 100100 N immr imms Rn Rd
            uint64_t mask = 0;
            if (!decodeBitMasks(sf, bit(word, 22), bits(word, 15, 10) & 0x3f,
                                bits(word, 21, 16), mask)) {
                // decodeBitMasks arg order: (is64, immN, imms, immr)
                return unalloc(pc, word, "logical immediate");
            }
            out.op = Op::LogicalImm;
            out.opc = static_cast<uint8_t>(opc);   // 0=and 1=orr 2=eor 3=ands
            out.setFlags = (opc == 3);
            out.imm = static_cast<int64_t>(mask);
            out.rd = bits(word, 4, 0);
            out.rn = bits(word, 9, 5);
            return Result<void>::success();
        }
        case 0b100101: {  // Move wide: sf opc 100101 hw imm16 Rd
            if (opc == 1) return unalloc(pc, word, "move wide");
            const uint32_t hw = bits(word, 22, 21);
            if (!sf && bit(word, 22))
                return unalloc(pc, word, "move wide");
            out.op = Op::MoveWide;
            out.opc = static_cast<uint8_t>(opc);   // 0=movn 2=movz 3=movk
            out.imm = static_cast<int64_t>(bits(word, 20, 5));
            out.aux = static_cast<uint8_t>(hw * 16);   // shift 0/16/32/48
            out.rd = bits(word, 4, 0);
            return Result<void>::success();
        }
        case 0b100110: {  // Bitfield: sf opc 100110 N immr imms Rn Rd
            if (opc == 3) return unalloc(pc, word, "bitfield");
            const uint32_t N = bit(word, 22);
            const uint32_t immr = bits(word, 21, 16);
            const uint32_t imms = bits(word, 15, 10);
            const uint32_t width = sf ? 64u : 32u;
            if (!sf && N != 0) return unalloc(pc, word, "bitfield");
            if (immr >= width || imms >= width)
                return unalloc(pc, word, "bitfield");
            out.op = Op::Bitfield;
            out.opc = static_cast<uint8_t>(opc);   // 0=sbfm 1=bfm 2=ubfm
            out.invert = (N != 0);                 // N flag (borrowed field)
            out.imm = static_cast<int64_t>(immr);
            out.imm2 = static_cast<int64_t>(imms);
            out.rd = bits(word, 4, 0);
            out.rn = bits(word, 9, 5);
            return Result<void>::success();
        }
        case 0b100111: {  // Extract: sf 0 0 100111 N o0 Rm imms Rn Rd
            if (bit(word, 30) || bit(word, 29) || bit(word, 21) ||
                bit(word, 22) != static_cast<uint32_t>(sf)) {
                return unalloc(pc, word, "extract");
            }
            const uint32_t imms = bits(word, 15, 10);
            const uint32_t width = sf ? 64u : 32u;
            if (imms >= width) return unalloc(pc, word, "extract");
            out.op = Op::Extract;
            out.imm = static_cast<int64_t>(imms);   // lsb
            out.rm = bits(word, 20, 16);
            out.rn = bits(word, 9, 5);
            out.rd = bits(word, 4, 0);
            return Result<void>::success();
        }
        default:
            return unalloc(pc, word, "data-processing immediate");
    }
}

// ---- Branches, exception generation, system ---------------------------------
Result<void> decodeBranchSystem(Addr pc, uint32_t word, Insn& out) {
    const uint32_t top10 = bits(word, 31, 22);

    // Exception generation: whole 0xD4 top byte; opc=bits[23:21],
    // imm16=bits[20:5], low 5 bits select the exception type (001=svc,
    // 010=hvc, 011=smc, 000=brk/hlt/dcps space).
    if ((word & 0xff000000u) == 0xd4000000u) {
        // Exception generation: 11010100 0 opc imm16 0000 Rt-field.
        const uint32_t opc = bits(word, 23, 21);
        const uint32_t rt = bits(word, 4, 0);
        const uint32_t imm16 = bits(word, 20, 5);
        switch (opc) {
            case 0b000:
                if (rt == 1) { out.op = Op::Svc; out.imm = imm16; return Result<void>::success(); }
                if (rt == 2) { out.op = Op::Hvc; out.imm = imm16; return Result<void>::success(); }
                if (rt == 3) { out.op = Op::Smc; out.imm = imm16; return Result<void>::success(); }
                return unalloc(pc, word, "exception");
            case 0b001:
                if (rt != 0) return unalloc(pc, word, "brk");
                out.op = Op::Brk; out.imm = imm16; return Result<void>::success();
            case 0b010:
                if (rt != 0) return unalloc(pc, word, "hlt");
                out.op = Op::Hlt; out.imm = imm16; return Result<void>::success();
            case 0b101:
                if (rt >= 1 && rt <= 3) {
                    out.op = Op::Dcps; out.aux = static_cast<uint8_t>(rt);
                    return Result<void>::success();
                }
                return unalloc(pc, word, "dcps");
            default:
                return unalloc(pc, word, "exception");
        }
    }

    if (top10 == 0b1101010100) {
        // System: 1101010100 L op0 op1 CRn CRm op2 Rt.
        const uint32_t L = bit(word, 21);
        const uint32_t op0 = bits(word, 20, 19);
        const uint32_t op1 = bits(word, 18, 16);
        const uint32_t crn = bits(word, 15, 12);
        const uint32_t crm = bits(word, 11, 8);
        const uint32_t op2 = bits(word, 7, 5);
        const uint32_t rt = bits(word, 4, 0);
        // Hint space.
        if (op0 == 0 && op1 == 3 && crn == 2 && rt == 31) {
            out.op = Op::Hint;
            out.imm = static_cast<int64_t>((crm << 3) | op2);
            return Result<void>::success();
        }
        // Barrier space (dsb/dmb/isb/clrex).
        if (op0 == 0 && op1 == 3 && crn == 3 && rt == 31) {
            switch (op2) {
                case 4: out.op = Op::Dsb; break;
                case 5: out.op = Op::Dmb; break;
                case 6: out.op = Op::Isb; break;
                case 2: out.op = Op::Clrex; break;
                default: return unalloc(pc, word, "barrier");
            }
            out.imm = crm;   // barrier option (CRm) / clrex immediate
            return Result<void>::success();
        }
        // DAIFSet/DAIFClr (MSR-immediate aliases).
        if (op0 == 0 && op1 == 3 && crn == 4 && rt == 31 &&
            (op2 == 6 || op2 == 7)) {
            out.op = (op2 == 6) ? Op::DaifSet : Op::DaifClr;
            out.imm = crm;
            return Result<void>::success();
        }
        // MRS/MSR register forms. Sysreg fields packed into imm2:
        // op0 | op1<<2 | CRn<<5 | CRm<<9 | op2<<13.
        // Strictly, only op0==2/3 is register-transfer space; op0==0/1 is
        // PSTATE/cache/GCS/etc system maintenance. Those encodings (whether
        // valid maintenance operations or reserved space) are kept in this
        // carrier rather than rejected so library routines do not truncate
        // at an unsupported system instruction. The lifter reclassifies
        // op0==0/1 through the packed fields before emitting
        // an opaque marker, so they are never treated as register accesses.
        out.rd = rt;
        out.imm2 = static_cast<int64_t>(op0 | (op1 << 2) | (crn << 5) |
                                       (crm << 9) | (op2 << 13));
        out.op = L ? Op::Mrs : Op::Msr;
        return Result<void>::success();
    }

    // ERET / DRPS.
    if ((word & 0xffffffe0u) == 0xd69f03e0u) { out.op = Op::Eret; return Result<void>::success(); }
    if ((word & 0xffffffe0u) == 0xd6bf03e0u) { out.op = Op::Drps; return Result<void>::success(); }

    const uint32_t b31_26 = bits(word, 31, 26);
    if (b31_26 == 0b000101) {
        out.op = Op::B;
        out.imm = sext64(bits(word, 25, 0), 26) << 2;
        return Result<void>::success();
    }
    if (b31_26 == 0b100101) {
        out.op = Op::Bl;
        out.imm = sext64(bits(word, 25, 0), 26) << 2;
        return Result<void>::success();
    }
    // B.cond: 01010100 imm19 0 cond (bit4==0 required; bit4==1 is BC.cond).
    if ((word & 0xff000010u) == 0x54000000u) {
        out.op = Op::BCond;
        out.cond = bits(word, 3, 0);
        out.imm = sext64(bits(word, 23, 5), 19) << 2;
        return Result<void>::success();
    }
    // CBZ/CBNZ: sf 011010 op imm19 Rt.
    if (bits(word, 30, 25) == 0b011010) {
        out.op = bit(word, 24) ? Op::Cbnz : Op::Cbz;
        out.is64 = bit(word, 31) != 0;
        out.rd = bits(word, 4, 0);
        out.imm = sext64(bits(word, 23, 5), 19) << 2;
        return Result<void>::success();
    }
    // TBZ/TBNZ: b5 011011 op b40 imm14 Rt.
    if (bits(word, 30, 25) == 0b011011) {
        out.op = bit(word, 24) ? Op::Tbnz : Op::Tbz;
        out.aux = static_cast<uint8_t>((bit(word, 31) << 5) | bits(word, 23, 19));
        out.rd = bits(word, 4, 0);
        out.imm = sext64(bits(word, 18, 5), 14) << 2;
        return Result<void>::success();
    }
    // BR / BLR / RET: Rn at bits[9:5], low 5 bits zero.
    const uint32_t low = word & 0xfffffc1fu;
    if (low == 0xd61f0000u) { out.op = Op::Br;  out.rn = bits(word, 9, 5); return Result<void>::success(); }
    if (low == 0xd63f0000u) { out.op = Op::Blr; out.rn = bits(word, 9, 5); return Result<void>::success(); }
    if (low == 0xd65f0000u) { out.op = Op::Ret; out.rn = bits(word, 9, 5); return Result<void>::success(); }

    return unalloc(pc, word, "branch/system");
}

// ---- Loads and stores --------------------------------------------------------
Result<void> decodeLoadStore(Addr pc, uint32_t word, Insn& out) {
    const uint32_t b29_24 = bits(word, 29, 24);

    // Memory Tagging Extension tag load/store space:
    //   11011001 opc 1 imm9 op2 Rn Rt
    // opc: 0=stg 1=ldg/stzg 2=st2g 3=stz2g. op2 1/2/3 are
    // post-index/signed-offset/pre-index; op2==0 is LDG only.
    if (bits(word, 31, 24) == 0xd9 && bit(word, 21)) {
        const uint32_t opc = bits(word, 23, 22);
        const uint32_t op2 = bits(word, 11, 10);
        if (op2 == 0 && opc != 1)
            return unalloc(pc, word, "MTE tag load/store");
        static const uint8_t kMteAux[4] = {2, 1, 4, 5};
        uint8_t aux = kMteAux[opc];
        if (opc == 1 && op2 != 0) aux = 3;   // stzg
        out.op = Op::Mte;
        out.aux = aux;
        out.isLoad = (aux == 1);
        out.is64 = true;
        out.rd = bits(word, 4, 0);   // Xt
        out.rn = bits(word, 9, 5);   // Xn/SP base
        out.mode = static_cast<uint8_t>(op2);
        out.imm = static_cast<int64_t>(sext(bits(word, 20, 12), 9)) << 4;
        return Result<void>::success();
    }

    // Load/store pair: bits[29:25] == 10100.
    if (bits(word, 29, 25) == 0b10100) {   // scalar integer pair (bit26==0)
        const uint32_t opc = bits(word, 31, 30);
        const uint32_t mode = bits(word, 24, 23);
        const bool L = bit(word, 22) != 0;
        const int32_t imm7 = sext(bits(word, 21, 15), 7);
        out.isPair = true;
        out.op = Op::LoadStorePair;
        out.mode = static_cast<uint8_t>(mode);
        out.isLoad = L;
        out.rd = bits(word, 4, 0);
        out.rt2 = bits(word, 14, 10);
        out.rn = bits(word, 9, 5);
        if (opc == 0) {           // 32-bit pair (w regs), scale 4
            out.is64 = false; out.size = 2;
            out.imm = static_cast<int64_t>(imm7) * 4;
        } else if (opc == 2) {    // 64-bit pair (x regs), scale 8
            out.is64 = true; out.size = 3;
            out.imm = static_cast<int64_t>(imm7) * 8;
        } else if (opc == 1 && L && mode != 0) {  // LDPSW: x regs,
            // sxtw data, scale 4. mode==0 would be LDNPSW, which does
            // not exist — unallocated (Unicorn UC_ERR_EXCEPTION, capstone
            // rejects; verified on the difftest corpus).
            out.is64 = true; out.size = 2; out.signExt = true;
            out.imm = static_cast<int64_t>(imm7) * 4;
        } else {
            return unalloc(pc, word, "load/store pair");
        }
        return Result<void>::success();
    }

    // Scalar forms: size = bits[31:30], opc = bits[23:22].
    const uint32_t size = bits(word, 31, 30);
    const uint32_t opc = bits(word, 23, 22);
    const uint32_t rt = bits(word, 4, 0);
    const uint32_t rn = bits(word, 9, 5);

    // opc table (verified): 0=store, 1=unsigned load, 2=sign-ext load
    // (size==3 -> prfm), 3=sign-ext load to W dest (size 0/1 only).
    // `prfm` marks PRFM/PRFUM via opc==3 && size==3.
    auto setScalar = [&](bool load, bool is64reg, bool sxt, bool prfm) {
        out.op = Op::LoadStore;
        out.isLoad = load;
        out.is64 = is64reg;
        out.size = static_cast<uint8_t>(size);
        out.signExt = sxt;
        out.rd = rt;
        out.rn = rn;
        out.opc = prfm ? 3 : static_cast<uint8_t>(opc);
        return Result<void>::success();
    };
    auto scalarOpc = [&]() -> Result<void> {
        switch (opc) {
            case 0: return setScalar(false, size == 3, false, false);
            case 1: return setScalar(true, size == 3, false, false);
            case 2:
                if (size == 3) return setScalar(true, false, false, true);   // prfm/prfum
                return setScalar(true, true, true, false);                    // ldrs*/ldrsw
            case 3:
                if (size <= 1) return setScalar(true, false, true, false);    // ldrsb/ldrsh w
                return unalloc(pc, word, "load/store");
            default: return unalloc(pc, word, "load/store");
        }
    };

    // Load/store exclusive + CAS: bits[29:24] == 001000.
    //   opc3 = bits[23:21]: 0=stxr 1=stxp 2=ldxr 3=ldxp 4=stlr/stllr
    //   5=cas 6=ldar/ldlar 7=casa/casal; bit15 = ordering (o0).
    if (b29_24 == 0b001000) {
        const uint32_t opc3 = bits(word, 23, 21);
        const uint32_t o0 = bit(word, 15);
        const uint32_t rs = bits(word, 20, 16);    // status (store) / Ws (cas)
        const uint32_t rt2x = bits(word, 14, 10);  // pair reg2 / must be 31
        if (opc3 == 5 || opc3 == 7) {
            // CAS family: Ws (compare+dest) = bits[20:16], Wt (new) = Rt.
            if (rt2x != 31) return unalloc(pc, word, "cas");
            out.op = Op::Cas;
            out.size = static_cast<uint8_t>(size);
            // aux: 0=cas 1=casl 2=casa 3=casal
            out.aux = static_cast<uint8_t>((opc3 == 7 ? 2 : 0) + (o0 ? 1 : 0));
            out.rm = rs;          // Ws: compare operand + old-value dest
            out.rd = rt;          // Wt: new value
            out.rn = rn;
            return Result<void>::success();
        }
        uint8_t kind;
        bool isLoad, isPair;
        switch (opc3) {
            case 0: kind = o0 ? 1 : 0; isLoad = false; isPair = false; break;  // stxr/stlxr
            case 1: kind = o0 ? 9 : 8; isLoad = false; isPair = true;  break;  // stxp/stlxp
            case 2: kind = o0 ? 5 : 4; isLoad = true;  isPair = false; break;  // ldxr/ldaxr
            case 3: kind = o0 ? 11 : 10; isLoad = true; isPair = true; break;  // ldxp/ldaxp
            case 4: kind = o0 ? 3 : 2; isLoad = false; isPair = false; break;  // stlr/stllr
            case 6: kind = o0 ? 7 : 6; isLoad = true;  isPair = false; break;  // ldar/ldlar
            default: return unalloc(pc, word, "exclusive");
        }
        // Single-register forms require the Rt2 field == 11111; loads
        // additionally require the unused Rs field == 11111. Pair forms
        // only exist for 32/64-bit (size >= 2).
        if (!isPair && rt2x != 31) return unalloc(pc, word, "exclusive");
        if (isPair && size < 2) return unalloc(pc, word, "exclusive pair");
        if (isLoad && rs != 31) return unalloc(pc, word, "exclusive");
        // stllr/stlr have no status register — Rs field must be 11111.
        if ((kind == 2 || kind == 3) && rs != 31)
            return unalloc(pc, word, "exclusive");
        out.op = Op::Exclusive;
        out.size = static_cast<uint8_t>(size);
        out.aux = kind;
        out.isLoad = isLoad;
        out.isPair = isPair;
        out.rd = rt;
        out.rn = rn;
        out.rm = rs;       // status reg (stores) — 31 for loads
        out.rt2 = rt2x;    // second pair register
        return Result<void>::success();
    }

    if (b29_24 == 0b111001) {
        // Unsigned scaled immediate: imm12 << size.
        auto r = scalarOpc();
        if (!r.ok) return r;
        out.imm = static_cast<int64_t>(bits(word, 21, 10)) << size;
        out.mode = static_cast<uint8_t>(AddrMode::UImm);
        return Result<void>::success();
    }

    if (b29_24 == 0b111000) {
        if (bit(word, 21) == 0) {
            // Unscaled imm9 / post-index / unprivileged / pre-index.
            const uint32_t m = bits(word, 11, 10);
            auto r = scalarOpc();
            if (!r.ok) return r;
            out.imm = sext(bits(word, 20, 12), 9);
            // bits[11:10]: 00=unscaled(ldur/stur) 01=post-index
            //              10=unprivileged(ldtr/sttr) 11=pre-index.
            static constexpr uint8_t kUnscaledModes[4] = {
                static_cast<uint8_t>(AddrMode::Unscaled),
                static_cast<uint8_t>(AddrMode::PostIndex),
                static_cast<uint8_t>(AddrMode::Unpriv),
                static_cast<uint8_t>(AddrMode::PreIndex),
            };
            out.mode = kUnscaledModes[m];
            return Result<void>::success();
        }
        // bit21 == 1: register offset vs LSE atomic space.
        if (bits(word, 11, 10) != 0b10) {
            // LSE atomic RMW: opc = bits[15:12] (0..8 valid), bits[11:10]==00.
            if (bits(word, 11, 10) == 0b00) {
                const uint32_t aopc = bits(word, 15, 12);
                if (aopc <= 8) {
                    out.op = Op::Atomic;
                    out.size = static_cast<uint8_t>(size);
                    out.opc = static_cast<uint8_t>(aopc);  // 0..8 sub-op
                    out.aux = static_cast<uint8_t>(
                        (bit(word, 23) << 1) | bit(word, 22));  // A|R order
                    out.rd = bits(word, 20, 16);   // Rs: old-value dest
                    out.rt2 = rt;                  // Rt: operand value
                    out.rn = rn;
                    return Result<void>::success();
                }
            }
            return Result<void>::failure(
                "atomic/exclusive load-store not supported at " + hex(pc));
        }
        const uint32_t option = bits(word, 15, 13);
        const bool S = bit(word, 12) != 0;
        // 64-bit data allows options {2,3,6,7} (uxtw/lsl/sxtw/sxtx);
        // sub-word data allows all eight.
        if (size == 3 && !(option == 2 || option == 3 || option == 6 || option == 7))
            return unalloc(pc, word, "register offset");
        auto r = scalarOpc();
        if (!r.ok) return r;
        out.mode = static_cast<uint8_t>(AddrMode::RegOff);
        out.rm = bits(word, 20, 16);
        out.extType = static_cast<uint8_t>(option);
        out.extAmt = S ? static_cast<uint8_t>(size) : 0;  // shift = log2(size)
        out.aux = S ? 1 : 0;                               // aux bit0: shifted
        return Result<void>::success();
    }

    if (b29_24 == 0b011000) {
        // Load literal: opc = bits[31:30], imm19 signed *4.
        const int32_t imm19 = sext(bits(word, 23, 5), 19) << 2;
        const uint32_t loc = bits(word, 31, 30);
        out.op = Op::LoadStore;
        out.isLoad = true;
        out.rd = rt;
        out.imm = imm19;
        out.mode = static_cast<uint8_t>(AddrMode::Literal);
        switch (loc) {
            case 0: out.is64 = false; out.size = 2; break;                    // ldr w
            case 1: out.is64 = true;  out.size = 3; break;                    // ldr x
            case 2: out.is64 = true;  out.size = 2; out.signExt = true; break;// ldrsw
            case 3: out.is64 = false; out.size = 3; out.opc = 3; break;       // prfm
            default: break;
        }
        return Result<void>::success();
    }

    return unalloc(pc, word, "load/store");
}

// ---- Data Processing -- Register ---------------------------------------------
Result<void> decodeDpReg(Addr pc, uint32_t word, Insn& out) {
    const bool sf = bit(word, 31) != 0;
    out.is64 = sf;
    out.rd = bits(word, 4, 0);
    out.rn = bits(word, 9, 5);
    out.rm = bits(word, 20, 16);
    const uint32_t b28_24 = bits(word, 28, 24);
    const uint32_t opc = bits(word, 30, 29);

    // MTE data-processing two-source forms:
    //   1 00 11010110 Rm 00010x Rn Rd
    // bit10=0 -> irg (random tag insertion), bit10=1 -> gmi (tag mask
    // insert). GMI has exact integer semantics; IRG is inherently random.
    if (sf && bits(word, 30, 29) == 0 &&
        bits(word, 28, 21) == 0b11010110 &&
        (bits(word, 15, 10) == 0b000100 || bits(word, 15, 10) == 0b000101)) {
        out.op = Op::Mte;
        out.aux = bit(word, 10) ? 7 : 6;
        out.is64 = true;
        return Result<void>::success();
    }

    if (b28_24 == 0b01010) {
        // Logical (shifted register): sf opc 01010 shift N Rm imm6 Rn Rd.
        const uint32_t shift = bits(word, 23, 22);
        const uint32_t N = bit(word, 21);
        const uint32_t imm6 = bits(word, 15, 10);
        if (!sf && imm6 >= 32) return unalloc(pc, word, "logical shifted");
        out.op = Op::LogicalShift;
        out.opc = static_cast<uint8_t>(opc);   // 0=and 1=orr 2=eor 3=ands
        out.setFlags = (opc == 3);
        out.invert = (N != 0);
        out.shiftType = static_cast<uint8_t>(shift);
        out.shiftAmt = static_cast<uint8_t>(imm6);
        return Result<void>::success();
    }

    if (b28_24 == 0b01011) {
        // Add/subtract: sf op S 01011 ... — shifted (bit21=0) or extended.
        out.isSub = bit(word, 30) != 0;
        out.setFlags = bit(word, 29) != 0;
        if (bit(word, 21) == 0) {
            const uint32_t shift = bits(word, 23, 22);
            const uint32_t imm6 = bits(word, 15, 10);
            if (shift == 3) return unalloc(pc, word, "add/sub shifted");
            if (!sf && imm6 >= 32) return unalloc(pc, word, "add/sub shifted");
            out.op = Op::AddSubShift;
            out.shiftType = static_cast<uint8_t>(shift);
            out.shiftAmt = static_cast<uint8_t>(imm6);
            return Result<void>::success();
        }
        if (bits(word, 23, 22) != 0) return unalloc(pc, word, "add/sub extended");
        const uint32_t ext = bits(word, 15, 13);
        const uint32_t imm3 = bits(word, 12, 10);
        if (imm3 > 4) return unalloc(pc, word, "add/sub extended");
        out.op = Op::AddSubExt;
        out.extType = static_cast<uint8_t>(ext);
        out.extAmt = static_cast<uint8_t>(imm3);
        return Result<void>::success();
    }

    if (b28_24 == 0b11010) {
        switch (bits(word, 23, 21)) {
            case 0b000: {  // ADC/SBC: sf op S 11010000 Rm 000000 Rn Rd
                if (bits(word, 15, 10) != 0) return unalloc(pc, word, "adc/sbc");
                out.op = Op::AddSubCarry;
                out.isSub = bit(word, 30) != 0;
                out.setFlags = bit(word, 29) != 0;
                return Result<void>::success();
            }
            case 0b010: {  // CCMN/CCMP: sf op S 11010010 ...
                // bit29 must be 1, bit10 must be 0, bit4 must be 0.
                // bit11: 0=register (Rm), 1=immediate (imm5).
                // nzcv = bits[3:0]; cond = bits[15:12].
                if (!bit(word, 29) || bit(word, 10) || bit(word, 4))
                    return unalloc(pc, word, "conditional compare");
                out.op = Op::CondCompare;
                out.isSub = bit(word, 30) != 0;   // 0=ccmn 1=ccmp
                out.isImm = bit(word, 11) != 0;
                out.cond = bits(word, 15, 12);
                out.imm = bits(word, 3, 0);        // nzcv
                if (out.isImm) {
                    out.imm2 = bits(word, 20, 16);  // imm5
                    out.rm = 0;
                }
                // register form: rm holds Rm (set above).
                return Result<void>::success();
            }
            case 0b100: {  // CSEL family: sf op S 11010100 Rm cond op2 0 Rn Rd
                if (bit(word, 11) || bit(word, 29))
                    return unalloc(pc, word, "conditional select");
                out.op = Op::CondSelect;
                out.cond = bits(word, 15, 12);
                out.opc = static_cast<uint8_t>((bit(word, 30) << 1) | bit(word, 10));
                return Result<void>::success();
            }
            case 0b110: {  // 2-src (opc==00) vs 1-src (opc==10)
                if (opc == 0b00) {
                    const uint32_t f1510 = bits(word, 15, 10);
                    // CRC32 family: bits[15:10] = 010000|sz<<2|isC<<1 ... the
                    // six-bit field encodes {poly, width, sf-check}; values
                    // 16..23 verified against capstone: idx 0..7 =
                    // b,h,w,x,cb,ch,cw,cx.
                    if (f1510 >= 16 && f1510 <= 23) {
                        const uint32_t idx = f1510 - 16;
                        // idx 0..7 = b,h,w,x,cb,ch,cw,cx; the X-source forms
                        // are idx 3 (crc32x) and 7 (crc32cx) -> (idx&3)==3.
                        const bool xsrc = ((idx & 3) == 3);
                        // sf must match the operand width: W-source forms
                        // have sf==0, X-source forms sf==1.
                        if (sf != xsrc) return unalloc(pc, word, "crc32");
                        out.op = Op::DataProc2Src;
                        out.aux = static_cast<uint8_t>(f1510);
                        return Result<void>::success();
                    }
                    switch (f1510) {
                        case 2:  out.op = Op::DataProc2Src; out.aux = 0; break;  // udiv
                        case 3:  out.op = Op::DataProc2Src; out.aux = 1; break;  // sdiv
                        case 8:  out.op = Op::DataProc2Src; out.aux = 2; break;  // lsl
                        case 9:  out.op = Op::DataProc2Src; out.aux = 3; break;  // lsr
                        case 10: out.op = Op::DataProc2Src; out.aux = 4; break;  // asr
                        case 11: out.op = Op::DataProc2Src; out.aux = 5; break;  // ror
                        default: return unalloc(pc, word, "data-processing 2-src");
                    }
                    return Result<void>::success();
                }
                if (opc == 0b10) {
                    switch (bits(word, 15, 10)) {
                        case 0: out.op = Op::DataProc1Src; out.aux = 0; break;  // rbit
                        case 1: out.op = Op::DataProc1Src; out.aux = 1; break;  // rev16
                        case 2: out.op = Op::DataProc1Src; out.aux = 2; break;  // rev32
                        case 3:
                            // rev (64-bit byte reverse) requires sf=1;
                            // sf=0 is unallocated (Unicorn: UC_ERR_EXCEPTION).
                            if (!sf) return unalloc(pc, word, "rev");
                            out.op = Op::DataProc1Src; out.aux = 3; break;
                        case 4: out.op = Op::DataProc1Src; out.aux = 4; break;  // clz
                        case 5: out.op = Op::DataProc1Src; out.aux = 5; break;  // cls
                        default: return unalloc(pc, word, "data-processing 1-src");
                    }
                    return Result<void>::success();
                }
                return unalloc(pc, word, "data-processing register");
            }
            default:
                return unalloc(pc, word, "data-processing register");
        }
    }

    if (b28_24 == 0b11011) {
        // Multiply family: sf 0 0 11011 000 o0 Ra Rm Rn Rd (mul/madd/msub/mneg)
        // plus long multiplies smull/umull/smaddl/umaddl/smsubl/umsubl/
        // smnegl/umnegl and the high-half smulh/umulh (Op::MulHi ->
        // BinOp::MulH/MulHU).
        const uint32_t b2321 = bits(word, 23, 21);
        if (opc != 0) return unalloc(pc, word, "multiply");
        if (b2321 == 0) {
            out.op = Op::MulDiv;
            out.opc = static_cast<uint8_t>(bit(word, 15));  // 0=madd/mul 1=msub/mneg
            out.rt2 = bits(word, 14, 10);                    // Ra addend (31 = mul/mneg)
            return Result<void>::success();
        }
        // Long multiply: bits[23:21] = U:01 (001=smull-family, 101=umull),
        // sf must be 1 (X dest, W sources).
        if ((b2321 == 0b001 || b2321 == 0b101) && sf && bit(word, 22) == 0 &&
            bit(word, 21) == 1) {
            const uint32_t sub = bit(word, 15);
            const uint32_t ra = bits(word, 14, 10);
            // opc table: 0=smull 1=umull 2=smaddl 3=umaddl
            //            4=smsubl 5=umsubl 6=smnegl 7=umnegl
            uint32_t kind;
            const bool neg = (sub != 0);
            const bool acc = (ra != 31);
            const bool uns = (b2321 == 0b101);
            if (!neg && !acc) kind = uns ? 1 : 0;
            else if (!neg && acc) kind = uns ? 3 : 2;
            else if (neg && acc) kind = uns ? 5 : 4;
            else kind = uns ? 7 : 6;
            out.op = Op::MulWide;
            out.is64 = true;                 // Xd destination
            out.size = 2;                    // 32-bit (W) source operands
            out.opc = static_cast<uint8_t>(kind);
            out.rt2 = ra;                    // Ra addend (31 for neg forms)
            return Result<void>::success();
        }
        // SMULH/UMULH: sf 0011011 U 10 Rm 0xxxxx Rn Rd — bits[23:21]=U10,
        // bit15=0, X operands -> high 64 of the 64x64 product. bits[14:10]
        // are the (ignored) Ra field — LLVM assembles them as 11111 but the
        // processor ignores them (verified vs capstone + unicorn: every
        // bits[14:10] value executes as smulh/umulh). sf==0 unallocated.
        if ((b2321 == 0b010 || b2321 == 0b110) && sf && !bit(word, 15)) {
            out.op = Op::MulHi;
            out.is64 = true;
            out.invert = (b2321 == 0b110);   // 1 = umulh (unsigned)
            return Result<void>::success();
        }
        return unalloc(pc, word, "multiply");
    }

    return unalloc(pc, word, "data-processing register");
}

// ---- SIMD&FP load/store (scalar S/D plus vector Q; H rejected) --------------
// Reached with bit27=1, bit26=1, bit25=0. Two sub-spaces:
//   pairs:  bits[29:25]==10110, opc=bits[31:30] (0=S,1=D,2=Q)
//   scalar: size=bits[31:30], opc=bits[23:22] (S/D: 0/1, Q: 2/3)
Result<void> decodeFpLoadStore(Addr pc, uint32_t word, Insn& out) {
    out.isFp = true;
    // AdvSIMD structure load/store: 0 Q 001100 (multiple structures) /
    // 001101 (single structure + broadcast), bit31 == 0.
    if (!bit(word, 31) &&
        (bits(word, 29, 24) == 0b001100 ||
         bits(word, 29, 24) == 0b001101))
        return decodeVecLdst(pc, word, out);
    if (bits(word, 29, 25) == 0b10110) {
        // FP load/store pair. opc: 0=S(4B) 1=D(8B) 2=Q(16B);
        // opc==3 is reserved.
        const uint32_t opc = bits(word, 31, 30);
        if (opc == 3) return unalloc(pc, word, "FP load/store pair");
        const uint32_t mode = bits(word, 24, 23);
        const bool L = bit(word, 22) != 0;
        const int32_t imm7 = sext(bits(word, 21, 15), 7);
        const uint32_t width = 4u << opc;
        out.isPair = true;
        out.op = Op::LoadStorePair;
        out.mode = static_cast<uint8_t>(mode);
        out.isLoad = L;
        out.size = static_cast<uint8_t>(opc + 2);  // log2 bytes
        out.imm = static_cast<int64_t>(imm7) * width;
        out.rd = bits(word, 4, 0);
        out.rt2 = bits(word, 14, 10);
        out.rn = bits(word, 9, 5);
        return Result<void>::success();
    }

    // Literal load: bits[29:24]==011100, opc=bits[31:30] (0=S,1=D,2=Q),
    // imm19 signed *4, Rt=bits[4:0]. Checked before the scalar path — the
    // opc field lives in different bits here.
    if (bits(word, 29, 24) == 0b011100) {
        const uint32_t loc = bits(word, 31, 30);
        if (loc == 3) return unalloc(pc, word, "FP literal");
        out.op = Op::LoadStore;
        out.isLoad = true;
        out.isFp = true;
        out.size = static_cast<uint8_t>(loc == 0 ? 2 : (loc == 1 ? 3 : 4));  // log2 bytes
        out.imm = static_cast<int64_t>(sext(bits(word, 23, 5), 19) << 2);
        out.mode = static_cast<uint8_t>(AddrMode::Literal);
        out.rd = bits(word, 4, 0);
        return Result<void>::success();
    }

    // Scalar FP load/store.
    const uint32_t sz = bits(word, 31, 30);
    const uint32_t opc = bits(word, 23, 22);
    // Valid scalar SIMD&FP widths: size encodes B/H/S/D for opc 0(store)/
    // 1(load); size==0 with opc 2/3 is the 128-bit Q form. opc[1] with a
    // nonzero size is reserved.
    if (sz != 0 && opc > 1)
        return unalloc(pc, word, "FP load/store");
    const bool isLoad = (opc & 1) != 0;
    // bytes log2: sz0/1/2/3 -> b/h/s/d; sz0+opc[1] -> q. B/H are raw
    // SIMD element bit-container accesses, not scalar FP arithmetic types.
    const uint32_t log2bytes = (sz == 0 && opc >= 2) ? 4 : sz;
    out.op = Op::LoadStore;
    out.isLoad = isLoad;
    out.size = static_cast<uint8_t>(log2bytes);
    out.rd = bits(word, 4, 0);
    out.rn = bits(word, 9, 5);
    const uint32_t b29_24 = bits(word, 29, 24);

    if (b29_24 == 0b111101) {
        // Unsigned scaled immediate: imm12 << log2bytes.
        out.imm = static_cast<int64_t>(bits(word, 21, 10)) << log2bytes;
        out.mode = static_cast<uint8_t>(AddrMode::UImm);
        return Result<void>::success();
    }
    if (b29_24 == 0b111100) {
        if (bit(word, 21) == 0) {
            // Unscaled / post / pre index (modes 00/01/11); 10 unallocated.
            const uint32_t m = bits(word, 11, 10);
            if (m == 0b10) return unalloc(pc, word, "FP load/store");
            static const uint8_t kModes[4] = {
                static_cast<uint8_t>(AddrMode::Unscaled),
                static_cast<uint8_t>(AddrMode::PostIndex),
                0,
                static_cast<uint8_t>(AddrMode::PreIndex),
            };
            out.mode = kModes[m];
            out.imm = sext(bits(word, 20, 12), 9);
            return Result<void>::success();
        }
        // Register offset: requires bits[11:10]==10, option/S in bits[15:10].
        if (bits(word, 11, 10) != 0b10) return unalloc(pc, word, "FP load/store");
        const uint32_t option = bits(word, 15, 13);
        const bool S = bit(word, 12) != 0;
        out.mode = static_cast<uint8_t>(AddrMode::RegOff);
        out.rm = bits(word, 20, 16);
        out.extType = static_cast<uint8_t>(option);
        // FP register-offset only permits extend options 2,3,6,7
        // (uxtw/sxtw/uxtx/sxtx); S scales by the access size.
        if (!(option == 2 || option == 3 || option == 6 || option == 7))
            return unalloc(pc, word, "FP register offset");
        out.extAmt = static_cast<uint8_t>(S ? log2bytes : 0);
        out.aux = S ? 1 : 0;
        return Result<void>::success();
    }
    if (b29_24 == 0b011100) {
        // Literal: opc determined the width via sz; imm19 signed *4.
        out.imm = static_cast<int64_t>(sext(bits(word, 23, 5), 19) << 2);
        out.mode = static_cast<uint8_t>(AddrMode::Literal);
        return Result<void>::success();
    }
    return unalloc(pc, word, "FP load/store");
}

// ---- Scalar floating-point data processing ----------------------------------
// Reached with bit27=1, bit26=1, bit25=1. Two scalar sub-spaces are lifted:
//   * `0 0 0 11111 ftype 1 Rm o0 Ra Rn Rd` — FP 3-source fused
//     multiply-add (fmadd/fmsub/fnmsub/fnmadd); ftype 0=S, 1=D.
//   * `M 0 S 11110 ftype 1 ...` — scalar single/double forms only
//     (ftype 0=S, 1=D); packed-vector (Q) and half-precision (H)
//     encodings stay rejected. Within the 11110 space, bit21==0 selects
//     the fixed-point conversion group (scale = bits[15:10],
//     fbits = 64 - scale).
Result<void> decodeFpDataProc(Addr pc, uint32_t word, Insn& out) {
    out.isFp = true;

    // ---- scalar 3-source: fmadd/fmsub/fnmsub/fnmadd -------------------------
    // bits[31:29]==0, bits[28:24]==11111, ftype=bits[23:22] (0=S,1=D),
    // o1=bit21 (negate product), o0=bit15 (subtract addend),
    // Rm=bits[20:16], Ra=bits[14:10], Rn=bits[9:5], Rd=bits[4:0].
    if (bits(word, 28, 24) == 0b11111) {
        if (bits(word, 31, 29) != 0) return failFp(pc);
        const uint32_t ftype = bits(word, 23, 22);
        if (ftype > 1) return failFp(pc);   // 2/3 = reserved/half
        const uint32_t o1 = bit(word, 21);  // negate product
        const uint32_t o0 = bit(word, 15);  // subtract addend
        out.op = Op::FpFma;
        out.invert = (ftype == 1);          // 0=S, 1=D
        // aux = ARM mnemonic index (o1<<1)|o0: 0=fmadd 1=fmsub 2=fnmadd
        // 3=fnmsub. The lifter maps it to the IR fmaOp.
        out.aux = static_cast<uint8_t>((o1 << 1) | o0);
        out.rd = bits(word, 4, 0);
        out.rn = bits(word, 9, 5);
        out.rm = bits(word, 20, 16);
        out.rt2 = bits(word, 14, 10);       // Ra addend
        return Result<void>::success();
    }

    if (bits(word, 28, 24) != 0b11110 || bit(word, 30))
        return failFp(pc);
    const uint32_t ftype = bits(word, 23, 22);
    if (ftype == 3 && !bit(word, 31) && bit(word, 21) &&
        bits(word, 20, 16) == 2 && bits(word, 15, 10) == 0b010000) {
        // fcvt s<d>, h<n> (half -> single)
        out.op = Op::FpUnary;
        out.opc = 19;
        out.invert = false;
        out.rd = bits(word, 4, 0);
        out.rn = bits(word, 9, 5);
        out.rm = bits(word, 20, 16);
        return Result<void>::success();
    }
    if (ftype > 1) return failFp(pc);   // 2/3 = half/reserved
    out.invert = (ftype == 1);          // 0=S, 1=D
    const bool sf = bit(word, 31) != 0;
    out.rd = bits(word, 4, 0);
    out.rn = bits(word, 9, 5);
    out.rm = bits(word, 20, 16);

    // ---- fixed-point conversions -------------------------------------------
    // `sf 0 0 11110 ftype 0 opcode rmode scale(6) Rn Rd` with bit29=0.
    // scale = bits[15:10]; fbits = 64 - scale (1..64). Valid combos only:
    //   opc 0/1 (fcvtzs/fcvtzu) with rmode==3
    //   opc 2/3 (scvtf/ucvtf) with rmode==0
    if (!bit(word, 21)) {
        if (bit(word, 29)) return failFp(pc);
        const uint32_t opc = bits(word, 18, 16);
        const uint32_t rmode = bits(word, 20, 19);
        const uint32_t scale = bits(word, 15, 10);
        const bool ok = (opc <= 1 && rmode == 3) ||
                        (opc >= 2 && opc <= 3 && rmode == 0);
        // fbits = 64 - scale must fit the integer side: <=32 for W (sf=0).
        if (!ok || opc > 3 || (!sf && scale < 32))
            return unalloc(pc, word, "FP fixed-point");
        out.op = Op::FpCvt;
        out.is64 = sf;
        out.opc = static_cast<uint8_t>(opc);
        out.aux = static_cast<uint8_t>(rmode);
        out.imm2 = 64 - static_cast<int64_t>(scale);   // fbits
        return Result<void>::success();
    }

    const uint32_t op2 = bits(word, 15, 12);
    const uint32_t low2 = bits(word, 11, 10);

    switch (low2) {
        case 0: {
            if (op2 == 0) {
                // Conversions + fmov (general) + fjcvtzs:
                // opc=bits[18:16], rmode=bits[20:19]. ftype: 0=S 1=D;
                // sf = int width.
                const uint32_t opc = bits(word, 18, 16);
                const uint32_t rmode = bits(word, 20, 19);
                if (bit(word, 29)) return failFp(pc);
                // FJCVTZS: fixed encoding sf=0, ftype=D, bits[20:16]=11110
                // (opc=6, rmode=3), bits[15:10]=0 — JavaScript double->int32.
                if (opc == 6 && rmode == 3 && ftype == 1 && !sf &&
                    bits(word, 15, 10) == 0) {
                    out.op = Op::FpUnary;
                    out.opc = 6;
                    return Result<void>::success();
                }
                if (opc >= 2 && rmode != 0) return unalloc(pc, word, "fp cvt");
                if (opc == 6 || opc == 7) {
                    // fmov general: only equal-width pairs exist —
                    // sf==0,ftype==0 (W<->S) or sf==1,ftype==1 (X<->D).
                    if (sf != (ftype == 1)) return failFp(pc);
                }
                // Numeric conversions (opc 0..5): sf (int width) and ftype
                // (FP width) are independent — all four combos are valid.
                out.op = Op::FpCvt;
                out.is64 = sf;
                out.opc = static_cast<uint8_t>(opc);
                out.aux = static_cast<uint8_t>(rmode);
                return Result<void>::success();
            }
            // fmov s/d, #imm8: bits[12:10]==100 (bit12=1, low2=0) with
            // bits[15:13] = imm8[2:0] — i.e. op2 is ODD (bit0 = bit12).
            // imm8 = bits[20:13] spans the whole mid field, so every
            // imm8 value is encodable (op2 in {1,3,..,15}).
            if (op2 & 1) {
                if (sf || bits(word, 9, 5) != 0) return failFp(pc);
                const uint32_t imm8 = bits(word, 20, 13);
                const uint32_t sign = (imm8 >> 7) & 1;
                const uint32_t e = (imm8 >> 4) & 7;
                const uint32_t frac = imm8 & 0xf;
                uint64_t bits64;
                if (ftype == 0) {          // single: VFPExpandImm 32
                    const uint32_t m = sign ? 0x80000000u : 0u;
                    bits64 = m | (124u + ((e + 4) & 7)) << 23 | frac << 19;
                } else {                   // double: exponent bias 1020
                    bits64 = static_cast<uint64_t>(sign) << 63 |
                             static_cast<uint64_t>(1020u + ((e + 4) & 7)) << 52 |
                             static_cast<uint64_t>(frac) << 48;
                }
                out.op = Op::FpMoveImm;
                out.imm = static_cast<int64_t>(bits64);
                return Result<void>::success();
            }
            if (op2 == 2) {
                // fcmp/fcmpe: bit4 = E, bit3 = zero-compare, bits[2:0]==0.
                if (sf || bits(word, 2, 0) != 0) return failFp(pc);
                out.op = Op::FpCmp;
                out.isImm = bit(word, 3) != 0;   // compare vs +0.0
                out.aux = bit(word, 4) ? 1 : 0;  // fcmpe raises on QNaN
                return Result<void>::success();
            }
            if (op2 == 4) {
                // Scalar misc A: opcode = bits[20:16], src = Rn.
                // 0=fmov(reg) 1=fneg 2=fcvt(d->s when ftype==1)
                // 4..9 = frintn/frintm/frinta/frintx/frint32z/frint64z.
                if (sf) return failFp(pc);
                const uint32_t o = bits(word, 20, 16);
                if (o == 0) { out.op = Op::FpUnary; out.opc = 0; }
                else if (o == 1) { out.op = Op::FpUnary; out.opc = 1; }
                else if (o == 2 && ftype == 1) { out.op = Op::FpUnary; out.opc = 4; }
                else if (o >= 4 && o <= 9) {
                    // frint misc-A opcodes -> FpUnary opc 7..15 (see table).
                    static const uint8_t kFrintA[6] = {7, 9, 11, 12, 14, 15};
                    out.op = Op::FpUnary; out.opc = kFrintA[o - 4];
                }
                else return failFp(pc);
                return Result<void>::success();
            }
            if (op2 == 12) {
                // Scalar misc B (1-src): 0=fabs 1=fsqrt 2=fcvt(s->d)
                // 4=frintp 5=frintz 7=frinti 8=frint32x 9=frint64x.
                if (sf) return failFp(pc);
                const uint32_t o = bits(word, 20, 16);
                if (o == 0) { out.op = Op::FpUnary; out.opc = 2; }
                else if (o == 1) { out.op = Op::FpUnary; out.opc = 3; }
                else if (o == 2 && ftype == 0) { out.op = Op::FpUnary; out.opc = 5; }
                else if (o == 3 && ftype == 0) { out.op = Op::FpUnary; out.opc = 18; }
                else if (o == 4) { out.op = Op::FpUnary; out.opc = 8; }
                else if (o == 5) { out.op = Op::FpUnary; out.opc = 10; }
                else if (o == 7) { out.op = Op::FpUnary; out.opc = 13; }
                else if (o == 8) { out.op = Op::FpUnary; out.opc = 16; }
                else if (o == 9) { out.op = Op::FpUnary; out.opc = 17; }
                else return failFp(pc);
                return Result<void>::success();
            }
            return failFp(pc);
        }
        case 1: {
            // fccmp/fccmpe: cond=op2, nzcv=bits[3:0], E=bit4, Rm=bits[20:16].
            if (sf) return failFp(pc);
            out.op = Op::FpCondCmp;
            out.cond = op2;
            out.imm = bits(word, 3, 0);      // nzcv immediate
            out.aux = bit(word, 4) ? 1 : 0;  // fccmpe
            return Result<void>::success();
        }
        case 2: {
            // Scalar 2-src arithmetic: opc=op2 (0=mul 1=div 2=add 3=sub
            // 4=fmax 5=fmin; 6/7/8 = fmaxnm/fminnm/fnmul -> rejected).
            if (sf || op2 > 5) return failFp(pc);
            out.op = Op::FpArith;
            out.opc = static_cast<uint8_t>(op2);
            return Result<void>::success();
        }
        case 3: {
            // fcsel: cond=op2, Rm=bits[20:16].
            if (sf) return failFp(pc);
            out.op = Op::FpCondSel;
            out.cond = op2;
            return Result<void>::success();
        }
        default:
            return failFp(pc);
    }
}

// ===========================================================================
// Advanced SIMD (NEON) data processing.
//
// Encoding space: 0 Q 001110 / 0 Q 001111 (bits[28:24]). Q=bit30 -> is64.
// Three sub-groups by bits[24:21] region and bits[15:10]:
//   01110: bit21=1,bit10=1 -> VecThreeSame ; bit21=1,bit10=0 -> VecMisc ;
//          bit21=0            -> VecPermute
//   01111: imm8=bits[23:16]; imm8>=8 -> VecShiftImm ; imm8<8 -> VecModImm ;
//          bit10=0            -> VecIndexed (within shift/modimm space)
// Mnemonic validity comes from the capstone-verified tables in
// arm64_simd_tables.hpp; a reject-list drops FP16/dot-product/AES forms.
// ===========================================================================
namespace {

bool simdReject(const char* mn) {
    if (!mn || !*mn) return true;
    static const char* const kRej[] = {
        "sdot", "usdot", "udot", "smmla", "usmmla", "ummla",
        "fcmla", "fcadd", "bfdot", "bfmmla", "bfmlalt", "bfmlalb",
        "aes", "bcax", "eor3", "rax1", "xar", "sm3", "sm4",
        "sudot",
    };
    for (const char* r : kRej)
        if (std::strncmp(mn, r, std::strlen(r)) == 0) return true;
    // SHA crypto forms are "sha1*"/"sha256*" — a bare "sha" prefix would
    // also reject the legitimate integer mnemonic "shadd".
    if (std::strncmp(mn, "sha1", 4) == 0 ||
        std::strncmp(mn, "sha256", 6) == 0)
        return true;
    return false;
}

Result<void> failSimd(Addr pc, uint32_t word, const char* what) {
    return unalloc(pc, word, what);
}

// True for the Misc across-lane reduction mnemonics (scalar dest).
bool miscReduceName(const char* mn) {
    if (!mn) return false;
    static const char* const kR[] = {
        "saddlv", "uaddlv", "smaxv", "sminv", "umaxv", "uminv", "addv",
        "fmaxv", "fminv", "fmaxnmv", "fminnmv",
    };
    for (const char* r : kR)
        if (std::strcmp(mn, r) == 0) return true;
    return false;
}

// '01110' element-size validity shared by ThreeSame/Misc/Permute:
//  - sz==3 is .1d/.2d: only Q==1 is allocatable for non-fp16 forms.
//  - fp64 (odd size field on fp mnemonics) requires Q==1.
//  - Misc reductions need >= 2 source elements of the wide kind: sz==2
//    requires Q==1 (.4s), and there is no .2d reduction.
//  - FP reductions are fp16 (U==0, any Q) or fp32 (U==1, Q==1) at even sz.
bool vecSizeOk(uint32_t op, bool Q, uint32_t U, uint32_t sz,
               const char* mn) {
    const bool isPerm = op == static_cast<uint32_t>(Op::VecPermute);
    bool isFp = mn && mn[0] == 'f';
    if (mn && (std::strcmp(mn, "scvtf") == 0 ||
               std::strcmp(mn, "ucvtf") == 0 ||
               std::strcmp(mn, "urecpe") == 0))
        isFp = true;
    if (isPerm) {
        // Permute fp forms are fp16 .4h/.8h at sz 1/3 (Q selects count);
        // integer permute at sz==3 needs Q==1 (.2d).
        if (sz == 3 && !Q && !isFp) return false;
        return true;
    }
    if (sz == 3 && !Q) return false;                 // .1d unallocated
    if (isFp && (sz & 1) && !Q) {
        // fp64 needs Q -- except the FP narrow/widen converts which have
        // their own size rules and are valid at Q==0.
        std::string b(mn);
        if (b.size() > 1 && b.back() == '2' && b != "rev32") b.pop_back();
        if (!(b == "fcvtn" || b == "bfcvtn" || b == "fcvtxn" ||
              b == "fcvtl"))
            return false;
    }
    if (op == static_cast<uint32_t>(Op::VecMisc) && miscReduceName(mn)) {
        if (mn[0] == 'f') {
            // FP reductions: even sz only; U==1 (fp32) requires Q==1.
            if (sz & 1) return false;
            if (U && !Q) return false;
        } else {
            if (sz >= 3) return false;
            if (sz == 2 && !Q) return false;
        }
    }
    return true;
}

// ---- VecThreeSame (01110, b21=1, b10=1) -----------------------------------
Result<void> decodeVecThreeSame(Addr pc, uint32_t word, Insn& out) {
    const bool Q = bit(word, 30);
    const uint32_t U = bit(word, 29);
    const uint32_t sz = bits(word, 23, 22);
    const uint32_t opc = bits(word, 15, 11);
    const char* mn = kVecTSName[U][sz][opc];
    if (simdReject(mn)) return failSimd(pc, word, "SIMD 3same");
    if (!vecSizeOk(static_cast<uint32_t>(Op::VecThreeSame), Q, U, sz, mn))
        return failSimd(pc, word, "SIMD 3same");
    out.op = Op::VecThreeSame;
    out.isFp = true;
    out.is64 = Q;                 // Q -> 128-bit vector
    out.invert = U != 0;
    out.size = static_cast<uint8_t>(sz);
    out.opc = static_cast<uint8_t>(opc);
    out.rd = bits(word, 4, 0);
    out.rn = bits(word, 9, 5);
    out.rm = bits(word, 20, 16);
    return Result<void>::success();
}

// ---- VecMisc (01110, b21=1, b10=0) ----------------------------------------
// bits[20:16] selects between fixed-op patterns (0,1,16,17) and the
// long/narrow two-register ops (Rm = bits[20:16]). The capstone table at
// b20:16==0 (kVecMiscB0) covers the fixed group; long ops are recognized
// from (U,size,opc5) where the mnemonic is insensitive to Rm.
Result<void> decodeVecMisc(Addr pc, uint32_t word, Insn& out) {
    const bool Q = bit(word, 30);
    const uint32_t U = bit(word, 29);
    const uint32_t sz = bits(word, 23, 22);
    const uint32_t opc = bits(word, 15, 11);
    const uint32_t b16 = bits(word, 20, 16);
    const char* mn = kVecMiscTab[U][sz][opc][b16];
    if (simdReject(mn)) return failSimd(pc, word, "SIMD misc");
    if (!vecSizeOk(static_cast<uint32_t>(Op::VecMisc), Q, U, sz, mn))
        return failSimd(pc, word, "SIMD misc");
    out.op = Op::VecMisc;
    out.isFp = true;
    out.is64 = Q;
    out.invert = U != 0;
    out.size = static_cast<uint8_t>(sz);
    out.opc = static_cast<uint8_t>(opc);
    out.rd = bits(word, 4, 0);
    out.rn = bits(word, 9, 5);
    out.rm = b16;                 // Rm for long ops; pattern bits otherwise
    out.aux = static_cast<uint8_t>(b16);  // raw b20:16 for fixed-op decode
    return Result<void>::success();
}

// ---- VecPermute / copy (01110, b21=0) --------------------------------------
// op6 = bits[15:10]; sub-structure in arm64_simd_tables.hpp kVecPermName.
Result<void> decodeVecPermute(Addr pc, uint32_t word, Insn& out) {
    const bool Q = bit(word, 30);
    const uint32_t U = bit(word, 29);
    const uint32_t sz = bits(word, 23, 22);
    const uint32_t op6 = bits(word, 15, 10);
    const char* mn = kVecPermName[U][sz][op6];
    if (simdReject(mn)) return failSimd(pc, word, "SIMD permute");
    if (!vecSizeOk(static_cast<uint32_t>(Op::VecPermute), Q, U, sz, mn))
        return failSimd(pc, word, "SIMD permute");
    const uint32_t imm5 = bits(word, 20, 16);
    // Copy-group operand constraints (dup/ins/mov/umov/smov/ext).
    if (U == 0 && sz == 0 &&
        (op6 == 1 || op6 == 3 || op6 == 7 || op6 == 11 || op6 == 15)) {
        uint32_t esz = 0, idx = 0;
        if (!vecImm5Elem(imm5, esz, idx))
            return failSimd(pc, word, "SIMD permute");
        if (esz == 3 && !Q && op6 != 15)  // .d element needs Q==1
            return failSimd(pc, word, "SIMD permute");
        if (op6 == 7 && !Q)               // mov GPR->elem is Q==1 only
            return failSimd(pc, word, "SIMD permute");
        if (op6 == 11 && esz == 3)        // smov has no .d form
            return failSimd(pc, word, "SIMD permute");
        if (op6 == 15 && ((esz == 3) != Q))  // umov: Q0 b/h/s, Q1 d only
            return failSimd(pc, word, "SIMD permute");
    }
    if (U == 1 && sz == 0) {
        if ((op6 & 1) == 0) {             // ext: index = op6>>1 <= 15
            if ((op6 >> 1) > 15)
                return failSimd(pc, word, "SIMD permute");
        } else if (!Q) {                  // ins/mov vector is Q==1 only
            return failSimd(pc, word, "SIMD permute");
        }
    }
    out.op = Op::VecPermute;
    out.isFp = true;
    out.is64 = Q;
    out.invert = U != 0;
    out.size = static_cast<uint8_t>(sz);
    out.opc = static_cast<uint8_t>(op6);          // 6-bit op6
    out.rd = bits(word, 4, 0);
    out.rn = bits(word, 9, 5);
    out.rm = bits(word, 20, 16);                  // Rm or imm5/index
    out.rt2 = bits(word, 14, 10);                  // element/index imm
    out.imm = bits(word, 14, 10);
    return Result<void>::success();
}

}  // namespace

// ---- AdvSIMD structure load/store -----------------------------------------
// Encoding: 0 Q 001100 (multiple structures) / 001101 (single structure +
// broadcast). Fields:
//   Q = bit30 (128- vs 64-bit vector), L = bit22 (load vs store),
//   wb = bit23 (post-index writeback), R = bit21 (register-count doubling),
//   rm = bits[20:16] (post-index Xm, or 11111 = immediate byte count;
//   must be 0 without writeback), rn = bits[9:5] base, rt = bits[4:0]
//   first register (registers wrap mod 32).
//   multiple structures: opc4 = bits[15:12] selects the structure
//     count/interleave, size = bits[11:10] element size.
//   single structure: opcode = bits[15:13] (0/1=.b, 2/3=.h, 4/5=.s/.d,
//     6/7=broadcast), S = bit12 and size = bits[11:10] form the lane index
//     (index = Q*lanesPer64 + low bits; see ARM ARM "LD1 (single
//     structure)" assembler-symbol table).
// Insn packing: opc = register count (1..4); size = element-size code;
//   imm2 = lane index (single structure); imm = post-index byte count;
//   aux bit0 = interleaved, bit1 = single structure, bit2 = broadcast,
//   bit3 = post-index immediate. mode = UImm ([xn]) or PostIndex.
Result<void> decodeVecLdst(Addr pc, uint32_t word, Insn& out) {
    const bool Q = bit(word, 30);
    const bool L = bit(word, 22);
    const bool wb = bit(word, 23);
    const bool R = bit(word, 21);
    const uint32_t rm = bits(word, 20, 16);
    const bool single = bit(word, 24);
    const uint32_t opc4 = bits(word, 15, 12);
    const uint32_t sz2 = bits(word, 11, 10);
    const uint32_t opc3 = bits(word, 15, 13);
    const uint32_t S = bit(word, 12);

    if (!wb && rm != 0)
        return unalloc(pc, word, "SIMD load/store");

    out.op = Op::VecLdst;
    out.isFp = true;
    out.is64 = Q;
    out.isLoad = L;
    out.rd = bits(word, 4, 0);
    out.rn = bits(word, 9, 5);
    out.rm = rm;
    out.mode = static_cast<uint8_t>(
        wb ? AddrMode::PostIndex : AddrMode::UImm);
    out.aux = 0;

    if (!single) {
        // Multiple structures: R must be 0.
        if (R) return unalloc(pc, word, "SIMD load/store");
        uint32_t nreg;
        bool inter;
        switch (opc4) {
            case 0x0: nreg = 4; inter = true;  break;   // ld4/st4
            case 0x2: nreg = 4; inter = false; break;   // ld1/st1 x4
            case 0x4: nreg = 3; inter = true;  break;   // ld3/st3
            case 0x6: nreg = 3; inter = false; break;   // ld1/st1 x3
            case 0x7: nreg = 1; inter = false; break;   // ld1/st1
            case 0x8: nreg = 2; inter = true;  break;   // ld2/st2
            case 0xA: nreg = 2; inter = false; break;   // ld1/st1 x2
            default: return unalloc(pc, word, "SIMD load/store");
        }
        out.size = static_cast<uint8_t>(sz2);
        out.opc = static_cast<uint8_t>(nreg);
        if (inter) out.aux |= 1;
        // size:Q == '110' (.1D, Q=0 64-bit elements) is RESERVED for the
        // interleaved forms — the ARM ARM shared decode only permits it
        // when selem == 1 (the ld1/st1 single-element-structure variants,
        // i.e. the non-interleaved cases above). ld2/ld3/ld4 .1d are
        // UNDEFINED (Unicorn raises UC_ERR_EXCEPTION — verified).
        if (inter && sz2 == 3 && !Q)
            return unalloc(pc, word, "SIMD load/store .1d");
        if (wb && rm == 31) {
            out.aux |= 8;
            // Post-index immediate = total bytes transferred.
            out.imm = static_cast<int64_t>(nreg) * (Q ? 16 : 8);
        }
        return Result<void>::success();
    }

    // Single structure space.
    const uint32_t nregBase = (opc3 & 1) ? 3u : 1u;
    const uint32_t nreg = R ? nregBase + 1 : nregBase;

    if (opc3 >= 6) {
        // Broadcast (ld1r-ld4r): opc4 0xC -> 1/2 regs, 0xE -> 3/4 regs
        // (bit12 must be 0); element size = sz2; loads only.
        if (opc4 != 0xC && opc4 != 0xE)
            return unalloc(pc, word, "SIMD broadcast");
        if (!L) return unalloc(pc, word, "SIMD broadcast");
        out.size = static_cast<uint8_t>(sz2);
        out.opc = static_cast<uint8_t>((opc4 == 0xC ? 1u : 3u) +
                                       (R ? 1u : 0u));
        out.aux = 4;
        if (wb && rm == 31) {
            out.aux |= 8;
            out.imm = static_cast<int64_t>(out.opc) * (int64_t{1} << sz2);
        }
        return Result<void>::success();
    }

    // Structure forms: element size + lane index from opc3/S/size/Q.
    uint32_t esz;
    uint32_t lane = 0;
    const uint32_t grp = opc3 >> 1;   // 0=.b 1=.h 2=.s/.d
    if (grp == 0) {          // .b: index = Q*8 + S*4 + size
        esz = 0;
        lane = (Q ? 8u : 0u) + (S << 2) + sz2;
    } else if (grp == 1) {   // .h: bit10 must be 0; index = Q*4 + S*2 + bit11
        if (bit(word, 10)) return unalloc(pc, word, "SIMD load/store");
        esz = 1;
        lane = (Q ? 4u : 0u) + (S << 1) + bit(word, 11);
    } else {                 // .s/.d
        if (bit(word, 11)) return unalloc(pc, word, "SIMD load/store");
        if (bit(word, 10)) {
            // size==01 -> .d, requires S==0; index = Q.
            if (S) return unalloc(pc, word, "SIMD load/store");
            esz = 3;
            lane = Q ? 1u : 0u;
        } else {
            // size==00 -> .s; index = Q*2 + S.
            esz = 2;
            lane = (Q ? 2u : 0u) + S;
        }
    }
    out.size = static_cast<uint8_t>(esz);
    out.opc = static_cast<uint8_t>(nreg);
    out.imm2 = static_cast<int64_t>(lane);
    out.aux = 2;             // single structure
    if (wb && rm == 31) {
        out.aux |= 8;
        out.imm = static_cast<int64_t>(nreg) * (int64_t{1} << esz);
    }
    return Result<void>::success();
}

// decodeAdvSimd is defined at arm64 scope (called by decodeInsn).
Result<void> decodeAdvSimd(Addr pc, uint32_t word, Insn& out) {
    const uint32_t top = bits(word, 28, 24);       // 01110 or 01111
    if (top == 0b01110) {
        const uint32_t b21 = bit(word, 21);
        const uint32_t b10 = bit(word, 10);
        if (b21 && b10) return decodeVecThreeSame(pc, word, out);
        if (b21 && !b10) return decodeVecMisc(pc, word, out);
        return decodeVecPermute(pc, word, out);
    }
    // 01111: bit10=0 -> VecIndexed (element-indexed multiply/accumulate).
    //        bit10=1 && bit23=1 -> unallocated.
    //        bit10=1 && imm8<8   -> VecModImm (modified immediate).
    //        bit10=1 && imm8>=8  -> VecShiftImm (immh:immb shift).
    const uint32_t imm8 = bits(word, 23, 16);
    const uint32_t b10 = bit(word, 10);
    const uint32_t U = bit(word, 29);
    const bool Q = bit(word, 30);
    out.isFp = true;
    out.is64 = Q;
    out.invert = U != 0;
    out.rd = bits(word, 4, 0);
    out.rn = bits(word, 9, 5);
    out.imm = static_cast<int64_t>(imm8);
    out.imm2 = static_cast<int64_t>(bits(word, 15, 10));
    out.rt2 = bits(word, 14, 10);
    out.aux = static_cast<uint8_t>(bits(word, 21, 16) & 0x3f);
    out.opc = static_cast<uint8_t>(bits(word, 15, 11));
    out.size = static_cast<uint8_t>(bits(word, 23, 22));

    if (b10 == 0) {
        // ---- VecIndexed -------------------------------------------------
        const uint32_t sz = bits(word, 23, 22);
        const uint32_t op5 = bits(word, 15, 11);
        const char* mn = kVecIdxName[U][op5][sz];
        if (simdReject(mn)) return failSimd(pc, word, "SIMD indexed");
        if (sz == 3) {
            if (!Q) return failSimd(pc, word, "SIMD indexed .d");
            if (bit(word, 21)) return failSimd(pc, word, "SIMD indexed .d");
        }
        out.op = Op::VecIndexed;
        out.size = static_cast<uint8_t>(sz);
        out.opc = static_cast<uint8_t>(op5);
        // Index and Vm decode: index high bit is opcode<0> (bit11); the
        // remaining index bits and Vm width depend on element size.
        //   .h (sz 0/1): index = {op5<0>, L, M} (0..7), Vm = bits[19:16].
        //   .s (sz 2)  : index = {op5<0>, L}    (0..3), Vm = {M, bits[19:16]}.
        //   .d (sz 3)  : index = {op5<0>}       (0..1), Vm = {M, bits[19:16]},
        //                L (bit21) must be 0.
        const uint32_t hb = op5 & 1;
        const uint32_t L = bit(word, 21), M = bit(word, 20);
        const uint32_t rm4 = bits(word, 19, 16);
        uint32_t index, vm;
        if (sz == 3) {
            index = hb; vm = (M << 4) | rm4;
        } else if (sz == 2) {
            index = (hb << 1) | L; vm = (M << 4) | rm4;
        } else {
            index = (hb << 2) | (L << 1) | M; vm = rm4;
        }
        out.rm = vm;
        out.imm2 = static_cast<int64_t>(index);
        return Result<void>::success();
    }

    if (bit(word, 23)) return failSimd(pc, word, "SIMD 01111");

    if (imm8 < 8) {
        // ---- VecModImm ---------------------------------------------------
        // imm8 (bits[23:16]) < 8 leaves only 3 immediate bits; the byte
        // immediate is imm8:abc = (imm8 << 5) | bits[9:5].
        const uint32_t cmode = bits(word, 15, 12);
        const uint32_t b11 = bit(word, 11);
        if (b11 && cmode != 15) return failSimd(pc, word, "SIMD modimm");
        // cmode==15 is fmov (U==1 requires Q==1 -> .2d, b11 must be 0).
        // cmode==14,U==1,Q==0 is the scalar "movi d" form (disasm handles).
        if (U && cmode == 15 && (!Q || b11)) return failSimd(pc, word, "SIMD fmov");
        const bool msl = (cmode == 12 || cmode == 13);
        uint32_t shift = 0;
        if (cmode <= 7)      shift = ((cmode >> 1) & 3) * 8;      // lsl 0/8/16/24
        else if (cmode <= 11) shift = ((cmode >> 1) & 1) * 8;     // lsl 0/8
        else if (cmode == 12) shift = 8;                          // msl 8
        else if (cmode == 13) shift = 16;                         // msl 16
        // Element-size code stored in size: .b=0 .h=1 .s=2 .d=3.
        uint32_t esz;
        if (cmode <= 7 || cmode == 12 || cmode == 13) esz = 2;    // .s
        else if (cmode <= 11) esz = 1;                            // .h
        else if (cmode == 14) esz = U ? 3 : 0;                    // .2d/d or .b
        else esz = b11 ? 1 : (U ? 3 : 2);                         // fmov .h/.s/.2d
        out.op = Op::VecModImm;
        out.opc = static_cast<uint8_t>(cmode);
        out.aux = static_cast<uint8_t>(b11 | (msl ? 2 : 0));
        out.size = static_cast<uint8_t>(esz);
        out.imm = static_cast<int64_t>((imm8 << 5) | bits(word, 9, 5));
        out.imm2 = static_cast<int64_t>(shift);
        return Result<void>::success();
    }

    // ---- VecShiftImm -----------------------------------------------------
    // immh:immb = bits[22:16] (= imm8 since bit23==0); esize is the highest
    // power of two <= v; shift = 2*esize - v (range 1..esize).
    const uint32_t v = imm8;
    uint32_t ec = 0;
    for (uint32_t t = v; t >= 16; t >>= 1) ++ec;   // 8..15->0, 16..31->1, ...
    const uint32_t esize = 8u << ec;
    const uint32_t op5 = bits(word, 15, 11);
    // Left-shift/insert and widening ops (shl, sqshl, sqshlu, uqshl, sli,
    // sshll, ushll) print shift = v - esize; right-shift/narrow/cvt ops
    // print 2*esize - v.
    const bool leftShift = (op5 == 10 || op5 == 12 || op5 == 14 || op5 == 20);
    const uint32_t shift = leftShift ? (v - esize) : (2 * esize - v);
    const char* mn = kVecShiftImmName[U][op5][ec];
    if (simdReject(mn)) return failSimd(pc, word, "SIMD shiftimm");
    if (ec == 3 && !Q) return failSimd(pc, word, "SIMD shiftimm .d");
    out.op = Op::VecShiftImm;
    out.size = static_cast<uint8_t>(ec);
    out.opc = static_cast<uint8_t>(op5);
    out.imm = static_cast<int64_t>(v);
    out.imm2 = static_cast<int64_t>(shift);
    out.rm = 0;
    return Result<void>::success();
}

// ===========================================================================
// Disassembly
// ===========================================================================
namespace {

std::string hex64(uint64_t v) {
    std::ostringstream o;
    o << "0x" << std::hex << v;
    return o.str();
}
std::string immStr(int64_t v) {
    // #decimal for small values, #0x.. for large/negative bit patterns.
    if (v >= 0 && v <= 9999) return "#" + std::to_string(v);
    if (v < 0 && v >= -9999) return "#-" + std::to_string(-v);
    return "#" + hex64(static_cast<uint64_t>(v));
}

// Data register name: field n (0..31), width by is64, field 31 = xzr/wzr.
std::string dreg(uint32_t n, bool is64) {
    if (n == 31) return is64 ? "xzr" : "wzr";
    return std::string(is64 ? "x" : "w") + std::to_string(n);
}
// Base register name: always 64-bit; field 31 = sp.
std::string breg(uint32_t n) {
    if (n == 31) return "sp";
    return "x" + std::to_string(n);
}
// Branch-target register: field 31 reads XZR (target 0), never SP —
// BR/BLR/RET have no SP operand form.
std::string treg(uint32_t n) {
    if (n == 31) return "xzr";
    return "x" + std::to_string(n);
}
// Address register for literal loads: field 31 = xzr (no sp form).
std::string lreg(uint32_t n, bool is64) { return dreg(n, is64); }

const char* kCondNames[16] = {
    "eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc",
    "hi", "ls", "ge", "lt", "gt", "le", "al", "nv",
};
const char* kShiftNames[4] = {"lsl", "lsr", "asr", "ror"};
const char* kExtNames[8] = {"uxtb", "uxth", "uxtw", "uxtx",
                            "sxtb", "sxth", "sxtw", "sxtx"};
const char* kHintNames[] = {
    "nop", "yield", "wfe", "wfi", "sev", "sevl", "", "",
};
const char* kPrfopNames[] = {
    "pldl1keep", "pldl1strm", "pldl2keep", "pldl2strm", "pldl3keep", "pldl3strm",
};

std::string prfop(uint32_t op) {
    if (op < 6) return kPrfopNames[op];
    return "#" + std::to_string(op);
}

// Shift suffix for shifted-register operands: ", lsl #3" etc. Omitted for
// the default lsl #0.
std::string shiftSuffix(uint8_t type, uint8_t amt) {
    if (type == 0 && amt == 0) return "";
    return ", " + std::string(kShiftNames[type]) + " #" + std::to_string(amt);
}
std::string extSuffix(uint8_t type, uint8_t amt) {
    std::string s = ", " + std::string(kExtNames[type]);
    if (amt != 0) s += " #" + std::to_string(amt);
    return s;
}

// Scalar load/store mnemonic. Mode selects the unscaled (ldur/stur) and
// unprivileged (ldtr/sttr) spellings; signExt/size/is64 select the form;
// prfm is marked by opc==3 && size==3.
std::string ldstName(const Insn& in) {
    const uint32_t m = in.mode;
    const bool prfm = (in.opc == 3 && in.size == 3);
    if (prfm)
        return m == static_cast<uint8_t>(AddrMode::Unscaled) ? "prfum" : "prfm";
    if (m == static_cast<uint8_t>(AddrMode::Unscaled))
        return in.isLoad ? "ldur" : "stur";
    if (m == static_cast<uint8_t>(AddrMode::Unpriv))
        return in.isLoad ? "ldtr" : "sttr";
    if (in.isLoad) {
        if (in.signExt) {
            switch (in.size) {
                case 0: return "ldrsb";
                case 1: return "ldrsh";
                case 2: return "ldrsw";
                default: return "ldrsw";
            }
        }
        return in.size == 0 ? "ldrb" : in.size == 1 ? "ldrh" : "ldr";
    }
    return in.size == 0 ? "strb" : in.size == 1 ? "strh" : "str";
}
// Register operand width for scalar ldst: data regs are W for size<3 or
// sign-ext-W loads; X for size==3 and for ldrsb/ldrsh/ldrsw Xt forms.
// (is64 already encodes the destination width.)

// Memory operand text for scalar load/store.
std::string memOperand(const Insn& in) {
    const uint32_t rn = in.rn;
    switch (static_cast<AddrMode>(in.mode)) {
        case AddrMode::UImm:
            if (in.imm == 0) return "[" + breg(rn) + "]";
            return "[" + breg(rn) + ", #" + std::to_string(in.imm) + "]";
        case AddrMode::Unscaled:
            if (in.imm == 0) return "[" + breg(rn) + "]";
            return "[" + breg(rn) + ", #" + std::to_string(in.imm) + "]";
        case AddrMode::PostIndex:
            return "[" + breg(rn) + "], #" + std::to_string(in.imm);
        case AddrMode::PreIndex:
            return "[" + breg(rn) + ", #" + std::to_string(in.imm) + "]!";
        case AddrMode::Unpriv:
            if (in.imm == 0) return "[" + breg(rn) + "]";
            return "[" + breg(rn) + ", #" + std::to_string(in.imm) + "]";
        case AddrMode::RegOff: {
            // Index register is Xm only for the 64-bit extends
            // (uxtx/sxtx, option 3/7); all other options use Wm.
            const bool idx64 = (in.extType == 3 || in.extType == 7);
            std::string s = "[" + breg(rn) + ", " +
                            (idx64 ? "x" : "w") + std::to_string(in.rm);
            if (in.aux & 1) {
                // S=1: extend with shift by log2(size).
                s += extSuffix(in.extType, in.extAmt);
            } else if (in.extType != 3 || in.extAmt != 0) {
                // S=0: extend without shift. Plain "lsl #0" (extType 3)
                // prints nothing, matching GNU syntax.
                s += extSuffix(in.extType, 0);
            }
            s += "]";
            return s;
        }
        case AddrMode::Literal:
            return hex(in.pc + in.imm);   // absolute target
        default:
            return "[?]";
    }
}

std::string pairName(const Insn& in) {
    const bool noalloc = (in.mode == static_cast<uint8_t>(PairMode::NoAlloc));
    if (in.isLoad) {
        if (in.signExt) return "ldpsw";
        return noalloc ? "ldnp" : "ldp";
    }
    return noalloc ? "stnp" : "stp";
}
std::string pairMem(const Insn& in) {
    switch (static_cast<PairMode>(in.mode)) {
        case PairMode::NoAlloc:
            if (in.imm == 0) return "[" + breg(in.rn) + "]";
            return "[" + breg(in.rn) + ", #" + std::to_string(in.imm) + "]";
        case PairMode::PostIndex:
            return "[" + breg(in.rn) + "], #" + std::to_string(in.imm);
        case PairMode::Offset:
            if (in.imm == 0) return "[" + breg(in.rn) + "]";
            return "[" + breg(in.rn) + ", #" + std::to_string(in.imm) + "]";
        case PairMode::PreIndex:
            return "[" + breg(in.rn) + ", #" + std::to_string(in.imm) + "]!";
        default:
            return "[?]";
    }
}

// Logical-immediate mnemonic: and/orr/eor/ands by opc.
const char* kLogImmNames[4] = {"and", "orr", "eor", "ands"};
// Logical shifted-register mnemonic by opc + N(invert).
const char* kLogShiftNames[8] = {
    "and", "bic", "orr", "orn", "eor", "eon", "ands", "bics",
};
// Add/sub mnemonic by isSub + setFlags.
const char* addSubName(bool isSub, bool setFlags) {
    if (!isSub) return setFlags ? "adds" : "add";
    return setFlags ? "subs" : "sub";
}
// DataProc2Src names by aux.
const char* kDp2Names[6] = {"udiv", "sdiv", "lsl", "lsr", "asr", "ror"};
// DataProc1Src names by aux.
const char* kDp1Names[6] = {"rbit", "rev16", "rev32", "rev", "clz", "cls"};
// FpUnary names: opc 0..5 existing; 6=fjcvtzs; 7..17 = frint family.
const char* kFpUnNames[18] = {
    "", "", "", "", "", "", "fjcvtzs",
    "frintn", "frintp", "frintm", "frintz", "frinta", "frintx", "frinti",
    "frint32z", "frint64z", "frint32x", "frint64x",
};
// FP 3-source fused multiply-add names by aux ((o1<<1)|o0).
const char* kFmaNames[4] = {"fmadd", "fmsub", "fnmadd", "fnmsub"};
// CondSelect names by opc.
const char* kCselNames[4] = {"csel", "csinc", "csinv", "csneg"};
// MoveWide names by opc.
const char* kMovwNames[4] = {"movn", "", "movz", "movk"};
// Bitfield names by opc.
const char* kBitfNames[4] = {"sbfm", "bfm", "ubfm", ""};

// FP register name: vN printed as sN (isD=false) or dN (isD=true).
// Field value 31 is still a real v register in FP contexts.
std::string freg(uint32_t n, bool isD) {
    return std::string(isD ? "d" : "s") + std::to_string(n);
}

// ---- AdvSIMD disassembly --------------------------------------------------
// v-register with arrangement suffix: "v3.16b".
std::string varr(uint32_t n, const char* arr) {
    return "v" + std::to_string(n) + "." + arr;
}
// FP-vector arrangement from (Q, ftype): ftype = sz&1 (0=S,1=D).
std::string fpVecArr(bool Q, uint32_t sz) {
    if (sz & 1) return Q ? "2d" : "1d";
    return Q ? "4s" : "2s";
}
// Is a three-same mnemonic a floating-point op (needs fp arrangement)?
bool tsIsFp(const char* mn) {
    if (!mn || !*mn) return false;
    switch (mn[0]) {
        case 'f': case 'F': return true;
        default: return false;
    }
}

// Small immediate in capstone style: #d for v<10 else #0x.. (shift amounts).
std::string smallImm(int64_t v) {
    if (v >= 0 && v < 10) return "#" + std::to_string(v);
    std::ostringstream o;
    o << "#0x" << std::hex << v;
    return o.str();
}

// VFPExpandImm: 8-bit modified FP immediate -> single-precision bits.
// sign=imm8<7>; exp = 124 + ((imm8<6:4>+4)&7); frac = imm8<3:0> << 19.
uint32_t vfpExpandImm(uint32_t b) {
    const uint32_t sign = (b >> 7) & 1;
    const uint32_t e = (b >> 4) & 7;
    const uint32_t exp8 = 124 + ((e + 4) & 7);
    const uint32_t frac = (b & 15) << 19;
    return (sign << 31) | (exp8 << 23) | frac;
}

// fmov vector-immediate operand text ("#2.00000000" style).
std::string fmovImmStr(uint64_t byte) {
    const uint32_t bits = vfpExpandImm(static_cast<uint32_t>(byte & 0xff));
    float f;
    std::memcpy(&f, &bits, sizeof(f));
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%.8f", static_cast<double>(f));
    return buf;
}

// MOVI D / MOVI .2D immediate: each set bit j of the imm byte sets byte j
// of the 64-bit lane pattern to 0xff. Printed as "#0x" + hex padded to 14
// digits (capstone style); zero prints as 16 bare digits.
std::string moviDImmStr(uint64_t byte) {
    uint64_t v = 0;
    for (uint32_t j = 0; j < 8; ++j)
        if ((byte >> j) & 1) v |= 0xffull << (8 * j);
    if (v == 0) return "#0000000000000000";
    char buf[32];
    std::snprintf(buf, sizeof(buf), "#0x%014llx",
                  static_cast<unsigned long long>(v));
    return buf;
}

// '01110' Misc row test: bits[20:16] is a register (Rm) iff every slot of
// the row resolves to the same nonempty mnemonic (checked on slots 0..2).
bool miscRegRow(uint32_t U, uint32_t sz, uint32_t opc, const char* mn) {
    if (!mn || !*mn) return false;
    const char* const* row = kVecMiscTab[U][sz][opc];
    return row[0] && row[1] && row[2] && *row[0] && *row[1] && *row[2] &&
           std::strcmp(row[0], row[1]) == 0 &&
           std::strcmp(row[0], row[2]) == 0 &&
           std::strcmp(row[0], mn) == 0;
}

// True for the Misc across-lane reduction mnemonics (scalar dest).
bool miscIsReduce(const char* mn) {
    if (!mn) return false;
    static const char* const kR[] = {
        "saddlv", "uaddlv", "smaxv", "sminv", "umaxv", "uminv", "addv",
        "fmaxv", "fminv", "fmaxnmv", "fminnmv",
    };
    for (const char* r : kR)
        if (std::strcmp(mn, r) == 0) return true;
    return false;
}
// Scalar destination letter for a reduction (b/h/s/d or fp h/s).
char miscReduceScalar(const char* mn, uint32_t U, uint32_t sz) {
    if (mn[0] == 'f') {
        // FP reductions: U==0 -> fp16 scalar h, U==1 -> fp32 scalar s.
        (void)sz;
        return U ? 's' : 'h';
    }
    if (mn[0] == 's' && mn[1] == 'a' && mn[2] == 'd' && mn[3] == 'd' &&
        mn[4] == 'l')  // *addlv: result one element size wider.
        return "bhsd"[(sz + 1) & 3];
    return "bhsd"[sz & 3];
}
// Source arrangement for a reduction.
std::string miscReduceSrc(const char* mn, bool Q, uint32_t U, uint32_t sz) {
    if (mn[0] == 'f') {
        // fp16 (.4h/.8h) for U==0, fp32 (.2s/.4s) for U==1.
        return vecArrange(Q, U ? 2 : 1);
    }
    return vecArrange(Q, sz);
}
// Misc fixed-op (b16 = opcode) name classification for operand shape.
// Returns: 0 = unary/binary vector (rd,rn), 1 = pairwise accumulate
// (rd,rn wide/narrow pair), 2 = narrow (dst narrow, src wide),
// 3 = widen (dst wide, src narrow), 4 = shll (rd,rn,#imm),
// 5 = reduction, 6 = cmp-with-zero.
int miscForm(const std::string& m) {
    if (m == "saddlp" || m == "uaddlp" || m == "sadalp" || m == "uadalp")
        return 1;
    if (m == "xtn" || m == "sqxtn" || m == "uqxtn" || m == "sqxtun" ||
        m == "fcvtn" || m == "bfcvtn" || m == "fcvtxn")
        return 2;
    if (m == "fcvtl" || m == "fcvtl2") return 3;
    if (m == "shll" || m == "shll2") return 4;
    if (m == "cmgt" || m == "cmge" || m == "cmlt" || m == "cmle" ||
        m == "cmeq" || m == "fcmgt" || m == "fcmge" || m == "fcmle" ||
        m == "fcmeq" || m == "fcmlt")
        return 6;
    return 0;
}

std::string vecDisasm(const Insn& in) {
    std::ostringstream o;
    const bool Q = in.is64;
    const uint32_t U = in.invert ? 1u : 0u;
    const uint32_t sz = in.size;
    switch (in.op) {
        case Op::VecThreeSame: {
            const char* mn = kVecTSName[U][sz][in.opc];
            const bool fp = tsIsFp(mn);
            std::string da, sa;
            if (mn && (std::strcmp(mn, "fmlal") == 0 ||
                       std::strcmp(mn, "fmlal2") == 0 ||
                       std::strcmp(mn, "fmlsl") == 0 ||
                       std::strcmp(mn, "fmlsl2") == 0)) {
                // fp16 widening multiply-accumulate: dst .2s/.4s,
                // srcs .2h/.4h.
                da = vecArrange(Q, 2);
                sa = Q ? "4h" : "2h";
            } else if (fp) {
                da = sa = fpVecArr(Q, sz);
            } else {
                // Logical three-same ops are always byte-wise.
                const bool logical = mn && (mn[0] == 'a' && mn[1] == 'n' ||
                    mn[0] == 'b' || mn[0] == 'o' || mn[0] == 'e');
                da = sa = logical ? (Q ? "16b" : "8b") : vecArrange(Q, sz);
            }
            o << mn << ' ' << varr(in.rd, da.c_str()) << ", "
              << varr(in.rn, sa.c_str()) << ", " << varr(in.rm, sa.c_str());
            break;
        }
        case Op::VecMisc: {
            const char* mn = kVecMiscTab[U][sz][in.opc][in.aux];
            const bool isReg = miscRegRow(U, sz, in.opc, mn);
            std::string mns(mn);
            // Q=1 forms carry a '2' suffix in the table; Q=0 drops it.
            if (!Q && mns.size() > 1 && mns.back() == '2' && mns != "rev32")
                mns.pop_back();
            // Classification base: strip the Q-suffix '2' (rev32's '2' is
            // part of the name, not a suffix).
            std::string base = mns;
            if (base.size() > 1 && base.back() == '2' && base != "rev32")
                base.pop_back();
            if (miscIsReduce(mn)) {
                // Across-lane reduction -> scalar dest.
                const std::string sa = miscReduceSrc(mn, Q, U, sz);
                o << mn << ' ' << miscReduceScalar(mn, U, sz) << in.rd << ", "
                  << varr(in.rn, sa.c_str());
                break;
            }
            if (isReg) {
                // Three-register long/narrow op; bits[20:16] = Rm.
                const bool narrow = base.size() >= 2 &&
                    base.compare(base.size() - 2, 2, "hn") == 0;
                const bool widenW = base == "saddw" || base == "ssubw" ||
                    base == "uaddw" || base == "usubw";
                std::string da, na, ma;
                if (narrow) {
                    // addhn/subhn/raddhn/rsubhn: dst narrow (Q-selected),
                    // srcs always the full-width wide arrangement.
                    da = vecArrange(Q, sz);
                    na = ma = vecArrange(true, sz + 1);
                } else if (widenW) {
                    // saddw etc: wide addend always full width, narrow
                    // operand is Q-selected.
                    da = na = vecArrange(true, sz + 1);
                    ma = vecArrange(Q, sz);
                } else {
                    // Widening/narrowing long ops: dst always 128-bit wide,
                    // srcs Q-selected narrow.
                    da = vecArrange(true, sz + 1);
                    na = ma = vecArrange(Q, sz);
                }
                o << mns << ' ' << varr(in.rd, da.c_str()) << ", "
                  << varr(in.rn, na.c_str()) << ", "
                  << varr(in.rm, ma.c_str());
                break;
            }
            // Fixed-op row: two vector operands (b16 = opcode).
            const int form = miscForm(base);
            std::string da, sa;
            if (form == 1) {
                // saddlp/uaddlp/sadalp/uadalp: dst one element size wider
                // with Q-selected lanes, src same element size.
                da = vecArrange(Q, sz + 1);
                sa = vecArrange(Q, sz);
            } else if (form == 2) {
                // xtn-family int narrow: dst vecArrange(Q,sz),
                // src vecArrange(true,sz+1); fp narrow uses fp sizes.
                if (base[0] == 'f' || base == "bfcvtn") {
                    // fcvtn/fcvtxn/bfcvtn: sz1 fp64->fp32, else fp32->fp16.
                    if (sz == 1) {
                        da = vecArrange(Q, 2);
                        sa = vecArrange(true, 3);
                    } else {
                        da = vecArrange(Q, 1);
                        sa = vecArrange(true, 2);
                    }
                } else {
                    da = vecArrange(Q, sz);
                    sa = vecArrange(true, sz + 1);
                }
            } else if (form == 3) {
                // fcvtl: fp16->fp32 (sz0) / fp32->fp64 (sz1); dst 128-bit.
                da = vecArrange(true, sz + 2);
                sa = vecArrange(Q, sz + 1);
            } else if (form == 4) {
                // shll: widen with immediate shift.
                da = vecArrange(true, sz + 1);
                sa = vecArrange(Q, sz);
                o << mns << ' ' << varr(in.rd, da.c_str()) << ", "
                  << varr(in.rn, sa.c_str()) << ", "
                  << smallImm(static_cast<int64_t>(8u << sz));
                break;
            } else {
                // Unary / compare-with-zero / misc fixed.
                // FP-ness: 'f' prefix plus the int<->fp converts
                // scvtf/ucvtf and urecpe which do not start with 'f'.
                const bool fpname = mn[0] == 'f' ||
                    std::strcmp(mn, "scvtf") == 0 ||
                    std::strcmp(mn, "ucvtf") == 0 ||
                    std::strcmp(mn, "urecpe") == 0;
                if (fpname || form == 6) {
                    da = sa = fpname ? fpVecArr(Q, sz) : vecArrange(Q, sz);
                } else if (base == "rbit") {
                    // rbit is always byte-wise.
                    da = sa = vecArrange(Q, 0);
                } else {
                    da = sa = vecArrange(Q, sz);
                }
            }
            o << mns << ' ' << varr(in.rd, da.c_str()) << ", "
              << varr(in.rn, sa.c_str());
            if (form == 6) {
                o << (mn[0] == 'f' ? ", #0.0" : ", #0");
            }
            break;
        }
        case Op::VecPermute: {
            const char* mn = kVecPermName[U][sz][in.opc];
            const uint32_t op6 = in.opc;
            // tbl/tbx: op6[5:3]=count-1, op6[2]=tbx; index = imm5 field
            // (bits[20:16] = in.rm), table regs consecutive from rn.
            if (mn && (std::strcmp(mn, "tbl") == 0 ||
                       std::strcmp(mn, "tbx") == 0)) {
                const uint32_t nreg = (op6 >> 3) + 1;
                // Table registers are always printed .16b; the index and
                // dest use the Q-selected arrangement.
                const std::string a = vecArrange(Q, 0);
                o << mn << ' ' << varr(in.rd, a.c_str()) << ", {";
                for (uint32_t i = 0; i < nreg; ++i) {
                    if (i) o << ", ";
                    o << varr((in.rn + i) & 31, "16b");
                }
                o << "}, " << varr(in.rm, a.c_str());
                break;
            }
            // ext: U=1 sz=0 even op6; index = op6>>1.
            if (mn && std::strcmp(mn, "ext") == 0) {
                const std::string a = vecArrange(Q, 0);
                o << "ext " << varr(in.rd, a.c_str()) << ", "
                  << varr(in.rn, a.c_str()) << ", " << varr(in.rm, a.c_str())
                  << ", " << smallImm(static_cast<int64_t>(op6 >> 1));
                break;
            }
            // ins/mov vector<-vector: U=1 sz=0 odd op6 (Q=1 only).
            // imm5 = dst element (esz:index); src index = op6>>2.
            if (mn && std::strcmp(mn, "mov") == 0 && U == 1 && sz == 0) {
                uint32_t esz = 0, idx = 0;
                if (vecImm5Elem(in.rm, esz, idx)) {
                    const char eb = "bhsd"[esz & 3];
                    const uint32_t sidx = op6 >> 2;
                    o << "mov v" << in.rd << '.' << eb << '[' << idx
                      << "], v" << in.rn << '.' << eb << '[' << sidx << ']';
                } else {
                    o << mn << " v" << in.rd << ", v" << in.rn;
                }
                break;
            }
            // dup element / general, mov GPR->elem, smov, umov: U=0 sz=0.
            if (U == 0 && sz == 0 &&
                (std::strcmp(mn, "dup") == 0 || std::strcmp(mn, "mov") == 0 ||
                 std::strcmp(mn, "smov") == 0 ||
                 std::strcmp(mn, "umov") == 0)) {
                uint32_t esz = 0, idx = 0;
                const bool ok5 = vecImm5Elem(in.rm, esz, idx);
                const char eb = ok5 ? "bhsd"[esz & 3] : 'b';
                if (std::strcmp(mn, "dup") == 0 && op6 == 1 && ok5) {
                    // dup vd.T, vn.e[i]
                    o << "dup " << varr(in.rd, vecArrange(Q, esz))
                      << ", v" << in.rn << '.' << eb << '[' << idx << ']';
                } else if (std::strcmp(mn, "dup") == 0 && op6 == 3 && ok5) {
                    // dup vd.T, wN/xN (general register broadcast):
                    // b/h/s use Wn, d uses Xn.
                    o << "dup " << varr(in.rd, vecArrange(Q, esz))
                      << ", " << (esz == 3 ? 'x' : 'w') << in.rn;
                } else if (std::strcmp(mn, "mov") == 0 && op6 == 7 && ok5) {
                    // mov vd.e[i], wN/xN
                    o << "mov v" << in.rd << '.' << eb << '[' << idx
                      << "], " << (esz == 3 ? 'x' : 'w') << in.rn;
                } else if (std::strcmp(mn, "smov") == 0 && ok5) {
                    // smov wN/xN, vn.e[i]  (GPR dest = rd)
                    o << "smov " << (Q ? 'x' : 'w') << in.rd << ", v"
                      << in.rn << '.' << eb << '[' << idx << ']';
                } else if (std::strcmp(mn, "umov") == 0 && ok5) {
                    // umov: b/h -> umov w, s -> mov w .s, d -> mov x .d
                    if (esz == 3) {
                        o << "mov x" << in.rd << ", v" << in.rn << ".d["
                          << idx << ']';
                    } else if (esz == 2) {
                        o << "mov w" << in.rd << ", v" << in.rn << ".s["
                          << idx << ']';
                    } else {
                        o << "umov w" << in.rd << ", v" << in.rn << '.'
                          << eb << '[' << idx << ']';
                    }
                } else {
                    o << mn << " v" << in.rd << ", v" << in.rn;
                }
                break;
            }
            // uzp/trn/zip and FP permute: three vector regs.
            std::string a;
            if (mn && mn[0] == 'f') {
                // FP permute forms are fp16 arrangements .4h/.8h.
                a = vecArrange(Q, 1);
            } else {
                a = vecArrange(Q, sz);
            }
            o << mn << ' ' << varr(in.rd, a.c_str()) << ", "
              << varr(in.rn, a.c_str()) << ", " << varr(in.rm, a.c_str());
            break;
        }
        case Op::VecShiftImm: {
            const char* mn = kVecShiftImmName[U][in.opc][in.size];
            std::string mns(mn);
            // Q=1 appends "2" for narrow (opc 16..19) and long (opc 20).
            if (Q && in.opc >= 16 && in.opc <= 20) mns += "2";
            const uint32_t ec = in.size;
            std::string da, sa;
            if (in.opc >= 16 && in.opc <= 19) {
                // narrow: dst = esize ec, src = double-width (128-bit).
                da = vecArrange(Q, ec);
                sa = vecArrange(true, ec + 1);
            } else if (in.opc == 20) {
                // long: dst = double-width (128-bit), src = esize ec.
                da = vecArrange(true, ec + 1);
                sa = vecArrange(Q, ec);
            } else {
                da = sa = vecArrange(Q, ec);
            }
            o << mns << ' ' << varr(in.rd, da.c_str()) << ", "
              << varr(in.rn, sa.c_str()) << ", " << smallImm(in.imm2);
            break;
        }
        case Op::VecModImm: {
            const uint32_t cmode = in.opc;
            const bool msl = (in.aux & 2) != 0;
            const uint64_t byte = static_cast<uint64_t>(in.imm) & 0xff;
            if (cmode == 15) {
                // fmov vector immediate: VFPExpandImm of the byte.
                o << "fmov " << varr(in.rd, vecArrange(Q, in.size))
                  << ", #" << fmovImmStr(byte);
                break;
            }
            std::string mn;
            if (cmode == 14) mn = "movi";                    // .b / .2d / d
            else if (cmode >= 12) mn = U ? "mvni" : "movi";   // msl group
            else if (cmode & 1) mn = U ? "bic" : "orr";
            else mn = U ? "mvni" : "movi";
            const std::string immS = byte < 10
                ? "#" + std::to_string(byte)
                : "#0x" + ([&]{ std::ostringstream t; t << std::hex << byte; return t.str(); })();
            if (U && cmode == 14) {
                // 64-bit modified immediate: bit j of the byte -> byte j
                // of each lane is 0xff (movi d scalar / movi .2d vector).
                const std::string immD = moviDImmStr(byte);
                if (!Q) {
                    o << "movi d" << in.rd << ", " << immD;
                } else {
                    o << "movi " << varr(in.rd, vecArrange(Q, in.size))
                      << ", " << immD;
                }
                break;
            }
            o << mn << ' ' << varr(in.rd, vecArrange(Q, in.size))
              << ", " << immS;
            if (msl) o << ", msl #" << in.imm2;
            else if (in.imm2) o << ", lsl #" << in.imm2;
            break;
        }
        case Op::VecIndexed: {
            const uint32_t op5 = in.opc;
            const uint32_t isz = in.size;
            const char* mn = kVecIdxName[U][op5][isz];
            std::string mns(mn);
            static const char* const kIntWiden[] = {
                "smlal","sqdmlal","umlal","smlsl","sqdmlsl","umlsl",
                "smull","sqdmull","umull",
            };
            static const char* const kFpWiden[] = {
                "fmlal","fmlal2","fmlsl","fmlsl2",
            };
            bool intWiden = false, fpWiden = false;
            for (const char* w : kIntWiden) if (mns == w) intWiden = true;
            for (const char* w : kFpWiden) if (mns == w) fpWiden = true;
            if (intWiden && Q) mns += "2";
            const uint32_t esz = (isz == 3) ? 3 : (isz == 2 ? 2 : 1); // .h/.s/.d
            std::string da, na;
            char elem;
            if (intWiden) {
                // dst always 128-bit wide; sources narrow by Q.
                da = (isz == 1) ? "4s" : "2d";
                na = vecArrange(Q, isz);
                elem = (isz == 1) ? 'h' : 's';
            } else if (fpWiden) {
                // fmlal/fmlsl: dst .2s/.4s, src .2h/.4h (lane-matched).
                da = vecArrange(Q, 2);
                na = Q ? "4h" : "2h";
                elem = 'h';
            } else {
                da = na = vecArrange(Q, esz);
                elem = "hsd"[esz - 1];
            }
            o << mns << ' ' << varr(in.rd, da.c_str()) << ", "
              << varr(in.rn, na.c_str()) << ", v" << in.rm << '.' << elem
              << '[' << in.imm2 << ']';
            break;
        }
        case Op::VecLdst: {
            const uint32_t nreg = in.opc;
            const bool bcast = (in.aux & 4) != 0;
            const bool single = (in.aux & 2) != 0;
            const bool inter = (in.aux & 1) != 0;
            // Mnemonic digit: contiguous multi-register always ld1/st1;
            // interleaved/single use the register count; broadcast appends r.
            std::string mn = std::string(in.isLoad ? "ld" : "st");
            if (bcast) mn += std::to_string(nreg) + "r";
            else if (single || inter) mn += std::to_string(nreg);
            else mn += "1";
            const std::string arr = vecArrange(in.is64, in.size);
            static const char kElem[] = {'b', 'h', 's', 'd'};
            o << mn << " {";
            for (uint32_t i = 0; i < nreg; ++i) {
                if (i) o << ", ";
                const uint32_t v = (in.rd + i) & 31;   // regs wrap mod 32
                if (single) o << "v" << v << "." << kElem[in.size & 3];
                else o << "v" << v << "." << arr;
            }
            o << "}";
            if (single) o << "[" << in.imm2 << "]";
            o << ", [" << breg(in.rn) << "]";
            if (in.mode == static_cast<uint8_t>(AddrMode::PostIndex)) {
                o << ", ";
                if (in.aux & 8) o << "#" << in.imm;
                else o << "x" << in.rm;
            }
            break;
        }
        default:
            o << ".word " << std::hex << in.word;
            break;
    }
    return o.str();
}
// FP scalar load/store mnemonic: ldr/str s/d (unscaled -> ldur/stur).
std::string fpLdstName(const Insn& in) {
    if (in.mode == static_cast<uint8_t>(AddrMode::Unscaled))
        return in.isLoad ? "ldur" : "stur";
    return in.isLoad ? "ldr" : "str";
}
// Register-name prefix for FP/vector memory operands by access log2 size
// (2=S, 3=D, 4=Q). Scalar H is rejected by decode but spelling it here keeps
// the helper total.
std::string fpMemReg(uint32_t n, uint32_t size) {
    if (size == 4) return "q" + std::to_string(n);
    if (size == 1) return "h" + std::to_string(n);
    if (size == 0) return "b" + std::to_string(n);
    return freg(n, size == 3);
}
std::string fpPairReg(uint32_t n, uint32_t size) { return fpMemReg(n, size); }

// Sysreg name: s<op0>_<op1>_c<crn>_c<crm>_<op2> (capstone style).
std::string sysregName(int64_t packed) {
    const uint32_t op0 = packed & 3;
    const uint32_t op1 = (packed >> 2) & 7;
    const uint32_t crn = (packed >> 5) & 15;
    const uint32_t crm = (packed >> 9) & 15;
    const uint32_t op2 = (packed >> 13) & 7;
    std::ostringstream o;
    o << "s" << op0 << "_" << op1 << "_c" << crn << "_c" << crm << "_" << op2;
    return o.str();
}

// Bitfield alias rendering. width = register width in bits.
std::string bitfieldText(const Insn& in) {
    const uint32_t w = in.is64 ? 64 : 32;
    const int64_t immr = in.imm, imms = in.imm2;
    const uint32_t opc = in.opc;
    const std::string rd = dreg(in.rd, in.is64);
    const std::string rn = dreg(in.rn, in.is64);
    if (opc == 2) {  // UBFM
        if (immr == 0 && imms == static_cast<int64_t>(w - 1))
            return "mov " + rd + ", " + rn;
        if (imms == static_cast<int64_t>(w - 1) && immr <= imms)
            return "lsr " + rd + ", " + rn + ", #" + std::to_string(immr);
        if (immr == 0 && imms < static_cast<int64_t>(w - 1))
            return "lsl " + rd + ", " + rn + ", #" +
                   std::to_string(w - 1 - static_cast<uint32_t>(imms));
        if (immr <= imms)
            return "ubfx " + rd + ", " + rn + ", #" + std::to_string(immr) +
                   ", #" + std::to_string(imms - immr + 1);
        return "ubfm " + rd + ", " + rn + ", #" + std::to_string(immr) +
               ", #" + std::to_string(imms);
    }
    if (opc == 0) {  // SBFM
        if (immr == 0 && imms == 7) return "sxtb " + rd + ", " + rn;
        if (immr == 0 && imms == 15) return "sxth " + rd + ", " + rn;
        if (immr == 0 && imms == 31 && in.is64) return "sxtw " + rd + ", " + rn;
        if (imms == static_cast<int64_t>(w - 1) && immr <= imms)
            return "asr " + rd + ", " + rn + ", #" + std::to_string(immr);
        if (immr <= imms && imms < static_cast<int64_t>(w - 1))
            return "sbfx " + rd + ", " + rn + ", #" + std::to_string(immr) +
                   ", #" + std::to_string(imms - immr + 1);
        return "sbfm " + rd + ", " + rn + ", #" + std::to_string(immr) +
               ", #" + std::to_string(imms);
    }
    // BFM (opc == 1): bfi when immr <= imms.
    if (immr <= imms)
        return "bfi " + rd + ", " + rn + ", #" + std::to_string(immr) +
               ", #" + std::to_string(imms - immr + 1);
    return "bfm " + rd + ", " + rn + ", #" + std::to_string(immr) +
           ", #" + std::to_string(imms);
}

}  // namespace

std::string disasmText(const Insn& in) {
    std::ostringstream o;
    const std::string rd = dreg(in.rd, in.is64);
    const std::string rn = dreg(in.rn, in.is64);
    const std::string rm = dreg(in.rm, in.is64);

    switch (in.op) {
        case Op::Adr:
        case Op::Adrp: {
            const Addr target = in.op == Op::Adr
                ? in.pc + in.imm
                : (in.pc & ~Addr{0xfff}) + in.imm;
            o << (in.op == Op::Adr ? "adr " : "adrp ") << rd << ", " << hex(target);
            break;
        }
        case Op::AddSubImm: {
            // Rn/Rd field 31 is SP (64-bit form) / WZR (32-bit form) here —
            // the only DP-immediate context where 31 means SP.
            const auto spReg = [&](uint32_t n) -> std::string {
                if (n != 31) return dreg(n, in.is64);
                return in.is64 ? "sp" : "wzr";
            };
            o << addSubName(in.isSub, in.setFlags) << ' ' << spReg(in.rd)
              << ", " << spReg(in.rn) << ", " << immStr(in.imm);
            break;
        }
        case Op::LogicalImm: {
            const char* name = kLogImmNames[in.opc & 3];
            // mov alias: orr with rn == xzr.
            if (in.opc == 1 && in.rn == 31) {
                o << "mov " << rd << ", #" << hex64(static_cast<uint64_t>(in.imm));
                break;
            }
            o << name << ' ' << rd << ", " << rn << ", #"
              << hex64(static_cast<uint64_t>(in.imm));
            break;
        }
        case Op::MoveWide: {
            const uint32_t shift = in.aux;
            const uint64_t widthMask = in.is64 ? ~uint64_t{0} : 0xffffffffull;
            if (in.opc == 2) {  // movz -> mov alias
                o << "mov " << rd << ", #"
                  << hex64((static_cast<uint64_t>(in.imm) << shift) & widthMask);
            } else if (in.opc == 0) {  // movn -> mov alias with inverted value
                const uint64_t v = (~(static_cast<uint64_t>(in.imm) << shift)) & widthMask;
                o << "mov " << rd << ", #" << hex64(v);
            } else {  // movk
                o << "movk " << rd << ", #" << hex64(static_cast<uint64_t>(in.imm));
                if (shift) o << ", lsl #" << static_cast<int>(shift);
            }
            break;
        }
        case Op::Bitfield:
            o << bitfieldText(in);
            break;
        case Op::Extract:
            if (in.rm == in.rn && in.imm != 0) {
                // extr with Rm == Rn is ror by the lsb amount.
                o << "ror " << rd << ", " << rn << ", #" << in.imm;
            } else {
                o << "extr " << rd << ", " << rn << ", " << rm << ", #" << in.imm;
            }
            break;
        case Op::B:
            o << "b " << hex(in.pc + in.imm);
            break;
        case Op::Bl:
            o << "bl " << hex(in.pc + in.imm);
            break;
        case Op::BCond:
            o << "b." << kCondNames[in.cond & 15] << ' ' << hex(in.pc + in.imm);
            break;
        case Op::Cbz:
        case Op::Cbnz:
            o << (in.op == Op::Cbz ? "cbz " : "cbnz ") << rd << ", "
              << hex(in.pc + in.imm);
            break;
        case Op::Tbz:
        case Op::Tbnz:
            o << (in.op == Op::Tbz ? "tbz " : "tbnz ") << rd << ", #" << static_cast<int>(in.aux)
              << ", " << hex(in.pc + in.imm);
            break;
        case Op::Br:
        case Op::Blr:
            o << (in.op == Op::Br ? "br " : "blr ") << treg(in.rn);
            break;
        case Op::Ret:
            if (in.rn == 30) o << "ret";
            else o << "ret " << treg(in.rn);
            break;
        case Op::Svc: case Op::Hvc: case Op::Smc:
            o << (in.op == Op::Svc ? "svc" : in.op == Op::Hvc ? "hvc" : "smc")
              << ' ' << immStr(in.imm);
            break;
        case Op::Brk: o << "brk " << immStr(in.imm); break;
        case Op::Hlt: o << "hlt " << immStr(in.imm); break;
        case Op::Dcps: o << "dcps" << static_cast<int>(in.aux); break;
        case Op::Msr:
            o << "msr " << sysregName(in.imm2) << ", " << lreg(in.rd, true);
            break;
        case Op::Mrs:
            o << "mrs " << lreg(in.rd, true) << ", " << sysregName(in.imm2);
            break;
        case Op::Hint: {
            const int64_t n = in.imm;
            if (n >= 0 && n <= 5) o << kHintNames[n];
            else o << "hint #" << n;
            break;
        }
        case Op::Dsb: case Op::Dmb: case Op::Isb: {
            const char* name = in.op == Op::Dsb ? "dsb" : in.op == Op::Dmb ? "dmb" : "isb";
            o << name;
            if (in.op != Op::Isb || in.imm != 15)
                o << ' ' << (in.imm == 15 ? "sy" : "#" + std::to_string(in.imm));
            break;
        }
        case Op::Clrex:
            if (in.imm == 15) o << "clrex";
            else o << "clrex #" << in.imm;
            break;
        case Op::DaifSet: case Op::DaifClr:
            o << (in.op == Op::DaifSet ? "msr daifset, " : "msr daifclr, ")
              << immStr(in.imm);
            break;
        case Op::Eret: o << "eret"; break;
        case Op::Drps: o << "drps"; break;
        case Op::LoadStore: {
            if (in.isFp) {
                o << fpLdstName(in) << ' ' << fpMemReg(in.rd, in.size);
                if (in.mode == static_cast<uint8_t>(AddrMode::Literal))
                    o << ", " << hex(in.pc + in.imm);
                else
                    o << ", " << memOperand(in);
                break;
            }
            const bool prfm = (in.opc == 3 && in.size == 3);
            const std::string name = ldstName(in);
            // Register operand for prfm is the prfop (rd field).
            if (prfm) {
                o << name << ' ' << prfop(in.rd);
            } else {
                o << name << ' ' << dreg(in.rd, in.is64);
            }
            if (in.mode == static_cast<uint8_t>(AddrMode::Literal)) {
                o << ", " << hex(in.pc + in.imm);
            } else {
                o << ", " << memOperand(in);
            }
            break;
        }
        case Op::LoadStorePair: {
            if (in.isFp) {
                o << pairName(in) << ' ' << fpPairReg(in.rd, in.size) << ", "
                  << fpPairReg(in.rt2, in.size) << ", " << pairMem(in);
                break;
            }
            o << pairName(in) << ' ' << dreg(in.rd, in.is64) << ", "
              << dreg(in.rt2, in.is64) << ", " << pairMem(in);
            break;
        }
        case Op::AddSubShift:
            o << addSubName(in.isSub, in.setFlags) << ' ' << rd << ", " << rn
              << ", " << rm << shiftSuffix(in.shiftType, in.shiftAmt);
            break;
        case Op::AddSubExt: {
            // Index register is Xm only for 64-bit uxtx/sxtx; otherwise Wm.
            const bool idx64 = in.is64 &&
                               (in.extType == 3 || in.extType == 7);
            o << addSubName(in.isSub, in.setFlags) << ' ' << rd << ", " << rn
              << ", " << (idx64 ? "x" : "w") << in.rm
              << extSuffix(in.extType, in.extAmt);
            break;
        }
        case Op::AddSubCarry:
            o << (in.isSub ? (in.setFlags ? "sbcs " : "sbc ")
                           : (in.setFlags ? "adcs " : "adc "))
              << rd << ", " << rn << ", " << rm;
            break;
        case Op::LogicalShift: {
            // Aliases: mov (orr rn=xzr), mvn (orn rn=xzr), tst (ands rd=31).
            const char* base = kLogShiftNames[(in.opc << 1) | (in.invert ? 1 : 0)];
            if (in.opc == 1 && !in.invert && in.rn == 31) {
                o << "mov " << rd << ", " << rm << shiftSuffix(in.shiftType, in.shiftAmt);
            } else if (in.opc == 1 && in.invert && in.rn == 31) {
                o << "mvn " << rd << ", " << rm << shiftSuffix(in.shiftType, in.shiftAmt);
            } else if (in.opc == 3 && in.rd == 31) {
                o << "tst " << rn << ", " << rm << shiftSuffix(in.shiftType, in.shiftAmt);
            } else {
                o << base << ' ' << rd << ", " << rn << ", " << rm
                  << shiftSuffix(in.shiftType, in.shiftAmt);
            }
            break;
        }
        case Op::CondSelect:
            o << kCselNames[in.opc & 3] << ' ' << rd << ", " << rn << ", " << rm
              << ", " << kCondNames[in.cond & 15];
            break;
        case Op::CondCompare: {
            const char* name = in.isSub ? "ccmp" : "ccmn";
            o << name << ' ' << rn << ", ";
            if (in.isImm) o << "#" << in.imm2;
            else o << rm;
            o << ", #" << in.imm << ", " << kCondNames[in.cond & 15];
            break;
        }
        case Op::DataProc2Src:
            if (in.aux >= 16) {
                // CRC32: idx 0..7 = b,h,w,x,cb,ch,cw,cx.
                static const char* kCrc[8] = {
                    "crc32b", "crc32h", "crc32w", "crc32x",
                    "crc32cb", "crc32ch", "crc32cw", "crc32cx",
                };
                const uint32_t idx = in.aux - 16;
                const bool xreg = ((idx & 3) == 3);
                // Accumulator/dest are always W regs; only the data operand
                // is X for the crc32x/crc32cx forms.
                o << kCrc[idx] << ' ' << dreg(in.rd, false) << ", "
                  << dreg(in.rn, false) << ", " << dreg(in.rm, xreg);
            } else {
                o << kDp2Names[in.aux % 6] << ' ' << rd << ", " << rn << ", " << rm;
            }
            break;
        case Op::DataProc1Src:
            o << kDp1Names[in.aux % 6] << ' ' << rd << ", " << rn;
            break;
        case Op::MulDiv: {
            const bool isMul = (in.rt2 == 31);
            if (in.opc == 0)
                o << (isMul ? "mul " : "madd ") << rd << ", " << rn << ", " << rm;
            else
                o << (isMul ? "mneg " : "msub ") << rd << ", " << rn << ", " << rm;
            if (!isMul) o << ", " << dreg(in.rt2, in.is64);
            break;
        }
        case Op::MulWide: {
            static const char* kNames[8] = {
                "smull", "umull", "smaddl", "umaddl",
                "smsubl", "umsubl", "smnegl", "umnegl",
            };
            o << kNames[in.opc & 7] << ' ' << rd << ", "
              << dreg(in.rn, false) << ", " << dreg(in.rm, false);
            if (in.rt2 != 31) o << ", " << dreg(in.rt2, true);
            break;
        }
        case Op::MulHi:
            o << (in.invert ? "umulh " : "smulh ") << rd << ", "
              << rn << ", " << rm;
            break;
        case Op::FpCvt: {
            const bool isD = in.invert;
            const std::string frd = freg(in.rd, isD);
            const std::string frn = freg(in.rn, isD);
            const std::string wrd = dreg(in.rd, in.is64);
            const std::string wrn = dreg(in.rn, in.is64);
            if (in.opc == 6 || in.opc == 7) {
                // fmov general: opc6 = FP->GP, opc7 = GP->FP.
                if (in.opc == 6)
                    o << "fmov " << wrd << ", " << frn;
                else
                    o << "fmov " << frd << ", " << wrn;
                break;
            }
            // Numeric conversions: opc 0/1 = fcvtn/p/m/z s/u (FP->int),
            // 2/3 = scvtf/ucvtf (int->FP), 4/5 = fcvtas/fcvtau (FP->int).
            static const char kRm[4] = {'n', 'p', 'm', 'z'};
            const uint32_t opc = in.opc;
            const bool toFp = (opc == 2 || opc == 3);
            std::string name;
            if (opc <= 1) {
                name = std::string("fcvt") + kRm[in.aux & 3] + (opc ? 'u' : 's');
            } else if (opc <= 3) {
                name = opc == 2 ? "scvtf" : "ucvtf";
            } else {
                name = std::string("fcvtas") ;
                if (opc == 5) name = "fcvtau";
            }
            if (toFp)
                o << name << ' ' << frd << ", " << wrn;
            else
                o << name << ' ' << wrd << ", " << frn;
            // Fixed-point forms carry ", #fbits" (imm2, 1..64).
            if (in.imm2 != 0) o << ", #" << in.imm2;
            break;
        }
        case Op::FpMoveImm:
            o << "fmov " << freg(in.rd, in.invert) << ", #"
              << hex64(static_cast<uint64_t>(in.imm));
            break;
        case Op::FpArith: {
            static const char* kNames[6] = {"fmul", "fdiv", "fadd", "fsub", "fmax", "fmin"};
            const bool isD = in.invert;
            o << kNames[in.opc & 7] << ' ' << freg(in.rd, isD) << ", "
              << freg(in.rn, isD) << ", " << freg(in.rm, isD);
            break;
        }
        case Op::FpUnary: {
            const bool isD = in.invert;
            const std::string frd = freg(in.rd, isD);
            const std::string frn = freg(in.rn, isD);
            if (in.opc == 6) {
                // fjcvtzs wd, dn — dest is a W GPR, source always D.
                o << "fjcvtzs " << dreg(in.rd, false) << ", "
                  << freg(in.rn, true);
                break;
            }
            if (in.opc >= 7 && in.opc <= 17) {
                o << kFpUnNames[in.opc] << ' ' << frd << ", " << frn;
                break;
            }
            switch (in.opc) {
                case 0: o << "fmov " << frd << ", " << frn; break;
                case 1: o << "fneg " << frd << ", " << frn; break;
                case 2: o << "fabs " << frd << ", " << frn; break;
                case 3: o << "fsqrt " << frd << ", " << frn; break;
                case 4: o << "fcvt " << freg(in.rd, false) << ", "
                         << freg(in.rn, true); break;    // d -> s
                case 5: o << "fcvt " << freg(in.rd, true) << ", "
                         << freg(in.rn, false); break;   // s -> d
                case 18: o << "fcvt h" << in.rd << ", s" << in.rn; break;  // s -> h
                case 19: o << "fcvt s" << in.rd << ", h" << in.rn; break;  // h -> s
                default: o << ".word " << std::hex << in.word; break;
            }
            break;
        }
        case Op::FpFma:
            o << kFmaNames[in.aux & 3] << ' ' << freg(in.rd, in.invert) << ", "
              << freg(in.rn, in.invert) << ", " << freg(in.rm, in.invert)
              << ", " << freg(in.rt2, in.invert);
            break;
        case Op::FpCmp: {
            const bool isD = in.invert;
            o << (in.aux ? "fcmpe " : "fcmp ") << freg(in.rn, isD) << ", ";
            if (in.isImm) o << "#0.0";
            else o << freg(in.rm, isD);
            break;
        }
        case Op::FpCondCmp:
            o << (in.aux ? "fccmpe " : "fccmp ") << freg(in.rn, in.invert) << ", "
              << freg(in.rm, in.invert) << ", #" << in.imm << ", "
              << kCondNames[in.cond & 15];
            break;
        case Op::FpCondSel:
            o << "fcsel " << freg(in.rd, in.invert) << ", "
              << freg(in.rn, in.invert) << ", " << freg(in.rm, in.invert)
              << ", " << kCondNames[in.cond & 15];
            break;
        case Op::Mops: {
            static const char* kNames[10] = {
                "?", "cpyp", "cpym", "cpye", "cpyfp", "cpyfm", "cpyfe",
                "setp", "setm", "sete",
            };
            o << kNames[in.aux] << " [" << dreg(in.rd, true) << "]!, ";
            if (in.aux <= 6) {
                o << '[' << dreg(in.rm, true) << "]!, "
                  << dreg(in.rn, true) << '!';
            } else {
                o << dreg(in.rn, true) << "!, " << dreg(in.rm, true);
            }
            break;
        }
        case Op::VecScalar:
            if (in.aux == 1) {
                o << "addp " << freg(in.rd, true) << ", v" << in.rn << ".2d";
            } else {
                o << "cmge " << freg(in.rd, true) << ", "
                  << freg(in.rn, true) << ", #0";
            }
            break;
        case Op::Mte: {
            if (in.aux <= 5) {
                static const char* kNames[6] = {
                    "?", "ldg", "stg", "stzg", "st2g", "stz2g",
                };
                o << kNames[in.aux] << ' '
                  << (in.aux == 1 ? dreg(in.rd, true) : breg(in.rd)) << ", ["
                  << breg(in.rn);
                if (in.mode == 1) {             // post-index
                    o << "], #" << in.imm;
                } else if (in.mode == 3) {      // pre-index
                    o << ", #" << in.imm << "]!";
                } else {                        // signed offset / LDG
                    if (in.imm != 0) o << ", #" << in.imm;
                    o << ']';
                }
            } else if (in.aux == 6) {
                o << "irg " << breg(in.rd) << ", " << breg(in.rn);
                if (in.rm != 31) o << ", " << dreg(in.rm, true);
            } else {
                o << "gmi " << dreg(in.rd, true) << ", " << breg(in.rn)
                  << ", " << dreg(in.rm, true);
            }
            break;
        }
        case Op::Sve: {
            static const char* kElem[4] = {"b", "h", "s", "d"};
            const char* el = kElem[in.size & 3];
            if (in.aux == 5 || in.aux == 6) {
                o << (in.aux == 5 ? "ld1b" : "st1b") << " {z" << in.rd
                  << ".b}, p" << in.rt2 << (in.aux == 5 ? "/z" : "")
                  << ", [" << breg(in.rn);
                if (in.mode == 1) o << ", " << dreg(in.rm, true);
                else if (in.imm != 0) o << ", #" << in.imm << ", mul vl";
                o << ']';
            } else if (in.aux == 7) {
                o << "whilelo p" << in.rd << '.' << el << ", "
                  << dreg(in.rn, in.is64) << ", " << dreg(in.rm, in.is64);
            } else if (in.aux == 8) {
                o << "str za[w" << in.rm << ", " << in.imm << "], ["
                  << breg(in.rn);
                if (in.imm != 0) o << ", #" << in.imm << ", mul vl";
                o << ']';
            } else if (in.aux == 1) {
                o << "cnt" << el << ' ' << dreg(in.rd, true);
            } else if (in.aux == 2) {
                o << "addsvl " << breg(in.rd) << ", " << breg(in.rn)
                  << ", #" << in.imm;
            } else if (in.aux == 3) {
                o << "mov z" << in.rd << '.' << el << ", "
                  << (in.size == 3 ? 'x' : 'w') << in.rn;
            } else {
                o << "ptrue p" << in.rd << '.' << el;
            }
            break;
        }
        case Op::VecThreeSame:
        case Op::VecMisc:
        case Op::VecPermute:
        case Op::VecShiftImm:
        case Op::VecModImm:
        case Op::VecIndexed:
        case Op::VecLdst:
            o << vecDisasm(in);
            break;
        case Op::Exclusive: {
            static const char* kNames[12] = {
                "stxr", "stlxr", "stllr", "stlr",
                "ldxr", "ldaxr", "ldlar", "ldar",
                "stxp", "stlxp", "ldxp", "ldaxp",
            };
            const bool isD = (in.size == 3);
            const char p = isD ? 'x' : 'w';
            const char* suf = in.size == 0 ? "b" : in.size == 1 ? "h" : "";
            const std::string mem = "[" + breg(in.rn) + "]";
            o << kNames[in.aux & 15] << suf;
            if (in.isLoad) {
                o << ' ' << p << in.rd;
                if (in.isPair) o << ", " << p << in.rt2;
                o << ", " << mem;
            } else if (in.aux == 2 || in.aux == 3) {
                // stllr/stlr: no status register.
                o << ' ' << p << in.rd << ", " << mem;
            } else {
                // Status register is always W (32-bit), even for 64-bit data.
                o << " w" << in.rm << ", " << p << in.rd;
                if (in.isPair) o << ", " << p << in.rt2;
                o << ", " << mem;
            }
            break;
        }
        case Op::Cas: {
            static const char* kNames[4] = {"cas", "casl", "casa", "casal"};
            const bool is64 = (in.size == 3);
            const char* suf = in.size == 0 ? "b" : in.size == 1 ? "h" : "";
            o << kNames[in.aux & 3] << suf << ' '
              << dreg(in.rm, !is64 ? false : true) << ", "
              << dreg(in.rd, !is64 ? false : true) << ", [" << breg(in.rn) << "]";
            break;
        }
        case Op::Atomic: {
            static const char* kBase[9] = {
                "ldadd", "ldclr", "ldeor", "ldset", "ldsmax",
                "ldsmin", "ldumax", "ldumin", "swp",
            };
            const bool is64 = (in.size == 3);
            const char* suf = in.size == 0 ? "b" : in.size == 1 ? "h" : "";
            // aux = (A<<1)|R: suffix "" / "l" / "a" / "al".
            const char* ord = (in.aux & 3) == 3 ? "al" :
                              (in.aux & 3) == 1 ? "l" :
                              (in.aux & 3) == 2 ? "a" : "";
            o << kBase[in.opc & 15] << suf << ord << ' '
              << dreg(in.rd, is64) << ", " << dreg(in.rt2, is64)
              << ", [" << breg(in.rn) << "]";
            break;
        }
        case Op::Invalid:
        default:
            o << ".word " << std::hex << in.word;
            break;
    }
    return o.str();
}

}  // namespace arm64
}  // namespace dc
