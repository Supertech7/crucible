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
//   * FP/SIMD (the bit26==1 load/store slot and the scalar-FP/SIMD group)
//     is REJECTED with a clean error — v1 is integer-only (the descriptor
//     still declares v0..v31 for ABI completeness).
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

#include <cstdint>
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
// Top-level decode.
// ---------------------------------------------------------------------------
Result<void> decodeInsn(Addr pc, uint32_t word, Insn& out) {
    out = Insn{};
    out.pc = pc;
    out.word = word;
    out.is64 = bit(word, 31) != 0;

    if (bits(word, 28, 26) == 0b100) return decodeDpImm(pc, word, out);
    if (bits(word, 28, 26) == 0b101) return decodeBranchSystem(pc, word, out);
    if (bit(word, 27) && !bit(word, 25)) {
        if (bit(word, 26)) return failFp(pc);   // SIMD load/store slot
        return decodeLoadStore(pc, word, out);
    }
    if (bit(word, 27) && !bit(word, 26) && bit(word, 25))
        return decodeDpReg(pc, word, out);
    if (bit(word, 27) && bit(word, 26) && bit(word, 25)) return failFp(pc);
    // bit28 == 0 non-load/register space: SME/SVE/reserved.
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

    // Load/store pair: bits[29:25] == 10100.
    if (bits(word, 29, 25) == 0b10100) {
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
        } else if (opc == 1 && L) {  // LDPSW: x regs, sxtw data, scale 4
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
        // bit21 == 1: register offset vs atomic/exclusive space.
        if (bits(word, 11, 10) != 0b10)
            return Result<void>::failure(
                "atomic/exclusive load-store not supported at " + hex(pc));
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
                    switch (bits(word, 15, 10)) {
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
                        case 3: out.op = Op::DataProc1Src; out.aux = 3; break;  // rev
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
        // Multiply family: sf 0 0 11011 000 o0 Ra Rm Rn Rd (mul/madd/msub/mneg
        // only; long multiplies and friends rejected).
        if (opc != 0 || bits(word, 23, 21) != 0)
            return unalloc(pc, word, "multiply");
        out.op = Op::MulDiv;
        out.opc = static_cast<uint8_t>(bit(word, 15));  // 0=madd/mul 1=msub/mneg
        out.rt2 = bits(word, 14, 10);                    // Ra addend (31 = mul/mneg)
        return Result<void>::success();
    }

    return unalloc(pc, word, "data-processing register");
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
// CondSelect names by opc.
const char* kCselNames[4] = {"csel", "csinc", "csinv", "csneg"};
// MoveWide names by opc.
const char* kMovwNames[4] = {"movn", "", "movz", "movk"};
// Bitfield names by opc.
const char* kBitfNames[4] = {"sbfm", "bfm", "ubfm", ""};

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
            o << (in.op == Op::Br ? "br " : "blr ") << breg(in.rn);
            break;
        case Op::Ret:
            if (in.rn == 30) o << "ret";
            else o << "ret " << breg(in.rn);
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
            o << kDp2Names[in.aux % 6] << ' ' << rd << ", " << rn << ", " << rm;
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
        case Op::Invalid:
        default:
            o << ".word " << std::hex << in.word;
            break;
    }
    return o.str();
}

}  // namespace arm64
}  // namespace dc
