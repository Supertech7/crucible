#include "dc/interp.hpp"

#include "dc/ir.hpp"

#include <cmath>
#include <cstring>
#include <utility>

namespace dc {
namespace {

constexpr uint32_t SHF_ALLOC = 0x2;
constexpr uint32_t SHF_WRITE = 0x1;
constexpr uint32_t SHT_NOBITS = 8;
constexpr uint32_t STACK_BASE = 0x7ff00000;
constexpr uint32_t STACK_SIZE = 0x10000;

int32_t sextBits(uint32_t v, int bits) {
    return static_cast<int32_t>(v << (32 - bits)) >> (32 - bits);
}

// Zicsr CSR file access. cycle/time/instret read as the low 32 bits of the
// step counter (monotonically increasing within a run); their high halves
// are 0 for any reachable step count. Writes to counter CSRs are ignored.
// sstatus (0x100) is a restricted read/write view of mstatus (0x300): the
// sstatus-visible fields occupy the same bit positions. Route accesses
// through the mstatus slot so csrw sstatus -> sret sees the right bits.
constexpr uint32_t kSstatusMask =
    (1u << 1) | (1u << 5) | (1u << 8) |      // SIE, SPIE, SPP
    (3u << 13) | (3u << 15) |                // FS, XS
    (1u << 18) | (1u << 19);                 // SUM, MXR
// (SD, bit 31, is read-only — derived from FS/XS — so it stays unmasked.)

uint32_t csrRead(const Sim& s, uint32_t csr) {
    if (csr == 0x100) return s.csr[0x300] & kSstatusMask;
    // cycle/time/instret (user) and mcycle/minstret (machine) all read as
    // the low 32 bits of the step counter; their high halves are 0 for any
    // reachable step count. Writes to counter CSRs are ignored.
    if (csr == 0xc00 || csr == 0xc01 || csr == 0xc02 ||
        csr == 0xb00 || csr == 0xb02)
        return static_cast<uint32_t>(s.steps);
    if (csr == 0xc80 || csr == 0xc81 || csr == 0xc82 ||
        csr == 0xb80 || csr == 0xb82)
        return 0;
    return s.csr[csr];
}
void csrWrite(Sim& s, uint32_t csr, uint32_t v) {
    if (csr == 0x100) {
        s.csr[0x300] = (s.csr[0x300] & ~kSstatusMask) | (v & kSstatusMask);
        return;
    }
    if ((csr >= 0xc00 && csr <= 0xc02) || (csr >= 0xc80 && csr <= 0xc82) ||
        csr == 0xb00 || csr == 0xb02 || csr == 0xb80 || csr == 0xb82)
        return;
    s.csr[csr] = v;
}

// ---------------------------------------------------------------------------
// RV32F/RV32D support. The FP register file stores raw IEEE bit patterns in
// Sim::fregs (low 32 bits for .s, all 64 for .d). Arithmetic uses the shared
// dc::fp semantics so the emulator and the IR constant folder agree.
//
// FLEN=64 NaN boxing (spec D-ext "NaN Boxing of Narrower Values"): every
// write of a 32-bit value to an f register sets the upper 32 bits to all
// 1s. .s readers consume only the low 32 bits so boxing is invisible to
// them; .d readers see the boxed pattern (a boxed 1.0f reads as a negative
// quiet NaN), matching hardware.
// ---------------------------------------------------------------------------

uint64_t boxF(uint64_t bits, uint32_t w) {
    return w == 4 ? (bits | 0xFFFFFFFF00000000ull) : bits;
}

// Mirror of the decoder's OP-FP table (kept independent of riscv.cpp).
// funct3 is rm (0-4 static, 7 dynamic; 5-6 reserved) for arith/fsqrt/fcvt.
bool fpRmOk(uint32_t funct3) { return funct3 <= 4 || funct3 == 7; }

int fpArithSel(uint32_t funct7, uint32_t funct3, uint32_t rs2) {
    const uint32_t f5 = funct7 >> 2;
    const uint32_t fmt = funct7 & 3;
    if (fmt > 1) return -1;
    switch (f5) {
        case 0x00: case 0x01: case 0x02: case 0x03:
            return fpRmOk(funct3) ? static_cast<int>(f5) : -1;
        case 0x0b: return (rs2 == 0 && fpRmOk(funct3)) ? 4 : -1;
        case 0x04: return funct3 <= 2 ? 5 : -1;
        case 0x05: return funct3 <= 1 ? 6 : -1;
        case 0x14: return funct3 <= 2 ? 7 : -1;
        case 0x18: return (fpRmOk(funct3) && rs2 <= 1) ? 8 : -1;
        case 0x1a: return (fpRmOk(funct3) && rs2 <= 1) ? 9 : -1;
        case 0x08:
            return (fpRmOk(funct3) &&
                    ((fmt == 0 && rs2 == 1) || (fmt == 1 && rs2 == 0))) ? 10 : -1;
        case 0x1c:
            if (rs2 != 0) return -1;
            if (funct3 == 0) return fmt == 0 ? 11 : -1;
            if (funct3 == 1) return 11;
            return -1;
        case 0x1e:
            return (rs2 == 0 && funct3 == 0 && fmt == 0) ? 12 : -1;
        default: return -1;
    }
}

// 64-bit value from two 32-bit little-endian memory reads.
bool read64(MemAccess& mem, uint32_t addr, uint64_t& out) {
    // A double access needs 8 bytes: addr+7 must not wrap past 4 GiB, or
    // the second half would silently read/write near address 0.
    if (addr > 0xFFFFFFF8u) return false;
    uint32_t lo, hi;
    if (!mem.read(addr, 4, lo)) return false;
    if (!mem.read(addr + 4, 4, hi)) return false;
    out = static_cast<uint64_t>(lo) | (static_cast<uint64_t>(hi) << 32);
    return true;
}
bool write64(MemAccess& mem, uint32_t addr, uint64_t val) {
    if (addr > 0xFFFFFFF8u) return false;
    // MemAccess has no atomic 8-byte write; probe both halves first so a
    // fault on the second cannot leave a partial store committed.
    uint32_t probe;
    if (!mem.read(addr, 4, probe) || !mem.read(addr + 4, 4, probe))
        return false;
    if (!mem.write(addr, 4, static_cast<uint32_t>(val))) return false;
    if (!mem.write(addr + 4, 4, static_cast<uint32_t>(val >> 32))) return false;
    return true;
}

}  // namespace

// Independent RV32C expander (reference side; deliberately written in a
// different style than the decompiler's). Returns false for reserved,
// RV64-only, and floating-point encodings.
bool expandCompressed(uint16_t h, uint32_t& w) {
    const auto mkR = [](uint32_t f7, uint32_t rs2, uint32_t rs1, uint32_t f3, uint32_t rd, uint32_t op) {
        return (f7 << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | op;
    };
    const auto mkI = [](int32_t imm, uint32_t rs1, uint32_t f3, uint32_t rd, uint32_t op) {
        return (static_cast<uint32_t>(imm & 0xfff) << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | op;
    };
    const auto mkS = [](int32_t imm, uint32_t rs2, uint32_t rs1, uint32_t f3) {
        const uint32_t u = imm & 0xfff;
        return ((u >> 5) << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) | ((u & 31) << 7) | 0x23;
    };
    const auto mkB = [](int32_t imm, uint32_t rs2, uint32_t rs1, uint32_t f3) {
        const uint32_t u = imm & 0x1fff;
        return (((u >> 12) & 1) << 31) | (((u >> 5) & 63) << 25) | (rs2 << 20) | (rs1 << 15) |
               (f3 << 12) | (((u >> 1) & 15) << 8) | (((u >> 11) & 1) << 7) | 0x63;
    };
    const auto mkJ = [](int32_t imm, uint32_t rd) {
        const uint32_t u = imm & 0x1fffff;
        return (((u >> 20) & 1) << 31) | (((u >> 1) & 0x3ff) << 21) | (((u >> 11) & 1) << 20) |
               (((u >> 12) & 0xff) << 12) | (rd << 7) | 0x6f;
    };
    const auto jImm = [&]() -> int32_t {
        return sextBits((((h >> 12) & 1) << 11) | (((h >> 11) & 1) << 4) | (((h >> 9) & 3) << 8) |
                    (((h >> 8) & 1) << 10) | (((h >> 7) & 1) << 6) | (((h >> 6) & 1) << 7) |
                    (((h >> 3) & 7) << 1) | (((h >> 2) & 1) << 5), 12);
    };
    const uint32_t q = h & 3, f3 = (h >> 13) & 7;
    const uint32_t rdFull = (h >> 7) & 31, rs2Full = (h >> 2) & 31;
    const uint32_t rp = 8 + ((h >> 2) & 7);
    const uint32_t r1p = 8 + ((h >> 7) & 7);
    if (q == 0) {
        const uint32_t imm = (((h >> 10) & 7) << 3) | (((h >> 6) & 1) << 2) | (((h >> 5) & 1) << 6);
        switch (f3) {
            case 0: {
                const uint32_t u = (((h >> 11) & 3) << 4) | (((h >> 7) & 15) << 6) |
                                   (((h >> 6) & 1) << 2) | (((h >> 5) & 1) << 3);
                if (u == 0) return false;
                w = mkI(static_cast<int32_t>(u), 2, 0, rp, 0x13);
                return true;
            }
            case 2: w = mkI(static_cast<int32_t>(imm), r1p, 2, rp, 0x03); return true;
            case 6: w = mkS(static_cast<int32_t>(imm), rp, r1p, 2); return true;
            default: return false;
        }
    }
    if (q == 1) {
        switch (f3) {
            case 0:
                w = mkI(sextBits((((h >> 12) & 1) << 5) | ((h >> 2) & 31), 6), rdFull, 0, rdFull, 0x13);
                return true;
            case 1: w = mkJ(jImm(), 1); return true;
            case 2:
                w = mkI(sextBits((((h >> 12) & 1) << 5) | ((h >> 2) & 31), 6), 0, 0, rdFull, 0x13);
                return true;
            case 3: {
                if (rdFull == 2) {
                    const uint32_t v = (((h >> 12) & 1) << 9) | (((h >> 6) & 1) << 4) |
                                       (((h >> 5) & 1) << 6) | (((h >> 3) & 3) << 7) | (((h >> 2) & 1) << 5);
                    const int32_t imm = sextBits(v, 10);
                    if (imm == 0) return false;
                    w = mkI(imm, 2, 0, 2, 0x13);
                    return true;
                }
                const int32_t imm = sextBits((((h >> 12) & 1) << 5) | (((h >> 6) & 1) << 4) |
                                         (((h >> 5) & 1) << 3) | (((h >> 3) & 3) << 1) | ((h >> 2) & 1), 6);
                // c.lui nzimm==0 is reserved (ratified C spec); only
                // rd=x0 with nonzero imm is a HINT.
                if (imm == 0) return false;
                w = (static_cast<uint32_t>(imm) << 12) | (rdFull << 7) | 0x37;
                return true;
            }
            case 4: {
                const uint32_t sub = (h >> 10) & 3;
                const uint32_t sh = (((h >> 12) & 1) << 5) | ((h >> 2) & 31);
                if (sub == 0) {
                    if (h & 0x1000) return false;
                    w = mkI(static_cast<int32_t>(sh), r1p, 5, r1p, 0x13);
                    return true;
                }
                if (sub == 1) {
                    if (h & 0x1000) return false;
                    w = mkI(static_cast<int32_t>(0x400 | sh), r1p, 5, r1p, 0x13);
                    return true;
                }
                if (sub == 2) {
                    w = mkI(sextBits((((h >> 12) & 1) << 5) | ((h >> 2) & 31), 6), r1p, 7, r1p, 0x13);
                    return true;
                }
                if (h & 0x1000) return false;
                switch ((h >> 5) & 3) {
                    case 0: w = mkR(0x20, rp, r1p, 0, r1p, 0x33); return true;
                    case 1: w = mkR(0, rp, r1p, 4, r1p, 0x33); return true;
                    case 2: w = mkR(0, rp, r1p, 6, r1p, 0x33); return true;
                    default: w = mkR(0, rp, r1p, 7, r1p, 0x33); return true;
                }
            }
            case 5: w = mkJ(jImm(), 0); return true;
            case 6:
            case 7: {
                const int32_t imm = sextBits((((h >> 12) & 1) << 8) | (((h >> 10) & 3) << 3) |
                                         (((h >> 5) & 3) << 6) | (((h >> 3) & 3) << 1) |
                                         (((h >> 2) & 1) << 5), 9);
                w = mkB(imm, 0, r1p, f3 == 6 ? 0 : 1);
                return true;
            }
        }
    }
    if (q == 2) {
        switch (f3) {
            case 0:
                if (h & 0x1000) return false;
                w = mkI(static_cast<int32_t>((h >> 2) & 31), rdFull, 1, rdFull, 0x13);
                return true;
            case 2: {
                if (rdFull == 0) return false;
                const uint32_t imm = (((h >> 12) & 1) << 5) | (((h >> 4) & 7) << 2) | (((h >> 2) & 3) << 6);
                w = mkI(static_cast<int32_t>(imm), 2, 2, rdFull, 0x03);
                return true;
            }
            case 4: {
                if (!(h & 0x1000)) {
                    if (rs2Full == 0) {
                        if (rdFull == 0) return false;
                        w = mkI(0, rdFull, 0, 0, 0x67);
                        return true;
                    }
                    if (rdFull == 0) return false;  // c.mv rd=x0 reserved
                    w = mkR(0, rs2Full, 0, 0, rdFull, 0x33);
                    return true;
                }
                if (rdFull == 0 && rs2Full == 0) { w = 0x00100073; return true; }
                if (rs2Full == 0) { w = mkI(0, rdFull, 0, 1, 0x67); return true; }
                if (rdFull == 0) return false;  // c.add rd=x0 reserved
                w = mkR(0, rs2Full, rdFull, 0, rdFull, 0x33);
                return true;
            }
            case 6: {
                const uint32_t imm = (((h >> 9) & 15) << 2) | (((h >> 7) & 3) << 6);
                w = mkS(static_cast<int32_t>(imm), rs2Full, 2, 2);
                return true;
            }
            default: return false;
        }
    }
    return false;
}

// One instruction. Returns 0 = continue, 1 = halted at the sentinel,
// -1 = fault, -2 = step budget exceeded.
int stepInsn(Sim& s, MemAccess& mem, uint64_t stepBudget, InsnInfo* info) {
    if (info) *info = InsnInfo{};
    if (s.pc == kEmuHalt) return 1;
    if (s.pc & 1) return -1;  // RV32C requires halfword-aligned fetch
    if (++s.steps > stepBudget) return -2;
    uint32_t hw;
    if (!mem.read(s.pc, 2, hw)) return -1;
    uint32_t w;
    uint32_t len;
    if ((hw & 3) == 3) {
        if (!mem.read(s.pc, 4, w)) return -1;
        len = 4;
        // Note: no pc&3 alignment fault — the emulator is deliberately
        // permissive (it also byte-composes unaligned data accesses), and
        // the test fixture packs functions at 2-mod-4 addresses.
    } else {
        if (!expandCompressed(static_cast<uint16_t>(hw), w)) return -1;
        len = 2;
    }

    const uint32_t op = w & 0x7f;
    const uint32_t rd = (w >> 7) & 31, f3 = (w >> 12) & 7, rs1 = (w >> 15) & 31,
                   rs2 = (w >> 20) & 31, f7 = (w >> 25) & 127;
    const int32_t immI = static_cast<int32_t>(w) >> 20;
    const int32_t immS = ((static_cast<int32_t>(w) >> 20) & ~31) | static_cast<int32_t>((w >> 7) & 31);
    const int32_t immB = ((static_cast<int32_t>(w) >> 19) & ~0xfff) |
                         static_cast<int32_t>(((w >> 7) & 1) << 11) |
                         static_cast<int32_t>(((w >> 25) & 0x3f) << 5) |
                         static_cast<int32_t>(((w >> 8) & 0xf) << 1);
    const int32_t immU = static_cast<int32_t>(w & 0xfffff000u);
    const int32_t immJ = ((static_cast<int32_t>(w) >> 11) & ~0xfffff) |
                         static_cast<int32_t>(((w >> 12) & 0xff) << 12) |
                         static_cast<int32_t>(((w >> 20) & 1) << 11) |
                         static_cast<int32_t>(((w >> 21) & 0x3ff) << 1);

    if (info) {
        info->len = len;
        // A "call" pushes a return address: jal/jalr with rd != x0.
        // jal x0 and jalr x0,* are jumps/returns (the jalr x0, 0(rs1)
        // idiom is `ret`), so stepOver treats them as single steps.
        info->isCall = (op == 0x6f || (op == 0x67 && f3 == 0)) && rd != 0;
        info->isRet = op == 0x67 && f3 == 0 && rd == 0 && immI == 0 && rs1 != 0;
    }

    uint32_t* R = s.regs;
    const uint32_t a = R[rs1], b = R[rs2];
    // RV32 wrap: pc arithmetic was uint32_t; s.pc stays < 2^32, so the
    // u32 truncation of s.pc plus u32 wrap reproduces it exactly.
    Addr next = static_cast<uint32_t>(s.pc) + len;

    switch (op) {
        case 0x37: R[rd] = static_cast<uint32_t>(immU); break;
        case 0x17: R[rd] = static_cast<uint32_t>(s.pc) + static_cast<uint32_t>(immU); break;
        case 0x6f:
            R[rd] = static_cast<uint32_t>(next);
            next = static_cast<uint32_t>(s.pc) + static_cast<uint32_t>(immJ);
            break;
        case 0x67:
            if (f3 != 0) return -1;
            R[rd] = static_cast<uint32_t>(next);
            next = (a + static_cast<uint32_t>(immI)) & ~1u;
            break;
        case 0x63: {
            bool take = false;
            switch (f3) {
                case 0: take = a == b; break;
                case 1: take = a != b; break;
                case 4: take = static_cast<int32_t>(a) < static_cast<int32_t>(b); break;
                case 5: take = static_cast<int32_t>(a) >= static_cast<int32_t>(b); break;
                case 6: take = a < b; break;
                case 7: take = a >= b; break;
                default: return -1;
            }
            if (take) next = static_cast<uint32_t>(s.pc) + static_cast<uint32_t>(immB);
            break;
        }
        case 0x03: {
            // Reject reserved/RV64-only funct3 values (3, 6=lwu, 7) the same
            // way decodeInsn does — the emulator must not execute encodings
            // the decompiler treats as undecodable.
            if (f3 != 0 && f3 != 1 && f3 != 2 && f3 != 4 && f3 != 5) return -1;
            const uint32_t size = (f3 & 3) == 0 ? 1 : (f3 & 3) == 1 ? 2 : 4;
            uint32_t v;
            if (!mem.read(a + static_cast<uint32_t>(immI), size, v)) return -1;
            if (!(f3 & 4) && size < 4 && (v & (1u << (size * 8 - 1)))) {
                v |= ~0u << (size * 8);
            }
            R[rd] = v;
            break;
        }
        case 0x23: {
            const uint32_t size = f3 == 0 ? 1 : f3 == 1 ? 2 : f3 == 2 ? 4 : 0;
            const uint32_t addr2 = a + static_cast<uint32_t>(immS);
            if (size == 0 || !mem.write(addr2, size, b)) return -1;
            // Any store whose byte range intersects the reserved word
            // [reservationAddr, reservationAddr+4) invalidates it —
            // including stores that begin inside the word or overlap only
            // its tail (interval intersection, not base-byte coverage).
            if (s.reservationAddr != Sim::kNoReservation &&
                static_cast<uint64_t>(addr2) < s.reservationAddr + 4 &&
                static_cast<uint64_t>(addr2) + size > s.reservationAddr)
                s.reservationAddr = Sim::kNoReservation;
            break;
        }
        case 0x2f: {
            // RV32A atomics (Zaamo/Zalrsc). funct3 == 2 selects .w; .d
            // (funct3 == 3) and other widths are RV64-only/reserved on RV32.
            // funct5 = funct7 >> 2 picks the operation; the aq/rl ordering
            // bits have no single-hart effect and are ignored.
            if (f3 != 2) return -1;
            const uint32_t f5 = f7 >> 2;
            const uint32_t addr2 = a;  // rs1 holds the address (no immediate)
            if (f5 == 0x02) {  // lr.w: rd = *addr, record the reservation.
                if (rs2 != 0) return -1;  // rs2 field is reserved-zero
                uint32_t v;
                if (!mem.read(addr2, 4, v)) return -1;
                R[rd] = v;
                s.reservationAddr = addr2;
                break;
            }
            if (f5 == 0x03) {  // sc.w: conditional store, rd = 0 on success.
                // Spec: SC invalidates the reservation regardless of outcome.
                const bool had = s.reservationAddr == addr2;
                s.reservationAddr = Sim::kNoReservation;
                if (had) {
                    if (!mem.write(addr2, 4, b)) return -1;
                    R[rd] = 0;
                } else {
                    R[rd] = 1;
                }
                break;
            }
            uint32_t old;
            if (!mem.read(addr2, 4, old)) return -1;
            const int32_t so = static_cast<int32_t>(old);
            const int32_t sb = static_cast<int32_t>(b);
            uint32_t nw;
            switch (f5) {
                case 0x00: nw = old + b; break;                 // amoadd
                case 0x01: nw = b; break;                       // amoswap
                case 0x04: nw = old ^ b; break;                 // amoxor
                case 0x0c: nw = old & b; break;                 // amoand
                case 0x08: nw = old | b; break;                 // amoor
                case 0x10: nw = so < sb ? old : b; break;       // amomin
                case 0x14: nw = so < sb ? b : old; break;       // amomax
                case 0x18: nw = old < b ? old : b; break;       // amominu
                case 0x1c: nw = old < b ? b : old; break;       // amomaxu
                default: return -1;
            }
            if (!mem.write(addr2, 4, nw)) return -1;
            // The AMO's write invalidates any reservation whose word it
            // intersects (same interval test as plain stores).
            if (s.reservationAddr != Sim::kNoReservation &&
                static_cast<uint64_t>(addr2) < s.reservationAddr + 4 &&
                static_cast<uint64_t>(addr2) + 4 > s.reservationAddr)
                s.reservationAddr = Sim::kNoReservation;
            R[rd] = old;
            break;
        }
        case 0x13: {
            // Zbb/Zbs immediate and unary bitmanip encodings: funct7 plus
            // the low 5 immediate bits select the operation.
            const uint32_t imm12 = (w >> 20) & 0xfffu;
            const uint32_t sub = imm12 & 0x1fu;
            switch (f3) {
                case 0: R[rd] = a + static_cast<uint32_t>(immI); break;
                case 2: R[rd] = static_cast<int32_t>(a) < immI ? 1 : 0; break;
                case 3: R[rd] = a < static_cast<uint32_t>(immI) ? 1 : 0; break;
                case 4: R[rd] = a ^ static_cast<uint32_t>(immI); break;
                case 6: R[rd] = a | static_cast<uint32_t>(immI); break;
                case 7: R[rd] = a & static_cast<uint32_t>(immI); break;
                case 1:
                    if (f7 == 0) {
                        R[rd] = a << (immI & 31);
                    } else if (f7 == 0x30) {
                        // Zbb unary ops (clz/ctz of 0 yield XLEN = 32).
                        switch (sub) {
                            case 0: {
                                uint32_t n = 0;
                                for (int i = 31; i >= 0 && !((a >> i) & 1u); --i) ++n;
                                R[rd] = n;
                                break;
                            }
                            case 1: {
                                uint32_t n = 0;
                                for (int i = 0; i < 32 && !((a >> i) & 1u); ++i) ++n;
                                R[rd] = n;
                                break;
                            }
                            case 2: {
                                uint32_t n = 0;
                                for (uint32_t t = a; t; t >>= 1) n += t & 1u;
                                R[rd] = n;
                                break;
                            }
                            case 4: R[rd] = static_cast<uint32_t>(sextBits(a, 8)); break;
                            case 5: R[rd] = static_cast<uint32_t>(sextBits(a, 16)); break;
                            default: return -1;
                        }
                    } else if (f7 == 0x24) {
                        R[rd] = a & ~(1u << (sub & 31));  // bclri
                    } else if (f7 == 0x34) {
                        R[rd] = a ^ (1u << (sub & 31));   // binvi
                    } else if (f7 == 0x14) {
                        R[rd] = a | (1u << (sub & 31));   // bseti
                    } else if (imm12 == 0x08f) {
                        // zip (Zbkb, RV32 only): rd[2i] = rs1[i],
                        // rd[2i+1] = rs1[i+16]. Spread each 16-bit half
                        // into even bit positions, shift the high half
                        // left by one into the odd positions.
                        auto spread = [](uint32_t v) {
                            v = (v | (v << 8)) & 0x00ff00ffu;
                            v = (v | (v << 4)) & 0x0f0f0f0fu;
                            v = (v | (v << 2)) & 0x33333333u;
                            return (v | (v << 1)) & 0x55555555u;
                        };
                        R[rd] = spread(a & 0xffffu) |
                                (spread((a >> 16) & 0xffffu) << 1);
                    } else {
                        return -1;
                    }
                    break;
                case 5:
                    if (f7 == 0) {
                        R[rd] = a >> (immI & 31);
                    } else if (f7 == 0x20) {
                        R[rd] = static_cast<uint32_t>(static_cast<int32_t>(a) >> (immI & 31));
                    } else if (f7 == 0x30) {
                        // rori: rotate right by shamt; shamt 0 is identity.
                        const uint32_t k = immI & 31;
                        R[rd] = k == 0 ? a : (a >> k) | (a << (32 - k));
                    } else if (f7 == 0x24) {
                        R[rd] = (a >> (sub & 31)) & 1u;   // bexti
                    } else if (imm12 == 0x287) {
                        // orc.b: per-byte nonzero -> 0xFF mask (SWAR).
                        const uint32_t nib =
                            (a & 0x0f0f0f0fu) | ((a >> 4) & 0x0f0f0f0fu);
                        const uint32_t p = nib | (nib >> 1);
                        const uint32_t q = p | (p >> 2);
                        R[rd] = (q & 0x01010101u) * 0xffu;
                    } else if (imm12 == 0x698) {
                        // rev8: reverse byte order.
                        R[rd] = ((a & 0xffu) << 24) | ((a & 0xff00u) << 8) |
                                ((a >> 8) & 0xff00u) | ((a >> 24) & 0xffu);
                    } else if (imm12 == 0x687) {
                        // brev8 (Zbkb): reverse the bits inside each byte.
                        uint32_t t = ((a & 0x55555555u) << 1) |
                                     ((a >> 1) & 0x55555555u);
                        t = ((t & 0x33333333u) << 2) | ((t >> 2) & 0x33333333u);
                        R[rd] = ((t & 0x0f0f0f0fu) << 4) |
                               ((t >> 4) & 0x0f0f0f0fu);
                    } else if (imm12 == 0x08f) {
                        // unzip (Zbkb, RV32 only): rd[i] = rs1[2i],
                        // rd[i+16] = rs1[2i+1]. Gather even/odd bit pairs
                        // into the low/high halves (part1by2).
                        auto compress = [](uint32_t v) {
                            v = (v | (v >> 1)) & 0x33333333u;
                            v = (v | (v >> 2)) & 0x0f0f0f0fu;
                            v = (v | (v >> 4)) & 0x00ff00ffu;
                            return (v | (v >> 8)) & 0x0000ffffu;
                        };
                        R[rd] = compress(a & 0x55555555u) |
                                (compress((a >> 1) & 0x55555555u) << 16);
                    } else {
                        return -1;
                    }
                    break;
                default: return -1;
            }
            break;
        }
        case 0x1b:
            // OP-IMM-32 (RV64 space): only slli.uw is meaningful on RV32 and
            // it is identical to slli (zero-extending a 32-bit value is a
            // no-op). funct6 = 0x02 -> funct7 = 0x04 for a 5-bit shamt.
            if (f3 == 1 && f7 == 0x04) {
                R[rd] = a << (immI & 31);
            } else {
                return -1;
            }
            break;
        case 0x33:
            if (f7 == 0) {
                switch (f3) {
                    case 0: R[rd] = a + b; break;
                    case 1: R[rd] = a << (b & 31); break;
                    case 2: R[rd] = static_cast<int32_t>(a) < static_cast<int32_t>(b) ? 1 : 0; break;
                    case 3: R[rd] = a < b ? 1 : 0; break;
                    case 4: R[rd] = a ^ b; break;
                    case 5: R[rd] = a >> (b & 31); break;
                    case 6: R[rd] = a | b; break;
                    case 7: R[rd] = a & b; break;
                }
            } else if (f7 == 0x20) {
                switch (f3) {
                    case 0: R[rd] = a - b; break;
                    case 4: R[rd] = ~(a ^ b); break;          // xnor
                    case 5: R[rd] = static_cast<uint32_t>(static_cast<int32_t>(a) >> (b & 31)); break;
                    case 6: R[rd] = a | ~b; break;            // orn
                    case 7: R[rd] = a & ~b; break;            // andn
                    default: return -1;
                }
            } else if (f7 == 1) {
                const int64_t sa = static_cast<int32_t>(a), sb = static_cast<int32_t>(b);
                switch (f3) {
                    case 0: R[rd] = static_cast<uint32_t>(static_cast<uint64_t>(a) * b); break;
                    case 1: R[rd] = static_cast<uint32_t>((sa * sb) >> 32); break;
                    case 2: R[rd] = static_cast<uint32_t>((sa * static_cast<int64_t>(b)) >> 32); break;
                    case 3: R[rd] = static_cast<uint32_t>((static_cast<uint64_t>(a) * b) >> 32); break;
                    case 4:
                        R[rd] = b == 0 ? 0xffffffffu
                                : (sa == INT32_MIN && sb == -1) ? a
                                : static_cast<uint32_t>(sa / sb);
                        break;
                    case 5: R[rd] = b == 0 ? 0xffffffffu : a / b; break;
                    case 6:
                        R[rd] = b == 0 ? a
                                : (sa == INT32_MIN && sb == -1) ? 0
                                : static_cast<uint32_t>(sa % sb);
                        break;
                    case 7: R[rd] = b == 0 ? a : a % b; break;
                }
            } else if (f7 == 0x05) {
                // Zbc carry-less multiply (funct3 1-3) shares the row with
                // Zbb min/max (funct3 4-7); funct3 0 is reserved.
                if (f3 >= 1 && f3 <= 3) {
                    // 32x32 -> 64 carry-less (GF(2)) product via shift-xor.
                    uint64_t p = 0;
                    uint64_t x = a, y = b;
                    while (y) {
                        if (y & 1) p ^= x;
                        x <<= 1;
                        y >>= 1;
                    }
                    // clmul = bits [31:0], clmulr = bits [62:31],
                    // clmulh = bits [63:32] of the product.
                    R[rd] = f3 == 1 ? static_cast<uint32_t>(p)
                          : f3 == 2 ? static_cast<uint32_t>(p >> 31)
                                    : static_cast<uint32_t>(p >> 32);
                    break;
                }
                // Zbb min/max.
                switch (f3) {
                    case 4:  // min (signed)
                        R[rd] = static_cast<int32_t>(a) < static_cast<int32_t>(b) ? a : b;
                        break;
                    case 5:  // minu
                        R[rd] = a < b ? a : b;
                        break;
                    case 6:  // max (signed)
                        R[rd] = static_cast<int32_t>(a) < static_cast<int32_t>(b) ? b : a;
                        break;
                    case 7:  // maxu
                        R[rd] = a < b ? b : a;
                        break;
                    default: return -1;
                }
            } else if (f7 == 0x10) {
                // Zba shNadd: rd = rs2 + (rs1 << N).
                switch (f3) {
                    case 2: R[rd] = b + (a << 1); break;
                    case 4: R[rd] = b + (a << 2); break;
                    case 6: R[rd] = b + (a << 3); break;
                    default: return -1;
                }
            } else if (f7 == 0x30) {
                // Zbb rotates; shift amount is rs2 & 31, 0 is identity.
                const uint32_t k = b & 31;
                if (f3 == 1) {
                    R[rd] = k == 0 ? a : (a << k) | (a >> (32 - k));
                } else if (f3 == 5) {
                    R[rd] = k == 0 ? a : (a >> k) | (a << (32 - k));
                } else {
                    return -1;
                }
            } else if (f7 == 0x24) {
                // Zbs bclr/bext: bit index is rs2 & 31.
                const uint32_t k = b & 31;
                if (f3 == 1) {
                    R[rd] = a & ~(1u << k);
                } else if (f3 == 5) {
                    R[rd] = (a >> k) & 1u;
                } else {
                    return -1;
                }
            } else if (f7 == 0x34) {
                if (f3 != 1) return -1;
                R[rd] = a ^ (1u << (b & 31));   // binv
            } else if (f7 == 0x14) {
                if (f3 == 1) {
                    R[rd] = a | (1u << (b & 31));   // bset
                } else if (f3 == 2 || f3 == 4 || f3 == 6) {
                    // Zbkx/Zbp xperm.n/b/h: rs1 is a vector of
                    // XLEN/sz elements of sz bits; each sz-bit index
                    // element of rs2 selects the matching element of
                    // rs1, or 0 when the index is out of range.
                    const int szLog2 = f3 == 2 ? 2 : f3 == 4 ? 3 : 4;
                    const uint32_t sz = 1u << szLog2;
                    const uint32_t mask = (1u << sz) - 1;
                    uint32_t r = 0;
                    for (uint32_t i = 0; i < 32; i += sz) {
                        const uint32_t idx = (b >> i) & mask;
                        const uint32_t pos = idx << szLog2;
                        if (pos < 32)
                            r |= ((a >> pos) & mask) << i;
                    }
                    R[rd] = r;
                } else {
                    return -1;
                }
            } else if (f7 == 0x04) {
                // Zbkb pack/packh (zext.h is pack with rs2 = x0).
                if (f3 == 4) {
                    R[rd] = (a & 0xffffu) | ((b & 0xffffu) << 16);
                } else if (f3 == 7) {
                    R[rd] = (a & 0xffu) | ((b & 0xffu) << 8);
                } else {
                    return -1;
                }
            } else if (f7 == 0x07) {
                // Zicond czero.eqz/czero.nez. rs1 (a) is the value, rs2
                // (b) the condition: eqz writes 0 when b == 0, nez when
                // b != 0; otherwise the value passes through.
                if (f3 == 5) {
                    R[rd] = b == 0 ? 0 : a;
                } else if (f3 == 7) {
                    R[rd] = b != 0 ? 0 : a;
                } else {
                    return -1;
                }
            } else {
                return -1;
            }
            break;
        case 0x3b:
            // OP-32 (RV64 space): Zba .uw forms; on RV32 the zero-extension
            // of a 32-bit register is a no-op, so they match the plain ops.
            // add.uw is funct7=0x04/f3=0; shNadd.uw is funct7=0x10.
            if (f7 == 0x04 && f3 == 0) {
                R[rd] = a + b;  // add.uw
            } else if (f7 == 0x10) {
                switch (f3) {
                    case 2: R[rd] = b + (a << 1); break;   // sh1add.uw
                    case 4: R[rd] = b + (a << 2); break;   // sh2add.uw
                    case 6: R[rd] = b + (a << 3); break;   // sh3add.uw
                    default: return -1;
                }
            } else {
                return -1;
            }
            break;
        case 0x07: {  // FLW/FLD: FP loads into the FP register file.
            if (f3 != 2 && f3 != 3) return -1;
            const uint32_t width = f3 == 2 ? 4 : 8;
            const uint32_t addr2 = a + static_cast<uint32_t>(immI);
            uint64_t bits = 0;
            if (width == 4) {
                uint32_t v;
                if (!mem.read(addr2, 4, v)) return -1;
                bits = v;
            } else if (!read64(mem, addr2, bits)) {
                return -1;
            }
            s.fregs[rd] = boxF(bits, width);
            break;
        }
        case 0x27: {  // FSW/FSD: FP stores from the FP register file.
            if (f3 != 2 && f3 != 3) return -1;
            const uint32_t addr2 = a + static_cast<uint32_t>(immS);
            const uint32_t fpsize = f3 == 2 ? 4 : 8;
            if (f3 == 2) {
                if (!mem.write(addr2, 4, static_cast<uint32_t>(s.fregs[rs2])))
                    return -1;
            } else if (!write64(mem, addr2, s.fregs[rs2])) {
                return -1;
            }
            if (s.reservationAddr != Sim::kNoReservation &&
                static_cast<uint64_t>(addr2) < s.reservationAddr + 4 &&
                static_cast<uint64_t>(addr2) + fpsize > s.reservationAddr)
                s.reservationAddr = Sim::kNoReservation;
            break;
        }
        case 0x43: case 0x47: case 0x4b: case 0x4f: {
            // R4 fused multiply-add: fmadd/fmsub/fnmsub/fnmadd.
            // funct3 is the rounding mode: 0-4 static, 7 = dynamic (frm);
            // 5-6 reserved. Only RNE is modeled — non-default modes still
            // execute with RNE semantics (documented limitation).
            const uint32_t fmt = f7 & 3;
            if (fmt > 1 || f3 == 5 || f3 == 6) return -1;
            const uint32_t fw = fmt == 0 ? 4 : 8;
            const uint32_t variant = (op - 0x43) / 4;
            const uint32_t rs3 = f7 >> 2;
            s.fregs[rd] = boxF(fp::fmaBits(variant, fw, s.fregs[rs1],
                                          s.fregs[rs2], s.fregs[rs3]), fw);
            break;
        }
        case 0x53: {  // OP-FP
            const int sel = fpArithSel(f7, f3, rs2);
            if (sel < 0) return -1;
            const uint32_t fmt = f7 & 1;
            const uint32_t fw = fmt == 0 ? 4 : 8;
            const uint64_t fa = s.fregs[rs1], fb = s.fregs[rs2];
            switch (sel) {
                case 0: case 1: case 2: case 3: {
                    const double x = fp::bitsToDouble(fa, fw);
                    const double y = fp::bitsToDouble(fb, fw);
                    double r;
                    if (fw == 4) {
                        const float fx = static_cast<float>(x);
                        const float fy = static_cast<float>(y);
                        const float fr = sel == 0 ? fx + fy
                                            : sel == 1 ? fx - fy
                                            : sel == 2 ? fx * fy : fx / fy;
                        r = fr;
                    } else {
                        r = sel == 0 ? x + y : sel == 1 ? x - y
                          : sel == 2 ? x * y : x / y;
                    }
                    s.fregs[rd] = boxF(std::isnan(r) ? fp::canonicalNan(fw)
                                                    : fp::doubleToBits(r, fw), fw);
                    break;
                }
                case 4:
                    s.fregs[rd] = boxF(fp::sqrtBits(fa, fw), fw);
                    break;
                case 5: {
                    // fsgnj/fsgnjn/fsgnjx: sign injection on raw bits.
                    const uint64_t signMask = fw == 4 ? 0x80000000ull
                                                      : 0x8000000000000000ull;
                    const uint64_t mask = fw == 4 ? 0xffffffffull : ~0ull;
                    const uint64_t ab = fa & mask, bb = fb & mask;
                    const bool bSign = (bb & signMask) != 0;
                    uint64_t out = ab & ~signMask;
                    if (f3 == 0) { if (bSign) out |= signMask; }
                    else if (f3 == 1) { if (!bSign) out |= signMask; }
                    else if (((ab & signMask) != 0) != bSign) out |= signMask;
                    s.fregs[rd] = boxF(out, fw);
                    break;
                }
                case 6:
                    s.fregs[rd] = boxF(fp::minMaxBits(
                                           fp::bitsToDouble(fa, fw),
                                           fp::bitsToDouble(fb, fw),
                                           f3 == 1, fw), fw);
                    break;
                case 7: {
                    const double x = fp::bitsToDouble(fa, fw);
                    const double y = fp::bitsToDouble(fb, fw);
                    const bool nan = std::isnan(x) || std::isnan(y);
                    // funct3: 000=FLE, 001=FLT, 010=FEQ (spec OP-FP table).
                    R[rd] = (!nan && (f3 == 0 ? x <= y : f3 == 1 ? x < y
                                                             : x == y)) ? 1 : 0;
                    break;
                }
                case 8:  // fcvt float->int (rs2 field: 0=w, 1=wu)
                    R[rd] = static_cast<uint32_t>(
                        fp::cvtToInt(fp::bitsToDouble(fa, fw), rs2 == 1));
                    break;
                case 9: {
                    // fcvt int->float; fmt is the destination precision.
                    const uint32_t dstW = fw;
                    const double d = rs2 == 0
                        ? static_cast<double>(static_cast<int32_t>(R[rs1]))
                        : static_cast<double>(R[rs1]);
                    s.fregs[rd] = boxF(fp::doubleToBits(d, dstW), dstW);
                    break;
                }
                case 10: {
                    // fcvt.s.d / fcvt.d.s: fmt field = destination precision.
                    // fmt=0,rs2=1 -> fcvt.s.d (double->single);
                    // fmt=1,rs2=0 -> fcvt.d.s (single->double).
                    const uint32_t srcW = fmt == 0 ? 8 : 4;
                    const uint32_t dstW = fmt == 0 ? 4 : 8;
                    const double d = fp::bitsToDouble(fa, srcW);
                    s.fregs[rd] = boxF(std::isnan(d) ? fp::canonicalNan(dstW)
                                                    : fp::doubleToBits(d, dstW),
                                       dstW);
                    break;
                }
                case 11:
                    if (f3 == 0) {
                        R[rd] = static_cast<uint32_t>(fa);  // fmv.x.w
                    } else {
                        R[rd] = static_cast<uint32_t>(fp::classBits(fa, fw));
                    }
                    break;
                case 12:  // fmv.w.x: raw int bits -> float reg
                    s.fregs[rd] = boxF(static_cast<uint32_t>(R[rs1]), 4);
                    break;
                default:
                    return -1;
            }
            break;
        }
        case 0x73: {
            // Zicsr CSR access plus the privileged SYSTEM forms (funct3
            // == 0). funct3 4 stays reserved; unrecognized funct12 values
            // keep faulting.
            if (f3 == 0) {
                const bool sysFields = rs1 == 0 && rd == 0;
                // sfence.vma: funct7 == 0x09 (funct12[11:5]), rs1/rs2 are
                // the address/ASID operands. Single-hart model: no TLB.
                if (rd == 0 && f7 == 0x09) break;
                if (!sysFields) return -1;
                switch (immI) {
                    case 0x002: {  // uret (N extension): pc = uepc,
                                   // ustatus.UPIE = ustatus.UIE, UIE = 0,
                                   // UPIE = 1.
                        uint32_t& u = s.csr[0x000];
                        const uint32_t upie = (u >> 4) & 1u;
                        u = (u & ~((1u << 0) | (1u << 4))) | upie |
                            (1u << 4);
                        next = s.csr[0x041];
                        break;
                    }
                    case 0x102: {  // sret: pc = sepc; SIE = SPIE,
                                   // SPIE = 1, SPP = 0 (sstatus fields
                                   // live in mstatus: SIE bit1,
                                   // SPIE bit5, SPP bit8).
                        uint32_t& m = s.csr[0x300];
                        const uint32_t spie = (m >> 5) & 1u;
                        m = (m & ~((1u << 1) | (1u << 5) | (1u << 8))) |
                            (spie << 1) | (1u << 5);
                        next = s.csr[0x141];
                        break;
                    }
                    case 0x105:  // wfi: nop in the single-hart model.
                        break;
                    case 0x302: {  // mret: pc = mepc; MIE = MPIE,
                                   // MPIE = 1, MPP = 0 (U-mode).
                        uint32_t& m = s.csr[0x300];
                        const uint32_t mpiE = (m >> 7) & 1u;
                        m = (m & ~((1u << 3) | (1u << 7) | (3u << 11))) |
                            (mpiE << 3) | (1u << 7);
                        next = s.csr[0x341];
                        break;
                    }
                    case 0x000:  // ecall
                    case 0x001:  // ebreak
                        // The decompiler models these as fall-through
                        // Syscall markers, but the emulator has no OS to
                        // service them — halt distinctly rather than fault
                        // (the run simply cannot cross a syscall boundary).
                        return -3;
                    default:
                        return -1;  // reserved funct12
                }
                break;
            }
            if (f3 == 4) return -1;
            // Note: the emulator executes privileged returns (uret/sret/
            // mret jump to *epc CSRs) while the decompiler lifts them to
            // opaque fall-through Syscall markers — an accepted divergence
            // for user-space functions, which never contain these.
            const uint32_t csr = (w >> 20) & 0xfffu;
            const bool immForm = f3 >= 5;
            const uint32_t old = csrRead(s, csr);
            const uint32_t src = immForm ? rs1 : a;
            uint32_t nw;
            switch (f3) {
                case 1: case 5: nw = src; break;                    // csrrw/i
                case 2: case 6: nw = old | src; break;               // csrrs/i
                default: nw = old & ~src; break;                     // csrrc/i
            }
            R[rd] = old;
            // csrrs/csrrc (and their immediate forms) skip the write when
            // the source is zero; csrrw/i always write.
            const bool skipWrite = (f3 == 2 || f3 == 3 || f3 == 6 || f3 == 7) &&
                                   src == 0;
            if (!skipWrite) csrWrite(s, csr, nw);
            break;
        }
        case 0x0f:
            // FENCE (funct3 == 0; rs1/rd ignored per spec) and FENCE.I
            // (funct3 == 1, every other field zero: 0x0000100F) are both
            // nops for the single-hart model; other funct3 stay reserved.
            if (f3 == 1 && rd == 0 && rs1 == 0 && rs2 == 0 && f7 == 0)
                break;
            // FENCE: funct3==0 with any pred/succ/fm bits; rs1/rd are
            // architecturally ignored (finer-grain fence hints).
            if (f3 != 0) return -1;
            break;
        default: return -1;
    }
    R[0] = 0;
    s.pc = next;
    return 0;
}

dc::Result<Emulator> Emulator::create(const ElfFile& elf) {
    Emulator emu;
    // Aggregate cap in addition to the per-region cap: shnum allows tens of
    // thousands of sections, so per-region limits alone permit huge totals.
    uint64_t totalBytes = 0;
    constexpr uint64_t kMaxTotalBytes = 512ull << 20;
    for (const auto& s : elf.sections()) {
        if (!(s.flags & SHF_ALLOC) || s.size == 0) continue;
        // Cap per-region allocation: a crafted ELF can claim GiB-sized
        // sections and OOM the emulator before any validation runs.
        if (s.size > (64u << 20) || totalBytes + s.size > kMaxTotalBytes) continue;
        totalBytes += s.size;
        Emulator::Region r;
        r.base = s.addr;
        r.writable = (s.flags & SHF_WRITE) != 0;
        r.bytes.assign(s.size, 0);
        if (s.type != SHT_NOBITS) {
            if (auto bytes = elf.view(s.addr, s.size); bytes &&
                bytes->size() == s.size) {
                std::memcpy(r.bytes.data(), bytes->data(), s.size);
            }
        }
        emu.regions_.push_back(std::move(r));
    }
    if (emu.regions_.empty()) {
        return dc::Result<Emulator>::failure("ELF has no allocatable memory regions");
    }
    // Private stack below the halt sentinel.
    Emulator::Region stack;
    stack.base = STACK_BASE;
    stack.bytes.assign(STACK_SIZE, 0);
    emu.regions_.push_back(std::move(stack));
    emu.stackTop_ = STACK_BASE + STACK_SIZE - 16;
    return dc::Result<Emulator>::success(std::move(emu));
}

bool Emulator::read(Addr addr, uint32_t size, uint32_t& out) {
    out = 0;
    if (size == 0 || size > 4) return false;  // shifts by 8*i require i < 4
    // addr + i must not wrap past 2^32 (a 4-byte access at 0xFFFFFFFE would
    // otherwise reach bytes near address 0).
    if (static_cast<uint64_t>(addr) + size > 0x100000000ull) return false;
    for (uint32_t i = 0; i < size; ++i) {
        const Addr a = addr + i;
        bool found = false;
        for (const auto& r : regions_) {
            if (a >= r.base && a < r.base + r.bytes.size()) {
                out |= static_cast<uint32_t>(r.bytes[a - r.base]) << (8 * i);
                found = true;
                break;
            }
        }
        if (!found) return false;
    }
    noteAccess(false, addr, size, out);
    return true;
}

bool Emulator::write(Addr addr, uint32_t size, uint32_t val) {
    if (size == 0 || size > 4) return false;
    if (static_cast<uint64_t>(addr) + size > 0x100000000ull) return false;
    // Validate the whole byte range before committing any of it: a store
    // crossing a region edge must not leave a partial write behind.
    for (uint32_t i = 0; i < size; ++i) {
        const Addr a = addr + i;
        bool found = false;
        for (const auto& r : regions_) {
            if (a >= r.base && a < r.base + r.bytes.size()) {
                found = true;
                break;
            }
        }
        if (!found) return false;
    }
    // When a traced instruction is executing (WritesOnly/Full), capture
    // the pre-store bytes for the trace's undo log. Gated exactly like
    // noteAccess so external writeMem() calls stay silent.
    const bool collectOld =
        inStep_ && traceOn_ && traceMode_ != TraceMode::PcOnly;
    uint32_t oldVal = 0;
    for (uint32_t i = 0; i < size; ++i) {
        const Addr a = addr + i;
        for (auto& r : regions_) {
            if (a >= r.base && a < r.base + r.bytes.size()) {
                if (collectOld)
                    oldVal |= static_cast<uint32_t>(r.bytes[a - r.base])
                              << (8 * i);
                r.bytes[a - r.base] = static_cast<uint8_t>(val >> (8 * i));
                break;
            }
        }
    }
    if (collectOld)
        pendingWrites_.push_back(MemWriteRecord{addr, size, val, oldVal});
    noteAccess(true, addr, size, val);
    return true;
}

// Records one completed in-instruction memory access for the access log
// and watchpoints. sim_.pc still holds the executing instruction's pc
// (stepInsn commits the next pc only after the insn completes), and
// sim_.steps is the 1-based instruction counter.
void Emulator::noteAccess(bool write, Addr addr, uint32_t size,
                          uint32_t value) {
    if (!inStep_) return;
    // Heuristic fetch detection: instruction fetches read at the insn's
    // own pc. A data read at that same address is misclassified — rare
    // and documented on MemAccessEvent::fetch.
    const bool fetch = !write && addr == sim_.pc;
    if (accessLogCap_ != 0) {
        accessLog_.push_back(
            MemAccessEvent{sim_.steps, sim_.pc, write, fetch, addr, size,
                           value});
        while (accessLog_.size() > accessLogCap_)
            accessLog_.pop_front();
    }
    if (watchpoints_.empty() || fetch) return;
    const uint64_t begin = addr;
    const uint64_t end = addr + size;
    for (const auto& wp : watchpoints_) {
        const bool dirMatch =
            write ? wp.kind != WatchKind::Read : wp.kind != WatchKind::Write;
        if (!dirMatch) continue;
        if (begin < wp.addr + wp.size && end > wp.addr) {
            watchHits_.push_back(
                WatchHit{wp.addr, sim_.pc, write, addr, size, value});
            if (watchHits_.size() > kMaxWatchHits)
                watchHits_.pop_front();
        }
    }
}

int Emulator::step(uint64_t stepBudget) {
    // Trace hook: fetch the raw insn bytes up front (inStep_ is still
    // false, so these reads stay out of the access log) and stage the
    // per-step write collection. Full mode keeps up to 4 bytes; the
    // record's insnLen (from lastInsn_) says how many are meaningful.
    const bool wantTrace = traceOn_;
    const Addr pcBefore = sim_.pc;
    uint32_t insnRaw = 0;
    if (wantTrace && traceMode_ == TraceMode::Full) {
        for (uint32_t i = 0; i < 4; ++i) {
            uint32_t b = 0;
            if (!read(pcBefore + i, 1, b)) break;
            insnRaw |= b << (8 * i);
        }
    }
    if (wantTrace && traceMode_ != TraceMode::PcOnly) pendingWrites_.clear();
    inStep_ = true;
    const int rc = stepInsn(sim_, *this, stepBudget, &lastInsn_);
    inStep_ = false;
    // rc == 1 is the pre-execution halt check (no Sim::steps increment,
    // no state change) — recording it would duplicate the previous state.
    if (wantTrace && rc != 1) recordStep(rc, pcBefore, insnRaw);
    return rc;
}

void Emulator::startTrace(TraceMode mode, uint64_t capacity) {
    trace_.clear();
    pendingWrites_.clear();
    traceMode_ = mode;
    traceCap_ = capacity;
    traceOn_ = capacity != 0;
    traceStartStep_ = sim_.steps;
    traceBase_ = sim_;
    csrNow_ = std::make_shared<TraceCsrImage>();
    std::memcpy(csrNow_->v.data(), sim_.csr, sizeof(sim_.csr));
}

void Emulator::clearTrace() {
    traceOn_ = false;
    trace_.clear();
    pendingWrites_.clear();
    csrNow_.reset();
}

void Emulator::recordStep(int rc, Addr pcBefore, uint32_t insnRaw) {
    TraceRecord r;
    r.result = rc;
    r.step = sim_.steps;
    r.pc = pcBefore;
    r.insnLen = lastInsn_.len;
    if (traceMode_ == TraceMode::PcOnly) {
        trace_.push_back(std::move(r));
        while (trace_.size() > traceCap_) trace_.pop_front();
        return;
    }
    if (traceMode_ == TraceMode::Full) r.insn = insnRaw;
    r.writes = std::move(pendingWrites_);
    pendingWrites_.clear();
    std::memcpy(r.regs, sim_.regs, sizeof(r.regs));
    std::memcpy(r.fregs, sim_.fregs, sizeof(r.fregs));
    r.nextPc = sim_.pc;
    r.steps = sim_.steps;
    r.reservationAddr = sim_.reservationAddr;
    // CSR file via copy-on-write: only allocate a new 16 KiB image when a
    // CSR actually changed during this step.
    if (std::memcmp(sim_.csr, csrNow_->v.data(), sizeof(sim_.csr)) != 0) {
        auto img = std::make_shared<TraceCsrImage>();
        std::memcpy(img->v.data(), sim_.csr, sizeof(sim_.csr));
        csrNow_ = std::move(img);
    }
    r.csr = csrNow_;
    trace_.push_back(std::move(r));
    while (trace_.size() > traceCap_) trace_.pop_front();
}

void Emulator::patchMem(Addr addr, uint32_t size, uint32_t val) {
    for (uint32_t i = 0; i < size; ++i) {
        const Addr a = addr + i;
        for (auto& r : regions_) {
            if (a >= r.base && a < r.base + r.bytes.size()) {
                r.bytes[a - r.base] = static_cast<uint8_t>(val >> (8 * i));
                break;
            }
        }
    }
}

bool Emulator::rewind(uint64_t nSteps) {
    if (!traceOn_ || traceMode_ == TraceMode::PcOnly) return false;
    if (nSteps == 0) return true;
    const size_t sz = trace_.size();
    if (nSteps > sz) return false;
    if (nSteps == sz) {
        // Rewind to the trace base is only valid while the ring still
        // holds every record since startTrace — after wraparound the
        // oldest retained record's predecessor state is gone.
        if (trace_.front().step != traceStartStep_ + 1) return false;
        for (auto it = trace_.rbegin(); it != trace_.rend(); ++it)
            for (auto w = it->writes.rbegin(); w != it->writes.rend(); ++w)
                patchMem(w->addr, w->size, w->oldValue);
        sim_ = traceBase_;
        trace_.clear();
        pendingWrites_.clear();
        csrNow_ = std::make_shared<TraceCsrImage>();
        std::memcpy(csrNow_->v.data(), sim_.csr, sizeof(sim_.csr));
        lastInsn_ = InsnInfo{};
        return true;
    }
    const size_t keep = sz - static_cast<size_t>(nSteps);
    // Undo the dropped tail's memory writes, most recent first, so each
    // store sees the byte pattern that preceded it.
    for (size_t i = sz; i-- > keep;) {
        const TraceRecord& rec = trace_[i];
        for (auto w = rec.writes.rbegin(); w != rec.writes.rend(); ++w)
            patchMem(w->addr, w->size, w->oldValue);
    }
    const TraceRecord& tgt = trace_[keep - 1];
    std::memcpy(sim_.regs, tgt.regs, sizeof(sim_.regs));
    std::memcpy(sim_.fregs, tgt.fregs, sizeof(sim_.fregs));
    sim_.pc = tgt.nextPc;
    sim_.steps = tgt.step;
    sim_.reservationAddr = tgt.reservationAddr;
    std::memcpy(sim_.csr, tgt.csr->v.data(), sizeof(sim_.csr));
    csrNow_ = tgt.csr;
    while (trace_.size() > keep) trace_.pop_back();
    pendingWrites_.clear();
    lastInsn_ = InsnInfo{};
    return true;
}

bool Emulator::rewindTo(Addr pc) {
    if (!traceOn_ || traceMode_ == TraceMode::PcOnly) return false;
    const size_t sz = trace_.size();
    // Most recent record executed at `pc`: undoing the sz - j newest
    // records leaves the post-state of record j-1, whose nextPc is
    // exactly record[j].pc (contiguous execution). j == 0 delegates to
    // the rewind-to-base path inside rewind(sz).
    for (size_t j = sz; j-- > 0;) {
        if (trace_[j].pc == pc) return rewind(sz - j);
    }
    // No retained record ran at `pc`; the trace base is the deepest
    // reachable point (rewind(sz) itself enforces the no-wraparound
    // rule and the empty-trace no-op).
    if (pc == traceBase_.pc) return rewind(sz);
    return false;
}

void Emulator::importTrace(std::deque<TraceRecord> records, TraceMode mode,
                           uint64_t capacity, const Sim& baseState) {
    trace_ = std::move(records);
    // Enforce the ring bound the same way recordStep does.
    while (capacity != 0 && trace_.size() > capacity) trace_.pop_front();
    traceMode_ = mode;
    traceCap_ = capacity;
    traceOn_ = capacity != 0;
    traceBase_ = baseState;
    traceStartStep_ = baseState.steps;
    pendingWrites_.clear();
    // csrNow_ must match the live machine's CSR file so the next
    // recordStep's COW comparison starts from the right image: prefer
    // the newest record's image (the trace end state) when present.
    if (!trace_.empty() && trace_.back().csr)
        csrNow_ = trace_.back().csr;
    else {
        csrNow_ = std::make_shared<TraceCsrImage>();
        std::memcpy(csrNow_->v.data(), sim_.csr, sizeof(sim_.csr));
    }
}

int Emulator::stepOver(uint64_t stepBudget) {
    const Addr callPc = sim_.pc;
    const int rc = step(stepBudget);
    if (rc != 0 || !lastInsn_.isCall) return rc;
    // Fall-through address of the call: pc after the call instruction.
    const Addr retAddr = callPc + lastInsn_.len;
    for (;;) {
        if (sim_.pc == retAddr) return 0;
        const int r = step(stepBudget);
        if (r != 0) return r;
    }
}

uint32_t Emulator::csr(uint32_t i) const { return csrRead(sim_, i); }

void Emulator::setCsr(uint32_t i, uint32_t v) { csrWrite(sim_, i, v); }

bool Emulator::readMem(Addr addr, uint32_t size, uint64_t& out) {
    out = 0;
    if (size == 0 || size > 8) return false;
    for (uint32_t i = 0; i < size; ++i) {
        uint32_t b = 0;
        if (!read(addr + i, 1, b)) return false;
        out |= static_cast<uint64_t>(b & 0xffu) << (8 * i);
    }
    return true;
}

bool Emulator::writeMem(Addr addr, uint32_t size, uint64_t val) {
    if (size == 0 || size > 8) return false;
    // Probe every byte first: each must land in a WRITABLE region
    // (SHF_WRITE sections plus the private stack — see Region::
    // writable). The probe keeps a store crossing a region edge or a
    // read-only section from committing a partial write. Emulated
    // stores via write() are deliberately unaffected.
    if (static_cast<uint64_t>(addr) + size > 0x100000000ull) return false;
    for (uint32_t i = 0; i < size; ++i) {
        const Addr a = addr + i;
        bool ok = false;
        for (const auto& r : regions_) {
            if (r.writable && a >= r.base && a < r.base + r.bytes.size()) {
                ok = true;
                break;
            }
        }
        if (!ok) return false;
    }
    for (uint32_t i = 0; i < size; ++i) {
        if (!write(addr + i, 1, static_cast<uint32_t>(val >> (8 * i))))
            return false;
    }
    return true;
}

bool Emulator::addWatchpoint(Addr addr, uint32_t size, WatchKind kind) {
    if (size == 0) return false;
    watchpoints_.push_back(Watchpoint{addr, size, kind});
    return true;
}

void Emulator::reset(Addr entry, const std::vector<uint32_t>& args) {
    std::memset(sim_.regs, 0, sizeof(sim_.regs));
    std::memset(sim_.fregs, 0, sizeof(sim_.fregs));
    std::memset(sim_.csr, 0, sizeof(sim_.csr));
    sim_.regs[2] = static_cast<uint32_t>(stackTop_);
    sim_.regs[1] = kEmuHalt;
    for (size_t i = 0; i < args.size() && i < 8; ++i)
        sim_.regs[10 + i] = args[i];
    sim_.pc = entry;
    sim_.steps = 0;
    sim_.reservationAddr = Sim::kNoReservation;
    accessLog_.clear();
    watchHits_.clear();
    lastInsn_ = InsnInfo{};
    // A reset starts a new execution: old trace records' step numbering
    // and base state no longer apply.
    clearTrace();
}

Emulator::Result Emulator::run(Addr entry,
                               const std::vector<uint32_t>& args,
                               uint64_t stepBudget) {
    Result res;
    reset(entry, args);
    for (;;) {
        const int rc = step(stepBudget);
        if (rc != 0) {
            res.ok = rc == 1;
            res.faulted = rc == -1;  // -2 is step-budget exhaustion, not a fault
            res.syscall = rc == -3;  // ecall/ebreak halt, also not a fault
            res.a0 = sim_.regs[10];
            res.pc = sim_.pc;
            res.steps = sim_.steps;
            return res;
        }
    }
}

}  // namespace dc
