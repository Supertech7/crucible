// RV64 execution-differential runner (oracle side of rv64_exec_difftest).
//
// tests/rv64_exec_difftest.py generates random RV64IMAC program cases,
// writes them as binary case files, and executes each under TWO engines:
//   (a) Unicorn Engine (QEMU) RV64 — the external semantic oracle, and
//   (b) this runner — an RV64 interpreter built INSIDE this test helper:
//       fetch -> dc::rv64Backend().decode -> liftDecoded -> interpret the
//       raw IR v2 statements/terminator against a 64-bit register file and
//       a flat memory image. This mirrors the Arm64Emu/X64Emu architecture
//       (decode -> lift -> interpret, no passes) without sharing code;
//       libdc has NO shipped RV64 execution engine (src/interp.cpp
//       stepInsn is RV32-only: 32-bit Sim::regs, 4-byte MemAccess), so the
//       interpreter lives here where the difftest can own it.
//
// Only the IR surface the RV64I/M/C/A subset lifter produces is
// implemented: Imm/Reg/Bin/Un/Load/Select/Extract/ZeroExt/SignExt exprs,
// Assign/Store(+atomic .w)/Call/Syscall stmts, and
// Fall/Jump/CondJump/Return/IndirectJump terminators. Anything else
// (Opaque except the sc.w pairing, FP/CSR/Intrinsic nodes, masked
// stores, TailCall) faults — the generator never emits those encodings.
//
// Case file format (all integers little-endian):
//   u32 magic        = 0x52564634 ("RVF4")
//   u32 mem_base     base address of the single flat memory region
//   u32 mem_size     region size in bytes (must be a multiple of 4)
//   u32 code_off     offset inside the region where code bytes are placed
//   u32 code_len     code length in bytes
//   u64 regs[32]     initial GPR file x0..x31 (x0 is forced to 0)
//   u32 step_limit   max instructions to execute
//   u32 mem_seed     deterministic memory-fill seed (see fillWord)
//   u32 exec_size    bytes at the region start that are executable
//                    (instruction fetches beyond it fault, mirroring the
//                    Python side's UC_PROT_READ|WRITE-only mapping)
//   u32 reserved     (0)
//   u8  code[code_len]
// Header size = 292 bytes.
//
// Memory fill (shared with the Python side): the region is filled with
// fmix32(seed + i * 0x9E3779B9) per 32-bit word i (same index-computable
// hash as rv32_exec_difftest.py), then the code bytes are overlaid at
// mem_base + code_off.
//
// Usage: rv64_emu_run <case-file-or-dir> [...]
// A directory argument processes every regular file inside it (sorted by
// name). Output blocks are delimited by "=== <name>" / "END" lines.

#include "dc/arch_backend.hpp"
#include "dc/ir.hpp"

#include <algorithm>
#include <bit>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace {

constexpr uint32_t kMagic = 0x52564634u;  // "RVF4"
constexpr uint32_t kGolden = 0x9E3779B9u;
constexpr uint64_t kHaltAddr = 0x7FFF0000ull;  // ra init; both sides halt
constexpr uint64_t kNoReservation = ~0ull;
// Lifter pseudo-register used to stage atomic/sc.w results (same id as
// rv64_lift.cpp's kCsrTmp).
constexpr uint32_t kCsrTmp = 0x1000;

uint32_t fmix32(uint32_t h) {
    h ^= h >> 16;
    h *= 0x85EBCA6Bu;
    h ^= h >> 13;
    h *= 0xC2B2AE35u;
    h ^= h >> 16;
    return h;
}

uint32_t fillWord(uint32_t seed, uint32_t i) {
    return fmix32(seed + i * kGolden);
}

// 64x64 -> 128 high-word multiplies for RV64M mulh/mulhsu/mulhu.
// MSVC has no __int128; use the intrinsic there and __int128 elsewhere.
#if defined(_MSC_VER)
#include <intrin.h>
uint64_t mulhu64(uint64_t a, uint64_t b) {
    uint64_t hi;
    _umul128(a, b, &hi);
    return hi;
}
uint64_t mulh64(int64_t a, int64_t b) {
    int64_t hi;
    _mul128(a, b, &hi);
    return static_cast<uint64_t>(hi);
}
#else
uint64_t mulhu64(uint64_t a, uint64_t b) {
    const unsigned __int128 p =
        static_cast<unsigned __int128>(a) *
        static_cast<unsigned __int128>(b);
    return static_cast<uint64_t>(p >> 64);
}
uint64_t mulh64(int64_t a, int64_t b) {
    const __int128 p = static_cast<__int128>(a) * static_cast<__int128>(b);
    return static_cast<uint64_t>(p >> 64);
}
#endif

// mulhsu: high word of sext(a) * zext(b) = mulhu(a,b) - (a<0 ? b : 0).
uint64_t mulhsu64(uint64_t a, uint64_t b) {
    return mulhu64(a, b) - (static_cast<int64_t>(a) < 0 ? b : 0);
}

// Flat byte-addressed 64-bit memory: one contiguous region, little-endian
// multi-byte accesses composed byte-by-byte (permissive like the RV32
// FlatMem — unaligned accesses are allowed, matching QEMU's behavior).
struct FlatMem {
    uint64_t base = 0;
    std::vector<uint8_t> bytes;
    // [0, execSize) of the region is executable; instruction fetches
    // (reads starting exactly at fetchPc) into the non-exec tail fail,
    // matching the Unicorn side's UC_PROT_READ|WRITE-only mapping. Data
    // reads/writes are unaffected. fetchPc is refreshed before every
    // instruction fetch.
    uint64_t execSize = 0;
    uint64_t fetchPc = 0;

    bool read(uint64_t addr, uint32_t size, uint64_t& out) const {
        out = 0;
        if (size == 0 || size > 8) return false;
        if (addr < base || addr - base + size > bytes.size()) return false;
        const bool isFetch = addr == fetchPc;
        for (uint32_t i = 0; i < size; ++i) {
            const uint64_t a = addr + i;
            if (a < base || a - base >= bytes.size()) return false;
            if (isFetch && execSize != 0 && a - base >= execSize)
                return false;  // fetch from non-executable memory
            out |= static_cast<uint64_t>(bytes[static_cast<size_t>(a - base)])
                   << (8 * i);
        }
        return true;
    }

    bool write(uint64_t addr, uint32_t size, uint64_t val) {
        if (size == 0 || size > 8) return false;
        if (addr < base || addr - base + size > bytes.size()) return false;
        // Validate the whole range before committing (no partial stores).
        for (uint32_t i = 0; i < size; ++i) {
            const uint64_t a = addr + i;
            if (a < base || a - base >= bytes.size()) return false;
        }
        for (uint32_t i = 0; i < size; ++i) {
            const uint64_t a = addr + i;
            bytes[static_cast<size_t>(a - base)] =
                static_cast<uint8_t>(val >> (8 * i));
        }
        return true;
    }
};

uint64_t fnv1a(const std::vector<uint8_t>& v) {
    uint64_t h = 14695981039346656037ull;
    for (uint8_t b : v) {
        h ^= b;
        h *= 1099511628211ull;
    }
    return h;
}

// ---------------------------------------------------------------------------
// Machine state + lifted-IR interpreter.
// ---------------------------------------------------------------------------
struct Machine {
    uint64_t regs[32] = {};   // x0..x31 (IR reg id == x index)
    uint64_t scratch = 0;     // kCsrTmp staging slot (id 0x1000)
    uint64_t pc = 0;
    uint64_t steps = 0;
    uint64_t reservationAddr = kNoReservation;
    uint32_t reservationWidth = 4;  // cell width of the reserving lr
    int pendingOpaque = -1;   // dst reg of an Assign(Opaque) awaiting its
                              // paired sc.w atomic store (-1 = none)
    bool jumped = false;      // a Call stmt already set pc for this insn
};

struct Interp {
    FlatMem* mem = nullptr;
    Machine* m = nullptr;

    // GPR ids are 0..31; kCsrTmp (0x1000) is the only pseudo-reg the
    // RV64I/M/C/A lifter emits. Anything else (FP ids, CSR temps, SSA)
    // is unsupported -> eval failure -> fault.
    bool readReg(uint32_t id, uint64_t& out) const {
        if (id < 32) {
            out = m->regs[id];
            return true;
        }
        if (id == kCsrTmp) {
            out = m->scratch;
            return true;
        }
        return false;
    }
    bool writeReg(uint32_t id, uint64_t v) {
        if (id < 32) {
            m->regs[id] = v;
            m->regs[0] = 0;
            return true;
        }
        if (id == kCsrTmp) {
            m->scratch = v;
            return true;
        }
        return false;
    }

    static uint64_t maskBits(unsigned bits) {
        if (bits >= 64) return ~0ull;
        return (1ull << bits) - 1;
    }
    static int64_t sext(uint64_t v, unsigned bits) {
        if (bits >= 64) return static_cast<int64_t>(v);
        const uint64_t m = maskBits(bits);
        const uint64_t x = v & m;
        const uint64_t sign = 1ull << (bits - 1);
        return static_cast<int64_t>((x ^ sign) - sign);
    }

    // 64-bit binop semantics (RV64M: no traps).
    static bool evalBin(dc::BinOp op, uint64_t a, uint64_t b, uint64_t& out) {
        switch (op) {
            case dc::BinOp::Add: out = a + b; return true;
            case dc::BinOp::Sub: out = a - b; return true;
            case dc::BinOp::Mul: out = a * b; return true;
            case dc::BinOp::And: out = a & b; return true;
            case dc::BinOp::Or:  out = a | b; return true;
            case dc::BinOp::Xor: out = a ^ b; return true;
            case dc::BinOp::Shl: out = a << (b & 63); return true;
            case dc::BinOp::Shr: out = a >> (b & 63); return true;
            case dc::BinOp::Sar:
                out = static_cast<uint64_t>(
                    static_cast<int64_t>(a) >> (b & 63));
                return true;
            case dc::BinOp::MulH:
                out = mulh64(static_cast<int64_t>(a),
                             static_cast<int64_t>(b));
                return true;
            case dc::BinOp::MulHU:
                out = mulhu64(a, b);
                return true;
            case dc::BinOp::MulHSU:
                out = mulhsu64(a, b);
                return true;
            case dc::BinOp::Div: {
                const int64_t x = static_cast<int64_t>(a);
                const int64_t y = static_cast<int64_t>(b);
                if (y == 0) { out = ~0ull; return true; }
                if (x == INT64_MIN && y == -1) { out = a; return true; }
                out = static_cast<uint64_t>(x / y);
                return true;
            }
            case dc::BinOp::DivU: {
                if (b == 0) { out = ~0ull; return true; }
                out = a / b;
                return true;
            }
            case dc::BinOp::Rem: {
                const int64_t x = static_cast<int64_t>(a);
                const int64_t y = static_cast<int64_t>(b);
                if (y == 0) { out = a; return true; }
                if (x == INT64_MIN && y == -1) { out = 0; return true; }
                out = static_cast<uint64_t>(x % y);
                return true;
            }
            case dc::BinOp::RemU: {
                if (b == 0) { out = a; return true; }
                out = a % b;
                return true;
            }
            case dc::BinOp::Eq:  out = a == b ? 1 : 0; return true;
            case dc::BinOp::Ne:  out = a != b ? 1 : 0; return true;
            case dc::BinOp::Lt:  out = static_cast<int64_t>(a) <
                                        static_cast<int64_t>(b) ? 1 : 0;
                return true;
            case dc::BinOp::Le:  out = static_cast<int64_t>(a) <=
                                        static_cast<int64_t>(b) ? 1 : 0;
                return true;
            case dc::BinOp::Gt:  out = static_cast<int64_t>(a) >
                                        static_cast<int64_t>(b) ? 1 : 0;
                return true;
            case dc::BinOp::Ge:  out = static_cast<int64_t>(a) >=
                                        static_cast<int64_t>(b) ? 1 : 0;
                return true;
            case dc::BinOp::LtU: out = a < b ? 1 : 0; return true;
            case dc::BinOp::LeU: out = a <= b ? 1 : 0; return true;
            case dc::BinOp::GtU: out = a > b ? 1 : 0; return true;
            case dc::BinOp::GeU: out = a >= b ? 1 : 0; return true;
            default: return false;  // Clmul*/FP ops never produced here
        }
    }

    bool evalExpr(const dc::ExprPtr& e, uint64_t& out, int depth = 0) {
        if (!e || depth > 64) return false;
        switch (e->kind) {
            case dc::Expr::Kind::Imm:
                out = static_cast<uint64_t>(e->imm);
                return true;
            case dc::Expr::Kind::Reg:
                return readReg(e->reg, out);
            case dc::Expr::Kind::Bin: {
                uint64_t a, b;
                if (!evalExpr(e->lhs, a, depth + 1) ||
                    !evalExpr(e->rhs, b, depth + 1))
                    return false;
                return evalBin(e->binOp, a, b, out);
            }
            case dc::Expr::Kind::Un: {
                uint64_t a;
                if (!evalExpr(e->lhs, a, depth + 1)) return false;
                switch (e->unOp) {
                    case dc::UnOp::Neg: out = 0ull - a; return true;
                    case dc::UnOp::LogNot: out = a == 0 ? 1 : 0; return true;
                    case dc::UnOp::BitNot: out = ~a; return true;
                    case dc::UnOp::Clz: {
                        const unsigned w = dc::countOpWidth(e) ? dc::countOpWidth(e) : 64;
                        const uint64_t x = a & maskBits(w);
                        out = x == 0 ? w : static_cast<uint64_t>(std::countl_zero(x)) -
                                       (64 - w);
                        return true;
                    }
                    case dc::UnOp::Ctz: {
                        const unsigned w = dc::countOpWidth(e) ? dc::countOpWidth(e) : 64;
                        const uint64_t x = a & maskBits(w);
                        out = x == 0 ? w : static_cast<uint64_t>(std::countr_zero(x));
                        return true;
                    }
                    case dc::UnOp::CPop: {
                        const unsigned w = dc::countOpWidth(e) ? dc::countOpWidth(e) : 64;
                        out = static_cast<uint64_t>(std::popcount(a & maskBits(w)));
                        return true;
                    }
                    default: return false;  // CsrRead/Rev8/FP — unused
                }
            }
            case dc::Expr::Kind::Load: {
                uint64_t addr;
                if (!evalExpr(e->lhs, addr, depth + 1)) return false;
                const uint32_t w = e->width;
                if (w != 1 && w != 2 && w != 4 && w != 8) return false;
                uint64_t raw;
                if (!mem->read(addr, w, raw)) return false;
                out = e->signExt ? static_cast<uint64_t>(sext(raw, w * 8))
                                 : raw;
                return true;
            }
            case dc::Expr::Kind::Select: {
                uint64_t c;
                if (!evalExpr(e->lhs, c, depth + 1)) return false;
                return evalExpr(c != 0 ? e->rhs : e->selElse, out,
                                depth + 1);
            }
            case dc::Expr::Kind::Extract: {
                uint64_t v;
                if (!evalExpr(e->lhs, v, depth + 1)) return false;
                if (e->loBit >= 64) { out = 0; return true; }
                const unsigned w = e->bits ? e->bits : 64;
                out = (v >> e->loBit) & maskBits(w);
                return true;
            }
            case dc::Expr::Kind::ZeroExt: {
                uint64_t v;
                if (!evalExpr(e->lhs, v, depth + 1)) return false;
                const unsigned w = e->bits ? e->bits : 64;
                out = (w >= 64) ? v : (v & maskBits(w));
                return true;
            }
            case dc::Expr::Kind::SignExt: {
                // Source width comes from the operand's `bits` (e.g.
                // SignExt(Extract(x,0,32),64) sign-extends 32 -> 64);
                // `bits` on the node is the destination width.
                uint64_t v;
                if (!evalExpr(e->lhs, v, depth + 1)) return false;
                const unsigned sw = signExtSourceWidth(e);
                const unsigned tw = e->bits ? e->bits : 64;
                if (sw == 0 || sw >= 64) {
                    out = (tw >= 64) ? v : (v & maskBits(tw));
                    return true;
                }
                const uint64_t m = 1ull << (sw - 1);
                v &= maskBits(sw);
                const int64_t sv = static_cast<int64_t>((v ^ m) - m);
                out = static_cast<uint64_t>(sv);
                if (tw < 64) out &= maskBits(tw);
                return true;
            }
            default:
                return false;  // Concat/Fma/FImm/Flag/Intrinsic/Opaque/Ssa
        }
    }

    // Interval-intersection reservation invalidation (mirrors
    // src/riscv64_interp.cpp: any store touching the reserved cell
    // clears it).
    void clearReservationOnWrite(uint64_t addr, uint64_t size) {
        if (m->reservationAddr != kNoReservation &&
            addr < m->reservationAddr + m->reservationWidth &&
            addr + size > m->reservationAddr)
            m->reservationAddr = kNoReservation;
    }

    // Returns 0 = continue, <0 = fault. `insnLen` is the fetched length.
    int execAtomicStore(const dc::Stmt& s, uint64_t addr,
                        uint64_t& operand) {
        const uint32_t f5op = static_cast<uint32_t>(s.atomicOp);
        // s.width is the atomic cell width: 4 for the .w forms, 8 for .d.
        const uint32_t w = s.width == 8 ? 8 : 4;
        const uint64_t amask = w - 1;
        const uint64_t vmask = w == 8 ? ~0ull : 0xffffffffull;
        if (f5op == static_cast<uint32_t>(dc::AtomicOp::Sc)) {
            // Spec: SC invalidates the reservation regardless of outcome.
            // A failing sc.w performs NO memory access — Unicorn returns
            // rd=1 even for misaligned/unmapped addresses, so the
            // alignment/memory checks below must only run on success.
            const bool had = m->reservationAddr == addr;
            m->reservationAddr = kNoReservation;
            if (had) {
                if ((addr & amask) ||
                    !mem->write(addr, w, operand & vmask))
                    return -1;
            }
            // rd gets 0 on success / 1 on failure via the paired
            // Assign(Opaque) the lifter emitted.
            if (m->pendingOpaque >= 0) {
                writeReg(static_cast<uint32_t>(m->pendingOpaque),
                         had ? 0 : 1);
                m->pendingOpaque = -1;
            }
            return 0;
        }
        // Misaligned LR/AMOs trap on real implementations AND on Unicorn
        // (UC_ERR_EXCEPTION) — fault here to match.
        if (addr & amask) return -1;
        if (f5op == static_cast<uint32_t>(dc::AtomicOp::Lr)) {
            uint64_t v;
            if (!mem->read(addr, w, v)) return -1;
            m->reservationAddr = addr;
            m->reservationWidth = w;
            return 0;
        }
        // AMOs: read old cell, compute, write back; rd already holds the
        // (sign-extended for .w) old value via the sibling Assign(Load).
        uint64_t old;
        if (!mem->read(addr, w, old)) return -1;
        const uint64_t o = old & vmask;
        const uint64_t b = operand & vmask;
        // Signed views for min/max: width-8 cells reinterpret directly,
        // width-4 cells sign-extend the low word first.
        const int64_t so = w == 8 ? static_cast<int64_t>(o)
                                  : static_cast<int64_t>(static_cast<int32_t>(o));
        const int64_t sb = w == 8 ? static_cast<int64_t>(b)
                                  : static_cast<int64_t>(static_cast<int32_t>(b));
        uint64_t nw;
        switch (f5op) {
            case static_cast<uint32_t>(dc::AtomicOp::Add): nw = o + b; break;
            case static_cast<uint32_t>(dc::AtomicOp::Swap): nw = b; break;
            case static_cast<uint32_t>(dc::AtomicOp::Xor): nw = o ^ b; break;
            case static_cast<uint32_t>(dc::AtomicOp::And): nw = o & b; break;
            case static_cast<uint32_t>(dc::AtomicOp::Or):  nw = o | b; break;
            case static_cast<uint32_t>(dc::AtomicOp::Min):
                nw = so < sb ? o : b; break;
            case static_cast<uint32_t>(dc::AtomicOp::Max):
                nw = so < sb ? b : o; break;
            case static_cast<uint32_t>(dc::AtomicOp::MinU):
                nw = o < b ? o : b; break;
            case static_cast<uint32_t>(dc::AtomicOp::MaxU):
                nw = o < b ? b : o; break;
            default: return -1;
        }
        if (!mem->write(addr, w, nw & vmask)) return -1;
        clearReservationOnWrite(addr, w);
        return 0;
    }

    // Execute one decoded+lifted instruction. Returns 0 = continue,
    // 1 = syscall stop (TRAP), -1 = fault.
    int execInsn(const dc::DecodedInsn& d) {
        const dc::LiftedInsn lifted =
            dc::rv64Backend().liftDecoded(d);
        const uint32_t insnLen = d.insn.length ? d.insn.length
                                               : d.bytes.size();
        m->jumped = false;
        // Pre-validate non-SC atomic stores: the lifter emits the result
        // load as a sibling Assign BEFORE the AtomicStore stmt, so a
        // misaligned lr.w/AMO would leak the loaded value into rd before
        // the alignment fault. Unicorn faults the whole insn with rd
        // unchanged, so reject the alignment here up front. (SC is exempt:
        // a failing sc.w performs no access and never faults on a
        // misaligned address — its reservation can only hold aligned
        // addresses anyway.)
        for (const dc::Stmt& s : lifted.stmts) {
            if (s.kind == dc::StmtKind::Store && s.atomic &&
                s.atomicOp != dc::AtomicOp::Sc) {
                uint64_t aaddr;
                if (!evalExpr(s.addr, aaddr)) return -1;
                if (aaddr & (s.width == 8 ? 7 : 3)) return -1;
            }
        }
        // jalr rd, imm(rs1) lifts to Assign(rd, link) + IndirectJump
        // (rs1 + imm). When rd == rs1 the link write would clobber the
        // target operand — evaluate it BEFORE any stmt runs (rs1 is the
        // only register the target expression reads).
        uint64_t preTarget = 0;
        bool havePreTarget = false;
        if (lifted.term.kind == dc::TermKind::IndirectJump) {
            if (!evalExpr(lifted.term.targetExpr, preTarget)) return -1;
            havePreTarget = true;
        }
        for (const dc::Stmt& s : lifted.stmts) {
            switch (s.kind) {
                case dc::StmtKind::Assign: {
                    if (s.value && s.value->kind == dc::Expr::Kind::Opaque) {
                        // sc.w placeholder: the paired atomic store below
                        // writes the real 0/1 result into this register.
                        m->pendingOpaque = static_cast<int>(s.dst);
                        break;
                    }
                    uint64_t v;
                    if (!evalExpr(s.value, v)) return -1;
                    if (!writeReg(s.dst, v)) return -1;
                    break;
                }
                case dc::StmtKind::Store: {
                    if (s.mask) return -1;  // masked stores: unsupported
                    uint64_t addr;
                    if (!evalExpr(s.addr, addr)) return -1;
                    if (s.atomic) {
                        uint64_t operand = 0;
                        if (s.value && !evalExpr(s.value, operand))
                            return -1;
                        if (execAtomicStore(s, addr, operand) != 0)
                            return -1;
                        break;
                    }
                    uint64_t val;
                    if (!evalExpr(s.value, val)) return -1;
                    if (s.width != 1 && s.width != 2 && s.width != 4 &&
                        s.width != 8)
                        return -1;
                    if (!mem->write(addr, s.width, val)) return -1;
                    clearReservationOnWrite(addr, s.width);
                    break;
                }
                case dc::StmtKind::Call: {
                    // jal/jalr rd=ra: link = pc + insnLen, jump to callee.
                    uint64_t target;
                    if (!evalExpr(s.callee, target)) return -1;
                    if (!writeReg(1 /*ra*/, m->pc + insnLen)) return -1;
                    m->pc = target & ~1ull;
                    m->jumped = true;
                    break;
                }
                case dc::StmtKind::Syscall:
                    // ecall(0)/ebreak(1) halt distinctly (no OS boundary);
                    // privileged-return markers (kSc* >= 2) are nops —
                    // the generator never emits them anyway.
                    if (s.syscallNum < 2) return 1;
                    break;
            }
            if (m->jumped) break;
        }
        if (m->pendingOpaque >= 0) {
            // Unpaired Opaque assign — should not happen; treat as fault
            // rather than guessing a value.
            m->pendingOpaque = -1;
            return -1;
        }
        if (!m->jumped) {
            const dc::Terminator& t = lifted.term;
            switch (t.kind) {
                case dc::TermKind::Fall:
                    m->pc += insnLen;
                    break;
                case dc::TermKind::Jump:
                    m->pc = t.target;
                    break;
                case dc::TermKind::CondJump: {
                    uint64_t c;
                    if (!evalExpr(t.cond, c)) return -1;
                    m->pc = c != 0 ? t.target : t.fallthrough;
                    break;
                }
                case dc::TermKind::Return:
                    // ret = jalr x0, 0(ra): pc = ra & ~1.
                    m->pc = m->regs[1] & ~1ull;
                    break;
                case dc::TermKind::IndirectJump:
                    // Evaluated before the stmts ran (see above).
                    m->pc = preTarget & ~1ull;
                    break;
                case dc::TermKind::TailCall:
                    m->pc = t.target;
                    break;
            }
        }
        return 0;
    }

    // One step. Returns 0 = executed, 1 = halt sentinel, -1 = fault,
    // -2 = budget exceeded, 3 = syscall stop. Mirrors stepInsn ordering:
    // halt check, alignment check, budget, then fetch/execute.
    int step(uint64_t limit) {
        if (m->pc == kHaltAddr) return 1;
        if (m->pc & 1) return -1;
        ++m->steps;
        if (m->steps > limit) return -2;
        mem->fetchPc = m->pc;
        uint64_t hw;
        if (!mem->read(m->pc, 2, hw)) return -1;
        // Build the decode window: up to 4 bytes (compressed = 2).
        uint8_t buf[4];
        buf[0] = static_cast<uint8_t>(hw);
        buf[1] = static_cast<uint8_t>(hw >> 8);
        size_t avail = 2;
        if ((hw & 3) == 3) {
            uint64_t w;
            if (!mem->read(m->pc, 4, w)) return -1;
            buf[0] = static_cast<uint8_t>(w);
            buf[1] = static_cast<uint8_t>(w >> 8);
            buf[2] = static_cast<uint8_t>(w >> 16);
            buf[3] = static_cast<uint8_t>(w >> 24);
            avail = 4;
        }
        auto dec = dc::rv64Backend().decode(
            std::span<const uint8_t>(buf, avail), m->pc);
        if (!dec.ok) return -1;
        return execInsn(dec.value);
    }
};

// Refine a step() -1 fault into a subclass for diagnostics (same
// convention as rv32_emu_run.cpp): FETCH = insn bytes not readable,
// INSN = encoding the backend decoder rejects, DATA = everything else.
const char* faultClass(Machine& m, FlatMem& mem) {
    uint64_t hw;
    mem.fetchPc = m.pc;
    if (!mem.read(m.pc, 2, hw)) return "FETCH";
    uint8_t buf[4];
    buf[0] = static_cast<uint8_t>(hw);
    buf[1] = static_cast<uint8_t>(hw >> 8);
    size_t avail = 2;
    if ((hw & 3) == 3) {
        uint64_t w;
        if (!mem.read(m.pc, 4, w)) return "FETCH";
        buf[0] = static_cast<uint8_t>(w);
        buf[1] = static_cast<uint8_t>(w >> 8);
        buf[2] = static_cast<uint8_t>(w >> 16);
        buf[3] = static_cast<uint8_t>(w >> 24);
        avail = 4;
    }
    auto dec = dc::rv64Backend().decode(
        std::span<const uint8_t>(buf, avail), m.pc);
    if (!dec.ok) return "INSN";
    return "DATA";
}

struct CaseResult {
    std::string outcome;
    uint64_t pc = 0;
    uint64_t steps = 0;
    uint64_t regs[32] = {};
    uint64_t memhash = 0;
};

bool g_trace = false;
uint64_t g_dumpAddr = 0;
uint32_t g_dumpLen = 0;

bool runCase(const std::string& path, CaseResult& res, std::string& err) {
    std::ifstream f(path, std::ios::binary);
    if (!f) {
        err = "cannot open";
        return false;
    }
    std::vector<uint8_t> blob((std::istreambuf_iterator<char>(f)),
                              std::istreambuf_iterator<char>());
    // Header: magic + mem_base + mem_size + code_off + code_len (5 u32)
    // + regs[32] u64 + step_limit/mem_seed/exec_size/reserved (4 u32)
    // = 20 + 256 + 16 = 292 bytes.
    constexpr size_t kOffRegs = 20;
    constexpr size_t kOffStepLimit = kOffRegs + 32 * 8;
    constexpr size_t kOffMemSeed = kOffStepLimit + 4;
    constexpr size_t kOffExecSize = kOffMemSeed + 4;
    constexpr size_t kCodeOff = kOffExecSize + 8;  // + reserved u32
    if (blob.size() < kCodeOff) {
        err = "file too small";
        return false;
    }
    auto rd32 = [&](size_t off) -> uint32_t {
        return static_cast<uint32_t>(blob[off]) |
               (static_cast<uint32_t>(blob[off + 1]) << 8) |
               (static_cast<uint32_t>(blob[off + 2]) << 16) |
               (static_cast<uint32_t>(blob[off + 3]) << 24);
    };
    auto rd64 = [&](size_t off) -> uint64_t {
        uint64_t v = 0;
        for (int i = 0; i < 8; ++i)
            v |= static_cast<uint64_t>(blob[off + i]) << (8 * i);
        return v;
    };
    if (rd32(0) != kMagic) {
        err = "bad magic";
        return false;
    }
    const uint32_t memBase = rd32(4);
    const uint32_t memSize = rd32(8);
    const uint32_t codeOff = rd32(12);
    const uint32_t codeLen = rd32(16);
    if (memSize == 0 || memSize % 4 != 0 ||
        static_cast<uint64_t>(codeOff) + codeLen > memSize ||
        blob.size() < kCodeOff + codeLen) {
        err = "bad header";
        return false;
    }
    FlatMem mem;
    mem.base = memBase;
    mem.bytes.assign(memSize, 0);
    const uint32_t seed = rd32(kOffMemSeed);
    for (uint32_t i = 0; i < memSize / 4; ++i) {
        const uint32_t w = fillWord(seed, i);
        const size_t o = static_cast<size_t>(i) * 4;
        mem.bytes[o] = static_cast<uint8_t>(w);
        mem.bytes[o + 1] = static_cast<uint8_t>(w >> 8);
        mem.bytes[o + 2] = static_cast<uint8_t>(w >> 16);
        mem.bytes[o + 3] = static_cast<uint8_t>(w >> 24);
    }
    const uint8_t* code = blob.data() + kCodeOff;
    std::memcpy(mem.bytes.data() + codeOff, code, codeLen);
    mem.execSize = rd32(kOffExecSize);
    if (mem.execSize > memSize) mem.execSize = memSize;
    // Mirror the Python side: poison the executable head outside the
    // program with 0xFF (invalid encoding on both engines) so wild
    // branches fault identically instead of executing fill-pattern
    // garbage where decoders could disagree.
    const uint64_t execEnd = std::min<uint64_t>(mem.execSize, memSize);
    for (uint64_t o = 0; o < execEnd; ++o) {
        if (o < codeOff || o >= codeOff + codeLen)
            mem.bytes[static_cast<size_t>(o)] = 0xFF;
    }

    Machine mach;
    for (uint32_t i = 0; i < 32; ++i)
        mach.regs[i] = rd64(kOffRegs + i * 8);
    mach.regs[0] = 0;
    mach.pc = static_cast<uint64_t>(memBase) + codeOff;
    const uint32_t limit = rd32(kOffStepLimit);

    Interp interp{&mem, &mach};
    int rc = 0;
    while (true) {
        const uint64_t pcBefore = mach.pc;
        rc = interp.step(limit);
        if (g_trace)
            std::fprintf(stderr, "TRACE %016llx -> rc=%d pc=%016llx\n",
                         static_cast<unsigned long long>(pcBefore), rc,
                         static_cast<unsigned long long>(mach.pc));
        if (rc != 0) break;
    }

    res.pc = mach.pc;
    res.steps = mach.steps;
    std::memcpy(res.regs, mach.regs, sizeof(res.regs));
    res.regs[0] = 0;
    res.memhash = fnv1a(mem.bytes);
    if (g_dumpLen != 0 && g_dumpAddr >= mem.base &&
        g_dumpAddr - mem.base < mem.bytes.size()) {
        const size_t off = static_cast<size_t>(g_dumpAddr - mem.base);
        const size_t n = std::min<size_t>(g_dumpLen, mem.bytes.size() - off);
        std::printf("DUMP");
        for (size_t i = 0; i < n; ++i)
            std::printf(" %02x", mem.bytes[off + i]);
        std::printf("\n");
    }
    switch (rc) {
        case 1: res.outcome = "HALT"; break;
        case -2: res.outcome = "BUDGET"; break;
        case 3: res.outcome = "TRAP"; break;
        default: res.outcome = faultClass(mach, mem); break;
    }
    return true;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "usage: rv64_emu_run <case-file-or-dir> [...]\n");
        return 2;
    }
    std::vector<std::string> files;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--trace") == 0) {
            g_trace = true;
            continue;
        }
        if (std::strcmp(argv[i], "--dump") == 0 && i + 2 < argc) {
            g_dumpAddr = std::strtoull(argv[++i], nullptr, 0);
            g_dumpLen = static_cast<uint32_t>(std::strtoul(argv[++i],
                                                           nullptr, 0));
            continue;
        }
        std::error_code ec;
        const std::filesystem::path p(argv[i]);
        if (std::filesystem::is_directory(p, ec)) {
            for (const auto& e : std::filesystem::directory_iterator(p, ec)) {
                if (e.is_regular_file(ec)) files.push_back(e.path().string());
            }
        } else {
            files.push_back(p.string());
        }
    }
    std::sort(files.begin(), files.end());
    if (files.empty()) {
        std::fprintf(stderr, "no case files found\n");
        return 2;
    }
    int failures = 0;
    for (const auto& path : files) {
        CaseResult r;
        std::string err;
        const std::string name =
            std::filesystem::path(path).filename().string();
        std::printf("=== %s\n", name.c_str());
        if (!runCase(path, r, err)) {
            std::printf("ERROR %s\n", err.c_str());
            ++failures;
        } else {
            std::printf("OUTCOME %s\n", r.outcome.c_str());
            std::printf("PC %016llx\n",
                        static_cast<unsigned long long>(r.pc));
            std::printf("STEPS %llu\n",
                        static_cast<unsigned long long>(r.steps));
            std::printf("REGS");
            for (uint64_t v : r.regs)
                std::printf(" %016llx", static_cast<unsigned long long>(v));
            std::printf("\nMEMHASH %016llx\n",
                        static_cast<unsigned long long>(r.memhash));
        }
        std::printf("END\n");
    }
    return failures == 0 ? 0 : 1;
}
