// RV64 execution engine — see include/dc/riscv64_interp.hpp for the
// architecture choice (fetch -> rv64Backend().decode -> liftDecoded ->
// interpret) and the supported/unsupported surface.
//
// The evaluator consumes ONLY the IR the lifter emits for a single
// instruction (no CFG, no passes, no SSA): Assign/Store stmts (incl.
// the A-extension .w atomic forms and the sc.w Opaque pairing), an
// optional Call (implicit ra link + jump), Syscall markers
// (ecall/ebreak), and the Fall/Jump/CondJump/Return/IndirectJump/
// TailCall terminators.
//
// Semantic core is shared with tests/rv64_emu_run.cpp (the
// execution-differential oracle): same fetch window (2-byte probe,
// 4-byte when (hw&3)==3), same 64-bit binop/unop tables, same
// interval-intersection LR-reservation invalidation, same sc.w
// reservation semantics. The oracle keeps its own copy on purpose —
// this engine must not be able to "agree with itself" in the difftest.

#include "dc/riscv64_interp.hpp"

#include "dc/arch_backend.hpp"   // rv64Backend(), DecodedInsn
#include "dc/ir.hpp"

#include <bit>
#include <cstring>

#if defined(_MSC_VER)
#include <intrin.h>
#endif

namespace dc {
namespace {

constexpr uint64_t kNoReservation = ~0ull;

// CSR slots written during a traced step are recorded in
// Rv64TraceRecord::regs under this pseudo-id base (plus the physical
// CSR slot, 0..4095). Chosen to collide with neither x0..x31 nor
// kRv64CsrTmp (0x1000); retrace serialization carries the id opaquely
// (ArchRegWrite::id is u32) so the records round-trip unchanged.
constexpr uint32_t kCsrTraceBase = 0x00200000;

// ---------------------------------------------------------------------------
// Zicsr CSR file — mirrors src/interp.cpp's RV32 model at XLEN=64.
// sstatus (0x100) is a masked read/write view of mstatus (0x300) (the
// sstatus-visible fields occupy the same bit positions on RV64);
// cycle/time/instret and mcycle/minstret read the step counter and
// ignore writes; every other CSR is a flat 64-bit slot, so
// unimplemented CSRs read as last-written / 0 — the same permissive
// model the RV32 emulator's Sim::csr file uses.
// ---------------------------------------------------------------------------

// sstatus-visible mstatus fields: SIE(1), SPIE(5), SPP(8), FS(13:14),
// XS(15:16), SUM(18), MXR(19). (SD, bit 31 on RV32 / bit 63 on RV64,
// is read-only — derived from FS/XS — so it stays unmasked.)
constexpr uint64_t kSstatusMask =
    (1ull << 1) | (1ull << 5) | (1ull << 8) |
    (3ull << 13) | (3ull << 15) |
    (1ull << 18) | (1ull << 19);

// Counter CSRs (user: cycle/time/instret 0xc00-0xc02; machine:
// mcycle/minstret 0xb00/0xb02 — RV64 counters are full XLEN so there
// are no separate high-half CSRs). Reads yield the step counter;
// writes are ignored. The IR difftest scan rejects reads of these
// (the IR cannot reproduce the machine step count) but writes stay
// consistent on both sides.
bool isCounterCsr(uint32_t csr) {
    return csr == 0xc00 || csr == 0xc01 || csr == 0xc02 ||
           csr == 0xb00 || csr == 0xb02;
}

// Physical backing slot for trace/undo: sstatus accesses land in
// mstatus, so recording slot 0x300 restores both views on rewind.
uint32_t csrSlot(uint32_t csr) { return csr == 0x100 ? 0x300u : csr; }

uint64_t csrRead(const uint64_t* csr, uint64_t steps, uint32_t id) {
    if (id == 0x100) return csr[0x300] & kSstatusMask;
    if (isCounterCsr(id)) return steps;
    return csr[id];
}

void csrWrite(uint64_t* csr, uint32_t id, uint64_t v) {
    if (id == 0x100) {
        csr[0x300] = (csr[0x300] & ~kSstatusMask) | (v & kSstatusMask);
        return;
    }
    if (isCounterCsr(id)) return;   // counters are read-only here
    csr[id] = v;
}

// 64x64 -> 128 high-word multiplies for RV64M mulh/mulhsu/mulhu.
// MSVC has no __int128; use the intrinsic there and __int128 elsewhere.
#if defined(_MSC_VER)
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

uint64_t maskBits(unsigned bits) {
    if (bits >= 64) return ~0ull;
    return (1ull << bits) - 1;
}

int64_t sext(uint64_t v, unsigned bits) {
    if (bits >= 64) return static_cast<int64_t>(v);
    const uint64_t m = maskBits(bits);
    const uint64_t x = v & m;
    const uint64_t sign = 1ull << (bits - 1);
    return static_cast<int64_t>((x ^ sign) - sign);
}

// 64-bit binop semantics (RV64M: no traps).
bool evalBin(BinOp op, uint64_t a, uint64_t b, uint64_t& out) {
    switch (op) {
        case BinOp::Add: out = a + b; return true;
        case BinOp::Sub: out = a - b; return true;
        case BinOp::Mul: out = a * b; return true;
        case BinOp::And: out = a & b; return true;
        case BinOp::Or:  out = a | b; return true;
        case BinOp::Xor: out = a ^ b; return true;
        case BinOp::Shl: out = a << (b & 63); return true;
        case BinOp::Shr: out = a >> (b & 63); return true;
        case BinOp::Sar:
            out = static_cast<uint64_t>(static_cast<int64_t>(a) >> (b & 63));
            return true;
        case BinOp::MulH:
            out = mulh64(static_cast<int64_t>(a), static_cast<int64_t>(b));
            return true;
        case BinOp::MulHU: out = mulhu64(a, b); return true;
        case BinOp::MulHSU: out = mulhsu64(a, b); return true;
        case BinOp::Div: {
            const int64_t x = static_cast<int64_t>(a);
            const int64_t y = static_cast<int64_t>(b);
            if (y == 0) { out = ~0ull; return true; }
            if (x == INT64_MIN && y == -1) { out = a; return true; }
            out = static_cast<uint64_t>(x / y);
            return true;
        }
        case BinOp::DivU: {
            if (b == 0) { out = ~0ull; return true; }
            out = a / b;
            return true;
        }
        case BinOp::Rem: {
            const int64_t x = static_cast<int64_t>(a);
            const int64_t y = static_cast<int64_t>(b);
            if (y == 0) { out = a; return true; }
            if (x == INT64_MIN && y == -1) { out = 0; return true; }
            out = static_cast<uint64_t>(x % y);
            return true;
        }
        case BinOp::RemU: {
            if (b == 0) { out = a; return true; }
            out = a % b;
            return true;
        }
        case BinOp::Eq:  out = a == b ? 1 : 0; return true;
        case BinOp::Ne:  out = a != b ? 1 : 0; return true;
        case BinOp::Lt:  out = static_cast<int64_t>(a) <
                                static_cast<int64_t>(b) ? 1 : 0;
            return true;
        case BinOp::Le:  out = static_cast<int64_t>(a) <=
                                static_cast<int64_t>(b) ? 1 : 0;
            return true;
        case BinOp::Gt:  out = static_cast<int64_t>(a) >
                                static_cast<int64_t>(b) ? 1 : 0;
            return true;
        case BinOp::Ge:  out = static_cast<int64_t>(a) >=
                                static_cast<int64_t>(b) ? 1 : 0;
            return true;
        case BinOp::LtU: out = a < b ? 1 : 0; return true;
        case BinOp::LeU: out = a <= b ? 1 : 0; return true;
        case BinOp::GtU: out = a > b ? 1 : 0; return true;
        case BinOp::GeU: out = a >= b ? 1 : 0; return true;
        default: return false;  // Clmul*/FP ops never produced here
    }
}

}  // namespace

// ---------------------------------------------------------------------------
// Memory
// ---------------------------------------------------------------------------

bool Rv64Emu::map(Addr base, const void* data, size_t size) {
    if (size == 0) return false;
    for (const auto& r : regions_) {
        if (base < r.base + r.bytes.size() &&
            r.base < base + size)
            return false;   // overlap
    }
    Region r;
    r.base = base;
    r.bytes.assign(size, 0);
    if (data) std::memcpy(r.bytes.data(), data, size);
    regions_.push_back(std::move(r));
    return true;
}

bool Rv64Emu::mapStack(Addr base, size_t size) {
    if (!map(base, nullptr, size)) return false;
    stackTop_ = base + size - 16;   // psABI 16-byte stack alignment
    return true;
}

bool Rv64Emu::read(Addr addr, uint32_t size, uint64_t& out) const {
    out = 0;
    if (size == 0 || size > 8) return false;
    for (uint32_t i = 0; i < size; ++i) {
        const Addr a = addr + i;
        bool found = false;
        for (const auto& r : regions_) {
            if (a >= r.base && a < r.base + r.bytes.size()) {
                out |= static_cast<uint64_t>(r.bytes[a - r.base])
                       << (8 * i);
                found = true;
                break;
            }
        }
        if (!found) return false;
    }
    return true;
}

bool Rv64Emu::write(Addr addr, uint32_t size, uint64_t val) {
    if (size == 0 || size > 8) return false;
    // Validate the whole range before committing (same rule as the
    // RV32 Emulator): a store crossing an unmapped byte leaves nothing.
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
    // When a traced instruction is executing, capture the pre-store
    // bytes for the trace's undo log. Gated on inStep_ so external
    // write() calls (debugger pokes) stay silent.
    const bool collectOld = inStep_ && traceOn_;
    uint64_t oldVal = 0;
    for (uint32_t i = 0; i < size; ++i) {
        const Addr a = addr + i;
        for (auto& r : regions_) {
            if (a >= r.base && a < r.base + r.bytes.size()) {
                if (collectOld)
                    oldVal |= static_cast<uint64_t>(r.bytes[a - r.base])
                              << (8 * i);
                r.bytes[a - r.base] = static_cast<uint8_t>(val >> (8 * i));
                break;
            }
        }
    }
    if (collectOld) {
        // `val` masked to the stored byte count (bytes above `size`
        // were never written). Export/display data for .retrace.
        const uint64_t m =
            size >= 8 ? ~uint64_t{0} : ((uint64_t{1} << (size * 8)) - 1);
        pendingWrites_.push_back(
            Rv64MemWriteRecord{addr, size, oldVal, val & m});
    }
    return true;
}

// ---------------------------------------------------------------------------
// Registers / run control
// ---------------------------------------------------------------------------

uint64_t Rv64Emu::reg(uint32_t id) const {
    if (id < 32) return regs_[id];
    if (id == kRv64CsrTmp) return scratch_;
    return 0;
}

void Rv64Emu::setReg(uint32_t id, uint64_t v) {
    if (id == 0) return;   // x0 is architecturally hard-wired
    noteRegOld(id);
    if (id < 32) { regs_[id] = v; return; }
    if (id == kRv64CsrTmp) { scratch_ = v; return; }
    // Unknown ids are silently dropped (evalExpr reports them as
    // unsupported before this point is reached for lifted code).
}

uint64_t Rv64Emu::csr(uint32_t id) const {
    return csrRead(csr_, steps_, id & 0xfffu);
}

void Rv64Emu::setCsr(uint32_t id, uint64_t v) {
    const uint32_t slot = id & 0xfffu;
    if (!isCounterCsr(slot)) noteCsrOld(csrSlot(slot));
    csrWrite(csr_, slot, v);
}

void Rv64Emu::reset(Addr entry, const std::vector<uint64_t>& args) {
    for (auto& r : regs_) r = 0;
    scratch_ = 0;
    std::memset(csr_, 0, sizeof(csr_));
    reservationAddr_ = kNoReservation;
    pendingOpaque_ = -1;
    jumped_ = false;
    pc_ = entry;
    steps_ = 0;
    lastFault_ = Rv64FaultKind::None;
    lastError_.clear();
    regs_[1] = haltPc_;                          // ra = sentinel
    if (stackTop_ != 0) regs_[2] = stackTop_;    // sp
    for (size_t i = 0; i < args.size() && i < 8; ++i)
        regs_[10 + i] = args[i];                 // a0..a7 (x10..x17)
    // A reset starts a new execution: old trace records' step numbering
    // and base state no longer apply.
    clearTrace();
}

Rv64Emu::Result Rv64Emu::run(Addr entry,
                             const std::vector<uint64_t>& args,
                             uint64_t stepBudget) {
    Result res;
    reset(entry, args);
    for (;;) {
        const int rc = step(stepBudget);
        if (rc == 0) continue;
        res.pc = pc_;
        res.steps = steps_;
        res.a0 = reg(10);
        switch (rc) {
            case 1:  res.ok = true; break;
            case -3: res.syscall = true; break;
            case -4: res.unsupported = true; break;
            default: res.faulted = true; break;   // -1, -2
        }
        return res;
    }
}

// ---------------------------------------------------------------------------
// Expression evaluation
// ---------------------------------------------------------------------------

bool Rv64Emu::evalExpr(const ExprPtr& e, uint64_t& out, int depth) {
    if (!e || depth > 64) {
        lastFault_ = Rv64FaultKind::Unsupported;
        return false;
    }
    switch (e->kind) {
        case Expr::Kind::Imm:
            out = static_cast<uint64_t>(e->imm);
            return true;
        case Expr::Kind::Reg:
            if (e->reg < 32 || e->reg == kRv64CsrTmp) {
                out = reg(e->reg);
                return true;
            }
            lastFault_ = Rv64FaultKind::Unsupported;
            return false;
        case Expr::Kind::Bin: {
            uint64_t a, b;
            if (!evalExpr(e->lhs, a, depth + 1) ||
                !evalExpr(e->rhs, b, depth + 1))
                return false;
            if (!evalBin(e->binOp, a, b, out)) {
                lastFault_ = Rv64FaultKind::Unsupported;
                return false;
            }
            return true;
        }
        case Expr::Kind::Un: {
            uint64_t a;
            if (!evalExpr(e->lhs, a, depth + 1)) return false;
            switch (e->unOp) {
                case UnOp::Neg: out = 0ull - a; return true;
                case UnOp::LogNot: out = a == 0 ? 1 : 0; return true;
                case UnOp::BitNot: out = ~a; return true;
                case UnOp::Clz: {
                    const unsigned w = countOpWidth(e) ? countOpWidth(e) : 64;
                    const uint64_t x = a & maskBits(w);
                    out = x == 0 ? w : static_cast<uint64_t>(std::countl_zero(x)) -
                                   (64 - w);
                    return true;
                }
                case UnOp::Ctz: {
                    const unsigned w = countOpWidth(e) ? countOpWidth(e) : 64;
                    const uint64_t x = a & maskBits(w);
                    out = x == 0 ? w : static_cast<uint64_t>(std::countr_zero(x));
                    return true;
                }
                case UnOp::CPop: {
                    const unsigned w = countOpWidth(e) ? countOpWidth(e) : 64;
                    out = static_cast<uint64_t>(std::popcount(a & maskBits(w)));
                    return true;
                }
                case UnOp::CsrRead:
                    // Zicsr read — the operand is Imm(csr number);
                    // reads see the live file including writes made
                    // earlier in the same instruction's stmt list.
                    out = csrRead(csr_, steps_,
                                  static_cast<uint32_t>(a) & 0xfffu);
                    return true;
                default:
                    lastFault_ = Rv64FaultKind::Unsupported;
                    return false;  // Rev8/CsrAddr/FP — unused
            }
        }
        case Expr::Kind::Load: {
            uint64_t addr;
            if (!evalExpr(e->lhs, addr, depth + 1)) return false;
            const uint32_t w = e->width;
            if (w != 1 && w != 2 && w != 4 && w != 8) {
                lastFault_ = Rv64FaultKind::Unsupported;
                return false;
            }
            uint64_t raw;
            if (!read(addr, w, raw)) {
                lastFault_ = Rv64FaultKind::Data;
                return false;
            }
            out = e->signExt ? static_cast<uint64_t>(sext(raw, w * 8))
                             : raw;
            return true;
        }
        case Expr::Kind::Select: {
            uint64_t c;
            if (!evalExpr(e->lhs, c, depth + 1)) return false;
            return evalExpr(c != 0 ? e->rhs : e->selElse, out, depth + 1);
        }
        case Expr::Kind::Extract: {
            uint64_t v;
            if (!evalExpr(e->lhs, v, depth + 1)) return false;
            if (e->loBit >= 64) { out = 0; return true; }
            const unsigned w = e->bits ? e->bits : 64;
            out = (v >> e->loBit) & maskBits(w);
            return true;
        }
        case Expr::Kind::ZeroExt: {
            uint64_t v;
            if (!evalExpr(e->lhs, v, depth + 1)) return false;
            const unsigned w = e->bits ? e->bits : 64;
            out = (w >= 64) ? v : (v & maskBits(w));
            return true;
        }
        case Expr::Kind::SignExt: {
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
            lastFault_ = Rv64FaultKind::Unsupported;
            return false;  // Concat/Fma/FImm/Flag/Intrinsic/Opaque/Ssa
    }
}

// ---------------------------------------------------------------------------
// Statements / instruction execution
// ---------------------------------------------------------------------------

void Rv64Emu::clearReservationOnWrite(uint64_t addr, uint64_t size) {
    if (reservationAddr_ != kNoReservation &&
        addr < reservationAddr_ + reservationWidth_ &&
        addr + size > reservationAddr_)
        reservationAddr_ = kNoReservation;
}

int Rv64Emu::execAtomicStore(const Stmt& s, uint64_t addr,
                             uint64_t operand) {
    const uint32_t f5op = static_cast<uint32_t>(s.atomicOp);
    // s.width is the atomic cell width: 4 for the .w forms, 8 for .d.
    const uint32_t w = s.width == 8 ? 8 : 4;
    const uint64_t amask = w - 1;
    const uint64_t vmask = w == 8 ? ~0ull : 0xffffffffull;
    if (f5op == static_cast<uint32_t>(AtomicOp::Sc)) {
        // Spec: SC invalidates the reservation regardless of outcome.
        // A failing sc performs NO memory access — the address may be
        // misaligned/unmapped and still report rd=1, so the
        // alignment/memory checks below only run on success.
        const bool had = reservationAddr_ == addr;
        reservationAddr_ = kNoReservation;
        if (had) {
            if ((addr & amask) || !write(addr, w, operand & vmask)) {
                lastFault_ = Rv64FaultKind::Data;
                return -1;
            }
        }
        // rd gets 0 on success / 1 on failure via the paired
        // Assign(Opaque) the lifter emitted.
        if (pendingOpaque_ >= 0) {
            setReg(static_cast<uint32_t>(pendingOpaque_), had ? 0 : 1);
            pendingOpaque_ = -1;
        }
        return 0;
    }
    // Misaligned LR/AMOs trap on real implementations — fault here to
    // match.
    if (addr & amask) {
        lastFault_ = Rv64FaultKind::Data;
        return -1;
    }
    if (f5op == static_cast<uint32_t>(AtomicOp::Lr)) {
        uint64_t v;
        if (!read(addr, w, v)) {
            lastFault_ = Rv64FaultKind::Data;
            return -1;
        }
        reservationAddr_ = addr;
        reservationWidth_ = w;
        return 0;
    }
    // AMOs: read old cell, compute, write back; rd already holds the
    // (sign-extended for .w) old value via the sibling Assign(Load).
    uint64_t old;
    if (!read(addr, w, old)) {
        lastFault_ = Rv64FaultKind::Data;
        return -1;
    }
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
        case static_cast<uint32_t>(AtomicOp::Add): nw = o + b; break;
        case static_cast<uint32_t>(AtomicOp::Swap): nw = b; break;
        case static_cast<uint32_t>(AtomicOp::Xor): nw = o ^ b; break;
        case static_cast<uint32_t>(AtomicOp::And): nw = o & b; break;
        case static_cast<uint32_t>(AtomicOp::Or):  nw = o | b; break;
        case static_cast<uint32_t>(AtomicOp::Min):
            nw = so < sb ? o : b; break;
        case static_cast<uint32_t>(AtomicOp::Max):
            nw = so < sb ? b : o; break;
        case static_cast<uint32_t>(AtomicOp::MinU):
            nw = o < b ? o : b; break;
        case static_cast<uint32_t>(AtomicOp::MaxU):
            nw = o < b ? b : o; break;
        default:
            lastFault_ = Rv64FaultKind::Unsupported;
            return -1;
    }
    if (!write(addr, w, nw & vmask)) {
        lastFault_ = Rv64FaultKind::Data;
        return -1;
    }
    clearReservationOnWrite(addr, w);
    return 0;
}

int Rv64Emu::execInsn(const DecodedInsn& d) {
    const LiftedInsn lifted = rv64Backend().liftDecoded(d);
    const uint32_t insnLen = d.insn.length ? d.insn.length
                                           : d.bytes.size();
    jumped_ = false;
    // Pre-validate non-SC atomic stores: the lifter emits the result
    // load as a sibling Assign BEFORE the AtomicStore stmt, so a
    // misaligned lr.w/AMO would leak the loaded value into rd before
    // the alignment fault. Reject the alignment up front. (SC is
    // exempt: a failing sc.w performs no access and never faults on a
    // misaligned address — its reservation can only hold aligned
    // addresses anyway.)
    for (const Stmt& s : lifted.stmts) {
        if (s.kind == StmtKind::Store && s.atomic &&
            s.atomicOp != AtomicOp::Sc) {
            uint64_t aaddr;
            if (!evalExpr(s.addr, aaddr)) return -1;
            if (aaddr & (s.width == 8 ? 7 : 3)) {
                lastFault_ = Rv64FaultKind::Data;
                return -1;
            }
        }
    }
    // jalr rd, imm(rs1) lifts to Assign(rd, link) + IndirectJump
    // (rs1 + imm). When rd == rs1 the link write would clobber the
    // target operand — evaluate it BEFORE any stmt runs (rs1 is the
    // only register the target expression reads).
    uint64_t preTarget = 0;
    if (lifted.term.kind == TermKind::IndirectJump) {
        if (!evalExpr(lifted.term.targetExpr, preTarget)) return -1;
    }
    for (const Stmt& s : lifted.stmts) {
        switch (s.kind) {
            case StmtKind::Assign: {
                if (s.value && s.value->kind == Expr::Kind::Opaque) {
                    // sc.w placeholder: the paired atomic store below
                    // writes the real 0/1 result into this register.
                    pendingOpaque_ = static_cast<int>(s.dst);
                    break;
                }
                uint64_t v;
                if (!evalExpr(s.value, v)) return -1;
                setReg(s.dst, v);
                break;
            }
            case StmtKind::Store: {
                if (s.mask) {
                    lastFault_ = Rv64FaultKind::Unsupported;
                    lastError_ = "rv64 emu: masked store unsupported";
                    return -4;
                }
                // Zicsr CSR write: the lifter marks the target with
                // Un(CsrAddr, Imm(csr)) and uses width 8 (XLEN=64).
                // The value expr may embed CsrRead nodes (csrrs/csrrc
                // read-modify-write) — it is evaluated BEFORE the
                // write, so embedded reads see the pre-write file,
                // matching the machine's old-value semantics.
                if (s.addr && s.addr->kind == Expr::Kind::Un &&
                    s.addr->unOp == UnOp::CsrAddr) {
                    uint64_t idv, cv;
                    if (!evalExpr(s.addr->lhs, idv) ||
                        !evalExpr(s.value, cv))
                        return -1;
                    const uint32_t csrId =
                        static_cast<uint32_t>(idv) & 0xfffu;
                    // Counter writes are ignored (no state change ->
                    // nothing to trace); sstatus writes land in the
                    // mstatus slot, which is what gets recorded.
                    if (!isCounterCsr(csrId))
                        noteCsrOld(csrSlot(csrId));
                    csrWrite(csr_, csrId, cv);
                    break;
                }
                uint64_t addr;
                if (!evalExpr(s.addr, addr)) return -1;
                if (s.atomic) {
                    uint64_t operand = 0;
                    if (s.value && !evalExpr(s.value, operand))
                        return -1;
                    if (execAtomicStore(s, addr, operand) != 0)
                        return lastFault_ == Rv64FaultKind::Unsupported
                                   ? -4 : -1;
                    break;
                }
                uint64_t val;
                if (!evalExpr(s.value, val)) return -1;
                if (s.width != 1 && s.width != 2 && s.width != 4 &&
                    s.width != 8) {
                    lastFault_ = Rv64FaultKind::Unsupported;
                    return -4;
                }
                if (!write(addr, s.width, val)) {
                    lastFault_ = Rv64FaultKind::Data;
                    return -1;
                }
                clearReservationOnWrite(addr, s.width);
                break;
            }
            case StmtKind::Call: {
                // Conditional call (`if (cond) call ...`): a false
                // condition skips the call — no link write, no jump.
                if (s.cond) {
                    uint64_t c;
                    if (!evalExpr(s.cond, c)) return -1;
                    if (c == 0) break;
                }
                // jal/jalr rd=ra: link = pc + insnLen, jump to callee.
                uint64_t target;
                if (!evalExpr(s.callee, target)) return -1;
                setReg(1 /*ra*/, pc_ + insnLen);
                pc_ = target & ~1ull;
                jumped_ = true;
                break;
            }
            case StmtKind::Syscall: {
                // ecall(0)/ebreak(1) halt distinctly (no OS boundary).
                // wfi/sfence.vma/fence.i (and any unknown marker) are
                // nops in the single-hart model — no TLB, no timer.
                // mret/sret/uret EXECUTE the privileged return, mirroring
                // src/interp.cpp's RV32 stepInsn: status-bit updates in
                // the CSR file plus pc = *epc. CSR writes go through
                // noteCsrOld so trace/rewind restores them like any
                // other CSR store. There is no privilege-level register
                // in this model — the transition is recorded entirely in
                // the mstatus/ustatus fields (MPP/MPRV cleared on mret,
                // MPRV cleared on sret, per the privileged spec).
                switch (s.syscallNum) {
                    case 0u:
                    case 1u:
                        return 3;
                    case dc::kScMret: {
                        // pc = mepc; MIE = MPIE, MPIE = 1, MPP = 0 (U),
                        // MPRV = 0. mstatus bits: MIE=3, MPIE=7,
                        // MPP=11:12, MPRV=17.
                        noteCsrOld(0x300);
                        uint64_t& m = csr_[0x300];
                        const uint64_t mpiE = (m >> 7) & 1;
                        m = (m & ~((1ull << 3) | (1ull << 7) |
                                   (3ull << 11) | (1ull << 17))) |
                            (mpiE << 3) | (1ull << 7);
                        pc_ = csr_[0x341];
                        jumped_ = true;
                        break;
                    }
                    case dc::kScSret: {
                        // pc = sepc; SIE = SPIE, SPIE = 1, SPP = 0,
                        // MPRV = 0. sstatus fields live in mstatus at
                        // the same positions: SIE=1, SPIE=5, SPP=8.
                        noteCsrOld(0x300);
                        uint64_t& m = csr_[0x300];
                        const uint64_t spie = (m >> 5) & 1;
                        m = (m & ~((1ull << 1) | (1ull << 5) |
                                   (1ull << 8) | (1ull << 17))) |
                            (spie << 1) | (1ull << 5);
                        pc_ = csr_[0x141];
                        jumped_ = true;
                        break;
                    }
                    case dc::kScUret: {
                        // pc = uepc; ustatus.UIE = ustatus.UPIE,
                        // UPIE = 1 (ustatus is CSR 0x000: UIE=0,
                        // UPIE=4).
                        noteCsrOld(0x000);
                        uint64_t& u = csr_[0x000];
                        const uint64_t upie = (u >> 4) & 1;
                        u = (u & ~((1ull << 0) | (1ull << 4))) |
                            upie | (1ull << 4);
                        pc_ = csr_[0x041];
                        jumped_ = true;
                        break;
                    }
                    default:
                        break;  // kScWfi/kScSfenceVma/kScFenceI: nops
                }
                break;
            }
        }
        if (jumped_) break;
    }
    if (pendingOpaque_ >= 0) {
        // Unpaired Opaque assign — should not happen; treat as fault
        // rather than guessing a value.
        pendingOpaque_ = -1;
        lastFault_ = Rv64FaultKind::Unsupported;
        return -4;
    }
    if (!jumped_) {
        const Terminator& t = lifted.term;
        switch (t.kind) {
            case TermKind::Fall:
                pc_ += insnLen;
                break;
            case TermKind::Jump:
                pc_ = t.target;
                break;
            case TermKind::CondJump: {
                uint64_t c;
                if (!evalExpr(t.cond, c)) return -1;
                pc_ = c != 0 ? t.target : t.fallthrough;
                break;
            }
            case TermKind::Return:
                // ret = jalr x0, 0(ra): pc = ra & ~1.
                pc_ = regs_[1] & ~1ull;
                break;
            case TermKind::IndirectJump:
                // Evaluated before the stmts ran (see above). A conditional
                // indirect takes the computed target only when cond holds;
                // otherwise it falls through.
                if (t.cond) {
                    uint64_t c;
                    if (!evalExpr(t.cond, c)) return -1;
                    pc_ = (c != 0 ? preTarget & ~1ull : t.fallthrough);
                } else {
                    pc_ = preTarget & ~1ull;
                }
                break;
            case TermKind::TailCall:
                pc_ = t.target;
                break;
        }
    }
    return 0;
}

// ---------------------------------------------------------------------------
// step()
// ---------------------------------------------------------------------------

int Rv64Emu::step(uint64_t stepBudget) {
    // Trace hook: stage per-step undo collection. inStep_ gates the
    // write()/setReg() hooks so host pokes stay silent. rc == 1 is the
    // pre-execution halt check (no state change) — not recorded.
    const bool wantTrace = traceOn_;
    const Addr pcBefore = pc_;
    const uint64_t stepsBefore = steps_;
    if (wantTrace) {
        pendingWrites_.clear();
        pendingRegs_.clear();
        traceInsnLen_ = 0;   // stepExec re-stages the fetched bytes
    }
    inStep_ = true;
    const int rc = stepExec(stepBudget);
    inStep_ = false;
    if (wantTrace && rc != 1) recordStep(rc, pcBefore, stepsBefore);
    return rc;
}

int Rv64Emu::stepExec(uint64_t stepBudget) {
    lastFault_ = Rv64FaultKind::None;
    lastError_.clear();
    if (pc_ == haltPc_) return 1;
    if (pc_ & 1) {
        lastFault_ = Rv64FaultKind::Fetch;
        lastError_ = "rv64 emu: misaligned pc";
        return -1;
    }
    ++steps_;
    if (steps_ > stepBudget) return -2;

    // Fetch: up to 4 bytes (compressed = 2). The 2-byte probe mirrors
    // the oracle: (hw & 3) != 3 means a 16-bit compressed insn.
    uint64_t hw;
    if (!read(pc_, 2, hw)) {
        lastFault_ = Rv64FaultKind::Fetch;
        lastError_ = "rv64 emu: instruction fetch fault at pc " +
                     std::to_string(pc_);
        return -1;
    }
    uint8_t buf[4];
    buf[0] = static_cast<uint8_t>(hw);
    buf[1] = static_cast<uint8_t>(hw >> 8);
    size_t avail = 2;
    if ((hw & 3) == 3) {
        uint64_t w;
        if (!read(pc_, 4, w)) {
            lastFault_ = Rv64FaultKind::Fetch;
            lastError_ = "rv64 emu: instruction fetch fault at pc " +
                         std::to_string(pc_);
            return -1;
        }
        buf[0] = static_cast<uint8_t>(w);
        buf[1] = static_cast<uint8_t>(w >> 8);
        buf[2] = static_cast<uint8_t>(w >> 16);
        buf[3] = static_cast<uint8_t>(w >> 24);
        avail = 4;
    }
    // Stage the fetched insn bytes for the trace record (2 or 4
    // bytes). Done before decode so even undecodable words are
    // captured; a fetch fault above leaves traceInsnLen_ == 0.
    if (traceOn_) {
        traceInsnLen_ = static_cast<uint32_t>(avail);
        for (size_t i = 0; i < avail; ++i) traceInsn_[i] = buf[i];
    }
    auto dec = rv64Backend().decode(std::span<const uint8_t>(buf, avail),
                                    pc_);
    if (!dec.ok) {
        lastFault_ = Rv64FaultKind::Decode;
        lastError_ = "rv64 emu: decode failed at pc " +
                     std::to_string(pc_);
        return -1;
    }
    const int rc = execInsn(dec.value);
    if (rc == 3) return -3;    // ecall/ebreak
    if (rc == -4) {
        if (lastError_.empty())
            lastError_ = "rv64 emu: unsupported instruction at pc " +
                         std::to_string(pc_);
        return -4;
    }
    if (rc == -1 && lastFault_ == Rv64FaultKind::None) {
        // evalExpr/execStmt failures always classify; this is the
        // defensive fallback for paths that forgot to set it.
        lastFault_ = Rv64FaultKind::Data;
    }
    if (rc == -1 && lastError_.empty()) {
        lastError_ = "rv64 emu: fault at pc " + std::to_string(pc_);
    }
    return rc == 0 ? 0 : rc;
}

// ---------------------------------------------------------------------------
// Execution trace + rewind (see the public API block in the header)
// ---------------------------------------------------------------------------

void Rv64Emu::startTrace(uint64_t capacity) {
    trace_.clear();
    pendingWrites_.clear();
    pendingRegs_.clear();
    traceCap_ = capacity;
    traceOn_ = capacity != 0;
    traceStartSteps_ = steps_;
    traceStartPc_ = pc_;
}

void Rv64Emu::clearTrace() {
    traceOn_ = false;
    trace_.clear();
    pendingWrites_.clear();
    pendingRegs_.clear();
}

// Records the pre-write value of register `id` once per traced step.
// Cheap early-out: two branches when tracing is off.
void Rv64Emu::noteRegOld(uint32_t id) {
    if (!inStep_ || !traceOn_) return;
    for (const auto& r : pendingRegs_)
        if (r.id == id) return;   // first (oldest) value already staged
    Rv64RegRecord rec;
    rec.id = id;
    rec.old = reg(id);            // x0 is never noted (setReg drops it)
    pendingRegs_.push_back(rec);
}

// Records the pre-write value of CSR `slot` under the
// kCsrTraceBase pseudo-id (deduped per step like noteRegOld).
void Rv64Emu::noteCsrOld(uint32_t slot) {
    if (!inStep_ || !traceOn_) return;
    const uint32_t id = kCsrTraceBase + slot;
    for (const auto& r : pendingRegs_)
        if (r.id == id) return;   // first (oldest) value already staged
    pendingRegs_.push_back(Rv64RegRecord{id, csr_[slot]});
}

void Rv64Emu::recordStep(int rc, Addr pcBefore, uint64_t stepsBefore) {
    Rv64TraceRecord r;
    r.result = rc;
    r.step = stepsBefore;
    r.stepsAfter = steps_;
    r.pc = pcBefore;
    r.nextPc = pc_;
    r.insnLen = traceInsnLen_;
    r.insn = traceInsn_;
    r.writes = std::move(pendingWrites_);
    r.regs = std::move(pendingRegs_);
    pendingWrites_.clear();
    pendingRegs_.clear();
    trace_.push_back(std::move(r));
    while (trace_.size() > traceCap_) trace_.pop_front();
}

void Rv64Emu::importTrace(std::deque<Rv64TraceRecord> records,
                          uint64_t capacity, uint64_t baseSteps,
                          Addr basePc) {
    trace_ = std::move(records);
    // Enforce the ring bound the same way recordStep does.
    while (capacity != 0 && trace_.size() > capacity) trace_.pop_front();
    traceCap_ = capacity;
    traceOn_ = capacity != 0;
    traceStartSteps_ = baseSteps;
    traceStartPc_ = basePc;
    pendingWrites_.clear();
    pendingRegs_.clear();
    traceInsnLen_ = 0;
}

void Rv64Emu::restoreMem(Addr addr, uint32_t size, uint64_t old) {
    for (uint32_t i = 0; i < size; ++i) {
        const Addr a = addr + i;
        for (auto& r : regions_) {
            if (a >= r.base && a < r.base + r.bytes.size()) {
                r.bytes[a - r.base] = static_cast<uint8_t>(old >> (8 * i));
                break;
            }
        }
    }
}

// Reverts one record: stores oldest-write-first undo (reverse commit
// order), then register deltas, then pc_/steps_ to pre-instruction
// values. Each reg id appears at most once per record (noteRegOld
// dedups), so intra-record reg order is irrelevant.
void Rv64Emu::undoRecord(const Rv64TraceRecord& r) {
    for (auto w = r.writes.rbegin(); w != r.writes.rend(); ++w)
        restoreMem(w->addr, w->size, w->old);
    for (const auto& g : r.regs) {
        if (g.id < 32)
            regs_[g.id] = g.old;
        else if (g.id == kRv64CsrTmp)
            scratch_ = g.old;
        else if (g.id >= kCsrTraceBase && g.id < kCsrTraceBase + 4096)
            csr_[g.id - kCsrTraceBase] = g.old;
        // Unknown ids (never produced by noteRegOld for x0 or other
        // dropped writes) are ignored, matching setReg's drop rule.
    }
    pc_ = r.pc;
    steps_ = r.step;
}

bool Rv64Emu::rewind(uint64_t nSteps) {
    if (!traceOn_) return false;
    if (nSteps == 0) return true;
    const size_t sz = trace_.size();
    if (nSteps > sz) return false;
    // Every record carries absolute pre-instruction deltas (captured
    // live at execution time), so the oldest retained record is always
    // correctly undoable — unlike the RV32 post-state snapshots, no
    // base snapshot is needed. Rewinding the whole ring lands at the
    // pre-state of the oldest retained record; reaching FURTHER back
    // (dropped history / the trace base after wraparound) is what
    // nSteps > sz rejects.
    const size_t keep = sz - static_cast<size_t>(nSteps);
    // Undo the dropped tail, most recent record first; the oldest
    // undone record's pre-values are the final restored state.
    for (size_t i = sz; i-- > keep;) undoRecord(trace_[i]);
    while (trace_.size() > keep) trace_.pop_back();
    pendingWrites_.clear();
    pendingRegs_.clear();
    return true;
}

bool Rv64Emu::rewindTo(Addr pc) {
    if (!traceOn_) return false;
    const size_t sz = trace_.size();
    if (sz == 0) return pc == traceStartPc_;   // already at base
    // Most recent record executed at `pc`: undoing the sz - j newest
    // records leaves the pre-state of record j — pc == `pc`.
    for (size_t j = sz; j-- > 0;) {
        if (trace_[j].pc == pc) return rewind(sz - j);
    }
    // No retained record ran at `pc`; the trace base is the deepest
    // reachable point and only while the ring still reaches back to
    // startTrace (unwrapped).
    if (pc == traceStartPc_ && trace_.front().step == traceStartSteps_)
        return rewind(sz);
    return false;
}

}  // namespace dc
