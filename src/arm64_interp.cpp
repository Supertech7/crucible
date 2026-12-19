// AArch64 (A64) execution engine — see include/dc/arm64_interp.hpp for
// the architecture choice (decode -> arm64::liftInsn -> interpret) and
// the supported/unsupported surface.
//
// The evaluator consumes ONLY the IR the lifter emits for a single
// instruction (no CFG, no passes, no SSA): Assign/Store stmts, an
// optional Call (implicit x30 link + jump), Syscall markers, and the
// Fall/Jump/CondJump/IndirectJump/Return terminator.

#include "dc/arm64_interp.hpp"
#include "dc/arm64_simd_tables.hpp"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <limits>


#if defined(_MSC_VER)
#include <intrin.h>
#endif

namespace dc {
namespace {

uint64_t maskBits(unsigned bits) {
    if (bits >= 64) return ~uint64_t{0};
    return (uint64_t{1} << bits) - 1;
}

// 64x64 -> 128 multiply. MSVC has _umul128; other compilers get
// __int128 (both build targets are 64-bit).
inline void mul64x64(uint64_t a, uint64_t b, uint64_t& hi, uint64_t& lo) {
#if defined(_MSC_VER)
    lo = _umul128(a, b, &hi);
#else
    const unsigned __int128 p =
        static_cast<unsigned __int128>(a) * b;
    lo = static_cast<uint64_t>(p);
    hi = static_cast<uint64_t>(p >> 64);
#endif
}

// High 64 bits of zext(a) * zext(b).
uint64_t mulhiUU(uint64_t a, uint64_t b) {
    uint64_t hi, lo;
    mul64x64(a, b, hi, lo);
    return hi;
}
// High 64 bits of sext(a) * zext(b).
uint64_t mulhiSU(int64_t a, uint64_t b) {
    const uint64_t ua = static_cast<uint64_t>(a);
    uint64_t hi = mulhiUU(ua, b);
    if (a < 0) hi -= b;   // sext(a) = zext(a) - 2^64
    return hi;
}
// High 64 bits of sext(a) * sext(b).
uint64_t mulhiSS(int64_t a, int64_t b) {
    const uint64_t ua = static_cast<uint64_t>(a);
    const uint64_t ub = static_cast<uint64_t>(b);
    uint64_t hi = mulhiUU(ua, ub);
    if (a < 0) hi -= ub;
    if (b < 0) hi -= ua;
    return hi;
}

// GF(2) carry-less product of two 32-bit values -> 64-bit product,
// matching the Zbc convention used by the RV32 interpreter.
uint64_t clmul32(uint32_t a, uint32_t b) {
    uint64_t p = 0;
    uint64_t x = a, y = b;
    while (y) {
        if (y & 1) p ^= x;
        x <<= 1;
        y >>= 1;
    }
    return p;
}

uint64_t clzN(uint64_t v, unsigned bits) {
    v &= maskBits(bits);
    if (v == 0) return bits;
    unsigned n = 0;
    while (!((v >> (bits - 1 - n)) & 1)) ++n;
    return n;
}
uint64_t ctzN(uint64_t v, unsigned bits) {
    v &= maskBits(bits);
    if (v == 0) return bits;
    unsigned n = 0;
    while (!((v >> n) & 1)) ++n;
    return n;
}
uint64_t popcN(uint64_t v, unsigned bits) {
    v &= maskBits(bits);
    unsigned n = 0;
    while (v) { n += static_cast<unsigned>(v & 1); v >>= 1; }
    return n;
}
// ARM cls: redundant sign bits = clz(v ^ (v << 1)) within `bits`,
// EXCLUDING the sign bit itself — the all-zero operand therefore yields
// bits-1, not bits (verified vs Unicorn: vector cls .8b of 0 -> 7,
// scalar cls x?,xzr -> 63).
uint64_t clsN(uint64_t v, unsigned bits) {
    v &= maskBits(bits);
    const uint64_t y = v ^ ((v << 1) & maskBits(bits));
    return y ? clzN(y, bits) : (bits ? bits - 1 : 0);
}

// Reflected CRC over the low `nbytes` of `data`, seeded by `crc`.
// ARM crc32{b,h,w,x}{,c} semantics: the plain forms use CRC-32
// (reflected poly 0xEDB88320), the 'C' forms CRC-32C / Castagnoli
// (reflected poly 0x82F63B78) — the 'c' suffix selects the polynomial,
// it is NOT an input/output complement.
uint32_t crc32Update(uint32_t crc, uint64_t data, unsigned nbytes,
                     uint32_t poly) {
    for (unsigned i = 0; i < nbytes; ++i) {
        crc ^= static_cast<uint32_t>(data >> (8 * i)) & 0xffu;
        for (unsigned j = 0; j < 8; ++j)
            crc = (crc >> 1) ^ (poly & (0u - (crc & 1u)));
    }
    return crc;
}

// FP -> integer conversion with ARM rounding modes. `rm` follows the
// encoding carried in Insn::aux / the intrinsic detail field:
//   0 = nearest (ties to even)   1 = toward +inf   2 = toward -inf
//   3 = toward zero (fcvtz*)     4 = nearest, ties away
//   6/7 = round-to-odd (approximated as nearest — rare)
// NaN -> 0; out-of-range saturates to the destination type (AArch64
// fcvt* saturating behavior).
template <typename IT>
IT fpToInt(double d, unsigned rm) {
    if (std::isnan(d)) return IT{0};
    double r;
    switch (rm & 7) {
        case 1: r = std::ceil(d); break;
        case 2: r = std::floor(d); break;
        case 3: r = std::trunc(d); break;
        case 4: {
            const double t = std::trunc(d);
            r = (std::fabs(d - t) >= 0.5)
                    ? std::copysign(std::fabs(t) + 1.0, d) : t;
            break;
        }
        default: r = std::nearbyint(d); break;   // 0 and 6/7 approx
    }
    if constexpr (std::is_signed<IT>::value) {
        if (r >= static_cast<double>(std::numeric_limits<IT>::max()))
            return std::numeric_limits<IT>::max();
        if (r <= static_cast<double>(std::numeric_limits<IT>::lowest()))
            return std::numeric_limits<IT>::lowest();
    } else {
        if (r >= static_cast<double>(std::numeric_limits<IT>::max()))
            return std::numeric_limits<IT>::max();
        if (r <= 0.0) return IT{0};
    }
    return static_cast<IT>(r);
}

}  // namespace

// ---------------------------------------------------------------------------
// Memory
// ---------------------------------------------------------------------------

bool Arm64Emu::map(Addr base, const void* data, size_t size) {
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

bool Arm64Emu::mapStack(Addr base, size_t size) {
    if (!map(base, nullptr, size)) return false;
    stackTop_ = base + size - 16;   // AAPCS64 16-byte stack alignment
    return true;
}

bool Arm64Emu::memRead(Addr addr, uint32_t size, uint64_t& out) const {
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

bool Arm64Emu::read(Addr addr, uint32_t size, uint64_t& out) const {
    return memRead(addr, size, out);
}

bool Arm64Emu::memWrite(Addr addr, uint32_t size, uint64_t val) {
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
                r.bytes[a - r.base] =
                    static_cast<uint8_t>(val >> (8 * i));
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
            Arm64MemWriteRecord{addr, size, oldVal, val & m});
    }
    return true;
}

bool Arm64Emu::write(Addr addr, uint32_t size, uint64_t val) {
    return memWrite(addr, size, val);
}

// ---------------------------------------------------------------------------
// Registers / run control
// ---------------------------------------------------------------------------

uint64_t Arm64Emu::reg(uint32_t id) const {
    if (id == 32) return 0;    // xzr: architecturally hard-wired
    if (id >= 0x4000 && id < 0x4020) return vregs_[id - 0x4000][0];
    const auto it = regs_.find(id);
    return it == regs_.end() ? 0 : it->second;
}

void Arm64Emu::setReg(uint32_t id, uint64_t v) {
    if (id == 32) return;     // xzr writes are dropped
    noteRegOld(id);
    if (id >= 0x4000 && id < 0x4020) {
        // Scalar view of a v register: upper 64 bits zeroed, matching
        // AArch64 scalar SIMD&FP write semantics.
        vregs_[id - 0x4000][0] = v;
        vregs_[id - 0x4000][1] = 0;
        return;
    }
    regs_[id] = v;
}

void Arm64Emu::reset(Addr entry, const std::vector<uint64_t>& args) {
    regs_.clear();
    for (auto& v : vregs_) v[0] = v[1] = 0;
    pc_ = entry;
    steps_ = 0;
    callPending_ = false;
    lastError_.clear();
    memFault_ = false;
    setReg(31, haltPc_);                          // x30/lr = sentinel
    if (stackTop_ != 0) setReg(33, stackTop_);    // sp
    for (size_t i = 0; i < args.size() && i < 8; ++i)
        setReg(static_cast<uint32_t>(i) + 1, args[i]);   // x0..x7
    // A reset starts a new execution: old trace records' step numbering
    // and base state no longer apply.
    clearTrace();
}

Arm64Emu::Result Arm64Emu::run(Addr entry,
                               const std::vector<uint64_t>& args,
                               uint64_t stepBudget) {
    Result res;
    reset(entry, args);
    for (;;) {
        const int rc = step(stepBudget);
        if (rc == 0) continue;
        res.pc = pc_;
        res.steps = steps_;
        res.x0 = reg(1);
        switch (rc) {
            case 1:  res.ok = true; break;
            case -3: res.syscall = true; break;
            case -4: res.unsupported = true; break;
            default: res.faulted = true; break;   // -1, -2
        }
        return res;
    }
}

int Arm64Emu::step(uint64_t stepBudget) {
    // Trace hook: stage per-step undo collection. inStep_ gates the
    // memWrite/setReg hooks so host pokes stay silent. rc == 1 is the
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

int Arm64Emu::stepExec(uint64_t stepBudget) {
    if (pc_ == haltPc_) return 1;
    if (steps_ >= stepBudget) return -2;

    // Fetch one A64 instruction (always 4 bytes, little-endian).
    uint64_t raw = 0;
    if (!memRead(pc_, 4, raw)) {
        lastError_ = "arm64 emu: instruction fetch fault at pc " +
                     std::to_string(pc_);
        return -1;
    }
    const uint32_t word = static_cast<uint32_t>(raw);
    // Stage the fetched insn bytes for the trace record (A64 insns are
    // always 4 bytes). Done before decode so even undecodable words are
    // captured; a fetch fault above leaves traceInsnLen_ == 0.
    if (traceOn_) {
        traceInsnLen_ = 4;
        for (uint32_t i = 0; i < 4; ++i)
            traceInsn_[i] = static_cast<uint8_t>(word >> (8 * i));
    }

    arm64::Insn insn;
    insn.pc = pc_;
    insn.word = word;
    if (auto d = arm64::decodeInsn(pc_, word, insn); !d) {
        lastError_ = "arm64 emu: decode failed at pc " +
                     std::to_string(pc_) + ": " + d.error;
        return -1;
    }
    const LiftedInsn lifted = arm64::liftInsn(insn);

    // Exclusive-load / CAS / LSE-atomic accesses require NATURAL alignment:
    // hardware raises an alignment fault on a misaligned address (Unicorn:
    // UC_ERR_EXCEPTION -> FAULT), unlike normal ldr/str which permit
    // unaligned accesses. The IR cannot express the fault, so pre-check
    // every address these ops touch. Exclusive pairs align to the PAIR
    // width (ldxp x needs 16B, ldxp w needs 8B — verified vs Unicorn);
    // single accesses align to the element width.
    //
    // The check applies only to the RESERVATION loads (aux kinds
    // 4=ldxr, 5=ldaxr, 10=ldxp, 11=ldaxp). The acquire/release forms
    // ldar/ldlar (aux 6/7) are plain loads + ordering — Unicorn executes
    // them at ANY alignment (re-probed on 2.1.4) and so does hardware
    // absent SCTLR.A, so they must NOT be alignment-checked here.
    // Exclusive STORES are exempt: their access only happens when the
    // reservation matches (unmodeled — see the Op::Exclusive lift
    // comment), and Unicorn skips the access entirely when no
    // reservation is held.
    const bool alignCheck =
        (insn.op == arm64::Op::Cas || insn.op == arm64::Op::Atomic ||
         (insn.op == arm64::Op::Exclusive && insn.isLoad &&
          !(insn.aux == 6 || insn.aux == 7)));
    if (alignCheck) {
        // The lifter stages base/operand snapshots into scratch pseudo-
        // registers (arm64_lift.cpp kArmTmp/kArmTmp2 = 0x1000/0x1001) via
        // leading Assign stmts. This pre-check evaluates address exprs
        // BEFORE stmt execution, so Reg(kArmTmp) inside them would read
        // stale scratch state — run the leading pure scratch assigns
        // first. (Values containing Loads are left for execStmt.)
        constexpr uint32_t kArmTmp = 0x1000;
        constexpr uint32_t kArmTmp2 = 0x1001;
        auto pureScratch = [](const ExprPtr& e,
                              const auto& self) -> bool {
            if (!e) return true;
            if (e->kind == Expr::Kind::Load) return false;
            if (!self(e->lhs, self) || !self(e->rhs, self) ||
                !self(e->selElse, self)) return false;
            for (const auto& a : e->args)
                if (!self(a, self)) return false;
            return true;
        };
        for (const Stmt& s : lifted.stmts) {
            if (s.kind == StmtKind::Assign && s.value &&
                (s.dst == kArmTmp || s.dst == kArmTmp2) &&
                pureScratch(s.value, pureScratch)) {
                uint64_t v = 0;
                if (!evalExprDepth(s.value, v, 0)) break;
                setReg(s.dst, v);
            } else {
                break;   // scratch assigns are always emitted first
            }
        }
        // For exclusive loads, gather every Load address and check the
        // LOWEST one against the pair width (the second element's
        // element-alignment follows from the pair rule).
        const uint32_t elemW = uint32_t{1} << insn.size;   // 1,2,4,8
        const uint32_t reqW =
            (insn.op == arm64::Op::Exclusive && insn.isPair)
                ? elemW * 2 : elemW;
        uint64_t baseAddr = ~uint64_t{0};
        bool misaligned = false;
        std::vector<ExprPtr> wl;
        for (const Stmt& s : lifted.stmts) {
            if (s.kind == StmtKind::Assign && s.value) {
                wl.push_back(s.value);
            } else if (s.kind == StmtKind::Store) {
                wl.push_back(s.addr);
                if (s.value) wl.push_back(s.value);
                uint64_t a = 0;
                const uint32_t w = s.width ? s.width : 8;
                if (w >= 1 && w <= 8 &&
                    evalExprDepth(s.addr, a, 0) && (a % w) != 0)
                    misaligned = true;
            }
        }
        while (!wl.empty() && !misaligned) {
            const ExprPtr e = std::move(wl.back());
            wl.pop_back();
            if (!e) continue;
            if (e->kind == Expr::Kind::Load) {
                uint64_t a = 0;
                const uint32_t w = e->width ? e->width : 8;
                if (w >= 1 && w <= 8 &&
                    evalExprDepth(e->lhs, a, 0)) {
                    if (insn.op == arm64::Op::Exclusive) {
                        if (a < baseAddr) baseAddr = a;
                    } else if ((a % w) != 0) {
                        misaligned = true;
                    }
                }
            }
            wl.push_back(e->lhs);
            wl.push_back(e->rhs);
            wl.push_back(e->selElse);
            for (const auto& arg : e->args) wl.push_back(arg);
        }
        if (insn.op == arm64::Op::Exclusive && baseAddr != ~uint64_t{0} &&
            (baseAddr % reqW) != 0)
            misaligned = true;
        if (misaligned) {
            memFault_ = true;
            lastError_ = "arm64 emu: misaligned exclusive/atomic access " +
                         std::to_string(pc_);
            return -1;
        }
    }

    callPending_ = false;
    memFault_ = false;
    for (const Stmt& s : lifted.stmts) {
        if (!execStmt(s, insn, pc_)) {
            if (memFault_) return -1;
            return -4;    // evalExpr unsupported node
        }
        if (s.kind == StmtKind::Syscall) {
            // Exclusive/CAS/LSE-atomic markers are single-hart NOPs: the
            // real load/store stmts already ran. Everything else
            // (svc/brk/msr/mrs/hint/barriers/daif/eret/drps) is an
            // exception/system stop.
            if (insn.op == arm64::Op::Exclusive ||
                insn.op == arm64::Op::Cas ||
                insn.op == arm64::Op::Atomic)
                continue;
            lastError_ = "arm64 emu: exception/system instruction at pc " +
                         std::to_string(pc_);
            return -3;
        }
    }

    ++steps_;

    // A Call stmt overrides the terminator (the lifter emits Call + Fall
    // for bl / blr x30: link write is implicit in the Call).
    if (callPending_) {
        pc_ = callTarget_;
        return 0;
    }
    switch (lifted.term.kind) {
        case TermKind::Fall:
            pc_ += 4;
            break;
        case TermKind::Jump:
        case TermKind::TailCall:
            pc_ = lifted.term.target;
            break;
        case TermKind::CondJump: {
            uint64_t c = 0;
            if (!evalExpr(lifted.term.cond, c)) return -4;
            pc_ = (c != 0) ? lifted.term.target : lifted.term.fallthrough;
            break;
        }
        case TermKind::IndirectJump: {
            if (lifted.term.cond) {
                // Conditional indirect: `if (cond) goto *targetExpr`
                // else fall through.
                uint64_t c = 0;
                if (!evalExpr(lifted.term.cond, c)) return -4;
                if (c == 0) {
                    pc_ = lifted.term.fallthrough;
                    break;
                }
            }
            uint64_t t = 0;
            if (!evalExpr(lifted.term.targetExpr, t)) return -4;
            pc_ = t;
            break;
        }
        case TermKind::Return:
            // ret -> pc = x30 (bl/blr primed it; reset() set it to
            // haltPc_, so returning from the entry frame halts).
            pc_ = reg(31);
            break;
    }
    return 0;
}

// ---------------------------------------------------------------------------
// Stmt execution
// ---------------------------------------------------------------------------

bool Arm64Emu::execStmt(const Stmt& s, const arm64::Insn& insn, Addr pc) {
    (void)insn;
    switch (s.kind) {
        case StmtKind::Assign: {
            if (s.dst >= 0x4000 && s.dst < 0x4020) {
                // Vector register destination: evaluate at full width.
                // The lifter's kIntrinsicA64 fallback marker (packed
                // vecSel >= 0x1000) does not carry the U/opcode fields,
                // so those go through evalVecInsn which re-decodes the
                // operation from the instruction itself.
                uint64_t w[4] = {0, 0, 0, 0};
                bool okv;
                if (s.value && s.value->kind == Expr::Kind::Intrinsic &&
                    s.value->auxOp == 0x200 && !s.value->args.empty() &&
                    s.value->args.back()->kind == Expr::Kind::Imm &&
                    s.value->args.back()->imm >= 0x1000) {
                    okv = evalVecInsn(insn, w);
                } else {
                    okv = evalWide(s.value, w, 0);
                }
                if (!okv) return false;
                // Scalar-FP producers write only the low element and
                // zero the rest of the register; vector producers keep
                // the full 128 bits.
                unsigned keep = 128;
                switch (insn.op) {
                    case arm64::Op::FpMoveImm:
                    case arm64::Op::FpArith:
                    case arm64::Op::FpFma:
                    case arm64::Op::FpCondSel:
                        keep = insn.invert ? 64 : 32;
                        break;
                    case arm64::Op::FpUnary:
                        // Result width follows the DESTINATION format:
                        // fcvt d<-s (opc 5) is 64-bit even though the
                        // source ftype is S; fcvt s<-d (opc 4) is 32.
                        // frint*/fabs/fneg/fsqrt/fmov keep ftype width.
                        if (insn.opc == 4) keep = 32;
                        else if (insn.opc == 5) keep = 64;
                        else keep = insn.invert ? 64 : 32;
                        break;
                    case arm64::Op::FpCvt:
                        // int->FP writes an FP reg at ftype width; the
                        // FP->int and fmov-general forms write GPRs and
                        // never reach this path.
                        keep = insn.invert ? 64 : 32;
                        break;
                    default:
                        break;
                }
                if (keep < 128) {
                    const uint64_t m =
                        keep >= 64 ? ~uint64_t{0}
                                   : ((uint64_t{1} << keep) - 1);
                    w[0] &= m;
                    if (keep <= 64) w[1] = 0;
                }
                w[2] = w[3] = 0;
                // Vector writes bypass setReg — record undo data here.
                noteRegOld(s.dst);
                vregs_[s.dst - 0x4000][0] = w[0];
                vregs_[s.dst - 0x4000][1] = w[1];
                return true;
            }
            uint64_t v = 0;
            if (!evalExpr(s.value, v)) return false;
            setReg(s.dst, v);
            return true;
        }
        case StmtKind::Store: {
            // Per-lane masked stores (x86 AVX-512) are not modeled: the
            // ARM64 lifter never produces them, but refuse rather than
            // execute an unconditional write if one ever appears.
            if (s.mask) return false;
            uint64_t addr = 0, val = 0;
            if (!evalExpr(s.addr, addr)) return false;
            if (!evalExpr(s.value, val)) return false;
            // `width` is the access size in bytes (1,2,4,8).
            if (!memWrite(addr, s.width ? s.width : 8, val)) {
                memFault_ = true;
                lastError_ = "arm64 emu: store fault at pc " +
                             std::to_string(pc);
                return false;
            }
            return true;
        }
        case StmtKind::Call: {
            // Conditional call (`if (cond) call ...`): a false
            // condition skips the call entirely — no link write, no
            // jump; execution continues with the next statement.
            if (s.cond) {
                uint64_t c = 0;
                if (!evalExpr(s.cond, c)) return false;
                if (c == 0) return true;
            }
            // AAPCS64 link: x30 = pc+4, then jump to callee. Evaluate the
            // target BEFORE writing the link register (blr x30 reads
            // the old x30).
            uint64_t target = 0;
            if (!evalExpr(s.callee, target)) return false;
            setReg(31, pc + 4);
            callPending_ = true;
            callTarget_ = target;
            return true;
        }
        case StmtKind::Syscall:
            // Filtered by the caller (step) via insn.op; reaching here
            // means "continue" was already chosen.
            return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
// Expr evaluation
// ---------------------------------------------------------------------------

bool Arm64Emu::evalExpr(const ExprPtr& e, uint64_t& out) {
    return evalExprDepth(e, out, 0);
}

bool Arm64Emu::evalExprDepth(const ExprPtr& e, uint64_t& out, int depth) {
    if (!e || depth > 128) {
        lastError_ = "arm64 emu: malformed or too-deep expression";
        return false;
    }
    switch (e->kind) {
        case Expr::Kind::Imm:
            out = static_cast<uint64_t>(e->imm);
            return true;
        case Expr::Kind::Reg:
            out = reg(e->reg);
            return true;
        case Expr::Kind::Ssa:
            lastError_ = "arm64 emu: SSA id in unoptimized IR";
            return false;
        case Expr::Kind::Opaque:
            lastError_ = "arm64 emu: opaque expression";
            return false;
        case Expr::Kind::FImm:
            out = static_cast<uint64_t>(e->imm);
            return true;
        case Expr::Kind::Load: {
            uint64_t addr = 0;
            if (!evalExprDepth(e->lhs, addr, depth + 1)) return false;
            const uint32_t w = e->width ? e->width : 8;
            if (w > 8) {
                lastError_ = "arm64 emu: bad load width";
                return false;
            }
            if (!memRead(addr, w, out)) {
                memFault_ = true;
                lastError_ = "arm64 emu: load fault";
                return false;
            }
            const unsigned bits = w * 8;
            if (e->signExt && bits < 64) {
                const uint64_t m = uint64_t{1} << (bits - 1);
                out = (out ^ m) - m;    // sign-extend from `bits`
            } else if (bits < 64) {
                out &= maskBits(bits);
            }
            return true;
        }
        case Expr::Kind::Select: {
            uint64_t c = 0;
            if (!evalExprDepth(e->lhs, c, depth + 1)) return false;
            return evalExprDepth(c ? e->rhs : e->selElse, out, depth + 1);
        }
        case Expr::Kind::Extract: {
            // Lane extracts above bit 63 (vector high halves, `ext`
            // windows) need the wide evaluator; scalar contexts only
            // consume the low 64 bits of the result.
            const unsigned ew = e->bits ? e->bits : 64;
            if (e->loBit >= 64 || e->loBit + ew > 64) {
                uint64_t w[4];
                if (!evalWide(e, w, depth + 1)) return false;
                out = w[0];
                return true;
            }
            uint64_t v = 0;
            if (!evalExprDepth(e->lhs, v, depth + 1)) return false;
            const unsigned w = ew;
            out = (v >> e->loBit) & maskBits(w);
            return true;
        }
        case Expr::Kind::Concat: {
            // hi:lo join. Values are 64-bit containers: only the low
            // 64 bits of the result are representable, so vector lanes
            // wider than 64 bits truncate (documented limitation).
            uint64_t hi = 0, lo = 0;
            if (!evalExprDepth(e->lhs, hi, depth + 1)) return false;
            if (!evalExprDepth(e->rhs, lo, depth + 1)) return false;
            unsigned loW = concatLoWidth(e);
            if (loW == 0) loW = e->rhs->bits ? e->rhs->bits : 64;
            if (loW == 64 && concatLoWidth(e) == 0 && !e->rhs->bits &&
                e->bits && e->bits < 128)
                loW = e->bits / 2;    // best-effort split of total width
            if (loW >= 64) {
                out = lo;
            } else {
                unsigned hiLaneW = 64 - loW;
                if (const unsigned hw = concatHiWidth(e))
                    hiLaneW = std::min(hiLaneW, hw);
                out = ((hi & maskBits(hiLaneW)) << loW) |
                      (lo & maskBits(loW));
            }
            return true;
        }
        case Expr::Kind::ZeroExt: {
            uint64_t v = 0;
            if (!evalExprDepth(e->lhs, v, depth + 1)) return false;
            const unsigned w = e->bits ? e->bits : 64;
            out = (w >= 64) ? v : (v & maskBits(w));
            return true;
        }
        case Expr::Kind::SignExt: {
            uint64_t v = 0;
            if (!evalExprDepth(e->lhs, v, depth + 1)) return false;
            const unsigned sw = signExtSourceWidth(e);
            const unsigned tw = e->bits ? e->bits : 64;
            if (sw == 0 || sw >= 64) {
                out = (tw >= 64) ? v : (v & maskBits(tw));
                return true;
            }
            const uint64_t m = uint64_t{1} << (sw - 1);
            v &= maskBits(sw);
            const int64_t sv = static_cast<int64_t>((v ^ m) - m);
            out = static_cast<uint64_t>(sv);
            if (tw < 64) out &= maskBits(tw);
            return true;
        }
        case Expr::Kind::Flag:
            return evalFlag(e, out, depth);
        case Expr::Kind::Intrinsic:
            return evalIntrinsic(e, out);
        case Expr::Kind::Fma: {
            uint64_t a = 0, b = 0, c = 0;
            if (!evalExprDepth(e->lhs, a, depth + 1)) return false;
            if (!evalExprDepth(e->rhs, b, depth + 1)) return false;
            if (!evalExprDepth(e->selElse, c, depth + 1)) return false;
            const uint32_t w = e->width ? e->width : 8;
            out = static_cast<uint64_t>(fp::fmaBits(
                e->fmaOp, w, static_cast<int64_t>(a),
                static_cast<int64_t>(b), static_cast<int64_t>(c)));
            return true;
        }
        case Expr::Kind::Bin:
            return evalBin(e, out, depth);
        case Expr::Kind::Un:
            return evalUn(e, out, depth);
    }
    lastError_ = "arm64 emu: unknown expr kind";
    return false;
}

// FlagOp nodes: 1-bit flag results. The arm64 lifter only emits these
// inside saturating vector ops (an unsupported path anyway); evaluate
// them at 64-bit container width defensively.
bool Arm64Emu::evalFlag(const ExprPtr& e, uint64_t& out, int depth) {
    uint64_t a = 0, b = 0;
    if (!evalExprDepth(e->lhs, a, depth + 1) ||
        !evalExprDepth(e->rhs, b, depth + 1))
        return false;
    switch (static_cast<FlagOp>(e->auxOp)) {
        case FlagOp::CarryAdd:
            out = (a + b) < a ? 1 : 0;      // unsigned wrap-around
            return true;
        case FlagOp::CarrySub:
            out = a < b ? 1 : 0;            // unsigned borrow
            return true;
        case FlagOp::OverflowAdd: {
            const int64_t sa = static_cast<int64_t>(a);
            const int64_t sb = static_cast<int64_t>(b);
            const int64_t r = sa + sb;
            out = ((sa ^ r) & (sb ^ r)) < 0 ? 1 : 0;
            return true;
        }
        case FlagOp::OverflowSub: {
            const int64_t sa = static_cast<int64_t>(a);
            const int64_t sb = static_cast<int64_t>(b);
            const int64_t r = sa - sb;
            out = ((sa ^ sb) & (sa ^ r)) < 0 ? 1 : 0;
            return true;
        }
    }
    lastError_ = "arm64 emu: unknown FlagOp";
    return false;
}

bool Arm64Emu::evalBin(const ExprPtr& e, uint64_t& out, int depth) {
    uint64_t a = 0, b = 0;
    if (!evalExprDepth(e->lhs, a, depth + 1) ||
        !evalExprDepth(e->rhs, b, depth + 1))
        return false;
    const int64_t sa = static_cast<int64_t>(a);
    const int64_t sb = static_cast<int64_t>(b);
    switch (e->binOp) {
        case BinOp::Add: out = a + b; return true;
        case BinOp::Sub: out = a - b; return true;
        case BinOp::Mul: out = a * b; return true;
        case BinOp::MulH:  out = mulhiSS(sa, sb); return true;
        case BinOp::MulHU: out = mulhiUU(a, b); return true;
        case BinOp::MulHSU: out = mulhiSU(sa, b); return true;
        case BinOp::Div:
        case BinOp::DivU:
            if (e->binOp == BinOp::DivU) {
                out = b == 0 ? 0 : a / b;
            } else {
                if (b == 0) { out = 0; return true; }
                if (sa == INT64_MIN && sb == -1) { out = a; return true; }
                out = static_cast<uint64_t>(sa / sb);
            }
            return true;
        case BinOp::Rem:
        case BinOp::RemU:
            if (e->binOp == BinOp::RemU) {
                out = b == 0 ? a : a % b;
            } else {
                if (b == 0) { out = a; return true; }
                if (sa == INT64_MIN && sb == -1) { out = 0; return true; }
                out = static_cast<uint64_t>(sa % sb);
            }
            return true;
        case BinOp::And: out = a & b; return true;
        case BinOp::Or:  out = a | b; return true;
        case BinOp::Xor: out = a ^ b; return true;
        case BinOp::Shl: out = a << (b & 63); return true;
        case BinOp::Shr: out = a >> (b & 63); return true;
        case BinOp::Sar: out = static_cast<uint64_t>(sa >> (b & 63));
            return true;
        case BinOp::Eq:  out = (a == b) ? 1 : 0; return true;
        case BinOp::Ne:  out = (a != b) ? 1 : 0; return true;
        case BinOp::Lt:  out = (sa < sb) ? 1 : 0; return true;
        case BinOp::Le:  out = (sa <= sb) ? 1 : 0; return true;
        case BinOp::Gt:  out = (sa > sb) ? 1 : 0; return true;
        case BinOp::Ge:  out = (sa >= sb) ? 1 : 0; return true;
        case BinOp::LtU: out = (a < b) ? 1 : 0; return true;
        case BinOp::LeU: out = (a <= b) ? 1 : 0; return true;
        case BinOp::GtU: out = (a > b) ? 1 : 0; return true;
        case BinOp::GeU: out = (a >= b) ? 1 : 0; return true;
        case BinOp::Clmul:
        case BinOp::ClmulH:
        case BinOp::ClmulR: {
            // Zbc convention (as in interp.cpp): 32x32 -> 64 GF(2)
            // product; Clmul=[31:0], ClmulR=[62:31], ClmulH=[63:32].
            const uint64_t p = clmul32(static_cast<uint32_t>(a),
                                       static_cast<uint32_t>(b));
            out = e->binOp == BinOp::Clmul  ? (p & 0xffffffffull)
                : e->binOp == BinOp::ClmulR ? ((p >> 31) & 0xffffffffull)
                                            : ((p >> 32) & 0xffffffffull);
            return true;
        }
        default:
            break;
    }
    // FP binops: operands/results are raw IEEE bit patterns.
    return evalFpBin(e->binOp, a, b, out);
}

// Scalar FP binops via dc::fp semantics (mirrors evalFpBin in ir.cpp).
// Width 4 = single precision, 8 = double.
bool Arm64Emu::evalFpBin(BinOp op, uint64_t a, uint64_t b,
                         uint64_t& out) {
    const uint32_t w = fpBinWidth(op);
    if (w == 0) {
        lastError_ = "arm64 emu: unsupported binary op";
        return false;
    }
    const double da = fp::bitsToDouble(static_cast<int64_t>(a), w);
    const double db = fp::bitsToDouble(static_cast<int64_t>(b), w);
    const bool single = (w == 4);
    const uint64_t nanBits = static_cast<uint64_t>(fp::canonicalNan(w));
    switch (op) {
        case BinOp::FAddS: case BinOp::FAddD: {
            if (single) {
                const float fr = static_cast<float>(da) +
                                 static_cast<float>(db);
                if (std::isnan(fr)) { out = nanBits; return true; }
                out = static_cast<uint64_t>(
                    fp::doubleToBits(static_cast<double>(fr), 4));
            } else {
                const double r = da + db;
                if (std::isnan(r)) { out = nanBits; return true; }
                out = static_cast<uint64_t>(fp::doubleToBits(r, 8));
            }
            return true;
        }
        case BinOp::FSubS: case BinOp::FSubD: {
            if (single) {
                const float fr = static_cast<float>(da) -
                                 static_cast<float>(db);
                if (std::isnan(fr)) { out = nanBits; return true; }
                out = static_cast<uint64_t>(
                    fp::doubleToBits(static_cast<double>(fr), 4));
            } else {
                const double r = da - db;
                if (std::isnan(r)) { out = nanBits; return true; }
                out = static_cast<uint64_t>(fp::doubleToBits(r, 8));
            }
            return true;
        }
        case BinOp::FMulS: case BinOp::FMulD: {
            if (single) {
                const float fr = static_cast<float>(da) *
                                 static_cast<float>(db);
                if (std::isnan(fr)) { out = nanBits; return true; }
                out = static_cast<uint64_t>(
                    fp::doubleToBits(static_cast<double>(fr), 4));
            } else {
                const double r = da * db;
                if (std::isnan(r)) { out = nanBits; return true; }
                out = static_cast<uint64_t>(fp::doubleToBits(r, 8));
            }
            return true;
        }
        case BinOp::FDivS: case BinOp::FDivD: {
            if (single) {
                const float fr = static_cast<float>(da) /
                                 static_cast<float>(db);
                if (std::isnan(fr)) { out = nanBits; return true; }
                out = static_cast<uint64_t>(
                    fp::doubleToBits(static_cast<double>(fr), 4));
            } else {
                const double r = da / db;
                if (std::isnan(r)) { out = nanBits; return true; }
                out = static_cast<uint64_t>(fp::doubleToBits(r, 8));
            }
            return true;
        }
        case BinOp::FMinS: case BinOp::FMinD:
            out = static_cast<uint64_t>(fp::minMaxBits(da, db, false, w));
            return true;
        case BinOp::FMaxS: case BinOp::FMaxD:
            out = static_cast<uint64_t>(fp::minMaxBits(da, db, true, w));
            return true;
        case BinOp::FSGnjS: case BinOp::FSGnjD:
        case BinOp::FSGnjnS: case BinOp::FSGnjnD:
        case BinOp::FSGnjxS: case BinOp::FSGnjxD: {
            const uint64_t signMask = single ? 0x80000000ull
                                             : 0x8000000000000000ull;
            const uint64_t am = a & (single ? 0xffffffffull : ~0ull);
            const uint64_t bm = b & (single ? 0xffffffffull : ~0ull);
            const bool bs = (bm & signMask) != 0;
            uint64_t r = am & ~signMask;
            switch (op) {
                case BinOp::FSGnjS: case BinOp::FSGnjD:
                    if (bs) r |= signMask; break;
                case BinOp::FSGnjnS: case BinOp::FSGnjnD:
                    if (!bs) r |= signMask; break;
                default:
                    if (((am & signMask) != 0) != bs) r |= signMask;
                    break;
            }
            out = r;
            return true;
        }
        case BinOp::FEqS: case BinOp::FEqD:
            out = (da == db) ? 1 : 0;
            return true;
        case BinOp::FLtS: case BinOp::FLtD:
            out = (da < db && !std::isnan(da) && !std::isnan(db)) ? 1 : 0;
            return true;
        case BinOp::FLeS: case BinOp::FLeD:
            out = (da <= db && !std::isnan(da) && !std::isnan(db)) ? 1 : 0;
            return true;
        default:
            break;
    }
    lastError_ = "arm64 emu: unsupported FP binop";
    return false;
}

bool Arm64Emu::evalUn(const ExprPtr& e, uint64_t& out, int depth) {
    uint64_t v = 0;
    if (!evalExprDepth(e->lhs, v, depth + 1)) return false;
    switch (e->unOp) {
        case UnOp::Neg:     out = 0 - v; return true;
        case UnOp::LogNot:  out = (v == 0) ? 1 : 0; return true;
        case UnOp::BitNot:  out = ~v; return true;
        case UnOp::Clz:
            out = clzN(v, countOpWidth(e) ? countOpWidth(e) : 64);
            return true;
        case UnOp::Ctz:
            out = ctzN(v, countOpWidth(e) ? countOpWidth(e) : 64);
            return true;
        case UnOp::CPop:
            out = popcN(v, countOpWidth(e) ? countOpWidth(e) : 64);
            return true;
        case UnOp::Rev8:
#if defined(_MSC_VER)
            out = _byteswap_uint64(v);
#else
            out = __builtin_bswap64(v);
#endif
            return true;
        // FP bit moves between register files (raw patterns).
        case UnOp::FMvXW:   out = v & 0xffffffffull; return true;
        case UnOp::FMvWX:   out = v & 0xffffffffull; return true;
        default:
            break;
    }
    // FP unary ops (FSqrt/FClass/FCvt*).
    return evalFpUn(e->unOp, v, out);
}

bool Arm64Emu::evalFpUn(UnOp op, uint64_t v, uint64_t& out) {
    switch (op) {
        case UnOp::FSqrtS:
            out = static_cast<uint64_t>(fp::sqrtBits(
                static_cast<int64_t>(v & 0xffffffffull), 4));
            return true;
        case UnOp::FSqrtD:
            out = static_cast<uint64_t>(fp::sqrtBits(
                static_cast<int64_t>(v), 8));
            return true;
        case UnOp::FClassS:
            out = static_cast<uint64_t>(fp::classBits(
                static_cast<int64_t>(v & 0xffffffffull), 4));
            return true;
        case UnOp::FClassD:
            out = static_cast<uint64_t>(fp::classBits(
                static_cast<int64_t>(v), 8));
            return true;
        case UnOp::FCvtSD: {   // double -> single (fcvt.s.d)
            const double d = fp::bitsToDouble(static_cast<int64_t>(v), 8);
            out = static_cast<uint64_t>(fp::doubleToBits(d, 4));
            return true;
        }
        case UnOp::FCvtDS: {   // single -> double (fcvt.d.s)
            const double d = fp::bitsToDouble(static_cast<int64_t>(v), 4);
            out = static_cast<uint64_t>(fp::doubleToBits(d, 8));
            return true;
        }
        // int32 -> FP: FCvtSW/SWU produce single, FCvtDW/DWU double.
        case UnOp::FCvtSW: case UnOp::FCvtSWU: {
            const double d = (op == UnOp::FCvtSWU)
                ? static_cast<double>(static_cast<uint32_t>(v))
                : static_cast<double>(static_cast<int32_t>(v));
            out = static_cast<uint64_t>(fp::doubleToBits(d, 4));
            return true;
        }
        case UnOp::FCvtDW: case UnOp::FCvtDWU: {
            const double d = (op == UnOp::FCvtDWU)
                ? static_cast<double>(static_cast<uint32_t>(v))
                : static_cast<double>(static_cast<int32_t>(v));
            out = static_cast<uint64_t>(fp::doubleToBits(d, 8));
            return true;
        }
        // FP bit moves between register files (raw patterns) — also
        // reachable here via the vector-eval Un path (fmov s<->w).
        case UnOp::FMvXW: case UnOp::FMvWX:
            out = v & 0xffffffffull;
            return true;
        // FP -> int32, fcvtz (round toward zero): FCvtWS/WUS read a
        // single, FCvtWD/WUD read a double.
        case UnOp::FCvtWS: case UnOp::FCvtWUS: {
            const double d = fp::bitsToDouble(static_cast<int64_t>(v), 4);
            out = static_cast<uint64_t>((op == UnOp::FCvtWUS)
                ? fpToInt<uint32_t>(d, 3)
                : static_cast<uint32_t>(fpToInt<int32_t>(d, 3)));
            return true;
        }
        case UnOp::FCvtWD: case UnOp::FCvtWUD: {
            const double d = fp::bitsToDouble(static_cast<int64_t>(v), 8);
            out = static_cast<uint64_t>((op == UnOp::FCvtWUD)
                ? fpToInt<uint32_t>(d, 3)
                : static_cast<uint32_t>(fpToInt<int32_t>(d, 3)));
            return true;
        }
        default:
            break;
    }
    lastError_ = "arm64 emu: unsupported unary op";
    return false;
}

// ---------------------------------------------------------------------------
// kIntrinsicA64 evaluation
// ---------------------------------------------------------------------------
// Selector packing (arm64_lift.cpp / arm64_common.hpp):
//   scalar 1-src ops : sel(sub,is64) = (sub<<1)|is64, sub 0..19
//                      (0=rbit 1=rev16 2=rev32 3=rev 4=clz 5=cls
//                       6=ror(reg) 7=fabs 8..18=frint* 19=fjcvtzs)
//   mov64 detail     : 0x100 | (toFp ? 0x200 : 0)
//   FP cvt detail    : bit0 intIs64, bit1 toFp, bit2 uns, bits[3:5] rm,
//                      bits[6:7] fp width (0=S,1=D), bit10 fixed-point
//   CRC32 family     : (7<<8)|idx, idx 0..7 = b,h,w,x,cb,ch,cw,cx
//   vector ops       : vecSel = (sub<<12)|... -> unsupported
//
// Dispatch caveat: cvt details below 0x28 collide numerically with the
// scalar selector range and are interpreted as scalar ops (scalar
// selectors are far more common); details >= 0x28 decode as cvt.
// Fixed-point cvt arrives as {src, Imm(detail), Imm(fbits)} — three
// args — while register ror is {a, amt, Imm(sel)}; the middle arg being
// a bare Imm distinguishes them (ror's amount is always a Bin node).

bool Arm64Emu::evalFpCvtDetail(uint64_t detail, uint64_t src,
                               uint64_t fbits, bool hasFbits,
                               uint64_t& out) {
    const bool intIs64 = (detail & 0x1) != 0;
    const bool toFp = (detail & 0x2) != 0;
    const bool uns = (detail & 0x4) != 0;
    const unsigned rm = static_cast<unsigned>((detail >> 3) & 7);
    const unsigned fpw = static_cast<unsigned>((detail >> 6) & 3);
    const bool fixed = (detail & 0x400) != 0;
    const unsigned sw = intIs64 ? 64 : 32;
    const uint32_t fw = (fpw == 1) ? 8 : 4;
    const int fb = (fixed && hasFbits && fbits < 64)
                       ? static_cast<int>(fbits) : 0;
    if (toFp) {
        double d;
        if (sw == 64) {
            d = uns ? static_cast<double>(src)
                    : static_cast<double>(static_cast<int64_t>(src));
        } else {
            d = uns ? static_cast<double>(static_cast<uint32_t>(src))
                    : static_cast<double>(static_cast<int32_t>(src));
        }
        // int -> fp rounding: scvtf/ucvtf honor FPCR (nearest default);
        // the rm field only varies for the fixed-point/rounding forms,
        // approximated as nearest.
        if (fb) d = std::ldexp(d, -fb);
        out = static_cast<uint64_t>(fp::doubleToBits(d, fw));
        return true;
    }
    // FP -> int.
    double d = fp::bitsToDouble(static_cast<int64_t>(src), fw);
    if (fb) d = std::ldexp(d, fb);
    if (std::isnan(d)) { out = 0; return true; }
    if (sw == 64) {
        double r;
        switch (rm) {
            case 1: r = std::ceil(d); break;
            case 2: r = std::floor(d); break;
            case 3: r = std::trunc(d); break;
            case 4: {
                // fcvtas/fcvtau: ties away from zero.
                const double t = std::trunc(d);
                r = (std::fabs(d - t) >= 0.5)
                        ? std::copysign(std::fabs(t) + 1.0, d) : t;
                break;
            }
            default: r = std::nearbyint(d); break;
        }
        if (uns) {
            if (r <= 0.0) { out = 0; return true; }
            if (r >= 18446744073709551615.0) {
                out = ~uint64_t{0}; return true;
            }
            out = static_cast<uint64_t>(r);
        } else {
            if (r >= 9223372036854775807.0) {
                out = static_cast<uint64_t>(INT64_MAX); return true;
            }
            if (r <= -9223372036854775808.0) {
                out = static_cast<uint64_t>(INT64_MIN); return true;
            }
            out = static_cast<uint64_t>(static_cast<int64_t>(r));
        }
        return true;
    }
    out = uns ? static_cast<uint64_t>(fpToInt<uint32_t>(d, rm))
              : static_cast<uint64_t>(static_cast<uint32_t>(
                    fpToInt<int32_t>(d, rm)));
    return true;
}

bool Arm64Emu::evalIntrinsic(const ExprPtr& e, uint64_t& out) {
    if (e->args.empty()) {
        lastError_ = "arm64 emu: intrinsic with no args";
        return false;
    }
    const ExprPtr& selE = e->args.back();
    if (selE->kind != Expr::Kind::Imm) {
        lastError_ = "arm64 emu: intrinsic selector is not Imm";
        return false;
    }
    const uint64_t sel = static_cast<uint64_t>(selE->imm);
    if (sel >= 0x1000) {
        lastError_ = "arm64 emu: vector intrinsic unsupported";
        return false;
    }

    // CRC32 family: selector high byte == 7.
    if ((sel & 0xff00) == 0x700) {
        const uint32_t idx = static_cast<uint32_t>(sel & 0xff);
        if (idx > 7 || e->args.size() < 3) {
            lastError_ = "arm64 emu: bad crc32 selector";
            return false;
        }
        uint64_t acc = 0, data = 0;
        if (!evalExprDepth(e->args[0], acc, 0) ||
            !evalExprDepth(e->args[1], data, 0))
            return false;
        static const unsigned kBytes[4] = {1, 2, 4, 8};
        const unsigned nb = kBytes[idx & 3];
        const uint32_t crc = crc32Update(
            static_cast<uint32_t>(acc), data, nb,
            idx >= 4 ? 0x82f63b78u /* CRC-32C */ : 0xedb88320u);
        out = crc;   // W-register result: zero-extended to 64 bits
        return true;
    }

    // 64-bit fmov bit-move: detail = 0x100 (FP->GP) / 0x300 (GP->FP).
    // The register file is flat, so the raw value passes through.
    if (sel == 0x100 || sel == 0x300) {
        return evalExprDepth(e->args[0], out, 0);
    }
    if (sel & 0x100) {
        lastError_ = "arm64 emu: unknown fp intrinsic selector";
        return false;
    }

    // Fixed-point FP cvt: {src, Imm(detail), Imm(fbits)} — three args,
    // middle two both Imm, and the detail carries bit10.
    if (e->args.size() >= 3 && e->args[1]->kind == Expr::Kind::Imm &&
        e->args[2]->kind == Expr::Kind::Imm) {
        const uint64_t detail =
            static_cast<uint64_t>(e->args[1]->imm);
        const uint64_t fbits =
            static_cast<uint64_t>(e->args[2]->imm);
        if (detail & 0x400) {
            uint64_t src = 0;
            if (!evalExprDepth(e->args[0], src, 0)) return false;
            return evalFpCvtDetail(detail, src, fbits, true, out);
        }
        // Not a cvt — fall through to scalar handling (ror's amount is
        // a Bin node, so this path is unreachable for it in practice).
    }

    // FP cvt detail: bit11 marker set by the arm64 lifter's FpCvt
    // fallback. Keeps small details out of the scalar selector range
    // (sub<=19 -> sel<=39) where they collided with rbit/rev/clz/etc.
    if (sel & 0x800) {
        uint64_t src = 0;
        if (e->args.empty() ||
            !evalExprDepth(e->args[0], src, 0)) return false;
        return evalFpCvtDetail(sel, src, 0, false, out);
    }

    // Scalar selectors (sub<<1)|is64 occupy sel <= 39.
    if (sel <= 39 && e->args.size() >= 2) {
        const bool is64 = (sel & 1) != 0;
        const unsigned sub = static_cast<unsigned>(sel >> 1);
        uint64_t v = 0;
        if (!evalExprDepth(e->args[0], v, 0)) return false;
        const unsigned w = is64 ? 64 : 32;
        const uint64_t wmask = maskBits(w);
        switch (sub) {
            case 0: {   // rbit
                uint64_t r = 0;
                const uint64_t x = v & wmask;
                for (unsigned i = 0; i < w; ++i)
                    r = (r << 1) | ((x >> i) & 1);
                out = r & wmask;
                return true;
            }
            case 1: {   // rev16: reverse bytes within each halfword
                uint64_t r = 0;
                for (unsigned i = 0; i < w; i += 16) {
                    const uint64_t h = (v >> i) & 0xffffull;
                    r |= (((h & 0xff) << 8) | (h >> 8)) << i;
                }
                out = r & wmask;
                return true;
            }
            case 2: {   // rev32: reverse bytes within each word
                uint64_t r = 0;
                for (unsigned i = 0; i < w; i += 32) {
                    uint64_t t = (v >> i) & 0xffffffffull;
                    t = ((t & 0xff) << 24) | ((t & 0xff00) << 8) |
                        ((t >> 8) & 0xff00) | ((t >> 24) & 0xff);
                    r |= t << i;
                }
                out = r & wmask;
                return true;
            }
            case 3: {   // rev: full byte reverse of operand width
                const uint64_t x = v & wmask;
                uint64_t r = 0;
                for (unsigned i = 0; i < w; i += 8)
                    r = (r << 8) | ((x >> i) & 0xff);
                out = r & wmask;
                return true;
            }
            case 4:     // clz
                out = clzN(v & wmask, w);
                return true;
            case 5:     // cls
                out = clsN(v & wmask, w);
                return true;
            case 6: {   // ror (register amount in args[1])
                uint64_t amt = 0;
                if (e->args.size() < 3 ||
                    !evalExprDepth(e->args[1], amt, 0)) {
                    lastError_ = "arm64 emu: ror missing amount";
                    return false;
                }
                amt &= (w - 1);
                const uint64_t x = v & wmask;
                out = amt == 0 ? x
                               : ((x >> amt) | (x << (w - amt))) & wmask;
                return true;
            }
            case 7:     // fabs: clear FP sign bit
                out = v & (is64 ? ~0x8000000000000000ull
                                : ~0x80000000ull);
                return true;
            case 19: {  // fjcvtzs: JS double -> int32, round toward zero
                const double d = fp::bitsToDouble(
                    static_cast<int64_t>(v), 8);
                out = static_cast<uint64_t>(static_cast<uint32_t>(
                    fpToInt<int32_t>(d, 3)));
                return true;
            }
            default:
                break;
        }
        // frint family: sub 8..18 -> variant 0..10.
        if (sub >= 8 && sub <= 18) {
            const uint32_t fw = is64 ? 8 : 4;
            const double d = fp::bitsToDouble(static_cast<int64_t>(v), fw);
            double r;
            switch (sub - 8) {   // 0=n 1=p 2=m 3=z 4=a 5=x 6=i
                                // 7..10 = frint32/64 z/x (approx: same)
                case 0: case 6: r = std::nearbyint(d); break;
                case 1: r = std::ceil(d); break;
                case 2: r = std::floor(d); break;
                case 3: r = std::trunc(d); break;
                case 4: case 5: {
                    const double t = std::trunc(d);
                    r = (std::fabs(d - t) >= 0.5)
                            ? std::copysign(std::fabs(t) + 1.0, d) : t;
                    break;
                }
                default: r = std::nearbyint(d); break;
            }
            out = static_cast<uint64_t>(fp::doubleToBits(r, fw));
            return true;
        }
        lastError_ = "arm64 emu: unsupported scalar intrinsic";
        return false;
    }

    // Non-fixed FP cvt detail (sel in [0x28, 0x400)).
    if (sel < 0x400 && e->args.size() >= 2) {
        uint64_t src = 0;
        if (!evalExprDepth(e->args[0], src, 0)) return false;
        return evalFpCvtDetail(sel, src, 0, false, out);
    }

    lastError_ = "arm64 emu: unsupported intrinsic selector";
    return false;
}

// ---------------------------------------------------------------------------
// Wide (256-bit) expression evaluation + AdvSIMD vector intrinsics
// ---------------------------------------------------------------------------
namespace {

// 256-bit little-endian container: w[0] is bits [63:0]. Wide eval needs
// 256 bits because `ext` joins two 128-bit registers and Concat trees can
// reach that width; v-register state itself is only 128 bits.
struct W256 {
    uint64_t w[4];
};

inline void w256zero(W256& v) { v.w[0] = v.w[1] = v.w[2] = v.w[3] = 0; }

// Zero all bits at position >= `bits`.
inline void w256mask(uint64_t w[4], unsigned bits) {
    if (bits >= 256) return;
    const unsigned limb = bits >> 6, off = bits & 63;
    for (unsigned i = limb + 1; i < 4; ++i) w[i] = 0;
    if (off == 0) {
        if (limb < 4) w[limb] = 0;
    } else {
        w[limb] &= (uint64_t{1} << off) - 1;
    }
}

inline W256 w256shl(const W256& a, unsigned s) {
    W256 r{};
    if (s >= 256) return r;
    const unsigned limb = s >> 6, off = s & 63;
    for (unsigned i = 0; i < 4; ++i) {
        const int src = static_cast<int>(i) - static_cast<int>(limb);
        if (src < 0) continue;
        const uint64_t val = a.w[src];
        if (off == 0) {
            r.w[i] = val;
        } else {
            r.w[i] = val << off;
            if (src > 0) r.w[i] |= a.w[src - 1] >> (64 - off);
        }
    }
    return r;
}

// Bits [pos, pos+n) of v as a uint64 (n <= 64; reads past 256 yield 0).
inline uint64_t w256bits(const W256& v, unsigned pos, unsigned n) {
    if (n == 0 || pos >= 256) return 0;
    if (n > 64) n = 64;
    uint64_t r = 0;
    for (unsigned i = 0; i < n; ++i) {
        const unsigned b = pos + i;
        if (b >= 256) break;
        r |= ((v.w[b >> 6] >> (b & 63)) & 1ull) << i;
    }
    return r;
}

// Replace bits [pos,pos+n) of v with the low n bits of x (n <= 64).
inline void w256set(W256& v, unsigned pos, unsigned n, uint64_t x) {
    if (n == 0 || pos >= 256) return;
    if (n > 64) n = 64;
    for (unsigned i = 0; i < n; ++i) {
        const unsigned b = pos + i;
        if (b >= 256) break;
        const uint64_t bit = (x >> i) & 1ull;
        if (bit) v.w[b >> 6] |= 1ull << (b & 63);
        else v.w[b >> 6] &= ~(1ull << (b & 63));
    }
}

inline uint64_t w256lane(const W256& v, int i, int eb) {
    return w256bits(v, static_cast<unsigned>(i * eb),
                    static_cast<unsigned>(eb));
}
inline void w256put(W256& v, int i, int eb, uint64_t x) {
    w256set(v, static_cast<unsigned>(i * eb), static_cast<unsigned>(eb), x);
}

// Natural bit width of an expression for lane/container purposes.
// Imm/Reg/Ssa are 64-bit containers; v regs (0x4000+n) are 128-bit.
unsigned exprNatBits(const ExprPtr& e) {
    if (!e) return 64;
    switch (e->kind) {
        case Expr::Kind::FImm:
        case Expr::Kind::Fma:
        case Expr::Kind::Load:
            return e->width ? e->width * 8 : 64;
        case Expr::Kind::Extract:
            return e->bits ? e->bits : 64;
        case Expr::Kind::Concat:
            if (e->bits) return e->bits;
            return std::min<unsigned>(
                256, exprNatBits(e->lhs) + exprNatBits(e->rhs));
        case Expr::Kind::ZeroExt:
        case Expr::Kind::SignExt:
            return e->bits ? e->bits : 64;
        case Expr::Kind::Select:
            return std::max(exprNatBits(e->rhs), exprNatBits(e->selElse));
        case Expr::Kind::Flag:
            return 1;
        case Expr::Kind::Reg:
            return (e->reg >= 0x4000 && e->reg < 0x4020) ? 128 : 64;
        case Expr::Kind::Bin:
            if (isFpBinOp(e->binOp)) return fpBinWidth(e->binOp) * 8;
            if (e->binOp == BinOp::MulH || e->binOp == BinOp::MulHSU ||
                e->binOp == BinOp::MulHU)
                return 64;
            // Shift result width is the VALUE operand's width, not the
            // wider of the two: IR folds (x+x -> x*2 -> x<<1) attach a
            // 64-bit Imm shift amount to narrow lane operands, and taking
            // max() here would inflate lane exprs to 64 bits and corrupt
            // the enclosing Concat lane stride.
            if (e->binOp == BinOp::Shl || e->binOp == BinOp::Shr ||
                e->binOp == BinOp::Sar)
                return std::min<unsigned>(
                    256, exprNatBits(e->lhs));
            return std::min<unsigned>(
                256, std::max(exprNatBits(e->lhs),
                              exprNatBits(e->rhs)));
        case Expr::Kind::Un: {
            const unsigned sw = exprNatBits(e->lhs);
            switch (e->unOp) {
                case UnOp::FCvtSH: case UnOp::FCvtSB:
                case UnOp::FCvtSD: case UnOp::FCvtSW:
                case UnOp::FCvtSWU: case UnOp::FCvtWS:
                case UnOp::FCvtWUS: case UnOp::FCvtTO:
                    return 32;
                case UnOp::FCvtHS: case UnOp::FCvtBS:
                    return 16;
                case UnOp::FCvtDS: case UnOp::FCvtDW:
                case UnOp::FCvtDWU: case UnOp::FCvtWD:
                case UnOp::FCvtWUD: case UnOp::FSqrtD:
                    return 64;
                case UnOp::FSqrtS: case UnOp::FClassS:
                case UnOp::FClassD: case UnOp::FMvXW:
                case UnOp::FMvWX:
                    return 32;
                default:
                    return std::min<unsigned>(sw, 256);
            }
        }
        default:
            return 64;
    }
}

// Result width of a scalar UnOp given operand width `sw` (<= 64).
unsigned unResBits(UnOp op, unsigned sw) {
    switch (op) {
        case UnOp::FCvtSH: case UnOp::FCvtSB:
        case UnOp::FCvtSD: case UnOp::FCvtSW: case UnOp::FCvtSWU:
        case UnOp::FCvtWS: case UnOp::FCvtWUS: case UnOp::FCvtTO:
            return 32;
        case UnOp::FCvtHS: case UnOp::FCvtBS:
            return 16;
        case UnOp::FCvtDS: case UnOp::FCvtDW: case UnOp::FCvtDWU:
        case UnOp::FCvtWD: case UnOp::FCvtWUD: case UnOp::FSqrtD:
            return 64;
        case UnOp::FSqrtS: case UnOp::FClassS: case UnOp::FClassD:
        case UnOp::FMvXW: case UnOp::FMvWX:
            return 32;
        default:
            return sw;
    }
}

// Integer binop at element width `w` (1..64). Operands are masked to w
// bits; signed ops sign-extend from w. Result is masked to w bits.
// Returns false for ops with no lane-wise meaning (MulH*, Clmul*, FP).
bool wideBinInt(BinOp op, uint64_t a, uint64_t b, unsigned w,
                uint64_t& out) {
    if (w == 0 || w > 64) return false;
    const uint64_t m = maskBits(w);
    a &= m;
    b &= m;
    const uint64_t s = w >= 64 ? 0 : (uint64_t{1} << (w - 1));
    const int64_t sa = static_cast<int64_t>((a ^ s) - s);
    const int64_t sb = static_cast<int64_t>((b ^ s) - s);
    const unsigned sh = b & (w >= 64 ? 63u : (w - 1));
    switch (op) {
        case BinOp::Add: out = (a + b) & m; return true;
        case BinOp::Sub: out = (a - b) & m; return true;
        case BinOp::Mul: out = (a * b) & m; return true;
        case BinOp::Div:
            if (b == 0) { out = 0; return true; }
            if (sa == INT64_MIN && sb == -1) { out = a; return true; }
            out = static_cast<uint64_t>(sa / sb) & m;
            return true;
        case BinOp::DivU:
            out = b == 0 ? 0 : (a / b) & m; return true;
        case BinOp::Rem:
            if (b == 0) { out = a; return true; }
            if (sa == INT64_MIN && sb == -1) { out = 0; return true; }
            out = static_cast<uint64_t>(sa % sb) & m;
            return true;
        case BinOp::RemU:
            out = b == 0 ? a : (a % b) & m; return true;
        case BinOp::And: out = a & b; return true;
        case BinOp::Or:  out = a | b; return true;
        case BinOp::Xor: out = a ^ b; return true;
        case BinOp::Shl: out = (a << sh) & m; return true;
        case BinOp::Shr: out = (a >> sh) & m; return true;
        case BinOp::Sar: out = static_cast<uint64_t>(sa >> sh) & m;
            return true;
        case BinOp::Eq:  out = (a == b) ? 1 : 0; return true;
        case BinOp::Ne:  out = (a != b) ? 1 : 0; return true;
        case BinOp::Lt:  out = (sa < sb) ? 1 : 0; return true;
        case BinOp::Le:  out = (sa <= sb) ? 1 : 0; return true;
        case BinOp::Gt:  out = (sa > sb) ? 1 : 0; return true;
        case BinOp::Ge:  out = (sa >= sb) ? 1 : 0; return true;
        case BinOp::LtU: out = (a < b) ? 1 : 0; return true;
        case BinOp::LeU: out = (a <= b) ? 1 : 0; return true;
        case BinOp::GtU: out = (a > b) ? 1 : 0; return true;
        case BinOp::GeU: out = (a >= b) ? 1 : 0; return true;
        default:
            return false;
    }
}

// fp16 bit pattern -> float.
float h2f(uint32_t h) {
    const uint32_t sign = (h >> 15) & 1;
    const uint32_t e = (h >> 10) & 0x1f;
    const uint32_t m = h & 0x3ff;
    float f;
    if (e == 0) {
        f = std::ldexp(static_cast<float>(m), -24);
    } else if (e == 31) {
        uint32_t b = (sign << 31) | 0x7f800000u | (m << 13);
        std::memcpy(&f, &b, 4);
        return f;
    } else {
        const uint32_t b = (sign << 31) | ((e + 112) << 23) | (m << 13);
        std::memcpy(&f, &b, 4);
        return f;
    }
    return sign ? -f : f;
}

// float -> fp16 bit pattern, round-to-nearest-even. Overflow -> inf,
// NaN -> quiet NaN. Deep subnormal underflow approximates to signed zero.
uint32_t f2h(float f) {
    uint32_t x;
    std::memcpy(&x, &f, 4);
    const uint32_t sign = (x >> 16) & 0x8000u;
    int e = static_cast<int>((x >> 23) & 0xff) - 127 + 15;
    const uint32_t m = x & 0x7fffffu;
    if (((x >> 23) & 0xff) == 0xff)
        return sign | 0x7c00u | (m ? 0x200u : 0u);
    if (e >= 31) return sign | 0x7c00u;
    if (e <= 0) {
        if (e < -10) return sign;
        const uint32_t mm = m | 0x800000u;
        const int sh = 14 - e;
        uint32_t half = mm >> sh;
        const uint32_t rem = mm & ((1u << sh) - 1);
        const uint32_t halfway = 1u << (sh - 1);
        if (rem > halfway || (rem == halfway && (half & 1))) ++half;
        return sign | half;
    }
    uint32_t half = m >> 13;
    const uint32_t rem = m & 0x1fffu;
    if (rem > 0x1000 || (rem == 0x1000 && (half & 1))) ++half;
    if (half & 0x400) {
        half = 0;
        if (++e >= 31) return sign | 0x7c00u;
    }
    return sign | (static_cast<uint32_t>(e) << 10) | (half & 0x3ffu);
}

// float -> bf16 bit pattern, round-to-nearest-even (BFCVT-style).
uint32_t f2bf(float f) {
    uint32_t x;
    std::memcpy(&x, &f, 4);
    const uint32_t lsb = (x >> 16) & 1;
    return (x + 0x7fffu + lsb) >> 16;
}

// bf16 bit pattern -> float (exact: bf16 is the high half of fp32).
float bf2f(uint32_t b) {
    const uint32_t x = b << 16;
    float f;
    std::memcpy(&f, &x, 4);
    return f;
}

// fp64 -> fp32 with round-to-odd (FCVTXN). Deep under/overflow falls
// back to the RNE conversion (rare edge).
uint32_t f2odd(double d) {
    if (std::isnan(d)) return static_cast<uint32_t>(fp::canonicalNan(4));
    const uint64_t db = static_cast<uint64_t>(fp::doubleToBits(d, 8));
    const uint32_t sign = static_cast<uint32_t>(db >> 63) << 31;
    const int e = static_cast<int>((db >> 52) & 0x7ff);
    const uint64_t m = db & 0xfffffffffffffull;
    if (e == 0x7ff) return sign | 0x7f800000u | (m ? 0x400000u : 0u);
    const int ne = e - 1023 + 127;
    if (ne <= 0 || ne >= 255)
        return static_cast<uint32_t>(fp::doubleToBits(d, 4));
    uint32_t hm = static_cast<uint32_t>(m >> 29);
    if (m & ((uint64_t{1} << 29) - 1)) hm |= 1;
    return sign | (static_cast<uint32_t>(ne) << 23) | hm;
}

// Saturating lane helpers. `sat` clamps the (already width-wrapped)
// signed/unsigned value into the destination range.
inline int64_t sextN(uint64_t v, unsigned w) {
    if (w >= 64) return static_cast<int64_t>(v);
    const uint64_t s = uint64_t{1} << (w - 1);
    return static_cast<int64_t>(((v & maskBits(w)) ^ s) - s);
}
inline uint64_t satS(int64_t v, unsigned w) {
    if (w >= 64) return static_cast<uint64_t>(v);   // full int64 range
    const int64_t lo = -(int64_t{1} << (w - 1));
    const int64_t hi = (int64_t{1} << (w - 1)) - 1;
    if (v < lo) return static_cast<uint64_t>(lo) & maskBits(w);
    if (v > hi) return static_cast<uint64_t>(hi) & maskBits(w);
    return static_cast<uint64_t>(v) & maskBits(w);
}
inline uint64_t satU(int64_t v, unsigned w) {
    const uint64_t hi = maskBits(w);
    if (v < 0) return 0;
    if (static_cast<uint64_t>(v) > hi) return hi;
    return static_cast<uint64_t>(v) & hi;
}
// Saturating doubling multiply high: round(2*a*b / 2^w) signed.
int64_t sqrdmulhN(int64_t a, int64_t b, unsigned w) {
    // 2*a*b fits in 2w+1 bits; compute in __int128-ish via long double
    // fallback is overkill — use the identity with 64-bit limbs when
    // w <= 32; w == 64 handled by caller via __int128 path below.
#if !defined(_MSC_VER)
    if (w <= 63) {
        const __int128 p = static_cast<__int128>(a) * b * 2;
        const int sh = static_cast<int>(w);
        __int128 r = (p + (__int128{1} << (sh - 1))) >> sh;
        return static_cast<int64_t>(r);
    }
#else
    (void)w;
#endif
    // Portable fallback (w == 64 or MSVC): long double approximation is
    // unacceptable for exact rounding; use the mulhi helpers instead.
    uint64_t hi, lo;
    mul64x64(static_cast<uint64_t>(a), static_cast<uint64_t>(b), hi, lo);
    // signed correction for the 128-bit product of sign-extended inputs
    if (a < 0) hi -= static_cast<uint64_t>(b);
    if (b < 0) hi -= static_cast<uint64_t>(a);
    // hi:lo = a*b (128-bit signed). 2*a*b >> w with round-half-up:
    // result = (hi << (64-w)) | (lo >> w) plus rounding bit.
    const unsigned sh = w;
    uint64_t r;
    if (sh == 0) {
        r = hi;
    } else {
        r = (hi << (64 - sh)) | (lo >> sh);
        const uint64_t rem = (lo & ((uint64_t{1} << sh) - 1));
        const uint64_t halfway = uint64_t{1} << (sh - 1);
        if (rem > halfway || (rem == halfway && (r & 1))) ++r;
        // carry from lo into hi already folded by the shift above
    }
    return static_cast<int64_t>(r);
}

// Round-to-nearest int conversion for vector fcvt* with explicit mode.
// rm: 0 nearest-even, 1 +inf, 2 -inf, 3 zero, 4 nearest-away.
template <typename IT>
IT vecFpToInt(double d, unsigned rm) {
    return fpToInt<IT>(d, rm);
}

}  // namespace

bool Arm64Emu::evalWide(const ExprPtr& e, uint64_t out[4], int depth) {
    if (!e || depth > 128) {
        lastError_ = "arm64 emu: bad expr in wide eval";
        return false;
    }
    out[0] = out[1] = out[2] = out[3] = 0;
    switch (e->kind) {
        case Expr::Kind::Imm:
        case Expr::Kind::FImm:
            out[0] = static_cast<uint64_t>(e->imm);
            return true;
        case Expr::Kind::Reg:
            if (e->reg >= 0x4000 && e->reg < 0x4020) {
                out[0] = vregs_[e->reg - 0x4000][0];
                out[1] = vregs_[e->reg - 0x4000][1];
            } else {
                out[0] = reg(e->reg);
            }
            return true;
        case Expr::Kind::Ssa:
        case Expr::Kind::Opaque:
            lastError_ = "arm64 emu: opaque expr in wide eval";
            return false;
        case Expr::Kind::Load: {
            uint64_t addr = 0;
            if (!evalExprDepth(e->lhs, addr, depth + 1)) return false;
            const uint32_t w = e->width ? e->width : 8;
            if (w > 8) { lastError_ = "arm64 emu: wide load >8B"; return false; }
            uint64_t v = 0;
            if (!memRead(addr, w, v)) {
                memFault_ = true;
                lastError_ = "arm64 emu: memory fault (load)";
                return false;
            }
            out[0] = v;
            const unsigned bits = w * 8;
            if (e->signExt && bits < 64) {
                const int64_t sv = static_cast<int64_t>(
                    (v ^ (uint64_t{1} << (bits - 1))) -
                    (uint64_t{1} << (bits - 1)));
                out[0] = static_cast<uint64_t>(sv);
            } else if (bits < 64) {
                out[0] = v & maskBits(bits);
            }
            return true;
        }
        case Expr::Kind::Select: {
            uint64_t c[4];
            if (!evalWide(e->lhs, c, depth + 1)) return false;
            const bool t = (c[0] | c[1] | c[2] | c[3]) != 0;
            uint64_t r[4];
            if (!evalWide(t ? e->rhs : e->selElse, r, depth + 1))
                return false;
            std::memcpy(out, r, sizeof(r));
            return true;
        }
        case Expr::Kind::Extract: {
            uint64_t s[4];
            if (!evalWide(e->lhs, s, depth + 1)) return false;
            const unsigned n = e->bits ? e->bits : 64;
            W256 t{};
            std::memcpy(t.w, s, sizeof(t.w));
            for (unsigned i = 0; i < n && i < 256; i += 64) {
                const unsigned chunk = std::min<unsigned>(64, n - i);
                out[i >> 6] = w256bits(t, e->loBit + i, chunk);
            }
            return true;
        }
        case Expr::Kind::Concat: {
            uint64_t hi[4], lo[4];
            if (!evalWide(e->lhs, hi, depth + 1) ||
                !evalWide(e->rhs, lo, depth + 1)) return false;
            W256 r{}, h{};
            std::memcpy(r.w, lo, sizeof(r.w));
            std::memcpy(h.w, hi, sizeof(h.w));
            unsigned lw = concatLoWidth(e);
            if (lw == 0) lw = exprNatBits(e->rhs);
            if (lw > 255) lw = 255;
            w256mask(r.w, lw);
            if (const unsigned hw = concatHiWidth(e)) w256mask(h.w, hw);
            h = w256shl(h, lw);
            for (int i = 0; i < 4; ++i) r.w[i] |= h.w[i];
            std::memcpy(out, r.w, sizeof(r.w));
            return true;
        }
        case Expr::Kind::ZeroExt: {
            uint64_t c[4];
            if (!evalWide(e->lhs, c, depth + 1)) return false;
            std::memcpy(out, c, sizeof(c));
            w256mask(out,
                     e->bits ? e->bits : 64);
            return true;
        }
        case Expr::Kind::SignExt: {
            uint64_t c[4];
            if (!evalWide(e->lhs, c, depth + 1)) return false;
            std::memcpy(out, c, sizeof(c));
            const unsigned sw = e->srcBits ? e->srcBits : exprNatBits(e->lhs);
            const unsigned tw = e->bits ? e->bits : 64;
            if (sw < 256 && tw > sw && sw > 0 &&
                ((c[(sw - 1) >> 6] >> ((sw - 1) & 63)) & 1)) {
                for (unsigned b = sw; b < std::min(tw, 256u); ++b)
                    out[b >> 6] |= 1ull << (b & 63);
            }
            w256mask(out, tw);
            return true;
        }
        case Expr::Kind::Flag: {
            // Lane-width flag: operand natural width drives the flag math
            // (sqadd/sqsub lane-wise lowers use these).
            const unsigned sw = std::max<unsigned>(
                1, std::min<unsigned>(64,
                    std::max(exprNatBits(e->lhs), exprNatBits(e->rhs))));
            uint64_t a[4], b[4];
            if (!evalWide(e->lhs, a, depth + 1) ||
                !evalWide(e->rhs, b, depth + 1)) return false;
            const uint64_t m = maskBits(sw);
            const uint64_t av = a[0] & m, bv = b[0] & m;
            const int64_t sa = sextN(av, sw), sb = sextN(bv, sw);
            switch (static_cast<FlagOp>(e->auxOp)) {
                case FlagOp::CarryAdd:
                    out[0] = ((av + bv) & m) < av ? 1 : 0;
                    return true;
                case FlagOp::CarrySub:
                    out[0] = av < bv ? 1 : 0;
                    return true;
                case FlagOp::OverflowAdd: {
                    const int64_t r = sextN(
                        (static_cast<uint64_t>(sa) +
                         static_cast<uint64_t>(sb)) & m, sw);
                    out[0] = ((sa ^ r) & (sb ^ r)) < 0 ? 1 : 0;
                    return true;
                }
                case FlagOp::OverflowSub: {
                    const int64_t r = sextN(
                        (static_cast<uint64_t>(sa) -
                         static_cast<uint64_t>(sb)) & m, sw);
                    out[0] = ((sa ^ sb) & (sa ^ r)) < 0 ? 1 : 0;
                    return true;
                }
            }
            lastError_ = "arm64 emu: unknown FlagOp";
            return false;
        }
        case Expr::Kind::Intrinsic:
            // Scalar intrinsics only; vector selectors (sel >= 0x1000)
            // are handled by evalVecInsn from the decoded instruction.
            return evalIntrinsic(e, out[0]);
        case Expr::Kind::Fma: {
            uint64_t a[4], b[4], c[4];
            if (!evalWide(e->lhs, a, depth + 1) ||
                !evalWide(e->rhs, b, depth + 1) ||
                !evalWide(e->selElse, c, depth + 1)) return false;
            const uint32_t w = e->width ? e->width : 8;
            out[0] = static_cast<uint64_t>(fp::fmaBits(
                e->fmaOp, w, static_cast<int64_t>(a[0]),
                static_cast<int64_t>(b[0]), static_cast<int64_t>(c[0])));
            w256mask(out, w * 8);
            return true;
        }
        case Expr::Kind::Bin: {
            uint64_t a[4], b[4];
            if (!evalWide(e->lhs, a, depth + 1) ||
                !evalWide(e->rhs, b, depth + 1)) return false;
            if (isFpBinOp(e->binOp)) {
                uint64_t r = 0;
                if (!evalFpBin(e->binOp, a[0], b[0], r)) return false;
                out[0] = r;
                w256mask(out,
                         fpBinWidth(e->binOp) * 8);
                return true;
            }
            const unsigned na = exprNatBits(e->lhs);
            const unsigned nb = exprNatBits(e->rhs);
            if (na > 64 || nb > 64) {
                // >64-bit integer binop: only bitwise ops are defined.
                W256 r{};
                std::memcpy(r.w, a, sizeof(r.w));
                W256 bv{};
                std::memcpy(bv.w, b, sizeof(bv.w));
                switch (e->binOp) {
                    case BinOp::And:
                        for (int i = 0; i < 4; ++i) r.w[i] &= bv.w[i];
                        break;
                    case BinOp::Or:
                        for (int i = 0; i < 4; ++i) r.w[i] |= bv.w[i];
                        break;
                    case BinOp::Xor:
                        for (int i = 0; i < 4; ++i) r.w[i] ^= bv.w[i];
                        break;
                    default:
                        lastError_ = "arm64 emu: wide binop unsupported";
                        return false;
                }
                std::memcpy(out, r.w, sizeof(r.w));
                return true;
            }
            // Shifts compute at the VALUE operand's width: a 64-bit Imm
            // shift amount must not widen a narrow lane result (the
            // x+x -> x*2 -> x<<1 fold produces exactly that shape).
            unsigned ow = (e->binOp == BinOp::Shl ||
                           e->binOp == BinOp::Shr ||
                           e->binOp == BinOp::Sar)
                              ? na : std::max(na, nb);
            if (ow == 0 || ow > 64) ow = 64;
            uint64_t r = 0;
            if (!wideBinInt(e->binOp, a[0], b[0], ow, r)) {
                lastError_ = "arm64 emu: unsupported wide binop";
                return false;
            }
            out[0] = r;
            w256mask(out, ow);
            return true;
        }
        case Expr::Kind::Un: {
            uint64_t c[4];
            if (!evalWide(e->lhs, c, depth + 1)) return false;
            const UnOp op = e->unOp;
            const unsigned sw = std::min<unsigned>(64,
                std::max<unsigned>(1, exprNatBits(e->lhs)));
            const unsigned rw = unResBits(op, sw);
            // fp16/bf16/fp64->fp32 narrow converts handled natively.
            switch (op) {
                case UnOp::FCvtSH:
                    out[0] = static_cast<uint64_t>(
                        fp::doubleToBits(static_cast<double>(
                            h2f(static_cast<uint32_t>(c[0] & 0xffff))), 4));
                    return true;
                case UnOp::FCvtHS: {
                    float f = 0.0f;
                    const uint32_t bits = static_cast<uint32_t>(c[0]);
                    std::memcpy(&f, &bits, sizeof(f));
                    out[0] = f2h(f);
                    return true;
                }
                case UnOp::FCvtSB:
                    out[0] = (c[0] & 0xffffull) << 16;
                    return true;
                case UnOp::FCvtBS: {
                    float f = 0.0f;
                    const uint32_t bits = static_cast<uint32_t>(c[0]);
                    std::memcpy(&f, &bits, sizeof(f));
                    out[0] = f2bf(f);
                    return true;
                }
                case UnOp::FCvtTO: {
                    const double d = fp::bitsToDouble(
                        static_cast<int64_t>(c[0]), 8);
                    out[0] = f2odd(d);
                    return true;
                }
                default:
                    break;
            }
            // FP unops the scalar evaluator knows (fsqrt/frint-class/
            // fcvt*/fclass/fmv*) — operand arrives width-masked already.
            static const UnOp kFpUn[] = {
                UnOp::FSqrtS, UnOp::FSqrtD, UnOp::FClassS, UnOp::FClassD,
                UnOp::FCvtSD, UnOp::FCvtDS, UnOp::FCvtSW, UnOp::FCvtSWU,
                UnOp::FCvtDW, UnOp::FCvtDWU, UnOp::FCvtWS, UnOp::FCvtWUS,
                UnOp::FCvtWD, UnOp::FCvtWUD, UnOp::FMvXW, UnOp::FMvWX,
            };
            bool isFp = false;
            for (UnOp u : kFpUn) if (u == op) isFp = true;
            if (isFp) {
                uint64_t r = 0;
                // evalFpUn expects the raw pattern in `v`; c[0] is the
                // width-masked operand (correct for every case it covers).
                if (!evalFpUn(op, c[0], r)) return false;
                out[0] = r;
                w256mask(out, rw);
                return true;
            }
            // Integer unary at operand width sw.
            if (exprNatBits(e->lhs) > 64 && op != UnOp::BitNot) {
                lastError_ = "arm64 emu: wide unop unsupported";
                return false;
            }
            const unsigned cw =
                isCountUnOp(op) && countOpWidth(e) ? countOpWidth(e) : sw;
            const uint64_t v = c[0] & maskBits(cw);
            uint64_t r = 0;
            switch (op) {
                case UnOp::Neg:    r = (0 - v) & maskBits(sw); break;
                case UnOp::BitNot: r = ~v & maskBits(sw); break;
                case UnOp::LogNot: r = v == 0 ? 1 : 0; break;
                case UnOp::Clz:    r = clzN(v, cw); break;
                case UnOp::Ctz:    r = ctzN(v, cw); break;
                case UnOp::CPop:   r = popcN(v, cw); break;
                case UnOp::Rev8: {
                    // Byte-reverse within sw bits.
                    r = 0;
                    for (unsigned i = 0; i < sw; i += 8)
                        r |= ((v >> i) & 0xffull)
                             << (sw - 8 - i);
                    break;
                }
                default:
                    lastError_ = "arm64 emu: unsupported wide unop";
                    return false;
            }
            out[0] = r & maskBits(rw);
            return true;
        }
    }
    lastError_ = "arm64 emu: unknown expr kind (wide)";
    return false;
}

// ---------------------------------------------------------------------------
// AdvSIMD fallback intrinsic: re-decode the operation from the instruction.
// ---------------------------------------------------------------------------
namespace {

// Lane count for element size code `esz` (0=b,1=h,2=s,3=d) over the
// Q-selected register width.
inline int vecLaneN(bool Q, uint32_t esz) {
    return (Q ? 128 : 64) / (8 << (esz & 3));
}
inline uint64_t vecLaneMask(int eb) {
    return eb >= 64 ? ~uint64_t{0} : ((uint64_t{1} << eb) - 1);
}

// FP lane helper: element width in bytes (4 or 8) -> dc::fp width.
inline uint32_t fpW(int bytes) { return bytes == 8 ? 8u : 4u; }

// ---- signed 128-bit helpers (portable; MSVC has no __int128) -----------
// Needed for the doubling/saturating-high multiplies: seb <= 32 so the
// plain product fits int64, but the *2 and the high-half extraction do
// not.
struct I128 { uint64_t lo; uint64_t hi; };   // two's complement

inline I128 i128fromI64(int64_t x) {
    return {static_cast<uint64_t>(x), x < 0 ? ~uint64_t{0} : 0};
}
inline I128 i128mul(int64_t a, int64_t b) {
    const uint64_t ua = a < 0 ? uint64_t{0} - static_cast<uint64_t>(a)
                              : static_cast<uint64_t>(a);
    const uint64_t ub = b < 0 ? uint64_t{0} - static_cast<uint64_t>(b)
                              : static_cast<uint64_t>(b);
    uint64_t h, l;
    mul64x64(ua, ub, h, l);
    if ((a < 0) != (b < 0)) {          // negate the 128-bit product
        l = ~l + 1;
        h = ~h + (l == 0 ? 1 : 0);
    }
    return {l, h};
}
inline I128 i128dblmul(int64_t a, int64_t b) {
    I128 p = i128mul(a, b);
    p.hi = (p.hi << 1) | (p.lo >> 63);
    p.lo <<= 1;
    return p;
}
inline I128 i128addI64(I128 v, int64_t x) {
    const uint64_t old = v.lo;
    v.lo += static_cast<uint64_t>(x);
    v.hi += (v.lo < old ? 1 : 0) + (x < 0 ? ~uint64_t{0} : 0);
    return v;
}
// Shift left (0 <= sh < 128).
inline I128 i128shl(I128 v, unsigned sh) {
    if (sh >= 128) return {0, 0};
    if (sh == 0) return v;
    if (sh >= 64) return {0, v.lo << (sh - 64)};
    return {v.lo << sh, (v.hi << sh) | (v.lo >> (64 - sh))};
}
// Arithmetic >> sh (0 <= sh < 64).
inline I128 i128sar(I128 v, unsigned sh) {
    if (sh == 0) return v;
    if (sh >= 64) {
        return v.hi >> 63 ? I128{~uint64_t{0}, ~uint64_t{0}}
                          : I128{0, 0};
    }
    I128 r;
    r.lo = (v.lo >> sh) | (v.hi << (64 - sh));
    r.hi = static_cast<uint64_t>(
        static_cast<int64_t>(v.hi) >> sh);
    return r;
}
inline int i128cmp(I128 a, I128 b) {
    const bool an = (a.hi >> 63) != 0, bn = (b.hi >> 63) != 0;
    if (an != bn) return an ? -1 : 1;
    if (a.hi != b.hi) return a.hi < b.hi ? -1 : 1;
    if (a.lo != b.lo) return a.lo < b.lo ? -1 : 1;
    return 0;
}
// Saturate a 128-bit signed value to w bits (w <= 64).
inline uint64_t i128sat(I128 v, unsigned w) {
    const int64_t hiB = w >= 64 ? INT64_MAX
                                : ((int64_t{1} << (w - 1)) - 1);
    const int64_t loB = w >= 64 ? INT64_MIN
                                : -(int64_t{1} << (w - 1));
    if (i128cmp(v, i128fromI64(hiB)) > 0)
        return static_cast<uint64_t>(hiB) & vecLaneMask(static_cast<int>(w));
    if (i128cmp(v, i128fromI64(loB)) < 0)
        return static_cast<uint64_t>(loB) & vecLaneMask(static_cast<int>(w));
    return v.lo & vecLaneMask(static_cast<int>(w));
}

// Three-same / misc FP binary op on raw bit patterns at width w bytes.
// op: 0 add 1 sub 2 mul 3 div 4 min 5 max 6 minnm 7 maxnm 8 mulx.
// Compares handled separately. Returns false on unsupported.
bool fpVecBin(int op, uint64_t a, uint64_t b, int bytes, uint64_t& out) {
    const uint32_t w = fpW(bytes);
    const double da = fp::bitsToDouble(static_cast<int64_t>(a), w);
    const double db = fp::bitsToDouble(static_cast<int64_t>(b), w);
    const uint64_t nanb = static_cast<uint64_t>(fp::canonicalNan(w));
    const bool sg = bytes == 4;
    switch (op) {
        case 0: case 1: case 2: case 3: {
            BinOp bo;
            if (op == 0) bo = sg ? BinOp::FAddS : BinOp::FAddD;
            else if (op == 1) bo = sg ? BinOp::FSubS : BinOp::FSubD;
            else if (op == 2) bo = sg ? BinOp::FMulS : BinOp::FMulD;
            else bo = sg ? BinOp::FDivS : BinOp::FDivD;
            // evalFpBin is a member; emulate via fp:: directly to stay free.
            double r;
            if (sg) {
                const float fa = static_cast<float>(da),
                            fb = static_cast<float>(db);
                float fr;
                if (op == 0) fr = fa + fb;
                else if (op == 1) fr = fa - fb;
                else if (op == 2) fr = fa * fb;
                else fr = fa / fb;
                if (std::isnan(fr)) { out = nanb; return true; }
                r = static_cast<double>(fr);
                out = static_cast<uint64_t>(fp::doubleToBits(r, 4));
            } else {
                if (op == 0) r = da + db;
                else if (op == 1) r = da - db;
                else if (op == 2) r = da * db;
                else r = da / db;
                if (std::isnan(r)) { out = nanb; return true; }
                out = static_cast<uint64_t>(fp::doubleToBits(r, 8));
            }
            (void)bo;
            return true;
        }
        case 4: case 5: case 6: case 7: {
            // min/max: ARM FMIN/FMAX propagate NaN? FMIN returns the
            // numeric operand when one is NaN; FMINNM same family here —
            // the table maps fmin/fminnm both onto minNum-ish; use
            // fp::minMaxBits (matches scalar path) for 4/5 and a
            // NaN-skipping variant for 6/7.
            if (op <= 5) {
                out = static_cast<uint64_t>(
                    fp::minMaxBits(da, db, op == 5, w));
                return true;
            }
            const bool wantMax = op == 7;
            if (std::isnan(da) && std::isnan(db)) {
                out = nanb; return true;
            }
            if (std::isnan(da)) { out = b; return true; }
            if (std::isnan(db)) { out = a; return true; }
            out = (wantMax ? (da > db) : (da < db)) ? a : b;
            // re-pack at width w (a/b already width-masked)
            return true;
        }
        case 8: {   // fmulx: 0*inf -> 2, NaN -> default NaN
            if (std::isnan(da) || std::isnan(db)) { out = nanb; return true; }
            const bool zinf = (da == 0.0 && std::isinf(db)) ||
                              (db == 0.0 && std::isinf(da));
            if (zinf) {
                out = static_cast<uint64_t>(
                    fp::doubleToBits(2.0, w));
                return true;
            }
            if (sg) {
                const float fr = static_cast<float>(da) *
                                 static_cast<float>(db);
                if (std::isnan(fr)) { out = nanb; return true; }
                out = static_cast<uint64_t>(
                    fp::doubleToBits(static_cast<double>(fr), 4));
            } else {
                const double r = da * db;
                if (std::isnan(r)) { out = nanb; return true; }
                out = static_cast<uint64_t>(fp::doubleToBits(r, 8));
            }
            return true;
        }
        default:
            return false;
    }
}

// FP compare -> all-ones/all-zero mask at lane width `eb`.
// kind: 0 eq(both-nan true) 1 ge 2 gt 3 le 4 lt 5 abs-ge 6 abs-gt.
uint64_t fpVecCmp(int kind, uint64_t a, uint64_t b, int bytes,
                  uint64_t mask) {
    const uint32_t w = fpW(bytes);
    const double da = fp::bitsToDouble(static_cast<int64_t>(a), w);
    const double db = fp::bitsToDouble(static_cast<int64_t>(b), w);
    const bool na = std::isnan(da), nb = std::isnan(db);
    bool r = false;
    switch (kind) {
        case 0: r = (da == db) || (na && nb); break;
        case 1: r = (da >= db) && !na && !nb; break;
        case 2: r = (da > db) && !na && !nb; break;
        case 3: r = (da <= db) && !na && !nb; break;
        case 4: r = (da < db) && !na && !nb; break;
        case 5: r = (std::fabs(da) >= std::fabs(db)) && !na && !nb;
            break;
        case 6: r = (std::fabs(da) > std::fabs(db)) && !na && !nb;
            break;
        default: break;
    }
    return r ? mask : 0;
}

}  // namespace

bool Arm64Emu::evalVecInsn(const arm64::Insn& in, uint64_t out[4]) {
    const uint32_t U = in.invert ? 1u : 0u;
    const uint32_t sz = in.size & 3;
    const bool Q = in.is64;
    const char* mn = nullptr;
    switch (in.op) {
        case arm64::Op::VecThreeSame:
            mn = arm64::kVecTSName[U][sz][in.opc & 31];
            break;
        case arm64::Op::VecMisc:
            mn = arm64::kVecMiscTab[U][sz][in.opc & 31][in.aux & 31];
            break;
        case arm64::Op::VecPermute:
            mn = arm64::kVecPermName[U][sz][in.opc & 63];
            break;
        case arm64::Op::VecShiftImm:
            mn = arm64::kVecShiftImmName[U][in.opc & 31][sz];
            break;
        case arm64::Op::VecIndexed:
            mn = arm64::kVecIdxName[U][in.opc & 31][sz];
            break;
        default:
            break;
    }
    if (!mn || !*mn) {
        lastError_ = "arm64 emu: unallocated vector op";
        return false;
    }
    std::string m(mn);
    // '2' suffix semantics differ by group:
    //  * Misc/ShiftImm long+narrow and Indexed integer widening: Q==1
    //    selects the upper source half (table slot name is canonical).
    //  * ThreeSame/Indexed FP long (fmlal2/fmlsl2): the '2' is part of
    //    the opcode (U=1) — always the upper-half form.
    bool two = false;
    const bool fpLongName =
        m == "fmlal2" || m == "fmlsl2";
    if (m.size() > 1 && m.back() == '2' && m != "rev32") {
        two = fpLongName || Q;
        m.pop_back();
    }
    W256 res{};
    w256zero(res);

    auto V = [&](uint32_t r) -> W256 {
        W256 t{};
        t.w[0] = vregs_[r & 31][0];
        t.w[1] = vregs_[r & 31][1];
        return t;
    };
    const W256 vn = V(in.rn), vm = V(in.rm), vd = V(in.rd);
    const int eb = 8 << sz;                    // int element bits
    const int lanes = vecLaneN(Q, sz);
    const uint64_t laneM = vecLaneMask(eb);

    // ======================= VecPermute =======================
    if (in.op == arm64::Op::VecPermute) {
        if (m == "tbl" || m == "tbx") {
            const uint32_t nreg = (in.opc >> 3) + 1;
            // Table registers always contribute all 16 bytes each —
            // Q only selects the Vd/Vm width (verified vs Unicorn:
            // tbx .8b indexes reach into byte 15 of each table reg).
            const int tstride = 16;
            const int dbytes = Q ? 16 : 8;
            const bool isTbx = (m == "tbx");
            for (int j = 0; j < dbytes; ++j) {
                const uint64_t idx = w256lane(vm, j, 8);
                uint64_t acc = isTbx ? w256lane(vd, j, 8) : 0;
                for (int k = 0; k < static_cast<int>(nreg) * tstride;
                     ++k) {
                    if (idx == static_cast<uint64_t>(k)) {
                        const W256& t =
                            (k / tstride == 0)
                                ? vn
                                : V((in.rn + k / tstride) & 31);
                        acc = w256lane(t, k % tstride, 8);
                    }
                }
                w256put(res, j, 8, acc);
            }
            // tbl out-of-range -> 0 already (acc init); tbx keeps vd.
            std::memcpy(out, res.w, sizeof(res.w));
            return true;
        }
        lastError_ = "arm64 emu: unsupported permute op";
        return false;
    }

    // ======================= VecShiftImm =======================
    if (in.op == arm64::Op::VecShiftImm) {
        const uint32_t op5 = in.opc & 31;
        const uint32_t sh = static_cast<uint32_t>(in.imm2);
        // Saturating same-size shifts (immediate forms sqshl/sqshlu/uqshl).
        if (m == "sqshl" || m == "sqshlu" || m == "uqshl") {
            for (int i = 0; i < lanes; ++i) {
                const uint64_t a = w256lane(vn, i, eb);
                const int64_t sa = sextN(a, eb);
                uint64_t r;
                if (m == "uqshl") {
                    // unsigned saturating left shift.
                    if (a == 0 || sh == 0) {
                        r = a & laneM;
                    } else if (sh >= static_cast<uint32_t>(eb)) {
                        r = laneM;
                    } else {
                        const uint64_t lim = laneM >> sh;
                        r = (a > lim) ? laneM : ((a << sh) & laneM);
                    }
                } else {
                    // sqshl: signed sat; sqshlu: signed->unsigned sat.
                    I128 p = (sh >= 127)
                        ? (sa < 0 ? I128{~uint64_t{0}, ~uint64_t{0}}
                                  : I128{0, ~uint64_t{0}})
                        : i128shl(i128fromI64(sa), sh);
                    if (m == "sqshlu") {
                        // saturate signed product to [0, 2^eb - 1].
                        if (i128cmp(p, I128{0, 0}) <= 0) {
                            r = 0;
                        } else {
                            const I128 lim = {laneM, 0};
                            r = (i128cmp(p, lim) > 0)
                                    ? laneM : (p.lo & laneM);
                        }
                    } else {
                        r = i128sat(p, eb);
                    }
                }
                w256put(res, i, eb, r);
            }
            std::memcpy(out, res.w, sizeof(res.w));
            return true;
        }
        // Narrow shifts (opc 16..19): dst esize eb, src 2*eb. Q=1 is the
        // '2' form: results land in the upper half, low half preserved.
        if (op5 >= 16 && op5 <= 19) {
            const int seb = eb * 2;
            const int nres = 128 / seb;           // narrow results count
            const uint64_t dmask = vecLaneMask(eb);
            const int dbase = Q ? nres : 0;       // dst lane offset
            // Rounding right shift without overflow: (v + 2^(s-1)) >> s
            // == (v >> s) + bit(s-1) of v.
            auto rshiftRnd = [](uint64_t v, unsigned s) -> uint64_t {
                if (s > 64) return 0;
                const uint64_t lo = (s >= 64) ? 0 : (v >> s);
                return lo + ((v >> (s - 1)) & 1);
            };
            for (int i = 0; i < nres; ++i) {
                const uint64_t a = w256lane(vn, i, seb);
                const int64_t sa = sextN(a, seb);
                const unsigned s = sh ? sh : 1;
                uint64_t r;
                if (m == "shrn") {
                    r = (s >= 64) ? 0 : ((a >> s) & dmask);
                } else if (m == "rshrn") {
                    r = rshiftRnd(a, s) & dmask;
                } else if (m == "sqshrn" || m == "sqshrun") {
                    const int64_t t = (s >= 64) ? (sa < 0 ? -1 : 0)
                                              : (sa >> s);
                    r = (m == "sqshrn") ? satS(t, eb) : satU(t, eb);
                } else if (m == "sqrshrn" || m == "sqrshrun") {
                    // (sa + 2^(s-1)) >>a s == 0 for s >= 64 here.
                    int64_t t = 0;
                    if (s < 64) {
                        I128 p = i128addI64(i128fromI64(sa),
                                            int64_t{1} << (s - 1));
                        t = static_cast<int64_t>(i128sar(p, s).lo);
                    }
                    r = (m == "sqrshrn") ? satS(t, eb) : satU(t, eb);
                } else if (m == "uqshrn") {
                    // unsigned saturating narrow: clamp, don't truncate.
                    const uint64_t t = (s >= 64) ? 0 : (a >> s);
                    r = (t > dmask) ? dmask : t;
                } else {  // uqrshrn
                    const uint64_t t = rshiftRnd(a, s);
                    r = (t > dmask) ? dmask : t;
                }
                if (Q) {
                    w256put(res, dbase + i, eb, r);
                    // preserve the low half of vd
                    for (int j = 0; j < dbase; ++j)
                        w256put(res, j, eb, w256lane(vd, j, eb));
                } else {
                    w256put(res, i, eb, r);
                }
            }
            std::memcpy(out, res.w, sizeof(res.w));
            return true;
        }
        // int<->fp converts (opc 28/31).
        if (m == "scvtf" || m == "ucvtf" || m == "fcvtzs" ||
            m == "fcvtzu") {
            const int feb = 16 << (sz - 1);        // 16/32/64 (sz>=1)
            if (sz == 0 || feb > 64) {
                lastError_ = "arm64 emu: bad cvt element size";
                return false;
            }
            const int fl = vecLaneN(Q, sz);
            for (int i = 0; i < fl; ++i) {
                uint64_t r = 0;
                if (m == "scvtf" || m == "ucvtf") {
                    const uint64_t iv = w256lane(vn, i, feb);
                    const bool uns = (m == "ucvtf");
                    double d;
                    if (feb == 16) {
                        d = uns ? static_cast<double>(
                                     static_cast<uint16_t>(iv))
                                : static_cast<double>(sextN(iv, 16));
                    } else if (feb == 32) {
                        d = uns ? static_cast<double>(
                                     static_cast<uint32_t>(iv))
                                : static_cast<double>(sextN(iv, 32));
                    } else {
                        d = uns ? static_cast<double>(iv)
                                : static_cast<double>(
                                      static_cast<int64_t>(iv));
                    }
                    if (feb == 16) {
                        r = f2h(static_cast<float>(d));
                    } else if (feb == 32) {
                        r = static_cast<uint64_t>(fp::doubleToBits(d, 4));
                    } else {
                        r = static_cast<uint64_t>(fp::doubleToBits(d, 8));
                    }
                } else {
                    // fcvtz[su]: fp -> int, round toward zero, saturate.
                    uint64_t fv = w256lane(vn, i, feb);
                    if (feb == 16) fv = static_cast<uint64_t>(
                        fp::doubleToBits(static_cast<double>(
                            h2f(static_cast<uint32_t>(fv))), 4));
                    const double d = fp::bitsToDouble(
                        static_cast<int64_t>(fv), feb == 64 ? 8 : 4);
                    const bool uns = (m == "fcvtzu");
                    if (feb == 16) {
                        r = static_cast<uint64_t>(static_cast<uint16_t>(
                            fpToInt<int16_t>(d, 3)));
                    } else if (feb == 32) {
                        r = uns ? static_cast<uint64_t>(fpToInt<uint32_t>(d, 3))
                                : static_cast<uint64_t>(static_cast<uint32_t>(
                                      fpToInt<int32_t>(d, 3)));
                    } else {
                        r = uns ? static_cast<uint64_t>(fpToInt<uint64_t>(d, 3))
                                : static_cast<uint64_t>(fpToInt<int64_t>(d, 3));
                    }
                }
                w256put(res, i, feb, r);
            }
            std::memcpy(out, res.w, sizeof(res.w));
            return true;
        }
        // Plain shifts and shift+accumulate / rounding variants.
        {
            const int sh = static_cast<int>(in.imm2);
            const bool sgnSh = (U == 0);
            const bool acc = (m == "ssra" || m == "usra" ||
                              m == "srsra" || m == "ursra");
            const bool rnd = (m == "srshr" || m == "urshr" ||
                              m == "srsra" || m == "ursra");
            if (m == "sshr" || m == "ushr" || m == "shl" ||
                m == "ssra" || m == "usra" || m == "srshr" ||
                m == "urshr" || m == "srsra" || m == "ursra") {
                const bool isLeft = (m == "shl");
                const int eff = sh == 0 && !isLeft ? eb : sh;
                for (int i = 0; i < lanes; ++i) {
                    const uint64_t a = w256lane(vn, i, eb);
                    uint64_t t;
                    if (isLeft) {
                        t = (sh >= 64) ? 0 : ((a << sh) & laneM);
                    } else if (eff >= eb) {
                        // eff == eb (the only reachable case). Plain
                        // shifts give sign-fill/zero; ROUNDING shifts
                        // still add 2^(eb-1) first:
                        //   srshr: (sa + 2^(eb-1)) >> eb == 0 for every
                        //          in-range sa (verified vs Unicorn:
                        //          srshr v.2d,#64 -> 0 even for -1).
                        //   urshr: 1 iff the top bit of v is set.
                        if (!rnd) {
                            t = sgnSh ? (sextN(a, eb) < 0 ? laneM : 0)
                                      : 0;
                        } else if (sgnSh) {
                            t = 0;
                        } else {
                            t = (a >> (eb - 1)) & 1;
                        }
                    } else if (sgnSh) {
                        // Signed (possibly rounding) right shift; the
                        // i128 path avoids the sa+half overflow at eb=64.
                        I128 p = i128fromI64(sextN(a, eb));
                        if (rnd)
                            p = i128addI64(p, int64_t{1} << (eff - 1));
                        t = i128sar(p, static_cast<unsigned>(eff)).lo &
                            laneM;
                    } else {
                        const uint64_t v = a & laneM;
                        if (rnd) {
                            // (v + 2^(eff-1)) >> eff == (v>>eff)+bit.
                            t = ((v >> eff) + ((v >> (eff - 1)) & 1)) &
                                laneM;
                        } else {
                            t = (v >> eff) & laneM;
                        }
                    }
                    if (acc) {
                        const uint64_t d = w256lane(vd, i, eb);
                        t = sgnSh ? static_cast<uint64_t>(
                                 sextN(d, eb) + sextN(t, eb)) & laneM
                                  : (d + t) & laneM;
                    }
                    w256put(res, i, eb, t);
                }
                std::memcpy(out, res.w, sizeof(res.w));
                return true;
            }
            // Shift-and-insert (sri/sli): preserve part of old vd.
            //   sli: result = (vn << sh) | (vd & low-sh-bits)
            //   sri: result = (vn >> sh) | (vd & top-sh-bits)
            if (m == "sri" || m == "sli") {
                const bool isLeft = (m == "sli");
                for (int i = 0; i < lanes; ++i) {
                    const uint64_t a = w256lane(vn, i, eb);
                    const uint64_t d = w256lane(vd, i, eb);
                    uint64_t t;
                    if (sh <= 0) {
                        // sli #0 inserts the whole source; sri never
                        // encodes shift 0.
                        t = isLeft ? (a & laneM) : (d & laneM);
                    } else if (sh >= eb) {
                        // Shift covers the whole element: nothing of
                        // vn survives, all of vd is preserved.
                        t = d & laneM;
                    } else if (isLeft) {
                        const uint64_t keep = (uint64_t{1} << sh) - 1;
                        t = ((a << sh) & laneM) | (d & keep);
                    } else {
                        const uint64_t keep =
                            laneM ^ ((uint64_t{1} << (eb - sh)) - 1);
                        t = ((a >> sh) & laneM) | (d & keep);
                    }
                    w256put(res, i, eb, t & laneM);
                }
                std::memcpy(out, res.w, sizeof(res.w));
                return true;
            }
            // Long widen shifts (sshll/ushll [+2]): dst element 2*eb,
            // always full 128-bit dst; src half selected by Q.
            if (m == "sshll" || m == "ushll") {
                const int deb = eb * 2;
                const int n = 128 / deb;             // == 64/eb
                const int sbase = Q ? n : 0;
                const bool uns = (m == "ushll");
                for (int i = 0; i < n; ++i) {
                    const uint64_t x = w256lane(vn, sbase + i, eb);
                    const uint64_t xe = uns ? (x & laneM)
                                            : static_cast<uint64_t>(
                                                  sextN(x, eb));
                    w256put(res, i, deb,
                            sh >= deb ? 0 : ((xe << sh) &
                                             vecLaneMask(deb)));
                }
                std::memcpy(out, res.w, sizeof(res.w));
                return true;
            }
        }
        lastError_ = "arm64 emu: unsupported shiftimm op";
        return false;
    }

    // ======================= VecIndexed =======================
    if (in.op == arm64::Op::VecIndexed) {
        const uint32_t idx = static_cast<uint32_t>(in.imm2);
        // FP16 -> FP32 long multiply (fmlal/fmlal2/fmlsl/fmlsl2): dst .4s.
        if (m == "fmlal" || m == "fmlsl") {
            const int n = 4;                       // .4s dst lanes
            const int base = two ? 4 : 0;          // src .4h/.8h half
            for (int i = 0; i < n; ++i) {
                const float fa = h2f(static_cast<uint32_t>(
                    w256lane(vn, base + i, 16)));
                const float fb = h2f(static_cast<uint32_t>(
                    w256lane(vm, base + idx, 16)));
                float p = fa * fb;
                if (std::isnan(p)) p = std::numeric_limits<float>::quiet_NaN();
                const double acc = fp::bitsToDouble(
                    static_cast<int64_t>(w256lane(vd, i, 32)), 4);
                double r = (m == "fmlal") ? acc + p : acc - p;
                w256put(res, i, 32, static_cast<uint64_t>(
                    fp::doubleToBits(r, 4)));
            }
            std::memcpy(out, res.w, sizeof(res.w));
            return true;
        }
        // Integer/FP indexed ops. in.size (bits[23:22]): int ->
        //   1=.h src, 2=.s, 3=.d ; fp -> 0=.h, 2=.s, 3=.d (1 unallocated).
        // Widening forms ('2' in the mnemonic space) use Q to select the
        // upper source half — the table names carry no '2' suffix.
        const int isz = sz;
        const bool widenIdx =
            m == "smlal" || m == "smlsl" || m == "umlal" ||
            m == "umlsl" || m == "smull" || m == "umull" ||
            m == "sqdmlal" || m == "sqdmlsl" || m == "sqdmull";
        const bool sameIdx =
            m == "mul" || m == "mla" || m == "mls" ||
            m == "sqdmulh" || m == "sqrdmulh" ||
            m == "sqrdmlah" || m == "sqrdmlsh";
        const bool fpIdx =
            m == "fmla" || m == "fmls" || m == "fmul" || m == "fmulx";
        const bool isSqd = m == "sqdmlal" || m == "sqdmlsl" ||
                           m == "sqdmull" || m == "sqdmulh" ||
                           m == "sqrdmulh" || m == "sqrdmlah" ||
                           m == "sqrdmlsh";
        if (widenIdx) {
            if (isz != 1 && isz != 2) {
                lastError_ = "arm64 emu: bad indexed widen size";
                return false;
            }
            const int seb = 16 << (isz - 1);
            const int deb = seb * 2;
            const int n = 128 / deb;
            const int sbase = Q ? n : 0;   // Q=1 -> upper src half
            const bool uns = (m[0] == 'u');
            const bool sub = (m == "smlsl" || m == "umlsl" ||
                              m == "sqdmlsl");
            const bool mull = (m == "smull" || m == "umull" ||
                               m == "sqdmull");
            const bool acc = !mull;
            for (int i = 0; i < n; ++i) {
                const uint64_t x = w256lane(vn, sbase + i, seb);
                // The element index addresses the whole vm register
                // literally — the '2' half-select applies only to the
                // lane operand vn, not to the indexed element.
                const uint64_t y = w256lane(vm, idx, seb);
                uint64_t r;
                if (isSqd) {
                    // sqdmlal/sqdmlsl/sqdmull: sat(deb, acc +/- 2ab).
                    I128 p = i128dblmul(sextN(x, seb), sextN(y, seb));
                    if (sub) {           // sqdmlsl: negate the product
                        p.lo = ~p.lo + 1;
                        p.hi = ~p.hi + (p.lo == 0 ? 1 : 0);
                    }
                    if (acc)
                        p = i128addI64(p, sextN(w256lane(vd, i, deb),
                                                deb));
                    r = i128sat(p, deb);
                } else {
                    const uint64_t xe = uns ? (x & laneM)
                        : static_cast<uint64_t>(sextN(x, seb));
                    const uint64_t ye = uns ? (y & laneM)
                        : static_cast<uint64_t>(sextN(y, seb));
                    uint64_t v;
                    if (mull) {
                        v = static_cast<uint64_t>(
                            static_cast<uint64_t>(xe) * ye);
                    } else if (m == "smlal" || m == "smlsl" ||
                               m == "umlal" || m == "umlsl") {
                        // Widening multiply-accumulate: vd(deb) +/-
                        // product of the two seb-bit elements.
                        const uint64_t p = xe * ye;
                        const uint64_t dmask = vecLaneMask(deb);
                        const uint64_t av =
                            w256lane(vd, i, deb) & dmask;
                        v = sub ? ((av - p) & dmask)
                                : ((av + p) & dmask);
                    } else {
                        v = sub ? ((xe - ye) & vecLaneMask(deb))
                                : ((xe + ye) & vecLaneMask(deb));
                        if (acc)
                            v = (v + w256lane(vd, i, deb)) &
                                vecLaneMask(deb);
                    }
                    r = v & vecLaneMask(deb);
                }
                w256put(res, i, deb, r);
            }
            std::memcpy(out, res.w, sizeof(res.w));
            return true;
        }
        if (sameIdx) {
            // same-size: seb = deb; sz 1->16, 2->32, 3->64.
            if (isz < 1 || isz > 3) {
                lastError_ = "arm64 emu: bad indexed size";
                return false;
            }
            const int seb = 16 << (isz - 1);
            const int n = (Q ? 128 : 64) / seb;
            for (int i = 0; i < n; ++i) {
                const uint64_t a = w256lane(vn, i, seb);
                const uint64_t b = w256lane(vm, idx, seb);
                uint64_t r = 0;
                if (m == "mul") {
                    const int64_t sa = sextN(a, seb), sb = sextN(b, seb);
                    r = static_cast<uint64_t>(sa * sb) & laneM;
                } else if (m == "mla" || m == "mls") {
                    const int64_t sa = sextN(a, seb), sb = sextN(b, seb);
                    const int64_t p = sa * sb;
                    const int64_t d = sextN(w256lane(vd, i, seb), seb);
                    r = static_cast<uint64_t>(m == "mla" ? d + p
                                                         : d - p) &
                        laneM;
                } else if (m == "sqdmulh" || m == "sqrdmulh") {
                    I128 p = i128dblmul(sextN(a, seb), sextN(b, seb));
                    if (m == "sqrdmulh")
                        p = i128addI64(p, int64_t{1} << (seb - 1));
                    p = i128sar(p, static_cast<unsigned>(seb));
                    r = i128sat(p, seb);
                } else {  // sqrdmlah / sqrdmlsh
                    I128 p = i128dblmul(sextN(a, seb), sextN(b, seb));
                    p = i128addI64(p, int64_t{1} << (seb - 1));
                    p = i128sar(p, static_cast<unsigned>(seb));
                    const int64_t t = static_cast<int64_t>(p.lo);
                    const int64_t av = sextN(w256lane(vd, i, seb), seb);
                    r = satS(m == "sqrdmlah" ? av + t : av - t, seb);
                }
                w256put(res, i, seb, r);
            }
            std::memcpy(out, res.w, sizeof(res.w));
            return true;
        }
        if (fpIdx) {
            // fp indexed: sz 0->fp16, 2->fp32, 3->fp64 (sz1 unallocated).
            if (isz == 1) {
                lastError_ = "arm64 emu: bad fp indexed size";
                return false;
            }
            const int feb = isz == 0 ? 16 : (isz == 2 ? 32 : 64);
            const int n = (Q ? 128 : 64) / feb;
            for (int i = 0; i < n; ++i) {
                uint64_t av = w256lane(vn, i, feb);
                uint64_t bv = w256lane(vm, idx, feb);
                uint64_t r = 0;
                auto cvt = [](uint64_t v, int eb2) -> double {
                    if (eb2 == 16)
                        return static_cast<double>(h2f(
                            static_cast<uint32_t>(v)));
                    return fp::bitsToDouble(
                        static_cast<int64_t>(v), eb2 == 64 ? 8 : 4);
                };
                auto pack = [](double d, int eb2) -> uint64_t {
                    if (eb2 == 16)
                        return f2h(static_cast<float>(d));
                    return static_cast<uint64_t>(
                        fp::doubleToBits(d, eb2 == 64 ? 8 : 4));
                };
                const double da = cvt(av, feb), db = cvt(bv, feb);
                if (m == "fmul" || m == "fmulx") {
                    if (m == "fmulx" &&
                        ((std::isinf(da) && db == 0.0) ||
                         (std::isinf(db) && da == 0.0))) {
                        r = pack(0.0, feb);
                    } else {
                        double p = da * db;
                        if (std::isnan(p)) p = std::numeric_limits<double>::quiet_NaN();
                        r = pack(p, feb);
                    }
                } else {
                    const double dv = cvt(w256lane(vd, i, feb), feb);
                    double rr = m == "fmla" ? dv + da * db
                                             : dv - da * db;
                    if (std::isnan(rr))
                        rr = std::numeric_limits<double>::quiet_NaN();
                    r = pack(rr, feb);
                }
                w256put(res, i, feb, r);
            }
            std::memcpy(out, res.w, sizeof(res.w));
            return true;
        }
        lastError_ = "arm64 emu: unsupported indexed op";
        return false;
    }

    // ======================= VecThreeSame =======================
    if (in.op == arm64::Op::VecThreeSame) {
        const bool isD = (sz & 1) != 0;
        const bool fpName = m[0] == 'f';
        // FP element width: sz even -> 32, odd -> 64 (fpVecArr rule);
        // fp16 long forms handled separately.
        const int feb = fpName ? (isD ? 64 : 32) : eb;
        const int fl = fpName ? ((Q ? 128 : 64) / feb) : lanes;
        const uint64_t fmask = vecLaneMask(feb);

        // FP pairwise (faddp/fmaxp/fminp/fmaxnmp/fminnmp): pairs across
        // vn then vm, like integer addp.
        if (m == "faddp" || m == "fmaxp" || m == "fminp" ||
            m == "fmaxnmp" || m == "fminnmp") {
            const int half = fl / 2;
            for (int i = 0; i < fl; ++i) {
                const bool hi = i >= half;
                const int b2 = 2 * (hi ? i - half : i);
                const W256& s = hi ? vm : vn;
                const uint64_t x = w256lane(s, b2, feb);
                const uint64_t y = w256lane(s, b2 + 1, feb);
                uint64_t r = 0;
                if (m == "faddp") {
                    fpVecBin(0, x, y, feb / 8, r);
                } else {
                    const int op = m == "fmaxp" ? 5 :
                                   m == "fminp" ? 4 :
                                   m == "fmaxnmp" ? 7 : 6;
                    fpVecBin(op, x, y, feb / 8, r);
                }
                w256put(res, i, feb, r);
            }
            std::memcpy(out, res.w, sizeof(res.w));
            return true;
        }
        // FP16 -> FP32 long multiply-accumulate (vector form).
        if (m == "fmlal" || m == "fmlal2" || m == "fmlsl" ||
            m == "fmlsl2") {
            // '2' forms are U=1 upper-source reads; non-2 read low .4h.
            const int base = two ? 4 : 0;
            for (int i = 0; i < 4; ++i) {
                const float fa = h2f(static_cast<uint32_t>(
                    w256lane(vn, base + i, 16)));
                const float fb = h2f(static_cast<uint32_t>(
                    w256lane(vm, base + i, 16)));
                float p = fa * fb;
                if (std::isnan(p)) p = std::numeric_limits<float>::quiet_NaN();
                const double acc = fp::bitsToDouble(
                    static_cast<int64_t>(w256lane(vd, i, 32)), 4);
                const double r = (m == "fmlal" || m == "fmlal2")
                                     ? acc + p : acc - p;
                w256put(res, i, 32, static_cast<uint64_t>(
                    fp::doubleToBits(r, 4)));
            }
            std::memcpy(out, res.w, sizeof(res.w));
            return true;
        }
        // FP compares (fcmeq/fcmge/fcmgt/fcmle/fcmlt) and abs compares
        // (facge/facgt), plus fmulx/fabd.
        if (fpName) {
            static const struct { const char* n; int k; } kFpc[] = {
                {"fcmeq", 0}, {"fcmge", 1}, {"fcmgt", 2},
                {"fcmle", 3}, {"fcmlt", 4}, {"facge", 5}, {"facgt", 6},
            };
            int ck = -1;
            for (const auto& c : kFpc) if (m == c.n) ck = c.k;
            if (ck >= 0) {
                for (int i = 0; i < fl; ++i) {
                    const uint64_t r = fpVecCmp(
                        ck, w256lane(vn, i, feb), w256lane(vm, i, feb),
                        feb / 8, fmask);
                    w256put(res, i, feb, r);
                }
                std::memcpy(out, res.w, sizeof(res.w));
                return true;
            }
            if (m == "fmulx" || m == "fabd" || m == "fadd" ||
                m == "fsub" || m == "fmul" || m == "fdiv" ||
                m == "fmax" || m == "fmin" || m == "fmaxnm" ||
                m == "fminnm" || m == "fmla" || m == "fmls") {
                for (int i = 0; i < fl; ++i) {
                    const uint64_t x = w256lane(vn, i, feb);
                    const uint64_t y = w256lane(vm, i, feb);
                    uint64_t r = 0;
                    if (m == "fabd") {
                        const double dx = fp::bitsToDouble(
                            static_cast<int64_t>(x), fpW(feb / 8));
                        const double dy = fp::bitsToDouble(
                            static_cast<int64_t>(y), fpW(feb / 8));
                        const double d = std::fabs(dx - dy);
                        if (std::isnan(d)) {
                            r = static_cast<uint64_t>(
                                fp::canonicalNan(fpW(feb / 8)));
                        } else {
                            r = static_cast<uint64_t>(fp::doubleToBits(
                                d, fpW(feb / 8)));
                        }
                    } else {
                        int op;
                        if (m == "fadd" || m == "faddp") op = 0;
                        else if (m == "fsub") op = 1;
                        else if (m == "fmul" || m == "fmulx")
                            op = m == "fmulx" ? 8 : 2;
                        else if (m == "fdiv") op = 3;
                        else if (m == "fmax") op = 5;
                        else if (m == "fmin") op = 4;
                        else if (m == "fmaxnm") op = 7;
                        else op = 6;   // fminnm
                        if (m == "fmla" || m == "fmls") {
                            const uint64_t acc = w256lane(vd, i, feb);
                            uint64_t p = 0;
                            fpVecBin(m == "fmla" ? 2 : 2, x, y,
                                     feb / 8, p);
                            fpVecBin(m == "fmla" ? 0 : 1, acc, p,
                                     feb / 8, r);
                        } else {
                            fpVecBin(op, x, y, feb / 8, r);
                        }
                    }
                    w256put(res, i, feb, r);
                }
                std::memcpy(out, res.w, sizeof(res.w));
                return true;
            }
            lastError_ = "arm64 emu: unsupported FP three-same op";
            return false;
        }
        // Integer three-same.
        // Logical bit-select (bsl/bit/bif): byte lanes, mask = old vd.
        // The size field is part of the opcode selection (it picks
        // bsl/bit/bif/eor in the table) — the operation is always
        // byte-wise regardless of its value.
        if (m == "bsl" || m == "bit" || m == "bif") {
            const int bl = Q ? 16 : 8;
            for (int i = 0; i < bl; ++i) {
                const uint64_t d = w256lane(vd, i, 8);
                const uint64_t n = w256lane(vn, i, 8);
                const uint64_t mm = w256lane(vm, i, 8);
                uint64_t r;
                // bsl: old vd IS the mask -> (vn&vd)|(vm&~vd)
                // bit: mask=vm, insert vn where vm=1 -> (vn&vm)|(vd&~vm)
                // bif: mask=~vm -> (vn&~vm)|(vd&vm)
                // (operand roles verified against Unicorn)
                if (m == "bsl") r = (n & d) | (mm & ~d);
                else if (m == "bit") r = (n & mm) | (d & ~mm);
                else r = (n & ~mm) | (d & mm);
                w256put(res, i, 8, r);
            }
            std::memcpy(out, res.w, sizeof(res.w));
            return true;
        }
        // Halving add/sub.
        if (m == "shadd" || m == "uhadd" || m == "srhadd" ||
            m == "urhadd" || m == "shsub" || m == "uhsub") {
            const bool sgn = (U == 0);
            const bool sub = (m == "shsub" || m == "uhsub");
            const bool rnd = (m == "srhadd" || m == "urhadd");
            for (int i = 0; i < lanes; ++i) {
                const uint64_t x = w256lane(vn, i, eb);
                const uint64_t y = w256lane(vm, i, eb);
                // The intermediate is computed exactly (eb+1 bits of
                // precision), then halved with a floor shift — for sub
                // the difference may be negative even in the unsigned
                // forms (verified vs Unicorn).
                int64_t t;
                if (sgn) {
                    t = sub ? sextN(x, eb) - sextN(y, eb)
                            : sextN(x, eb) + sextN(y, eb);
                } else {
                    t = sub ? static_cast<int64_t>(x & laneM) -
                              static_cast<int64_t>(y & laneM)
                            : static_cast<int64_t>(
                                  (x & laneM) + (y & laneM));
                }
                if (rnd) ++t;
                const uint64_t r =
                    static_cast<uint64_t>(t >> 1) & laneM;
                w256put(res, i, eb, r);
            }
            std::memcpy(out, res.w, sizeof(res.w));
            return true;
        }
        // Sum/diff of absolute differences (+accumulate).
        if (m == "sabd" || m == "uabd" || m == "saba" || m == "uaba") {
            const bool sgn = (U == 0);
            const bool acc = (m == "saba" || m == "uaba");
            for (int i = 0; i < lanes; ++i) {
                const uint64_t x = w256lane(vn, i, eb);
                const uint64_t y = w256lane(vm, i, eb);
                uint64_t d;
                if (sgn) {
                    const int64_t df = sextN(x, eb) - sextN(y, eb);
                    d = static_cast<uint64_t>(df < 0 ? -df : df) & laneM;
                } else {
                    d = (x > y ? x - y : y - x) & laneM;
                }
                if (acc) d = (d + w256lane(vd, i, eb)) & laneM;
                w256put(res, i, eb, d);
            }
            std::memcpy(out, res.w, sizeof(res.w));
            return true;
        }
        // Pairwise min/max.
        if (m == "smaxp" || m == "sminp" || m == "umaxp" || m == "uminp") {
            const bool sgn = (m == "smaxp" || m == "sminp");
            const bool wantMax = (m == "smaxp" || m == "umaxp");
            const int half = lanes / 2;
            for (int i = 0; i < lanes; ++i) {
                const bool hi = i >= half;
                const int b2 = 2 * (hi ? i - half : i);
                const W256& s = hi ? vm : vn;
                const uint64_t x = w256lane(s, b2, eb);
                const uint64_t y = w256lane(s, b2 + 1, eb);
                uint64_t r;
                if (sgn) {
                    const int64_t sx = sextN(x, eb), sy = sextN(y, eb);
                    r = static_cast<uint64_t>(wantMax
                        ? (sx > sy ? sx : sy) : (sx < sy ? sx : sy)) & laneM;
                } else {
                    r = wantMax ? (x > y ? x : y) : (x < y ? x : y);
                }
                w256put(res, i, eb, r);
            }
            std::memcpy(out, res.w, sizeof(res.w));
            return true;
        }
        // Variable shifts (register-specified per lane).
        if (m == "sshl" || m == "ushl" || m == "sqshl" || m == "uqshl" ||
            m == "sqshlu" || m == "srshl" || m == "sqrshl" ||
            m == "urshl" || m == "uqrshl") {
            const bool sgn = (U == 0);
            const bool rnd = (m == "srshl" || m == "sqrshl" ||
                              m == "urshl" || m == "uqrshl");
            const bool sat = (m.find("q") != std::string::npos);
            const bool toU = (m == "sqshlu");
            for (int i = 0; i < lanes; ++i) {
                const uint64_t x = w256lane(vn, i, eb);
                const uint64_t sh = w256lane(vm, i, eb);
                const int64_t ssh = sextN(sh, eb);
                uint64_t r = 0;
                if (!sgn) {
                    if (ssh >= 0) {
                        // Unsigned left shift by ssh (positive amount).
                        const uint64_t l = static_cast<uint64_t>(ssh);
                        if (!sat) {
                            r = (l >= 64) ? 0 : ((x << l) & laneM);
                        } else {
                            // uqshl: saturating to unsigned eb-bit range.
                            if (x != 0) {
                                if (l >= static_cast<uint64_t>(eb)) {
                                    r = laneM;
                                } else {
                                    const uint64_t lim = laneM >> l;
                                    r = (x > lim) ? laneM : ((x << l) & laneM);
                                }
                            }
                        }
                    } else {
                        // Negative amount: right shift, rounding iff rnd.
                        const uint64_t n = uint64_t{0} -
                            static_cast<uint64_t>(ssh);
                        if (!rnd) {
                            r = (n >= 64) ? 0 : ((x >> n) & laneM);
                        } else {
                            // (x + 2^(n-1)) >> n == (x>>n) + bit(n-1).
                            uint64_t t;
                            if (n > 64) {
                                t = 0;
                            } else {
                                const uint64_t lo =
                                    (n >= 64) ? 0 : (x >> n);
                                t = lo + ((x >> (n - 1)) & 1);
                            }
                            r = t & laneM;
                        }
                    }
                } else {
                    const int64_t sx = sextN(x, eb);
                    if (ssh >= 0) {
                        // Signed left shift by ssh.
                        const uint64_t l = static_cast<uint64_t>(ssh);
                        if (!sat && !toU) {
                            r = (l >= 64) ? 0 :
                                (static_cast<uint64_t>(sx) << l) & laneM;
                        } else if (toU) {
                            // sqshlu: saturate signed x<<l to unsigned.
                            if (sx <= 0) {
                                r = 0;
                            } else if (l >= static_cast<uint64_t>(eb)) {
                                r = laneM;
                            } else {
                                const uint64_t ux =
                                    static_cast<uint64_t>(sx);
                                const uint64_t lim = laneM >> l;
                                r = (ux > lim) ? laneM
                                               : ((ux << l) & laneM);
                            }
                        } else {
                            // sqshl: signed saturation.
                            I128 p;
                            if (l >= 127) {
                                p = sx < 0 ? I128{~uint64_t{0}, ~uint64_t{0}}
                                           : I128{0, ~uint64_t{0}};
                            } else {
                                p = i128shl(i128fromI64(sx),
                                            static_cast<unsigned>(l));
                            }
                            r = i128sat(p, eb);
                        }
                    } else {
                        // Negative amount: signed right shift.
                        const uint64_t n = uint64_t{0} -
                            static_cast<uint64_t>(ssh);
                        int64_t t;
                        if (!rnd) {
                            t = (n >= 64) ? (sx < 0 ? -1 : 0) : (sx >> n);
                        } else {
                            if (n >= static_cast<uint64_t>(eb)) {
                                // (sx + 2^(n-1)) >> n rounds to 0 here.
                                t = 0;
                            } else {
                                I128 p = i128addI64(i128fromI64(sx),
                                    int64_t{1} << (n - 1));
                                t = static_cast<int64_t>(
                                    i128sar(p, static_cast<unsigned>(n)).lo);
                            }
                        }
                        if (sat) {
                            r = toU ? satU(t, eb) : satS(t, eb);
                        } else {
                            r = static_cast<uint64_t>(t) & laneM;
                        }
                    }
                }
                w256put(res, i, eb, r);
            }
            std::memcpy(out, res.w, sizeof(res.w));
            return true;
        }
        // Saturating doubling multiply high.
        if (m == "sqdmulh" || m == "sqrdmulh") {
            for (int i = 0; i < lanes; ++i) {
                const int64_t a = sextN(w256lane(vn, i, eb), eb);
                const int64_t b = sextN(w256lane(vm, i, eb), eb);
                I128 p = i128dblmul(a, b);
                if (m == "sqrdmulh")
                    p = i128addI64(p, int64_t{1} << (eb - 1));
                p = i128sar(p, static_cast<unsigned>(eb));
                w256put(res, i, eb, i128sat(p, eb));
            }
            std::memcpy(out, res.w, sizeof(res.w));
            return true;
        }
        // pmul: carry-less multiply per byte element, low 8 bits kept.
        if (m == "pmul") {
            for (int i = 0; i < lanes; ++i) {
                const uint64_t a = w256lane(vn, i, eb) & 0xff;
                const uint64_t b = w256lane(vm, i, eb) & 0xff;
                w256put(res, i, eb, clmul32(static_cast<uint32_t>(a),
                                            static_cast<uint32_t>(b)) &
                                    laneM);
            }
            std::memcpy(out, res.w, sizeof(res.w));
            return true;
        }
        lastError_ = "arm64 emu: unsupported three-same op";
        return false;
    }

    // ======================= VecMisc =======================
    if (in.op == arm64::Op::VecMisc) {
        const int seb = eb;                      // source element bits
        const int lanesS = lanes;
        const uint64_t smask = laneM;

        // ---- reductions (scalar result in lane 0) ----
        static const char* const kRed[] = {
            "saddlv", "uaddlv", "smaxv", "sminv",
            "umaxv", "uminv", "addv",
            "fmaxv", "fminv", "fmaxnmv", "fminnmv",
        };
        bool isRed = false;
        for (const char* r : kRed) if (m == r) isRed = true;
        if (isRed) {
            const bool fpRed = m[0] == 'f';
            if (fpRed) {
                // U=0 -> fp16 lanes, U=1 -> fp32 lanes.
                const int feb = U ? 32 : 16;
                const int fl = (Q ? 128 : 64) / feb;
                const bool wantMax = (m == "fmaxv" || m == "fmaxnmv");
                const bool nm = (m == "fmaxnmv" || m == "fminnmv");
                double best = 0;
                bool first = true, anyNan = false;
                for (int i = 0; i < fl; ++i) {
                    const uint64_t fv = w256lane(vn, i, feb);
                    double d;
                    if (feb == 16) {
                        d = static_cast<double>(h2f(
                            static_cast<uint32_t>(fv)));
                    } else {
                        d = fp::bitsToDouble(static_cast<int64_t>(fv), 4);
                    }
                    if (std::isnan(d)) {
                        anyNan = true;
                        if (!nm) { best = std::numeric_limits<double>::quiet_NaN(); first = false; break; }
                        continue;
                    }
                    if (first || (wantMax ? d > best : d < best)) {
                        best = d; first = false;
                    }
                }
                if (first) best = 0;
                uint64_t r;
                if (feb == 16) {
                    r = f2h(static_cast<float>(best));
                } else {
                    r = static_cast<uint64_t>(
                        fp::doubleToBits(best, 4));
                }
                w256put(res, 0, feb, r);
            } else {
                const bool sgn = (U == 0);
                const bool widen = (m == "saddlv" || m == "uaddlv");
                const int deb = widen ? seb * 2 : seb;
                const uint64_t dmask = vecLaneMask(deb);
                // init
                int64_t best = 0;
                bool first = true;
                for (int i = 0; i < lanesS; ++i) {
                    const uint64_t v = w256lane(vn, i, seb);
                    int64_t sv;
                    uint64_t uv;
                    if (m == "addv") {
                        // wrapping sum at seb
                        best = static_cast<int64_t>(
                            (static_cast<uint64_t>(best) + v) & smask);
                        continue;
                    }
                    if (sgn) sv = sextN(v, seb); else sv = 0;
                    uv = v & smask;
                    if (first) {
                        best = (m == "saddlv" || m == "uaddlv") ? 0 :
                               (sgn ? sv : static_cast<int64_t>(uv));
                        first = false;
                    }
                    if (m == "saddlv" || m == "uaddlv") {
                        best += sgn ? sv : static_cast<int64_t>(uv);
                    } else if (m == "smaxv" || m == "umaxv") {
                        const int64_t c = sgn ? sv : static_cast<int64_t>(uv);
                        if (c > best) best = c;
                    } else {
                        const int64_t c = sgn ? sv : static_cast<int64_t>(uv);
                        if (c < best) best = c;
                    }
                }
                uint64_t r;
                if (m == "saddlv" || m == "uaddlv")
                    r = static_cast<uint64_t>(best) & dmask;
                else if (m == "addv")
                    r = static_cast<uint64_t>(best) & smask;
                else
                    r = static_cast<uint64_t>(best) & smask;
                w256put(res, 0, deb, r);
            }
            std::memcpy(out, res.w, sizeof(res.w));
            return true;
        }

        // ---- compare-with-zero (int cm* / fp fcm*) ----
        if (m == "cmgt" || m == "cmge" || m == "cmhi" || m == "cmhs" ||
            m == "cmeq" || m == "cmle" || m == "cmlt" || m == "cmtst" ||
            m == "fcmgt" || m == "fcmge" || m == "fcmle" || m == "fcmeq" ||
            m == "fcmlt") {
            const bool fpCmp = m[0] == 'f';
            const int feb = fpCmp ? ((sz & 1) ? 64 : 32) : seb;
            const int fl = (Q ? 128 : 64) / feb;
            const uint64_t fmk = vecLaneMask(feb);
            for (int i = 0; i < fl; ++i) {
                const uint64_t a = w256lane(vn, i, feb);
                uint64_t r;
                if (fpCmp) {
                    const double d = fp::bitsToDouble(
                        static_cast<int64_t>(a), fpW(feb / 8));
                    const double z = 0.0;
                    bool t = false;
                    if (m == "fcmeq") t = (d == z) || std::isnan(d);
                    else if (m == "fcmge") t = d >= z && !std::isnan(d);
                    else if (m == "fcmgt") t = d > z && !std::isnan(d);
                    else if (m == "fcmle") t = d <= z && !std::isnan(d);
                    else t = d < z && !std::isnan(d);
                    r = t ? fmk : 0;
                } else {
                    const uint64_t z = 0;
                    bool t = false;
                    const int64_t sa = sextN(a, seb);
                    switch (m.c_str()[2]) {   // cm[g,e,h,s,t,l]t-ish
                        default: break;
                    }
                    if (m == "cmgt") t = sa > 0;
                    else if (m == "cmge") t = sa >= 0;
                    else if (m == "cmhi") t = a > z;
                    else if (m == "cmhs") t = a >= z;
                    else if (m == "cmeq") t = a == z;
                    else if (m == "cmle") t = sa <= 0;
                    else if (m == "cmlt") t = sa < 0;
                    else t = (a & a) != 0;   // cmtst ~ a&a != 0 vs 0? no
                    if (m == "cmtst") {
                        // cmtst vd, vn, #0 isn't a thing; misc cmtst is
                        // vs zero -> (a & 0) != 0 is always false; treat
                        // as a != 0 approximation is WRONG — unsupported.
                        lastError_ = "arm64 emu: misc cmtst unsupported";
                        return false;
                    }
                    r = t ? smask : 0;
                }
                w256put(res, i, feb, r);
            }
            std::memcpy(out, res.w, sizeof(res.w));
            return true;
        }

        // ---- unary per-lane ----
        if (m == "cls" || m == "clz" || m == "cnt" || m == "abs" ||
            m == "neg" || m == "sqabs" || m == "sqneg" || m == "mvn" ||
            m == "rbit" || m == "rev16" || m == "rev32" || m == "rev64" ||
            m == "suqadd" || m == "usqadd") {
            // rbit/rev* semantics (ARM ARM):
            //  * rbit: reverse the BITS within each esize element.
            //  * rev16/32/64: reverse the ORDER of esize-bit elements
            //    within each csize-bit container (csize = 16/32/64).
            //    For esize==8 this degenerates to byte reversal, but
            //    for wider elements the element order — not the byte
            //    order — is reversed (verified vs Unicorn: rev32 .8h
            //    swaps the halfwords inside each word).
            if (m == "rbit" || m == "rev16" || m == "rev32" ||
                m == "rev64") {
            if (m == "rbit") {
                // RBIT (vector) exists ONLY as .8b/.16b — the sz field of
                // its encoding slot does not select an element size
                // (capstone/Unicorn: every other sz is UNDEFINED). Using
                // seb here reversed bits within 16-bit "elements" for the
                // .16b form (verified divergence).
                const int rb = Q ? 16 : 8;
                for (int i = 0; i < rb; ++i) {
                    const uint64_t a = w256lane(vn, i, 8);
                    uint64_t r = 0;
                    for (int b2 = 0; b2 < 8; ++b2)
                        if ((a >> b2) & 1ull)
                            r |= uint64_t{1} << (7 - b2);
                    w256put(res, i, 8, r);
                }
            } else {
                const int csize = m == "rev16" ? 16 :
                                  m == "rev32" ? 32 : 64;
                const int total = Q ? 128 : 64;
                const int k = csize / seb;    // elements per container
                for (int c = 0; c < total; c += csize) {
                    for (int j = 0; j < k; ++j) {
                        const uint64_t e =
                            w256bits(vn, c + (k - 1 - j) * seb, seb);
                        w256set(res, c + j * seb, seb, e);
                    }
                }
            }
            std::memcpy(out, res.w, sizeof(res.w));
            return true;
            }
            for (int i = 0; i < lanesS; ++i) {
                const uint64_t a = w256lane(vn, i, seb);
                uint64_t r = 0;
                if (m == "clz") r = clzN(a, seb);
                else if (m == "cls") {
                    r = clsN(a, seb);
                } else if (m == "cnt") r = popcN(a, 8);
                else if (m == "abs") {
                    const int64_t s = sextN(a, seb);
                    r = static_cast<uint64_t>(s < 0 ? -s : s) & smask;
                } else if (m == "neg") {
                    r = (0 - a) & smask;
                } else if (m == "sqabs") {
                    const int64_t s = sextN(a, seb);
                    const int64_t t = s < 0 ? -s : s;
                    r = satS(t, seb);
                } else if (m == "sqneg") {
                    const int64_t s = sextN(a, seb);
                    r = satS(-s, seb);
                } else if (m == "mvn") {
                    r = ~a & smask;
                } else {   // suqadd / usqadd: Vd = sat(Vd + Vn)
                    // suqadd: signed Vd + unsigned Vn -> signed sat.
                    // usqadd: unsigned Vd + signed Vn -> unsigned sat.
                    // The sum needs 128 bits at seb==64 (.2d): an int64
                    // add can overflow before saturation is applied.
                    const uint64_t b = w256lane(vd, i, seb);
                    if (m == "suqadd") {
                        // signed Vd + UNSIGNED Vn: add the raw lane
                        // pattern (zero-extended), not a sign-extended
                        // int64 — values >= 2^63 must stay positive.
                        I128 s = i128fromI64(sextN(b, seb));
                        const uint64_t old = s.lo;
                        s.lo += (a & smask);
                        s.hi += (s.lo < old ? 1 : 0);
                        r = i128sat(s, seb);
                    } else {
                        I128 s{b & smask, 0};
                        s = i128addI64(s, sextN(a, seb));
                        if (i128cmp(s, I128{0, 0}) < 0) {
                            r = 0;
                        } else if (seb >= 64) {
                            // Positive sum < 2^65: hi==1 means it
                            // exceeded the unsigned 64-bit range.
                            r = (s.hi != 0) ? ~uint64_t{0} : s.lo;
                        } else {
                            const I128 bound =
                                i128fromI64(static_cast<int64_t>(smask));
                            r = (i128cmp(s, bound) > 0)
                                    ? smask : (s.lo & smask);
                        }
                    }
                }
                w256put(res, i, seb, r);
            }
            std::memcpy(out, res.w, sizeof(res.w));
            return true;
        }

        // ---- FP unary (fabs/fneg/fsqrt/frint*/fcvt*/scvtf/ucvtf/fcm* vs 0
        //      handled above; urecpe/urecpe-family unsupported) ----
        const bool fpName = m[0] == 'f' || m == "scvtf" || m == "ucvtf" ||
                            m == "urecpe";
        if (fpName) {
            if (m == "urecpe" || m == "frecpe" || m == "ursqrte" ||
                m == "frsqrte" || m == "frecps" || m == "frsqrts") {
                lastError_ = "arm64 emu: FP estimate op unsupported";
                return false;
            }
            const int feb = (sz & 1) ? 64 : 32;   // fpVecArr rule
            const int fl = (Q ? 128 : 64) / feb;
            const uint64_t fmk = vecLaneMask(feb);
            for (int i = 0; i < fl; ++i) {
                const uint64_t a = w256lane(vn, i, feb);
                uint64_t r = 0;
                const uint32_t fw = fpW(feb / 8);
                const double d = fp::bitsToDouble(
                    static_cast<int64_t>(a), fw);
                if (m == "fabs") {
                    r = a & ~(uint64_t{1} << (feb - 1));
                } else if (m == "fneg") {
                    r = a ^ (uint64_t{1} << (feb - 1));
                } else if (m == "fsqrt") {
                    r = static_cast<uint64_t>(fp::sqrtBits(
                        static_cast<int64_t>(a), fw));
                } else if (m == "scvtf" || m == "ucvtf") {
                    // int -> fp, same element width.
                    int64_t iv;
                    if (feb == 32) {
                        iv = m == "ucvtf"
                            ? static_cast<int64_t>(
                                  static_cast<uint32_t>(a))
                            : static_cast<int64_t>(sextN(a, 32));
                    } else {
                        iv = m == "ucvtf"
                            ? static_cast<int64_t>(a)
                            : sextN(a, 64);
                    }
                    const double dd = static_cast<double>(iv);
                    r = static_cast<uint64_t>(fp::doubleToBits(dd, fw));
                } else if (m.size() == 6 &&
                           m.compare(0, 4, "fcvt") == 0 &&
                           (m[4] == 'a' || m[4] == 'm' || m[4] == 'n' ||
                            m[4] == 'p' || m[4] == 'z') &&
                           (m[5] == 's' || m[5] == 'u')) {
                    // fcvt[amnpz][su]: fp -> int same width.
                    // letter[5] = s/u; letter[4] in {a,m,n,p,z}.
                    unsigned rm = 0;
                    const char rc = m.size() > 4 ? m[4] : 'n';
                    const char us = m.size() > 5 ? m[5] : 's';
                    if (rc == 'a') rm = 4;
                    else if (rc == 'm') rm = 2;
                    else if (rc == 'p') rm = 1;
                    else if (rc == 'z') rm = 3;
                    else rm = 0;   // n -> nearest even
                    const bool uns = (us == 'u');
                    double dd = d;
                    uint64_t rr;
                    if (feb == 32) {
                        rr = uns ? static_cast<uint64_t>(
                                   fpToInt<uint32_t>(dd, rm))
                                 : static_cast<uint64_t>(static_cast<uint32_t>(
                                       fpToInt<int32_t>(dd, rm)));
                    } else {
                        rr = uns ? static_cast<uint64_t>(
                                   fpToInt<uint64_t>(dd, rm))
                                 : static_cast<uint64_t>(
                                       fpToInt<int64_t>(dd, rm));
                    }
                    r = rr & fmk;
                } else if (m.compare(0, 5, "frint") == 0) {
                    // frint{n,m,p,z,a,i,x,32z,64z,32x,64x}
                    double rr;
                    const std::string t = m.substr(5);
                    if (t == "32z" || t == "32x") {
                        rr = std::trunc(d);
                        if (rr > 2147483647.0) rr = 2147483648.0;
                        if (rr < -2147483648.0) rr = -2147483648.0;
                    } else if (t == "64z" || t == "64x") {
                        rr = std::trunc(d);
                    } else if (t == "m") rr = std::floor(d);
                    else if (t == "p") rr = std::ceil(d);
                    else if (t == "z") rr = std::trunc(d);
                    else if (t == "a") {
                        const double tt = std::trunc(d);
                        rr = (std::fabs(d - tt) >= 0.5)
                            ? std::copysign(std::fabs(tt) + 1.0, d) : tt;
                    } else {
                        rr = std::nearbyint(d);   // n/i/x approx
                    }
                    if (std::isnan(rr)) rr = d;
                    r = static_cast<uint64_t>(fp::doubleToBits(rr, fw));
                } else {
                    lastError_ = "arm64 emu: unsupported fp misc op";
                    return false;
                }
                w256put(res, i, feb, r);
            }
            std::memcpy(out, res.w, sizeof(res.w));
            return true;
        }

        // ---- misc three-register long/narrow (b16 is Rm) ----
        // isReg-row ops: names appear for every b16; operand is in.rm.
        {
            const bool narrow =
                m == "addhn" || m == "subhn" || m == "raddhn" ||
                m == "rsubhn";
            const bool widenW = m == "saddw" || m == "ssubw" ||
                                m == "uaddw" || m == "usubw";
            const bool longOp =
                m == "saddl" || m == "ssubl" || m == "uaddl" ||
                m == "usubl" || m == "sabal" || m == "sabdl" ||
                m == "uabal" || m == "uabdl" || m == "smlal" ||
                m == "smlsl" || m == "umlal" || m == "umlsl" ||
                m == "smull" || m == "umull" || m == "pmull" ||
                m == "sqdmlal" || m == "sqdmlsl" || m == "sqdmull";
            if (narrow || widenW || longOp) {
                const int deb = seb * 2;
                const int n = 128 / deb;
                if (narrow) {
                    // addhn/subhn/raddhn/rsubhn: narrow (a+b)/(a-b)
                    // keeping the high eb bits of the seb2-bit result,
                    // with optional rounding. dst Q-selected;
                    // src always the full 128-bit wide arrangement
                    // (src element = 2*eb).
                    const int seb2 = eb * 2;
                    const int nres = 128 / seb2;   // == 64/eb results
                    const int dbase = Q ? nres : 0;
                    const uint64_t dmask = vecLaneMask(eb);
                    const uint64_t smask2 = vecLaneMask(seb2);
                    const bool rnd = (m == "raddhn" || m == "rsubhn");
                    const bool sub = (m == "subhn" || m == "rsubhn");
                    // addhn/subhn keep the HIGH eb bits of the seb2-bit
                    // wrapped sum/difference — sign is irrelevant. The
                    // rounding forms add 1<<(eb-1) first.
                    const uint64_t half = uint64_t{1} << (eb - 1);
                    for (int i = 0; i < nres; ++i) {
                        const uint64_t x = w256lane(vn, i, seb2);
                        const uint64_t y = w256lane(vm, i, seb2);
                        uint64_t s = sub ? ((x - y) & smask2)
                                         : ((x + y) & smask2);
                        if (rnd) s = (s + half) & smask2;
                        const uint64_t r = (s >> eb) & dmask;
                        if (Q) {
                            w256put(res, dbase + i, eb, r);
                            for (int j = 0; j < dbase; ++j)
                                w256put(res, j, eb, w256lane(vd, j, eb));
                        } else {
                            w256put(res, i, eb, r);
                        }
                    }
                    std::memcpy(out, res.w, sizeof(res.w));
                    return true;
                }
                if (widenW || longOp) {
                    if (seb > 32) {
                        lastError_ = "arm64 emu: wide long-op element";
                        return false;
                    }
                }
                if (widenW) {
                    // dst & rn wide (deb), rm narrow (seb) Q-selected.
                    const int sbase = two ? (128 / seb - n) : 0;
                    const bool sgn2 = (U == 0);
                    const bool sub = (m == "ssubw" || m == "usubw");
                    const uint64_t wmask = vecLaneMask(deb);
                    for (int i = 0; i < n; ++i) {
                        const uint64_t xw = w256lane(vn, i, deb) & wmask;
                        const uint64_t y = w256lane(vm, sbase + i, seb);
                        const uint64_t ye = sgn2
                            ? static_cast<uint64_t>(sextN(y, seb))
                            : (y & smask);
                        const uint64_t r = sub ? ((xw - ye) & wmask)
                                               : ((xw + ye) & wmask);
                        w256put(res, i, deb, r);
                    }
                    std::memcpy(out, res.w, sizeof(res.w));
                    return true;
                }
                // Long ops: dst deb=2seb always 128; srcs narrow Q-sel.
                const int sbase = two ? (128 / seb - n) : 0;
                const bool sgn2 = (U == 0);
                const bool acc = (m == "sabal" || m == "sabdl" ||
                                  m == "uabal" || m == "uabdl" ||
                                  m == "smlal" || m == "smlsl" ||
                                  m == "umlal" || m == "umlsl" ||
                                  m == "sqdmlal" || m == "sqdmlsl");
                const bool sub = (m == "ssubl" || m == "usubl" ||
                                  m == "sabdl" || m == "uabdl" ||
                                  m == "smlsl" || m == "umlsl" ||
                                  m == "sqdmlsl");
                const bool mull = (m == "smull" || m == "umull" ||
                                   m == "pmull" || m == "sqdmull");
                const uint64_t dmask2 = vecLaneMask(deb);
                for (int i = 0; i < n; ++i) {
                    const uint64_t x = w256lane(vn, sbase + i, seb);
                    const uint64_t y = w256lane(vm, sbase + i, seb);
                    uint64_t r;
                    if (m == "pmull") {
                        // carry-less multiply, low deb bits of seb x seb.
                        uint64_t p = 0;
                        for (unsigned bb = 0; bb < static_cast<unsigned>(seb)
                                 && bb < 32; ++bb) {
                            if ((y >> bb) & 1)
                                p ^= x << bb;
                        }
                        r = p & dmask2;
                    } else if (m == "sqdmull" || m == "sqdmlal" ||
                               m == "sqdmlsl") {
                        I128 p = i128dblmul(sextN(x, seb), sextN(y, seb));
                        if (acc) {
                            p = i128addI64(
                                p, sextN(w256lane(vd, i, deb), deb));
                        }
                        r = i128sat(p, deb);
                    } else {
                        const int64_t sx = sgn2 ? sextN(x, seb)
                                                : static_cast<int64_t>(x & smask);
                        const int64_t sy = sgn2 ? sextN(y, seb)
                                                : static_cast<int64_t>(y & smask);
                        uint64_t v;
                        if (mull) {
                            // seb <= 32: product fits int64/uint64.
                            const uint64_t p =
                                sgn2 ? static_cast<uint64_t>(sx * sy)
                                     : static_cast<uint64_t>(
                                           static_cast<uint64_t>(sx) *
                                           static_cast<uint64_t>(sy));
                            v = p & dmask2;
                        } else if (m == "sabal" || m == "sabdl" ||
                                   m == "uabal" || m == "uabdl") {
                            uint64_t d;
                            if (sgn2) {
                                const int64_t df = sx - sy;
                                d = static_cast<uint64_t>(
                                    df < 0 ? -df : df);
                            } else {
                                const uint64_t xx = x & smask;
                                const uint64_t yy = y & smask;
                                d = xx > yy ? xx - yy : yy - xx;
                            }
                            // Only the *al (accumulate) forms add vd;
                            // sabdl/uabdl produce just the widened
                            // absolute difference.
                            if (m == "sabal" || m == "uabal") {
                                const uint64_t av = w256lane(vd, i, deb);
                                d = (d + av) & dmask2;
                            }
                            v = d & dmask2;
                        } else if (m == "smlal" || m == "smlsl" ||
                                   m == "umlal" || m == "umlsl") {
                            // Widening multiply-accumulate: the seb x seb
                            // product (deb bits) is added to / subtracted
                            // from the deb-bit accumulator vd.
                            const uint64_t p = sgn2
                                ? static_cast<uint64_t>(sx * sy)
                                : static_cast<uint64_t>(
                                      static_cast<uint64_t>(sx) *
                                      static_cast<uint64_t>(sy));
                            const uint64_t av =
                                w256lane(vd, i, deb) & dmask2;
                            v = sub ? ((av - p) & dmask2)
                                    : ((av + p) & dmask2);
                        } else {
                            v = sub ? ((static_cast<uint64_t>(sx) -
                                         static_cast<uint64_t>(sy)) & dmask2)
                                    : ((static_cast<uint64_t>(sx) +
                                        static_cast<uint64_t>(sy)) & dmask2);
                            if (acc) {
                                v = (v + w256lane(vd, i, deb)) & dmask2;
                            }
                        }
                        r = v;
                    }
                    w256put(res, i, deb, r);
                }
                std::memcpy(out, res.w, sizeof(res.w));
                return true;
            }
            // ---- unary narrow: xtn/sqxtn/uqxtn/sqxtun + shll/shll2 ----
            if (m == "xtn" || m == "sqxtn" || m == "uqxtn" ||
                m == "sqxtun" || m == "shll") {
                if (m == "shll") {
                    // dst always 128-bit at 2*eb, src eb Q-selected,
                    // shift = eb (src element bits); unsigned widen.
                    const int nres2 = 64 / eb;
                    const int sbase2 = two ? nres2 : 0;
                    const uint64_t dmask2 = vecLaneMask(eb * 2);
                    const uint64_t smask2 = vecLaneMask(eb);
                    for (int i = 0; i < nres2; ++i) {
                        const uint64_t x = w256lane(vn, sbase2 + i, eb);
                        w256put(res, i, eb * 2,
                                ((x & smask2) << eb) & dmask2);
                    }
                } else {
                    // xtn family: dst eb, src always the full-width
                    // 2*eb arrangement; '2' forms write the upper half.
                    const int srcBits = eb * 2;
                    const int nres2 = 128 / srcBits;   // == 64/eb
                    const int dbase2 = two ? nres2 : 0;
                    const uint64_t dmask2 = vecLaneMask(eb);
                    for (int i = 0; i < nres2; ++i) {
                        const uint64_t x = w256lane(vn, i, srcBits);
                        uint64_t r;
                        if (m == "xtn") {
                            r = x & dmask2;
                        } else if (m == "sqxtn") {
                            r = satS(sextN(x, srcBits), eb);
                        } else if (m == "uqxtn") {
                            r = x > dmask2 ? dmask2 : (x & dmask2);
                        } else {  // sqxtun: signed -> unsigned sat
                            const int64_t t = sextN(x, srcBits);
                            r = t < 0 ? 0
                                      : (static_cast<uint64_t>(t) > dmask2
                                             ? dmask2
                                             : static_cast<uint64_t>(t));
                        }
                        w256put(res, dbase2 + i, eb, r);
                        for (int j = 0; j < dbase2; ++j)
                            w256put(res, j, eb, w256lane(vd, j, eb));
                    }
                }
                std::memcpy(out, res.w, sizeof(res.w));
                return true;
            }
        }

        // ---- FP misc already handled; int<->fp misc converts ----
        // (covered by fpName block above for scvtf/ucvtf/fcvt*/frint*)

        lastError_ = "arm64 emu: unsupported misc op";
        return false;
    }

    lastError_ = "arm64 emu: unsupported vector op group";
    return false;
}

// ---------------------------------------------------------------------------
// Execution trace + rewind (see the public API block in the header)
// ---------------------------------------------------------------------------

void Arm64Emu::startTrace(uint64_t capacity) {
    trace_.clear();
    pendingWrites_.clear();
    pendingRegs_.clear();
    traceCap_ = capacity;
    traceOn_ = capacity != 0;
    traceStartSteps_ = steps_;
    traceStartPc_ = pc_;
}

void Arm64Emu::clearTrace() {
    traceOn_ = false;
    trace_.clear();
    pendingWrites_.clear();
    pendingRegs_.clear();
}

// Records the pre-write value of register `id` once per traced step.
// Cheap early-out: two branches when tracing is off.
void Arm64Emu::noteRegOld(uint32_t id) {
    if (!inStep_ || !traceOn_) return;
    for (const auto& r : pendingRegs_)
        if (r.id == id) return;   // first (oldest) value already staged
    Arm64RegRecord rec;
    rec.id = id;
    if (id >= 0x4000 && id < 0x4020) {
        const uint32_t i = id - 0x4000;
        rec.oldLo = vregs_[i][0];
        rec.oldHi = vregs_[i][1];
    } else {
        const auto it = regs_.find(id);
        rec.oldLo = it == regs_.end() ? 0 : it->second;
    }
    pendingRegs_.push_back(rec);
}

void Arm64Emu::recordStep(int rc, Addr pcBefore, uint64_t stepsBefore) {
    Arm64TraceRecord r;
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

void Arm64Emu::importTrace(std::deque<Arm64TraceRecord> records,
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

void Arm64Emu::restoreMem(Addr addr, uint32_t size, uint64_t old) {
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
void Arm64Emu::undoRecord(const Arm64TraceRecord& r) {
    for (auto w = r.writes.rbegin(); w != r.writes.rend(); ++w)
        restoreMem(w->addr, w->size, w->old);
    for (const auto& g : r.regs) {
        if (g.id >= 0x4000 && g.id < 0x4020) {
            vregs_[g.id - 0x4000][0] = g.oldLo;
            vregs_[g.id - 0x4000][1] = g.oldHi;
        } else {
            regs_[g.id] = g.oldLo;
        }
    }
    pc_ = r.pc;
    steps_ = r.step;
}

bool Arm64Emu::rewind(uint64_t nSteps) {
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

bool Arm64Emu::rewindTo(Addr pc) {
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

