// AArch64 (A64) execution engine — see include/dc/arm64_interp.hpp for
// the architecture choice (decode -> arm64::liftInsn -> interpret) and
// the supported/unsupported surface.
//
// The evaluator consumes ONLY the IR the lifter emits for a single
// instruction (no CFG, no passes, no SSA): Assign/Store stmts, an
// optional Call (implicit x30 link + jump), Syscall markers, and the
// Fall/Jump/CondJump/IndirectJump/Return terminator.

#include "dc/arm64_interp.hpp"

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
// ARM cls: redundant sign bits = clz(v ^ (v << 1)) within `bits`.
uint64_t clsN(uint64_t v, unsigned bits) {
    v &= maskBits(bits);
    return clzN(v ^ ((v << 1) & maskBits(bits)), bits);
}

// Reflected CRC (poly 0xEDB88320) over the low `nbytes` of `data`,
// seeded by `crc`. ARM crc32{b,h,w,x}{,c} semantics.
uint32_t crc32Update(uint32_t crc, uint64_t data, unsigned nbytes) {
    for (unsigned i = 0; i < nbytes; ++i) {
        crc ^= static_cast<uint32_t>(data >> (8 * i)) & 0xffu;
        for (unsigned j = 0; j < 8; ++j)
            crc = (crc >> 1) ^ (0xedb88320u & (0u - (crc & 1u)));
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
    for (uint32_t i = 0; i < size; ++i) {
        const Addr a = addr + i;
        for (auto& r : regions_) {
            if (a >= r.base && a < r.base + r.bytes.size()) {
                r.bytes[a - r.base] =
                    static_cast<uint8_t>(val >> (8 * i));
                break;
            }
        }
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
    const auto it = regs_.find(id);
    return it == regs_.end() ? 0 : it->second;
}

void Arm64Emu::setReg(uint32_t id, uint64_t v) {
    if (id == 32) return;     // xzr writes are dropped
    regs_[id] = v;
}

void Arm64Emu::reset(Addr entry, const std::vector<uint64_t>& args) {
    regs_.clear();
    pc_ = entry;
    steps_ = 0;
    callPending_ = false;
    lastError_.clear();
    memFault_ = false;
    setReg(31, haltPc_);                          // x30/lr = sentinel
    if (stackTop_ != 0) setReg(33, stackTop_);    // sp
    for (size_t i = 0; i < args.size() && i < 8; ++i)
        setReg(static_cast<uint32_t>(i) + 1, args[i]);   // x0..x7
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
    // single accesses align to the element width. Exclusive STORES are
    // exempt: their access only happens when the reservation matches
    // (unmodeled — see the Op::Exclusive lift comment), and Unicorn
    // skips the access entirely when no reservation is held.
    const bool alignCheck =
        (insn.op == arm64::Op::Cas || insn.op == arm64::Op::Atomic ||
         (insn.op == arm64::Op::Exclusive && insn.isLoad));
    if (alignCheck) {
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
            uint64_t v = 0;
            if (!evalExprDepth(e->lhs, v, depth + 1)) return false;
            if (e->loBit >= 64) { out = 0; return true; }
            const unsigned w = e->bits ? e->bits : 64;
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
            unsigned loW = e->rhs->bits ? e->rhs->bits : 64;
            if (!e->rhs->bits && e->bits && e->bits < 128)
                loW = e->bits / 2;    // best-effort split of total width
            if (loW >= 64) {
                out = lo;
            } else {
                out = ((hi & maskBits(64 - loW)) << loW) |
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
            const unsigned sw = e->lhs->bits ? e->lhs->bits : 64;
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
        case UnOp::Clz:     out = clzN(v, 64); return true;
        case UnOp::Ctz:     out = ctzN(v, 64); return true;
        case UnOp::CPop:    out = popcN(v, 64); return true;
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
        uint32_t crc = crc32Update(
            static_cast<uint32_t>(acc), data, nb);
        // 'C' (check) variants complement the running CRC.
        if (idx >= 4) crc = ~crc;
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

}  // namespace dc
