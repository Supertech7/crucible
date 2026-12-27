#include "dc/ir.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>
#include <mutex>
#include <optional>
#include <vector>

namespace dc {
namespace {

// RV32I values are 32-bit: every arithmetic result wraps modulo 2^32 and is
// kept sign-extended so signed comparisons and Sar behave correctly.
int32_t wrap32(int64_t value) {
    return std::bit_cast<int32_t>(static_cast<uint32_t>(value));
}

std::optional<int64_t> evalBin(BinOp op, int64_t a, int64_t b) {
    a = wrap32(a);
    b = wrap32(b);
    switch (op) {
        case BinOp::Add: return wrap32(static_cast<int64_t>(static_cast<uint64_t>(a) + static_cast<uint64_t>(b)));
        case BinOp::Sub: return wrap32(static_cast<int64_t>(static_cast<uint64_t>(a) - static_cast<uint64_t>(b)));
        case BinOp::Mul: return wrap32(static_cast<int64_t>(static_cast<uint64_t>(a) * static_cast<uint64_t>(b)));
        // High-word multiplies: operands are int32-normalized, so the signed
        // products fit in int64 without overflow.
        case BinOp::MulH: return wrap32((a * b) >> 32);
        case BinOp::MulHU:
            return wrap32(static_cast<int64_t>(
                (static_cast<uint64_t>(static_cast<uint32_t>(a)) *
                 static_cast<uint64_t>(static_cast<uint32_t>(b))) >> 32));
        case BinOp::MulHSU:
            return wrap32((a * static_cast<int64_t>(static_cast<uint32_t>(b))) >> 32);
        case BinOp::Div:
            // RV32M: no traps. x/0 = -1; INT32_MIN/-1 = INT32_MIN.
            if (b == 0) return -1;
            if (a == std::numeric_limits<int32_t>::min() && b == -1) return a;
            return wrap32(a / b);
        case BinOp::DivU:
            if (b == 0) return -1;
            return wrap32(static_cast<uint32_t>(a) / static_cast<uint32_t>(b));
        case BinOp::Rem:
            // RV32M: x%0 = x; INT32_MIN%-1 = 0.
            if (b == 0) return a;
            if (a == std::numeric_limits<int32_t>::min() && b == -1) return 0;
            return wrap32(a % b);
        case BinOp::RemU:
            if (b == 0) return a;
            return wrap32(static_cast<uint32_t>(a) % static_cast<uint32_t>(b));
        case BinOp::And: return a & b;
        case BinOp::Or: return a | b;
        case BinOp::Xor: return a ^ b;
        case BinOp::Shl:
            if (b < 0 || b > 31) return std::nullopt;
            return wrap32(static_cast<uint32_t>(a) << b);
        case BinOp::Shr:
            if (b < 0 || b > 31) return std::nullopt;
            return wrap32(static_cast<uint32_t>(a) >> b);
        case BinOp::Sar:
            if (b < 0 || b > 31) return std::nullopt;
            return static_cast<int32_t>(a) >> b;
        case BinOp::Eq: return a == b ? 1 : 0;
        case BinOp::Ne: return a != b ? 1 : 0;
        case BinOp::Lt: return a < b ? 1 : 0;
        case BinOp::Le: return a <= b ? 1 : 0;
        case BinOp::Gt: return a > b ? 1 : 0;
        case BinOp::Ge: return a >= b ? 1 : 0;
        case BinOp::LtU: return static_cast<uint32_t>(a) < static_cast<uint32_t>(b) ? 1 : 0;
        case BinOp::LeU: return static_cast<uint32_t>(a) <= static_cast<uint32_t>(b) ? 1 : 0;
        case BinOp::GtU: return static_cast<uint32_t>(a) > static_cast<uint32_t>(b) ? 1 : 0;
        case BinOp::GeU: return static_cast<uint32_t>(a) >= static_cast<uint32_t>(b) ? 1 : 0;
        case BinOp::Clmul:
        case BinOp::ClmulH:
        case BinOp::ClmulR: {
            // Zbc: carry-less (GF(2)) product of the low 32 bits, then the
            // selected XLEN-bit window. Bit i of the product is the parity
            // of pairs (j, i-j); computed as a shift-and-xor accumulation.
            uint64_t p = 0;
            uint64_t x = static_cast<uint32_t>(a);
            uint64_t y = static_cast<uint32_t>(b);
            while (y) {
                if (y & 1) p ^= x;
                x <<= 1;
                y >>= 1;
            }
            const uint32_t lo = static_cast<uint32_t>(p);
            const uint32_t hi = static_cast<uint32_t>(p >> 32);
            const uint32_t mid = static_cast<uint32_t>(p >> 31);
            if (op == BinOp::Clmul) return wrap32(lo);
            if (op == BinOp::ClmulH) return wrap32(hi);
            return wrap32(mid);
        }
    }
    return std::nullopt;
}

// Split `base & imm` / `imm & base` into (base, mask); false when the node
// is not an And with exactly one immediate side.
bool andMaskParts(const ExprPtr& e, ExprPtr& base, int32_t& mask) {
    if (!e || e->kind != Expr::Kind::Bin || e->binOp != BinOp::And) return false;
    if (e->rhs->kind == Expr::Kind::Imm && e->lhs->kind != Expr::Kind::Imm) {
        base = e->lhs;
        mask = static_cast<int32_t>(e->rhs->imm);
        return true;
    }
    if (e->lhs->kind == Expr::Kind::Imm && e->rhs->kind != Expr::Kind::Imm) {
        base = e->rhs;
        mask = static_cast<int32_t>(e->lhs->imm);
        return true;
    }
    return false;
}

bool isCommutative(BinOp op) {
    switch (op) {
        case BinOp::Add:
        case BinOp::Mul:
        case BinOp::MulH:
        case BinOp::MulHU:
        case BinOp::And:
        case BinOp::Or:
        case BinOp::Xor:
        case BinOp::Eq:
        case BinOp::Ne:
        case BinOp::Clmul:
        case BinOp::ClmulH:
        case BinOp::ClmulR:
            return true;
        default:
            return false;
    }
}

// Logical inverse of a comparison, for `(a < b) == 0` -> `a >= b` folds.
BinOp invertComparison(BinOp op) {
    switch (op) {
        case BinOp::Eq: return BinOp::Ne;
        case BinOp::Ne: return BinOp::Eq;
        case BinOp::Lt: return BinOp::Ge;
        case BinOp::Ge: return BinOp::Lt;
        case BinOp::Gt: return BinOp::Le;
        case BinOp::Le: return BinOp::Gt;
        case BinOp::LtU: return BinOp::GeU;
        case BinOp::GeU: return BinOp::LtU;
        case BinOp::GtU: return BinOp::LeU;
        case BinOp::LeU: return BinOp::GtU;
        default: return op;
    }
}

// ---------------------------------------------------------------------------
// RV32F/D constant folding. FP values travel as raw IEEE bit patterns in
// FImm nodes (`imm` = bits, `width` = 4 for single / 8 for double). Arithmetic
// is evaluated with native float/double; any NaN result is canonicalized to
// the RISC-V canonical NaN for that precision (the spec requires canonical
// NaN generation for invalid operations, and payload propagation is not
// modeled). This assumes the host uses IEEE-754 binary32/64 arithmetic with
// FLT_EVAL_METHOD == 0 (no excess range/precision in intermediates) — true
// for MSVC and default x86-64/GCC/Clang builds; results could differ on
// exotic hosts (e.g. x87 excess precision).
// ---------------------------------------------------------------------------

// Evaluate an FP Bin op on two FImm operands. Returns the folded ExprPtr:
// FImm for arithmetic, Imm (0/1) for compares.
ExprPtr evalFpBin(BinOp op, const ExprPtr& lhs, const ExprPtr& rhs) {
    const uint32_t w = fpBinWidth(op);
    const double a = fp::bitsToDouble(lhs->imm, w);
    const double b = fp::bitsToDouble(rhs->imm, w);
    const bool single = (w == 4);
    auto nanResult = [&]() -> ExprPtr {
        return Expr::makeFImm(fp::canonicalNan(w), w);
    };
    switch (op) {
        case BinOp::FAddS: case BinOp::FAddD: {
            const double r = a + b;
            if (single) {
                const float fr = static_cast<float>(a) + static_cast<float>(b);
                if (std::isnan(fr)) return nanResult();
                return Expr::makeFImm(fp::doubleToBits(fr, 4), 4);
            }
            if (std::isnan(r)) return nanResult();
            return Expr::makeFImm(fp::doubleToBits(r, 8), 8);
        }
        case BinOp::FSubS: case BinOp::FSubD: {
            if (single) {
                const float fr = static_cast<float>(a) - static_cast<float>(b);
                if (std::isnan(fr)) return nanResult();
                return Expr::makeFImm(fp::doubleToBits(fr, 4), 4);
            }
            const double r = a - b;
            if (std::isnan(r)) return nanResult();
            return Expr::makeFImm(fp::doubleToBits(r, 8), 8);
        }
        case BinOp::FMulS: case BinOp::FMulD: {
            if (single) {
                const float fr = static_cast<float>(a) * static_cast<float>(b);
                if (std::isnan(fr)) return nanResult();
                return Expr::makeFImm(fp::doubleToBits(fr, 4), 4);
            }
            const double r = a * b;
            if (std::isnan(r)) return nanResult();
            return Expr::makeFImm(fp::doubleToBits(r, 8), 8);
        }
        case BinOp::FDivS: case BinOp::FDivD: {
            if (single) {
                const float fr = static_cast<float>(a) / static_cast<float>(b);
                if (std::isnan(fr)) return nanResult();
                return Expr::makeFImm(fp::doubleToBits(fr, 4), 4);
            }
            const double r = a / b;
            if (std::isnan(r)) return nanResult();
            return Expr::makeFImm(fp::doubleToBits(r, 8), 8);
        }
        case BinOp::FMinS: case BinOp::FMinD:
            return Expr::makeFImm(fp::minMaxBits(a, b, false, w), w);
        case BinOp::FMaxS: case BinOp::FMaxD:
            return Expr::makeFImm(fp::minMaxBits(a, b, true, w), w);
        case BinOp::FSGnjS: case BinOp::FSGnjD:
        case BinOp::FSGnjnS: case BinOp::FSGnjnD:
        case BinOp::FSGnjxS: case BinOp::FSGnjxD: {
            // Sign injection operates on raw bits: result = a's magnitude
            // with sign derived from b (and op variant).
            const uint64_t abits = static_cast<uint64_t>(lhs->imm) &
                (w == 4 ? 0xffffffffull : ~0ull);
            const uint64_t bbits = static_cast<uint64_t>(rhs->imm) &
                (w == 4 ? 0xffffffffull : ~0ull);
            const uint64_t signMask = w == 4 ? 0x80000000ull : 0x8000000000000000ull;
            const bool bSign = (bbits & signMask) != 0;
            uint64_t out = abits & ~signMask;
            switch (op) {
                case BinOp::FSGnjS: case BinOp::FSGnjD:
                    if (bSign) out |= signMask;
                    break;
                case BinOp::FSGnjnS: case BinOp::FSGnjnD:
                    if (!bSign) out |= signMask;
                    break;
                default:  // FSGnjx: sign = sign(a) XOR sign(b)
                    if (((abits & signMask) != 0) != bSign) out |= signMask;
                    break;
            }
            return Expr::makeFImm(static_cast<int64_t>(out), w);
        }
        case BinOp::FEqS: case BinOp::FEqD:
            return Expr::makeImm((a == b) ? 1 : 0);
        case BinOp::FLtS: case BinOp::FLtD:
            return Expr::makeImm((a < b && !std::isnan(a) && !std::isnan(b)) ? 1 : 0);
        case BinOp::FLeS: case BinOp::FLeD:
            return Expr::makeImm((a <= b && !std::isnan(a) && !std::isnan(b)) ? 1 : 0);
        default:
            return nullptr;
    }
}

// ---------------------------------------------------------------------------
// fp16 / bf16 <-> fp32 and round-to-odd narrowing bit conversions. All take
// and return raw IEEE bit patterns; conversions to fp32 are exact, narrows
// use round-to-nearest-even (fcvt.h.s/fcvt.b.s) or round-to-odd (FCVTXN).
// ---------------------------------------------------------------------------

// IEEE binary16 -> binary32 bits (exact, including subnormals/NaN).
uint32_t halfToFloatBits(uint32_t h) {
    const uint32_t sign = (h & 0x8000u) << 16;
    const uint32_t e = (h >> 10) & 0x1fu;
    const uint32_t f = h & 0x3ffu;
    if (e == 0) {
        if (f == 0) return sign;                    // +-0
        // Subnormal: value = f * 2^-24; normalize into a float.
        const int p = 31 - std::countl_zero(f);     // msb index, 0..9
        const uint32_t mant = (f - (1u << p)) << (23 - p);
        return sign | (static_cast<uint32_t>(p + 103) << 23) | mant;
    }
    if (e == 31) {                                 // inf / nan
        return sign | 0x7f800000u |
               (f ? 0x00400000u | (f << 13) : 0u);
    }
    return sign | ((e + 112u) << 23) | (f << 13);
}

// bfloat16 -> binary32 bits (exact: the bf16 pattern is the fp32 top half).
uint32_t bf16ToFloatBits(uint32_t b) { return b << 16; }

// IEEE binary64 -> binary32 bits, roundTiesToOdd (FCVTXN): truncate toward
// zero, then force the result significand odd when any bits were dropped.
uint32_t doubleToFloatBitsRto(uint64_t u) {
    const uint32_t sign = static_cast<uint32_t>((u >> 32) & 0x80000000ull);
    const uint32_t expD = static_cast<uint32_t>((u >> 52) & 0x7ffu);
    const uint64_t fracD = u & 0xfffffffffffffull;
    if (expD == 0x7ffu) {                            // inf / nan
        return sign | (fracD ? 0x7fc00000u : 0x7f800000u);
    }
    const int unb = expD ? static_cast<int>(expD) - 1023 : -1022;
    const uint64_t sig = fracD | (expD ? 0x10000000000000ull : 0ull);
    const int eF = unb + 127;                        // float exp field
    if (eF >= 255) return sign | 0x7f800000u;        // overflow -> inf
    if (eF <= 0) {
        // Float subnormal/zero: frac = rto(value * 2^149)
        //                    = rto(sig * 2^(unb + 97)).
        const int shift = -unb - 97;                 // >= 30 for unb <= -127
        uint32_t frac = 0;
        if (shift < 64) {
            const uint64_t kept = sig >> shift;
            const uint64_t dropped = sig & ((1ull << shift) - 1ull);
            frac = static_cast<uint32_t>(kept) |
                   (dropped ? 1u : 0u);
        }
        if (frac >= 0x800000u) return sign | 0x00800000u;  // min normal
        return sign | frac;
    }
    // Normal: keep the top 24 significand bits, rto on the dropped 29.
    const uint64_t keptRaw = sig >> 29;
    const uint64_t dropped = sig & 0x1fffffffull;
    // Overflow: values >= maxfloat + halfulp round to inf. In unb==127
    // (eF==254) terms that threshold is sig >= 2^53 - 2^28; below it an
    // inexact top significand still yields maxfloat (already odd).
    if (eF == 254 && sig >= (1ull << 53) - (1ull << 28))
        return sign | 0x7f800000u;
    const uint64_t kept = keptRaw | (dropped ? 1ull : 0ull);
    return sign | (static_cast<uint32_t>(eF) << 23) |
           static_cast<uint32_t>(kept & 0x7fffffull);
}

// Raw fp16/bf16 bits carried by an Imm (or a width-2 FImm) operand.
std::optional<uint32_t> narrowFpBits(const ExprPtr& operand) {
    if (operand->kind == Expr::Kind::Imm)
        return static_cast<uint32_t>(operand->imm) & 0xffffu;
    if (operand->kind == Expr::Kind::FImm && operand->width == 2)
        return static_cast<uint32_t>(operand->imm) & 0xffffu;
    return std::nullopt;
}

// Evaluate an FP Un op. `operand` is an FImm for FP-source ops (sqrt, class,
// fmv.x.w) and an Imm for int-source ops (fmv.w.x, fcvt.s.w, ...).
ExprPtr evalFpUn(UnOp op, const ExprPtr& operand) {
    switch (op) {
        case UnOp::FSqrtS: case UnOp::FSqrtD: {
            const uint32_t w = op == UnOp::FSqrtS ? 4 : 8;
            if (operand->kind != Expr::Kind::FImm || operand->width != w)
                return nullptr;
            const double a = fp::bitsToDouble(operand->imm, w);
            double r;
            if (w == 4) {
                const float fa = static_cast<float>(a);
                if (fa < 0.0f) return Expr::makeFImm(fp::canonicalNan(4), 4);
                const float fr = std::sqrt(fa);
                if (std::isnan(fr)) return Expr::makeFImm(fp::canonicalNan(4), 4);
                return Expr::makeFImm(fp::doubleToBits(fr, 4), 4);
            }
            if (a < 0.0) return Expr::makeFImm(fp::canonicalNan(8), 8);
            r = std::sqrt(a);
            if (std::isnan(r)) return Expr::makeFImm(fp::canonicalNan(8), 8);
            return Expr::makeFImm(fp::doubleToBits(r, 8), 8);
        }
        case UnOp::FClassS: case UnOp::FClassD: {
            const uint32_t w = op == UnOp::FClassS ? 4 : 8;
            if (operand->kind != Expr::Kind::FImm || operand->width != w)
                return nullptr;
            return Expr::makeImm(fp::classBits(operand->imm, w));
        }
        case UnOp::FMvXW: {
            if (operand->kind != Expr::Kind::FImm || operand->width != 4)
                return nullptr;
            return Expr::makeImm(wrap32(operand->imm));
        }
        case UnOp::FMvWX: {
            if (operand->kind != Expr::Kind::Imm) return nullptr;
            return Expr::makeFImm(static_cast<uint32_t>(operand->imm), 4);
        }
        case UnOp::FCvtWS: case UnOp::FCvtWUS:
        case UnOp::FCvtWD: case UnOp::FCvtWUD: {
            const bool toDouble = (op == UnOp::FCvtWD || op == UnOp::FCvtWUD);
            const uint32_t w = toDouble ? 8 : 4;
            const bool uns = (op == UnOp::FCvtWUS || op == UnOp::FCvtWUD);
            if (operand->kind != Expr::Kind::FImm || operand->width != w)
                return nullptr;
            const double d = fp::bitsToDouble(operand->imm, w);
            return Expr::makeImm(fp::cvtToInt(d, uns));
        }
        case UnOp::FCvtSW: case UnOp::FCvtSWU:
        case UnOp::FCvtDW: case UnOp::FCvtDWU:
        case UnOp::FCvtSD: case UnOp::FCvtDS: {
            // Determine FP destination precision and source int/FP kind.
            uint32_t dstW;
            bool srcIsFp;
            bool srcUnsigned = false;
            switch (op) {
                case UnOp::FCvtSW:  dstW = 4; srcIsFp = false; break;
                case UnOp::FCvtSWU: dstW = 4; srcIsFp = false; srcUnsigned = true; break;
                case UnOp::FCvtDW:  dstW = 8; srcIsFp = false; break;
                case UnOp::FCvtDWU: dstW = 8; srcIsFp = false; srcUnsigned = true; break;
                case UnOp::FCvtSD:  dstW = 4; srcIsFp = true;  break;  // .s.d: d->s
                case UnOp::FCvtDS:  dstW = 8; srcIsFp = true;  break;  // .d.s: s->d
                default: return nullptr;
            }
            double d;
            if (srcIsFp) {
                const uint32_t srcW = dstW == 4 ? 8 : 4;
                if (operand->kind != Expr::Kind::FImm || operand->width != srcW)
                    return nullptr;
                d = fp::bitsToDouble(operand->imm, srcW);
            } else {
                if (operand->kind != Expr::Kind::Imm) return nullptr;
                if (srcUnsigned)
                    d = static_cast<double>(static_cast<uint32_t>(operand->imm));
                else
                    d = static_cast<double>(wrap32(operand->imm));
            }
            if (std::isnan(d)) return Expr::makeFImm(fp::canonicalNan(dstW), dstW);
            // For float destination, go through float to get correct
            // rounding and overflow-to-infinity.
            if (dstW == 4) {
                const float f = static_cast<float>(d);
                if (std::isnan(f)) return Expr::makeFImm(fp::canonicalNan(4), 4);
                return Expr::makeFImm(fp::doubleToBits(f, 4), 4);
            }
            return Expr::makeFImm(fp::doubleToBits(d, 8), 8);
        }
        case UnOp::FCvtSH: case UnOp::FCvtSB: {
            // fp16/bf16 -> fp32: exact. The 16-bit source travels as an Imm
            // (or width-2 FImm) bit pattern; result is a width-4 FImm.
            const auto bits = narrowFpBits(operand);
            if (!bits) return nullptr;
            const uint32_t f = op == UnOp::FCvtSH ? halfToFloatBits(*bits)
                                                  : bf16ToFloatBits(*bits);
            return Expr::makeFImm(f, 4);
        }
        case UnOp::FCvtTO: {
            // fp64 -> fp32 round-to-odd (FCVTXN). Folds only for an FImm
            // double operand; the fp32->fp16 form has no FImm result width.
            if (operand->kind != Expr::Kind::FImm || operand->width != 8)
                return nullptr;
            const uint32_t f = doubleToFloatBitsRto(
                static_cast<uint64_t>(operand->imm));
            return Expr::makeFImm(f, 4);
        }
        case UnOp::FCvtHS: case UnOp::FCvtBS:
            // fp32 -> fp16/bf16: the narrow result has no FImm width, so
            // these never fold — the Un node is kept for the emitter.
            return nullptr;
        case UnOp::FMvDX: {
            // int64 bits -> double bits (raw reinterpret, fmv.d.x): the
            // integer operand's low 64 bits become the double's bit
            // pattern. Imm carries the full 64-bit pattern in `imm`.
            if (operand->kind != Expr::Kind::Imm) return nullptr;
            return Expr::makeFImm(operand->imm, 8);
        }
        case UnOp::FMvXD: {
            // double bits -> int64 (raw reinterpret, fmv.x.d): the FImm
            // double operand's 64-bit pattern becomes the Imm value.
            // Currently unreachable — isFpUnOp excludes FMvXD (its
            // result is integer-valued); makeUn folds it explicitly.
            // Kept here so a future isFpUnOp extension folds correctly.
            if (operand->kind != Expr::Kind::FImm || operand->width != 8)
                return nullptr;
            return Expr::makeImm(operand->imm);
        }
        case UnOp::FTruncD: case UnOp::FCeilD:
        case UnOp::FFloorD: case UnOp::FRoundD: {
            // FP-domain round-to-integral (double -> double). NaN input
            // yields the canonical NaN like the other FP ops.
            if (operand->kind != Expr::Kind::FImm || operand->width != 8)
                return nullptr;
            const double d = fp::bitsToDouble(operand->imm, 8);
            double r;
            switch (op) {
                case UnOp::FTruncD: r = std::trunc(d); break;
                case UnOp::FCeilD:  r = std::ceil(d);  break;
                case UnOp::FFloorD: r = std::floor(d); break;
                default:            r = std::nearbyint(d); break;  // FRoundD
            }
            if (std::isnan(r)) return Expr::makeFImm(fp::canonicalNan(8), 8);
            return Expr::makeFImm(fp::doubleToBits(r, 8), 8);
        }
        default:
            return nullptr;
    }
}

}  // namespace

bool isFpBinOp(BinOp op) {
    return op >= BinOp::FAddS && op <= BinOp::FLeD;
}
bool isFpUnOp(UnOp op) {
    return (op >= UnOp::FSqrtS && op <= UnOp::FCvtDWU) ||
           (op >= UnOp::FCvtSH && op <= UnOp::FRoundD);
}
uint32_t fpBinWidth(BinOp op) { return op <= BinOp::FLeS ? 4u : 8u; }
bool isFpSingle(BinOp op) { return op >= BinOp::FAddS && op <= BinOp::FLeS; }
bool isFpCompare(BinOp op) {
    return (op >= BinOp::FEqS && op <= BinOp::FLeS) ||
           (op >= BinOp::FEqD && op <= BinOp::FLeD);
}

namespace fp {

double bitsToDouble(int64_t bits, uint32_t width) {
    if (width == 4) {
        const uint32_t u = static_cast<uint32_t>(bits);
        float f;
        std::memcpy(&f, &u, 4);
        return static_cast<double>(f);
    }
    const uint64_t u = static_cast<uint64_t>(bits);
    double d;
    std::memcpy(&d, &u, 8);
    return d;
}

int64_t doubleToBits(double d, uint32_t width) {
    if (width == 4) {
        const float f = static_cast<float>(d);
        uint32_t u;
        std::memcpy(&u, &f, 4);
        return static_cast<int64_t>(static_cast<int32_t>(u));
    }
    uint64_t u;
    std::memcpy(&u, &d, 8);
    return static_cast<int64_t>(u);
}

int64_t canonicalNan(uint32_t width) {
    return width == 4 ? int64_t{0x7fc00000}
                      : static_cast<int64_t>(0x7ff8000000000000ull);
}

int64_t cvtToInt(double d, bool isUnsigned) {
    if (std::isnan(d)) {
        return isUnsigned ? static_cast<int64_t>(0xFFFFFFFFu)
                          : static_cast<int64_t>(0x7FFFFFFF);
    }
    if (isUnsigned) {
        if (d <= 0.0) return 0;
        if (d >= 4294967295.0) return static_cast<int64_t>(0xFFFFFFFFu);
        return static_cast<int64_t>(static_cast<uint32_t>(
            static_cast<int64_t>(std::nearbyint(d))));
    }
    if (d >= 2147483647.0) return 0x7FFFFFFF;
    if (d <= -2147483648.0) return static_cast<int64_t>(-2147483647 - 1);
    return static_cast<int64_t>(static_cast<int32_t>(
        static_cast<int64_t>(std::nearbyint(d))));
}

int64_t minMaxBits(double a, double b, bool isMax, uint32_t width) {
    const bool aNan = std::isnan(a), bNan = std::isnan(b);
    if (aNan && bNan) return canonicalNan(width);
    if (aNan) return doubleToBits(b, width);
    if (bNan) return doubleToBits(a, width);
    const bool aNegZero = (a == 0.0) && std::signbit(a);
    const bool bNegZero = (b == 0.0) && std::signbit(b);
    double r;
    if (a == b) {
        // Signed zeros: min(-0,+0) = -0, max(-0,+0) = +0.
        if (isMax) r = (aNegZero && !bNegZero) ? b : a;
        else       r = aNegZero ? a : (bNegZero ? b : a);
    } else {
        r = isMax ? (a > b ? a : b) : (a < b ? a : b);
    }
    return doubleToBits(r, width);
}

int64_t classBits(int64_t bits, uint32_t width) {
    const uint64_t b = static_cast<uint64_t>(bits) &
        (width == 4 ? 0xffffffffull : ~0ull);
    const uint64_t signMask = width == 4 ? 0x80000000ull : 0x8000000000000000ull;
    const uint64_t fracMask = width == 4 ? 0x007fffffull : 0x000fffffffffffffull;
    const uint64_t exp = width == 4 ? (b & 0x7f800000ull) : (b & 0x7ff0000000000000ull);
    const uint64_t frac = b & fracMask;
    const bool sign = (b & signMask) != 0;
    const uint64_t expBits = width == 4 ? (exp >> 23) : (exp >> 52);
    const uint64_t expMax = width == 4 ? 0xff : 0x7ff;
    if (expBits == expMax && frac != 0) {
        // Quiet bit is the MSB of the fraction field.
        const uint64_t quiet = width == 4 ? 0x00400000ull
                                          : 0x0008000000000000ull;
        return (frac & quiet) ? (int64_t{1} << 9) : (int64_t{1} << 8);
    }
    if (expBits == expMax) return sign ? (int64_t{1} << 0) : (int64_t{1} << 7);
    if (exp == 0) {
        if (frac == 0) return sign ? (int64_t{1} << 3) : (int64_t{1} << 4);
        return sign ? (int64_t{1} << 2) : (int64_t{1} << 5);
    }
    return sign ? (int64_t{1} << 1) : (int64_t{1} << 6);
}

int64_t sqrtBits(int64_t bits, uint32_t width) {
    const double a = bitsToDouble(bits, width);
    if (width == 4) {
        const float fa = static_cast<float>(a);
        if (fa < 0.0f) return canonicalNan(4);
        const float fr = std::sqrt(fa);
        if (std::isnan(fr)) return canonicalNan(4);
        return doubleToBits(fr, 4);
    }
    if (a < 0.0) return canonicalNan(8);
    const double r = std::sqrt(a);
    if (std::isnan(r)) return canonicalNan(8);
    return doubleToBits(r, 8);
}

int64_t fmaBits(uint32_t fmaOp, uint32_t width, int64_t a, int64_t b,
                int64_t c) {
    const double x = bitsToDouble(a, width);
    const double y = bitsToDouble(b, width);
    const double z = bitsToDouble(c, width);
    double r;
    switch (fmaOp) {
        case 0: r = std::fma(x, y, z); break;
        case 1: r = std::fma(x, y, -z); break;
        case 2: r = std::fma(-x, y, z); break;
        case 3: r = -std::fma(x, y, z); break;
        default: return canonicalNan(width);
    }
    if (std::isnan(r)) return canonicalNan(width);
    if (width == 4) {
        const float fx = static_cast<float>(bitsToDouble(a, 4));
        const float fy = static_cast<float>(bitsToDouble(b, 4));
        const float fz = static_cast<float>(bitsToDouble(c, 4));
        float fr;
        switch (fmaOp) {
            case 0: fr = std::fmaf(fx, fy, fz); break;
            case 1: fr = std::fmaf(fx, fy, -fz); break;
            case 2: fr = std::fmaf(-fx, fy, fz); break;
            case 3: fr = -std::fmaf(fx, fy, fz); break;
            default: fr = 0;
        }
        if (std::isnan(fr)) return canonicalNan(4);
        return doubleToBits(fr, 4);
    }
    return doubleToBits(r, 8);
}

}  // namespace fp

// ---------------------------------------------------------------------------
// Expr hash-consing (Expr::intern)
// ---------------------------------------------------------------------------
//
// Design notes:
// - GLOBAL table, not per-function arenas. A per-function ExprArena would
//   have to be threaded through every makeX call site (thousands, spread
//   across passes that only see ExprPtr, not the owning Function) and kept
//   consistent across Function copies that share ExprPtrs. A process-wide
//   table needs no plumbing: any structurally identical expression anywhere
//   shares one canonical object.
// - The table holds WEAK refs, not strong ones. A strong-ref table retains
//   every expression ever built for the process lifetime — unbounded growth
//   on long fuzz runs and large binaries (flagged as fuzz state-dependence
//   debt). With weak_ptr the arena indexes only LIVE exprs: any holder of
//   an ExprPtr keeps the entry valid, so re-interning a structurally
//   identical expr still returns the same canonical object (pointer
//   identity is preserved for everything observable). Once the last
//   ExprPtr drops, the entry expires and the Expr is freed; periodic
//   sweeps reclaim the dead slots (see intern()). Expired entries are also
//   dropped lazily whenever their bucket is probed.
// - Hash keys on the CHILD POINTER VALUES, not their contents. Every child
//   reachable through the factories/intern() is itself canonical, so
//   child.get() is a perfect O(1) fingerprint: equal children => equal
//   pointers => equal hashes. Children that escaped interning (hand-built
//   temporaries passed straight to intern) get unique addresses, so they
//   hash uniquely — they still intern correctly (equality falls back to the
//   structural exprFieldsEqual check inside the bucket) but may produce a
//   duplicate canonical entry. Correctness never depends on 100% interning.
// - Equality inside a bucket is exprFieldsEqual: the same per-kind field
//   comparison sameExpr performs, with sameExpr() on the children (pointer
//   fast path first).
// - Thread safety: 64 shards selected by the low hash bits, each with its
//   own mutex. Parallel builds (--jobs) contend only within a shard.
// - Kind::Opaque is never interned: sameExpr treats two Opaques as unequal
//   ("distinct unknown values"), so merging them would change semantics.
//   intern() returns a fresh object for Opaque, matching old behavior.

namespace {

constexpr size_t kExprArenaShards = 64;
// Per-shard bucket count that triggers a dead-entry sweep on the next
// intern(). ~256k entries process-wide before the first sweep; afterwards
// the threshold doubles past the measured live count (see sweepAt), so
// sweep cost stays amortized O(1) even with a huge live set.
constexpr size_t kExprArenaSweepAt = 4096;

struct ExprArena {
    struct Bucket {
        // Inline slot avoids a heap-allocated std::vector buffer for the
        // common 1-entry bucket.
        std::weak_ptr<const Expr> first;
        std::vector<std::weak_ptr<const Expr>> extra;
    };
    struct Shard {
        std::mutex mu;
        // hash -> candidate canonical exprs (usually size 0 or 1).
        // weak_ptr: the arena must index exprs, not own them — see the
        // design notes above.
        std::unordered_map<uint64_t, Bucket> buckets;
        // Sweep when buckets.size() reaches this; reset to ~2x the
        // post-sweep live count so sweeps don't run on every intern when
        // the live set legitimately exceeds the threshold.
        size_t sweepAt = kExprArenaSweepAt;
    };
    std::array<Shard, kExprArenaShards> shards;
};

// Drop expired weak entries; erase buckets left empty. Caller holds the
// shard mutex. Afterwards sweepAt is raised to ~2x the surviving bucket
// count so the next sweep only fires after the map has (roughly) doubled.
void sweepExprShard(ExprArena::Shard& shard) {
    for (auto it = shard.buckets.begin(); it != shard.buckets.end();) {
        auto& b = it->second;
        if (!b.extra.empty()) {
            b.extra.erase(std::remove_if(b.extra.begin(), b.extra.end(),
                                         [](const std::weak_ptr<const Expr>& w) {
                                             return w.expired();
                                         }),
                          b.extra.end());
        }
        if (b.first.expired()) {
            if (!b.extra.empty()) {
                b.first = std::move(b.extra.back());
                b.extra.pop_back();
            } else {
                it = shard.buckets.erase(it);
                continue;
            }
        }
        ++it;
    }
    shard.sweepAt = shard.buckets.size() * 2 + 64;
}

ExprArena& exprArena() {
    static ExprArena arena;
    return arena;
}

inline uint64_t mixHash(uint64_t h, uint64_t v) {
    // boost::hash_combine-style mixer.
    return h ^ (v + 0x9e3779b97f4a7c15ull + (h << 6) + (h >> 2));
}

inline uint64_t hashChild(const ExprPtr& e) {
    return e ? static_cast<uint64_t>(
                   reinterpret_cast<uintptr_t>(e.get()))
             : 0;
}

// Hash covers exactly the fields exprFieldsEqual compares per kind, so
// equal exprs always land in the same bucket. Fields sameExpr ignores
// (e.g. `reg` on a Bin node) are excluded to maximize sharing.
uint64_t exprHash(const Expr& e) {
    uint64_t h = static_cast<uint64_t>(e.kind) * 0x100000001b3ull;
    // `bits` participates in equality for every kind (see
    // exprFieldsEqual), so it must be hashed for every kind: an 8-bit and
    // a 32-bit node with otherwise identical structure are different
    // expressions.
    h = mixHash(h, e.bits);
    switch (e.kind) {
        case Expr::Kind::Imm:
            h = mixHash(h, static_cast<uint64_t>(e.imm));
            break;
        case Expr::Kind::FImm:
            h = mixHash(h, static_cast<uint64_t>(e.imm));
            h = mixHash(h, e.width);
            break;
        case Expr::Kind::Reg:
            h = mixHash(h, e.reg);
            break;
        case Expr::Kind::Ssa:
            h = mixHash(h, e.ssa);
            break;
        case Expr::Kind::Bin:
            h = mixHash(h, static_cast<uint64_t>(e.binOp));
            h = mixHash(h, hashChild(e.lhs));
            h = mixHash(h, hashChild(e.rhs));
            break;
        case Expr::Kind::Un:
            h = mixHash(h, static_cast<uint64_t>(e.unOp));
            if (isCountUnOp(e.unOp)) h = mixHash(h, e.countBits);
            h = mixHash(h, hashChild(e.lhs));
            break;
        case Expr::Kind::Load:
            h = mixHash(h, e.width);
            h = mixHash(h, e.signExt ? 1 : 0);
            h = mixHash(h, e.fpSize);
            h = mixHash(h, hashChild(e.lhs));
            break;
        case Expr::Kind::Select:
            h = mixHash(h, hashChild(e.lhs));
            h = mixHash(h, hashChild(e.rhs));
            h = mixHash(h, hashChild(e.selElse));
            break;
        case Expr::Kind::Fma:
            h = mixHash(h, e.fmaOp);
            h = mixHash(h, e.width);
            h = mixHash(h, hashChild(e.lhs));
            h = mixHash(h, hashChild(e.rhs));
            h = mixHash(h, hashChild(e.selElse));
            break;
        case Expr::Kind::Extract:
            h = mixHash(h, e.loBit);
            h = mixHash(h, hashChild(e.lhs));
            break;
        case Expr::Kind::Concat:
            h = mixHash(h, e.concatHiBits);
            h = mixHash(h, e.concatLoBits);
            h = mixHash(h, hashChild(e.lhs));
            h = mixHash(h, hashChild(e.rhs));
            break;
        case Expr::Kind::ZeroExt:
            h = mixHash(h, hashChild(e.lhs));
            break;
        case Expr::Kind::SignExt:
            h = mixHash(h, e.srcBits);
            h = mixHash(h, hashChild(e.lhs));
            break;
        case Expr::Kind::Flag:
            h = mixHash(h, e.auxOp);
            h = mixHash(h, hashChild(e.lhs));
            h = mixHash(h, hashChild(e.rhs));
            break;
        case Expr::Kind::Intrinsic:
            h = mixHash(h, e.auxOp);
            h = mixHash(h, e.args.size());
            for (const ExprPtr& arg : e.args) h = mixHash(h, hashChild(arg));
            break;
        case Expr::Kind::Opaque:
            break;  // never reaches the table; value unused
    }
    return h;
}

// Per-kind structural equality identical to sameExpr()'s switch, but
// callable on raw Expr& (the intern candidate is not yet a shared_ptr).
// Children compare via sameExpr so the pointer fast path applies.
bool exprFieldsEqual(const Expr& a, const Expr& b) {
    if (a.kind != b.kind) return false;
    // `bits` distinguishes same-structure nodes of different widths (an
    // 8-bit extract result is not a 32-bit one). Factories populate it
    // deterministically, so legacy kinds compare equal exactly as before
    // (their bits are either a fixed constant or 0=unspecified on both
    // sides).
    if (a.bits != b.bits) return false;
    switch (a.kind) {
        case Expr::Kind::Imm:
            return a.imm == b.imm;
        case Expr::Kind::FImm:
            return a.imm == b.imm && a.width == b.width;
        case Expr::Kind::Reg:
            return a.reg == b.reg;
        case Expr::Kind::Ssa:
            return a.ssa == b.ssa;
        case Expr::Kind::Bin:
            return a.binOp == b.binOp && sameExpr(a.lhs, b.lhs) &&
                   sameExpr(a.rhs, b.rhs);
        case Expr::Kind::Un:
            return a.unOp == b.unOp && a.countBits == b.countBits &&
                   sameExpr(a.lhs, b.lhs);
        case Expr::Kind::Load:
            return a.width == b.width && a.signExt == b.signExt &&
                   a.fpSize == b.fpSize && sameExpr(a.lhs, b.lhs);
        case Expr::Kind::Select:
            return sameExpr(a.lhs, b.lhs) && sameExpr(a.rhs, b.rhs) &&
                   sameExpr(a.selElse, b.selElse);
        case Expr::Kind::Fma:
            return a.fmaOp == b.fmaOp && a.width == b.width &&
                   sameExpr(a.lhs, b.lhs) && sameExpr(a.rhs, b.rhs) &&
                   sameExpr(a.selElse, b.selElse);
        case Expr::Kind::Extract:
            return a.loBit == b.loBit && sameExpr(a.lhs, b.lhs);
        case Expr::Kind::Concat:
            return a.concatHiBits == b.concatHiBits &&
                   a.concatLoBits == b.concatLoBits &&
                   sameExpr(a.lhs, b.lhs) && sameExpr(a.rhs, b.rhs);
        case Expr::Kind::ZeroExt:
            return sameExpr(a.lhs, b.lhs);
        case Expr::Kind::SignExt:
            return a.srcBits == b.srcBits && sameExpr(a.lhs, b.lhs);
        case Expr::Kind::Flag:
            return a.auxOp == b.auxOp && sameExpr(a.lhs, b.lhs) &&
                   sameExpr(a.rhs, b.rhs);
        case Expr::Kind::Intrinsic:
            if (a.auxOp != b.auxOp || a.args.size() != b.args.size())
                return false;
            for (size_t i = 0; i < a.args.size(); ++i)
                if (!sameExpr(a.args[i], b.args[i])) return false;
            return true;
        case Expr::Kind::Opaque:
            return false;  // same as sameExpr: opaques never compare equal
    }
    return false;
}

}  // namespace

void Expr::copyFrom(const Expr& o) noexcept {
    kind = o.kind;
    imm = o.imm;
    reg = o.reg;
    ssa = o.ssa;
    binOp = o.binOp;
    unOp = o.unOp;
    lhs = o.lhs;
    rhs = o.rhs;
    selElse = o.selElse;
    width = o.width;
    signExt = o.signExt;
    fpSize = o.fpSize;
    fmaOp = o.fmaOp;
    bits = o.bits;
    concatHiBits = o.concatHiBits;
    concatLoBits = o.concatLoBits;
    srcBits = o.srcBits;
    countBits = o.countBits;
    loBit = o.loBit;
    depth = o.depth;
    expandedCost = o.expandedCost;
    auxOp = o.auxOp;
    args = o.args;
    pureCache.store(o.pureCache.load(std::memory_order_relaxed),
                    std::memory_order_relaxed);
}

void Expr::moveFrom(Expr&& o) noexcept {
    kind = o.kind;
    imm = o.imm;
    reg = o.reg;
    ssa = o.ssa;
    binOp = o.binOp;
    unOp = o.unOp;
    lhs = std::move(o.lhs);
    rhs = std::move(o.rhs);
    selElse = std::move(o.selElse);
    width = o.width;
    signExt = o.signExt;
    fpSize = o.fpSize;
    fmaOp = o.fmaOp;
    bits = o.bits;
    concatHiBits = o.concatHiBits;
    concatLoBits = o.concatLoBits;
    srcBits = o.srcBits;
    countBits = o.countBits;
    loBit = o.loBit;
    depth = o.depth;
    expandedCost = o.expandedCost;
    auxOp = o.auxOp;
    args = std::move(o.args);
    pureCache.store(o.pureCache.load(std::memory_order_relaxed),
                    std::memory_order_relaxed);
    // Poison the husk: its children are gone, so leaving a composite kind
    // would let an accidental reuse build on null operands.
    o.kind = Kind::Opaque;
    o.depth = 1;
    o.expandedCost = 1;
}

ExprPtr Expr::intern(Expr e) {
    uint32_t maxChildDepth = 0;
    uint64_t expanded = 1;
    const auto noteChild = [&maxChildDepth, &expanded](const ExprPtr& child) {
        if (!child) return;
        maxChildDepth = std::max(maxChildDepth, static_cast<uint32_t>(child->depth));
        expanded += child->expandedCost;
    };
    noteChild(e.lhs);
    noteChild(e.rhs);
    noteChild(e.selElse);
    for (const ExprPtr& arg : e.args) noteChild(arg);
    e.depth = maxChildDepth >= 0xffff ? 0xffff
                                      : static_cast<uint16_t>(maxChildDepth + 1);
    e.expandedCost = expanded >= 0xffff ? 0xffff
                                        : static_cast<uint16_t>(expanded);
    // A copied-then-mutated node can carry a stale pureCache from its
    // source; the cache is only valid for the exact field values it was
    // computed on. intern() always (re)computes lazily, so reset it.
    e.pureCache.store(-1, std::memory_order_relaxed);
    if (e.kind == Kind::Opaque) {
        // Never merged: two Opaques are not provably equal (see sameExpr).
        return std::make_shared<Expr>(std::move(e));
    }
    const uint64_t h = exprHash(e);
    auto& shard = exprArena().shards[h & (kExprArenaShards - 1)];
    std::lock_guard<std::mutex> lock(shard.mu);
    if (shard.buckets.size() >= shard.sweepAt) sweepExprShard(shard);
    auto& bucket = shard.buckets[h];
    // Probe the inline slot first, then overflow entries, dropping expired
    // weak entries in place. A live candidate that compares equal is still
    // the canonical object — the weak lock succeeds for every expr anyone
    // still references.
    bool firstEmpty = true;
    if (ExprPtr cand = bucket.first.lock()) {
        if (exprFieldsEqual(*cand, e)) return cand;
        firstEmpty = false;
    }
    for (size_t i = 0; i < bucket.extra.size();) {
        ExprPtr cand = bucket.extra[i].lock();
        if (!cand) {
            bucket.extra[i] = std::move(bucket.extra.back());
            bucket.extra.pop_back();
            continue;
        }
        if (exprFieldsEqual(*cand, e)) return cand;
        ++i;
    }
    auto stored = std::make_shared<Expr>(std::move(e));
    if (firstEmpty) {
        bucket.first = stored;
    } else {
        bucket.extra.push_back(stored);
    }
    return stored;
}

ExprPtr Expr::makeImm(int64_t value) {
    Expr e;
    e.kind = Kind::Imm;
    e.imm = value;
    e.bits = 32;  // RV32 word
    return intern(std::move(e));
}

ExprPtr Expr::makeReg(uint32_t reg) {
    Expr e;
    e.kind = Kind::Reg;
    e.reg = reg;
    e.bits = 32;  // RV32 word
    return intern(std::move(e));
}

ExprPtr Expr::makeSsa(uint32_t id) {
    Expr e;
    e.kind = Kind::Ssa;
    e.ssa = id;
    e.bits = 32;  // SSA versions name 32-bit register values
    return intern(std::move(e));
}

ExprPtr Expr::makeBin(BinOp op, ExprPtr lhs, ExprPtr rhs) {
    if (!lhs || !rhs) return makeOpaque();

    if (lhs->kind == Kind::Imm && rhs->kind == Kind::Imm) {
        if (auto folded = evalBin(op, lhs->imm, rhs->imm)) return makeImm(*folded);
    }

    // FP binary ops fold only on matching-precision FImm operands; no
    // algebraic identities apply (NaN semantics forbid them).
    if (isFpBinOp(op) && lhs->kind == Kind::FImm && rhs->kind == Kind::FImm &&
        lhs->width == rhs->width) {
        if (auto folded = evalFpBin(op, lhs, rhs)) {
            if (folded) return folded;
        }
    }

    const auto isImm = [](const ExprPtr& e, int64_t v) {
        return e->kind == Expr::Kind::Imm && e->imm == v;
    };

    // Canonicalize ordered comparisons so immediates sit on the right:
    // `0 >= x` prints as `x <= 0`.
    switch (op) {
        case BinOp::Lt: case BinOp::Le: case BinOp::Gt: case BinOp::Ge:
        case BinOp::LtU: case BinOp::LeU: case BinOp::GtU: case BinOp::GeU:
            if (lhs->kind == Kind::Imm && rhs->kind != Kind::Imm) {
                std::swap(lhs, rhs);
                switch (op) {
                    case BinOp::Lt: op = BinOp::Gt; break;
                    case BinOp::Le: op = BinOp::Ge; break;
                    case BinOp::Gt: op = BinOp::Lt; break;
                    case BinOp::Ge: op = BinOp::Le; break;
                    case BinOp::LtU: op = BinOp::GtU; break;
                    case BinOp::LeU: op = BinOp::GeU; break;
                    case BinOp::GtU: op = BinOp::LtU; break;
                    case BinOp::GeU: op = BinOp::LeU; break;
                    default: break;
                }
            }
            // Compare-against-zero canonicalization: `x >= 1` is `x > 0`,
            // `x <= -1` is `x < 0`, etc. Only the ±1 boundary moves; wider
            // constants keep their form. For unsigned, `x >=u 1` is `x >u 0`
            // (both mean nonzero); the other unsigned boundaries have no
            // equivalent zero-form.
            if (rhs->kind == Kind::Imm) {
                const int64_t k = rhs->imm;
                switch (op) {
                    case BinOp::Ge: if (k == 1) { op = BinOp::Gt; rhs = makeImm(0); } break;
                    case BinOp::Le: if (k == -1) { op = BinOp::Lt; rhs = makeImm(0); } break;
                    case BinOp::Lt: if (k == 1) { op = BinOp::Le; rhs = makeImm(0); } break;
                    case BinOp::Gt: if (k == -1) { op = BinOp::Ge; rhs = makeImm(0); } break;
                    case BinOp::GeU: if (k == 1) { op = BinOp::GtU; rhs = makeImm(0); } break;
                    default: break;
                }
            }
            break;
        default:
            break;
    }

    switch (op) {
        case BinOp::Add:
            if (rhs->kind == Kind::Imm && lhs->kind == Kind::Bin && lhs->rhs &&
                lhs->rhs->kind == Kind::Imm) {
                if (lhs->binOp == BinOp::Add) {
                    return makeBin(BinOp::Add, lhs->lhs, makeImm(wrap32(lhs->rhs->imm + rhs->imm)));
                }
                if (lhs->binOp == BinOp::Sub) {
                    return makeBin(BinOp::Add, lhs->lhs, makeImm(wrap32(rhs->imm - lhs->rhs->imm)));
                }
            }
            // Regroup `(x + y) + x` → `(x + x) + y` so the doubling fold can
            // fire. The operand multiset is unchanged — y still appears once
            // — so this is safe even when y is an impure load.
            if (lhs->kind == Kind::Bin && lhs->binOp == BinOp::Add) {
                // The sibling must differ from rhs: `(x + x) + x` is already
                // grouped and would regroup into itself forever.
                if (lhs->lhs && sameExpr(lhs->lhs, rhs) &&
                    !(lhs->rhs && sameExpr(lhs->rhs, rhs))) {
                    return makeBin(BinOp::Add,
                                   makeBin(BinOp::Add, lhs->lhs, rhs), lhs->rhs);
                }
                if (lhs->rhs && sameExpr(lhs->rhs, rhs) &&
                    !(lhs->lhs && sameExpr(lhs->lhs, rhs))) {
                    return makeBin(BinOp::Add,
                                   makeBin(BinOp::Add, lhs->rhs, rhs), lhs->lhs);
                }
            }
            if (isImm(lhs, 0)) return rhs;
            if (isImm(rhs, 0)) return lhs;
            // Adding a negative constant is subtraction; avoids `x + -5`.
            // INT32_MIN is its own negation, so folding it would recurse.
            if (rhs->kind == Kind::Imm && rhs->imm < 0 &&
                rhs->imm != std::numeric_limits<int32_t>::min()) {
                return makeBin(BinOp::Sub, lhs, makeImm(wrap32(-rhs->imm)));
            }
            // Same for `-c + x`, which the commutative swap below would
            // otherwise leave in the unfolded `x + -c` form.
            if (lhs->kind == Kind::Imm && lhs->imm < 0 &&
                lhs->imm != std::numeric_limits<int32_t>::min() &&
                rhs->kind != Kind::Imm) {
                return makeBin(BinOp::Sub, rhs, makeImm(wrap32(-lhs->imm)));
            }
            // `x + (-y)` is `x - y`; `(-x) + (-y)` is `-(x + y)`. The operand
            // multiset is preserved, so impure expressions stay safe.
            if (rhs->kind == Kind::Un && rhs->unOp == UnOp::Neg &&
                lhs->kind == Kind::Un && lhs->unOp == UnOp::Neg) {
                return makeUn(UnOp::Neg,
                              makeBin(BinOp::Add, lhs->lhs, rhs->lhs));
            }
            if (rhs->kind == Kind::Un && rhs->unOp == UnOp::Neg)
                return makeBin(BinOp::Sub, lhs, rhs->lhs);
            if (lhs->kind == Kind::Un && lhs->unOp == UnOp::Neg)
                return makeBin(BinOp::Sub, rhs, lhs->lhs);
            // Doubling idiom: x + x -> x * 2. Only for pure operands; folding
            // load + load would evaluate the memory read once instead of twice.
            if (isPure(lhs) && sameExpr(lhs, rhs)) return makeBin(BinOp::Mul, lhs, makeImm(2));
            break;
        case BinOp::Sub:
            if (rhs->kind == Kind::Imm && lhs->kind == Kind::Bin && lhs->rhs &&
                lhs->rhs->kind == Kind::Imm) {
                if (lhs->binOp == BinOp::Add) {
                    return makeBin(BinOp::Add, lhs->lhs, makeImm(wrap32(lhs->rhs->imm - rhs->imm)));
                }
                if (lhs->binOp == BinOp::Sub) {
                    return makeBin(BinOp::Sub, lhs->lhs, makeImm(wrap32(lhs->rhs->imm + rhs->imm)));
                }
            }
            if (isImm(rhs, 0)) return lhs;
            if (isImm(lhs, 0)) return makeUn(UnOp::Neg, rhs);
            // Subtracting a negative constant is addition; avoids `x - -5`.
            // INT32_MIN is its own negation, so folding it would recurse.
            if (rhs->kind == Kind::Imm && rhs->imm < 0 &&
                rhs->imm != std::numeric_limits<int32_t>::min()) {
                return makeBin(BinOp::Add, lhs, makeImm(wrap32(-rhs->imm)));
            }
            if (isPure(lhs) && sameExpr(lhs, rhs)) return makeImm(0);
            // `x - (-y)` is `x + y`; `(-x) - y` is `-(x + y)`; `(-x) - (-y)`
            // is `y - x`. Same operand multiset — safe for impure operands.
            if (rhs->kind == Kind::Un && rhs->unOp == UnOp::Neg) {
                if (lhs->kind == Kind::Un && lhs->unOp == UnOp::Neg)
                    return makeBin(BinOp::Sub, rhs->lhs, lhs->lhs);
                return makeBin(BinOp::Add, lhs, rhs->lhs);
            }
            if (lhs->kind == Kind::Un && lhs->unOp == UnOp::Neg)
                return makeUn(UnOp::Neg, makeBin(BinOp::Add, lhs->lhs, rhs));
            break;
        case BinOp::Mul: {
            if (isImm(lhs, 0) || isImm(rhs, 0)) return makeImm(0);
            if (isImm(lhs, 1)) return rhs;
            if (isImm(rhs, 1)) return lhs;
            if (isImm(lhs, -1)) return makeUn(UnOp::Neg, rhs);
            if (isImm(rhs, -1)) return makeUn(UnOp::Neg, lhs);
            // Power-of-two multiply -> shift. wrap32 makes x * 2^k and
            // x << k identical for every k in 0..31 (including 0x80000000,
            // which is -2^31 but congruent to 2^31 mod 2^32).
            const ExprPtr* immSide = rhs->kind == Kind::Imm ? &rhs
                                      : lhs->kind == Kind::Imm ? &lhs : nullptr;
            if (immSide) {
                const uint32_t m = static_cast<uint32_t>((*immSide)->imm);
                if (m != 0 && (m & (m - 1)) == 0) {
                    int k = 0;
                    while ((m >> k) > 1) ++k;
                    const ExprPtr& x = immSide == &rhs ? lhs : rhs;
                    return makeBin(BinOp::Shl, x, makeImm(k));
                }
            }
            break;
        }
        case BinOp::Div: {
            if (isImm(rhs, 0)) return makeImm(-1);  // RV32M quotient on divide by zero
            if (isImm(rhs, 1)) return lhs;
            // x / -1 == -x; INT32_MIN wraps to itself on both sides.
            if (isImm(rhs, -1)) return makeUn(UnOp::Neg, lhs);
            // Signed division by a power of two rounds toward zero, unlike
            // an arithmetic shift's floor: x / 2^k ==
            // (x + ((x >> 31) & (2^k - 1))) >> k. lhs is emitted twice, so
            // only pure expressions may fold. The divisor must be positive:
            // 0x80000000 is a power of two as uint32 but a NEGATIVE divisor,
            // where the bias formula does not apply (x / INT32_MIN).
            if (rhs->kind == Kind::Imm && rhs->imm > 0 && isPure(lhs)) {
                const uint32_t d = static_cast<uint32_t>(rhs->imm);
                if (d >= 2 && (d & (d - 1)) == 0) {
                    int k = 0;
                    while ((d >> k) > 1) ++k;
                    const auto bias = makeBin(BinOp::And,
                        makeBin(BinOp::Sar, lhs, makeImm(31)), makeImm(wrap32(d - 1)));
                    return makeBin(BinOp::Sar,
                        makeBin(BinOp::Add, lhs, bias), makeImm(k));
                }
            }
            break;
        }
        case BinOp::DivU:
            if (isImm(rhs, 0)) return makeImm(-1);  // RV32M quotient on divide by zero
            if (isImm(rhs, 1)) return lhs;
            // x /u 0xFFFFFFFF is 1 only when x == 0xFFFFFFFF.
            if (isImm(rhs, -1)) return makeBin(BinOp::Eq, lhs, makeImm(-1));
            // Unsigned division by a power of two is a logical shift.
            if (rhs->kind == Kind::Imm) {
                const uint32_t d = static_cast<uint32_t>(rhs->imm);
                if (d != 0 && (d & (d - 1)) == 0) {
                    int k = 0;
                    while ((d >> k) > 1) ++k;
                    return makeBin(BinOp::Shr, lhs, makeImm(k));
                }
            }
            break;
        case BinOp::Rem: {
            if (isImm(rhs, 0)) return lhs;  // RV32M remainder on divide by zero
            if (isImm(rhs, 1)) return makeImm(0);
            // x % -1 == 0 on RV32M, including INT32_MIN % -1.
            if (isImm(rhs, -1)) return makeImm(0);
            // x % 2^k == x - (x / 2^k) * 2^k, reusing the signed-division
            // fixup above (the * 2^k then folds to a shift). Positive
            // divisors only — see the Div case for the 0x80000000 edge.
            if (rhs->kind == Kind::Imm && rhs->imm > 0 && isPure(lhs)) {
                const uint32_t d = static_cast<uint32_t>(rhs->imm);
                if (d >= 2 && (d & (d - 1)) == 0) {
                    int k = 0;
                    while ((d >> k) > 1) ++k;
                    const auto bias = makeBin(BinOp::And,
                        makeBin(BinOp::Sar, lhs, makeImm(31)), makeImm(wrap32(d - 1)));
                    const auto quot = makeBin(BinOp::Sar,
                        makeBin(BinOp::Add, lhs, bias), makeImm(k));
                    return makeBin(BinOp::Sub, lhs,
                        makeBin(BinOp::Mul, quot, makeImm(wrap32(d))));
                }
            }
            break;
        }
        case BinOp::RemU:
            if (isImm(rhs, 0)) return lhs;  // RV32M remainder on divide by zero
            if (isImm(rhs, 1)) return makeImm(0);
            // Unsigned remainder by a power of two is a mask.
            if (rhs->kind == Kind::Imm) {
                const uint32_t d = static_cast<uint32_t>(rhs->imm);
                if (d != 0 && (d & (d - 1)) == 0) {
                    return makeBin(BinOp::And, lhs, makeImm(wrap32(d - 1)));
                }
            }
            break;
        case BinOp::And:
            if (isImm(lhs, 0) || isImm(rhs, 0)) return makeImm(0);
            if (isImm(lhs, -1)) return rhs;
            if (isImm(rhs, -1)) return lhs;
            if (isPure(lhs) && sameExpr(lhs, rhs)) return lhs;
            // (x >>u k) & M == x >>u k when M covers every bit position the
            // logical shift can produce (the low 32-k bits); dually,
            // (x << k) & M == x << k when M covers the high 32-k bits. The
            // shifted operand occurs once, so no purity requirement.
            if (rhs->kind == Kind::Imm && lhs->kind == Kind::Bin &&
                lhs->rhs->kind == Kind::Imm) {
                const int64_t k = lhs->rhs->imm;
                const uint32_t m = static_cast<uint32_t>(rhs->imm);
                if (k > 0 && k < 32) {
                    if (lhs->binOp == BinOp::Shr) {
                        const uint32_t low = (uint32_t(1) << (32 - k)) - 1;
                        if ((m & low) == low) return lhs;
                    } else if (lhs->binOp == BinOp::Shl) {
                        const uint32_t high = ~((uint32_t(1) << k) - 1);
                        if ((m & high) == high) return lhs;
                    }
                }
            }
            // Absorption: x & (x | y) == x (and mirrored). The duplicated x
            // and the dropped y each evaluate once fewer, so both must be
            // pure.
            if (rhs->kind == Kind::Bin && rhs->binOp == BinOp::Or && isPure(lhs)) {
                if (sameExpr(lhs, rhs->lhs) && isPure(rhs->rhs)) return lhs;
                if (sameExpr(lhs, rhs->rhs) && isPure(rhs->lhs)) return lhs;
            }
            if (lhs->kind == Kind::Bin && lhs->binOp == BinOp::Or && isPure(rhs)) {
                if (sameExpr(rhs, lhs->lhs) && isPure(lhs->rhs)) return rhs;
                if (sameExpr(rhs, lhs->rhs) && isPure(lhs->lhs)) return rhs;
            }
            break;
        case BinOp::Or:
            if (isImm(lhs, 0)) return rhs;
            if (isImm(rhs, 0)) return lhs;
            if (isImm(lhs, -1) || isImm(rhs, -1)) return makeImm(-1);
            if (isPure(lhs) && sameExpr(lhs, rhs)) return lhs;
            // (x & a) | (x & b) == x & (a | b): disjoint or overlapping
            // masks on the same base merge into one mask.
            if (lhs->kind == Kind::Bin && lhs->binOp == BinOp::And &&
                rhs->kind == Kind::Bin && rhs->binOp == BinOp::And) {
                ExprPtr lb, rb;
                int32_t lm = 0, rm = 0;
                if (andMaskParts(lhs, lb, lm) && andMaskParts(rhs, rb, rm) &&
                    sameExpr(lb, rb)) {
                    return makeBin(BinOp::And, lb,
                                   makeImm(wrap32(static_cast<uint32_t>(lm) |
                                                  static_cast<uint32_t>(rm))));
                }
            }
            // Absorption: x | (x & y) == x (and mirrored). The duplicated x
            // and the dropped y each evaluate once fewer, so both must be
            // pure.
            if (rhs->kind == Kind::Bin && rhs->binOp == BinOp::And && isPure(lhs)) {
                if (sameExpr(lhs, rhs->lhs) && isPure(rhs->rhs)) return lhs;
                if (sameExpr(lhs, rhs->rhs) && isPure(rhs->lhs)) return lhs;
            }
            if (lhs->kind == Kind::Bin && lhs->binOp == BinOp::And && isPure(rhs)) {
                if (sameExpr(rhs, lhs->lhs) && isPure(lhs->rhs)) return rhs;
                if (sameExpr(rhs, lhs->rhs) && isPure(lhs->lhs)) return rhs;
            }
            break;
        case BinOp::Xor:
            if (isImm(lhs, 0)) return rhs;
            if (isImm(rhs, 0)) return lhs;
            // All-ones mask is bitwise complement.
            if (isImm(lhs, -1)) return makeUn(UnOp::BitNot, rhs);
            if (isImm(rhs, -1)) return makeUn(UnOp::BitNot, lhs);
            if (isPure(lhs) && sameExpr(lhs, rhs)) return makeImm(0);
            break;
        case BinOp::Shl:
        case BinOp::Shr:
        case BinOp::Sar:
            if (isImm(rhs, 0)) return lhs;
            // ((x >>u k) & M) << k re-seats the masked field at its original
            // bit positions: bit p of the result is M[p-k] & x[p], i.e. the
            // whole expression is x & (M << k). x occurs once — no purity
            // requirement.
            if (op == BinOp::Shl && rhs->kind == Kind::Imm &&
                lhs->kind == Kind::Bin && lhs->binOp == BinOp::And) {
                const int64_t k = rhs->imm;
                if (k > 0 && k < 32) {
                    ExprPtr field;
                    int32_t mask = 0;
                    if (andMaskParts(lhs, field, mask) &&
                        field->kind == Kind::Bin && field->binOp == BinOp::Shr &&
                        field->rhs->kind == Kind::Imm && field->rhs->imm == k) {
                        return makeBin(BinOp::And, field->lhs,
                                       makeImm(wrap32(static_cast<uint32_t>(mask) << k)));
                    }
                }
            }
            // (x & M) >> k == x >> k for logical and arithmetic shifts when
            // M keeps every bit at position >= k: the masked-off low bits
            // shift out anyway, and M's top bit preserves the sign.
            if ((op == BinOp::Shr || op == BinOp::Sar) &&
                rhs->kind == Kind::Imm &&
                lhs->kind == Kind::Bin && lhs->binOp == BinOp::And) {
                const int64_t k = rhs->imm;
                if (k > 0 && k < 32) {
                    ExprPtr base;
                    int32_t mask = 0;
                    if (andMaskParts(lhs, base, mask) &&
                        (static_cast<uint32_t>(mask) >> k) ==
                            ((static_cast<uint32_t>(1) << (32 - k)) - 1)) {
                        return makeBin(op, base, rhs);
                    }
                }
            }
            // Mask idioms: (x >>u k) << k clears the low k bits and
            // (x << k) >>u k keeps only the low 32-k bits. The inner
            // operand occurs once in the result, so no purity check.
            if (op != BinOp::Sar && rhs->kind == Kind::Imm &&
                lhs->kind == Kind::Bin && lhs->rhs->kind == Kind::Imm &&
                lhs->rhs->imm == rhs->imm) {
                const int64_t k = rhs->imm;
                const bool innerIsShr = lhs->binOp == BinOp::Shr;
                const bool innerIsShl = lhs->binOp == BinOp::Shl;
                if ((innerIsShr || innerIsShl) && innerIsShr == (op == BinOp::Shl) &&
                    k > 0 && k < 32) {
                    const int32_t m = innerIsShr
                        ? wrap32(static_cast<int64_t>(static_cast<uint32_t>(~((uint32_t(1) << k) - 1))))
                        : wrap32(((uint32_t(1) << (32 - k)) - 1));
                    return makeBin(BinOp::And, lhs->lhs, makeImm(m));
                }
            }
            break;
        case BinOp::Eq:
        case BinOp::Ne: {
            if (isPure(lhs) && sameExpr(lhs, rhs)) return makeImm(op == BinOp::Eq ? 1 : 0);
            // `(a < b) == 0` is `a >= b`, `(a < b) != 0` is `a < b`: a
            // comparison yields 0/1, so equality with zero is logical
            // negation. The operands occur once in the result, so no
            // purity requirement; the zero may sit on either side.
            const ExprPtr* cmp = nullptr;
            if (isImm(rhs, 0) && lhs->kind == Kind::Bin && isComparison(lhs->binOp)) {
                cmp = &lhs;
            } else if (isImm(lhs, 0) && rhs->kind == Kind::Bin &&
                       isComparison(rhs->binOp)) {
                cmp = &rhs;
            }
            if (cmp) {
                if (op == BinOp::Ne) return *cmp;
                return makeBin(invertComparison((*cmp)->binOp), (*cmp)->lhs,
                               (*cmp)->rhs);
            }
            break;
        }
        case BinOp::Lt:
        case BinOp::Gt:
            if (isPure(lhs) && sameExpr(lhs, rhs)) return makeImm(0);
            // Signed extremes: nothing compares below INT32_MIN or above
            // INT32_MAX. rhs is the imm side after canonicalization.
            if (rhs->kind == Kind::Imm) {
                const int32_t k = wrap32(rhs->imm);
                if ((op == BinOp::Lt &&
                     k == std::numeric_limits<int32_t>::min()) ||
                    (op == BinOp::Gt &&
                     k == std::numeric_limits<int32_t>::max())) {
                    return makeImm(0);
                }
            }
            break;
        case BinOp::Le:
        case BinOp::Ge:
            if (isPure(lhs) && sameExpr(lhs, rhs)) return makeImm(1);
            if (rhs->kind == Kind::Imm) {
                const int32_t k = wrap32(rhs->imm);
                if ((op == BinOp::Le &&
                     k == std::numeric_limits<int32_t>::max()) ||
                    (op == BinOp::Ge &&
                     k == std::numeric_limits<int32_t>::min())) {
                    return makeImm(1);
                }
            }
            break;
        case BinOp::LtU:
            if (isPure(lhs) && sameExpr(lhs, rhs)) return makeImm(0);
            // `x <u 0` is never true; `x <u 1` is `x == 0` (the seqz idiom).
            if (rhs->kind == Kind::Imm) {
                const uint32_t k = static_cast<uint32_t>(wrap32(rhs->imm));
                if (k == 0) return makeImm(0);
                if (k == 1) return makeBin(BinOp::Eq, lhs, makeImm(0));
            }
            break;
        case BinOp::GtU:
            if (isPure(lhs) && sameExpr(lhs, rhs)) return makeImm(0);
            // `x >u 0` is `x != 0` (the snez idiom); nothing exceeds the
            // unsigned maximum.
            if (rhs->kind == Kind::Imm) {
                const uint32_t k = static_cast<uint32_t>(wrap32(rhs->imm));
                if (k == 0) return makeBin(BinOp::Ne, lhs, makeImm(0));
                if (k == 0xFFFFFFFFu) return makeImm(0);
            }
            break;
        case BinOp::LeU:
            if (isPure(lhs) && sameExpr(lhs, rhs)) return makeImm(1);
            // `x <=u 0` is `x == 0`; every value fits under the max.
            if (rhs->kind == Kind::Imm) {
                const uint32_t k = static_cast<uint32_t>(wrap32(rhs->imm));
                if (k == 0) return makeBin(BinOp::Eq, lhs, makeImm(0));
                if (k == 0xFFFFFFFFu) return makeImm(1);
            }
            break;
        case BinOp::GeU:
            if (isPure(lhs) && sameExpr(lhs, rhs)) return makeImm(1);
            // `x >=u 0` is always true; `x >=u max` is `x == max`.
            if (rhs->kind == Kind::Imm) {
                const uint32_t k = static_cast<uint32_t>(wrap32(rhs->imm));
                if (k == 0) return makeImm(1);
                if (k == 0xFFFFFFFFu)
                    return makeBin(BinOp::Eq, lhs, makeImm(-1));
            }
            break;
        default:
            break;
    }

    if (isCommutative(op) && lhs->kind == Kind::Imm && rhs->kind != Kind::Imm) {
        std::swap(lhs, rhs);
    }

    Expr e;
    e.kind = Kind::Bin;
    e.binOp = op;
    e.lhs = std::move(lhs);
    e.rhs = std::move(rhs);
    if (isFpBinOp(op)) e.width = fpBinWidth(op);
    return intern(std::move(e));
}

ExprPtr Expr::makeUn(UnOp op, ExprPtr operand, uint32_t countWidthBits) {
    if (!operand) return makeOpaque();
    if (isCountUnOp(op) && countWidthBits == 0) {
        // Capture only structurally exact widths. Raw Reg/Bin `bits` is
        // legacy heuristic metadata, but width nodes and Loads define the
        // width of the bit pattern the lifter intended to count over.
        switch (operand->kind) {
        case Kind::Load:
            countWidthBits = operand->width * 8;
            break;
        case Kind::Extract:
        case Kind::Concat:
        case Kind::ZeroExt:
        case Kind::SignExt:
            countWidthBits = operand->bits;
            break;
        default:
            break;
        }
    }
    if (countWidthBits > 0xffff) countWidthBits = 0;
    // FP unary ops fold on FImm (FP source) or Imm (int source) operands.
    if (isFpUnOp(op) &&
        ((operand->kind == Kind::FImm) || (operand->kind == Kind::Imm))) {
        if (auto folded = evalFpUn(op, operand)) {
            if (folded) return folded;
        }
    }
    // FMvXD (double bits -> int64) is outside isFpUnOp — its result is
    // integer-valued — so it folds explicitly here: an FImm double
    // operand yields its raw 64-bit pattern as an Imm.
    if (op == UnOp::FMvXD && operand->kind == Kind::FImm &&
        operand->width == 8)
        return makeImm(operand->imm);
    if (operand->kind == Kind::Imm) {
        switch (op) {
            case UnOp::Neg: return makeImm(wrap32(-operand->imm));
            case UnOp::LogNot: return makeImm(operand->imm == 0 ? 1 : 0);
            case UnOp::BitNot: return makeImm(~operand->imm);
            case UnOp::Clz: {
                // clz(0) is the operand-domain width. Legacy nodes are
                // RV32-shaped; explicit countWidthBits preserves the
                // lifter's machine width (x64 tzcnt/lzcnt, RV64 Zbb).
                const unsigned w = countWidthBits ? countWidthBits : 32;
                if (w == 0 || w > 64) break;
                const uint64_t m = w >= 64 ? ~0ull : ((1ull << w) - 1);
                const uint64_t v = static_cast<uint64_t>(operand->imm) & m;
                int n = 0;
                for (int i = static_cast<int>(w) - 1; i >= 0; --i)
                    if ((v >> i) & 1ull) break; else ++n;
                return makeImm(n);
            }
            case UnOp::Ctz: {
                const unsigned w = countWidthBits ? countWidthBits : 32;
                if (w == 0 || w > 64) break;
                const uint64_t m = w >= 64 ? ~0ull : ((1ull << w) - 1);
                const uint64_t v = static_cast<uint64_t>(operand->imm) & m;
                int n = 0;
                for (unsigned i = 0; i < w; ++i)
                    if ((v >> i) & 1ull) break; else ++n;
                return makeImm(n);
            }
            case UnOp::CPop: {
                const unsigned w = countWidthBits ? countWidthBits : 32;
                if (w == 0 || w > 64) break;
                const uint64_t m = w >= 64 ? ~0ull : ((1ull << w) - 1);
                uint64_t v = static_cast<uint64_t>(operand->imm) & m;
                int n = 0;
                for (; v; v >>= 1) n += static_cast<int>(v & 1ull);
                return makeImm(n);
            }
            case UnOp::Rev8: {
                const uint32_t v = static_cast<uint32_t>(operand->imm);
                return makeImm(wrap32(
                    ((v & 0xffu) << 24) | ((v & 0xff00u) << 8) |
                    ((v >> 8) & 0xff00u) | ((v >> 24) & 0xffu)));
            }
        }
    }
    if (op == UnOp::Neg && operand->kind == Kind::Un && operand->unOp == UnOp::Neg) {
        return operand->lhs;
    }
    // `-(a - b)` is `b - a`.
    if (op == UnOp::Neg && operand->kind == Kind::Bin &&
        operand->binOp == BinOp::Sub) {
        return makeBin(BinOp::Sub, operand->rhs, operand->lhs);
    }
    if (op == UnOp::LogNot && operand->kind == Kind::Un && operand->unOp == UnOp::LogNot) {
        return operand->lhs;
    }
    if (op == UnOp::BitNot && operand->kind == Kind::Un && operand->unOp == UnOp::BitNot) {
        return operand->lhs;
    }
    // Cross pairs: ~(-x) = x - 1 and -(~x) = x + 1 (two's complement).
    if (op == UnOp::BitNot && operand->kind == Kind::Un && operand->unOp == UnOp::Neg) {
        return makeBin(BinOp::Sub, operand->lhs, makeImm(1));
    }
    if (op == UnOp::Neg && operand->kind == Kind::Un && operand->unOp == UnOp::BitNot) {
        return makeBin(BinOp::Add, operand->lhs, makeImm(1));
    }
    // `!(a < b)` is `a >= b`: comparisons yield 0/1, so logical negation
    // is the inverse predicate.
    if (op == UnOp::LogNot && operand->kind == Kind::Bin &&
        isComparison(operand->binOp)) {
        return makeBin(invertComparison(operand->binOp), operand->lhs,
                       operand->rhs);
    }
    Expr e;
    e.kind = Kind::Un;
    e.unOp = op;
    e.lhs = std::move(operand);
    if (isCountUnOp(op))
        e.countBits = static_cast<uint16_t>(countWidthBits);
    return intern(std::move(e));
}

ExprPtr Expr::makeLoad(ExprPtr addr, uint32_t width, bool signExt,
                       uint32_t fpSize) {
    if (!addr) return makeOpaque();
    Expr e;
    e.kind = Kind::Load;
    e.lhs = std::move(addr);
    e.width = width;
    e.signExt = signExt;
    e.fpSize = fpSize;
    e.bits = static_cast<uint16_t>(width * 8);
    return intern(std::move(e));
}

ExprPtr Expr::makeFImm(int64_t bits, uint32_t width) {
    Expr e;
    e.kind = Kind::FImm;
    e.imm = bits;
    e.width = width;
    e.bits = static_cast<uint16_t>(width * 8);
    return intern(std::move(e));
}

ExprPtr Expr::makeFma(uint32_t fmaOp, uint32_t width, ExprPtr a, ExprPtr b,
                      ExprPtr c) {
    if (!a || !b || !c) return makeOpaque();
    // Constant folding: all three FImm at the same precision.
    if (a->kind == Kind::FImm && b->kind == Kind::FImm &&
        c->kind == Kind::FImm && a->width == width && b->width == width &&
        c->width == width) {
        return Expr::makeFImm(
            fp::fmaBits(fmaOp, width, a->imm, b->imm, c->imm), width);
    }
    Expr e;
    e.kind = Kind::Fma;
    e.fmaOp = fmaOp;
    e.width = width;
    e.bits = static_cast<uint16_t>(width * 8);
    e.lhs = std::move(a);
    e.rhs = std::move(b);
    e.selElse = std::move(c);
    return intern(std::move(e));
}

ExprPtr Expr::makeSelect(ExprPtr cond, ExprPtr thenE, ExprPtr elseE) {
    if (!cond || !thenE || !elseE) return makeOpaque();
    // Constant condition and identical arms collapse; `!c ? a : b` swaps to
    // `c ? b : a` so the condition prints in positive form.
    if (cond->kind == Kind::Imm) return cond->imm != 0 ? thenE : elseE;
    // Identical arms collapse only when the condition is pure — dropping a
    // CsrRead/Opaque condition would erase its side effect.
    if (sameExpr(thenE, elseE) && isPure(cond)) return thenE;
    if (cond->kind == Kind::Un && cond->unOp == UnOp::LogNot)
        return makeSelect(cond->lhs, elseE, thenE);
    // `cmp ? 1 : 0` is the comparison itself and `cmp ? 0 : 1` its inverse —
    // comparisons already yield 0/1.
    if (cond->kind == Kind::Bin && isComparison(cond->binOp) &&
        thenE->kind == Kind::Imm && elseE->kind == Kind::Imm) {
        if (thenE->imm == 1 && elseE->imm == 0) return cond;
        if (thenE->imm == 0 && elseE->imm == 1) {
            return makeBin(invertComparison(cond->binOp), cond->lhs,
                           cond->rhs);
        }
    }
    Expr e;
    e.kind = Kind::Select;
    e.lhs = std::move(cond);
    e.rhs = std::move(thenE);
    e.selElse = std::move(elseE);
    return intern(std::move(e));
}

ExprPtr Expr::makeOpaque() {
    Expr e;
    e.kind = Kind::Opaque;
    return intern(std::move(e));
}

// ---------------------------------------------------------------------------
// IR v2 factories. None of these fold: the RV32 lifter never builds them,
// and a future lifter gets exact structural nodes it can pattern-match.
// ---------------------------------------------------------------------------

ExprPtr Expr::makeExtract(ExprPtr src, int loBit, int widthBits) {
    if (!src || loBit < 0 || widthBits <= 0 || widthBits > 0xffff ||
        loBit > 0xffff) {
        return makeOpaque();
    }
    // Constant-fold at construction, the same discipline makeBin follows:
    // extraction from a known bit pattern is a compile-time constant.
    // Lifters wrap immediates in Extract purely for width metadata — when
    // the wrapper survives it blocks algebraic folds on the enclosing
    // expression (e.g. `cmp x, 0`'s subtraction never seeing imm(0)).
    if (src->kind == Kind::Imm) {
        const uint64_t v = static_cast<uint64_t>(src->imm);
        uint64_t r = 0;
        if (loBit < 64) {
            r = v >> loBit;
            if (widthBits < 64) r &= (1ull << widthBits) - 1;
        }
        return makeImm(static_cast<int64_t>(r));
    }
    Expr e;
    e.kind = Kind::Extract;
    e.lhs = std::move(src);
    e.loBit = static_cast<uint16_t>(loBit);
    e.bits = static_cast<uint16_t>(widthBits);
    return intern(std::move(e));
}

namespace {

// Width metadata that is structurally exact for bit-vector layout. Reg,
// Ssa, Bin, Un, Select, and Imm widths are legacy/heuristic (Reg/Imm are
// hard-coded 32 even on 64-bit backends), so they must not silently become
// Concat lane widths. Lifters that know the width of such an operand pass
// it explicitly to makeConcat or wrap it in an exact width node.
uint32_t concatStructuralWidth(const ExprPtr& e) {
    if (!e) return 0;
    switch (e->kind) {
        case Expr::Kind::Load:
        case Expr::Kind::Extract:
        case Expr::Kind::ZeroExt:
        case Expr::Kind::SignExt:
        case Expr::Kind::Flag:
        case Expr::Kind::FImm:
        case Expr::Kind::Fma:
            return e->bits;
        case Expr::Kind::Concat:
            // A nested concat is exact only when its own lane widths were
            // recorded; a legacy total inferred from raw Reg bits is not.
            return (e->concatHiBits != 0 && e->concatLoBits != 0)
                       ? e->bits : 0;
        default:
            return 0;
    }
}

}  // namespace

ExprPtr Expr::makeConcat(ExprPtr hi, ExprPtr lo, uint32_t hiWidthBits,
                         uint32_t loWidthBits) {
    if (!hi || !lo) return makeOpaque();
    if (hiWidthBits == kConcatWidthInfer)
        hiWidthBits = concatStructuralWidth(hi);
    if (loWidthBits == kConcatWidthInfer)
        loWidthBits = concatStructuralWidth(lo);
    if (hiWidthBits > 0xffff || loWidthBits > 0xffff) return makeOpaque();
    Expr e;
    e.kind = Kind::Concat;
    e.concatHiBits = static_cast<uint16_t>(hiWidthBits);
    e.concatLoBits = static_cast<uint16_t>(loWidthBits);
    // Preserve the legacy result-width inference for scalar nodes while
    // also using the explicit lane widths when they are known. The latter
    // is what survives child rewrites; the former keeps hand-built/legacy
    // trees behaving as they did before lane metadata existed.
    const uint32_t legacyHi = hiWidthBits ? hiWidthBits : hi->bits;
    const uint32_t legacyLo = loWidthBits ? loWidthBits : lo->bits;
    if (legacyHi != 0 && legacyLo != 0 &&
        legacyHi + legacyLo <= 0xffff) {
        e.bits = static_cast<uint16_t>(legacyHi + legacyLo);
    }
    e.lhs = std::move(hi);  // high bits
    e.rhs = std::move(lo);  // low bits
    return intern(std::move(e));
}

ExprPtr Expr::makeZeroExt(ExprPtr src, int toBits) {
    if (!src || toBits <= 0 || toBits > 0xffff) return makeOpaque();
    if (src->kind == Kind::Imm && src->bits != 0 && src->bits <= 64) {
        // Zero extension of a known-width constant: keep the low src bits.
        const uint64_t mask = src->bits >= 64 ? ~0ull : (1ull << src->bits) - 1;
        return makeImm(static_cast<int64_t>(static_cast<uint64_t>(src->imm) & mask));
    }
    Expr e;
    e.kind = Kind::ZeroExt;
    e.lhs = std::move(src);
    e.bits = static_cast<uint16_t>(toBits);
    return intern(std::move(e));
}

ExprPtr Expr::makeSignExt(ExprPtr src, int toBits, int srcBits) {
    if (!src || toBits <= 0 || toBits > 0xffff) return makeOpaque();
    if (srcBits <= 0 || srcBits > 0xffff) {
        // Capture only structurally exact width metadata. Reg/Ssa/Bin/Un
        // widths are legacy heuristic metadata (often hard-coded 32), while
        // these nodes either define their result width directly or already
        // carry explicit extension semantics. Raw x64 operands in
        // particular rely on the legacy evaluated-width fallback.
        switch (src->kind) {
        case Kind::Imm:
        case Kind::Load:
        case Kind::Extract:
        case Kind::Concat:
        case Kind::ZeroExt:
        case Kind::SignExt:
        case Kind::Flag:
        case Kind::FImm:
        case Kind::Fma:
            srcBits = src->bits;
            break;
        default:
            srcBits = 0;
            break;
        }
    }
    if (src->kind == Kind::Imm && srcBits != 0 && srcBits <= 64) {
        // Sign extension of a known-width constant: replicate bit
        // (srcBits-1) upward. Skip unknown widths — the sign position is
        // unknowable and the node must survive.
        const int sb = srcBits;
        const uint64_t v = static_cast<uint64_t>(src->imm);
        const uint64_t mask = sb >= 64 ? ~0ull : (1ull << sb) - 1;
        uint64_t r = v & mask;
        if (sb < 64 && (r & (1ull << (sb - 1)))) r |= ~mask;
        return makeImm(static_cast<int64_t>(r));
    }
    Expr e;
    e.kind = Kind::SignExt;
    e.lhs = std::move(src);
    e.bits = static_cast<uint16_t>(toBits);
    e.srcBits = static_cast<uint16_t>(srcBits);
    return intern(std::move(e));
}
ExprPtr Expr::makeIntrinsic(uint32_t id, std::vector<ExprPtr> args) {
    Expr e;
    e.kind = Kind::Intrinsic;
    e.auxOp = id;
    e.bits = 0;  // intrinsic result width is id-defined; left unspecified
    e.args = std::move(args);
    return intern(std::move(e));
}

ExprPtr Expr::makeFlag(FlagOp op, ExprPtr lhs, ExprPtr rhs) {
    if (!lhs || !rhs) return makeOpaque();
    Expr e;
    e.kind = Kind::Flag;
    e.auxOp = static_cast<uint32_t>(op);
    e.bits = 1;  // flag results are single-bit
    e.lhs = std::move(lhs);
    e.rhs = std::move(rhs);
    return intern(std::move(e));
}

bool isPure(const ExprPtr& expr) {
    if (!expr) return false;
    // Memoized per node: isPure is deterministic on the immutable tree, so
    // the first computation is cached in the node's atomic pureCache.
    // Concurrent first-computations may both store, but always the same
    // value — no synchronization needed beyond the atomic itself.
    const int8_t cached = expr->pureCache.load(std::memory_order_relaxed);
    if (cached >= 0) return cached == 1;
    bool result = false;
    switch (expr->kind) {
        case Expr::Kind::Imm:
        case Expr::Kind::Reg:
        case Expr::Kind::Ssa:
        case Expr::Kind::FImm:
            result = true;
            break;
        case Expr::Kind::Bin:
            result = isPure(expr->lhs) && isPure(expr->rhs);
            break;
        case Expr::Kind::Un:
            // CSR reads/writes observe mutable privileged state: never pure.
            result = expr->unOp != UnOp::CsrRead &&
                     expr->unOp != UnOp::CsrAddr && isPure(expr->lhs);
            break;
        case Expr::Kind::Select:
        case Expr::Kind::Fma:
            result = isPure(expr->lhs) && isPure(expr->rhs) &&
                     isPure(expr->selElse);
            break;
        case Expr::Kind::Extract:
        case Expr::Kind::ZeroExt:
        case Expr::Kind::SignExt:
            result = isPure(expr->lhs);
            break;
        case Expr::Kind::Concat:
        case Expr::Kind::Flag:
            result = isPure(expr->lhs) && isPure(expr->rhs);
            break;
        case Expr::Kind::Intrinsic:
            // Conservative: intrinsics may trap, touch memory, or mutate
            // state (barriers, atomics, fences). No purity table exists
            // yet, so an intrinsic is never pure regardless of its args.
            result = false;
            break;
        case Expr::Kind::Load:
        case Expr::Kind::Opaque:
            result = false;
            break;
    }
    expr->pureCache.store(result ? int8_t{1} : int8_t{0},
                          std::memory_order_relaxed);
    return result;
}

namespace {

// Open-addressed pointer set for expr-walk `visited` marks. Expr DAGs are
// small in practice, so a 128-slot linear-probe table on the stack avoids
// the unordered_set's per-node heap allocation on every walk. Occupancy is
// tracked by a 128-bit bitmap so the only per-call initialization is 16
// bytes (slots stay uninitialized; they are read only where the bit is
// set). Past ~75% load the live entries migrate into a growable flat
// heap table (power-of-two cap, linear probe) — still no per-element
// heap nodes — so arbitrarily large exprs dedup correctly.
// insert() returns true when the pointer was not already present.
struct ExprPtrSet {
    static constexpr size_t kCap = 128;
    static constexpr uint64_t kPhi = 0x9E3779B97F4A7C15ull;

    const Expr* slots[kCap];
    uint64_t used[2]{};  // occupancy bitmap: bit i of used[i>>6]
    size_t count = 0;
    // Spilled table: big[i] occupied iff non-null. bigShift = 64-log2(cap).
    std::unique_ptr<const Expr*[]> big;
    size_t bigCap = 0;
    unsigned bigShift = 0;
    size_t bigCount = 0;

    ExprPtrSet() = default;
    ExprPtrSet(const ExprPtrSet&) = delete;
    ExprPtrSet& operator=(const ExprPtrSet&) = delete;

    static size_t mix(const Expr* p) {
        return static_cast<size_t>(
            (static_cast<uint64_t>(reinterpret_cast<uintptr_t>(p)) >> 4) * kPhi);
    }

    bool insert(const Expr* p) {
        if (big) return bigInsert(p);
        size_t i = mix(p) >> (64 - 7);  // top 7 bits -> 0..127
        for (;;) {
            const uint64_t m = 1ull << (i & 63);
            if (!(used[i >> 6] & m)) {
                slots[i] = p;
                used[i >> 6] |= m;
                if (++count * 4 >= kCap * 3) spill();
                return true;
            }
            if (slots[i] == p) return false;
            i = (i + 1) & (kCap - 1);
        }
    }

    void spill() {
        bigCap = 512;
        bigShift = 64 - 9;
        big = std::make_unique<const Expr*[]>(bigCap);
        for (size_t i = 0; i < kCap; ++i) {
            if (used[i >> 6] & (1ull << (i & 63))) bigInsertRaw(slots[i]);
        }
        count = 0;
    }

    size_t bigIndex(const Expr* p) const {
        return mix(p) >> bigShift;
    }

    void bigInsertRaw(const Expr* p) {
        size_t i = bigIndex(p);
        while (big[i]) i = (i + 1) & (bigCap - 1);
        big[i] = p;
        ++bigCount;
    }

    void bigGrow() {
        const size_t ncap = bigCap * 2;
        auto nb = std::make_unique<const Expr*[]>(ncap);
        for (size_t i = 0; i < bigCap; ++i)
            if (big[i]) {
                size_t j = mix(big[i]) >> (bigShift - 1);
                while (nb[j]) j = (j + 1) & (ncap - 1);
                nb[j] = big[i];
            }
        big = std::move(nb);
        bigCap = ncap;
        --bigShift;
    }

    bool bigInsert(const Expr* p) {
        if ((bigCount + 1) * 10 >= bigCap * 7) bigGrow();
        size_t i = bigIndex(p);
        while (big[i]) {
            if (big[i] == p) return false;
            i = (i + 1) & (bigCap - 1);
        }
        big[i] = p;
        ++bigCount;
        return true;
    }
};

bool exprReadsRegImpl(const ExprPtr& expr, uint32_t reg,
                      ExprPtrSet& visited) {
    if (!expr) return false;
    switch (expr->kind) {
        case Expr::Kind::Reg:
            return expr->reg == reg;
        case Expr::Kind::Imm:
        case Expr::Kind::Ssa:
        case Expr::Kind::Opaque:
        case Expr::Kind::FImm:
            return false;
        default:
            break;
    }
    if (!visited.insert(expr.get())) return false;
    switch (expr->kind) {
        case Expr::Kind::Bin:
            return exprReadsRegImpl(expr->lhs, reg, visited) ||
                   exprReadsRegImpl(expr->rhs, reg, visited);
        case Expr::Kind::Un:
            return exprReadsRegImpl(expr->lhs, reg, visited);
        case Expr::Kind::Select:
        case Expr::Kind::Fma:
            return exprReadsRegImpl(expr->lhs, reg, visited) ||
                   exprReadsRegImpl(expr->rhs, reg, visited) ||
                   exprReadsRegImpl(expr->selElse, reg, visited);
        case Expr::Kind::Load:
        case Expr::Kind::Extract:
        case Expr::Kind::ZeroExt:
        case Expr::Kind::SignExt:
            return exprReadsRegImpl(expr->lhs, reg, visited);
        case Expr::Kind::Concat:
        case Expr::Kind::Flag:
            return exprReadsRegImpl(expr->lhs, reg, visited) ||
                   exprReadsRegImpl(expr->rhs, reg, visited);
        case Expr::Kind::Intrinsic:
            for (const auto& arg : expr->args)
                if (exprReadsRegImpl(arg, reg, visited)) return true;
            return false;
        default:
            return false;
    }
}

}  // namespace

bool exprReadsReg(const ExprPtr& expr, uint32_t reg) {
    if (!expr) return false;
    switch (expr->kind) {
        case Expr::Kind::Reg:
            return expr->reg == reg;
        case Expr::Kind::Imm:
        case Expr::Kind::Ssa:
        case Expr::Kind::Opaque:
        case Expr::Kind::FImm:
            return false;
        default:
            break;
    }
    ExprPtrSet visited;
    return exprReadsRegImpl(expr, reg, visited);
}

bool sameExpr(const ExprPtr& a, const ExprPtr& b) {
    // O(1) fast path: hash-consed exprs that are structurally identical
    // share one canonical object, so pointer equality decides. This also
    // preserves the historical `a == b` semantics (two nulls compare equal).
    // The structural walk below remains as a fallback for exprs that
    // escaped interning — correctness never depends on 100% interning.
    if (a.get() == b.get()) return true;
    if (!a || !b) return false;
    return exprFieldsEqual(*a, *b);
}

namespace {

// resolveRegExprs worker. `budget` bounds the total nodes expanded across
// the whole traversal: a chained def-use can substitute a large shared
// subtree at every Reg site, so the per-path depth cap alone does not bound
// total work. Exhaustion returns the expression unresolved, matching the
// depth-cap behavior.
ExprPtr resolveRegExprsImpl(
    const ExprPtr& e,
    const std::unordered_map<uint32_t, ExprPtr>& defs,
    int depth, int& budget) {
    if (!e || depth > 16 || budget <= 0) return e;
    --budget;
    switch (e->kind) {
        case Expr::Kind::Reg: {
            auto it = defs.find(e->reg);
            if (it != defs.end() && !sameExpr(it->second, e))
                return resolveRegExprsImpl(it->second, defs, depth + 1,
                                            budget);
            return e;
        }
        case Expr::Kind::Bin:
            return Expr::makeBin(e->binOp,
                                 resolveRegExprsImpl(e->lhs, defs, depth + 1,
                                                     budget),
                                 resolveRegExprsImpl(e->rhs, defs, depth + 1,
                                                     budget));
        case Expr::Kind::Un:
            return remakeUn(e, resolveRegExprsImpl(e->lhs, defs, depth + 1,
                                                   budget));
        case Expr::Kind::Load:
            return Expr::makeLoad(
                resolveRegExprsImpl(e->lhs, defs, depth + 1, budget),
                e->width, e->signExt, e->fpSize);
        case Expr::Kind::Fma:
            return Expr::makeFma(e->fmaOp, e->width,
                                 resolveRegExprsImpl(e->lhs, defs, depth + 1,
                                                     budget),
                                 resolveRegExprsImpl(e->rhs, defs, depth + 1,
                                                     budget),
                                 resolveRegExprsImpl(e->selElse, defs,
                                                     depth + 1, budget));
        case Expr::Kind::Select:
            return Expr::makeSelect(
                resolveRegExprsImpl(e->lhs, defs, depth + 1, budget),
                resolveRegExprsImpl(e->rhs, defs, depth + 1, budget),
                resolveRegExprsImpl(e->selElse, defs, depth + 1, budget));
        case Expr::Kind::Extract:
            return Expr::makeExtract(
                resolveRegExprsImpl(e->lhs, defs, depth + 1, budget),
                e->loBit, e->bits);
        case Expr::Kind::Concat:
            return remakeConcat(
                e, resolveRegExprsImpl(e->lhs, defs, depth + 1, budget),
                resolveRegExprsImpl(e->rhs, defs, depth + 1, budget));
        case Expr::Kind::ZeroExt:
            return Expr::makeZeroExt(
                resolveRegExprsImpl(e->lhs, defs, depth + 1, budget),
                e->bits);
        case Expr::Kind::SignExt:
            return Expr::makeSignExt(
                resolveRegExprsImpl(e->lhs, defs, depth + 1, budget),
                e->bits, signExtSourceWidth(e));
        case Expr::Kind::Flag:
            return Expr::makeFlag(static_cast<FlagOp>(e->auxOp),
                                  resolveRegExprsImpl(e->lhs, defs, depth + 1,
                                                      budget),
                                  resolveRegExprsImpl(e->rhs, defs, depth + 1,
                                                      budget));
        case Expr::Kind::Intrinsic: {
            std::vector<ExprPtr> args;
            args.reserve(e->args.size());
            for (const auto& arg : e->args)
                args.push_back(resolveRegExprsImpl(arg, defs, depth + 1,
                                                   budget));
            return Expr::makeIntrinsic(e->auxOp, std::move(args));
        }
        default:
            return e;
    }
}

}  // namespace

ExprPtr resolveRegExprs(const ExprPtr& e,
                        const std::unordered_map<uint32_t, ExprPtr>& defs,
                        int depth) {
    int budget = 4096;
    return resolveRegExprsImpl(e, defs, depth, budget);
}

namespace {

void collectReadsImpl(const ExprPtr& expr, std::unordered_set<uint32_t>& reads,
                      ExprPtrSet& visited) {
    if (!expr) return;
    switch (expr->kind) {
        case Expr::Kind::Reg:
            reads.insert(expr->reg);
            return;
        case Expr::Kind::Imm:
        case Expr::Kind::Ssa:
        case Expr::Kind::Opaque:
        case Expr::Kind::FImm:
            return;
        default:
            break;
    }
    if (!visited.insert(expr.get())) return;
    switch (expr->kind) {
        case Expr::Kind::Bin:
        case Expr::Kind::Concat:
        case Expr::Kind::Flag:
            collectReadsImpl(expr->lhs, reads, visited);
            collectReadsImpl(expr->rhs, reads, visited);
            break;
        case Expr::Kind::Un:
        case Expr::Kind::Load:
        case Expr::Kind::Extract:
        case Expr::Kind::ZeroExt:
        case Expr::Kind::SignExt:
            collectReadsImpl(expr->lhs, reads, visited);
            break;
        case Expr::Kind::Select:
        case Expr::Kind::Fma:
            collectReadsImpl(expr->lhs, reads, visited);
            collectReadsImpl(expr->rhs, reads, visited);
            collectReadsImpl(expr->selElse, reads, visited);
            break;
        case Expr::Kind::Intrinsic:
            for (const auto& arg : expr->args)
                collectReadsImpl(arg, reads, visited);
            break;
        default:
            break;
    }
}

}  // namespace

void collectReads(const ExprPtr& expr, std::unordered_set<uint32_t>& reads) {
    if (!expr) return;
    switch (expr->kind) {
        case Expr::Kind::Reg:
            reads.insert(expr->reg);
            return;
        case Expr::Kind::Imm:
        case Expr::Kind::Ssa:
        case Expr::Kind::Opaque:
        case Expr::Kind::FImm:
            return;
        default:
            break;
    }
    ExprPtrSet visited;
    collectReadsImpl(expr, reads, visited);
}

void collectStmtReads(const Stmt& stmt, std::unordered_set<uint32_t>& reads) {
    switch (stmt.kind) {
        case StmtKind::Assign:
            collectReads(stmt.value, reads);
            break;
        case StmtKind::Store:
            collectReads(stmt.addr, reads);
            collectReads(stmt.value, reads);
            collectReads(stmt.mask, reads);
            break;
        case StmtKind::Call:
            collectReads(stmt.callee, reads);
            collectReads(stmt.cond, reads);
            if (stmt.argCount >= 0) {
                const size_t count = std::min<size_t>(static_cast<size_t>(stmt.argCount), stmt.args.size());
                for (size_t i = 0; i < count; ++i) collectReads(stmt.args[i], reads);
            } else {
                for (const auto& arg : stmt.args) collectReads(arg, reads);
            }
            break;
        case StmtKind::Syscall:
            break;
    }
}

int a64LinuxSyscallArgCount(int64_t nr) {
    // Linux asm-generic syscall ABI arity (the number of x0..x5 input
    // registers the kernel syscall implementation reads). Numbers 244..259
    // are architecturally unused holes; -1 entries preserve the unknown /
    // conservative six-argument fallback. rseq (293) is appended manually:
    // (addr, len, flags, sig) = 4. Numbers 295..423 are reserved holes;
    // 424+ use the modern Linux common numbering shared with x86-64.
    static constexpr int8_t kArity[] = {
         2, 1, 3, 3, 5, 5, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2,
         2, 2, 3, 2, 1, 4, 6, 1, 3, 3, 1, 3, 2, 3, 3, 2,
         2, 4, 3, 3, 3, 5, 4, 2, 5, 2, 3, 2, 2, 2, 2, 4,
         3, 1, 1, 1, 2, 3, 5, 3, 4, 1, 0, 2, 4, 3, 3, 3,
         3, 3, 3, 4, 4, 4, 4, 4, 6, 5, 4, 4, 6, 4, 4, 4,
         2, 0, 1, 1, 4, 2, 4, 2, 4, 1, 2, 2, 1, 1, 1, 5,
         1, 1, 6, 2, 3, 2, 2, 3, 4, 3, 2, 3, 2, 1, 4, 1,
         2, 2, 2, 4, 3, 4, 2, 3, 1, 2, 3, 3, 0, 1, 1, 2,
         0, 2, 2, 3, 2, 2, 4, 4, 2, 4, 3, 0, 3, 2, 4, 2,
         1, 2, 1, 3, 3, 3, 3, 1, 1, 1, 2, 1, 1, 0, 2, 2,
         1, 2, 2, 2, 2, 2, 1, 5, 3, 2, 2, 1, 0, 0, 0, 0,
         0, 0, 0, 1, 4, 1, 5, 5, 2, 3, 2, 3, 5, 4, 3, 4,
         4, 3, 3, 3, 3, 1, 3, 4, 3, 2, 3, 3, 3, 3, 6, 6,
         5, 5, 2, 3, 3, 3, 1, 2, 5, 5, 4, 5, 5, 3, 6, 4,
         2, 1, 3, 3, 2, 2, 1, 0, 3, 3, 5, 6, 5, 3, 4, 6,
         4, 5, 4, 5,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1, 4, 4, 2, 5, 5, 3, 2, 1, 2, 4, 6, 6,
         5, 3, 3, 4, 5, 3, 3, 2, 3, 5, 1, 2, 3, 6, 6, 6,
         4, 2, 1, 5, 6, 4
    };
    if (nr == 294) return 5;  // kexec_file_load
    if (nr >= 424) {
        // New syscall numbers are assigned once in the common Linux range
        // and shared by asm-generic architectures (AArch64/RISC-V) with
        // x86-64. The prototypes — and therefore input-register counts —
        // are the same; only the register names differ.
        return x64LinuxSyscallArgCount(nr);
    }
    if (nr < 0 || static_cast<uint64_t>(nr) >= sizeof(kArity)) return -1;
    return kArity[nr];
}

int rv64LinuxSyscallArgCount(int64_t nr) {
    if (nr == 259) return 3;  // riscv_flush_icache(start, end, flags)
    return a64LinuxSyscallArgCount(nr);
}

int x64LinuxSyscallArgCount(int64_t nr) {
    // Linux x86-64 syscall ABI arity. Numbers 0..335 are the contiguous
    // classic table; 336..423 are architecture-reserved holes (-1); 424+
    // are the modern common Linux syscall numbers. As with AArch64, -1 is
    // an exact "unknown" result and never a license to guess from liveness.
    static constexpr int8_t kArity[] = {
         3, 3, 3, 1, 2, 2, 2, 3, 3, 6, 3, 2, 1, 4, 4, 0,
         3, 4, 4, 3, 3, 2, 1, 5, 0, 5, 3, 3, 3, 3, 3, 3,
         1, 2, 0, 2, 2, 1, 3, 0, 4, 3, 3, 3, 6, 6, 3, 3,
         2, 3, 2, 3, 3, 4, 5, 5, 5, 0, 0, 3, 1, 4, 2, 1,
         3, 3, 4, 1, 2, 4, 5, 3, 3, 2, 1, 1, 2, 2, 3, 2,
         1, 1, 2, 2, 1, 2, 2, 1, 2, 3, 2, 2, 3, 3, 3, 1,
         2, 2, 2, 1, 1, 4, 0, 3, 0, 1, 1, 0, 0, 2, 0, 0,
         0, 2, 2, 2, 2, 3, 3, 3, 3, 1, 1, 1, 1, 2, 2, 2,
         4, 3, 2, 2, 2, 3, 1, 1, 2, 2, 2, 3, 2, 3, 2, 2,
         3, 1, 1, 1, 2, 2, 2, 1, 0, 0, 3, 2, 1, 5, 2, 1,
         2, 1, 0, 1, 2, 5, 2, 2, 1, 4, 2, 2, 1, 3, 2, 3,
         2, 1, 5, 4, 3, 5, 5, 5, 3, 3, 0, 3, 5, 5, 5, 4,
         4, 4, 3, 3, 3, 2, 2, 2, 2, 1, 6, 3, 3, 1, 2, 1,
         5, 3, 3, 1, 3, 1, 4, 4, 5, 3, 1, 0, 4, 4, 3, 4,
         2, 1, 1, 2, 2, 2, 4, 1, 4, 4, 3, 2, 5, 6, 3, 5,
         4, 1, 5, 5, 2, 3, 4, 5, 5, 4, 5, 3, 2, 0, 3, 2,
         4, 4, 3, 4, 5, 3, 4, 3, 4, 5, 3, 4, 3, 3, 6, 5,
         1, 2, 3, 6, 4, 4, 4, 6, 4, 6, 3, 2, 1, 4, 4, 2,
         4, 4, 2, 1, 3, 2, 1, 4, 4, 4, 5, 5, 2, 5, 4, 5,
         3, 2, 1, 4, 2, 3, 6, 6, 5, 3, 3, 4, 5, 3, 3, 2,
         5, 3, 5, 1, 3, 3, 6, 6, 6, 4, 2, 1, 5, 6, 4, 0,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1, 4, 2, 6, 4, 3, 5, 2, 5,
         3, 3, 2, 2, 3, 4, 3, 4, 5, 6, 5, 4, 3, 4, 2, 1,
         2, 5, 4, 4, 4, 3, 4, 6, 4, 4, 4, 4, 4, 3, 3, 6,
         6, 5, 4, 5, 5, 5, 4
    };
    if (nr < 0 || static_cast<uint64_t>(nr) >= sizeof(kArity)) return -1;
    return kArity[nr];
}

bool syscallHasAbiEffects(uint32_t syscallNum, const ArchInfo& arch) {
    const bool isRv = arch.id == ArchId::RV32 || arch.id == ArchId::RV64;
    if (isRv && syscallNum == kScRvEcall) return true;
    if (arch.id == ArchId::X64 && syscallNum == kScX64Syscall) return true;
    if (arch.id == ArchId::AARCH64 && syscallNum == kScA64Syscall) return true;
    return false;
}

void collectSyscallReads(uint32_t syscallNum,
                         std::unordered_set<uint32_t>& reads,
                         const ArchInfo& arch,
                         int argCount) {
    const bool isRv = arch.id == ArchId::RV32 || arch.id == ArchId::RV64;
    if (isRv && syscallNum == kScRvEbreak) {
        // ebreak is a synchronous trap, not a kernel ABI boundary. It has
        // no argument or result registers; control-flow termination is on
        // the lifted terminator rather than in this statement marker.
        return;
    }
    if (isRv && syscallNum == kScRvEcall) {
        // Linux RISC-V: a7=nr, a0..a5=args, result a0. a6 is part of the
        // ordinary function-call ABI but is NOT a syscall input register.
        // A proven nr-specific arity narrows only the a0..a5 prefix.
        reads.insert(rv::A7);
        const int count = argCount >= 0 && argCount < 6 ? argCount : 6;
        for (int i = 0; i < count; ++i)
            reads.insert(rv::A0 + static_cast<uint32_t>(i));
        return;
    }
    if (arch.id == ArchId::X64 && syscallNum == kScX64Syscall) {
        // x64 Linux: rax=nr, rdi/rsi/rdx/r10/r8/r9=args. Register ids are
        // the fixed IR numbering used by x64_lift.cpp (rax=1, rdx=3,
        // rsi=7, rdi=8, r8=9, r9=10, r10=11). A proven nr-specific arity
        // narrows only the argument prefix; rax is always the nr input.
        static constexpr uint32_t kRegs[] = {1u, 8u, 7u, 3u, 11u, 9u, 10u};
        reads.insert(kRegs[0]);
        const int count = argCount >= 0 && argCount < 6 ? argCount : 6;
        for (int i = 0; i < count; ++i) reads.insert(kRegs[i + 1]);
        return;
    }
    if (arch.id == ArchId::AARCH64 && syscallNum == kScA64Syscall) {
        // AArch64 Linux: x8=nr, x0..x5=args. x0..x5 are ids 1..6, x8 id 9.
        // A proven syscall-number-specific arity narrows the input reads;
        // x0 is still defined as the result independently through defs.
        reads.insert(9);
        const int count = argCount >= 0 && argCount < 6 ? argCount : 6;
        for (int i = 0; i < count; ++i) reads.insert(static_cast<uint32_t>(i + 1));
        return;
    }
}

void collectSyscallDefs(uint32_t syscallNum,
                        std::unordered_set<uint32_t>& defs,
                        const ArchInfo& arch) {
    const bool isRv = arch.id == ArchId::RV32 || arch.id == ArchId::RV64;
    if (isRv && syscallNum == kScRvEbreak) return;
    if (isRv && syscallNum == kScRvEcall) {
        // Linux restores every user register except the a0 result. Unlike
        // a normal function call, the caller-saved argument/scratch file is
        // preserved across the kernel boundary.
        defs.insert(rv::A0);
        return;
    }
    if (arch.id == ArchId::X64 && syscallNum == kScX64Syscall) {
        // rax=result; the SYSCALL instruction itself destroys rcx/r11.
        for (uint32_t r : {1u, 2u, 12u}) defs.insert(r);
        return;
    }
    if (arch.id == ArchId::AARCH64 && syscallNum == kScA64Syscall) {
        // Linux restores every user register except the x0 result.
        defs.insert(1);
        return;
    }
}

void collectStmtReadsAll(const Stmt& stmt, std::unordered_set<uint32_t>& reads,
                         const ArchInfo& arch) {
    collectStmtReads(stmt, reads);
    const CallingConv& conv = arch.conv;
    switch (stmt.kind) {
        case StmtKind::Syscall:
            collectSyscallReads(stmt.syscallNum, reads, arch,
                                stmt.syscallArgCount);
            break;
        case StmtKind::Call: {
            // Slots the args vector does not cover — argCount tail slots
            // and null arg exprs — still read their ABI register.
            const int count = stmt.argCount >= 0
                ? std::min(stmt.argCount, static_cast<int>(conv.intArgRegs.size()))
                : static_cast<int>(stmt.args.size());
            for (int j = 0; j < count; ++j) {
                if (j >= static_cast<int>(stmt.args.size()) || !stmt.args[j])
                    reads.insert(conv.intArgRegAt(j));
            }
            // FP argument slots fa0..fa{fpArgCount-1} are implicit reads too.
            const int fcount = stmt.fpArgCount >= 0
                ? std::min(stmt.fpArgCount, static_cast<int>(conv.fpArgRegs.size()))
                : 0;
            for (int j = 0; j < fcount; ++j)
                reads.insert(conv.fpArgRegAt(j));
            break;
        }
        default:
            break;
    }
}

void collectStmtDefs(const Stmt& stmt, std::unordered_set<uint32_t>& defs,
                     const ArchInfo& arch) {
    const CallingConv& conv = arch.conv;
    switch (stmt.kind) {
        case StmtKind::Assign:
            if (stmt.dst != conv.zeroReg) defs.insert(stmt.dst);
            break;
        case StmtKind::Call:
            for (const RegisterInfo& e : arch.regs.entries)
                if (conv.isCallerSaved(e.id)) defs.insert(e.id);
            break;
        case StmtKind::Syscall:
            collectSyscallDefs(stmt.syscallNum, defs, arch);
            break;
        case StmtKind::Store:
            break;
    }
}

void collectTermReadsAll(const Terminator& term, std::unordered_set<uint32_t>& reads,
                         bool condJumpLeavesFunction, const ArchInfo& arch) {
    const CallingConv& conv = arch.conv;
    collectReads(term.cond, reads);
    collectReads(term.targetExpr, reads);
    collectReads(term.retVal, reads);
    collectReads(term.switchIndex, reads);
    for (const auto& a : term.tailArgs) collectReads(a, reads);
    if (term.kind == TermKind::Return && !term.retVal && !term.trap) {
        // Integer returns read retReg; FP returns read fpRetReg. Report
        // both — callers stay conservative without callee info. Traps are
        // structural exits but have no normal result-register read.
        reads.insert(conv.retReg);
        reads.insert(conv.fpRetReg);
    } else if (term.kind == TermKind::TailCall) {
        if (term.tailArgs.empty()) {
            const int count = term.argCount >= 0
                ? std::min(term.argCount, static_cast<int>(conv.intArgRegs.size()))
                : static_cast<int>(conv.intArgRegs.size());
            for (int j = 0; j < count; ++j)
                reads.insert(conv.intArgRegAt(j));
        }
        // FP arguments arrive in fa0..fa{fpArgCount-1} regardless of whether
        // the integer args were folded into tailArgs expressions.
        const int fcount = term.fpArgCount >= 0
            ? std::min(term.fpArgCount, static_cast<int>(conv.fpArgRegs.size()))
            : 0;
        for (int j = 0; j < fcount; ++j)
            reads.insert(conv.fpArgRegAt(j));
    } else if (term.kind == TermKind::CondJump && condJumpLeavesFunction) {
        const int count = term.argCount >= 0
            ? std::min(term.argCount, static_cast<int>(conv.intArgRegs.size()))
            : static_cast<int>(conv.intArgRegs.size());
        for (int j = 0; j < count; ++j)
            reads.insert(conv.intArgRegAt(j));
        const int fcount = term.fpArgCount >= 0
            ? std::min(term.fpArgCount, static_cast<int>(conv.fpArgRegs.size()))
            : 0;
        for (int j = 0; j < fcount; ++j)
            reads.insert(conv.fpArgRegAt(j));
    }
}

namespace {

void collectExprImmsImpl(const ExprPtr& expr, std::unordered_set<Addr>& imms,
                         ExprPtrSet& visited) {
    if (!expr) return;
    switch (expr->kind) {
        case Expr::Kind::Imm:
            imms.insert(static_cast<Addr>(static_cast<uint32_t>(expr->imm)));
            return;
        case Expr::Kind::Reg:
        case Expr::Kind::Ssa:
        case Expr::Kind::Opaque:
        case Expr::Kind::FImm:
            return;
        default:
            break;
    }
    if (!visited.insert(expr.get())) return;
    switch (expr->kind) {
        case Expr::Kind::Bin:
        case Expr::Kind::Concat:
        case Expr::Kind::Flag:
            collectExprImmsImpl(expr->lhs, imms, visited);
            collectExprImmsImpl(expr->rhs, imms, visited);
            break;
        case Expr::Kind::Un:
            // CsrRead/CsrAddr carry Imm(csr number) — a CSR index is not a
            // data address and must not leak into --xrefs imm collection.
            if (expr->unOp == UnOp::CsrRead || expr->unOp == UnOp::CsrAddr)
                return;
            collectExprImmsImpl(expr->lhs, imms, visited);
            break;
        case Expr::Kind::Load:
        case Expr::Kind::Extract:
        case Expr::Kind::ZeroExt:
        case Expr::Kind::SignExt:
            collectExprImmsImpl(expr->lhs, imms, visited);
            break;
        case Expr::Kind::Select:
        case Expr::Kind::Fma:
            collectExprImmsImpl(expr->lhs, imms, visited);
            collectExprImmsImpl(expr->rhs, imms, visited);
            collectExprImmsImpl(expr->selElse, imms, visited);
            break;
        case Expr::Kind::Intrinsic:
            for (const auto& arg : expr->args)
                collectExprImmsImpl(arg, imms, visited);
            break;
        default:
            break;
    }
}

}  // namespace

void collectExprImms(const ExprPtr& expr, std::unordered_set<Addr>& imms) {
    if (!expr) return;
    switch (expr->kind) {
        case Expr::Kind::Imm:
            imms.insert(static_cast<Addr>(static_cast<uint32_t>(expr->imm)));
            return;
        case Expr::Kind::Reg:
        case Expr::Kind::Ssa:
        case Expr::Kind::Opaque:
        case Expr::Kind::FImm:
            return;
        default:
            break;
    }
    ExprPtrSet visited;
    collectExprImmsImpl(expr, imms, visited);
}

void collectStmtImms(const Stmt& stmt, std::unordered_set<Addr>& imms) {
    switch (stmt.kind) {
        case StmtKind::Assign:
            collectExprImms(stmt.value, imms);
            break;
        case StmtKind::Store:
            collectExprImms(stmt.addr, imms);
            collectExprImms(stmt.value, imms);
            collectExprImms(stmt.mask, imms);
            break;
        case StmtKind::Call:
            collectExprImms(stmt.callee, imms);
            collectExprImms(stmt.cond, imms);
            for (const auto& arg : stmt.args) collectExprImms(arg, imms);
            break;
        case StmtKind::Syscall:
            break;
    }
}

void collectTermImms(const Terminator& term, std::unordered_set<Addr>& imms) {
    collectExprImms(term.cond, imms);
    collectExprImms(term.targetExpr, imms);
    collectExprImms(term.retVal, imms);
    collectExprImms(term.switchIndex, imms);
    for (const auto& arg : term.tailArgs) collectExprImms(arg, imms);
}

void collectFunctionImms(const Function& fn, std::unordered_set<Addr>& imms) {
    for (const auto& block : fn.blocks) {
        for (const auto& stmt : block.stmts) collectStmtImms(stmt, imms);
        collectTermImms(block.term, imms);
    }
}

const char* binOpSymbol(BinOp op) {
    switch (op) {
        case BinOp::Add: return "+";
        case BinOp::Sub: return "-";
        case BinOp::Mul: return "*";
        case BinOp::MulH: return "*";
        case BinOp::MulHSU: return "*";
        case BinOp::MulHU: return "*";
        case BinOp::Div: return "/";
        case BinOp::DivU: return "/";
        case BinOp::Rem: return "%";
        case BinOp::RemU: return "%";
        case BinOp::And: return "&";
        case BinOp::Or: return "|";
        case BinOp::Xor: return "^";
        case BinOp::Shl: return "<<";
        case BinOp::Shr: return ">>";
        case BinOp::Sar: return ">>";
        case BinOp::Eq: return "==";
        case BinOp::Ne: return "!=";
        case BinOp::Lt: return "<";
        case BinOp::Le: return "<=";
        case BinOp::Gt: return ">";
        case BinOp::Ge: return ">=";
        case BinOp::LtU: return "<";
        case BinOp::LeU: return "<=";
        case BinOp::GtU: return ">";
        case BinOp::GeU: return ">=";
        case BinOp::Clmul: return "clmul";
        case BinOp::ClmulH: return "clmulh";
        case BinOp::ClmulR: return "clmulr";
        case BinOp::FAddS: case BinOp::FAddD: return "+";
        case BinOp::FSubS: case BinOp::FSubD: return "-";
        case BinOp::FMulS: case BinOp::FMulD: return "*";
        case BinOp::FDivS: case BinOp::FDivD: return "/";
        case BinOp::FMinS: case BinOp::FMinD: return "min";
        case BinOp::FMaxS: case BinOp::FMaxD: return "max";
        case BinOp::FSGnjS: case BinOp::FSGnjD: return "sgnj";
        case BinOp::FSGnjnS: case BinOp::FSGnjnD: return "sgnjn";
        case BinOp::FSGnjxS: case BinOp::FSGnjxD: return "sgnjx";
        case BinOp::FEqS: case BinOp::FEqD: return "==";
        case BinOp::FLtS: case BinOp::FLtD: return "<";
        case BinOp::FLeS: case BinOp::FLeD: return "<=";
    }
    return "?";
}

const char* flagOpName(FlagOp op) {
    switch (op) {
        case FlagOp::CarryAdd: return "carry_add";
        case FlagOp::CarrySub: return "carry_sub";
        case FlagOp::OverflowAdd: return "overflow_add";
        case FlagOp::OverflowSub: return "overflow_sub";
    }
    return "?";
}

bool isComparison(BinOp op) {
    switch (op) {
        case BinOp::Eq:
        case BinOp::Ne:
        case BinOp::Lt:
        case BinOp::Le:
        case BinOp::Gt:
        case BinOp::Ge:
        case BinOp::LtU:
        case BinOp::LeU:
        case BinOp::GtU:
        case BinOp::GeU:
            return true;
        default:
            return false;
    }
}

bool isUnsignedComparison(BinOp op) {
    switch (op) {
        case BinOp::LtU:
        case BinOp::LeU:
        case BinOp::GtU:
        case BinOp::GeU:
            return true;
        default:
            return false;
    }
}

std::string regName(uint32_t reg, const ArchInfo& arch) {
    // Architectural registers print their ABI name from the descriptor
    // (RV32: x0..t6 then f0..f31 with psABI spellings).
    if (const RegisterInfo* info = arch.regs.find(reg)) return info->name;
    // Frame-slot pseudo-registers (see recoverFrame): 0x100 + byte depth.
    if (reg >= 0x100 && reg <= 0x100 + 1024) return "local_" + std::to_string(reg - 0x100);
    // CSE temporaries (see eliminateCommonSubexprs): 0x1000 + index.
    if (reg >= 0x1000 && reg < 0x1000 + 256) return "tmp_" + std::to_string(reg - 0x1000);
    // SSA-version-split pseudo-registers (see splitRegVersions):
    // 0x2000 + (seq << 6) + orig reg, printed as "<arch>_<seq>".
    if (reg >= 0x2000) {
        const uint32_t d = reg - 0x2000;
        return regName(d & 63, arch) + "_" + std::to_string(d >> 6);
    }
    // x64 wide-vector lane pseudo-registers (see x64_interp.hpp): ymm bits
    // [255:128] at 0x620+N, zmm bits [383:256] at 0x640+N, [511:384] at
    // 0x660+N. These are genuine input lanes when vector arguments arrive
    // in ymm/zmm form — they need real C identifiers, not tmpN fallbacks.
    if (arch.id == ArchId::X64) {
        if (reg >= 0x688 && reg < 0x698)
            return "xmm" + std::to_string(reg - 0x688 + 16);
        if (reg >= 0x620 && reg < 0x640)
            return "ymm" + std::to_string(reg - 0x620) + "_hi";
        if (reg >= 0x640 && reg < 0x660)
            return "zmm" + std::to_string(reg - 0x640) + "_hi2";
        if (reg >= 0x660 && reg < 0x680)
            return "zmm" + std::to_string(reg - 0x660) + "_hi3";
    }
    return "tmp" + std::to_string(reg);
}

std::string csrName(uint32_t csr) {
    static const std::pair<uint32_t, const char*> kNames[] = {
        {0x001, "fflags"}, {0x002, "frm"}, {0x003, "fcsr"},
        {0x100, "sstatus"}, {0x104, "sie"}, {0x105, "stvec"},
        {0x106, "scounteren"}, {0x140, "sscratch"}, {0x141, "sepc"},
        {0x142, "scause"}, {0x143, "stval"}, {0x144, "sip"},
        {0x180, "satp"},
        {0x300, "mstatus"}, {0x301, "misa"}, {0x302, "medeleg"},
        {0x303, "mideleg"}, {0x304, "mie"}, {0x305, "mtvec"},
        {0x306, "mcounteren"}, {0x340, "mscratch"},
        {0x341, "mepc"}, {0x342, "mcause"}, {0x343, "mtval"},
        {0x344, "mip"},
        {0xc00, "cycle"}, {0xc01, "time"}, {0xc02, "instret"},
        {0xc80, "cycleh"}, {0xc81, "timeh"}, {0xc82, "instreth"},
        {0xf11, "mvendorid"}, {0xf12, "marchid"}, {0xf13, "mimpid"},
        {0xf14, "mhartid"}, {0xf15, "mconfigptr"},
        // AArch64 user-visible system-register state (virtual indices;
        // see ir.hpp). These use the same volatile-state emission channel
        // as RV32 CSRs so reads/writes survive optimization and remain
        // shared across functions.
        {kCsrA64TpidrEl0, "tpidr_el0"},
        {kCsrA64Tpidr2El0, "tpidr2_el0"},
        {kCsrA64Fpcr, "fpcr"}, {kCsrA64Fpsr, "fpsr"},
        {kCsrA64DczidEl0, "dczid_el0"}, {kCsrA64CtrEl0, "ctr_el0"},
        {kCsrA64MidrEl1, "midr_el1"}, {kCsrA64GcsprEl0, "gcspr_el0"},
    };
    for (const auto& [num, name] : kNames)
        if (num == csr) return name;
    char buf[16];
    std::snprintf(buf, sizeof buf, "csr_0x%03x", csr & 0xfffu);
    return buf;
}

bool isCallerSaved(uint32_t reg, const ArchInfo& arch) {
    return arch.conv.isCallerSaved(reg);
}

bool isCalleeSaved(uint32_t reg, const ArchInfo& arch) {
    return arch.conv.isCalleeSaved(reg);
}

bool isArgReg(uint32_t reg, const ArchInfo& arch) {
    return arch.conv.isArgReg(reg);
}

bool argRegIndex(uint32_t reg, int& index, const ArchInfo& arch) {
    return arch.conv.argRegIndex(reg, index);
}

Stmt Stmt::makeAssign(uint32_t dst, ExprPtr value) {
    Stmt s;
    s.kind = StmtKind::Assign;
    s.dst = dst;
    s.value = std::move(value);
    return s;
}

Stmt Stmt::makeStore(ExprPtr addr, ExprPtr value, uint32_t width,
                     uint32_t fpSize) {
    Stmt s;
    s.kind = StmtKind::Store;
    s.addr = std::move(addr);
    s.value = std::move(value);
    s.width = width;
    s.fpSize = fpSize;
    return s;
}

Stmt Stmt::makeAtomicStore(ExprPtr addr, ExprPtr value, AtomicOp op,
                           uint32_t width) {
    Stmt s;
    s.kind = StmtKind::Store;
    s.addr = std::move(addr);
    s.value = std::move(value);
    s.width = width;
    s.atomic = true;
    s.atomicOp = op;
    return s;
}

Stmt Stmt::makeMaskedStore(ExprPtr addr, ExprPtr value, uint32_t width,
                           ExprPtr mask, uint32_t maskElemBytes) {
    Stmt s;
    s.kind = StmtKind::Store;
    s.addr = std::move(addr);
    s.value = std::move(value);
    s.width = width;
    s.mask = std::move(mask);
    s.maskElemBytes = maskElemBytes;
    return s;
}

Stmt Stmt::makeCall(ExprPtr callee, std::vector<ExprPtr> args) {
    Stmt s;
    s.kind = StmtKind::Call;
    s.callee = std::move(callee);
    s.args = std::move(args);
    return s;
}

Stmt Stmt::makeSyscall(uint32_t number) {
    Stmt s;
    s.kind = StmtKind::Syscall;
    s.syscallNum = number;
    return s;
}

}  // namespace dc
