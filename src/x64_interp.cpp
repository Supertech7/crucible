// x86-64 (x64) execution engine — see include/dc/x64_interp.hpp for the
// architecture choice (fetch -> x64Backend().decode -> liftDecoded ->
// interpret) and the supported/unsupported surface.
//
// The evaluator consumes ONLY the IR the lifter emits for a single
// instruction (no CFG, no passes, no SSA): Assign/Store stmts, an
// optional Call (implicit stack push of the return address + jump),
// Syscall markers, and the Fall/Jump/CondJump/IndirectJump/Return
// terminator. Register values are X64Emu::Bits — little-endian 64-bit
// words with an explicit width — because xmm/ymm/zmm state is modeled
// as 128-bit chunks concatenated up to 512 bits.

#include "dc/x64_interp.hpp"

#include "dc/arch_backend.hpp"
#include "dc/ir.hpp"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <limits>

#if defined(_MSC_VER)
#include <intrin.h>
#endif

namespace dc {
namespace {

using Bits = X64Emu::Bits;
constexpr uint32_t kMaxBits = 512;   // widest modeled value: zmm
constexpr int kWords = 8;            // 8 * 64 = 512

// ---------------------------------------------------------------------------
// Bit-vector helpers (all results masked to their nbits)
// ---------------------------------------------------------------------------

void maskVal(Bits& v) {
    if (v.nbits > kMaxBits) v.nbits = kMaxBits;
    const uint32_t nw = (v.nbits + 63) / 64;
    for (int i = static_cast<int>(nw); i < kWords; ++i) v.w[i] = 0;
    const uint32_t rem = v.nbits & 63;
    if (rem != 0 && nw > 0)
        v.w[nw - 1] &= (uint64_t{1} << rem) - 1;
}

Bits bitsOf(uint64_t v, uint32_t nbits) {
    Bits b;
    b.w[0] = v;
    b.nbits = nbits;
    maskVal(b);
    return b;
}

bool bitsIsZero(const Bits& v) {
    for (uint64_t x : v.w)
        if (x != 0) return false;
    return true;
}

uint64_t bitsLow64(const Bits& v) { return v.w[0]; }

// Bits [lo, lo+width) of src; out-of-range high bits read as zero.
Bits bitsExtract(const Bits& src, uint32_t lo, uint32_t width) {
    Bits r;
    r.nbits = width > kMaxBits ? kMaxBits : width;
    for (int j = 0; j < kWords; ++j) {
        const uint64_t bitpos = static_cast<uint64_t>(lo) +
                                static_cast<uint64_t>(j) * 64;
        if (bitpos >= kMaxBits) break;
        const uint32_t wi = static_cast<uint32_t>(bitpos / 64);
        const uint32_t sh = static_cast<uint32_t>(bitpos % 64);
        uint64_t val = src.w[wi] >> sh;
        if (sh != 0 && wi + 1 < kWords)
            val |= src.w[wi + 1] << (64 - sh);
        r.w[j] = val;
    }
    maskVal(r);
    return r;
}

// out = hi:lo (hi occupies the high bits). Fails when the joined width
// exceeds 512 bits.
bool bitsConcat(const Bits& hi, const Bits& lo, Bits& out) {
    const uint64_t n = static_cast<uint64_t>(hi.nbits) + lo.nbits;
    if (n == 0 || n > kMaxBits) return false;
    out = lo;
    out.nbits = static_cast<uint32_t>(n);
    // tmp = hi << lo.nbits (within the 512-bit container)
    const uint32_t sh = lo.nbits;
    const uint32_t ws = sh / 64;
    const uint32_t bs = sh % 64;
    uint64_t tmp[kWords] = {};
    for (int i = 0; i < kWords; ++i) {
        const int src = i - static_cast<int>(ws);
        if (src < 0) continue;
        uint64_t v = hi.w[src] << bs;
        if (bs != 0 && src - 1 >= 0)
            v |= hi.w[src - 1] >> (64 - bs);
        tmp[i] = v;
    }
    for (int i = 0; i < kWords; ++i) out.w[i] |= tmp[i];
    maskVal(out);
    return true;
}

Bits bitsZext(const Bits& v, uint32_t toBits) {
    Bits r = v;
    r.nbits = toBits > kMaxBits ? kMaxBits : toBits;
    maskVal(r);   // high words are already zero
    return r;
}

// Sign-extend from v.nbits to toBits (toBits > v.nbits).
Bits bitsSext(const Bits& v, uint32_t toBits) {
    Bits r = bitsZext(v, toBits);
    if (v.nbits == 0 || v.nbits >= toBits) return r;
    const uint32_t sb = v.nbits - 1;
    if ((v.w[sb / 64] >> (sb % 64)) & 1) {
        for (uint32_t p = v.nbits; p < r.nbits; ++p)
            r.w[p / 64] |= uint64_t{1} << (p % 64);
    }
    return r;
}

// Logical shift helpers on the v.nbits domain.
void bitsShl(Bits& v, uint64_t count) {
    if (count >= kMaxBits) {
        for (auto& x : v.w) x = 0;
        return;
    }
    const uint32_t ws = static_cast<uint32_t>(count / 64);
    const uint32_t bs = static_cast<uint32_t>(count % 64);
    uint64_t t[kWords] = {};
    for (int i = 0; i < kWords; ++i) {
        const int src = i - static_cast<int>(ws);
        if (src < 0) continue;
        uint64_t x = v.w[src] << bs;
        if (bs != 0 && src - 1 >= 0)
            x |= v.w[src - 1] >> (64 - bs);
        t[i] = x;
    }
    for (int i = 0; i < kWords; ++i) v.w[i] = t[i];
    maskVal(v);
}

void bitsShr(Bits& v, uint64_t count) {
    if (count >= kMaxBits) {
        for (auto& x : v.w) x = 0;
        return;
    }
    const uint32_t ws = static_cast<uint32_t>(count / 64);
    const uint32_t bs = static_cast<uint32_t>(count % 64);
    uint64_t t[kWords] = {};
    for (int i = 0; i < kWords; ++i) {
        const int src = i + static_cast<int>(ws);
        if (src >= kWords) continue;
        uint64_t x = v.w[src] >> bs;
        if (bs != 0 && src + 1 < kWords)
            x |= v.w[src + 1] << (64 - bs);
        t[i] = x;
    }
    for (int i = 0; i < kWords; ++i) v.w[i] = t[i];
    maskVal(v);
}

void bitsSar(Bits& v, uint64_t count) {
    if (v.nbits == 0) return;
    const bool sign =
        ((v.w[(v.nbits - 1) / 64] >> ((v.nbits - 1) % 64)) & 1) != 0;
    if (count >= v.nbits) {
        for (int i = 0; i < kWords; ++i)
            v.w[i] = sign ? ~uint64_t{0} : 0;
        maskVal(v);
        return;
    }
    bitsShr(v, count);
    if (sign) {
        // Fill bits [nbits-count, nbits) with ones.
        const uint64_t first = v.nbits - count;
        for (uint64_t p = first; p < v.nbits; ++p)
            v.w[p / 64] |= uint64_t{1} << (p % 64);
    }
    maskVal(v);
}

Bits bitsAddSub(const Bits& a, const Bits& b, uint32_t resN, bool sub) {
    Bits r;
    r.nbits = resN;
    const int nw = static_cast<int>((resN + 63) / 64);
    uint64_t carry = 0;
    for (int i = 0; i < nw && i < kWords; ++i) {
        const uint64_t av = a.w[i];
        const uint64_t bv = b.w[i];
        if (!sub) {
            const uint64_t t = av + bv;
            const uint64_t c1 = t < av;
            const uint64_t s = t + carry;
            const uint64_t c2 = s < t;
            carry = c1 | c2;
            r.w[i] = s;
        } else {
            const uint64_t d = av - bv;
            const uint64_t b1 = av < bv;
            const uint64_t d2 = d - carry;
            const uint64_t b2 = d < carry;
            carry = b1 | b2;
            r.w[i] = d2;
        }
    }
    maskVal(r);
    return r;
}

Bits bitsNeg(const Bits& v, uint32_t resN) {
    Bits zero;
    zero.nbits = resN;
    return bitsAddSub(zero, v, resN, true);
}

// Unsigned comparison of a,b restricted to n bits: -1/0/+1.
int cmpBitsU(const Bits& a, const Bits& b, uint32_t n) {
    if (n <= 64) {
        const uint64_t m = n >= 64 ? ~uint64_t{0}
                                   : ((uint64_t{1} << n) - 1);
        const uint64_t ua = a.w[0] & m;
        const uint64_t ub = b.w[0] & m;
        return ua < ub ? -1 : (ua > ub ? 1 : 0);
    }
    const int nw = static_cast<int>((n + 63) / 64);
    const uint32_t topRem = n & 63;
    for (int i = nw - 1; i >= 0; --i) {
        uint64_t wa = a.w[i], wb = b.w[i];
        if (i == nw - 1 && topRem != 0) {
            const uint64_t m = (uint64_t{1} << topRem) - 1;
            wa &= m;
            wb &= m;
        }
        if (wa != wb) return wa < wb ? -1 : 1;
    }
    return 0;
}

// Signed comparison of a,b restricted to n bits: -1/0/+1.
int cmpBitsS(const Bits& a, const Bits& b, uint32_t n) {
    if (n <= 64) {
        const uint64_t m = n >= 64 ? ~uint64_t{0}
                                   : ((uint64_t{1} << n) - 1);
        const uint64_t sb = n >= 64 ? (uint64_t{1} << 63)
                                    : (uint64_t{1} << (n - 1));
        const uint64_t ua = a.w[0] & m;
        const uint64_t ub = b.w[0] & m;
        const int64_t sa = static_cast<int64_t>((ua ^ sb) - sb);
        const int64_t sbv = static_cast<int64_t>((ub ^ sb) - sb);
        return sa < sbv ? -1 : (sa > sbv ? 1 : 0);
    }
    // Wide: flip the sign bit (n-1) of both, then unsigned-compare.
    Bits fa = bitsExtract(a, 0, n);
    Bits fb = bitsExtract(b, 0, n);
    const uint32_t sb = n - 1;
    fa.w[sb / 64] ^= uint64_t{1} << (sb % 64);
    fb.w[sb / 64] ^= uint64_t{1} << (sb % 64);
    return cmpBitsU(fa, fb, n);
}

// Count leading/trailing zeros and population count within v.nbits.
uint64_t clzBits(const Bits& v) {
    const uint32_t n = v.nbits;
    if (n == 0) return 0;
    for (uint32_t p = n; p-- > 0;) {
        if ((v.w[p / 64] >> (p % 64)) & 1) return n - 1 - p;
    }
    return n;
}
uint64_t ctzBits(const Bits& v) {
    const uint32_t n = v.nbits;
    if (n == 0) return 0;
    for (uint32_t p = 0; p < n; ++p) {
        if ((v.w[p / 64] >> (p % 64)) & 1) return p;
    }
    return n;
}
uint64_t popcBits(const Bits& v) {
    uint64_t c = 0;
    const uint32_t n = v.nbits;
    for (uint32_t p = 0; p < n; ++p)
        c += (v.w[p / 64] >> (p % 64)) & 1;
    return c;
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

uint64_t mulhiUU(uint64_t a, uint64_t b) {
    uint64_t hi, lo;
    mul64x64(a, b, hi, lo);
    return hi;
}
uint64_t mulhiSU(int64_t a, uint64_t b) {
    const uint64_t ua = static_cast<uint64_t>(a);
    uint64_t hi = mulhiUU(ua, b);
    if (a < 0) hi -= b;   // sext(a) = zext(a) - 2^64
    return hi;
}
uint64_t mulhiSS(int64_t a, int64_t b) {
    const uint64_t ua = static_cast<uint64_t>(a);
    const uint64_t ub = static_cast<uint64_t>(b);
    uint64_t hi = mulhiUU(ua, ub);
    if (a < 0) hi -= ub;
    if (b < 0) hi -= ua;
    return hi;
}

// GF(2) carry-less product of two 32-bit values -> 64-bit product
// (same convention as the RV32 interpreter / arm64 engine).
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

// FP -> integer conversion with round-to-nearest (the FCvtW* UnOps the
// x86 lifter emits implement RISC-V fcvt.w*/fcvt.wu* semantics: NaN ->
// 0, out-of-range saturates — the lifter patches the x86 integer-
// indefinite edges with Select nodes itself). `rm` is accepted for
// signature parity with the arm64 engine; only nearest is used here.
template <typename IT>
IT fpToInt(double d, unsigned rm) {
    (void)rm;
    if (std::isnan(d)) return IT{0};
    const double r = std::nearbyint(d);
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

// Reflected CRC over the low `nbytes` of `data`, seeded by `crc`.
// x86 CRC32 semantics use the CRC32C (Castagnoli) polynomial
// 0x82F63B78 — NOT the zlib CRC-32 poly 0xEDB88320 (verified vs
// Unicorn; do not "fix" this to match zlib). NB: the ARM64 side has
// its own crc32Update using 0xEDB88320, which is correct there —
// ARM crc32 uses the CRC-32 poly while crc32c uses Castagnoli.
uint32_t crc32Update(uint32_t crc, uint64_t data, unsigned nbytes) {
    for (unsigned i = 0; i < nbytes; ++i) {
        crc ^= static_cast<uint32_t>(data >> (8 * i)) & 0xffu;
        for (unsigned j = 0; j < 8; ++j)
            crc = (crc >> 1) ^ (0x82f63b78u & (0u - (crc & 1u)));
    }
    return crc;
}

// Bit-parallel deposit/extract (BMI2 pdep/pext), 64-bit domain.
uint64_t pdep64(uint64_t src, uint64_t mask) {
    uint64_t dep = 0;
    uint32_t si = 0;
    for (uint32_t i = 0; i < 64; ++i) {
        if ((mask >> i) & 1) {
            dep |= ((src >> si) & 1) << i;
            ++si;
        }
    }
    return dep;
}
uint64_t pext64(uint64_t src, uint64_t mask) {
    uint64_t ext = 0;
    uint32_t ei = 0;
    for (uint32_t i = 0; i < 64; ++i) {
        if ((mask >> i) & 1) {
            ext |= ((src >> i) & 1) << ei;
            ++ei;
        }
    }
    return ext;
}

// ---------------------------------------------------------------------------
// dc_x86-local intrinsic ids (mirrors the anonymous-namespace constants
// at the top of libs/dc_x86/src/x64_lift.cpp — they are not exported,
// so the numeric contract is duplicated here and documented).
// ---------------------------------------------------------------------------
constexpr uint32_t kIntrinsicMulH64S = 1;    // (a,b) -> sxt128(a*b) hi64
constexpr uint32_t kIntrinsicMulHU64U = 2;   // (a,b) -> uxt128(a*b) hi64
constexpr uint32_t kIntrinsicDivU128Q = 3;   // (lo,hi,div) -> quot64
constexpr uint32_t kIntrinsicDivU128R = 4;   // (lo,hi,div) -> rem64
constexpr uint32_t kIntrinsicDivS128Q = 5;   // (lo,hi,div) -> quot64
constexpr uint32_t kIntrinsicDivS128R = 6;   // (lo,hi,div) -> rem64
constexpr uint32_t kIntrinsicCvttF32I32 = 7;  // trunc f32 -> i32
constexpr uint32_t kIntrinsicCvttF64I32 = 8;  // trunc f64 -> i32
constexpr uint32_t kIntrinsicCvttF32I64 = 9;  // trunc f32 -> i64
constexpr uint32_t kIntrinsicCvttF64I64 = 10; // trunc f64 -> i64
constexpr uint32_t kIntrinsicI64ToF32 = 11;   // cvtsi2ss r/m64 -> f32
constexpr uint32_t kIntrinsicI64ToF64 = 12;   // cvtsi2sd r/m64 -> f64
constexpr uint32_t kIntrinsicRdpid = 13;      // IA32_TSC_AUX read
constexpr uint32_t kIntrinsicCrc32 = 14;      // (oldDst, src, imm w) -> crc
constexpr uint32_t kIntrinsicPdep = 15;       // (src, mask) -> deposited
constexpr uint32_t kIntrinsicPext = 16;       // (src, mask) -> extracted
constexpr uint32_t kIntrinsicX87Fn = 17;      // (subop, st0, st1) -> f64
constexpr uint32_t kIntrinsicF64ToI64RN = 18; // f64 bits -> i64 (RN)
constexpr uint32_t kIntrinsicDivNQ = 19;      // (dvd,dvs,w,signed)->quot
constexpr uint32_t kIntrinsicDivNR = 20;      // (dvd,dvs,w,signed)->rem
// pcmpistri/vpcmpistri byte-mode string compare (equal-any and
// equal-each aggregations only — the lifter keeps every other mode
// opaque). Args: (va, vb, ctrl) — 128-bit vector operands, imm8 control.
// Returns a packed u64: bits [15:0] = IntRes2 after polarity, bit 16 =
// any-null in src1 (SF), bit 17 = any-null in src2 (ZF), bits [22:18] =
// the index scan result in ecx (0..16). Packing everything in one
// evaluation keeps emission tiny — every architectural output derives
// with a few extracts instead of a second matrix evaluation.
constexpr uint32_t kIntrinsicPcmpistri = 21;

// 128/64 unsigned division: dividend hi:lo, divisor d. ok=false on
// quotient overflow (result does not fit in 64 bits) or d == 0 — the
// caller maps that to the x86 #DE fault.
struct Div128 {
    uint64_t q = 0;
    uint64_t r = 0;
    bool ok = false;
};

Div128 divU128(uint64_t hi, uint64_t lo, uint64_t d) {
    Div128 res;
    if (d == 0 || hi >= d) return res;   // div-by-zero / quotient overflow
    uint64_t rh = 0, rl = 0;             // remainder hi:lo (< 2d)
    uint64_t q = 0;
    for (int i = 127; i >= 0; --i) {
        const uint64_t bit =
            (i >= 64) ? ((hi >> (i - 64)) & 1) : ((lo >> i) & 1);
        const uint64_t oldRl = rl;
        rl = (rl << 1) | bit;
        rh = (rh << 1) | (oldRl >> 63);
        // rem >= d  <=>  rh != 0 || rl >= d   (rem < 2d <= 2^65)
        if (rh != 0 || rl >= d) {
            const uint64_t old = rl;
            rl -= d;
            rh -= (rl > old) ? 1 : 0;    // borrow
            if (i < 64) q |= uint64_t{1} << i;
        }
    }
    res.q = q;
    res.r = rl;    // remainder < d <= 2^64-1, so rh == 0 here
    res.ok = true;
    return res;
}

// Signed 128/64 division (idiv rdx:rax, src). ok=false on div-by-zero
// or quotient overflow.
Div128 divS128(uint64_t hi, uint64_t lo, uint64_t div) {
    Div128 res;
    if (div == 0) return res;
    const bool negQ = ((hi >> 63) != 0) != ((div >> 63) != 0);
    const bool negR = (hi >> 63) != 0;
    // |dividend| as a 128-bit magnitude.
    uint64_t ahi = hi, alo = lo;
    if (hi >> 63) {
        const uint64_t nlo = ~lo + 1;
        ahi = ~hi + (nlo == 0 ? 1 : 0);
        alo = nlo;
    }
    uint64_t d = div;
    if (div >> 63) d = 0 - div;           // |INT64_MIN| = 2^63 fits u64
    Div128 u = divU128(ahi, alo, d);
    if (!u.ok || (u.q >> 63) != 0) return res;   // |q| > INT64_MAX
    res.q = negQ ? 0 - u.q : u.q;
    res.r = negR ? 0 - u.r : u.r;
    res.ok = true;
    return res;
}

// cvtt{ss,sd}2si semantics: trunc toward zero; NaN / out-of-range
// yields the x86 integer-indefinite value.
uint64_t cvttFpToInt(double d, bool toI64) {
    if (std::isnan(d)) {
        return toI64 ? static_cast<uint64_t>(std::numeric_limits<int64_t>::min())
                     : uint64_t{0x80000000};
    }
    const double t = std::trunc(d);
    if (toI64) {
        if (!(t >= -9223372036854775808.0 && t < 9223372036854775808.0))
            return static_cast<uint64_t>(std::numeric_limits<int64_t>::min());
        return static_cast<uint64_t>(static_cast<int64_t>(t));
    }
    if (!(t >= -2147483648.0 && t < 2147483648.0))
        return uint64_t{0x80000000};
    return static_cast<uint32_t>(static_cast<int32_t>(t));
}

}  // namespace

// ---------------------------------------------------------------------------
// Memory
// ---------------------------------------------------------------------------

// Unicorn's physical address space is 52 bits
// (TARGET_PHYS_ADDR_SPACE_BITS in its i386 cpu-param.h): every memory
// access — load, store, fetch — is effectively truncated to the low
// 52 bits, so an effective address >= 2^52 wraps into the low range
// instead of faulting (verified vs Unicorn 2.1.4: `mov rax,[rbx]` with
// rbx = 2^52 + mapped_addr reads the mapped bytes). Mask the base
// address once per access; the access itself is then contiguous.
constexpr Addr kPhysAddrMask = 0x000FFFFFFFFFFFFFull;

bool X64Emu::map(Addr base, const void* data, size_t size) {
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

bool X64Emu::mapStack(Addr base, size_t size) {
    if (!map(base, nullptr, size)) return false;
    stackTop_ = base + size;
    return true;
}

bool X64Emu::memRead(Addr addr, uint32_t size, uint64_t& out) const {
    out = 0;
    if (size == 0 || size > 8) return false;
    addr &= kPhysAddrMask;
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

bool X64Emu::read(Addr addr, uint32_t size, uint64_t& out) const {
    return memRead(addr, size, out);
}

bool X64Emu::memWrite(Addr addr, uint32_t size, uint64_t val) {
    if (size == 0 || size > 8) return false;
    addr &= kPhysAddrMask;
    // Validate the whole range before committing: a store crossing an
    // unmapped byte leaves nothing.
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
    // write() calls (debugger pokes) and reset()'s sentinel plant
    // stay silent.
    const bool collectOld = inStep_ && traceOn_;
    std::array<uint64_t, 8> old{};
    std::array<uint64_t, 8> newv{};
    for (uint32_t i = 0; i < size; ++i) {
        const Addr a = addr + i;
        for (auto& r : regions_) {
            if (a >= r.base && a < r.base + r.bytes.size()) {
                if (collectOld) {
                    old[i / 8] |= static_cast<uint64_t>(r.bytes[a - r.base])
                                 << (8 * (i % 8));
                    newv[i / 8] |= static_cast<uint64_t>(
                                      static_cast<uint8_t>(val >> (8 * i)))
                                  << (8 * (i % 8));
                }
                r.bytes[a - r.base] =
                    static_cast<uint8_t>(val >> (8 * i));
                break;
            }
        }
    }
    if (collectOld)
        pendingWrites_.push_back(
            X64MemWriteRecord{addr, size, old, newv});
    return true;
}

bool X64Emu::write(Addr addr, uint32_t size, uint64_t val) {
    return memWrite(addr, size, val);
}

// Wide (up to 64-byte) little-endian accesses for vector loads/stores.
bool X64Emu::readBits(Addr addr, uint32_t nbytes, Bits& out) const {
    out = Bits{};
    out.nbits = nbytes * 8;
    if (nbytes == 0 || nbytes > 64) return false;
    for (uint32_t i = 0; i < nbytes; ++i) {
        uint64_t b = 0;
        if (!memRead(addr + i, 1, b)) return false;
        out.w[i / 8] |= b << (8 * (i % 8));
    }
    return true;
}

bool X64Emu::writeBits(Addr addr, const Bits& val, uint32_t nbytes) {
    if (nbytes == 0 || nbytes > 64) return false;
    addr &= kPhysAddrMask;
    // Validate the whole range before committing (same rule as
    // memWrite): a store crossing an unmapped byte leaves nothing.
    for (uint32_t i = 0; i < nbytes; ++i) {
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
    // Same undo-log capture as memWrite (gated on inStep_).
    const bool collectOld = inStep_ && traceOn_;
    std::array<uint64_t, 8> old{};
    std::array<uint64_t, 8> newv{};
    for (uint32_t i = 0; i < nbytes; ++i) {
        const uint8_t byte =
            static_cast<uint8_t>(val.w[i / 8] >> (8 * (i % 8)));
        const Addr a = addr + i;
        for (auto& r : regions_) {
            if (a >= r.base && a < r.base + r.bytes.size()) {
                if (collectOld) {
                    old[i / 8] |= static_cast<uint64_t>(r.bytes[a - r.base])
                                 << (8 * (i % 8));
                    newv[i / 8] |= static_cast<uint64_t>(byte)
                                  << (8 * (i % 8));
                }
                r.bytes[a - r.base] = byte;
                break;
            }
        }
    }
    if (collectOld)
        pendingWrites_.push_back(
            X64MemWriteRecord{addr, nbytes, old, newv});
    return true;
}

// ---------------------------------------------------------------------------
// Registers / run control
// ---------------------------------------------------------------------------

uint32_t X64Emu::regWidth(uint32_t id) const {
    // 128-bit vector chunks: xmm0..15 (0x4000..0x400F), xmm16..31 ext
    // (0x688..0x697), ymm hi (0x620..0x63F), zmm hi2 (0x640..0x65F),
    // zmm hi3 (0x660..0x67F). Everything else (GPRs, flags, K masks,
    // x87 slots, scratch) is a 64-bit container.
    if (id >= 0x4000 && id < 0x4010) return 128;
    if (id >= 0x620 && id < 0x640) return 128;
    if (id >= 0x640 && id < 0x660) return 128;
    if (id >= 0x660 && id < 0x680) return 128;
    if (id >= 0x688 && id < 0x698) return 128;
    return 64;
}

X64Emu::Bits X64Emu::regVal(uint32_t id) const {
    const auto it = regs_.find(id);
    if (it != regs_.end()) return it->second;
    Bits b;
    b.nbits = regWidth(id);
    return b;
}

Bits X64Emu::shadowedReg(uint32_t id) const {
    const auto it = gprShadow_.find(id);
    return it != gprShadow_.end() ? it->second : regVal(id);
}

void X64Emu::setRegVal(uint32_t id, const Bits& v) {
    noteRegOld(id);   // trace undo hook; no-op outside traced steps
    const uint32_t w = regWidth(id);
    Bits r;
    if (v.nbits > w) {
        r = bitsExtract(v, 0, w);      // truncate to architectural width
    } else {
        r = v;
        r.nbits = w;                    // zero-extend (high words are 0)
        maskVal(r);
    }
    regs_[id] = r;
}

uint64_t X64Emu::reg(uint32_t id) const { return regVal(id).w[0]; }

void X64Emu::setReg(uint32_t id, uint64_t v) {
    setRegVal(id, bitsOf(v, 64));
}

std::vector<uint64_t> X64Emu::regWide(uint32_t id) const {
    const Bits b = regVal(id);
    const uint32_t nw = (b.nbits + 63) / 64;
    std::vector<uint64_t> out;
    out.reserve(nw);
    for (uint32_t i = 0; i < nw; ++i) out.push_back(b.w[i]);
    return out;
}

void X64Emu::setRegWide(uint32_t id, const std::vector<uint64_t>& words) {
    Bits b;
    b.nbits = regWidth(id);
    for (size_t i = 0; i < words.size() && i < b.w.size(); ++i)
        b.w[i] = words[i];
    setRegVal(id, b);
}

void X64Emu::reset(Addr entry, const std::vector<uint64_t>& args) {
    regs_.clear();
    pc_ = entry;
    steps_ = 0;
    callPending_ = false;
    lastError_.clear();
    memFault_ = false;
    // SysV AMD64 integer argument registers: rdi, rsi, rdx, rcx, r8, r9.
    static const uint32_t kArgRegs[6] = {8, 7, 3, 2, 9, 10};
    const size_t n = args.size() < 6 ? args.size() : 6;
    for (size_t i = 0; i < n; ++i) setReg(kArgRegs[i], args[i]);
    if (stackTop_ != 0) {
        // Plant the halt sentinel as the top-level return address:
        // [rsp] = haltPc, rsp = stackTop - 8. A `ret` at the entry
        // frame then pops the sentinel and the next step() halts.
        const uint64_t sp = stackTop_ - 8;
        setReg(5, sp);
        (void)memWrite(sp, 8, haltPc_);
    }
    // A reset starts a new execution: old trace records' step numbering
    // and base state no longer apply.
    clearTrace();
}

X64Emu::Result X64Emu::run(Addr entry,
                           const std::vector<uint64_t>& args,
                           uint64_t stepBudget) {
    Result res;
    reset(entry, args);
    for (;;) {
        const int rc = step(stepBudget);
        if (rc == 0) continue;
        res.pc = pc_;
        res.steps = steps_;
        res.rax = reg(1);
        switch (rc) {
            case 1:  res.ok = true; break;
            case -3: res.syscall = true; break;
            case -4: res.unsupported = true; break;
            default: res.faulted = true; break;   // -1, -2
        }
        return res;
    }
}

int X64Emu::step(uint64_t stepBudget) {
    // Trace hook: stage per-step undo collection. inStep_ gates the
    // writeBits/memWrite/setRegVal hooks so host pokes stay silent.
    // rc == 1 is the pre-execution halt check (no state change) — not
    // recorded.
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

int X64Emu::stepExec(uint64_t stepBudget) {
    if (pc_ == haltPc_) return 1;
    if (steps_ >= stepBudget) return -2;

    // Fetch up to 15 bytes (x86-64 max instruction length) into a
    // contiguous window; decode consumes only what the insn needs.
    uint8_t buf[15];
    size_t n = 0;
    for (; n < sizeof(buf); ++n) {
        uint64_t b = 0;
        if (!memRead(pc_ + n, 1, b)) break;
        buf[n] = static_cast<uint8_t>(b);
    }
    if (n == 0) {
        lastError_ = "x64 emu: instruction fetch fault at pc " +
                     std::to_string(pc_);
        return -1;
    }
    const auto decoded = x64Backend().decode(
        std::span<const uint8_t>(buf, n), pc_);
    if (!decoded.ok) {
        lastError_ = "x64 emu: decode failed at pc " +
                     std::to_string(pc_) + ": " + decoded.error;
        return -1;
    }
    const DecodedInsn& d = decoded.value;
    const uint32_t insnLen = d.insn.length != 0
                                 ? d.insn.length
                                 : static_cast<uint32_t>(d.bytes.size());
    // Stage the fetched insn bytes for the trace record (decode
    // failures returned above, so insnLen is always the real length
    // here; a fetch fault leaves traceInsnLen_ == 0).
    if (traceOn_) {
        traceInsnLen_ = insnLen < sizeof(buf) ? insnLen
                                              : static_cast<uint32_t>(sizeof(buf));
        std::memcpy(traceInsn_.data(), buf, traceInsnLen_);
    }
    const LiftedInsn lifted = x64Backend().liftDecoded(d);

    callPending_ = false;
    memFault_ = false;
    // Snapshot pre-instruction values of every GPR an Assign stmt will
    // write (ids 1..16 = the flat GPR file): sibling stmts in the raw
    // lift reuse operand exprs that must observe pre-insn state (see
    // gprShadow_ in the header). emplace keeps the FIRST (oldest)
    // value if a reg is assigned twice.
    gprShadow_.clear();
    for (const Stmt& s : lifted.stmts) {
        if (s.kind == StmtKind::Assign && s.dst >= 1 && s.dst <= 16)
            gprShadow_.emplace(s.dst, regVal(s.dst));
    }
    for (const Stmt& s : lifted.stmts) {
        if (!execStmt(s, insnLen, pc_)) {
            if (memFault_) return -1;
            return -4;    // evalExpr unsupported node
        }
        if (s.kind == StmtKind::Syscall) {
            // Syscall-like statements are machine stops: syscall/sysenter/
            // int gates, opaque xstate markers, and unsupported instructions
            // all halt the concrete interpreter here.
            lastError_ = "x64 emu: syscall/trap/unsupported instruction "
                         "at pc " + std::to_string(pc_);
            return -3;
        }
    }

    // hlt/ud0/ud1/ud2 carry no unsupported syscall stmt anymore: the
    // trap-flagged Return is the machine-level stop itself. Stop at the
    // same point the legacy marker did — after every (empty) stmt of the
    // instruction, before counting a completed fallthrough step.
    if (lifted.term.trap) {
        lastError_ = "x64 emu: trap instruction at pc " +
                     std::to_string(pc_);
        return -3;
    }

    ++steps_;

    // Stmt execution is done: the terminator (CondJump/IndirectJump/
    // Return) observes post-instruction register state, so drop the
    // GPR snapshot before evaluating it.
    gprShadow_.clear();

    // A Call stmt overrides the terminator (the lifter emits Call + Fall:
    // the stack push is implicit in the Call).
    if (callPending_) {
        pc_ = callTarget_;
        return 0;
    }
    switch (lifted.term.kind) {
        case TermKind::Fall:
            pc_ += insnLen;
            break;
        case TermKind::Jump:
        case TermKind::TailCall:
            pc_ = lifted.term.target;
            break;
        case TermKind::CondJump: {
            Bits c;
            // A cond expr can contain a Load (cmov-style fused forms);
            // a memory fault there is a real fault, not UNSUP.
            if (!evalExpr(lifted.term.cond, c))
                return memFault_ ? -1 : -4;
            pc_ = (bitsLow64(c) != 0) ? lifted.term.target
                                    : lifted.term.fallthrough;
            break;
        }
        case TermKind::IndirectJump: {
            if (lifted.term.cond) {
                // Conditional indirect: `if (cond) goto *targetExpr`
                // else fall through.
                Bits c;
                if (!evalExpr(lifted.term.cond, c))
                    return memFault_ ? -1 : -4;
                if (bitsLow64(c) == 0) {
                    pc_ = lifted.term.fallthrough;
                    break;
                }
            }
            Bits t;
            // jmp/call [mem] / ret-imm16 snapshot: a load fault while
            // evaluating the target is a real fault (FAULT), not an
            // unsupported node — same split as execStmt's memFault_.
            if (!evalExpr(lifted.term.targetExpr, t))
                return memFault_ ? -1 : -4;
            pc_ = bitsLow64(t);
            break;
        }
        case TermKind::Return: {
            // ret: rip = [rsp]; rsp += 8. (ret imm16's pre-adjust is a
            // documented imprecision — see the header.)
            uint64_t ret = 0;
            if (!memRead(reg(5), 8, ret)) {
                memFault_ = true;
                lastError_ = "x64 emu: return-address pop fault at pc " +
                             std::to_string(pc_);
                return -1;
            }
            setReg(5, reg(5) + 8);
            pc_ = ret;
            break;
        }
    }
    return 0;
}

// ---------------------------------------------------------------------------
// Stmt execution
// ---------------------------------------------------------------------------

bool X64Emu::execStmt(const Stmt& s, uint32_t insnLen, Addr pc) {
    switch (s.kind) {
        case StmtKind::Assign: {
            Bits v;
            if (!evalExpr(s.value, v)) return false;
            setRegVal(s.dst, v);
            return true;
        }
        case StmtKind::Store: {
            Bits a, v;
            if (!evalExpr(s.addr, a)) return false;
            if (!evalExpr(s.value, v)) return false;
            const uint64_t base = bitsLow64(a);
            if (s.mask) {
                // Per-lane predicate: bit i of the mask gates lane i
                // (bytes [i*maskElemBytes,(i+1)*maskElemBytes) of the
                // access). Masked-off lanes leave memory unchanged and
                // cannot fault — matching EVEX {k} store semantics.
                Bits m;
                if (!evalExpr(s.mask, m)) return false;
                const uint32_t eb = s.maskElemBytes ? s.maskElemBytes
                                                    : s.width;
                if (eb == 0 || s.width % eb != 0 || s.width / eb > 512) {
                    return false;
                }
                const uint32_t nlanes = s.width / eb;
                for (uint32_t i = 0; i < nlanes; ++i) {
                    if (((m.w[i / 64] >> (i % 64)) & 1) == 0) continue;
                    Bits lane{};
                    lane.nbits = eb * 8;
                    for (uint32_t b = 0; b < eb; ++b) {
                        const uint32_t src = i * eb + b;
                        lane.w[b / 8] |= static_cast<uint64_t>(
                            static_cast<uint8_t>(v.w[src / 8] >>
                                                 (8 * (src % 8))))
                                        << (8 * (b % 8));
                    }
                    if (!writeBits(base + i * eb, lane, eb)) {
                        memFault_ = true;
                        lastError_ = "x64 emu: masked store fault at pc " +
                                     std::to_string(pc);
                        return false;
                    }
                }
                return true;
            }
            // `width` is the access size in bytes (1..64).
            if (s.width == 0 || s.width > 64 ||
                !writeBits(base, v, s.width)) {
                memFault_ = true;
                lastError_ = "x64 emu: store fault at pc " +
                             std::to_string(pc);
                return false;
            }
            return true;
        }
        case StmtKind::Call: {
            // Conditional call (`if (cond) call ...`): a false
            // condition skips the call — no return-address push, no
            // jump; execution continues with the next statement.
            if (s.cond) {
                Bits c;
                if (!evalExpr(s.cond, c)) return false;
                if (bitsLow64(c) == 0) return true;
            }
            // Near call: push pc+insnLen, jump to callee. Evaluate the
            // target BEFORE adjusting rsp (call qword [rsp] reads the
            // pre-push stack pointer).
            Bits t;
            if (!evalExpr(s.callee, t)) return false;
            const uint64_t target = bitsLow64(t);
            const uint64_t retaddr = pc + insnLen;
            const uint64_t newsp = reg(5) - 8;
            setReg(5, newsp);
            if (!writeBits(newsp, bitsOf(retaddr, 64), 8)) {
                memFault_ = true;
                lastError_ = "x64 emu: call push fault at pc " +
                             std::to_string(pc);
                return false;
            }
            callPending_ = true;
            callTarget_ = target;
            return true;
        }
        case StmtKind::Syscall:
            // Filtered by the caller (step) — reaching here means
            // "continue" was already chosen.
            return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
// Expr evaluation
// ---------------------------------------------------------------------------

bool X64Emu::evalExpr(const ExprPtr& e, Bits& out) {
    return evalExprDepth(e, out, 0);
}

bool X64Emu::evalExprDepth(const ExprPtr& e, Bits& out, int depth) {
    if (!e || depth > 384) {
        lastError_ = "x64 emu: malformed or too-deep expression";
        return false;
    }
    switch (e->kind) {
        case Expr::Kind::Imm:
            out = bitsOf(static_cast<uint64_t>(e->imm), 64);
            return true;
        case Expr::Kind::FImm:
            out = bitsOf(static_cast<uint64_t>(e->imm),
                         e->bits ? e->bits : 64);
            return true;
        case Expr::Kind::Reg:
            out = shadowedReg(e->reg);
            return true;
        case Expr::Kind::Ssa:
            lastError_ = "x64 emu: SSA id in unoptimized IR";
            return false;
        case Expr::Kind::Opaque:
            lastError_ = "x64 emu: opaque expression (cpuid/rdtsc-family "
                         "result)";
            return false;
        case Expr::Kind::Load: {
            Bits a;
            if (!evalExprDepth(e->lhs, a, depth + 1)) return false;
            const uint32_t w = e->width ? e->width : 8;
            if (w > 64) {
                lastError_ = "x64 emu: bad load width";
                return false;
            }
            if (!readBits(bitsLow64(a), w, out)) {
                memFault_ = true;
                lastError_ = "x64 emu: load fault";
                return false;
            }
            if (e->signExt && w < 8) {
                // Sign-extend the w-byte pattern to 64 bits (the x86
                // lifter only emits plain zero-extending loads, but the
                // IR node supports both).
                out = bitsSext(out, 64);
            }
            return true;
        }
        case Expr::Kind::Select: {
            Bits c;
            if (!evalExprDepth(e->lhs, c, depth + 1)) return false;
            // Evaluate ONLY the taken branch: masked-off gather lanes
            // carry Load nodes that must not fault (and must not read
            // stale memory) when the mask bit is clear.
            return evalExprDepth(bitsLow64(c) != 0 ? e->rhs : e->selElse,
                                 out, depth + 1);
        }
        case Expr::Kind::Extract: {
            Bits v;
            if (!evalExprDepth(e->lhs, v, depth + 1)) return false;
            const uint32_t w = e->bits ? e->bits : 64;
            out = bitsExtract(v, e->loBit, w);
            return true;
        }
        case Expr::Kind::Concat: {
            Bits hi, lo;
            if (!evalExprDepth(e->lhs, hi, depth + 1) ||
                !evalExprDepth(e->rhs, lo, depth + 1))
                return false;
            // Explicit lane widths are semantic layout metadata: rewrites
            // may remove the width-carrying child that originally made the
            // evaluated width correct. Canonicalize only when the lifter
            // recorded a width; raw/dynamic operands keep legacy behavior.
            if (const uint32_t hw = concatHiWidth(e)) hi = bitsZext(hi, hw);
            if (const uint32_t lw = concatLoWidth(e)) lo = bitsZext(lo, lw);
            if (!bitsConcat(hi, lo, out)) {
                lastError_ = "x64 emu: concat wider than 512 bits";
                return false;
            }
            return true;
        }
        case Expr::Kind::ZeroExt: {
            Bits v;
            if (!evalExprDepth(e->lhs, v, depth + 1)) return false;
            out = bitsZext(v, e->bits ? e->bits : 64);
            return true;
        }
        case Expr::Kind::SignExt: {
            Bits v;
            if (!evalExprDepth(e->lhs, v, depth + 1)) return false;
            const uint32_t sw = e->srcBits;
            if (sw != 0) v = bitsZext(v, sw);
            out = bitsSext(v, e->bits ? e->bits : 64);
            return true;
        }
        case Expr::Kind::Flag:
            return evalFlag(e, out, depth);
        case Expr::Kind::Intrinsic:
            return evalIntrinsic(e, out, depth);
        case Expr::Kind::Fma: {
            Bits a, b, c;
            if (!evalExprDepth(e->lhs, a, depth + 1) ||
                !evalExprDepth(e->rhs, b, depth + 1) ||
                !evalExprDepth(e->selElse, c, depth + 1))
                return false;
            const uint32_t w = e->width ? e->width : 8;
            out = bitsOf(static_cast<uint64_t>(fp::fmaBits(
                             e->fmaOp, w, static_cast<int64_t>(a.w[0]),
                             static_cast<int64_t>(b.w[0]),
                             static_cast<int64_t>(c.w[0]))),
                         w * 8);
            return true;
        }
        case Expr::Kind::Bin:
            return evalBin(e, out, depth);
        case Expr::Kind::Un:
            return evalUn(e, out, depth);
    }
    lastError_ = "x64 emu: unknown expr kind";
    return false;
}

// FlagOp nodes: 1-bit flag results of 64-bit arithmetic (the x86
// lifter emits them only for w == 64 carry/overflow).
bool X64Emu::evalFlag(const ExprPtr& e, Bits& out, int depth) {
    Bits a, b;
    if (!evalExprDepth(e->lhs, a, depth + 1) ||
        !evalExprDepth(e->rhs, b, depth + 1))
        return false;
    const uint64_t ua = a.w[0], ub = b.w[0];
    const int64_t sa = static_cast<int64_t>(ua);
    const int64_t sb = static_cast<int64_t>(ub);
    uint64_t r;
    switch (static_cast<FlagOp>(e->auxOp)) {
        case FlagOp::CarryAdd:
            r = (ua + ub) < ua ? 1 : 0;      // unsigned wrap-around
            break;
        case FlagOp::CarrySub:
            r = ua < ub ? 1 : 0;             // unsigned borrow
            break;
        case FlagOp::OverflowAdd: {
            const int64_t s = sa + sb;
            r = ((sa ^ s) & (sb ^ s)) < 0 ? 1 : 0;
            break;
        }
        case FlagOp::OverflowSub: {
            const int64_t d = sa - sb;
            r = ((sa ^ sb) & (sa ^ d)) < 0 ? 1 : 0;
            break;
        }
        default:
            lastError_ = "x64 emu: unknown FlagOp";
            return false;
    }
    out = bitsOf(r, 64);
    return true;
}

bool X64Emu::evalBin(const ExprPtr& e, Bits& out, int depth) {
    Bits a, b;
    if (!evalExprDepth(e->lhs, a, depth + 1) ||
        !evalExprDepth(e->rhs, b, depth + 1))
        return false;
    const BinOp op = e->binOp;

    // FP binops: operands/results are raw IEEE bit patterns in the low
    // 64 bits; the result width comes from the op's precision.
    if (isFpBinOp(op)) {
        const uint32_t resBits =
            isFpCompare(op) ? 32 : fpBinWidth(op) * 8;
        return evalFpBin(op, a.w[0], b.w[0], resBits, out);
    }

    // Integer result width: the wider operand's width (Imm counts as
    // 64). Consumers always mask explicitly (Extract/ZeroExt/writeGpr),
    // so a generous width is harmless; it only has to be >= the true
    // lane width so no significant bits are lost.
    uint32_t resN = std::max(a.nbits, b.nbits);
    if (resN == 0) resN = 64;
    if (resN > kMaxBits) resN = kMaxBits;

    const uint64_t ua = a.w[0], ub = b.w[0];
    const int64_t sa = static_cast<int64_t>(ua);
    const int64_t sb = static_cast<int64_t>(ub);
    switch (op) {
        case BinOp::Add:
            out = bitsAddSub(a, b, resN, false);
            return true;
        case BinOp::Sub:
            out = bitsAddSub(a, b, resN, true);
            return true;
        case BinOp::And: case BinOp::Or: case BinOp::Xor: {
            Bits r;
            r.nbits = resN;
            for (int i = 0; i < kWords; ++i) {
                r.w[i] = op == BinOp::And ? (a.w[i] & b.w[i])
                          : op == BinOp::Or  ? (a.w[i] | b.w[i])
                                             : (a.w[i] ^ b.w[i]);
            }
            maskVal(r);
            out = r;
            return true;
        }
        case BinOp::Shl: case BinOp::Shr: case BinOp::Sar: {
            Bits r = bitsExtract(a, 0, resN);   // domain = resN bits
            const uint64_t cnt = b.w[0];
            const uint64_t eff = cnt % resN;   // resN >= 1; == &63 at 64
            if (op == BinOp::Shl) bitsShl(r, eff);
            else if (op == BinOp::Shr) bitsShr(r, eff);
            else bitsSar(r, eff);
            out = r;
            return true;
        }
        case BinOp::Mul: {
            if (resN > 64) {
                lastError_ = "x64 emu: >64-bit multiply unsupported";
                return false;
            }
            out = bitsOf(ua * ub, resN);
            return true;
        }
        case BinOp::MulH: case BinOp::MulHU: case BinOp::MulHSU: {
            if (resN > 64) {
                lastError_ = "x64 emu: >64-bit multiply-high unsupported";
                return false;
            }
            const uint64_t h =
                op == BinOp::MulH  ? mulhiSS(sa, sb)
                : op == BinOp::MulHU ? mulhiUU(ua, ub)
                                     : mulhiSU(sa, ub);
            out = bitsOf(h, resN);
            return true;
        }
        case BinOp::Div: case BinOp::DivU:
        case BinOp::Rem: case BinOp::RemU: {
            if (resN > 64) {
                lastError_ = "x64 emu: >64-bit div/rem unsupported";
                return false;
            }
            const bool isU = (op == BinOp::DivU || op == BinOp::RemU);
            const bool isDiv = (op == BinOp::Div || op == BinOp::DivU);
            uint64_t r;
            if (isU) {
                r = ub == 0 ? (isDiv ? 0 : ua)
                            : (isDiv ? ua / ub : ua % ub);
            } else {
                if (ub == 0) {
                    r = isDiv ? 0 : ua;
                } else if (sa == std::numeric_limits<int64_t>::min() &&
                           sb == -1) {
                    r = isDiv ? ua : 0;   // quotient wraps, rem = 0
                } else {
                    r = isDiv ? static_cast<uint64_t>(sa / sb)
                              : static_cast<uint64_t>(sa % sb);
                }
            }
            out = bitsOf(r, resN);
            return true;
        }
        case BinOp::Eq: case BinOp::Ne:
        case BinOp::Lt: case BinOp::Le: case BinOp::Gt: case BinOp::Ge:
        case BinOp::LtU: case BinOp::LeU: case BinOp::GtU: case BinOp::GeU: {
            const bool sign =
                op == BinOp::Lt || op == BinOp::Le || op == BinOp::Gt ||
                op == BinOp::Ge;
            const int c = sign ? cmpBitsS(a, b, resN) : cmpBitsU(a, b, resN);
            uint64_t r;
            switch (op) {
                case BinOp::Eq:  r = c == 0; break;
                case BinOp::Ne:  r = c != 0; break;
                case BinOp::Lt:  r = c < 0; break;
                case BinOp::Le:  r = c <= 0; break;
                case BinOp::Gt:  r = c > 0; break;
                case BinOp::Ge:  r = c >= 0; break;
                case BinOp::LtU: r = c < 0; break;
                case BinOp::LeU: r = c <= 0; break;
                case BinOp::GtU: r = c > 0; break;
                default:         r = c >= 0; break;   // GeU
            }
            out = bitsOf(r, resN);
            return true;
        }
        case BinOp::Clmul: case BinOp::ClmulH: case BinOp::ClmulR: {
            const uint64_t p = clmul32(static_cast<uint32_t>(ua),
                                       static_cast<uint32_t>(ub));
            out = bitsOf(op == BinOp::Clmul  ? (p & 0xffffffffull)
                         : op == BinOp::ClmulR ? ((p >> 31) & 0xffffffffull)
                                                : ((p >> 32) & 0xffffffffull),
                         resN);
            return true;
        }
        default:
            break;
    }
    lastError_ = "x64 emu: unsupported binary op";
    return false;
}

bool X64Emu::evalUn(const ExprPtr& e, Bits& out, int depth) {
    Bits v;
    if (!evalExprDepth(e->lhs, v, depth + 1)) return false;
    const uint32_t resN = v.nbits ? v.nbits : 64;
    const uint64_t x = v.w[0];
    switch (e->unOp) {
        case UnOp::Neg:
            out = bitsNeg(v, resN);
            return true;
        case UnOp::LogNot:
            out = bitsOf(bitsIsZero(v) ? 1 : 0, 64);
            return true;
        case UnOp::BitNot: {
            Bits r = bitsExtract(v, 0, resN);
            for (int i = 0; i < kWords; ++i) r.w[i] = ~r.w[i];
            maskVal(r);
            out = r;
            return true;
        }
        case UnOp::Clz: {
            Bits input = v;
            if (countOpWidth(e) != 0) input = bitsZext(v, countOpWidth(e));
            out = bitsOf(clzBits(input), 64);
            return true;
        }
        case UnOp::Ctz: {
            Bits input = v;
            if (countOpWidth(e) != 0) input = bitsZext(v, countOpWidth(e));
            out = bitsOf(ctzBits(input), 64);
            return true;
        }
        case UnOp::CPop: {
            Bits input = v;
            if (countOpWidth(e) != 0) input = bitsZext(v, countOpWidth(e));
            out = bitsOf(popcBits(input), 64);
            return true;
        }
        case UnOp::Rev8: {
#if defined(_MSC_VER)
            out = bitsOf(_byteswap_uint64(x), 64);
#else
            out = bitsOf(__builtin_bswap64(x), 64);
#endif
            return true;
        }
        // FP bit moves between register files (raw patterns).
        case UnOp::FMvXW:
        case UnOp::FMvWX:
            out = bitsOf(x & 0xffffffffull, 32);
            return true;
        default:
            break;
    }
    // Scalar FP unary ops (FSqrt/FClass/FCvt*) via dc::fp semantics.
    const uint32_t resBits =
        (e->unOp == UnOp::FSqrtD || e->unOp == UnOp::FClassD ||
         e->unOp == UnOp::FCvtDS || e->unOp == UnOp::FCvtDW ||
         e->unOp == UnOp::FCvtDWU)
            ? 64
            : 32;
    return evalFpUn(e->unOp, x, resBits, out);
}

// Scalar FP binops via dc::fp semantics (mirrors evalFpBin in ir.cpp /
// the arm64 engine). Operands/results are raw IEEE bit patterns.
bool X64Emu::evalFpBin(BinOp op, uint64_t a, uint64_t b,
                       uint32_t resBits, Bits& out) {
    const uint32_t w = fpBinWidth(op);   // 4 = single, 8 = double
    if (w == 0) {
        lastError_ = "x64 emu: unsupported FP binop";
        return false;
    }
    const double da = fp::bitsToDouble(static_cast<int64_t>(a), w);
    const double db = fp::bitsToDouble(static_cast<int64_t>(b), w);
    const bool single = (w == 4);
    const uint64_t nanBits = static_cast<uint64_t>(fp::canonicalNan(w));
    uint64_t r;
    switch (op) {
        case BinOp::FAddS: case BinOp::FAddD: {
            if (single) {
                const float fr = static_cast<float>(da) +
                                 static_cast<float>(db);
                if (std::isnan(fr)) { r = nanBits; break; }
                r = static_cast<uint64_t>(
                    fp::doubleToBits(static_cast<double>(fr), 4));
            } else {
                const double d = da + db;
                if (std::isnan(d)) { r = nanBits; break; }
                r = static_cast<uint64_t>(fp::doubleToBits(d, 8));
            }
            break;
        }
        case BinOp::FSubS: case BinOp::FSubD: {
            if (single) {
                const float fr = static_cast<float>(da) -
                                 static_cast<float>(db);
                if (std::isnan(fr)) { r = nanBits; break; }
                r = static_cast<uint64_t>(
                    fp::doubleToBits(static_cast<double>(fr), 4));
            } else {
                const double d = da - db;
                if (std::isnan(d)) { r = nanBits; break; }
                r = static_cast<uint64_t>(fp::doubleToBits(d, 8));
            }
            break;
        }
        case BinOp::FMulS: case BinOp::FMulD: {
            if (single) {
                const float fr = static_cast<float>(da) *
                                 static_cast<float>(db);
                if (std::isnan(fr)) { r = nanBits; break; }
                r = static_cast<uint64_t>(
                    fp::doubleToBits(static_cast<double>(fr), 4));
            } else {
                const double d = da * db;
                if (std::isnan(d)) { r = nanBits; break; }
                r = static_cast<uint64_t>(fp::doubleToBits(d, 8));
            }
            break;
        }
        case BinOp::FDivS: case BinOp::FDivD: {
            if (single) {
                const float fr = static_cast<float>(da) /
                                 static_cast<float>(db);
                if (std::isnan(fr)) { r = nanBits; break; }
                r = static_cast<uint64_t>(
                    fp::doubleToBits(static_cast<double>(fr), 4));
            } else {
                const double d = da / db;
                if (std::isnan(d)) { r = nanBits; break; }
                r = static_cast<uint64_t>(fp::doubleToBits(d, 8));
            }
            break;
        }
        case BinOp::FMinS: case BinOp::FMinD:
            r = static_cast<uint64_t>(fp::minMaxBits(da, db, false, w));
            break;
        case BinOp::FMaxS: case BinOp::FMaxD:
            r = static_cast<uint64_t>(fp::minMaxBits(da, db, true, w));
            break;
        case BinOp::FSGnjS: case BinOp::FSGnjD:
        case BinOp::FSGnjnS: case BinOp::FSGnjnD:
        case BinOp::FSGnjxS: case BinOp::FSGnjxD: {
            const uint64_t signMask = single ? 0x80000000ull
                                             : 0x8000000000000000ull;
            const uint64_t am = a & (single ? 0xffffffffull : ~0ull);
            const uint64_t bm = b & (single ? 0xffffffffull : ~0ull);
            const bool bs = (bm & signMask) != 0;
            r = am & ~signMask;
            switch (op) {
                case BinOp::FSGnjS: case BinOp::FSGnjD:
                    if (bs) r |= signMask; break;
                case BinOp::FSGnjnS: case BinOp::FSGnjnD:
                    if (!bs) r |= signMask; break;
                default:
                    if (((am & signMask) != 0) != bs) r |= signMask;
                    break;
            }
            break;
        }
        case BinOp::FEqS: case BinOp::FEqD:
            r = (da == db) ? 1 : 0;
            break;
        case BinOp::FLtS: case BinOp::FLtD:
            r = (da < db && !std::isnan(da) && !std::isnan(db)) ? 1 : 0;
            break;
        case BinOp::FLeS: case BinOp::FLeD:
            r = (da <= db && !std::isnan(da) && !std::isnan(db)) ? 1 : 0;
            break;
        default:
            lastError_ = "x64 emu: unsupported FP binop";
            return false;
    }
    out = bitsOf(r, resBits);
    return true;
}

bool X64Emu::evalFpUn(UnOp op, uint64_t v, uint32_t resBits, Bits& out) {
    uint64_t r;
    switch (op) {
        case UnOp::FSqrtS:
            r = static_cast<uint64_t>(fp::sqrtBits(
                static_cast<int64_t>(v & 0xffffffffull), 4));
            break;
        case UnOp::FSqrtD:
            r = static_cast<uint64_t>(fp::sqrtBits(
                static_cast<int64_t>(v), 8));
            break;
        case UnOp::FClassS:
            r = static_cast<uint64_t>(fp::classBits(
                static_cast<int64_t>(v & 0xffffffffull), 4));
            break;
        case UnOp::FClassD:
            r = static_cast<uint64_t>(fp::classBits(
                static_cast<int64_t>(v), 8));
            break;
        case UnOp::FCvtSD: {   // double -> single (fcvt.s.d)
            const double d = fp::bitsToDouble(static_cast<int64_t>(v), 8);
            r = static_cast<uint64_t>(fp::doubleToBits(d, 4));
            break;
        }
        case UnOp::FCvtDS: {   // single -> double (fcvt.d.s)
            const double d = fp::bitsToDouble(static_cast<int64_t>(v), 4);
            r = static_cast<uint64_t>(fp::doubleToBits(d, 8));
            break;
        }
        // int32 -> FP: FCvtSW/SWU produce single, FCvtDW/DWU double.
        case UnOp::FCvtSW: case UnOp::FCvtSWU: {
            const double d = (op == UnOp::FCvtSWU)
                ? static_cast<double>(static_cast<uint32_t>(v))
                : static_cast<double>(static_cast<int32_t>(v));
            r = static_cast<uint64_t>(fp::doubleToBits(d, 4));
            break;
        }
        case UnOp::FCvtDW: case UnOp::FCvtDWU: {
            const double d = (op == UnOp::FCvtDWU)
                ? static_cast<double>(static_cast<uint32_t>(v))
                : static_cast<double>(static_cast<int32_t>(v));
            r = static_cast<uint64_t>(fp::doubleToBits(d, 8));
            break;
        }
        // FP -> int32, round to nearest (fcvt.w* semantics: saturate
        // like RISC-V; the lifter patches x86 indefinite edges itself).
        case UnOp::FCvtWS: case UnOp::FCvtWUS: {
            const double d = fp::bitsToDouble(static_cast<int64_t>(v), 4);
            r = static_cast<uint64_t>((op == UnOp::FCvtWUS)
                ? fpToInt<uint32_t>(d, 0)
                : static_cast<uint32_t>(fpToInt<int32_t>(d, 0)));
            break;
        }
        case UnOp::FCvtWD: case UnOp::FCvtWUD: {
            const double d = fp::bitsToDouble(static_cast<int64_t>(v), 8);
            r = static_cast<uint64_t>((op == UnOp::FCvtWUD)
                ? fpToInt<uint32_t>(d, 0)
                : static_cast<uint32_t>(fpToInt<int32_t>(d, 0)));
            break;
        }
        default:
            lastError_ = "x64 emu: unsupported unary op";
            return false;
    }
    out = bitsOf(r, resBits);
    return true;
}

// ---------------------------------------------------------------------------
// dc_x86-local intrinsic evaluation (ids 1..18 — see the constants block
// above; arg order follows each call site in x64_lift.cpp).
// ---------------------------------------------------------------------------

bool X64Emu::evalIntrinsic(const ExprPtr& e, Bits& out, int depth) {
    const auto evalArg = [&](size_t i, Bits& v) -> bool {
        if (i >= e->args.size()) {
            lastError_ = "x64 emu: intrinsic arg count mismatch";
            return false;
        }
        return evalExprDepth(e->args[i], v, depth + 1);
    };

    switch (e->auxOp) {
        case kIntrinsicMulH64S: case kIntrinsicMulHU64U: {
            Bits a, b;
            if (!evalArg(0, a) || !evalArg(1, b)) return false;
            const uint64_t h =
                e->auxOp == kIntrinsicMulH64S
                    ? mulhiSS(static_cast<int64_t>(a.w[0]),
                              static_cast<int64_t>(b.w[0]))
                    : mulhiUU(a.w[0], b.w[0]);
            out = bitsOf(h, 64);
            return true;
        }
        case kIntrinsicDivU128Q: case kIntrinsicDivU128R:
        case kIntrinsicDivS128Q: case kIntrinsicDivS128R: {
            Bits lo, hi, dv;
            if (!evalArg(0, lo) || !evalArg(1, hi) || !evalArg(2, dv))
                return false;
            const bool isS = e->auxOp >= kIntrinsicDivS128Q;
            const bool isQ = (e->auxOp == kIntrinsicDivU128Q ||
                              e->auxOp == kIntrinsicDivS128Q);
            Div128 r = isS ? divS128(hi.w[0], lo.w[0], dv.w[0])
                           : divU128(hi.w[0], lo.w[0], dv.w[0]);
            if (!r.ok) {
                // #DE (div-by-zero / quotient overflow) faults like
                // hardware — the insn is atomic, so no quotient/
                // remainder writes have committed yet.
                memFault_ = true;
                lastError_ = "x64 emu: divide error (#DE)";
                return false;
            }
            out = bitsOf(isQ ? r.q : r.r, 64);
            return true;
        }
        case kIntrinsicDivNQ: case kIntrinsicDivNR: {
            // Narrow div/idiv (w in {8,16,32}): args are the sext/zext
            // 64-bit dividend (2w-bit value), the sext/zext 64-bit
            // divisor (w-bit value), imm w, imm isSigned. #DE — zero
            // divisor or a quotient outside the signed/unsigned w-bit
            // range — faults the same way as the w==64 path.
            Bits dvd, dvs, wv, sv;
            if (!evalArg(0, dvd) || !evalArg(1, dvs) ||
                !evalArg(2, wv) || !evalArg(3, sv))
                return false;
            const uint32_t w = static_cast<uint32_t>(wv.w[0]);
            const bool isS = sv.w[0] != 0;
            const bool isQ = e->auxOp == kIntrinsicDivNQ;
            if (w != 8 && w != 16 && w != 32) {
                lastError_ = "x64 emu: bad div operand width";
                return false;
            }
            uint64_t q = 0, r = 0;
            bool ok = false;
            if (!isS) {
                const uint64_t d = dvs.w[0] &
                    ((uint64_t{1} << w) - 1);
                const uint64_t dm = (2 * w >= 64) ? ~uint64_t{0}
                    : ((uint64_t{1} << (2 * w)) - 1);
                const uint64_t D = dvd.w[0] & dm;
                if (d != 0) {
                    q = D / d;
                    r = D % d;
                    ok = (q >> w) == 0;   // quotient must fit w bits
                }
            } else {
                const int64_t D = static_cast<int64_t>(dvd.w[0]);
                const int64_t d = static_cast<int64_t>(dvs.w[0]);
                if (d != 0 &&
                    !(D == std::numeric_limits<int64_t>::min() &&
                      d == -1)) {
                    const int64_t sq = D / d;
                    const int64_t sr = D % d;
                    const int64_t lo =
                        -(int64_t{1} << (w - 1));
                    const int64_t hi = (int64_t{1} << (w - 1)) - 1;
                    if (sq >= lo && sq <= hi) {
                        q = static_cast<uint64_t>(sq);
                        r = static_cast<uint64_t>(sr);
                        ok = true;
                    }
                }
            }
            if (!ok) {
                memFault_ = true;
                lastError_ = "x64 emu: divide error (#DE)";
                return false;
            }
            out = bitsOf(isQ ? q : r, 64);
            return true;
        }
        case kIntrinsicPcmpistri: {
            Bits va, vb, cv;
            if (!evalArg(0, va) || !evalArg(1, vb) || !evalArg(2, cv))
                return false;
            const uint64_t ctrl = cv.w[0] & 0xFF;
            uint8_t ab[16], bb[16];
            for (int i = 0; i < 8; ++i) {
                ab[i] = static_cast<uint8_t>(va.w[0] >> (i * 8));
                bb[i] = static_cast<uint8_t>(vb.w[0] >> (i * 8));
                ab[i + 8] = static_cast<uint8_t>(va.w[1] >> (i * 8));
                bb[i + 8] = static_cast<uint8_t>(vb.w[1] >> (i * 8));
            }
            // validX[i] = no null anywhere in positions 0..i (the null
            // itself is invalid) — mirrors the lifter validity chains.
            bool validA[16], validB[16];
            for (int i = 0; i < 16; ++i) {
                validA[i] = ab[i] != 0 && (i == 0 || validA[i - 1]);
                validB[i] = bb[i] != 0 && (i == 0 || validB[i - 1]);
            }
            const int agg = (ctrl >> 2) & 0x3;
            const bool negMasked = ((ctrl >> 4) & 0x3) == 0x3;
            const bool negPlain = ((ctrl >> 4) & 0x3) == 0x1;
            uint32_t res2 = 0;
            for (int i = 0; i < 16; ++i) {
                bool bit;
                if (agg == 0x0) {
                    // Equal-any: result bits index positions of the
                    // SECOND operand — bit i means src2[i] matches at
                    // least one valid byte of src1 (hardware-verified
                    // against the real instruction: needle in src1,
                    // haystack in src2 yields the haystack position).
                    // Pairs touching an invalid element force false.
                    // NOTE: the pre-intrinsic lifter decomposition had
                    // this matrix transposed — a latent miscompile the
                    // re-raising investigation exposed.
                    bool anyJ = false;
                    for (int j = 0; j < 16; ++j)
                        anyJ = anyJ || (validA[j] && bb[i] == ab[j]);
                    bit = validB[i] && anyJ;
                } else {
                    // Equal-each diagonal forcing: both valid -> real
                    // compare; both invalid -> 1; one valid -> 0.
                    const bool bothV = validA[i] && validB[i];
                    const bool noneV = !validA[i] && !validB[i];
                    bit = bothV ? (ab[i] == bb[i]) : noneV;
                }
                if (negPlain) {
                    bit = !bit;
                } else if (negMasked) {
                    if (validB[i]) bit = !bit;
                }
                if (bit) res2 |= 1u << i;
            }
            // Index scan: least (ctrl[6]==0) or most significant set
            // bit, or 16 when res2 is empty.
            uint32_t idx = 16;
            if ((ctrl >> 6) & 1) {
                for (int i = 0; i < 16; ++i)
                    if (res2 & (1u << i)) idx = static_cast<uint32_t>(i);
            } else {
                for (int i = 15; i >= 0; --i)
                    if (res2 & (1u << i)) idx = static_cast<uint32_t>(i);
            }
            uint64_t packed = res2;
            if (!validA[15]) packed |= 1ull << 16;  // any null in src1
            if (!validB[15]) packed |= 1ull << 17;  // any null in src2
            packed |= static_cast<uint64_t>(idx) << 18;
            out = bitsOf(packed, 64);
            return true;
        }
        case kIntrinsicCvttF32I32: case kIntrinsicCvttF64I32:
        case kIntrinsicCvttF32I64: case kIntrinsicCvttF64I64: {
            Bits fv;
            if (!evalArg(0, fv)) return false;
            const bool f32 = (e->auxOp == kIntrinsicCvttF32I32 ||
                              e->auxOp == kIntrinsicCvttF32I64);
            const bool i64 = (e->auxOp == kIntrinsicCvttF32I64 ||
                              e->auxOp == kIntrinsicCvttF64I64);
            const double d = fp::bitsToDouble(
                static_cast<int64_t>(fv.w[0]), f32 ? 4 : 8);
            out = bitsOf(cvttFpToInt(d, i64), 64);
            return true;
        }
        case kIntrinsicI64ToF32: case kIntrinsicI64ToF64: {
            Bits iv;
            if (!evalArg(0, iv)) return false;
            const double d =
                static_cast<double>(static_cast<int64_t>(iv.w[0]));
            out = bitsOf(static_cast<uint64_t>(
                             fp::doubleToBits(
                                 d, e->auxOp == kIntrinsicI64ToF32 ? 4 : 8)),
                         64);
            return true;
        }
        case kIntrinsicRdpid:
            // IA32_TSC_AUX has no architectural value in the IR: reads
            // as 0 (documented approximation).
            out = bitsOf(0, 64);
            return true;
        case kIntrinsicCrc32: {
            Bits old, src, wd;
            if (!evalArg(0, old) || !evalArg(1, src) || !evalArg(2, wd))
                return false;
            const uint32_t widthBits = static_cast<uint32_t>(wd.w[0]);
            const unsigned nbytes = widthBits / 8;
            if (nbytes == 0 || nbytes > 8) {
                lastError_ = "x64 emu: bad crc32 width";
                return false;
            }
            const uint32_t crc = crc32Update(
                static_cast<uint32_t>(old.w[0]), src.w[0], nbytes);
            out = bitsOf(crc, 64);   // r64 form zero-extends
            return true;
        }
        case kIntrinsicPdep:
        case kIntrinsicPext: {
            Bits src, mask;
            if (!evalArg(0, src) || !evalArg(1, mask)) return false;
            out = bitsOf(e->auxOp == kIntrinsicPdep
                             ? pdep64(src.w[0], mask.w[0])
                             : pext64(src.w[0], mask.w[0]),
                         64);
            return true;
        }
        case kIntrinsicF64ToI64RN: {
            Bits fv;
            if (!evalArg(0, fv)) return false;
            const double d =
                fp::bitsToDouble(static_cast<int64_t>(fv.w[0]), 8);
            // fist/fistp default rounding = round-to-nearest-even;
            // invalid -> integer indefinite.
            uint64_t r;
            if (std::isnan(d)) {
                r = static_cast<uint64_t>(
                    std::numeric_limits<int64_t>::min());
            } else {
                const double t = std::nearbyint(d);
                if (!(t >= -9223372036854775808.0 &&
                      t < 9223372036854775808.0)) {
                    r = static_cast<uint64_t>(
                        std::numeric_limits<int64_t>::min());
                } else {
                    r = static_cast<uint64_t>(static_cast<int64_t>(t));
                }
            }
            out = bitsOf(r, 64);
            return true;
        }
        case kIntrinsicX87Fn: {
            // (subop, st0, st1) -> f64 bits. Subops (x64_lift.cpp):
            //   1=fsin 2=fcos 3=fscale 4=fprem 5=fprem1 6=fyl2x
            //   7=f2xm1 8=fptan 9=fpatan 10=fyl2xp1
            Bits sub, a, b;
            if (!evalArg(0, sub) || !evalArg(1, a)) return false;
            const double da = fp::bitsToDouble(
                static_cast<int64_t>(a.w[0]), 8);
            double db = 0.0;
            if (e->args.size() >= 3) {
                if (!evalArg(2, b)) return false;
                db = fp::bitsToDouble(static_cast<int64_t>(b.w[0]), 8);
            }
            double r;
            switch (sub.w[0]) {
                case 1:  r = std::sin(da); break;
                case 2:  r = std::cos(da); break;
                case 3:  r = da * std::pow(2.0, std::trunc(db)); break;
                case 4:  // fprem: partial remainder — approximated by
                         // fmod (rounds quotient toward zero; true fprem
                         // is iterative).
                    r = std::fmod(da, db);
                    break;
                case 5:  // fprem1: IEEE-754 partial remainder (rounds
                         // quotient to nearest even).
                    r = std::remainder(da, db);
                    break;
                case 6:  r = db * std::log2(da); break;      // fyl2x
                case 7:  r = std::pow(2.0, da) - 1.0; break; // f2xm1
                case 8:  r = std::tan(da); break;            // fptan
                case 9:  r = std::atan2(db, da); break;      // fpatan
                case 10: r = db * std::log2(da + 1.0); break;//fyl2xp1
                default:
                    lastError_ = "x64 emu: unknown x87fn subop";
                    return false;
            }
            out = bitsOf(static_cast<uint64_t>(
                             fp::doubleToBits(r, 8)),
                         64);
            return true;
        }
        default:
            lastError_ = "x64 emu: unknown intrinsic id";
            return false;
    }
}

// ---------------------------------------------------------------------------
// Execution trace + rewind (see the public API block in the header)
// ---------------------------------------------------------------------------

void X64Emu::startTrace(uint64_t capacity) {
    trace_.clear();
    pendingWrites_.clear();
    pendingRegs_.clear();
    traceCap_ = capacity;
    traceOn_ = capacity != 0;
    traceStartSteps_ = steps_;
    traceStartPc_ = pc_;
}

void X64Emu::clearTrace() {
    traceOn_ = false;
    trace_.clear();
    pendingWrites_.clear();
    pendingRegs_.clear();
}

// Records the pre-write value of register `id` once per traced step.
// Cheap early-out: two branches when tracing is off. An absent
// register records the canonical zero Bits (nbits = regWidth(id)),
// which regVal() returns for absent ids — restoring it is identical.
void X64Emu::noteRegOld(uint32_t id) {
    if (!inStep_ || !traceOn_) return;
    for (const auto& r : pendingRegs_)
        if (r.id == id) return;   // first (oldest) value already staged
    X64RegRecord rec;
    rec.id = id;
    const auto it = regs_.find(id);
    if (it != regs_.end()) {
        rec.oldNbits = it->second.nbits;
        rec.oldW = it->second.w;
    } else {
        rec.oldNbits = regWidth(id);
    }
    pendingRegs_.push_back(rec);
}

void X64Emu::recordStep(int rc, Addr pcBefore, uint64_t stepsBefore) {
    X64TraceRecord r;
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

void X64Emu::importTrace(std::deque<X64TraceRecord> records,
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

void X64Emu::restoreMem(Addr addr, uint32_t nbytes,
                        const std::array<uint64_t, 8>& old) {
    for (uint32_t i = 0; i < nbytes; ++i) {
        const Addr a = addr + i;
        for (auto& r : regions_) {
            if (a >= r.base && a < r.base + r.bytes.size()) {
                r.bytes[a - r.base] =
                    static_cast<uint8_t>(old[i / 8] >> (8 * (i % 8)));
                break;
            }
        }
    }
}

// Reverts one record: stores in reverse commit order, then register
// deltas, then pc_/steps_ to pre-instruction values. Each reg id
// appears at most once per record (noteRegOld dedups), so intra-record
// reg order is irrelevant. gprShadow_ is per-step scratch rebuilt by
// the next step() — cleared here so a faulted step's stale snapshot
// cannot leak into a rewound execution.
void X64Emu::undoRecord(const X64TraceRecord& r) {
    for (auto w = r.writes.rbegin(); w != r.writes.rend(); ++w)
        restoreMem(w->addr, w->size, w->old);
    for (const auto& g : r.regs) {
        Bits b;
        b.nbits = g.oldNbits;
        b.w = g.oldW;
        regs_[g.id] = b;
    }
    gprShadow_.clear();
    pc_ = r.pc;
    steps_ = r.step;
}

bool X64Emu::rewind(uint64_t nSteps) {
    if (!traceOn_) return false;
    if (nSteps == 0) return true;
    const size_t sz = trace_.size();
    if (nSteps > sz) return false;
    // Every record carries absolute pre-instruction deltas (captured
    // live at execution time), so the oldest retained record is always
    // correctly undoable — no base snapshot is needed (see the
    // Arm64Emu::rewind comment for the full argument).
    const size_t keep = sz - static_cast<size_t>(nSteps);
    // Undo the dropped tail, most recent record first; the oldest
    // undone record's pre-values are the final restored state.
    for (size_t i = sz; i-- > keep;) undoRecord(trace_[i]);
    while (trace_.size() > keep) trace_.pop_back();
    pendingWrites_.clear();
    pendingRegs_.clear();
    return true;
}

bool X64Emu::rewindTo(Addr pc) {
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
