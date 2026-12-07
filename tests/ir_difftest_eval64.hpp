// Shared 64-bit IR-vs-machine differential-evaluator core for the three
// arch ports of tests/ir_difftest*.cpp (rv64 / arm64 / x64).
//
// Header-only by design: each port keeps its own main/fixture/emulator
// glue and instantiates the templates below with a small per-arch
// config/traits struct. Nothing here changes test behaviour — every
// shared function is a verbatim lift of code that was identical (or
// near-identical behind a one-line hook) in the three ports.
//
// What is shared:
//   * IR result/outcome types, the call-frame bound, Stats, hexArgs.
//   * FlatMem64 (byte-granular flat memory; the only per-arch knob is
//     the 48-bit phys-address mask x64 applies — a template parameter,
//     identity for the other two).
//   * RegionSpec + buildRegionSpecs/flatMemFromSpecs/mapEmuRegions/
//     memoriesEqual (image -> region list -> emu mapping).
//   * 64-bit mul/mask/sext helpers and exprHasLoad/stmtKindName/
//     termKindName.
//   * scanSupportedImpl<Scan> — the supported-fragment scan; per-arch
//     exprSupported plus two tiny hooks (assign-dst rejection, whether
//     Call arg exprs feed usesMemory).
//   * evalBin64Impl/evalExpr64Impl<Tr> — the scalar 64-bit evaluator
//     shared by the RV64 and ARM64 ports (their node sets and op tables
//     are identical; the traits carry the handful of semantic
//     differences: div-by-zero results, Reg-leaf faults, Rev8, load
//     width/sign handling, Extract/Concat evaluation).
//   * runFunctionImpl/difftestMainImpl<Cfg> — the case battery and the
//     whole driver (lift -> scan -> supported-set fixpoint -> run
//     table -> per-case compare). The X64 port plugs in its own
//     Val-based evaluator, InsnGroup recovery and stack-machine Call/
//     Return semantics through the same hooks.
//
// What stays per-arch (in the .cpp files): the fragment predicates
// (binOpSupported/unOpSupported/exprSupported/regIdSupported/...), the
// machine-side steppers (runMachine*/MachOut filling), primeEnv, the
// IR CFG walker runIr (the three walkers have genuinely different
// control flow — RV64 evaluates IndirectJump targets pre-stmt at the
// insn boundary, ARM64 post-stmt, X64 through recovered InsnGroup
// shadows with a stack machine), the X64 Val/Flag/Intrinsic evaluator
// and insn-boundary recovery, and each port's Cfg/traits structs.

#pragma once

#include "dc/arch.hpp"
#include "dc/cfg.hpp"
#include "dc/image.hpp"
#include "dc/ir.hpp"
#include "dc/program_view.hpp"

#include <algorithm>
#include <bit>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <random>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#if defined(_MSC_VER)
#include <intrin.h>
#endif

namespace dtd64 {

using dc::Addr;
using dc::ArchId;
using dc::BasicBlock;
using dc::BinOp;
using dc::ElfSymbol;
using dc::Expr;
using dc::ExprPtr;
using dc::Function;
using dc::Stmt;
using dc::StmtKind;
using dc::TermKind;
using dc::Terminator;
using dc::UnOp;
using Env = std::unordered_map<uint32_t, uint64_t>;

// ---------------------------------------------------------------------------
// Shared constants / small types
// ---------------------------------------------------------------------------

inline constexpr uint64_t kMaxRegionBytes = 64ull << 20;
inline constexpr uint64_t kMaxTotalBytes = 512ull << 20;
inline constexpr uint64_t kStackSize = 0x100000;  // mirrors mapEmuStackRegion

// Call-stack bound for nested Call stmts (same on all three ports:
// recursion and deep nesting are honest "cannot model" skips).
inline constexpr size_t kMaxCallDepth = 16;

enum class EvalR { Ok, Uneval, Fault };

enum class IrOutcome {
    Returned, Budget, Unevaluable, NavError, Fault, ForeignTarget,
    Syscall   // stopped at a machine exception/system/trap marker
};

struct IrResult {
    IrOutcome outcome = IrOutcome::Unevaluable;
    // Architectural return register at top-level return (a0 on RV64,
    // x0 on AArch64, rax on x86-64).
    uint64_t retval = 0;
    // insnAddr of the stmt/terminator whose evaluation faulted (0 when
    // not attributable). Compared against the machine's fault pc.
    Addr faultAddr = 0;
};

// Table of IR-runnable functions (the supported set after the driver's
// fixpoint). Per-arch tabs derive from this and add their own recovery
// tables (arm64 stmtPc, x64 InsnGroup groups).
struct IrFuncTabBase {
    std::vector<const Function*> fns;
    std::vector<std::unordered_map<Addr, int>> blockAt;
    std::unordered_map<Addr, int> entryAt;  // function entry addr -> index
};

struct CallFrame {
    int fn = -1;
    int block = -1;
    size_t stmt = 0;
    Addr retAddr = 0;
};

// Post-run machine-side summary. The compared register file is read
// back from the emulator itself (Cfg::regsMatch/dumpDiffs), so no reg
// snapshot is kept here — identical information, one less copy.
struct MachOut {
    bool ok = false;         // reached the arch halt pc
    bool faulted = false;    // fetch/decode/data-memory failure (-1)
    bool unsupported = false;// unimplemented IR/opcode (-4)
    bool syscall = false;    // exception/system/trap marker (-3)
    bool budgetOut = false;  // step budget exceeded (-2)
    uint64_t retval = 0;     // architectural return register
    Addr pc = 0;
    uint64_t steps = 0;
};

struct Stats {
    int functions = 0;
    int liftFail = 0;
    int unsupported = 0;
    int supported = 0;
    int memFunctions = 0;
    int casesCompared = 0;
    int casesSkippedUneval = 0;
    int casesSkippedForeign = 0;
    int casesSkippedBudget = 0;
    int casesBothFault = 0;
    int failures = 0;
};

inline std::string hexArgs(const std::vector<uint64_t>& a) {
    char buf[320];
    int n = 0;
    for (size_t i = 0; i < a.size() && n < 300; ++i)
        n += std::snprintf(buf + n, sizeof(buf) - n, "%s0x%llx", i ? "," : "",
                           static_cast<unsigned long long>(a[i]));
    return buf;
}

// ---------------------------------------------------------------------------
// Flat memory model — test-side replica of the machine emulator's
// read/write. Byte-granular little-endian, sizes 1..8, cross-region
// accesses allowed when every touched byte is mapped, no per-region
// writability (every mapped byte is writable). kAddrMask is applied to
// the base address once on entry (identity ~0 for RV64/AArch64; the
// x86-64 port passes its 48-bit kPhysAddrMask); per-byte addresses
// addr+i are NOT re-masked, matching the machine.
// ---------------------------------------------------------------------------

template<Addr kAddrMask>
struct FlatMem64T {
    struct Region {
        Addr base = 0;
        std::vector<uint8_t> bytes;
    };
    std::vector<Region> regions;

    static bool contains(const Region& r, Addr a) {
        return a >= r.base && a < r.base + r.bytes.size();
    }

    bool read(Addr addr, uint32_t size, uint64_t& out) const {
        out = 0;
        if (size == 0 || size > 8) return false;
        addr &= kAddrMask;
        for (uint32_t i = 0; i < size; ++i) {
            const Addr a = addr + i;
            bool found = false;
            for (const auto& r : regions) {
                if (contains(r, a)) {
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

    bool write(Addr addr, uint32_t size, uint64_t val) {
        if (size == 0 || size > 8) return false;
        addr &= kAddrMask;
        // Validate the whole byte range before committing any of it,
        // matching the machine emulators' write.
        for (uint32_t i = 0; i < size; ++i) {
            const Addr a = addr + i;
            bool found = false;
            for (const auto& r : regions) {
                if (contains(r, a)) {
                    found = true;
                    break;
                }
            }
            if (!found) return false;
        }
        for (uint32_t i = 0; i < size; ++i) {
            const Addr a = addr + i;
            for (auto& r : regions) {
                if (contains(r, a)) {
                    r.bytes[a - r.base] =
                        static_cast<uint8_t>(val >> (8 * i));
                    break;
                }
            }
        }
        return true;
    }
};

// Unmasked flat memory (RV64/AArch64 ports).
using FlatMem64 = FlatMem64T<~static_cast<Addr>(0)>;

// ---------------------------------------------------------------------------
// Image -> region list + emulator mapping.
//
// Both the IR FlatMem64 and every machine-side emulator are built from
// the SAME region list: the image's PT_LOAD-style segments (materialized
// bytes via BinaryImage::view, memsz zero-fill tail included) plus one
// private stack region. The mapping rules mirror src/cli/imagepipe.cpp's
// mapImageSegmentsForEmu/mapEmuStackRegion (64 MiB per region, 512 MiB
// total, same candidate stack bases). `stackPad` is the stackTop
// adjustment: 16 for the psABI/AAPCS64 16-byte alignment, 0 for the
// X64Emu::mapStack convention (stackTop = base + size).
// ---------------------------------------------------------------------------

struct RegionSpec {
    Addr base = 0;
    std::vector<uint8_t> bytes;  // filesz bytes + zero-fill to memsz
};

// Collects the region list for `img`. Returns false when a segment's
// materialized bytes cannot be read; oversized segments are skipped
// (same policy as imagepipe). `stackTop` receives the sp value the
// emulator's reset() primes (0 when no stack could be mapped).
inline bool buildRegionSpecs(const dc::BinaryImage& img,
                             std::vector<RegionSpec>& out, Addr& stackTop,
                             Addr stackPad) {
    out.clear();
    stackTop = 0;
    uint64_t total = 0;
    for (const auto& seg : img.segments) {
        if (seg.memsz == 0) continue;
        if (seg.memsz > kMaxRegionBytes ||
            total + seg.memsz > kMaxTotalBytes)
            continue;
        auto bytes = img.view(seg.vaddr, static_cast<size_t>(seg.memsz));
        if (!bytes) return false;
        RegionSpec r;
        r.base = seg.vaddr;
        r.bytes.assign(bytes->begin(), bytes->end());
        total += seg.memsz;
        out.push_back(std::move(r));
    }
    if (out.empty()) return false;

    // Private stack: first candidate base that does not overlap any
    // image region (same candidate list as mapEmuStackRegion).
    static constexpr Addr kBases[] = {
        0x7f000000, 0x60000000, 0x50000000, 0x40000000, 0x30000000,
        0x20000000, 0x10000000, 0x08000000};
    for (const Addr base : kBases) {
        const Addr end = base + kStackSize;
        bool overlap = false;
        for (const auto& r : out) {
            if (base < r.base + r.bytes.size() && r.base < end) {
                overlap = true;
                break;
            }
        }
        if (overlap) continue;
        RegionSpec st;
        st.base = base;
        st.bytes.assign(static_cast<size_t>(kStackSize), 0);
        out.push_back(std::move(st));
        stackTop = base + kStackSize - stackPad;
        return true;
    }
    return false;  // no stack base available
}

// Deduces the FlatMem64T instantiation from the wanted Mem type.
template<typename Mem>
Mem flatMemFromSpecs(const std::vector<RegionSpec>& specs) {
    Mem m;
    m.regions.reserve(specs.size());
    for (const auto& s : specs) {
        typename Mem::Region r;
        r.base = s.base;
        r.bytes = s.bytes;
        m.regions.push_back(std::move(r));
    }
    return m;
}

// Maps every spec into `emu`; the stack region is always the last spec
// and goes through mapStack (which records stackTop_ for reset()'s sp
// prime). Detect it by position.
template<typename Emu>
bool mapEmuRegions(Emu& emu, const std::vector<RegionSpec>& specs) {
    for (const auto& s : specs) {
        const bool isStack = &s == &specs.back();
        if (isStack) {
            if (!emu.mapStack(s.base, s.bytes.size())) return false;
        } else {
            if (!emu.map(s.base, s.bytes.data(), s.bytes.size()))
                return false;
        }
    }
    return true;
}

// Post-run memory diff: FlatMem64 regions vs the emulator's region
// list (same order — both derive from the same RegionSpec vector).
template<Addr kAddrMask, typename EmuRegion>
bool memoriesEqual(const FlatMem64T<kAddrMask>& a,
                   const std::vector<EmuRegion>& b) {
    if (a.regions.size() != b.size()) return false;
    for (size_t i = 0; i < a.regions.size(); ++i) {
        if (a.regions[i].base != b[i].base ||
            a.regions[i].bytes != b[i].bytes)
            return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// 64-bit scalar helpers (verbatim from the three ports — identical on
// all of them).
// ---------------------------------------------------------------------------

// 64x64 -> 128 high-word multiplies (same intrinsics/__int128 split as
// the machine interpreters).
inline uint64_t mulhu64(uint64_t a, uint64_t b) {
#if defined(_MSC_VER)
    uint64_t hi;
    _umul128(a, b, &hi);
    return hi;
#else
    const unsigned __int128 p =
        static_cast<unsigned __int128>(a) *
        static_cast<unsigned __int128>(b);
    return static_cast<uint64_t>(p >> 64);
#endif
}

inline uint64_t mulh64(int64_t a, int64_t b) {
#if defined(_MSC_VER)
    int64_t hi;
    _mul128(a, b, &hi);
    return static_cast<uint64_t>(hi);
#else
    const __int128 p = static_cast<__int128>(a) * static_cast<__int128>(b);
    return static_cast<uint64_t>(p >> 64);
#endif
}

inline uint64_t mulhsu64(uint64_t a, uint64_t b) {
    return mulhu64(a, b) - (static_cast<int64_t>(a) < 0 ? b : 0);
}

inline uint64_t maskBits(unsigned bits) {
    if (bits >= 64) return ~0ull;
    return (1ull << bits) - 1;
}

inline int64_t sext(uint64_t v, unsigned bits) {
    if (bits >= 64) return static_cast<int64_t>(v);
    const uint64_t m = maskBits(bits);
    const uint64_t x = v & m;
    const uint64_t sign = 1ull << (bits - 1);
    return static_cast<int64_t>((x ^ sign) - sign);
}

// Scalar FP binop semantics — a verbatim port of
// Arm64Emu::evalFpBin (src/arm64_interp.cpp) so the IR walker agrees
// with the machine on NaN canonicalization and single-precision
// arithmetic. Width 4 = single, 8 = double; operands/results are raw
// IEEE bit patterns. Returns false for non-FP ops (callers map that
// to Uneval — unreachable on ports whose scans reject FP binops).
inline bool evalFpBin64Impl(BinOp op, uint64_t a, uint64_t b,
                            uint64_t& out) {
    if (!dc::isFpBinOp(op)) return false;
    const uint32_t w = dc::fpBinWidth(op);
    const double da = dc::fp::bitsToDouble(static_cast<int64_t>(a), w);
    const double db = dc::fp::bitsToDouble(static_cast<int64_t>(b), w);
    const bool single = (w == 4);
    const uint64_t nanBits =
        static_cast<uint64_t>(dc::fp::canonicalNan(w));
    switch (op) {
        case BinOp::FAddS: case BinOp::FAddD: {
            if (single) {
                const float fr = static_cast<float>(da) +
                                 static_cast<float>(db);
                if (std::isnan(fr)) { out = nanBits; return true; }
                out = static_cast<uint64_t>(dc::fp::doubleToBits(
                    static_cast<double>(fr), 4));
            } else {
                const double r = da + db;
                if (std::isnan(r)) { out = nanBits; return true; }
                out = static_cast<uint64_t>(dc::fp::doubleToBits(r, 8));
            }
            return true;
        }
        case BinOp::FSubS: case BinOp::FSubD: {
            if (single) {
                const float fr = static_cast<float>(da) -
                                 static_cast<float>(db);
                if (std::isnan(fr)) { out = nanBits; return true; }
                out = static_cast<uint64_t>(dc::fp::doubleToBits(
                    static_cast<double>(fr), 4));
            } else {
                const double r = da - db;
                if (std::isnan(r)) { out = nanBits; return true; }
                out = static_cast<uint64_t>(dc::fp::doubleToBits(r, 8));
            }
            return true;
        }
        case BinOp::FMulS: case BinOp::FMulD: {
            if (single) {
                const float fr = static_cast<float>(da) *
                                 static_cast<float>(db);
                if (std::isnan(fr)) { out = nanBits; return true; }
                out = static_cast<uint64_t>(dc::fp::doubleToBits(
                    static_cast<double>(fr), 4));
            } else {
                const double r = da * db;
                if (std::isnan(r)) { out = nanBits; return true; }
                out = static_cast<uint64_t>(dc::fp::doubleToBits(r, 8));
            }
            return true;
        }
        case BinOp::FDivS: case BinOp::FDivD: {
            if (single) {
                const float fr = static_cast<float>(da) /
                                 static_cast<float>(db);
                if (std::isnan(fr)) { out = nanBits; return true; }
                out = static_cast<uint64_t>(dc::fp::doubleToBits(
                    static_cast<double>(fr), 4));
            } else {
                const double r = da / db;
                if (std::isnan(r)) { out = nanBits; return true; }
                out = static_cast<uint64_t>(dc::fp::doubleToBits(r, 8));
            }
            return true;
        }
        case BinOp::FMinS: case BinOp::FMinD:
            out = static_cast<uint64_t>(
                dc::fp::minMaxBits(da, db, false, w));
            return true;
        case BinOp::FMaxS: case BinOp::FMaxD:
            out = static_cast<uint64_t>(
                dc::fp::minMaxBits(da, db, true, w));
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
            return false;
    }
}

// ---------------------------------------------------------------------------
// Expr-tree helpers shared by the fragment scan.
// ---------------------------------------------------------------------------

// True when the expr tree contains at least one Load node (used to flag
// memory-touching functions). Descends every child slot — lhs/rhs/
// selElse plus the n-ary `args` (Intrinsic) — so a Load hiding in an
// n-ary node is not missed. On the supported fragment `args` is only
// populated for Intrinsic nodes, which every port's exprSupported
// rejects before this runs, so the extra descent is a no-op there.
inline bool exprHasLoad(const ExprPtr& e, int depth = 0) {
    if (!e || depth > 64) return false;
    if (e->kind == Expr::Kind::Load) return true;
    if (exprHasLoad(e->lhs, depth + 1) ||
        exprHasLoad(e->rhs, depth + 1) ||
        exprHasLoad(e->selElse, depth + 1))
        return true;
    for (const auto& a : e->args)
        if (exprHasLoad(a, depth + 1)) return true;
    return false;
}

// Why a function is outside the fragment (for reporting).
inline const char* stmtKindName(const Stmt& s) {
    switch (s.kind) {
        case StmtKind::Assign: return "Assign";
        case StmtKind::Store: return "Store";
        case StmtKind::Call: return "Call";
        case StmtKind::Syscall: return "Syscall";
    }
    return "?";
}

inline const char* termKindName(const Terminator& t) {
    switch (t.kind) {
        case TermKind::Fall: return "Fall";
        case TermKind::Jump: return "Jump";
        case TermKind::CondJump: return "CondJump";
        case TermKind::Return: return "Return";
        case TermKind::IndirectJump: return "IndirectJump";
        case TermKind::TailCall: return "TailCall";
    }
    return "?";
}

// ---------------------------------------------------------------------------
// Supported-fragment scan.
//
// Scan provides:
//   static bool exprOk(const ExprPtr&)       // fragment predicate
//   static const char* assignDstWhy(uint32_t dst)  // nullptr = ok
//   static constexpr bool kCallArgsMem             // Call arg exprs feed
//                                                  // usesMemory
// assignDstWhy/kCallArgsMem default via ScanHooksBase; ports with extra
// stmt-level rules derive from it. (The hook is named exprOk so the
// port's free function exprSupported stays directly callable inside
// the Scan struct's member.)
// ---------------------------------------------------------------------------

struct ScanHooksBase {
    static const char* assignDstWhy(uint32_t) { return nullptr; }
    static constexpr bool kCallArgsMem = true;
    // Opt-in stmt kinds. Default: reject (the pre-atomic/syscall
    // behaviour). A port overrides the hooks its machine emulator can
    // actually execute:
    //   storeAtomicOk  — s.atomic Store markers (RV64 .w AMOs)
    //   storeMaskedOk  — s.mask per-lane predicated stores
    //   syscallOk      — StmtKind::Syscall markers
    //   assignOpaqueOk — Assign stmts whose value is Expr::Opaque
    //                    (the sc.w 0/1-result placeholder)
    static bool storeAtomicOk(const Stmt&) { return false; }
    static bool storeMaskedOk(const Stmt&) { return false; }
    static bool syscallOk(const Stmt&) { return false; }
    static bool assignOpaqueOk(const Stmt&) { return false; }
    // Opt-in FP-typed plain Store (s.fpSize != 0). Default: reject —
    // keeps RV64/X64 behaviour identical. AArch64 opts in for the
    // scalar ldr/str s/d + ldp/stp d forms (fpSize == width, 4 or 8).
    static bool storeFpOk(const Stmt&) { return false; }
    // Opt-in extra Assign validation receiving the whole stmt (the
    // dst-only assignDstWhy hook cannot see the value shape). Used by
    // AArch64 to admit v-register destinations only for scalar-FP
    // value trees (wide vector producers stay rejected). Default:
    // accept — identical behaviour for the other ports.
    static const char* assignValueWhy(const Stmt&) { return nullptr; }
};

// Returns nullptr when supported, else a short reason string. Sets
// `usesMemory` when the function contains any Load expr or Store stmt.
// tailTargets/callTargets collect static jump-out/call targets for the
// driver's fixpoint; hasIndirect/hasDynCall report dynamic edges
// resolved per case at run time.
template<typename Scan>
const char* scanSupportedImpl(const Function& fn, bool& usesMemory,
                              std::vector<Addr>* tailTargets = nullptr,
                              bool* hasIndirect = nullptr,
                              std::vector<Addr>* callTargets = nullptr,
                              bool* hasDynCall = nullptr) {
    static thread_local std::string why;
    why.clear();
    usesMemory = false;
    // Functions truncated by a mid-extent decode failure carry a
    // synthetic Terminator::decodeHalt Return: the machine faults
    // fetching the undecodable bytes while this shared scan's ports
    // (RV64/AArch64) have no walker support for that outcome — their
    // runIr would misreport it as Returned. Skip them honestly here;
    // the x86-64 port keeps its own scanSupported and handles the
    // flag as IrOutcome::Fault in its walker.
    if (fn.decodeHaltPc != 0) {
        why = "decode halt";
        return why.c_str();
    }
    for (const auto& b : fn.blocks) {
        for (const auto& s : b.stmts) {
            if (s.kind == StmtKind::Store) {
                if (s.atomic) {
                    // Atomic RMW marker — per-arch opt-in. The hook
                    // validates the arch-specific form (width/opcode
                    // set); the shared checks below cover the exprs.
                    if (!Scan::storeAtomicOk(s)) {
                        why = "stmt Store(atomic)";
                        return why.c_str();
                    }
                    if (s.mask || s.fpSize != 0 || !s.addr ||
                        !Scan::exprOk(s.addr) ||
                        (s.value && !Scan::exprOk(s.value))) {
                        why = "stmt Store(atomic) with unsupported form";
                        return why.c_str();
                    }
                    usesMemory = true;
                    continue;
                }
                if (s.mask) {
                    // Per-lane predicated store — per-arch opt-in.
                    if (!Scan::storeMaskedOk(s)) {
                        why = "stmt Store(masked)";
                        return why.c_str();
                    }
                    if (s.fpSize != 0 || !s.addr || !s.value || !s.mask ||
                        s.maskElemBytes == 0 ||
                        s.width % s.maskElemBytes != 0 ||
                        !Scan::exprOk(s.addr) ||
                        !Scan::exprOk(s.value) ||
                        !Scan::exprOk(s.mask)) {
                        why = "stmt Store(masked) with unsupported form";
                        return why.c_str();
                    }
                    usesMemory = true;
                    continue;
                }
                // Non-atomic, unmasked stores only, width 1/2/4/8,
                // fpSize == 0 (unless the arch opts into FP-typed
                // stores via storeFpOk — AArch64 scalar ldr/str s/d).
                if ((s.fpSize != 0 && !Scan::storeFpOk(s)) ||
                    (s.width != 1 && s.width != 2 && s.width != 4 &&
                     s.width != 8) ||
                    !s.addr || !s.value) {
                    why = "stmt Store with unsupported form";
                    return why.c_str();
                }
                if (!Scan::exprOk(s.addr) ||
                    !Scan::exprOk(s.value)) {
                    why = "stmt Store with unsupported expr";
                    return why.c_str();
                }
                usesMemory = true;
                continue;
            }
            if (s.kind == StmtKind::Call) {
                // Callee expr + ABI arg exprs; control continues at the
                // next stmt after the callee returns (shared env — the
                // machine has one register file). A direct callee lifts
                // an Imm checked against the supported set by the
                // driver fixpoint; a computed callee resolves per case.
                if (!s.callee || !Scan::exprOk(s.callee) ||
                    s.args.size() > 8) {
                    why = "stmt Call with unsupported callee/args";
                    return why.c_str();
                }
                if (s.cond && !Scan::exprOk(s.cond)) {
                    why = "stmt Call with unsupported cond";
                    return why.c_str();
                }
                for (const auto& a : s.args) {
                    if (!a || !Scan::exprOk(a)) {
                        why = "stmt Call with unsupported arg";
                        return why.c_str();
                    }
                }
                if (exprHasLoad(s.callee) ||
                    (s.cond && exprHasLoad(s.cond)))
                    usesMemory = true;
                if (Scan::kCallArgsMem) {
                    for (const auto& a : s.args)
                        if (exprHasLoad(a)) usesMemory = true;
                }
                if (s.callee->kind == Expr::Kind::Imm) {
                    if (callTargets)
                        callTargets->push_back(
                            static_cast<Addr>(s.callee->imm));
                } else if (hasDynCall) {
                    *hasDynCall = true;
                }
                continue;
            }
            if (s.kind == StmtKind::Syscall) {
                // Exception/system/trap marker — per-arch opt-in (the
                // port's machine emulator decides which pseudo-numbers
                // are nops vs run-stoppers).
                if (!Scan::syscallOk(s)) {
                    why = "stmt Syscall";
                    return why.c_str();
                }
                continue;
            }
            if (s.kind == StmtKind::Assign && s.value &&
                s.value->kind == Expr::Kind::Opaque) {
                // Opaque placeholder assign (the sc.w 0/1-result
                // carrier) — per-arch opt-in; defines no memory.
                if (!Scan::assignOpaqueOk(s)) {
                    why = "stmt Assign(Opaque)";
                    return why.c_str();
                }
                if (const char* dw = Scan::assignDstWhy(s.dst)) {
                    why = dw;
                    return why.c_str();
                }
                continue;
            }
            if (s.kind != StmtKind::Assign || !s.value ||
                !Scan::exprOk(s.value)) {
                why = std::string("stmt ") + stmtKindName(s);
                if (s.kind == StmtKind::Assign && s.value &&
                    !Scan::exprOk(s.value))
                    why += " with unsupported expr";
                return why.c_str();
            }
            // Arch-specific destination check (v-regs on AArch64,
            // non-int-fragment ids on x86-64; RV64 accepts all).
            if (const char* dw = Scan::assignDstWhy(s.dst)) {
                why = dw;
                return why.c_str();
            }
            // Optional whole-stmt Assign validation (AArch64: v-dst
            // assigns must carry scalar-FP value trees only).
            if (const char* vw = Scan::assignValueWhy(s)) {
                why = vw;
                return why.c_str();
            }
            if (exprHasLoad(s.value)) usesMemory = true;
        }
        switch (b.term.kind) {
            case TermKind::Fall:
            case TermKind::Jump:
            case TermKind::CondJump:
            case TermKind::Return:
                break;
            case TermKind::IndirectJump: {
                // Evaluated like any other expr; whether it lands on a
                // followable block/function is decided at run time.
                const Terminator& t = b.term;
                if (!t.targetExpr || !Scan::exprOk(t.targetExpr)) {
                    why = "indirectjump with unsupported targetExpr";
                    return why.c_str();
                }
                if (t.cond && !Scan::exprOk(t.cond)) {
                    why = "indirectjump with unsupported cond";
                    return why.c_str();
                }
                if (exprHasLoad(t.targetExpr) ||
                    (t.cond && exprHasLoad(t.cond)))
                    usesMemory = true;
                if (hasIndirect) *hasIndirect = true;
                break;
            }
            case TermKind::TailCall:
                if (tailTargets) tailTargets->push_back(b.term.target);
                break;
            default:
                why = std::string("term ") + termKindName(b.term);
                return why.c_str();
        }
        if (b.term.kind == TermKind::CondJump &&
            (!b.term.cond || !Scan::exprOk(b.term.cond))) {
            why = "condjump with unsupported cond";
            return why.c_str();
        }
        if (b.term.kind == TermKind::CondJump &&
            exprHasLoad(b.term.cond))
            usesMemory = true;
        if (b.term.kind == TermKind::Return && b.term.retVal &&
            !Scan::exprOk(b.term.retVal)) {
            why = "return with unsupported retVal";
            return why.c_str();
        }
        if (b.term.kind == TermKind::Return && b.term.retVal &&
            exprHasLoad(b.term.retVal))
            usesMemory = true;
    }
    return nullptr;
}

// ---------------------------------------------------------------------------
// Scalar 64-bit expression evaluation (RV64 + AArch64 ports).
//
// Mirrors each machine emulator's evalExpr node-for-node and op-for-op
// in the <=64-bit domain, extended with a Mem access for Load leaves
// and an EvalR status so memory faults and structurally-unsupported
// nodes stay distinguishable. The traits struct carries the handful of
// per-arch semantics; everything else is shared verbatim.
//
// Traits requirements:
//   static constexpr uint64_t kDivZero   // Div/DivU result on /0
//   static bool regFaults(uint32_t id)   // Reg leaf -> EvalR::Fault
//   static bool unOpExtra(UnOp, u64 a, u64& out)  // handled -> true
//   static uint32_t loadWidth(const Expr&)
//   static void loadPost(const Expr&, uint32_t w, u64 raw, u64& out)
//   static EvalR evalExtract(const ExprPtr&, const Env&, const Mem*,
//                            u64&, int depth)
//   static EvalR evalConcat(const ExprPtr&, const Env&, const Mem*,
//                           u64&, int depth)
// (evalExtract/evalConcat recurse through evalExpr64Impl<Tr>.)
// ---------------------------------------------------------------------------

inline constexpr int kEvalDepth64 = 64;

// 64-bit binop semantics — identical table on both ports except the
// divide-by-zero quotient (RV64M produces ~0, AArch64 produces 0).
template<typename Tr>
bool evalBin64Impl(BinOp op, uint64_t a, uint64_t b, uint64_t& out) {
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
            if (y == 0) { out = Tr::kDivZero; return true; }
            if (x == INT64_MIN && y == -1) { out = a; return true; }
            out = static_cast<uint64_t>(x / y);
            return true;
        }
        case BinOp::DivU: {
            if (b == 0) { out = Tr::kDivZero; return true; }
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
        default:
            // FP binops — unreachable on ports whose fragment scans
            // reject them (rv64/x64); AArch64 admits them.
            return evalFpBin64Impl(op, a, b, out);
    }
}

// Opt-in Expr::Kind::Intrinsic evaluation: ports that model arch
// intrinsics (AArch64's kIntrinsicA64 scalar subset) provide a static
// Tr::evalIntrinsic(e, env, mem, out, depth); everyone else gets
// Uneval — identical to the previous default-deny behaviour.
template<typename Tr, typename Mem>
auto evalIntrinsicDispatch(const ExprPtr& e, const Env& env,
                           const Mem* mem, uint64_t& out, int depth, int)
    -> decltype(Tr::evalIntrinsic(e, env, mem, out, depth),
                EvalR::Ok) {
    return Tr::evalIntrinsic(e, env, mem, out, depth);
}
template<typename Tr, typename Mem>
EvalR evalIntrinsicDispatch(const ExprPtr&, const Env&, const Mem*,
                            uint64_t&, int, long) {
    return EvalR::Uneval;
}

template<typename Tr, typename Mem>
EvalR evalExpr64Impl(const ExprPtr& e, const Env& env,
                     const Mem* mem, uint64_t& out, int depth) {
    if (!e || depth > kEvalDepth64) return EvalR::Uneval;
    switch (e->kind) {
        case Expr::Kind::Imm:
            out = static_cast<uint64_t>(e->imm);
            return EvalR::Ok;
        case Expr::Kind::Reg: {
            if (Tr::regFaults(e->reg)) return EvalR::Fault;
            const auto it = env.find(e->reg);
            out = it == env.end() ? 0ull : it->second;
            return EvalR::Ok;
        }
        case Expr::Kind::Bin: {
            uint64_t a, b;
            EvalR r = evalExpr64Impl<Tr>(e->lhs, env, mem, a, depth + 1);
            if (r != EvalR::Ok) return r;
            r = evalExpr64Impl<Tr>(e->rhs, env, mem, b, depth + 1);
            if (r != EvalR::Ok) return r;
            if (!evalBin64Impl<Tr>(e->binOp, a, b, out))
                return EvalR::Uneval;
            return EvalR::Ok;
        }
        case Expr::Kind::Un: {
            uint64_t a;
            const EvalR r = evalExpr64Impl<Tr>(e->lhs, env, mem, a,
                                               depth + 1);
            if (r != EvalR::Ok) return r;
            switch (e->unOp) {
                case UnOp::Neg: out = 0ull - a; return EvalR::Ok;
                case UnOp::LogNot: out = a == 0 ? 1 : 0; return EvalR::Ok;
                case UnOp::BitNot: out = ~a; return EvalR::Ok;
                case UnOp::Clz: {
                    const unsigned w = countOpWidth(e) ? countOpWidth(e) : 64;
                    const uint64_t x = a & maskBits(w);
                    out = x == 0 ? w : static_cast<uint64_t>(std::countl_zero(x)) -
                                   (64 - w);
                    return EvalR::Ok;
                }
                case UnOp::Ctz: {
                    const unsigned w = countOpWidth(e) ? countOpWidth(e) : 64;
                    const uint64_t x = a & maskBits(w);
                    out = x == 0 ? w : static_cast<uint64_t>(std::countr_zero(x));
                    return EvalR::Ok;
                }
                case UnOp::CPop: {
                    const unsigned w = countOpWidth(e) ? countOpWidth(e) : 64;
                    out = static_cast<uint64_t>(std::popcount(a & maskBits(w)));
                    return EvalR::Ok;
                }
                default:
                    if (Tr::unOpExtra(e->unOp, a, out))
                        return EvalR::Ok;
                    return EvalR::Uneval;  // Csr*/FP — unused
            }
        }
        case Expr::Kind::Load: {
            uint64_t addr;
            const EvalR r = evalExpr64Impl<Tr>(e->lhs, env, mem, addr,
                                               depth + 1);
            if (r != EvalR::Ok) return r;
            const uint32_t w = Tr::loadWidth(*e);
            if (!mem || (w != 1 && w != 2 && w != 4 && w != 8))
                return EvalR::Uneval;
            uint64_t raw;
            if (!mem->read(addr, w, raw)) return EvalR::Fault;
            Tr::loadPost(*e, w, raw, out);
            return EvalR::Ok;
        }
        case Expr::Kind::Select: {
            uint64_t c;
            const EvalR r = evalExpr64Impl<Tr>(e->lhs, env, mem, c,
                                               depth + 1);
            if (r != EvalR::Ok) return r;
            // Only the taken arm is evaluated — a Load in the dead arm
            // must not fault (lazy Select, matching both emulators).
            return evalExpr64Impl<Tr>(c != 0 ? e->rhs : e->selElse, env,
                                      mem, out, depth + 1);
        }
        case Expr::Kind::Extract:
            return Tr::evalExtract(e, env, mem, out, depth);
        case Expr::Kind::ZeroExt: {
            uint64_t v;
            const EvalR r = evalExpr64Impl<Tr>(e->lhs, env, mem, v,
                                               depth + 1);
            if (r != EvalR::Ok) return r;
            const unsigned w = e->bits ? e->bits : 64;
            out = (w >= 64) ? v : (v & maskBits(w));
            return EvalR::Ok;
        }
        case Expr::Kind::SignExt: {
            // Source width comes from the operand's `bits` (e.g.
            // SignExt(Extract(x,0,32),64) sign-extends 32 -> 64);
            // `bits` on the node is the destination width.
            uint64_t v;
            const EvalR r = evalExpr64Impl<Tr>(e->lhs, env, mem, v,
                                               depth + 1);
            if (r != EvalR::Ok) return r;
            const unsigned sw = signExtSourceWidth(e);
            const unsigned tw = e->bits ? e->bits : 64;
            if (sw == 0 || sw >= 64) {
                out = (tw >= 64) ? v : (v & maskBits(tw));
                return EvalR::Ok;
            }
            const uint64_t m = 1ull << (sw - 1);
            v &= maskBits(sw);
            const int64_t sv = static_cast<int64_t>((v ^ m) - m);
            out = static_cast<uint64_t>(sv);
            if (tw < 64) out &= maskBits(tw);
            return EvalR::Ok;
        }
        case Expr::Kind::Concat:
            return Tr::evalConcat(e, env, mem, out, depth);
        case Expr::Kind::FImm:
            // Raw IEEE bit pattern — mirrors both machine evaluators.
            // Unreachable on ports whose scans reject FImm.
            out = static_cast<uint64_t>(e->imm);
            return EvalR::Ok;
        case Expr::Kind::Fma: {
            // Scalar (64-bit container) path — mirrors
            // Arm64Emu::evalExprDepth's Fma case: no width mask here;
            // v-register destinations mask via the arch's wide-value
            // evaluator instead.
            uint64_t a, b, c;
            EvalR r = evalExpr64Impl<Tr>(e->lhs, env, mem, a, depth + 1);
            if (r != EvalR::Ok) return r;
            r = evalExpr64Impl<Tr>(e->rhs, env, mem, b, depth + 1);
            if (r != EvalR::Ok) return r;
            r = evalExpr64Impl<Tr>(e->selElse, env, mem, c, depth + 1);
            if (r != EvalR::Ok) return r;
            const uint32_t w = e->width ? e->width : 8;
            out = static_cast<uint64_t>(dc::fp::fmaBits(
                e->fmaOp, w, static_cast<int64_t>(a),
                static_cast<int64_t>(b), static_cast<int64_t>(c)));
            return EvalR::Ok;
        }
        case Expr::Kind::Intrinsic:
            return evalIntrinsicDispatch<Tr, Mem>(e, env, mem, out,
                                                  depth, 0);
        default:
            return EvalR::Uneval;  // Ssa/Opaque/Flag
    }
}

// ---------------------------------------------------------------------------
// Case battery + driver.
//
// Cfg requirements (all static members):
//   using Emu; using Mem; using Tab;         // emulator / flat-mem /
//                                          // IrFuncTab types
//   kTag, kSeed, kArch, kArchName, kStackPad, kSpAdj,
//   kNArgs, kEmuBudget, kIrBudget, kEmuBudgetRetry,
//   kTraceArg, kRetWhy, kMOTag, kNoMemWarn
//   ensureBackend()                          // e.g. arm64Backend()
//   scan(...)                                // fragment scan wrapper
//   evalIr(tab, fi, env, budget, mem)       // the port's CFG walker
//   runMachine(emu, entry, args, budget)     // -> MachOut
//   primeEnvCase(env, args, sp, mem)         // per-case env prime
//   makeArgs(i, bounded, rng, args)          // argument generator
//   regsMatch(env, emu) -> bool              // post-run regfile compare
//   dumpDiffs(env, emu)                      // mismatch dump
//   computeMemNeed(lifted, supported, liftIndex)
//   tabAddPre(lf, tab, memTempl) -> bool     // may reject (x64 groups)
//   tabAddPost(lf, tab, view)                // e.g. arm64 stmtPc
//   phase4Skip(lf, memTemplOk, tabIdx)       // -> reason or nullptr
//   caseMemTempl(lf, memTemplOk, memTempl)   // -> const Mem* or nullptr
// ---------------------------------------------------------------------------

// Argument generator shared by the RV64 and AArch64 ports (identical
// edge tables and mixing).
inline void genArgsBasic(int i, bool bounded, std::mt19937& rng,
                         std::vector<uint64_t>& args) {
    static const uint64_t edges[] = {0, 1, ~0ull, 2, ~1ull,
                              0x7fffffffffffffffull,
                              0x8000000000000000ull,
                              0xffffffffull, 0x100000000ull,
                              4095, ~4095ull, 0x123456789abcdef0ull,
                              ~0x123456789abcdef0ull, 100, ~100ull};
    constexpr int nEdges =
        static_cast<int>(sizeof(edges) / sizeof(edges[0]));
    // Bounded-domain edges: small magnitudes only — on O(n^2) loop
    // functions large counts can never finish inside the step budgets.
    const int64_t boundedEdges[] = {INT64_MIN, -1, 0, 1, 2, 100, 5, 6, 7, 8};
    constexpr int nBoundedEdges =
        static_cast<int>(sizeof(boundedEdges) / sizeof(boundedEdges[0]));
    if (bounded) {
        args[0] = i < nBoundedEdges
                      ? static_cast<uint64_t>(boundedEdges[i])
                      : static_cast<uint64_t>(
                            static_cast<int64_t>(rng() % 1025) - 256);
        for (int j = 1; j < static_cast<int>(args.size()); ++j)
            args[j] = static_cast<uint64_t>(rng()) |
                      (static_cast<uint64_t>(rng()) << 32);
    } else if (i < nEdges * nEdges) {
        args[0] = edges[i / nEdges];
        args[1] = edges[i % nEdges];
        args[2] = edges[(i / nEdges + i % nEdges) % nEdges];
        for (int j = 3; j < static_cast<int>(args.size()); ++j)
            args[j] = edges[(i + j) % nEdges];
    } else {
        for (size_t j = 0; j < args.size(); ++j)
            args[j] = static_cast<uint64_t>(rng()) |
                      (static_cast<uint64_t>(rng()) << 32);
    }
}

// Forward declaration — defined below.
template<typename Cfg>
void judgeCase(const ElfSymbol& sym, const std::vector<uint64_t>& args,
               const Env& env, const IrResult& ir, const MachOut& mo,
               const typename Cfg::Emu& regsEmu,
               const typename Cfg::Mem* irMem,
               const typename Cfg::Emu* memEmu, Stats& st, int& funcFail);

// Runs the case battery for one supported function.
template<typename Cfg>
int runFunctionImpl(const ElfSymbol& sym, typename Cfg::Emu& emu,
                    Addr sp, bool bounded, int cases, std::mt19937& rng,
                    const std::vector<RegionSpec>& specs,
                    const typename Cfg::Mem* memTempl, Stats& st,
                    const typename Cfg::Tab& tab, int fi) {
    using Mem = typename Cfg::Mem;
    using Emu = typename Cfg::Emu;
    Env env;
    env.reserve(64);

    int funcFail = 0;
    for (int i = 0; i < cases; ++i) {
        std::vector<uint64_t> args(Cfg::kNArgs);
        Cfg::makeArgs(i, bounded, rng, args);

        if (std::getenv("IRDIFF_TRACE"))
            std::fprintf(stderr, "  case %d %s=0x%llx\n", i, Cfg::kTraceArg,
                         static_cast<unsigned long long>(args[0]));

        const bool usesMemory = memTempl != nullptr;
        if (usesMemory) {
            // Memory-touching path: fresh FlatMem64 copy + fresh
            // emulator(s) mapped from the same region specs so
            // post-run memory can be diffed region-by-region.
            Mem irMem = *memTempl;
            Emu machEmu, retryEmu;
            const Emu* memEmu = &machEmu;
            MachOut mo;
            Cfg::primeEnvCase(env, args, sp, &irMem);
            if (!mapEmuRegions(machEmu, specs)) {
                // Mapping failed — cannot compare honestly.
                ++st.casesSkippedUneval;
                continue;
            }
            IrResult ir = Cfg::evalIr(tab, fi, env, Cfg::kIrBudget, &irMem);
            mo = Cfg::runMachine(machEmu, sym.value, args, Cfg::kEmuBudget);
            if (ir.outcome == IrOutcome::Unevaluable) {
                ++st.casesSkippedUneval;
                continue;
            }
            if (mo.budgetOut &&
                (ir.outcome == IrOutcome::Returned ||
                 ir.outcome == IrOutcome::Budget ||
                 ir.outcome == IrOutcome::Fault)) {
                // Retry on a fresh machine image with a larger budget;
                // the memory diff below must see THIS run's regions.
                if (mapEmuRegions(retryEmu, specs)) {
                    mo = Cfg::runMachine(retryEmu, sym.value, args,
                                         Cfg::kEmuBudgetRetry);
                    memEmu = &retryEmu;
                }
            }
            judgeCase<Cfg>(sym, args, env, ir, mo, *memEmu, &irMem,
                           memEmu, st, funcFail);
            continue;
        }

        // Pure-function path: shared emulator (memory untouched, so
        // reset() alone reproduces a fresh run).
        Cfg::primeEnvCase(env, args, sp, nullptr);
        IrResult ir = Cfg::evalIr(tab, fi, env, Cfg::kIrBudget, nullptr);
        MachOut mo = Cfg::runMachine(emu, sym.value, args, Cfg::kEmuBudget);
        if (ir.outcome == IrOutcome::Unevaluable) {
            ++st.casesSkippedUneval;
            continue;
        }
        if (mo.budgetOut &&
            (ir.outcome == IrOutcome::Returned ||
             ir.outcome == IrOutcome::Budget ||
             ir.outcome == IrOutcome::Fault)) {
            mo = Cfg::runMachine(emu, sym.value, args, Cfg::kEmuBudgetRetry);
        }
        judgeCase<Cfg>(sym, args, env, ir, mo, emu, nullptr, nullptr, st,
                       funcFail);
    }
    return funcFail;
}

// Post-run verdict for one case — the Returned/Budget/Fault/
// ForeignTarget/NavError decision tree shared verbatim by all three
// ports. regsEmu is the emulator that produced `mo` (its live regfile
// equals the mo snapshot); memEmu/irMem are set only on the
// memory-touching path and gate the region diff.
template<typename Cfg>
void judgeCase(const ElfSymbol& sym, const std::vector<uint64_t>& args,
               const Env& env, const IrResult& ir, const MachOut& mo,
               const typename Cfg::Emu& regsEmu,
               const typename Cfg::Mem* irMem,
               const typename Cfg::Emu* memEmu, Stats& st, int& funcFail) {
    const bool emuHalted = mo.ok;
    const bool emuFault = mo.faulted;
    const bool emuBudgetOut = mo.budgetOut;

    bool bad = false;
    const char* why = nullptr;
    if (ir.outcome == IrOutcome::Returned) {
        if (emuHalted) {
            if (!Cfg::regsMatch(env, regsEmu)) {
                bad = true;
                why = "register mismatch";
            }
            if (!bad && ir.retval != mo.retval) {
                bad = true;
                why = Cfg::kRetWhy;
            }
            if (!bad && memEmu &&
                !memoriesEqual(*irMem, memEmu->regions())) {
                bad = true;
                why = "memory mismatch";
            }
        } else if (emuBudgetOut) {
            bad = true;
            why = "IR returned but emulator exhausted budget";
        } else {
            bad = true;
            why = emuFault ? "IR returned but emulator faulted"
                           : "IR returned but emulator stopped";
        }
    } else if (ir.outcome == IrOutcome::Syscall) {
        // Both sides stopped at the same exception/system/trap
        // boundary: the register file at the stop, the return
        // register, and memory must all agree.
        if (!mo.syscall) {
            bad = true;
            why = emuHalted ? "IR syscall-stop but emulator returned"
                 : emuFault ? "IR syscall-stop but emulator faulted"
                 : emuBudgetOut
                     ? "IR syscall-stop but emulator exhausted budget"
                     : "IR syscall-stop but emulator unsupported";
        } else {
            if (!Cfg::regsMatch(env, regsEmu)) {
                bad = true;
                why = "register mismatch";
            }
            if (!bad && ir.retval != mo.retval) {
                bad = true;
                why = Cfg::kRetWhy;
            }
            if (!bad && memEmu &&
                !memoriesEqual(*irMem, memEmu->regions())) {
                bad = true;
                why = "memory mismatch";
            }
        }
    } else if (ir.outcome == IrOutcome::Budget) {
        if (emuHalted) {
            ++st.casesSkippedBudget;
            return;
        } else if (!emuBudgetOut) {
            bad = true;
            why = "IR exhausted budget but emulator stopped";
        } else {
            ++st.casesSkippedBudget;
            return;
        }
    } else if (ir.outcome == IrOutcome::Fault) {
        if (emuHalted) {
            bad = true;
            why = "IR faulted but emulator returned";
        } else if (emuFault) {
            if (ir.faultAddr != 0 && mo.pc != ir.faultAddr) {
                bad = true;
                why = "fault pc mismatch";
            } else {
                ++st.casesBothFault;
            }
        } else if (emuBudgetOut) {
            bad = true;
            why = "IR faulted but emulator exhausted budget";
        } else {
            bad = true;
            why = "IR faulted but emulator stopped";
        }
    } else if (ir.outcome == IrOutcome::ForeignTarget) {
        ++st.casesSkippedForeign;
        return;
    } else if (ir.outcome == IrOutcome::NavError) {
        bad = true;
        why = "IR jump target outside block map";
    }

    if (bad) {
        ++funcFail;
        ++st.failures;
        if (funcFail <= 5) {
            std::fprintf(stderr,
                "MISMATCH %s(%s): %s\n"
                "  emu: ok=%d fault=%d sys=%d unsup=%d %s=0x%llx "
                "steps=%llu pc=0x%llx\n"
                "  ir : outcome=%d %s=0x%llx\n",
                sym.name.c_str(), hexArgs(args).c_str(), why,
                emuHalted ? 1 : 0, emuFault ? 1 : 0,
                mo.syscall ? 1 : 0, mo.unsupported ? 1 : 0,
                Cfg::kMOTag,
                static_cast<unsigned long long>(mo.retval),
                static_cast<unsigned long long>(mo.steps),
                static_cast<unsigned long long>(mo.pc),
                static_cast<int>(ir.outcome),
                Cfg::kMOTag,
                static_cast<unsigned long long>(ir.retval));
            if (ir.outcome == IrOutcome::Returned)
                Cfg::dumpDiffs(env, regsEmu);
        }
    } else {
        ++st.casesCompared;
    }
}

// ---------------------------------------------------------------------------
// Driver — shared main() body.
// ---------------------------------------------------------------------------

// Per-function record built in phase 1 (lift + fragment scan). The x64
// port adds grpFail for its insn-boundary recovery.
struct LiftedFn {
    const ElfSymbol* sym = nullptr;
    Function fn;
    bool liftOk = false;
    bool scanOk = false;
    bool ownMem = false;
    bool hasInd = false;
    bool hasDynCall = false;
    std::vector<Addr> tailTargets;
    std::vector<Addr> callTargets;
    std::string why;
    std::string liftErr;
    Addr badTail = 0;
    Addr badCall = 0;
    bool memNeed = false;
    bool grpFail = false;   // x64: insn-boundary recovery failed
};

// The RV64/AArch64 memory-need propagation: own fragment touches
// memory, can reach a memory-touching function via tail/direct call,
// or has an IndirectJump/dynamic Call while any supported function
// touches memory (runtime target could be any supported entry).
inline void memNeedFixpointImpl(std::vector<LiftedFn>& lifted,
                                const std::vector<char>& supported,
                                const std::unordered_map<Addr, int>& liftIndex) {
    const auto entryOf = [&](Addr a) -> int {
        const auto it = liftIndex.find(a);
        return it == liftIndex.end() ? -1 : it->second;
    };
    bool anyOwnMem = false;
    for (size_t i = 0; i < lifted.size(); ++i)
        if (supported[i] && lifted[i].ownMem) anyOwnMem = true;
    for (size_t i = 0; i < lifted.size(); ++i) {
        if (!supported[i]) continue;
        lifted[i].memNeed = lifted[i].ownMem ||
            ((lifted[i].hasInd || lifted[i].hasDynCall) && anyOwnMem);
    }
    for (bool changed = true; changed;) {
        changed = false;
        for (size_t i = 0; i < lifted.size(); ++i) {
            if (!supported[i] || lifted[i].memNeed) continue;
            const auto reachesMem = [&](Addr t) {
                const int j = entryOf(t);
                return j >= 0 && supported[j] && lifted[j].memNeed;
            };
            bool hit = false;
            for (Addr t : lifted[i].tailTargets) hit |= reachesMem(t);
            for (Addr t : lifted[i].callTargets) hit |= reachesMem(t);
            if (hit) {
                lifted[i].memNeed = true;
                changed = true;
            }
        }
    }
}

template<typename Cfg>
int difftestMainImpl(int argc, char** argv) {
    const char* elfPath = nullptr;
    int cases = 300;
    uint32_t seed = Cfg::kSeed;
    std::unordered_set<std::string> only;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--cases" && i + 1 < argc) {
            cases = std::atoi(argv[++i]);
        } else if (arg == "--seed" && i + 1 < argc) {
            seed = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 0));
        } else if (arg == "--func" && i + 1 < argc) {
            only.insert(argv[++i]);
        } else if (!arg.empty() && arg[0] != '-') {
            elfPath = argv[i];
        } else {
            std::fprintf(stderr, "%s: bad argument '%s'\n", Cfg::kTag,
                         arg.c_str());
            return 2;
        }
    }
    if (!elfPath || cases <= 0) {
        std::fprintf(stderr,
            "usage: dc_%s <fixture.elf> [--cases N] "
            "[--seed S] [--func NAME]...\n", Cfg::kTag);
        return 2;
    }

    auto imgR = dc::BinaryImage::load(elfPath);
    if (!imgR) {
        std::fprintf(stderr, "%s: cannot load '%s': %s\n", Cfg::kTag,
                     elfPath, imgR.error.c_str());
        return 2;
    }
    dc::BinaryImage& img = imgR.value;
    if (img.arch() != Cfg::kArch) {
        std::fprintf(stderr, "%s: %s ELF required\n", Cfg::kTag,
                     Cfg::kArchName);
        return 2;
    }

    dc::ImageProgramView view(img);

    Cfg::ensureBackend();

    // Region specs shared by the IR FlatMem64 template and every
    // machine-side emulator (fresh emu per memory-touching case).
    std::vector<RegionSpec> specs;
    Addr stackTop = 0;
    const bool specsOk =
        buildRegionSpecs(img, specs, stackTop, Cfg::kStackPad);
    typename Cfg::Mem memTempl;
    bool memTemplOk = false;
    if (specsOk) {
        memTempl = flatMemFromSpecs<typename Cfg::Mem>(specs);
        memTemplOk = true;
    }
    if (!memTemplOk)
        std::fprintf(stderr, "%s: warning: %s\n", Cfg::kTag,
                     Cfg::kNoMemWarn);

    // Shared machine emu for pure functions (reset() per run; memory is
    // never touched by the supported pure fragment).
    typename Cfg::Emu emu;
    if (specsOk && !mapEmuRegions(emu, specs)) {
        std::fprintf(stderr, "%s: failed to map image regions\n",
                     Cfg::kTag);
        return 2;
    }
    const Addr sp = stackTop == 0 ? 0 : stackTop - Cfg::kSpAdj;

    Stats st;
    std::mt19937 rng(seed);

    std::vector<const ElfSymbol*> fns = view.functions();

    // Stripped images carry no function symbols: fall back to the
    // project's own function discovery (entry traversal + linear sweep —
    // the same path src/cli/imagepipe.cpp uses), so stripped ELFs get
    // real coverage instead of a 0-function SKIP. Discovered ElfSymbols
    // are owned by `discovered` and `fns` points into it, so the vector
    // must not be resized after the pointers are taken.
    std::vector<ElfSymbol> discovered;
    if (fns.empty()) {
        if (auto disc = dc::discoverFunctions(view); disc) {
            discovered = std::move(disc.value);
            for (const auto& sym : discovered) fns.push_back(&sym);
            std::fprintf(stderr,
                         "%s: no function symbols; "
                         "function discovery found %zu\n",
                         Cfg::kTag, discovered.size());
        } else {
            std::fprintf(stderr,
                         "%s: function discovery failed: %s\n",
                         Cfg::kTag, disc.error.c_str());
        }
    }

    // Phase 1: lift and fragment-scan EVERY symbol — even ones filtered
    // out by --func — because TailCall/IndirectJump/Call continuation
    // needs the callee's lifted blocks in the run table.
    std::vector<LiftedFn> lifted;
    lifted.reserve(fns.size());
    std::unordered_map<Addr, int> liftIndex;
    for (const ElfSymbol* sym : fns) {
        LiftedFn lf;
        lf.sym = sym;
        auto fr = dc::buildFunction(view, *sym);
        if (!fr) {
            lf.liftErr = fr.error;
        } else {
            lf.fn = std::move(fr.value);
            lf.liftOk = true;
            bool usesMemory = false;
            std::vector<Addr> tt, ct;
            bool hi = false, hd = false;
            const char* why = Cfg::scan(lf.fn, usesMemory, &tt, &hi,
                                        &ct, &hd);
            if (why) {
                lf.why = why;
            } else {
                lf.scanOk = true;
                lf.ownMem = usesMemory;
                lf.hasInd = hi;
                lf.hasDynCall = hd;
                lf.tailTargets = std::move(tt);
                lf.callTargets = std::move(ct);
            }
            liftIndex.emplace(lf.fn.address,
                              static_cast<int>(lifted.size()));
        }
        lifted.push_back(std::move(lf));
    }

    // Phase 2: supported-set fixpoint — a TailCall/Call continuation
    // target must itself be supported.
    std::vector<char> supported(lifted.size(), 0);
    for (size_t i = 0; i < lifted.size(); ++i)
        supported[i] = lifted[i].scanOk ? 1 : 0;
    for (bool changed = true; changed;) {
        changed = false;
        for (size_t i = 0; i < lifted.size(); ++i) {
            if (!supported[i]) continue;
            for (Addr t : lifted[i].tailTargets) {
                const auto it = liftIndex.find(t);
                const int j = it == liftIndex.end() ? -1 : it->second;
                if (j < 0 || !supported[j]) {
                    supported[i] = 0;
                    lifted[i].badTail = t;
                    changed = true;
                    break;
                }
            }
            if (!supported[i]) continue;
            for (Addr t : lifted[i].callTargets) {
                const auto it = liftIndex.find(t);
                const int j = it == liftIndex.end() ? -1 : it->second;
                if (j < 0 || !supported[j]) {
                    supported[i] = 0;
                    lifted[i].badCall = t;
                    changed = true;
                    break;
                }
            }
        }
    }

    Cfg::computeMemNeed(lifted, supported, liftIndex);

    // Phase 3: build the run table over the supported set only, plus
    // any per-arch recovery tables (arm64 stmtPc, x64 InsnGroup).
    typename Cfg::Tab tab;
    std::vector<int> tabIndex(lifted.size(), -1);
    for (size_t i = 0; i < lifted.size(); ++i) {
        if (!supported[i]) continue;
        if (!Cfg::tabAddPre(lifted[i], tab, memTemplOk ? &memTempl
                                                     : nullptr))
            continue;
        tabIndex[i] = static_cast<int>(tab.fns.size());
        tab.fns.push_back(&lifted[i].fn);
        tab.blockAt.emplace_back();
        auto& bm = tab.blockAt.back();
        bm.reserve(lifted[i].fn.blocks.size() * 2);
        for (const auto& b : lifted[i].fn.blocks) bm[b.start] = b.id;
        tab.entryAt.emplace(lifted[i].fn.address, tabIndex[i]);
        Cfg::tabAddPost(lifted[i], tab, view);
    }

    // Phase 4: report + run cases for the (possibly --func-filtered)
    // set.
    for (size_t i = 0; i < lifted.size(); ++i) {
        LiftedFn& lf = lifted[i];
        const ElfSymbol* sym = lf.sym;
        if (!only.empty() && !only.count(sym->name)) continue;
        ++st.functions;

        if (!lf.liftOk) {
            ++st.liftFail;
            std::fprintf(stderr, "LIFT-FAIL %s @0x%llx: %s\n",
                         sym->name.c_str(),
                         static_cast<unsigned long long>(sym->value),
                         lf.liftErr.c_str());
            continue;
        }
        if (!lf.scanOk) {
            ++st.unsupported;
            std::printf("%-14s unsupported (%s)\n", sym->name.c_str(),
                        lf.why.c_str());
            continue;
        }
        if (!supported[i]) {
            ++st.unsupported;
            char buf[128];
            if (lf.badCall)
                std::snprintf(buf, sizeof(buf),
                              "stmt Call to unsupported target 0x%llx",
                              static_cast<unsigned long long>(lf.badCall));
            else
                std::snprintf(buf, sizeof(buf),
                              "term TailCall to unsupported target 0x%llx",
                              static_cast<unsigned long long>(lf.badTail));
            std::printf("%-14s unsupported (%s)\n", sym->name.c_str(), buf);
            continue;
        }
        if (const char* skip =
                Cfg::phase4Skip(lf, memTemplOk, tabIndex[i])) {
            ++st.unsupported;
            std::printf("%-14s unsupported (%s)\n", sym->name.c_str(),
                        skip);
            continue;
        }
        ++st.supported;
        if (lf.memNeed) ++st.memFunctions;

        // Probe: does the function fail to halt on large arguments?
        // step() rc -2 (budgetOut) is the non-terminating signal.
        // memNeed functions probe on a fresh emu so stores/stack writes
        // cannot pollute the shared instance's image regions.
        std::vector<uint64_t> probe(Cfg::kNArgs, 0x7fffffffffffffffull);
        bool bounded = false;
        if (lf.memNeed && specsOk) {
            typename Cfg::Emu probeEmu;
            if (mapEmuRegions(probeEmu, specs)) {
                const MachOut pr = Cfg::runMachine(
                    probeEmu, sym->value, probe, 100000);
                bounded = pr.budgetOut;
            }
        } else {
            const MachOut pr = Cfg::runMachine(
                emu, sym->value, probe, 100000);
            bounded = pr.budgetOut;
        }

        const int before = st.failures;
        runFunctionImpl<Cfg>(*sym, emu, sp, bounded, cases, rng, specs,
                             Cfg::caseMemTempl(lf, memTemplOk, memTempl),
                             st, tab, tabIndex[i]);
        std::printf("%-14s %s %d cases, %d new failures\n",
                    sym->name.c_str(), bounded ? "[bounded]" : "        ",
                    cases, st.failures - before);
    }

    std::printf(
        "%s: %d functions (%d lift-fail, %d unsupported, "
        "%d supported, %d with memory), %d cases compared, %d skipped "
        "(unevaluable), %d skipped (foreign target), %d skipped (budget), "
        "%d both-fault, %d failures (seed 0x%x)\n",
        Cfg::kTag,
        st.functions, st.liftFail, st.unsupported, st.supported,
        st.memFunctions, st.casesCompared, st.casesSkippedUneval,
        st.casesSkippedForeign, st.casesSkippedBudget, st.casesBothFault,
        st.failures, seed);
    return st.failures == 0 && st.liftFail == 0 ? 0 : 1;
}

}  // namespace dtd64
