// Translation-validation pilot: lifted-IR vs machine-code differential
// for RV64 (the RV64 sibling of tests/ir_difftest.cpp, which is RV32-only
// because it is bound to ElfFile/Emulator/evalConst — all 32-bit).
//
// For every function symbol in an RV64 ELF64 fixture this tool:
//   1. lifts the function to IR with buildFunction() over an
//      ImageProgramView (BinaryImage::load + ImageProgramView — ElfFile
//      only accepts ELF32). The lift goes through the dc_arch rv64
//      backend (decode -> liftDecoded), so what is checked is exactly
//      what the RV64 lifter emits, raw per-instruction — no decompiler
//      passes run,
//   2. checks the IR stays inside a supported fragment. RV64 carries no
//      FP (rv64Backend decode rejects every FP encoding), so the
//      fragment is integer-only but WIDER than RV32's: 64-bit Imm/Reg/
//      Bin/Un values plus the IR v2 width nodes the *W-ops need
//      (Extract/ZeroExt/SignExt), Select, Load exprs of width 1/2/4/8,
//      non-atomic unmasked Store stmts of width 1/2/4/8, and
//      Jump/CondJump/Return/Fall terminators plus IndirectJump, TailCall
//      and Call stmts with the same continuation-frame semantics as the
//      RV32 harness (jal/jalr rd=ra: args evaluated into a0..a7, ra =
//      insnAddr + insnLen where insnLen comes from the same 2-byte
//      (hw&3)==3 probe Rv64Emu's fetch uses — RV64C compressed insns are
//      2 bytes),
//   3. interprets that IR directly on random/edge inputs with a tiny CFG
//      walker. Integer expressions are evaluated by a local 64-bit
//      evaluator mirroring Rv64Emu::evalExpr's node set and op tables
//      (RV64M has no traps: div/rem by zero produce defined results, so
//      there is no div-by-zero skip bucket). Load leaves resolve through
//      a flat byte memory model replicating Rv64Emu::read/write
//      (byte-granular, cross-region, permissive — no writability, no
//      4 GiB wrap limit),
//   4. compares the result against the machine code on identical inputs —
//      full x0..x31 register file as 64-bit values. The machine side is
//      dc::Rv64Emu (src/riscv64_interp.cpp): fetch -> rv64Backend().
//      decode -> liftDecoded -> interpret, stepped directly so the
//      halt/fault/budget/syscall/unsupported classes stay distinct
//      (Rv64Emu::run() folds budget and fault into one flag). For
//      memory-touching functions each case runs on a FRESH Rv64Emu
//      mapped from the same region list the IR FlatMem64 mirrors, and
//      post-run memory is diffed region-by-region against the IR side's
//      memory (both derive from the same BinaryImage segment bytes plus
//      the same private stack region).
//
// This catches LIFT bugs exactly like the RV32 pilot: wrong operand
// order, wrong BinOp selection, sign/zero-extension slips (including
// the *W-op Extract/SignExt/ZeroExt lowering), branch-condition
// inversion, wrong register destination, masked-shift mistakes. It does
// NOT validate the decompiler passes and cannot see functions outside
// the supported fragment (reported as coverage, not failures).
//
// Known honest gaps (same shape as the RV32 harness):
//   * Functions needing > IR_BUDGET block visits or > EMU_BUDGET machine
//     steps on both sides are counted as consistent non-termination;
//     one-sided budget exhaustion is a failure.
//   * The 64-bit evaluator is this file's own implementation of the RV64
//     semantics (there is no shared evalConst64 in libdc — detail::
//     evalConst is a 32-bit evaluator that refuses to fold on 64-bit
//     targets). A bug shared between it and Rv64Emu's evaluator would
//     cancel out; the two are independent implementations.
//   * IndirectJump whose evaluated target is neither a block start of
//     the current function nor the entry of another supported function
//     cannot be followed; those cases are counted "skipped (foreign
//     target)". TailCall targets and direct (Imm-callee) Call targets
//     are resolved statically via the same greatest-fixpoint supported-
//     set computation as RV32; non-Imm Call callees are dynamic and
//     resolve per case.
//   * Call depth is bounded (kMaxCallDepth = 16 frames); deeper nesting
//     is "skipped (unevaluable)".
//   * Atomic (.w AMO/lr/sc) stores are outside the fragment — the scan
//     rejects s.atomic, so functions containing them are coverage gaps.
//     Rv64Emu models them; the IR walker does not need to.
//   * Memory: each memory-touching case runs both sides on a fresh copy
//     of the image's initial memory (segments + zeroed stack). Unmapped
//     accesses fault on both sides and are counted consistent; when the
//     lifter attributed the faulting node (Stmt/Terminator::insnAddr)
//     the machine's fault pc must equal it. Post-run memory is diffed
//     only when both sides stopped cleanly.
//
// Usage: dc_ir_difftest_rv64 <fixture.elf> [--cases N] [--seed S]
//        [--func NAME]...
// Exit: 0 = no divergence, 1 = divergence/lift failure, 2 = usage error.

#include "dc/arch.hpp"
#include "dc/cfg.hpp"
#include "dc/image.hpp"
#include "dc/ir.hpp"
#include "dc/program_view.hpp"
#include "dc/riscv64_interp.hpp"

#include <algorithm>
#include <bit>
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

namespace {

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

constexpr int kNArgs = 8;                 // a0..a7 = x10..x17
// Same calibration as the RV32 harness: one emulator step ~= one lifted
// machine instruction; the IR walker charges ~one unit per lifted
// stmt/terminator evaluation.
constexpr uint64_t kEmuBudget = 4000000;
constexpr uint64_t kIrBudget = 4000000;
constexpr uint64_t kEmuBudgetRetry = 16000000;
// Lifter pseudo-register staging atomic/sc.w results (same id as
// rv64_lift.cpp's kCsrTmp and Rv64Emu::kRv64CsrTmp).
constexpr uint32_t kCsrTmp = dc::kRv64CsrTmp;
constexpr Addr kHaltPc = dc::kRv64HaltPc;
constexpr uint64_t kStackSize = 0x100000;  // mirrors mapEmuStackRegion

// ---------------------------------------------------------------------------
// Supported-fragment scan
// ---------------------------------------------------------------------------

bool binOpSupported(BinOp op) {
    switch (op) {
        case BinOp::Add: case BinOp::Sub: case BinOp::Mul:
        case BinOp::MulH: case BinOp::MulHSU: case BinOp::MulHU:
        case BinOp::Div: case BinOp::DivU: case BinOp::Rem: case BinOp::RemU:
        case BinOp::And: case BinOp::Or: case BinOp::Xor:
        case BinOp::Shl: case BinOp::Shr: case BinOp::Sar:
        case BinOp::Eq: case BinOp::Ne:
        case BinOp::Lt: case BinOp::Le: case BinOp::Gt: case BinOp::Ge:
        case BinOp::LtU: case BinOp::LeU: case BinOp::GtU: case BinOp::GeU:
            return true;
        default:
            // Clmul*/ClmulH/ClmulR (Zbc) and every FP op: the rv64
            // backend never emits them (decode rejects FP; Zbc is not in
            // the implemented subset) and Rv64Emu's evaluator rejects
            // them too — keeping the scan aligned with the machine side.
            return false;
    }
}

bool unOpSupported(UnOp op) {
    switch (op) {
        case UnOp::Neg: case UnOp::LogNot: case UnOp::BitNot:
        case UnOp::Clz: case UnOp::Ctz: case UnOp::CPop:
            // Same set Rv64Emu::evalExpr implements (Rev8/Csr*/FP are
            // rejected there, so they stay rejected here).
            return true;
        default:
            return false;
    }
}

bool exprSupported(const ExprPtr& e);

// Integer loads only: fpSize == 0 and width in {1,2,4,8} (ld is width 8;
// lw/lwu stay width 4 distinguished by signExt). RV64 has no FP loads —
// decode rejects every FP encoding, so fpSize != 0 cannot legitimately
// appear; rejecting it keeps the scan honest if it ever does.
bool loadExprSupported(const Expr& e) {
    return e.fpSize == 0 &&
           (e.width == 1 || e.width == 2 || e.width == 4 || e.width == 8) &&
           exprSupported(e.lhs);
}

bool exprSupported(const ExprPtr& e) {
    if (!e) return false;
    switch (e->kind) {
        case Expr::Kind::Imm:
        case Expr::Kind::Reg:
            return true;
        case Expr::Kind::Bin:
            return binOpSupported(e->binOp) && exprSupported(e->lhs) &&
                   exprSupported(e->rhs);
        case Expr::Kind::Un:
            return unOpSupported(e->unOp) && exprSupported(e->lhs);
        case Expr::Kind::Select:
            return exprSupported(e->lhs) && exprSupported(e->rhs) &&
                   exprSupported(e->selElse);
        case Expr::Kind::Load:
            return loadExprSupported(*e);
        case Expr::Kind::Extract:
        case Expr::Kind::ZeroExt:
        case Expr::Kind::SignExt:
            // IR v2 width nodes the *W-ops lower through
            // (sext32/zext32 of the low word). Rv64Emu::evalExpr
            // implements all three.
            return exprSupported(e->lhs);
        default:
            return false;  // Ssa/Opaque/FImm/Fma/Concat/Intrinsic/Flag
    }
}

// True when the expr tree contains at least one Load node (used to flag
// memory-touching functions).
bool exprHasLoad(const ExprPtr& e, int depth = 0) {
    if (!e || depth > 64) return false;
    if (e->kind == Expr::Kind::Load) return true;
    return exprHasLoad(e->lhs, depth + 1) || exprHasLoad(e->rhs, depth + 1) ||
           exprHasLoad(e->selElse, depth + 1);
}

// Why a function is outside the fragment (for reporting).
const char* stmtKindName(const Stmt& s) {
    switch (s.kind) {
        case StmtKind::Assign: return "Assign";
        case StmtKind::Store: return "Store";
        case StmtKind::Call: return "Call";
        case StmtKind::Syscall: return "Syscall";
    }
    return "?";
}

const char* termKindName(const Terminator& t) {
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

// Returns nullptr when supported, else a short reason string. Sets
// `usesMemory` when the function contains any Load expr or Store stmt.
// Same contract as the RV32 harness: tailTargets/callTargets collect
// static jump-out/call targets for the driver's fixpoint; hasIndirect/
// hasDynCall report dynamic edges resolved per case at run time.
const char* scanSupported(const Function& fn, bool& usesMemory,
                          std::vector<Addr>* tailTargets = nullptr,
                          bool* hasIndirect = nullptr,
                          std::vector<Addr>* callTargets = nullptr,
                          bool* hasDynCall = nullptr) {
    static thread_local std::string why;
    why.clear();
    usesMemory = false;
    for (const auto& b : fn.blocks) {
        for (const auto& s : b.stmts) {
            if (s.kind == StmtKind::Store) {
                // Non-atomic, unmasked stores only, width 1/2/4/8
                // (sd is width 8), fpSize == 0.
                if (s.atomic) {
                    why = "stmt Store(atomic)";
                    return why.c_str();
                }
                if (s.mask) {
                    why = "stmt Store(masked)";
                    return why.c_str();
                }
                if (s.fpSize != 0 ||
                    (s.width != 1 && s.width != 2 && s.width != 4 &&
                     s.width != 8) ||
                    !s.addr || !s.value) {
                    why = "stmt Store with unsupported form";
                    return why.c_str();
                }
                if (!exprSupported(s.addr) || !exprSupported(s.value)) {
                    why = "stmt Store with unsupported expr";
                    return why.c_str();
                }
                usesMemory = true;
                continue;
            }
            if (s.kind == StmtKind::Call) {
                // jal/jalr rd=ra: callee expr + a0..a7 arg exprs;
                // control continues at the next stmt after the callee
                // returns (shared env — the machine has one register
                // file). A direct jal lifts an Imm callee checked
                // against the supported set by the driver fixpoint; a
                // jalr lifts a computed callee resolved per case.
                if (!s.callee || !exprSupported(s.callee) ||
                    s.args.size() > 8) {
                    why = "stmt Call with unsupported callee/args";
                    return why.c_str();
                }
                if (s.cond && !exprSupported(s.cond)) {
                    why = "stmt Call with unsupported cond";
                    return why.c_str();
                }
                for (const auto& a : s.args) {
                    if (!a || !exprSupported(a)) {
                        why = "stmt Call with unsupported arg";
                        return why.c_str();
                    }
                }
                if (exprHasLoad(s.callee) ||
                    (s.cond && exprHasLoad(s.cond)))
                    usesMemory = true;
                for (const auto& a : s.args)
                    if (exprHasLoad(a)) usesMemory = true;
                if (s.callee->kind == Expr::Kind::Imm) {
                    if (callTargets)
                        callTargets->push_back(
                            static_cast<Addr>(s.callee->imm));
                } else if (hasDynCall) {
                    *hasDynCall = true;
                }
                continue;
            }
            if (s.kind != StmtKind::Assign || !s.value ||
                !exprSupported(s.value)) {
                why = std::string("stmt ") + stmtKindName(s);
                if (s.kind == StmtKind::Assign && s.value &&
                    !exprSupported(s.value))
                    why += " with unsupported expr";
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
                // `goto *expr` (jalr with rd != ra). Evaluated like any
                // other expr; whether it lands on a followable
                // block/function is decided at run time.
                const Terminator& t = b.term;
                if (!t.targetExpr || !exprSupported(t.targetExpr)) {
                    why = "indirectjump with unsupported targetExpr";
                    return why.c_str();
                }
                if (t.cond && !exprSupported(t.cond)) {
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
            (!b.term.cond || !exprSupported(b.term.cond))) {
            why = "condjump with unsupported cond";
            return why.c_str();
        }
        if (b.term.kind == TermKind::CondJump && exprHasLoad(b.term.cond))
            usesMemory = true;
        if (b.term.kind == TermKind::Return && b.term.retVal &&
            !exprSupported(b.term.retVal)) {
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
// Flat memory model — test-side replica of Rv64Emu::read/write
// (src/riscv64_interp.cpp). Byte-granular little-endian, sizes 1..8,
// cross-region accesses allowed when every touched byte is mapped, no
// per-region writability (every mapped byte is writable).
// ---------------------------------------------------------------------------

struct FlatMem64 {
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
        // Validate the whole byte range before committing any of it,
        // matching Rv64Emu::write.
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

// ---------------------------------------------------------------------------
// Image -> region list + Rv64Emu mapping.
//
// Both the IR FlatMem64 and every machine-side Rv64Emu are built from
// the SAME region list: the image's PT_LOAD-style segments (materialized
// bytes via BinaryImage::view, memsz zero-fill tail included) plus one
// private stack region. The mapping rules mirror src/cli/imagepipe.cpp's
// mapImageSegmentsForEmu/mapEmuStackRegion (64 MiB per region, 512 MiB
// total, same candidate stack bases, stackTop = base + size - 16).
// ---------------------------------------------------------------------------

struct RegionSpec {
    Addr base = 0;
    std::vector<uint8_t> bytes;  // filesz bytes + zero-fill to memsz
};

constexpr uint64_t kMaxRegionBytes = 64ull << 20;
constexpr uint64_t kMaxTotalBytes = 512ull << 20;

// Collects the region list for `img`. Returns false when a segment's
// materialized bytes cannot be read; oversized segments are skipped
// (same policy as imagepipe). `stackTop` receives the sp value
// reset() primes (0 when no stack could be mapped — the fixture always
// maps one).
bool buildRegionSpecs(const dc::BinaryImage& img,
                      std::vector<RegionSpec>& out, Addr& stackTop) {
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
        stackTop = base + kStackSize - 16;  // psABI 16-byte alignment
        return true;
    }
    return false;  // no stack base available
}

FlatMem64 flatMemFromSpecs(const std::vector<RegionSpec>& specs) {
    FlatMem64 m;
    m.regions.reserve(specs.size());
    for (const auto& s : specs) {
        FlatMem64::Region r;
        r.base = s.base;
        r.bytes = s.bytes;
        m.regions.push_back(std::move(r));
    }
    return m;
}

bool mapEmuRegions(dc::Rv64Emu& emu, const std::vector<RegionSpec>& specs) {
    for (const auto& s : specs) {
        // The stack region is the last spec; mapStack records stackTop_
        // for reset()'s sp prime. Detect it by position.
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

bool memoriesEqual(const FlatMem64& a,
                   const std::vector<dc::Rv64Emu::Region>& b) {
    if (a.regions.size() != b.size()) return false;
    for (size_t i = 0; i < a.regions.size(); ++i) {
        if (a.regions[i].base != b[i].base ||
            a.regions[i].bytes != b[i].bytes)
            return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// 64-bit expression evaluation.
//
// Mirrors Rv64Emu::evalExpr (src/riscv64_interp.cpp) node-for-node and
// op-for-op, extended with a MemAccess for Load leaves and an EvalR
// status so memory faults and structurally-unsupported nodes stay
// distinguishable. RV64M has no traps — div/rem by zero and INT64_MIN/-1
// produce the architectural results, so there is no unevaluable-divide
// bucket. Select keeps the lazy taken-arm rule.
// ---------------------------------------------------------------------------

enum class EvalR { Ok, Uneval, Fault };

constexpr int kEvalDepth = 64;

// 64x64 -> 128 high-word multiplies for RV64M mulh/mulhsu/mulhu (same
// intrinsics/__int128 split as src/riscv64_interp.cpp).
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

// 64-bit binop semantics — identical table to Rv64Emu::evalBin /
// tests/rv64_emu_run.cpp's evalBin (RV64M: no traps).
bool evalBin64(BinOp op, uint64_t a, uint64_t b, uint64_t& out) {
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
        default: return false;  // Clmul*/FP — never produced here
    }
}

EvalR evalExpr64(const ExprPtr& e, const Env& env,
                 const FlatMem64* mem, uint64_t& out, int depth = 0) {
    if (!e || depth > kEvalDepth) return EvalR::Uneval;
    switch (e->kind) {
        case Expr::Kind::Imm:
            out = static_cast<uint64_t>(e->imm);
            return EvalR::Ok;
        case Expr::Kind::Reg: {
            // Same accepted id set as Rv64Emu::evalExpr: x0..x31 and the
            // kCsrTmp scratch slot. Anything else is a fault on the
            // machine side (evalExpr reports unsupported) — report Fault
            // here too so both-fault stays consistent rather than
            // skipping a real divergence.
            if (e->reg >= 32 && e->reg != kCsrTmp) return EvalR::Fault;
            const auto it = env.find(e->reg);
            out = it == env.end() ? 0ull : it->second;
            return EvalR::Ok;
        }
        case Expr::Kind::Bin: {
            uint64_t a, b;
            EvalR r = evalExpr64(e->lhs, env, mem, a, depth + 1);
            if (r != EvalR::Ok) return r;
            r = evalExpr64(e->rhs, env, mem, b, depth + 1);
            if (r != EvalR::Ok) return r;
            if (!evalBin64(e->binOp, a, b, out)) return EvalR::Uneval;
            return EvalR::Ok;
        }
        case Expr::Kind::Un: {
            uint64_t a;
            const EvalR r = evalExpr64(e->lhs, env, mem, a, depth + 1);
            if (r != EvalR::Ok) return r;
            switch (e->unOp) {
                case UnOp::Neg: out = 0ull - a; return EvalR::Ok;
                case UnOp::LogNot: out = a == 0 ? 1 : 0; return EvalR::Ok;
                case UnOp::BitNot: out = ~a; return EvalR::Ok;
                case UnOp::Clz:
                    out = a == 0 ? 64 :
                          static_cast<uint64_t>(std::countl_zero(a));
                    return EvalR::Ok;
                case UnOp::Ctz:
                    out = a == 0 ? 64 :
                          static_cast<uint64_t>(std::countr_zero(a));
                    return EvalR::Ok;
                case UnOp::CPop:
                    out = static_cast<uint64_t>(std::popcount(a));
                    return EvalR::Ok;
                default:
                    return EvalR::Uneval;  // Csr*/Rev8/FP — unused
            }
        }
        case Expr::Kind::Load: {
            uint64_t addr;
            const EvalR r = evalExpr64(e->lhs, env, mem, addr, depth + 1);
            if (r != EvalR::Ok) return r;
            const uint32_t w = e->width;
            if (!mem || (w != 1 && w != 2 && w != 4 && w != 8))
                return EvalR::Uneval;
            uint64_t raw;
            if (!mem->read(addr, w, raw)) return EvalR::Fault;
            out = e->signExt ? static_cast<uint64_t>(sext(raw, w * 8))
                             : raw;
            return EvalR::Ok;
        }
        case Expr::Kind::Select: {
            uint64_t c;
            const EvalR r = evalExpr64(e->lhs, env, mem, c, depth + 1);
            if (r != EvalR::Ok) return r;
            // Only the taken arm is evaluated — a Load in the dead arm
            // must not fault, matching both Rv64Emu::evalExpr and the
            // RV32 harness's resolveLoads short-circuit.
            return evalExpr64(c != 0 ? e->rhs : e->selElse, env, mem, out,
                              depth + 1);
        }
        case Expr::Kind::Extract: {
            uint64_t v;
            const EvalR r = evalExpr64(e->lhs, env, mem, v, depth + 1);
            if (r != EvalR::Ok) return r;
            if (e->loBit >= 64) { out = 0; return EvalR::Ok; }
            const unsigned w = e->bits ? e->bits : 64;
            out = (v >> e->loBit) & maskBits(w);
            return EvalR::Ok;
        }
        case Expr::Kind::ZeroExt: {
            uint64_t v;
            const EvalR r = evalExpr64(e->lhs, env, mem, v, depth + 1);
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
            const EvalR r = evalExpr64(e->lhs, env, mem, v, depth + 1);
            if (r != EvalR::Ok) return r;
            const unsigned sw = e->lhs->bits ? e->lhs->bits : 64;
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
        default:
            return EvalR::Uneval;  // Concat/Fma/FImm/Flag/Intrinsic/
                                   // Opaque/Ssa
    }
}

// ---------------------------------------------------------------------------
// IR interpreter (supported fragment only)
// ---------------------------------------------------------------------------

enum class IrOutcome {
    Returned, Budget, Unevaluable, NavError, Fault, ForeignTarget
};

struct IrResult {
    IrOutcome outcome = IrOutcome::Unevaluable;
    uint64_t a0 = 0;
    // insnAddr of the stmt/terminator whose evaluation faulted (0 when
    // not attributable). Compared against the machine's fault pc.
    Addr faultAddr = 0;
};

// Table of IR-runnable functions (the supported set after the driver's
// fixpoint) — identical contract to the RV32 harness.
struct IrFuncTab {
    std::vector<const Function*> fns;
    std::vector<std::unordered_map<Addr, int>> blockAt;
    std::unordered_map<Addr, int> entryAt;  // function entry addr -> index
};

// Call-stack bound for nested Call stmts (same as RV32: recursion and
// deep nesting are honest "cannot model" skips).
constexpr size_t kMaxCallDepth = 16;

struct CallFrame {
    int fn = -1;
    int block = -1;
    size_t stmt = 0;
    Addr retAddr = 0;
};

IrResult runIr(const IrFuncTab& tab, int fi,
               Env& env, uint64_t budget,
               FlatMem64* mem) {
    IrResult r;
    std::vector<CallFrame> frames;
    int curFn = fi;
    const Function* fn = tab.fns[curFn];
    const std::unordered_map<Addr, int>* blockAt = &tab.blockAt[curFn];
    int cur = fn->entry;
    size_t si = 0;  // next stmt index inside the current block
    uint64_t steps = 0;
    const auto faultAt = [&](Addr a) {
        r.faultAddr = a;
        r.outcome = IrOutcome::Fault;
        return r;
    };
    for (;;) {
        const BasicBlock& b = fn->blocks[static_cast<size_t>(cur)];
        const Terminator& term = b.term;
        // For an IndirectJump terminator, targetExpr must be evaluated at
        // the terminator instruction's boundary — BEFORE the stmts that
        // instruction itself produced run (jalr rd, imm(rs1) lifts to
        // `rd = pc + len` + `goto *(rs1 + imm)`; when rd == rs1 the link
        // write would clobber the target base). Same rule as the RV32
        // harness and Rv64Emu::execInsn's preTarget.
        const bool indJump = term.kind == TermKind::IndirectJump;
        const Addr indInsn = indJump ? term.insnAddr : 0;
        bool indDone = false;
        uint64_t indTarget = 0;
        bool switchedFn = false;  // Call stmt transferred to a callee
        for (; si < b.stmts.size(); ++si) {
            const Stmt& s = b.stmts[si];
            if (indJump && !indDone && indInsn != 0 &&
                s.insnAddr == indInsn) {
                const EvalR et = evalExpr64(term.targetExpr, env, mem,
                                            indTarget);
                if (et == EvalR::Fault) return faultAt(term.insnAddr);
                if (et == EvalR::Uneval) {
                    r.outcome = IrOutcome::Unevaluable;
                    return r;
                }
                indDone = true;
            }
            if (steps++ > budget) {
                r.outcome = IrOutcome::Budget;
                return r;
            }
            if (s.kind == StmtKind::Store) {
                // Fragment scan guarantees: non-atomic, unmasked,
                // fpSize == 0, width in {1,2,4,8}.
                uint64_t addr;
                const EvalR ra = evalExpr64(s.addr, env, mem, addr);
                if (ra == EvalR::Fault) return faultAt(s.insnAddr);
                if (ra == EvalR::Uneval) {
                    r.outcome = IrOutcome::Unevaluable;
                    return r;
                }
                uint64_t v;
                const EvalR rv = evalExpr64(s.value, env, mem, v);
                if (rv == EvalR::Fault) return faultAt(s.insnAddr);
                if (rv == EvalR::Uneval) {
                    r.outcome = IrOutcome::Unevaluable;
                    return r;
                }
                if (!mem || !mem->write(addr, s.width, v))
                    return faultAt(s.insnAddr);
                continue;  // stores define no register
            }
            if (s.kind == StmtKind::Call) {
                // jal/jalr rd=ra lifted as a mid-block stmt: evaluate
                // the args into the ABI arg regs, resolve the callee to
                // a supported entry, write ra = insnAddr + insnLen,
                // push the caller frame, and interpret the callee on the
                // shared env/memory. A conditional call (SLEIGH CCALL)
                // skips everything when cond == 0.
                if (s.cond) {
                    uint64_t cv;
                    const EvalR ec = evalExpr64(s.cond, env, mem, cv);
                    if (ec == EvalR::Fault) return faultAt(s.insnAddr);
                    if (ec == EvalR::Uneval) {
                        r.outcome = IrOutcome::Unevaluable;
                        return r;
                    }
                    if (cv == 0) continue;
                }
                if (s.args.size() > 8) {
                    r.outcome = IrOutcome::Unevaluable;
                    return r;
                }
                for (size_t ai = 0; ai < s.args.size(); ++ai) {
                    uint64_t av;
                    const EvalR ea = evalExpr64(s.args[ai], env, mem, av);
                    if (ea == EvalR::Fault) return faultAt(s.insnAddr);
                    if (ea == EvalR::Uneval) {
                        r.outcome = IrOutcome::Unevaluable;
                        return r;
                    }
                    env[dc::rv::A0 + ai] = av;
                }
                uint64_t tv;
                const EvalR et = evalExpr64(s.callee, env, mem, tv);
                if (et == EvalR::Fault) return faultAt(s.insnAddr);
                if (et == EvalR::Uneval) {
                    r.outcome = IrOutcome::Unevaluable;
                    return r;
                }
                // jalr's machine semantics mask the computed target to
                // ~1 (same rule as IndirectJump); a direct jal Imm is
                // already aligned.
                const Addr tgt = tv & ~1ull;
                const auto cit = tab.entryAt.find(tgt);
                if (cit == tab.entryAt.end()) {
                    r.outcome = s.callee->kind == Expr::Kind::Imm
                                    ? IrOutcome::NavError
                                    : IrOutcome::ForeignTarget;
                    return r;
                }
                // Link value = insnAddr + insn length. RV64C forms are
                // 2 bytes; decode the length from the instruction
                // halfword through the same memory the case runs on —
                // identical to Rv64Emu's fetch probe ((hw & 3) == 3 ->
                // 4-byte insn, else 2-byte compressed).
                uint64_t hw = 0;
                if (s.insnAddr == 0 || !mem ||
                    !mem->read(s.insnAddr, 2, hw)) {
                    r.outcome = IrOutcome::Unevaluable;
                    return r;
                }
                const Addr retAddr =
                    s.insnAddr + ((hw & 3ull) == 3ull ? 4u : 2u);
                if (frames.size() >= kMaxCallDepth) {
                    r.outcome = IrOutcome::Unevaluable;
                    return r;
                }
                env[dc::rv::RA] = retAddr;
                frames.push_back(CallFrame{curFn, cur, si + 1, retAddr});
                curFn = cit->second;
                fn = tab.fns[curFn];
                blockAt = &tab.blockAt[curFn];
                cur = fn->entry;
                si = 0;
                switchedFn = true;
                break;
            }
            uint64_t v;
            const EvalR er = evalExpr64(s.value, env, mem, v);
            if (er == EvalR::Fault) return faultAt(s.insnAddr);
            if (er == EvalR::Uneval) {
                r.outcome = IrOutcome::Unevaluable;
                return r;
            }
            // x0 is architecturally hard-wired: the lifter never emits
            // dst == 0, but drop the write anyway to mirror Rv64Emu's
            // setReg so a stray one cannot poison the comparison.
            if (s.dst != 0) env[s.dst] = v;
        }
        if (switchedFn) continue;  // Call stmt: now executing the callee
        si = 0;  // every terminator edge enters a new block at stmt 0
        if (steps++ > budget) {
            r.outcome = IrOutcome::Budget;
            return r;
        }
        if (indJump && !indDone) {
            // No stmt carried the terminator's insnAddr (e.g. jalr x0 —
            // `jr`/`jalr x0` writes no link register): evaluate the
            // target against the post-stmt state, identical to the
            // pre-insn state here.
            const EvalR et = evalExpr64(term.targetExpr, env, mem,
                                        indTarget);
            if (et == EvalR::Fault) return faultAt(term.insnAddr);
            if (et == EvalR::Uneval) {
                r.outcome = IrOutcome::Unevaluable;
                return r;
            }
        }
        switch (term.kind) {
            case TermKind::Return: {
                // Materialize a folded return value into a0 — env is
                // shared with the caller, so it lands exactly where the
                // machine leaves it.
                if (term.retVal) {
                    uint64_t rv;
                    const EvalR er =
                        evalExpr64(term.retVal, env, mem, rv);
                    if (er == EvalR::Fault) return faultAt(term.insnAddr);
                    if (er == EvalR::Uneval) {
                        r.outcome = IrOutcome::Unevaluable;
                        return r;
                    }
                    env[dc::rv::A0] = rv;
                }
                if (frames.empty()) {
                    const auto it = env.find(dc::rv::A0);
                    r.a0 = it == env.end() ? 0ull : it->second;
                    r.outcome = IrOutcome::Returned;
                    return r;
                }
                // Nested return: the machine's `ret` jumps to ra & ~1.
                // It must equal the link the Call wrote — a callee that
                // clobbered ra without restoring sends control
                // somewhere the IR cannot follow.
                const CallFrame fr = frames.back();
                frames.pop_back();
                const auto rit = env.find(dc::rv::RA);
                const uint64_t ra = rit == env.end() ? 0ull : rit->second;
                if ((ra & ~1ull) != fr.retAddr) {
                    r.outcome = IrOutcome::ForeignTarget;
                    return r;
                }
                curFn = fr.fn;
                fn = tab.fns[curFn];
                blockAt = &tab.blockAt[curFn];
                cur = fr.block;
                si = fr.stmt;
                break;
            }
            case TermKind::Jump: {
                const auto it = blockAt->find(term.target);
                if (it == blockAt->end()) {
                    r.outcome = IrOutcome::NavError;
                    return r;
                }
                cur = it->second;
                break;
            }
            case TermKind::CondJump: {
                uint64_t cv;
                const EvalR er = evalExpr64(term.cond, env, mem, cv);
                if (er == EvalR::Fault) return faultAt(term.insnAddr);
                if (er == EvalR::Uneval) {
                    r.outcome = IrOutcome::Unevaluable;
                    return r;
                }
                const Addr tgt = cv != 0 ? term.target : term.fallthrough;
                const auto it = blockAt->find(tgt);
                if (it == blockAt->end()) {
                    r.outcome = IrOutcome::NavError;
                    return r;
                }
                cur = it->second;
                break;
            }
            case TermKind::IndirectJump: {
                // The target was evaluated at the terminator insn's
                // boundary (see the stmt loop). stepInsn computes
                // jalr's next pc as (rs1 + imm) & ~1 — the lifter's
                // targetExpr is the unmasked rs1 + imm, so apply the
                // architectural bit-0 clear here.
                Addr tgtAddr = term.fallthrough;
                bool useTarget = !term.cond;
                if (term.cond) {
                    uint64_t cv;
                    const EvalR er = evalExpr64(term.cond, env, mem, cv);
                    if (er == EvalR::Fault) return faultAt(term.insnAddr);
                    if (er == EvalR::Uneval) {
                        r.outcome = IrOutcome::Unevaluable;
                        return r;
                    }
                    useTarget = cv != 0;
                }
                if (useTarget) tgtAddr = indTarget & ~1ull;
                const auto it = blockAt->find(tgtAddr);
                if (it != blockAt->end()) {
                    cur = it->second;
                    break;
                }
                // Out of this function: followable only when it is the
                // entry of another supported function (an indirect tail
                // call — the machine would execute that code with the
                // same register state).
                const auto fit = tab.entryAt.find(tgtAddr);
                if (fit != tab.entryAt.end()) {
                    curFn = fit->second;
                    fn = tab.fns[curFn];
                    blockAt = &tab.blockAt[curFn];
                    cur = fn->entry;
                    break;
                }
                r.outcome = IrOutcome::ForeignTarget;
                return r;
            }
            case TermKind::TailCall: {
                // Direct jump to another function (jal x0). The scan-time
                // fixpoint guarantees term.target names a supported
                // entry; missing here is an IR/table inconsistency.
                const auto it = tab.entryAt.find(term.target);
                if (it == tab.entryAt.end()) {
                    r.outcome = IrOutcome::NavError;
                    return r;
                }
                curFn = it->second;
                fn = tab.fns[curFn];
                blockAt = &tab.blockAt[curFn];
                cur = fn->entry;
                break;
            }
            case TermKind::Fall: {
                if (b.succ.empty()) {
                    r.outcome = IrOutcome::NavError;
                    return r;
                }
                cur = b.succ.front();
                break;
            }
            default:
                r.outcome = IrOutcome::NavError;
                return r;
        }
    }
}

// Prime env exactly like Rv64Emu::reset(): all GPRs zero (absent map
// entries read as 0), ra = kRv64HaltPc, sp = stack top, args in a0..a7.
void primeEnv(Env& env, const std::vector<uint64_t>& args, Addr sp) {
    env.clear();
    env[dc::rv::RA] = kHaltPc;
    env[dc::rv::SP] = sp;
    for (size_t i = 0; i < args.size() && i < 8; ++i)
        env[dc::rv::A0 + i] = args[i];
}

// ---------------------------------------------------------------------------
// Machine side.
//
// Rv64Emu is stepped directly (not via run()) so the stop classes stay
// distinct — run() folds -1 (fault) and -2 (budget) into one `faulted`
// flag, which the budget-retry logic needs separated. reset() primes
// regs/pc/steps exactly like run(); memory regions persist across runs
// (same caveat as Emulator::reset — callers use a fresh emu for
// memory-touching cases).
// ---------------------------------------------------------------------------

struct MachOut {
    bool ok = false;         // reached kRv64HaltPc
    bool faulted = false;    // fetch/decode/data-memory failure (-1)
    bool unsupported = false;// unimplemented IR/opcode (-4)
    bool syscall = false;    // ecall/ebreak (-3)
    bool budgetOut = false;  // step budget exceeded (-2)
    uint64_t a0 = 0;
    Addr pc = 0;
    uint64_t steps = 0;
    uint64_t regs[32] = {};  // x0..x31 post-run
};

MachOut runMachineRv64(dc::Rv64Emu& emu, Addr entry,
                       const std::vector<uint64_t>& args,
                       uint64_t budget) {
    emu.reset(entry, args);
    MachOut r;
    for (;;) {
        const int rc = emu.step(budget);
        if (rc == 0) continue;
        r.ok = rc == 1;
        r.faulted = rc == -1;
        r.syscall = rc == -3;
        r.unsupported = rc == -4;
        r.budgetOut = rc == -2;
        r.a0 = emu.reg(dc::rv::A0);
        r.pc = emu.pc();
        r.steps = emu.steps();
        for (uint32_t i = 0; i < 32; ++i) r.regs[i] = emu.reg(i);
        return r;
    }
}

// ---------------------------------------------------------------------------
// Driver
// ---------------------------------------------------------------------------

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

std::string hexArgs(const std::vector<uint64_t>& a) {
    char buf[320];
    int n = 0;
    for (size_t i = 0; i < a.size() && n < 300; ++i)
        n += std::snprintf(buf + n, sizeof(buf) - n, "%s0x%llx", i ? "," : "",
                           static_cast<unsigned long long>(a[i]));
    return buf;
}

int runFunction(const ElfSymbol& sym, dc::Rv64Emu& emu,
                Addr sp, bool bounded, int cases, std::mt19937& rng,
                const std::vector<RegionSpec>& specs,
                const FlatMem64* memTempl, Stats& st,
                const IrFuncTab& tab, int fi) {

    Env env;
    env.reserve(64);
    const uint64_t edges[] = {0, 1, ~0ull, 2, ~1ull,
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

    int funcFail = 0;
    for (int i = 0; i < cases; ++i) {
        std::vector<uint64_t> args(kNArgs);
        if (bounded) {
            args[0] = i < nBoundedEdges
                          ? static_cast<uint64_t>(boundedEdges[i])
                          : static_cast<uint64_t>(
                                static_cast<int64_t>(rng() % 1025) - 256);
            for (int j = 1; j < kNArgs; ++j)
                args[j] = static_cast<uint64_t>(rng()) |
                          (static_cast<uint64_t>(rng()) << 32);
        } else if (i < nEdges * nEdges) {
            args[0] = edges[i / nEdges];
            args[1] = edges[i % nEdges];
            args[2] = edges[(i / nEdges + i % nEdges) % nEdges];
            for (int j = 3; j < kNArgs; ++j)
                args[j] = edges[(i + j) % nEdges];
        } else {
            for (int j = 0; j < kNArgs; ++j)
                args[j] = static_cast<uint64_t>(rng()) |
                          (static_cast<uint64_t>(rng()) << 32);
        }

        if (std::getenv("IRDIFF_TRACE"))
            std::fprintf(stderr, "  case %d a0=0x%llx\n", i,
                         static_cast<unsigned long long>(args[0]));

        // IR side first. Memory-touching functions evaluate against a
        // fresh FlatMem64 copy; the machine side gets a fresh Rv64Emu
        // mapped from the same region specs so post-run memory can be
        // diffed region-by-region.
        primeEnv(env, args, sp);
        FlatMem64 irMem;
        dc::Rv64Emu machEmu, retryEmu;
        const dc::Rv64Emu* memEmu = &machEmu;
        MachOut mo;
        const bool usesMemory = memTempl != nullptr;
        if (usesMemory) {
            irMem = *memTempl;
            if (!mapEmuRegions(machEmu, specs)) {
                // Mapping failed — cannot compare honestly.
                ++st.casesSkippedUneval;
                continue;
            }
            IrResult ir = runIr(tab, fi, env, kIrBudget, &irMem);
            mo = runMachineRv64(machEmu, sym.value, args, kEmuBudget);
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
                    mo = runMachineRv64(retryEmu, sym.value, args,
                                        kEmuBudgetRetry);
                    memEmu = &retryEmu;
                }
            }
            const bool emuHalted = mo.ok;
            const bool emuFault = mo.faulted;
            const bool emuBudgetOut = mo.budgetOut;

            bool bad = false;
            const char* why = nullptr;
            if (ir.outcome == IrOutcome::Returned) {
                if (emuHalted) {
                    for (uint32_t r = 0; r < 32 && !bad; ++r) {
                        const auto it = env.find(r);
                        const uint64_t irv =
                            it == env.end() ? 0ull : it->second;
                        if (irv != mo.regs[r]) {
                            bad = true;
                            why = "register mismatch";
                        }
                    }
                    if (!bad && ir.a0 != mo.a0) {
                        bad = true;
                        why = "a0 mismatch";
                    }
                    if (!bad && !memoriesEqual(irMem, memEmu->regions())) {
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
            } else if (ir.outcome == IrOutcome::Budget) {
                if (emuHalted) {
                    ++st.casesSkippedBudget;
                    continue;
                } else if (!emuBudgetOut) {
                    bad = true;
                    why = "IR exhausted budget but emulator stopped";
                } else {
                    ++st.casesSkippedBudget;
                    continue;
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
                continue;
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
                        "  emu: ok=%d fault=%d sys=%d unsup=%d a0=0x%llx "
                        "steps=%llu pc=0x%llx\n"
                        "  ir : outcome=%d a0=0x%llx\n",
                        sym.name.c_str(), hexArgs(args).c_str(), why,
                        emuHalted ? 1 : 0, emuFault ? 1 : 0,
                        mo.syscall ? 1 : 0, mo.unsupported ? 1 : 0,
                        static_cast<unsigned long long>(mo.a0),
                        static_cast<unsigned long long>(mo.steps),
                        static_cast<unsigned long long>(mo.pc),
                        static_cast<int>(ir.outcome),
                        static_cast<unsigned long long>(ir.a0));
                    if (ir.outcome == IrOutcome::Returned) {
                        for (uint32_t r = 0; r < 32; ++r) {
                            const auto it = env.find(r);
                            const uint64_t irv =
                                it == env.end() ? 0ull : it->second;
                            if (irv != mo.regs[r]) {
                                std::fprintf(stderr,
                                    "    x%-2u ir=0x%016llx emu=0x%016llx\n",
                                    r,
                                    static_cast<unsigned long long>(irv),
                                    static_cast<unsigned long long>(
                                        mo.regs[r]));
                            }
                        }
                    }
                }
            } else {
                ++st.casesCompared;
            }
            continue;
        }

        // Pure-function path: shared Rv64Emu (memory untouched, so
        // reset() alone reproduces a fresh run).
        IrResult ir = runIr(tab, fi, env, kIrBudget, nullptr);
        mo = runMachineRv64(emu, sym.value, args, kEmuBudget);

        if (ir.outcome == IrOutcome::Unevaluable) {
            ++st.casesSkippedUneval;
            continue;
        }
        if (mo.budgetOut &&
            (ir.outcome == IrOutcome::Returned ||
             ir.outcome == IrOutcome::Budget ||
             ir.outcome == IrOutcome::Fault)) {
            mo = runMachineRv64(emu, sym.value, args, kEmuBudgetRetry);
        }
        const bool emuHalted = mo.ok;
        const bool emuFault = mo.faulted;
        const bool emuBudgetOut = mo.budgetOut;

        bool bad = false;
        const char* why = nullptr;
        if (ir.outcome == IrOutcome::Returned) {
            if (emuHalted) {
                for (uint32_t r = 0; r < 32 && !bad; ++r) {
                    const auto it = env.find(r);
                    const uint64_t irv = it == env.end() ? 0ull : it->second;
                    if (irv != mo.regs[r]) {
                        bad = true;
                        why = "register mismatch";
                    }
                }
                if (!bad && ir.a0 != mo.a0) {
                    bad = true;
                    why = "a0 mismatch";
                }
            } else if (emuBudgetOut) {
                bad = true;
                why = "IR returned but emulator exhausted budget";
            } else {
                bad = true;
                why = emuFault ? "IR returned but emulator faulted"
                               : "IR returned but emulator stopped";
            }
        } else if (ir.outcome == IrOutcome::Budget) {
            if (emuHalted) {
                ++st.casesSkippedBudget;
                continue;
            } else if (!emuBudgetOut) {
                bad = true;
                why = "IR exhausted budget but emulator stopped";
            } else {
                ++st.casesSkippedBudget;
                continue;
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
            continue;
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
                    "  emu: ok=%d fault=%d sys=%d unsup=%d a0=0x%llx "
                    "steps=%llu pc=0x%llx\n"
                    "  ir : outcome=%d a0=0x%llx\n",
                    sym.name.c_str(), hexArgs(args).c_str(), why,
                    emuHalted ? 1 : 0, emuFault ? 1 : 0,
                    mo.syscall ? 1 : 0, mo.unsupported ? 1 : 0,
                    static_cast<unsigned long long>(mo.a0),
                    static_cast<unsigned long long>(mo.steps),
                    static_cast<unsigned long long>(mo.pc),
                    static_cast<int>(ir.outcome),
                    static_cast<unsigned long long>(ir.a0));
                if (ir.outcome == IrOutcome::Returned) {
                    for (uint32_t r = 0; r < 32; ++r) {
                        const auto it = env.find(r);
                        const uint64_t irv =
                            it == env.end() ? 0ull : it->second;
                        if (irv != mo.regs[r]) {
                            std::fprintf(stderr,
                                "    x%-2u ir=0x%016llx emu=0x%016llx\n",
                                r,
                                static_cast<unsigned long long>(irv),
                                static_cast<unsigned long long>(mo.regs[r]));
                        }
                    }
                }
            }
        } else {
            ++st.casesCompared;
        }
    }
    return funcFail;
}

}  // namespace

int main(int argc, char** argv) {
    const char* elfPath = nullptr;
    int cases = 300;
    uint32_t seed = 0x1DEAF001;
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
            std::fprintf(stderr, "ir_difftest_rv64: bad argument '%s'\n",
                         arg.c_str());
            return 2;
        }
    }
    if (!elfPath || cases <= 0) {
        std::fprintf(stderr,
            "usage: dc_ir_difftest_rv64 <fixture.elf> [--cases N] "
            "[--seed S] [--func NAME]...\n");
        return 2;
    }

    auto imgR = dc::BinaryImage::load(elfPath);
    if (!imgR) {
        std::fprintf(stderr, "ir_difftest_rv64: cannot load '%s': %s\n",
                     elfPath, imgR.error.c_str());
        return 2;
    }
    dc::BinaryImage& img = imgR.value;
    if (img.arch() != ArchId::RV64) {
        std::fprintf(stderr, "ir_difftest_rv64: RV64 ELF required\n");
        return 2;
    }

    dc::ImageProgramView view(img);

    // Region specs shared by the IR FlatMem64 template and every
    // machine-side Rv64Emu (fresh emu per memory-touching case).
    std::vector<RegionSpec> specs;
    Addr stackTop = 0;
    const bool specsOk = buildRegionSpecs(img, specs, stackTop);
    FlatMem64 memTempl;
    bool memTemplOk = false;
    if (specsOk) {
        memTempl = flatMemFromSpecs(specs);
        memTemplOk = true;
    }
    if (!memTemplOk)
        std::fprintf(stderr,
            "ir_difftest_rv64: warning: no memory template; load/store "
            "functions will be skipped\n");

    // Shared machine emu for pure functions (reset() per run; memory is
    // never touched by the supported pure fragment).
    dc::Rv64Emu emu;
    if (specsOk && !mapEmuRegions(emu, specs)) {
        std::fprintf(stderr,
            "ir_difftest_rv64: failed to map image regions\n");
        return 2;
    }
    const Addr sp = stackTop;

    Stats st;
    std::mt19937 rng(seed);

    std::vector<const ElfSymbol*> fns = view.functions();

    // Phase 1: lift and fragment-scan EVERY symbol — even ones filtered
    // out by --func — because TailCall/IndirectJump/Call continuation
    // needs the callee's lifted blocks in the run table.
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
    };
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
            const char* why = scanSupported(lf.fn, usesMemory, &tt, &hi,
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
    const auto entryOf = [&](Addr a) -> int {
        const auto it = liftIndex.find(a);
        return it == liftIndex.end() ? -1 : it->second;
    };

    // Phase 2: supported-set fixpoint — identical to the RV32 harness.
    std::vector<char> supported(lifted.size(), 0);
    for (size_t i = 0; i < lifted.size(); ++i)
        supported[i] = lifted[i].scanOk ? 1 : 0;
    for (bool changed = true; changed;) {
        changed = false;
        for (size_t i = 0; i < lifted.size(); ++i) {
            if (!supported[i]) continue;
            for (Addr t : lifted[i].tailTargets) {
                const int j = entryOf(t);
                if (j < 0 || !supported[j]) {
                    supported[i] = 0;
                    lifted[i].badTail = t;
                    changed = true;
                    break;
                }
            }
            if (!supported[i]) continue;
            for (Addr t : lifted[i].callTargets) {
                const int j = entryOf(t);
                if (j < 0 || !supported[j]) {
                    supported[i] = 0;
                    lifted[i].badCall = t;
                    changed = true;
                    break;
                }
            }
        }
    }

    // Memory need: own fragment touches memory, can reach a
    // memory-touching function via tail/direct call, or has an
    // IndirectJump/dynamic Call while any supported function touches
    // memory (runtime target could be any supported entry).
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

    // Phase 3: build the run table over the supported set only.
    IrFuncTab tab;
    std::vector<int> tabIndex(lifted.size(), -1);
    for (size_t i = 0; i < lifted.size(); ++i) {
        if (!supported[i]) continue;
        tabIndex[i] = static_cast<int>(tab.fns.size());
        tab.fns.push_back(&lifted[i].fn);
        tab.blockAt.emplace_back();
        auto& bm = tab.blockAt.back();
        bm.reserve(lifted[i].fn.blocks.size() * 2);
        for (const auto& b : lifted[i].fn.blocks) bm[b.start] = b.id;
        tab.entryAt.emplace(lifted[i].fn.address, tabIndex[i]);
    }

    // Phase 4: report + run cases for the (possibly --func-filtered) set.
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
        if (lf.memNeed && !memTemplOk) {
            ++st.unsupported;
            std::printf("%-14s unsupported (no memory template)\n",
                        sym->name.c_str());
            continue;
        }
        ++st.supported;
        if (lf.memNeed) ++st.memFunctions;

        // Probe: does the function fail to halt on large arguments?
        // step() rc -2 (budgetOut) is the non-terminating signal —
        // mirrors the RV32 `!ok && !faulted && !syscall` predicate.
        // memNeed functions probe on a fresh emu so stores cannot pollute
        // the shared instance's image regions.
        std::vector<uint64_t> probe(kNArgs, 0x7fffffffffffffffull);
        bool bounded = false;
        if (lf.memNeed && specsOk) {
            dc::Rv64Emu probeEmu;
            if (mapEmuRegions(probeEmu, specs)) {
                const MachOut pr = runMachineRv64(
                    probeEmu, sym->value, probe, 100000);
                bounded = pr.budgetOut;
            }
        } else {
            const MachOut pr = runMachineRv64(
                emu, sym->value, probe, 100000);
            bounded = pr.budgetOut;
        }

        const int before = st.failures;
        runFunction(*sym, emu, sp, bounded, cases, rng, specs,
                    memTemplOk && lf.memNeed ? &memTempl : nullptr, st,
                    tab, tabIndex[i]);
        std::printf("%-14s %s %d cases, %d new failures\n",
                    sym->name.c_str(), bounded ? "[bounded]" : "        ",
                    cases, st.failures - before);
    }

    std::printf(
        "ir_difftest_rv64: %d functions (%d lift-fail, %d unsupported, "
        "%d supported, %d with memory), %d cases compared, %d skipped "
        "(unevaluable), %d skipped (foreign target), %d skipped (budget), "
        "%d both-fault, %d failures (seed 0x%x)\n",
        st.functions, st.liftFail, st.unsupported, st.supported,
        st.memFunctions, st.casesCompared, st.casesSkippedUneval,
        st.casesSkippedForeign, st.casesSkippedBudget, st.casesBothFault,
        st.failures, seed);
    return st.failures == 0 && st.liftFail == 0 ? 0 : 1;
}
