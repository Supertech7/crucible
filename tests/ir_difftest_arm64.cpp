// Translation-validation pilot: lifted-IR vs machine-code differential
// for AArch64 (the ARM64 sibling of tests/ir_difftest_rv64.cpp — same
// harness shape, different register file / semantics).
//
// For every function symbol in an AArch64 ELF64 fixture this tool:
//   1. lifts the function to IR with buildFunction() over an
//      ImageProgramView (BinaryImage::load + ImageProgramView — ElfFile
//      only accepts ELF32). The lift goes through the dc_arm backend
//      (decode -> liftDecoded), so what is checked is exactly what the
//      AArch64 lifter emits, raw per-instruction — no decompiler
//      passes run,
//   2. checks the IR stays inside a supported fragment. The fragment is
//      integer-only: 64-bit Imm/Reg/Bin/Un values plus the IR v2 width
//      nodes (Extract/Concat/ZeroExt/SignExt — the W-form ops lower
//      through zext32/sext32 wrappers and `extr` emits Concat-free
//      Or/Shl/Shr trees, but pair loads and select lowering can still
//      produce Concat), Select, Load exprs of width 1/2/4/8, non-atomic
//      unmasked Store stmts of width 1/2/4/8, and
//      Jump/CondJump/Return/Fall terminators plus IndirectJump, TailCall
//      and Call stmts with the same continuation-frame semantics as the
//      RV64 harness (bl/blr x30: args are the AAPCS64 x0..x7 registers,
//      x30 = insnAddr + 4 — A64 instructions are always 4 bytes, so no
//      length probe is needed; see buildStmtInsn below for how the
//      per-stmt insn address is recovered),
//   3. interprets that IR directly on random/edge inputs with a tiny CFG
//      walker. Integer expressions are evaluated by a local 64-bit
//      evaluator mirroring Arm64Emu::evalExpr's node set and op tables
//      (A64 sdiv/udiv by zero produce 0 — NOT the RV64 ~0 result — and
//      sdiv INT64_MIN/-1 yields INT64_MIN). Load leaves resolve through
//      a flat byte memory model replicating Arm64Emu::read/write
//      (byte-granular, cross-region, permissive — no writability),
//   4. compares the result against the machine code on identical inputs —
//      the full architectural register file: x0..x30 (IR ids 1..31),
//      xzr/sp (32/33), the NZCV pseudo-registers (0x600..0x603 — pure
//      dataflow in this fragment: adds/subs/ands/ccmp assign them like
//      normal registers), and the kArmTmp/kArmTmp2 scratch slots
//      (0x1000/0x1001). The machine side is dc::Arm64Emu
//      (src/arm64_interp.cpp): fetch -> arm64::decodeInsn ->
//      arm64::liftInsn -> interpret, stepped directly so the
//      halt/fault/budget/syscall/unsupported classes stay distinct
//      (Arm64Emu::run() folds budget and fault into one flag). For
//      memory-touching functions each case runs on a FRESH Arm64Emu
//      mapped from the same region list the IR FlatMem64 mirrors, and
//      post-run memory is diffed region-by-region against the IR side's
//      memory (both derive from the same BinaryImage segment bytes plus
//      the same private stack region).
//
// This catches LIFT bugs exactly like the RV64 pilot: wrong operand
// order, wrong BinOp selection, sign/zero-extension slips (including
// the W-form Extract/SignExt/ZeroExt lowering), branch-condition
// inversion (NZCV dataflow), wrong register destination, masked-shift
// mistakes. It does NOT validate the decompiler passes and cannot see
// functions outside the supported fragment (reported as coverage, not
// failures).
//
// Known honest gaps (same shape as the RV64 harness):
//   * Functions needing > IR_BUDGET block visits or > EMU_BUDGET machine
//     steps on both sides are counted as consistent non-termination;
//     one-sided budget exhaustion is a failure.
//   * The 64-bit evaluator is this file's own implementation of the
//     AArch64 semantics (there is no shared evalConst64 in libdc).
//     A bug shared between it and Arm64Emu's evaluator would cancel
//     out; the two are independent implementations.
//   * IndirectJump/Call targets that are neither a block start of the
//     current function nor the entry of another supported function
//     cannot be followed; those cases are counted "skipped (foreign
//     target)". TailCall targets and direct (Imm-callee) Call targets
//     are resolved statically via the same greatest-fixpoint supported-
//     set computation as RV64; non-Imm Call callees are dynamic and
//     resolve per case.
//   * Call depth is bounded (kMaxCallDepth = 16 frames); deeper nesting
//     is "skipped (unevaluable)".
//   * Atomic/exclusive (ldxr/stxr/cas/LSE) stores are outside the
//     fragment — the scan rejects Stmt::Syscall markers and masked/
//     atomic stores, so functions containing them are coverage gaps.
//     Arm64Emu models them; the IR walker does not need to.
//   * Scalar FP/SIMD and every kIntrinsicA64 lowering (DataProc1Src
//     rbit/rev/clz/cls/ror, CRC32, and all vector intrinsics) are
//     outside the fragment — expr/stmt kinds the scan rejects.
//   * Memory: each memory-touching case runs both sides on a fresh copy
//     of the image's initial memory (segments + zeroed stack). Unmapped
//     accesses fault on both sides and are counted consistent; when the
//     lifter attributed the faulting node the machine's fault pc must
//     equal it (arm64 stmts carry insnAddr == 0 — the lifter only stamps
//     the terminator — so the per-stmt pc is recovered by re-decoding
//     the block's instruction stream; see buildStmtInsn).
//
// Usage: dc_ir_difftest_arm64 <fixture.elf> [--cases N] [--seed S]
//        [--func NAME]...
// Exit: 0 = no divergence, 1 = divergence/lift failure, 2 = usage error.

#include "dc/arch.hpp"
#include "dc/arch_backend.hpp"  // arm64Backend() self-registration
#include "dc/arm64.hpp"
#include "dc/arm64_interp.hpp"
#include "dc/cfg.hpp"
#include "dc/image.hpp"
#include "dc/ir.hpp"
#include "dc/program_view.hpp"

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

// AAPCS64: integer args arrive in x0..x7 = IR ids 1..8; the link
// register is x30 = id 31; sp = id 33; the return value register is
// x0 = id 1.
constexpr int kNArgs = 8;
constexpr uint32_t kX0 = 1;      // IR id of architectural x0
constexpr uint32_t kXR = 31;     // IR id of x30 (link register)
constexpr uint32_t kSP = 33;     // IR id of sp
constexpr uint32_t kXZR = 32;    // IR id of xzr (writes dropped)
// Same calibration as the RV64 harness: one emulator step ~= one
// lifted machine instruction; the IR walker charges ~one unit per
// lifted stmt/terminator evaluation.
constexpr uint64_t kEmuBudget = 4000000;
constexpr uint64_t kIrBudget = 4000000;
constexpr uint64_t kEmuBudgetRetry = 16000000;
// Lifter scratch pseudo-register ids (arm64_lift.cpp kArmTmp/kArmTmp2 —
// staging for rd==xzr loads and exclusive/atomic temporaries).
constexpr uint32_t kArmTmp = 0x1000;
constexpr uint32_t kArmTmp2 = 0x1001;
// NZCV pseudo-register ids (arm64Common.hpp kFlagN/Z/C/V).
constexpr uint32_t kFlagBase = 0x600;
// v-register file window: Assign dsts / Reg reads inside
// [0x4000, 0x4020) are 128-bit vector state the scalar env cannot
// model — the scan rejects them.
constexpr uint32_t kVRegLo = 0x4000;
constexpr uint32_t kVRegHi = 0x4020;
constexpr Addr kHaltPc = dc::kArm64HaltPc;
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
            // Clmul*/ClmulH/ClmulR and every FP binop: the integer
            // fragment never produces them (the A64 lifter has no
            // carry-less-multiply and FP lowers to v-register dsts the
            // scan rejects anyway) — keeping the scan aligned with
            // what the scalar evaluator implements.
            return false;
    }
}

bool unOpSupported(UnOp op) {
    switch (op) {
        case UnOp::Neg: case UnOp::LogNot: case UnOp::BitNot:
        case UnOp::Clz: case UnOp::Ctz: case UnOp::CPop:
        case UnOp::Rev8:
            // Same set Arm64Emu::evalUn implements for scalar ints
            // (FP unops fall through to evalFpUn and stay rejected here).
            return true;
        default:
            return false;
    }
}

bool exprSupported(const ExprPtr& e);

// Integer loads only: fpSize == 0 and width in {1,2,4,8} (ldr is width
// 8; ldrb/ldrh/ldr w stay narrower, distinguished by signExt). FP/SIMD
// loads carry fpSize != 0 or v-register dsts — both rejected.
bool loadExprSupported(const Expr& e) {
    return e.fpSize == 0 &&
           (e.width == 1 || e.width == 2 || e.width == 4 || e.width == 8) &&
           exprSupported(e.lhs);
}

bool exprSupported(const ExprPtr& e) {
    if (!e) return false;
    switch (e->kind) {
        case Expr::Kind::Imm:
            return true;
        case Expr::Kind::Reg:
            // Scalar register file only: ids below the v-register
            // window (x0..x30/xzr/sp = 1..33, NZCV = 0x600..0x603,
            // scratch = 0x1000/0x1001, and any other non-v id the
            // machine's flat regs_ file would hold identically).
            return e->reg < kVRegLo || e->reg >= kVRegHi;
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
            // IR v2 width nodes the W-form ops lower through
            // (sext32/zext32 of the low word) plus tbz/tbnz bit tests.
            // Arm64Emu::evalExpr implements all three.
            return exprSupported(e->lhs);
        case Expr::Kind::Concat:
            // hi:lo join — produced by vector/pair lowering; kept in
            // the fragment because Arm64Emu::evalExpr implements it
            // (low-64 result) and the scalar fixture may emit it via
            // select/pair paths. Both halves must be supported.
            return exprSupported(e->lhs) && exprSupported(e->rhs);
        default:
            return false;  // Ssa/Opaque/FImm/Fma/Intrinsic/Flag
    }
}

// True when the expr tree contains at least one Load node (used to flag
// memory-touching functions). Also descends Concat/Intrinsic args so a
// Load hiding in an n-ary node is not missed (intrinsics are rejected
// anyway, but the check stays conservative).
bool exprHasLoad(const ExprPtr& e, int depth = 0) {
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
// Same contract as the RV64 harness: tailTargets/callTargets collect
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
                // Non-atomic, unmasked stores only, width 1/2/4/8,
                // fpSize == 0. (Exclusive/CAS/LSE markers arrive as
                // Stmt::Syscall, not Store, and are rejected below.)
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
                // bl / blr x30: callee expr + the AAPCS64 x0..x7 arg
                // regs (the lifter emits exactly Reg(1..8)); control
                // continues at the next stmt after the callee returns
                // (shared env — the machine has one register file). A
                // direct bl lifts an Imm callee checked against the
                // supported set by the driver fixpoint; a blr lifts a
                // computed callee resolved per case.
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
            // Vector-register destinations carry 128-bit state the
            // scalar env cannot model (Arm64Emu evaluates them through
            // evalWide into vregs_). The scalar fixture never produces
            // them; reject so coverage stays honest.
            if (s.dst >= kVRegLo && s.dst < kVRegHi) {
                why = "stmt Assign to v register";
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
                // `br xN` / `blr xN` (N != 30) / `ret xN` (N != 30).
                // Evaluated like any other expr; whether it lands on a
                // followable block/function is decided at run time.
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
// Flat memory model — test-side replica of Arm64Emu::read/write
// (src/arm64_interp.cpp). Byte-granular little-endian, sizes 1..8,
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
        // matching Arm64Emu::write.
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
// Image -> region list + Arm64Emu mapping.
//
// Both the IR FlatMem64 and every machine-side Arm64Emu are built from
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
        stackTop = base + kStackSize - 16;  // AAPCS64 16-byte alignment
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

bool mapEmuRegions(dc::Arm64Emu& emu,
                   const std::vector<RegionSpec>& specs) {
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
                   const std::vector<dc::Arm64Emu::Region>& b) {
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
// Mirrors Arm64Emu::evalExpr (src/arm64_interp.cpp) node-for-node and
// op-for-op, extended with a FlatMem64 for Load leaves and an EvalR
// status so memory faults and structurally-unsupported nodes stay
// distinguishable. A64 sdiv/udiv by zero produce 0 (unlike RV64's ~0)
// and sdiv INT64_MIN/-1 yields INT64_MIN. Select keeps the lazy
// taken-arm rule. Reg reads never fault on the machine side
// (reg(id) yields 0 for unknown ids), so they never fault here either.
// ---------------------------------------------------------------------------

enum class EvalR { Ok, Uneval, Fault };

constexpr int kEvalDepth = 64;

// 64x64 -> 128 high-word multiplies for A64 smulh/umulh/smaddl-family
// (same intrinsics/__int128 split as src/arm64_interp.cpp's mul64x64
// helpers — mulhiUU/mulhiSU/mulhiSS).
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
    // mulhiSU: zext(a)*zext(b) high word minus b when a < 0.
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

// 64-bit binop semantics — identical table to Arm64Emu::evalBin's int
// half. NOTE the A64 difference from RV64: sdiv/udiv by zero produce 0
// (not ~0), and sdiv INT64_MIN/-1 produces INT64_MIN (the dividend).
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
            if (y == 0) { out = 0; return true; }
            if (x == INT64_MIN && y == -1) { out = a; return true; }
            out = static_cast<uint64_t>(x / y);
            return true;
        }
        case BinOp::DivU: {
            if (b == 0) { out = 0; return true; }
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
                 const FlatMem64* mem, uint64_t& out, int depth = 0);

// Concat hi:lo join — mirrors Arm64Emu::evalExpr's Concat case: only
// the low 64 bits are representable in the scalar container.
EvalR evalConcat64(const ExprPtr& e, const Env& env,
                   const FlatMem64* mem, uint64_t& out, int depth) {
    uint64_t hi = 0, lo = 0;
    EvalR r = evalExpr64(e->lhs, env, mem, hi, depth + 1);
    if (r != EvalR::Ok) return r;
    r = evalExpr64(e->rhs, env, mem, lo, depth + 1);
    if (r != EvalR::Ok) return r;
    unsigned loW = e->rhs->bits ? e->rhs->bits : 64;
    if (!e->rhs->bits && e->bits && e->bits < 128)
        loW = e->bits / 2;    // best-effort split of total width
    if (loW >= 64) {
        out = lo;
    } else {
        out = ((hi & maskBits(64 - loW)) << loW) |
              (lo & maskBits(loW));
    }
    return EvalR::Ok;
}

EvalR evalExpr64(const ExprPtr& e, const Env& env,
                 const FlatMem64* mem, uint64_t& out, int depth) {
    if (!e || depth > kEvalDepth) return EvalR::Uneval;
    switch (e->kind) {
        case Expr::Kind::Imm:
            out = static_cast<uint64_t>(e->imm);
            return EvalR::Ok;
        case Expr::Kind::Reg: {
            // reg(id) on the machine side never faults: unknown ids
            // read 0, id 32 (xzr) reads 0, ids in the v window read the
            // low v word (rejected by the scan — unreachable here).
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
                case UnOp::Rev8:
#if defined(_MSC_VER)
                    out = _byteswap_uint64(a);
#else
                    out = __builtin_bswap64(a);
#endif
                    return EvalR::Ok;
                default:
                    return EvalR::Uneval;  // FP unops — unused
            }
        }
        case Expr::Kind::Load: {
            uint64_t addr;
            const EvalR r = evalExpr64(e->lhs, env, mem, addr, depth + 1);
            if (r != EvalR::Ok) return r;
            const uint32_t w = e->width ? e->width : 8;
            if (!mem || (w != 1 && w != 2 && w != 4 && w != 8))
                return EvalR::Uneval;
            uint64_t raw;
            if (!mem->read(addr, w, raw)) return EvalR::Fault;
            // Mirror Arm64Emu: signExt sign-extends from w*8 bits;
            // otherwise the raw bytes are already masked to w*8.
            if (e->signExt && w * 8 < 64)
                out = static_cast<uint64_t>(sext(raw, w * 8));
            else if (w * 8 < 64)
                out = raw & maskBits(w * 8);
            else
                out = raw;
            return EvalR::Ok;
        }
        case Expr::Kind::Select: {
            uint64_t c;
            const EvalR r = evalExpr64(e->lhs, env, mem, c, depth + 1);
            if (r != EvalR::Ok) return r;
            // Only the taken arm is evaluated — a Load in the dead arm
            // must not fault, matching both Arm64Emu::evalExpr and the
            // RV64 harness's lazy Select.
            return evalExpr64(c != 0 ? e->rhs : e->selElse, env, mem, out,
                              depth + 1);
        }
        case Expr::Kind::Extract: {
            // Scalar sources only reach here through the low-64 view;
            // for loBit + width crossing bit 63 the machine's wide
            // evaluator yields the same low word as the scalar formula
            // (upper limbs are zero for scalar producers).
            const unsigned ew = e->bits ? e->bits : 64;
            if (e->loBit >= 64) { out = 0; return EvalR::Ok; }
            uint64_t v;
            const EvalR r = evalExpr64(e->lhs, env, mem, v, depth + 1);
            if (r != EvalR::Ok) return r;
            if (e->loBit + ew > 64) {
                // Window crosses bit 63: result is v >> loBit (the
                // bits above 63 are zero in the scalar container).
                out = v >> e->loBit;
            } else {
                out = (v >> e->loBit) & maskBits(ew);
            }
            return EvalR::Ok;
        }
        case Expr::Kind::Concat:
            return evalConcat64(e, env, mem, out, depth);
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
            return EvalR::Uneval;  // Ssa/Opaque/FImm/Fma/Intrinsic/Flag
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
    uint64_t x0 = 0;
    // insn pc of the stmt/terminator whose evaluation faulted (0 when
    // not attributable). Compared against the machine's fault pc.
    Addr faultAddr = 0;
};

// Table of IR-runnable functions (the supported set after the driver's
// fixpoint) — same contract as the RV64 harness, plus stmtPc: the
// per-stmt instruction address recovered by re-decoding each block's
// A64 stream (the arm64 lifter only stamps terminator.insnAddr, while
// Stmt::Call needs insnAddr + 4 for the x30 link value).
struct IrFuncTab {
    std::vector<const Function*> fns;
    std::vector<std::unordered_map<Addr, int>> blockAt;
    std::unordered_map<Addr, int> entryAt;  // function entry addr -> index
    // stmtPc[fn][block][stmt] -> insn pc; 0 = unknown (block failed
    // reconstruction — any Call inside reports Unevaluable).
    std::vector<std::vector<std::vector<Addr>>> stmtPc;
};

// Call-stack bound for nested Call stmts (same as RV64: recursion and
// deep nesting are honest "cannot model" skips).
constexpr size_t kMaxCallDepth = 16;

struct CallFrame {
    int fn = -1;
    int block = -1;
    size_t stmt = 0;
    Addr retAddr = 0;
};

// Re-decode one block's instruction stream and stamp every stmt with
// its producing instruction's pc. The arm64 lifter does not write
// Stmt::insnAddr (only Terminator::insnAddr), but Stmt::Call's link
// value is insnPc + 4 — this map supplies it. Returns false (leaving
// the block's vector empty) on any decode/lift inconsistency; such a
// block can still run — only Call stmts degrade to Unevaluable.
bool buildStmtPc(const dc::ImageProgramView& view, const Function& fn,
                 std::vector<std::vector<Addr>>& out) {
    out.assign(fn.blocks.size(), {});
    for (size_t bi = 0; bi < fn.blocks.size(); ++bi) {
        const BasicBlock& b = fn.blocks[bi];
        auto& dst = out[bi];
        dst.assign(b.stmts.size(), 0);
        Addr pc = b.start;
        size_t si = 0;
        bool ok = true;
        while (si < b.stmts.size()) {
            if (pc >= b.end) { ok = false; break; }
            auto bytes = view.view(pc, 4);
            if (!bytes || bytes->size() < 4) { ok = false; break; }
            uint32_t word = 0;
            for (int i = 0; i < 4; ++i)
                word |= static_cast<uint32_t>((*bytes)[i]) << (8 * i);
            dc::arm64::Insn insn;
            if (!dc::arm64::decodeInsn(pc, word, insn).ok) {
                ok = false;
                break;
            }
            const dc::LiftedInsn li = dc::arm64::liftInsn(insn);
            if (li.stmts.size() > b.stmts.size() - si) {
                ok = false;
                break;
            }
            for (size_t j = 0; j < li.stmts.size(); ++j)
                dst[si + j] = pc;
            si += li.stmts.size();
            if (li.term.kind != TermKind::Fall) {
                // Terminator instruction: must be the block's last.
                if (si != b.stmts.size()) ok = false;
                break;
            }
            pc += 4;
        }
        if (si != b.stmts.size()) ok = false;
        if (!ok) dst.clear();   // unknown — Calls here go Unevaluable
    }
    return true;
}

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
    const auto stmtPcOf = [&](int f, int b, size_t s) -> Addr {
        if (f < 0 || f >= static_cast<int>(tab.stmtPc.size())) return 0;
        const auto& fb = tab.stmtPc[static_cast<size_t>(f)];
        if (b < 0 || b >= static_cast<int>(fb.size())) return 0;
        const auto& bb = fb[static_cast<size_t>(b)];
        return s < bb.size() ? bb[s] : 0;
    };
    const auto faultAt = [&](Addr a) {
        r.faultAddr = a;
        r.outcome = IrOutcome::Fault;
        return r;
    };
    // Execute one stmt. Returns true to keep iterating the block;
    // false means `r` was finalized OR a Call switched to a callee
    // (switchedFn distinguishes the two — the callee's first block
    // runs next with si == 0).
    auto execOne = [&](const Stmt& s, size_t idx,
                       bool& switchedFn) -> bool {
        switchedFn = false;
        // Per-stmt insn pc (arm64 stmts do not carry insnAddr; the
        // stmtPc map recovered it). 0 = unknown.
        const Addr sa = stmtPcOf(curFn, cur, idx);
        const Addr faultPc = sa ? sa : s.insnAddr;
        if (s.kind == StmtKind::Store) {
            // Fragment scan guarantees: non-atomic, unmasked,
            // fpSize == 0, width in {1,2,4,8}.
            uint64_t addr;
            const EvalR ra = evalExpr64(s.addr, env, mem, addr);
            if (ra == EvalR::Fault) { faultAt(faultPc); return false; }
            if (ra == EvalR::Uneval) {
                r.outcome = IrOutcome::Unevaluable;
                return false;
            }
            uint64_t v;
            const EvalR rv = evalExpr64(s.value, env, mem, v);
            if (rv == EvalR::Fault) { faultAt(faultPc); return false; }
            if (rv == EvalR::Uneval) {
                r.outcome = IrOutcome::Unevaluable;
                return false;
            }
            if (!mem || !mem->write(addr, s.width, v)) {
                faultAt(faultPc);
                return false;
            }
            return true;  // stores define no register
        }
        if (s.kind == StmtKind::Call) {
            // bl / blr x30 lifted as a mid-block stmt: the args are
            // the AAPCS64 x0..x7 registers (already in place — the
            // lifter emits them as Reg reads, so writing them back is
            // an identity), resolve the callee to a supported entry,
            // write x30 = insnPc + 4, push the caller frame, and
            // interpret the callee on the shared env/memory. A
            // conditional call skips everything when cond == 0.
            if (s.cond) {
                uint64_t cv;
                const EvalR ec = evalExpr64(s.cond, env, mem, cv);
                if (ec == EvalR::Fault) { faultAt(faultPc); return false; }
                if (ec == EvalR::Uneval) {
                    r.outcome = IrOutcome::Unevaluable;
                    return false;
                }
                if (cv == 0) return true;
            }
            if (s.args.size() > 8) {
                r.outcome = IrOutcome::Unevaluable;
                return false;
            }
            for (size_t ai = 0; ai < s.args.size(); ++ai) {
                uint64_t av;
                const EvalR ea = evalExpr64(s.args[ai], env, mem, av);
                if (ea == EvalR::Fault) { faultAt(faultPc); return false; }
                if (ea == EvalR::Uneval) {
                    r.outcome = IrOutcome::Unevaluable;
                    return false;
                }
                env[kX0 + ai] = av;
            }
            uint64_t tv;
            const EvalR et = evalExpr64(s.callee, env, mem, tv);
            if (et == EvalR::Fault) { faultAt(faultPc); return false; }
            if (et == EvalR::Uneval) {
                r.outcome = IrOutcome::Unevaluable;
                return false;
            }
            // A64 branch targets are used raw — pc = target, no
            // alignment mask (unlike RV64's jalr & ~1).
            const Addr tgt = tv;
            const auto cit = tab.entryAt.find(tgt);
            if (cit == tab.entryAt.end()) {
                r.outcome = s.callee->kind == Expr::Kind::Imm
                                ? IrOutcome::NavError
                                : IrOutcome::ForeignTarget;
                return false;
            }
            // Link value = insnPc + 4 (A64 instructions are always 4
            // bytes). The arm64 lifter does not stamp stmt insnAddr,
            // so the pc comes from the stmtPc map; a missing entry
            // means the block could not be replayed.
            if (sa == 0) {
                r.outcome = IrOutcome::Unevaluable;
                return false;
            }
            const Addr retAddr = sa + 4;
            if (frames.size() >= kMaxCallDepth) {
                r.outcome = IrOutcome::Unevaluable;
                return false;
            }
            env[kXR] = retAddr;
            frames.push_back(CallFrame{curFn, cur, idx + 1, retAddr});
            curFn = cit->second;
            fn = tab.fns[curFn];
            blockAt = &tab.blockAt[curFn];
            cur = fn->entry;
            si = 0;
            switchedFn = true;
            return false;  // caller suspended; callee runs next
        }
        {
            uint64_t v;
            const EvalR er = evalExpr64(s.value, env, mem, v);
            if (er == EvalR::Fault) { faultAt(faultPc); return false; }
            if (er == EvalR::Uneval) {
                r.outcome = IrOutcome::Unevaluable;
                return false;
            }
            // xzr (id 32) is architecturally hard-wired: the lifter
            // never emits dst == 32, but drop the write anyway to
            // mirror Arm64Emu::setReg.
            if (s.dst != kXZR) env[s.dst] = v;
        }
        return true;
    };

    for (;;) {
        const BasicBlock& b = fn->blocks[static_cast<size_t>(cur)];
        const Terminator& term = b.term;
        bool switchedFn = false;
        for (; si < b.stmts.size(); ++si) {
            if (steps++ > budget) {
                r.outcome = IrOutcome::Budget;
                return r;
            }
            if (!execOne(b.stmts[si], si, switchedFn)) {
                if (!switchedFn) return r;
                break;   // Call transferred to the callee
            }
        }
        if (switchedFn) continue;  // run the callee's first block
        si = 0;  // every terminator edge enters a new block at stmt 0
        if (steps++ > budget) {
            r.outcome = IrOutcome::Budget;
            return r;
        }
        // IndirectJump target evaluation — A64 order: the terminator
        // runs AFTER every stmt of the block (Arm64Emu::stepExec
        // executes all stmts, then the terminator). For `blr xN` the
        // `x30 = pc + 4` assign already ran; no emitted targetExpr
        // reads id 31, so post-stmt evaluation is exact. A conditional
        // indirect (`if (cond) goto *t`) evaluates the target only
        // when the condition holds — mirroring the machine, which
        // skips targetExpr entirely on a false cond.
        uint64_t indTarget = 0;
        bool indTook = false;
        if (term.kind == TermKind::IndirectJump) {
            bool take = true;
            if (term.cond) {
                uint64_t cv;
                const EvalR er = evalExpr64(term.cond, env, mem, cv);
                if (er == EvalR::Fault) return faultAt(term.insnAddr);
                if (er == EvalR::Uneval) {
                    r.outcome = IrOutcome::Unevaluable;
                    return r;
                }
                take = cv != 0;
            }
            if (take) {
                const EvalR et = evalExpr64(term.targetExpr, env, mem,
                                            indTarget);
                if (et == EvalR::Fault) return faultAt(term.insnAddr);
                if (et == EvalR::Uneval) {
                    r.outcome = IrOutcome::Unevaluable;
                    return r;
                }
                indTook = true;
            }
        }
        switch (term.kind) {
            case TermKind::Return: {
                // Materialize a folded return value into x0 — env is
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
                    env[kX0] = rv;
                }
                if (frames.empty()) {
                    const auto it = env.find(kX0);
                    r.x0 = it == env.end() ? 0ull : it->second;
                    r.outcome = IrOutcome::Returned;
                    return r;
                }
                // Nested return: the machine's `ret` jumps to x30. It
                // must equal the link the Call wrote — a callee that
                // clobbered x30 without restoring sends control
                // somewhere the IR cannot follow.
                const CallFrame fr = frames.back();
                frames.pop_back();
                const auto rit = env.find(kXR);
                const uint64_t lr = rit == env.end() ? 0ull : rit->second;
                if (lr != fr.retAddr) {
                    r.outcome = IrOutcome::ForeignTarget;
                    return r;
                }
                curFn = fr.fn;
                fn = tab.fns[curFn];
                blockAt = &tab.blockAt[curFn];
                cur = fr.block;
                si = fr.stmt;   // resume AFTER the Call stmt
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
                // pc = target raw — no alignment mask. Out of this
                // function: followable only when it is the entry of
                // another supported function (an indirect tail call).
                const Addr tgtAddr = indTook ? indTarget : term.fallthrough;
                const auto it = blockAt->find(tgtAddr);
                if (it != blockAt->end()) {
                    cur = it->second;
                    break;
                }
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
                // Direct jump to another function (b). The scan-time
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

// Prime env exactly like Arm64Emu::reset(): all registers read as 0
// (absent map entries), x30 = kArm64HaltPc, sp = stack top, args in
// x0..x7 (ids 1..8). NZCV/scratch slots stay absent (= 0), matching
// reset()'s cleared regs_.
void primeEnv(Env& env, const std::vector<uint64_t>& args, Addr sp) {
    env.clear();
    env[kXR] = kHaltPc;
    env[kSP] = sp;
    for (size_t i = 0; i < args.size() && i < 8; ++i)
        env[kX0 + i] = args[i];
}

// ---------------------------------------------------------------------------
// Machine side.
//
// Arm64Emu is stepped directly (not via run()) so the stop classes stay
// distinct — run() folds -1 (fault) and -2 (budget) into one `faulted`
// flag, which the budget-retry logic needs separated. reset() primes
// regs/pc/steps exactly like run(); memory regions persist across runs
// (same caveat as Emulator::reset — callers use a fresh emu for
// memory-touching cases).
// ---------------------------------------------------------------------------

struct MachOut {
    bool ok = false;         // reached kArm64HaltPc
    bool faulted = false;    // fetch/decode/data-memory failure (-1)
    bool unsupported = false;// unimplemented IR/opcode (-4)
    bool syscall = false;    // exception/system insn (-3)
    bool budgetOut = false;  // step budget exceeded (-2)
    uint64_t x0 = 0;         // architectural return register (x0)
    Addr pc = 0;
    uint64_t steps = 0;
};

MachOut runMachineArm64(dc::Arm64Emu& emu, Addr entry,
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
        r.x0 = emu.reg(kX0);
        r.pc = emu.pc();
        r.steps = emu.steps();
        return r;
    }
}

// Compare the IR env against the machine register file. The compared
// set is the architectural scalar state: x0..x30 (ids 1..31), xzr (32 —
// both sides read 0), sp (33), NZCV (0x600..0x603), the kArmTmp/kArmTmp2
// scratch slots (0x1000/0x1001), plus any stray env key outside that
// set (a dst the scan let through but the fixed list missed). v-register
// ids never appear — scanSupported rejects them.
bool regFileMatch(const Env& env, const dc::Arm64Emu& emu,
                  uint32_t* badId = nullptr, uint64_t* irV = nullptr,
                  uint64_t* emuV = nullptr) {
    auto chk = [&](uint32_t id) -> bool {
        const auto it = env.find(id);
        const uint64_t iv = it == env.end() ? 0ull : it->second;
        const uint64_t ev = emu.reg(id);
        if (iv != ev) {
            if (badId) { *badId = id; *irV = iv; *emuV = ev; }
            return false;
        }
        return true;
    };
    auto inFixed = [](uint32_t id) {
        return (id >= 1 && id <= 33) ||
               (id >= kFlagBase && id < kFlagBase + 4) ||
               id == kArmTmp || id == kArmTmp2;
    };
    for (uint32_t id = 1; id <= 33; ++id)
        if (!chk(id)) return false;
    for (uint32_t id = kFlagBase; id < kFlagBase + 4; ++id)
        if (!chk(id)) return false;
    if (!chk(kArmTmp) || !chk(kArmTmp2)) return false;
    for (const auto& kv : env) {
        if (!inFixed(kv.first) && !chk(kv.first)) return false;
    }
    return true;
}

// Human-readable register name for mismatch dumps.
const char* regName(uint32_t id, char* buf, size_t n) {
    if (id >= 1 && id <= 30) {
        std::snprintf(buf, n, "x%u", id - 1);
    } else if (id == 31) {
        std::snprintf(buf, n, "x30/lr");
    } else if (id == 32) {
        std::snprintf(buf, n, "xzr");
    } else if (id == 33) {
        std::snprintf(buf, n, "sp");
    } else if (id >= kFlagBase && id < kFlagBase + 4) {
        static const char* kFlagNames[] = {"N", "Z", "C", "V"};
        std::snprintf(buf, n, "nzcv.%s",
                      kFlagNames[id - kFlagBase]);
    } else if (id == kArmTmp) {
        std::snprintf(buf, n, "tmp");
    } else if (id == kArmTmp2) {
        std::snprintf(buf, n, "tmp2");
    } else {
        std::snprintf(buf, n, "r%u", id);
    }
    return buf;
}

// Dump every differing register between env and emu (bounded output).
void dumpRegDiffs(const Env& env, const dc::Arm64Emu& emu,
                  int maxLines) {
    int shown = 0;
    auto dump = [&](uint32_t id) {
        if (shown >= maxLines) return;
        const auto it = env.find(id);
        const uint64_t iv = it == env.end() ? 0ull : it->second;
        const uint64_t ev = emu.reg(id);
        if (iv == ev) return;
        char nb[32];
        std::fprintf(stderr, "    %-8s ir=0x%016llx emu=0x%016llx\n",
                     regName(id, nb, sizeof(nb)),
                     static_cast<unsigned long long>(iv),
                     static_cast<unsigned long long>(ev));
        ++shown;
    };
    for (uint32_t id = 1; id <= 33; ++id) dump(id);
    for (uint32_t id = kFlagBase; id < kFlagBase + 4; ++id) dump(id);
    dump(kArmTmp);
    dump(kArmTmp2);
    for (const auto& kv : env)
        if (!((kv.first >= 1 && kv.first <= 33) ||
              (kv.first >= kFlagBase && kv.first < kFlagBase + 4) ||
              kv.first == kArmTmp || kv.first == kArmTmp2))
            dump(kv.first);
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

int runFunction(const ElfSymbol& sym, dc::Arm64Emu& emu,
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
            std::fprintf(stderr, "  case %d x0=0x%llx\n", i,
                         static_cast<unsigned long long>(args[0]));

        // IR side first. Memory-touching functions evaluate against a
        // fresh FlatMem64 copy; the machine side gets a fresh Arm64Emu
        // mapped from the same region specs so post-run memory can be
        // diffed region-by-region.
        primeEnv(env, args, sp);
        FlatMem64 irMem;
        dc::Arm64Emu machEmu, retryEmu;
        const dc::Arm64Emu* memEmu = &machEmu;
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
            mo = runMachineArm64(machEmu, sym.value, args, kEmuBudget);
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
                    mo = runMachineArm64(retryEmu, sym.value, args,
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
                    if (!regFileMatch(env, *memEmu)) {
                        bad = true;
                        why = "register mismatch";
                    }
                    if (!bad && ir.x0 != mo.x0) {
                        bad = true;
                        why = "x0 mismatch";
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
                        "  emu: ok=%d fault=%d sys=%d unsup=%d x0=0x%llx "
                        "steps=%llu pc=0x%llx\n"
                        "  ir : outcome=%d x0=0x%llx\n",
                        sym.name.c_str(), hexArgs(args).c_str(), why,
                        emuHalted ? 1 : 0, emuFault ? 1 : 0,
                        mo.syscall ? 1 : 0, mo.unsupported ? 1 : 0,
                        static_cast<unsigned long long>(mo.x0),
                        static_cast<unsigned long long>(mo.steps),
                        static_cast<unsigned long long>(mo.pc),
                        static_cast<int>(ir.outcome),
                        static_cast<unsigned long long>(ir.x0));
                    if (ir.outcome == IrOutcome::Returned)
                        dumpRegDiffs(env, *memEmu, 24);
                }
            } else {
                ++st.casesCompared;
            }
            continue;
        }

        // Pure-function path: shared Arm64Emu (memory untouched, so
        // reset() alone reproduces a fresh run).
        IrResult ir = runIr(tab, fi, env, kIrBudget, nullptr);
        mo = runMachineArm64(emu, sym.value, args, kEmuBudget);

        if (ir.outcome == IrOutcome::Unevaluable) {
            ++st.casesSkippedUneval;
            continue;
        }
        if (mo.budgetOut &&
            (ir.outcome == IrOutcome::Returned ||
             ir.outcome == IrOutcome::Budget ||
             ir.outcome == IrOutcome::Fault)) {
            mo = runMachineArm64(emu, sym.value, args, kEmuBudgetRetry);
        }
        const bool emuHalted = mo.ok;
        const bool emuFault = mo.faulted;
        const bool emuBudgetOut = mo.budgetOut;

        bool bad = false;
        const char* why = nullptr;
        if (ir.outcome == IrOutcome::Returned) {
            if (emuHalted) {
                if (!regFileMatch(env, emu)) {
                    bad = true;
                    why = "register mismatch";
                }
                if (!bad && ir.x0 != mo.x0) {
                    bad = true;
                    why = "x0 mismatch";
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
                    "  emu: ok=%d fault=%d sys=%d unsup=%d x0=0x%llx "
                    "steps=%llu pc=0x%llx\n"
                    "  ir : outcome=%d x0=0x%llx\n",
                    sym.name.c_str(), hexArgs(args).c_str(), why,
                    emuHalted ? 1 : 0, emuFault ? 1 : 0,
                    mo.syscall ? 1 : 0, mo.unsupported ? 1 : 0,
                    static_cast<unsigned long long>(mo.x0),
                    static_cast<unsigned long long>(mo.steps),
                    static_cast<unsigned long long>(mo.pc),
                    static_cast<int>(ir.outcome),
                    static_cast<unsigned long long>(ir.x0));
                if (ir.outcome == IrOutcome::Returned)
                    dumpRegDiffs(env, emu, 24);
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
            std::fprintf(stderr, "ir_difftest_arm64: bad argument '%s'\n",
                         arg.c_str());
            return 2;
        }
    }
    if (!elfPath || cases <= 0) {
        std::fprintf(stderr,
            "usage: dc_ir_difftest_arm64 <fixture.elf> [--cases N] "
            "[--seed S] [--func NAME]...\n");
        return 2;
    }

    auto imgR = dc::BinaryImage::load(elfPath);
    if (!imgR) {
        std::fprintf(stderr, "ir_difftest_arm64: cannot load '%s': %s\n",
                     elfPath, imgR.error.c_str());
        return 2;
    }
    dc::BinaryImage& img = imgR.value;
    if (img.arch() != ArchId::AARCH64) {
        std::fprintf(stderr,
                     "ir_difftest_arm64: AArch64 ELF required\n");
        return 2;
    }

    dc::ImageProgramView view(img);

    // Pull in the AArch64 backend: its TU carries the static
    // registerArchBackend(AARCH64) object that backendFor() consults in
    // buildFunction (same pattern as imagepipe.cpp's explicit call).
    (void)dc::arm64Backend();

    // Region specs shared by the IR FlatMem64 template and every
    // machine-side Arm64Emu (fresh emu per memory-touching case).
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
            "ir_difftest_arm64: warning: no memory template; load/store "
            "functions will be skipped\n");

    // Shared machine emu for pure functions (reset() per run; memory is
    // never touched by the supported pure fragment).
    dc::Arm64Emu emu;
    if (specsOk && !mapEmuRegions(emu, specs)) {
        std::fprintf(stderr,
            "ir_difftest_arm64: failed to map image regions\n");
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

    // Phase 2: supported-set fixpoint — identical to the RV64 harness.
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

    // Phase 3: build the run table over the supported set only, and
    // recover each block's per-stmt insn pcs (needed for Call link
    // values — see buildStmtInsn).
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
        tab.stmtPc.emplace_back();
        buildStmtPc(view, lifted[i].fn, tab.stmtPc.back());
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
            dc::Arm64Emu probeEmu;
            if (mapEmuRegions(probeEmu, specs)) {
                const MachOut pr = runMachineArm64(
                    probeEmu, sym->value, probe, 100000);
                bounded = pr.budgetOut;
            }
        } else {
            const MachOut pr = runMachineArm64(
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
        "ir_difftest_arm64: %d functions (%d lift-fail, %d unsupported, "
        "%d supported, %d with memory), %d cases compared, %d skipped "
        "(unevaluable), %d skipped (foreign target), %d skipped (budget), "
        "%d both-fault, %d failures (seed 0x%x)\n",
        st.functions, st.liftFail, st.unsupported, st.supported,
        st.memFunctions, st.casesCompared, st.casesSkippedUneval,
        st.casesSkippedForeign, st.casesSkippedBudget, st.casesBothFault,
        st.failures, seed);
    return st.failures == 0 && st.liftFail == 0 ? 0 : 1;
}
