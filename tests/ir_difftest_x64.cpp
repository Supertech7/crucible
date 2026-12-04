// Translation-validation pilot: lifted-IR vs machine-code differential
// for x86-64 (the x64 sibling of tests/ir_difftest_rv64.cpp, which is
// RV64-only because it is bound to Rv64Emu; this harness is bound to
// dc::X64Emu — src/x64_interp.cpp).
//
// For every function symbol in an x86-64 ELF64 fixture this tool:
//   1. lifts the function to IR with buildFunction() over an
//      ImageProgramView (BinaryImage::load + ImageProgramView). The lift
//      goes through the dc_arch x64 backend (Zydis decode ->
//      liftDecoded), so what is checked is exactly what the x64 lifter
//      emits, raw per-instruction — no decompiler passes run,
//   2. checks the IR stays inside a supported INTEGER fragment:
//      Imm/Reg/Bin/Un int exprs (no FP binops/unops, no Intrinsic, no
//      FImm/Fma/Ssa/Opaque), the IR v2 width nodes x64 emits constantly
//      for partial-register writeback (Extract/Concat/ZeroExt/SignExt),
//      Expr::Kind::Flag (the four FlagOps the 64-bit ALU flag model
//      uses for CF/OF), Select, Load exprs of width 1/2/4/8 bytes with
//      fpSize == 0, non-atomic unmasked Store stmts of width 1/2/4/8,
//      and Jump/CondJump/Return/Fall/IndirectJump/TailCall terminators
//      plus Call stmts,
//   3. interprets that IR directly on random/edge inputs with a tiny
//      CFG walker. Expressions are evaluated by a local evaluator
//      mirroring X64Emu::evalExpr's node set and op tables, extended
//      with a MemAccess for Load leaves. Values carry an explicit
//      `nbits` width exactly like X64Emu::Bits (single-word domain —
//      anything wider than 64 bits is Unevaluable, which the
//      int-only scan makes unreachable in practice),
//   4. compares the result against the machine code on identical
//      inputs — the 16 GPRs (ids 1..16), the six EFLAGS pseudo
//      registers (0x600..0x605), and the two lifter scratch regs
//      (0x60f/0x610). The machine side is dc::X64Emu stepped directly
//      (fetch -> x64Backend().decode -> liftDecoded -> interpret) so
//      the halt/fault/budget/syscall/unsupported classes stay
//      distinct.
//
// x86-64-specific machinery vs the RV64 harness:
//   * CALL/RETURN IS STACK-MEDIATED. A Stmt::Call pushes the return
//     address (insn pc + insnLen) at [rsp-8] through the same FlatMem64
//     the loads/stores use and decrements rsp; the machine does the
//     identical push inside X64Emu::execStmt. insnLen is recovered by
//     re-decoding the instruction bytes at the insn group's pc through
//     x64Backend().decode (x86 has no fixed width). A Return
//     terminator pops [rsp] into the pc and adds 8 to rsp; the walker
//     validates the popped value against the call frame's retAddr (or
//     the kX64HaltPc sentinel / a supported function entry).
//   * EVERY supported function touches memory: even a leaf `ret`
//     pops [rsp], so every case runs both sides on a fresh X64Emu /
//     FlatMem64 built from the same region list (image segments +
//     private stack) and post-run memory is diffed region-by-region.
//   * PARTIAL-REGISTER WRITEBACK: 8/16/32-bit writes merge into the
//     64-bit GPR via Concat/Extract, and 32-bit writes zero-extend —
//     the evaluator tracks operand widths (nbits) through every node.
//   * FLAGS: ZF/SF/PF are ordinary exprs over Extract/CPop/Bin assigned
//     to pseudo-regs 0x600..0x604; CF/OF at width 64 come from
//     Expr::Kind::Flag (FlagOp::CarryAdd/CarrySub/OverflowAdd/
//     OverflowSub). jcc/setcc/cmovcc/adc/sbb read the pseudo-regs, so
//     cmp+jcc functions exercise the whole flag path.
//   * PER-INSTRUCTION GPR SHADOW: the raw lift reuses operand exprs
//     across sibling stmts of one machine instruction (e.g. mul/div
//     staging), so reads of a GPR written earlier in the SAME insn
//     must observe the pre-instruction value — the walker snapshots
//     dsts of each instruction's stmt slice (the InsnGroup table
//     recovered by re-decoding each block) before executing it,
//     mirroring X64Emu::gprShadow_.
//   * ADDRESS MASK: X64Emu masks every memory access to 48 bits
//     (kPhysAddrMask = 0x000FFFFFFFFFFFFF); FlatMem64 applies the same
//     mask on entry to read/write.
//
// This catches LIFT bugs exactly like the RV64 pilot: wrong operand
// order, wrong BinOp selection, sign/zero-extension slips (including
// the Concat/Extract partial-writeback merges), flag-condition
// inversion, wrong register destination, masked-shift mistakes,
// call/return stack discipline. It does NOT validate the decompiler
// passes and cannot see functions outside the supported fragment
// (reported as coverage, not failures).
//
// Known honest gaps (same shape as the RV64 harness):
//   * Functions needing > IR_BUDGET block visits or > EMU_BUDGET
//     machine steps on both sides are counted as consistent
//     non-termination; one-sided budget exhaustion is a failure. The
//     IR budget is ~8x the machine budget because one x86 insn lifts
//     to several stmts (the flag model alone emits ~5 assigns per ALU
//     op).
//   * The evaluator is this file's own implementation of the x64
//     semantics (independent of X64Emu::evalExpr — a bug shared
//     between them would cancel out; the two are separate code).
//   * INTEGER intrinsics ARE implemented (mulh64 1/2, 128-bit div
//     3-6, crc32 14, pdep/pext 15/16, narrow div/idiv 19/20 — the
//     #DE cases fault like the machine). Still outside: FP/x87
//     intrinsics (7-12, 17, 18), rdpid (13), and FP everything
//     (xmm regs, FImm/Fma, FP binops/unops, fpSize loads/stores,
//     masked/atomic stores, Syscall markers for
//     syscall/sysenter/int3/hlt/ud2 and every opaque encoding).
//   * IndirectJump/Call targets that are neither a block start of the
//     current function nor the entry of another supported function
//     cannot be followed; those cases are counted "skipped (foreign
//     target)". Direct (Imm) Call targets and TailCall targets are
//     resolved statically via the same greatest-fixpoint
//     supported-set computation as RV64; non-Imm Call callees are
//     dynamic and resolve per case.
//   * Call depth is bounded (kMaxCallDepth = 16 frames); deeper
//     nesting is "skipped (unevaluable)".
//   * `ret imm16` lifts as an IndirectJump through kScratchReg (the
//     lifter snapshots [rsp] then adjusts rsp) — the popped scratch
//     value is a mid-function return address, not a block/entry, so
//     those cases are foreign-target skips.
//   * Memory: each case runs both sides on a fresh copy of the
//     image's initial memory (segments + zeroed stack + the halt
//     sentinel return address at [stackTop-8]). Unmapped accesses
//     fault on both sides and are counted consistent; the faulting
//     instruction's pc (the InsnGroup addr — x64 stmts carry
//     insnAddr == 0) must equal the machine's fault pc. Post-run
//     memory is diffed only when both sides stopped cleanly.
//
// Usage: dc_ir_difftest_x64 <fixture.elf> [--cases N] [--seed S]
//        [--func NAME]...
// Exit: 0 = no divergence, 1 = divergence/lift failure, 2 = usage error.

#include "dc/arch.hpp"
#include "dc/arch_backend.hpp"
#include "dc/cfg.hpp"
#include "dc/image.hpp"
#include "dc/ir.hpp"
#include "dc/program_view.hpp"
#include "dc/x64_interp.hpp"

#include <algorithm>
#include <bit>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <random>
#include <span>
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

constexpr int kNArgs = 6;   // SysV int args: rdi rsi rdx rcx r8 r9
// Same calibration shape as the RV64 harness, but the IR side needs
// ~8x the machine budget: one x86 insn lifts to multiple stmts (the
// lazy-EFLAGS model alone emits ~5 flag assigns per ALU op, plus the
// destination write and any Concat/Extract merge).
constexpr uint64_t kEmuBudget = 4000000;
constexpr uint64_t kIrBudget = 32000000;
constexpr uint64_t kEmuBudgetRetry = 16000000;
constexpr uint64_t kIrBudgetRetry = 128000000;
constexpr Addr kHaltPc = dc::kX64HaltPc;
constexpr uint64_t kStackSize = 0x100000;  // mirrors mapEmuStackRegion
// X64Emu masks every data address to 48 bits (src/x64_interp.cpp
// kPhysAddrMask); FlatMem64 applies the same mask.
constexpr Addr kPhysAddrMask = 0x000FFFFFFFFFFFFFull;
// Register ids compared post-run: GPRs 1..16, EFLAGS pseudos
// 0x600..0x605, lifter scratch 0x60f/0x610.
constexpr uint32_t kFlagBase = 0x600;
constexpr uint32_t kScratch1 = 0x60f;
constexpr uint32_t kScratch2 = 0x610;

// Integer intrinsic ids the evaluator implements (mirrors
// src/x64_interp.cpp's kIntrinsic* table / x64_lift.cpp's emitters):
// mulh64 1/2, 128-bit div 3-6, crc32 14, pdep/pext 15/16, narrow
// div/idiv 19/20. FP/x87 ids 7-12, 17, 18 and rdpid 13 are rejected.
constexpr uint32_t kI_MulH64S = 1;
constexpr uint32_t kI_MulHU64U = 2;
constexpr uint32_t kI_DivU128Q = 3;
constexpr uint32_t kI_DivU128R = 4;
constexpr uint32_t kI_DivS128Q = 5;
constexpr uint32_t kI_DivS128R = 6;
constexpr uint32_t kI_Crc32 = 14;
constexpr uint32_t kI_Pdep = 15;
constexpr uint32_t kI_Pext = 16;
constexpr uint32_t kI_DivNQ = 19;
constexpr uint32_t kI_DivNR = 20;

bool intrinsicSupported(uint32_t op) {
    switch (op) {
        case kI_MulH64S: case kI_MulHU64U:
        case kI_DivU128Q: case kI_DivU128R:
        case kI_DivS128Q: case kI_DivS128R:
        case kI_Crc32: case kI_Pdep: case kI_Pext:
        case kI_DivNQ: case kI_DivNR:
            return true;
        default:
            return false;
    }
}

// ---------------------------------------------------------------------------
// Supported-fragment scan
// ---------------------------------------------------------------------------

// Integer binops the x64 lifter emits and X64Emu::evalBin implements.
// Everything >= BinOp::FAddS is FP and rejected; Clmul* is kept (the
// machine implements it; pclmulqdq is integer).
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
        case BinOp::Clmul: case BinOp::ClmulH: case BinOp::ClmulR:
            return true;
        default:
            return false;  // all FP binops
    }
}

// Integer unops X64Emu::evalUn implements for the int fragment.
// FMvXW/FMvWX move between GPR and XMM files (FP-adjacent — rejected),
// Csr*/FCvt*/FSqrt/FClass are rejected.
bool unOpSupported(UnOp op) {
    switch (op) {
        case UnOp::Neg: case UnOp::LogNot: case UnOp::BitNot:
        case UnOp::Clz: case UnOp::Ctz: case UnOp::CPop:
        case UnOp::Rev8:
            return true;
        default:
            return false;
    }
}

// Register ids the int fragment may name: GPRs 1..16, the six EFLAGS
// pseudo-registers, and the two lifter scratch regs. XMM (0x4000+),
// ymm/zmm hi chunks (0x620+), K masks (0x680+), xmm16+ ext (0x688+)
// and x87 slots (0x611+) are all FP/SIMD state — rejected.
bool regIdSupported(uint32_t id) {
    if (id >= 1 && id <= 16) return true;
    if (id >= kFlagBase && id <= kFlagBase + 5) return true;
    if (id == kScratch1 || id == kScratch2) return true;
    return false;
}

bool flagOpSupported(uint32_t op) {
    return op <= static_cast<uint32_t>(dc::FlagOp::OverflowSub);
}

bool exprSupported(const ExprPtr& e);

// Integer loads only: fpSize == 0 and width in {1,2,4,8} BYTES (x86
// load/store operands are byte-granular; SSE vector loads are wider
// and carry fpSize != 0 or a vector reg dst — both rejected).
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
            return regIdSupported(e->reg);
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
            // IR v2 width nodes — the x86 partial-register writeback
            // (Concat/Extract merges) and 32-bit zero-extension run
            // through these constantly.
            return exprSupported(e->lhs);
        case Expr::Kind::Concat:
            return exprSupported(e->lhs) && exprSupported(e->rhs);
        case Expr::Kind::Flag:
            // CF/OF of 64-bit arithmetic (FlagOp::CarryAdd/CarrySub/
            // OverflowAdd/OverflowSub); X64Emu::evalFlag implements
            // exactly these four.
            return flagOpSupported(e->auxOp) && exprSupported(e->lhs) &&
                   exprSupported(e->rhs);
        case Expr::Kind::Intrinsic:
            // Integer intrinsics only (mulh64, 128-bit div, crc32,
            // pdep/pext, narrow div) — FP/x87 ids rejected.
            if (!intrinsicSupported(e->auxOp) || e->args.empty() ||
                e->args.size() > 4)
                return false;
            for (const auto& a : e->args)
                if (!exprSupported(a)) return false;
            return true;
        default:
            return false;  // Ssa/Opaque/FImm/Fma
    }
}

// True when the expr tree contains at least one Load node (used to
// flag memory-touching exprs for the usesMemory report).
bool exprHasLoad(const ExprPtr& e, int depth = 0) {
    if (!e || depth > 64) return false;
    if (e->kind == Expr::Kind::Load) return true;
    if (e->kind == Expr::Kind::Intrinsic)
        for (const auto& a : e->args)
            if (exprHasLoad(a, depth + 1)) return true;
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
// `usesMemory` when the function's own fragment contains any Load
// expr or Store stmt (NOTE: every supported function still needs the
// stack — Call pushes and Return pops go through memory regardless —
// so the driver treats every supported function as memory-touching;
// this flag is only for the coverage report). tailTargets/callTargets
// collect static jump-out/call targets for the driver's fixpoint;
// hasIndirect/hasDynCall report dynamic edges resolved per case.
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
                // bytes, fpSize == 0 (SSE/masked/atomic forms are
                // outside the int fragment).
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
                // Near/indirect call: callee expr + SysV arg-reg exprs
                // (informational — X64Emu::execStmt evaluates ONLY the
                // callee and pushes retaddr; the walker mirrors that,
                // so arg exprs are scan-checked but never evaluated).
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
                // syscall/sysenter/int3/hlt/ud2 markers and every
                // opaque (unsupported) encoding land here.
                why = "stmt Syscall";
                return why.c_str();
            }
            if (s.kind != StmtKind::Assign || !s.value ||
                !exprSupported(s.value)) {
                why = std::string("stmt ") + stmtKindName(s);
                if (s.kind == StmtKind::Assign && s.value &&
                    !exprSupported(s.value))
                    why += " with unsupported expr";
                return why.c_str();
            }
            // The destination must be an int-fragment register id —
            // xmm/x87/mask writes are FP/SIMD state.
            if (!regIdSupported(s.dst)) {
                why = "stmt Assign to unsupported reg";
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
                // `jmp *expr` / `call`-returned / `ret imm16` snapshot
                // forms. Evaluated like any other expr at terminator
                // time (post-stmt state — the machine drops its GPR
                // shadow before the terminator too); whether it lands
                // on a followable block/function is decided at run
                // time. isSwitch is display-only metadata — the term
                // still executes as a plain indirect jump.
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
// Flat memory model — test-side replica of X64Emu::memRead/memWrite
// (src/x64_interp.cpp). Byte-granular little-endian, sizes 1..8,
// cross-region accesses allowed when every touched byte is mapped, no
// per-region writability (every mapped byte is writable). The base
// address is masked to 48 bits exactly like the machine's
// kPhysAddrMask; per-byte addresses addr+i are NOT re-masked (the
// machine masks once on entry, then walks raw bytes).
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
        addr &= kPhysAddrMask;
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
        addr &= kPhysAddrMask;
        // Validate the whole byte range before committing any of it,
        // matching X64Emu::memWrite/writeBits.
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
// Image -> region list + X64Emu mapping.
//
// Both the IR FlatMem64 and every machine-side X64Emu are built from
// the SAME region list: the image's PT_LOAD-style segments
// (materialized bytes via BinaryImage::view, memsz zero-fill tail
// included) plus one private stack region. The mapping rules mirror
// src/cli/imagepipe.cpp's mapImageSegmentsForEmu/mapEmuStackRegion
// (64 MiB per region, 512 MiB total, same candidate stack bases).
// X64Emu::mapStack records stackTop_ = base + size and reset() primes
// rsp = stackTop_ - 8 with [rsp] = haltPc — so the spec's stackTop is
// base + size (NOT minus an alignment pad; the machine does not
// 16-align the initial sp).
// ---------------------------------------------------------------------------

struct RegionSpec {
    Addr base = 0;
    std::vector<uint8_t> bytes;  // filesz bytes + zero-fill to memsz
};

constexpr uint64_t kMaxRegionBytes = 64ull << 20;
constexpr uint64_t kMaxTotalBytes = 512ull << 20;

// Collects the region list for `img`. Returns false when a segment's
// materialized bytes cannot be read; oversized segments are skipped
// (same policy as imagepipe). `stackTop` receives the value
// X64Emu::mapStack will record (base + size; reset() uses
// stackTop - 8 as rsp).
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
        stackTop = base + kStackSize;   // X64Emu::mapStack convention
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

bool mapEmuRegions(dc::X64Emu& emu, const std::vector<RegionSpec>& specs) {
    for (const auto& s : specs) {
        // The stack region is the last spec; mapStack records
        // stackTop_ for reset()'s rsp prime + halt-sentinel plant.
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
                   const std::vector<dc::X64Emu::Region>& b) {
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
// Mirrors X64Emu::evalExpr/evalBin/evalUn/evalFlag (src/x64_interp.cpp)
// node-for-node and op-for-op in the <=64-bit domain, extended with a
// MemAccess for Load leaves, an EvalR status so memory faults and
// structurally-unsupported nodes stay distinguishable, and an explicit
// `nbits` width on every value (the machine's Bits.nbits — operand
// widths drive shift counts, extension kinds, compares and mul/div
// result masking). Anything requiring >64 bits (wide Concat, FP
// vectors) reports Uneval — the scan keeps those out anyway.
// ---------------------------------------------------------------------------

enum class EvalR { Ok, Uneval, Fault };

constexpr int kEvalDepth = 384;   // same cap as X64Emu::evalExprDepth

// A single-word bit vector with explicit width — the int-fragment
// projection of X64Emu::Bits (w[0] + nbits).
struct Val {
    uint64_t w = 0;
    uint32_t nbits = 0;
};

uint64_t maskBits(unsigned bits) {
    if (bits >= 64) return ~0ull;
    return (1ull << bits) - 1;
}

Val valOf(uint64_t w, uint32_t nbits) {
    Val v;
    v.nbits = nbits > 64 ? 64 : nbits;   // wide values are Uneval upstream
    v.w = nbits >= 64 ? w : (w & maskBits(nbits));
    return v;
}

int64_t sextVal(uint64_t v, unsigned bits) {
    if (bits >= 64) return static_cast<int64_t>(v);
    const uint64_t m = maskBits(bits);
    const uint64_t x = v & m;
    const uint64_t sign = 1ull << (bits - 1);
    return static_cast<int64_t>((x ^ sign) - sign);
}

// 64x64 -> 128 high-word multiplies (same intrinsics/__int128 split as
// src/x64_interp.cpp and the RV64 harness).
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

// GF(2) carry-less product of two 32-bit values -> 64-bit product
// (identical to X64Emu::clmul32).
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

// Unsigned compare of a,b restricted to n bits: -1/0/+1 — mirrors
// X64Emu::cmpBitsU for n <= 64.
int cmpU64(uint64_t a, uint64_t b, uint32_t n) {
    const uint64_t m = maskBits(n);
    const uint64_t ua = a & m;
    const uint64_t ub = b & m;
    return ua < ub ? -1 : (ua > ub ? 1 : 0);
}

// Signed compare restricted to n bits — mirrors X64Emu::cmpBitsS for
// n <= 64.
int cmpS64(uint64_t a, uint64_t b, uint32_t n) {
    const uint64_t m = maskBits(n);
    const uint64_t sb = n >= 64 ? (1ull << 63) : (1ull << (n - 1));
    const uint64_t ua = a & m;
    const uint64_t ub = b & m;
    const int64_t sa = static_cast<int64_t>((ua ^ sb) - sb);
    const int64_t sbv = static_cast<int64_t>((ub ^ sb) - sb);
    return sa < sbv ? -1 : (sa > sbv ? 1 : 0);
}

// Binary op semantics at result width resN (<= 64). Mirrors
// X64Emu::evalBin for the integer op set.
bool evalBin64(BinOp op, const Val& a, const Val& b, uint32_t resN,
               Val& out) {
    if (resN == 0) resN = 64;
    if (resN > 64) return false;
    const uint64_t ua = a.w;
    const uint64_t ub = b.w;
    const uint64_t aw = ua & maskBits(resN);
    const uint64_t bw = ub & maskBits(resN);
    const int64_t sa = static_cast<int64_t>(ua);
    const int64_t sb = static_cast<int64_t>(ub);
    uint64_t r = 0;
    switch (op) {
        case BinOp::Add: r = (ua + ub) & maskBits(resN); break;
        case BinOp::Sub: r = (ua - ub) & maskBits(resN); break;
        case BinOp::And: r = ua & ub; break;
        case BinOp::Or:  r = ua | ub; break;
        case BinOp::Xor: r = ua ^ ub; break;
        case BinOp::Shl: case BinOp::Shr: case BinOp::Sar: {
            // Domain = resN bits of lhs; count = raw low64 of rhs mod
            // resN (X64Emu: cnt % resN, resN >= 1).
            const uint64_t cnt = ub % resN;
            if (op == BinOp::Shl) {
                r = (aw << cnt) & maskBits(resN);
            } else if (op == BinOp::Shr) {
                r = (aw >> cnt) & maskBits(resN);
            } else {
                // bitsSar: sign-fill from the resN-domain sign bit.
                const bool sign = resN > 0 &&
                    ((aw >> (resN - 1)) & 1) != 0;
                if (cnt >= resN) {
                    r = sign ? maskBits(resN) : 0;
                } else {
                    r = aw >> cnt;
                    if (sign && cnt != 0)
                        r |= maskBits(resN) & ~maskBits(resN - cnt);
                    r &= maskBits(resN);
                }
            }
            break;
        }
        case BinOp::Mul:
            r = (ua * ub) & maskBits(resN);
            break;
        case BinOp::MulH:
            r = mulh64(sa, sb) & maskBits(resN);
            break;
        case BinOp::MulHU:
            r = mulhu64(ua, ub) & maskBits(resN);
            break;
        case BinOp::MulHSU:
            r = mulhsu64(ua, ub) & maskBits(resN);
            break;
        case BinOp::Div: case BinOp::DivU:
        case BinOp::Rem: case BinOp::RemU: {
            const bool isU = (op == BinOp::DivU || op == BinOp::RemU);
            const bool isDiv = (op == BinOp::Div || op == BinOp::DivU);
            if (isU) {
                r = ub == 0 ? (isDiv ? 0 : ua)
                            : (isDiv ? ua / ub : ua % ub);
            } else {
                if (ub == 0) {
                    r = isDiv ? 0 : ua;
                } else if (sa == INT64_MIN && sb == -1) {
                    r = isDiv ? ua : 0;   // quotient wraps, rem = 0
                } else {
                    r = isDiv ? static_cast<uint64_t>(sa / sb)
                              : static_cast<uint64_t>(sa % sb);
                }
            }
            r &= maskBits(resN);
            break;
        }
        case BinOp::Eq: case BinOp::Ne:
        case BinOp::Lt: case BinOp::Le: case BinOp::Gt: case BinOp::Ge:
        case BinOp::LtU: case BinOp::LeU: case BinOp::GtU: case BinOp::GeU: {
            const bool sign =
                op == BinOp::Lt || op == BinOp::Le || op == BinOp::Gt ||
                op == BinOp::Ge;
            const int c = sign ? cmpS64(ua, ub, resN) : cmpU64(ua, ub, resN);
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
            break;
        }
        case BinOp::Clmul: case BinOp::ClmulH: case BinOp::ClmulR: {
            const uint64_t p = clmul32(static_cast<uint32_t>(ua),
                                       static_cast<uint32_t>(ub));
            r = op == BinOp::Clmul  ? (p & 0xffffffffull)
                : op == BinOp::ClmulR ? ((p >> 31) & 0xffffffffull)
                                      : ((p >> 32) & 0xffffffffull);
            r &= maskBits(resN);
            break;
        }
        default:
            return false;  // FP — never produced here
    }
    out = valOf(r, resN);
    return true;
}

// Unary op semantics — mirrors X64Emu::evalUn for the int set.
bool evalUn64(UnOp op, const Val& v, Val& out) {
    const uint32_t resN = v.nbits ? v.nbits : 64;
    if (resN > 64) return false;
    const uint64_t x = v.w & maskBits(resN);
    switch (op) {
        case UnOp::Neg:
            out = valOf((0ull - x) & maskBits(resN), resN);
            return true;
        case UnOp::LogNot:
            out = valOf(x == 0 ? 1 : 0, 64);
            return true;
        case UnOp::BitNot:
            out = valOf(~x & maskBits(resN), resN);
            return true;
        case UnOp::Clz: {
            // Count within v.nbits (X64Emu::clzBits).
            if (v.nbits == 0) { out = valOf(0, 64); return true; }
            if (x == 0) { out = valOf(v.nbits, 64); return true; }
            const uint64_t c =
                static_cast<uint64_t>(std::countl_zero(x));
            out = valOf(c - (64 - v.nbits), 64);
            return true;
        }
        case UnOp::Ctz: {
            if (v.nbits == 0) { out = valOf(0, 64); return true; }
            if (x == 0) { out = valOf(v.nbits, 64); return true; }
            out = valOf(static_cast<uint64_t>(std::countr_zero(x)), 64);
            return true;
        }
        case UnOp::CPop:
            out = valOf(static_cast<uint64_t>(std::popcount(x)), 64);
            return true;
        case UnOp::Rev8:
#if defined(_MSC_VER)
            out = valOf(_byteswap_uint64(v.w), 64);
#else
            out = valOf(__builtin_bswap64(v.w), 64);
#endif
            return true;
        default:
            return false;  // FP/CSR/FM moves — rejected by the scan
    }
}

// FlagOp evaluation — mirrors X64Emu::evalFlag: the operands' low 64
// bits feed unsigned/signed 64-bit flag formulas (the lifter emits
// Flag nodes only for w == 64 ALU ops).
EvalR evalFlagExpr(const ExprPtr& e, const Env& env,
                   const std::unordered_map<uint32_t, uint64_t>* shadow,
                   const FlatMem64* mem, Val& out, int depth);

EvalR evalIntrinsicX64(const ExprPtr& e, const Env& env,
                       const std::unordered_map<uint32_t, uint64_t>*
                           shadow,
                       const FlatMem64* mem, Val& out, int depth);

EvalR evalExprX64(const ExprPtr& e, const Env& env,
                  const std::unordered_map<uint32_t, uint64_t>* shadow,
                  const FlatMem64* mem, Val& out, int depth = 0) {
    if (!e || depth > kEvalDepth) return EvalR::Uneval;
    switch (e->kind) {
        case Expr::Kind::Imm:
            out = valOf(static_cast<uint64_t>(e->imm), 64);
            return EvalR::Ok;
        case Expr::Kind::Reg: {
            // GPR-shadow rule (X64Emu::shadowedReg): ids snapshotted
            // for the in-flight instruction read their PRE-insn
            // value; everything else reads the live env (absent = 0,
            // nbits = 64 — every allowed id is a 64-bit container).
            if (shadow) {
                const auto it = shadow->find(e->reg);
                if (it != shadow->end()) {
                    out = valOf(it->second, 64);
                    return EvalR::Ok;
                }
            }
            const auto it = env.find(e->reg);
            out = valOf(it == env.end() ? 0ull : it->second, 64);
            return EvalR::Ok;
        }
        case Expr::Kind::Bin: {
            Val a, b;
            EvalR r = evalExprX64(e->lhs, env, shadow, mem, a, depth + 1);
            if (r != EvalR::Ok) return r;
            r = evalExprX64(e->rhs, env, shadow, mem, b, depth + 1);
            if (r != EvalR::Ok) return r;
            uint32_t resN = std::max(a.nbits, b.nbits);
            if (resN == 0) resN = 64;
            if (!evalBin64(e->binOp, a, b, resN, out))
                return EvalR::Uneval;
            return EvalR::Ok;
        }
        case Expr::Kind::Un: {
            Val v;
            const EvalR r = evalExprX64(e->lhs, env, shadow, mem, v,
                                        depth + 1);
            if (r != EvalR::Ok) return r;
            if (!evalUn64(e->unOp, v, out)) return EvalR::Uneval;
            return EvalR::Ok;
        }
        case Expr::Kind::Load: {
            Val a;
            const EvalR r = evalExprX64(e->lhs, env, shadow, mem, a,
                                        depth + 1);
            if (r != EvalR::Ok) return r;
            const uint32_t w = e->width ? e->width : 8;   // bytes
            if (!mem || w > 8) return EvalR::Uneval;
            uint64_t raw;
            if (!mem->read(a.w, w, raw)) return EvalR::Fault;
            if (e->signExt && w < 8) {
                // Sign-extend the w-byte pattern to 64 bits
                // (X64Emu::bitsSext on the w*8-bit load result).
                out = valOf(static_cast<uint64_t>(
                                sextVal(raw, w * 8)),
                            64);
            } else {
                out = valOf(raw, w * 8);
            }
            return EvalR::Ok;
        }
        case Expr::Kind::Select: {
            Val c;
            const EvalR r = evalExprX64(e->lhs, env, shadow, mem, c,
                                        depth + 1);
            if (r != EvalR::Ok) return r;
            // Only the taken arm is evaluated — a Load in the dead arm
            // must not fault (X64Emu does the same).
            return evalExprX64(c.w != 0 ? e->rhs : e->selElse, env,
                               shadow, mem, out, depth + 1);
        }
        case Expr::Kind::Extract: {
            Val v;
            const EvalR r = evalExprX64(e->lhs, env, shadow, mem, v,
                                        depth + 1);
            if (r != EvalR::Ok) return r;
            const uint32_t w = e->bits ? e->bits : 64;
            if (w > 64) return EvalR::Uneval;
            if (e->loBit >= 64) {
                out = valOf(0, w);
                return EvalR::Ok;
            }
            out = valOf((v.w >> e->loBit) & maskBits(w), w);
            return EvalR::Ok;
        }
        case Expr::Kind::Concat: {
            Val hi, lo;
            EvalR r = evalExprX64(e->lhs, env, shadow, mem, hi,
                                  depth + 1);
            if (r != EvalR::Ok) return r;
            r = evalExprX64(e->rhs, env, shadow, mem, lo, depth + 1);
            if (r != EvalR::Ok) return r;
            const uint64_t n =
                static_cast<uint64_t>(hi.nbits) + lo.nbits;
            if (n == 0 || n > 64) return EvalR::Uneval;
            uint64_t w;
            if (lo.nbits >= 64) {
                w = lo.w;   // hi must be empty for n <= 64
            } else {
                w = ((hi.w & maskBits(hi.nbits)) << lo.nbits) |
                    (lo.w & maskBits(lo.nbits));
            }
            out = valOf(w, static_cast<uint32_t>(n));
            return EvalR::Ok;
        }
        case Expr::Kind::ZeroExt: {
            Val v;
            const EvalR r = evalExprX64(e->lhs, env, shadow, mem, v,
                                        depth + 1);
            if (r != EvalR::Ok) return r;
            const uint32_t to = e->bits ? e->bits : 64;
            if (to > 64) return EvalR::Uneval;
            out = valOf(v.w, to);
            return EvalR::Ok;
        }
        case Expr::Kind::SignExt: {
            Val v;
            const EvalR r = evalExprX64(e->lhs, env, shadow, mem, v,
                                        depth + 1);
            if (r != EvalR::Ok) return r;
            const uint32_t to = e->bits ? e->bits : 64;
            if (to > 64) return EvalR::Uneval;
            // bitsSext: sign-extend FROM v.nbits TO `to`.
            if (v.nbits == 0 || v.nbits >= to) {
                out = valOf(v.w, to);
                return EvalR::Ok;
            }
            const uint64_t m = 1ull << (v.nbits - 1);
            const uint64_t sv = v.w & maskBits(v.nbits);
            const int64_t s = static_cast<int64_t>((sv ^ m) - m);
            out = valOf(static_cast<uint64_t>(s), to);
            return EvalR::Ok;
        }
        case Expr::Kind::Flag:
            return evalFlagExpr(e, env, shadow, mem, out, depth);
        case Expr::Kind::Intrinsic:
            return evalIntrinsicX64(e, env, shadow, mem, out, depth);
        default:
            return EvalR::Uneval;  // Ssa/Opaque/FImm/Fma
    }
}

EvalR evalFlagExpr(const ExprPtr& e, const Env& env,
                   const std::unordered_map<uint32_t, uint64_t>* shadow,
                   const FlatMem64* mem, Val& out, int depth) {
    Val a, b;
    EvalR r = evalExprX64(e->lhs, env, shadow, mem, a, depth + 1);
    if (r != EvalR::Ok) return r;
    r = evalExprX64(e->rhs, env, shadow, mem, b, depth + 1);
    if (r != EvalR::Ok) return r;
    const uint64_t ua = a.w, ub = b.w;
    uint64_t f;
    switch (static_cast<dc::FlagOp>(e->auxOp)) {
        case dc::FlagOp::CarryAdd:
            f = (ua + ub) < ua ? 1 : 0;    // unsigned wrap-around
            break;
        case dc::FlagOp::CarrySub:
            f = ua < ub ? 1 : 0;           // unsigned borrow
            break;
        case dc::FlagOp::OverflowAdd: {
            // ((sa ^ s) & (sb ^ s)) < 0 on the wrapped 64-bit sum —
            // computed in the unsigned domain (same bit pattern,
            // no signed-overflow UB).
            const uint64_t s = ua + ub;
            f = (((ua ^ s) & (ub ^ s)) >> 63) & 1;
            break;
        }
        case dc::FlagOp::OverflowSub: {
            const uint64_t d = ua - ub;
            f = (((ua ^ ub) & (ua ^ d)) >> 63) & 1;
            break;
        }
        default:
            return EvalR::Uneval;
    }
    out = valOf(f, 64);
    return EvalR::Ok;
}

// ---------------------------------------------------------------------------
// Integer intrinsics (X64Emu::evalIntrinsic, ids used by the x86-64
// lifter — src/x64_interp.cpp kIntrinsic* table). Only the integer
// subset is implemented: mulh64 (1/2), 128-bit div (3-6), crc32 (14),
// pdep/pext (15/16), narrow div/idiv (19/20). FP/x87 ids (7-12, 17,
// 18) and rdpid (13) stay outside the fragment. #DE (div-by-zero /
// quotient overflow) is a real machine fault — mapped to EvalR::Fault
// exactly like a memory fault, so both-fault cases compare on pc.
// ---------------------------------------------------------------------------

// 64x64 -> 128 multiply (same split as X64Emu::mul64x64).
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
uint64_t mulhiSS(int64_t a, int64_t b) {
    const uint64_t ua = static_cast<uint64_t>(a);
    const uint64_t ub = static_cast<uint64_t>(b);
    uint64_t hi = mulhiUU(ua, ub);
    if (a < 0) hi -= ub;
    if (b < 0) hi -= ua;
    return hi;
}

struct Div128 {
    uint64_t q = 0;
    uint64_t r = 0;
    bool ok = false;
};

Div128 divU128(uint64_t hi, uint64_t lo, uint64_t d) {
    Div128 res;
    if (d == 0 || hi >= d) return res;
    uint64_t rh = 0, rl = 0;
    uint64_t q = 0;
    for (int i = 127; i >= 0; --i) {
        const uint64_t bit =
            (i >= 64) ? ((hi >> (i - 64)) & 1) : ((lo >> i) & 1);
        const uint64_t oldRl = rl;
        rl = (rl << 1) | bit;
        rh = (rh << 1) | (oldRl >> 63);
        if (rh != 0 || rl >= d) {
            const uint64_t old = rl;
            rl -= d;
            rh -= (rl > old) ? 1 : 0;
            if (i < 64) q |= uint64_t{1} << i;
        }
    }
    res.q = q;
    res.r = rl;
    res.ok = true;
    return res;
}

Div128 divS128(uint64_t hi, uint64_t lo, uint64_t div) {
    Div128 res;
    if (div == 0) return res;
    const bool negQ = ((hi >> 63) != 0) != ((div >> 63) != 0);
    const bool negR = (hi >> 63) != 0;
    uint64_t ahi = hi, alo = lo;
    if (hi >> 63) {
        const uint64_t nlo = ~lo + 1;
        ahi = ~hi + (nlo == 0 ? 1 : 0);
        alo = nlo;
    }
    uint64_t d = div;
    if (div >> 63) d = 0 - div;
    Div128 u = divU128(ahi, alo, d);
    if (!u.ok || (u.q >> 63) != 0) return res;
    res.q = negQ ? 0 - u.q : u.q;
    res.r = negR ? 0 - u.r : u.r;
    res.ok = true;
    return res;
}

// CRC32C (Castagnoli 0x82F63B78 — x86 crc32, NOT zlib's poly).
uint32_t crc32Update(uint32_t crc, uint64_t data, unsigned nbytes) {
    for (unsigned i = 0; i < nbytes; ++i) {
        crc ^= static_cast<uint32_t>(data >> (8 * i)) & 0xffu;
        for (unsigned j = 0; j < 8; ++j)
            crc = (crc >> 1) ^ (0x82f63b78u & (0u - (crc & 1u)));
    }
    return crc;
}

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

EvalR evalIntrinsicX64(const ExprPtr& e, const Env& env,
                       const std::unordered_map<uint32_t, uint64_t>*
                           shadow,
                       const FlatMem64* mem, Val& out, int depth) {
    if (!e || depth > kEvalDepth) return EvalR::Uneval;
    const auto evalArg = [&](size_t i, Val& v) -> EvalR {
        if (i >= e->args.size()) return EvalR::Uneval;
        return evalExprX64(e->args[i], env, shadow, mem, v,
                           depth + 1);
    };
    switch (e->auxOp) {
        case kI_MulH64S:
        case kI_MulHU64U: {
            Val a, b;
            EvalR r = evalArg(0, a);
            if (r != EvalR::Ok) return r;
            r = evalArg(1, b);
            if (r != EvalR::Ok) return r;
            out = valOf(
                e->auxOp == kI_MulH64S
                    ? mulhiSS(static_cast<int64_t>(a.w),
                              static_cast<int64_t>(b.w))
                    : mulhiUU(a.w, b.w),
                64);
            return EvalR::Ok;
        }
        case kI_DivU128Q:
        case kI_DivU128R:
        case kI_DivS128Q:
        case kI_DivS128R: {
            Val lo, hi, dv;
            EvalR r = evalArg(0, lo);
            if (r != EvalR::Ok) return r;
            r = evalArg(1, hi);
            if (r != EvalR::Ok) return r;
            r = evalArg(2, dv);
            if (r != EvalR::Ok) return r;
            const bool isS = e->auxOp >= kI_DivS128Q;
            const bool isQ = (e->auxOp == kI_DivU128Q ||
                              e->auxOp == kI_DivS128Q);
            const Div128 d = isS ? divS128(hi.w, lo.w, dv.w)
                                 : divU128(hi.w, lo.w, dv.w);
            if (!d.ok) return EvalR::Fault;   // #DE
            out = valOf(isQ ? d.q : d.r, 64);
            return EvalR::Ok;
        }
        case kI_DivNQ:
        case kI_DivNR: {
            // Narrow div/idiv (w in {8,16,32}): args are the sext/zext
            // 64-bit dividend, the sext/zext 64-bit divisor, imm w,
            // imm isSigned. Mirrors X64Emu::evalIntrinsic exactly.
            Val dvd, dvs, wv, sv;
            EvalR r = evalArg(0, dvd);
            if (r != EvalR::Ok) return r;
            r = evalArg(1, dvs);
            if (r != EvalR::Ok) return r;
            r = evalArg(2, wv);
            if (r != EvalR::Ok) return r;
            r = evalArg(3, sv);
            if (r != EvalR::Ok) return r;
            const uint32_t w = static_cast<uint32_t>(wv.w);
            const bool isS = sv.w != 0;
            const bool isQ = e->auxOp == kI_DivNQ;
            if (w != 8 && w != 16 && w != 32) return EvalR::Uneval;
            uint64_t q = 0, rem = 0;
            bool ok = false;
            if (!isS) {
                const uint64_t d = dvs.w & ((uint64_t{1} << w) - 1);
                const uint64_t dm =
                    (2 * w >= 64) ? ~uint64_t{0}
                                  : ((uint64_t{1} << (2 * w)) - 1);
                const uint64_t D = dvd.w & dm;
                if (d != 0) {
                    q = D / d;
                    rem = D % d;
                    ok = (q >> w) == 0;
                }
            } else {
                const int64_t D = static_cast<int64_t>(dvd.w);
                const int64_t d = static_cast<int64_t>(dvs.w);
                if (d != 0 &&
                    !(D == std::numeric_limits<int64_t>::min() &&
                      d == -1)) {
                    const int64_t sq = D / d;
                    const int64_t sr = D % d;
                    const int64_t lo = -(int64_t{1} << (w - 1));
                    const int64_t hi = (int64_t{1} << (w - 1)) - 1;
                    if (sq >= lo && sq <= hi) {
                        q = static_cast<uint64_t>(sq);
                        rem = static_cast<uint64_t>(sr);
                        ok = true;
                    }
                }
            }
            if (!ok) return EvalR::Fault;   // #DE
            out = valOf(isQ ? q : rem, 64);
            return EvalR::Ok;
        }
        case kI_Crc32: {
            Val old, src, wd;
            EvalR r = evalArg(0, old);
            if (r != EvalR::Ok) return r;
            r = evalArg(1, src);
            if (r != EvalR::Ok) return r;
            r = evalArg(2, wd);
            if (r != EvalR::Ok) return r;
            const uint32_t widthBits = static_cast<uint32_t>(wd.w);
            const unsigned nbytes = widthBits / 8;
            if (nbytes == 0 || nbytes > 8) return EvalR::Uneval;
            out = valOf(crc32Update(static_cast<uint32_t>(old.w),
                                    src.w, nbytes),
                        64);
            return EvalR::Ok;
        }
        case kI_Pdep:
        case kI_Pext: {
            Val src, mask;
            EvalR r = evalArg(0, src);
            if (r != EvalR::Ok) return r;
            r = evalArg(1, mask);
            if (r != EvalR::Ok) return r;
            out = valOf(e->auxOp == kI_Pdep ? pdep64(src.w, mask.w)
                                            : pext64(src.w, mask.w),
                        64);
            return EvalR::Ok;
        }
        default:
            return EvalR::Uneval;   // FP/x87/rdpid intrinsics
    }
}

// Decode the length of the x86 instruction at `addr` through the same
// memory the case runs on — identical to X64Emu::stepExec's fetch
// probe (up to 15 bytes, decode consumes what it needs). Returns 0
// when the bytes cannot be fetched/decoded.
uint32_t x64InsnLen(const FlatMem64& mem, Addr addr) {
    uint8_t buf[16];
    size_t n = 0;
    for (; n < 15; ++n) {
        uint64_t b = 0;
        if (!mem.read(addr + n, 1, b)) break;
        buf[n] = static_cast<uint8_t>(b);
    }
    if (n == 0) return 0;
    const auto d = dc::x64Backend().decode(
        std::span<const uint8_t>(buf, n), addr);
    if (!d) return 0;
    return d.value.insn.length != 0
               ? d.value.insn.length
               : static_cast<uint32_t>(d.value.bytes.size());
}

// One machine instruction's slice of a block's stmt list. The x64
// lifter leaves Stmt/Terminator::insnAddr == 0 (unlike the RV64 lift),
// so per-instruction boundaries are recovered by re-decoding each
// block's byte range through the same backend decode+liftDecoded the
// emulator uses: insn i contributes liftDecoded(i).stmts.size()
// consecutive stmts. `addr` is the instruction's pc — needed for the
// Call stmt's pushed return address (insnAddr + insnLen).
struct InsnGroup {
    uint32_t lo = 0;    // first stmt index inside the block
    uint32_t hi = 0;    // one past the last stmt index
    Addr addr = 0;      // instruction pc
};

// Recover per-instruction stmt boundaries for every block of `fn`.
// Walks [b.start, b.end) decoding one insn at a time (same fetch probe
// as X64Emu::stepExec: up to 15 bytes) and consumes
// liftDecoded(insn).stmts.size() stmts per instruction. Returns false
// when the block bytes do not decode cleanly to b.end or the stmt
// counts do not partition b.stmts exactly — the function is then
// reported unsupported rather than interpreted with wrong boundaries.
bool buildInsnGroups(const Function& fn, const FlatMem64& mem,
                     std::vector<std::vector<InsnGroup>>& out) {
    out.assign(fn.blocks.size(), {});
    for (size_t bi = 0; bi < fn.blocks.size(); ++bi) {
        const BasicBlock& b = fn.blocks[bi];
        auto& gs = out[bi];
        Addr pc = b.start;
        uint32_t si = 0;
        while (pc < b.end) {
            uint8_t buf[15];
            size_t n = 0;
            for (; n < sizeof(buf); ++n) {
                uint64_t by = 0;
                if (!mem.read(pc + n, 1, by)) break;
                buf[n] = static_cast<uint8_t>(by);
            }
            if (n == 0) return false;
            const auto d = dc::x64Backend().decode(
                std::span<const uint8_t>(buf, n), pc);
            if (!d) return false;
            const uint32_t len =
                d.value.insn.length != 0
                    ? d.value.insn.length
                    : static_cast<uint32_t>(d.value.bytes.size());
            if (len == 0 || len > sizeof(buf)) return false;
            const dc::LiftedInsn li =
                dc::x64Backend().liftDecoded(d.value);
            const uint32_t k =
                static_cast<uint32_t>(li.stmts.size());
            if (si + k > b.stmts.size()) return false;
            gs.push_back(InsnGroup{si, si + k, pc});
            si += k;
            pc += len;
        }
        if (pc != b.end || si != b.stmts.size()) return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// IR interpreter (supported fragment only)
// ---------------------------------------------------------------------------

enum class IrOutcome {
    Returned, Budget, Unevaluable, NavError, Fault, ForeignTarget
};

struct IrResult {
    IrOutcome outcome = IrOutcome::Unevaluable;
    uint64_t a0 = 0;   // rax (retReg) — kept for the RV64-shaped report
    // insnAddr of the stmt/terminator whose evaluation faulted (0 when
    // not attributable). Compared against the machine's fault pc.
    Addr faultAddr = 0;
};

// Table of IR-runnable functions (the supported set after the driver's
// fixpoint) — identical contract to the RV64 harness, plus the
// per-block InsnGroup tables recovered by buildInsnGroups.
struct IrFuncTab {
    std::vector<const Function*> fns;
    std::vector<std::unordered_map<Addr, int>> blockAt;
    std::unordered_map<Addr, int> entryAt;  // function entry addr -> index
    // [fn][block index in fn->blocks] -> insn groups in decode order.
    std::vector<std::vector<std::vector<InsnGroup>>> groups;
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
    // Per-instruction GPR shadow (X64Emu::gprShadow_): the x64 lifter
    // leaves insnAddr == 0, so instruction boundaries come from the
    // recovered InsnGroup table (buildInsnGroups). Before each
    // instruction's stmt slice runs, snapshot the PRE-insn values of
    // every GPR (ids 1..16 — flags/scratch read live) an Assign stmt
    // in that slice writes; first write wins, matching the emulator's
    // emplace loop. The shadow is dropped before terminator eval.
    std::unordered_map<uint32_t, uint64_t> shadow;
    const std::unordered_map<uint32_t, uint64_t>* curShadow = nullptr;
    Addr curGroupAddr = 0;   // pc of the in-flight insn group
    for (;;) {
        const BasicBlock& b = fn->blocks[static_cast<size_t>(cur)];
        const Terminator& term = b.term;
        const auto& gs = tab.groups[curFn][static_cast<size_t>(cur)];
        // insnAddr of the block's last instruction — the closest
        // attribution for terminator faults (emu reports the insn pc).
        const Addr termAddr = gs.empty() ? 0 : gs.back().addr;
        // (Re)entering a block — possibly mid-block after a Call
        // return: find the insn group containing stmt `si`.
        size_t gidx = 0;
        while (gidx + 1 < gs.size() && si >= gs[gidx].hi) ++gidx;
        int curG = -1;
        shadow.clear();
        curShadow = nullptr;
        bool switchedFn = false;  // Call stmt transferred to a callee
        for (; si < b.stmts.size(); ++si) {
            const Stmt& s = b.stmts[si];
            // Advance the group cursor; rebuild the shadow on entry.
            while (gidx < gs.size() && si >= gs[gidx].hi) ++gidx;
            if (gidx < gs.size() && si < gs[gidx].hi &&
                static_cast<int>(gidx) != curG) {
                curG = static_cast<int>(gidx);
                const InsnGroup& g = gs[gidx];
                shadow.clear();
                for (uint32_t j = g.lo; j < g.hi; ++j) {
                    const Stmt& t = b.stmts[j];
                    if (t.kind == StmtKind::Assign && t.dst >= 1 &&
                        t.dst <= 16) {
                        const auto it = env.find(t.dst);
                        shadow.emplace(t.dst,
                                       it == env.end() ? 0ull
                                                       : it->second);
                    }
                }
                curGroupAddr = g.addr;
                curShadow = &shadow;
            } else if (gidx >= gs.size() || si >= gs[gidx].hi) {
                // Stmt outside every recovered group — the group table
                // and the stmt stream disagree; bail honestly.
                r.outcome = IrOutcome::Unevaluable;
                return r;
            }
            if (steps++ > budget) {
                r.outcome = IrOutcome::Budget;
                return r;
            }
            if (s.kind == StmtKind::Store) {
                // Fragment scan guarantees: non-atomic, unmasked,
                // fpSize == 0, width in {1,2,4,8} bytes.
                Val av, vv;
                EvalR er = evalExprX64(s.addr, env, curShadow, mem, av);
                if (er == EvalR::Fault) return faultAt(curGroupAddr);
                if (er == EvalR::Uneval) {
                    r.outcome = IrOutcome::Unevaluable;
                    return r;
                }
                er = evalExprX64(s.value, env, curShadow, mem, vv);
                if (er == EvalR::Fault) return faultAt(curGroupAddr);
                if (er == EvalR::Uneval) {
                    r.outcome = IrOutcome::Unevaluable;
                    return r;
                }
                if (!mem || !mem->write(av.w, s.width, vv.w))
                    return faultAt(curGroupAddr);
                continue;  // stores define no register
            }
            if (s.kind == StmtKind::Call) {
                // Near/indirect call lifted as a mid-block stmt:
                // evaluate the callee, push retaddr = insnAddr +
                // insnLen at [rsp-8], rsp -= 8, then interpret the
                // callee on the shared env/memory. Mirrors
                // X64Emu::execStmt exactly: callee is evaluated
                // BEFORE the push (call qword [rsp] reads the
                // pre-push rsp), args are NOT evaluated, and a false
                // cond skips everything.
                if (s.cond) {
                    Val cv;
                    const EvalR ec = evalExprX64(s.cond, env, curShadow,
                                                 mem, cv);
                    if (ec == EvalR::Fault) return faultAt(curGroupAddr);
                    if (ec == EvalR::Uneval) {
                        r.outcome = IrOutcome::Unevaluable;
                        return r;
                    }
                    if (cv.w == 0) continue;
                }
                Val tv;
                const EvalR et = evalExprX64(s.callee, env, curShadow,
                                             mem, tv);
                if (et == EvalR::Fault) return faultAt(curGroupAddr);
                if (et == EvalR::Uneval) {
                    r.outcome = IrOutcome::Unevaluable;
                    return r;
                }
                // insnLen: x86 has no fixed width — re-decode the
                // instruction bytes through the x64 backend, the same
                // probe X64Emu::stepExec uses. The pc comes from the
                // recovered insn group (x64 stmts carry insnAddr 0).
                if (curGroupAddr == 0 || !mem) {
                    r.outcome = IrOutcome::Unevaluable;
                    return r;
                }
                const uint32_t ilen = x64InsnLen(*mem, curGroupAddr);
                if (ilen == 0) {
                    r.outcome = IrOutcome::Unevaluable;
                    return r;
                }
                const Addr retAddr = curGroupAddr + ilen;
                const auto spit = env.find(5);   // kRsp
                const uint64_t sp =
                    spit == env.end() ? 0ull : spit->second;
                const uint64_t newsp = sp - 8;
                if (!mem->write(newsp, 8, retAddr))
                    return faultAt(curGroupAddr);
                env[5] = newsp;
                // The machine jumps to the raw low64 target; fetch
                // masks to 48 bits, so look up the masked form.
                const Addr tgt = tv.w & kPhysAddrMask;
                const auto cit = tab.entryAt.find(tgt);
                if (cit == tab.entryAt.end()) {
                    r.outcome = s.callee->kind == Expr::Kind::Imm
                                    ? IrOutcome::NavError
                                    : IrOutcome::ForeignTarget;
                    return r;
                }
                if (frames.size() >= kMaxCallDepth) {
                    r.outcome = IrOutcome::Unevaluable;
                    return r;
                }
                frames.push_back(
                    CallFrame{curFn, cur, si + 1, retAddr});
                curFn = cit->second;
                fn = tab.fns[curFn];
                blockAt = &tab.blockAt[curFn];
                cur = fn->entry;
                si = 0;
                switchedFn = true;
                break;
            }
            if (s.kind == StmtKind::Syscall) {
                // The scan rejects these; reaching here means the
                // table was built inconsistently.
                r.outcome = IrOutcome::Unevaluable;
                return r;
            }
            Val v;
            const EvalR er = evalExprX64(s.value, env, curShadow, mem, v);
            if (er == EvalR::Fault) return faultAt(curGroupAddr);
            if (er == EvalR::Uneval) {
                r.outcome = IrOutcome::Unevaluable;
                return r;
            }
            // Store the value masked to its width (X64Emu::setRegVal
            // truncates/extends every write to the 64-bit container).
            env[s.dst] = v.nbits >= 64 ? v.w : (v.w & maskBits(v.nbits));
        }
        if (switchedFn) continue;  // Call stmt: now executing the callee
        si = 0;  // every terminator edge enters a new block at stmt 0
        if (steps++ > budget) {
            r.outcome = IrOutcome::Budget;
            return r;
        }
        // Terminator exprs evaluate AFTER the stmts with the GPR
        // shadow dropped — same rule as X64Emu::stepExec.
        curShadow = nullptr;
        switch (term.kind) {
            case TermKind::Return: {
                // Materialize a folded return value into rax — env is
                // shared with the caller, so it lands exactly where
                // the machine leaves it.
                if (term.retVal) {
                    Val rv;
                    const EvalR er =
                        evalExprX64(term.retVal, env, nullptr, mem, rv);
                    if (er == EvalR::Fault) return faultAt(termAddr);
                    if (er == EvalR::Uneval) {
                        r.outcome = IrOutcome::Unevaluable;
                        return r;
                    }
                    env[1] = rv.nbits >= 64 ? rv.w
                                            : (rv.w & maskBits(rv.nbits));
                }
                // ret: rip = [rsp]; rsp += 8 (X64Emu::stepExec).
                const auto spit = env.find(5);
                const uint64_t sp =
                    spit == env.end() ? 0ull : spit->second;
                uint64_t popped = 0;
                if (!mem || !mem->read(sp, 8, popped))
                    return faultAt(termAddr);
                env[5] = sp + 8;
                const auto raxIt = env.find(1);
                r.a0 = raxIt == env.end() ? 0ull : raxIt->second;
                if (popped == kHaltPc) {
                    // Top-level return to the halt sentinel.
                    r.outcome = IrOutcome::Returned;
                    return r;
                }
                if (!frames.empty()) {
                    const CallFrame fr = frames.back();
                    if (popped == fr.retAddr) {
                        frames.pop_back();
                        curFn = fr.fn;
                        fn = tab.fns[curFn];
                        blockAt = &tab.blockAt[curFn];
                        cur = fr.block;
                        si = fr.stmt;
                        break;
                    }
                    // The callee left the stack unbalanced (or
                    // clobbered the return slot): the machine jumps
                    // to whatever [rsp] held — not followable.
                    r.outcome = IrOutcome::ForeignTarget;
                    return r;
                }
                // Outermost frame: followable only when the popped
                // value is the entry of another supported function —
                // a `ret` used as a tail jump (the machine fetches at
                // the masked address).
                const auto fit =
                    tab.entryAt.find(popped & kPhysAddrMask);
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
                Val cv;
                const EvalR er = evalExprX64(term.cond, env, nullptr, mem,
                                             cv);
                if (er == EvalR::Fault) return faultAt(termAddr);
                if (er == EvalR::Uneval) {
                    r.outcome = IrOutcome::Unevaluable;
                    return r;
                }
                const Addr tgt = cv.w != 0 ? term.target
                                           : term.fallthrough;
                const auto it = blockAt->find(tgt);
                if (it == blockAt->end()) {
                    r.outcome = IrOutcome::NavError;
                    return r;
                }
                cur = it->second;
                break;
            }
            case TermKind::IndirectJump: {
                // Conditional indirect: cond false falls through;
                // targetExpr is evaluated ONLY when the branch is
                // taken (X64Emu lazily evals it the same way — a
                // Load in an untaken target must not fault).
                Addr tgtAddr = term.fallthrough;
                bool useTarget = true;
                if (term.cond) {
                    Val cv;
                    const EvalR er = evalExprX64(term.cond, env, nullptr,
                                                 mem, cv);
                    if (er == EvalR::Fault) return faultAt(termAddr);
                    if (er == EvalR::Uneval) {
                        r.outcome = IrOutcome::Unevaluable;
                        return r;
                    }
                    useTarget = cv.w != 0;
                }
                if (useTarget) {
                    Val tv;
                    const EvalR er = evalExprX64(term.targetExpr, env,
                                                 nullptr, mem, tv);
                    if (er == EvalR::Fault) return faultAt(termAddr);
                    if (er == EvalR::Uneval) {
                        r.outcome = IrOutcome::Unevaluable;
                        return r;
                    }
                    // X64Emu sets pc = low64(target) raw; instruction
                    // fetch then masks each byte address to 48 bits —
                    // mirror that with the phys mask here.
                    tgtAddr = tv.w & kPhysAddrMask;
                }
                const auto it = blockAt->find(tgtAddr);
                if (it != blockAt->end()) {
                    cur = it->second;
                    break;
                }
                // Out of this function: followable only when it is
                // the entry of another supported function.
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
                // Direct jump to another function. The scan-time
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

// Prime env exactly like X64Emu::reset(): all registers read as 0
// (absent map entries), rsp = stackTop - 8 with [rsp] = haltPc (the
// caller plants the sentinel into the FlatMem64), args in
// rdi/rsi/rdx/rcx/r8/r9 (ids 8,7,3,2,9,10 — x64Arch().conv.intArgRegs).
void primeEnv(Env& env, const std::vector<uint64_t>& args, Addr sp,
              FlatMem64* mem) {
    env.clear();
    env[5] = sp;   // kRsp
    if (mem) (void)mem->write(sp, 8, kHaltPc);
    static const uint32_t kArgRegs[6] = {8, 7, 3, 2, 9, 10};
    const size_t n = args.size() < 6 ? args.size() : 6;
    for (size_t i = 0; i < n; ++i) env[kArgRegs[i]] = args[i];
}

// ---------------------------------------------------------------------------
// Machine side.
//
// X64Emu is stepped directly (not via run()) so the stop classes stay
// distinct — run() folds -1 (fault) and -2 (budget) into one
// `faulted` flag, which the budget-retry logic needs separated.
// reset() primes regs/pc/steps exactly like run(); memory regions
// persist across runs, so every case uses a FRESH X64Emu mapped from
// the region specs (the stack push/pop alone makes every supported
// function memory-touching).
// ---------------------------------------------------------------------------

// Post-run register file: GPRs 1..16, flags 0x600..0x605, scratch
// 0x60f/0x610 — 24 slots, same order the env comparison uses.
struct MachOut {
    bool ok = false;         // reached kX64HaltPc
    bool faulted = false;    // fetch/decode/data-memory failure (-1)
    bool unsupported = false;// unimplemented IR/opcode (-4)
    bool syscall = false;    // syscall/trap/opaque-insn marker (-3)
    bool budgetOut = false;  // step budget exceeded (-2)
    uint64_t a0 = 0;         // rax
    Addr pc = 0;
    uint64_t steps = 0;
    uint64_t regs[24] = {};
};

void fillMachRegs(MachOut& r, const dc::X64Emu& emu) {
    for (uint32_t i = 0; i < 16; ++i) r.regs[i] = emu.reg(i + 1);
    for (uint32_t i = 0; i < 6; ++i) r.regs[16 + i] = emu.reg(kFlagBase + i);
    r.regs[22] = emu.reg(kScratch1);
    r.regs[23] = emu.reg(kScratch2);
}

MachOut runMachineX64(dc::X64Emu& emu, Addr entry,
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
        r.a0 = emu.reg(1);   // rax = retReg
        r.pc = emu.pc();
        r.steps = emu.steps();
        fillMachRegs(r, emu);
        return r;
    }
}

// The 24 compared register ids in MachOut::regs order.
uint32_t cmpRegId(int slot) {
    if (slot < 16) return slot + 1;                    // GPRs
    if (slot < 22) return kFlagBase + (slot - 16);     // flags
    return slot == 22 ? kScratch1 : kScratch2;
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

// Runs the case battery for one supported function. EVERY case uses
// the memory path: a fresh FlatMem64 (template copy + halt sentinel)
// and a fresh X64Emu mapped from the same region specs, because even
// a leaf `ret` pops [rsp] and Call stmts push return addresses.
int runFunction(const ElfSymbol& sym, Addr sp,
                bool bounded, int cases, std::mt19937& rng,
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
                              ~0x123456789abcdef0ull, 100, ~100ull,
                              // Pointer-valued edges into the fixture's
                              // .data (g_val@+0, g_buf@+8, 24 bytes
                              // total) so the load/store functions get
                              // real memory traffic instead of only
                              // both-fault cases. 0x20020 sits just
                              // past the region — honest fault probes.
                              0x20000, 0x20008, 0x20010, 0x20018,
                              0x1fff8, 0x20020};
    constexpr int nEdges =
        static_cast<int>(sizeof(edges) / sizeof(edges[0]));
    // Bounded-domain edges: small magnitudes only — on O(n) loop
    // functions large counts can never finish inside the step budgets.
    const int64_t boundedEdges[] = {INT64_MIN, -1, 0, 1, 2, 100, 5, 6, 7, 8};
    constexpr int nBoundedEdges =
        static_cast<int>(sizeof(boundedEdges) / sizeof(boundedEdges[0]));

    int funcFail = 0;
    for (int i = 0; i < cases; ++i) {
        std::vector<uint64_t> args(kNArgs);
        if (bounded) {
            // ALL args stay small: the loop bound may live in any
            // argument register (f_loop counts in ecx = arg3), and a
            // random 64-bit counter would burn the full step budgets
            // on every case.
            args[0] = i < nBoundedEdges
                          ? static_cast<uint64_t>(boundedEdges[i])
                          : static_cast<uint64_t>(
                                static_cast<int64_t>(rng() % 1025) - 256);
            for (int j = 1; j < kNArgs; ++j)
                args[j] = static_cast<uint64_t>(rng() % 1024);
        } else if (i % 5 == 4) {
            // Pointer cycle through the fixture's .data — gives the
            // load/store functions real mapped memory on BOTH sides
            // (edge-pair args only ever place a pointer in one arg
            // slot at a time).
            static const uint64_t ptrs[] = {0x20000, 0x20008,
                                            0x20010, 0x20018};
            for (int j = 0; j < kNArgs; ++j)
                args[j] = ptrs[(i / 5 + j) % 4];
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
            std::fprintf(stderr, "  case %d rdi=0x%llx\n", i,
                         static_cast<unsigned long long>(args[0]));

        // Fresh memory on both sides from the same region specs.
        FlatMem64 irMem = *memTempl;
        dc::X64Emu machEmu, retryEmu;
        const dc::X64Emu* memEmu = &machEmu;
        MachOut mo;
        if (!mapEmuRegions(machEmu, specs)) {
            // Mapping failed — cannot compare honestly.
            ++st.casesSkippedUneval;
            continue;
        }
        primeEnv(env, args, sp, &irMem);
        IrResult ir = runIr(tab, fi, env, kIrBudget, &irMem);
        mo = runMachineX64(machEmu, sym.value, args, kEmuBudget);
        if (mo.budgetOut &&
            (ir.outcome == IrOutcome::Returned ||
             ir.outcome == IrOutcome::Budget ||
             ir.outcome == IrOutcome::Fault)) {
            // Retry on a fresh machine image with a larger budget;
            // the memory diff below must see THIS run's regions.
            if (mapEmuRegions(retryEmu, specs)) {
                mo = runMachineX64(retryEmu, sym.value, args,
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
                for (int slot = 0; slot < 24 && !bad; ++slot) {
                    const uint32_t id = cmpRegId(slot);
                    const auto it = env.find(id);
                    const uint64_t irv =
                        it == env.end() ? 0ull : it->second;
                    if (irv != mo.regs[slot]) {
                        bad = true;
                        why = "register mismatch";
                    }
                }
                if (!bad && ir.a0 != mo.a0) {
                    bad = true;
                    why = "rax mismatch";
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
                    for (int slot = 0; slot < 24; ++slot) {
                        const uint32_t id = cmpRegId(slot);
                        const auto it = env.find(id);
                        const uint64_t irv =
                            it == env.end() ? 0ull : it->second;
                        if (irv != mo.regs[slot]) {
                            std::fprintf(stderr,
                                "    r%-3u ir=0x%016llx emu=0x%016llx\n",
                                id,
                                static_cast<unsigned long long>(irv),
                                static_cast<unsigned long long>(
                                    mo.regs[slot]));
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
    uint32_t seed = 0x1DEAF002;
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
            std::fprintf(stderr, "ir_difftest_x64: bad argument '%s'\n",
                         arg.c_str());
            return 2;
        }
    }
    if (!elfPath || cases <= 0) {
        std::fprintf(stderr,
            "usage: dc_ir_difftest_x64 <fixture.elf> [--cases N] "
            "[--seed S] [--func NAME]...\n");
        return 2;
    }

    auto imgR = dc::BinaryImage::load(elfPath);
    if (!imgR) {
        std::fprintf(stderr, "ir_difftest_x64: cannot load '%s': %s\n",
                     elfPath, imgR.error.c_str());
        return 2;
    }
    dc::BinaryImage& img = imgR.value;
    if (img.arch() != ArchId::X64) {
        std::fprintf(stderr, "ir_difftest_x64: X64 ELF required\n");
        return 2;
    }

    dc::ImageProgramView view(img);

    // Region specs shared by the IR FlatMem64 template and every
    // machine-side X64Emu (fresh emu per case — the stack push/pop
    // makes every supported function memory-touching).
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
            "ir_difftest_x64: warning: no memory template; every "
            "function needs the stack — all will be skipped\n");
    // rsp prime = stackTop - 8, matching X64Emu::reset (the sentinel
    // [rsp] = haltPc is planted per-case by primeEnv).
    const Addr sp = stackTop != 0 ? stackTop - 8 : 0;

    Stats st;
    std::mt19937 rng(seed);

    std::vector<const ElfSymbol*> fns = view.functions();

    // Phase 1: lift and fragment-scan EVERY symbol — even ones
    // filtered out by --func — because TailCall/IndirectJump/Call
    // continuation needs the callee's lifted blocks in the run table.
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
        bool grpFail = false;   // insn-boundary recovery failed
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

    // Memory need: EVERY supported function needs the stack (Call
    // pushes, Return pops) — memNeed is unconditionally true. Kept as
    // a field for the report shape.
    for (size_t i = 0; i < lifted.size(); ++i)
        if (supported[i]) lifted[i].memNeed = true;

    // Phase 3: build the run table over the supported set only,
    // recovering each function's per-instruction stmt boundaries
    // (InsnGroup tables) from the same bytes the emulator fetches.
    IrFuncTab tab;
    std::vector<int> tabIndex(lifted.size(), -1);
    for (size_t i = 0; i < lifted.size(); ++i) {
        if (!supported[i]) continue;
        if (memTemplOk) {
            std::vector<std::vector<InsnGroup>> gs;
            if (!buildInsnGroups(lifted[i].fn, memTempl, gs)) {
                lifted[i].grpFail = true;
                continue;
            }
            tab.groups.push_back(std::move(gs));
        } else {
            // No memory template: groups cannot be recovered; the
            // function is reported unsupported below anyway.
            tab.groups.emplace_back(lifted[i].fn.blocks.size());
        }
        tabIndex[i] = static_cast<int>(tab.fns.size());
        tab.fns.push_back(&lifted[i].fn);
        tab.blockAt.emplace_back();
        auto& bm = tab.blockAt.back();
        bm.reserve(lifted[i].fn.blocks.size() * 2);
        for (const auto& b : lifted[i].fn.blocks) bm[b.start] = b.id;
        tab.entryAt.emplace(lifted[i].fn.address, tabIndex[i]);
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
        if (lf.grpFail) {
            ++st.unsupported;
            std::printf("%-14s unsupported (insn boundary recovery "
                        "failed)\n", sym->name.c_str());
            continue;
        }
        if (!memTemplOk) {
            ++st.unsupported;
            std::printf("%-14s unsupported (no memory template)\n",
                        sym->name.c_str());
            continue;
        }
        if (tabIndex[i] < 0) {
            ++st.unsupported;
            std::printf("%-14s unsupported (not in run table)\n",
                        sym->name.c_str());
            continue;
        }
        ++st.supported;
        ++st.memFunctions;   // every supported fn touches the stack

        // Probe: does the function fail to halt on large arguments?
        // step() rc -2 (budgetOut) is the non-terminating signal —
        // mirrors the RV64 `!ok && !faulted && !syscall` predicate.
        // Runs on a fresh emu so stack writes cannot pollute anything.
        std::vector<uint64_t> probe(kNArgs, 0x7fffffffffffffffull);
        bool bounded = false;
        {
            dc::X64Emu probeEmu;
            if (mapEmuRegions(probeEmu, specs)) {
                const MachOut pr = runMachineX64(
                    probeEmu, sym->value, probe, 100000);
                bounded = pr.budgetOut;
            }
        }

        const int before = st.failures;
        runFunction(*sym, sp, bounded, cases, rng, specs, &memTempl, st,
                    tab, tabIndex[i]);
        std::printf("%-14s %s %d cases, %d new failures\n",
                    sym->name.c_str(), bounded ? "[bounded]" : "        ",
                    cases, st.failures - before);
    }

    std::printf(
        "ir_difftest_x64: %d functions (%d lift-fail, %d unsupported, "
        "%d supported, %d with memory), %d cases compared, %d skipped "
        "(unevaluable), %d skipped (foreign target), %d skipped (budget), "
        "%d both-fault, %d failures (seed 0x%x)\n",
        st.functions, st.liftFail, st.unsupported, st.supported,
        st.memFunctions, st.casesCompared, st.casesSkippedUneval,
        st.casesSkippedForeign, st.casesSkippedBudget, st.casesBothFault,
        st.failures, seed);
    return st.failures == 0 && st.liftFail == 0 ? 0 : 1;
}
