// Translation-validation pilot: lifted-IR vs machine-code differential.
//
// For every function symbol in an RV32 ELF fixture this tool:
//   1. lifts the function to IR with buildFunction() (raw per-instruction
//      lift — no decompiler passes run, so what is checked is exactly what
//      the lifter emits),
//   2. checks the IR stays inside a supported fragment (Assign stmts with
//      integer Imm/Reg/Bin/Un/Select/Load expressions plus the RV32F/D
//      subset — FP binops/unops/fma, FImm, fpSize-marked Load/Store;
//      non-atomic, unmasked Store stmts of width 1/2/4 (int) or fpSize
//      4/8 (FP); Jump/CondJump/Return/Fall terminators plus
//      IndirectJump (computed goto / jump table — the target is evaluated
//      like stepInsn's jalr, (expr) & ~1, and must land on a block start
//      of the current function or the entry of another supported
//      function) and TailCall (direct jump out of the function — the IR
//      walker continues in the callee's lifted blocks with the register
//      state carried over, exactly like the machine's pc flow; the
//      callee must itself be in the supported set), plus Call stmts
//      (jal/jalr rd=ra — args are evaluated into a0..a7/fa0.., the
//      callee runs on the SAME env/fenv/memory like the machine's shared
//      register file, ra is set to pc+insnLen, a continuation frame is
//      pushed, and the callee's Return pops back to the next stmt; a
//      nested return whose ra no longer equals the link is a foreign
//      target, and call depth is bounded at kMaxCallDepth) — no syscalls,
//      atomics, CSR, or masked stores),
//   3. interprets that IR directly on random/edge inputs with a tiny CFG
//      walker. Integer expressions are evaluated by dc::detail::evalConst
//      (the same canonical 32-bit constant evaluator the IR folds use);
//      Load leaves are resolved through a flat byte memory model first,
//      and Store stmts write through the same model. FP expressions are
//      evaluated by a parallel typed evaluator whose arithmetic goes
//      through the same dc::fp::* helpers stepInsn uses, with values
//      kept in Sim::fregs' NaN-boxed stored form so the post-run FP
//      register file diffs bit-for-bit against the machine side,
//   4. compares the result against the machine code on identical inputs —
//      full x0..x31 register file, not just a0. For memory-touching
//      functions the machine side runs through the same public
//      stepInsn() core over a FlatMem replicating Emulator's region
//      semantics, so post-run memory can be diffed byte-for-byte
//      against the IR side's memory.
//
// This catches LIFT bugs: wrong operand order, wrong BinOp selection,
// sign/zero-extension slips, branch-condition inversion, wrong register
// destination, masked-shift mistakes — anything where the IR no longer
// denotes the machine semantics. It does NOT validate the decompiler
// passes (simplify/CSE/emit) — those sit downstream of this check — and
// it cannot see functions outside the supported fragment (reported as
// coverage, not failures).
//
// Known honest gaps:
//   * Div/Rem by zero: evalConst refuses to fold x/0 (C has no defined
//     result), so cases whose evaluation hits a zero divisor are counted
//     "skipped", not compared — even though RISC-V defines the result.
//   * Functions needing > IR_BUDGET block visits or > EMU_BUDGET machine
//     steps on both sides are counted as consistent non-termination;
//     one-sided budget exhaustion is a failure.
//   * evalConst is the project's own evaluator; a bug shared between it
//     and the lifter would cancel out (unlikely — they are independent
//     implementations of the same spec).
//   * IndirectJump whose evaluated target is neither a block start of the
//     current function nor the entry of a supported function (mid-block
//     targets, foreign code, unsupported callees) cannot be followed by
//     the IR walker; those cases are counted "skipped (foreign target)",
//     not compared. TailCall targets and direct (Imm-callee) Call
//     targets are resolved statically: a function tail-calling or
//     direct-calling into a non-function address or an unsupported
//     function is rejected up front (greatest fixpoint over the lifted
//     set). Non-Imm Call callees (jalr ra, fn-pointer) are dynamic like
//     IndirectJump: resolved per case, unsupported targets skip.
//   * Call depth is bounded (kMaxCallDepth = 16 frames): deeper nesting —
//     recursion included — is counted "skipped (unevaluable)", since the
//     machine may still terminate where the model refuses to follow.
//   * Memory: each case runs both sides on a FRESH copy of the ELF's
//     initial memory image (Emulator::reset() does not restore memory,
//     so a shared instance would leak stores across cases). Loads and
//     stores see identical region maps because FlatMem is built from a
//     pristine Emulator's public region/readMem interface. Unmapped
//     accesses fault on both sides and are counted consistent; when the
//     lifter attributed the faulting node (Stmt/Terminator::insnAddr)
//     the machine's fault pc must equal it, otherwise it is a failure.
//     Post-run memory is diffed only when both sides returned cleanly;
//     faulted/budget cases skip the diff.
//
// Usage: dc_ir_difftest <fixture.elf> [--cases N] [--seed S] [--func NAME]...
// Exit: 0 = no divergence, 1 = divergence/lift failure, 2 = usage error.

#include "dc/arch.hpp"
#include "dc/cfg.hpp"
#include "dc/elf.hpp"
#include "dc/interp.hpp"
#include "dc/ir.hpp"
#include "dc/program_view.hpp"

#include <algorithm>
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

namespace dc {
namespace detail {
// Implemented in src/passes/detail_eval.cpp (libdc). Forward-declared so
// this test does not need the private passes_internal.hpp header.
bool evalConst(const ExprPtr& e,
               const std::unordered_map<uint32_t, uint32_t>& env,
               uint32_t& out, const ArchInfo& arch);
}  // namespace detail
}  // namespace dc

namespace {

using dc::Addr;
using dc::ArchInfo;
using dc::BasicBlock;
using dc::BinOp;
using dc::Emulator;
using dc::ElfFile;
using dc::ElfSymbol;
using dc::Expr;
using dc::ExprPtr;
using dc::Function;
using dc::Stmt;
using dc::StmtKind;
using dc::TermKind;
using dc::Terminator;
using dc::UnOp;
using Env = std::unordered_map<uint32_t, uint32_t>;

constexpr int kNArgs = 8;                 // a0..a7
// Budgets are in comparable units: one emulator step ~= one lifted
// machine instruction, and the IR walker charges ~one unit per lifted
// stmt/terminator evaluation, so the two caps cover the same work.
// Headroom covers functions whose single insn expands to several stmts.
constexpr uint64_t kEmuBudget = 4000000;  // machine steps per case
constexpr uint64_t kIrBudget = 4000000;   // IR work units per case
// Second-chance budget used only to resolve one-sided budget
// exhaustion (cheap cases never reach it).
constexpr uint64_t kEmuBudgetRetry = 16000000;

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
            // RV32F/D FP binops (arith, min/max, sign-inject, compares).
            return dc::isFpBinOp(op);
    }
}

bool unOpSupported(UnOp op) {
    switch (op) {
        case UnOp::Neg: case UnOp::LogNot: case UnOp::BitNot:
        case UnOp::Clz: case UnOp::Ctz: case UnOp::CPop: case UnOp::Rev8:
            return true;
        // RV32F/D FP unops (FCvtSH/HS/SB/BS/TO are AArch64 half/bf16
        // conversions — never emitted by the RV32 lifter, stay rejected).
        case UnOp::FSqrtS: case UnOp::FSqrtD:
        case UnOp::FClassS: case UnOp::FClassD:
        case UnOp::FMvXW: case UnOp::FMvWX:
        case UnOp::FCvtWS: case UnOp::FCvtWUS:
        case UnOp::FCvtWD: case UnOp::FCvtWUD:
        case UnOp::FCvtSW: case UnOp::FCvtSWU:
        case UnOp::FCvtDW: case UnOp::FCvtDWU:
        case UnOp::FCvtSD: case UnOp::FCvtDS:
            return true;
        // Zicsr: CSR reads (CsrRead) and the CSR-write address marker
        // (CsrAddr, Store addr only). Their operand is always an Imm
        // carrying the 12-bit CSR number — enforced in exprSupported.
        case UnOp::CsrRead: case UnOp::CsrAddr:
            return true;
        default:
            return false;  // NEON half/bf16 cvt unops
    }
}

bool exprSupported(const ExprPtr& e);

// Integer loads: width 1/2/4, no FP typing. FP loads (flw/fld): fpSize
// 4/8 with width == fpSize. The address operand is checked recursively
// (it is itself a supported expr — and may contain FP->int producers
// like fmv.x.w).
bool loadExprSupported(const Expr& e) {
    const bool intForm = e.fpSize == 0 &&
        (e.width == 1 || e.width == 2 || e.width == 4);
    const bool fpForm = (e.fpSize == 4 || e.fpSize == 8) &&
                        e.width == e.fpSize;
    return (intForm || fpForm) && exprSupported(e.lhs);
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
            // CsrRead is the only CSR unop the fragment admits; its
            // operand must be an Imm csr id outside the step-counter
            // read set (those read s.steps — machine step count the IR
            // cannot reproduce; the high halves read constant 0 and
            // stay supported).
            if (e->unOp == UnOp::CsrRead) {
                if (e->lhs && e->lhs->kind == Expr::Kind::Imm) {
                    const uint32_t id =
                        static_cast<uint32_t>(e->lhs->imm) & 0xfffu;
                    const bool stepCounter =
                        id == 0xc00 || id == 0xc01 || id == 0xc02 ||
                        id == 0xb00 || id == 0xb02;
                    return !stepCounter;
                }
                return false;
            }
            return unOpSupported(e->unOp) && exprSupported(e->lhs);
        case Expr::Kind::Select:
            return exprSupported(e->lhs) && exprSupported(e->rhs) &&
                   exprSupported(e->selElse);
        case Expr::Kind::Load:
            return loadExprSupported(*e);
        case Expr::Kind::FImm:
            // IEEE bit pattern; only single/double widths occur on RV32.
            return e->width == 4 || e->width == 8;
        case Expr::Kind::Fma:
            return (e->width == 4 || e->width == 8) && e->fmaOp <= 3 &&
                   exprSupported(e->lhs) && exprSupported(e->rhs) &&
                   exprSupported(e->selElse);
        default:
            return false;  // Ssa/Opaque/v2 kinds
    }
}

// True when the expr tree contains at least one Load node (used to flag
// memory-touching functions and to pick the evalConst fast path).
bool exprHasLoad(const ExprPtr& e, int depth = 0) {
    if (!e || depth > 64) return false;
    if (e->kind == Expr::Kind::Load) return true;
    return exprHasLoad(e->lhs, depth + 1) || exprHasLoad(e->rhs, depth + 1) ||
           exprHasLoad(e->selElse, depth + 1);
}

// True when the expr tree contains any FP construct (fp reg read, FImm,
// Fma, FP binop/unop, or fpSize-marked Load). Used to route evaluation
// through the typed FP-aware path; pure-int subtrees keep the evalConst
// fast path.
bool exprHasFp(const ExprPtr& e, int depth = 0) {
    if (!e || depth > 64) return false;
    switch (e->kind) {
        case Expr::Kind::FImm:
        case Expr::Kind::Fma:
            return true;
        case Expr::Kind::Reg:
            return dc::rv::isFpReg(e->reg);
        case Expr::Kind::Load:
            if (e->fpSize != 0) return true;
            break;
        case Expr::Kind::Bin:
            if (dc::isFpBinOp(e->binOp)) return true;
            break;
        case Expr::Kind::Un:
            if (dc::isFpUnOp(e->unOp)) return true;
            break;
        default:
            break;
    }
    return exprHasFp(e->lhs, depth + 1) || exprHasFp(e->rhs, depth + 1) ||
           exprHasFp(e->selElse, depth + 1);
}

// True when the expr tree contains a CsrRead node — resolveLoads must
// not take its no-Load early-out for such exprs.
bool exprHasCsr(const ExprPtr& e, int depth = 0) {
    if (!e || depth > 64) return false;
    if (e->kind == Expr::Kind::Un && e->unOp == UnOp::CsrRead) return true;
    return exprHasCsr(e->lhs, depth + 1) || exprHasCsr(e->rhs, depth + 1) ||
           exprHasCsr(e->selElse, depth + 1);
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
// `tailTargets`/`callTargets` (optional) collect TailCall and direct-Call
// target addresses so the driver can check them against the
// supported-function set; `hasIndirect`/`hasDynCall` (optional) report
// whether any IndirectJump terminator or non-Imm Call callee is present
// (dynamic edges resolved per-case at run time).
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
                // Zicsr CSR write: the address is Un(CsrAddr, Imm) —
                // the CSR file, not FlatMem. The value expr may embed
                // CsrRead nodes (csrrs/csrrc read-modify-write); the
                // machine reads before writing, and stmt order already
                // ran the rd-result assign, so evaluating here sees the
                // pre-write file on both sides.
                if (s.addr && s.addr->kind == Expr::Kind::Un &&
                    s.addr->unOp == UnOp::CsrAddr) {
                    if (s.atomic || s.mask || s.fpSize != 0 ||
                        s.width != 4 || !s.addr->lhs ||
                        s.addr->lhs->kind != Expr::Kind::Imm ||
                        !s.value || !exprSupported(s.value)) {
                        why = "stmt Store(CsrAddr) with unsupported form";
                        return why.c_str();
                    }
                    continue;  // CSR file is not FlatMem; no usesMemory
                }
                // RV32A .w atomic RMW marker: width 4, fpSize 0,
                // unmasked; lr.w carries a null operand. The IR walker
                // tracks the LR/SC reservation exactly like stepInsn.
                if (s.atomic) {
                    // lr.w has no rs2 operand; every other op does.
                    const bool badOperand =
                        (s.atomicOp == dc::AtomicOp::Lr)
                            ? (s.value != nullptr)
                            : (s.value == nullptr);
                    if (s.mask || s.fpSize != 0 || s.width != 4 ||
                        !s.addr || badOperand) {
                        why = "stmt Store(atomic) with unsupported form";
                        return why.c_str();
                    }
                    if (!exprSupported(s.addr) ||
                        (s.value && !exprSupported(s.value))) {
                        why = "stmt Store(atomic) with unsupported expr";
                        return why.c_str();
                    }
                    usesMemory = true;
                    continue;
                }
                if (s.mask) {
                    why = "stmt Store(masked)";
                    return why.c_str();
                }
                // Non-atomic, unmasked stores only. Integer form: width
                // 1/2/4, fpSize == 0. FP form (fsw/fsd): fpSize 4/8 with
                // width == fpSize; the value is an FP-typed expr.
                const bool intForm = s.fpSize == 0 &&
                    (s.width == 1 || s.width == 2 || s.width == 4);
                const bool fpForm = (s.fpSize == 4 || s.fpSize == 8) &&
                                    s.width == s.fpSize;
                if ((!intForm && !fpForm) || !s.addr || !s.value) {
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
                // jal/jalr rd=ra: callee expr + a0..a7 arg exprs; control
                // continues at the next stmt after the callee returns.
                // A direct jal lifts an Imm callee (statically checked
                // against the supported set by the driver fixpoint); a
                // jalr lifts a computed callee resolved per-case at run
                // time — like IndirectJump, an unsupported runtime target
                // skips the case (ForeignTarget) rather than failing.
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
                        callTargets->push_back(static_cast<Addr>(
                            static_cast<uint32_t>(s.callee->imm)));
                } else if (hasDynCall) {
                    *hasDynCall = true;
                }
                continue;
            }
            if (s.kind == StmtKind::Syscall) {
                // SYSTEM/exception markers. ecall(0)/ebreak(1) halt the
                // machine run (-3) -> IrOutcome::Syscall; wfi(5),
                // sfence.vma(6) and fence.i(7) are nops in stepInsn.
                // mret/sret/uret (2/3/4) EXECUTE privilege state (jump to
                // *epc CSRs, update mstatus) that the IR cannot model —
                // they stay unsupported.
                if (s.syscallNum == 0 || s.syscallNum == 1 ||
                    s.syscallNum == 5 || s.syscallNum == 6 ||
                    s.syscallNum == 7)
                    continue;
                why = "stmt Syscall";
                return why.c_str();
            }
            if (s.kind == StmtKind::Assign && s.value &&
                s.value->kind == Expr::Kind::Opaque) {
                // sc.w 0/1-result placeholder — the paired atomic Sc
                // store (next stmt) writes the real result; runIr
                // verifies the pairing and tracks pendingOpaque.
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
                // `goto *expr` (jalr with rd != ra). The target expression
                // is validated like any other; whether it actually lands
                // on a followable block/function is decided at run time
                // (dynamic target — see runIr). A conditional indirect
                // (`cond ? goto *expr : fallthrough`) additionally needs
                // a supported cond; isSwitch is a pass-recovered shape
                // that raw buildFunction never emits, so targetExpr is
                // always the authority here.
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
                // Direct jump out of the function (jal x0 to another
                // function). The target address is static; the driver
                // verifies it names a supported function entry.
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
// Flat memory model — test-side replica of dc::Emulator's MemAccess
// semantics (src/interp.cpp Emulator::read/write). Regions are captured
// from a pristine Emulator through its public region/readMem interface,
// so the region map and initial bytes are identical by construction.
// read/write copy Emulator's byte-wise little-endian rules exactly:
// size 1..4, no 2^32 wrap, every byte must land in a region, stores are
// permissive about writability (emulated stores ignore SHF_WRITE).
// ---------------------------------------------------------------------------

struct FlatMem : dc::MemAccess {
    struct Region {
        Addr base = 0;
        std::vector<uint8_t> bytes;
    };
    std::vector<Region> regions;

    static bool fromEmu(Emulator& emu, FlatMem& out) {
        out.regions.clear();
        uint64_t total = 0;
        for (size_t i = 0; i < emu.regionCount(); ++i) {
            Region r;
            r.base = emu.regionBase(i);
            const uint64_t sz = emu.regionSize(i);
            if (sz == 0 || sz > (64ull << 20) ||
                total + sz > (512ull << 20))
                return false;
            total += sz;
            r.bytes.resize(static_cast<size_t>(sz));
            for (uint64_t off = 0; off < sz;) {
                const uint32_t chunk =
                    static_cast<uint32_t>(std::min<uint64_t>(8, sz - off));
                uint64_t v = 0;
                if (!emu.readMem(static_cast<Addr>(r.base + off), chunk, v))
                    return false;
                std::memcpy(r.bytes.data() + off, &v, chunk);
                off += chunk;
            }
            out.regions.push_back(std::move(r));
        }
        return !out.regions.empty();
    }

    // Region containment mirrors Emulator::read/write: the bound is
    // computed in 64 bits so a region ending past 4 GiB behaves the same.
    static bool contains(const Region& r, Addr a) {
        return static_cast<uint64_t>(a) >= r.base &&
               static_cast<uint64_t>(a) <
                   static_cast<uint64_t>(r.base) + r.bytes.size();
    }

    bool read(Addr addr, uint32_t size, uint32_t& out) override {
        out = 0;
        if (size == 0 || size > 4) return false;
        if (static_cast<uint64_t>(addr) + size > 0x100000000ull) return false;
        for (uint32_t i = 0; i < size; ++i) {
            const Addr a = addr + i;
            bool found = false;
            for (const auto& r : regions) {
                if (contains(r, a)) {
                    out |= static_cast<uint32_t>(r.bytes[a - r.base])
                           << (8 * i);
                    found = true;
                    break;
                }
            }
            if (!found) return false;
        }
        return true;
    }

    bool write(Addr addr, uint32_t size, uint32_t val) override {
        if (size == 0 || size > 4) return false;
        if (static_cast<uint64_t>(addr) + size > 0x100000000ull) return false;
        // Validate the whole byte range before committing any of it,
        // matching Emulator::write.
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
                    r.bytes[a - r.base] = static_cast<uint8_t>(val >> (8 * i));
                    break;
                }
            }
        }
        return true;
    }
};

bool memoriesEqual(const FlatMem& a, const FlatMem& b) {
    if (a.regions.size() != b.regions.size()) return false;
    for (size_t i = 0; i < a.regions.size(); ++i) {
        if (a.regions[i].base != b.regions[i].base ||
            a.regions[i].bytes != b.regions[i].bytes)
            return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Zicsr CSR file for the in-flight runIr — a test-side replica of
// Sim::csr plus the csrRead/csrWrite rules from src/interp.cpp
// (sstatus <-> mstatus masked view, counter CSRs). The step-counter
// CSRs that read s.steps are rejected at scan time; their writes are
// ignored exactly like the machine. Single-threaded harness: runIr
// resets the file at entry.
// ---------------------------------------------------------------------------

// Mirror of interp.cpp's kSstatusMask (sstatus-visible mstatus fields).
constexpr uint32_t kSstatusMaskI =
    (1u << 1) | (1u << 5) | (1u << 8) |      // SIE, SPIE, SPP
    (3u << 13) | (3u << 15) |                // FS, XS
    (1u << 18) | (1u << 19);                 // SUM, MXR

struct CsrFile {
    uint32_t v[4096] = {};
};
CsrFile g_csr;

// csrRead minus the step-counter reads (scan-rejected; reaching one
// here is an IR bug — callers treat the result as Uneval upstream).
uint32_t csrReadVal(uint32_t id) {
    if (id == 0x100) return g_csr.v[0x300] & kSstatusMaskI;
    if (id == 0xc80 || id == 0xc81 || id == 0xc82 ||
        id == 0xb80 || id == 0xb82)
        return 0;
    return g_csr.v[id];
}

void csrWriteVal(uint32_t id, uint32_t v) {
    if (id == 0x100) {
        g_csr.v[0x300] =
            (g_csr.v[0x300] & ~kSstatusMaskI) | (v & kSstatusMaskI);
        return;
    }
    if ((id >= 0xc00 && id <= 0xc02) || (id >= 0xc80 && id <= 0xc82) ||
        id == 0xb00 || id == 0xb02 || id == 0xb80 || id == 0xb82)
        return;
    g_csr.v[id] = v;
}

// ---------------------------------------------------------------------------
// IR interpreter (supported fragment only)
// ---------------------------------------------------------------------------

enum class IrOutcome {
    Returned, Budget, Unevaluable, NavError, Fault, ForeignTarget,
    Syscall   // stopped at ecall/ebreak (-3 on the machine side)
};

struct IrResult {
    IrOutcome outcome = IrOutcome::Unevaluable;
    uint32_t a0 = 0;
    // insnAddr of the stmt/terminator whose evaluation faulted (0 when
    // not attributable). Compared against the machine's fault pc.
    Addr faultAddr = 0;
};

// ---------------------------------------------------------------------------
// Memory-aware expression evaluation.
//
// evalMem resolves Load leaves through a MemAccess and then defers ALL
// arithmetic to dc::detail::evalConst, so binop/div-by-zero/extension
// semantics stay identical to the pure path by construction. Loads are
// resolved lazily: a Select evaluates its condition first and resolves
// only the taken arm, matching evalConst's short-circuit.
// ---------------------------------------------------------------------------

enum class EvalR { Ok, Uneval, Fault };

constexpr int kEvalDepth = 64;

// Returns an expr with every Load replaced by Imm(loaded value), or the
// input unchanged when it contains no Load. `st` reports Uneval (bad
// expr/div-fold later) or Fault (memory access failed).
ExprPtr resolveLoads(const ExprPtr& e, const Env& env, dc::MemAccess* mem,
                     const ArchInfo& arch, EvalR& st, int depth = 0) {
    if (st != EvalR::Ok) return nullptr;
    if (!e || depth > kEvalDepth) {
        st = EvalR::Uneval;
        return nullptr;
    }
    if (!exprHasLoad(e) && !exprHasCsr(e)) return e;
    switch (e->kind) {
        case Expr::Kind::Load: {
            // Integer loads only — the fragment scan already rejected
            // fpSize != 0 and widths outside {1,2,4}; re-check anyway so
            // an IR bug surfaces as a skip/fault, not a wrong value.
            if (!mem || e->fpSize != 0 ||
                (e->width != 1 && e->width != 2 && e->width != 4)) {
                st = EvalR::Uneval;
                return nullptr;
            }
            ExprPtr a = resolveLoads(e->lhs, env, mem, arch, st, depth + 1);
            if (st != EvalR::Ok) return nullptr;
            uint32_t addr = 0;
            if (!dc::detail::evalConst(a, env, addr, arch)) {
                st = EvalR::Uneval;
                return nullptr;
            }
            uint32_t v = 0;
            if (!mem->read(addr, e->width, v)) {
                st = EvalR::Fault;
                return nullptr;
            }
            // Mirror stepInsn's extension rule: signExt widths < 4
            // sign-extend from the loaded width; everything else is the
            // raw little-endian composition (already zero-extended).
            if (e->signExt && e->width < 4 &&
                (v & (1u << (e->width * 8 - 1))))
                v |= ~0u << (e->width * 8);
            return Expr::makeImm(v);
        }
        case Expr::Kind::Bin: {
            ExprPtr l = resolveLoads(e->lhs, env, mem, arch, st, depth + 1);
            if (st != EvalR::Ok) return nullptr;
            ExprPtr r = resolveLoads(e->rhs, env, mem, arch, st, depth + 1);
            if (st != EvalR::Ok) return nullptr;
            if (!l || !r) {
                st = EvalR::Uneval;
                return nullptr;
            }
            return Expr::makeBin(e->binOp, l, r);
        }
        case Expr::Kind::Un: {
            ExprPtr l = resolveLoads(e->lhs, env, mem, arch, st, depth + 1);
            if (st != EvalR::Ok) return nullptr;
            if (!l) {
                st = EvalR::Uneval;
                return nullptr;
            }
            if (e->unOp == UnOp::CsrRead) {
                // Zicsr read — resolve against the run's CSR file.
                // The operand is an Imm id (scan-checked); step-counter
                // reads never reach here.
                if (l->kind != Expr::Kind::Imm) {
                    st = EvalR::Uneval;
                    return nullptr;
                }
                const uint32_t id =
                    static_cast<uint32_t>(l->imm) & 0xfffu;
                if (id == 0xc00 || id == 0xc01 || id == 0xc02 ||
                    id == 0xb00 || id == 0xb02) {
                    st = EvalR::Uneval;   // s.steps — not reproducible
                    return nullptr;
                }
                return Expr::makeImm(csrReadVal(id));
            }
            return Expr::makeUn(e->unOp, l);
        }
        case Expr::Kind::Select: {
            ExprPtr c = resolveLoads(e->lhs, env, mem, arch, st, depth + 1);
            if (st != EvalR::Ok) return nullptr;
            uint32_t cv = 0;
            if (!dc::detail::evalConst(c, env, cv, arch)) {
                st = EvalR::Uneval;
                return nullptr;
            }
            // Only the taken arm is resolved — a Load in the dead arm
            // must not fault or consume memory like the machine would.
            return resolveLoads(cv != 0 ? e->rhs : e->selElse, env, mem,
                                arch, st, depth + 1);
        }
        default:
            st = EvalR::Uneval;
            return nullptr;
    }
}

// Evaluates `e` under `env`, resolving Loads through `mem` (may be
// nullptr only when the expr contains no Load). Ok -> `out` set;
// Uneval -> same cases evalConst refuses (div-by-zero etc.);
// Fault -> a memory access failed.
EvalR evalMem(const ExprPtr& e, const Env& env, dc::MemAccess* mem,
              uint32_t& out, const ArchInfo& arch) {
    if (!e) return EvalR::Uneval;
    EvalR st = EvalR::Ok;
    ExprPtr r = resolveLoads(e, env, mem, arch, st);
    if (st != EvalR::Ok) return st;
    if (!dc::detail::evalConst(r ? r : e, env, out, arch))
        return EvalR::Uneval;
    return EvalR::Ok;
}

// ---------------------------------------------------------------------------
// FP evaluation (RV32F/D fragment).
//
// FP values are raw IEEE bit patterns kept in "stored" form — exactly what
// Sim::fregs holds: single-precision results are NaN-boxed (upper 32 bits
// all 1s, FLEN=64 boxing), doubles use all 64 bits. Every consumer decodes
// through dc::fp::bitsToDouble, which masks by precision, matching
// stepInsn passing the full fregs[] entry to the same helpers — so NaN
// canonicalization and rounding agree by construction. The post-run FP
// register file therefore diffs bit-for-bit against the machine side.
// ---------------------------------------------------------------------------

struct FpSlot {
    uint64_t bits = 0;    // stored representation (NaN-boxed for width 4)
    uint32_t width = 0;   // producing precision (4/8); 0 = raw passthrough
};
using FpEnv = std::unordered_map<uint32_t, FpSlot>;

// FLEN=64 NaN boxing: 32-bit values get all-ones upper halves.
uint64_t boxFp(uint64_t bits, uint32_t w) {
    return w == 4 ? (bits | 0xFFFFFFFF00000000ull) : bits;
}

// A value produced by the typed evaluator: either a 32-bit integer
// (isFp == false, bits zero-extended) or an FP value in stored form
// (isFp == true, width = producing precision or 0 for a passthrough reg).
struct WideVal {
    bool isFp = false;
    uint32_t width = 0;
    uint64_t bits = 0;
};

// FP binop result. Compares (FEq/FLt/FLe S/D) produce int 0/1; arith,
// min/max and sign-inject ops produce a boxed FP value. Mirrors
// stepInsn's OP-FP cases and evalFpBin: NaN results canonicalize via
// dc::fp helpers.
bool fpBinWide(BinOp op, uint64_t a, uint64_t b, WideVal& out) {
    const uint32_t w = dc::fpBinWidth(op);
    if (w != 4 && w != 8) return false;
    const double x = dc::fp::bitsToDouble(static_cast<int64_t>(a), w);
    const double y = dc::fp::bitsToDouble(static_cast<int64_t>(b), w);
    if (dc::isFpCompare(op)) {
        const bool nan = std::isnan(x) || std::isnan(y);
        uint32_t r = 0;
        if (!nan) {
            if (op == BinOp::FEqS || op == BinOp::FEqD) r = x == y ? 1u : 0u;
            else if (op == BinOp::FLtS || op == BinOp::FLtD)
                r = x < y ? 1u : 0u;
            else
                r = x <= y ? 1u : 0u;
        }
        out = WideVal{};
        out.bits = r;
        return true;
    }
    double r = 0.0;
    switch (op) {
        case BinOp::FAddS: case BinOp::FAddD:
        case BinOp::FSubS: case BinOp::FSubD:
        case BinOp::FMulS: case BinOp::FMulD:
        case BinOp::FDivS: case BinOp::FDivD:
            if (w == 4) {
                const float fx = static_cast<float>(x);
                const float fy = static_cast<float>(y);
                const float fr = (op == BinOp::FAddS) ? fx + fy
                    : (op == BinOp::FSubS) ? fx - fy
                    : (op == BinOp::FMulS) ? fx * fy : fx / fy;
                r = fr;
            } else {
                r = (op == BinOp::FAddD) ? x + y
                    : (op == BinOp::FSubD) ? x - y
                    : (op == BinOp::FMulD) ? x * y : x / y;
            }
            break;
        case BinOp::FMinS: case BinOp::FMinD:
        case BinOp::FMaxS: case BinOp::FMaxD: {
            const bool isMax = (op == BinOp::FMaxS || op == BinOp::FMaxD);
            out.isFp = true;
            out.width = w;
            out.bits = boxFp(static_cast<uint64_t>(dc::fp::minMaxBits(
                                 x, y, isMax, w)), w);
            return true;
        }
        case BinOp::FSGnjS: case BinOp::FSGnjD:
        case BinOp::FSGnjnS: case BinOp::FSGnjnD:
        case BinOp::FSGnjxS: case BinOp::FSGnjxD: {
            // Sign injection on raw bits — mirror stepInsn case 5.
            const uint64_t mask = w == 4 ? 0xffffffffull : ~0ull;
            const uint64_t signMask = w == 4 ? 0x80000000ull
                                             : 0x8000000000000000ull;
            const uint64_t ab = a & mask, bb = b & mask;
            const bool bSign = (bb & signMask) != 0;
            uint64_t o = ab & ~signMask;
            const bool inv = (op == BinOp::FSGnjnS || op == BinOp::FSGnjnD);
            const bool xord = (op == BinOp::FSGnjxS || op == BinOp::FSGnjxD);
            if ((!inv && !xord && bSign) || (inv && !bSign) ||
                (xord && (((ab & signMask) != 0) != bSign)))
                o |= signMask;
            out.isFp = true;
            out.width = w;
            out.bits = boxFp(o, w);
            return true;
        }
        default:
            return false;
    }
    const uint64_t raw = std::isnan(r)
        ? static_cast<uint64_t>(dc::fp::canonicalNan(w))
        : static_cast<uint64_t>(dc::fp::doubleToBits(r, w));
    out.isFp = true;
    out.width = w;
    out.bits = boxFp(raw, w);
    return true;
}

// FP unop result. Operand/result typing follows stepInsn's OP-FP cases:
// sqrt/class/fmv.x.w/fcvt.* consume FP values; fmv.w.x/fcvt.s.w*/d.w*
// consume integers; fcvt.w*/wu* produce integers. Returns false on a
// type mismatch (an IR bug surfaces as a skip, not a wrong value).
bool fpUnWide(UnOp op, const WideVal& v, WideVal& out) {
    switch (op) {
        case UnOp::FSqrtS: case UnOp::FSqrtD: {
            if (!v.isFp) return false;
            const uint32_t w = op == UnOp::FSqrtS ? 4 : 8;
            out.isFp = true;
            out.width = w;
            out.bits = boxFp(static_cast<uint64_t>(dc::fp::sqrtBits(
                                 static_cast<int64_t>(v.bits), w)), w);
            return true;
        }
        case UnOp::FClassS: case UnOp::FClassD: {
            if (!v.isFp) return false;
            const uint32_t w = op == UnOp::FClassS ? 4 : 8;
            out = WideVal{};
            out.bits = static_cast<uint64_t>(dc::fp::classBits(
                static_cast<int64_t>(v.bits), w));
            return true;
        }
        case UnOp::FMvXW:
            if (!v.isFp) return false;
            out = WideVal{};
            out.bits = v.bits & 0xffffffffull;
            return true;
        case UnOp::FMvWX:
            if (v.isFp) return false;
            out.isFp = true;
            out.width = 4;
            out.bits = boxFp(v.bits, 4);
            return true;
        case UnOp::FCvtWS: case UnOp::FCvtWUS:
        case UnOp::FCvtWD: case UnOp::FCvtWUD: {
            if (!v.isFp) return false;
            const uint32_t w =
                (op == UnOp::FCvtWS || op == UnOp::FCvtWUS) ? 4 : 8;
            const bool uns =
                (op == UnOp::FCvtWUS || op == UnOp::FCvtWUD);
            out = WideVal{};
            out.bits = static_cast<uint32_t>(dc::fp::cvtToInt(
                dc::fp::bitsToDouble(static_cast<int64_t>(v.bits), w),
                uns));
            return true;
        }
        case UnOp::FCvtSW: case UnOp::FCvtSWU:
        case UnOp::FCvtDW: case UnOp::FCvtDWU: {
            if (v.isFp) return false;
            const uint32_t w =
                (op == UnOp::FCvtSW || op == UnOp::FCvtSWU) ? 4 : 8;
            const bool uns =
                (op == UnOp::FCvtSWU || op == UnOp::FCvtDWU);
            const double d = uns
                ? static_cast<double>(static_cast<uint32_t>(v.bits))
                : static_cast<double>(static_cast<int32_t>(v.bits));
            out.isFp = true;
            out.width = w;
            out.bits = boxFp(static_cast<uint64_t>(
                                 dc::fp::doubleToBits(d, w)), w);
            return true;
        }
        case UnOp::FCvtSD: case UnOp::FCvtDS: {
            if (!v.isFp) return false;
            const uint32_t srcW = op == UnOp::FCvtSD ? 8 : 4;
            const uint32_t dstW = op == UnOp::FCvtSD ? 4 : 8;
            const double d = dc::fp::bitsToDouble(
                static_cast<int64_t>(v.bits), srcW);
            const uint64_t raw = std::isnan(d)
                ? static_cast<uint64_t>(dc::fp::canonicalNan(dstW))
                : static_cast<uint64_t>(dc::fp::doubleToBits(d, dstW));
            out.isFp = true;
            out.width = dstW;
            out.bits = boxFp(raw, dstW);
            return true;
        }
        default:
            return false;
    }
}

// Typed expression evaluation. Pure-int subtrees (no FP anywhere) defer
// to evalMem so integer semantics — including div-by-zero refusal and
// load sign extension — stay identical by construction. FP-containing
// exprs recurse; integer Bin/Un nodes inside them are rebuilt on Imm
// leaves and re-evaluated through evalConst, preserving the same op
// table. Select keeps evalConst's lazy-arm rule.
EvalR evalWide(const ExprPtr& e, const Env& env, FpEnv& fenv,
               dc::MemAccess* mem, WideVal& out, const ArchInfo& arch) {
    if (!e) return EvalR::Uneval;
    if (!exprHasFp(e)) {
        uint32_t v = 0;
        const EvalR r = evalMem(e, env, mem, v, arch);
        if (r != EvalR::Ok) return r;
        out = WideVal{};
        out.bits = v;
        return EvalR::Ok;
    }
    switch (e->kind) {
        case Expr::Kind::Reg: {
            // Only FP regs can appear here — a bare int Reg has no FP.
            if (!dc::rv::isFpReg(e->reg)) return EvalR::Uneval;
            const auto it = fenv.find(e->reg);
            out.isFp = true;
            if (it != fenv.end()) {
                out.width = it->second.width;
                out.bits = it->second.bits;
            }
            return EvalR::Ok;
        }
        case Expr::Kind::FImm: {
            if (e->width != 4 && e->width != 8) return EvalR::Uneval;
            out.isFp = true;
            out.width = e->width;
            out.bits = boxFp(static_cast<uint64_t>(e->imm), e->width);
            return EvalR::Ok;
        }
        case Expr::Kind::Load: {
            WideVal a;
            const EvalR ra = evalWide(e->lhs, env, fenv, mem, a, arch);
            if (ra != EvalR::Ok) return ra;
            if (a.isFp) return EvalR::Uneval;  // address must be integer
            const uint32_t addr = static_cast<uint32_t>(a.bits);
            if (e->fpSize == 0) {
                // Integer load inside an FP-typed expr: same rules as
                // resolveLoads (width 1/2/4, signExt below 4 bytes).
                if (!mem ||
                    (e->width != 1 && e->width != 2 && e->width != 4))
                    return EvalR::Uneval;
                uint32_t v = 0;
                if (!mem->read(addr, e->width, v)) return EvalR::Fault;
                if (e->signExt && e->width < 4 &&
                    (v & (1u << (e->width * 8 - 1))))
                    v |= ~0u << (e->width * 8);
                out = WideVal{};
                out.bits = v;
                return EvalR::Ok;
            }
            // FP load: flw (fpSize 4) / fld (fpSize 8), width == fpSize.
            if (!mem || e->width != e->fpSize ||
                (e->fpSize != 4 && e->fpSize != 8))
                return EvalR::Uneval;
            if (e->fpSize == 4) {
                uint32_t v = 0;
                if (!mem->read(addr, 4, v)) return EvalR::Fault;
                out.isFp = true;
                out.width = 4;
                out.bits = boxFp(v, 4);
                return EvalR::Ok;
            }
            // fld: two 32-bit reads, mirroring stepInsn's read64.
            if (addr > 0xFFFFFFF8u) return EvalR::Fault;
            uint32_t lo = 0, hi = 0;
            if (!mem->read(addr, 4, lo) || !mem->read(addr + 4, 4, hi))
                return EvalR::Fault;
            out.isFp = true;
            out.width = 8;
            out.bits = static_cast<uint64_t>(lo) |
                       (static_cast<uint64_t>(hi) << 32);
            return EvalR::Ok;
        }
        case Expr::Kind::Bin: {
            WideVal a, b;
            EvalR r = evalWide(e->lhs, env, fenv, mem, a, arch);
            if (r != EvalR::Ok) return r;
            r = evalWide(e->rhs, env, fenv, mem, b, arch);
            if (r != EvalR::Ok) return r;
            if (dc::isFpBinOp(e->binOp)) {
                if (!a.isFp || !b.isFp) return EvalR::Uneval;
                if (!fpBinWide(e->binOp, a.bits, b.bits, out))
                    return EvalR::Uneval;
                return EvalR::Ok;
            }
            if (a.isFp || b.isFp) return EvalR::Uneval;
            ExprPtr re = Expr::makeBin(e->binOp,
                Expr::makeImm(static_cast<int64_t>(a.bits)),
                Expr::makeImm(static_cast<int64_t>(b.bits)));
            uint32_t v = 0;
            if (!dc::detail::evalConst(re, env, v, arch))
                return EvalR::Uneval;
            out = WideVal{};
            out.bits = v;
            return EvalR::Ok;
        }
        case Expr::Kind::Un: {
            WideVal a;
            const EvalR r = evalWide(e->lhs, env, fenv, mem, a, arch);
            if (r != EvalR::Ok) return r;
            if (dc::isFpUnOp(e->unOp)) {
                if (!fpUnWide(e->unOp, a, out)) return EvalR::Uneval;
                return EvalR::Ok;
            }
            if (a.isFp) return EvalR::Uneval;
            ExprPtr re = Expr::makeUn(e->unOp,
                Expr::makeImm(static_cast<int64_t>(a.bits)));
            uint32_t v = 0;
            if (!dc::detail::evalConst(re, env, v, arch))
                return EvalR::Uneval;
            out = WideVal{};
            out.bits = v;
            return EvalR::Ok;
        }
        case Expr::Kind::Select: {
            WideVal c;
            const EvalR r = evalWide(e->lhs, env, fenv, mem, c, arch);
            if (r != EvalR::Ok) return r;
            if (c.isFp) return EvalR::Uneval;
            // Only the taken arm is evaluated — same short-circuit rule.
            return evalWide(c.bits != 0 ? e->rhs : e->selElse,
                            env, fenv, mem, out, arch);
        }
        case Expr::Kind::Fma: {
            if (e->width != 4 && e->width != 8) return EvalR::Uneval;
            WideVal a, b, c;
            EvalR r = evalWide(e->lhs, env, fenv, mem, a, arch);
            if (r != EvalR::Ok) return r;
            r = evalWide(e->rhs, env, fenv, mem, b, arch);
            if (r != EvalR::Ok) return r;
            r = evalWide(e->selElse, env, fenv, mem, c, arch);
            if (r != EvalR::Ok) return r;
            if (!a.isFp || !b.isFp || !c.isFp) return EvalR::Uneval;
            const uint64_t raw = static_cast<uint64_t>(dc::fp::fmaBits(
                e->fmaOp, e->width, static_cast<int64_t>(a.bits),
                static_cast<int64_t>(b.bits), static_cast<int64_t>(c.bits)));
            out.isFp = true;
            out.width = e->width;
            out.bits = boxFp(raw, e->width);
            return EvalR::Ok;
        }
        default:
            return EvalR::Uneval;
    }
}

// Table of IR-runnable functions (the supported set after the driver's
// fixpoint). `entryAt` maps a function's entry address to its index;
// `blockAt[i]` maps block-start addresses to block ids inside fns[i].
// TailCall and followable IndirectJump targets continue execution in the
// callee's lifted blocks with env/fenv/memory carried over unchanged —
// the same register state the machine's pc-flow would see. Call stmts
// push a continuation frame and interpret the callee's blocks on the
// SAME env/fenv/memory (the machine has one register file and one
// address space); on the callee's Return the frame pops and the caller
// resumes at the stmt after the Call.
struct IrFuncTab {
    std::vector<const Function*> fns;
    std::vector<std::unordered_map<Addr, int>> blockAt;
    std::unordered_map<Addr, int> entryAt;  // function entry addr -> index
};

// Call-stack bound for nested Call stmts. Recursive/mutually-recursive
// callees exceed it and the case is counted unevaluable — the machine
// side may still terminate (or fault on stack exhaustion), so this is
// an honest "cannot model" skip, not a budget claim.
constexpr size_t kMaxCallDepth = 16;

// Resumption point for a Call stmt: the caller frame's function, block,
// next stmt index, and the link value written to ra (the machine's
// pc + insnLen). env/fenv/memory are deliberately NOT saved — they are
// shared with the callee exactly like the machine's register file.
struct CallFrame {
    int fn = -1;
    int block = -1;
    size_t stmt = 0;
    Addr retAddr = 0;
};

IrResult runIr(const IrFuncTab& tab, int fi,
               Env& env, FpEnv& fenv, uint64_t budget,
               const ArchInfo& arch, dc::MemAccess* mem) {
    IrResult r;
    std::vector<CallFrame> frames;
    int curFn = fi;
    const Function* fn = tab.fns[curFn];
    const std::unordered_map<Addr, int>* blockAt = &tab.blockAt[curFn];
    int cur = fn->entry;
    size_t si = 0;  // next stmt index inside the current block
    uint64_t steps = 0;
    // Fresh CSR file + LR/SC reservation per case — mirrors
    // Emulator::reset()/dc::Sim{} (both zero csr[] and set
    // reservationAddr = kNoReservation).
    g_csr = CsrFile{};
    uint64_t reservation = ~0ull;   // Sim::kNoReservation
    int pendingOpaque = -1;         // sc.w result register (or -1)
    // Interval-intersection reservation invalidation — same test
    // stepInsn applies after every plain/FP store and every AMO write.
    const auto clearResOnWrite = [&](uint32_t addr, uint32_t size) {
        if (reservation != ~0ull &&
            static_cast<uint64_t>(addr) < reservation + 4 &&
            static_cast<uint64_t>(addr) + size > reservation)
            reservation = ~0ull;
    };
    // Records which lifted node faulted so the driver can compare the
    // fault point against the machine's fault pc.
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
        // instruction itself produced run. jalr rd, imm(rs1) lifts to
        // `rd = pc + len` + `goto *(rs1 + imm)`; when rd == rs1 the link
        // write would clobber the target base if evaluation waited for
        // the stmt list to finish (stepInsn/Rv64Emu read operands before
        // writes). Stmts are concatenated per instruction in pc order, so
        // the terminator's own stmts are exactly those sharing
        // term.insnAddr; evaluating lazily at the first of them sees all
        // earlier instructions' writes but none of this one's.
        const bool indJump = term.kind == TermKind::IndirectJump;
        const Addr indInsn = indJump ? term.insnAddr : 0;
        bool indDone = false;
        WideVal indTarget;
        bool switchedFn = false;  // Call stmt transferred to a callee
        for (; si < b.stmts.size(); ++si) {
            const Stmt& s = b.stmts[si];
            if (indJump && !indDone && indInsn != 0 &&
                s.insnAddr == indInsn) {
                const EvalR et = evalWide(term.targetExpr, env, fenv, mem,
                                          indTarget, arch);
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
                // Zicsr CSR write — the addr is Un(CsrAddr, Imm).
                // stepInsn order: old = csrRead(csr) [already consumed
                // by the earlier rd-assign stmt], then csrWrite(csr,
                // written). The written expr may embed CsrRead nodes —
                // resolved against g_csr pre-write, matching the
                // machine's read-modify-write.
                if (s.addr && s.addr->kind == Expr::Kind::Un &&
                    s.addr->unOp == UnOp::CsrAddr) {
                    WideVal cv;
                    const EvalR cr =
                        evalWide(s.value, env, fenv, mem, cv, arch);
                    if (cr == EvalR::Fault) return faultAt(s.insnAddr);
                    if (cr == EvalR::Uneval || cv.isFp) {
                        r.outcome = IrOutcome::Unevaluable;
                        return r;
                    }
                    const uint32_t id =
                        static_cast<uint32_t>(s.addr->lhs->imm) & 0xfffu;
                    csrWriteVal(id, static_cast<uint32_t>(cv.bits));
                    continue;  // CSR file is not FlatMem
                }
                if (s.atomic) {
                    // RV32A .w atomic — mirror stepInsn case 0x2f.
                    // NO alignment check: FlatMem/MemAccess are
                    // byte-granular and stepInsn does not test addr&3.
                    WideVal av;
                    const EvalR ra =
                        evalWide(s.addr, env, fenv, mem, av, arch);
                    if (ra == EvalR::Fault) return faultAt(s.insnAddr);
                    if (ra == EvalR::Uneval || av.isFp) {
                        r.outcome = IrOutcome::Unevaluable;
                        return r;
                    }
                    const uint32_t addr =
                        static_cast<uint32_t>(av.bits);
                    uint32_t operand = 0;
                    if (s.value) {
                        WideVal ov;
                        const EvalR ro =
                            evalWide(s.value, env, fenv, mem, ov, arch);
                        if (ro == EvalR::Fault)
                            return faultAt(s.insnAddr);
                        if (ro == EvalR::Uneval || ov.isFp) {
                            r.outcome = IrOutcome::Unevaluable;
                            return r;
                        }
                        operand = static_cast<uint32_t>(ov.bits);
                    }
                    switch (s.atomicOp) {
                        case dc::AtomicOp::Lr: {
                            // lr.w: rd was already set by the sibling
                            // Assign(Load); here record the reservation.
                            uint32_t probe = 0;
                            if (!mem->read(addr, 4, probe))
                                return faultAt(s.insnAddr);
                            reservation = addr;
                            break;
                        }
                        case dc::AtomicOp::Sc: {
                            // sc.w: always clears the reservation;
                            // writes only on an exact-address match —
                            // a failing sc.w performs no memory access
                            // at all. The paired Opaque assign receives
                            // 0 on success / 1 on failure.
                            const bool had = reservation == addr;
                            reservation = ~0ull;
                            if (had &&
                                !mem->write(addr, 4, operand))
                                return faultAt(s.insnAddr);
                            if (pendingOpaque >= 0) {
                                if (pendingOpaque != 0)
                                    env[pendingOpaque] = had ? 0u : 1u;
                                pendingOpaque = -1;
                            }
                            break;
                        }
                        default: {
                            // AMOs: read old, compute nw, write, then
                            // invalidate any intersecting reservation.
                            // rd already holds `old` via the sibling
                            // Assign(Load) — identical value.
                            uint32_t old = 0;
                            if (!mem->read(addr, 4, old))
                                return faultAt(s.insnAddr);
                            const int32_t so =
                                static_cast<int32_t>(old);
                            const int32_t sb =
                                static_cast<int32_t>(operand);
                            uint32_t nw = 0;
                            switch (s.atomicOp) {
                                case dc::AtomicOp::Add:
                                    nw = old + operand; break;
                                case dc::AtomicOp::Swap:
                                    nw = operand; break;
                                case dc::AtomicOp::Xor:
                                    nw = old ^ operand; break;
                                case dc::AtomicOp::And:
                                    nw = old & operand; break;
                                case dc::AtomicOp::Or:
                                    nw = old | operand; break;
                                case dc::AtomicOp::Min:
                                    nw = so < sb ? old : operand; break;
                                case dc::AtomicOp::Max:
                                    nw = so < sb ? operand : old; break;
                                case dc::AtomicOp::MinU:
                                    nw = old < operand ? old : operand;
                                    break;
                                case dc::AtomicOp::MaxU:
                                    nw = old < operand ? operand : old;
                                    break;
                                default:
                                    r.outcome = IrOutcome::Unevaluable;
                                    return r;
                            }
                            if (!mem->write(addr, 4, nw))
                                return faultAt(s.insnAddr);
                            clearResOnWrite(addr, 4);
                            break;
                        }
                    }
                    continue;  // atomic stores define no register here
                }
                // Non-atomic, unmasked stores only. Integer form:
                // fpSize == 0 width in {1,2,4}, FP form fpSize 4/8 with
                // width == fpSize; addr/value supported.
                WideVal a;
                const EvalR ra = evalWide(s.addr, env, fenv, mem, a, arch);
                if (ra == EvalR::Fault) return faultAt(s.insnAddr);
                if (ra == EvalR::Uneval || a.isFp) {
                    r.outcome = IrOutcome::Unevaluable;
                    return r;
                }
                const uint32_t addr = static_cast<uint32_t>(a.bits);
                WideVal v;
                const EvalR rv = evalWide(s.value, env, fenv, mem, v, arch);
                if (rv == EvalR::Fault) return faultAt(s.insnAddr);
                if (rv == EvalR::Uneval) {
                    r.outcome = IrOutcome::Unevaluable;
                    return r;
                }
                if (s.fpSize == 0) {
                    if (v.isFp) {
                        r.outcome = IrOutcome::Unevaluable;
                        return r;
                    }
                    if (!mem->write(addr, s.width,
                                    static_cast<uint32_t>(v.bits)))
                        return faultAt(s.insnAddr);
                    clearResOnWrite(addr, s.width);
                } else if (s.fpSize == 4) {
                    // fsw: low 32 bits of the stored FP pattern.
                    if (!v.isFp) {
                        r.outcome = IrOutcome::Unevaluable;
                        return r;
                    }
                    if (!mem->write(addr, 4,
                                    static_cast<uint32_t>(v.bits)))
                        return faultAt(s.insnAddr);
                    clearResOnWrite(addr, 4);
                } else {
                    // fsd: full 64 bits, mirroring stepInsn's write64 —
                    // probe both halves readable before committing either.
                    if (!v.isFp) {
                        r.outcome = IrOutcome::Unevaluable;
                        return r;
                    }
                    if (addr > 0xFFFFFFF8u)
                        return faultAt(s.insnAddr);
                    uint32_t probe = 0;
                    if (!mem->read(addr, 4, probe) ||
                        !mem->read(addr + 4, 4, probe))
                        return faultAt(s.insnAddr);
                    if (!mem->write(addr, 4,
                                    static_cast<uint32_t>(v.bits)) ||
                        !mem->write(addr + 4, 4,
                                    static_cast<uint32_t>(v.bits >> 32)))
                        return faultAt(s.insnAddr);
                    clearResOnWrite(addr, 8);
                }
                continue;  // stores define no register
            }
            if (s.kind == StmtKind::Call) {
                // jal/jalr rd=ra lifted as a mid-block stmt: evaluate the
                // args into the ABI arg regs, resolve the callee to a
                // supported entry, write ra = pc + insnLen, push the
                // caller frame, and interpret the callee on the shared
                // env/fenv/memory. A conditional call (SLEIGH CCALL)
                // skips everything when cond == 0.
                if (s.cond) {
                    WideVal cv;
                    const EvalR ec =
                        evalWide(s.cond, env, fenv, mem, cv, arch);
                    if (ec == EvalR::Fault) return faultAt(s.insnAddr);
                    if (ec == EvalR::Uneval || cv.isFp) {
                        r.outcome = IrOutcome::Unevaluable;
                        return r;
                    }
                    if (cv.bits == 0) continue;
                }
                if (s.args.size() > 8) {
                    r.outcome = IrOutcome::Unevaluable;
                    return r;
                }
                for (size_t ai = 0; ai < s.args.size(); ++ai) {
                    WideVal av;
                    const EvalR ea =
                        evalWide(s.args[ai], env, fenv, mem, av, arch);
                    if (ea == EvalR::Fault) return faultAt(s.insnAddr);
                    if (ea == EvalR::Uneval) {
                        r.outcome = IrOutcome::Unevaluable;
                        return r;
                    }
                    if (av.isFp) {
                        if (ai >= 8) {
                            r.outcome = IrOutcome::Unevaluable;
                            return r;
                        }
                        fenv[dc::rv::fpArgRegAt(static_cast<uint32_t>(ai))] =
                            FpSlot{av.bits, av.width};
                    } else {
                        env[dc::rv::A0 + ai] =
                            static_cast<uint32_t>(av.bits);
                    }
                }
                WideVal tv;
                const EvalR et =
                    evalWide(s.callee, env, fenv, mem, tv, arch);
                if (et == EvalR::Fault) return faultAt(s.insnAddr);
                if (et == EvalR::Uneval || tv.isFp) {
                    r.outcome = IrOutcome::Unevaluable;
                    return r;
                }
                // jalr's machine semantics mask the computed target to
                // ~1 (same rule as IndirectJump); a direct jal Imm is
                // already aligned.
                const Addr tgt = static_cast<uint32_t>(tv.bits) & ~1u;
                const auto cit = tab.entryAt.find(tgt);
                if (cit == tab.entryAt.end()) {
                    // Statically-known Imm callee missing from the table
                    // is an IR/table inconsistency; a computed callee
                    // landing outside the supported set is a per-case
                    // skip, exactly like a foreign IndirectJump target.
                    r.outcome = s.callee->kind == Expr::Kind::Imm
                                    ? IrOutcome::NavError
                                    : IrOutcome::ForeignTarget;
                    return r;
                }
                // Link value = pc + insn length. RVC forms (c.jal,
                // c.jalr) are 2 bytes; decode the length from the
                // instruction halfword through the same memory the case
                // runs on. insnAddr == 0 or an unreadable fetch means the
                // return address cannot be modeled honestly.
                uint32_t hw = 0;
                if (s.insnAddr == 0 || !mem ||
                    !mem->read(s.insnAddr, 2, hw)) {
                    r.outcome = IrOutcome::Unevaluable;
                    return r;
                }
                const Addr retAddr =
                    s.insnAddr + ((hw & 3u) == 3u ? 4u : 2u);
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
            if (s.kind == StmtKind::Syscall) {
                // Scan admitted only ecall(0)/ebreak(1) — both halt the
                // machine run (-3) — and the nop markers wfi(5),
                // sfence.vma(6), fence.i(7). mret/sret/uret were
                // rejected (the machine executes privilege state the IR
                // cannot model).
                if (s.syscallNum == 0 || s.syscallNum == 1) {
                    const auto it = env.find(dc::rv::A0);
                    r.a0 = it == env.end() ? 0u : it->second;
                    r.outcome = IrOutcome::Syscall;
                    return r;
                }
                continue;  // nop markers
            }
            if (s.value->kind == Expr::Kind::Opaque) {
                // sc.w result placeholder: the paired atomic Sc store
                // (the next stmt — verified here) writes the real 0/1
                // into this register, mirroring stepInsn's R[rd] write.
                const bool paired =
                    si + 1 < b.stmts.size() &&
                    b.stmts[si + 1].kind == StmtKind::Store &&
                    b.stmts[si + 1].atomic &&
                    b.stmts[si + 1].atomicOp == dc::AtomicOp::Sc;
                if (!paired) {
                    r.outcome = IrOutcome::Unevaluable;
                    return r;
                }
                pendingOpaque = static_cast<int>(s.dst);
                continue;
            }
            WideVal v;
            const EvalR er = evalWide(s.value, env, fenv, mem, v, arch);
            if (er == EvalR::Fault) return faultAt(s.insnAddr);
            if (er == EvalR::Uneval) {
                r.outcome = IrOutcome::Unevaluable;
                return r;
            }
            if (v.isFp) {
                // FP value must land in an FP register (f0..f31 ids).
                if (!dc::rv::isFpReg(s.dst)) {
                    r.outcome = IrOutcome::Unevaluable;
                    return r;
                }
                fenv[s.dst] = FpSlot{v.bits, v.width};
            } else {
                if (dc::rv::isFpReg(s.dst)) {
                    r.outcome = IrOutcome::Unevaluable;
                    return r;
                }
                env[s.dst] = static_cast<uint32_t>(v.bits);
            }
        }
        if (switchedFn) continue;  // Call stmt: now executing the callee
        si = 0;  // every terminator edge enters a new block at stmt 0
        if (steps++ > budget) {
            r.outcome = IrOutcome::Budget;
            return r;
        }
        if (indJump && !indDone) {
            // No stmt carried the terminator's insnAddr (e.g. jalr x0 —
            // `jr`/`jalr x0` writes no link register), or insnAddr was 0:
            // evaluate the target against the post-stmt state, which is
            // identical to the pre-insn state here.
            const EvalR et = evalWide(term.targetExpr, env, fenv, mem,
                                      indTarget, arch);
            if (et == EvalR::Fault) return faultAt(term.insnAddr);
            if (et == EvalR::Uneval) {
                r.outcome = IrOutcome::Unevaluable;
                return r;
            }
        }
        switch (term.kind) {
            case TermKind::Return: {
                // Materialize a folded return value into the ABI result
                // register — env/fenv are shared with the caller, so a0
                // /fa0 land exactly where the machine leaves them. An FP
                // return at the outermost frame stays unsupported (the
                // top-level result channel is a0 only).
                if (term.retVal) {
                    WideVal rv;
                    const EvalR er =
                        evalWide(term.retVal, env, fenv, mem, rv, arch);
                    if (er == EvalR::Fault) return faultAt(term.insnAddr);
                    if (er == EvalR::Uneval) {
                        r.outcome = IrOutcome::Unevaluable;
                        return r;
                    }
                    if (rv.isFp) {
                        if (frames.empty()) {
                            r.outcome = IrOutcome::Unevaluable;
                            return r;
                        }
                        fenv[dc::rv::FA0] = FpSlot{rv.bits, rv.width};
                    } else {
                        env[dc::rv::A0] = static_cast<uint32_t>(rv.bits);
                    }
                }
                if (frames.empty()) {
                    const auto it = env.find(dc::rv::A0);
                    r.a0 = it == env.end() ? 0u : it->second;
                    r.outcome = IrOutcome::Returned;
                    return r;
                }
                // Nested return: the machine's `ret` jumps to ra & ~1.
                // It must equal the link the Call wrote — a callee that
                // clobbered ra without restoring sends control somewhere
                // the IR cannot follow (honest skip, like a foreign
                // indirect target).
                const CallFrame fr = frames.back();
                frames.pop_back();
                const auto rit = env.find(dc::rv::RA);
                const uint32_t ra = rit == env.end() ? 0u : rit->second;
                if ((ra & ~1u) != fr.retAddr) {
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
                WideVal cv;
                const EvalR er =
                    evalWide(term.cond, env, fenv, mem, cv, arch);
                if (er == EvalR::Fault) return faultAt(term.insnAddr);
                if (er == EvalR::Uneval || cv.isFp) {
                    r.outcome = IrOutcome::Unevaluable;
                    return r;
                }
                const uint32_t c = static_cast<uint32_t>(cv.bits);
                const Addr tgt = c != 0 ? term.target : term.fallthrough;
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
                // boundary (see the stmt loop). stepInsn computes jalr's
                // next pc as (rs1 + imm) & ~1 — the lifter's targetExpr is
                // the unmasked rs1 + imm, so apply the architectural
                // bit-0 clear here. A conditional indirect takes the
                // computed edge only when cond holds, else falls through.
                Addr tgtAddr = term.fallthrough;
                bool useTarget = !term.cond;
                if (term.cond) {
                    WideVal cv;
                    const EvalR er =
                        evalWide(term.cond, env, fenv, mem, cv, arch);
                    if (er == EvalR::Fault) return faultAt(term.insnAddr);
                    if (er == EvalR::Uneval || cv.isFp) {
                        r.outcome = IrOutcome::Unevaluable;
                        return r;
                    }
                    useTarget = cv.bits != 0;
                }
                if (useTarget) {
                    if (indTarget.isFp) {
                        r.outcome = IrOutcome::Unevaluable;
                        return r;
                    }
                    tgtAddr = static_cast<uint32_t>(indTarget.bits) & ~1u;
                }
                const auto it = blockAt->find(tgtAddr);
                if (it != blockAt->end()) {
                    cur = it->second;
                    break;
                }
                // Out of this function: followable only when it is the
                // entry of another supported function (an indirect tail
                // call — the machine would execute that code with the
                // same register state). Anything else is outside the
                // fragment for this case.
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
                // fixpoint guarantees t.target names a supported entry;
                // missing here is an IR/table inconsistency -> NavError.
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

// Prime env exactly like Emulator::reset(): all GPRs zero, sp = stack
// top, ra = kEmuHalt, args in a0..a7.
void primeEnv(Env& env, const std::vector<uint32_t>& args, uint32_t sp) {
    env.clear();
    for (uint32_t i = 0; i < 32; ++i) env[i] = 0;
    env[dc::rv::RA] = static_cast<uint32_t>(dc::kEmuHalt);
    env[dc::rv::SP] = sp;
    for (size_t i = 0; i < args.size() && i < 8; ++i)
        env[dc::rv::A0 + i] = args[i];
}

// ---------------------------------------------------------------------------
// Machine side for memory-touching functions.
//
// Runs the original machine code through the public dc::stepInsn()
// interpreter core over a FlatMem — the same Sim/MemAccess contract
// Emulator::run() uses, minus the Emulator wrapper (which adds only
// tracing/watchpoint bookkeeping, not semantics). Priming replicates
// Emulator::reset() exactly: zeroed reg/fp/csr files, sp = stack top,
// ra = kEmuHalt, args in a0..a7, pc = entry. Result flags mirror
// Emulator::Result.
// ---------------------------------------------------------------------------

struct MachOut {
    bool ok = false;        // reached kEmuHalt
    bool faulted = false;   // bad memory/encoding
    bool syscall = false;   // stopped at ecall/ebreak
    bool budgetOut = false; // none of the above -> step budget exhausted
    uint32_t a0 = 0;
    Addr pc = 0;
    uint64_t steps = 0;
    const uint32_t* regs = nullptr;    // x0..x31 post-run
    const uint64_t* fregs = nullptr;   // f0..f31 raw bits post-run
};

MachOut runMachineFlat(Addr entry, const std::vector<uint32_t>& args,
                       uint64_t budget, FlatMem& mem, uint32_t sp,
                       dc::Sim& sim) {
    sim = dc::Sim{};
    sim.regs[dc::rv::SP] = sp;
    sim.regs[dc::rv::RA] = static_cast<uint32_t>(dc::kEmuHalt);
    for (size_t i = 0; i < args.size() && i < 8; ++i)
        sim.regs[dc::rv::A0 + i] = args[i];
    sim.pc = entry;

    MachOut r;
    for (;;) {
        const int rc = dc::stepInsn(sim, mem, budget, nullptr);
        if (rc == 0) continue;
        r.ok = rc == 1;
        r.faulted = rc == -1;
        r.syscall = rc == -3;
        r.budgetOut = !r.ok && !r.faulted && !r.syscall;
        r.a0 = sim.regs[dc::rv::A0];
        r.pc = sim.pc;
        r.steps = sim.steps;
        r.regs = sim.regs;
        r.fregs = sim.fregs;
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

std::string hexArgs(const std::vector<uint32_t>& a) {
    char buf[256];
    int n = 0;
    for (size_t i = 0; i < a.size() && n < 200; ++i)
        n += std::snprintf(buf + n, sizeof(buf) - n, "%s0x%x", i ? "," : "",
                           a[i]);
    return buf;
}

int runFunction(const ElfSymbol& sym, Emulator& emu,
                uint32_t sp, bool bounded, int cases, std::mt19937& rng,
                const ArchInfo& arch, Stats& st, const FlatMem* memTempl,
                bool usesMemory, const IrFuncTab& tab, int fi) {

    Env env;
    env.reserve(64);
    const int32_t edges[] = {0, 1, -1, 2, -2, INT32_MIN, INT32_MAX,
                             0x7fffffff, static_cast<int32_t>(0x80000000u),
                             4095, -4096, 0x12345678, -0x12345678, 100, -100};
    constexpr int nEdges =
        static_cast<int>(sizeof(edges) / sizeof(edges[0]));
    // Bounded-domain edges: same idea as tests/difftest.cpp but without
    // the 5000/INT32_MAX entries — on O(n^2) loop functions those can
    // never finish inside the step budgets, so they only burn retry
    // time before being counted as consistent non-termination anyway.
    const int32_t boundedEdges[] = {INT32_MIN, -1, 0, 1, 2, 100, 5, 6, 7, 8};
    constexpr int nBoundedEdges =
        static_cast<int>(sizeof(boundedEdges) / sizeof(boundedEdges[0]));

    int funcFail = 0;
    for (int i = 0; i < cases; ++i) {
        std::vector<uint32_t> args(kNArgs);
        if (bounded) {
            args[0] = i < nBoundedEdges
                          ? static_cast<uint32_t>(boundedEdges[i])
                          : static_cast<uint32_t>(
                                // [-256, 768]: keeps O(n^2) loop functions
                                // (nestloop) inside the step budgets so
                                // cases are compared, not budget-skipped.
                                static_cast<int32_t>(rng() % 1025) - 256);
            for (int j = 1; j < kNArgs; ++j) args[j] = rng();
        } else if (i < nEdges * nEdges) {
            args[0] = static_cast<uint32_t>(edges[i / nEdges]);
            args[1] = static_cast<uint32_t>(edges[i % nEdges]);
            args[2] = static_cast<uint32_t>(
                edges[(i / nEdges + i % nEdges) % nEdges]);
            for (int j = 3; j < kNArgs; ++j)
                args[j] = static_cast<uint32_t>(edges[(i + j) % nEdges]);
        } else {
            for (int j = 0; j < kNArgs; ++j) args[j] = rng();
        }

        if (std::getenv("IRDIFF_TRACE"))
            std::fprintf(stderr, "  case %d a0=0x%x\n", i, args[0]);

        // IR side first. Memory-touching functions evaluate against a
        // fresh FlatMem copy; pure functions never touch `mem` (the
        // shared Emulator is passed only to satisfy the interface).
        primeEnv(env, args, sp);
        FlatMem irMem, machMem;
        dc::Sim flatSim;
        FpEnv fenv;  // fresh per case: machine fregs reset each run
        FlatMem* irMemPtr = nullptr;
        FlatMem* machMemPtr = nullptr;
        IrResult ir;
        MachOut mo;
        if (usesMemory) {
            irMem = *memTempl;
            machMem = *memTempl;
            ir = runIr(tab, fi, env, fenv, kIrBudget, arch, &irMem);
            mo = runMachineFlat(sym.value, args, kEmuBudget, machMem, sp,
                                flatSim);
            irMemPtr = &irMem;
            machMemPtr = &machMem;
        } else {
            ir = runIr(tab, fi, env, fenv, kIrBudget, arch, &emu);
            const Emulator::Result er = emu.run(sym.value, args, kEmuBudget);
            mo.ok = er.ok;
            mo.faulted = er.faulted;
            mo.syscall = er.syscall;
            mo.budgetOut = !mo.ok && !mo.faulted && !mo.syscall;
            mo.a0 = er.a0;
            mo.pc = er.pc;
            mo.steps = er.steps;
            mo.regs = emu.sim().regs;
            mo.fregs = emu.sim().fregs;
        }

        if (ir.outcome == IrOutcome::Unevaluable) {
            ++st.casesSkippedUneval;
            continue;
        }

        // One-sided budget exhaustion is ambiguous (the two budgets are
        // calibrated, not identical): give the machine side a larger
        // budget before judging. IR-returned/faulted + machine-still-
        // running after the retry means the machine genuinely does not
        // terminate where the IR does — a real divergence. IR-budget +
        // machine-halted-on-retry is a budget-calibration artifact (IR
        // charges slightly differently per insn), counted as a skip, not
        // a failure. The flat path re-runs on a fresh memory copy so the
        // retry sees the same initial image as the first attempt.
        if (mo.budgetOut &&
            (ir.outcome == IrOutcome::Returned ||
             ir.outcome == IrOutcome::Budget ||
             ir.outcome == IrOutcome::Fault ||
             ir.outcome == IrOutcome::Syscall)) {
            if (usesMemory) {
                machMem = *memTempl;
                mo = runMachineFlat(sym.value, args, kEmuBudgetRetry,
                                    machMem, sp, flatSim);
            } else {
                const Emulator::Result er =
                    emu.run(sym.value, args, kEmuBudgetRetry);
                mo.ok = er.ok;
                mo.faulted = er.faulted;
                mo.syscall = er.syscall;
                mo.budgetOut = !mo.ok && !mo.faulted && !mo.syscall;
                mo.a0 = er.a0;
                mo.pc = er.pc;
                mo.steps = er.steps;
                mo.regs = emu.sim().regs;
                mo.fregs = emu.sim().fregs;
            }
        }
        const bool emuHalted2 = mo.ok;
        const bool emuFault2 = mo.faulted;
        const bool emuSyscall2 = mo.syscall;
        const bool emuBudgetOut2 = mo.budgetOut;

        bool bad = false;
        const char* why = nullptr;
        if (ir.outcome == IrOutcome::Returned) {
            if (emuHalted2) {
                // Full register-file comparison: every architectural
                // write the lifter models must land in the same register.
                for (uint32_t r = 0; r < 32 && !bad; ++r) {
                    const auto it = env.find(r);
                    const uint32_t irv = it == env.end() ? 0u : it->second;
                    if (irv != mo.regs[r]) {
                        bad = true;
                        why = "register mismatch";
                    }
                }
                if (!bad && ir.a0 != mo.a0) {
                    bad = true;
                    why = "a0 mismatch";
                }
                // FP register-file comparison: fenv holds the stored
                // (NaN-boxed) patterns, identical in form to Sim::fregs.
                // Untouched FP regs read as 0 on both sides.
                if (!bad && mo.fregs) {
                    for (uint32_t i = 0; i < 32 && !bad; ++i) {
                        const auto it = fenv.find(dc::rv::F0 + i);
                        const uint64_t irv =
                            it == fenv.end() ? 0ull : it->second.bits;
                        if (irv != mo.fregs[i]) {
                            bad = true;
                            why = "fp register mismatch";
                        }
                    }
                }
                // Memory diff: catches store bugs that no later load in
                // this run would observe (dead stores, wrong addresses).
                if (!bad && irMemPtr && machMemPtr &&
                    !memoriesEqual(*irMemPtr, *machMemPtr)) {
                    bad = true;
                    why = "memory mismatch";
                }
            } else if (emuBudgetOut2) {
                bad = true;
                why = "IR returned but emulator exhausted budget";
            } else {
                bad = true;
                why = emuFault2 ? "IR returned but emulator faulted"
                                : "IR returned but emulator hit syscall";
            }
        } else if (ir.outcome == IrOutcome::Budget) {
            if (emuHalted2) {
                // The emulator finished where the IR walker did not:
                // with calibrated budgets this means the IR run needed
                // more work units than the machine needed steps — a
                // budget artifact, not a semantic divergence. Skipped.
                ++st.casesSkippedBudget;
                continue;
            } else if (!emuBudgetOut2) {
                bad = true;
                why = "IR exhausted budget but emulator stopped";
            } else {
                ++st.casesSkippedBudget;  // both sides non-terminating
                continue;
            }
        } else if (ir.outcome == IrOutcome::Fault) {
            if (emuHalted2) {
                bad = true;
                why = "IR faulted but emulator returned";
            } else if (emuFault2) {
                // Both sides trapped. When the lifter attributed the
                // faulting node (insnAddr), require the machine's fault
                // pc to be that same instruction — a mismatch means the
                // two sides diverged before/at the fault. insnAddr==0
                // (unattributed) falls back to the weak both-fault count.
                if (ir.faultAddr != 0 && mo.pc != ir.faultAddr) {
                    bad = true;
                    why = "fault pc mismatch";
                } else {
                    ++st.casesBothFault;
                }
            } else if (emuBudgetOut2) {
                bad = true;
                why = "IR faulted but emulator exhausted budget";
            } else {
                bad = true;
                why = "IR faulted but emulator hit syscall";
            }
        } else if (ir.outcome == IrOutcome::Syscall) {
            // Both sides stopped at ecall/ebreak: the register file,
            // fregs, a0 and memory at the stop must all agree — same
            // comparison as a clean return.
            if (emuSyscall2) {
                for (uint32_t r = 0; r < 32 && !bad; ++r) {
                    const auto it = env.find(r);
                    const uint32_t irv = it == env.end() ? 0u : it->second;
                    if (irv != mo.regs[r]) {
                        bad = true;
                        why = "register mismatch";
                    }
                }
                if (!bad && ir.a0 != mo.a0) {
                    bad = true;
                    why = "a0 mismatch";
                }
                if (!bad && mo.fregs) {
                    for (uint32_t i = 0; i < 32 && !bad; ++i) {
                        const auto it = fenv.find(dc::rv::F0 + i);
                        const uint64_t irv =
                            it == fenv.end() ? 0ull : it->second.bits;
                        if (irv != mo.fregs[i]) {
                            bad = true;
                            why = "fp register mismatch";
                        }
                    }
                }
                if (!bad && irMemPtr && machMemPtr &&
                    !memoriesEqual(*irMemPtr, *machMemPtr)) {
                    bad = true;
                    why = "memory mismatch";
                }
            } else {
                bad = true;
                why = emuHalted2 ? "IR syscall-stop but emulator returned"
                     : emuFault2 ? "IR syscall-stop but emulator faulted"
                     : emuBudgetOut2
                         ? "IR syscall-stop but emulator exhausted budget"
                         : "IR syscall-stop but emulator unsupported";
            }
        } else if (ir.outcome == IrOutcome::ForeignTarget) {
            // Indirect jump left the function onto code the IR cannot
            // follow (mid-block, foreign, or unsupported callee). The
            // machine ran it; there is nothing honest to compare — skip.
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
                    "  emu: ok=%d fault=%d sys=%d a0=0x%x steps=%llu pc=0x%x\n"
                    "  ir : outcome=%d a0=0x%x\n",
                    sym.name.c_str(), hexArgs(args).c_str(), why,
                    emuHalted2 ? 1 : 0, emuFault2 ? 1 : 0,
                    emuSyscall2 ? 1 : 0, mo.a0,
                    static_cast<unsigned long long>(mo.steps),
                    static_cast<unsigned>(mo.pc),
                    static_cast<int>(ir.outcome), ir.a0);
                if (ir.outcome == IrOutcome::Returned && mo.regs) {
                    if (std::getenv("IRDIFF_TRACE"))
                        std::fprintf(stderr, "    got sim\n");
                    for (uint32_t r = 0; r < 32; ++r) {
                        if (std::getenv("IRDIFF_TRACE"))
                            std::fprintf(stderr, "    reg %u\n", r);
                        const auto it = env.find(r);
                        const uint32_t irv = it == env.end() ? 0u : it->second;
                        const uint32_t srv = mo.regs[r];
                        if (std::getenv("IRDIFF_TRACE") && r == 0)
                            std::fprintf(stderr, "    r0 ir=0x%x srv=0x%x\n",
                                         irv, srv);
                        if (irv != srv) {
                            std::fprintf(stderr,
                                "    x%-2u ir=0x%08x emu=0x%08x\n", r,
                                irv, srv);
                        }
                    }
                    if (mo.fregs) {
                        for (uint32_t i = 0; i < 32; ++i) {
                            const auto it = fenv.find(dc::rv::F0 + i);
                            const uint64_t irv =
                                it == fenv.end() ? 0ull : it->second.bits;
                            if (irv != mo.fregs[i]) {
                                std::fprintf(stderr,
                                    "    f%-2u ir=0x%016llx emu=0x%016llx\n",
                                    i,
                                    static_cast<unsigned long long>(irv),
                                    static_cast<unsigned long long>(
                                        mo.fregs[i]));
                            }
                        }
                    }
                }
                if (std::getenv("IRDIFF_TRACE"))
                    std::fprintf(stderr, "  report done\n");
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
            std::fprintf(stderr, "ir_difftest: bad argument '%s'\n",
                         arg.c_str());
            return 2;
        }
    }
    if (!elfPath || cases <= 0) {
        std::fprintf(stderr,
            "usage: dc_ir_difftest <fixture.elf> [--cases N] [--seed S] "
            "[--func NAME]...\n");
        return 2;
    }

    auto elfR = ElfFile::load(elfPath);
    if (!elfR) {
        std::fprintf(stderr, "ir_difftest: cannot load '%s': %s\n", elfPath,
                     elfR.error.c_str());
        return 2;
    }
    ElfFile& elf = elfR.value;
    if (elf.arch() != dc::ArchId::RV32) {
        std::fprintf(stderr, "ir_difftest: RV32 ELF required\n");
        return 2;
    }

    auto emuR = Emulator::create(elf);
    if (!emuR) {
        std::fprintf(stderr, "ir_difftest: emulator create failed: %s\n",
                     emuR.error.c_str());
        return 2;
    }
    Emulator& emu = emuR.value;
    // The private stack is the last mapped region; sp = top - 16 mirrors
    // Emulator::reset (STACK_BASE + STACK_SIZE - 16).
    uint32_t sp = 0;
    if (emu.regionCount() > 0) {
        const size_t last = emu.regionCount() - 1;
        sp = static_cast<uint32_t>(emu.regionBase(last) +
                                   emu.regionSize(last) - 16);
    }

    // Pristine memory template for the load/store fragment, captured
    // BEFORE any emu.run(): Emulator::reset() does not restore memory,
    // so probes and cases leave stored bytes behind on the shared
    // instance. Built through a second Emulator::create so the region
    // map and initial bytes are exactly what a fresh run would see.
    FlatMem memTempl;
    bool memTemplOk = false;
    {
        auto pristineR = Emulator::create(elf);
        if (pristineR) memTemplOk = FlatMem::fromEmu(pristineR.value, memTempl);
    }
    if (!memTemplOk)
        std::fprintf(stderr,
            "ir_difftest: warning: no memory template; load/store "
            "functions will be skipped\n");

    const ArchInfo& arch = dc::rv32Arch();
    Stats st;
    std::mt19937 rng(seed);

    std::vector<const ElfSymbol*> fns = elf.functions();

    // Stripped fixtures carry no STT_FUNC symbols: fall back to the
    // project's own function discovery (entry traversal + linear sweep —
    // the same path src/cli/pipeline.cpp buildContext uses), so stripped
    // ELFs get real coverage instead of a 0-function SKIP. Discovered
    // ElfSymbols are owned by `discovered` and `fns` points into it, so
    // the vector must not be resized after the pointers are taken.
    std::vector<ElfSymbol> discovered;
    if (fns.empty()) {
        if (auto disc = dc::discoverFunctions(elf); disc) {
            discovered = std::move(disc.value);
            for (const auto& sym : discovered) {
                // Let functionAt resolve discovered callees too (call
                // arity, callee types) — same as the pipeline does.
                elf.addDiscoveredSymbol(sym);
                fns.push_back(&sym);
            }
            std::fprintf(stderr,
                         "ir_difftest: no function symbols; function "
                         "discovery found %zu\n", discovered.size());
        } else {
            std::fprintf(stderr, "ir_difftest: function discovery failed: "
                                 "%s\n", disc.error.c_str());
        }
    }

    // Phase 1: lift and fragment-scan EVERY symbol — even ones filtered
    // out by --func — because TailCall/IndirectJump continuation needs
    // the callee's lifted blocks in the run table.
    struct LiftedFn {
        const ElfSymbol* sym = nullptr;
        Function fn;
        bool liftOk = false;
        bool scanOk = false;
        bool ownMem = false;    // this function's own fragment touches mem
        bool hasInd = false;    // contains an IndirectJump terminator
        bool hasDynCall = false;// contains a non-Imm Call callee
        std::vector<Addr> tailTargets;
        std::vector<Addr> callTargets;  // Imm Call callees (direct jal)
        std::string why;        // scan rejection reason (when !scanOk)
        std::string liftErr;    // buildFunction error (when !liftOk)
        Addr badTail = 0;       // first TailCall target that failed the
                                // supported-set fixpoint (0 = none)
        Addr badCall = 0;       // first Call target that failed it
        bool memNeed = false;   // ownMem or reachable-via-tail/call/ind
    };
    std::vector<LiftedFn> lifted;
    lifted.reserve(fns.size());
    // First lifted function per entry address (symbol-table order wins).
    std::unordered_map<Addr, int> liftIndex;
    for (const ElfSymbol* sym : fns) {
        LiftedFn lf;
        lf.sym = sym;
        auto fr = dc::buildFunction(elf, *sym);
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

    // Phase 2: supported-set fixpoint (greatest fixpoint: seed every
    // fragment-clean function as supported and remove violators until
    // stable). A function stays supported only while every TailCall and
    // direct (Imm-callee) Call target resolves to the entry of another
    // supported function — chains like deepustash -> midustash ->
    // ustash collapse when any link has an unsupported edge. Self and
    // mutual recursion satisfy the fixpoint (their targets ARE
    // supported); the run-time call-depth bound in runIr handles them
    // honestly. IndirectJump and non-Imm Call targets are dynamic and
    // need no static check — they resolve per case at run time.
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

    // Memory need: a function needs the FlatMem path when its own
    // fragment touches memory, when it can tail-call or direct-call into
    // one that does (transitive), or when it has an IndirectJump or a
    // dynamic Call callee — the runtime target could be the entry of ANY
    // supported function, so if any supported function touches memory
    // the dynamic-edge function must too. (Targets landing elsewhere are
    // skipped per-case as ForeignTarget.)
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
            std::fprintf(stderr, "LIFT-FAIL %s @0x%x: %s\n",
                         sym->name.c_str(), static_cast<unsigned>(sym->value),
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
                              "stmt Call to unsupported target 0x%x",
                              static_cast<unsigned>(lf.badCall));
            else
                std::snprintf(buf, sizeof(buf),
                              "term TailCall to unsupported target 0x%x",
                              static_cast<unsigned>(lf.badTail));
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

        // Probe: does the function fail to halt on large arguments? If so
        // restrict a0 to the bounded domain like tests/difftest.cpp does.
        std::vector<uint32_t> probe(kNArgs, 0x7fffffffu);
        bool bounded = false;
        {
            Emulator::Result pr = emu.run(sym->value, probe, 100000);
            bounded = !pr.ok && !pr.faulted && !pr.syscall;
        }

        const int before = st.failures;
        runFunction(*sym, emu, sp, bounded, cases, rng, arch, st,
                    memTemplOk ? &memTempl : nullptr, lf.memNeed, tab,
                    tabIndex[i]);
        std::printf("%-14s %s %d cases, %d new failures\n",
                    sym->name.c_str(), bounded ? "[bounded]" : "        ",
                    cases, st.failures - before);
    }

    std::printf(
        "ir_difftest: %d functions (%d lift-fail, %d unsupported, "
        "%d supported, %d with memory), %d cases compared, %d skipped "
        "(unevaluable), %d skipped (foreign target), %d skipped (budget), "
        "%d both-fault, %d failures (seed 0x%x)\n",
        st.functions, st.liftFail, st.unsupported, st.supported,
        st.memFunctions, st.casesCompared, st.casesSkippedUneval,
        st.casesSkippedForeign, st.casesSkippedBudget, st.casesBothFault,
        st.failures, seed);
    return st.failures == 0 && st.liftFail == 0 ? 0 : 1;
}
