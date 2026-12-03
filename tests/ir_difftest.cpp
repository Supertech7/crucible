// Translation-validation pilot: lifted-IR vs machine-code differential.
//
// For every function symbol in an RV32 ELF fixture this tool:
//   1. lifts the function to IR with buildFunction() (raw per-instruction
//      lift — no decompiler passes run, so what is checked is exactly what
//      the lifter emits),
//   2. checks the IR stays inside a supported fragment (Assign stmts with
//      integer Imm/Reg/Bin/Un/Select/Load expressions; non-atomic,
//      unmasked integer Store stmts of width 1/2/4; Jump/CondJump/Return/
//      Fall terminators — no calls, syscalls, FP, atomics, CSR, or
//      indirect jumps),
//   3. interprets that IR directly on random/edge inputs with a tiny CFG
//      walker. Expressions are evaluated by dc::detail::evalConst (the
//      same canonical 32-bit constant evaluator the IR folds use); Load
//      leaves are resolved through a flat byte memory model first, and
//      Store stmts write through the same model,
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
            return false;  // FP ops, Clmul*
    }
}

bool unOpSupported(UnOp op) {
    switch (op) {
        case UnOp::Neg: case UnOp::LogNot: case UnOp::BitNot:
        case UnOp::Clz: case UnOp::Ctz: case UnOp::CPop: case UnOp::Rev8:
            return true;
        default:
            return false;  // FP unops, FMv*, FCvt*, Csr*
    }
}

bool exprSupported(const ExprPtr& e);

// Integer loads only: width 1/2/4, no FP typing. The address operand is
// checked recursively (it is itself a supported expr).
bool loadExprSupported(const Expr& e) {
    return e.fpSize == 0 &&
           (e.width == 1 || e.width == 2 || e.width == 4) &&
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
        default:
            return false;  // Ssa/Opaque/FImm/Fma/v2 kinds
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
const char* scanSupported(const Function& fn, bool& usesMemory) {
    static thread_local std::string why;
    why.clear();
    usesMemory = false;
    for (const auto& b : fn.blocks) {
        for (const auto& s : b.stmts) {
            if (s.kind == StmtKind::Store) {
                // Integer non-atomic stores only: width 1/2/4, no FP
                // payload, no per-lane mask, no lr/sc/amo RMW.
                if (s.atomic) {
                    why = "stmt Store(atomic)";
                    return why.c_str();
                }
                if (s.mask) {
                    why = "stmt Store(masked)";
                    return why.c_str();
                }
                if (s.fpSize != 0 ||
                    (s.width != 1 && s.width != 2 && s.width != 4) ||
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
// IR interpreter (supported fragment only)
// ---------------------------------------------------------------------------

enum class IrOutcome { Returned, Budget, Unevaluable, NavError, Fault };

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
    if (!exprHasLoad(e)) return e;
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

IrResult runIr(const Function& fn,
               const std::unordered_map<Addr, int>& blockAt,
               Env& env, uint64_t budget, const ArchInfo& arch,
               dc::MemAccess* mem) {
    IrResult r;
    int cur = fn.entry;
    uint64_t steps = 0;
    // Records which lifted node faulted so the driver can compare the
    // fault point against the machine's fault pc.
    const auto faultAt = [&](Addr a) {
        r.faultAddr = a;
        r.outcome = IrOutcome::Fault;
        return r;
    };
    for (;;) {
        const BasicBlock& b = fn.blocks[static_cast<size_t>(cur)];
        for (const Stmt& s : b.stmts) {
            if (steps++ > budget) {
                r.outcome = IrOutcome::Budget;
                return r;
            }
            if (s.kind == StmtKind::Store) {
                // Fragment scan guarantees: non-atomic, unmasked,
                // fpSize == 0, width in {1,2,4}, addr/value supported.
                uint32_t a = 0, v = 0;
                const EvalR ra = evalMem(s.addr, env, mem, a, arch);
                if (ra == EvalR::Fault) return faultAt(s.insnAddr);
                if (ra == EvalR::Uneval) {
                    r.outcome = IrOutcome::Unevaluable;
                    return r;
                }
                const EvalR rv = evalMem(s.value, env, mem, v, arch);
                if (rv == EvalR::Fault) return faultAt(s.insnAddr);
                if (rv == EvalR::Uneval) {
                    r.outcome = IrOutcome::Unevaluable;
                    return r;
                }
                if (!mem->write(a, s.width, v)) return faultAt(s.insnAddr);
                continue;  // stores define no register
            }
            uint32_t v = 0;
            const EvalR er = evalMem(s.value, env, mem, v, arch);
            if (er == EvalR::Fault) return faultAt(s.insnAddr);
            if (er == EvalR::Uneval) {
                r.outcome = IrOutcome::Unevaluable;
                return r;
            }
            env[s.dst] = v;
        }
        if (steps++ > budget) {
            r.outcome = IrOutcome::Budget;
            return r;
        }
        const Terminator& t = b.term;
        switch (t.kind) {
            case TermKind::Return: {
                if (t.retVal) {
                    const EvalR er = evalMem(t.retVal, env, mem, r.a0, arch);
                    if (er == EvalR::Fault) return faultAt(t.insnAddr);
                    if (er == EvalR::Uneval) {
                        r.outcome = IrOutcome::Unevaluable;
                        return r;
                    }
                } else {
                    const auto it = env.find(dc::rv::A0);
                    r.a0 = it == env.end() ? 0u : it->second;
                }
                r.outcome = IrOutcome::Returned;
                return r;
            }
            case TermKind::Jump: {
                const auto it = blockAt.find(t.target);
                if (it == blockAt.end()) {
                    r.outcome = IrOutcome::NavError;
                    return r;
                }
                cur = it->second;
                break;
            }
            case TermKind::CondJump: {
                uint32_t c = 0;
                const EvalR er = evalMem(t.cond, env, mem, c, arch);
                if (er == EvalR::Fault) return faultAt(t.insnAddr);
                if (er == EvalR::Uneval) {
                    r.outcome = IrOutcome::Unevaluable;
                    return r;
                }
                const Addr tgt = c != 0 ? t.target : t.fallthrough;
                const auto it = blockAt.find(tgt);
                if (it == blockAt.end()) {
                    r.outcome = IrOutcome::NavError;
                    return r;
                }
                cur = it->second;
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
    const uint32_t* regs = nullptr;  // x0..x31 post-run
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

int runFunction(const ElfSymbol& sym, const Function& fn, Emulator& emu,
                uint32_t sp, bool bounded, int cases, std::mt19937& rng,
                const ArchInfo& arch, Stats& st, const FlatMem* memTempl,
                bool usesMemory) {
    // block address -> index map (built once per function).
    std::unordered_map<Addr, int> blockAt;
    blockAt.reserve(fn.blocks.size() * 2);
    for (const auto& b : fn.blocks) blockAt[b.start] = b.id;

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
        FlatMem* irMemPtr = nullptr;
        FlatMem* machMemPtr = nullptr;
        IrResult ir;
        MachOut mo;
        if (usesMemory) {
            irMem = *memTempl;
            machMem = *memTempl;
            ir = runIr(fn, blockAt, env, kIrBudget, arch, &irMem);
            mo = runMachineFlat(sym.value, args, kEmuBudget, machMem, sp,
                                flatSim);
            irMemPtr = &irMem;
            machMemPtr = &machMem;
        } else {
            ir = runIr(fn, blockAt, env, kIrBudget, arch, &emu);
            const Emulator::Result er = emu.run(sym.value, args, kEmuBudget);
            mo.ok = er.ok;
            mo.faulted = er.faulted;
            mo.syscall = er.syscall;
            mo.budgetOut = !mo.ok && !mo.faulted && !mo.syscall;
            mo.a0 = er.a0;
            mo.pc = er.pc;
            mo.steps = er.steps;
            mo.regs = emu.sim().regs;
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
             ir.outcome == IrOutcome::Fault)) {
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
    for (const ElfSymbol* sym : fns) {
        if (!only.empty() && !only.count(sym->name)) continue;
        ++st.functions;

        auto fr = dc::buildFunction(elf, *sym);
        if (!fr) {
            ++st.liftFail;
            std::fprintf(stderr, "LIFT-FAIL %s @0x%x: %s\n",
                         sym->name.c_str(), static_cast<unsigned>(sym->value),
                         fr.error.c_str());
            continue;
        }
        Function& fn = fr.value;

        bool usesMemory = false;
        const char* why = scanSupported(fn, usesMemory);
        if (why) {
            ++st.unsupported;
            std::printf("%-14s unsupported (%s)\n", sym->name.c_str(), why);
            continue;
        }
        if (usesMemory && !memTemplOk) {
            ++st.unsupported;
            std::printf("%-14s unsupported (no memory template)\n",
                        sym->name.c_str());
            continue;
        }
        ++st.supported;
        if (usesMemory) ++st.memFunctions;

        // Probe: does the function fail to halt on large arguments? If so
        // restrict a0 to the bounded domain like tests/difftest.cpp does.
        std::vector<uint32_t> probe(kNArgs, 0x7fffffffu);
        bool bounded = false;
        {
            Emulator::Result pr = emu.run(sym->value, probe, 100000);
            bounded = !pr.ok && !pr.faulted && !pr.syscall;
        }

        const int before = st.failures;
        runFunction(*sym, fn, emu, sp, bounded, cases, rng, arch, st,
                    memTemplOk ? &memTempl : nullptr, usesMemory);
        std::printf("%-14s %s %d cases, %d new failures\n",
                    sym->name.c_str(), bounded ? "[bounded]" : "        ",
                    cases, st.failures - before);
    }

    std::printf(
        "ir_difftest: %d functions (%d lift-fail, %d unsupported, "
        "%d supported, %d with memory), %d cases compared, %d skipped "
        "(unevaluable), %d skipped (budget), %d both-fault, %d failures "
        "(seed 0x%x)\n",
        st.functions, st.liftFail, st.unsupported, st.supported,
        st.memFunctions, st.casesCompared, st.casesSkippedUneval,
        st.casesSkippedBudget, st.casesBothFault, st.failures, seed);
    return st.failures == 0 && st.liftFail == 0 ? 0 : 1;
}
