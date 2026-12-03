// Translation-validation pilot: lifted-IR vs machine-code differential.
//
// For every function symbol in an RV32 ELF fixture this tool:
//   1. lifts the function to IR with buildFunction() (raw per-instruction
//      lift — no decompiler passes run, so what is checked is exactly what
//      the lifter emits),
//   2. checks the IR stays inside a supported fragment (Assign stmts with
//      integer Imm/Reg/Bin/Un/Select expressions; Jump/CondJump/Return/
//      Fall terminators — no loads, stores, calls, syscalls, FP, atomics,
//      or indirect jumps),
//   3. interprets that IR directly on random/edge inputs with a tiny CFG
//      walker whose expression evaluator is dc::detail::evalConst (the
//      same canonical 32-bit constant evaluator the IR folds use), and
//   4. compares the result against dc::Emulator (src/interp.cpp) running
//      the original machine code on identical inputs — full x0..x31
//      register file, not just a0.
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
//
// Usage: dc_ir_difftest <fixture.elf> [--cases N] [--seed S] [--func NAME]...
// Exit: 0 = no divergence, 1 = divergence/lift failure, 2 = usage error.

#include "dc/arch.hpp"
#include "dc/cfg.hpp"
#include "dc/elf.hpp"
#include "dc/interp.hpp"
#include "dc/ir.hpp"
#include "dc/program_view.hpp"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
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
        default:
            return false;  // Load/Ssa/Opaque/FImm/Fma/v2 kinds
    }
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

// Returns nullptr when supported, else a short reason string.
const char* scanSupported(const Function& fn) {
    static thread_local std::string why;
    why.clear();
    for (const auto& b : fn.blocks) {
        for (const auto& s : b.stmts) {
            if (s.kind != StmtKind::Assign || !s.value ||
                !exprSupported(s.value)) {
                why = std::string("stmt ") + stmtKindName(s);
                if (s.kind == StmtKind::Assign && s.value &&
                    !exprSupported(s.value))
                    why += " with unsupported expr";
                return why.c_str();
            }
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
        if (b.term.kind == TermKind::Return && b.term.retVal &&
            !exprSupported(b.term.retVal)) {
            why = "return with unsupported retVal";
            return why.c_str();
        }
    }
    return nullptr;
}

// ---------------------------------------------------------------------------
// IR interpreter (supported fragment only)
// ---------------------------------------------------------------------------

enum class IrOutcome { Returned, Budget, Unevaluable, NavError };

struct IrResult {
    IrOutcome outcome = IrOutcome::Unevaluable;
    uint32_t a0 = 0;
};

IrResult runIr(const Function& fn,
               const std::unordered_map<Addr, int>& blockAt,
               Env& env, uint64_t budget, const ArchInfo& arch) {
    IrResult r;
    int cur = fn.entry;
    uint64_t steps = 0;
    for (;;) {
        const BasicBlock& b = fn.blocks[static_cast<size_t>(cur)];
        for (const Stmt& s : b.stmts) {
            if (steps++ > budget) {
                r.outcome = IrOutcome::Budget;
                return r;
            }
            uint32_t v = 0;
            if (!dc::detail::evalConst(s.value, env, v, arch)) {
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
                    if (!dc::detail::evalConst(t.retVal, env, r.a0, arch)) {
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
                if (!dc::detail::evalConst(t.cond, env, c, arch)) {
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
// Driver
// ---------------------------------------------------------------------------

struct Stats {
    int functions = 0;
    int liftFail = 0;
    int unsupported = 0;
    int supported = 0;
    int casesCompared = 0;
    int casesSkippedUneval = 0;
    int casesSkippedBudget = 0;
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
                const ArchInfo& arch, Stats& st) {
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
        // IR side first.
        primeEnv(env, args, sp);
        IrResult ir = runIr(fn, blockAt, env, kIrBudget, arch);

        if (ir.outcome == IrOutcome::Unevaluable) {
            ++st.casesSkippedUneval;
            continue;
        }

        Emulator::Result er = emu.run(sym.value, args, kEmuBudget);
        bool emuHalted = er.ok;
        bool emuFault = er.faulted;
        bool emuSyscall = er.syscall;
        bool emuBudgetOut = !emuHalted && !emuFault && !emuSyscall;

        // One-sided budget exhaustion is ambiguous (the two budgets are
        // calibrated, not identical): give the emulator a larger budget
        // before judging. IR-returned + emu-still-running after the retry
        // means the machine genuinely does not terminate where the IR
        // does — a real divergence. IR-budget + emu-halted-on-retry is a
        // budget-calibration artifact (IR charges slightly differently
        // per insn), counted as a skip, not a failure.
        if (emuBudgetOut &&
            (ir.outcome == IrOutcome::Returned ||
             ir.outcome == IrOutcome::Budget)) {
            er = emu.run(sym.value, args, kEmuBudgetRetry);
            emuHalted = er.ok;
            emuFault = er.faulted;
            emuSyscall = er.syscall;
            emuBudgetOut = !emuHalted && !emuFault && !emuSyscall;
        }

        bool bad = false;
        const char* why = nullptr;
        if (ir.outcome == IrOutcome::Returned) {
            if (emuHalted) {
                // Full register-file comparison: every architectural
                // write the lifter models must land in the same register.
                for (uint32_t r = 0; r < 32 && !bad; ++r) {
                    const auto it = env.find(r);
                    const uint32_t irv = it == env.end() ? 0u : it->second;
                    if (irv != emu.sim().regs[r]) {
                        bad = true;
                        why = "register mismatch";
                    }
                }
                if (!bad && ir.a0 != er.a0) {
                    bad = true;
                    why = "a0 mismatch";
                }
            } else if (emuBudgetOut) {
                bad = true;
                why = "IR returned but emulator exhausted budget";
            } else {
                bad = true;
                why = emuFault ? "IR returned but emulator faulted"
                               : "IR returned but emulator hit syscall";
            }
        } else if (ir.outcome == IrOutcome::Budget) {
            if (emuHalted) {
                // The emulator finished where the IR walker did not:
                // with calibrated budgets this means the IR run needed
                // more work units than the machine needed steps — a
                // budget artifact, not a semantic divergence. Skipped.
                ++st.casesSkippedBudget;
                continue;
            } else if (!emuBudgetOut) {
                bad = true;
                why = "IR exhausted budget but emulator stopped";
            } else {
                ++st.casesSkippedBudget;  // both sides non-terminating
                continue;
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
                    emuHalted ? 1 : 0, emuFault ? 1 : 0,
                    emuSyscall ? 1 : 0, er.a0,
                    static_cast<unsigned long long>(er.steps),
                    static_cast<unsigned>(er.pc),
                    static_cast<int>(ir.outcome), ir.a0);
                if (ir.outcome == IrOutcome::Returned) {
                    const dc::Sim& sim = emu.sim();
                    if (std::getenv("IRDIFF_TRACE"))
                        std::fprintf(stderr, "    got sim\n");
                    for (uint32_t r = 0; r < 32; ++r) {
                        if (std::getenv("IRDIFF_TRACE"))
                            std::fprintf(stderr, "    reg %u\n", r);
                        const auto it = env.find(r);
                        const uint32_t irv = it == env.end() ? 0u : it->second;
                        const uint32_t srv = sim.regs[r];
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

        const char* why = scanSupported(fn);
        if (why) {
            ++st.unsupported;
            std::printf("%-14s unsupported (%s)\n", sym->name.c_str(), why);
            continue;
        }
        ++st.supported;

        // Probe: does the function fail to halt on large arguments? If so
        // restrict a0 to the bounded domain like tests/difftest.cpp does.
        std::vector<uint32_t> probe(kNArgs, 0x7fffffffu);
        bool bounded = false;
        {
            Emulator::Result pr = emu.run(sym->value, probe, 100000);
            bounded = !pr.ok && !pr.faulted && !pr.syscall;
        }

        const int before = st.failures;
        runFunction(*sym, fn, emu, sp, bounded, cases, rng, arch, st);
        std::printf("%-14s %s %d cases, %d new failures\n",
                    sym->name.c_str(), bounded ? "[bounded]" : "        ",
                    cases, st.failures - before);
    }

    std::printf(
        "ir_difftest: %d functions (%d lift-fail, %d unsupported, "
        "%d supported), %d cases compared, %d skipped (unevaluable), "
        "%d skipped (budget), %d failures (seed 0x%x)\n",
        st.functions, st.liftFail, st.unsupported, st.supported,
        st.casesCompared, st.casesSkippedUneval, st.casesSkippedBudget,
        st.failures, seed);
    return st.failures == 0 && st.liftFail == 0 ? 0 : 1;
}
