#include "passes_internal.hpp"

#include <array>

// Bounded interprocedural constant propagation for direct calls.
//
// When every direct call site to a function G in `fns` passes the same
// constant in argument slot i, the incoming value of G's i-th integer
// argument register is known at function entry. This pass rewrites reads
// of that register — but only while a forward must-analysis proves the
// register still holds its entry value (no intervening redefinition or
// call/syscall clobber on any path) — into the constant, then re-runs
// simplifyFunction so the usual folds (constant arithmetic, decided
// branches, dead code) collapse inside the callee.
//
// Soundness contract:
//  * A parameter position propagates only when EVERY observed call edge
//    to the callee agrees on the same Imm. Any site with a non-constant,
//    missing, or unresolvable argument kills that position; a site whose
//    arguments cannot be modeled at all (unknown-arity tail call) kills
//    every position of that callee.
//  * Call edges counted: StmtKind::Call with an Imm callee, TailCall
//    terminators, and Jump/Fall/CondJump edges that leave the caller
//    (conditional tail calls). A Call with a non-Imm callee means an
//    indirect call exists somewhere in the program — it could reach any
//    function, so the whole pass disables itself for that round.
//  * The callee's emitted signature must not change: after rewriting,
//    analyzeSignature is compared against the pre-pass result and the
//    function is restored verbatim on any difference. This matters
//    because call-site arity is derived from a fresh buildFunction of
//    the callee (emit_print.cpp knownArities) — a callee whose params
//    dropped would mismatch every call site. Functions where every
//    propagated read disappears (the common pure-leaf shape) therefore
//    keep their IR; those cases are already covered by foldConstCalls'
//    call-site evaluators.
//  * Completeness: propagation assumes `fns` contains every function
//    that can call a member. When `elf` is provided, the pass verifies
//    coverage — every defined function symbol must be present and the
//    entry point must live inside a built function — and does nothing
//    otherwise. With elf == nullptr the caller asserts completeness
//    (synthetic test vectors).
//  * Callees with non-switch IndirectJump terminators are skipped (their
//    CFG cannot be modeled for the entry-value analysis). FP argument
//    registers are never propagated (call args carry no FP exprs).
//
// The pass iterates to a bounded fixpoint (kMaxRounds): constants folded
// into a callee's outgoing call arguments become new call-site facts for
// the next callee, giving bounded-depth propagation through direct call
// chains.

namespace dc {
namespace detail {
namespace {

constexpr int kMaxRounds = 4;
// Per-function CFG budget for the entry-value analysis.
constexpr int kMaxBlocks = 4096;
// Blocks larger than this skip the register-environment evaluation used
// to resolve implicit/explicit non-Imm argument slots (explicit Imm args
// still propagate; everything else stays unknown — conservative).
constexpr size_t kMaxEnvBlock = 512;

// Per-site resolved argument constants: known[i] means argument slot i
// (ABI register intArgRegAt(i)) provably holds val[i] at the call edge.
struct SiteArgs {
    std::array<bool, 8> known{};
    std::array<int32_t, 8> val{};
};

// Per-callee merged facts across every observed call site.
struct CalleeFacts {
    bool seen = false;
    std::array<bool, 8> bad{};   // some site disagrees or cannot resolve
    std::array<bool, 8> has{};   // a constant value was observed
    std::array<int32_t, 8> val{};
};

using RegEnv = std::unordered_map<uint32_t, ExprPtr>;

// Register environment over a statement prefix, mirroring
// exprEnvFromStmts: assigns compose expressions, calls/syscalls clobber
// caller-saved registers, stores/calls/syscalls invalidate impure values.
// Same-block only — registers defined in predecessor blocks stay unknown.
RegEnv envPrefix(const std::vector<Stmt>& stmts, size_t end,
                 const ArchInfo& arch) {
    RegEnv env;
    const size_t n = std::min(end, stmts.size());
    for (size_t i = 0; i < n; ++i) {
        const Stmt& s = stmts[i];
        if (s.kind == StmtKind::Call || s.kind == StmtKind::Syscall) {
            for (uint32_t r : arch.regs.intIds())
                if (isCallerSaved(r, arch)) env[r] = nullptr;
            for (uint32_t r : arch.regs.fpIds())
                if (isCallerSaved(r, arch)) env[r] = nullptr;
        }
        if (s.kind != StmtKind::Assign) {
            if (s.kind == StmtKind::Store || s.kind == StmtKind::Call ||
                s.kind == StmtKind::Syscall) {
                for (auto& [r, e] : env)
                    if (e && !isPure(e)) env[r] = nullptr;
            }
            continue;
        }
        if (!s.value) continue;
        env[s.dst] = substRegEnvTainted(s.value, env, arch);
    }
    return env;
}

// Resolves one argument slot to a constant. `argExpr` is the explicit
// expression slot (null means the ABI register is read implicitly);
// `env` supplies same-block register definitions. Only a fully-constant
// result counts — anything else leaves the slot unknown.
bool constArgValue(const ExprPtr& argExpr, int slot, const RegEnv& env,
                   int32_t& out, const ArchInfo& arch) {
    const int narg = static_cast<int>(arch.conv.intArgRegs.size());
    if (slot < 0 || slot >= narg) return false;
    const uint32_t reg = arch.conv.intArgRegAt(slot);
    ExprPtr e = argExpr ? argExpr : Expr::makeReg(reg);
    ExprPtr r = substRegEnv(e, env, arch);
    if (!r || r->kind != Expr::Kind::Imm) return false;
    out = static_cast<int32_t>(r->imm);
    return true;
}

// Argument constants of a Call statement. Positions at or beyond the
// effective argument count are not passed by the caller and stay unknown.
SiteArgs callSiteArgs(const Stmt& call, const RegEnv& env,
                      const ArchInfo& arch) {
    SiteArgs sa;
    const int narg = static_cast<int>(arch.conv.intArgRegs.size());
    const int cnt = call.argCount >= 0
        ? std::min<int>(call.argCount, narg)
        : std::min<int>(static_cast<int>(call.args.size()), narg);
    for (int i = 0; i < cnt; ++i) {
        const ExprPtr a =
            i < static_cast<int>(call.args.size()) ? call.args[i] : nullptr;
        int32_t v = 0;
        if (constArgValue(a, i, env, v, arch)) {
            sa.known[i] = true;
            sa.val[i] = v;
        }
    }
    return sa;
}

// Argument constants of a function-leaving terminator (TailCall, or a
// Jump/Fall/CondJump edge outside the function). tailArgs carry folded
// positional expressions; otherwise the ABI registers are resolved
// through the block's register environment. argCount < 0 with no
// tailArgs means unknown arity — every slot stays unknown.
SiteArgs termSiteArgs(const Terminator& t, const RegEnv& env,
                      const ArchInfo& arch) {
    SiteArgs sa;
    const int narg = static_cast<int>(arch.conv.intArgRegs.size());
    int cnt = 0;
    if (!t.tailArgs.empty()) {
        cnt = t.argCount >= 0 ? std::min<int>(t.argCount, narg)
                              : std::min<int>(static_cast<int>(t.tailArgs.size()),
                                              narg);
    } else if (t.argCount >= 0) {
        cnt = std::min<int>(t.argCount, narg);
    }
    for (int i = 0; i < cnt; ++i) {
        const ExprPtr a =
            i < static_cast<int>(t.tailArgs.size()) ? t.tailArgs[i] : nullptr;
        int32_t v = 0;
        if (constArgValue(a, i, env, v, arch)) {
            sa.known[i] = true;
            sa.val[i] = v;
        }
    }
    return sa;
}

void mergeSite(CalleeFacts& f, const SiteArgs& sa) {
    f.seen = true;
    for (int i = 0; i < 8; ++i) {
        if (!sa.known[i]) {
            f.bad[i] = true;
            continue;
        }
        if (!f.has[i]) {
            f.has[i] = true;
            f.val[i] = sa.val[i];
        } else if (f.val[i] != sa.val[i]) {
            f.bad[i] = true;
        }
    }
}

// Collects per-callee argument facts over the whole function vector.
// Returns false when an indirect call exists anywhere — such a call
// could reach any function, so no parameter is provably safe.
bool collectCallFacts(const std::vector<Function>& fns,
                      const std::unordered_map<Addr, size_t>& index,
                      std::unordered_map<Addr, CalleeFacts>& facts,
                      const ArchInfo& arch) {
    for (const auto& fn : fns) {
        std::unordered_set<Addr> starts;
        for (const auto& b : fn.blocks) starts.insert(b.start);
        for (const auto& b : fn.blocks) {
            for (size_t si = 0; si < b.stmts.size(); ++si) {
                const Stmt& s = b.stmts[si];
                if (s.kind != StmtKind::Call) continue;
                if (!s.callee || s.callee->kind != Expr::Kind::Imm)
                    return false;  // indirect call: disable everything
                const Addr target = static_cast<Addr>(s.callee->imm);
                if (!index.count(target)) continue;  // external callee
                RegEnv env;
                if (b.stmts.size() <= kMaxEnvBlock)
                    env = envPrefix(b.stmts, si, arch);
                mergeSite(facts[target], callSiteArgs(s, env, arch));
            }
            const Terminator& t = b.term;
            const auto siteFor = [&](Addr target) {
                if (!index.count(target)) return;
                RegEnv env;
                if (b.stmts.size() <= kMaxEnvBlock)
                    env = envPrefix(b.stmts, b.stmts.size(), arch);
                mergeSite(facts[target], termSiteArgs(t, env, arch));
            };
            switch (t.kind) {
                case TermKind::TailCall:
                    siteFor(t.target);
                    break;
                case TermKind::CondJump:
                    // Each edge leaving the function is a conditional tail
                    // call; internal edges are ordinary branches.
                    if (!starts.count(t.target)) siteFor(t.target);
                    if (!starts.count(t.fallthrough)) siteFor(t.fallthrough);
                    break;
                case TermKind::Jump:
                    if (!starts.count(t.target)) siteFor(t.target);
                    break;
                case TermKind::Fall:
                    if (!starts.count(b.end)) siteFor(b.end);
                    break;
                default:
                    break;
            }
        }
    }
    return true;
}

// True when `fns` plausibly contains every function that can call a
// member: all defined function symbols are present and the entry point
// resolves inside a built function. Non-function entry code (or an
// unbuilt entry) could hide call sites, so coverage fails closed.
bool coverageComplete(const std::vector<Function>& fns,
                      const ProgramView& elf) {
    std::unordered_set<Addr> have;
    for (const auto& f : fns) have.insert(f.address);
    for (const ElfSymbol* sym : elf.functions())
        if (!have.count(sym->value)) return false;
    const Addr entry = elf.entry();
    if (entry != 0) {
        const ElfSymbol* sym = elf.functionAt(entry);
        if (!sym || !have.count(sym->value)) return false;
    }
    return true;
}

// Clobber model shared by the mask simulation and the rewrite pass (they
// must agree exactly): a Call kills argument slots whose register is
// caller-saved; any Syscall kills every tracked slot (ecall/ebreak clobber
// the argument registers; privileged pseudo-syscalls preserve them but
// clearing is only a lost optimization, never unsound).
uint8_t killMask(uint8_t holds, const Stmt& s,
                 const std::unordered_map<uint32_t, int>& /*bitOfReg*/,
                 const std::vector<uint32_t>& argRegs,
                 const ArchInfo& arch) {
    if (s.kind == StmtKind::Syscall) return 0;
    if (s.kind != StmtKind::Call) return holds;
    uint8_t keep = 0;
    for (int i = 0; i < 8; ++i) {
        if (!(holds & (1u << i))) continue;
        if (i < static_cast<int>(argRegs.size()) &&
            !isCallerSaved(argRegs[i], arch))
            keep |= static_cast<uint8_t>(1u << i);
    }
    return keep;
}

// Mask-transfer simulation for the entry-value analysis: bit i of the
// result is set when argument slot i still holds its entry constant at
// the end of the block.
uint8_t transferMask(const BasicBlock& b,
                     const std::unordered_map<uint32_t, int>& bitOfReg,
                     const std::vector<uint32_t>& argRegs,
                     uint8_t holds, const ArchInfo& arch) {
    for (const Stmt& s : b.stmts) {
        if (s.kind == StmtKind::Assign) {
            const auto it = bitOfReg.find(s.dst);
            if (it != bitOfReg.end())
                holds &= static_cast<uint8_t>(~(1u << it->second));
        }
        holds = killMask(holds, s, bitOfReg, argRegs, arch);
    }
    return holds;
}

// Rewrites reads of proven-constant argument registers inside `fn`.
// Returns true only when the IR actually changed AND the emitted
// signature (params/returnsValue/fpReturn/variadic) is unchanged —
// a signature change would desynchronize call-site arity, which is
// derived from a fresh unmodified build of the callee.
bool seedParamConsts(Function& fn, const std::array<bool, 8>& proven,
                     const std::array<int32_t, 8>& vals,
                     const ArchInfo& arch) {
    const int n = static_cast<int>(fn.blocks.size());
    if (n <= 0 || n > kMaxBlocks) return false;
    const int narg = static_cast<int>(arch.conv.intArgRegs.size());

    uint8_t pmask = 0;
    std::unordered_map<uint32_t, int> bitOfReg;
    for (int i = 0; i < 8 && i < narg; ++i) {
        if (!proven[i]) continue;
        pmask |= static_cast<uint8_t>(1u << i);
        bitOfReg[arch.conv.intArgRegAt(i)] = i;
    }
    if (pmask == 0) return false;

    const int entry =
        (fn.entry >= 0 && fn.entry < n) ? fn.entry : 0;

    // Successor derivation: prefer the maintained succ lists; fall back
    // to terminator targets for hand-built IR that leaves them empty.
    std::unordered_map<Addr, int> blkAt;
    for (const auto& b : fn.blocks) blkAt[b.start] = b.id;
    const auto resolve = [&](Addr a) -> int {
        const auto it = blkAt.find(a);
        return it == blkAt.end() ? -1 : it->second;
    };
    std::vector<std::vector<int>> succ(n);
    bool modelOk = true;
    for (int bi = 0; bi < n; ++bi) {
        const BasicBlock& b = fn.blocks[bi];
        if (!b.succ.empty()) {
            for (int s : b.succ)
                if (s >= 0 && s < n) succ[bi].push_back(s);
            continue;
        }
        const Terminator& t = b.term;
        switch (t.kind) {
            case TermKind::Jump: {
                const int r = resolve(t.target);
                if (r >= 0) succ[bi].push_back(r);
                break;
            }
            case TermKind::Fall: {
                const int r = resolve(b.end);
                if (r >= 0) succ[bi].push_back(r);
                break;
            }
            case TermKind::CondJump: {
                const int r1 = resolve(t.target);
                const int r2 = resolve(t.fallthrough);
                if (r1 >= 0) succ[bi].push_back(r1);
                if (r2 >= 0 && r2 != r1) succ[bi].push_back(r2);
                break;
            }
            case TermKind::IndirectJump:
                if (t.isSwitch) {
                    for (const auto& c : t.switchCases) {
                        const int r = resolve(c.second);
                        if (r >= 0) succ[bi].push_back(r);
                    }
                    const int rd = resolve(t.switchDefault);
                    if (rd >= 0) succ[bi].push_back(rd);
                } else {
                    modelOk = false;  // computed goto: CFG unknowable
                }
                break;
            default:
                break;
        }
    }
    if (!modelOk) return false;

    // Reachability from the entry over the derived CFG.
    std::vector<char> reach(n, 0);
    {
        std::vector<int> stack{entry};
        reach[entry] = 1;
        while (!stack.empty()) {
            const int b = stack.back();
            stack.pop_back();
            for (int s : succ[b])
                if (!reach[s]) {
                    reach[s] = 1;
                    stack.push_back(s);
                }
        }
    }
    std::vector<std::vector<int>> preds(n);
    for (int bi = 0; bi < n; ++bi)
        for (int s : succ[bi]) preds[s].push_back(bi);

    // Must-analysis: bit i of in[b] means argument slot i provably holds
    // its entry constant on EVERY path to b. TOP is pmask (all facts);
    // transfer only clears bits, so iteration converges downward.
    std::vector<uint8_t> inMask(n, 0), outMask(n, 0);
    for (int bi = 0; bi < n; ++bi)
        if (reach[bi]) {
            inMask[bi] = pmask;
            outMask[bi] = pmask;
        }
    inMask[entry] = pmask;
    const int iterCap = 4 * n + 64;
    for (int it = 0; it < iterCap; ++it) {
        bool changed = false;
        for (int bi = 0; bi < n; ++bi) {
            if (!reach[bi]) continue;
            uint8_t nin;
            if (bi == entry) {
                nin = pmask;
            } else {
                nin = pmask;
                bool any = false;
                for (int p : preds[bi]) {
                    if (!reach[p]) continue;
                    nin &= outMask[p];
                    any = true;
                }
                if (!any) nin = 0;
            }
            const uint8_t nout = transferMask(
                fn.blocks[bi], bitOfReg, arch.conv.intArgRegs, nin, arch);
            if (nin != inMask[bi] || nout != outMask[bi]) {
                inMask[bi] = nin;
                outMask[bi] = nout;
                changed = true;
            }
        }
        if (!changed) break;
    }

    // Does any reachable block still hold a fact at entry? Cheap pre-check
    // before snapshotting: a block whose in-mask is nonzero may contain
    // reads to rewrite.
    bool anyFact = false;
    for (int bi = 0; bi < n; ++bi)
        if (reach[bi] && inMask[bi] != 0) {
            anyFact = true;
            break;
        }
    if (!anyFact) return false;

    Function orig = fn;
    const Signature sigBefore = analyzeSignature(fn, arch);
    bool replaced = false;

    auto replaceHeld = [&](Stmt& s, uint8_t holds) {
        for (int i = 0; i < 8; ++i) {
            if (!(holds & (1u << i))) continue;
            const uint32_t reg = arch.conv.intArgRegAt(i);
            if (countStmtRegReads(s, reg, arch) > 0) {
                replaceStmtRegRead(s, reg,
                                   Expr::makeImm(vals[i]), arch);
                replaced = true;
            }
        }
    };

    for (int bi = 0; bi < n; ++bi) {
        if (!reach[bi]) continue;
        BasicBlock& b = fn.blocks[bi];
        uint8_t holds = inMask[bi];
        for (Stmt& s : b.stmts) {
            if (holds != 0) replaceHeld(s, holds);
            // Mirror transferMask exactly: the statement's own definition
            // kills its slot, then the clobber model applies — both AFTER
            // its reads were rewritten.
            if (s.kind == StmtKind::Assign) {
                const auto it = bitOfReg.find(s.dst);
                if (it != bitOfReg.end())
                    holds &= static_cast<uint8_t>(~(1u << it->second));
            }
            holds = killMask(holds, s, bitOfReg, arch.conv.intArgRegs, arch);
        }
        for (int i = 0; i < 8; ++i) {
            if (!(holds & (1u << i))) continue;
            const uint32_t reg = arch.conv.intArgRegAt(i);
            if (countTermRegReads(b.term, reg, arch) > 0) {
                replaceTermRegRead(b.term, reg, Expr::makeImm(vals[i]), arch);
                replaced = true;
            }
        }
    }
    if (!replaced) return false;

    // Re-simplify so the seeded constants drive the usual folds (arithmetic,
    // decided branches, dead code) — same treatment foldConstCalls gives
    // mutated functions.
    simplifyFunction(fn, arch);

    const Signature sigAfter = analyzeSignature(fn, arch);
    const bool sameSig =
        sigAfter.params == sigBefore.params &&
        sigAfter.returnsValue == sigBefore.returnsValue &&
        sigAfter.fpReturn == sigBefore.fpReturn &&
        sigAfter.variadic == sigBefore.variadic;
    if (!sameSig) {
        fn = std::move(orig);
        return false;
    }
    return true;
}

// One collect-and-apply round over the whole vector. Returns true when
// at least one callee was rewritten (drives the fixpoint).
bool propagateRound(std::vector<Function>& fns, const ArchInfo& arch) {
    std::unordered_map<Addr, size_t> index;
    for (size_t i = 0; i < fns.size(); ++i)
        if (!index.count(fns[i].address)) index[fns[i].address] = i;

    std::unordered_map<Addr, CalleeFacts> facts;
    if (!collectCallFacts(fns, index, facts, arch)) return false;

    bool changed = false;
    for (auto& fn : fns) {
        const auto it = facts.find(fn.address);
        if (it == facts.end() || !it->second.seen) continue;
        const CalleeFacts& f = it->second;
        std::array<bool, 8> proven{};
        std::array<int32_t, 8> vals{};
        bool any = false;
        for (int i = 0; i < 8; ++i) {
            if (f.has[i] && !f.bad[i]) {
                proven[i] = true;
                vals[i] = f.val[i];
                any = true;
            }
        }
        if (!any) continue;
        if (seedParamConsts(fn, proven, vals, arch)) changed = true;
    }
    return changed;
}

}  // namespace

void propagateCallConstantsImpl(std::vector<Function>& fns,
                                const ArchInfo& arch,
                                const ProgramView* elf) {
    if (fns.size() < 2) return;
    if (elf && !coverageComplete(fns, *elf)) return;
    for (int round = 0; round < kMaxRounds; ++round) {
        if (!propagateRound(fns, arch)) break;
    }
}

}  // namespace detail

void propagateCallConstants(std::vector<Function>& fns,
                            const ArchInfo& arch,
                            const ProgramView* elf) {
    detail::propagateCallConstantsImpl(fns, arch, elf);
}

}  // namespace dc
