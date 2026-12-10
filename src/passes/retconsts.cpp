#include "passes_internal.hpp"

// Bounded interprocedural return-constant propagation — the mirror of
// propagateCallConstants (callconsts.cpp).
//
// When every exit of a function G provably yields the same integer
// constant, any caller that consumes G's result (the return register,
// a0/fa-slot model: arch.conv.retReg) can substitute that constant for
// reads of the result register. The call itself is NEVER removed — it
// may have side effects — only the result *value* is folded: reads of
// the return register between the call and its next redefinition (or
// caller-saved clobber) become Imm nodes, enabling the usual downstream
// folds (constant arithmetic, decided branches, dead code).
//
// Phase A (callee facts): for each function, a forward must-constant
// dataflow over the CFG tracks which integer registers hold proven
// constants (Assign defs via evalConst, direct Call results from
// already-proven callees, clobbers on Call/Syscall). Every reachable
// exit contributes a candidate value: a Return's retVal (or the implicit
// a0 read of a bare return), and every function-leaving edge
// (TailCall, or Jump/CondJump/Fall targeting outside the function —
// conditional tail calls) contributes the *callee's* fact, so constant
// returns propagate through tail-call chains and `return f()` shapes
// (foldReturnValues' retResult calls leave a0 = callee result at the
// bare Return). The function's fact is CONST(v) only when ALL exits
// agree on v; any unknown exit, FP return (retIsFp), disagreement, or
// unmodelable CFG (non-switch IndirectJump, oversized function,
// non-converged fixpoint) yields UNKNOWN. Facts iterate to a bounded
// fixpoint (kMaxRounds) so chains of constant-returning callees
// resolve; recursion honestly stays UNKNOWN because a cyclic fact can
// never be established from the all-UNKNOWN seed.
//
// Phase B (caller rewrite): per function, a second forward
// must-analysis tracks only the return register: in = UNKNOWN at entry
// (a0 is a live-in parameter), transfer sets it from proven-constant
// Assigns (evalConst with the current fact as the only known reg) and
// from Call results (the callee's fact), clears it on Syscall and on
// calls to unproven/indirect targets. At each program point where the
// fact holds, explicit expression reads of the return register are
// replaced by Imm (implicit ABI reads — uncovered call arg slots,
// syscall regs, tail-call slots — have no expression slot and are left
// alone). A bare Return with a proven constant materializes
// term.retVal = Imm so `call g(); return a0` prints `return <v>`;
// blocks ending in a retResult call are skipped (the emitter already
// prints `return g(...)`, which returns the same constant). After
// rewriting, simplifyFunction re-runs and analyzeSignature must match
// the pre-pass signature (params/returnsValue/fpReturn/variadic) or
// the function is restored verbatim — same rollback discipline as
// seedParamConsts, because call-site arity derives from fresh callee
// builds.
//
// Soundness contract:
//  * A substitution is only as strong as the dataflow: every claimed
//    constant is backed by a defining Assign/Call on every path to the
//    read (meet = per-register agreement; iteration capped, and a
//    non-converged fixpoint skips the function entirely — never reuse
//    stale state).
//  * Completeness: identical gating to propagateCallConstants — when
//    `elf` is provided, coverageComplete requires every defined
//    function symbol present plus the entry point inside a built
//    function; elf == nullptr asserts the caller passes the complete
//    vector (synthetic test vectors).
//  * FP returns are never folded: retIsFp exits and fpReturn callees
//    make the fact UNKNOWN (integer Imm constants cannot describe fa0).
//
// Intended slot: program-level, immediately AFTER
// propagateCallConstants — callee return facts then already reflect
// argument constants seeded into callee bodies, which is what makes
// "returns a constant derived only from constant args" work for free.

namespace dc {
namespace detail {
namespace {

constexpr int kMaxRounds = 4;
// Per-function CFG budget shared by both analyses.
constexpr int kMaxBlocks = 4096;

// A proven return value: known=true means every reachable exit yields
// val. UNKNOWN is the safe default and the fixpoint seed.
struct RetFact {
    bool known = false;
    int32_t val = 0;
};

// CFG successor derivation, mirroring seedParamConsts: prefer the
// maintained succ lists; fall back to terminator targets for hand-built
// IR. Returns false on a non-switch IndirectJump (computed goto — the
// CFG cannot be modeled).
bool deriveCfg(const Function& fn, std::vector<std::vector<int>>& succ,
               int& entry) {
    const int n = static_cast<int>(fn.blocks.size());
    succ.assign(n, {});
    entry = (fn.entry >= 0 && fn.entry < n) ? fn.entry : 0;

    std::unordered_map<Addr, int> blkAt;
    for (const auto& b : fn.blocks) blkAt[b.start] = b.id;
    const auto resolve = [&](Addr a) -> int {
        const auto it = blkAt.find(a);
        return it == blkAt.end() ? -1 : it->second;
    };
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
                // Same modelability bar as emit_prep: only a recovered
                // jump-table/compare-chain switch (isSwitch AND a real
                // index expr) has a knowable successor set.
                if (t.isSwitch && t.switchIndex) {
                    for (const auto& c : t.switchCases) {
                        const int r = resolve(c.second);
                        if (r >= 0) succ[bi].push_back(r);
                    }
                    const int rd = resolve(t.switchDefault);
                    if (rd >= 0) succ[bi].push_back(rd);
                } else {
                    return false;  // computed goto: CFG unknowable
                }
                break;
            default:
                break;
        }
    }
    return true;
}

// Reachability from the entry plus predecessor lists over the derived
// CFG. reach[]/preds[] are indexed by block position.
void derivePreds(const std::vector<std::vector<int>>& succ, int entry,
                 int n, std::vector<char>& reach,
                 std::vector<std::vector<int>>& preds) {
    reach.assign(n, 0);
    preds.assign(n, {});
    std::vector<int> stack{entry};
    reach[entry] = 1;
    while (!stack.empty()) {
        const int b = stack.back();
        stack.pop_back();
        for (int s : succ[b]) {
            if (s < 0 || s >= n || reach[s]) continue;
            reach[s] = 1;
            stack.push_back(s);
        }
    }
    for (int bi = 0; bi < n; ++bi)
        for (int s : succ[bi])
            if (s >= 0 && s < n) preds[s].push_back(bi);
}

// ---------------------------------------------------------------------
// Phase A: per-function return-constant must-analysis.
// ---------------------------------------------------------------------

// Constant environment: register -> proven 32-bit value. evalConst
// consumes exactly this map shape.
using ConstEnv = std::unordered_map<uint32_t, uint32_t>;

// Must-meet: a register is constant at the merge only when EVERY
// predecessor proves the SAME value.
ConstEnv meetEnv(const ConstEnv& a, const ConstEnv& b) {
    ConstEnv out;
    for (const auto& [r, v] : a) {
        const auto it = b.find(r);
        if (it != b.end() && it->second == v) out.emplace(r, v);
    }
    return out;
}

// Forward transfer for one statement. Mirrors the canonical clobber
// models: Assign defines only dst (evalConst decides const vs unknown),
// Call clobbers every caller-saved register and defines the return
// register with the callee's proven fact (or unknown), Syscall uses the
// exact kernel ABI clobber set, Store defines nothing.
void xferStmtA(ConstEnv& env, const Stmt& s, const ArchInfo& arch,
               const std::unordered_set<uint32_t>& callKill,
               const std::unordered_map<Addr, RetFact>& facts) {
    switch (s.kind) {
        case StmtKind::Assign: {
            if (s.dst == arch.conv.zeroReg) break;  // x0 is pinned to 0
            uint32_t v = 0;
            if (s.value && evalConst(s.value, env, v, arch)) {
                env[s.dst] = v;
            } else {
                env.erase(s.dst);
            }
            break;
        }
        case StmtKind::Call: {
            for (auto it = env.begin(); it != env.end();) {
                if (callKill.count(it->first)) it = env.erase(it);
                else ++it;
            }
            bool has = false;
            uint32_t rv = 0;
            if (s.callee && s.callee->kind == Expr::Kind::Imm) {
                const auto it = facts.find(static_cast<Addr>(s.callee->imm));
                if (it != facts.end() && it->second.known) {
                    has = true;
                    rv = static_cast<uint32_t>(it->second.val);
                }
            }
            // A conditional call (`if (cond) call`) leaves the result
            // register untouched on the not-taken path — the post-state
            // is `cond ? rv : old`, which this env cannot express.
            if (has && !s.cond) env[arch.conv.retReg] = rv;
            else env.erase(arch.conv.retReg);
            break;
        }
        case StmtKind::Syscall: {
            std::unordered_set<uint32_t> sysDefs;
            collectSyscallDefs(s.syscallNum, sysDefs, arch);
            for (auto it = env.begin(); it != env.end();) {
                if (sysDefs.count(it->first)) it = env.erase(it);
                else ++it;
            }
            break;
        }
        case StmtKind::Store:
            break;
    }
}

// Computes fn's return fact against the callee facts from the previous
// fixpoint round. Returns UNKNOWN on any unprovable exit.
RetFact fnReturnFact(const Function& fn,
                     const std::unordered_map<Addr, RetFact>& facts,
                     const ArchInfo& arch) {
    const RetFact none;
    const int n = static_cast<int>(fn.blocks.size());
    if (n <= 0 || n > kMaxBlocks) return none;

    std::vector<std::vector<int>> succ;
    int entry = 0;
    if (!deriveCfg(fn, succ, entry)) return none;

    std::vector<char> reach;
    std::vector<std::vector<int>> preds;
    derivePreds(succ, entry, n, reach, preds);

    // Clobber set shared by every Call transfer in this function; syscall
    // clobbers are per-instruction and use collectSyscallDefs at the site.
    std::unordered_set<uint32_t> callKill;
    for (uint32_t r : arch.regs.intIds())
        if (isCallerSaved(r, arch)) callKill.insert(r);
    for (uint32_t r : arch.regs.fpIds())
        if (isCallerSaved(r, arch)) callKill.insert(r);

    // Must-constant dataflow. in[b] = meet over reachable predecessors'
    // out; out[b] = transfer over the block's statements. Facts are only
    // *removed* by meets and redefs, so iteration converges; the cap is a
    // safety net — a non-converged fixpoint is not a valid must result
    // and the function degrades to UNKNOWN.
    std::vector<ConstEnv> in(n), out(n);
    ConstEnv seed;
    seed[arch.conv.zeroReg] = 0;
    const int iterCap = 4 * n + 64;
    bool converged = false;
    for (int it = 0; it < iterCap; ++it) {
        bool changed = false;
        for (int bi = 0; bi < n; ++bi) {
            if (!reach[bi]) continue;
            ConstEnv nin;
            if (bi == entry) {
                nin = seed;
            } else {
                bool first = true;
                for (int p : preds[bi]) {
                    if (!reach[p]) continue;
                    if (first) {
                        nin = out[p];
                        first = false;
                    } else {
                        nin = meetEnv(nin, out[p]);
                    }
                }
                if (first) nin.clear();
            }
            ConstEnv nout = nin;
            for (const Stmt& s : fn.blocks[bi].stmts)
                xferStmtA(nout, s, arch, callKill, facts);
            if (nin != in[bi] || nout != out[bi]) {
                in[bi] = std::move(nin);
                out[bi] = std::move(nout);
                changed = true;
            }
        }
        if (!changed) {
            converged = true;
            break;
        }
    }
    if (!converged) return none;

    // Every reachable exit must agree on one constant.
    std::unordered_set<Addr> starts;
    for (const auto& b : fn.blocks) starts.insert(b.start);
    bool anyExit = false;
    bool bad = false;
    int32_t result = 0;

    auto mergeVal = [&](int32_t v) -> bool {
        if (!anyExit) {
            anyExit = true;
            result = v;
            return true;
        }
        return result == v;
    };
    auto mergeFact = [&](const RetFact& f) -> bool {
        return f.known && mergeVal(f.val);
    };
    auto factAt = [&](Addr a) -> RetFact {
        const auto it = facts.find(a);
        return it == facts.end() ? RetFact{} : it->second;
    };

    for (int bi = 0; bi < n && !bad; ++bi) {
        if (!reach[bi]) continue;
        const BasicBlock& b = fn.blocks[bi];
        const Terminator& t = b.term;
        switch (t.kind) {
            case TermKind::Return: {
                if (t.trap) break;  // not a normal value-returning exit
                if (t.retIsFp) {
                    bad = true;  // FP return: int constants cannot describe it
                    break;
                }
                if (t.retVal) {
                    uint32_t v = 0;
                    if (!evalConst(t.retVal, out[bi], v, arch) ||
                        !mergeVal(static_cast<int32_t>(v)))
                        bad = true;
                } else {
                    // Bare return reads the result register implicitly.
                    const auto it = out[bi].find(arch.conv.retReg);
                    if (it == out[bi].end() ||
                        !mergeVal(static_cast<int32_t>(it->second)))
                        bad = true;
                }
                break;
            }
            case TermKind::TailCall:
                if (!mergeFact(factAt(t.target))) bad = true;
                break;
            case TermKind::CondJump:
                // Function-leaving edges are conditional tail calls.
                if (!starts.count(t.target) && !mergeFact(factAt(t.target)))
                    bad = true;
                if (!bad && !starts.count(t.fallthrough) &&
                    !mergeFact(factAt(t.fallthrough)))
                    bad = true;
                break;
            case TermKind::Jump:
                if (!starts.count(t.target) && !mergeFact(factAt(t.target)))
                    bad = true;
                break;
            case TermKind::Fall:
                if (!starts.count(b.end) && !mergeFact(factAt(b.end)))
                    bad = true;
                break;
            default:
                break;
        }
    }
    if (bad || !anyExit) return none;
    return RetFact{true, result};
}

// ---------------------------------------------------------------------
// Phase B: caller-side return-register constant substitution.
// ---------------------------------------------------------------------

// The tracked fact: does the return register provably hold `val` here?
struct A0Fact {
    bool known = false;
    int32_t val = 0;
};

A0Fact meetA0(const A0Fact& a, const A0Fact& b) {
    if (a.known && b.known && a.val == b.val) return a;
    return A0Fact{};
}

// Forward transfer for the return register only. Assigns to retReg
// re-evaluate with the incoming fact as the sole known register (so
// `a0 = a0 + 1` and pure-immediate defs still fold); Calls redefine it
// with the callee's fact; Syscalls and unproven callees clear it.
void xferA0(A0Fact& st, const Stmt& s, const ArchInfo& arch,
            const std::unordered_map<Addr, RetFact>& facts) {
    switch (s.kind) {
        case StmtKind::Assign:
            if (s.dst == arch.conv.retReg) {
                std::unordered_map<uint32_t, uint32_t> env;
                if (st.known) env[arch.conv.retReg] =
                    static_cast<uint32_t>(st.val);
                uint32_t v = 0;
                if (s.value && evalConst(s.value, env, v, arch)) {
                    st.known = true;
                    st.val = static_cast<int32_t>(v);
                } else {
                    st.known = false;
                }
            }
            break;
        case StmtKind::Call:
            st.known = false;
            // A conditional call does not always produce the callee's
            // result — on the not-taken path the return register keeps
            // its previous (unproven) value.
            if (!s.cond && s.callee && s.callee->kind == Expr::Kind::Imm) {
                const auto it = facts.find(static_cast<Addr>(s.callee->imm));
                if (it != facts.end() && it->second.known) {
                    st.known = true;
                    st.val = it->second.val;
                }
            }
            break;
        case StmtKind::Syscall:
            st.known = false;
            break;
        case StmtKind::Store:
            break;
    }
}

// Rewrites reads of the return register inside `fn` wherever the
// must-analysis proves it constant. Same contract as seedParamConsts:
// returns true only on real change AND a stable emitted signature.
bool seedReturnConsts(Function& fn,
                      const std::unordered_map<Addr, RetFact>& facts,
                      const ArchInfo& arch) {
    const int n = static_cast<int>(fn.blocks.size());
    if (n <= 0 || n > kMaxBlocks) return false;

    std::vector<std::vector<int>> succ;
    int entry = 0;
    if (!deriveCfg(fn, succ, entry)) return false;

    std::vector<char> reach;
    std::vector<std::vector<int>> preds;
    derivePreds(succ, entry, n, reach, preds);

    const uint32_t retReg = arch.conv.retReg;

    // in[b] = meet over reachable predecessors' out (UNKNOWN at entry:
    // a0 arrives as a live-in parameter). Transfer can both set and clear
    // the fact, so — unlike the mask analysis in callconsts — this
    // fixpoint must prove convergence before its results are trusted.
    std::vector<A0Fact> in(n), out(n);
    const int iterCap = 4 * n + 64;
    bool converged = false;
    for (int it = 0; it < iterCap; ++it) {
        bool changed = false;
        for (int bi = 0; bi < n; ++bi) {
            if (!reach[bi]) continue;
            A0Fact nin;
            if (bi != entry) {
                bool first = true;
                for (int p : preds[bi]) {
                    if (!reach[p]) continue;
                    if (first) {
                        nin = out[p];
                        first = false;
                    } else {
                        nin = meetA0(nin, out[p]);
                    }
                }
            }
            A0Fact nout = nin;
            for (const Stmt& s : fn.blocks[bi].stmts)
                xferA0(nout, s, arch, facts);
            if (nin.known != in[bi].known || nin.val != in[bi].val ||
                nout.known != out[bi].known || nout.val != out[bi].val) {
                in[bi] = nin;
                out[bi] = nout;
                changed = true;
            }
        }
        if (!changed) {
            converged = true;
            break;
        }
    }
    if (!converged) return false;

    // Cheap pre-check: skip the snapshot/rewrite when no reachable point
    // can hold a proven constant (no incoming fact and no statement that
    // could produce one).
    bool anySeed = false;
    for (int bi = 0; bi < n && !anySeed; ++bi) {
        if (!reach[bi]) continue;
        if (in[bi].known) {
            anySeed = true;
            break;
        }
        for (const Stmt& s : fn.blocks[bi].stmts) {
            if (s.kind == StmtKind::Call && s.callee &&
                s.callee->kind == Expr::Kind::Imm) {
                const auto it =
                    facts.find(static_cast<Addr>(s.callee->imm));
                if (it != facts.end() && it->second.known) {
                    anySeed = true;
                    break;
                }
            }
            if (s.kind == StmtKind::Assign && s.dst == retReg) {
                anySeed = true;  // potential Imm/self-referential def
                break;
            }
        }
    }
    if (!anySeed) return false;

    Function orig = fn;
    const Signature sigBefore = analyzeSignature(fn, arch);
    bool replaced = false;

    for (int bi = 0; bi < n; ++bi) {
        if (!reach[bi]) continue;
        BasicBlock& b = fn.blocks[bi];
        A0Fact st = in[bi];
        for (Stmt& s : b.stmts) {
            // Substitute BEFORE the transfer: the statement's own reads
            // observe the pre-statement value, its definition (if any)
            // applies afterwards.
            if (st.known && countStmtRegReads(s, retReg, arch) > 0) {
                replaceStmtRegRead(s, retReg, Expr::makeImm(st.val), arch);
                replaced = true;
            }
            xferA0(st, s, arch, facts);
        }
        if (st.known) {
            if (countTermRegReads(b.term, retReg, arch) > 0) {
                replaceTermRegRead(b.term, retReg,
                                   Expr::makeImm(st.val), arch);
                replaced = true;
            }
            // Materialize `return <const>` for a bare return whose a0
            // read is proven — unless the block already returns a call
            // result directly (retResult), where the emitter prints
            // `return f(...)` and ignores retVal.
            const bool viaCall =
                !b.stmts.empty() && b.stmts.back().kind == StmtKind::Call &&
                b.stmts.back().retResult;
            if (b.term.kind == TermKind::Return && !b.term.retVal &&
                !b.term.trap && !b.term.retIsFp && !viaCall) {
                b.term.retVal = Expr::makeImm(st.val);
                replaced = true;
            }
        }
    }
    if (!replaced) return false;

    // Re-simplify so substituted constants drive the usual folds — same
    // treatment seedParamConsts gives mutated callees.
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

// True when `fns` plausibly contains every function (same coverage
// contract as callconsts.cpp): all defined function symbols present and
// the entry point inside a built function.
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

}  // namespace

void propagateReturnConstantsImpl(std::vector<Function>& fns,
                                  const ArchInfo& arch,
                                  const ProgramView* elf) {
    if (fns.size() < 2) return;
    if (elf && !coverageComplete(fns, *elf)) return;

    // Phase A fixpoint: callee return facts. Each round recomputes every
    // function against the previous round's facts; facts only move
    // UNKNOWN -> CONST, so the iteration is monotone and sound even when
    // the round cap truncates a deep chain (incomplete, never wrong).
    std::unordered_map<Addr, RetFact> facts;
    for (int round = 0; round < kMaxRounds; ++round) {
        std::unordered_map<Addr, RetFact> next;
        bool changed = false;
        for (const auto& fn : fns) {
            RetFact f = fnReturnFact(fn, facts, arch);
            const auto it = facts.find(fn.address);
            const bool same =
                it != facts.end() && it->second.known == f.known &&
                (!f.known || it->second.val == f.val);
            if (!same) changed = true;
            next[fn.address] = f;
        }
        facts = std::move(next);
        if (!changed) break;
    }

    // Phase B: substitute proven return-register constants at use sites.
    for (auto& fn : fns) seedReturnConsts(fn, facts, arch);
}

}  // namespace detail

void propagateReturnConstants(std::vector<Function>& fns,
                              const ArchInfo& arch,
                              const ProgramView* elf) {
    detail::propagateReturnConstantsImpl(fns, arch, elf);
}

}  // namespace dc
