#include "passes_internal.hpp"

#include "dc/smt.hpp"
#include "dc/smt_expr.hpp"

#include <chrono>

namespace dc {
using namespace detail;

namespace {

// Opaque-predicate elimination budgets. Each candidate condition costs up
// to two solver checks() (one per polarity); non-constant conditions — the
// common case — always pay both. The per-function predicate cap and the
// per-check timeout bound worst-case solver time the same way switch.cpp's
// Attempt D does (kSmtTimeoutMs = 100ms there).
constexpr unsigned kOpaqueTimeoutMs = 100;
constexpr int kMaxPredicatesPerFn = 32;
// Total solver checks per function, unconditional AND path-sensitive
// retries combined (same <=64 bound solverDeobfuscateFunction uses).
// Path retries are only attempted while at least two checks remain.
constexpr int kMaxSolverChecksPerFn = 64;
// Translation/recursion guard: conditions deeper or wider than this are
// left to the structurer rather than risking unbounded re-traversal inside
// the translator. Expr is hash-consed, so a DAG can have exponentially many
// root-to-leaf paths; the node counter bounds total visits (each visit is
// O(1) and &&-short-circuiting aborts the walk at the budget).
constexpr int kMaxCondDepth = 64;
constexpr int kMaxCondNodes = 1024;

// Returns false when the expression exceeds the depth or node budget.
bool condWithinBudget(const ExprPtr& e, int depth, int& nodes) {
    if (!e || depth > kMaxCondDepth || nodes > kMaxCondNodes) return false;
    ++nodes;
    switch (e->kind) {
        case Expr::Kind::Bin:
        case Expr::Kind::Select:
        case Expr::Kind::Fma:
        case Expr::Kind::Concat:
        case Expr::Kind::Flag:
            return condWithinBudget(e->lhs, depth + 1, nodes) &&
                   condWithinBudget(e->rhs, depth + 1, nodes) &&
                   (e->kind != Expr::Kind::Select ||
                    condWithinBudget(e->selElse, depth + 1, nodes));
        case Expr::Kind::Un:
        case Expr::Kind::Load:
        case Expr::Kind::Extract:
        case Expr::Kind::ZeroExt:
        case Expr::Kind::SignExt:
            return condWithinBudget(e->lhs, depth + 1, nodes);
        case Expr::Kind::Intrinsic:
            for (const auto& a : e->args)
                if (!condWithinBudget(a, depth + 1, nodes)) return false;
            return true;
        default:
            return true;
    }
}

}  // namespace

// Defined in src/passes/switch.cpp: Attempt D's dominating guard-chain
// collector. It walks CondJump predecessors that share one default-side
// successor and proves (sole-predecessor domination) that every path to
// `dispatch` traverses each guard's continue edge — returning the guards
// outermost-first with the polarity of the edge toward `dispatch`.
// Reused verbatim so the path-sensitive retry below asserts exactly the
// conditions switch recovery already relies on, with the identical
// polarity encoding. Returns false on irreducible/ambiguous CFGs; callers
// must then discard any partial output and stay unconditional-only.
bool collectGuardChainDeep(Function& fn, BasicBlock& dispatch,
                           const std::unordered_map<Addr, int>& blockAt,
                           std::vector<GuardStep>& guards,
                           Addr& defaultAddr, const ArchInfo& arch);

// Opaque predicate elimination: folds CondJump terminators whose
// condition is provably constant for EVERY input — the classic
// deobfuscation case (`x*x >= 0`-style MBA identities, sign tricks, etc.).
//
// Proof method: the condition is lowered to a Z3 bitvector formula by
// SmtExprTranslator with every Reg/Ssa leaf mapped to a fresh
// uninterpreted solver variable. With NO path assumptions asserted, an
// UNSAT result for `cond != 0` proves the condition is false on every
// input (opaque-false), and UNSAT for `!(cond != 0)` proves it is true on
// every input (opaque-true).
//
// Ssa leaves are proof-safe here, unconditionally AND under the path
// retry: SmtExprTranslator keys each version id to ONE solver variable
// ("s<id>"), and an SSA version is a single immutable value, so the
// variable is exact — for unconditional proofs every version is simply
// universally quantified (UNSAT over all assignments covers every
// execution), while for path retries the same translator keys guard and
// predicate occurrences of a version identically and
// substRegEnvTainted passes Ssa nodes through untouched, so a shared
// version still denotes one value on both sides of the proof. Distinct
// version ids stay independent variables — conservative, never unsound.
//
// Path-sensitive retry: when the unconditional proof fails (Sat on both
// polarities, or Unknown), the pass retries once under the PATH
// CONDITION — the conjunction of the continue-edge polarities of the
// CondJump guard chain that dominates this block, collected by
// collectGuardChainDeep (the same machinery switch.cpp's Attempt D uses,
// including its sole-predecessor domination proof). Guard and predicate
// expressions are composed through per-block register environments into
// chain-entry register space before translation (Attempt D's discipline),
// so a Reg leaf denotes the same value on both sides of the proof. The
// asserted conditions are EXACTLY the guard polarities on the edges that
// reach this block — no other assumptions are invented. A fold under the
// path condition is marked "FOLD-PATH" in DC_OPAQUE_DEBUG output (the IR
// has no per-terminator provenance field to carry the mark further).
//
// Honesty rules, unchanged in spirit: only UNSAT counts as proof. Under
// a nonempty path BOTH polarities are queried whenever the first is
// UNSAT — `path ∧ cond` UNSAT together with `path ∧ ¬cond` UNSAT means
// the path itself is vacuous (dead guard chain), which proves nothing,
// so that case is rejected. Sat means a counterexample execution
// exists, Unknown (timeout) and untranslatable expressions (Load, FP
// nodes, Opaque, Intrinsic, CSR — the translator fails honestly with
// nullptr) leave the terminator untouched. Irreducible CFGs or missing
// dominator structure make collectGuardChainDeep fail, in which case the
// unconditional verdict stands.
//
// Budgets: at most kMaxPredicatesPerFn predicates per function, each
// check() capped at kOpaqueTimeoutMs, and at most kMaxSolverChecksPerFn
// solver checks TOTAL per function — path retries share the same counter
// and are skipped once fewer than two checks remain.
//
// Fold mechanics mirror foldPathConditions: the CondJump becomes a Jump
// (or TailCall when the surviving edge leaves the function) and succ is
// retargeted; the dead arm simply loses a predecessor and is left for the
// structurer to skip, exactly like path-condition folds.
//
// Function-leaving edges need no special-casing: when the surviving edge
// stays inside the function the terminator becomes a plain Jump
// (argCount/fpArgCount are reset — they describe the leaving-edge call);
// when it leaves, the terminator becomes a TailCall keeping argCount,
// exactly like foldPathConditions.
void foldOpaquePredicates(Function& fn, const ArchInfo& arch) {
    const int n = static_cast<int>(fn.blocks.size());
    if (n == 0) return;

    std::unordered_map<Addr, int> blockAt;   // start addr -> block id
    std::unordered_map<int, int> posOfId;    // block id -> position
    bool any = false;
    for (int i = 0; i < n; ++i) {
        blockAt[fn.blocks[i].start] = fn.blocks[i].id;
        posOfId[fn.blocks[i].id] = i;
        const Terminator& t = fn.blocks[i].term;
        if (t.kind == TermKind::CondJump && t.cond) any = true;
    }
    if (!any) return;

    const unsigned word = wordBits(arch);
    // DC_OPAQUE_DEBUG=1 prints per-predicate translation/fold diagnostics
    // on stderr — the measurement hook for fold-rate reporting.
    auto envSet = [](const char* name) {
#ifdef _MSC_VER
        char* buf = nullptr;
        size_t len = 0;
        const bool set = (_dupenv_s(&buf, &len, name) == 0 && buf != nullptr);
        std::free(buf);
        return set;
#else
        return getenv(name) != nullptr;
#endif
    };
    const bool dbg = envSet("DC_OPAQUE_DEBUG");
    const bool prof = envSet("DC_OPAQUE_PROFILE");
    double chainMs = 0, envMs = 0, transMs = 0, sampleMs = 0, solveMs = 0;
    int uncondFiltered = 0, pathFiltered = 0, dupRaw = 0;
    std::unordered_set<const Expr*> seenRaw;
    std::unordered_map<const Expr*, SmtSolver::Status> uncondPosCache;
    std::unordered_map<const Expr*, SmtSolver::Status> uncondNegCache;
    const auto now = [] { return std::chrono::steady_clock::now(); };
    const auto lap = [&](double& slot, std::chrono::steady_clock::time_point t0) {
        if (prof)
            slot += std::chrono::duration<double, std::milli>(now() - t0).count();
    };
    std::optional<SmtSolver> smt;
    int tried = 0;
    // Every solver check() — unconditional or path retry — counts here.
    int checksUsed = 0;
    auto countedCheck = [&]() -> SmtSolver::Status {
        ++checksUsed;
        const auto t0 = now();
        const auto st = smt->check();
        lap(solveMs, t0);
        return st;
    };

    for (int i = 0; i < n; ++i) {
        BasicBlock& block = fn.blocks[i];
        Terminator& term = block.term;
        if (term.kind != TermKind::CondJump || !term.cond) continue;
        if (tried >= kMaxPredicatesPerFn) break;
        ++tried;
        if (!seenRaw.insert(term.cond.get()).second) ++dupRaw;

        int nodes = 0;
        if (!condWithinBudget(term.cond, 0, nodes)) continue;

        if (!smt) {
            auto sr = SmtSolver::create();
            if (!sr.ok) return;  // no solver: nothing can be proven
            sr.value.setTimeoutMs(solverTimeoutMs(kOpaqueTimeoutMs));
            smt.emplace(std::move(sr.value));
        }
        // proof: 0 = unproven, 1 = always false (fold fallthrough),
        //        2 = always true (fold taken).
        int proof = 0;
        bool pathProven = false;

        // Unconditional proof (unchanged semantics): first polarity asks
        // whether `cond != 0` can ever hold; UNSAT => always false.
        // Concrete samples for both polarities exactly refute every
        // unconditional constancy proof. They replace two certainly-Sat
        // solver checks; keep the budget accounting identical.
        const auto sampleT0 = now();
        const bool uncondImpossible =
            detail::concreteSampleFilterEnabled(2) &&
            detail::concreteBoolBothSatisfiable(term.cond, {}, word);
        lap(sampleMs, sampleT0);
        if (uncondImpossible) { checksUsed += 2; ++uncondFiltered; }
        SmtSolver::Status stPos = SmtSolver::Status::Unknown;
        if (!uncondImpossible) {
            // Delay the expensive Z3 translation until concrete sampling has
            // failed to refute unconditional constancy. A both-satisfiable
            // raw condition can still become constant under a dominating path,
            // so the path retry below remains unchanged.
            SmtExprTranslator tr(*smt, word, nullptr);
            const auto trT0 = now();
            Z3_ast cb = tr.toBool(term.cond);
            lap(transMs, trT0);
            if (dbg)
                std::fprintf(stderr, "[opaque] fn=%s blk=%d toBool=%s cond=%s\n",
                             fn.name.c_str(), i, cb ? "ok" : "FAIL",
                             formatExpr(term.cond, arch).c_str());
            if (!cb) continue;
            if (const auto it = uncondPosCache.find(term.cond.get());
                it != uncondPosCache.end()) {
                ++checksUsed;  // preserve the original budget accounting
                stPos = it->second;
            } else {
                smt->push();
                smt->assertFormula(cb);
                stPos = countedCheck();
                smt->pop();
                uncondPosCache.emplace(term.cond.get(), stPos);
            }
            if (stPos == SmtSolver::Status::Unsat) {
                proof = 1;
            } else if (stPos == SmtSolver::Status::Sat) {
                // A satisfying input exists; the condition is constant only
                // if the opposite polarity is UNSAT (always true).
                SmtSolver::Status stNeg;
                if (const auto it = uncondNegCache.find(term.cond.get());
                    it != uncondNegCache.end()) {
                    ++checksUsed;  // preserve the original budget accounting
                    stNeg = it->second;
                } else {
                    smt->push();
                    smt->assertFormula(smt->booleanNot(cb));
                    stNeg = countedCheck();
                    smt->pop();
                    uncondNegCache.emplace(term.cond.get(), stNeg);
                }
                if (stNeg == SmtSolver::Status::Unsat) proof = 2;
            }
        }
        // stPos == Unknown (timeout) leaves proof == 0, exactly like the
        // old `continue` — except that Sat/Unknown failures now get one
        // path-sensitive retry below.

        // ---- Path-sensitive retry ------------------------------------
        // Only when the unconditional proof failed AND at least two
        // solver checks remain in the per-function budget (a retry costs
        // at most two). collectGuardChainDeep failing (irreducible CFG,
        // ambiguous predecessors, missing default edge) leaves the
        // unconditional verdict untouched.
        if (proof == 0 && checksUsed + 2 <= kMaxSolverChecksPerFn) {
            std::vector<GuardStep> guards;
            Addr guardDef = 0;
            const auto chainT0 = now();
            if (collectGuardChainDeep(fn, block, blockAt, guards,
                                      guardDef, arch)) {
                lap(chainMs, chainT0);
                // Compose register environments along the EXECUTION path
                // (outermost guard -> ... -> innermost -> this block),
                // the identical discipline switch.cpp Attempt D uses:
                // `acc` maps reg -> expr over chain-entry regs (nullptr =
                // clobbered/unknown); each block's exprEnvFromStmts is
                // lifted into entry-reg space through `acc`. Without
                // this, a Reg leaf rewritten mid-chain would denote two
                // different values under one solver variable — both
                // weakening proofs and risking a vacuous path.
                SmtExprTranslator ptr(*smt, word, nullptr);
                std::unordered_map<uint32_t, ExprPtr> acc;
                std::vector<Z3_ast> path;
                std::vector<std::pair<ExprPtr, bool>> pathExprs;
                bool exprOk = true;

                auto composeThrough =
                    [&](const std::unordered_map<uint32_t, ExprPtr>& inner,
                        const std::unordered_map<uint32_t, ExprPtr>& outer) {
                        auto out = outer;
                        for (const auto& [r, v] : inner)
                            out[r] = v ? substRegEnvTainted(v, outer, arch)
                                       : nullptr;
                        return out;
                    };

                auto execBlock = [&](const std::vector<Stmt>& stmts,
                                     const GuardStep* gs) {
                    if (!exprOk) return;
                    auto t0 = now();
                    acc = composeThrough(exprEnvFromStmts(stmts, arch), acc);
                    lap(envMs, t0);
                    if (!gs) return;
                    if (!gs->block->term.cond) {
                        exprOk = false;
                        return;
                    }
                    // The guard condition reads post-statement values,
                    // i.e. the environment `acc` now holds; the asserted
                    // polarity is the edge that continues toward this
                    // block (continueOnTaken ? cond : !cond).
                    t0 = now();
                    ExprPtr c =
                        substRegEnvTainted(gs->block->term.cond, acc, arch);
                    lap(envMs, t0);
                    t0 = now();
                    Z3_ast g = c ? ptr.toBool(c) : nullptr;
                    lap(transMs, t0);
                    if (!g) {
                        exprOk = false;
                        return;
                    }
                    path.push_back(gs->continueOnTaken ? g
                                                       : smt->booleanNot(g));
                    pathExprs.emplace_back(c, gs->continueOnTaken);
                };

                for (const GuardStep& gs : guards) execBlock(gs.block->stmts, &gs);
                execBlock(block.stmts, nullptr);

                Z3_ast pcb = nullptr;
                ExprPtr pc;
                if (exprOk) {
                    // The predicate reads post-statement values of its
                    // own block — `acc` after execBlock above. The
                    // substituted form is re-budgeted: env composition
                    // can grow the expression past the translation guard.
                    auto t0 = now();
                    pc = substRegEnvTainted(term.cond, acc, arch);
                    lap(envMs, t0);
                    int pnodes = 0;
                    if (!pc || !condWithinBudget(pc, 0, pnodes)) {
                        exprOk = false;
                    } else {
                        t0 = now();
                        pcb = ptr.toBool(pc);
                        lap(transMs, t0);
                        if (!pcb) exprOk = false;
                    }
                }

                const auto pathSampleT0 = now();
                const bool bothOnPath =
                    exprOk && !path.empty() &&
                    detail::concreteSampleFilterEnabled(2) &&
                    detail::concreteBoolBothSatisfiable(pc, pathExprs, word);
                lap(sampleMs, pathSampleT0);
                if (bothOnPath) {
                    ++pathFiltered;
                    // Both path-conditioned polarities have concrete
                    // models: the skipped proof would have cost two checks.
                    checksUsed += 2;
                }
                if (exprOk && !path.empty() && !bothOnPath) {
                    // Assert ONLY the dominating guard polarities. Both
                    // polarities of the predicate are then queried under
                    // that context; when the first is UNSAT the second
                    // check distinguishes "constant under path" from a
                    // vacuous (UNSAT) path condition — the latter proves
                    // nothing and is rejected.
                    smt->push();
                    for (Z3_ast f : path) smt->assertFormula(f);
                    smt->push();
                    smt->assertFormula(pcb);
                    const SmtSolver::Status stA = countedCheck();
                    smt->pop();
                    if (stA == SmtSolver::Status::Unsat) {
                        smt->push();
                        smt->assertFormula(smt->booleanNot(pcb));
                        const SmtSolver::Status stB = countedCheck();
                        smt->pop();
                        if (stB == SmtSolver::Status::Sat) {
                            // path ∧ pcb UNSAT, path ∧ ¬pcb SAT: pcb is
                            // false on every execution that can reach
                            // this block -> fold to fallthrough.
                            proof = 1;
                            pathProven = true;
                        }
                        // stB Unsat: path vacuous -> no proof.
                        // stB Unknown: honest abort.
                    } else if (stA == SmtSolver::Status::Sat) {
                        smt->push();
                        smt->assertFormula(smt->booleanNot(pcb));
                        const SmtSolver::Status stB = countedCheck();
                        smt->pop();
                        if (stB == SmtSolver::Status::Unsat) {
                            // pcb holds on every path-reaching
                            // execution -> fold to taken.
                            proof = 2;
                            pathProven = true;
                        }
                    }
                    // stA Unknown: honest abort, no fold.
                    smt->pop();
                }
            }
        }

        if (proof == 0) continue;
        const bool toTaken = (proof == 2);
        const Addr dest = toTaken ? term.target : term.fallthrough;
        if (dbg)
            std::fprintf(stderr, "[opaque] fn=%s blk=%d FOLD%s %s -> 0x%lx\n",
                         fn.name.c_str(), i, pathProven ? "-PATH" : "",
                         toTaken ? "taken" : "fall",
                         (unsigned long)dest);
        if (dest == 0) continue;  // degenerate edge: leave untouched
        auto dit = blockAt.find(dest);
        if (dit == blockAt.end()) {
            // Surviving edge leaves the function: model as a tail call
            // (same convention as foldPathConditions). argCount/fpArgCount
            // still describe this edge's call — keep them.
            term.kind = TermKind::TailCall;
        } else {
            term.kind = TermKind::Jump;
            // Internal edge: the arg counts described leaving-edge calls
            // that no longer exist.
            term.argCount = -1;
            term.fpArgCount = -1;
        }
        term.target = dest;
        term.fallthrough = 0;
        term.cond.reset();
        term.tailArgs.clear();
        block.succ.clear();
        if (dit != blockAt.end()) {
            const auto pit = posOfId.find(dit->second);
            if (pit != posOfId.end() && pit->second >= 0)
                block.succ.push_back(fn.blocks[pit->second].id);
        }
    }
    if (prof)
        std::fprintf(stderr,
                     "[opaque-prof] fn=%s pred=%d checks=%d uf=%d pf=%d dup=%d chain=%.3f env=%.3f trans=%.3f sample=%.3f solve=%.3f\n",
                     fn.name.c_str(), tried, checksUsed, uncondFiltered, pathFiltered, dupRaw,
                     chainMs, envMs, transMs, sampleMs, solveMs);
}

}  // namespace dc
