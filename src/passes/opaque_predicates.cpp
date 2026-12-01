#include "passes_internal.hpp"

#include "dc/smt.hpp"
#include "dc/smt_expr.hpp"

namespace dc {
namespace {

// Opaque-predicate elimination budgets. Each candidate condition costs up
// to two solver checks() (one per polarity); non-constant conditions — the
// common case — always pay both. The per-function predicate cap and the
// per-check timeout bound worst-case solver time the same way switch.cpp's
// Attempt D does (kSmtTimeoutMs = 100ms there).
constexpr unsigned kOpaqueTimeoutMs = 100;
constexpr int kMaxPredicatesPerFn = 32;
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

// Opaque predicate elimination: folds CondJump terminators whose
// condition is provably constant for EVERY input — the classic
// deobfuscation case (`x*x >= 0`-style MBA identities, sign tricks, etc.).
//
// Proof method: the condition is lowered to a Z3 bitvector formula by
// SmtExprTranslator with every Reg/Ssa leaf mapped to a fresh
// uninterpreted solver variable. With NO path assumptions asserted, an
// UNSAT result for `cond != 0` proves the condition is false on every
// input (opaque-false), and UNSAT for `!(cond != 0)` proves it is true on
// every input (opaque-true). Because the proof quantifies over all leaf
// values, it is unconditional — no reaching-definitions or path-condition
// encoding is attempted here (that is a later increment).
//
// Only Unsat answers are trusted: Sat means a counterexample input exists
// (not constant), Unknown (timeout) and untranslatable expressions (Load,
// FP nodes, Opaque, Intrinsic, CSR — the translator fails honestly with
// nullptr) leave the terminator untouched.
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
    const bool dbg = getenv("DC_OPAQUE_DEBUG") != nullptr;
    std::optional<SmtSolver> smt;
    int tried = 0;

    for (int i = 0; i < n; ++i) {
        BasicBlock& block = fn.blocks[i];
        Terminator& term = block.term;
        if (term.kind != TermKind::CondJump || !term.cond) continue;
        if (tried >= kMaxPredicatesPerFn) break;
        ++tried;

        int nodes = 0;
        if (!condWithinBudget(term.cond, 0, nodes)) continue;

        if (!smt) {
            auto sr = SmtSolver::create();
            if (!sr.ok) return;  // no solver: nothing can be proven
            sr.value.setTimeoutMs(kOpaqueTimeoutMs);
            smt.emplace(std::move(sr.value));
        }
        // One translator per proof obligation (see smt_expr.hpp): fresh
        // leaf variables per condition keep obligations independent.
        SmtExprTranslator tr(*smt, word, nullptr);
        Z3_ast cb = tr.toBool(term.cond);  // Bool: "cond != 0" (taken edge)
        if (dbg)
            std::fprintf(stderr, "[opaque] fn=%s blk=%d toBool=%s cond=%s\n",
                         fn.name.c_str(), i, cb ? "ok" : "FAIL",
                         formatExpr(term.cond, arch).c_str());
        if (!cb) continue;                // honest failure: no proof

        // First polarity: can `cond != 0` ever hold? UNSAT => always false
        // => the fallthrough edge is the only live one.
        smt->push();
        smt->assertFormula(cb);
        const SmtSolver::Status stPos = smt->check();
        smt->pop();
        if (stPos == SmtSolver::Status::Unknown) continue;

        bool toTaken = false;   // false = fold to fallthrough
        if (stPos == SmtSolver::Status::Sat) {
            // A satisfying input exists; the condition is constant only
            // if the opposite polarity is UNSAT (always true).
            smt->push();
            smt->assertFormula(smt->booleanNot(cb));
            const SmtSolver::Status stNeg = smt->check();
            smt->pop();
            if (stNeg != SmtSolver::Status::Unsat) continue;
            toTaken = true;
        }
        // stPos == Unsat falls through here: cond is always false.
        const Addr dest = toTaken ? term.target : term.fallthrough;
        if (dbg)
            std::fprintf(stderr, "[opaque] fn=%s blk=%d FOLD %s -> 0x%lx\n",
                         fn.name.c_str(), i, toTaken ? "taken" : "fall",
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
}

}  // namespace dc
