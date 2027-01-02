#pragma once

// Thin RAII wrapper over the vendored Z3 C API (third_party/z3, MIT).
//
// Scope: what path-sensitive analysis needs — bitvector sorts/terms,
// solver assertions, sat/unsat checks, and model reads. The wrapper owns
// one Z3_context + one Z3_solver; every Z3_ast it hands out is inc_ref'ed
// and released with the wrapper, so callers may stash terms freely for
// the wrapper's lifetime. Terms remain valid only while the wrapper
// lives — copy/move the wrapper, not raw terms, across scopes.
//
// Errors are reported through dc::Result (result.hpp); Z3 itself
// signals fatal conditions by throwing C++ exceptions internally, which
// this wrapper deliberately does NOT catch — matching the rest of dc,
// callers treat solver failures as fatal to the analysis, not recoverable
// per-function errors.

#include "dc/result.hpp"

#include <z3.h>

#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace dc {

class SmtSolver {
public:
    // Solver check outcome.
    enum class Status { Sat, Unsat, Unknown };

    // Creates a solver. The Z3 context/config behind it is recycled from
    // a per-thread cache when one is idle (context construction dominates
    // short queries); the Z3_solver itself is always fresh, so no
    // assertions carry over. Fails only if Z3 cannot allocate the context
    // (OOM) — surfaced via Result::error.
    static Result<SmtSolver> create();

    // Default-constructs an EMPTY solver (needed by Result<SmtSolver>'s
    // payload slot). Only solvers from create() are usable; calling term
    // methods on an empty solver is a contract violation.
    SmtSolver() = default;

    ~SmtSolver();
    SmtSolver(SmtSolver&&) noexcept;
    SmtSolver& operator=(SmtSolver&&) noexcept;
    SmtSolver(const SmtSolver&) = delete;
    SmtSolver& operator=(const SmtSolver&) = delete;

    // ------------------------------------------------------------------
    // Sorts and terms. Every returned Z3_ast is owned by this wrapper
    // (inc_ref'ed) and stays valid until destruction.
    // ------------------------------------------------------------------

    // An `n`-bit bitvector sort (n > 0). Sorts are cached per-width.
    Z3_sort bvSort(unsigned bits);

    // A fresh uninterpreted `n`-bit variable named `name`.
    Z3_ast bvVar(std::string_view name, unsigned bits);

    // An `n`-bit constant. `value` is interpreted modulo 2^n; for n > 64
    // it is truncated to its low 64 bits — use bvConstStr for full width.
    Z3_ast bvConst(uint64_t value, unsigned bits);

    // Full-width constant from a decimal numeral string of arbitrary
    // width (e.g. "18446744073709551615" for 2^64-1). Z3_mk_numeral also
    // accepts "#x.."/"#b.." literals, but decimal is the tested path.
    Z3_ast bvConstStr(std::string_view numeral, unsigned bits);

    // Boolean constants (assertions are Bool-sorted formulas).
    Z3_ast boolean(bool value);

    // ------------------------------------------------------------------
    // Bitvector term constructors. Binary ops require operands of the
    // same sort; comparisons return Bool-sorted formulas.
    // ------------------------------------------------------------------
    Z3_ast bvAdd(Z3_ast a, Z3_ast b);
    Z3_ast bvSub(Z3_ast a, Z3_ast b);
    Z3_ast bvMul(Z3_ast a, Z3_ast b);
    Z3_ast bvNeg(Z3_ast a);
    Z3_ast bvUDiv(Z3_ast a, Z3_ast b);
    Z3_ast bvSDiv(Z3_ast a, Z3_ast b);
    Z3_ast bvURem(Z3_ast a, Z3_ast b);
    Z3_ast bvSRem(Z3_ast a, Z3_ast b);
    Z3_ast bvAnd(Z3_ast a, Z3_ast b);
    Z3_ast bvOr(Z3_ast a, Z3_ast b);
    Z3_ast bvXor(Z3_ast a, Z3_ast b);
    Z3_ast bvNot(Z3_ast a);
    // Shift amounts are themselves bitvectors of the same width.
    Z3_ast bvShl(Z3_ast a, Z3_ast b);
    Z3_ast bvLShR(Z3_ast a, Z3_ast b);   // logical (zero-fill)
    Z3_ast bvAShr(Z3_ast a, Z3_ast b);   // arithmetic (sign-fill)

    // Unsigned and signed comparisons (BV operands, Bool result).
    Z3_ast bvUlt(Z3_ast a, Z3_ast b);
    Z3_ast bvUle(Z3_ast a, Z3_ast b);
    Z3_ast bvUgt(Z3_ast a, Z3_ast b);
    Z3_ast bvUge(Z3_ast a, Z3_ast b);
    Z3_ast bvSlt(Z3_ast a, Z3_ast b);
    Z3_ast bvSle(Z3_ast a, Z3_ast b);
    Z3_ast bvSgt(Z3_ast a, Z3_ast b);
    Z3_ast bvSge(Z3_ast a, Z3_ast b);

    // Structural ops: extract [hi:lo], concat (hi:lo ordering),
    // zero/sign extension, and if-then-else (cond is Bool, arms same sort).
    Z3_ast bvExtract(unsigned hi, unsigned lo, Z3_ast a);
    Z3_ast bvConcat(Z3_ast hi, Z3_ast lo);
    Z3_ast bvZeroExt(unsigned extra, Z3_ast a);
    Z3_ast bvSignExt(unsigned extra, Z3_ast a);
    Z3_ast ite(Z3_ast cond, Z3_ast then_, Z3_ast else_);

    // Equality on any same-sort terms (BVs compare bitwise, Bools as
    // formulas). `distinct` negates.
    Z3_ast eq(Z3_ast a, Z3_ast b);
    Z3_ast distinct(Z3_ast a, Z3_ast b);

    // Boolean connectives over formulas.
    Z3_ast booleanAnd(Z3_ast a, Z3_ast b);
    Z3_ast booleanOr(Z3_ast a, Z3_ast b);
    Z3_ast booleanNot(Z3_ast a);
    Z3_ast implies(Z3_ast a, Z3_ast b);

    // ------------------------------------------------------------------
    // Solving
    // ------------------------------------------------------------------

    // Assert a formula (Bool-sorted). Re-asserting the same term is fine.
    void assertFormula(Z3_ast formula);

    // Push/pop assertion scopes for incremental queries.
    void push();
    void pop();

    // Applies Z3's per-check `timeout` solver parameter (milliseconds).
    // 0 restores the default (no timeout). A timed-out check() reports
    // Status::Unknown. Safe to call between checks; affects subsequent
    // check() calls only.
    void setTimeoutMs(unsigned ms);

    // Runs the solver. On Sat the model stays attached to the wrapper
    // until the next check() or pop(); read it with modelAst/modelBvU64.
    Status check();

    // Human-readable rendering of a term/formula (for diagnostics/tests).
    std::string toString(Z3_ast term) const;

    // ------------------------------------------------------------------
    // Model reads (valid only after a Sat check; empty otherwise)
    // ------------------------------------------------------------------

    // The model's value for `term` as an AST (a BV numeral for BV vars,
    // true/false for Bool vars). nullptr when no model is available or
    // the term has no value. The returned ast is owned by this wrapper.
    Z3_ast modelAst(Z3_ast term);

    // Convenience: BV variable -> its model value as u64 (low 64 bits).
    // Fails via Result when the model is absent or the value does not fit
    // in 64 bits (use modelAst for wider BVs).
    Result<uint64_t> modelBvU64(Z3_ast var) const;

    // Z3 version string of the linked solver (sanity/pin check).
    static const char* version();

private:
    void releaseAll();
    Z3_ast track(Z3_ast a);   // inc_ref + remember for releaseAll
    // check() defers Z3_solver_get_model until a model is actually read
    // (or the solver state is about to change under it).
    void fetchModel() const;
    // Shared body for the binary BV ops, all shaped (ctx, l, r) -> ast.
    Z3_ast mk(Z3_ast (*fn)(Z3_context, Z3_ast, Z3_ast), Z3_ast a, Z3_ast b);

    Z3_config cfg_ = nullptr;
    Z3_context ctx_ = nullptr;
    Z3_solver solver_ = nullptr;
    mutable Z3_model model_ = nullptr;  // last Sat model; inc_ref'ed while held
    mutable bool modelPending_ = false; // last check() was Sat, model not fetched
    unsigned ctxUses_ = 0;      // solvers this context has served (cache cap)
    std::vector<Z3_ast> owned_; // every ast handed out by this wrapper
    // Cached bv sorts keyed by width (Z3 sorts are context-owned handles,
    // not independently refcounted).
    std::vector<std::pair<unsigned, Z3_sort>> sorts_;
};

}  // namespace dc
