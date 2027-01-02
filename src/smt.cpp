#include "dc/smt.hpp"

#include <utility>

namespace dc {

// All public term constructors return tracked asts (inc_ref'ed and
// released by ~SmtSolver), so they are non-const: they mutate owned_.
// Queries that do not mint new terms (toString/modelBvU64) stay const.

namespace {

// One idle Z3 context per thread, handed back by releaseAll() and reused
// by the next create() on that thread. Z3_mk_context costs milliseconds,
// which dominated passes that make one solver per function. A context is
// only ever used by the thread currently owning its SmtSolver, so the
// cache needs no locking. Z3_mk_context contexts keep every ast alive
// until deletion, hence the reuse cap.
constexpr unsigned kMaxCtxUses = 64;

struct IdleCtx {
    Z3_config cfg = nullptr;
    Z3_context ctx = nullptr;
    unsigned uses = 0;
    ~IdleCtx() {
        if (ctx) Z3_del_context(ctx);
        if (cfg) Z3_del_config(cfg);
    }
};

thread_local IdleCtx tlsIdleCtx;

}  // namespace

Result<SmtSolver> SmtSolver::create() {
    SmtSolver s;
    if (tlsIdleCtx.ctx) {
        s.cfg_ = std::exchange(tlsIdleCtx.cfg, nullptr);
        s.ctx_ = std::exchange(tlsIdleCtx.ctx, nullptr);
        s.ctxUses_ = tlsIdleCtx.uses;
    } else {
        s.cfg_ = Z3_mk_config();
        // Model construction is on by default for Z3_mk_solver; model
        // validation is a shell-only parameter and is left at its default.
        s.ctx_ = Z3_mk_context(s.cfg_);
        if (!s.ctx_) {
            if (s.cfg_) Z3_del_config(s.cfg_);
            s.cfg_ = nullptr;
            return Result<SmtSolver>::failure("Z3_mk_context failed");
        }
    }
    ++s.ctxUses_;
    s.solver_ = Z3_mk_solver(s.ctx_);
    if (!s.solver_) {
        Z3_del_context(s.ctx_);
        Z3_del_config(s.cfg_);
        s.ctx_ = nullptr;
        s.cfg_ = nullptr;
        return Result<SmtSolver>::failure("Z3_mk_solver failed");
    }
    // Z3 solvers are independently refcounted (Z3_solver_inc_ref/dec_ref);
    // pin ours so releaseAll can dec_ref symmetrically.
    Z3_solver_inc_ref(s.ctx_, s.solver_);
    return Result<SmtSolver>::success(std::move(s));
}

SmtSolver::~SmtSolver() { releaseAll(); }

SmtSolver::SmtSolver(SmtSolver&& o) noexcept
    : cfg_(std::exchange(o.cfg_, nullptr)),
      ctx_(std::exchange(o.ctx_, nullptr)),
      solver_(std::exchange(o.solver_, nullptr)),
      model_(std::exchange(o.model_, nullptr)),
      modelPending_(std::exchange(o.modelPending_, false)),
      ctxUses_(std::exchange(o.ctxUses_, 0u)),
      owned_(std::move(o.owned_)),
      sorts_(std::move(o.sorts_)) {}

SmtSolver& SmtSolver::operator=(SmtSolver&& o) noexcept {
    if (this != &o) {
        releaseAll();
        cfg_ = std::exchange(o.cfg_, nullptr);
        ctx_ = std::exchange(o.ctx_, nullptr);
        solver_ = std::exchange(o.solver_, nullptr);
        model_ = std::exchange(o.model_, nullptr);
        modelPending_ = std::exchange(o.modelPending_, false);
        ctxUses_ = std::exchange(o.ctxUses_, 0u);
        owned_ = std::move(o.owned_);
        sorts_ = std::move(o.sorts_);
    }
    return *this;
}

void SmtSolver::releaseAll() {
    modelPending_ = false;
    if (model_) {
        Z3_model_dec_ref(ctx_, model_);
        model_ = nullptr;
    }
    if (solver_) {
        Z3_solver_dec_ref(ctx_, solver_);
        solver_ = nullptr;
    }
    if (ctx_) {
        for (Z3_ast a : owned_) Z3_dec_ref(ctx_, a);
        owned_.clear();
        sorts_.clear();
        if (cfg_ && !tlsIdleCtx.ctx && ctxUses_ < kMaxCtxUses) {
            tlsIdleCtx.cfg = std::exchange(cfg_, nullptr);
            tlsIdleCtx.ctx = ctx_;
            tlsIdleCtx.uses = ctxUses_;
        } else {
            Z3_del_context(ctx_);
        }
        ctx_ = nullptr;
        ctxUses_ = 0;
    } else {
        owned_.clear();
        sorts_.clear();
    }
    if (cfg_) {
        Z3_del_config(cfg_);
        cfg_ = nullptr;
    }
}

Z3_ast SmtSolver::track(Z3_ast a) {
    Z3_inc_ref(ctx_, a);
    owned_.push_back(a);
    return a;
}

Z3_ast SmtSolver::mk(Z3_ast (*fn)(Z3_context, Z3_ast, Z3_ast),
                     Z3_ast a, Z3_ast b) {
    return track(fn(ctx_, a, b));
}

// ---------------------------------------------------------------------------
// Sorts / leaves
// ---------------------------------------------------------------------------

Z3_sort SmtSolver::bvSort(unsigned bits) {
    for (const auto& [w, s] : sorts_) {
        if (w == bits) return s;
    }
    // Z3 sorts are context-owned handles (not independently refcounted);
    // caching them here is safe for the wrapper's lifetime.
    Z3_sort s = Z3_mk_bv_sort(ctx_, bits);
    sorts_.emplace_back(bits, s);
    return s;
}

Z3_ast SmtSolver::bvVar(std::string_view name, unsigned bits) {
    const std::string n(name);
    Z3_symbol sym = Z3_mk_string_symbol(ctx_, n.c_str());
    return track(Z3_mk_const(ctx_, sym, bvSort(bits)));
}

Z3_ast SmtSolver::bvConst(uint64_t value, unsigned bits) {
    if (bits <= 64) {
        return track(Z3_mk_unsigned_int64(ctx_, value, bvSort(bits)));
    }
    return bvConstStr(std::to_string(value), bits);
}

Z3_ast SmtSolver::bvConstStr(std::string_view numeral, unsigned bits) {
    const std::string n(numeral);
    return track(Z3_mk_numeral(ctx_, n.c_str(), bvSort(bits)));
}

Z3_ast SmtSolver::boolean(bool value) {
    return track(value ? Z3_mk_true(ctx_) : Z3_mk_false(ctx_));
}

// ---------------------------------------------------------------------------
// Bitvector terms — binary ops share the Z3_ast(*)(ctx,l,r) shape.
// ---------------------------------------------------------------------------

Z3_ast SmtSolver::bvAdd(Z3_ast a, Z3_ast b) { return mk(Z3_mk_bvadd, a, b); }
Z3_ast SmtSolver::bvSub(Z3_ast a, Z3_ast b) { return mk(Z3_mk_bvsub, a, b); }
Z3_ast SmtSolver::bvMul(Z3_ast a, Z3_ast b) { return mk(Z3_mk_bvmul, a, b); }
Z3_ast SmtSolver::bvNeg(Z3_ast a) { return track(Z3_mk_bvneg(ctx_, a)); }
Z3_ast SmtSolver::bvUDiv(Z3_ast a, Z3_ast b) { return mk(Z3_mk_bvudiv, a, b); }
Z3_ast SmtSolver::bvSDiv(Z3_ast a, Z3_ast b) { return mk(Z3_mk_bvsdiv, a, b); }
Z3_ast SmtSolver::bvURem(Z3_ast a, Z3_ast b) { return mk(Z3_mk_bvurem, a, b); }
Z3_ast SmtSolver::bvSRem(Z3_ast a, Z3_ast b) { return mk(Z3_mk_bvsrem, a, b); }
Z3_ast SmtSolver::bvAnd(Z3_ast a, Z3_ast b) { return mk(Z3_mk_bvand, a, b); }
Z3_ast SmtSolver::bvOr(Z3_ast a, Z3_ast b) { return mk(Z3_mk_bvor, a, b); }
Z3_ast SmtSolver::bvXor(Z3_ast a, Z3_ast b) { return mk(Z3_mk_bvxor, a, b); }
Z3_ast SmtSolver::bvNot(Z3_ast a) { return track(Z3_mk_bvnot(ctx_, a)); }
Z3_ast SmtSolver::bvShl(Z3_ast a, Z3_ast b) { return mk(Z3_mk_bvshl, a, b); }
Z3_ast SmtSolver::bvLShR(Z3_ast a, Z3_ast b) { return mk(Z3_mk_bvlshr, a, b); }
Z3_ast SmtSolver::bvAShr(Z3_ast a, Z3_ast b) { return mk(Z3_mk_bvashr, a, b); }

Z3_ast SmtSolver::bvUlt(Z3_ast a, Z3_ast b) { return mk(Z3_mk_bvult, a, b); }
Z3_ast SmtSolver::bvUle(Z3_ast a, Z3_ast b) { return mk(Z3_mk_bvule, a, b); }
Z3_ast SmtSolver::bvUgt(Z3_ast a, Z3_ast b) { return mk(Z3_mk_bvugt, a, b); }
Z3_ast SmtSolver::bvUge(Z3_ast a, Z3_ast b) { return mk(Z3_mk_bvuge, a, b); }
Z3_ast SmtSolver::bvSlt(Z3_ast a, Z3_ast b) { return mk(Z3_mk_bvslt, a, b); }
Z3_ast SmtSolver::bvSle(Z3_ast a, Z3_ast b) { return mk(Z3_mk_bvsle, a, b); }
Z3_ast SmtSolver::bvSgt(Z3_ast a, Z3_ast b) { return mk(Z3_mk_bvsgt, a, b); }
Z3_ast SmtSolver::bvSge(Z3_ast a, Z3_ast b) { return mk(Z3_mk_bvsge, a, b); }

Z3_ast SmtSolver::bvExtract(unsigned hi, unsigned lo, Z3_ast a) {
    return track(Z3_mk_extract(ctx_, hi, lo, a));
}
Z3_ast SmtSolver::bvConcat(Z3_ast hi, Z3_ast lo) {
    return track(Z3_mk_concat(ctx_, hi, lo));
}
Z3_ast SmtSolver::bvZeroExt(unsigned extra, Z3_ast a) {
    return track(Z3_mk_zero_ext(ctx_, extra, a));
}
Z3_ast SmtSolver::bvSignExt(unsigned extra, Z3_ast a) {
    return track(Z3_mk_sign_ext(ctx_, extra, a));
}
Z3_ast SmtSolver::ite(Z3_ast cond, Z3_ast then_, Z3_ast else_) {
    return track(Z3_mk_ite(ctx_, cond, then_, else_));
}

Z3_ast SmtSolver::eq(Z3_ast a, Z3_ast b) {
    return track(Z3_mk_eq(ctx_, a, b));
}
Z3_ast SmtSolver::distinct(Z3_ast a, Z3_ast b) {
    Z3_ast args[2] = {a, b};
    return track(Z3_mk_distinct(ctx_, 2, args));
}

Z3_ast SmtSolver::booleanAnd(Z3_ast a, Z3_ast b) {
    Z3_ast args[2] = {a, b};
    return track(Z3_mk_and(ctx_, 2, args));
}
Z3_ast SmtSolver::booleanOr(Z3_ast a, Z3_ast b) {
    Z3_ast args[2] = {a, b};
    return track(Z3_mk_or(ctx_, 2, args));
}
Z3_ast SmtSolver::booleanNot(Z3_ast a) {
    return track(Z3_mk_not(ctx_, a));
}
Z3_ast SmtSolver::implies(Z3_ast a, Z3_ast b) {
    return track(Z3_mk_implies(ctx_, a, b));
}

// ---------------------------------------------------------------------------
// Solving
// ---------------------------------------------------------------------------

void SmtSolver::fetchModel() const {
    if (!modelPending_) return;
    modelPending_ = false;
    model_ = Z3_solver_get_model(ctx_, solver_);
    if (model_) Z3_model_inc_ref(ctx_, model_);
}

void SmtSolver::assertFormula(Z3_ast formula) {
    fetchModel();  // the documented model lifetime outlives new assertions
    Z3_solver_assert(ctx_, solver_, formula);
}

void SmtSolver::push() {
    fetchModel();
    Z3_solver_push(ctx_, solver_);
}

void SmtSolver::setTimeoutMs(unsigned ms) {
    if (!ctx_ || !solver_) return;
    Z3_params p = Z3_mk_params(ctx_);
    if (!p) return;
    Z3_params_set_uint(ctx_, p, Z3_mk_string_symbol(ctx_, "timeout"), ms);
    Z3_solver_set_params(ctx_, solver_, p);
    // Deliberately NOT dec_ref'ed: Z3_solver_set_params may retain the
    // params object, and a stale pointer here corrupts the heap at the
    // next check(). One small params object per solver is a fair price.
}

void SmtSolver::pop() {
    Z3_solver_pop(ctx_, solver_, 1);
    // Popped scopes invalidate the previous model.
    modelPending_ = false;
    if (model_) {
        Z3_model_dec_ref(ctx_, model_);
        model_ = nullptr;
    }
}

SmtSolver::Status SmtSolver::check() {
    const Z3_lbool r = Z3_solver_check(ctx_, solver_);
    if (model_) {
        Z3_model_dec_ref(ctx_, model_);
        model_ = nullptr;
    }
    // Most callers only want the verdict; the model is fetched on demand.
    modelPending_ = (r == Z3_L_TRUE);
    if (r == Z3_L_TRUE) return Status::Sat;
    if (r == Z3_L_FALSE) return Status::Unsat;
    return Status::Unknown;
}

std::string SmtSolver::toString(Z3_ast term) const {
    Z3_string s = Z3_ast_to_string(ctx_, term);
    return s ? std::string(s) : std::string();
}

// ---------------------------------------------------------------------------
// Model reads
// ---------------------------------------------------------------------------

Z3_ast SmtSolver::modelAst(Z3_ast term) {
    fetchModel();
    if (!model_) return nullptr;
    Z3_ast v = nullptr;
    if (!Z3_model_eval(ctx_, model_, term, true, &v) || !v) return nullptr;
    return track(v);
}

Result<uint64_t> SmtSolver::modelBvU64(Z3_ast var) const {
    fetchModel();
    if (!model_) {
        return Result<uint64_t>::failure("no model (check() did not return Sat)");
    }
    Z3_ast v = nullptr;
    if (!Z3_model_eval(ctx_, model_, var, true, &v) || !v) {
        return Result<uint64_t>::failure("term has no model value");
    }
    // model_eval hands back an unowned ast; pin it for the duration of the
    // read so it cannot be collected while we inspect it.
    Z3_inc_ref(ctx_, v);
    Result<uint64_t> out;
    if (!Z3_is_numeral_ast(ctx_, v)) {
        out = Result<uint64_t>::failure("model value is not a numeral");
    } else if (!Z3_get_numeral_uint64(ctx_, v, &out.value)) {
        out = Result<uint64_t>::failure(
            "model value does not fit in 64 bits");
    } else {
        out.ok = true;
    }
    Z3_dec_ref(ctx_, v);
    return out;
}

const char* SmtSolver::version() { return Z3_get_full_version(); }

}  // namespace dc
