#pragma once

// Disjoint proven-range sets (DNF bound helpers) shared by the switch pass
// (src/passes/switch.cpp, guard-chain switch recovery) and the IR path
// emulator (src/ir_path_emu.cpp, call-table guard proofs).
//
// collectBounds (detail_recovery.cpp) folds a guard condition into a flat
// list of conjunctive RawBounds, which boundsToIndexRange can only fold
// into ONE inclusive interval. Real switches/call tables whose proven index
// set is a union — e.g. `a0 <=u 3 || (a0 >=u 8 && a0 <=u 11)` proving
// [0,3] U [8,11] — were rejected outright. The helpers below keep the same
// leaf semantics but collect bounds in disjunctive normal form: each
// alternative is one conjunction of RawBounds (one interval after
// boundsToIndexRange), and the outer list is the union of alternatives.
//
// These live in detail:: alongside the RawBound machinery they extend;
// both consumers are inside `namespace dc` already.

#include "passes_internal.hpp"
#include "dc/ir.hpp"  // sameExpr

#include <algorithm>
#include <limits>
#include <utility>
#include <vector>

namespace dc {
namespace detail {

// DNF blow-up cap: maximum alternatives a single collectBoundsDnf call
// (or one guard's contribution) may produce. Both former copies used 32.
inline constexpr size_t kBoundsDnfMaxAlts = 32;

using BoundAlt = std::vector<RawBound>;
using BoundAlts = std::vector<BoundAlt>;

// Leaf comparison -> single RawBound. Mirrors the tail of collectBounds:
// immediate on the right (swapped compare when it was on the left), the
// proven-range space picked by sameExpr against value/idxRaw/indexExpr,
// Eq/Ne yielding only exact points, and polarity applied via
// boundNegateCmp on the false side.
inline bool collectBoundLeaf(const ExprPtr& cond, bool truth,
                             const ExprPtr& idxRaw, const ExprPtr& indexExpr,
                             const ExprPtr& value, RawBound& out,
                             const ArchInfo& arch) {
    if (!cond || cond->kind != Expr::Kind::Bin) return false;
    const BinOp op = cond->binOp;
    if (!isIntCompare(op, arch)) return false;

    const ExprPtr* valSide = nullptr;
    int64_t k = 0;
    BinOp cop = op;
    if (cond->rhs && cond->rhs->kind == Expr::Kind::Imm) {
        valSide = &cond->lhs;
        k = cond->rhs->imm;
    } else if (cond->lhs && cond->lhs->kind == Expr::Kind::Imm) {
        valSide = &cond->rhs;
        k = cond->lhs->imm;
        cop = boundSwapCmp(op, arch);
    } else {
        return false;
    }
    if (!*valSide) return false;

    // Width-carrying zero extensions are no-ops when their operand is
    // already exact-width (notably x64's zext64(extract32(index))). Strip
    // only those proven no-ops before expression identity; never equate a
    // raw full-width register with a narrow extract merely because they
    // share a leaf register.
    const ExprPtr valCanon = stripRedundantZeroExt(*valSide);
    const ExprPtr valueCanon = stripRedundantZeroExt(value);
    const ExprPtr idxRawCanon = stripRedundantZeroExt(idxRaw);
    const ExprPtr indexCanon = stripRedundantZeroExt(indexExpr);
    const auto spaceOf = [&](const ExprPtr& e,
                             BoundSpace& space) {
        if (sameExpr(e, valueCanon)) {
            space = BoundSpace::kValue;
            return true;
        }
        if (sameExpr(e, idxRawCanon) || sameExpr(e, indexCanon)) {
            space = BoundSpace::kIndex;
            return true;
        }
        return false;
    };

    BoundSpace space;
    if (!spaceOf(valCanon, space)) {
        // cmp x,k on x86/AArch64 is often visible as `(x - k) == 0`
        // rather than `x == k`, possibly with an explicit narrow Extract
        // around the subtraction. In the subtraction's modular domain the
        // zero test still proves x == k (mod the domain); when the matched
        // index expression is itself confined to that domain this is the
        // exact table index value. Decode that equality point here.
        if ((cop == BinOp::Eq || cop == BinOp::Ne) && k == 0) {
            const bool equal = (cop == BinOp::Eq) == truth;
            if (!equal) return false;
            ExprPtr arith = valCanon;
            uint32_t domainBits = arch.addrBits;
            if (arith && arith->kind == Expr::Kind::Extract &&
                arith->loBit == 0 && arith->bits != 0) {
                domainBits = arith->bits;
                arith = arith->lhs;
            }
            if (!arith || arith->kind != Expr::Kind::Bin ||
                arith->binOp != BinOp::Sub || !arith->rhs ||
                arith->rhs->kind != Expr::Kind::Imm)
                return false;
            const ExprPtr base = stripRedundantZeroExt(arith->lhs);
            if (!spaceOf(base, space)) return false;
            int64_t point = arith->rhs->imm;
            if (domainBits < 64) {
                const uint64_t mask = domainBits >= 64
                    ? std::numeric_limits<uint64_t>::max()
                    : ((uint64_t{1} << domainBits) - 1);
                point = static_cast<int64_t>(
                    static_cast<uint64_t>(point) & mask);
            } else if (point < 0) {
                // int64 cannot name unsigned64 constants in the upper
                // half; reject rather than truncating them into small
                // positive table indices.
                return false;
            }
            out = {space, BinOp::Eq, point, true};
            return true;
        }
        return false;
    }

    if (cop == BinOp::Eq || cop == BinOp::Ne) {
        // Only equality yields a usable point; disequality cannot bound.
        const bool equal = (cop == BinOp::Eq) == truth;
        if (!equal) return false;
        out = {space, BinOp::Eq, k, true};
        return true;
    }
    if (!truth) cop = boundNegateCmp(cop, arch);
    out = {space, cop, k, false};
    return true;
}

// True for expressions whose value is boolean-shaped in guard position:
// comparisons, logical not, and And/Or trees whose leaves are eventually
// required to be comparisons. This prevents the `(cmp) == 0` unwrapper
// from swallowing arithmetic equalities such as `(x - 3) == 0`.
inline bool boolLikeGuardExpr(const ExprPtr& e, const ArchInfo& arch) {
    if (!e) return false;
    if (e->kind == Expr::Kind::Un)
        return e->unOp == UnOp::LogNot;
    if (e->kind != Expr::Kind::Bin) return false;
    return e->binOp == BinOp::And || e->binOp == BinOp::Or ||
           isIntCompare(e->binOp, arch);
}

// DNF recursive worker: appends the alternatives proving `cond == truth`
// to `out`. And-true / Or-false are conjunctions (cross product of the
// sides' alternatives); And-false / Or-true are disjunctions (union).
// `(cmp) == 0` / `!= 0` wrappers unwrap exactly like collectBounds.
inline bool collectBoundsDnfRec(const ExprPtr& cond, bool truth,
                                const ExprPtr& idxRaw, const ExprPtr& indexExpr,
                                const ExprPtr& value, BoundAlts& out,
                                const ArchInfo& arch) {
    if (!cond) return false;
    if (cond->kind == Expr::Kind::Un && cond->unOp == UnOp::LogNot)
        return collectBoundsDnfRec(cond->lhs, !truth, idxRaw, indexExpr,
                                   value, out, arch);
    if (cond->kind != Expr::Kind::Bin) return false;
    const BinOp op = cond->binOp;
    if (op == BinOp::And || op == BinOp::Or) {
        const bool conjunctive = (op == BinOp::And) == truth;
        BoundAlts la, ra;
        if (!collectBoundsDnfRec(cond->lhs, truth, idxRaw, indexExpr, value,
                                 la, arch) ||
            !collectBoundsDnfRec(cond->rhs, truth, idxRaw, indexExpr, value,
                                 ra, arch))
            return false;
        if (conjunctive) {
            for (const auto& a : la) {
                for (const auto& b : ra) {
                    BoundAlt m = a;
                    m.insert(m.end(), b.begin(), b.end());
                    out.push_back(std::move(m));
                    if (out.size() > kBoundsDnfMaxAlts)
                        return false;  // DNF blow-up cap
                }
            }
        } else {
            out.insert(out.end(), la.begin(), la.end());
            out.insert(out.end(), ra.begin(), ra.end());
            if (out.size() > kBoundsDnfMaxAlts) return false;
        }
        return true;
    }
    // `(cmp) == 0` / `(cmp) != 0` wrappers around a comparison.
    if ((op == BinOp::Eq || op == BinOp::Ne) &&
        ((cond->rhs && cond->rhs->kind == Expr::Kind::Imm &&
          cond->rhs->imm == 0) ||
         (cond->lhs && cond->lhs->kind == Expr::Kind::Imm &&
          cond->lhs->imm == 0))) {
        const ExprPtr& inner =
            (cond->rhs && cond->rhs->kind == Expr::Kind::Imm &&
             cond->rhs->imm == 0)
                ? cond->lhs
                : cond->rhs;
        if (!boolLikeGuardExpr(inner, arch)) {
            // Arithmetic equality (for example `(x - 3) == 0`) is a leaf
            // comparison, not a boolean-wrapper cancellation.
            RawBound b;
            if (!collectBoundLeaf(cond, truth, idxRaw, indexExpr, value, b,
                                  arch))
                return false;
            out.push_back({b});
            return true;
        }
        // cond == truth  <=>  inner == (op == Ne ? truth : !truth)
        return collectBoundsDnfRec(inner, op == BinOp::Ne ? truth : !truth,
                                   idxRaw, indexExpr, value, out, arch);
    }
    RawBound b;
    if (!collectBoundLeaf(cond, truth, idxRaw, indexExpr, value, b, arch))
        return false;
    out.push_back({b});
    return true;
}

// collectBounds in DNF: `out` receives the union of bound conjunctions
// proven when `cond` evaluates to `truth`. Returns false on any
// unsupported shape — same all-or-nothing contract as collectBounds.
inline bool collectBoundsDnf(const ExprPtr& cond, bool truth,
                             const ExprPtr& idxRaw, const ExprPtr& indexExpr,
                             const ExprPtr& value, BoundAlts& out,
                             const ArchInfo& arch) {
    out.clear();
    return collectBoundsDnfRec(cond, truth, idxRaw, indexExpr, value, out,
                               arch);
}

// Sorts and merges overlapping or touching inclusive intervals. Adjacent
// runs ([0,3] + [4,7]) merge because their union IS contiguous.
inline void normalizeRanges(std::vector<std::pair<int64_t, int64_t>>& rs) {
    std::sort(rs.begin(), rs.end());
    std::vector<std::pair<int64_t, int64_t>> m;
    for (const auto& r : rs) {
        if (r.first > r.second) continue;
        if (!m.empty() && r.first <= m.back().second + 1) {
            m.back().second = std::max(m.back().second, r.second);
        } else {
            m.push_back(r);
        }
    }
    rs = std::move(m);
}

}  // namespace detail
}  // namespace dc
