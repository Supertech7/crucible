#pragma once

// IR-expression -> Z3 bitvector translation (include/dc/smt_expr.hpp).
//
// SmtExprTranslator lowers a dc::Expr tree to Z3 bitvector terms over one
// SmtSolver so passes can ask the solver questions about expression
// values (e.g. "is this jump-table index provably < N on every path").
//
// Coverage: the integer subset of Expr — Imm, Reg, Ssa, Bin (arithmetic,
// logic, shifts, comparisons), Un (Neg/BitNot/LogNot), Select, and the
// IR-v2 width nodes Extract/Concat/ZeroExt/SignExt plus the 1-bit Flag
// results. Everything else fails HONESTLY: toBv/toBool return nullptr and
// the caller must treat that as "no proof", never as a wrong answer.
// Unsupported: Load (memory is not modeled — an uninterpreted read would
// need a memory theory this wrapper does not have), all FP nodes
// (FImm/Fma/FP BinOp/FP UnOp), Opaque, Intrinsic, CsrRead/CsrAddr, and
// the count/bit-manipulation UnOps (Clz/Ctz/CPop/Rev8) and carry-less
// multiplies. Widths above 4096 bits are rejected outright.
//
// Width discipline: nodes without an explicit width field (everything
// except the IR-v2 kinds) are `word` bits — pass wordBits(arch). Imm
// values are taken modulo 2^width. When a subexpression's natural width
// differs from the width its parent needs, the narrower side is
// ZERO-extended (the IR has explicit SignExt nodes where sign matters,
// so a bare width mismatch is a zero-extension in practice).
//
// Variable identity: every Reg(r)/Ssa(id) leaf maps to ONE solver
// variable per translator instance ("r<r>"/"s<id>"), cached across all
// translations — two leaves with the same id are the same variable.
// Create one translator per proof obligation. An optional SmtExprEnv
// substitutes leaves with caller-provided terms (e.g. constants known
// from a reaching-defs environment); env terms must be `word`-bit BVs.
//
// Soundness note for consumers: a proof obtained from these terms is
// only as strong as the path condition asserted alongside them. The
// translator itself never invents constraints.

#include "dc/ir.hpp"
#include "dc/smt.hpp"

#include <unordered_map>

namespace dc {

// Leaf bindings: key = reg id for Expr::Kind::Reg, or
// (1ull<<32)|id for Expr::Kind::Ssa; value = solver-owned BV term used in
// place of a fresh variable. Terms must have the translator's word width.
struct SmtExprEnv {
    std::unordered_map<uint64_t, Z3_ast> terms;

    static uint64_t regKey(uint32_t reg) { return reg; }
    static uint64_t ssaKey(uint32_t id) { return (uint64_t{1} << 32) | id; }
};

class SmtExprTranslator {
public:
    // `word` is the machine word width in bits (wordBits(arch)); `env`
    // may be nullptr. The translator borrows the solver — it must
    // outlive the solver or be destroyed first (it only stores Z3_ast
    // handles owned by the solver, so either order is safe in practice;
    // keep the solver alive while terms are in use).
    SmtExprTranslator(SmtSolver& solver, unsigned word,
                      const SmtExprEnv* env = nullptr);

    // Bitvector term of exactly `width` bits for `e`; nullptr when any
    // node is untranslatable or width == 0 / width > kMaxBits.
    // `width == 0` selects the expression's natural width.
    Z3_ast toBv(const ExprPtr& e, unsigned width = 0);

    // Boolean formula for `e` used as a branch/path condition:
    // comparisons map to their BV predicate, `!` negates, and every
    // other expression means "value != 0" (the machine truthiness rule).
    // Because comparisons yield 0/1 and And/Or/Xor are bitwise, the
    // default "!= 0" reading is EXACT for every shape — no logical-vs-
    // bitwise ambiguity. nullptr on untranslatable input.
    Z3_ast toBool(const ExprPtr& e);

    unsigned word() const { return word_; }

private:
    // A translated node at its natural width.
    struct Node {
        Z3_ast ast = nullptr;
        unsigned bits = 0;
    };

    // Natural-width translation; false = untranslatable.
    bool nat(const ExprPtr& e, Node& out);
    bool natBin(const ExprPtr& e, Node& out);
    bool natUn(const ExprPtr& e, Node& out);
    bool natFlag(const ExprPtr& e, Node& out);
    // Unify two operand widths by zero-extending the narrower one.
    // Returns the shared width; both nodes are rewritten in place.
    unsigned widen(Node& a, Node& b);
    // Comparison predicate as a Bool formula over already-translated,
    // width-unified operands.
    Z3_ast compare(BinOp op, Z3_ast a, Z3_ast b);
    // Leaf variable/constant lookup shared by Reg and Ssa.
    Z3_ast leaf(uint64_t key, const std::string& name, unsigned& bits);

    SmtSolver& solver_;
    unsigned word_;
    const SmtExprEnv* env_;
    std::unordered_map<uint64_t, Z3_ast> vars_;  // leaf key -> var ast
};

}  // namespace dc
