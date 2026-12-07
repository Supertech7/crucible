#include "dc/smt_expr.hpp"

#include <string>

namespace dc {

namespace {
// Reject absurd widths up front: jump-table/guard expressions are word
// sized; anything wider is almost certainly a malformed tree, and huge
// BV sorts are a solver-cost trap.
constexpr unsigned kMaxBits = 4096;
}  // namespace

SmtExprTranslator::SmtExprTranslator(SmtSolver& solver, unsigned word,
                                     const SmtExprEnv* env)
    : solver_(solver), word_(word == 0 ? 32 : word), env_(env) {}

// Reg/Ssa leaf: env binding wins, else a cached fresh variable. All
// leaves are `word_` bits — the IR has no per-leaf width on these kinds.
Z3_ast SmtExprTranslator::leaf(uint64_t key, const std::string& name,
                               unsigned& bits) {
    bits = word_;
    if (env_) {
        const auto it = env_->terms.find(key);
        if (it != env_->terms.end()) return it->second;
    }
    const auto it = vars_.find(key);
    if (it != vars_.end()) return it->second;
    Z3_ast v = solver_.bvVar(name, word_);
    vars_.emplace(key, v);
    return v;
}

// Zero-extend the narrower operand so both sit at the same width.
// Returns the shared width; both nodes are rewritten in place.
unsigned SmtExprTranslator::widen(Node& a, Node& b) {
    if (a.bits == b.bits) return a.bits;
    if (a.bits < b.bits) {
        a.ast = solver_.bvZeroExt(b.bits - a.bits, a.ast);
        a.bits = b.bits;
    } else {
        b.ast = solver_.bvZeroExt(a.bits - b.bits, b.ast);
        b.bits = a.bits;
    }
    return a.bits;
}

// Bool predicate for the integer comparison ops (Eq/Ne included).
// Returns nullptr for non-comparison ops.
Z3_ast SmtExprTranslator::compare(BinOp op, Z3_ast a, Z3_ast b) {
    switch (op) {
        case BinOp::Lt:  return solver_.bvSlt(a, b);
        case BinOp::Le:  return solver_.bvSle(a, b);
        case BinOp::Gt:  return solver_.bvSgt(a, b);
        case BinOp::Ge:  return solver_.bvSge(a, b);
        case BinOp::LtU: return solver_.bvUlt(a, b);
        case BinOp::LeU: return solver_.bvUle(a, b);
        case BinOp::GtU: return solver_.bvUgt(a, b);
        case BinOp::GeU: return solver_.bvUge(a, b);
        case BinOp::Eq:  return solver_.eq(a, b);
        case BinOp::Ne:  return solver_.distinct(a, b);
        default:         return nullptr;
    }
}

// Integer comparisons yield a 0/1 word value; every other Bin shape is
// a bitwise/arithmetic op producing its operand width.
bool SmtExprTranslator::natBin(const ExprPtr& e, Node& out) {
    const BinOp op = e->binOp;
    Node l, r;
    if (!nat(e->lhs, l) || !nat(e->rhs, r)) return false;

    // Comparison ops: predicate over the width-unified operands, then
    // materialize as a 0/1 word value.
    if (op == BinOp::Eq || op == BinOp::Ne ||
        (op >= BinOp::Lt && op <= BinOp::GeU)) {
        const unsigned w = widen(l, r);
        if (w > kMaxBits) return false;
        Z3_ast b = compare(op, l.ast, r.ast);
        if (!b) return false;
        out.ast = solver_.ite(b, solver_.bvConst(1, word_),
                              solver_.bvConst(0, word_));
        out.bits = word_;
        return true;
    }

    const unsigned w = widen(l, r);
    if (w == 0 || w > kMaxBits) return false;
    const Z3_ast a = l.ast, b = r.ast;
    switch (op) {
        case BinOp::Add:  out.ast = solver_.bvAdd(a, b); break;
        case BinOp::Sub:  out.ast = solver_.bvSub(a, b); break;
        case BinOp::Mul:  out.ast = solver_.bvMul(a, b); break;
        case BinOp::And:  out.ast = solver_.bvAnd(a, b); break;
        case BinOp::Or:   out.ast = solver_.bvOr(a, b); break;
        case BinOp::Xor:  out.ast = solver_.bvXor(a, b); break;
        case BinOp::Div:  out.ast = solver_.bvSDiv(a, b); break;
        case BinOp::DivU: out.ast = solver_.bvUDiv(a, b); break;
        case BinOp::Rem:  out.ast = solver_.bvSRem(a, b); break;
        case BinOp::RemU: out.ast = solver_.bvURem(a, b); break;
        case BinOp::Shl:
        case BinOp::Shr:
        case BinOp::Sar: {
            // Machine shift semantics mask the amount to the operand
            // width's low bits (RV32: &31, RV64/x64/ARM64: &63). Z3's
            // bvshl treats an oversized amount as "shift out everything",
            // so mask explicitly to match the IR's machine-level meaning.
            // Only mask at word width where the hardware rule applies.
            Z3_ast amt = b;
            if (w == word_ && word_ > 1 && (word_ & (word_ - 1)) == 0)
                amt = solver_.bvAnd(b, solver_.bvConst(word_ - 1, w));
            if (op == BinOp::Shl)      out.ast = solver_.bvShl(a, amt);
            else if (op == BinOp::Shr) out.ast = solver_.bvLShR(a, amt);
            else                       out.ast = solver_.bvAShr(a, amt);
            break;
        }
        case BinOp::MulH:
        case BinOp::MulHU: {
            // High half of the 2w-bit product. Signed (MulH) sign-extends
            // operands; unsigned (MulHU) zero-extends. 2w must fit.
            if (w > kMaxBits / 2) return false;
            const bool sign = op == BinOp::MulH;
            Z3_ast ha = sign ? solver_.bvSignExt(w, a) : solver_.bvZeroExt(w, a);
            Z3_ast hb = sign ? solver_.bvSignExt(w, b) : solver_.bvZeroExt(w, b);
            Z3_ast prod = solver_.bvMul(ha, hb);  // 2w bits
            out.ast = solver_.bvExtract(2 * w - 1, w, prod);
            out.bits = w;
            return true;
        }
        default:
            // MulHSU (mixed-sign high mul), carry-less muls, and all FP
            // binops are honestly untranslatable.
            return false;
    }
    out.bits = w;
    return true;
}

bool SmtExprTranslator::natUn(const ExprPtr& e, Node& out) {
    Node c;
    if (!nat(e->lhs, c)) return false;
    switch (e->unOp) {
        case UnOp::Neg:
            out.ast = solver_.bvNeg(c.ast);
            out.bits = c.bits;
            return true;
        case UnOp::BitNot:
            out.ast = solver_.bvNot(c.ast);
            out.bits = c.bits;
            return true;
        case UnOp::LogNot: {
            // Logical not yields 1 iff the operand is zero. The operand
            // is compared at its own width, then the 0/1 result is
            // materialized at word width.
            if (c.bits > kMaxBits) return false;
            Z3_ast isZero = solver_.eq(c.ast, solver_.bvConst(0, c.bits));
            out.ast = solver_.ite(isZero, solver_.bvConst(1, word_),
                                  solver_.bvConst(0, word_));
            out.bits = word_;
            return true;
        }
        default:
            // Clz/Ctz/CPop/Rev8, FP unary ops, CSR access: untranslatable.
            return false;
    }
}

// 1-bit Flag results (CarryAdd/CarrySub/OverflowAdd/OverflowSub).
// Operands are word values; the flag is computed as a Bool then packed
// into a 1-bit BV.
bool SmtExprTranslator::natFlag(const ExprPtr& e, Node& out) {
    Node l, r;
    if (!nat(e->lhs, l) || !nat(e->rhs, r)) return false;
    const unsigned w = widen(l, r);
    if (w == 0 || w > kMaxBits) return false;
    // Extend to word width when the operands are narrower so the flag
    // arithmetic matches the machine word.
    Z3_ast a = l.ast, b = r.ast;
    if (w < word_) {
        a = solver_.bvZeroExt(word_ - w, a);
        b = solver_.bvZeroExt(word_ - w, b);
    } else if (w > word_) {
        return false;  // flag operands wider than the word: give up
    }
    const FlagOp fop = static_cast<FlagOp>(e->auxOp);
    Z3_ast flag = nullptr;
    switch (fop) {
        case FlagOp::CarryAdd: {
            // Unsigned carry-out of a+b: sum wraps below an operand.
            Z3_ast s = solver_.bvAdd(a, b);
            flag = solver_.bvUlt(s, a);
            break;
        }
        case FlagOp::CarrySub:
            // Unsigned borrow of a-b: a < b.
            flag = solver_.bvUlt(a, b);
            break;
        case FlagOp::OverflowAdd:
        case FlagOp::OverflowSub: {
            // Signed overflow of s = a+b (add) or a-b (sub):
            //   add: sign(a)==sign(b) && sign(s)!=sign(a)
            //   sub: sign(a)!=sign(b) && sign(s)!=sign(a)
            // sign(p)^sign(q) is the top bit of p^q, so bvSlt(x^y,0)
            // tests "signs differ" and bvSge tests "signs agree".
            Z3_ast s = fop == FlagOp::OverflowAdd ? solver_.bvAdd(a, b)
                                                : solver_.bvSub(a, b);
            Z3_ast zero = solver_.bvConst(0, word_);
            Z3_ast abXor = solver_.bvXor(a, b);
            Z3_ast asXor = solver_.bvXor(a, s);
            Z3_ast agree = solver_.bvSge(abXor, zero);
            Z3_ast differ = solver_.bvSlt(abXor, zero);
            Z3_ast resDiff = solver_.bvSlt(asXor, zero);
            Z3_ast c1 = fop == FlagOp::OverflowAdd ? agree : differ;
            flag = solver_.booleanAnd(c1, resDiff);
            break;
        }
        default:
            return false;
    }
    out.ast = solver_.ite(flag, solver_.bvConst(1, 1),
                          solver_.bvConst(0, 1));
    out.bits = 1;
    return true;
}

bool SmtExprTranslator::nat(const ExprPtr& e, Node& out) {
    if (!e || word_ == 0 || word_ > kMaxBits) return false;
    switch (e->kind) {
        case Expr::Kind::Imm: {
            if (word_ > 64) return false;  // int64 imm cannot fill wider
            out.ast = solver_.bvConst(static_cast<uint64_t>(e->imm), word_);
            out.bits = word_;
            return true;
        }
        case Expr::Kind::Reg: {
            unsigned b = 0;
            Z3_ast a = leaf(SmtExprEnv::regKey(e->reg),
                            "r" + std::to_string(e->reg), b);
            out.ast = a;
            out.bits = b;
            return true;
        }
        case Expr::Kind::Ssa: {
            unsigned b = 0;
            Z3_ast a = leaf(SmtExprEnv::ssaKey(e->ssa),
                            "s" + std::to_string(e->ssa), b);
            out.ast = a;
            out.bits = b;
            return true;
        }
        case Expr::Kind::Bin:
            return natBin(e, out);
        case Expr::Kind::Un:
            return natUn(e, out);
        case Expr::Kind::Select: {
            // cond != 0 selects then, else otherwise.
            Z3_ast cond = toBool(e->lhs);
            if (!cond) return false;
            Node t, f;
            if (!nat(e->rhs, t) || !nat(e->selElse, f)) return false;
            const unsigned w = widen(t, f);
            if (w == 0 || w > kMaxBits) return false;
            out.ast = solver_.ite(cond, t.ast, f.ast);
            out.bits = w;
            return true;
        }
        case Expr::Kind::Extract: {
            const unsigned wb = e->bits;
            if (wb == 0 || wb > kMaxBits) return false;
            Node src;
            if (!nat(e->lhs, src)) return false;
            const unsigned lo = e->loBit;
            // Slice must fit inside the source's natural width.
            if (lo > src.bits || wb > src.bits - lo) return false;
            out.ast = solver_.bvExtract(lo + wb - 1, lo, src.ast);
            out.bits = wb;
            return true;
        }
        case Expr::Kind::Concat: {
            Node hi, lo;
            if (!nat(e->lhs, hi) || !nat(e->rhs, lo)) return false;
            const auto canonicalize = [&](Node& n, unsigned w) -> bool {
                if (w == 0 || w > kMaxBits) return false;
                if (n.bits == w) return true;
                if (n.bits < w) {
                    n.ast = solver_.bvZeroExt(w - n.bits, n.ast);
                } else {
                    n.ast = solver_.bvExtract(w - 1, 0, n.ast);
                }
                n.bits = w;
                return true;
            };
            // Recorded lane widths are authoritative. Without them keep
            // the legacy natural-width translation exactly as before.
            if (const unsigned hw = concatHiWidth(e))
                if (!canonicalize(hi, hw)) return false;
            if (const unsigned lw = concatLoWidth(e))
                if (!canonicalize(lo, lw)) return false;
            if (hi.bits > kMaxBits || lo.bits > kMaxBits - hi.bits)
                return false;
            out.ast = solver_.bvConcat(hi.ast, lo.ast);
            out.bits = hi.bits + lo.bits;
            return out.bits != 0 && out.bits <= kMaxBits;
        }
        case Expr::Kind::ZeroExt: {
            const unsigned to = e->bits;
            if (to == 0 || to > kMaxBits) return false;
            Node src;
            if (!nat(e->lhs, src)) return false;
            if (to < src.bits) return false;
            if (to == src.bits) {
                out = src;
                return true;
            }
            out.ast = solver_.bvZeroExt(to - src.bits, src.ast);
            out.bits = to;
            return true;
        }
        case Expr::Kind::SignExt: {
            const unsigned to = e->bits;
            if (to == 0 || to > kMaxBits) return false;
            Node src;
            if (!nat(e->lhs, src)) return false;
            unsigned sw = signExtSourceWidth(e);
            if (sw == 0) sw = src.bits;
            if (sw == 0 || sw > kMaxBits) return false;
            // The extension reads exactly the low sw bits of its operand.
            // Natural translation width and explicit source width normally
            // agree; range rewrites can make them diverge, so canonicalize
            // the input bitvector before replicating its sign bit.
            if (sw < src.bits) {
                src.ast = solver_.bvExtract(sw - 1, 0, src.ast);
                src.bits = sw;
            } else if (sw > src.bits) {
                src.ast = solver_.bvZeroExt(sw - src.bits, src.ast);
                src.bits = sw;
            }
            if (to <= sw) {
                out.ast = to == sw ? src.ast : solver_.bvExtract(to - 1, 0, src.ast);
                out.bits = to;
                return true;
            }
            out.ast = solver_.bvSignExt(to - sw, src.ast);
            out.bits = to;
            return true;
        }
        case Expr::Kind::Flag:
            return natFlag(e, out);
        default:
            // Load (no memory theory), Fma/FImm (FP), Opaque, Intrinsic:
            // honest failure.
            return false;
    }
}

Z3_ast SmtExprTranslator::toBv(const ExprPtr& e, unsigned width) {
    if (!e) return nullptr;
    if (width == 0) width = word_;
    if (width == 0 || width > kMaxBits) return nullptr;
    Node n;
    if (!nat(e, n) || n.ast == nullptr) return nullptr;
    if (n.bits == width) return n.ast;
    if (n.bits < width) return solver_.bvZeroExt(width - n.bits, n.ast);
    // Wider natural value requested narrower: keep the low bits.
    return solver_.bvExtract(width - 1, 0, n.ast);
}

Z3_ast SmtExprTranslator::toBool(const ExprPtr& e) {
    if (!e) return nullptr;
    // Comparisons become their BV predicate directly (no 0/1 detour).
    if (e->kind == Expr::Kind::Bin) {
        const BinOp op = e->binOp;
        const bool isCmp = op == BinOp::Eq || op == BinOp::Ne ||
                           (op >= BinOp::Lt && op <= BinOp::GeU);
        if (isCmp) {
            Node l, r;
            if (!nat(e->lhs, l) || !nat(e->rhs, r)) return nullptr;
            const unsigned w = widen(l, r);
            if (w == 0 || w > kMaxBits) return nullptr;
            return compare(op, l.ast, r.ast);
        }
    }
    if (e->kind == Expr::Kind::Un && e->unOp == UnOp::LogNot) {
        Z3_ast inner = toBool(e->lhs);
        return inner ? solver_.booleanNot(inner) : nullptr;
    }
    // Every other shape: machine truthiness is "word value != 0". For
    // bitwise And/Or/Xor and arithmetic this is exact; for comparisons
    // reached here it is equivalent to the predicate.
    Z3_ast v = toBv(e, word_);
    if (!v) return nullptr;
    return solver_.distinct(v, solver_.bvConst(0, word_));
}

}  // namespace dc
