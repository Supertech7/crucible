#include "passes_internal.hpp"

#include <limits>

namespace dc {
namespace detail {


// ---------------------------------------------------------------------------
// Stack-frame recovery (M5, arch)
// ---------------------------------------------------------------------------



uint32_t slotReg(int offset, const ArchInfo& /*arch*/) {
    return SLOT_REG_BASE + static_cast<uint32_t>(-offset);
}

// True when e is affine in exactly the register `reg` with coefficient
// +1 plus a constant — i.e. `reg + c` under any re-associated nesting of
// Add/Sub with bare immediates. Reassociation of pure constant arithmetic
// is exact, so `(reg - 8) - 44` and `reg - 52` are the same shape; passes
// matching frame/table addresses must not depend on how the simplifier
// happened to nest the constants. Any other register occurrence (or a
// reg-reg combination) rejects.
static bool affineRegOffset(const ExprPtr& e, uint32_t reg, int64_t& c, int depth = 0) {
    if (!e || depth > 24) return false;
    if (e->kind == Expr::Kind::Reg) {
        if (e->reg != reg) return false;
        c = 0;
        return true;
    }
    if (e->kind != Expr::Kind::Bin) return false;
    // Constant arithmetic is mod 2^64 on the machine, so accumulating in
    // uint64_t (well-defined wrap) is the exact semantics — no overflow
    // cases exist to reject.
    if (e->binOp == BinOp::Add) {
        int64_t inner;
        if (e->rhs && e->rhs->kind == Expr::Kind::Imm &&
            affineRegOffset(e->lhs, reg, inner, depth + 1)) {
            c = static_cast<int64_t>(static_cast<uint64_t>(inner) +
                                     static_cast<uint64_t>(e->rhs->imm));
            return true;
        }
        if (e->lhs && e->lhs->kind == Expr::Kind::Imm &&
            affineRegOffset(e->rhs, reg, inner, depth + 1)) {
            c = static_cast<int64_t>(static_cast<uint64_t>(inner) +
                                     static_cast<uint64_t>(e->lhs->imm));
            return true;
        }
        return false;
    }
    if (e->binOp == BinOp::Sub) {
        int64_t inner;
        if (e->rhs && e->rhs->kind == Expr::Kind::Imm &&
            affineRegOffset(e->lhs, reg, inner, depth + 1)) {
            c = static_cast<int64_t>(static_cast<uint64_t>(inner) -
                                     static_cast<uint64_t>(e->rhs->imm));
            return true;
        }
        return false;
    }
    return false;
}

// True when v is `sp + constant` (either operand order, the `sp - c`
// form that negative Add constants canonicalize to, or any re-associated
// nesting of those); yields the constant.
bool spAdjustOf(const ExprPtr& v, int64_t& c, const ArchInfo& arch) {
    if (!v || v->kind != Expr::Kind::Bin) return false;
    return affineRegOffset(v, arch.conv.stackPointer, c);
}

// True when addr is sp-based; yields the offset relative to the entry sp.
bool spOffsetOf(const ExprPtr& addr, int64_t delta, int64_t& offset, const ArchInfo& arch) {
    if (!addr) return false;
    if (addr->kind == Expr::Kind::Reg && addr->reg == arch.conv.stackPointer) {
        offset = delta;
        return true;
    }
    int64_t c;
    if (spAdjustOf(addr, c, arch)) {
        offset = delta + c;
        return true;
    }
    return false;
}

// True when addr is affine in `fpReg` (`fpReg ± const` under any re-
// associated nesting) where fpReg is a proven frame-pointer alias holding
// entry_sp + fpOff; yields the entry-relative offset (fpOff + const).
bool fpOffsetOf(const ExprPtr& addr, uint32_t fpReg, int64_t fpOff,
                int64_t& offset, const ArchInfo& /*arch*/) {
    if (!addr) return false;
    int64_t k;
    if (!affineRegOffset(addr, fpReg, k)) return false;
    offset = static_cast<int64_t>(static_cast<uint64_t>(fpOff) +
                                  static_cast<uint64_t>(k));
    return true;
}


// Extract (case count, whether cond-true means in-range) from a bounds check
// on `idx`. Handles unsigned comparisons and Eq/Ne-against-0 / LogNot wrappers.
// (defined below, next to exactExprWidth)
ExprPtr canonIdxCmpOp(const ExprPtr& e);

bool parseSwitchBound(const ExprPtr& cond, const ExprPtr& idx, int64_t& count, bool& trueInRange, const ArchInfo& arch) {
    if (!cond) return false;
    if (cond->kind == Expr::Kind::Un && cond->unOp == UnOp::LogNot) {
        if (!parseSwitchBound(cond->lhs, idx, count, trueInRange, arch)) return false;
        trueInRange = !trueInRange;
        return true;
    }
    if (cond->kind == Expr::Kind::Bin &&
        (cond->binOp == BinOp::Eq || cond->binOp == BinOp::Ne) &&
        cond->rhs && cond->rhs->kind == Expr::Kind::Imm && cond->rhs->imm == 0) {
        if (!parseSwitchBound(cond->lhs, idx, count, trueInRange, arch)) return false;
        if (cond->binOp == BinOp::Eq) trueInRange = !trueInRange;
        return true;
    }
    if (cond->kind == Expr::Kind::Bin && cond->rhs && cond->rhs->kind == Expr::Kind::Imm &&
        sameExpr(canonIdxCmpOp(cond->lhs), canonIdxCmpOp(idx))) {
        const int64_t n = cond->rhs->imm;
        switch (cond->binOp) {
            case BinOp::LtU: count = n; trueInRange = true; return true;
            case BinOp::LeU: count = n + 1; trueInRange = true; return true;
            case BinOp::GeU: count = n; trueInRange = false; return true;
            case BinOp::GtU: count = n + 1; trueInRange = false; return true;
            default: return false;
        }
    }
    return false;
}

namespace {

// Width query for stripRedundantZeroExt's numeric no-op test. Structural
// widths are preferred; the final fallback is the expression's current IR
// width metadata because that is the same width zero-extension evaluation
// uses. It is not treated as a structural SIMD/Concat lane layout.
uint32_t exactExprWidth(const ExprPtr& e, int depth = 0) {
    if (!e || depth > 8) return 0;
    switch (e->kind) {
        case Expr::Kind::Extract:
        case Expr::Kind::ZeroExt:
            return e->bits;
        case Expr::Kind::Load:
            return e->fpSize ? 0 : e->width * 8;
        case Expr::Kind::Concat: {
            const uint32_t hi = concatHiWidth(e);
            const uint32_t lo = concatLoWidth(e);
            return hi && lo ? hi + lo : 0;
        }
        default:
            // ZeroExt evaluation itself uses the operand's current IR
            // bit-vector width (including the legacy Reg/Bin metadata), so
            // that width is authoritative for this narrow no-op test even
            // though it is not trusted as a structural lane layout.
            return e->bits;
    }
}

}  // namespace

// Canonicalize index-comparison operands for syntactic matching: x86-64
// 32-bit idioms wrap the same value differently on the guard side
// (`cmp $7,%esi` reads Extract32(rsi)) and the table side (movslq indexing
// reads the zero-extended 64-bit rsi). Strip outer wrappers that are
// numeric identities for the unsigned-bound comparisons matched here:
//   Extract[0,w)(ZeroExt(x))  where x is provably <= w bits
//   ZeroExt(x)                where x is provably exact-width
// Both sides converge on the minimal shared form when they denote the
// same runtime value. Matching-only: the result is never emitted.
ExprPtr canonIdxCmpOp(const ExprPtr& e) {
    ExprPtr out = e;
    for (int d = 0; d < 8 && out; ++d) {
        if (out->kind == Expr::Kind::Extract && out->loBit == 0 &&
            out->lhs && out->lhs->kind == Expr::Kind::ZeroExt) {
            const uint32_t xw = exactExprWidth(out->lhs->lhs);
            if (xw && xw <= out->bits) {
                out = out->lhs->lhs;
                continue;
            }
        }
        if (out->kind == Expr::Kind::ZeroExt) {
            const uint32_t xw = exactExprWidth(out->lhs);
            if (xw && xw <= out->bits) {
                out = out->lhs;
                continue;
            }
        }
        break;
    }
    return out;
}

ExprPtr stripRedundantZeroExt(const ExprPtr& e) {
    ExprPtr out = e;
    for (int depth = 0; out && out->kind == Expr::Kind::ZeroExt && depth < 8;
         ++depth) {
        const uint32_t sourceWidth = exactExprWidth(out->lhs);
        if (sourceWidth == 0 || sourceWidth > out->bits) break;
        out = out->lhs;
    }
    return out;
}

// Split `idx` into `value + delta` (mod 2^32) when it is an affine +1 form
// (`x - k`, `x + k`, `k + x`). Table slot i then corresponds to switch value
// i - delta, so offset/ranged cases keep their original labels. Non-affine or
// negative-coefficient forms keep idx as the value with delta 0.
void splitSwitchIndex(const ExprPtr& idx, ExprPtr& value, int64_t& delta, const ArchInfo& /*arch*/) {
    const ExprPtr canonIdx = stripRedundantZeroExt(idx);
    value = canonIdx;
    delta = 0;
    if (!canonIdx || canonIdx->kind != Expr::Kind::Bin) return;
    const ExprPtr& node = canonIdx;
    const auto immOf = [](const ExprPtr& e) -> const Expr* {
        return e && e->kind == Expr::Kind::Imm ? e.get() : nullptr;
    };
    if (node->binOp == BinOp::Add) {
        if (const Expr* r = immOf(node->rhs)) {
            value = stripRedundantZeroExt(node->lhs);
            delta = r->imm;
        } else if (const Expr* l = immOf(node->lhs)) {
            value = stripRedundantZeroExt(node->rhs);
            delta = l->imm;
        }
    } else if (node->binOp == BinOp::Sub) {
        if (const Expr* r = immOf(node->rhs)) {
            value = stripRedundantZeroExt(node->lhs);
            delta = -r->imm;
        }
    }
}

// `e` is printed at a dispatch terminator but its value was computed
// earlier; printing it is only safe when nothing in the window can change
// it. Requires a pure expr (no Load observing intervening stores), no
// leaf register assigned inside the window (the window includes the def
// statement itself so self-referential defs like `t = t & 3` are caught),
// and no Call/Syscall clobbering a caller-saved leaf. winB==nullptr checks
// only winA[aBegin..end].
bool switchIndexFresh(const ExprPtr& e, const std::vector<Stmt>& winA,
                      size_t aBegin, const std::vector<Stmt>* winB,
                      size_t bBegin, const ArchInfo& arch) {
    if (!e || !isPure(e)) return false;
    std::unordered_set<uint32_t> leaves;
    collectReads(e, leaves);
    if (leaves.empty()) return true;
    const auto bad = [&leaves, &arch](const std::vector<Stmt>& w, size_t b) {
        for (size_t i = b; i < w.size(); ++i) {
            const Stmt& s = w[i];
            if (s.kind == StmtKind::Assign && leaves.count(s.dst)) return true;
            if (s.kind != StmtKind::Call && s.kind != StmtKind::Syscall)
                continue;
            for (uint32_t r : leaves)
                if (isCallerSaved(r, arch)) return true;
        }
        return false;
    };
    return !bad(winA, aBegin) && (!winB || !bad(*winB, bBegin));
}


// ---------------------------------------------------------------------------
// Switch recovery helpers: table classification, guard-chain bounds, and the
// shared commit path used by every recovery attempt.
// ---------------------------------------------------------------------------


// Everything recoverSwitches needs once the indirect-jump target has been
// classified as a word-indexed jump-table load.

// Matches `Imm base + idx*entryBytes` (either operand order; a Mul by the
// byte stride is accepted for hand-built IR even though makeBin usually
// canonicalizes power-of-two strides to shifts).
bool matchTableAddr(const ExprPtr& addr, Addr& base, ExprPtr& idx,
                    uint32_t entryBytes, const ArchInfo& arch) {
    if (!addr || addr->kind != Expr::Kind::Bin || addr->binOp != BinOp::Add)
        return false;
    ExprPtr baseE, scaled;
    if (addr->lhs && addr->lhs->kind == Expr::Kind::Imm) {
        baseE = addr->lhs;
        scaled = addr->rhs;
    } else if (addr->rhs && addr->rhs->kind == Expr::Kind::Imm) {
        baseE = addr->rhs;
        scaled = addr->lhs;
    } else {
        return false;
    }
    if (!scaled || scaled->kind != Expr::Kind::Bin) return false;
    ExprPtr index;
    if (scaled->binOp == BinOp::Shl) {
        const int64_t wantShift = entryBytes == 8 ? 3 : entryBytes == 4 ? 2 :
                                  entryBytes == 2 ? 1 : entryBytes == 1 ? 0 : -1;
        if (wantShift < 0 || !scaled->rhs ||
            scaled->rhs->kind != Expr::Kind::Imm ||
            scaled->rhs->imm != wantShift)
            return false;
        index = scaled->lhs;
    } else if (scaled->binOp == BinOp::Mul) {
        const bool rhsImm = scaled->rhs && scaled->rhs->kind == Expr::Kind::Imm &&
                            scaled->rhs->imm == static_cast<int64_t>(entryBytes);
        const bool lhsImm = scaled->lhs && scaled->lhs->kind == Expr::Kind::Imm &&
                            scaled->lhs->imm == static_cast<int64_t>(entryBytes);
        if (!rhsImm && !lhsImm) return false;
        index = rhsImm ? scaled->lhs : scaled->rhs;
    } else {
        return false;
    }
    if (!index) return false;
    base = maskAddr(static_cast<Addr>(baseE->imm), arch.addrBits);
    idx = index;
    return true;
}

// Classifies a resolved indirect-jump target: absolute table load
// (`*(base + idx*entryBytes)`), PIC/offset table
// (`anchor + *(base + idx*entryBytes)`), or neither (tableless affine
// dispatch is handled by tryAffineSwitch). Thirty-two-bit entries are
// accepted on every target; architecture-word entries make x64/RV64/
// AArch64 absolute function-pointer tables recognizable as well.
bool classifyTableTarget(const ExprPtr& target, TableDispatch& td, const ArchInfo& arch) {
    if (!target) return false;
    const uint32_t wordBytes = arch.addrBits >= 64 ? 8u : 4u;
    const auto entryWidthOk = [&](uint32_t width, bool fpSize) {
        return !fpSize && (width == 4 || width == wordBytes);
    };
    if (target->kind == Expr::Kind::Load) {
        if (!entryWidthOk(target->width, target->fpSize)) return false;
        td.entryBytes = target->width;
        if (!matchTableAddr(target->lhs, td.base, td.idx, td.entryBytes,
                            arch))
            return false;
        td.offsetTable = false;
        return true;
    }
    if (target->kind == Expr::Kind::Bin && target->binOp == BinOp::Add) {
        const ExprPtr* immE = nullptr;
        const ExprPtr* loadE = nullptr;
        if (target->lhs && target->lhs->kind == Expr::Kind::Imm) {
            immE = &target->lhs;
            loadE = &target->rhs;
        } else if (target->rhs && target->rhs->kind == Expr::Kind::Imm) {
            immE = &target->rhs;
            loadE = &target->lhs;
        }
        if (!immE || !loadE || !*loadE) return false;
        const ExprPtr* loadP = loadE;
        bool signEntries = false;
        // movslq idiom: the table load reaches the anchor add wrapped as
        // SignExt(Extract[0,32)(Load32)) — the standard x86-64 PIC
        // jump-table form. Unwrap when the Extract is the identity
        // window for the load width; anything else stays unclassified.
        if ((*loadP)->kind == Expr::Kind::SignExt && (*loadP)->lhs &&
            (*loadP)->lhs->kind == Expr::Kind::Extract &&
            (*loadP)->lhs->loBit == 0 && (*loadP)->lhs->lhs &&
            (*loadP)->lhs->lhs->kind == Expr::Kind::Load &&
            (*loadP)->lhs->bits == (*loadP)->lhs->lhs->width * 8) {
            loadP = &(*loadP)->lhs->lhs;
            signEntries = true;
        }
        const ExprPtr& load = *loadP;
        if (load->kind != Expr::Kind::Load ||
            !entryWidthOk(load->width, load->fpSize))
            return false;
        // Bare sign-extending loads carry the same fact in Load::signExt:
        // RV64 lw (and AArch64 ldrsw) sign-extend 32-bit PIC entries to
        // the architectural word without any explicit SignExt wrapper.
        // readTableWord is zero-extending, so missing this bit sends every
        // backward branch target to the zero-extended high-memory wrap.
        td.signEntries = signEntries || load->signExt;
        td.entryBytes = load->width;
        if (!matchTableAddr(load->lhs, td.base, td.idx, td.entryBytes, arch))
            return false;
        td.offsetTable = true;
        td.anchor = maskAddr(static_cast<Addr>((*immE)->imm), arch.addrBits);
        return true;
    }
    return false;
}

// ---- unsigned guard-condition normalization -------------------------
//
// x64 (and other flags-arch) conditional branches reach recoverSwitches
// in their raw lazy-flags form: the substituted guard is boolean algebra
// over cmp atoms — e.g. the `ja` shape
//   (CF | ZF) == 0  ==  Eq(Or(LtU(x,y), Eq(zext(Sub(x,y)),0)), 0)
// — rather than the canonical comparisons parseSwitchBound reads. Since
// every atom is a comparison over the SAME operand pair (they all derive
// from one cmp), the whole expression is a boolean function of the three
// mutually exclusive unsigned outcomes LT/EQ/GT. Evaluate it as such:
// each atom contributes the outcome mask it is true under, boolean
// structure combines the masks (And/Or/Xor bitwise, LogNot/Eq-0
// complement within the 3-bit universe), and the final mask maps back to
// one canonical comparison. Returns nullptr when any leaf or operator is
// unrecognized or atoms disagree on the operand pair — no approximation,
// the unmodified expression simply fails to parse as before.

namespace {

constexpr unsigned kOutLt = 1, kOutEq = 2, kOutGt = 4, kOutAll = 7;

struct GuardPair {
    ExprPtr x, y;
    bool set = false;
};

bool sameGuardOperands(const ExprPtr& a, const ExprPtr& b, GuardPair& gp,
                       bool commutative) {
    if (!a || !b) return false;
    // Canonicalize numeric-identity wrappers before comparing: narrow-width
    // cmp idioms wrap the same value differently across the flag atoms the
    // lifter derives from one comparison — the CF atom reads zext-to-64 of
    // the byte extraction (`cmp $0x28,%dil` unsigned-borrow widening) while
    // the ZF subtraction atom reads the bare Extract. Without convergence
    // the atoms never agree on one operand pair and the whole guard fails
    // to normalize (observed: every byte-indexed switch guard on x86-64).
    // exact-width stripping is value-preserving, so the outcome algebra is
    // unaffected.
    const ExprPtr ca = canonIdxCmpOp(a);
    const ExprPtr cb = canonIdxCmpOp(b);
    if (!gp.set) {
        gp.x = ca;
        gp.y = cb;
        gp.set = true;
        return true;
    }
    if (sameExpr(ca, gp.x) && sameExpr(cb, gp.y)) return true;
    if (commutative && sameExpr(ca, gp.y) && sameExpr(cb, gp.x)) return true;
    return false;
}


// ---- constant-reassociation-tolerant ZF agreement ---------------------
//
// x86-64 PIC switch guards rebase the index inside the guard block itself
// (`sub $0x4,%rax` before `cmp $0x17,%rax`). When the guard condition is
// env-composed, the ZF atom's subtraction `Sub(x_cmp, y_cmp)` has the cmp
// constant folded into the rebase: `Sub(Sub(rax,4),0x17)` canonicalizes to
// `Sub(rax,0x1b)` at construction. The ordering (CF) atom keeps the true
// cmp operands `(Sub(rax,4), 0x17)`, so naive per-operand agreement fails
// and the whole guard never normalizes.
//
// Equality is immune to this: x - y == 0 depends only on the DIFFERENCE
// value, and modular add/sub reassociation is exact. Decompose both the
// candidate subtraction and the established pair difference into linear
// form (single non-constant base term plus net constant offset) — when
// base and offset agree, the zero test is provably the same equality the
// established comparison tests. ORDERING atoms never use this path: a
// borrow is not a function of the difference, so they keep exact
// per-operand matching in sameGuardOperands.

// Linear decomposition of an expression's value as (base, konst) with the
// value == base + konst (mod 2^64). Fails for more than one non-constant
// base term, a negative base coefficient, or deep chains. Pure constants
// decompose with base == nullptr. The constant accumulates in uint64_t:
// the domain is modular machine arithmetic, and only bit-pattern equality
// of the net constant is ever tested.
bool linDecompRec(const ExprPtr& e, ExprPtr& base, uint64_t& konst, int sign,
                  int depth) {
    if (!e || depth > 10) return false;
    if (e->kind == Expr::Kind::Imm) {
        if (sign > 0)
            konst += static_cast<uint64_t>(e->imm);
        else
            konst -= static_cast<uint64_t>(e->imm);
        return true;
    }
    if (e->kind == Expr::Kind::Bin &&
        (e->binOp == BinOp::Add || e->binOp == BinOp::Sub)) {
        if (!linDecompRec(e->lhs, base, konst, sign, depth + 1)) return false;
        return linDecompRec(e->rhs, base, konst,
                            e->binOp == BinOp::Add ? sign : -sign, depth + 1);
    }
    if (sign < 0 || base) return false;
    base = e;
    return true;
}

// True when the subtraction x - y provably evaluates to the same machine
// difference as the established comparison pair gp.x - gp.y. Both sides
// must reduce to the same single-base linear form; constant-only
// differences never match a base-carrying pair (a constant zero test is
// not a comparison of the index).
bool zfDiffAgrees(const ExprPtr& x, const ExprPtr& y, const GuardPair& gp) {
    if (!gp.set || !gp.x || !gp.y) return false;
    ExprPtr baseG = nullptr;
    uint64_t konstG = 0;
    if (!linDecompRec(gp.x, baseG, konstG, 1, 0)) return false;
    if (!linDecompRec(gp.y, baseG, konstG, -1, 0)) return false;
    ExprPtr baseC = nullptr;
    uint64_t konstC = 0;
    if (!linDecompRec(x, baseC, konstC, 1, 0)) return false;
    if (!linDecompRec(y, baseC, konstC, -1, 0)) return false;
    if (!baseG || !baseC) return false;
    return konstG == konstC && sameExpr(baseG, baseC);
}

// ZF zero-test operand agreement: exact per-operand match first, then the
// reassociation-tolerant difference proof. The ordering atom's pair stays
// authoritative — a borrow is not difference-determined, so only equality
// atoms may use the tolerant path.
bool zfSubAgrees(const ExprPtr& x, const ExprPtr& y, GuardPair& gp,
                 bool commutative) {
    if (sameGuardOperands(x, y, gp, commutative)) return true;
    if (!gp.set) return false;
    return zfDiffAgrees(x, y, gp);
}

// Outcome mask for a leaf atom, or -1 when unrecognized. Handles plain
// unsigned/equality comparisons, the masked-subtraction zero tests the
// narrow-width cmp lifter emits for ZF, and the 64-bit Flag carry forms.
int guardAtomMask(const ExprPtr& e, GuardPair& gp) {
    if (!e) return -1;
    if (e->kind == Expr::Kind::Imm)
        return e->imm != 0 ? static_cast<int>(kOutAll) : 0;
    if (e->kind == Expr::Kind::Flag && e->auxOp == static_cast<uint32_t>(FlagOp::CarrySub)) {
        // CF of x - y == unsigned borrow == x <u y.
        if (sameGuardOperands(e->lhs, e->rhs, gp, false)) return kOutLt;
        return -1;
    }
    if (e->kind != Expr::Kind::Bin) return -1;
    // Masked-subtraction equality idiom: (zext)(x - y) ==/!= 0 — the
    // cmp-at-width-w zero test. Equality of the minuend/subtrahend.
    if ((e->binOp == BinOp::Eq || e->binOp == BinOp::Ne) && e->rhs &&
        e->rhs->kind == Expr::Kind::Imm && e->rhs->imm == 0 && e->lhs) {
        const ExprPtr& inner = e->lhs;
        const ExprPtr& sub = inner;
        if (sub->kind == Expr::Kind::Bin && sub->binOp == BinOp::Sub &&
            sub->lhs && sub->rhs) {
            if (zfSubAgrees(sub->lhs, sub->rhs, gp, true))
                return e->binOp == BinOp::Eq ? kOutEq : (kOutLt | kOutGt);
        }
        // Wrappers around the subtraction: ZeroExt / Extract / mask-And.
        if ((inner->kind == Expr::Kind::ZeroExt ||
             inner->kind == Expr::Kind::Extract) && inner->lhs &&
            inner->lhs->kind == Expr::Kind::Bin &&
            inner->lhs->binOp == BinOp::Sub) {
            if (zfSubAgrees(inner->lhs->lhs, inner->lhs->rhs, gp, true))
                return e->binOp == BinOp::Eq ? kOutEq : (kOutLt | kOutGt);
        }
        if (inner->kind == Expr::Kind::Bin && inner->binOp == BinOp::And &&
            inner->lhs && inner->lhs->kind == Expr::Kind::Bin &&
            inner->lhs->binOp == BinOp::Sub) {
            if (zfSubAgrees(inner->lhs->lhs, inner->lhs->rhs, gp, true))
                return e->binOp == BinOp::Eq ? kOutEq : (kOutLt | kOutGt);
        }
    }
    if (!e->lhs || !e->rhs) return -1;
    const bool commutative =
        e->binOp == BinOp::Eq || e->binOp == BinOp::Ne;
    unsigned mask = 0;
    switch (e->binOp) {
        case BinOp::LtU: mask = kOutLt; break;
        case BinOp::LeU: mask = kOutLt | kOutEq; break;
        case BinOp::GtU: mask = kOutGt; break;
        case BinOp::GeU: mask = kOutGt | kOutEq; break;
        case BinOp::Eq:  mask = kOutEq; break;
        case BinOp::Ne:  mask = kOutLt | kOutGt; break;
        default: return -1;
    }
    if (!sameGuardOperands(e->lhs, e->rhs, gp, commutative)) return -1;
    return static_cast<int>(mask);
}

int guardOutcomeMask(const ExprPtr& e, GuardPair& gp, int depth = 0) {
    if (!e || depth > 12) return -1;
    if (e->kind == Expr::Kind::Un && e->unOp == UnOp::LogNot) {
        const int m = guardOutcomeMask(e->lhs, gp, depth + 1);
        return m < 0 ? -1 : static_cast<int>(~m & kOutAll);
    }
    if (e->kind == Expr::Kind::Bin &&
        (e->binOp == BinOp::Eq || e->binOp == BinOp::Ne) && e->rhs &&
        e->rhs->kind == Expr::Kind::Imm && e->rhs->imm == 0) {
        // (cmp) == 0 / != 0 wrappers negate/pass boolean subexpressions —
        // but only when the inner is itself boolean algebra, otherwise
        // this is the ZF leaf form handled by guardAtomMask.
        const int inner = guardOutcomeMask(e->lhs, gp, depth + 1);
        if (inner >= 0)
            return e->binOp == BinOp::Ne ? inner
                                         : static_cast<int>(~inner & kOutAll);
        return guardAtomMask(e, gp);
    }
    if (e->kind == Expr::Kind::Bin &&
        (e->binOp == BinOp::And || e->binOp == BinOp::Or ||
         e->binOp == BinOp::Xor)) {
        const int lm = guardOutcomeMask(e->lhs, gp, depth + 1);
        const int rm = guardOutcomeMask(e->rhs, gp, depth + 1);
        if (lm < 0 || rm < 0) return -1;
        switch (e->binOp) {
            case BinOp::And: return lm & rm;
            case BinOp::Or:  return lm | rm;
            default:         return lm ^ rm;
        }
    }
    return guardAtomMask(e, gp);
}

}  // namespace

// Canonicalize a lazy-flags boolean guard into a single unsigned/equality
// comparison over one operand pair, or nullptr when the shape is not pure
// boolean algebra over a consistent pair. See the design comment above.
ExprPtr normalizeUnsignedGuardCmp(const ExprPtr& cond) {
    if (!cond) return nullptr;
    GuardPair gp;
    const int mask = guardOutcomeMask(cond, gp, 0);
    if (mask < 0 || !gp.set || !gp.x || !gp.y) return nullptr;
    // The outcome universe is only meaningful when the operands are pure
    // (re-evaluating a load per outcome is nonsense) — cmp operands are
    // registers/extensions in practice.
    if (!isPure(gp.x) || !isPure(gp.y)) return nullptr;
    BinOp op;
    switch (static_cast<unsigned>(mask)) {
        case kOutLt:            op = BinOp::LtU; break;
        case kOutLt | kOutEq:   op = BinOp::LeU; break;
        case kOutGt:            op = BinOp::GtU; break;
        case kOutGt | kOutEq:   op = BinOp::GeU; break;
        case kOutEq:            op = BinOp::Eq; break;
        case kOutLt | kOutGt:   op = BinOp::Ne; break;
        default: return nullptr;  // never/always true — not a usable bound
    }
    return Expr::makeBin(op, gp.x, gp.y);
}

// Comparison ops with the immediate moved to the right-hand side.
// (Distinct from the path-facts helpers above: these also cover the
// unsigned comparisons.)
BinOp boundSwapCmp(BinOp op, const ArchInfo& /*arch*/) {
    switch (op) {
        case BinOp::Lt:  return BinOp::Gt;
        case BinOp::Le:  return BinOp::Ge;
        case BinOp::Gt:  return BinOp::Lt;
        case BinOp::Ge:  return BinOp::Le;
        case BinOp::LtU: return BinOp::GtU;
        case BinOp::LeU: return BinOp::GeU;
        case BinOp::GtU: return BinOp::LtU;
        case BinOp::GeU: return BinOp::LeU;
        default: return op;
    }
}

// Comparison that holds when the original condition is false.
BinOp boundNegateCmp(BinOp op, const ArchInfo& /*arch*/) {
    switch (op) {
        case BinOp::Lt:  return BinOp::Ge;
        case BinOp::Le:  return BinOp::Gt;
        case BinOp::Gt:  return BinOp::Le;
        case BinOp::Ge:  return BinOp::Lt;
        case BinOp::LtU: return BinOp::GeU;
        case BinOp::LeU: return BinOp::GtU;
        case BinOp::GtU: return BinOp::LeU;
        case BinOp::GeU: return BinOp::LtU;
        default: return op;
    }
}

// Which proven-range space a guard comparison constrains.

// A single comparison extracted from a guard condition. `point` marks an
// exact `expr == imm` equality; otherwise `op`/`imm` is an inclusive range
// bound with the polarity of `cond == truth` already applied.

bool isIntCompare(BinOp op, const ArchInfo& /*arch*/) {
    switch (op) {
        case BinOp::Lt: case BinOp::Le: case BinOp::Gt: case BinOp::Ge:
        case BinOp::LtU: case BinOp::LeU: case BinOp::GtU: case BinOp::GeU:
        case BinOp::Eq: case BinOp::Ne:
            return true;
        default:
            return false;
    }
}

// Extracts the range constraints on the switch index proven when `cond`
// evaluates to `truth`. Handles `!`, `&&` (truth side only), `||` (false
// side only), `==/!= 0` unwrapping, and `x == k` point constraints.
// `idxRaw` is the syntactic table index, `indexExpr` its reg-resolved form,
// and `value`/`delta` come from splitSwitchIndex — comparisons may bind to
// either space. Returns false on any unsupported shape.
bool collectBounds(const ExprPtr& cond, bool truth, const ExprPtr& idxRaw,
                   const ExprPtr& indexExpr, const ExprPtr& value,
                   std::vector<RawBound>& out, const ArchInfo& arch) {
    if (!cond) return false;
    if (cond->kind == Expr::Kind::Un && cond->unOp == UnOp::LogNot)
        return collectBounds(cond->lhs, !truth, idxRaw, indexExpr, value, out, arch);
    if (cond->kind != Expr::Kind::Bin) return false;
    const BinOp op = cond->binOp;
    if (op == BinOp::And) {
        if (!truth) return false;  // !(a && b) is a disjunction: not splittable
        return collectBounds(cond->lhs, true, idxRaw, indexExpr, value, out, arch) &&
               collectBounds(cond->rhs, true, idxRaw, indexExpr, value, out, arch);
    }
    if (op == BinOp::Or) {
        if (truth) return false;  // a || b being true is a disjunction
        return collectBounds(cond->lhs, false, idxRaw, indexExpr, value, out, arch) &&
               collectBounds(cond->rhs, false, idxRaw, indexExpr, value, out, arch);
    }
    // `(cmp) == 0` / `(cmp) != 0` wrappers around a comparison.
    if ((op == BinOp::Eq || op == BinOp::Ne) &&
        ((cond->rhs && cond->rhs->kind == Expr::Kind::Imm && cond->rhs->imm == 0) ||
         (cond->lhs && cond->lhs->kind == Expr::Kind::Imm && cond->lhs->imm == 0))) {
        const ExprPtr& inner =
            (cond->rhs && cond->rhs->kind == Expr::Kind::Imm && cond->rhs->imm == 0)
                ? cond->lhs
                : cond->rhs;
        // cond == truth  <=>  inner == (op == Ne ? truth : !truth)
        return collectBounds(inner, op == BinOp::Ne ? truth : !truth,
                             idxRaw, indexExpr, value, out, arch);
    }
    if (!isIntCompare(op, arch)) return false;

    // Normal form: expression on the left, immediate on the right.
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

    // Pick the proven-range space. `value` is checked first: when delta == 0
    // it is structurally identical to the index and the value space accepts
    // signed comparisons the raw-index space rejects.
    BoundSpace space;
    if (sameExpr(*valSide, value)) {
        space = BoundSpace::kValue;
    } else if (sameExpr(*valSide, idxRaw) || sameExpr(*valSide, indexExpr)) {
        space = BoundSpace::kIndex;
    } else {
        return false;
    }

    if (cop == BinOp::Eq || cop == BinOp::Ne) {
        // Only equality yields a usable point; disequality cannot bound.
        const bool equal = (cop == BinOp::Eq) == truth;
        if (!equal) return false;
        out.push_back({space, BinOp::Eq, k, true});
        return true;
    }
    if (!truth) cop = boundNegateCmp(cop, arch);
    out.push_back({space, cop, k, false});
    return true;
}

// Folds the raw bounds of one guard chain into an inclusive index interval
// [idxLo, idxHi]. Value-space intervals map through `delta` and must not
// wrap; index-space intervals are unsigned only (signed compares on the raw
// index can be non-contiguous once interpreted as uint32). Returns false
// when the proven range cannot be represented.
bool boundsToIndexRange(const std::vector<RawBound>& bounds, int64_t delta,
                        int64_t& idxLo, int64_t& idxHi, const ArchInfo& arch) {
    idxLo = 0;
    idxHi = 0xFFFFFFFFll;
    bool iSet = false;
    int64_t ilo = 0, ihi = 0xFFFFFFFFll;
    bool vSet = false, vSigned = false, vInit = false;
    int64_t vlo = 0, vhi = 0;
    for (const RawBound& b : bounds) {
        // The slot proof domain is uint32 (see the header contract). On
        // 64-bit targets, immediates outside that domain must not be
        // truncated into small slots: `x == 0x100000000` is not a proof
        // that a qword index is slot 0. Signed32 constants remain
        // available to signed compares; ambiguous unsigned/point constants
        // with the sign bit set are rejected conservatively.
        if (arch.addrBits > 32) {
            const bool sgn = (b.op == BinOp::Lt || b.op == BinOp::Le ||
                              b.op == BinOp::Gt || b.op == BinOp::Ge);
            if (b.point || !sgn) {
                if (b.imm < 0 || b.imm > 0xFFFFFFFFll) return false;
            } else if (b.imm < -2147483648ll || b.imm > 2147483647ll) {
                return false;
            }
        }
        if (b.space == BoundSpace::kIndex) {
            iSet = true;
            if (b.point) {
                const int64_t p = static_cast<int64_t>(static_cast<uint32_t>(b.imm));
                ilo = std::max(ilo, p);
                ihi = std::min(ihi, p);
            } else {
                const int64_t ku = static_cast<int64_t>(static_cast<uint32_t>(b.imm));
                switch (b.op) {
                    case BinOp::LtU: ihi = std::min(ihi, ku - 1); break;
                    case BinOp::LeU: ihi = std::min(ihi, ku); break;
                    case BinOp::GtU: ilo = std::max(ilo, ku + 1); break;
                    case BinOp::GeU: ilo = std::max(ilo, ku); break;
                    default: return false;  // signed compare on raw index
                }
            }
            continue;
        }
        // kValue
        if (b.point) {
            // value == k  =>  idx = wrap32(k + delta): an exact point.
            const int64_t p = static_cast<int64_t>(static_cast<uint32_t>(
                static_cast<int64_t>(static_cast<uint32_t>(b.imm)) + delta));
            idxLo = std::max(idxLo, p);
            idxHi = std::min(idxHi, p);
            continue;
        }
        const bool sgn = (b.op == BinOp::Lt || b.op == BinOp::Le ||
                          b.op == BinOp::Gt || b.op == BinOp::Ge);
        const bool uns = (b.op == BinOp::LtU || b.op == BinOp::LeU ||
                          b.op == BinOp::GtU || b.op == BinOp::GeU);
        if (!sgn && !uns) return false;
        if (!vInit) {
            vInit = true;
            vSet = true;
            vSigned = sgn;
            vlo = sgn ? -2147483648ll : 0;
            vhi = sgn ? 2147483647ll : 0xFFFFFFFFll;
        } else if (vSigned != sgn) {
            return false;  // cannot mix signed and unsigned domains
        }
        const int64_t k = sgn ? static_cast<int64_t>(static_cast<int32_t>(b.imm))
                              : static_cast<int64_t>(static_cast<uint32_t>(b.imm));
        switch (b.op) {
            case BinOp::Lt: case BinOp::LtU: vhi = std::min(vhi, k - 1); break;
            case BinOp::Le: case BinOp::LeU: vhi = std::min(vhi, k); break;
            case BinOp::Gt: case BinOp::GtU: vlo = std::max(vlo, k + 1); break;
            case BinOp::Ge: case BinOp::GeU: vlo = std::max(vlo, k); break;
            default: return false;
        }
    }
    if (iSet) {
        idxLo = std::max(idxLo, ilo);
        idxHi = std::min(idxHi, ihi);
    }
    if (vSet) {
        // The whole proven value interval must map to idx without wrapping
        // or the covered index set is not contiguous.
        if (vlo + delta < 0 || vhi + delta > 0xFFFFFFFFll) return false;
        idxLo = std::max(idxLo, vlo + delta);
        idxHi = std::min(idxHi, vhi + delta);
    }
    return idxLo <= idxHi;
}

// Result of resolving a possibly-register table index through same-block
// (or guard-block) assigns: `expr` is the pre-split index expression, and
// (seg, stmt) locate the assign that produced it for freshness checks.

// Resolves `idxRaw` when it is a bare register: scans `order` (innermost
// block first) for the last assign to that register and returns its value.
ResolvedIndex resolveSwitchIndex(const ExprPtr& idxRaw,
                               const std::vector<const std::vector<Stmt>*>& order, const ArchInfo& /*arch*/) {
    ResolvedIndex r;
    r.expr = idxRaw;
    if (!idxRaw || idxRaw->kind != Expr::Kind::Reg) return r;
    for (size_t s = 0; s < order.size(); ++s) {
        const auto& w = *order[s];
        ExprPtr val;
        size_t last = 0;
        bool found = false;
        for (size_t i = 0; i < w.size(); ++i) {
            if (w[i].kind == StmtKind::Assign && w[i].dst == idxRaw->reg) {
                found = true;
                last = i;
                val = w[i].value;
            }
        }
        if (found) {
            r.expr = val;
            r.seg = static_cast<int>(s);
            r.stmt = last;
            return r;
        }
    }
    return r;
}

// One link in a proven guard chain feeding a jump-table dispatch.

// Walks backwards from the dispatch block through CondJump predecessors
// that all share one "other" (default-side) successor, collecting the guard
// chain outermost-first. Every collected guard must have exactly the
// previous guard (or, for the innermost, nothing else) as predecessor so
// the proven bounds actually dominate the dispatch. Returns false when no
// guard exists or the structure is ambiguous.
bool collectGuardChain(Function& fn, BasicBlock& dispatch,
                       const std::unordered_map<Addr, int>& blockAt,
                       std::vector<GuardStep>& guards, Addr& defaultAddr, const ArchInfo& /*arch*/) {
    std::unordered_map<Addr, BasicBlock*> byStart;
    for (auto& b : fn.blocks) byStart[b.start] = &b;

    struct PredEdge { Addr from; };
    std::unordered_map<Addr, std::vector<PredEdge>> preds;
    auto addPred = [&](Addr to, Addr from) {
        if (blockAt.count(to)) preds[to].push_back({from});
    };
    for (const auto& p : fn.blocks) {
        switch (p.term.kind) {
            case TermKind::CondJump:
                addPred(p.term.target, p.start);
                addPred(p.term.fallthrough, p.start);
                break;
            case TermKind::Jump:
                addPred(p.term.target, p.start);
                break;
            case TermKind::Fall:
                addPred(p.end, p.start);
                break;
            case TermKind::IndirectJump:
                if (p.term.isSwitch)
                    for (int s : p.succ)
                        if (s >= 0 && s < static_cast<int>(fn.blocks.size()))
                            addPred(fn.blocks[s].start, p.start);
                break;
            default:
                break;
        }
    }

    Addr current = dispatch.start;
    Addr def = 0;
    std::vector<GuardStep> rev;  // collected innermost-first
    for (int step = 0; step < 4; ++step) {
        const auto it = preds.find(current);
        if (it == preds.end()) break;
        BasicBlock* g = nullptr;
        bool taken = false;
        Addr other = 0;
        int nCand = 0;
        for (const auto& e : it->second) {
            const auto bi = byStart.find(e.from);
            if (bi == byStart.end()) continue;
            BasicBlock* p = bi->second;
            if (p->term.kind != TermKind::CondJump) continue;
            const bool toT = p->term.target == current;
            const bool toF = p->term.fallthrough == current;
            if (!toT && !toF) continue;
            ++nCand;
            g = p;
            taken = toT;
            other = toT ? p->term.fallthrough : p->term.target;
        }
        if (nCand != 1 || !g) break;      // 0 or ambiguous: chain ends
        if (other == current) break;      // degenerate: both edges continue
        if (def == 0) {
            def = other;
        } else if (other != def) {
            break;                        // unrelated predecessor: chain ends
        }
        rev.push_back({g, taken, other});
        current = g->start;
    }
    if (rev.empty() || def == 0 || !blockAt.count(def) || def == dispatch.start)
        return false;
    for (const auto& s : rev)
        if (s.block->start == def) return false;

    guards.assign(rev.rbegin(), rev.rend());  // outermost-first
    defaultAddr = def;

    // Structural validation: the dispatch block's only predecessor must be
    // the innermost guard, and each inner guard's only predecessor must be
    // the previous (outer) guard — otherwise some path reaches the dispatch
    // without passing every bound.
    auto solePred = [&](Addr start, Addr expectFrom) {
        const auto it = preds.find(start);
        return it != preds.end() && it->second.size() == 1 &&
               it->second[0].from == expectFrom;
    };
    {
        const auto it = preds.find(dispatch.start);
        if (it == preds.end() || it->second.size() != 1 ||
            it->second[0].from != guards.back().block->start)
            return false;
    }
    for (size_t i = 1; i < guards.size(); ++i)
        if (!solePred(guards[i].block->start, guards[i - 1].block->start))
            return false;
    return true;
}



// ---------------------------------------------------------------------------
// Per-register type recovery (M7, arch)
// ---------------------------------------------------------------------------



const char* scalarName(ScalarTy t, const ArchInfo& arch) {
    switch (t) {
        case ScalarTy::I8: return "int8_t";
        case ScalarTy::U8: return "uint8_t";
        case ScalarTy::I16: return "int16_t";
        case ScalarTy::U16: return "uint16_t";
        case ScalarTy::I32: return "int32_t";
        case ScalarTy::U32: return "uint32_t";
        case ScalarTy::I64: return "int64_t";
        case ScalarTy::U64: return "uint64_t";
        // Unknown and word-width signed scalars both name the register
        // word type: int32_t on RV32, int64_t on 64-bit targets.
        default: return wordIntType(arch);
    }
}

// What a definition's root expression contributes to the register's type.
// "Word" candidates key off the arch's integer data width (= addrBits):
// a full-register definition is I32/U32 evidence on RV32 and I64/U64 on
// RV64. Sub-word loads keep their data width on every arch (a width-4
// load is 32-bit data even on RV64).

Cand classifyDef(const ExprPtr& v, const ArchInfo& arch) {
    Cand c;
    if (!v) return c;
    const CandKind wordI =
        arch.addrBits >= 64 ? CandKind::I64 : CandKind::I32;
    const CandKind wordU =
        arch.addrBits >= 64 ? CandKind::U64 : CandKind::U32;
    switch (v->kind) {
        case Expr::Kind::Load:
            if (v->width == 1) {
                c.kind = CandKind::Narrow;
                c.narrow = v->signExt ? ScalarTy::I8 : ScalarTy::U8;
            } else if (v->width == 2) {
                c.kind = CandKind::Narrow;
                c.narrow = v->signExt ? ScalarTy::I16 : ScalarTy::U16;
            } else if (v->width * 8 >= arch.addrBits) {
                // Full-register load: the register holds a word-width
                // value (RV64 `ld`, RV32 `lw`/`lwu`). Signed is the
                // conservative default, matching the historical I32.
                c.kind = wordI;
            } else {
                // Sub-word data load wider than 2 bytes (RV64 `lw`/`lwu`):
                // 32-bit data on a 64-bit register — keep the historical
                // 32-bit candidate.
                c.kind = CandKind::I32;
            }
            return c;
        case Expr::Kind::Imm:
            c.kind = CandKind::Wild;
            c.imm = v->imm;
            c.hasImm = true;
            return c;
        case Expr::Kind::Reg:
            if (v->reg != arch.conv.zeroReg) {
                c.kind = CandKind::Copy;
                c.copySrc = v->reg;
            } else {
                c.kind = CandKind::Wild;  // x0 reads as constant zero
                c.imm = 0;
                c.hasImm = true;
            }
            return c;
        case Expr::Kind::Bin:
            if (v->binOp == BinOp::DivU || v->binOp == BinOp::RemU ||
                v->binOp == BinOp::Shr || v->binOp == BinOp::MulHU ||
                v->binOp == BinOp::MulHSU) {
                c.kind = wordU;
            } else {
                c.kind = wordI;
            }
            return c;
        default:
            c.kind = wordI;
            return c;
    }
}

// Interprocedural return types arrive as emitter type names; only the scalar
// kinds participate (pointer returns collapse to the word int type at
// emission anyway, so an unrecognized name defaults to the signed word).
ScalarTy scalarTyFromName(const std::string& name, const ArchInfo& arch) {
    if (name == "int8_t") return ScalarTy::I8;
    if (name == "uint8_t") return ScalarTy::U8;
    if (name == "int16_t") return ScalarTy::I16;
    if (name == "uint16_t") return ScalarTy::U16;
    if (name == "int32_t") return ScalarTy::I32;
    if (name == "uint32_t") return ScalarTy::U32;
    if (arch.addrBits >= 64) {
        // 64-bit scalar names exist only on 64-bit targets; on RV32 they
        // collapse to the historical signed-word default below.
        if (name == "int64_t") return ScalarTy::I64;
        if (name == "uint64_t") return ScalarTy::U64;
    }
    // Pointer/other names collapse to the signed register word.
    return arch.addrBits >= 64 ? ScalarTy::I64 : ScalarTy::I32;
}

Cand scalarTyToCand(ScalarTy s, const ArchInfo& /*arch*/) {
    Cand c;
    if (s == ScalarTy::I8 || s == ScalarTy::U8 || s == ScalarTy::I16 ||
        s == ScalarTy::U16) {
        c.kind = CandKind::Narrow;
        c.narrow = s;
    } else if (s == ScalarTy::U32) {
        c.kind = CandKind::U32;
    } else if (s == ScalarTy::U64) {
        c.kind = CandKind::U64;
    } else if (s == ScalarTy::I64) {
        c.kind = CandKind::I64;
    }
    return c;
}

bool immFits(ScalarTy t, int64_t v, const ArchInfo& /*arch*/) {
    switch (t) {
        case ScalarTy::I8: return v >= -128 && v <= 127;
        case ScalarTy::U8: return v >= 0 && v <= 255;
        case ScalarTy::I16: return v >= -32768 && v <= 32767;
        case ScalarTy::U16: return v >= 0 && v <= 65535;
        default: return true;
    }
}


// signedCtx marks operands of operations printed without unsigned casts
// (signed compares, signed div/rem): a uint32_t-typed register there would
// change C semantics, so it must be demoted to int32_t. unsignedCtx marks
// operands of unsigned-semantic ops (divu/remu/srl/unsigned compares):
// evidence that a def-less register may honestly be uint32_t. signedCastCtx
// marks operands of self-casting but signed-interpreted ops (sar, mulh*):
// the printer casts explicitly, but the register is still used signed.

void scanExprUses(const ExprPtr& e, bool signedCtx,
                  std::unordered_map<uint32_t, UseInfo>& uses,
                  bool unsignedCtx, bool signedCastCtx, const ArchInfo& arch) {
    if (!e) return;
    switch (e->kind) {
        case Expr::Kind::Reg:
            if (e->reg == arch.conv.zeroReg) return;
            {
                UseInfo& u = uses[e->reg];
                u.other = true;
                ++u.reads;
                if (signedCtx) u.signedUse = true;
                if (unsignedCtx) u.unsignedUse = true;
                if (signedCastCtx) u.signedCastUse = true;
            }
            return;
        case Expr::Kind::Bin: {
            const BinOp op = e->binOp;
            // FP binary ops: operands are FP values — signedness is
            // meaningless and must not mark FP registers as int/pointer.
            if (isFpBinOp(op)) {
                scanExprUses(e->lhs, false, uses);
                scanExprUses(e->rhs, false, uses);
                return;
            }
            // Self-casting ops wrap their operands in explicit (u)int32_t
            // casts (or are sign-insensitive), so operand signedness does not
            // matter there; transparent ops propagate the parent's context.
            bool selfCasting = false;
            switch (op) {
                case BinOp::DivU: case BinOp::RemU: case BinOp::Shr:
                case BinOp::Sar: case BinOp::MulH: case BinOp::MulHU:
                case BinOp::MulHSU:
                case BinOp::LtU: case BinOp::LeU: case BinOp::GtU: case BinOp::GeU:
                case BinOp::Eq: case BinOp::Ne:
                    selfCasting = true;
                    break;
                default:
                    break;
            }
            const bool signedSensitive = op == BinOp::Lt || op == BinOp::Le ||
                                         op == BinOp::Gt || op == BinOp::Ge ||
                                         op == BinOp::Div || op == BinOp::Rem;
            const bool unsignedOp = op == BinOp::DivU || op == BinOp::RemU ||
                                    op == BinOp::Shr || op == BinOp::LtU ||
                                    op == BinOp::LeU || op == BinOp::GtU ||
                                    op == BinOp::GeU;
            const bool signedCastOp = op == BinOp::Sar || op == BinOp::MulH ||
                                      op == BinOp::MulHU || op == BinOp::MulHSU;
            const bool childSigned = selfCasting
                ? false
                : (signedCtx || signedSensitive);
            // Unsigned-semantic ops mark their whole operand subtree;
            // signed-sensitive and signed-self-cast ops reset the context.
            const bool childUnsigned = unsignedOp ? true
                : (signedSensitive || signedCastOp ? false : unsignedCtx);
            // Signed-cast context propagates conservatively through every op:
            // over-marking only keeps a register int32_t, never the reverse.
            const bool childSignedCast = signedCastOp ? true : signedCastCtx;
            scanExprUses(e->lhs, childSigned, uses, childUnsigned, childSignedCast);
            scanExprUses(e->rhs, childSigned, uses, childUnsigned, childSignedCast);
            return;
        }
        case Expr::Kind::Un:
            // FP unary ops: the operand's signedness is meaningless for FP
            // sources; int-source ops (fmv.w.x, fcvt.s.w) are raw bit moves.
            if (isFpUnOp(e->unOp)) {
                scanExprUses(e->lhs, false, uses);
                return;
            }
            scanExprUses(e->lhs, signedCtx, uses, unsignedCtx, signedCastCtx);
            return;
        case Expr::Kind::Select:
            // The condition is a boolean use (sign-insensitive); the arms
            // inherit the surrounding signedness context.
            scanExprUses(e->lhs, false, uses);
            scanExprUses(e->rhs, signedCtx, uses, unsignedCtx, signedCastCtx);
            scanExprUses(e->selElse, signedCtx, uses, unsignedCtx, signedCastCtx);
            return;
        case Expr::Kind::Fma:
            // All three operands are FP values; mark them sign-insensitive.
            scanExprUses(e->lhs, false, uses);
            scanExprUses(e->rhs, false, uses);
            scanExprUses(e->selElse, false, uses);
            return;
        case Expr::Kind::Load:
            // The address subtree is an address use, not a value use; the
            // loaded value participates in the parent's signedness context.
            scanAddrRoot(e->lhs, uses, static_cast<int>(e->width));
            return;
        case Expr::Kind::Extract:
        case Expr::Kind::ZeroExt:
        case Expr::Kind::SignExt:
            // Width-changing wrappers are transparent for use scanning:
            // x64 movzx keeps the Load beneath a ZeroExt, and hiding that
            // subtree would lose both the memory address use and the index
            // read needed by pointer recovery.
            scanExprUses(e->lhs, signedCtx, uses, unsignedCtx, signedCastCtx);
            return;
        case Expr::Kind::Concat:
            scanExprUses(e->lhs, false, uses);
            scanExprUses(e->rhs, false, uses);
            return;
        case Expr::Kind::Flag:
            scanExprUses(e->lhs, false, uses);
            scanExprUses(e->rhs, false, uses);
            return;
        case Expr::Kind::Intrinsic:
            for (const auto& arg : e->args)
                scanExprUses(arg, false, uses);
            return;
        default:
            return;
    }
}

// Address-context scan for a load/store address expression. Returns true
// only when every node has an emitter-supported offset shape (Reg, Imm,
// Add/Sub-by-Imm, *scale or <<k index terms); registers forming the single
// base are collected in `bases`, and registers inside index terms are
// ordinary integer uses. Any other node makes the whole address unclean so
// its base registers fall back to integer uses — matching the emitter, which
// only renders these shapes as byte arithmetic on a char* base.
bool scanAddrExpr(const ExprPtr& e, std::vector<uint32_t>& bases,
                  std::unordered_map<uint32_t, UseInfo>& uses, int width,
                  int depth, const ArchInfo& arch) {
    if (!e || depth > 16) {
        scanExprUses(e, false, uses);
        return false;
    }
    switch (e->kind) {
        case Expr::Kind::Reg:
            if (e->reg != arch.conv.zeroReg) bases.push_back(e->reg);
            return true;
        case Expr::Kind::Imm:
            return true;
        case Expr::Kind::Bin: {
            const BinOp op = e->binOp;
            if (op == BinOp::Add) {
                // `p + i` indexed form at byte granularity: two bare
                // registers where the left is the base (compilers emit
                // base + index) and the right is a byte-offset index read
                // covered by idxReads. Restricted to width-1 accesses:
                // wider accesses cannot render a bare register index as
                // element arithmetic, so `p + q` stays unclean there.
                const bool lReg = width == 1 && e->lhs &&
                                  e->lhs->kind == Expr::Kind::Reg &&
                                  e->lhs->reg != arch.conv.zeroReg;
                const bool rReg = e->rhs && e->rhs->kind == Expr::Kind::Reg &&
                                  e->rhs->reg != arch.conv.zeroReg;
                if (lReg && rReg) {
                    bases.push_back(e->lhs->reg);
                    scanExprUses(e->rhs, false, uses);
                    ++uses[e->rhs->reg].idxReads;
                    return true;
                }
                const bool a = scanAddrExpr(e->lhs, bases, uses, width, depth + 1);
                const bool b = scanAddrExpr(e->rhs, bases, uses, width, depth + 1);
                return a && b;
            }
            if (op == BinOp::Sub && e->rhs->kind == Expr::Kind::Imm)
                return scanAddrExpr(e->lhs, bases, uses, width, depth + 1);
            // Scaled-index terms: the non-immediate operand is an integer use.
            if (op == BinOp::Mul &&
                (e->lhs->kind == Expr::Kind::Imm || e->rhs->kind == Expr::Kind::Imm)) {
                scanExprUses(e->lhs->kind == Expr::Kind::Imm ? e->rhs : e->lhs, false, uses);
                return true;
            }
            if (op == BinOp::Shl && e->rhs->kind == Expr::Kind::Imm &&
                e->rhs->imm >= 0 && e->rhs->imm <= 16) {
                scanExprUses(e->lhs, false, uses);
                return true;
            }
            scanExprUses(e, false, uses);
            return false;
        }
        default:
            scanExprUses(e, false, uses);
            return false;
    }
}

void scanAddrRoot(const ExprPtr& e, std::unordered_map<uint32_t, UseInfo>& uses,
                  int width, const ArchInfo& /*arch*/) {
    std::vector<uint32_t> bases;
    const bool clean = scanAddrExpr(e, bases, uses, width);
    // Exactly one base-register occurrence makes a clean pointer offset;
    // zero (pure constant) or several (p + q, p + p) are not pointer uses.
    if (clean && bases.size() == 1) {
        uses[bases[0]].addrExact = true;
        // Width is the access size in bytes (1,2,4,8); bit `1 << width`
        // records it. Width 8 exists only on 64-bit targets.
        if (width > 0 && width <= 8) uses[bases[0]].addrWidthMask |= 1u << width;
    } else {
        for (uint32_t r : bases) {
            uses[r].other = true;
            ++uses[r].reads;
        }
    }
}

void scanStmtUses(const Stmt& stmt, std::unordered_map<uint32_t, UseInfo>& uses, const ArchInfo& arch) {
    switch (stmt.kind) {
        case StmtKind::Assign:
            scanExprUses(stmt.value, false, uses);
            break;
        case StmtKind::Store:
            scanAddrRoot(stmt.addr, uses, static_cast<int>(stmt.width), arch);
            scanExprUses(stmt.value, false, uses);
            scanExprUses(stmt.mask, false, uses);
            break;
        case StmtKind::Call:
            scanExprUses(stmt.callee, false, uses);
            scanExprUses(stmt.cond, false, uses);
            for (const auto& arg : stmt.args) scanExprUses(arg, false, uses);
            break;
        case StmtKind::Syscall:
            break;
    }
}



// Would renaming pseudo-register B onto A preserve semantics? Merging two
// versions that interfere only through their own phi copies (the loop-carried
// `a0_2 = a0_0` / `a0_0 = a0_2 + x` shadows) is safe iff the single merged
// cell always holds the value each read expects. PairState records what the
// merged cell provably holds at a program point: Eq (A and B agree), A (holds
// A's value), B (holds B's value), or Unk. A read of A is safe under A|Eq, a
// read of B under B|Eq; joins keep a state only when every predecessor agrees
// (Eq absorbs into the concrete state since it satisfies both reads).

PairState pairMeet(PairState x, PairState y, const ArchInfo& /*arch*/) {
    if (x == y) return x;
    if (x == PairState::Unk || y == PairState::Unk) return PairState::Unk;
    if (x == PairState::Eq) return y;
    if (y == PairState::Eq) return x;
    return PairState::Unk;  // A vs B: the cell cannot hold both values
}

bool pseudoPairMergeSafe(const Function& fn, uint32_t A, uint32_t B, const ArchInfo& arch) {
    const int n = static_cast<int>(fn.blocks.size());
    if (n == 0) return false;
    std::vector<std::vector<int>> pred(n);
    for (int b = 0; b < n; ++b)
        for (int s : fn.blocks[b].succ)
            if (s >= 0 && s < n) pred[s].push_back(b);

    // Defs only: Assign is the sole pseudo-register definition. A cross copy
    // (`A = B` / `B = A`) re-establishes equality; any other def of exactly
    // one member leaves the cell holding that member's value.
    auto transfer = [&](const Stmt& s, PairState st) -> PairState {
        if (s.kind != StmtKind::Assign) return st;
        const bool dA = s.dst == A, dB = s.dst == B;
        if (!dA && !dB) return st;
        if (s.value && s.value->kind == Expr::Kind::Reg &&
            ((dA && s.value->reg == B) || (dB && s.value->reg == A)))
            return PairState::Eq;
        return dA ? PairState::A : PairState::B;
    };
    auto blockOut = [&](int b, PairState in) {
        PairState st = in;
        for (const auto& s : fn.blocks[b].stmts) st = transfer(s, st);
        return st;
    };
    auto blockIn = [&](int b, const std::vector<PairState>& out) {
        if (pred[b].empty()) return PairState::Unk;
        PairState m = PairState::Eq;
        for (int p : pred[b]) m = pairMeet(m, out[p], arch);
        return m;
    };

    // Greatest-fixpoint over the four-state lattice (Eq is top). The
    // transfer is non-monotone (Unk -> A/B), so chaotic iteration may not
    // converge; an unconverged sweep leaves in[]/out[] mutually inconsistent
    // and the verification below could bless an unsound merge — bail out.
    std::vector<PairState> in(n, PairState::Unk), out(n, PairState::Eq);
    bool converged = false;
    for (int it = 0; it < 64; ++it) {
        bool ch = false;
        for (int b = 0; b < n; ++b) {
            const PairState i = blockIn(b, out);
            const PairState o = blockOut(b, i);
            if (i != in[b] || o != out[b]) {
                in[b] = i;
                out[b] = o;
                ch = true;
            }
        }
        if (!ch) { converged = true; break; }
    }
    if (!converged) return false;

    // Verify every read of A or B observes the value the merged cell holds.
    for (int b = 0; b < n; ++b) {
        PairState st = in[b];
        auto readsOk = [&](const std::unordered_set<uint32_t>& rs) {
            if (rs.count(A) && st != PairState::A && st != PairState::Eq)
                return false;
            if (rs.count(B) && st != PairState::B && st != PairState::Eq)
                return false;
            return true;
        };
        for (const auto& s : fn.blocks[b].stmts) {
            // `X = X` self-assigns observe their own cell — always safe, and
            // they must not poison the state (they are no-ops either way).
            const bool selfCopy = s.kind == StmtKind::Assign && s.value &&
                s.value->kind == Expr::Kind::Reg && s.value->reg == s.dst;
            if (!selfCopy) {
                std::unordered_set<uint32_t> rs;
                collectStmtReads(s, rs);
                if (!readsOk(rs)) return false;
            }
            st = transfer(s, st);
        }
        const Terminator& t = fn.blocks[b].term;
        std::unordered_set<uint32_t> rs;
        for (const ExprPtr& e : {t.cond, t.targetExpr, t.retVal, t.switchIndex})
            if (e) collectReads(e, rs);
        for (const auto& a : t.tailArgs) collectReads(a, rs);
        if (!readsOk(rs)) return false;
    }
    return true;
}



// Loads from read-only data sections observe bytes that cannot change, so a
// word load at a constant address folds to the file contents. Narrow loads
// stay symbolic: byte accesses usually index strings or packed fields where
// `*(uint8_t *)(&name)` is more informative than a bare number.
ExprPtr foldConstDataLoad(const ExprPtr& e, const ProgramView& elf, int depth,
                          ObjectAccessWidths* widths, const ArchInfo& arch) {
    if (!e || depth > 16) return e;
    switch (e->kind) {
        case Expr::Kind::Bin:
            return Expr::makeBin(e->binOp, foldConstDataLoad(e->lhs, elf, depth + 1, widths),
                                 foldConstDataLoad(e->rhs, elf, depth + 1, widths));
        case Expr::Kind::Un:
            return remakeUn(e, foldConstDataLoad(e->lhs, elf, depth + 1, widths));
        case Expr::Kind::Load: {
            const ExprPtr addr = foldConstDataLoad(e->lhs, elf, depth + 1, widths);
            const bool addrOk =
                addr->kind == Expr::Kind::Imm && addr->imm >= 0 &&
                static_cast<uint64_t>(addr->imm) <=
                    maskAddr(std::numeric_limits<Addr>::max(), arch.addrBits);
            const Addr a = addrOk ? static_cast<Addr>(addr->imm) : Addr{0};
            // FP loads (flw/fld) fold to FImm bit patterns from rodata —
            // this is how literal-pool constants reach FP registers.
            if (e->fpSize && (e->fpSize == 4 || e->fpSize == 8) && addrOk &&
                elf.isReadOnlyData(a, e->fpSize)) {
                if (auto bytes = elf.view(a, e->fpSize)) {
                    uint64_t v = 0;
                    for (uint32_t i = 0; i < e->fpSize; ++i)
                        v |= static_cast<uint64_t>((*bytes)[i]) << (8 * i);
                    return Expr::makeFImm(static_cast<int64_t>(v), e->fpSize);
                }
            }
            // Widths 1/2/4 are sub-word data on every arch; the register
            // word width (4 on RV32, 8 on RV64) folds too — `ld` from
            // rodata yields the same 64-bit constant the register holds.
            if (!e->fpSize &&
                (e->width == 1 || e->width == 2 || e->width == 4 ||
                 e->width * 8 == arch.addrBits) &&
                addrOk &&
                elf.isReadOnlyData(a, e->width)) {
                if (auto bytes = elf.view(a, e->width)) {
                    // The fold erases the access; record its width and sign
                    // so object typing can still see read-only-data loads.
                    if (widths && elf.objectAt(a)) {
                        auto& ai = (*widths)[a];
                        ai.widths.insert(e->width);
                        ai.loadSignExt.insert(e->signExt);
                    }
                    uint64_t v = 0;
                    for (uint32_t i = 0; i < e->width; ++i)
                        v |= static_cast<uint64_t>((*bytes)[i]) << (8 * i);
                    const uint64_t mask = e->width >= 8
                        ? ~uint64_t{0}
                        : ((uint64_t{1} << (e->width * 8)) - 1u);
                    if (e->signExt && (v & (uint64_t{1} << (e->width * 8 - 1))))
                        v |= ~mask;
                    // On RV32 the IR stores the access result as a
                    // sign-extended int32 (the historical spelling); on
                    // 64-bit targets the register holds the value extended
                    // to XLEN, which is what `v` now carries.
                    const int64_t imm = arch.addrBits >= 64
                        ? static_cast<int64_t>(v)
                        : static_cast<int64_t>(
                              static_cast<int32_t>(static_cast<uint32_t>(v)));
                    return Expr::makeImm(imm);
                }
            }
            return Expr::makeLoad(addr, e->width, e->signExt, e->fpSize);
        }
        default:
            return e;
    }
}


}  // namespace detail
}  // namespace dc
