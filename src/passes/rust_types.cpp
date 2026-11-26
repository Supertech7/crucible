// Rust niche-enum type naming (BUILD_PLAN Phase 3 WS5 leftover).
//
// Consumes dc::rustEnumLayouts() to give Option-shaped values better type
// names in the inferRegTypes result. This is HEURISTIC naming only — it
// rewrites display strings in the reg->type map; the IR is untouched and
// no Rust semantics (Some/None unwrap, discriminant reads) are recovered.
//
// Recognized shapes (all gated by the caller on fingerprintRust().isRust):
//
//   * Pointer-niche family — "Option<&T>", "Option<NonNull<T>>",
//     "Option<Box<T>>", "Option<fn(...)>" all share the same rustc layout
//     (one word, all-zero selects the niche variant). A register whose
//     recovered type is a word-sized pointer AND which is compared
//     (Eq/Ne) against zero — or against x0 — is renamed
//     "Option<&<pointee>>". (`!r` is deliberately not evidence: a LogNot
//     operand is a scalar value read that already vetoes pointer
//     candidacy upstream, so it can never coincide with a pointer type.) The reference spelling is canonical; the
//     pointer alone cannot distinguish &T from Box<T>/NonNull<T>/fn.
//     Known false-positive class: raw `*const T`/`*mut T` null checks
//     (`p.is_null()`) look identical — accepted, this is a name hint.
//     Guarded by rustEnumLayout("Option<&T>")->size == pointer size, so
//     it only fires where the niche actually fits one word (RV64; the
//     published table is 64-bit — RV32 stays unnamed).
//
//   * Option<bool> — 1-byte payload, valid values {0,1}, niche value 2
//     selects None. An int8_t/uint8_t register compared against the
//     constant 2 is renamed "Option<bool>".
//
// Deliberately NOT recognized (documented deferrals):
//   * Option<NonZero*>/Option<usize>-style invalid-value niches — a
//     zero compare on an integer is far too common to name safely.
//   * Option<char> — needs range checks, not a single equality.
//   * Option<Vec<T>>/Option<String> — 24-byte (3-word) values spanning
//     several registers/stack slots; needs aggregate recovery first.
//   * Result<T,E> — the niche rule is type-dependent; a lone null check
//     cannot pick the variant. Needs payload-shape analysis.
//   * Option<Option<&T>> — explicit tag, different shape entirely.

#include "passes_internal.hpp"

#include "dc/rust.hpp"

namespace dc {
namespace detail {
namespace {

// Per-register constants the register is Eq/Ne-tested against (either
// operand order), plus the implicit zero test `r != x0`. Recurses
// through every Expr child position.
using ConstTests = std::unordered_map<uint32_t, std::vector<int64_t>>;

void collectConstTests(const ExprPtr& e, const ArchInfo& arch,
                       ConstTests& tests, int depth = 0) {
    if (!e || depth > 64) return;
    if (e->kind == Expr::Kind::Bin &&
        (e->binOp == BinOp::Eq || e->binOp == BinOp::Ne)) {
        const auto side = [&](const ExprPtr& regSide, const ExprPtr& kSide) {
            if (!regSide || !kSide || regSide->kind != Expr::Kind::Reg ||
                regSide->reg == arch.conv.zeroReg)
                return;
            if (kSide->kind == Expr::Kind::Imm)
                tests[regSide->reg].push_back(kSide->imm);
            else if (kSide->kind == Expr::Kind::Reg &&
                     kSide->reg == arch.conv.zeroReg)
                tests[regSide->reg].push_back(0);
        };
        side(e->lhs, e->rhs);
        side(e->rhs, e->lhs);
    }
    collectConstTests(e->lhs, arch, tests, depth + 1);
    collectConstTests(e->rhs, arch, tests, depth + 1);
    collectConstTests(e->selElse, arch, tests, depth + 1);
    for (const auto& a : e->args)
        collectConstTests(a, arch, tests, depth + 1);
}

void collectFnConstTests(const Function& fn, const ArchInfo& arch,
                         ConstTests& tests) {
    for (const auto& b : fn.blocks) {
        for (const auto& s : b.stmts) {
            switch (s.kind) {
                case StmtKind::Assign:
                    collectConstTests(s.value, arch, tests);
                    break;
                case StmtKind::Store:
                    collectConstTests(s.addr, arch, tests);
                    collectConstTests(s.value, arch, tests);
                    break;
                case StmtKind::Call:
                    collectConstTests(s.callee, arch, tests);
                    for (const auto& a : s.args)
                        collectConstTests(a, arch, tests);
                    break;
                case StmtKind::Syscall:
                    break;
            }
        }
        const Terminator& t = b.term;
        collectConstTests(t.cond, arch, tests);
        collectConstTests(t.targetExpr, arch, tests);
        collectConstTests(t.retVal, arch, tests);
        collectConstTests(t.switchIndex, arch, tests);
        for (const auto& a : t.tailArgs)
            collectConstTests(a, arch, tests);
    }
}

}  // namespace

void applyRustEnumNames(const Function& fn,
                        std::unordered_map<uint32_t, std::string>& types,
                        const ArchInfo& arch) {
    const RustEnumLayout* optRef = rustEnumLayout("Option<&T>");
    const RustEnumLayout* optBool = rustEnumLayout("Option<bool>");
    if (!optRef || !optBool) return;
    const size_t ptrBytes = static_cast<size_t>(arch.addrBits / 8);

    ConstTests tests;
    collectFnConstTests(fn, arch, tests);
    if (tests.empty()) return;

    const auto testedAgainst = [&tests](uint32_t r, int64_t v) {
        const auto it = tests.find(r);
        if (it == tests.end()) return false;
        for (int64_t c : it->second)
            if (c == v) return true;
        return false;
    };

    for (auto& kv : types) {
        const std::string& name = kv.second;
        // Pointer niche: the layout's niche field is a NonNull pointer and
        // the all-zero pattern selects the niche variant, so `x == 0` /
        // `!x` is the is_none() test. Only fires where the published
        // layout's size equals this arch's pointer width.
        if (optRef->size == ptrBytes && name.size() > 2 &&
            name.compare(name.size() - 2, 2, " *") == 0 &&
            testedAgainst(kv.first, 0)) {
            const std::string pointee = name.substr(0, name.size() - 2);
            kv.second = "Option<&" + pointee + ">";
            continue;
        }
        // Option<bool>: byte payload {0,1}; niche value 2 selects None.
        if (optBool->size == 1 &&
            (name == "int8_t" || name == "uint8_t") &&
            testedAgainst(kv.first, 2)) {
            kv.second = "Option<bool>";
        }
    }
}

}  // namespace detail
}  // namespace dc
