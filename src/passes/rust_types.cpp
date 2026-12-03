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
//     selects None. An int8_t/uint8_t register whose ONLY niche tag is
//     the constant 2 is renamed "Option<bool>".
//
//   * Multi-variant niche enums — when a niche field has many invalid
//     values, rustc tags every non-niche variant with consecutive
//     niche values, so >2 states fit in the payload width. A byte
//     register tested against TWO OR MORE DISTINCT constants in
//     [2,255] cannot be Option<bool> (which yields only 0,1,2) — it
//     is renamed "enum (bool niche)". This covers Result<bool,bool>
//     (tags 2/3) and enum{..,bool,..} layouts; the exact variant
//     types are unrecoverable from a register, so the name stays
//     generic. A SINGLE out-of-range tag (e.g. only `x == 3`) is NOT
//     enough: it is indistinguishable from an ordinary integer
//     compare, so the register keeps its scalar name.
//
//   * char niche — same rule one word wider. rustc's chosen invalid
//     interval for char starts at 0x110000 (first scalar above
//     U+10FFFF), so Option<char> stores None as exactly 0x110000; a
//     uint32_t/int32_t register tested ONLY against 0x110000 becomes
//     "Option<char>", and two or more distinct tags in
//     [0x110000, 0x120000) become "enum (char niche)". Negative
//     immediates are never niche evidence (`x == -1` is ubiquitous).
//
// Deliberately NOT recognized (documented deferrals):
//   * Result<T,E> with a single pointer/bool niche — a two-variant
//     enum with one niche value is observationally IDENTICAL to the
//     matching Option (the niche value selects the payload-free
//     variant: None for Option, Err for Result<T-niche,E> or Ok for
//     Result<T,E-niche>). No register-level evidence separates them,
//     so the canonical Option spelling is kept; Result layouts are
//     published via dc::rustEnumLayouts() instead.
//   * Option<NonZero*>/Option<usize>-style invalid-value niches — a
//     zero compare on an integer is far too common to name safely.
//   * Option<Vec<T>>/Option<String> — 24-byte (3-word) values spanning
//     several registers/stack slots; needs aggregate recovery first.
//   * Option<Option<&T>> — explicit tag, different shape entirely.
//   * Single niche tags other than the canonical Option values
//     (bool tag 2, char tag 0x110000): one out-of-range compare is
//     too weak to distinguish a niche enum from plain integer code.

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
                    collectConstTests(s.mask, arch, tests);
                    break;
                case StmtKind::Call:
                    collectConstTests(s.callee, arch, tests);
                    collectConstTests(s.cond, arch, tests);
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
    const RustEnumLayout* optChar = rustEnumLayout("Option<char>");
    if (!optRef || !optBool) return;
    const size_t ptrBytes = static_cast<size_t>(arch.addrBits / 8);

    ConstTests tests;
    collectFnConstTests(fn, arch, tests);
    if (tests.empty()) return;

    // Distinct niche-tag constants a register is Eq/Ne-tested against.
    // Values inside the payload's valid range (0/1 for bool, valid
    // chars) are not tags and are filtered out by the callers.
    const auto nicheTags = [&tests](uint32_t r) -> std::vector<int64_t> {
        std::vector<int64_t> out;
        const auto it = tests.find(r);
        if (it == tests.end()) return out;
        for (int64_t c : it->second) out.push_back(c);
        std::sort(out.begin(), out.end());
        out.erase(std::unique(out.begin(), out.end()), out.end());
        return out;
    };
    const auto hasTag = [&tests](uint32_t r, int64_t v) {
        const auto it = tests.find(r);
        if (it == tests.end()) return false;
        for (int64_t c : it->second)
            if (c == v) return true;
        return false;
    };

    for (auto& kv : types) {
        const std::string name = kv.second;  // copy: kv.second mutates
        // Pointer niche: the layout's niche field is a NonNull pointer and
        // the all-zero pattern selects the niche variant, so `x == 0` /
        // `!x` is the is_none() test. Only fires where the published
        // layout's size equals this arch's pointer width. Result<T,E>
        // with a pointer niche is intentionally NOT split out — it is
        // observationally identical to Option (see header comment).
        if (optRef->size == ptrBytes && name.size() > 2 &&
            name.compare(name.size() - 2, 2, " *") == 0 &&
            hasTag(kv.first, 0)) {
            const std::string pointee = name.substr(0, name.size() - 2);
            kv.second = "Option<&" + pointee + ">";
            continue;
        }
        // Byte invalid-value niche (bool family): payload values {0,1},
        // every other byte is a niche tag. Exactly one distinct tag and
        // it is 2 -> canonical Option<bool>. Two or more distinct tags
        // in [2,255] -> a >=3-state niche enum (Option<bool> cannot
        // produce them). A lone non-2 tag stays scalar — too weak.
        if (optBool->size == 1 &&
            (name == "int8_t" || name == "uint8_t")) {
            std::set<int64_t> tags;
            for (int64_t c : nicheTags(kv.first)) {
                int64_t t = -1;
                if (name == "int8_t") {
                    // Sign-extended immediates: -2 is byte 0xFE (254).
                    if (c >= -128 && c <= 255) t = ((c % 256) + 256) % 256;
                } else if (c >= 0 && c <= 255) {
                    t = c;
                }
                if (t >= 2) tags.insert(t);
            }
            if (tags.size() == 1 && *tags.begin() == 2) {
                kv.second = "Option<bool>";
            } else if (tags.size() >= 2) {
                kv.second = "enum (bool niche)";
            }
            continue;
        }
        // char invalid-value niche (4-byte): rustc's niche interval for
        // char starts at 0x110000, so Option<char>'s None is exactly
        // that value; larger niche enums take consecutive tags above
        // it. Only small positive tags count — negative immediates and
        // far-out values are ordinary integer compares, not evidence.
        if (optChar && optChar->size == 4 &&
            (name == "uint32_t" || name == "int32_t")) {
            std::vector<int64_t> tags;
            for (int64_t c : nicheTags(kv.first)) {
                if (c < 0) continue;
                if (name == "int32_t" && c > 0x7FFFFFFFll) continue;
                if (c >= 0x110000 && c < 0x120000) tags.push_back(c);
            }
            if (tags.size() == 1 && tags[0] == 0x110000) {
                kv.second = "Option<char>";
            } else if (tags.size() >= 2) {
                kv.second = "enum (char niche)";
            }
        }
    }
}

}  // namespace detail
}  // namespace dc
