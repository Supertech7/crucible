#include "emit/emit_internal.hpp"

namespace dc {
using namespace detail;

void prepareCalls(Function& fn, const ProgramView& elf, const ArchInfo& arch) {
    annotateCallArgs(fn, arch);
    std::unordered_map<Addr, std::pair<int, int>> cache;
    refineCallArgCounts(fn, elf, cache, arch);
    markCallResults(fn, arch);
    recoverSwitches(fn, elf, arch);
    foldTwoArmSwitches(fn, arch);
}

namespace {

// Compare-chain switch recovery.
//
// Sparse switches (and -O0/-Os code generally) lower to a linear chain of
// compares instead of a jump table: a block ending in `key == v_i` /
// `key != v_i` whose two edges lead to a case body and the next compare,
// terminating in a default block. This pass rewrites such a chain into the
// same `IndirectJump`+`isSwitch` terminator the jump-table recovery
// produces, so the structurer's switch emission (inline bodies, join
// reasoning, goto arms), the flat emitter, and dense-switch enum recovery
// all apply unchanged.
//
// A chain link is admitted only when every check holds — anything irregular
// leaves the if-chain untouched (a missed switch is fine; a wrong one is
// not):
//   * cond is `key <Eq|Ne> Imm` (either operand order, `!(...)` and
//     `(cmp) == 0` / `(cmp) != 0` wrappers, or x0 as the immediate 0) on a
//     PURE key expression that is structurally identical (`sameExpr`) in
//     every link — the key prints once as the switch index, so Loads and
//     other impure shapes stay rejected;
//   * distinct case values only (duplicate `case` labels are illegal C);
//   * >= 4 cases — below that an if-chain reads better;
//   * every non-head link is statement-free and its ONLY predecessor is the
//     previous link, so the whole tail can be removed without orphaning an
//     outside edge;
//   * both edges of every link resolve to real internal blocks, and no case
//     target or the default lands inside the removable tail.

struct CaseCond {
    ExprPtr keyExpr;   // the compared expression (emitted once as index)
    int64_t value = 0; // case constant
    bool caseOnTaken = false;  // term.target reaches the case body
};

bool parseCaseCond(const ExprPtr& cond, CaseCond& out, const ArchInfo& arch) {
    const ExprPtr* e = &cond;
    // Peel `!` and `(cmp) == 0` / `(cmp) != 0` wrappers, tracking parity:
    // every `!` or `== 0` inverts the inner comparison's truth value while
    // `!= 0` preserves it (mirroring collectBounds' unwrapping in
    // passes.cpp). Only Eq/Ne inners unwrap — `(a + b) == 0` is itself a
    // key-vs-0 compare and falls through to the leaf parse below.
    bool flip = false;
    for (;;) {
        if (!*e) return false;
        if ((*e)->kind == Expr::Kind::Un && (*e)->unOp == UnOp::LogNot) {
            flip = !flip;
            e = &(*e)->lhs;
            continue;
        }
        if ((*e)->kind == Expr::Kind::Bin &&
            ((*e)->binOp == BinOp::Eq || (*e)->binOp == BinOp::Ne)) {
            const auto isZeroImm = [&arch](const ExprPtr& x) {
                return x && ((x->kind == Expr::Kind::Imm && x->imm == 0) ||
                             (x->kind == Expr::Kind::Reg && x->reg == arch.conv.zeroReg));
            };
            const ExprPtr* inner = nullptr;
            if (isZeroImm((*e)->rhs)) {
                inner = &(*e)->lhs;
            } else if (isZeroImm((*e)->lhs)) {
                inner = &(*e)->rhs;
            }
            if (inner && *inner && (*inner)->kind == Expr::Kind::Bin &&
                ((*inner)->binOp == BinOp::Eq || (*inner)->binOp == BinOp::Ne)) {
                if ((*e)->binOp == BinOp::Eq) flip = !flip;
                e = inner;
                continue;
            }
        }
        break;
    }
    if (!*e || (*e)->kind != Expr::Kind::Bin || !(*e)->lhs || !(*e)->rhs) {
        return false;
    }
    const BinOp op = (*e)->binOp;
    if (op != BinOp::Eq && op != BinOp::Ne) return false;
    // The key may be any pure expression: it is emitted verbatim once as
    // the switch index, and every link is statement-free so it evaluates
    // to the same value throughout the chain. Constants (foldable) and
    // x0 (always zero) are not useful dispatch keys; Loads/Opaque/CSR
    // reads are impure and stay rejected.
    const auto isKey = [&arch](const ExprPtr& x) {
        if (!x || x->kind == Expr::Kind::Imm || x->kind == Expr::Kind::FImm) {
            return false;
        }
        if (x->kind == Expr::Kind::Reg && x->reg == arch.conv.zeroReg) return false;
        return isPure(x);
    };
    const auto isZero = [&arch](const ExprPtr& x) {
        return x->kind == Expr::Kind::Reg && x->reg == arch.conv.zeroReg;
    };
    const ExprPtr* keySide = nullptr;
    const ExprPtr* immSide = nullptr;
    if (isKey((*e)->lhs) &&
        ((*e)->rhs->kind == Expr::Kind::Imm || isZero((*e)->rhs))) {
        keySide = &(*e)->lhs;
        immSide = &(*e)->rhs;
    } else if (isKey((*e)->rhs) &&
               ((*e)->lhs->kind == Expr::Kind::Imm || isZero((*e)->lhs))) {
        keySide = &(*e)->rhs;
        immSide = &(*e)->lhs;
    } else {
        return false;
    }
    const int64_t value = (*immSide)->kind == Expr::Kind::Imm
                              ? (*immSide)->imm
                              : 0;  // x0 reads as 0
    // A case label must fit the promoted switch type (int); wider
    // constants cannot come from a 32-bit compare anyway.
    if (value < std::numeric_limits<int32_t>::min() ||
        value > std::numeric_limits<int32_t>::max()) {
        return false;
    }
    out.keyExpr = *keySide;
    out.value = value;
    // cond-true means "key == value" iff the leaf is Eq under an even
    // number of inverting wrappers.
    out.caseOnTaken = ((op == BinOp::Eq) != flip);
    return true;
}

struct CompareChain {
    int head = -1;
    ExprPtr keyExpr;
    std::vector<std::pair<int64_t, int>> arms;  // case value -> block id
    std::vector<int> links;                     // compare blocks, head first
    int def = -1;                               // default block id
};

}  // namespace

void recoverCompareSwitches(Function& fn, const ArchInfo& arch) {
    const int n = static_cast<int>(fn.blocks.size());
    if (n < 6) return;  // head + >=4 compares + bodies + default cannot fit

    std::unordered_map<Addr, int> blockAt;
    for (const auto& b : fn.blocks) blockAt[b.start] = b.id;
    std::vector<std::vector<int>> preds(n);
    for (const auto& b : fn.blocks) {
        for (int s : b.succ) {
            if (s >= 0 && s < n) preds[s].push_back(b.id);
        }
    }
    const auto edgeId = [&](const Terminator& t, bool taken) -> int {
        const auto it = blockAt.find(taken ? t.target : t.fallthrough);
        return it != blockAt.end() ? it->second : -1;
    };

    std::vector<CompareChain> chains;
    for (int h = 0; h < n; ++h) {
        const BasicBlock& hb = fn.blocks[h];
        if (hb.term.kind != TermKind::CondJump || !hb.term.cond) continue;
        CaseCond c0;
        if (!parseCaseCond(hb.term.cond, c0, arch)) continue;

        CompareChain ch;
        ch.head = h;
        ch.keyExpr = c0.keyExpr;
        std::unordered_set<int> inChain{h};
        std::set<int64_t> values;
        bool ok = true;
        int cur = h;
        // Bound the walk: real dispatch chains are short, and the cap keeps
        // a pathological self-similar region from costing O(n^2).
        for (int steps = 0; steps < 64 && ok; ++steps) {
            const BasicBlock& b = fn.blocks[cur];
            CaseCond c;
            if (!parseCaseCond(b.term.cond, c, arch) ||
                !sameExpr(c.keyExpr, ch.keyExpr)) {
                ok = false;
                break;
            }
            const int caseT = edgeId(b.term, c.caseOnTaken);
            const int nextT = edgeId(b.term, !c.caseOnTaken);
            if (caseT < 0 || nextT < 0 || inChain.count(caseT) ||
                !values.insert(c.value).second) {
                ok = false;
                break;
            }
            ch.arms.push_back({c.value, caseT});
            ch.links.push_back(cur);
            // The chain continues only through a statement-free compare on
            // the same key whose sole predecessor is this block; anything
            // else is the default arm.
            const BasicBlock& nb = fn.blocks[nextT];
            CaseCond nc;
            if (!inChain.count(nextT) && nb.stmts.empty() &&
                nb.term.kind == TermKind::CondJump &&
                preds[nextT].size() == 1 && preds[nextT][0] == cur &&
                parseCaseCond(nb.term.cond, nc, arch) &&
                sameExpr(nc.keyExpr, ch.keyExpr)) {
                inChain.insert(nextT);
                cur = nextT;
                continue;
            }
            ch.def = nextT;
            break;
        }
        if (!ok || ch.def < 0 || ch.arms.size() < 4) continue;

        // No arm or the default may land inside the removable tail, and no
        // removed block may be the function entry.
        bool clean = ch.def != fn.entry;
        for (size_t i = 1; clean && i < ch.links.size(); ++i) {
            if (ch.links[i] == fn.entry || ch.def == ch.links[i]) clean = false;
        }
        for (const auto& [v, tgt] : ch.arms) {
            if (!clean) break;
            for (size_t i = 1; i < ch.links.size(); ++i) {
                if (tgt == ch.links[i]) { clean = false; break; }
            }
        }
        if (clean) chains.push_back(std::move(ch));
    }
    if (chains.empty()) return;

    // Chains are vertex-disjoint by construction (a continuation requires a
    // single predecessor), but a dropped chain can still claim blocks a live
    // chain points at — recompute the removal set from live chains only.
    std::unordered_set<int> removed;
    for (const auto& ch : chains) {
        for (size_t i = 1; i < ch.links.size(); ++i) removed.insert(ch.links[i]);
    }
    std::vector<CompareChain> live;
    for (auto& ch : chains) {
        if (removed.count(ch.head) || removed.count(ch.def)) continue;
        bool hit = false;
        for (const auto& [v, tgt] : ch.arms) {
            if (removed.count(tgt)) { hit = true; break; }
        }
        if (!hit) live.push_back(std::move(ch));
    }
    if (live.empty()) return;

    removed.clear();
    for (const auto& ch : live) {
        for (size_t i = 1; i < ch.links.size(); ++i) removed.insert(ch.links[i]);
    }

    for (const auto& ch : live) {
        BasicBlock& hb = fn.blocks[ch.head];
        Terminator& t = hb.term;
        t.kind = TermKind::IndirectJump;
        t.isSwitch = true;
        t.switchIndex = ch.keyExpr;
        t.switchCases.clear();
        for (const auto& [v, tgt] : ch.arms) {
            t.switchCases.push_back({v, fn.blocks[tgt].start});
        }
        t.switchDefault = fn.blocks[ch.def].start;
        t.cond.reset();
        t.targetExpr.reset();
        t.target = 0;
        t.fallthrough = 0;
        t.argCount = -1;
        t.fpArgCount = -1;
        t.tailArgs.clear();
        hb.succ.clear();  // case bodies have no static predecessor, like
                          // jump-table arms (see hasIndirectJump below)
    }
    // Case bodies and the default lose their only static predecessors, so
    // they need the same keep-everything reachability model jump-table
    // switches use: the emitters walk unconsumed blocks explicitly.
    fn.hasIndirectJump = true;

    std::vector<int> remap(n, -1);
    std::vector<BasicBlock> kept;
    kept.reserve(n - removed.size());
    for (int i = 0; i < n; ++i) {
        if (removed.count(i)) continue;
        remap[i] = static_cast<int>(kept.size());
        kept.push_back(std::move(fn.blocks[i]));
    }
    for (size_t i = 0; i < kept.size(); ++i) {
        BasicBlock& b = kept[i];
        b.id = static_cast<int>(i);
        std::vector<int> s;
        s.reserve(b.succ.size());
        for (int x : b.succ) {
            if (x >= 0 && x < n && remap[x] >= 0 &&
                std::find(s.begin(), s.end(), remap[x]) == s.end()) {
                s.push_back(remap[x]);
            }
        }
        b.succ = std::move(s);
    }
    if (fn.entry >= 0 && fn.entry < n) {
        fn.entry = remap[fn.entry] >= 0 ? remap[fn.entry] : 0;
    }
    fn.blocks = std::move(kept);
}

std::string sanitizeName(std::string name) {
    if (name.empty()) return "sub_0";
    for (char& c : name) {
        const auto uc = static_cast<unsigned char>(c);
        if (!std::isalnum(uc) && c != '_') c = '_';
    }
    if (std::isdigit(static_cast<unsigned char>(name.front()))) name.insert(name.begin(), '_');

    static const std::unordered_set<std::string> keywords = {
        "auto", "break", "case", "char", "const", "continue", "default", "do",
        "double", "else", "enum", "extern", "float", "for", "goto", "if",
        "inline", "int", "long", "register", "restrict", "return", "short",
        "signed", "sizeof", "static", "struct", "switch", "typedef", "union",
        "unsigned", "void", "volatile", "while", "asm", "bool", "true", "false",
        // C++ keywords: the output may be compiled as C++.
        "alignas", "alignof", "and", "and_eq", "bitand", "bitor", "catch",
        "char8_t", "char16_t", "char32_t", "class", "compl", "concept",
        "const_cast", "consteval", "constexpr", "constinit", "co_await",
        "co_return", "co_yield", "decltype", "delete", "dynamic_cast",
        "explicit", "export", "final", "friend", "mutable", "namespace",
        "new", "noexcept", "not", "not_eq", "nullptr", "operator", "or",
        "or_eq", "override", "private", "protected", "public", "reinterpret_cast",
        "requires", "static_assert", "static_cast", "template", "this",
        "thread_local", "throw", "try", "typename", "using", "virtual",
        "wchar_t", "xor", "xor_eq",
    };
    if (keywords.count(name)) name += "_";
    return name;
}

}  // namespace dc
