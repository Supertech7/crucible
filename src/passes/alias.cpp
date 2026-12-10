#include "passes_internal.hpp"

namespace dc {
namespace detail {

// ---------------------------------------------------------------------------
// Bounded alias-lite points-to must-analysis (see passes.hpp for the
// contract). Domain: each register maps to AT MOST ONE abstract location
// (a must-fact — "the value equals this location's address on every
// path"). PtLoc offsets are kept modulo the architecture address width so
// `sp - 8` and `sp + 0xFFFFFFF8` are the same fact on RV32.
// ---------------------------------------------------------------------------

struct PtLoc {
    enum Kind : uint8_t { Stack, Arg, Global } kind = Global;
    Addr off = 0;        // Stack: bytes from current sp; Arg: bytes past the
                         // arg object's entry value; Global: absolute value
    uint32_t idx = 0;    // Arg: slot index into conv.intArgRegs

    bool operator==(const PtLoc& o) const {
        return kind == o.kind && off == o.off && idx == o.idx;
    }
    bool operator<(const PtLoc& o) const {
        if (kind != o.kind) return kind < o.kind;
        if (idx != o.idx) return idx < o.idx;
        return off < o.off;
    }
};

struct AliasState {
    std::map<uint32_t, PtLoc> facts;  // reg -> must location (absent = unknown)
    std::set<PtLoc> escaped;          // may-set: locations observed escaping

    bool operator==(const AliasState& o) const {
        return facts == o.facts && escaped == o.escaped;
    }
    bool operator!=(const AliasState& o) const { return !(*this == o); }
};

// One resolved memory access: the abstract location plus the access shape.
// Two accesses with equal keys read the same bytes (same start address,
// width, and extension) — provided no sp redefinition happened between
// them (Stack offsets are sp-relative; the replay clears facts on sp defs).
struct AliasAccessKey {
    PtLoc loc;
    uint32_t width = 0;
    bool signExt = true;
    uint32_t fpSize = 0;

    bool operator==(const AliasAccessKey& o) const {
        return loc == o.loc && width == o.width && signExt == o.signExt &&
               fpSize == o.fpSize;
    }
};

struct AliasLoadFact {
    AliasAccessKey key;
    uint32_t dst = 0;
};

// Adds `d` (mod address width) to a location's offset. Global doubles as a
// pure constant in Add/Sub, so its off is just the wrapped absolute value.
std::optional<PtLoc> aliasOffsetLoc(PtLoc loc, int64_t d, const ArchInfo& arch) {
    if (d == INT64_MIN) return std::nullopt;  // -d would overflow
    loc.off = maskAddr(loc.off + static_cast<Addr>(d), arch);
    return loc;
}

// Proves the abstract location an expression denotes, or nullopt. Only
// value-preserving shapes resolve: Imm, tracked Reg, Add/Sub of a location
// with a constant (a Global operand IS a constant), and Select when both
// arms agree. Loads, calls, comparisons, and other arithmetic are unknown.
std::optional<PtLoc> aliasEvalLoc(const ExprPtr& e, const AliasState& st,
                                  const ArchInfo& arch, int depth = 0) {
    if (!e || depth > 16) return std::nullopt;
    switch (e->kind) {
        case Expr::Kind::Imm:
            return PtLoc{PtLoc::Global, maskAddr(static_cast<Addr>(e->imm), arch), 0};
        case Expr::Kind::Reg: {
            const auto it = st.facts.find(e->reg);
            if (it == st.facts.end()) return std::nullopt;
            return it->second;
        }
        case Expr::Kind::Bin: {
            if (e->binOp != BinOp::Add && e->binOp != BinOp::Sub) return std::nullopt;
            const auto l = aliasEvalLoc(e->lhs, st, arch, depth + 1);
            const auto r = aliasEvalLoc(e->rhs, st, arch, depth + 1);
            if (!l || !r) return std::nullopt;
            if (e->binOp == BinOp::Sub) {
                // Only loc - const is expressible; Global is the const side.
                if (r->kind != PtLoc::Global) return std::nullopt;
                return aliasOffsetLoc(*l, -static_cast<int64_t>(r->off), arch);
            }
            // Add: Global operands are pure constants (their `off` IS the
            // value), so they shift whichever side is a real location.
            if (l->kind == PtLoc::Global && r->kind == PtLoc::Global) {
                const Addr sum = maskAddr(l->off + r->off, arch);
                return PtLoc{PtLoc::Global, sum, 0};
            }
            if (l->kind == PtLoc::Global)
                return aliasOffsetLoc(*r, static_cast<int64_t>(l->off), arch);
            if (r->kind == PtLoc::Global)
                return aliasOffsetLoc(*l, static_cast<int64_t>(r->off), arch);
            return std::nullopt;  // location + location: not expressible
        }
        case Expr::Kind::Select: {
            // lhs = condition; the value comes from rhs / selElse.
            const auto t = aliasEvalLoc(e->rhs, st, arch, depth + 1);
            const auto el = aliasEvalLoc(e->selElse, st, arch, depth + 1);
            if (t && el && *t == *el) return t;
            return std::nullopt;
        }
        default:
            return std::nullopt;
    }
}

// Resolves a Load's address to an access key, or nullopt when the address
// is not provably one abstract location.
std::optional<AliasAccessKey> aliasAccessKey(const ExprPtr& load,
                                             const AliasState& st,
                                             const ArchInfo& arch) {
    if (!load || load->kind != Expr::Kind::Load || !load->lhs) return std::nullopt;
    const auto loc = aliasEvalLoc(load->lhs, st, arch);
    if (!loc) return std::nullopt;
    return AliasAccessKey{*loc, load->width, load->signExt, load->fpSize};
}

// Byte-range disjointness inside one location domain. `a`/`b` are offsets
// in the SAME base space (absolute address for Global, delta-from-current-sp
// for Stack, delta-from-entry-value for Arg — the caller checks kind/idx
// identity first, so the bases provably coincide). Offsets and widths are
// interpreted modulo the address width: accesses near the top of the space
// wrap, and the modular distance test stays exact. Returns true only when
// the [off, off+w) ranges cannot share a byte.
bool aliasRangesDisjoint(Addr aOff, uint64_t aW, Addr bOff, uint64_t bW,
                         const ArchInfo& arch) {
    if (aW == 0 || bW == 0) return true;  // empty range touches nothing
    // d = (b.start - a.start) mod 2^addrBits: where the second range begins
    // relative to the first on the address circle.
    const uint64_t d = static_cast<uint64_t>(maskAddr(bOff - aOff, arch));
    // Ranges overlap iff d < aW (b starts inside a) or b wraps past the top
    // of the space into a's head (d + bW > M). Disjoint otherwise.
    if (d < aW) return false;
    if (arch.addrBits >= 64)
        return d <= (~uint64_t{0} - bW + 1);  // d + bW <= 2^64
    const uint64_t m = uint64_t{1} << arch.addrBits;
    return d + bW <= m;
}

// May-alias test between a recorded load fact and a store: true when the
// store could write any byte the load observed. Cross-kind pairs always
// may-alias (an Arg entry value can point into the stack frame or at any
// absolute address; sp's absolute value is unknown so Stack vs Global is
// unprovable); Arg facts with different slot indices may hold equal
// pointers; same-base pairs fall back to the modular range test.
bool aliasStoreMayClobber(const AliasAccessKey& fact, const PtLoc& storeLoc,
                          uint64_t storeW, const ArchInfo& arch) {
    const PtLoc& fl = fact.loc;
    if (fl.kind != storeLoc.kind) return true;
    if (fl.kind == PtLoc::Arg && fl.idx != storeLoc.idx) return true;
    return !aliasRangesDisjoint(fl.off, fact.width, storeLoc.off, storeW, arch);
}

void aliasNoteEscape(const ExprPtr& e, AliasState& st, const ArchInfo& arch) {
    const auto loc = aliasEvalLoc(e, st, arch);
    if (loc) st.escaped.insert(*loc);
}

void aliasNoteEscapeReg(uint32_t reg, AliasState& st) {
    const auto it = st.facts.find(reg);
    if (it != st.facts.end()) st.escaped.insert(it->second);
}

// Call/syscall-style clobber: every caller-saved register's fact dies —
// the callee may redefine it. FP registers cannot hold facts but are
// erased anyway for uniformity with collectStmtDefs.
void aliasClobberCall(AliasState& st, const ArchInfo& arch) {
    for (uint32_t r : arch.regs.intIds())
        if (arch.conv.isCallerSaved(r)) st.facts.erase(r);
    for (uint32_t r : arch.regs.fpIds())
        if (arch.conv.isCallerSaved(r)) st.facts.erase(r);
}

// Escape marking for call arguments: explicit arg exprs plus the implicit
// ABI slots a Call reads (uncovered argCount slots and null arg exprs).
void aliasEscapeCallArgs(const std::vector<ExprPtr>& args, int argCount,
                         AliasState& st, const ArchInfo& arch) {
    const int covered = argCount >= 0
        ? std::min(argCount, static_cast<int>(arch.conv.intArgRegs.size()))
        : static_cast<int>(args.size());
    const int n = std::max<int>(covered, static_cast<int>(args.size()));
    for (int j = 0; j < n; ++j) {
        if (j < static_cast<int>(args.size()) && args[j]) {
            aliasNoteEscape(args[j], st, arch);
        } else if (j < static_cast<int>(arch.conv.intArgRegs.size())) {
            // Implicit ABI read: the argument register's current fact
            // escapes into the callee.
            aliasNoteEscapeReg(arch.conv.intArgRegAt(j), st);
        }
    }
}

// One-statement transfer over AliasState. Facts only track register
// values; stores never kill them (memory contents are not in the domain)
// but mark stored pointer operands as escaped.
void aliasStepStmt(const Stmt& stmt, AliasState& st, const ArchInfo& arch) {
    switch (stmt.kind) {
        case StmtKind::Assign: {
            const std::optional<PtLoc> nl = aliasEvalLoc(stmt.value, st, arch);
            if (stmt.dst == arch.conv.zeroReg) break;  // x0 pinned to Global(0)
            if (stmt.dst == arch.conv.stackPointer) {
                if (nl && nl->kind == PtLoc::Stack) {
                    // sp' = sp + d: every Stack(k) fact meant value ==
                    // sp_old + k == sp_new + (k - d). Rebase, then repin sp.
                    const Addr d = nl->off;
                    for (auto& [r, loc] : st.facts)
                        if (loc.kind == PtLoc::Stack)
                            loc.off = maskAddr(loc.off - d, arch);
                    st.facts[arch.conv.stackPointer] = PtLoc{PtLoc::Stack, 0, 0};
                } else {
                    // sp is no longer the frame anchor: Stack offsets are
                    // meaningless, drop them all (Arg/Global survive).
                    for (auto it = st.facts.begin(); it != st.facts.end();) {
                        if (it->second.kind == PtLoc::Stack)
                            it = st.facts.erase(it);
                        else
                            ++it;
                    }
                    if (nl) st.facts[stmt.dst] = *nl;
                    else st.facts.erase(stmt.dst);
                }
            } else if (nl) {
                st.facts[stmt.dst] = *nl;
            } else {
                st.facts.erase(stmt.dst);
            }
            break;
        }
        case StmtKind::Store:
            // The stored value may be a tracked pointer: it escapes into
            // memory (may-fact — under-approximation through Load exprs is
            // acceptable since no must-fact consumes `escaped`).
            aliasNoteEscape(stmt.value, st, arch);
            break;
        case StmtKind::Call:
            aliasClobberCall(st, arch);
            aliasEscapeCallArgs(stmt.args, stmt.argCount, st, arch);
            break;
        case StmtKind::Syscall:
            if (syscallHasAbiEffects(stmt.syscallNum, arch)) {
                // Kernel ABI syscalls clobber their exact result/trap
                // registers; the input argument values escape to the kernel.
                std::unordered_set<uint32_t> sysDefs, sysReads;
                collectSyscallDefs(stmt.syscallNum, sysDefs, arch);
                collectSyscallReads(stmt.syscallNum, sysReads, arch,
                                stmt.syscallArgCount);
                for (uint32_t r : sysDefs) st.facts.erase(r);
                for (uint32_t r : sysReads) aliasNoteEscapeReg(r, st);
            } else {
                // Privileged pseudo-syscalls (mret/sret/...) have unknown
                // effects: drop every fact rather than model them.
                st.facts.clear();
            }
            break;
    }
}

// Terminator transfer: only TailCall has call-like effects (clobber +
// argument escape); it normally has no internal successors, but keeping
// the out-state honest costs nothing.
void aliasStepTerm(const Terminator& term, AliasState& st, const ArchInfo& arch) {
    if (term.kind != TermKind::TailCall) return;
    aliasClobberCall(st, arch);
    if (!term.tailArgs.empty()) {
        for (const auto& a : term.tailArgs) aliasNoteEscape(a, st, arch);
    } else {
        const int count = term.argCount >= 0
            ? std::min(term.argCount, static_cast<int>(arch.conv.intArgRegs.size()))
            : static_cast<int>(arch.conv.intArgRegs.size());
        for (int j = 0; j < count; ++j)
            aliasNoteEscapeReg(arch.conv.intArgRegAt(j), st);
    }
}

// Meet over predecessor exits: a (reg, loc) must-fact survives only when
// EVERY predecessor exit holds the identical fact; `escaped` is a may-set
// and union-joins. Same discipline as detail_ssa.cpp's meetFacts.
AliasState aliasMeet(const std::vector<const AliasState*>& sets) {
    AliasState out;
    if (sets.empty()) return out;
    for (const auto& [r, loc] : sets.front()->facts) {
        bool all = true;
        for (size_t i = 1; i < sets.size(); ++i) {
            const auto it = sets[i]->facts.find(r);
            if (it == sets[i]->facts.end() || it->second != loc) {
                all = false;
                break;
            }
        }
        if (all) out.facts.emplace(r, loc);
    }
    for (const auto* s : sets)
        out.escaped.insert(s->escaped.begin(), s->escaped.end());
    return out;
}

// Entry facts: sp is the frame anchor, x0 is constant 0, and every integer
// argument register holds its own entry value (exact for any incoming
// value — the fact only claims equality with that entry value).
AliasState aliasSeed(const ArchInfo& arch) {
    AliasState s;
    s.facts[arch.conv.stackPointer] = PtLoc{PtLoc::Stack, 0, 0};
    s.facts[arch.conv.zeroReg] = PtLoc{PtLoc::Global, 0, 0};
    for (size_t i = 0; i < arch.conv.intArgRegs.size(); ++i)
        s.facts[arch.conv.intArgRegAt(static_cast<int>(i))] =
            PtLoc{PtLoc::Arg, 0, static_cast<uint32_t>(i)};
    return s;
}

// Intra-block resolved-alias load dedup: mirrors eliminateRedundantLoads'
// recursion and kill discipline, but keys loads by their resolved abstract
// location instead of the syntactic address expression. Conservative:
// an unresolved store/call/syscall clears the facts (a Stack vs Arg loc
// mismatch does not prove disjointness), while a resolved store address
// keeps only facts on provably-disjoint byte ranges; a reg redefinition
// drops only facts naming that dst, and an sp redefinition clears
// everything (Stack locs rebase, so recorded absolute accesses would be
// stale).
ExprPtr aliasDedupLoads(const ExprPtr& e, std::vector<AliasLoadFact>& facts,
                        const AliasState& st, const ArchInfo& arch,
                        AliasStats& stats, int depth = 0) {
    if (!e || depth > 32) return e;
    if (e->kind == Expr::Kind::Load) {
        const auto key = aliasAccessKey(e, st, arch);
        if (key) {
            for (auto it = facts.rbegin(); it != facts.rend(); ++it) {
                if (it->key == *key) {
                    ++stats.resolvedAddrs;
                    return Expr::makeReg(it->dst);
                }
            }
        }
        // Children unchanged -> return the node itself. Rebuilding through
        // the makeX factories would re-canonicalize nodes later passes
        // deliberately keep raw (e.g. foldPow2DivRem's Div, which makeBin
        // turns back into shift trees).
        const ExprPtr nl = aliasDedupLoads(e->lhs, facts, st, arch, stats, depth + 1);
        if (nl == e->lhs) return e;
        return Expr::makeLoad(nl, e->width, e->signExt, e->fpSize);
    }
    switch (e->kind) {
        case Expr::Kind::Bin: {
            const ExprPtr l = aliasDedupLoads(e->lhs, facts, st, arch, stats, depth + 1);
            const ExprPtr r = aliasDedupLoads(e->rhs, facts, st, arch, stats, depth + 1);
            if (l == e->lhs && r == e->rhs) return e;
            return Expr::makeBin(e->binOp, l, r);
        }
        case Expr::Kind::Un: {
            const ExprPtr l = aliasDedupLoads(e->lhs, facts, st, arch, stats, depth + 1);
            if (l == e->lhs) return e;
            return remakeUn(e, l);
        }
        case Expr::Kind::Select: {
            const ExprPtr c = aliasDedupLoads(e->lhs, facts, st, arch, stats, depth + 1);
            const ExprPtr t = aliasDedupLoads(e->rhs, facts, st, arch, stats, depth + 1);
            const ExprPtr el = aliasDedupLoads(e->selElse, facts, st, arch, stats, depth + 1);
            if (c == e->lhs && t == e->rhs && el == e->selElse) return e;
            return Expr::makeSelect(c, t, el);
        }
        case Expr::Kind::Fma: {
            const ExprPtr a = aliasDedupLoads(e->lhs, facts, st, arch, stats, depth + 1);
            const ExprPtr b2 = aliasDedupLoads(e->rhs, facts, st, arch, stats, depth + 1);
            const ExprPtr c = aliasDedupLoads(e->selElse, facts, st, arch, stats, depth + 1);
            if (a == e->lhs && b2 == e->rhs && c == e->selElse) return e;
            return Expr::makeFma(e->fmaOp, e->width, a, b2, c);
        }
        default:
            return e;
    }
}

}  // namespace detail

AliasStats aliasLite(Function& fn, const ArchInfo& arch) {
    using namespace detail;
    AliasStats stats;
    const int n = static_cast<int>(fn.blocks.size());
    if (n == 0) return stats;

    std::unordered_map<int, int> idToIdx;
    for (int i = 0; i < n; ++i) idToIdx[fn.blocks[i].id] = i;
    std::vector<std::vector<int>> preds(n);
    for (int i = 0; i < n; ++i)
        for (int s : fn.blocks[i].succ) {
            const auto it = idToIdx.find(s);
            if (it != idToIdx.end()) preds[it->second].push_back(i);
        }

    // Fixpoint: must-facts grow monotonically from the empty state
    // (transfer is monotone — more input facts can only add output facts),
    // so bottom-up iteration reaches the least fixpoint; every derived
    // fact is backed by definitions on all paths. Same cap-and-bail
    // discipline as eliminateCrossBlockCse/forwardStoresAcrossBlocks.
    std::vector<AliasState> in(n), out(n);
    bool changed = true;
    for (int iter = 0; iter < 64 && changed; ++iter) {
        changed = false;
        for (int b = 0; b < n; ++b) {
            std::vector<const AliasState*> sets;
            for (int p : preds[b]) sets.push_back(&out[p]);
            AliasState bin = (b == fn.entry) ? aliasSeed(arch) : aliasMeet(sets);
            AliasState bout = bin;
            for (const auto& stmt : fn.blocks[b].stmts)
                aliasStepStmt(stmt, bout, arch);
            aliasStepTerm(fn.blocks[b].term, bout, arch);
            if (bin != in[b] || bout != out[b]) {
                in[b] = std::move(bin);
                out[b] = std::move(bout);
                changed = true;
            }
        }
    }
    if (changed) {
        // Non-converged must-facts are not a valid analysis result — a
        // sp-adjustment loop can keep rebasing Stack offsets forever.
        // Skip the rewrite entirely rather than dedup on stale facts.
        stats.nonConverged = 1;
        return stats;
    }

    // Rewrite replay: per block, walk statements with the converged entry
    // facts, dedup Loads whose addresses resolve to an already-loaded
    // location, and keep the state in lockstep with the transfer.
    for (int b = 0; b < n; ++b) {
        AliasState st = in[b];
        stats.provenFacts += st.facts.size();
        // Escape observations: count growth of the may-set during this
        // block's replay (meet-unioned entries are already present, so
        // each escape is counted where it is first observed).
        const auto stepEscape = [&](const Stmt& s) {
            const size_t before = st.escaped.size();
            aliasStepStmt(s, st, arch);
            stats.escaped += st.escaped.size() - before;
        };
        std::vector<AliasLoadFact> lfacts;
        auto& block = fn.blocks[b];
        for (auto& stmt : block.stmts) {
            switch (stmt.kind) {
                case StmtKind::Assign: {
                    stmt.value = aliasDedupLoads(stmt.value, lfacts, st, arch, stats);
                    // The load key must resolve against PRE-statement
                    // facts: the assign's own dst may be an address
                    // register whose fact the transfer is about to kill.
                    std::optional<AliasAccessKey> rec;
                    if (stmt.value && stmt.value->kind == Expr::Kind::Load &&
                        stmt.dst != arch.conv.zeroReg)
                        rec = aliasAccessKey(stmt.value, st, arch);
                    const bool spDef = stmt.dst == arch.conv.stackPointer;
                    stepEscape(stmt);
                    lfacts.erase(std::remove_if(lfacts.begin(), lfacts.end(),
                        [&](const AliasLoadFact& f) { return f.dst == stmt.dst; }),
                        lfacts.end());
                    if (spDef) lfacts.clear();  // Stack locs rebased
                    if (rec) lfacts.push_back(AliasLoadFact{*rec, stmt.dst});
                    break;
                }
                case StmtKind::Store:
                    stmt.addr = aliasDedupLoads(stmt.addr, lfacts, st, arch, stats);
                    stmt.value = aliasDedupLoads(stmt.value, lfacts, st, arch, stats);
                    stmt.mask = aliasDedupLoads(stmt.mask, lfacts, st, arch, stats);
                    // Refined kill: an unresolved store address may write
                    // anything (clear all, like eliminateRedundantLoads).
                    // A resolved one only clobbers facts whose byte range
                    // may overlap its own — same-base disjoint slots (e.g.
                    // `*(sp)` vs a recorded `*(sp + 12)` load) survive.
                    {
                        const auto sloc = stmt.addr
                            ? aliasEvalLoc(stmt.addr, st, arch)
                            : std::nullopt;
                        if (!sloc) {
                            lfacts.clear();
                        } else {
                            lfacts.erase(std::remove_if(lfacts.begin(), lfacts.end(),
                                [&](const AliasLoadFact& f) {
                                    return aliasStoreMayClobber(f.key, *sloc,
                                                                 stmt.width, arch);
                                }),
                                lfacts.end());
                        }
                    }
                    stepEscape(stmt);
                    break;
                case StmtKind::Call:
                    stmt.callee = aliasDedupLoads(stmt.callee, lfacts, st, arch, stats);
                    stmt.cond = aliasDedupLoads(stmt.cond, lfacts, st, arch, stats);
                    for (auto& arg : stmt.args)
                        arg = aliasDedupLoads(arg, lfacts, st, arch, stats);
                    lfacts.clear();
                    stepEscape(stmt);
                    break;
                case StmtKind::Syscall:
                    lfacts.clear();
                    stepEscape(stmt);
                    break;
            }
        }
        block.term.cond = aliasDedupLoads(block.term.cond, lfacts, st, arch, stats);
        block.term.targetExpr = aliasDedupLoads(block.term.targetExpr, lfacts, st, arch, stats);
        block.term.switchIndex = aliasDedupLoads(block.term.switchIndex, lfacts, st, arch, stats);
        block.term.retVal = aliasDedupLoads(block.term.retVal, lfacts, st, arch, stats);
        for (auto& a : block.term.tailArgs)
            a = aliasDedupLoads(a, lfacts, st, arch, stats);
        {
            const size_t before = st.escaped.size();
            aliasStepTerm(block.term, st, arch);
            stats.escaped += st.escaped.size() - before;
        }
    }
    return stats;
}

}  // namespace dc
