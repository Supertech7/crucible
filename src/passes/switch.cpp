#include "passes_internal.hpp"

namespace dc {
using namespace detail;


// Tableless affine dispatch: `jr base + idx * stride` where idx is a
// bitmask-bounded value (`x & m`, m <= 15) — every possible target
// base + i*stride for i in [0, m] must be a block leader. Recovered as a
// switch on idx with the top index folded into default. Returns true when
// the terminator was converted.
bool tryAffineSwitch(
    BasicBlock& block,
    const std::unordered_map<uint32_t, std::pair<int, ExprPtr>>& defs,
    const std::unordered_map<Addr, int>& blockAt, const ArchInfo& arch) {
    Terminator& term = block.term;
    ExprPtr target = term.targetExpr;
    int targetDefIdx = -1;
    for (int hop = 0; hop < 8 && target && target->kind == Expr::Kind::Reg; ++hop) {
        const auto it = defs.find(target->reg);
        if (it == defs.end() || sameExpr(it->second.second, target)) break;
        target = it->second.second;
        targetDefIdx = it->second.first;
    }
    if (!target || target->kind != Expr::Kind::Bin || target->binOp != BinOp::Add) {
        return false;
    }
    ExprPtr baseE, scaled;
    if (target->lhs && target->lhs->kind == Expr::Kind::Imm) {
        baseE = target->lhs;
        scaled = target->rhs;
    } else if (target->rhs && target->rhs->kind == Expr::Kind::Imm) {
        baseE = target->rhs;
        scaled = target->lhs;
    } else {
        return false;
    }
    if (!scaled) return false;
    ExprPtr idx = scaled;
    uint32_t stride = 1;
    if (scaled->kind == Expr::Kind::Bin && scaled->binOp == BinOp::Shl &&
        scaled->rhs && scaled->rhs->kind == Expr::Kind::Imm &&
        scaled->rhs->imm >= 0 && scaled->rhs->imm < 32) {
        idx = scaled->lhs;
        stride = 1u << scaled->rhs->imm;
    } else if (scaled->kind == Expr::Kind::Bin && scaled->binOp == BinOp::Mul &&
               scaled->rhs && scaled->rhs->kind == Expr::Kind::Imm &&
               scaled->rhs->imm > 0) {
        idx = scaled->lhs;
        stride = static_cast<uint32_t>(scaled->rhs->imm);
    }
    // The index may itself be a same-block temp (`t0 = a0 & 1`). Track the
    // statement index of the assign that produced the resolved index expr:
    // the switch prints it at the terminator, so it must still be fresh
    // there (pure, leaf regs unmodified, no call clobber in between).
    int idxDefIdx = -1;
    for (int hop = 0; hop < 8 && idx && idx->kind == Expr::Kind::Reg; ++hop) {
        const auto it = defs.find(idx->reg);
        if (it == defs.end() || sameExpr(it->second.second, idx)) break;
        idx = it->second.second;
        idxDefIdx = it->second.first;
    }
    // Bounded index: `x & m` covers exactly [0, m].
    if (!idx || idx->kind != Expr::Kind::Bin || idx->binOp != BinOp::And) {
        return false;
    }
    const ExprPtr* maskSide =
        idx->rhs && idx->rhs->kind == Expr::Kind::Imm ? &idx->rhs
        : idx->lhs && idx->lhs->kind == Expr::Kind::Imm ? &idx->lhs : nullptr;
    if (!maskSide) return false;
    const int64_t m = (*maskSide)->imm;
    if (m < 1 || m > 15) return false;
    const int count = static_cast<int>(m) + 1;
    const Addr base = maskAddr(static_cast<Addr>(baseE->imm), arch.addrBits);

    std::vector<std::pair<int64_t, Addr>> cases;
    std::vector<Addr> targets;
    for (int i = 0; i < count; ++i) {
        // Address-width wrap: base+i*stride was machine-word arithmetic
        // (32-bit on RV32, 64-bit on RV64).
        const Addr addr = maskAddr(base + static_cast<Addr>(i) * stride,
                                   arch.addrBits);
        if (!blockAt.count(addr)) return false;
        targets.push_back(addr);
        if (i < count - 1) cases.emplace_back(i, addr);
    }
    // Top index becomes the default arm.
    const Addr defaultAddr = targets.back();

    // The resolved `x & m` expr is printed at the terminator; it was
    // computed at idxDefIdx — or, when it is already a subexpr of the
    // resolved target expr, at targetDefIdx (-1 = part of targetExpr,
    // already terminator-fresh). Reject when intervening stmts change it.
    const int effDefIdx = idxDefIdx >= 0 ? idxDefIdx : targetDefIdx;
    if (effDefIdx >= 0 &&
        !switchIndexFresh(idx, block.stmts, static_cast<size_t>(effDefIdx),
                          nullptr, 0, arch))
        return false;

    term.isSwitch = true;
    term.switchIndex = idx;
    term.switchCases = std::move(cases);
    term.switchDefault = defaultAddr;
    term.targetExpr = nullptr;
    for (Addr t : targets) {
        const int id = blockAt.at(t);
        if (std::find(block.succ.begin(), block.succ.end(), id) == block.succ.end())
            block.succ.push_back(id);
    }
    return true;
}


void recoverSwitches(Function& fn, const ProgramView& elf, const ArchInfo& arch) {
    std::unordered_map<Addr, int> blockAt;
    for (const auto& b : fn.blocks) blockAt[b.start] = b.id;

    bool recoveredAny = false;
    for (auto& block : fn.blocks) {
        Terminator& term = block.term;
        if (term.kind != TermKind::IndirectJump || term.isSwitch) continue;

        // Resolve the target through the block's assignments: propagation does
        // not cache Load results, so targetExpr is usually a bare register.
        // The pair records each reg's last assign statement index — the
        // switch-index freshness check needs the window start.
        std::unordered_map<uint32_t, std::pair<int, ExprPtr>> defs;
        {
            int si = 0;
            for (const auto& s : block.stmts) {
                if (s.kind == StmtKind::Assign) defs[s.dst] = {si, s.value};
                ++si;
            }
        }
        ExprPtr target = term.targetExpr;
        int targetDefIdx = -1;
        for (int hop = 0; hop < 8 && target && target->kind == Expr::Kind::Reg; ++hop) {
            auto it = defs.find(target->reg);
            if (it == defs.end() || sameExpr(it->second.second, target)) break;
            target = it->second.second;
            targetDefIdx = it->second.first;
        }
        TableDispatch td;
        if (!classifyTableTarget(target, td, arch)) {
            // Not a table load — try the tableless affine form.
            if (tryAffineSwitch(block, defs, blockAt, arch)) recoveredAny = true;
            continue;
        }

        // Shared commit for every recovery attempt: validates the proven
        // index interval, resolves/splits the switch index, verifies
        // freshness, reads the table (absolute or anchor-relative entries),
        // rewrites the terminator, wires successors, and collapses the
        // guards that the proven range subsumes.
        auto commitSwitch = [&](int64_t idxLo, int64_t idxHi, Addr defaultAddr,
                                const std::vector<std::pair<BasicBlock*, Addr>>& collapse,
                                const std::vector<const std::vector<Stmt>*>& resolveOrder,
                                const std::vector<std::pair<const std::vector<Stmt>*, size_t>>& freshWin,
                                bool autoDefault) -> bool {
            const int64_t count = idxHi - idxLo + 1;
            if (idxLo < 0 || idxHi > 0xFFFFFFFFll || count < 1 || count > 1024)
                return false;
            for (const auto& cg : collapse)
                if (!blockAt.count(cg.second)) return false;

            const ResolvedIndex ri = resolveSwitchIndex(td.idx, resolveOrder, arch);
            ExprPtr switchIndex;
            int64_t indexDelta = 0;
            splitSwitchIndex(ri.expr, switchIndex, indexDelta, arch);
            if (!switchIndex) return false;
            for (const auto& w : freshWin)
                if (!switchIndexFresh(switchIndex, *w.first, w.second, nullptr, 0, arch))
                    return false;

            // Read every slot first so an automatic default can be the modal
            // target (the compiler's default-fill entry).
            std::vector<Addr> tgts;
            tgts.reserve(static_cast<size_t>(count));
            for (int64_t i = 0; i < count; ++i) {
                // Table address arithmetic in 64 bits: a `base` near the top
                // of the 32-bit space must not wrap into a readable address.
                const uint64_t entryAddr = static_cast<uint64_t>(td.base) +
                                           static_cast<uint64_t>(idxLo + i) * 4;
                // The slot address must fit the image's address space
                // (32-bit tables reject entries past 4 GiB; RV64 allows
                // the full 64-bit range).
                if (arch.addrBits < 64 && (entryAddr >> arch.addrBits) != 0)
                    return false;
                const auto word = elf.readU32(entryAddr);
                if (!word) return false;
                // Address-width wrap: anchor+*word was machine-word
                // arithmetic (32-bit on RV32, 64-bit on RV64).
                tgts.push_back(td.offsetTable
                    ? maskAddr(td.anchor + *word, arch.addrBits)
                    : static_cast<Addr>(*word));
            }

            Addr defAddr = defaultAddr;
            if (autoDefault) {
                std::unordered_map<Addr, int> freq;
                int bestN = 0;
                for (Addr t : tgts) {
                    if (!blockAt.count(t)) continue;
                    const int n = ++freq[t];
                    if (n > bestN) { bestN = n; defAddr = t; }
                }
                if (bestN == 0) return false;
            }
            if (!blockAt.count(defAddr)) return false;

            std::vector<std::pair<int64_t, Addr>> cases;
            for (int64_t i = 0; i < count; ++i) {
                const Addr tgt = tgts[static_cast<size_t>(i)];
                // Slots already targeting the default arm are covered by it:
                // skipping them keeps sparse/ranged tables from emitting
                // duplicate `case` labels to the same body.
                if (tgt == defAddr) continue;
                if (!blockAt.count(tgt)) return false;
                const uint32_t v = static_cast<uint32_t>(idxLo + i);
                const uint32_t caseBits = v - static_cast<uint32_t>(indexDelta);
                cases.emplace_back(static_cast<int64_t>(static_cast<int32_t>(caseBits)), tgt);
            }
            if (cases.empty()) return false;

            term.isSwitch = true;
            term.switchIndex = switchIndex;
            term.switchCases = std::move(cases);
            term.switchDefault = defAddr;
            // The switch dispatches on the index directly; the table load
            // that fed targetExpr is now dead. Drop the target so the
            // dead-assignment sweep below removes the load (it dereferences
            // an absolute address and must not survive into recompiled
            // output).
            term.targetExpr = nullptr;
            recoveredAny = true;

            // Wire the indirect edges so structuring/emission reaches the arms.
            std::unordered_set<Addr> targets;
            for (const auto& c : term.switchCases) targets.insert(c.second);
            targets.insert(defAddr);
            for (Addr t : targets) {
                const int id = blockAt[t];
                if (std::find(block.succ.begin(), block.succ.end(), id) == block.succ.end())
                    block.succ.push_back(id);
            }
            for (const auto& cg : collapse) {
                BasicBlock* g = cg.first;
                g->term.kind = TermKind::Jump;
                g->term.target = cg.second;
                g->term.fallthrough = 0;
                g->term.cond.reset();
                g->succ.clear();
                g->succ.push_back(blockAt[cg.second]);
            }
            return true;
        };

        // ---- Attempt A: single guarding CondJump + parseSwitchBound ----
        {
            // The guarding bounds check is a conditional predecessor.
            BasicBlock* guard = nullptr;
            for (auto& p : fn.blocks) {
                if (p.term.kind == TermKind::CondJump &&
                    (p.term.fallthrough == block.start || p.term.target == block.start)) {
                    guard = &p;
                    break;
                }
            }
            if (guard) {
                int64_t count = 0;
                bool trueInRange = false;
                if (parseSwitchBound(guard->term.cond, td.idx, count, trueInRange, arch) &&
                    count >= 2 && count <= 1024) {
                    // The edge into this block is the in-range (table) path;
                    // the other edge of the guard is the default.
                    Addr defaultAddr = 0;
                    bool edgeOk = true;
                    if (trueInRange) {
                        if (guard->term.target != block.start) edgeOk = false;
                        else defaultAddr = guard->term.fallthrough;
                    } else {
                        if (guard->term.fallthrough != block.start) edgeOk = false;
                        else defaultAddr = guard->term.target;
                    }
                    if (edgeOk && blockAt.count(defaultAddr)) {
                        const std::vector<const std::vector<Stmt>*> order = {&guard->stmts};
                        const ResolvedIndex ri = resolveSwitchIndex(td.idx, order, arch);
                        std::vector<std::pair<const std::vector<Stmt>*, size_t>> fw;
                        if (ri.seg >= 0) {
                            fw = {{&guard->stmts, ri.stmt}, {&block.stmts, 0}};
                        } else if (targetDefIdx >= 0) {
                            fw = {{&block.stmts, static_cast<size_t>(targetDefIdx)}};
                        }
                        if (commitSwitch(0, count - 1, defaultAddr,
                                         {{guard, block.start}}, order, fw, false))
                            continue;
                    }
                }
            }
        }

        // ---- Attempt B: guard chain proving an index interval ----
        // Compilers emit multi-way range checks as several conditional blocks
        // (`if (a < 5) goto D; if (a >= 9) goto D;`) or as unsigned wraps that
        // parseSwitchBound cannot read. collectBounds proves the index
        // interval across the whole dominating chain; every guard is then
        // redundant and collapses into the dispatch.
        {
            std::vector<GuardStep> guards;
            Addr defAddr = 0;
            if (collectGuardChain(fn, block, blockAt, guards, defAddr, arch)) {
                // Reaching-def order for the index register: the dispatch
                // block executes last, then the guards innermost-first.
                std::vector<const std::vector<Stmt>*> order;
                order.push_back(&block.stmts);
                for (auto it = guards.rbegin(); it != guards.rend(); ++it)
                    order.push_back(&it->block->stmts);
                const ResolvedIndex ri = resolveSwitchIndex(td.idx, order, arch);
                ExprPtr value;
                int64_t delta = 0;
                splitSwitchIndex(ri.expr, value, delta, arch);
                std::vector<RawBound> bounds;
                bool ok = value != nullptr;
                if (ok) {
                    for (const GuardStep& gs : guards) {
                        if (!collectBounds(gs.block->term.cond, gs.continueOnTaken,
                                           td.idx, ri.expr, value, bounds, arch)) {
                            ok = false;
                            break;
                        }
                    }
                }
                int64_t lo = 0, hi = -1;
                if (ok) ok = boundsToIndexRange(bounds, delta, lo, hi, arch);
                if (ok) {
                    // Leaf stability is needed from each guard's condition to
                    // the terminator: all guard bodies except the outermost
                    // (whose stmts precede its own condition) plus the
                    // dispatch block.
                    std::vector<std::pair<const std::vector<Stmt>*, size_t>> fw;
                    for (size_t i = 1; i < guards.size(); ++i)
                        fw.push_back({&guards[i].block->stmts, 0});
                    fw.push_back({&block.stmts, 0});
                    std::vector<std::pair<BasicBlock*, Addr>> collapse;
                    for (size_t i = 0; i < guards.size(); ++i)
                        collapse.push_back({guards[i].block,
                            i + 1 < guards.size() ? guards[i + 1].block->start
                                                   : block.start});
                    if (commitSwitch(lo, hi, defAddr, collapse, order, fw, false))
                        continue;
                }
            }
        }

        // ---- Attempt C: mask-bounded index ----
        // `idx = x & m` provably lands in [0, m] for any x, so a word table
        // with m+1 slots needs no range proof at all — only a default arm.
        // A guarding CondJump's far edge supplies it when present (the
        // redundant bounds check compilers still emit); otherwise the modal
        // table target stands in, which is always consistent because every
        // filtered slot literally contains that address.
        {
            ExprPtr idxE = td.idx;
            for (int hop = 0; hop < 8 && idxE && idxE->kind == Expr::Kind::Reg; ++hop) {
                const auto it = defs.find(idxE->reg);
                if (it == defs.end() || sameExpr(it->second.second, idxE)) break;
                idxE = it->second.second;
            }
            if (idxE && idxE->kind == Expr::Kind::Bin && idxE->binOp == BinOp::And) {
                const ExprPtr* immSide = nullptr;
                const bool rhsImm = idxE->rhs && idxE->rhs->kind == Expr::Kind::Imm;
                const bool lhsImm = idxE->lhs && idxE->lhs->kind == Expr::Kind::Imm;
                if (rhsImm && !lhsImm) immSide = &idxE->rhs;
                else if (lhsImm && !rhsImm) immSide = &idxE->lhs;
                if (immSide) {
                    const int64_t m = (*immSide)->imm;
                    if (m >= 0 && m <= 1023) {
                        Addr guardDef = 0;
                        for (const auto& p : fn.blocks) {
                            if (p.term.kind != TermKind::CondJump) continue;
                            Addr other = 0;
                            if (p.term.target == block.start &&
                                p.term.fallthrough != block.start)
                                other = p.term.fallthrough;
                            else if (p.term.fallthrough == block.start &&
                                     p.term.target != block.start)
                                other = p.term.target;
                            if (other && blockAt.count(other)) {
                                guardDef = other;
                                break;
                            }
                        }
                        const bool autoDef = guardDef == 0;
                        const std::vector<std::pair<const std::vector<Stmt>*, size_t>> fw = {
                            {&block.stmts,
                             static_cast<size_t>(targetDefIdx >= 0 ? targetDefIdx : 0)}};
                        if (commitSwitch(0, m, guardDef, {}, {&block.stmts}, fw, autoDef))
                            recoveredAny = true;
                    }
                }
            }
        }
    }

    // Sweep the now-dead table-load chains (targetExpr was cleared above).
    if (recoveredAny) simplifyFunction(fn, arch);
}


// A switch recovered from a two-target dispatch (exactly one case label plus
// the default, distinct targets) reads better as an if/else: `switch (i) {
// case 0: A; default: B; }` becomes `if (i) goto B; else goto A;`, letting
// the structurer fold bare-return arms into a ternary (`computed` recovers
// `return (a0 & 1) ? 222 : 111`). The conversion is semantics-identical —
// the same two edges, evaluated at the same program point.
void foldTwoArmSwitches(Function& fn, const ArchInfo& arch) {
    std::unordered_map<Addr, int> blockAt;
    for (const auto& b : fn.blocks) blockAt[b.start] = b.id;
    for (auto& block : fn.blocks) {
        Terminator& term = block.term;
        if (term.kind != TermKind::IndirectJump || !term.isSwitch) continue;
        if (term.switchCases.size() != 1 || !term.switchIndex) continue;
        const Addr caseAddr = term.switchCases[0].second;
        const Addr defAddr = term.switchDefault;
        if (caseAddr == defAddr) continue;
        if (!blockAt.count(caseAddr) || !blockAt.count(defAddr)) continue;
        const int64_t caseVal = term.switchCases[0].first;
        ExprPtr idx = term.switchIndex;
        if (caseVal == 0) {
            // `idx == 0 -> case; else -> default` is `if (idx) default
            // else case` — the bare truthy test prints cleaner than `!= 0`.
            term.cond = idx;
            term.target = defAddr;
            term.fallthrough = caseAddr;
        } else {
            term.cond = Expr::makeBin(BinOp::Eq, idx, Expr::makeImm(caseVal));
            term.target = caseAddr;
            term.fallthrough = defAddr;
        }
        term.kind = TermKind::CondJump;
        term.isSwitch = false;
        term.switchIndex.reset();
        term.switchCases.clear();
        term.switchDefault = 0;
        term.targetExpr.reset();
        term.argCount = -1;
        term.fpArgCount = -1;
        term.tailArgs.clear();
        // succ already holds both arm ids from recoverSwitches' wiring.
    }
}

}  // namespace dc
