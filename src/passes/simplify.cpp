#include "passes_internal.hpp"

namespace dc {
using namespace detail;


// SSA-snapshot propagation sweep: rebuild SSA + per-version use
// counts, then substitute same-block reaching definitions into their
// uses (substituteSsa) and forward intra-block store-to-load facts.
// Kept as a self-contained unit so simplifyFunctionOnce can re-run it
// on a fresh snapshot after cross-block forwarding mutates the IR —
// stale pre-pass use counts otherwise keep now-single-use defs alive.
static void ssaPropagateSweep(Function& fn, const ArchInfo& arch) {
    const SsaForm ssa = constructSsa(fn, arch);
    // Per-version read counts (pre-simplification) gate multi-use inlining:
    // a non-trivial value read more than once keeps its named temporary.
    std::unordered_map<uint32_t, int> useCounts;
    for (const auto& block : fn.blocks) {
        for (int i = 0; i < static_cast<int>(block.stmts.size()); ++i)
            countStmtUses(block.stmts[i], block.id, i, ssa, useCounts,
                           nullptr, nullptr, arch);
        countVersionUses(block.term.cond, block.id, static_cast<int>(block.stmts.size()), ssa, useCounts, nullptr, nullptr, 0, arch);
        countVersionUses(block.term.targetExpr, block.id, static_cast<int>(block.stmts.size()), ssa, useCounts, nullptr, nullptr, 0, arch);
        countVersionUses(block.term.switchIndex, block.id, static_cast<int>(block.stmts.size()), ssa, useCounts, nullptr, nullptr, 0, arch);
        countVersionUses(block.term.retVal, block.id, static_cast<int>(block.stmts.size()), ssa, useCounts, nullptr, nullptr, 0, arch);
        for (const auto& a : block.term.tailArgs)
            countVersionUses(a, block.id, static_cast<int>(block.stmts.size()), ssa, useCounts, nullptr, nullptr, 0, arch);
    }
    for (auto& block : fn.blocks) {
        const int origSize = static_cast<int>(block.stmts.size());
        std::vector<Stmt> kept;
        kept.reserve(block.stmts.size());

        // Memory clobber positions for impure (load-containing) inlining:
        // stores, calls, and syscalls may change what a later load observes.
        std::vector<char> memBarriers(block.stmts.size(), 0);
        for (size_t i = 0; i < block.stmts.size(); ++i) {
            const auto k = block.stmts[i].kind;
            memBarriers[i] = (k == StmtKind::Store || k == StmtKind::Call ||
                              k == StmtKind::Syscall) ? 1 : 0;
        }

        // Store-to-load forwarding facts for this block. A store makes its
        // (pure) value available to later loads from the same address; the
        // load observes the low bytes of the stored value, extended per its
        // own width/sign. Calls/syscalls and register redefinitions invalidate.
        std::vector<MemFact> mem;
        // auto, not std::function: this is invoked once per expression
        // node per statement (tens of millions of times on large
        // binaries) and the type-erased dispatch dominated the pass.
        const auto forwardLoads = [&](const ExprPtr& e) -> ExprPtr {
            return forwardLoadsWithFacts(e, mem);
        };
        const auto invalidate = [&](uint32_t dst) { killFactReads(mem, dst, arch); };

        for (int i = 0; i < origSize; ++i) {
            Stmt& stmt = block.stmts[i];
            switch (stmt.kind) {
                case StmtKind::Assign: {
                    ExprPtr value = substituteSsa(stmt.value, block.id, i, ssa, &useCounts, &memBarriers, 0, arch);
                    value = forwardLoads(value);
                    if (stmt.dst == arch.conv.zeroReg) break;
                    if (value && value->kind == Expr::Kind::Reg && value->reg == stmt.dst) {
                        break;  // x = x is a no-op; dropping it also drops
                                // its self-read so dead defs can be swept
                    }
                    stmt.value = value;
                    const uint64_t inv = selfInverseKey(stmt, arch);
                    if (inv != 0 && !kept.empty() && selfInverseKey(kept.back(), arch) == inv) {
                        kept.pop_back();  // adjacent self-inverse pair: net no-op
                        break;
                    }
                    kept.push_back(std::move(stmt));
                    invalidate(stmt.dst);
                    break;
                }
                case StmtKind::Store:
                    stmt.addr = forwardLoads(substituteSsa(stmt.addr, block.id, i, ssa, &useCounts, &memBarriers, 0, arch));
                    stmt.value = forwardLoads(substituteSsa(stmt.value, block.id, i, ssa, &useCounts, &memBarriers, 0, arch));
                    stmt.mask = forwardLoads(substituteSsa(stmt.mask, block.id, i, ssa, &useCounts, &memBarriers, 0, arch));
                    if (stmt.mask) {
                        // Per-lane conditional write: which bytes change is
                        // data-dependent, so no forwarding fact survives.
                        mem.clear();
                    } else {
                        applyStoreFact(mem, stmt.addr, stmt.value, stmt.width,
                                       stmt.fpSize, !stmt.atomic, arch);
                    }
                    kept.push_back(std::move(stmt));
                    break;
                case StmtKind::Call:
                    stmt.callee = forwardLoads(substituteSsa(stmt.callee, block.id, i, ssa, &useCounts, &memBarriers, 0, arch));
                    stmt.cond = forwardLoads(substituteSsa(stmt.cond, block.id, i, ssa, &useCounts, &memBarriers, 0, arch));
                    for (auto& arg : stmt.args) arg = forwardLoads(substituteSsa(arg, block.id, i, ssa, &useCounts, &memBarriers, 0, arch));
                    mem.clear();  // the callee may read or write any memory
                    kept.push_back(std::move(stmt));
                    break;
                case StmtKind::Syscall:
                    mem.clear();
                    kept.push_back(std::move(stmt));
                    break;
            }
        }

        block.term.cond = forwardLoads(substituteSsa(block.term.cond, block.id, origSize, ssa, &useCounts, &memBarriers, 0, arch));
        block.term.targetExpr = forwardLoads(substituteSsa(block.term.targetExpr, block.id, origSize, ssa, &useCounts, &memBarriers, 0, arch));
        block.term.switchIndex = forwardLoads(substituteSsa(block.term.switchIndex, block.id, origSize, ssa, &useCounts, &memBarriers, 0, arch));
        block.term.retVal = forwardLoads(substituteSsa(block.term.retVal, block.id, origSize, ssa, &useCounts, &memBarriers, 0, arch));
        for (auto& a : block.term.tailArgs)
            a = forwardLoads(substituteSsa(a, block.id, origSize, ssa, &useCounts, &memBarriers, 0, arch));
        block.stmts = std::move(kept);
        foldReturnValues(block, arch);
    }
}


static void simplifyFunctionOnce(Function& fn, const ArchInfo& arch) {
    // Refine modeled syscall input arity before liveness/DCE. The pass is
    // recomputed each simplification round because constant/copy rewriting
    // can expose new x8 constants, while exact syscall reads immediately
    // release unused argument-setup assignments.
    annotateSyscallArgCounts(fn, arch);
    propagateEntryConsts(fn, arch);
    mergeIdenticalReturns(fn, arch);

    // Jump/fall-to-shared-return folding: a block unconditionally transferring
    // to J (`goto J` or fallthrough) where J is a statement-free `return`
    // block can execute the return directly — J does nothing, so its
    // terminator evaluated with this block's final register state is
    // identical. This turns `case N: a0 = K; goto join` /
    // `join: return a0` shapes into per-arm `return a0`, which propagation
    // then folds to `return K`. J stays for any predecessors not rewritten.
    for (size_t bi = 0; bi < fn.blocks.size(); ++bi) {
        auto& b = fn.blocks[bi];
        if ((b.term.kind != TermKind::Jump && b.term.kind != TermKind::Fall) ||
            b.succ.size() != 1)
            continue;
        const int t = b.succ[0];
        if (t < 0 || t >= static_cast<int>(fn.blocks.size()) ||
            static_cast<size_t>(t) == bi) continue;
        BasicBlock& j = fn.blocks[t];
        if (!j.stmts.empty() || j.term.kind != TermKind::Return) continue;
        b.term = j.term;
        b.succ.clear();
    }

    // Adjacent same-dst assign composition: `r = E1; r = E2` where E2 reads
    // r collapses to `r = E2[E1/r]`. substituteSsa cannot do this — the
    // inlined value would carry an unversioned Reg(r) that reads the wrong
    // SSA version — but positional adjacency makes the merge exact: every
    // Reg(r) left inside E1 resolves to the definition that reached stmt i,
    // exactly as before. A multi-read E2 may duplicate E1, so that case
    // requires E1 pure (no loads to duplicate). sp is excluded: frame
    // recovery pattern-matches explicit `sp = sp +/- const` adjusts.
    for (auto& block : fn.blocks) {
        auto& stmts = block.stmts;
        // Compacts in place (kept prefix [0, kept), next unread stmt at
        // `next`) so a long run of merges stays linear in the block size.
        size_t kept = 0;
        for (size_t next = 0; next < stmts.size(); ++next) {
            if (kept > 0) {
                const Stmt& a = stmts[kept - 1];
                const Stmt& b = stmts[next];
                if (a.kind == StmtKind::Assign && b.kind == StmtKind::Assign &&
                    a.dst == b.dst && a.dst != arch.conv.zeroReg && a.dst != arch.conv.stackPointer &&
                    a.value && b.value && exprReadsReg(b.value, a.dst)) {
                    int reads = 0;
                    ExprPtr merged = substRegReads(b.value, a.dst, a.value, reads);
                    // substRegReads deliberately caps its recursion. Reject a
                    // partial substitution: erasing `a` when some of b's reads
                    // were not rewritten would make those stale reads observe
                    // the post-merge version and silently drop chain steps.
                    if (reads > 0 && reads == countRegReads(b.value, a.dst, arch) &&
                        withinInlineExprBudget(merged) &&
                        (reads == 1 || isPure(a.value))) {
                        // The merged stmt replaces `a` and is re-checked
                        // against its successor on the next iteration.
                        stmts[next].value = merged;
                        stmts[kept - 1] = std::move(stmts[next]);
                        continue;
                    }
                }
            }
            if (kept != next) stmts[kept] = std::move(stmts[next]);
            ++kept;
        }
        stmts.resize(kept);
    }

    // Intra-block redundant load elimination: `d = *A; ...; e = *A` reuses d.
    // Runs before SSA construction so the inliner sees the deduplicated
    // form rather than re-materializing the earlier load's destination.
    eliminateRedundantLoads(fn, arch);

    ssaPropagateSweep(fn, arch);

    // Cross-block store-to-load forwarding: propagate the last stored value
    // to loads in successor blocks when every path agrees on it.
    forwardStoresAcrossBlocks(fn, arch);

    // Re-run the sweep on a fresh SSA snapshot (heritage.cc-style re-SSA
    // between stages): inlining and cross-block forwarding above change
    // which versions are single-use, but the first sweep's useCounts/ssa
    // were snapshotted before those mutations, so substituteSsa kept
    // now-single-use defs alive. The rebuilt snapshot lets it inline them.
    // Semantics-preserving like the first sweep; bounded to one extra round
    // per call — the outer simplifyFunction fixpoint iterates further when
    // the statement count still shrinks.
    ssaPropagateSweep(fn, arch);
    forwardStoresAcrossBlocks(fn, arch);

    // Global dead-assignment elimination. This is conservative (a register is
    // kept if it is read anywhere), but removes most prologue/epilogue noise.
    // Call-site argument reads follow the finalized argCount (see prepareCalls);
    // tail calls and conditional branches leaving the function read their
    // argument registers as well.
    std::unordered_map<Addr, int> blockAt;
    for (const auto& block : fn.blocks) blockAt[block.start] = block.id;
    const auto markTermArgs = [&](const Terminator& term, std::unordered_set<uint32_t>& used) {
        // FP argument registers are always implicit reads — tailArgs holds
        // integer expressions only.
        const int fcount = term.fpArgCount >= 0 ? std::min(term.fpArgCount, 8) : 0;
        for (int i = 0; i < fcount; ++i)
            used.insert(arch.conv.fpArgRegAt(static_cast<uint32_t>(i)));
        // Folded tail-call argument exprs carry the real reads; only an
        // unfolded tail call reads its ABI argument registers implicitly.
        if (!term.tailArgs.empty()) {
            for (const auto& a : term.tailArgs) collectReads(a, used);
            return;
        }
        const int count = term.argCount >= 0 ? std::min(term.argCount, 8) : 8;
        for (int i = 0; i < count; ++i) used.insert(arch.conv.intArgRegAt(i));
    };
    for (int iteration = 0; iteration < 8; ++iteration) {
        std::unordered_set<uint32_t> used;
        for (const auto& block : fn.blocks) {
            collectReads(block.term.cond, used);
            collectReads(block.term.targetExpr, used);
            collectReads(block.term.switchIndex, used);
            collectReads(block.term.retVal, used);
            if (block.term.kind == TermKind::Return && !block.term.trap) {
                if (!block.term.retVal) {
                    used.insert(arch.conv.retReg);
                    used.insert(arch.conv.fpRetReg);
                }
            } else if (block.term.kind == TermKind::TailCall) {
                markTermArgs(block.term, used);
            } else if (block.term.kind == TermKind::CondJump) {
                if (!blockAt.count(block.term.target) || !blockAt.count(block.term.fallthrough)) {
                    markTermArgs(block.term, used);
                }
            }
            for (const auto& stmt : block.stmts) {
                collectStmtReadsAll(stmt, used, arch);
            }
        }

        bool changed = false;

        // ------------------------------------------------------------------
        // Memory-store DCE: remove a store whose bytes are fully overwritten
        // by a later store to the same address, with no intervening memory
        // read/call/syscall. Scans each block backward, tracking covering
        // stores (address + width, arch). Only pure-value stores cover: a store
        // whose value reads memory (e.g. a load) observes the old value
        // before overwriting, so it does not cover earlier stores. A
        // load/call/syscall (or an assign whose value reads memory) clears
        // the covers because it may observe memory written by an earlier
        // store. Surviving store addresses are recorded so DAE can keep
        // memory-reading assigns that observe them.
        // ------------------------------------------------------------------
        std::vector<ExprPtr> survivingAddrs;
        std::vector<uint32_t> survivingWidths;
        for (auto& block : fn.blocks) {
            std::vector<ExprPtr> coverAddrs;
            std::vector<uint32_t> coverWidths;
            std::vector<size_t> deadIdx;
            for (int i = static_cast<int>(block.stmts.size()) - 1; i >= 0; --i) {
                const Stmt& stmt = block.stmts[i];
                if (stmt.kind == StmtKind::Store) {
                    if (stmt.atomic || stmt.mask) {
                        // Atomics observe memory (and sc.w/AMOs write it):
                        // never dead, never a cover for earlier stores, and
                        // their read keeps earlier stores alive — so the
                        // cover set must not survive them. Masked stores
                        // are likewise never eliminated (the mask may be
                        // all-zero at runtime, but that is not provable
                        // here) and never cover earlier stores (a masked-off
                        // lane leaves the old bytes in place).
                        coverAddrs.clear();
                        coverWidths.clear();
                        continue;
                    }
                    // Impure value (contains a load) reads memory: it cannot
                    // cover earlier stores — its load may observe their
                    // bytes — but it can itself be dead when a later store
                    // covers its range; removing it drops the dead load too.
                    if (!isPure(stmt.value)) {
                        bool covered = false;
                        for (size_t c = 0; c < coverAddrs.size(); ++c) {
                            if (sameExpr(stmt.addr, coverAddrs[c]) &&
                                coverWidths[c] >= stmt.width) {
                                covered = true;
                                break;
                            }
                        }
                        if (covered) {
                            deadIdx.push_back(static_cast<size_t>(i));
                            changed = true;
                        } else {
                            coverAddrs.clear();
                            coverWidths.clear();
                        }
                        continue;
                    }
                    bool fullyCovered = false;
                    for (size_t c = 0; c < coverAddrs.size(); ++c) {
                        if (sameExpr(stmt.addr, coverAddrs[c]) && coverWidths[c] >= stmt.width) {
                            fullyCovered = true;
                            break;
                        }
                    }
                    if (fullyCovered) {
                        deadIdx.push_back(static_cast<size_t>(i));
                        changed = true;
                        continue;
                    }
                    coverAddrs.push_back(stmt.addr);
                    coverWidths.push_back(stmt.width);
                } else if (stmt.kind == StmtKind::Call ||
                           stmt.kind == StmtKind::Syscall ||
                           (stmt.kind == StmtKind::Assign && stmt.value && !isPure(stmt.value))) {
                    coverAddrs.clear();
                    coverWidths.clear();
                } else if (stmt.kind == StmtKind::Assign) {
                    // Register redefinition between stores invalidates covers:
                    // the earlier store writes to a different value of the
                    // address register.
                    bool invalidated = false;
                    for (const auto& addr : coverAddrs) {
                        if (exprReadsReg(addr, stmt.dst)) {
                            invalidated = true;
                            break;
                        }
                    }
                    if (invalidated) {
                        coverAddrs.clear();
                        coverWidths.clear();
                    }
                }
            }
            if (!deadIdx.empty()) {
                std::vector<Stmt> kept;
                kept.reserve(block.stmts.size() - deadIdx.size());
                size_t di = 0;
                for (size_t i = 0; i < block.stmts.size(); ++i) {
                    if (di < deadIdx.size() && deadIdx[di] == i) {
                        ++di;
                        continue;
                    }
                    kept.push_back(std::move(block.stmts[i]));
                }
                block.stmts = std::move(kept);
            }
            for (const auto& stmt : block.stmts) {
                if (stmt.kind == StmtKind::Store && isPure(stmt.value)) {
                    survivingAddrs.push_back(stmt.addr);
                    survivingWidths.push_back(stmt.width);
                }
            }
        }

        // ------------------------------------------------------------------
        // Dead-assignment elimination. A memory-reading assign (e.g. a load)
        // whose result is otherwise dead is still kept when it reads from an
        // address that a surviving store writes to: the load observes the
        // store's write, keeping it alive.
        // ------------------------------------------------------------------
        for (auto& block : fn.blocks) {
            std::vector<Stmt> kept;
            kept.reserve(block.stmts.size());
            for (auto& stmt : block.stmts) {
                if (stmt.kind == StmtKind::Assign && stmt.dst != arch.conv.zeroReg && !used.count(stmt.dst)) {
                    bool observesSurvivingStore = false;
                    if (stmt.value && !isPure(stmt.value)) {
                        // Recursive check: does stmt.value contain a load from
                        // a surviving store address?
                        const auto readsAddr = [&](const ExprPtr& e, auto& self) -> bool {
                            if (!e) return false;
                            if (e->kind == Expr::Kind::Load) {
                                for (const auto& sa : survivingAddrs)
                                    if (sameExpr(e->lhs, sa)) return true;
                            }
                            if (e->kind == Expr::Kind::Bin)
                                return self(e->lhs, self) || self(e->rhs, self);
                            if (e->kind == Expr::Kind::Un)
                                return self(e->lhs, self);
                            return false;
                        };
                        observesSurvivingStore = readsAddr(stmt.value, readsAddr);
                    }
                    if (observesSurvivingStore) {
                        kept.push_back(std::move(stmt));
                        continue;
                    }
                    changed = true;
                    continue;
                }
                kept.push_back(std::move(stmt));
            }
            block.stmts = std::move(kept);
        }

        if (!changed) break;
    }

    // Version-precise dead-definition sweep. The register-level DCE above
    // keeps every def of a register that is read anywhere, so a def whose
    // value is overwritten before any use survives (e.g. `a0 = t0 + t1`
    // when the next statement redefines a0 after inlining). SSA versions
    // separate those defs: an Assign whose version has no uses and a pure
    // value is dead. SSA is rebuilt each round because removals shift
    // statement indices.
    std::unordered_set<Addr> blockStarts;
    for (const auto& b : fn.blocks) blockStarts.insert(b.start);
    for (int round = 0; round < 8; ++round) {
        const SsaForm vssa = constructSsa(fn, arch);
        std::unordered_map<uint32_t, int> vcounts;
        std::unordered_set<uint32_t> unresolved;
        std::vector<std::tuple<uint32_t, int, uint32_t>> clobberReads;

        // (block, stmt) -> version id for statement definitions, and block
        // lookup by id. Call/syscall clobbers carry no value and are never
        // removal candidates anyway.
        std::map<std::pair<int, int>, uint32_t> defVersion;
        std::unordered_map<int, const BasicBlock*> blockById;
        for (const auto& b : fn.blocks) blockById[b.id] = &b;
        for (const auto& v : vssa.versions) {
            if (v.isPhi || v.stmt < 0 || !v.value) continue;
            const auto key = std::make_pair(v.block, v.stmt);
            if (!defVersion.emplace(key, v.id).second) defVersion[key] = UINT32_MAX;
        }

        const auto bumpImplicit = [&](int b, int stmtIdx, uint32_t reg) {
            if (reg == arch.conv.zeroReg) return;
            auto it = vssa.readVersion.find(std::make_tuple(b, stmtIdx, reg));
            if (it == vssa.readVersion.end()) {
                unresolved.insert(reg);
                return;
            }
            const SsaVersion& v = vssa.version(it->second);
            if (!v.isPhi && v.stmt >= 0 && !v.value)
                clobberReads.emplace_back(reg, b, it->second);
            else
                ++vcounts[it->second];
        };
        for (const auto& block : fn.blocks) {
            for (int i = 0; i < static_cast<int>(block.stmts.size()); ++i) {
                const Stmt& stmt = block.stmts[i];
                countStmtUses(stmt, block.id, i, vssa, vcounts, &unresolved, &clobberReads, arch);
            }
            const int ts = static_cast<int>(block.stmts.size());
            countVersionUses(block.term.cond, block.id, ts, vssa, vcounts, &unresolved, &clobberReads, 0, arch);
            countVersionUses(block.term.targetExpr, block.id, ts, vssa, vcounts, &unresolved, &clobberReads, 0, arch);
            countVersionUses(block.term.switchIndex, block.id, ts, vssa, vcounts, &unresolved, &clobberReads, 0, arch);
            countVersionUses(block.term.retVal, block.id, ts, vssa, vcounts, &unresolved, &clobberReads, 0, arch);
            const Terminator& t = block.term;
            const auto bumpTermArgs = [&](int n) {
                for (int j = 0; j < n; ++j)
                    bumpImplicit(block.id, ts, arch.conv.intArgRegAt(j));
            };
            const auto bumpTermFpArgs = [&]() {
                const int fcount = t.fpArgCount >= 0
                    ? std::min(t.fpArgCount, 8) : 0;
                for (int j = 0; j < fcount; ++j)
                    bumpImplicit(block.id, ts,
                                 arch.conv.fpArgRegAt(static_cast<uint32_t>(j)));
            };
            if (t.kind == TermKind::Return && !t.trap) {
                // Bare return reads the result register: a0 for integer,
                // fa0 for FP returns — count both (no signature here).
                if (!t.retVal) {
                    bumpImplicit(block.id, ts, arch.conv.retReg);
                    bumpImplicit(block.id, ts, arch.conv.fpRetReg);
                }
            } else if (t.kind == TermKind::TailCall) {
                if (!t.tailArgs.empty()) {
                    for (const auto& a : t.tailArgs)
                        countVersionUses(a, block.id, ts, vssa, vcounts,
                                         &unresolved, &clobberReads, 0, arch);
                } else {
                    bumpTermArgs(t.argCount >= 0 ? std::min(t.argCount, 8) : 8);
                }
                bumpTermFpArgs();
            } else if (t.kind == TermKind::CondJump &&
                       (!blockStarts.count(t.target) || !blockStarts.count(t.fallthrough))) {
                bumpTermArgs(t.argCount >= 0 ? std::min(t.argCount, 8) : 8);
                bumpTermFpArgs();
            }
        }
        // Phi incoming versions are uses.
        for (const auto& v : vssa.versions) {
            if (v.isPhi)
                for (uint32_t arg : v.phiArgs) ++vcounts[arg];
        }
        // Reads that resolved to a call/syscall clobber actually observe the
        // register-IR reaching def: locals survive calls in the emitted code.
        // When the read and the clobber share a block, the latest earlier
        // Assign to that register provably reaches it; anything else (the
        // def lives in another block, or there is none) taints the register.
        for (const auto& [reg, rblock, cvid] : clobberReads) {
            const SsaVersion& cv = vssa.version(cvid);
            bool resolved = false;
            if (cv.block == rblock) {
                const auto bit = blockById.find(rblock);
                if (bit != blockById.end()) {
                    const auto& stmts = bit->second->stmts;
                    // The clobbering statement itself is the reaching def
                    // when it defines this register: a call produces a0, and
                    // a syscall produces only a0 (the ecall result). Earlier
                    // assigns to a1..a7/t0..t6 still reach post-syscall
                    // reads — locals survive calls in the emitted code — so
                    // they fall through to the reaching-def scan below.
                    if (cv.stmt >= 0 && cv.stmt < static_cast<int>(stmts.size())) {
                        const Stmt& cs = stmts[static_cast<size_t>(cv.stmt)];
                        if ((cs.kind == StmtKind::Call && reg == arch.conv.retReg) ||
                            (cs.kind == StmtKind::Syscall &&
                             syscallHasAbiEffects(cs.syscallNum, arch) &&
                             reg == arch.conv.retReg)) {
                            resolved = true;
                        }
                    }
                    for (int i = cv.stmt - 1; !resolved && i >= 0; --i) {
                        const Stmt& s = stmts[static_cast<size_t>(i)];
                        if (s.kind == StmtKind::Assign && s.dst == reg) {
                            const auto dit = defVersion.find(std::make_pair(rblock, i));
                            if (dit != defVersion.end() && dit->second != UINT32_MAX) {
                                ++vcounts[dit->second];
                                resolved = true;
                            }
                            break;
                        }
                    }
                }
            }
            if (!resolved) unresolved.insert(reg);
        }
        // Reads that failed to resolve keep every version of that register
        // alive.
        for (uint32_t r : unresolved)
            for (const auto& v : vssa.versions)
                if (v.reg == r) ++vcounts[v.id];

        bool changed = false;
        for (auto& block : fn.blocks) {
            std::vector<Stmt> kept;
            kept.reserve(block.stmts.size());
            for (int i = 0; i < static_cast<int>(block.stmts.size()); ++i) {
                const Stmt& stmt = block.stmts[i];
                bool dead = false;
                if (stmt.kind == StmtKind::Assign && stmt.dst != arch.conv.zeroReg &&
                    stmt.value && isPure(stmt.value)) {
                    const auto it = defVersion.find(std::make_pair(block.id, i));
                    if (it != defVersion.end() && it->second != UINT32_MAX) {
                        const auto uc = vcounts.find(it->second);
                        if (uc == vcounts.end() || uc->second == 0) dead = true;
                    }
                }
                if (dead) {
                    changed = true;
                    continue;
                }
                kept.push_back(std::move(block.stmts[i]));
            }
            block.stmts = std::move(kept);
        }
        if (!changed) break;
    }

    foldPathConditions(fn, arch);
    // OLLVM unflattening last: it only retargets Jump edges through
    // statement-free dispatchers, so it cannot disturb the fact-based
    // folds above, and later rounds see the recovered edges.
    tryUnflattenFunction(fn, arch);
}


void simplifyFunction(Function& fn, const ArchInfo& arch) {
    // Store-to-load forwarding can eliminate the last read of a register
    // (e.g. `p = base + off; *p = v; x = *p` forwards the load to `v`, leaving
    // `p` single-use), which only becomes visible to the multi-use inlining
    // guard on a fresh SSA/use-count snapshot. Iterate while the statement
    // count still shrinks; each round is independently semantics-preserving.
    for (int round = 0; round < 4; ++round) {
        size_t before = 0;
        for (const auto& b : fn.blocks) before += b.stmts.size();
        simplifyFunctionOnce(fn, arch);
        size_t after = 0;
        for (const auto& b : fn.blocks) after += b.stmts.size();
        if (after >= before) break;
    }
    inlineSelfRefAssigns(fn, arch);
    // The fixpoint only re-runs while the statement count shrinks, so
    // expression-only rewrites from the last round — substituteSsa inlining
    // a single-use load into a terminator condition, or
    // inlineSelfRefAssigns doing the same — never see another dedup pass.
    // One final sweep folds those re-materialized loads back to their
    // defining register (`a5 = *p; ...; if (*p)` -> `if (a5)`).
    eliminateRedundantLoads(fn, arch);

    // RulePool (Phase 3): run the priority rewrite rules to a fixpoint over
    // every expression position. The migrated families ((x<<k)+x -> x*C, the
    // sdiv-bias shift tree -> raw Div, and the inline x % 2^k rem match)
    // duplicate what recoverArithIdioms/foldPow2DivRem recover at
    // emit-prep time, so this is semantics-preserving; it runs once here —
    // not inside the fixpoint — because the rules create no new register
    // definitions for DCE to find.
    rewriteFunctionExprs(fn, defaultRulePool(), arch);
    // MBA deobfuscation runs after the RulePool so pool-produced forms
    // (shift trees, factored booleans) are visible to its identities; it
    // likewise creates no new definitions, so one sweep suffices.
    mbaSimplifyFunction(fn, arch);
}


size_t sweepDeadFlagWrites(Function& fn, const ArchInfo& arch) {
    // x64/AArch64 lazy-flag lifters write the flag pseudos (0x600..0x605)
    // on every ALU op, but condition recovery rewrites most branch
    // conditions into direct comparisons — the writes die without the
    // register ever losing its last reader. Register-level elimination
    // cannot see this (a flag read anywhere keeps every write); write-exact
    // backward liveness can. Memory-reading values are eligible too, but
    // only inside this register class: a flag write is always the whole
    // effect of a cmp/test-class instruction, so when the flags are dead
    // the load inside is unobservable — the same dead-load elimination
    // the global DAE already performs, here bounded to a range that can
    // never carry a memory-state payload.
    //
    // Reads of a dead write's value are still treated as live within one
    // scan round (they disappear with the removed statement); the outer
    // iteration lets the cascade settle — e.g. a chain of overwritten
    // shift flag-preservation selects feeding only each other.
    std::unordered_set<Addr> blockStarts;
    for (const auto& b : fn.blocks) blockStarts.insert(b.start);
    const auto liveOut = liveOutSets(fn, arch);
    size_t totalRemoved = 0;
    for (size_t bi = 0; bi < fn.blocks.size(); ++bi) {
        auto& b = fn.blocks[bi];
        for (int round = 0; round < 8; ++round) {
            std::unordered_set<uint32_t> live(liveOut[bi].begin(),
                                              liveOut[bi].end());
            const Terminator& t = b.term;
            for (const ExprPtr& e : {t.cond, t.targetExpr, t.retVal, t.switchIndex})
                collectReads(e, live);
            for (const auto& a : t.tailArgs) collectReads(a, live);
            if (t.kind == TermKind::Return && !t.retVal && !t.trap) {
                live.insert(arch.conv.retReg);
                live.insert(arch.conv.fpRetReg);
            }
            if (t.tailArgs.empty() &&
                (t.kind == TermKind::TailCall ||
                 (t.kind == TermKind::CondJump &&
                  (!blockStarts.count(t.target) || !blockStarts.count(t.fallthrough))))) {
                const int count = t.argCount >= 0 ? std::min(t.argCount, 8) : 8;
                for (int j = 0; j < count; ++j)
                    live.insert(arch.conv.intArgRegAt(j));
                const int fcount = t.fpArgCount >= 0 ? std::min(t.fpArgCount, 8) : 0;
                for (int j = 0; j < fcount; ++j)
                    live.insert(arch.conv.fpArgRegAt(static_cast<uint32_t>(j)));
            }
            std::vector<size_t> dead;
            for (int i = static_cast<int>(b.stmts.size()) - 1; i >= 0; --i) {
                const Stmt& s = b.stmts[static_cast<size_t>(i)];
                if (s.kind == StmtKind::Assign && s.value &&
                    s.dst >= 0x600 && s.dst <= 0x605 &&
                    !live.count(s.dst)) {
                    dead.push_back(static_cast<size_t>(i));
                }
                switch (s.kind) {
                    case StmtKind::Assign:
                        live.erase(s.dst);
                        collectReads(s.value, live);
                        break;
                    case StmtKind::Store:
                        collectReads(s.addr, live);
                        collectReads(s.value, live);
                        collectReads(s.mask, live);
                        break;
                    case StmtKind::Call:
                    case StmtKind::Syscall: {
                        std::unordered_set<uint32_t> defs;
                        collectStmtDefs(s, defs, arch);
                        for (uint32_t r : defs) live.erase(r);
                        collectStmtReadsAll(s, live, arch);
                        break;
                    }
                }
            }
            if (dead.empty()) break;
            totalRemoved += dead.size();
            std::vector<Stmt> kept;
            kept.reserve(b.stmts.size() - dead.size());
            size_t di = 0;
            // dead was collected scanning backward — it is in descending
            // order, so walk it in reverse for ascending indices.
            for (size_t i = 0; i < b.stmts.size(); ++i) {
                const size_t diFromEnd = dead.size() - 1 - di;
                if (di < dead.size() && dead[diFromEnd] == i) {
                    ++di;
                    continue;
                }
                kept.push_back(std::move(b.stmts[i]));
            }
            b.stmts = std::move(kept);
        }
    }
    return totalRemoved;
}


void foldPathConditions(Function& fn, const ArchInfo& arch) {
    const int n = static_cast<int>(fn.blocks.size());
    if (n == 0) return;

    std::unordered_map<Addr, int> blockAt;   // start addr -> block id
    std::unordered_map<int, int> posOfId;       // block id -> position
    for (int i = 0; i < n; ++i) {
        blockAt[fn.blocks[i].start] = fn.blocks[i].id;
        posOfId[fn.blocks[i].id] = i;
    }
    const auto idToPos = [&](int id) -> int {
        auto it = posOfId.find(id);
        return it == posOfId.end() ? -1 : it->second;
    };

    std::vector<std::vector<int>> preds(n);
    for (int i = 0; i < n; ++i)
        for (int s : fn.blocks[i].succ) {
            const int p = idToPos(s);
            if (p >= 0) preds[p].push_back(i);
        }
    const int entryPos = idToPos(fn.entry);

    // inF[i] = facts known on entry to block i; nullopt = TOP (no info, e.g.
    // unreachable code). outF[i] = facts at the block's terminator.
    std::vector<std::optional<RegFacts>> inF(n), outF(n);
    if (entryPos >= 0) inF[entryPos] = RegFacts{};

    for (int round = 0; round < n + 2; ++round) {
        for (int i = 0; i < n; ++i) outF[i] = transferFacts(inF[i], fn.blocks[i], arch);

        bool changed = false;
        std::vector<std::optional<RegFacts>> newIn(n);
        for (int i = 0; i < n; ++i) {
            if (i == entryPos) {
                newIn[i] = RegFacts{};
                continue;
            }
            std::optional<RegFacts> acc;
            for (int p : preds[i]) {
                if (!outF[p]) continue;  // TOP predecessor: no constraint
                RegFacts contrib = *outF[p];
                std::vector<std::tuple<uint32_t, BinOp, int64_t>> ef;
                edgeFacts(fn.blocks[p].term, fn.blocks[i].id, blockAt, ef, arch);
                for (const auto& [r, op, imm] : ef) contrib[r].insert({op, imm});
                if (!acc) {
                    acc = std::move(contrib);
                } else {
                    // Intersection: keep only facts present on every path.
                    RegFacts merged;
                    for (const auto& [r, set] : *acc) {
                        auto bit = contrib.find(r);
                        if (bit == contrib.end()) continue;
                        std::set<PathFact> both;
                        std::set_intersection(set.begin(), set.end(),
                                              bit->second.begin(), bit->second.end(),
                                              std::inserter(both, both.begin()));
                        if (!both.empty()) merged[r] = std::move(both);
                    }
                    acc = std::move(merged);
                }
            }
            newIn[i] = acc;
        }
        for (int i = 0; i < n; ++i) {
            const bool same = (inF[i].has_value() == newIn[i].has_value()) &&
                              (!inF[i] || *inF[i] == *newIn[i]);
            if (!same) changed = true;
            inF[i] = std::move(newIn[i]);
        }
        if (!changed) break;
    }

    // Fold terminators whose condition is decided by the exit facts.
    for (int i = 0; i < n; ++i) {
        BasicBlock& block = fn.blocks[i];
        if (block.term.kind != TermKind::CondJump || !block.term.cond) continue;
        if (!outF[i]) continue;
        int verdict = evalBoolExpr(block.term.cond, block, *outF[i]);
        if (verdict == 0)
            verdict = evalBoolExprInvariant(block.term.cond, arch);
        if (verdict == 0) continue;
        const Addr dest = verdict > 0 ? block.term.target : block.term.fallthrough;
        auto dit = blockAt.find(dest);
        if (dit == blockAt.end()) {
            // Leaving the function: model as a tail call.
            block.term.kind = TermKind::TailCall;
        } else {
            block.term.kind = TermKind::Jump;
        }
        block.term.target = dest;
        block.term.fallthrough = 0;
        block.term.cond.reset();
        block.succ.clear();
        if (dit != blockAt.end()) {
            const int dp = idToPos(dit->second);
            if (dp >= 0) block.succ.push_back(fn.blocks[dp].id);
        }
    }
}


namespace {

// Exact bitvector evaluator for the syscall-number register used by
// annotateSyscallArgCounts' must-constant dataflow. Deliberately exact
// rather than reusing the legacy RV32-oriented evalConst helper:
// truncating 0x1_000000ac to 0xac would falsely prove getpid/exit-style
// syscall numbers on 64-bit targets. It is small but exact for pure
// bitvector shapes in register context; unsupported or impure shapes
// simply make the number unknown. Narrow 32-bit writes are explicit
// (Extract/ZeroExt) in the 64-bit lifters, so those nodes carry the
// width information needed below. RV32 constants are already
// XLEN-canonical, so the wider evaluator is conservative there.
// A plain function (not std::function): the worklist calls it once per
// Assign-to-nrReg per iteration, and the recursive case visits every
// node of the expression — tens of millions of indirect std::function
// dispatches per large binary.
bool evalSyscallNr64(const ExprPtr& e,
                     const std::unordered_map<uint32_t, uint64_t>& env,
                     uint64_t& out, int depth) {
    if (!e || depth > 24) return false;
    const auto rec = [&](const ExprPtr& sub, uint64_t& v) {
        return evalSyscallNr64(sub, env, v, depth + 1);
    };
    const auto mask = [](unsigned bits) -> uint64_t {
        return bits >= 64 ? ~0ull : ((1ull << bits) - 1ull);
    };
    switch (e->kind) {
        case Expr::Kind::Imm:
            out = static_cast<uint64_t>(e->imm);
            return true;
        case Expr::Kind::Reg: {
            const auto it = env.find(e->reg);
            if (it == env.end()) return false;
            out = it->second;
            return true;
        }
        case Expr::Kind::ZeroExt: {
            uint64_t v = 0;
            if (!rec(e->lhs, v)) return false;
            unsigned src = e->lhs->bits ? e->lhs->bits : 32;
            if (src > 64) src = 64;
            out = v & mask(src);
            return true;
        }
        case Expr::Kind::SignExt: {
            uint64_t v = 0;
            if (!rec(e->lhs, v)) return false;
            unsigned src = e->srcBits ? e->srcBits
                                      : (e->lhs->bits ? e->lhs->bits : 32);
            if (src == 0 || src > 64) return false;
            v &= mask(src);
            if (src < 64 && (v & (1ull << (src - 1)))) v |= ~mask(src);
            out = v;
            return true;
        }
        case Expr::Kind::Extract: {
            uint64_t v = 0;
            if (!rec(e->lhs, v) || e->bits == 0 || e->bits > 64 ||
                e->loBit >= 64 || e->bits > 64 - e->loBit)
                return false;
            out = (v >> e->loBit) & mask(e->bits);
            return true;
        }
        case Expr::Kind::Concat: {
            uint64_t hi = 0, lo = 0;
            if (!rec(e->lhs, hi) || !rec(e->rhs, lo)) return false;
            unsigned loBits = e->concatLoBits ? e->concatLoBits : e->rhs->bits;
            unsigned hiBits = e->concatHiBits ? e->concatHiBits : e->lhs->bits;
            if (!loBits || !hiBits || loBits > 64 || hiBits > 64) return false;
            lo &= mask(loBits);
            hi &= mask(hiBits);
            out = loBits >= 64 ? lo : ((hi << loBits) | lo);
            return true;
        }
        case Expr::Kind::Un: {
            uint64_t v = 0;
            if (!rec(e->lhs, v)) return false;
            switch (e->unOp) {
                case UnOp::Neg: out = 0ull - v; return true;
                case UnOp::BitNot: out = ~v; return true;
                case UnOp::LogNot: out = v == 0 ? 1 : 0; return true;
                default: return false;
            }
        }
        case Expr::Kind::Bin: {
            uint64_t a = 0, b = 0;
            if (!rec(e->lhs, a) || !rec(e->rhs, b)) return false;
            const uint64_t sh = b & 63;
            switch (e->binOp) {
                case BinOp::Add: out = a + b; return true;
                case BinOp::Sub: out = a - b; return true;
                case BinOp::Mul: out = a * b; return true;
                case BinOp::And: out = a & b; return true;
                case BinOp::Or:  out = a | b; return true;
                case BinOp::Xor: out = a ^ b; return true;
                case BinOp::Shl: out = a << sh; return true;
                case BinOp::Shr: out = a >> sh; return true;
                case BinOp::Sar:
                    out = static_cast<uint64_t>(
                        static_cast<int64_t>(a) >> sh);
                    return true;
                case BinOp::Eq: out = a == b ? 1 : 0; return true;
                case BinOp::Ne: out = a != b ? 1 : 0; return true;
                case BinOp::Lt:
                    out = static_cast<int64_t>(a) < static_cast<int64_t>(b) ? 1 : 0;
                    return true;
                case BinOp::Le:
                    out = static_cast<int64_t>(a) <= static_cast<int64_t>(b) ? 1 : 0;
                    return true;
                case BinOp::Gt:
                    out = static_cast<int64_t>(a) > static_cast<int64_t>(b) ? 1 : 0;
                    return true;
                case BinOp::Ge:
                    out = static_cast<int64_t>(a) >= static_cast<int64_t>(b) ? 1 : 0;
                    return true;
                case BinOp::LtU: out = a < b ? 1 : 0; return true;
                case BinOp::LeU: out = a <= b ? 1 : 0; return true;
                case BinOp::GtU: out = a > b ? 1 : 0; return true;
                case BinOp::GeU: out = a >= b ? 1 : 0; return true;
                default: return false;
            }
        }
        case Expr::Kind::Select: {
            uint64_t c = 0;
            if (!rec(e->lhs, c)) return false;
            return rec(c != 0 ? e->rhs : e->selElse, out);
        }
        default:
            return false;
    }
}

}  // namespace

void annotateSyscallArgCounts(Function& fn, const ArchInfo& arch) {
    const bool isA64 = arch.id == ArchId::AARCH64;
    const bool isX64 = arch.id == ArchId::X64;
    // The arity table counts LP64 syscall argument registers. RV32 splits
    // 64-bit syscall arguments into register pairs, so applying the same
    // counts there can under-read the high words; unknown RV32 numbers keep
    // the conservative a0..a5 contract until a width-aware table exists.
    const bool isRv = arch.id == ArchId::RV64;
    if (!isA64 && !isX64 && !isRv) return;
    const uint32_t syscallMarker =
        isA64 ? kScA64Syscall : (isX64 ? kScX64Syscall : kScRvEcall);
    const size_t n = fn.blocks.size();
    if (n == 0) return;

    // Re-running the pass must be able to lose a stale proof after IR
    // rewrites; unknown always means the conservative full ABI contract.
    bool any = false;
    for (auto& block : fn.blocks)
        for (auto& stmt : block.stmts)
            if (stmt.kind == StmtKind::Syscall &&
                stmt.syscallNum == syscallMarker) {
                stmt.syscallArgCount = -1;
                any = true;
            }
    if (!any) return;

    // Must-constant forward dataflow for the syscall-number register alone.
    // Bottom means no path fact yet (unreachable), Const(v) means every
    // reaching path has nr=v, and Top means no single value is proven.
    // Entry starts Top: the register is caller-saved input state, not a
    // defined constant. Assignments can lower Top to Const when their
    // expression is input-independent; joins of distinct constants rise to
    // Top, so the worklist converges.
    enum class Lat : uint8_t { Bottom, Const, Top };
    struct NrState {
        Lat lat = Lat::Bottom;
        uint64_t value = 0;
        bool operator==(const NrState&) const = default;
    };
    const NrState bottom{}, top{Lat::Top, 0};

    std::unordered_map<int, int> posOf;
    for (size_t i = 0; i < n; ++i) posOf[fn.blocks[i].id] = static_cast<int>(i);
    const int entryPos = posOf.count(fn.entry) ? posOf[fn.entry] : 0;
    std::vector<std::vector<int>> preds(n);
    for (size_t i = 0; i < n; ++i)
        for (int succ : fn.blocks[i].succ) {
            const auto it = posOf.find(succ);
            if (it != posOf.end()) preds[static_cast<size_t>(it->second)]
                .push_back(static_cast<int>(i));
        }

    // x8 on AArch64 / rax on x86-64 / a7 on RISC-V: the register carrying
    // the syscall number for the must-constant dataflow below.
    const uint32_t nrReg = isA64 ? 9u : (isX64 ? 1u : rv::A7);

    const auto xfer = [&](NrState st, const Stmt& stmt) {
        if (st.lat == Lat::Bottom) return st;
        if (stmt.kind == StmtKind::Assign && stmt.dst == nrReg) {
            std::unordered_map<uint32_t, uint64_t> env;
            if (st.lat == Lat::Const) env[nrReg] = st.value;
            uint64_t v = 0;
            if (stmt.value && evalSyscallNr64(stmt.value, env, v, 0)) {
                st.lat = Lat::Const;
                st.value = v;
            } else {
                st.lat = Lat::Top;
                st.value = 0;
            }
        } else if (stmt.kind == StmtKind::Call ||
                   (isX64 && stmt.kind == StmtKind::Syscall &&
                    stmt.syscallNum == kScX64Syscall)) {
            // Ordinary calls clobber the caller-saved nr register on every
            // architecture. AArch64 svc and RISC-V ecall are different:
            // their nr registers x8/a7 are separate from the x0/a0 result
            // and survive the kernel boundary. x64 syscall puts its result
            // in rax itself, so the nr constant never survives it there.
            st.lat = Lat::Top;
            st.value = 0;
        }
        // Opaque system markers have no register-level clobber contract in
        // the IR (their explicit lifter assignments carry any modeled
        // register writes), so they preserve this must-constant state.
        return st;
    };
    const auto meet = [](const NrState& a, const NrState& b) {
        if (a.lat == Lat::Bottom) return b;
        if (b.lat == Lat::Bottom) return a;
        if (a.lat == Lat::Top || b.lat == Lat::Top) return NrState{Lat::Top, 0};
        if (a.value == b.value) return a;
        return NrState{Lat::Top, 0};
    };

    std::vector<NrState> in(n, bottom), out(n, bottom);
    in[static_cast<size_t>(entryPos)] = top;
    std::vector<bool> queued(n, false);
    std::vector<int> work;
    work.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        work.push_back(static_cast<int>(i));
        queued[i] = true;
    }
    size_t head = 0;
    while (head < work.size()) {
        const int pos = work[head++];
        queued[static_cast<size_t>(pos)] = false;
        NrState nin = bottom;
        if (pos == entryPos) {
            nin = top;
        } else {
            for (int pred : preds[static_cast<size_t>(pos)])
                nin = meet(nin, out[static_cast<size_t>(pred)]);
        }
        in[static_cast<size_t>(pos)] = nin;
        NrState nout = nin;
        for (const Stmt& stmt : fn.blocks[static_cast<size_t>(pos)].stmts)
            nout = xfer(nout, stmt);
        if (nout == out[static_cast<size_t>(pos)]) continue;
        out[static_cast<size_t>(pos)] = nout;
        for (int succ : fn.blocks[static_cast<size_t>(pos)].succ) {
            const auto it = posOf.find(succ);
            if (it == posOf.end() || queued[static_cast<size_t>(it->second)]) continue;
            queued[static_cast<size_t>(it->second)] = true;
            work.push_back(it->second);
        }
    }

    // Annotate each syscall boundary with the arity belonging to its
    // proven number. A number absent from the ABI table stays -1 (full six
    // args), exactly like an unproven number register.
    for (size_t pos = 0; pos < n; ++pos) {
        NrState st = in[pos];
        if (st.lat == Lat::Bottom) continue;
        for (Stmt& stmt : fn.blocks[pos].stmts) {
            if (stmt.kind == StmtKind::Syscall &&
                stmt.syscallNum == syscallMarker && st.lat == Lat::Const) {
                stmt.syscallArgCount =
                    isA64 ? a64LinuxSyscallArgCount(static_cast<int64_t>(st.value))
                          : (isX64 ? x64LinuxSyscallArgCount(static_cast<int64_t>(st.value))
                                   : rv64LinuxSyscallArgCount(static_cast<int64_t>(st.value)));
            }
            st = xfer(st, stmt);
        }
    }
}

void annotateCallArgs(Function& fn, const ArchInfo& arch) {
    // Forward dataflow over the CFG: the state is the highest argument
    // register index written so far (-1 = none), tracked independently for
    // the integer sequence (a0..a7) and the FP sequence (fa0..fa7) — the ABI
    // allocates the two classes separately. At joins each state is the max
    // over predecessors, iterated to a fixpoint so writes on loop backedges
    // reach calls in the header. The join can overapproximate on paths that
    // wrote fewer registers; that keeps extra argument setup alive rather
    // than dropping it.
    const size_t n = fn.blocks.size();
    if (n == 0) return;
    std::vector<int> entryState(n, -1), exitState(n, -1);
    std::vector<int> entryFState(n, -1), exitFState(n, -1);
    std::vector<bool> queued(n, false);
    std::vector<int> worklist;
    worklist.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        worklist.push_back(static_cast<int>(i));
        queued[i] = true;
    }
    size_t head = 0;
    while (head < worklist.size()) {
        const int id = worklist[head++];
        queued[id] = false;
        auto& block = fn.blocks[id];
        int cur = entryState[id];
        int fcur = entryFState[id];
        for (auto& stmt : block.stmts) {
            if (stmt.kind == StmtKind::Assign) {
                int index = -1;
                if (argRegIndex(stmt.dst, index, arch)) cur = std::max(cur, index);
                int fidx = -1;
                if (arch.conv.fpArgRegIndex(stmt.dst, fidx))
                    fcur = std::max(fcur, fidx);
            } else if (stmt.kind == StmtKind::Call) {
                // argCount is monotone: a previous annotation may already
                // have materialized stmt.args and let DCE remove the
                // argument-setup assigns, so re-annotating must not shrink
                // the count (indirect calls have no callee arity to restore).
                stmt.argCount = std::max(stmt.argCount, cur + 1);
                stmt.fpArgCount = std::max(stmt.fpArgCount, fcur + 1);
                cur = 0;    // a0 now holds the return value
                // Unlike a0, fa0 is only meaningful when the callee returns
                // float/double — unknowable here. Reset to "no FP args"
                // rather than assuming fa0 is an argument: an integer-only
                // program must never sprout phantom FP call arguments.
                // Direct callees get their real FP arity back from
                // refineCallArgCounts.
                fcur = -1;
            } else if (stmt.kind == StmtKind::Syscall &&
                       syscallHasAbiEffects(stmt.syscallNum, arch)) {
                // Kernel syscalls produce a result in the ABI return reg
                // (a0/rax/x0), matching the Call case. -1 would under-
                // approximate the monotone arg-write state and could drop
                // argument materialization for a following call. FP regs
                // are preserved across these kernel boundaries, so fcur is
                // unchanged. Opaque pseudo-syscalls preserve `cur`.
                cur = 0;
            }
        }
        if (block.term.kind == TermKind::TailCall || block.term.kind == TermKind::CondJump ||
            block.term.kind == TermKind::Jump) {
            block.term.argCount = std::max(block.term.argCount, cur + 1);
            block.term.fpArgCount = std::max(block.term.fpArgCount, fcur + 1);
        }
        exitState[id] = cur;
        exitFState[id] = fcur;
        for (int succ : block.succ) {
            if (succ < 0 || static_cast<size_t>(succ) >= n) continue;
            const int joined = std::max(entryState[succ], exitState[id]);
            const int joinedF = std::max(entryFState[succ], exitFState[id]);
            if (joined != entryState[succ] || joinedF != entryFState[succ]) {
                entryState[succ] = joined;
                entryFState[succ] = joinedF;
                if (!queued[succ]) {
                    worklist.push_back(succ);
                    queued[succ] = true;
                }
            }
        }
    }
}


// ---------------------------------------------------------------------------
// Call-result liveness
// ---------------------------------------------------------------------------

void markCallResults(Function& fn, const ArchInfo& arch) {
    const size_t n = fn.blocks.size();
    if (n == 0) return;
    std::unordered_map<Addr, int> blockAt;
    for (const auto& block : fn.blocks) blockAt[block.start] = block.id;

    const auto addReads = [&arch](const ExprPtr& e, std::set<uint32_t>& set) {
        std::unordered_set<uint32_t> reads;
        collectReads(e, reads);
        for (uint32_t r : reads) {
            if (r != arch.conv.zeroReg) set.insert(r);
        }
    };
    const auto addArgReads = [&arch](int argCount, std::set<uint32_t>& set) {
        const int count = argCount >= 0
            ? std::min(argCount, static_cast<int>(arch.conv.intArgRegs.size()))
            : static_cast<int>(arch.conv.intArgRegs.size());
        for (int j = 0; j < count; ++j) set.insert(arch.conv.intArgRegAt(j));
    };
    // FP argument slots fa0..fa{fpArgCount-1} read implicitly, parallel to
    // the integer sequence. fpArgCount < 0 means "not annotated": unlike
    // argCount there is no args-vector fallback, so it contributes nothing.
    const auto addFpArgReads = [&arch](int fpArgCount, std::set<uint32_t>& set) {
        const int count = fpArgCount >= 0
            ? std::min(fpArgCount, static_cast<int>(arch.conv.fpArgRegs.size()))
            : 0;
        for (int j = 0; j < count; ++j)
            set.insert(arch.conv.fpArgRegAt(static_cast<uint32_t>(j)));
    };
    // Call arguments are explicit exprs (post-propagation): only slots the
    // args vector does not cover still read their ABI register implicitly.
    const auto addCallArgReads = [&](const Stmt& stmt, std::set<uint32_t>& set) {
        const int count = stmt.argCount >= 0 ? std::min(stmt.argCount, 8)
                                            : static_cast<int>(stmt.args.size());
        const size_t n = std::min<size_t>(static_cast<size_t>(std::max(count, 0)),
                                          stmt.args.size());
        for (size_t i = 0; i < n; ++i) {
            if (stmt.args[i]) addReads(stmt.args[i], set);
            else set.insert(arch.conv.intArgRegAt(static_cast<int>(i)));
        }
        for (int j = static_cast<int>(n); j < count; ++j)
            set.insert(arch.conv.intArgRegAt(j));
        addFpArgReads(stmt.fpArgCount, set);
    };
    // Folded tail-call argument exprs carry the real reads; an unfolded tail
    // call reads its ABI argument registers implicitly. FP arguments are
    // always implicit register reads — tailArgs holds integer exprs only.
    const auto addTailArgReads = [&](const Terminator& term, std::set<uint32_t>& set) {
        if (term.tailArgs.empty()) {
            addArgReads(term.argCount, set);
        } else {
            for (const auto& a : term.tailArgs) addReads(a, set);
        }
        addFpArgReads(term.fpArgCount, set);
    };
    const auto addClobberDefs = [&arch](std::set<uint32_t>& set) {
        for (uint32_t r = 1; r < arch.conv.intRegCount; ++r) {
            if (isCallerSaved(r, arch)) set.insert(r);
        }
        for (uint32_t r : arch.regs.fpIds()) {
            if (isCallerSaved(r, arch)) set.insert(r);
        }
    };
    const auto addSyscallReads = [&arch](const Stmt& stmt, std::set<uint32_t>& set) {
        std::unordered_set<uint32_t> regs;
        collectSyscallReads(stmt.syscallNum, regs, arch,
                            stmt.syscallArgCount);
        set.insert(regs.begin(), regs.end());
    };
    const auto addSyscallDefs = [&arch](uint32_t num, std::set<uint32_t>& set) {
        std::unordered_set<uint32_t> regs;
        collectSyscallDefs(num, regs, arch);
        set.insert(regs.begin(), regs.end());
    };

    // Per-block use/def, plus the terminator-only reads: the reverse walk
    // below starts from liveOut + terminator reads, not the whole use set
    // (a later statement's read must not leak past an intervening write).
    std::vector<std::set<uint32_t>> use(n), def(n), termUse(n);
    for (size_t i = 0; i < n; ++i) {
        const auto& block = fn.blocks[i];
        for (const auto& stmt : block.stmts) {
            switch (stmt.kind) {
                case StmtKind::Assign:
                    addReads(stmt.value, use[i]);
                    if (stmt.dst != arch.conv.zeroReg) def[i].insert(stmt.dst);
                    break;
                case StmtKind::Store:
                    addReads(stmt.addr, use[i]);
                    addReads(stmt.value, use[i]);
                    addReads(stmt.mask, use[i]);
                    break;
                case StmtKind::Call:
                    addReads(stmt.callee, use[i]);
                    addReads(stmt.cond, use[i]);
                    addCallArgReads(stmt, use[i]);
                    addClobberDefs(def[i]);
                    break;
                case StmtKind::Syscall:
                    // Kernel syscalls read their exact nr/argument set and
                    // clobber their exact result/trap registers — mirror
                    // collectStmtReadsAll/Defs. Opaque pseudo-syscalls touch
                    // no architectural registers beyond explicit lifter stmts.
                    if (syscallHasAbiEffects(stmt.syscallNum, arch)) {
                        addSyscallReads(stmt, use[i]);
                        addSyscallDefs(stmt.syscallNum, def[i]);
                    }
                    break;
            }
        }
        addReads(block.term.cond, termUse[i]);
        addReads(block.term.targetExpr, termUse[i]);
        addReads(block.term.switchIndex, termUse[i]);
        addReads(block.term.retVal, termUse[i]);
        if (block.term.kind == TermKind::Return && !block.term.trap) {
            if (!block.term.retVal) {
                termUse[i].insert(arch.conv.retReg);
                // FP-returning functions read fa0 at a bare return; keep
                // it live so fpResultUsed is computed for FP call results.
                termUse[i].insert(arch.conv.fpRetReg);
            }
        } else if (block.term.kind == TermKind::TailCall) {
            addTailArgReads(block.term, termUse[i]);
        } else if (block.term.kind == TermKind::CondJump) {
            // A branch leaving the function is emitted as a conditional tail
            // call, so its argument registers are read here.
            if (!blockAt.count(block.term.target) || !blockAt.count(block.term.fallthrough)) {
                addArgReads(block.term.argCount, termUse[i]);
                addFpArgReads(block.term.fpArgCount, termUse[i]);
            }
        } else if (block.term.kind == TermKind::Fall && !blockAt.count(block.end)) {
            // Falling off the end of the function is emitted as `return a0;`
            // (or `return fa0;` for FP returns).
            termUse[i].insert(arch.conv.retReg);
            termUse[i].insert(arch.conv.fpRetReg);
        }
        use[i].insert(termUse[i].begin(), termUse[i].end());
    }

    // Backward liveness fixpoint: liveIn = use ∪ (liveOut − def).
    std::vector<std::set<uint32_t>> liveIn(n), liveOut(n);
    bool changed = true;
    while (changed) {
        changed = false;
        for (size_t i = n; i-- > 0;) {
            liveOut[i].clear();
            for (int succ : fn.blocks[i].succ) {
                if (succ >= 0 && static_cast<size_t>(succ) < n) {
                    liveOut[i].insert(liveIn[succ].begin(), liveIn[succ].end());
                }
            }
            std::set<uint32_t> newIn = use[i];
            for (uint32_t r : liveOut[i]) {
                if (!def[i].count(r)) newIn.insert(r);
            }
            if (newIn != liveIn[i]) {
                liveIn[i] = std::move(newIn);
                changed = true;
            }
        }
    }

    for (size_t i = 0; i < n; ++i) {
        std::set<uint32_t> live = liveOut[i];
        live.insert(termUse[i].begin(), termUse[i].end());
        for (size_t s = fn.blocks[i].stmts.size(); s-- > 0;) {
            auto& stmt = fn.blocks[i].stmts[s];
            switch (stmt.kind) {
                case StmtKind::Call:
                    stmt.resultUsed = live.count(arch.conv.retReg) != 0;
                    stmt.fpResultUsed = live.count(arch.conv.fpRetReg) != 0;
                    for (uint32_t r = 1; r < arch.conv.intRegCount; ++r) {
                        if (isCallerSaved(r, arch)) live.erase(r);
                    }
                    for (uint32_t r : arch.regs.fpIds()) {
                        if (isCallerSaved(r, arch)) live.erase(r);
                    }
                    addReads(stmt.callee, live);
                    addReads(stmt.cond, live);
                    addCallArgReads(stmt, live);
                    break;
                case StmtKind::Assign:
                    live.erase(stmt.dst);
                    addReads(stmt.value, live);
                    break;
                case StmtKind::Store:
                    addReads(stmt.addr, live);
                    addReads(stmt.value, live);
                    addReads(stmt.mask, live);
                    break;
                case StmtKind::Syscall:
                    if (syscallHasAbiEffects(stmt.syscallNum, arch)) {
                        std::unordered_set<uint32_t> sysDefs, sysReads;
                        collectSyscallDefs(stmt.syscallNum, sysDefs, arch);
                        collectSyscallReads(stmt.syscallNum, sysReads, arch,
                                            stmt.syscallArgCount);
                        for (uint32_t r : sysDefs) live.erase(r);
                        // Defs kill, reads revive.
                        for (uint32_t r : sysReads) live.insert(r);
                    }
                    break;
            }
        }
    }
}


// Guarded-else elimination: `if (c) { <region reaching J> } else { return K; }`
// where J is a bare `return E` block postdominating the then-side. When E
// evaluated under the guard's outgoing register environment equals K, the
// else edge is retargeted to J — the else block's `return K` and J's
// `return E` are the same value on that path, so the redundant arm folds
// away and the structurer emits the shared tail once. This is what turns
// `if (c) { do {...} while (c); return t0; } else { return 0; }` into a
// plain `while (c) {...} return t0;` once the emitter absorbs the guard.
//
// Safety: the else block must be statement-free (its only effect was the
// return), J must postdominate the then-side (every then path reaches it),
// and the equivalence is checked by substituting the guard's must-env
// register definitions into BOTH return expressions — identical substituted
// exprs evaluate identically at the same program point, loads included.
// Redirects are applied one at a time with fresh analyses since each edge
// change can shrink successor environments.
void foldGuardedElseReturn(Function& fn, const ArchInfo& arch) {
    const int n = static_cast<int>(fn.blocks.size());
    if (n < 3) return;
    std::unordered_map<Addr, int> idAt;
    for (const auto& b : fn.blocks) idAt[b.start] = b.id;
    const auto bid = [&](Addr addr) -> int {
        const auto it = idAt.find(addr);
        return it == idAt.end() ? -1 : it->second;
    };
    const auto retExprOf = [&arch](const BasicBlock& b) -> ExprPtr {
        return b.term.retVal ? b.term.retVal : Expr::makeReg(arch.conv.retReg);
    };

    for (int round = 0; round < 8; ++round) {
        std::vector<std::vector<int>> succ(n), pred(n);
        for (const auto& b : fn.blocks) {
            for (int s : b.succ) {
                if (s >= 0 && s < n) {
                    succ[b.id].push_back(s);
                    pred[s].push_back(b.id);
                }
            }
        }

        // Forward must-env: reg -> closed defining expr (pure, no register
        // reads — e.g. constants). Entries only survive when every
        // predecessor agrees (sameExpr), so a present entry proves the
        // register holds that exact value on every path. Reg-bearing or
        // impure defs are dropped: their Reg reads would denote the def
        // point's values, which a query-time env cannot reconstruct.
        using EnvMap = std::unordered_map<uint32_t, ExprPtr>;
        const auto envEq = [](const EnvMap& a, const EnvMap& b) {
            if (a.size() != b.size()) return false;
            for (const auto& [r, e] : a) {
                const auto it = b.find(r);
                if (it == b.end() || !sameExpr(e, it->second)) return false;
            }
            return true;
        };
        const auto closedExpr = [](const ExprPtr& e) {
            if (!e || !isPure(e)) return false;
            std::unordered_set<uint32_t> reads;
            collectReads(e, reads);
            return reads.empty();
        };
        std::vector<EnvMap> envIn(n), envOut(n);
        const int entry = fn.entry >= 0 && fn.entry < n ? fn.entry : 0;
        const auto rpoFwd = geRpo(succ, entry, n - 1, arch);
        bool envStable = false;
        for (int iter = 0; iter < 4 * n + 8 && !envStable; ++iter) {
            envStable = true;
            for (int b : rpoFwd) {
                if (b < 0 || b >= n) continue;
                std::unordered_map<uint32_t, ExprPtr> in;
                if (b == entry) {
                    // params/unknowns stay absent
                } else {
                    bool first = true;
                    for (int p : pred[b]) {
                        const auto& out = envOut[p];
                        if (first) {
                            in = out;
                            first = false;
                            continue;
                        }
                        for (auto it = in.begin(); it != in.end();) {
                            const auto jt = out.find(it->first);
                            if (jt == out.end() || !sameExpr(it->second, jt->second)) {
                                it = in.erase(it);
                            } else {
                                ++it;
                            }
                        }
                    }
                }
                auto out = in;
                for (const Stmt& s : fn.blocks[b].stmts) {
                    if (s.kind == StmtKind::Call || s.kind == StmtKind::Syscall) {
                        for (uint32_t r : arch.regs.intIds())
                            if (isCallerSaved(r, arch)) out.erase(r);
                        for (uint32_t r : arch.regs.fpIds())
                            if (isCallerSaved(r, arch)) out.erase(r);
                    }
                    if (s.kind == StmtKind::Assign && s.value) {
                        // Substitute known closed values, then keep the def
                        // only if the result is itself closed — env entries
                        // must denote values valid at every use point.
                        ExprPtr sub = substRegEnv(s.value, out, arch);
                        if (withinInlineExprBudget(sub) && closedExpr(sub))
                            out[s.dst] = std::move(sub);
                        else out.erase(s.dst);
                    } else if (s.kind != StmtKind::Assign) {
                        // Store/Call/Syscall don't write registers; closed
                        // pure values are unaffected by memory or clobbers
                        // beyond the caller-saved erase above.
                    }
                }
                if (!envEq(envIn[b], in) || !envEq(envOut[b], out))
                    envStable = false;
                envIn[b] = std::move(in);
                envOut[b] = std::move(out);
            }
        }
        if (!envStable) return;  // envs did not converge; stay conservative

        // Postdominators with a virtual exit (n), mirroring the Structurer.
        const int vexit = n;
        std::vector<std::vector<int>> fsucc(n + 1), radj(n + 1), rpredsPost(n + 1);
        for (int b = 0; b < n; ++b) {
            const BasicBlock& bb = fn.blocks[b];
            bool exitsFunction = succ[b].empty();
            if (bb.term.kind == TermKind::CondJump &&
                (bid(bb.term.target) < 0 || bid(bb.term.fallthrough) < 0)) {
                exitsFunction = true;
            }
            if (bb.term.kind == TermKind::Fall && idAt.count(bb.end) == 0) {
                exitsFunction = true;
            }
            fsucc[b] = succ[b];
            if (exitsFunction) fsucc[b].push_back(vexit);
        }
        for (int b = 0; b <= n; ++b) {
            for (int s : fsucc[b]) {
                if (s >= 0 && s <= n) {
                    radj[s].push_back(b);
                    rpredsPost[b].push_back(s);
                }
            }
        }
        const auto rpoPost = geRpo(radj, vexit, n, arch);
        const auto ipdom = geDom(rpredsPost, vexit, rpoPost, arch);

        bool applied = false;
        for (int gi = 0; gi < n && !applied; ++gi) {
            BasicBlock& g = fn.blocks[gi];
            if (g.term.kind != TermKind::CondJump) continue;
            const int T = bid(g.term.target);
            const int F = bid(g.term.fallthrough);
            if (T < 0 || F < 0 || T == F) continue;
            const BasicBlock& fb = fn.blocks[F];
            if (!fb.stmts.empty() || fb.term.kind != TermKind::Return ||
                fb.term.trap)
                continue;
            const int J = ipdom[T];
            if (J < 0 || J >= n || J == F || J == T) continue;
            const BasicBlock& jb = fn.blocks[J];
            // J must be statement-free: redirecting the else edge to J
            // makes its statements execute on a path that previously
            // returned immediately, and its return value must be evaluated
            // purely from the guard's exit env (no local redefinitions).
            if (jb.term.kind != TermKind::Return || jb.term.trap ||
                !jb.stmts.empty())
                continue;
            const ExprPtr eJ = substRegEnv(retExprOf(jb), envOut[gi], arch);
            const ExprPtr eF = substRegEnv(retExprOf(fb), envOut[gi], arch);
            if (!eJ || !eF || !sameExpr(eJ, eF)) continue;
            // Redirect the false edge F -> J and mirror it in succ.
            g.term.fallthrough = jb.start;
            for (auto& s : g.succ) {
                if (s == F) s = J;
            }
            applied = true;
        }
        if (!applied) break;
    }
}

}  // namespace dc
