#include "passes_internal.hpp"
#include "dc/ir_path_emu.hpp"

namespace dc {
using namespace detail;


void resolveIndirectCallTargets(Function& fn, const ProgramView& elf,
                                IndirectCallTargets* multiTargets, const ArchInfo& arch) {
    const int n = static_cast<int>(fn.blocks.size());
    if (n == 0) return;
    // Cheap gate: with no non-immediate callee there is nothing to rewrite
    // or record, so the dataflow/env work is pure cost. This is what makes
    // the post-simplify rerun (pipelines resolve once on raw IR and again
    // after simplifyFunction propagates x64 flag definitions into guard
    // conditions) nearly free for functions without indirect calls.
    bool anyIndirect = false;
    for (const auto& b : fn.blocks) {
        for (const auto& s : b.stmts) {
            if (s.kind == StmtKind::Call && s.callee &&
                s.callee->kind != Expr::Kind::Imm) {
                anyIndirect = true;
                break;
            }
        }
        if (anyIndirect) break;
    }
    if (!anyIndirect) return;
    std::vector<std::vector<int>> pred(n);
    for (const auto& b : fn.blocks)
        for (int s : b.succ)
            if (s >= 0 && s < n) pred[s].push_back(b.id);

    // Forward transfer for the value-set environment: an Assign keeps its
    // destination's value set when the value expression evaluates under the
    // current env — or when it is a provably bounded jump-table load, in
    // which case the enumerated slot targets form the value set; anything
    // else erases the register. Calls/syscalls kill the clobbered set
    // (same model as liveness). `defs` records each register's last
    // same-block defining expression so table loads and indices split
    // across assigns still resolve; it is rebuilt per block scan and dies
    // with it, so only defs that strictly precede the current statement
    // are ever visible.
    const auto applyStmt = [&](const Stmt& s, CallTargetEnv& env,
                               std::unordered_map<uint32_t, ExprPtr>& defs) {
        switch (s.kind) {
            case StmtKind::Assign:
                if (s.dst == arch.conv.zeroReg) {
                    env[arch.conv.zeroReg] = CallTargetSet{0};
                } else {
                    CallTargetSet vals;
                    if (evalCallTargetSet(s.value, env, vals, arch) && !vals.empty()) {
                        env[s.dst] = std::move(vals);
                    } else {
                        CallTargetSet tvals;
                        if (evalTableCallTargets(s.value, env, defs, elf, tvals, arch))
                            env[s.dst] = std::move(tvals);
                        else
                            env.erase(s.dst);
                    }
                    defs[s.dst] = s.value;
                }
                return;
            case StmtKind::Call:
                for (uint32_t r : arch.regs.intIds())
                    if (isCallerSaved(r, arch)) {
                        env.erase(r);
                        defs.erase(r);
                    }
                return;
            case StmtKind::Syscall: {
                std::unordered_set<uint32_t> sysDefs;
                collectSyscallDefs(s.syscallNum, sysDefs, arch);
                for (uint32_t r : sysDefs) {
                    env.erase(r);
                    defs.erase(r);
                }
                return;
            }
            case StmtKind::Store:
                return;
        }
    };

    const int entryIdx = (fn.entry >= 0 && fn.entry < n) ? fn.entry : 0;
    std::vector<std::optional<CallTargetEnv>> in(n), out(n);
    in[entryIdx] = CallTargetEnv{{arch.conv.zeroReg, CallTargetSet{0}}};
    std::vector<char> queued(n, 1);
    std::vector<int> wl;
    wl.reserve(n);
    for (int i = 0; i < n; ++i) wl.push_back(i);
    for (size_t head = 0; head < wl.size(); ++head) {
        const int b = wl[head];
        queued[b] = 0;
        // Meet: a register's value set is the union over every computed
        // predecessor — absent on any path means unconstrained there, so
        // the union is unconstrained (nullopt = not yet known, i.e.
        // optimistic top — unreachable predecessors never constrain).
        std::optional<CallTargetEnv> bin;
        if (b == entryIdx) {
            bin = CallTargetEnv{{arch.conv.zeroReg, CallTargetSet{0}}};
        } else {
            for (int p : pred[b]) {
                if (!out[p]) continue;
                if (!bin) {
                    bin = *out[p];
                    continue;
                }
                for (auto it = bin->begin(); it != bin->end();) {
                    const auto jt = out[p]->find(it->first);
                    if (jt == out[p]->end() ||
                        !mergeCallTargetSets(it->second, jt->second))
                        it = bin->erase(it);
                    else
                        ++it;
                }
            }
        }
        in[b] = bin;
        std::optional<CallTargetEnv> res;
        if (bin) {
            CallTargetEnv env = *bin;
            std::unordered_map<uint32_t, ExprPtr> defs;
            for (const auto& s : fn.blocks[b].stmts) applyStmt(s, env, defs);
            env[arch.conv.zeroReg] = CallTargetSet{0};
            res = std::move(env);
        }
        if (res != out[b]) {
            out[b] = std::move(res);
            for (int s : fn.blocks[b].succ) {
                if (s >= 0 && s < n && !queued[s]) {
                    queued[s] = 1;
                    wl.push_back(s);
                }
            }
        }
    }

    // IR path emulation (ir_path_emu.cpp): recovers indirect-call targets
    // the value-set env cannot prove — guard-range-bounded table indices,
    // two-level tables, and non-env index proofs — by slicing dominating
    // CondJump guards and reading the table through the ProgramView. The
    // engine is read-only and all-or-nothing per site (every slot must
    // read and every target must be executable), so its results are
    // strictly additive: they can only turn an unresolved indirect call
    // into a proven singleton Imm or a verified multi-target set.
    // `emuSites` must outlive the rewrite loop: emuByStmt keys Stmt
    // pointers into it.
    IrPathSites emuSites;
    {
        bool needEmu = false;
        for (const auto& b : fn.blocks) {
            for (const auto& s : b.stmts) {
                if (s.kind == StmtKind::Call && s.callee &&
                    s.callee->kind != Expr::Kind::Imm) {
                    needEmu = true;
                    break;
                }
            }
            if (needEmu) break;
        }
        if (needEmu) emuSites = resolveIndirectTargets(fn, elf, arch);
    }
    std::unordered_map<const Stmt*, const IrPathSite*> emuByStmt;
    for (const auto& site : emuSites)
        if (site.kind == IrPathSite::Kind::Call && site.call)
            emuByStmt[site.call] = &site;

    // Rewrite pass: replay each block's value-set env and fold provably
    // constant callees. The executable-address gate keeps data constants
    // (which a jalr could never legitimately target) out of the direct-call
    // form; multi-target sets are recorded only when EVERY candidate is
    // executable, so the map never claims a data address as a call target.
    for (auto& b : fn.blocks) {
        CallTargetEnv env{{arch.conv.zeroReg, CallTargetSet{0}}};
        if (b.id >= 0 && b.id < n && in[b.id]) env = *in[b.id];
        env[arch.conv.zeroReg] = CallTargetSet{0};
        std::unordered_map<uint32_t, ExprPtr> defs;
        for (auto& s : b.stmts) {
            if (s.kind == StmtKind::Call && s.callee &&
                s.callee->kind != Expr::Kind::Imm) {
                // Prefer the value-set env (Reg callees only); fall back
                // to the path emulator's proven site targets.
                CallTargetSet vals;
                bool have = false;
                if (s.callee->kind == Expr::Kind::Reg) {
                    const auto ci = env.find(s.callee->reg);
                    if (ci != env.end() && !ci->second.empty()) {
                        vals = ci->second;
                        have = true;
                    }
                }
                if (!have) {
                    const auto ei = emuByStmt.find(&s);
                    if (ei != emuByStmt.end() && !ei->second->targets.empty()) {
                        // Engine targets are already all-executable.
                        vals = ei->second->targets;
                        have = true;
                    }
                }
                if (have) {
                    if (vals.size() == 1 && elf.isExecutableAddress(vals[0])) {
                        s.callee = Expr::makeImm(static_cast<int32_t>(vals[0]));
                    } else if (vals.size() > 1 && multiTargets) {
                        const bool allExec =
                            std::all_of(vals.begin(), vals.end(),
                                        [&](Addr t) {
                                            return elf.isExecutableAddress(t);
                                        });
                        if (allExec) (*multiTargets)[&s] = vals;
                    }
                }
            }
            applyStmt(s, env, defs);
            env[arch.conv.zeroReg] = CallTargetSet{0};
        }
    }
}


// Program-level constant folding: a `call f(consts, arch)` whose result register
// a0 is only read later in the same block becomes those reads spelled with
// the computed constant when f is a pure single-block leaf present in `fns`.
// Runs after every function has been built/simplified, before emission; only
// callees in the selected set qualify (single-function --func runs keep the
// call). Iterates to a fixpoint so folded callers can feed further folds,
// then re-simplifies each touched function so `5 + 2` collapses to `7`.
void foldConstCalls(std::vector<Function>& fns, const ArchInfo& arch) {
    // Statement-level inlining runs first: it is the last program-level
    // IR transform main.cpp invokes before emission, and it is already
    // skipped for --with-callees exports (which must keep the recovered
    // call graph visible). Running before the const-fold rounds lets the
    // spliced statements take part in the usual fixpoint simplification.
    inlineTrivialCallees(fns, arch);
    std::unordered_map<Addr, const Function*> byAddr;
    for (const auto& f : fns) byAddr[f.address] = &f;
    for (int round = 0; round < 8; ++round) {
        bool changed = false;
        for (auto& fn : fns) {
            bool fnChanged = false;
            // Lazily computed per function: block-start set for the
            // leaving-function CondJump check, and live-out sets proving
            // no successor block reads the call's a0 result.
            std::unordered_map<Addr, int> blockAt;
            std::vector<std::set<uint32_t>> liveOut;
            bool auxDone = false;
            for (size_t bi = 0; bi < fn.blocks.size(); ++bi) {
                auto& block = fn.blocks[bi];
                // Right-to-left so erasing a call never disturbs pending
                // lower indices; chains like `f(1, arch); g(a0)` resolve over
                // fixpoint rounds as args turn constant.
                for (int i = static_cast<int>(block.stmts.size()) - 1; i >= 0; --i) {
                    const Stmt& call = block.stmts[i];
                    if (call.kind != StmtKind::Call || !call.callee ||
                        call.callee->kind != Expr::Kind::Imm) {
                        continue;
                    }
                    if (!auxDone) {
                        for (const auto& b : fn.blocks) blockAt[b.start] = b.id;
                        liveOut = liveOutSets(fn, arch);
                        auxDone = true;
                    }
                    const auto calleeIt =
                        byAddr.find(static_cast<Addr>(call.callee->imm));
                    if (calleeIt == byAddr.end()) continue;
                    if (!call.resultUsed) {
                        // Dead pure-call elimination: the result is unused,
                        // so the call survives only for side effects. A
                        // single-block pure leaf has none; every register
                        // it may write (a0 always — `return` lands in a0)
                        // must be unobservable after the call.
                        ExprPtr dummy;
                        std::set<uint32_t> dsts;
                        dsts.insert(arch.conv.retReg);
                        if (!evalLeafExpr(*calleeIt->second, call.args, dummy, dsts)) {
                            continue;
                        }
                        // An FP-valued leaf result lands in fa0, not a0 —
                        // dsts only tracks explicit callee assigns plus a0,
                        // so the implicit fa0 write would go unobserved and
                        // a post-call fa0 read would keep the pre-call value.
                        // Keep the call instead.
                        if (exprFpResult(dummy)) continue;
                        // Implicit argument reads: countTermRegReads covers
                        // marked tail calls (argCount >= 0), but a CondJump
                        // leaving the function with unknown arity still
                        // consumes a0..a7 without exprs it can see.
                        bool implicitArgs = false;
                        if (block.term.kind == TermKind::TailCall &&
                            block.term.tailArgs.empty()) {
                            implicitArgs = block.term.argCount != 0;
                        }
                        if (block.term.kind == TermKind::CondJump &&
                            (!blockAt.count(block.term.target) ||
                             !blockAt.count(block.term.fallthrough))) {
                            implicitArgs = true;
                        }
                        bool dstsOk = true;
                        for (uint32_t r : dsts) {
                            if (liveOut[bi].count(r) ||
                                (implicitArgs && r >= arch.conv.retReg && r < arch.conv.retReg + 8) ||
                                countTermRegReads(block.term, r, arch) > 0) {
                                dstsOk = false;
                                break;
                            }
                            for (size_t j = static_cast<size_t>(i) + 1;
                                 j < block.stmts.size() && dstsOk; ++j) {
                                if (countStmtRegReads(block.stmts[j], r, arch) > 0 ||
                                    stmtImplicitRegRead(block.stmts[j], r, arch)) {
                                    dstsOk = false;
                                }
                            }
                            if (!dstsOk) break;
                        }
                        if (!dstsOk) continue;
                        // Erasing the call also erases its argument
                        // expressions — an impure arg (a Load) would lose
                        // its memory read. Require pure args, matching the
                        // symbolic fold path below.
                        bool pureArgs = true;
                        for (const auto& a : call.args)
                            if (a && !isPure(a)) { pureArgs = false; break; }
                        if (!pureArgs) continue;
                        block.stmts.erase(block.stmts.begin() + i);
                        fnChanged = changed = true;
                        continue;
                    }
                    // Every post-call statement must leave a0's value
                    // intact: no redefinition, and no call/syscall clobber.
                    std::vector<int> readStmts;
                    bool blocked = false;
                    for (size_t j = static_cast<size_t>(i) + 1;
                         j < block.stmts.size() && !blocked; ++j) {
                        const Stmt& s = block.stmts[j];
                        if ((s.kind == StmtKind::Assign && s.dst == arch.conv.retReg) ||
                            s.kind == StmtKind::Call || s.kind == StmtKind::Syscall) {
                            blocked = true;
                        } else if (countStmtRegReads(s, arch.conv.retReg, arch) > 0) {
                            readStmts.push_back(static_cast<int>(j));
                        }
                    }
                    if (blocked) continue;
                    // The terminator may read a0 explicitly (cond, retVal,
                    // switchIndex, tailArgs, targetExpr) or implicitly: a
                    // plain `return` reads a0, a tail call with ABI-register
                    // args reads a0..a7, and a CondJump leaving the function
                    // is emitted as a tail call reading them too.
                    const bool implicitRet =
                        block.term.kind == TermKind::Return && !block.term.retVal &&
                        !block.term.trap;
                    const int termReads = countTermRegReads(block.term, arch.conv.retReg, arch);
                    bool implicitArgs = false;
                    if (block.term.kind == TermKind::TailCall && block.term.tailArgs.empty()) {
                        implicitArgs = block.term.argCount != 0;
                    }
                    if (block.term.kind == TermKind::CondJump &&
                        (!blockAt.count(block.term.target) ||
                         !blockAt.count(block.term.fallthrough))) {
                        implicitArgs = true;
                    }
                    if (implicitArgs || liveOut[bi].count(arch.conv.retReg)) continue;
                    if (readStmts.empty() && termReads == 0 && !implicitRet) continue;
                    // a0-centric evaluators cannot model an FP-returning
                    // callee: its result lives in fa0 while a0 holds
                    // unrelated scratch, so folding would erase the call
                    // and misattribute the value (same class as #241).
                    if (analyzeSignature(*calleeIt->second, arch).fpReturn) continue;
                    ExprPtr folded;
                    uint32_t v;
                    std::set<uint32_t> leafDsts;
                    // Symbolic inlining embeds the argument expressions at
                    // the result's read sites; an impure arg (a load) would
                    // move its memory read past any intervening store, so
                    // only pure arguments may fold.
                    bool pureArgs = true;
                    for (const auto& a : call.args)
                        if (a && !isPure(a)) { pureArgs = false; break; }
                    if (evalLeafCall(*calleeIt->second, call.args, v)) {
                        folded = Expr::makeImm(static_cast<int32_t>(v));
                        // evalLeafCall reports no destinations; collect the
                        // callee's architectural-register writes so the
                        // observability scan below also covers scratch and
                        // FP-register side effects it may leave behind.
                        for (const auto& cb : calleeIt->second->blocks)
                            for (const auto& s : cb.stmts)
                                if (s.kind == StmtKind::Assign &&
                                    (arch.regs.find(s.dst) != nullptr))
                                    leafDsts.insert(s.dst);
                    } else {
                        if (!pureArgs ||
                            (!evalLeafExpr(*calleeIt->second, call.args, folded,
                                           leafDsts) &&
                             !evalLeafExprMB(*calleeIt->second, call.args, folded,
                                             leafDsts))) {
                            continue;
                        }
                    }
                    // Every non-a0 callee destination must be
                    // unobservable after the call: no post-call reads,
                    // not live-out, and not an implicit tail-call
                    // argument register. Scratch writes then drop.
                    bool dstsOk = true;
                    for (uint32_t r : leafDsts) {
                        if (r == arch.conv.retReg) continue;
                        if (liveOut[bi].count(r) ||
                            (implicitArgs && r >= arch.conv.retReg && r < arch.conv.retReg + 8)) {
                            dstsOk = false;
                            break;
                        }
                        for (size_t j = static_cast<size_t>(i) + 1;
                             j < block.stmts.size() && dstsOk; ++j) {
                            if (countStmtRegReads(block.stmts[j], r, arch) > 0 ||
                                stmtImplicitRegRead(block.stmts[j], r, arch)) {
                                dstsOk = false;
                            }
                        }
                        if (dstsOk && countTermRegReads(block.term, r, arch) > 0) {
                            dstsOk = false;
                        }
                        if (!dstsOk) break;
                    }
                    if (!dstsOk) continue;
                    // An FP-valued inlined result belongs to fa0, not the
                    // a0 reads this path rewrites — substituting it (or
                    // erasing the call whose fa0 result stays live) would
                    // miscompile FP calls. Keep the call.
                    if (exprFpResult(folded)) continue;
                    // `folded` is evaluated at each a0 use site, but its
                    // register reads observed their call-site values: an
                    // intervening redefinition of any read register would
                    // change the result (symbolic inlining embeds caller
                    // argument expressions, which may read live registers).
                    std::unordered_set<uint32_t> foldedReads;
                    collectReads(folded, foldedReads);
                    if (!foldedReads.empty()) {
                        bool redef = false;
                        // The call is erased, so every register keeps its
                        // call-time value at the substitution sites — reads
                        // of a0 (the argument/result register) inside `folded`
                        // always denote the caller's a0 and stay correct.
                        // Callee scratch destinations are different: an
                        // unresolved Reg(t0) in `folded` would read the
                        // caller's t0, not the value the callee computed.
                        for (uint32_t r : foldedReads) {
                            if (r != arch.conv.retReg && leafDsts.count(r)) {
                                redef = true;
                                break;
                            }
                        }
                        for (size_t j = static_cast<size_t>(i) + 1;
                             j < block.stmts.size() && !redef; ++j) {
                            const Stmt& s = block.stmts[j];
                            if (s.kind == StmtKind::Assign &&
                                foldedReads.count(s.dst)) {
                                redef = true;
                            }
                        }
                        if (redef) continue;
                    }
                    // Folding is optional, so do not let insertion of the
                    // callee expression amplify a host use site beyond the
                    // composition budget. Check clones first: the rewrite is
                    // all-or-nothing because a partial a0 substitution would
                    // erase the call while leaving some reads unstitchable.
                    bool depthOk = true;
                    for (int j : readStmts) {
                        Stmt candidate = block.stmts[j];
                        replaceStmtRegRead(candidate, arch.conv.retReg, folded, arch);
                        if (!stmtWithinInlineExprBudget(candidate)) {
                            depthOk = false;
                            break;
                        }
                    }
                    if (depthOk && !implicitRet && termReads > 0) {
                        Terminator candidate = block.term;
                        replaceTermRegRead(candidate, arch.conv.retReg, folded, arch);
                        if (!termWithinInlineExprBudget(candidate))
                            depthOk = false;
                    }
                    if (!depthOk) continue;

                    for (int j : readStmts) replaceStmtRegRead(block.stmts[j], arch.conv.retReg, folded, arch);
                    if (implicitRet) {
                        block.term.retVal = folded;
                    } else if (termReads > 0) {
                        replaceTermRegRead(block.term, arch.conv.retReg, folded, arch);
                    }
                    block.stmts.erase(block.stmts.begin() + i);
                    fnChanged = changed = true;
                }
                // Tail calls: `a0 = x; ...; tailcall f` is `return f(x, arch)`.
                // When every argument register holds a constant (tailArgs
                // already folded, or trailing assigns that evaluate), the
                // whole terminator becomes `return <value>`; the dead arg
                // setup is removed by the re-simplification below.
                if (block.term.kind == TermKind::TailCall) {
                    const auto it = byAddr.find(block.term.target);
                    if (it != byAddr.end()) {
                        // The a0-centric evaluators cannot model an
                        // FP-returning callee (result in fa0, a0 is
                        // unrelated scratch) — keep the tail call.
                        const bool calleeFp =
                            analyzeSignature(*it->second, arch).fpReturn;
                        std::vector<ExprPtr> args;
                        if (!block.term.tailArgs.empty()) {
                            args = block.term.tailArgs;
                        } else if (block.term.argCount > 0 && block.term.argCount <= 8) {
                            // Evaluate the block's assigns into a register
                            // environment; argument registers must all come
                            // out constant. Loads and unknown reads simply
                            // leave their register unknown.
                            std::unordered_map<uint32_t, uint32_t> env;
                            for (const Stmt& s : block.stmts) {
                                if (s.kind == StmtKind::Call || s.kind == StmtKind::Syscall) {
                                    for (uint32_t r : arch.regs.intIds())
                                        if (isCallerSaved(r, arch)) env.erase(r);
                                    continue;
                                }
                                if (s.kind != StmtKind::Assign || !s.value) continue;
                                uint32_t v;
                                if (evalConst(s.value, env, v, arch)) env[s.dst] = v;
                                else env.erase(s.dst);
                            }
                            for (int k = 0; k < block.term.argCount; ++k) {
                                const auto ait = env.find(arch.conv.intArgRegAt(k));
                                if (ait == env.end()) { args.clear(); break; }
                                args.push_back(Expr::makeImm(static_cast<int32_t>(ait->second)));
                            }
                        }
                        uint32_t v;
                        if (!args.empty() && !calleeFp &&
                            evalLeafCall(*it->second, args, v)) {
                            block.term.kind = TermKind::Return;
                            block.term.retVal = Expr::makeImm(static_cast<int32_t>(v));
                            block.term.tailArgs.clear();
                            fnChanged = changed = true;
                            continue;
                        }
                        // Symbolic tail-call inlining: evaluate argument
                        // registers to expressions through the block's
                        // assign environment, then inline a pure leaf.
                        // A tail call has no continuation, so callee
                        // scratch destinations need no observability check.
                        std::vector<ExprPtr> eargs;
                        if (!block.term.tailArgs.empty()) {
                            eargs = block.term.tailArgs;
                        } else if (block.term.argCount > 0 &&
                                   block.term.argCount <= 8) {
                            const auto env = exprEnvFromStmts(block.stmts, arch);
                            for (int k = 0; k < block.term.argCount; ++k) {
                                const uint32_t r = arch.conv.intArgRegAt(k);
                                const auto ait = env.find(r);
                                eargs.push_back(ait == env.end()
                                                    ? Expr::makeReg(r)
                                                    : ait->second);
                                if (!eargs.back()) { eargs.clear(); break; }
                            }
                        }
                        ExprPtr folded;
                        std::set<uint32_t> leafDsts;
                        if (!eargs.empty() && !calleeFp &&
                            evalLeafExpr(*it->second, eargs, folded, leafDsts) &&
                            !exprFpResult(folded)) {
                            block.term.kind = TermKind::Return;
                            block.term.retVal = folded;
                            block.term.tailArgs.clear();
                            fnChanged = changed = true;
                        }
                    }
                }
            }
            if (fnChanged) simplifyFunction(fn, arch);
        }
        if (!changed) break;
    }
}


void inlineTrivialCallees(std::vector<Function>& fns, const ArchInfo& arch) {
    if (fns.size() < 2) return;
    std::unordered_map<Addr, size_t> fnIndex;
    for (size_t i = 0; i < fns.size(); ++i) fnIndex[fns[i].address] = i;

    // Count every call site per target address across the whole program:
    // Call statements, tail calls, and conditional tail calls (a CondJump
    // whose target leaves the function) all consume the callee.
    std::unordered_map<Addr, int> sites;
    for (const auto& fn : fns) {
        std::unordered_set<Addr> starts;
        for (const auto& b : fn.blocks) starts.insert(b.start);
        for (const auto& b : fn.blocks) {
            for (const auto& s : b.stmts) {
                if (s.kind == StmtKind::Call && s.callee &&
                    s.callee->kind == Expr::Kind::Imm) {
                    ++sites[static_cast<Addr>(s.callee->imm)];
                }
            }
            const Terminator& t = b.term;
            if (t.kind == TermKind::TailCall) {
                ++sites[t.target];
            } else if (t.kind == TermKind::CondJump) {
                // A CondJump edge leaving the function is a conditional
                // tail call — count EACH leaving destination. argCount is
                // annotated on every CondJump, so it cannot serve as the
                // leaving-function test; membership in `starts` can.
                if (!starts.count(t.target)) ++sites[t.target];
                if (!starts.count(t.fallthrough)) ++sites[t.fallthrough];
            }
        }
    }

    // Candidate check cache: address -> shape result (dsts unused here).
    std::unordered_map<Addr, bool> candidateOk;
    const auto isCandidate = [&](Addr addr) -> bool {
        const auto it = candidateOk.find(addr);
        if (it != candidateOk.end()) return it->second;
        bool ok = false;
        const auto fi = fnIndex.find(addr);
        if (fi != fnIndex.end() && addr != 0) {
            std::set<uint32_t> dsts;
            ok = trivialInlineShape(fns[fi->second], dsts);
        }
        candidateOk[addr] = ok;
        return ok;
    };

    for (auto& fn : fns) {
        uint32_t nextTmp = nextFreeTmpReg(fn, arch);
        for (auto& block : fn.blocks) {
            // Same lifter-provenance gate as the callee side: only splice
            // into blocks buildFunction produced (disasm is populated per
            // instruction there; hand-built IR carries none).
            const bool lifted = !block.disasm.empty();
            std::vector<Stmt> kept;
            kept.reserve(block.stmts.size());
            for (const Stmt& s : block.stmts) {
                bool done = false;
                if (lifted && s.kind == StmtKind::Call && s.callee &&
                    s.callee->kind == Expr::Kind::Imm) {
                    const Addr addr =
                        static_cast<Addr>(s.callee->imm);
                    const auto sit = sites.find(addr);
                    if (sit != sites.end() && sit->second == 1 &&
                        isCandidate(addr)) {
                        const Function& callee = fns[fnIndex[addr]];
                        std::vector<Stmt> body;
                        // resultUsed is the emitter's own liveness answer:
                        // a dead a0 result lets the body's a0 defs become
                        // temporaries instead of dead register writes.
                        if (buildInlineBody(callee, s, s.resultUsed,
                                            nextTmp, body, arch)) {
                            for (auto& st : body) kept.push_back(std::move(st));
                            done = true;
                        }
                    }
                }
                if (!done) kept.push_back(s);
            }
            block.stmts = std::move(kept);
        }
        // No re-simplification: substituteSsa inside simplifyFunction
        // would fold single-use tmp_N definitions back into their use
        // sites, reintroducing the register captures the temporaries
        // exist to prevent. Every emitted definition is used by
        // construction, so there is no dead code to sweep either.
    }
    // Inlined callees keep their standalone definitions: the emitted
    // function set is a stable, linkable interface (the differential
    // test resolves decompiled functions by name), and the
    // stripped-vs-symbolized parity check forbids name-dependent
    // elision — a `sub_<addr>` helper must survive exactly when its
    // symbolized twin does. This matches foldConstCalls, which likewise
    // folds call sites without removing callee definitions.
}

}  // namespace dc
