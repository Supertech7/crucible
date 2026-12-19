#include "dc/passes.hpp"

#include "dc/ssa.hpp"

#include <algorithm>
#include <functional>
#include <iterator>
#include <map>
#include <optional>
#include <set>
#include <unordered_map>
#include <unordered_set>

#include "passes/passes_internal.hpp"

namespace dc {
using namespace detail;


Signature analyzeSignature(const Function& fn, const ArchInfo& arch) {
    const size_t n = fn.blocks.size();
    Signature sig;
    sig.returnsValue = false;
    if (n == 0) return sig;

    std::unordered_map<Addr, int> blockAt;
    for (const auto& block : fn.blocks) blockAt[block.start] = block.id;

    // A register write is evidence for a value return only when the function
    // has at least one normal exit that could observe it. Trap-only and
    // infinite-loop functions may still write x0/a0 internally (syscalls and
    // error paths do so), but no caller can ever receive that value. Unknown
    // indirect exits stay conservative, as do tail calls and branches that
    // leave the function extent.
    bool hasNormalExit = false;
    for (const auto& block : fn.blocks) {
        const Terminator& t = block.term;
        if (t.kind == TermKind::Return && !t.trap) hasNormalExit = true;
        if (t.kind == TermKind::TailCall || t.kind == TermKind::IndirectJump)
            hasNormalExit = true;
        if (t.kind == TermKind::CondJump &&
            (!blockAt.count(t.target) || !blockAt.count(t.fallthrough)))
            hasNormalExit = true;
        if (t.kind == TermKind::Fall && block.succ.empty()) hasNormalExit = true;
    }

    // FP-return pre-scan: classify every function exit. fpReturn requires
    // positive FP evidence and no integer evidence — mixed or ambiguous
    // signatures keep the conservative a0 model.
    bool sawFpRet = false, sawIntRet = false;
    for (const auto& block : fn.blocks) {
        switch (classifyExit(block, arch)) {
            case RetClass::Fp: sawFpRet = true; break;
            case RetClass::Int: sawIntRet = true; break;
            default: break;
        }
    }
    const bool fpReturn = sawFpRet && !sawIntRet;

    // Per-block use/def sets over registers. `touched` collects explicit reads
    // and assignments for the locals list; implicit call clobbers do not count.
    std::vector<std::set<uint32_t>> use(n), def(n);
    std::set<uint32_t> touched;
    // Whether a0 is read anywhere other than the fabricated `return a0;`.
    bool a0Used = false;
    for (size_t i = 0; i < n; ++i) {
        const auto& block = fn.blocks[i];
        const auto noteRead = [&](const ExprPtr& expr) {
            std::unordered_set<uint32_t> reads;
            collectReads(expr, reads);
            for (uint32_t r : reads) {
                if (r == arch.conv.zeroReg) continue;
                if (r == arch.conv.retReg) a0Used = true;
                touched.insert(r);
                if (!def[i].count(r)) use[i].insert(r);
            }
        };
        const auto noteWrite = [&](uint32_t r) {
            if (r != arch.conv.zeroReg) def[i].insert(r);
        };
        const auto noteArgReads = [&](int argCount) {
            const int count = argCount >= 0 ? std::min(argCount, 8) : 8;
            for (int j = 0; j < count; ++j) noteRead(Expr::makeReg(arch.conv.intArgRegAt(j)));
        };
        const auto noteFpArgReads = [&](int fpArgCount) {
            const int count = fpArgCount >= 0 ? std::min(fpArgCount, 8) : 0;
            for (int j = 0; j < count; ++j)
                noteRead(Expr::makeReg(arch.conv.fpArgRegAt(static_cast<uint32_t>(j))));
        };
        for (const auto& stmt : block.stmts) {
            switch (stmt.kind) {
                case StmtKind::Assign:
                    noteRead(stmt.value);
                    noteWrite(stmt.dst);
                    if (stmt.dst != arch.conv.zeroReg) touched.insert(stmt.dst);
                    if (stmt.dst == arch.conv.retReg && hasNormalExit)
                        sig.returnsValue = true;
                    break;
                case StmtKind::Store:
                    noteRead(stmt.addr);
                    noteRead(stmt.value);
                    break;
                case StmtKind::Call:
                    noteRead(stmt.callee);
                    noteRead(stmt.cond);
                    // Argument exprs carry the real reads; only slots the
                    // args vector does not cover read their ABI register.
                    {
                        const int count = stmt.argCount >= 0 ? std::min(stmt.argCount, 8)
                                                            : static_cast<int>(stmt.args.size());
                        const size_t na = std::min<size_t>(
                            static_cast<size_t>(std::max(count, 0)), stmt.args.size());
                        for (size_t j = 0; j < na; ++j) {
                            if (stmt.args[j]) noteRead(stmt.args[j]);
                            else noteRead(Expr::makeReg(arch.conv.intArgRegAt(static_cast<int>(j))));
                        }
                        for (int j = static_cast<int>(na); j < count; ++j)
                            noteRead(Expr::makeReg(arch.conv.intArgRegAt(j)));
                        noteFpArgReads(stmt.fpArgCount);
                    }
                    // A call clobbers exactly the caller-saved registers —
                    // integer and FP argument registers alike.
                    for (uint32_t r = 1; r < 32; ++r) {
                        if (isCallerSaved(r, arch)) noteWrite(r);
                    }
                    for (uint32_t r : arch.regs.fpIds()) {
                        if (isCallerSaved(r, arch)) noteWrite(r);
                    }
                    // a0 may hold the callee's result at a normal return.
                    if (hasNormalExit) sig.returnsValue = true;
                    break;
                case StmtKind::Syscall:
                    if (syscallHasAbiEffects(stmt.syscallNum, arch)) {
                        // Kernel syscalls read their exact nr/argument set —
                        // without these reads a syscall-only function's
                        // params look dead and its signature collapses.
                        std::unordered_set<uint32_t> sysReads, sysDefs;
                        collectSyscallReads(stmt.syscallNum, sysReads, arch,
                                stmt.syscallArgCount);
                        collectSyscallDefs(stmt.syscallNum, sysDefs, arch);
                        for (uint32_t r : sysReads) noteRead(Expr::makeReg(r));
                        for (uint32_t r : sysDefs) noteWrite(r);
                        if (hasNormalExit) sig.returnsValue = true;
                    }
                    break;
            }
        }
        noteRead(block.term.cond);
        noteRead(block.term.targetExpr);
        noteRead(block.term.switchIndex);
        noteRead(block.term.retVal);
        if (block.term.kind == TermKind::Return && !block.term.trap) {
            if (block.term.retVal) {
                // The folded return value is explicit: the function returns
                // whatever it computes, and the result register is no
                // longer read implicitly.
                sig.returnsValue = true;
            } else if (fpReturn) {
                // FP return: the bare `return fa0` reads fa0, not a0.
                if (!def[i].count(arch.conv.fpRetReg)) use[i].insert(arch.conv.fpRetReg);
            } else if (!def[i].count(arch.conv.retReg)) {
                // Liveness only: the return reads whatever a0 holds, but that
                // is not a genuine use for type recovery (see the phantom
                // check below, arch). Read-before-write still applies: a block that
                // defines a0 before returning does not expose it upward.
                use[i].insert(arch.conv.retReg);
            }
        } else if (block.term.kind == TermKind::TailCall) {
            if (!block.term.tailArgs.empty()) {
                for (const auto& a : block.term.tailArgs)
                    if (a) noteRead(a);
            } else {
                noteArgReads(block.term.argCount);
            }
            noteFpArgReads(block.term.fpArgCount);
            sig.returnsValue = true;
        } else if (block.term.kind == TermKind::IndirectJump) {
            // Unknown control flow: stay conservative about the return type.
            sig.returnsValue = true;
        } else if (block.term.kind == TermKind::CondJump) {
            // A branch leaving the function is emitted as a conditional tail
            // call, so its argument registers are read here.
            if (!blockAt.count(block.term.target) || !blockAt.count(block.term.fallthrough)) {
                noteArgReads(block.term.argCount);
                noteFpArgReads(block.term.fpArgCount);
                sig.returnsValue = true;
            }
        }
    }

    // Backward liveness fixpoint: liveIn = use ∪ (liveOut − def). Parameters
    // are the argument registers live at the entry, independent of the order
    // blocks happen to be stored in.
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

    const size_t entry = (fn.entry >= 0 && static_cast<size_t>(fn.entry) < n) ? static_cast<size_t>(fn.entry) : 0;
    std::vector<uint32_t> laneParams;
    for (uint32_t r : liveIn[entry]) {
        // Integer a0..a7 and FP fa0..fa7 are both ABI argument registers;
        // sorting below places every FP register after the integer ones,
        // matching the independent-sequence ABI layout.
        if (isArgReg(r, arch) || arch.conv.isFpArgReg(r)) {
            sig.params.push_back(r);
        } else if (arch.id == ArchId::X64 && ((r >= 0x620 && r < 0x680) ||
                                             (r >= 0x688 && r < 0x698))) {
            // x64 wide-vector lane pseudo-registers live-in at entry are
            // genuine input data: when vector arguments arrive in ymm/zmm
            // form the upper lanes are physically part of the argument
            // register. They are not positional ABI slots, so they append
            // after every architectural argument register rather than
            // joining the positional sequence.
            laneParams.push_back(r);
        }
    }
    sig.params.insert(sig.params.end(), laneParams.begin(), laneParams.end());
    // Return-type recovery. During the scan sig.returnsValue accumulated
    // "a0 is defined here" (explicit write, call, syscall, tail call). If a0
    // is never defined and its only read is the return itself, the function
    // returns void: the live-in a0 is a phantom parameter, so drop it. Any
    // other genuine use of a0 keeps the conservative int32_t type. An
    // FP-returning function (fa0 carries the result, arch) is a value return too.
    sig.fpReturn = fpReturn && hasNormalExit;
    if (sig.fpReturn) sig.returnsValue = true;
    if (!hasNormalExit) {
        // Trap-only/no-exit functions cannot return a value even when their
        // internal error handling reads or writes the result register.
        sig.returnsValue = false;
    } else if (sig.returnsValue || a0Used) {
        sig.returnsValue = true;
    } else {
        sig.params.erase(std::remove(sig.params.begin(), sig.params.end(), arch.conv.retReg),
                         sig.params.end());
    }

    // Locals: every other register explicitly read or assigned in the function.
    for (uint32_t r : touched) {
        if (std::find(sig.params.begin(), sig.params.end(), r) == sig.params.end()) {
            sig.locals.push_back(r);
        }
    }
    // a0 can be referenced only implicitly — a call result (`a0 = f(arch)`) or
    // the bare `return a0` / fall-off-end return — with no explicit assign
    // or read to mark it touched. It still needs a declaration.
    if (sig.returnsValue &&
        std::find(sig.params.begin(), sig.params.end(), arch.conv.retReg) == sig.params.end() &&
        std::find(sig.locals.begin(), sig.locals.end(), arch.conv.retReg) == sig.locals.end()) {
        for (const auto& block : fn.blocks) {
            const bool viaCall =
                !block.stmts.empty() && block.stmts.back().retResult;
            bool need = !viaCall &&
                        ((block.term.kind == TermKind::Return && !block.term.retVal &&
                          !block.term.trap) ||
                         block.term.kind == TermKind::Fall ||
                         block.term.kind == TermKind::TailCall ||
                         (block.term.kind == TermKind::CondJump &&
                          (!blockAt.count(block.term.target) ||
                           !blockAt.count(block.term.fallthrough))));
            for (const auto& s : block.stmts)
                if (s.kind == StmtKind::Call && s.resultUsed && !s.retResult) need = true;
            if (need) {
                sig.locals.push_back(arch.conv.retReg);
                break;
            }
        }
    }
    // fa0 gets the same treatment for FP returns: referenced only implicitly
    // (a `fa0 = f(arch)` FP call result or the bare `return fa0`), it still needs
    // a declaration.
    if (std::find(sig.params.begin(), sig.params.end(), arch.conv.fpRetReg) == sig.params.end() &&
        std::find(sig.locals.begin(), sig.locals.end(), arch.conv.fpRetReg) == sig.locals.end()) {
        bool need = false;
        for (const auto& block : fn.blocks) {
            const bool viaCall =
                !block.stmts.empty() && block.stmts.back().retResult;
            if (sig.fpReturn && !viaCall &&
                ((block.term.kind == TermKind::Return && !block.term.retVal &&
                  !block.term.trap) ||
                 block.term.kind == TermKind::Fall))
                need = true;
            for (const auto& s : block.stmts)
                if (s.kind == StmtKind::Call && s.fpResultUsed && !s.retResult)
                    need = true;
            if (need) break;
        }
        if (need) sig.locals.push_back(arch.conv.fpRetReg);
    }
    // Parameter order is ABI order, not numeric register-id order. The two
    // coincide on RV32/RV64/AArch64, but x64's Zydis ids put rsi (7) before
    // rdi (8) even though rdi is the first SysV argument register.
    std::unordered_map<uint32_t, size_t> paramOrder;
    for (size_t i = 0; i < arch.conv.intArgRegs.size(); ++i)
        paramOrder[arch.conv.intArgRegs[i]] = i;
    const size_t fpBase = arch.conv.intArgRegs.size();
    for (size_t i = 0; i < arch.conv.fpArgRegs.size(); ++i)
        paramOrder[arch.conv.fpArgRegs[i]] = fpBase + i;
    std::sort(sig.params.begin(), sig.params.end(),
              [&](uint32_t a, uint32_t b) {
                  const auto ia = paramOrder.find(a), ib = paramOrder.find(b);
                  const size_t oa = ia == paramOrder.end() ? SIZE_MAX : ia->second;
                  const size_t ob = ib == paramOrder.end() ? SIZE_MAX : ib->second;
                  return oa == ob ? a < b : oa < ob;
              });
    std::sort(sig.locals.begin(), sig.locals.end());
    sig.variadic = detectVarArgs(fn, arch);
    // Ghidra-paramid-style use ranking: input/output/address/escape facts
    // per ABI argument register. params stays the authoritative input list
    // (paramUse.input coincides with entry liveness); the extra flags let
    // consumers rank hidden output params and pointer-likely arguments.
    sig.paramUse = classifyParamUses(fn, arch);
    return sig;
}


bool detectSretReturn(
    const Function& fn, const Signature& sig,
    const std::unordered_map<uint32_t, std::string>* types, const ArchInfo& arch) {
    if (!sig.returnsValue || !types) return false;
    // a0 must arrive as an argument (live-in at entry).
    if (std::find(sig.params.begin(), sig.params.end(), arch.conv.retReg) ==
        sig.params.end())
        return false;
    // Pointer-typed a0: inferRegTypes only recovers a pointer when every
    // read is address-compatible, which doubles as the "never read as a
    // scalar" veto.
    const auto tit = types->find(arch.conv.retReg);
    if (tit == types->end() ||
        tit->second.find('*') == std::string::npos)
        return false;

    std::unordered_set<Addr> blockStarts;
    for (const auto& b : fn.blocks) blockStarts.insert(b.start);

    // Register definitions (Assign only) feed the a0-derived set: pointer
    // copies and `+`/`-` offsets of a derived register stay derived.
    // entryOk[d] is true only when EVERY definition of d sits in the entry
    // block — entry dominates every return, so such a register provably
    // holds its entry-block value on all paths (a conditional copy like
    // `if (c) a1 = a0` must not qualify `a1` as "same as a0").
    const BasicBlock* entryBlock =
        (fn.entry >= 0 && fn.entry < static_cast<int>(fn.blocks.size()))
            ? &fn.blocks[fn.entry]
            : nullptr;
    std::unordered_map<uint32_t, std::vector<ExprPtr>> defs;
    std::unordered_map<uint32_t, bool> entryOk;
    for (const auto& b : fn.blocks) {
        const bool inEntry = entryBlock && &b == entryBlock;
        for (const auto& s : b.stmts) {
            if (s.kind == StmtKind::Assign && s.dst != arch.conv.zeroReg && s.value) {
                defs[s.dst].push_back(s.value);
                auto [it, ins] = entryOk.emplace(s.dst, inEntry);
                if (!ins) it->second = it->second && inEntry;
            }
        }
    }

    // Any call/syscall/tail-call/escaping jump clobbers or replaces a0, so
    // the returned a0 can no longer be the incoming sret pointer.
    for (const auto& b : fn.blocks) {
        for (const auto& s : b.stmts) {
            if (s.kind == StmtKind::Call || s.kind == StmtKind::Syscall)
                return false;
        }
        const Terminator& t = b.term;
        if (t.kind == TermKind::TailCall ||
            (t.kind == TermKind::IndirectJump && !t.isSwitch))
            return false;
        if (t.kind == TermKind::CondJump &&
            (!blockStarts.count(t.target) ||
             !blockStarts.count(t.fallthrough)))
            return false;
    }

    const auto addrShape = [](const ExprPtr& e) {
        if (!e) return false;
        if (e->kind == Expr::Kind::Reg) return true;
        if (e->kind == Expr::Kind::Bin)
            return e->binOp == BinOp::Add || e->binOp == BinOp::Sub;
        return false;
    };
    const auto readsSet = [&](const ExprPtr& e,
                              const std::unordered_set<uint32_t>& set) {
        std::unordered_set<uint32_t> r;
        collectReads(e, r);
        for (uint32_t q : r)
            if (q != arch.conv.zeroReg && set.count(q)) return true;
        return false;
    };

    // `same`: registers provably holding the *incoming* a0 value — bare
    // Reg copies only, and ORDER matters inside the entry block: the swap
    // `a0 = a1; a1 = a0` must not qualify `a1` (its "copy of a0" executes
    // after a0 already holds arg1). Since every qualifying def sits in the
    // entry block (entryOk, arch) and entry dominates all returns, simulate the
    // block forward tracking which registers currently hold incoming a0.
    // `a0 = s0` restores and `s0 = a0` callee-saved copies qualify;
    // `p += 1` does not, so a function returning an advanced pointer
    // (retp) is rejected.
    std::unordered_set<uint32_t> same{arch.conv.retReg};
    if (entryBlock) {
        for (const Stmt& s : entryBlock->stmts) {
            if (s.kind != StmtKind::Assign || s.dst == arch.conv.zeroReg || !s.value)
                continue;
            const bool keeps =
                s.value->kind == Expr::Kind::Reg &&
                same.count(s.value->reg) != 0;
            if (keeps) same.insert(s.dst);
            else same.erase(s.dst);
        }
    }
    // The simulation only saw the entry block — a register also defined
    // elsewhere can hold a foreign value on other paths, so membership is
    // restricted to registers whose EVERY definition is in the entry
    // block (a0 itself is exempt: its out-of-entry defs are vetted by the
    // all-defs-Reg-same check below, arch).
    for (auto it = same.begin(); it != same.end();) {
        if (*it != arch.conv.retReg) {
            const auto eok = entryOk.find(*it);
            if (eok == entryOk.end() || !eok->second) {
                it = same.erase(it);
                continue;
            }
        }
        ++it;
    }

    // `derived`: registers holding an a0-derived *address* — copies plus
    // `+`/`-` offsets (`p + 4`, `end = p + n`). Store-base evidence only;
    // the return value itself must stay in `same`.
    std::unordered_set<uint32_t> derived{arch.conv.retReg};
    for (bool changed = true; changed;) {
        changed = false;
        for (const auto& [d, es] : defs) {
            if (derived.count(d) || es.empty()) continue;
            const auto eok = entryOk.find(d);
            if (eok == entryOk.end() || !eok->second) continue;
            // EVERY definition must stay a0-derived — a single foreign def
            // means the register can hold a non-sret address on some path.
            bool all = true;
            for (const ExprPtr& e : es) {
                if (!addrShape(e) || !readsSet(e, derived)) {
                    all = false;
                    break;
                }
            }
            if (all) {
                derived.insert(d);
                changed = true;
            }
        }
    }

    // Every a0 definition must preserve the incoming value: a bare copy
    // of a `same` register (`a0 = s0` restore). `a0 = a0 + 1`, loads, or
    // foreign values all break the sret contract.
    const auto ait = defs.find(arch.conv.retReg);
    if (ait != defs.end()) {
        for (const ExprPtr& e : ait->second) {
            if (!e || e->kind != Expr::Kind::Reg || !same.count(e->reg))
                return false;
        }
    }

    // Store-base evidence: some store address reads a derived register.
    bool storeThrough = false;
    for (const auto& b : fn.blocks) {
        for (const auto& s : b.stmts) {
            if (s.kind != StmtKind::Store) continue;
            std::unordered_set<uint32_t> r;
            collectReads(s.addr, r);
            for (uint32_t q : r)
                if (derived.count(q)) { storeThrough = true; break; }
            if (storeThrough) break;
        }
        if (storeThrough) break;
    }
    if (!storeThrough) return false;

    // Every return must yield the *same* pointer: a bare `return` reads
    // a0 (kept value-identical by the def check above), a folded retVal
    // must be a bare Reg copy of a `same` register. `return *p`,
    // `return p + 4`, `return 0` all fail — the callee returns something
    // other than the hidden pointer.
    for (const auto& b : fn.blocks) {
        if (b.term.kind != TermKind::Return || !b.term.retVal) continue;
        if (b.term.retVal->kind != Expr::Kind::Reg ||
            !same.count(b.term.retVal->reg))
            return false;
    }
    return true;
}


ParamUseMap classifyParamUses(const Function& fn, const ArchInfo& arch) {
    ParamUseMap result;
    for (int i = 0; i < 16; ++i) result[paramUseReg(i, arch)] = ParamUseInfo{};
    const size_t n = fn.blocks.size();
    if (n == 0) return result;

    // FP-return pre-scan (same classifyExit model as analyzeSignature): a
    // bare `return` reads fa0 for FP returns and a0 otherwise.
    bool sawFpRet = false, sawIntRet = false;
    for (const auto& block : fn.blocks) {
        switch (classifyExit(block, arch)) {
            case RetClass::Fp: sawFpRet = true; break;
            case RetClass::Int: sawIntRet = true; break;
            default: break;
        }
    }
    const bool fpReturn = sawFpRet && !sawIntRet;

    std::unordered_set<Addr> blockStarts;
    for (const auto& b : fn.blocks) blockStarts.insert(b.start);
    const int entryIdx =
        (fn.entry >= 0 && static_cast<size_t>(fn.entry) < n)
            ? fn.entry : 0;

    // CFG predecessors in block-index space (succ holds indices).
    std::vector<std::vector<int>> preds(n);
    for (size_t i = 0; i < n; ++i)
        for (int s : fn.blocks[i].succ)
            if (s >= 0 && static_cast<size_t>(s) < n)
                preds[static_cast<size_t>(s)].push_back(static_cast<int>(i));

    struct PState { uint32_t live = 0, rd = 0; };
    std::vector<PState> inS(n), outS(n);

    // Per-block transfer: scans statements in order, then the terminator.
    // Records may-events into `result` (idempotent — flags only latch).
    const auto transfer = [&](int b, const PState& in) -> PState {
        PState cur = in;
        const BasicBlock& blk = fn.blocks[b];
        const auto noteRead = [&](uint32_t r, bool addrPos, bool escPos) {
            const int i = paramUseBit(r, arch);
            if (i < 0 || !(cur.live & (1u << i))) return;
            ParamUseInfo& pi = result[paramUseReg(i, arch)];
            pi.input = true;
            pi.address = pi.address || addrPos;
            pi.escapes = pi.escapes || escPos;
            cur.rd |= (1u << i);
        };
        const auto noteStmt = [&](const Stmt& s) {
            std::unordered_set<uint32_t> all, expl, addr, esc;
            collectStmtReadsAll(s, all, arch);
            collectStmtReads(s, expl);
            stmtUseContexts(s, addr, esc, arch);
            // Implicit ABI reads (uncovered call arg slots, FP arg slots,
            // syscall a0..a7) are boundary uses: the value leaves through
            // the call/trap interface.
            for (uint32_t r : all)
                if (!expl.count(r)) esc.insert(r);
            for (uint32_t r : all)
                noteRead(r, addr.count(r) != 0, esc.count(r) != 0);
            std::unordered_set<uint32_t> defs;
            collectStmtDefs(s, defs, arch);
            for (uint32_t r : defs) {
                const int i = paramUseBit(r, arch);
                if (i < 0) continue;
                const uint32_t bit = 1u << i;
                if (cur.live & bit) {
                    // Overwriting a param value no path has read yet is
                    // written-before-read (output-param) evidence. When
                    // `rd` is set the read/write order is path-ambiguous —
                    // stay conservative and claim nothing.
                    if (!(cur.rd & bit))
                        result[paramUseReg(i, arch)].output = true;
                    cur.live &= ~bit;
                    cur.rd &= ~bit;
                }
            }
        };
        for (const auto& s : blk.stmts) noteStmt(s);

        const Terminator& t = blk.term;
        std::unordered_set<uint32_t> all, expl, addr, esc;
        const bool leaves = !blockStarts.count(t.target) ||
                            !blockStarts.count(t.fallthrough);
        collectTermReadsAll(t, all, leaves, arch);
        collectReads(t.cond, expl);
        collectReads(t.targetExpr, expl);
        collectReads(t.retVal, expl);
        collectReads(t.switchIndex, expl);
        for (const auto& a : t.tailArgs) collectReads(a, expl);
        termUseContexts(t, addr, esc, arch);
        for (uint32_t r : all)
            if (!expl.count(r)) esc.insert(r);
        if (t.kind == TermKind::Return && !t.retVal && !t.trap) {
            // collectTermReadsAll conservatively reports BOTH a0 and fa0
            // for a bare return; mirror analyzeSignature's choice — fa0
            // for FP returns, a0 otherwise.
            all.clear();
            all.insert(fpReturn ? arch.conv.fpRetReg : arch.conv.retReg);
            expl.clear();
            esc.clear();
            esc.insert(fpReturn ? arch.conv.fpRetReg : arch.conv.retReg);
        }
        for (uint32_t r : all)
            noteRead(r, addr.count(r) != 0, esc.count(r) != 0);
        return cur;
    };

    // Forward fixpoint: in[b] = entry-init (entry block only) union
    // out[preds]. Masks only grow, so this converges; the cap is a
    // safety valve — partial flags remain valid may-facts.
    for (int iter = 0; iter < 4096; ++iter) {
        bool changed = false;
        for (size_t b = 0; b < n; ++b) {
            PState in;
            if (b == static_cast<size_t>(entryIdx)) in.live = kParamLiveAll;
            for (int p : preds[b]) {
                in.live |= outS[p].live;
                in.rd |= outS[p].rd;
            }
            if (in.live == inS[b].live && in.rd == inS[b].rd) continue;
            inS[b] = in;
            const PState o = transfer(static_cast<int>(b), in);
            if (o.live != outS[b].live || o.rd != outS[b].rd) {
                outS[b] = o;
                changed = true;
            }
        }
        if (!changed) break;
    }
    return result;
}


// Fold `a0 = expr; return` into Terminator::retVal so the emitter prints
// `return expr` directly — Return has no expression slot, so without this
// the copy assignment can never be propagated away. The assign is erased
// only when a0 has no other reads between it and the return; otherwise it
// stays for its remaining readers while the return still prints the expr.
void foldReturnValues(BasicBlock& block, const ArchInfo& arch) {
    if (block.term.kind != TermKind::Return || block.term.retVal ||
        block.term.trap)
        return;
    // `call; return` -> `return f(..., arch)`: the call leaves its result in a0,
    // which the return reads immediately after — nothing can intervene.
    if (!block.stmts.empty() && block.stmts.back().kind == StmtKind::Call) {
        block.stmts.back().retResult = true;
        return;
    }
    // Latest return-register definition wins; a call/syscall defines the
    // result registers implicitly and cannot fold (its result is not an
    // Assign value). Both a0 (integer) and fa0 (float/double) are scanned —
    // whichever is defined closest to the return carries the result.
    int defIdx = -1;
    uint32_t retReg = arch.conv.retReg;
    for (int i = static_cast<int>(block.stmts.size()) - 1; i >= 0; --i) {
        const Stmt& s = block.stmts[i];
        if (s.kind == StmtKind::Assign &&
            (s.dst == arch.conv.retReg || s.dst == arch.conv.fpRetReg)) {
            defIdx = i;
            retReg = s.dst;
            break;
        }
        if (s.kind == StmtKind::Call || s.kind == StmtKind::Syscall) break;
    }
    if (defIdx < 0 || !block.stmts[defIdx].value) return;
    const ExprPtr& value = block.stmts[defIdx].value;
    // retVal is evaluated at the return, so every register the value reads
    // must be unchanged between the assign and the terminator. A call or
    // syscall cannot appear here (it would define the result registers and
    // have stopped the backward scan), leaving plain Assign redefinitions
    // as the hazard.
    std::unordered_set<uint32_t> vreads;
    collectReads(value, vreads);
    bool retReadAfter = false;
    bool storeBetween = false;
    for (int j = defIdx + 1; j < static_cast<int>(block.stmts.size()); ++j) {
        const Stmt& t = block.stmts[j];
        if (t.kind == StmtKind::Assign) {
            if (vreads.count(t.dst)) return;  // value would read a new value
            std::unordered_set<uint32_t> reads;
            collectStmtReadsAll(t, reads, arch);
            if (reads.count(retReg)) retReadAfter = true;
        } else if (t.kind == StmtKind::Store) {
            storeBetween = true;
            std::unordered_set<uint32_t> reads;
            collectStmtReadsAll(t, reads, arch);
            if (reads.count(retReg)) retReadAfter = true;
        }
    }
    // retVal re-evaluates `value` at the return: an intervening Store may
    // clobber memory a Load inside `value` observes (`t = *p; *p = k;
    // return t` must return the OLD *p). Impure values cannot cross a store.
    if (storeBetween && !isPure(value)) return;
    // A self-referential def (`a0 = f(a0, arch)`) may fold only when the assign is
    // erased: retVal evaluates at the return where the register already
    // holds the new value, so `f(a0, arch)` would read it twice. With later
    // result-register reads the assign must stay a statement and the return
    // keeps the implicit `return a0`/`return fa0`.
    if (retReadAfter && vreads.count(retReg)) return;
    block.term.retVal = value;
    block.term.retIsFp = (retReg == arch.conv.fpRetReg);
    if (!retReadAfter) block.stmts.erase(block.stmts.begin() + defIdx);
}


// `r = -r` and `r = ~r` are self-inverse: two adjacent identical assignments
// cancel to a no-op. Returns a cancellation key (dst/op packed) or 0.
uint64_t selfInverseKey(const Stmt& s, const ArchInfo& arch) {
    if (s.kind != StmtKind::Assign || !s.value ||
        s.value->kind != Expr::Kind::Un) return 0;
    if (s.value->unOp != UnOp::Neg && s.value->unOp != UnOp::BitNot) return 0;
    const ExprPtr& o = s.value->lhs;
    if (!o || o->kind != Expr::Kind::Reg || o->reg != s.dst || s.dst == arch.conv.zeroReg) return 0;
    return (static_cast<uint64_t>(s.dst) << 8) |
           static_cast<uint64_t>(s.value->unOp == UnOp::Neg ? 1 : 2);
}


// Replace every Reg(reg) read in `e` with `repl`, counting occurrences.
// Used by adjacent same-dst assign composition below.
ExprPtr substRegReads(const ExprPtr& e, uint32_t reg, const ExprPtr& repl,
                      int& count, int depth, const ArchInfo& /*arch*/) {
    if (!e || depth > 16) return e;
    switch (e->kind) {
        case Expr::Kind::Reg:
            if (e->reg == reg) {
                ++count;
                return repl;
            }
            return e;
        case Expr::Kind::Bin:
            return Expr::makeBin(e->binOp,
                                 substRegReads(e->lhs, reg, repl, count, depth + 1),
                                 substRegReads(e->rhs, reg, repl, count, depth + 1));
        case Expr::Kind::Un:
            return remakeUn(e,
                                substRegReads(e->lhs, reg, repl, count, depth + 1));
        case Expr::Kind::Load:
            return Expr::makeLoad(substRegReads(e->lhs, reg, repl, count, depth + 1),
                                  e->width, e->signExt, e->fpSize);
        case Expr::Kind::Select:
            return Expr::makeSelect(
                substRegReads(e->lhs, reg, repl, count, depth + 1),
                substRegReads(e->rhs, reg, repl, count, depth + 1),
                substRegReads(e->selElse, reg, repl, count, depth + 1));
        case Expr::Kind::Fma:
            return Expr::makeFma(e->fmaOp, e->width,
                substRegReads(e->lhs, reg, repl, count, depth + 1),
                substRegReads(e->rhs, reg, repl, count, depth + 1),
                substRegReads(e->selElse, reg, repl, count, depth + 1));
        default:
            return e;
    }
}

}  // namespace dc
