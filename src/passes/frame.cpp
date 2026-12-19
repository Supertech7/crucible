#include "passes_internal.hpp"

namespace dc {
using namespace detail;


void recoverFrame(Function& fn, const ArchInfo& arch) {
    const size_t n = fn.blocks.size();
    if (n == 0) return;

    // Phase 1: sp must evolve by constant adjustments only, and the delta
    // from the entry sp must agree at every join (loops included).
    std::vector<std::optional<int64_t>> deltaIn(n);
    std::vector<bool> queued(n, false);
    std::vector<int> worklist;
    const int entry = (fn.entry >= 0 && static_cast<size_t>(fn.entry) < n) ? fn.entry : 0;
    deltaIn[entry] = 0;
    worklist.push_back(entry);
    queued[entry] = true;
    bool ok = true;
    size_t head = 0;
    while (head < worklist.size() && ok) {
        const int b = worklist[head++];
        queued[b] = false;
        int64_t cur = *deltaIn[b];
        for (const auto& stmt : fn.blocks[b].stmts) {
            if (stmt.kind == StmtKind::Assign && stmt.dst == arch.conv.stackPointer) {
                int64_t c;
                if (!spAdjustOf(stmt.value, c, arch)) {
                    ok = false;
                    break;
                }
                cur += c;
            }
        }
        if (!ok) break;
        for (int s : fn.blocks[b].succ) {
            if (s < 0 || static_cast<size_t>(s) >= n) continue;
            if (!deltaIn[s]) {
                deltaIn[s] = cur;
                if (!queued[s]) {
                    worklist.push_back(s);
                    queued[s] = true;
                }
            } else if (*deltaIn[s] != cur) {
                ok = false;
                break;
            }
        }
    }
    if (!ok) return;
    // Blocks unreachable from entry (e.g. a shared return block orphaned by
    // jump/fall-to-return folding) carry no delta and are skipped below.

    // Frame-pointer discovery: `fp = sp` / `fp = sp ± k` in the entry block
    // establishes a register aliasing entry_sp + (delta + k). GCC -O0 frames
    // all locals through it (`s0 - 20`), so without this only sp-relative
    // accesses could promote. A candidate is rejected when the register has
    // any other non-restore definition, when its setup is not in the entry
    // block, or when an fp-relative access precedes the setup inside the
    // entry block.
    struct FpDef {
        int64_t off = 0;
        int block = -1;
        size_t stmt = 0;
    };
    std::map<uint32_t, std::vector<FpDef>> fpDefs;
    std::unordered_set<uint32_t> fpBad;
    const auto isRealReg = [&arch](uint32_t r) {
        return arch.regs.isInt(r) && r != arch.conv.zeroReg && r != arch.conv.stackPointer;
    };
    for (size_t i = 0; i < n; ++i) {
        if (!deltaIn[i]) continue;
        int64_t cur = *deltaIn[i];
        const auto& stmts = fn.blocks[i].stmts;
        for (size_t j = 0; j < stmts.size(); ++j) {
            const Stmt& stmt = stmts[j];
            if (stmt.kind != StmtKind::Assign || stmt.dst == arch.conv.stackPointer) {
                if (stmt.kind == StmtKind::Assign && stmt.dst == arch.conv.stackPointer) {
                    int64_t c;
                    if (spAdjustOf(stmt.value, c, arch)) cur += c;
                }
                continue;
            }
            if (!isRealReg(stmt.dst)) continue;
            int64_t fc;
            if (stmt.value && stmt.value->kind == Expr::Kind::Reg &&
                stmt.value->reg == arch.conv.stackPointer) {
                fpDefs[stmt.dst].push_back({cur, static_cast<int>(i), j});
            } else if (spAdjustOf(stmt.value, fc, arch)) {
                fpDefs[stmt.dst].push_back({cur + fc, static_cast<int>(i), j});
            } else if (stmt.value && stmt.value->kind == Expr::Kind::Load) {
                // Epilogue restore `fp = *(sp + k)` reloads the caller's
                // frame pointer — a legitimate non-fp definition. x64
                // `leave` instead reloads through the fp itself
                // (`rbp = *(rbp)`); both shapes are restores.
                int64_t off;
                if (!spOffsetOf(stmt.value->lhs, cur, off, arch) &&
                    !fpOffsetOf(stmt.value->lhs, stmt.dst, 0, off, arch))
                    fpBad.insert(stmt.dst);
            } else {
                fpBad.insert(stmt.dst);
            }
        }
    }
    std::map<uint32_t, int64_t> validFp;
    for (const auto& [r, defs] : fpDefs) {
        if (fpBad.count(r) || defs.size() != 1) continue;
        const FpDef& d = defs.front();
        if (d.block != entry) continue;
        validFp[r] = d.off;
    }
    // An fp-relative access before the setup stmt inside the entry block
    // would read an uninitialized alias — reject that candidate.
    if (!validFp.empty()) {
        const int eb = entry;
        const auto& estmts = fn.blocks[eb].stmts;
        for (const auto& [r, fpOff] : validFp) {
            const size_t defStmt = fpDefs[r].front().stmt;
            // Only fp-shaped exprs in *address* position matter: `*(s0-20)`
            // before setup would read caller-frame memory yet promote to a
            // slot. Bare `s0` value reads (the callee-save of the caller's
            // frame pointer) and non-dereferenced arithmetic stay faithful.
            std::function<bool(const ExprPtr&, int)> fpUsedBefore =
                [&](const ExprPtr& e, int depth) -> bool {
                if (!e || depth > 16) return false;
                int64_t off;
                switch (e->kind) {
                    case Expr::Kind::Load:
                        return fpOffsetOf(e->lhs, r, fpOff, off, arch) ||
                               fpUsedBefore(e->lhs, depth + 1);
                    case Expr::Kind::Bin:
                        return fpUsedBefore(e->lhs, depth + 1) ||
                               fpUsedBefore(e->rhs, depth + 1);
                    case Expr::Kind::Un:
                        return fpUsedBefore(e->lhs, depth + 1);
                    case Expr::Kind::Select:
                    case Expr::Kind::Fma:
                        return fpUsedBefore(e->lhs, depth + 1) ||
                               fpUsedBefore(e->rhs, depth + 1) ||
                               fpUsedBefore(e->selElse, depth + 1);
                    default:
                        return false;
                }
            };
            for (size_t j = 0; j < defStmt && j < estmts.size(); ++j) {
                const Stmt& s = estmts[j];
                bool bad = false;
                if (s.kind == StmtKind::Assign) bad = fpUsedBefore(s.value, 0);
                else if (s.kind == StmtKind::Store) {
                    int64_t off0;
                    bad = fpOffsetOf(s.addr, r, fpOff, off0, arch) ||
                          fpUsedBefore(s.addr, 0) || fpUsedBefore(s.value, 0);
                } else if (s.kind == StmtKind::Call) {
                    bad = fpUsedBefore(s.callee, 0) || fpUsedBefore(s.cond, 0);
                    for (const auto& a : s.args) bad = bad || fpUsedBefore(a, 0);
                }
                if (bad) { validFp.erase(r); break; }
            }
        }
    }
    // Phase 2: validate every sp/fp use. Reads of sp are allowed only in the
    // address of a stack access, in an sp adjustment, or in a proven
    // frame-pointer setup; anything else (sp escaping into arithmetic,
    // dynamic offsets, conflicting slot widths) aborts recovery.
    // Slot bookkeeping: every matched stack-slot offset records its access
    // width so overlapping accesses at one offset with different widths are
    // rejected. Only full machine-word accesses promote to slot registers —
    // 4 bytes on 32-bit targets, 8 bytes on 64-bit targets. Narrower
    // fp-relative accesses keep their memory form, which stays faithful
    // because the width survives in the dereference. Sub-word accesses on
    // 64-bit do NOT promote: the lifter carries their truncation/extension
    // implicitly in the load/store width, so a bare slot register would
    // round-trip the untruncated value — only a full-word slot round-trips
    // exactly.
    const uint32_t wordBytes = arch.addrBits / 8;
    std::map<int, uint32_t> slotWidth;
    int64_t cur = 0;
    // Returns 1 = promote to slot reg, 2 = leave as raw access, 0 = reject.
    const auto slotCheck = [&](int64_t off, uint32_t w) -> int {
        if (off >= 0 || off < -FRAME_BUDGET) return 2;
        const int o = static_cast<int>(off);
        auto it = slotWidth.find(o);
        if (it != slotWidth.end()) {
            if (it->second != w) return 0;
            return w == wordBytes ? 1 : 2;
        }
        // Reject overlapping-but-not-identical byte ranges: `sw -20` (w4)
        // and `sw -18` (w4) clobber each other's halves on the machine,
        // but would promote to independent slot registers and lose the
        // overlap; a narrow raw access overlapping a promoted word would
        // likewise read/write memory the slot register never sees.
        for (const auto& [o2, w2] : slotWidth) {
            if (off < static_cast<int64_t>(o2) + static_cast<int64_t>(w2) &&
                static_cast<int64_t>(o2) < off + static_cast<int64_t>(w))
                return 0;
        }
        slotWidth[o] = w;
        return w == wordBytes ? 1 : 2;
    };
    // Classifies a memory address: tries each proven frame pointer first
    // (entry-relative offsets), then the current-sp delta. Returns the
    // slotCheck verdict, or -1 when neither shape matches (plain expr).
    const auto matchAddr = [&](const ExprPtr& addr, uint32_t w,
                               int64_t& off) -> int {
        for (const auto& [r, fo] : validFp) {
            if (fpOffsetOf(addr, r, fo, off, arch)) return slotCheck(off, w);
        }
        if (spOffsetOf(addr, cur, off, arch)) {
            const int v = slotCheck(off, w);
            // A narrow sp-relative access cannot stay raw: stripping the
            // sp adjustments would change what it addresses.
            if (v == 2 && w != 4) return 0;
            return v;
        }
        return -1;
    };
    std::function<bool(const ExprPtr&, bool)> checkExpr = [&](const ExprPtr& e, bool spAllowed) -> bool {
        if (!e) return true;
        switch (e->kind) {
            case Expr::Kind::Reg:
                return e->reg != arch.conv.stackPointer || spAllowed;
            case Expr::Kind::Imm:
            case Expr::Kind::Ssa:
            case Expr::Kind::Opaque:
            case Expr::Kind::FImm:
                return true;
            case Expr::Kind::Bin:
                return checkExpr(e->lhs, spAllowed) && checkExpr(e->rhs, spAllowed);
            case Expr::Kind::Select:
            case Expr::Kind::Fma:
                return checkExpr(e->lhs, spAllowed) && checkExpr(e->rhs, spAllowed) &&
                       checkExpr(e->selElse, spAllowed);
            case Expr::Kind::Un:
                return checkExpr(e->lhs, spAllowed);
            case Expr::Kind::Load: {
                int64_t off;
                const int m = matchAddr(e->lhs, e->width, off);
                if (m == 1) return true;
                if (m == 0) return false;
                return checkExpr(e->lhs, false);
            }
        }
        return false;
    };
    for (size_t i = 0; i < n && ok; ++i) {
        if (!deltaIn[i]) continue;
        cur = *deltaIn[i];
        for (const auto& stmt : fn.blocks[i].stmts) {
            switch (stmt.kind) {
                case StmtKind::Assign:
                    if (stmt.dst == arch.conv.stackPointer) {
                        int64_t c;
                        if (!spAdjustOf(stmt.value, c, arch)) ok = false;
                        else cur += c;
                    } else {
                        // `fp = sp` / `fp = sp ± k` is the one permitted
                        // non-slot sp read (validated by the pre-pass).
                        int64_t fc;
                        const bool fpSetup =
                            validFp.count(stmt.dst) && stmt.value &&
                            ((stmt.value->kind == Expr::Kind::Reg &&
                              stmt.value->reg == arch.conv.stackPointer) ||
                             spAdjustOf(stmt.value, fc, arch));
                        if (!fpSetup && !checkExpr(stmt.value, false)) ok = false;
                    }
                    break;
                case StmtKind::Store: {
                    if (stmt.mask) {
                        // Per-lane conditional store: it neither proves a
                        // slot width nor may be promoted to a slot assign.
                        if (!checkExpr(stmt.addr, false) ||
                            !checkExpr(stmt.value, false) ||
                            !checkExpr(stmt.mask, false))
                            ok = false;
                        break;
                    }
                    int64_t off;
                    const int m = matchAddr(stmt.addr, stmt.width, off);
                    if (m == 1) {
                        if (!checkExpr(stmt.value, false)) ok = false;
                    } else if (m == 0) {
                        ok = false;
                    } else if (!checkExpr(stmt.addr, false) ||
                               !checkExpr(stmt.value, false)) {
                        ok = false;
                    }
                    break;
                }
                case StmtKind::Call:
                    if (!checkExpr(stmt.callee, false)) ok = false;
                    if (!checkExpr(stmt.cond, false)) ok = false;
                    for (const auto& arg : stmt.args) {
                        if (!checkExpr(arg, false)) ok = false;
                    }
                    break;
                case StmtKind::Syscall:
                    break;
            }
            if (!ok) break;
        }
        if (ok && (!checkExpr(fn.blocks[i].term.cond, false) ||
                   !checkExpr(fn.blocks[i].term.targetExpr, false) ||
                   !checkExpr(fn.blocks[i].term.switchIndex, false) ||
                   !checkExpr(fn.blocks[i].term.retVal, false))) {
            ok = false;
        }
    }
    if (!ok) return;

    // Word-sized accesses at in-range negative offsets promote to slot
    // registers; anything else matched stays raw (its width survives).
    const auto promotable = [&](int64_t off, uint32_t w) -> bool {
        return w == wordBytes && off < 0 && off >= -FRAME_BUDGET &&
               slotWidth.count(static_cast<int>(off)) &&
               slotWidth[static_cast<int>(off)] == wordBytes;
    };
    // Phase 3: rewrite. Stack loads become slot-register reads, stack stores
    // become slot assignments, sp adjustments are stripped (all their readers
    // were promoted above).
    std::function<ExprPtr(const ExprPtr&, int64_t)> rewrite = [&](const ExprPtr& e, int64_t delta) -> ExprPtr {
        if (!e) return e;
        switch (e->kind) {
            case Expr::Kind::Reg:
                // A proven frame pointer aliases entry_sp + fpOff; with the
                // sp adjustments stripped, `sp` *is* entry_sp, so every
                // remaining fp read becomes `sp + fpOff`. This also covers
                // fp-shaped addresses that stayed raw (narrow accesses).
                for (const auto& [r, fo] : validFp) {
                    if (e->reg == r)
                        return fo == 0
                                   ? Expr::makeReg(arch.conv.stackPointer)
                                   : Expr::makeBin(BinOp::Add, Expr::makeReg(arch.conv.stackPointer),
                                                   Expr::makeImm(fo));
                }
                // A bare `sp` read evaluates to entry_sp + delta; sp
                // adjustments were stripped, so spell the delta out.
                if (e->reg == arch.conv.stackPointer && delta != 0)
                    return Expr::makeBin(BinOp::Add, Expr::makeReg(arch.conv.stackPointer),
                                         Expr::makeImm(delta));
                return e;
            case Expr::Kind::Load: {
                int64_t off;
                for (const auto& [r, fo] : validFp) {
                    if (fpOffsetOf(e->lhs, r, fo, off, arch) && promotable(off, e->width))
                        return Expr::makeReg(slotReg(static_cast<int>(off), arch));
                }
                if (spOffsetOf(e->lhs, delta, off, arch) && promotable(off, e->width))
                    return Expr::makeReg(slotReg(static_cast<int>(off), arch));
                return Expr::makeLoad(rewrite(e->lhs, delta), e->width, e->signExt, e->fpSize);
            }
            case Expr::Kind::Bin: {
                // `sp ± k` surviving into a rewrite is the fp-setup value:
                // the machine operand is (entry_sp + delta) + k.
                int64_t ac;
                if (spAdjustOf(e, ac, arch))
                    return Expr::makeBin(BinOp::Add, Expr::makeReg(arch.conv.stackPointer),
                                         Expr::makeImm(ac + delta));
                return Expr::makeBin(e->binOp, rewrite(e->lhs, delta), rewrite(e->rhs, delta));
            }
            case Expr::Kind::Un:
                return remakeUn(e, rewrite(e->lhs, delta));
            default:
                return e;
        }
    };
    // An atomic RMW on a promotable stack slot cannot be expressed with
    // slot registers (they model plain word loads/stores only — the AMO's
    // read-modify-write, lr reservation, and sc conditionality would all be
    // lost). Bail the entire recovery rather than apply it partially:
    // promotion is all-or-nothing across blocks.
    for (size_t i = 0; i < n; ++i) {
        if (!deltaIn[i]) continue;
        int64_t curDelta = *deltaIn[i];
        for (const auto& stmt : fn.blocks[i].stmts) {
            if (stmt.kind == StmtKind::Assign && stmt.dst == arch.conv.stackPointer) {
                int64_t c;
                if (spAdjustOf(stmt.value, c, arch)) curDelta += c;
                continue;
            }
            if (stmt.kind == StmtKind::Store && stmt.atomic && stmt.addr) {
                int64_t off;
                for (const auto& [r, fo] : validFp)
                    if (fpOffsetOf(stmt.addr, r, fo, off, arch) &&
                        promotable(off, stmt.width))
                        return;
                if (spOffsetOf(stmt.addr, curDelta, off, arch) &&
                    promotable(off, stmt.width))
                    return;
            }
        }
    }
    for (size_t i = 0; i < n; ++i) {
        if (!deltaIn[i]) continue;
        cur = *deltaIn[i];
        std::vector<Stmt> kept;
        kept.reserve(fn.blocks[i].stmts.size());
        for (auto& stmt : fn.blocks[i].stmts) {
            if (stmt.kind == StmtKind::Assign && stmt.dst == arch.conv.stackPointer) {
                int64_t c;
                spAdjustOf(stmt.value, c, arch);
                cur += c;
                continue;
            }
            // The fp-setup assign is fully encoded by the alias rewrite:
            // every fp read became `sp + fpOff`, so the def is dead weight.
            if (stmt.kind == StmtKind::Assign && validFp.count(stmt.dst) &&
                stmt.value) {
                int64_t fc;
                if ((stmt.value->kind == Expr::Kind::Reg &&
                     stmt.value->reg == arch.conv.stackPointer) ||
                    spAdjustOf(stmt.value, fc, arch))
                    continue;
            }
            if (stmt.kind == StmtKind::Store) {
                int64_t off;
                bool promoted = false;
                // Masked stores are per-lane conditional writes: they can
                // never become an unconditional slot-register assign.
                if (!stmt.mask) {
                for (const auto& [r, fo] : validFp) {
                    if (fpOffsetOf(stmt.addr, r, fo, off, arch) &&
                        promotable(off, stmt.width)) {
                        Stmt promoted_ = Stmt::makeAssign(
                            slotReg(static_cast<int>(off), arch), rewrite(stmt.value, cur));
                        promoted_.insnAddr = stmt.insnAddr;
                        kept.push_back(std::move(promoted_));
                        promoted = true;
                        break;
                    }
                }
                if (!promoted && spOffsetOf(stmt.addr, cur, off, arch) &&
                    promotable(off, stmt.width)) {
                    Stmt promoted_ = Stmt::makeAssign(
                        slotReg(static_cast<int>(off), arch), rewrite(stmt.value, cur));
                    promoted_.insnAddr = stmt.insnAddr;
                    kept.push_back(std::move(promoted_));
                    promoted = true;
                }
                }
                if (promoted) continue;
                stmt.addr = rewrite(stmt.addr, cur);
                stmt.value = rewrite(stmt.value, cur);
                stmt.mask = rewrite(stmt.mask, cur);
            } else if (stmt.kind == StmtKind::Assign) {
                stmt.value = rewrite(stmt.value, cur);
            } else if (stmt.kind == StmtKind::Call) {
                stmt.callee = rewrite(stmt.callee, cur);
                stmt.cond = rewrite(stmt.cond, cur);
                for (auto& arg : stmt.args) arg = rewrite(arg, cur);
            }
            kept.push_back(std::move(stmt));
        }
        fn.blocks[i].stmts = std::move(kept);
        fn.blocks[i].term.cond = rewrite(fn.blocks[i].term.cond, cur);
        fn.blocks[i].term.targetExpr = rewrite(fn.blocks[i].term.targetExpr, cur);
        fn.blocks[i].term.switchIndex = rewrite(fn.blocks[i].term.switchIndex, cur);
        fn.blocks[i].term.retVal = rewrite(fn.blocks[i].term.retVal, cur);
    }

    // Phase 4: eliminate closed save/restore pairs. A slot S and a real
    // register R form one when every write of S is `S = R`, every read of S
    // is `R = S`, every write of R is `R = S`, and every read of R is `S = R`.
    // In C, R is a local that calls do not clobber, so the pair is pure
    // machine-level prologue/epilogue noise. Any other use keeps the slot.
    std::unordered_set<Addr> fnStarts;
    for (const auto& b : fn.blocks) fnStarts.insert(b.start);
    for (const auto& [off, width] : slotWidth) {
        const uint32_t S = slotReg(off, arch);
        int R = -1;
        bool closed = true;
        for (const auto& block : fn.blocks) {
            for (const auto& stmt : block.stmts) {
                if (stmt.kind == StmtKind::Assign && stmt.dst == S) {
                    if (stmt.value && stmt.value->kind == Expr::Kind::Reg &&
                        arch.regs.isInt(stmt.value->reg) && stmt.value->reg != arch.conv.stackPointer) {
                        const int r = static_cast<int>(stmt.value->reg);
                        if (R == -1) R = r;
                        else if (R != r) closed = false;
                    } else {
                        closed = false;
                    }
                }
            }
        }
        if (!closed || R == -1) continue;
        const uint32_t Ru = static_cast<uint32_t>(R);
        for (const auto& block : fn.blocks) {
            for (const auto& stmt : block.stmts) {
                if (stmt.kind == StmtKind::Assign) {
                    const bool valIsS = stmt.value && stmt.value->kind == Expr::Kind::Reg && stmt.value->reg == S;
                    const bool valIsR = stmt.value && stmt.value->kind == Expr::Kind::Reg && stmt.value->reg == Ru;
                    if (stmt.dst == Ru) {
                        if (!valIsS) closed = false;
                    } else if (stmt.dst == S) {
                        if (!valIsR) closed = false;
                    } else if (exprReadsReg(stmt.value, S) || exprReadsReg(stmt.value, Ru)) {
                        closed = false;
                    }
                } else if (stmt.kind == StmtKind::Store) {
                    if (exprReadsReg(stmt.addr, S) || exprReadsReg(stmt.addr, Ru) ||
                        exprReadsReg(stmt.value, S) || exprReadsReg(stmt.value, Ru) ||
                        exprReadsReg(stmt.mask, S) || exprReadsReg(stmt.mask, Ru)) {
                        closed = false;
                    }
                } else if (stmt.kind == StmtKind::Call) {
                    if (exprReadsReg(stmt.callee, S) || exprReadsReg(stmt.callee, Ru) ||
                        exprReadsReg(stmt.cond, S) || exprReadsReg(stmt.cond, Ru)) closed = false;
                    for (const auto& arg : stmt.args) {
                        if (exprReadsReg(arg, S) || exprReadsReg(arg, Ru)) closed = false;
                    }
                    // Implicit ABI reads: arg slots the args vector does
                    // not cover (argCount tail / null exprs) still read a0+j.
                    const int cnt = stmt.argCount >= 0 ? std::min(stmt.argCount, 8)
                                                      : static_cast<int>(stmt.args.size());
                    for (int j = 0; j < cnt; ++j) {
                        if ((j >= static_cast<int>(stmt.args.size()) || !stmt.args[j]) &&
                            (arch.conv.intArgRegAt(j) == Ru ||
                             arch.conv.intArgRegAt(j) == S)) {
                            closed = false;
                        }
                    }
                } else if (stmt.kind == StmtKind::Syscall) {
                    // Kernel syscalls implicitly read their ABI argument set.
                    std::unordered_set<uint32_t> sysReads;
                    collectSyscallReads(stmt.syscallNum, sysReads, arch,
                                stmt.syscallArgCount);
                    for (uint32_t r : sysReads) {
                        if (r == Ru || r == S) closed = false;
                    }
                }
            }
            const bool condLeaves =
                block.term.kind == TermKind::CondJump &&
                (!fnStarts.count(block.term.target) ||
                 !fnStarts.count(block.term.fallthrough));
            std::unordered_set<uint32_t> termReads;
            collectTermReadsAll(block.term, termReads, condLeaves, arch);
            if (termReads.count(S) || termReads.count(Ru)) closed = false;
        }
        if (!closed) continue;
        for (auto& block : fn.blocks) {
            std::vector<Stmt> kept;
            kept.reserve(block.stmts.size());
            for (auto& stmt : block.stmts) {
                if (stmt.kind == StmtKind::Assign && (stmt.dst == S || stmt.dst == Ru)) continue;
                kept.push_back(std::move(stmt));
            }
            block.stmts = std::move(kept);
        }
    }

    // Phase 5: propagate slot values and sweep what became dead.
    simplifyFunction(fn, arch);
}

}  // namespace dc
