#include "passes_internal.hpp"
#include "bounds_dnf.hpp"
#include "dc/arch_backend.hpp"
#include "dc/smt.hpp"
#include "dc/smt_expr.hpp"

#include <optional>
#include <span>
#include <cstdio>
#include <cstdlib>

namespace dc {
using namespace detail;

namespace {
// True when some Load node inside e reads the given register anywhere in
// its address expression — the movslq writeback idiom, where the load
// address uses the index register the same assign then overwrites.
bool writebackOfIndexedLoad(const ExprPtr& e, uint32_t reg, int depth) {
    if (!e || depth > 24) return false;
    if (e->kind == Expr::Kind::Load) {
        std::unordered_set<uint32_t> rd;
        collectReads(e->lhs, rd);
        if (rd.count(reg)) return true;
    }
    if (writebackOfIndexedLoad(e->lhs, reg, depth + 1) ||
        writebackOfIndexedLoad(e->rhs, reg, depth + 1) ||
        writebackOfIndexedLoad(e->selElse, reg, depth + 1)) return true;
    for (const auto& a : e->args)
        if (writebackOfIndexedLoad(a, reg, depth + 1)) return true;
    return false;
}
}  // namespace
// The DNF bound helpers used by the guard-chain attempt below
// (BoundAlt/BoundAlts, collectBoundLeaf, collectBoundsDnfRec,
// collectBoundsDnf, normalizeRanges) live in detail:: via
// bounds_dnf.hpp — shared with src/ir_path_emu.cpp's call-table guard
// proofs.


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


// ---------------------------------------------------------------------------
// Deep guard-chain collection (Attempt B support)
// ---------------------------------------------------------------------------

// Node count of an expression tree, saturated at `cap`. Used only as a
// cheapness budget for guard links, so an exact count past the cap is
// unnecessary; pathological depth reports as expensive.
size_t exprSizeCapped(const ExprPtr& e, size_t cap, int depth = 0) {
    if (!e || cap == 0) return 0;
    if (depth > 48) return cap;
    size_t n = 1;
    auto add = [&](const ExprPtr& c) {
        if (n < cap) n += exprSizeCapped(c, cap - n, depth + 1);
    };
    add(e->lhs);
    add(e->rhs);
    add(e->selElse);
    for (const auto& a : e->args) add(a);
    return n;
}

// Adaptive bounds for the deep guard-chain walk below. The link cap keeps
// the DNF cross-product / freshness-window work in Attempt B bounded
// (collectBoundsDnf itself caps alternatives at kBoundsDnfMaxAlts and the
// per-guard intersection at 64); the cost budget makes the widening
// adaptive — long runs of trivial compare blocks are admitted, while a
// chain whose guards carry heavy bodies or huge conditions stops early,
// leaving a still-valid shorter prefix.
constexpr int kMaxGuardChainLinks = 16;
constexpr size_t kMaxGuardChainCost = 64;
constexpr size_t kGuardChainCondSizeCap = 128;

// Walks backwards from the dispatch block through CondJump predecessors
// that all share one "other" (default-side) successor, collecting the
// guard chain outermost-first. This mirrors collectGuardChain
// (detail_recovery.cpp) — identical candidate scan, shared-default
// requirement, and sole-predecessor domination proof — but replaces the
// fixed 4-step cap with the adaptive link/cost budgets above. Every proof
// obligation is unchanged; only the size bound moved. Returns false when
// no guard exists or the structure is ambiguous.
bool collectGuardChainDeep(Function& fn, BasicBlock& dispatch,
                           const std::unordered_map<Addr, int>& blockAt,
                           std::vector<GuardStep>& guards, Addr& defaultAddr,
                           const ArchInfo& arch) {
    (void)arch;  // kept for signature parity with collectGuardChain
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
    size_t costLeft = kMaxGuardChainCost;
    std::vector<GuardStep> rev;  // collected innermost-first
    for (int step = 0; step < kMaxGuardChainLinks; ++step) {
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
        // Adaptive cost gate: a link whose statements + condition size
        // exceed the remaining budget ends the walk. The collected prefix
        // is still a valid guard chain (the structural validation below
        // never required the outermost link's own predecessors), so this
        // is a conservative shorten, not a reject.
        const size_t linkCost =
            g->stmts.size() +
            exprSizeCapped(g->term.cond, kGuardChainCondSizeCap);
        if (linkCost > costLeft) break;
        costLeft -= linkCost;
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


namespace {

// Cap on block splits recoverSwitches may perform while promoting
// non-leader table targets. recoverSwitches reserves exactly this much
// spare capacity in fn.blocks up front, so the push_backs below never
// reallocate and every BasicBlock*/Terminator&/stmt-vector pointer held
// across commitSwitch stays valid; targets past the cap keep the old
// blockAt veto.
constexpr size_t kMaxLeaderSplits = 256;

// Attempt D (SMT) budgets: at most this many solver-backed dispatch
// proofs per function, each check() capped at kSmtTimeoutMs. BV queries
// here are tiny; the caps only guard against pathological cases.
constexpr int kMaxSmtProvers = 6;
constexpr unsigned kSmtTimeoutMs = 100;

// Split the block strictly containing `addr` into a head [start,addr)
// and a tail [addr,end) at an instruction boundary, making `addr` a
// block leader. Jump-table entries can point into the middle of a block
// — shared-tail case entries that fall through into the next case's
// code are the common shape — and every recovery attempt vetoes on
// `!blockAt.count(target)`. This is the semantics-preserving fix: the
// head keeps its statements and gains an unconditional Jump to the
// tail; the tail inherits the original terminator, successors, and the
// disasm lines of its instructions.
//
// Returns false — leaving the CFG untouched — unless every proof
// obligation holds:
//   * `addr` lies strictly inside exactly one block (already a leader,
//     inside a gap between blocks, or ambiguous overlap all veto),
//   * the host is not in `prot` — the dispatch block and the guard
//     blocks a commit is about to collapse, whose stmt vectors back
//     the live freshness windows,
//   * every stmt carries a nonzero insnAddr forming a non-decreasing
//     sequence, and the first stmt at-or-after `addr` starts exactly at
//     `addr`: the target instruction produced surviving IR. A target at
//     a stmt-less instruction (nop/fence) or mid-instruction stays
//     vetoed — conservative, never wrong,
//   * when the block carries disasm provenance, re-decoding [start,end)
//     lands exactly on `addr`, ends at `end`, and consumes exactly
//     disasm.size() instructions — pinning the disasm line split against
//     the real byte stream.
bool splitBlockAtLeader(Function& fn, const ProgramView& elf,
                        const ArchInfo& arch,
                        std::unordered_map<Addr, int>& blockAt, Addr addr,
                        const std::unordered_set<const BasicBlock*>& prot) {
    BasicBlock* host = nullptr;
    for (auto& b : fn.blocks) {
        if (addr > b.start && addr < b.end) {
            if (host) return false;  // overlapping extents: ambiguous
            host = &b;
        }
    }
    if (!host || prot.count(host)) return false;

    // Locate the statement cut. insnAddr is the producing instruction's
    // pc (0 = unattributable/synthetic), so a nonzero non-decreasing
    // sequence with a stmt starting exactly at `addr` proves an
    // instruction boundary that produced IR.
    const std::vector<Stmt>& hstmts = host->stmts;
    size_t cut = hstmts.size();
    bool termEntry = false;
    {
        Addr prev = 0;
        for (size_t i = 0; i < hstmts.size(); ++i) {
            const Addr a = hstmts[i].insnAddr;
            if (a == 0 || (i != 0 && a < prev)) return false;
            prev = a;
            if (a >= addr) {
                if (a != addr) return false;
                cut = i;
                break;
            }
        }
        if (cut == hstmts.size()) {
            // No stmt-producing instruction starts at addr: the split point
            // is the host's terminator instruction itself (gcc targets a
            // shared `ret` directly for empty cases). Splitting here means
            // DUPLICATING the terminator: the head keeps its own copy (its
            // path executes the head statements then the terminator), and
            // the tail is a statementless block whose only content is the
            // terminator copy — entering at addr skips the head entirely.
            // Terminators are pure control-flow + value reads, so the
            // duplication is semantically exact, and SSA renaming gives the
            // two copies the correct per-path reaching versions. Emission
            // resolves each case arm through its own target block, so the
            // empty-case arm prints the tail's unmodified values.
            termEntry = true;
        }
    }

    // Disasm provenance is one line per decoded instruction; re-decode
    // the host extent to find the line split and re-verify the boundary
    // against the actual byte stream (same fetch/decode discipline as
    // buildFunction).
    size_t headLines = 0;
    bool boundaryProven = false;
    if (!host->disasm.empty()) {
        const IArchBackend* backend = backendFor(elf.arch());
        if (!backend) return false;
        const size_t maxFetch = backend->maxInsnBytes();
        const size_t minFetch = backend->minInsnBytes();
        Addr pc = host->start;
        size_t total = 0;
        bool hit = false;
        while (pc < host->end) {
            std::optional<std::span<const uint8_t>> bytes;
            size_t want = std::min<size_t>(
                maxFetch, static_cast<size_t>(host->end - pc));
            for (; want >= minFetch; --want) {
                bytes = elf.view(pc, want);
                if (bytes) break;
            }
            if (!bytes || bytes->empty()) return false;
            const auto dec = backend->decode(*bytes, pc);
            if (!dec.ok) return false;
            const uint32_t len = dec->insn.length != 0
                                     ? dec->insn.length
                                     : static_cast<uint32_t>(dec->bytes.size());
            if (len == 0) return false;
            if (pc == addr) {
                hit = true;
            } else if (pc < addr) {
                ++headLines;
            } else if (!hit) {
                return false;  // addr lies inside an instruction
            }
            // pc > addr with hit already set: a tail instruction, not
            // counted toward the head's disasm lines.
            pc = maskAddr(pc + len, arch.addrBits);
            ++total;
        }
        if (!hit || pc != host->end || total != host->disasm.size())
            return false;
        boundaryProven = true;
    }
    if (termEntry && !boundaryProven) {
        // The terminator-entry duplication is only sound when addr is a
        // proven instruction boundary: the stmt scan necessarily leaves
        // cut == size for BOTH the true terminator-entry shape AND any
        // mid-instruction/provenance-less target, and only the re-decode
        // distinguishes them. Without disasm provenance there is no
        // evidence the target is the terminator — leave it unrecovered.
        return false;
    }

    const int tailId = static_cast<int>(fn.blocks.size());
    BasicBlock tail;
    tail.id = tailId;
    tail.start = addr;
    tail.end = host->end;
    tail.stmts.assign(
        std::make_move_iterator(host->stmts.begin() +
                                static_cast<std::ptrdiff_t>(cut)),
        std::make_move_iterator(host->stmts.end()));
    host->stmts.resize(cut);
    if (!host->disasm.empty()) {
        tail.disasm.assign(
            host->disasm.begin() + static_cast<std::ptrdiff_t>(headLines),
            host->disasm.end());
        host->disasm.resize(headLines);
    }
    tail.term = host->term;
    tail.succ = host->succ;
    host->end = addr;
    if (!termEntry) {
        Terminator jt;
        jt.kind = TermKind::Jump;
        jt.target = addr;
        host->term = jt;
        host->succ.assign(1, tailId);
    }
    blockAt[addr] = tailId;
    fn.blocks.push_back(std::move(tail));
    return true;
}

}  // namespace


void recoverSwitches(Function& fn, const ProgramView& elf, const ArchInfo& arch) {
    std::unordered_map<Addr, int> blockAt;
    for (const auto& b : fn.blocks) blockAt[b.start] = b.id;

    // Leader splits inside commitSwitch push_back into fn.blocks; the
    // reserve keeps storage stable so no BasicBlock*/Terminator&/stmt
    // pointer held across a commit dangles (ids are append-only, so
    // existing succ/id wiring is untouched).
    if (fn.hasIndirectJump)
        fn.blocks.reserve(fn.blocks.size() + kMaxLeaderSplits);
    size_t splitsDone = 0;

    // Lazily-created solver shared by every Attempt-D proof in this
    // function; `smtProversLeft` bounds how many dispatches may reach it.
    std::optional<SmtSolver> smt;
    int smtProversLeft = kMaxSmtProvers;

    bool switchTmpScanned = false;
    uint32_t nextSwitchTmp = 0;
    auto allocSwitchIndexTemp = [&]() -> uint32_t {
        if (!switchTmpScanned) {
            nextSwitchTmp = nextFreeTmpReg(fn, arch);
            switchTmpScanned = true;
        }
        if (nextSwitchTmp >= 256) return 0;
        return CSE_REG_BASE + nextSwitchTmp;
    };

    bool recoveredAny = false;
    for (auto& block : fn.blocks) {
        Terminator& term = block.term;
        // A conditional indirect (`if (cond) goto *target`) is not a
        // dispatch: its fallthrough edge must survive — skip it.
        if (term.kind != TermKind::IndirectJump || term.isSwitch || term.cond)
            continue;

        // Resolve the target through the block's assignments: propagation does
        // not cache Load results, so targetExpr is usually a bare register.
        // The pair records each reg's last assign statement index — the
        // switch-index freshness check needs the window start.
        std::unordered_map<uint32_t, std::pair<int, ExprPtr>> defs;
        {
            int si = 0;
            for (const auto& s : block.stmts) {
                if (s.kind == StmtKind::Assign) {
                    if (s.dst != arch.conv.zeroReg) defs[s.dst] = {si, s.value};
                } else if (s.kind == StmtKind::Call) {
                    // A call clobbers every caller-saved register: a def
                    // recorded before it can no longer be the value the
                    // terminator reads, so resolving through it would
                    // misclassify the dispatch. Mirrors the reaching-defs
                    // map recoverIrPathSwitches builds (emit.cpp).
                    for (uint32_t r : arch.regs.intIds())
                        if (isCallerSaved(r, arch)) defs.erase(r);
                } else if (s.kind == StmtKind::Syscall) {
                    std::unordered_set<uint32_t> sysDefs;
                    collectSyscallDefs(s.syscallNum, sysDefs, arch);
                    for (uint32_t r : sysDefs) defs.erase(r);
                }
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
        // The hop loop only unwraps the terminator's own register chain;
        // registers INSIDE the resolved expression (a table load's address
        // operands, the index itself) still name scratch temporaries whose
        // defs sit earlier in the same block. When the unsubstituted form
        // does not classify, retry with those registers resolved through
        // the block's composed environment so classifyTableTarget sees the
        // folded `base + idx*4` shape — on raw lifted IR the address is
        // still `Reg(T2)` and classification would otherwise fail until
        // simplifyFunction ran, which is too late for non-leader table
        // targets (their host blocks may already be folded). The fallback
        // keeps the unsubstituted td for every shape that already
        // classified (resolveSwitchIndex/freshness windows depend on the
        // exact index expr), and widens the freshness window to the whole
        // block: the substituted expr observes defs anywhere in it.
        bool targetEnvComposed = false;
        TableDispatch td;
        if (!classifyTableTarget(target, td, arch)) {
            // Prefer substituting the terminator's OWN register expression
            // through the block env: exprEnvFromStmts composes each assign
            // in order, so the env entry for the terminator register is the
            // correctly composed END value. Expanding the raw defs chain
            // first and then substituting is unsound for redefined
            // registers — the inner reads are mid-block values but the env
            // holds end-of-block compositions, double-counting any shared
            // operand (observed: x86-64 movslq+add PIC tables anchored at
            // twice the table base).
            if (term.targetExpr) {
                const auto benv = exprEnvFromStmts(block.stmts, arch);
                ExprPtr direct = substRegEnvTainted(term.targetExpr, benv, arch);
                if (direct && classifyTableTarget(direct, td, arch)) {
                    target = std::move(direct);
                    targetDefIdx = 0;
                    targetEnvComposed = true;
                }
            }
        }
        if (!classifyTableTarget(target, td, arch) && target &&
            !sameExpr(target, term.targetExpr)) {
            // Legacy fallback retained only for shapes the hop expansion
            // already exposed without any redefined-register hazard: the
            // registers in the hopped target must each be defined at most
            // once in this block (single-definition reads are stable, so
            // end-of-block env substitution is sound for them).
            bool multiDef = false;
            std::unordered_map<uint32_t, int> defCount;
            for (const auto& s : block.stmts)
                if (s.kind == StmtKind::Assign) ++defCount[s.dst];
            std::function<bool(const ExprPtr&)> chk = [&](const ExprPtr& e) -> bool {
                if (!e) return true;
                if (e->kind == Expr::Kind::Reg && defCount[e->reg] > 1) return false;
                for (const ExprPtr& c : {e->lhs, e->rhs, e->selElse})
                    if (!chk(c)) return false;
                for (const ExprPtr& a : e->args)
                    if (!chk(a)) return false;
                return true;
            };
            if (chk(target)) {
                const auto benv = exprEnvFromStmts(block.stmts, arch);
                ExprPtr resolved = substRegEnvTainted(target, benv, arch);
                if (resolved && classifyTableTarget(resolved, td, arch)) {
                    target = std::move(resolved);
                    targetDefIdx = 0;
                    targetEnvComposed = true;
                }
            }
        }
        if (!classifyTableTarget(target, td, arch)) {
            // Not a table load — try the tableless affine form.
            if (tryAffineSwitch(block, defs, blockAt, arch)) recoveredAny = true;
            continue;
        }

        // Shared commit for every recovery attempt: validates the proven
        // index interval SET (a sorted list of disjoint inclusive ranges —
        // guards can prove unions like [0,3] U [8,11]), resolves/splits the
        // switch index, verifies freshness, reads the table slots of every
        // proven range only (unproven gaps are never claimed as cases),
        // rewrites the terminator, wires successors, and collapses the
        // guards that the proven ranges subsume.
        auto commitSwitch = [&](const std::vector<std::pair<int64_t, int64_t>>& ranges,
                                Addr defaultAddr,
                                const std::vector<std::pair<BasicBlock*, Addr>>& collapse,
                                const std::vector<const std::vector<Stmt>*>& resolveOrder,
                                const std::vector<std::pair<const std::vector<Stmt>*, size_t>>& freshWin,
                                bool autoDefault,
                                bool rawFallbackOk = false,
                                bool entryTempOk = false) -> bool {
            // Flatten the proven set into the index values whose table
            // slots must be read. Gaps between ranges are deliberately
            // absent: they are unproven and must fall to `default`.
            std::vector<int64_t> slots;
            int64_t total = 0;
            for (const auto& rg : ranges) {
                if (rg.first < 0 || rg.second > 0xFFFFFFFFll || rg.first > rg.second)
                    return false;
                const int64_t c = rg.second - rg.first + 1;
                if (c < 1 || total + c > 1024) return false;
                total += c;
                for (int64_t v = rg.first; v <= rg.second; ++v)
                    slots.push_back(v);
            }
            if (slots.empty()) return false;
            for (const auto& cg : collapse)
                if (!blockAt.count(cg.second)) return false;

            const ResolvedIndex ri = resolveSwitchIndex(td.idx, resolveOrder, arch);
            ExprPtr switchIndex;
            int64_t indexDelta = 0;
            splitSwitchIndex(ri.expr, switchIndex, indexDelta, arch);
            if (!switchIndex) {
                return false;
            }
            auto freshOk = [&](const ExprPtr& e) {
                for (const auto& w : freshWin)
                    if (!switchIndexFresh(e, *w.first, w.second, nullptr, 0, arch))
                        return false;
                return true;
            };
            uint32_t entryIndexTemp = 0;
            ExprPtr entryIndexExpr;
            if (!freshOk(switchIndex)) {
                // Cross-block resolution can produce an index expression
                // whose leaves are clobbered by the very assign that
                // defines it — a rebasing `rsi = rsi - k` is
                // self-referential, so the resolved Sub(rsi,k) form is
                // genuinely stale at the terminator. The RAW dispatch-local
                // index is correct there by construction (it is what the
                // table address itself uses); it only needs its leaves to
                // survive inside the dispatch block.
                //
                // SOUNDNESS GATE: this fallback is only permitted when the
                // calling attempt proved its bounds against the value the
                // raw index denotes at the terminator — concretely the
                // Attempt-A path that parsed the guard against td.idx
                // composed through the guard's own env: that composition IS
                // the raw index register's end-of-guard value, the
                // syntactic parse match against the guard operand proves it
                // equals the constrained cmp-time value, and the
                // dispatch-block freshness check below carries it unchanged
                // to the terminator. Every other attempt proves bounds on
                // resolved/split forms whose link to the raw register does
                // not exist — the stale-index soundness fixture is exactly
                // that counterexample — so they keep the hard veto.
                if (!rawFallbackOk) return false;
                ExprPtr rawIndex;
                int64_t rawDelta = 0;
                splitSwitchIndex(td.idx, rawIndex, rawDelta, arch);
                const bool rawFresh =
                    rawIndex &&
                    switchIndexFresh(rawIndex, block.stmts, 0, nullptr, 0, arch);
                bool useRaw = rawFresh;
                if (!rawFresh) {
                    // Idempotent-rebase exception: the movzbl byte-index
                    // idiom rewrites the index register inside the dispatch
                    // block itself, so NO rdi-referencing form can pass the
                    // naive leaf-clobber freshness check. But the rebase is
                    // a no-op on the extracted value — zext8(zext8(x)) is
                    // zext8(x) — so the index denotes the same value whether
                    // read before or after the block's assignments, and the
                    // printed expression is correct under ANY emission
                    // simplification of the rebase. Proof: compose the raw
                    // index through the block's end-of-block env (expressing
                    // the terminator value in pre-block terms); if the
                    // composed form canonicalizes back to the raw form, the
                    // extraction is invariant under the rebase.
                    const auto benv = exprEnvFromStmts(block.stmts, arch);
                    ExprPtr composed = substRegEnvTainted(rawIndex, benv, arch);
                    const bool idempotent =
                        composed &&
                        sameExpr(canonIdxCmpOp(composed),
                                 canonIdxCmpOp(rawIndex));
                    useRaw = idempotent;
                }
                if (useRaw) {
                    switchIndex = rawIndex;
                    indexDelta = rawDelta;
                } else {
                    // Env-composed indices are written over dispatch-entry
                    // registers. When the dispatch later reuses one of those
                    // registers as the jump-target scratch (the x86-64
                    // movzbl/movslq/add sequence commonly does this in one
                    // GPR), no terminator expression can name the index any
                    // longer — but the value is still well defined at block
                    // entry. Materialize it into a fresh tmp_N before the
                    // block's first statement and switch on that temp.
                    //
                    // The proof-print link remains the original one: the
                    // calling attempt had to prove its bound about this
                    // exact td.idx value (entryTempOk), the target had to
                    // classify through the block-entry-composed env, and
                    // resolution must not have rewritten td.idx into some
                    // other block's program-point terms. Without all three
                    // this would be the stale-index miscompile the freshness
                    // gate exists to reject.
                    const bool entryTerms = targetEnvComposed &&
                                            sameExpr(ri.expr, td.idx);
                    ExprPtr captureExpr;
                    if (entryTerms) {
                        captureExpr = switchIndex;
                    } else if (entryTempOk && td.idx &&
                               td.idx->kind == Expr::Kind::Reg) {
                        // Rebased-in-guard form: resolution rewrote the
                        // index into guard-entry terms, so materializing
                        // the resolved expression at dispatch entry would
                        // misread. But a bare-register td.idx is itself
                        // the correct entry-time index: the attempt parsed
                        // td.idx composed through the guard env
                        // (entryTempOk), proving the guard-constrained
                        // value IS this register's end-of-guard value, and
                        // the guard edge reaches the dispatch directly, so
                        // the register holds exactly that value at block
                        // entry. Sound only while nothing in the dispatch
                        // rewrites the register before the table load
                        // reads it — accept the writeback-of-the-load
                        // itself (the movslq collision this path exists
                        // for) but reject any earlier clobber.
                        bool clobberedBeforeLoad = false;
                        bool seenWriteback = false;
                        for (const auto& s : block.stmts) {
                            if (seenWriteback) break;
                            if (s.kind != StmtKind::Assign ||
                                s.dst != td.idx->reg) continue;
                            if (s.value &&
                                writebackOfIndexedLoad(s.value,
                                                       td.idx->reg, 0)) {
                                seenWriteback = true;
                            } else {
                                clobberedBeforeLoad = true;
                                break;
                            }
                        }
                        if (!clobberedBeforeLoad) captureExpr = td.idx;
                    }
                    if (!entryTempOk || !captureExpr || !isPure(captureExpr))
                        return false;
                    entryIndexTemp = allocSwitchIndexTemp();
                    if (!entryIndexTemp) return false;
                    entryIndexExpr = captureExpr;
                    switchIndex = Expr::makeReg(entryIndexTemp);
                }
            }

            // Read every proven slot first so an automatic default can be
            // the modal target (the compiler's default-fill entry).
            std::vector<Addr> tgts;
            tgts.reserve(slots.size());
            for (int64_t slot : slots) {
                // Table address arithmetic in 64 bits: a `base` near the top
                // of the 32-bit space must not wrap into a readable address.
                const uint64_t entryAddr = static_cast<uint64_t>(td.base) +
                                           static_cast<uint64_t>(slot) * td.entryBytes;
                // The slot address must fit the image's address space
                // (32-bit tables reject entries past 4 GiB; RV64 allows
                // the full 64-bit range).
                if (arch.addrBits < 64 && (entryAddr >> arch.addrBits) != 0)
                    return false;
                const auto word = detail::readTableWord(elf, entryAddr,
                                                        td.entryBytes);
                if (!word) {
                    return false;
                }
                // Address-width wrap: anchor+entry was machine-word
                // arithmetic (32-bit on RV32, 64-bit on 64-bit targets).
                uint64_t entry = *word;
                if (td.signEntries && td.entryBytes < 8) {
                    const unsigned sb = td.entryBytes * 8;
                    const uint64_t signBit = 1ull << (sb - 1);
                    if (entry & signBit)
                        entry |= ~0ull << sb;
                }
                tgts.push_back(td.offsetTable
                    ? maskAddr(td.anchor + static_cast<Addr>(entry), arch.addrBits)
                    : maskAddr(static_cast<Addr>(entry), arch.addrBits));
            }

            // Non-leader table targets: a proven slot can point strictly
            // inside a block (shared-tail case entries that fall through
            // into the next case's code). Promote such addresses to real
            // leaders by splitting their host block at the instruction
            // boundary — semantics-preserving, and the only change needed
            // for the blockAt checks below to admit them as arms. The
            // dispatch block and the collapse guards are protected: their
            // stmt vectors back the freshness windows. Anything
            // unsplittable keeps the old veto.
            {
                std::vector<Addr> uniq = tgts;
                std::sort(uniq.begin(), uniq.end());
                uniq.erase(std::unique(uniq.begin(), uniq.end()),
                           uniq.end());
                bool needsSplit = false;
                for (Addr t : uniq)
                    if (!blockAt.count(t)) { needsSplit = true; break; }
                if (needsSplit) {
                    std::unordered_set<const BasicBlock*> prot;
                    prot.insert(&block);
                    for (const auto& cg : collapse) prot.insert(cg.first);
                    for (Addr t : uniq) {
                        if (splitsDone >= kMaxLeaderSplits) break;
                        if (blockAt.count(t)) continue;
                        if (splitBlockAtLeader(fn, elf, arch, blockAt, t,
                                               prot))
                            ++splitsDone;
                    }
                }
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
            if (!blockAt.count(defAddr)) {
                return false;
            }

            std::vector<std::pair<int64_t, Addr>> cases;
            for (size_t i = 0; i < slots.size(); ++i) {
                const Addr tgt = tgts[i];
                // Slots already targeting the default arm are covered by it:
                // skipping them keeps sparse/ranged tables from emitting
                // duplicate `case` labels to the same body.
                if (tgt == defAddr) continue;
                if (!blockAt.count(tgt)) {
                    return false;
                }
                const uint32_t v = static_cast<uint32_t>(slots[i]);
                const uint32_t caseBits = v - static_cast<uint32_t>(indexDelta);
                cases.emplace_back(static_cast<int64_t>(static_cast<int32_t>(caseBits)), tgt);
            }
            if (cases.empty()) return false;

            if (entryIndexTemp) {
                block.stmts.insert(block.stmts.begin(),
                                   Stmt::makeAssign(entryIndexTemp, entryIndexExpr));
                ++nextSwitchTmp;
            }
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
                // The raw lifted guard compares a scratch register
                // (`sltiu t0, idx, n; beq t0, zero`) — resolve the
                // condition through the guard's own assignments so the
                // bound parses before simplifyFunction folds the pair.
                // Recovery must happen this early: a table target that is
                // not yet a block leader needs its host block split while
                // the per-instruction statements (and their insnAddr
                // provenance) still exist — post-simplify the case bodies
                // may already be folded into a single return and the split
                // boundary is unrecoverable.
                ExprPtr guardCond = guard->term.cond;
                if (guardCond) {
                    const auto genv = exprEnvFromStmts(guard->stmts, arch);
                    guardCond = substRegEnvTainted(guardCond, genv, arch);
                }
                if (ExprPtr norm = normalizeUnsignedGuardCmp(guardCond))
                    guardCond = std::move(norm);
                // The guard's comparison operands are env-COMPOSED values
                // (the substitution above), but td.idx is the raw index
                // shape from the dispatch block — when the index is
                // rebased inside the guard block (`sub $0xbd,%esi` before
                // `cmp $0x7` — the dominant gcc form), the raw register
                // and the composed operand are syntactically different
                // even though they denote the same value. Parse against
                // the index composed through the SAME guard env first so
                // both sides construct identically; fall back to the raw
                // form for guards whose operands never compose.
                bool parsed = false;
                bool parsedComposed = false;
                {
                    const auto genv2 = exprEnvFromStmts(guard->stmts, arch);
                    if (ExprPtr composed = substRegEnvTainted(td.idx, genv2, arch)) {
                        parsed = parseSwitchBound(guardCond, composed, count,
                                                  trueInRange, arch);
                        parsedComposed = parsed;
                    }
                }
                if (!parsed)
                    parsed = parseSwitchBound(guardCond, td.idx, count,
                                              trueInRange, arch);
                if (parsed && count >= 2 && count <= 1024) {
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
                        if (commitSwitch({{0, count - 1}}, defaultAddr,
                                         {{guard, block.start}}, order, fw, false,
                                         parsedComposed, parsedComposed))
                            continue;
                    }
                     else if (edgeOk && defaultAddr != 0) {
                        // External default: the guard out-of-range edge leaves
                        // the function (gcc cold-split parts are separate
                        // symbols). Keep the guard as the range-enforcing
                        // conditional predecessor and recover with autoDefault:
                        // the modal table target fills the semantically-dead
                        // default arm, sound because the preserved guard still
                        // proves every dispatch-reaching index in range.
                        const std::vector<const std::vector<Stmt>*> order = {&guard->stmts};
                        const ResolvedIndex ri = resolveSwitchIndex(td.idx, order, arch);
                        std::vector<std::pair<const std::vector<Stmt>*, size_t>> fw;
                        if (ri.seg >= 0) {
                            fw = {{&guard->stmts, ri.stmt}, {&block.stmts, 0}};
                        } else if (targetDefIdx >= 0) {
                            fw = {{&block.stmts, static_cast<size_t>(targetDefIdx)}};
                        }
                        if (commitSwitch({{0, count - 1}}, 0, {}, order, fw, true,
                                         parsedComposed, parsedComposed))
                            continue;
                    }
                }
            }
        }

        // ---- Attempt B: guard chain proving an index range SET ----
        // Compilers emit multi-way range checks as several conditional blocks
        // (`if (a < 5) goto D; if (a >= 9) goto D;`), as unsigned wraps that
        // parseSwitchBound cannot read, or as a single disjunctive guard
        // (`a <=u 3 || (a >=u 8 && a <=u 11)`) proving a UNION of ranges.
        // collectBoundsDnf keeps every proven alternative; the guard-chain
        // intersection is distributed over the alternatives and each merged
        // conjunction folds to one interval, so the proven set is a sorted
        // list of disjoint intervals. Every guard is then redundant and
        // collapses into the dispatch.
        {
            std::vector<GuardStep> guards;
            Addr defAddr = 0;
            // Deep variant: same proof as collectGuardChain but with an
            // adaptive link/cost budget instead of the fixed 4-link cap.
            if (collectGuardChainDeep(fn, block, blockAt, guards, defAddr, arch)) {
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
                bool ok = value != nullptr;
                // The proven set is the INTERSECTION over guards of each
                // guard's DNF union. Intersection distributes over the
                // unions, so `proven` accumulates one merged RawBound
                // conjunction per combination: for purely conjunctive
                // guards this degenerates to the single concatenated bound
                // list the old interval-only code folded, while a
                // disjunctive guard multiplies the alternatives. Every
                // combination must fold through boundsToIndexRange —
                // dropping or partially folding one would shrink the
                // proven set and misroute real cases to default.
                BoundAlts proven(1);
                for (const GuardStep& gs : guards) {
                    if (!ok) break;
                    BoundAlts alts;
                    if (!collectBoundsDnf(gs.block->term.cond,
                                          gs.continueOnTaken, td.idx, ri.expr,
                                          value, alts, arch)) {
                        ok = false;
                        break;
                    }
                    BoundAlts next;
                    for (const auto& p : proven) {
                        for (const auto& a : alts) {
                            BoundAlt m = p;
                            m.insert(m.end(), a.begin(), a.end());
                            next.push_back(std::move(m));
                            if (next.size() > 64) { ok = false; break; }
                        }
                        if (!ok) break;
                    }
                    if (!ok || next.empty()) { ok = false; break; }
                    proven = std::move(next);
                }
                std::vector<std::pair<int64_t, int64_t>> ranges;
                if (ok) {
                    for (const auto& alt : proven) {
                        int64_t lo = 0, hi = -1;
                        if (!boundsToIndexRange(alt, delta, lo, hi, arch)) {
                            ok = false;
                            break;
                        }
                        ranges.push_back({lo, hi});
                    }
                    if (ok) {
                        normalizeRanges(ranges);
                        if (ranges.empty()) ok = false;
                    }
                }
                if (ok) {
                    // Leaf stability is needed from each guard's condition to
                    // the terminator — but only from the index DEF onward.
                    // `order` is reverse execution order (dispatch first,
                    // outermost guard last), so positions before ri.seg run
                    // after the def, ri.seg contributes [ri.stmt, end), and
                    // later positions ran before the def and cannot stale
                    // the printed expr. The previous guards[1..]+dispatch
                    // window had two defects: it never covered the
                    // outermost guard's post-def tail (a leaf rewritten
                    // there left a stale index expr — a miscompile), and it
                    // checked earlier-running guards whose writes the index
                    // def legitimately observes (a false reject).
                    std::vector<std::pair<const std::vector<Stmt>*, size_t>> fw;
                    if (ri.seg >= 0) {
                        for (int p = 0; p < ri.seg; ++p)
                            fw.push_back({order[static_cast<size_t>(p)], 0});
                        fw.push_back({order[static_cast<size_t>(ri.seg)], ri.stmt});
                    } else {
                        for (size_t i = 1; i < guards.size(); ++i)
                            fw.push_back({&guards[i].block->stmts, 0});
                        fw.push_back({&block.stmts, 0});
                    }
                    std::vector<std::pair<BasicBlock*, Addr>> collapse;
                    for (size_t i = 0; i < guards.size(); ++i)
                        collapse.push_back({guards[i].block,
                            i + 1 < guards.size() ? guards[i + 1].block->start
                                                   : block.start});
                    if (commitSwitch(ranges, defAddr, collapse, order, fw, false))
                        continue;
                }
            }
        }

        // Width-bounded forms are the same proof in a different syntax:
        // ZeroExt(Extract(x, 0, w)) and bare Extract(x, 0, w) both land in
        // [0, 2^w - 1] for any x — the movzbl/byte-index table idiom never
        // materializes an And.
        auto widthBoundOf = [](const ExprPtr& e) -> int64_t {
            if (!e) return -1;
            const ExprPtr* x = nullptr;
            if (e->kind == Expr::Kind::ZeroExt && e->lhs &&
                e->lhs->kind == Expr::Kind::Extract)
                x = &e->lhs;
            else if (e->kind == Expr::Kind::Extract)
                x = &e;
            if (!x || !*x || (*x)->loBit != 0) return -1;
            const int w = static_cast<int>((*x)->bits);
            if (w < 1 || w > 10) return -1;
            return (1ll << w) - 1;
        };
        // ---- Attempt C: mask/width-bounded index ----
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
            int64_t widthBound = -1;
            if (!idxE || idxE->kind != Expr::Kind::Bin ||
                idxE->binOp != BinOp::And)
                widthBound = widthBoundOf(idxE);
            if (widthBound >= 0) {
                const int64_t m = widthBound;
                {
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
                    // rawFallbackOk: the width proof is value-agnostic — ANY
                    // w-bit extraction lands in [0, 2^w-1] by construction,
                    // so the bound holds for whatever value the raw index
                    // denotes at the terminator (the movzbl idiom rebases
                    // the index register inside the dispatch block).
                    if (commitSwitch({{0, m}}, guardDef, {}, {&block.stmts}, fw, autoDef,
                                     true, widthBoundOf(td.idx) == m))
                        recoveredAny = true;
                }
            } else if (idxE && idxE->kind == Expr::Kind::Bin && idxE->binOp == BinOp::And) {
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
                        if (commitSwitch({{0, m}}, guardDef, {}, {&block.stmts}, fw, autoDef))
                            recoveredAny = true;
                    }
                }
            }
        }

        // ---- Attempt D: SMT (Z3) bound proof ----
        // Last resort for dispatches every syntactic prover rejected:
        // ask the solver whether the dominating guard conditions — or,
        // with no provable guard chain, the index expression alone —
        // prove `idx < K` for some K <= 1024. Only Unsat answers are
        // trusted; Sat, Unknown (timeout), and untranslatable expressions
        // all leave the terminator untouched. The proven set is always
        // the single interval [0, K-1]: BV indices are unsigned, so no
        // lower bound is needed. Soundness rests on two facts: guard
        // conditions are asserted only on the edge polarity that reaches
        // this dispatch (the same domination proof Attempt B relies on),
        // and under-constraining — Reg leaves the env substitution left
        // free — only enlarges the model set, never shrinks it.
        if (!term.isSwitch && smtProversLeft > 0) {
            if (!smt) {
                auto sr = SmtSolver::create();
                if (sr.ok) {
                    sr.value.setTimeoutMs(solverTimeoutMs(kSmtTimeoutMs));
                    smt.emplace(std::move(sr.value));
                }
            }
            if (smt) {
                --smtProversLeft;
                const unsigned word = wordBits(arch);

                // Same dominating-chain collection as Attempt B. When it
                // fails the proof runs with an EMPTY path condition —
                // valid only for index expressions that are bounded for
                // every input (e.g. `x % 8`), which is exactly the case
                // the syntactic provers cannot see either.
                std::vector<GuardStep> sguards;
                Addr sdef = 0;
                const bool haveChain = collectGuardChainDeep(
                    fn, block, blockAt, sguards, sdef, arch);
                // collectGuardChainDeep leaves its (structurally
                // UNVALIDATED) candidate chain in `sguards` when it
                // returns false — the assign happens before the sole-
                // predecessor check. Attempt B never sees this because
                // it only reads `guards` on success; here the stale
                // entries must be dropped or their polarities would be
                // asserted for a chain that does not dominate the
                // dispatch — a vacuous, unsound proof.
                if (!haveChain) {
                    sguards.clear();
                    sdef = 0;
                }

                // `order` is reverse execution order (dispatch first,
                // guards innermost-first) — identical to Attempt B so
                // commitSwitch resolves the same index expression the
                // proof was made about.
                std::vector<const std::vector<Stmt>*> sorder;
                sorder.push_back(&block.stmts);
                if (haveChain) {
                    for (auto it = sguards.rbegin(); it != sguards.rend();
                         ++it)
                        sorder.push_back(&it->block->stmts);
                }
                const ResolvedIndex sri =
                    resolveSwitchIndex(td.idx, sorder, arch);

                // Compose register environments along the EXECUTION path
                // (outermost guard -> ... -> innermost -> dispatch) so
                // every expression handed to the solver is written over
                // chain-entry registers. Per-block substitution alone
                // would leave Reg(r) leaves denoting different values at
                // different program points once a mid-chain block
                // rewrites r — merging them into one solver variable
                // could both weaken proofs and, worse, make the path
                // condition itself unsatisfiable (a vacuous proof).
                //
                // `acc` maps reg -> expr over entry regs (nullptr =
                // clobbered/unknown). For each block, exprEnvFromStmts
                // yields the intra-block composition; substituting its
                // entries through `acc` lifts them into entry-reg space.
                // Guards are outermost-first in sguards, so execution
                // order is sguards[0..n) then the dispatch block.
                const std::vector<Stmt>* defScope =
                    sri.seg >= 0 ? sorder[static_cast<size_t>(sri.seg)]
                                 : nullptr;
                SmtExprTranslator tr(*smt, word, nullptr);
                std::unordered_map<uint32_t, ExprPtr> acc;
                std::unordered_map<uint32_t, ExprPtr> defEnv;
                bool defEnvReady = false;
                std::vector<Z3_ast> path;
                bool exprOk = sri.expr != nullptr;
                Z3_ast idxZ3ForProof = nullptr;

                // inner: reg -> expr over block-entry regs (or nullptr);
                // outer: reg -> expr over chain-entry regs. Result maps
                // every inner-defined reg to its entry-reg expression;
                // regs the block does not write keep their outer value.
                auto composeThrough =
                    [&](const std::unordered_map<uint32_t, ExprPtr>& inner,
                        const std::unordered_map<uint32_t, ExprPtr>& outer) {
                        auto out = outer;
                        for (const auto& [r, v] : inner)
                            out[r] = v ? substRegEnvTainted(v, outer, arch)
                                       : nullptr;
                        return out;
                    };

                auto execBlock = [&](const std::vector<Stmt>& stmts,
                                     const GuardStep* gs) {
                    if (!exprOk) return;
                    // If this block defines the switch index, snapshot
                    // the environment at the definition statement:
                    // acc-before-block composed with the intra-block
                    // prefix [0, sri.stmt).
                    if (defScope == &stmts && !defEnvReady) {
                        std::vector<Stmt> pre(
                            stmts.begin(),
                            stmts.begin() +
                                static_cast<std::ptrdiff_t>(std::min(
                                    sri.stmt, stmts.size())));
                        defEnv = composeThrough(exprEnvFromStmts(pre, arch),
                                                acc);
                        defEnvReady = true;
                    }
                    acc = composeThrough(exprEnvFromStmts(stmts, arch), acc);
                    if (!gs) return;
                    if (!gs->block->term.cond) {
                        exprOk = false;
                        return;
                    }
                    // The guard condition reads post-statement values,
                    // i.e. the environment `acc` now holds.
                    ExprPtr c = substRegEnvTainted(gs->block->term.cond, acc,
                                                    arch);
                    Z3_ast cb = c ? tr.toBool(c) : nullptr;
                    if (!cb) {
                        exprOk = false;
                        return;
                    }
                    path.push_back(gs->continueOnTaken ? cb
                                                       : smt->booleanNot(cb));
                };

                for (const GuardStep& gs : sguards)
                    execBlock(gs.block->stmts, &gs);
                execBlock(block.stmts, nullptr);

                // The index expression is substituted through the
                // environment at its definition point (or the final
                // environment when it is not a bare resolved register).
                if (exprOk) {
                    const auto& ienv =
                        sri.seg >= 0 ? defEnv : acc;
                    ExprPtr idxExpr =
                        substRegEnvTainted(sri.expr, ienv, arch);
                    Z3_ast z = idxExpr ? tr.toBv(idxExpr, word) : nullptr;
                    exprOk = z != nullptr;
                    idxZ3ForProof = z;
                }
                Z3_ast idxZ3 = exprOk ? idxZ3ForProof : nullptr;

                if (idxZ3) {
                    smt->push();
                    for (Z3_ast f : path) smt->assertFormula(f);
                    // The path condition must be satisfiable: an UNSAT
                    // (or undecided) path would make EVERY bound look
                    // provable vacuously. With the composed env above
                    // this should not happen for reachable dispatches,
                    // but the check is one solver call and keeps the
                    // proof honest even if a future env bug slips one
                    // through.
                    const bool pathSat =
                        path.empty() ||
                        smt->check() == SmtSolver::Status::Sat;

                    // `idx >= K` satisfiable under the path condition
                    // refutes the bound; Unsat proves `idx < K`.
                    // Binary-search the smallest provable K in [1,1024]
                    // (~10 checks); Unknown aborts honestly.
                    auto query = [&](unsigned K) -> int {
                        smt->push();
                        smt->assertFormula(
                            smt->bvUge(idxZ3, smt->bvConst(K, word)));
                        const SmtSolver::Status st = smt->check();
                        smt->pop();
                        if (st == SmtSolver::Status::Unsat) return 1;
                        if (st == SmtSolver::Status::Sat) return 0;
                        return -1;
                    };
                    int bound = -1;
                    if (pathSat && query(1024) == 1) {
                        unsigned lo = 1, hi = 1024;
                        bool aborted = false;
                        while (lo < hi) {
                            const unsigned mid = lo + (hi - lo) / 2;
                            const int r = query(mid);
                            if (r < 0) {
                                aborted = true;
                                break;
                            }
                            if (r == 1) {
                                hi = mid;
                            } else {
                                lo = mid + 1;
                            }
                        }
                        if (!aborted) bound = static_cast<int>(lo);
                    }
                    smt->pop();

                    if (bound > 0) {
                        // Freshness windows identical to Attempt B's
                        // commit path. A guard may collapse into a Jump
                        // only when the solver proves its reject edge
                        // redundant: no execution that reaches the
                        // dispatch with an in-range index was rejected by
                        // it. Guards on unrelated registers or non-range
                        // conditions (a `!=` check, a flag test) can carry
                        // the index bound anyway — collapsing those would
                        // route their reject executions into real cases,
                        // a miscompile — so each candidate is verified.
                        //
                        // Per-guard screen: `all other continue polarities
                        // ∧ this guard's reject polarity ∧ idx < bound`
                        // must be UNSAT, i.e. under the rest of the path
                        // condition this guard never rejects an in-range
                        // index. The screen uses the FULL guard set, so a
                        // passing guard is redundant no matter which
                        // others later collapse.
                        std::vector<bool> cand(sguards.size(), false);
                        if (!sguards.empty() &&
                            path.size() == sguards.size()) {
                            const Z3_ast inRange = smt->bvUlt(
                                idxZ3,
                                smt->bvConst(
                                    static_cast<uint64_t>(bound), word));
                            for (size_t i = 0; i < sguards.size(); ++i) {
                                smt->push();
                                for (size_t k = 0; k < path.size(); ++k)
                                    if (k != i) smt->assertFormula(path[k]);
                                smt->assertFormula(
                                    smt->booleanNot(path[i]));
                                smt->assertFormula(inRange);
                                const SmtSolver::Status st = smt->check();
                                smt->pop();
                                cand[i] = st == SmtSolver::Status::Unsat;
                            }
                            // Combined proof for the whole candidate set:
                            // guards NOT in C still run as CondJumps, so an
                            // execution reaches the dispatch iff it
                            // satisfies their polarities AND none of the
                            // collapsed guards' reject polarities fires.
                            // `commonPols ∧ (OR of reject polarities) ∧
                            // idx < bound` UNSAT proves every collapsed
                            // guard redundant simultaneously — the per-
                            // guard screens alone cannot be conjoined
                            // because collapsing removes the very checks
                            // they quantify over.
                            bool anyCand = false;
                            for (bool c : cand) anyCand |= c;
                            if (anyCand) {
                                smt->push();
                                Z3_ast rej = nullptr;
                                for (size_t i = 0; i < sguards.size(); ++i) {
                                    if (cand[i]) {
                                        const Z3_ast nr =
                                            smt->booleanNot(path[i]);
                                        rej = rej ? smt->booleanOr(rej, nr)
                                                  : nr;
                                    } else {
                                        smt->assertFormula(path[i]);
                                    }
                                }
                                smt->assertFormula(rej);
                                smt->assertFormula(inRange);
                                const SmtSolver::Status st = smt->check();
                                smt->pop();
                                if (st != SmtSolver::Status::Unsat)
                                    std::fill(cand.begin(), cand.end(),
                                              false);
                            }
                        }
                        std::vector<std::pair<BasicBlock*, Addr>> collapse;
                        for (size_t i = 0; i < sguards.size(); ++i) {
                            if (!cand[i]) continue;
                            collapse.push_back(
                                {sguards[i].block,
                                 i + 1 < sguards.size()
                                     ? sguards[i + 1].block->start
                                     : block.start});
                        }
                        std::vector<std::pair<const std::vector<Stmt>*,
                                              size_t>> fw;
                        if (sri.seg >= 0) {
                            for (int p = 0; p < sri.seg; ++p)
                                fw.push_back(
                                    {sorder[static_cast<size_t>(p)], 0});
                            fw.push_back({sorder[static_cast<size_t>(
                                               sri.seg)],
                                          sri.stmt});
                        } else {
                            for (size_t i = 1; i < sguards.size(); ++i)
                                fw.push_back(
                                    {&sguards[i].block->stmts, 0});
                            fw.push_back({&block.stmts, 0});
                        }
                        commitSwitch({{0, static_cast<int64_t>(bound) - 1}},
                                     haveChain ? sdef : 0, collapse, sorder,
                                     fw, !haveChain);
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
