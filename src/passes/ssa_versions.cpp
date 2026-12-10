#include "passes_internal.hpp"
#include "dc/perf.hpp"

namespace dc {
using namespace detail;


void splitRegVersions(Function& fn, const std::unordered_set<uint32_t>& blocked,
                      bool fpReturn, const ArchInfo& arch) {
    PERF_SCOPE(dc::perf::splitRegs);
    if (blocked.empty()) return;
    // Indirect jumps keep predecessor-less blocks (unrecovered jump-table
    // arms) that constructSsa never visits: they would stay on architectural
    // registers while the rest of the function moves to 0x2000+ pseudos,
    // so their reads would observe stale values.
    if (fn.hasIndirectJump) return;
    // Idempotence / already-split guard: pseudo-registers use 0x2000+.
    bool already = false;
    for (const auto& b : fn.blocks) {
        for (const auto& s : b.stmts) {
            std::unordered_set<uint32_t> rs;
            collectStmtReads(s, rs);
            if (s.kind == StmtKind::Assign) rs.insert(s.dst);
            for (uint32_t r : rs) if (r >= 0x2000) { already = true; break; }
            if (already) break;
        }
        if (already) break;
        std::unordered_set<uint32_t> rs;
        collectReads(b.term.cond, rs);
        collectReads(b.term.targetExpr, rs);
        collectReads(b.term.retVal, rs);
        collectReads(b.term.switchIndex, rs);
        for (const auto& a : b.term.tailArgs) collectReads(a, rs);
        for (uint32_t r : rs) if (r >= 0x2000) { already = true; break; }
        if (already) break;
    }
    if (already) return;

    const SsaForm ssa = constructSsa(fn, arch);
    const int n = static_cast<int>(fn.blocks.size());

    // Versions pinned to their architectural register: any version read
    // implicitly through the ABI (bare `return`, tail-call / function-leaving
    // conditional-jump arg slots, or Call argCount slots with no expr) must
    // keep the physical register name so the implicit read still observes it.
    std::unordered_set<uint32_t> pinned;
    // Bare `return` blocks read a0 implicitly at the terminator. Rather
    // than pinning the reaching version to the architectural register
    // (which would keep dual-use scalar reads glued to a0 and defeat the
    // split), the read is materialized as an explicit `retVal` after
    // version resolution — `return <pseudo>` returns the same value.
    std::vector<int> bareReturns;
    std::unordered_set<Addr> blockStarts;
    for (const auto& b : fn.blocks) blockStarts.insert(b.start);
    for (int b = 0; b < n; ++b) {
        const auto& blk = fn.blocks[b];
        std::unordered_set<uint32_t> implicit;
        // Per-statement implicit reads, resolved at the stmt's own SSA
        // index: uncovered/null Call arg slots and Syscall a0..a7.
        auto pinStmtImplicit = [&](size_t i, const Stmt& s) {
            if (s.kind == StmtKind::Call) {
                // Canonical count: argCount tail slots when known, else the
                // covered args vector (null exprs still read implicitly).
                const int count = s.argCount >= 0 ? std::min(s.argCount, 8)
                                                  : static_cast<int>(s.args.size());
                for (int j = 0; j < count; ++j) {
                    if (j >= static_cast<int>(s.args.size()) || !s.args[j]) {
                        const auto it = ssa.readVersion.find(
                            std::make_tuple(b, static_cast<int>(i),
                                            arch.conv.intArgRegAt(j)));
                        if (it != ssa.readVersion.end()) pinned.insert(it->second);
                    }
                }
                // FP argument slots fa0..fa{fpArgCount-1} read implicitly.
                const int fcount = s.fpArgCount >= 0
                    ? std::min(s.fpArgCount, 8) : 0;
                for (int j = 0; j < fcount; ++j) {
                    const auto it = ssa.readVersion.find(
                        std::make_tuple(b, static_cast<int>(i),
                                        arch.conv.fpArgRegAt(static_cast<uint32_t>(j))));
                    if (it != ssa.readVersion.end()) pinned.insert(it->second);
                }
            } else if (s.kind == StmtKind::Syscall) {
                // Kernel syscalls implicitly read their exact ABI argument
                // set (collectStmtReadsAll/collectSyscallReads).
                std::unordered_set<uint32_t> sysReads;
                collectSyscallReads(s.syscallNum, sysReads, arch,
                                s.syscallArgCount);
                for (uint32_t r : sysReads) {
                    const auto it = ssa.readVersion.find(
                        std::make_tuple(b, static_cast<int>(i), r));
                    if (it != ssa.readVersion.end()) pinned.insert(it->second);
                }
            }
        };
        for (size_t i = 0; i < blk.stmts.size(); ++i) pinStmtImplicit(i, blk.stmts[i]);
        if (blk.term.kind == TermKind::Return && !blk.term.retVal &&
            !blk.term.trap) {
            bareReturns.push_back(b);
        } else if (blk.term.kind == TermKind::TailCall && blk.term.tailArgs.empty()) {
            const int count = blk.term.argCount >= 0 ? std::min(blk.term.argCount, 8) : 8;
            for (int j = 0; j < count; ++j) implicit.insert(arch.conv.intArgRegAt(j));
        } else if (blk.term.kind == TermKind::CondJump &&
                   (!blockStarts.count(blk.term.target) ||
                    !blockStarts.count(blk.term.fallthrough))) {
            const int count = blk.term.argCount >= 0 ? std::min(blk.term.argCount, 8) : 8;
            for (int j = 0; j < count; ++j) implicit.insert(arch.conv.intArgRegAt(j));
        }
        // FP tail-call argument slots are implicit reads even when the
        // integer args were folded into tailArgs expressions.
        if (blk.term.kind == TermKind::TailCall ||
            (blk.term.kind == TermKind::CondJump &&
             (!blockStarts.count(blk.term.target) ||
              !blockStarts.count(blk.term.fallthrough)))) {
            const int fcount = blk.term.fpArgCount >= 0
                ? std::min(blk.term.fpArgCount, 8) : 0;
            for (int j = 0; j < fcount; ++j)
                implicit.insert(arch.conv.fpArgRegAt(static_cast<uint32_t>(j)));
        }
        const int termIdx = static_cast<int>(blk.stmts.size());
        for (uint32_t r : implicit) {
            const auto it = ssa.readVersion.find(std::make_tuple(b, termIdx, r));
            if (it != ssa.readVersion.end()) pinned.insert(it->second);
        }
    }

    // (block, stmt, reg) -> defining version id (statement defs only).
    std::map<std::tuple<int, int, uint32_t>, uint32_t> defVer;
    for (const auto& v : ssa.versions)
        if (v.block >= 0 && v.stmt >= 0) defVer[std::make_tuple(v.block, v.stmt, v.reg)] = v.id;

    // version id -> target register. Default: the architectural register.
    std::unordered_map<uint32_t, uint32_t> vname;
    std::unordered_map<uint32_t, uint32_t> seq;  // orig reg -> pseudo counter
    const auto pseudoFor = [&](uint32_t orig) -> uint32_t {
        uint32_t& s = seq[orig];
        // Pseudos must stay below the FP register range (0x4000+): at
        // seq == 0x80 the encoding 0x2000 + (0x80<<6) + orig lands on
        // F0..F31 and every isFpReg-keyed walker would misclassify it.
        if (s >= 0x80) return orig;  // safety valve
        return 0x2000u + (s++ << 6) + orig;
    };
    // Capacity check before any mutation: pseudoFor packs 7 bits of
    // sequence into the encoding (0x2000 + seq<<6 + orig, orig < 32),
    // leaving only 0x80 versions per architectural register before the
    // encoding would collide with the FP register file (0x4000+). Rather
    // than let the safety valve alias overflow versions onto the
    // architectural register (silently merging distinct SSA values),
    // count the worst-case pseudo demand per register — every qualifying
    // statement-def version plus every phi version that could resolve
    // mixed — and skip the split entirely when it exceeds the space.
    // fn is still unmodified at this point, so bailing is safe.
    {
        std::unordered_map<uint32_t, uint32_t> demand;
        for (const auto& v : ssa.versions) {
            if (!blocked.count(v.reg)) continue;
            if (v.isPhi) {
                ++demand[v.reg];
                continue;
            }
            if (v.block < 0 || v.stmt < 0 || !v.value || pinned.count(v.id))
                continue;
            ++demand[v.reg];
        }
        bool overflow = false;
        for (const auto& [r, cnt] : demand)
            if (cnt > 0x80) { overflow = true; break; }
        if (overflow) return;
    }
    for (const auto& v : ssa.versions)
        if (blocked.count(v.reg)) vname[v.id] = v.reg;
    // Statement definitions with a real value become pseudo-registers,
    // unless pinned (implicit ABI read) or a call/syscall clobber.
    for (const auto& v : ssa.versions) {
        if (!blocked.count(v.reg) || v.isPhi || v.block < 0 || v.stmt < 0) continue;
        if (!v.value || pinned.count(v.id)) continue;
        vname[v.id] = pseudoFor(v.reg);
    }

    // Phi resolution: a phi takes its args' common target when they all
    // agree, else a fresh pseudo-register materialized by edge copies.
    std::unordered_map<uint32_t, uint32_t> phiRes;
    std::function<uint32_t(uint32_t, int)> res = [&](uint32_t vid, int depth) -> uint32_t {
        const auto it = phiRes.find(vid);
        if (it != phiRes.end()) return it->second;
        const SsaVersion& v = ssa.versions[vid];
        uint32_t result;
        if (!v.isPhi || !blocked.count(v.reg)) {
            const auto ni = vname.find(vid);
            result = ni != vname.end() ? ni->second : v.reg;
        } else if (depth > 16) {
            // Cannot prove this phi's args agree within the depth budget —
            // treat it as mixed rather than silently merging distinct SSA
            // values into the architectural register.
            result = pseudoFor(v.reg);
        } else {
            uint32_t common = UINT32_MAX;
            bool mixed = false;
            for (uint32_t arg : v.phiArgs) {
                const uint32_t t = res(arg, depth + 1);
                if (common == UINT32_MAX) common = t;
                else if (common != t) { mixed = true; break; }
            }
            result = mixed ? pseudoFor(v.reg) : common;
        }
        phiRes[vid] = result;
        return result;
    };
    // Predecessor lists in the same order constructSsa used for phiArgs.
    std::vector<std::vector<int>> pred(n);
    for (int b = 0; b < n; ++b)
        for (int s : fn.blocks[b].succ)
            if (s >= 0 && s < n) pred[s].push_back(b);

    struct PendingCopy { int predBlock; uint32_t dst; uint32_t src; };
    std::vector<PendingCopy> copies;
    // Entry-edge phi copies materialize at the head of the entry block —
    // collected here, inserted after the stmt-index-based rewrites below.
    std::vector<PendingCopy> entryCopies;
    for (const auto& v : ssa.versions) {
        if (!v.isPhi || !blocked.count(v.reg)) continue;
        const uint32_t target = res(v.id, 0);
        vname[v.id] = target;
        if (target == v.reg) continue;  // all args share the arch reg
        const int pb = v.block;
        if (pb < 0 || pb >= n) continue;
        const size_t realPreds = pred[pb].size();
        const size_t slots = std::min(v.phiArgs.size(), realPreds);
        std::unordered_set<int> seenPred;
        for (size_t i = 0; i < slots; ++i) {
            const int predBlock = pred[pb][static_cast<int>(i)];
            // A duplicated CFG successor edge (e.g. a CondJump whose two
            // targets merged onto one block) lists this predecessor twice;
            // constructSsa only filled the first slot, so a copy for the
            // second would clobber the phi value with the live-in version.
            if (!seenPred.insert(predBlock).second) continue;
            const uint32_t src = res(v.phiArgs[i], 0);
            if (src != target) copies.push_back({predBlock, target, src});
        }
        // An entry-block phi carries one extra slot for the virtual
        // function-entry edge (pre-filled with the live-in version in
        // constructSsa). There is no predecessor block to hang the copy
        // on, so materialize `target = liveIn` at the head of the entry
        // block — deferred until after the index-based rewrite passes
        // below (inserting earlier would shift every stmt index).
        const int entryIdx =
            (fn.entry >= 0 && fn.entry < n) ? fn.entry : 0;
        if (pb == entryIdx && v.phiArgs.size() == realPreds + 1) {
            const uint32_t src = res(v.phiArgs[realPreds], 0);
            if (src != target) entryCopies.push_back({pb, target, src});
        }
    }

    // Rewrite reads: every recorded read of a blocked register resolves to
    // its version's target register.
    for (const auto& kv : ssa.readVersion) {
        const auto [b, i, r] = kv.first;
        if (!blocked.count(r) || b < 0 || b >= n) continue;
        const auto ni = vname.find(kv.second);
        if (ni == vname.end() || ni->second == r) continue;
        const ExprPtr repl = Expr::makeReg(ni->second);
        if (i == static_cast<int>(fn.blocks[b].stmts.size()))
            replaceTermRegRead(fn.blocks[b].term, r, repl, arch);
        else if (i >= 0 && i < static_cast<int>(fn.blocks[b].stmts.size()))
            replaceStmtRegRead(fn.blocks[b].stmts[static_cast<size_t>(i)], r, repl, arch);
    }
    // Materialize implicit `return` reads now that versions are resolved:
    // a bare Return's result-register version may live in a pseudo-register,
    // so the read becomes an explicit retVal — `return <pseudo>` observes
    // the same value the physical register would have held. FP returns read
    // fa0; everything else reads a0.
    const uint32_t retReg = fpReturn ? arch.conv.fpRetReg : arch.conv.retReg;
    for (int b : bareReturns) {
        const int termIdx = static_cast<int>(fn.blocks[b].stmts.size());
        const auto it = ssa.readVersion.find(std::make_tuple(b, termIdx, retReg));
        if (it == ssa.readVersion.end()) continue;
        const auto ni = vname.find(it->second);
        const uint32_t target = ni != vname.end() ? ni->second : retReg;
        if (target != retReg)
            fn.blocks[b].term.retVal = Expr::makeReg(target);
    }
    // Rewrite defs: Assign dst of a blocked register takes its version's
    // target (pseudo unless pinned/clobbered).
    for (int b = 0; b < n; ++b) {
        for (size_t i = 0; i < fn.blocks[b].stmts.size(); ++i) {
            Stmt& s = fn.blocks[b].stmts[i];
            if (s.kind != StmtKind::Assign || !blocked.count(s.dst)) continue;
            const auto di = defVer.find(std::make_tuple(b, static_cast<int>(i), s.dst));
            if (di == defVer.end()) continue;
            const auto ni = vname.find(di->second);
            if (ni != vname.end()) s.dst = ni->second;
        }
    }
    // Entry-edge phi copies go at the head of the entry block — safe to
    // insert now that no pass below keys on statement indices.
    for (const auto& c : entryCopies) {
        if (c.dst == c.src) continue;
        fn.blocks[c.predBlock].stmts.insert(
            fn.blocks[c.predBlock].stmts.begin(),
            Stmt::makeAssign(c.dst, Expr::makeReg(c.src)));
    }
    // Materialize phi copies at predecessor tails.
    for (const auto& c : copies) {
        if (c.dst == c.src) continue;
        fn.blocks[c.predBlock].stmts.push_back(Stmt::makeAssign(c.dst, Expr::makeReg(c.src)));
    }

    // The split runs after the last DCE, so merge copies whose pseudo result
    // is never read (`p = q` edge materializations, chained dead versions)
    // would survive forever — and keep their source registers artificially
    // live (a phantom `a5` param in `main`). Sweep dead pseudo-register
    // assigns to a fixpoint; impure values stay (loads may observe stores).
    for (int iter = 0; iter < 8; ++iter) {
        std::unordered_set<uint32_t> reads;
        for (const auto& b : fn.blocks) {
            for (const auto& s : b.stmts) collectStmtReads(s, reads);
            collectReads(b.term.cond, reads);
            collectReads(b.term.targetExpr, reads);
            collectReads(b.term.switchIndex, reads);
            collectReads(b.term.retVal, reads);
            for (const auto& a : b.term.tailArgs) collectReads(a, reads);
        }
        bool removed = false;
        for (auto& b : fn.blocks) {
            std::vector<Stmt> kept;
            kept.reserve(b.stmts.size());
            for (auto& s : b.stmts) {
                if (s.kind == StmtKind::Assign && s.dst >= 0x2000 &&
                    !reads.count(s.dst) && (!s.value || isPure(s.value))) {
                    removed = true;
                    continue;
                }
                kept.push_back(std::move(s));
            }
            b.stmts = std::move(kept);
        }
        if (!removed) break;
    }
}


// SSA-version coalescing for split pseudo-registers. splitRegVersions gives
// every SSA version of a dual-use register its own 0x2000+ pseudo, which
// leaves phi-copy noise behind (`a0_2 = a0_1` latch copies feeding
// `a0_1 = a0_2 + x`). Versions of the same architectural register with the
// same recovered type whose live ranges never overlap can share one name —
// the copies become `r = r` self-assigns and drop out. Only pseudo<->pseudo
// merges are attempted: architectural registers must keep their names for
// implicit ABI reads (calls clobber a0..a7) and pinned versions.
void coalescePseudoRegs(
    Function& fn,
    const std::unordered_map<Addr, std::string>* callReturns,
    const std::unordered_map<Addr,
        std::unordered_map<uint32_t, std::string>>* callParams, const ArchInfo& arch,
    const RustFingerprint* rustFp) {
    PERF_SCOPE(dc::perf::coalesceRegs);
    const int n = static_cast<int>(fn.blocks.size());
    if (n == 0) return;

    std::unordered_set<uint32_t> pseudo;
    auto noteExpr = [&](const ExprPtr& e) {
        if (!e) return;
        std::unordered_set<uint32_t> rs;
        collectReads(e, rs);
        for (uint32_t r : rs) if (r >= 0x2000) pseudo.insert(r);
    };
    for (const auto& b : fn.blocks) {
        for (const auto& s : b.stmts) {
            if (s.dst >= 0x2000) pseudo.insert(s.dst);
            std::unordered_set<uint32_t> rs;
            collectStmtReads(s, rs);
            for (uint32_t r : rs) if (r >= 0x2000) pseudo.insert(r);
        }
        noteExpr(b.term.cond);
        noteExpr(b.term.targetExpr);
        noteExpr(b.term.retVal);
        noteExpr(b.term.switchIndex);
        for (const auto& a : b.term.tailArgs) noteExpr(a);
    }
    if (pseudo.size() < 2) return;

    const auto types = inferRegTypes(fn, callReturns, callParams,
                                     nullptr, arch, rustFp);

    // Pseudo-only liveness: block-level upward-exposed use/def, then a
    // backward fixpoint. Calls/syscalls define only architectural
    // caller-saved registers, never pseudos, so they contribute reads only.
    std::vector<std::set<uint32_t>> use(n), def(n), liveIn(n), liveOut(n);
    for (int b = 0; b < n; ++b) {
        std::set<uint32_t> defined;
        auto blockReads = [&](const ExprPtr& e) {
            if (!e) return;
            std::unordered_set<uint32_t> rs;
            collectReads(e, rs);
            for (uint32_t r : rs) {
                if (r < 0x2000 || defined.count(r)) continue;
                use[b].insert(r);
            }
        };
        for (const auto& s : fn.blocks[b].stmts) {
            switch (s.kind) {
                case StmtKind::Assign:
                    blockReads(s.value);
                    defined.insert(s.dst);
                    if (s.dst >= 0x2000) def[b].insert(s.dst);
                    break;
                case StmtKind::Store:
                    blockReads(s.addr);
                    blockReads(s.value);
                    blockReads(s.mask);
                    break;
                case StmtKind::Call:
                    blockReads(s.cond);
                    blockReads(s.callee);
                    for (const auto& a : s.args) blockReads(a);
                    break;
                case StmtKind::Syscall: break;
            }
        }
        const Terminator& t = fn.blocks[b].term;
        for (const ExprPtr& e : {t.cond, t.targetExpr, t.retVal, t.switchIndex})
            blockReads(e);
        for (const auto& a : t.tailArgs) blockReads(a);
    }
    bool changed = true;
    while (changed) {
        changed = false;
        for (int b = n - 1; b >= 0; --b) {
            std::set<uint32_t> out;
            for (int s : fn.blocks[b].succ)
                if (s >= 0 && s < n)
                    out.insert(liveIn[s].begin(), liveIn[s].end());
            std::set<uint32_t> in = use[b];
            for (uint32_t r : out)
                if (!def[b].count(r)) in.insert(r);
            if (in != liveIn[b] || out != liveOut[b]) {
                liveIn[b] = std::move(in);
                liveOut[b] = std::move(out);
                changed = true;
            }
        }
    }

    // Statement-granular interference: two versions interfere iff they are
    // simultaneously live at some program point (before any statement or
    // the terminator). Phi-copy pairs like `a0_2 = a0_1` never co-live —
    // the copy kills the source's range exactly where the destination's
    // begins — so they merge; genuinely overlapping versions do not.
    std::unordered_map<uint32_t, std::unordered_set<uint32_t>> interfere;
    auto record = [&](const std::set<uint32_t>& live) {
        for (uint32_t r : live) {
            auto& s = interfere[r];
            for (uint32_t o : live)
                if (o != r) s.insert(o);
        }
    };
    for (int b = 0; b < n; ++b) {
        const Terminator& t = fn.blocks[b].term;
        std::set<uint32_t> live = liveOut[b];
        {
            std::unordered_set<uint32_t> rs;
            for (const ExprPtr& e : {t.cond, t.targetExpr, t.retVal, t.switchIndex})
                if (e) collectReads(e, rs);
            for (const auto& a : t.tailArgs) collectReads(a, rs);
            std::set<uint32_t> pt;
            for (uint32_t r : rs)
                if (r >= 0x2000) pt.insert(r);
            pt.insert(live.begin(), live.end());
            record(pt);
            live = std::move(pt);
        }
        for (int i = static_cast<int>(fn.blocks[b].stmts.size()) - 1; i >= 0; --i) {
            const Stmt& s = fn.blocks[b].stmts[i];
            std::unordered_set<uint32_t> rs;
            collectStmtReads(s, rs);
            std::set<uint32_t> defs;
            if (s.kind == StmtKind::Assign && s.dst >= 0x2000) defs.insert(s.dst);
            std::set<uint32_t> before;
            for (uint32_t r : rs)
                if (r >= 0x2000) before.insert(r);
            for (uint32_t r : live)
                if (!defs.count(r)) before.insert(r);
            record(before);
            live = std::move(before);
        }
    }

    // Group by (architectural base register, recovered type name); only
    // members with a type-map entry may merge — a missing entry would
    // default to int32_t and could fuse pointer and scalar versions.
    std::map<std::pair<uint32_t, std::string>, std::vector<uint32_t>> groups;
    for (uint32_t r : pseudo) {
        const auto it = types.find(r);
        if (it == types.end()) continue;
        const uint32_t base = (r - 0x2000) & 0x3F;
        groups[{base, it->second}].push_back(r);
    }

    // Greedy coloring per group: a version joins the first class whose
    // members it does not interfere with.
    std::vector<std::pair<uint32_t, uint32_t>> renames;  // member -> canonical
    for (auto& [key, members] : groups) {
        if (members.size() < 2) continue;
        std::sort(members.begin(), members.end());
        std::vector<std::vector<uint32_t>> classes;
        for (uint32_t r : members) {
            bool placed = false;
            for (auto& cls : classes) {
                bool ok = true;
                for (uint32_t c : cls) {
                    if (interfere[r].count(c) || interfere[c].count(r)) {
                        ok = false;
                        break;
                    }
                }
                if (ok) {
                    cls.push_back(r);
                    placed = true;
                    break;
                }
            }
            if (!placed) classes.push_back({r});
        }
        for (const auto& cls : classes) {
            if (cls.size() < 2) continue;
            const uint32_t canon = *std::min_element(cls.begin(), cls.end());
            for (uint32_t m : cls)
                if (m != canon) renames.emplace_back(m, canon);
        }
    }
    if (!renames.empty()) {
        for (const auto& [m, canon] : renames) {
            const ExprPtr repl = Expr::makeReg(canon);
            for (auto& b : fn.blocks) {
                for (auto& s : b.stmts) {
                    replaceStmtRegRead(s, m, repl, arch);
                    if (s.kind == StmtKind::Assign && s.dst == m) s.dst = canon;
                }
                replaceTermRegRead(b.term, m, repl, arch);
            }
        }
        // Merged phi copies collapse to `r = r`; drop them.
        for (auto& b : fn.blocks) {
            std::vector<Stmt> kept;
            kept.reserve(b.stmts.size());
            for (auto& s : b.stmts) {
                if (s.kind == StmtKind::Assign && s.dst >= 0x2000 && s.value &&
                    s.value->kind == Expr::Kind::Reg && s.value->reg == s.dst) {
                    continue;
                }
                kept.push_back(std::move(s));
            }
            b.stmts = std::move(kept);
        }
    }

    // Phase 2 — copy-pair coalescing. Versions that interfere only through
    // their own phi copies (the loop-carried `a0_2 = a0_0` /
    // `a0_0 = a0_2 + x` shadows coloring cannot merge) can still share a
    // name when pseudoPairMergeSafe proves the merged cell always holds the
    // value each read expects. One merge per round; the IR changes each
    // time so the analysis reruns on the updated function.
    for (int round = 0; round < 32; ++round) {
        std::unordered_set<uint32_t> cur;
        auto scanExpr = [&](const ExprPtr& e) {
            if (!e) return;
            std::unordered_set<uint32_t> rs;
            collectReads(e, rs);
            for (uint32_t r : rs)
                if (r >= 0x2000) cur.insert(r);
        };
        for (const auto& b : fn.blocks) {
            for (const auto& s : b.stmts) {
                if (s.dst >= 0x2000) cur.insert(s.dst);
                std::unordered_set<uint32_t> rs;
                collectStmtReads(s, rs);
                for (uint32_t r : rs)
                    if (r >= 0x2000) cur.insert(r);
            }
            scanExpr(b.term.cond);
            scanExpr(b.term.targetExpr);
            scanExpr(b.term.retVal);
            scanExpr(b.term.switchIndex);
            for (const auto& a : b.term.tailArgs) scanExpr(a);
        }
        if (cur.size() < 2) break;
        std::map<std::pair<uint32_t, std::string>, std::vector<uint32_t>> g2;
        for (uint32_t r : cur) {
            const auto it = types.find(r);
            if (it == types.end()) continue;
            g2[{(r - 0x2000) & 0x3F, it->second}].push_back(r);
        }
        bool progress = false;
        for (auto& [key, mem] : g2) {
            if (progress || mem.size() < 2) continue;
            std::sort(mem.begin(), mem.end());
            for (size_t i = 0; i < mem.size() && !progress; ++i)
                for (size_t j = i + 1; j < mem.size() && !progress; ++j) {
                    if (!pseudoPairMergeSafe(fn, mem[i], mem[j], arch)) continue;
                    const uint32_t canon = mem[i], drop = mem[j];
                    const ExprPtr repl = Expr::makeReg(canon);
                    for (auto& b : fn.blocks) {
                        for (auto& s : b.stmts) {
                            replaceStmtRegRead(s, drop, repl, arch);
                            if (s.kind == StmtKind::Assign && s.dst == drop)
                                s.dst = canon;
                        }
                        replaceTermRegRead(b.term, drop, repl, arch);
                    }
                    progress = true;
                }
        }
        if (!progress) break;
        for (auto& b : fn.blocks) {
            std::vector<Stmt> kept;
            kept.reserve(b.stmts.size());
            for (auto& s : b.stmts) {
                if (s.kind == StmtKind::Assign && s.dst >= 0x2000 && s.value &&
                    s.value->kind == Expr::Kind::Reg && s.value->reg == s.dst) {
                    continue;
                }
                kept.push_back(std::move(s));
            }
            b.stmts = std::move(kept);
        }
    }
}

}  // namespace dc
