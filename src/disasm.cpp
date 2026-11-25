#include "dc/disasm.hpp"

#include "dc/cfg.hpp"
#include "dc/passes.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <queue>
#include <set>
#include <tuple>
#include <utility>

namespace dc {
namespace {

// ELF section header flags (elf.cpp keeps these file-local; mirrored here
// because the analyzer only reads ElfSection, never decodes ELF itself).
constexpr uint32_t kShfAlloc = 0x2;
constexpr uint32_t kShfExecInstr = 0x4;

// Effective covered length of an item row: itemsInRange treats length==0
// as a single point.
uint64_t itemEnd(const Item& it) {
    return it.addr + (it.length != 0 ? it.length : 1);
}

std::string hexAddr(Addr addr) {
    char buf[24];
    std::snprintf(buf, sizeof(buf), "0x%llx",
                  static_cast<unsigned long long>(addr));
    return buf;
}

std::string subName(Addr addr) {
    char buf[24];
    std::snprintf(buf, sizeof(buf), "sub_%llx",
                  static_cast<unsigned long long>(addr));
    return buf;
}

// Parses the persisted "dirty_functions" meta set: a comma-separated
// list of "0x.."/decimal addresses written by ReprojDb::retype (db.cpp).
std::vector<Addr> parseDirtyAddrs(const std::string& text) {
    std::vector<Addr> out;
    size_t pos = 0;
    while (pos <= text.size()) {
        const size_t comma = text.find(',', pos);
        const std::string tok = text.substr(
            pos, comma == std::string::npos ? std::string::npos
                                            : comma - pos);
        if (!tok.empty()) {
            char* endp = nullptr;
            const unsigned long long v =
                std::strtoull(tok.c_str(), &endp, 0);
            if (endp && *endp == '\0') out.push_back(static_cast<Addr>(v));
        }
        if (comma == std::string::npos) break;
        pos = comma + 1;
    }
    return out;
}

// ---- item claiming -------------------------------------------------------

// ensureUnexploredCoverage fills every gap in [a,b) that no item covers
// with kItemUnexplored rows, leaving existing items (any kind) alone.
// Used to repair coverage after an item is deleted or shrunk.
Result<void> ensureUnexploredCoverage(ReprojDb& db, Addr a, Addr b);

// claimRange writes one item over [start,end), upgrading coverage:
// overlapping kItemUnexplored rows are split into their uncovered
// remainders and the new row takes the range. An existing non-Unexplored
// row starting exactly at `start` with a DIFFERENT kind blocks the claim
// (analyst/user items win over auto-analysis). Returns true when the
// item row was (re)written.
Result<bool> claimRange(ReprojDb& db, Addr start, Addr end, uint8_t kind) {
    if (end <= start) return Result<bool>::success(false);
    // Item.length is u32; clamp absurd spans rather than wrap.
    if (end - start > 0xffffffffull) end = start + 0xffffffffull;
    const uint32_t len = static_cast<uint32_t>(end - start);

    auto ovsR = db.itemsInRange(start, end);
    if (!ovsR) return Result<bool>::failure(ovsR.error);
    const std::vector<Item>& ovs = ovsR.value;

    // Idempotence / priority checks against the exact-start occupant.
    const Item* occupant = nullptr;
    for (const Item& it : ovs) {
        if (it.addr == start) { occupant = &it; break; }
    }
    if (occupant && occupant->kind != kItemUnexplored) {
        if (occupant->kind != kind) return Result<bool>::success(false);
        if (occupant->length == len) return Result<bool>::success(false);
    }

    // Split every overlapping Unexplored row: keep its left remainder,
    // queue its right tail for coverage repair, drop the covered middle.
    std::vector<std::pair<Addr, Addr>> tails;
    for (const Item& u : ovs) {
        if (u.kind != kItemUnexplored) continue;
        const Addr ue = static_cast<Addr>(itemEnd(u));
        if (auto d = db.deleteItem(u.addr); !d)
            return Result<bool>::failure(d.error);
        if (u.addr < start) {
            Item left;
            left.addr = u.addr;
            left.length = static_cast<uint32_t>(start - u.addr);
            left.kind = kItemUnexplored;
            left.typeId = -1;
            if (auto p = db.putItem(left); !p)
                return Result<bool>::failure(p.error);
        }
        if (ue > end) tails.emplace_back(end, ue);
    }

    // Write the claim unless an analyst item appeared at `start`.
    auto occR = db.getItem(start);
    if (!occR) return Result<bool>::failure(occR.error);
    if (occR->has_value() && occR->value().kind != kItemUnexplored &&
        occR->value().kind != kind) {
        // Blocked after all (should not happen — checked above); repair
        // the tails we already detached, then report no write.
        for (const auto& [a, b] : tails) {
            if (auto r = ensureUnexploredCoverage(db, a, b); !r)
                return Result<bool>::failure(r.error);
        }
        return Result<bool>::success(false);
    }
    Item it;
    it.addr = start;
    it.length = len;
    it.kind = kind;
    it.typeId = -1;
    if (auto p = db.putItem(it); !p) return Result<bool>::failure(p.error);

    // Restore Unexplored coverage over the detached right tails.
    for (const auto& [a, b] : tails) {
        if (auto r = ensureUnexploredCoverage(db, a, b); !r)
            return Result<bool>::failure(r.error);
    }
    return Result<bool>::success(true);
}

// ensureUnexploredCoverage fills every gap in [a,b) that no item covers
// with kItemUnexplored rows, leaving existing items (any kind) alone.
// Used to repair coverage after an item is deleted or shrunk.
Result<void> ensureUnexploredCoverage(ReprojDb& db, Addr a, Addr b) {
    if (b <= a) return Result<void>::success();
    auto ovsR = db.itemsInRange(a, b);
    if (!ovsR) return Result<void>::failure(ovsR.error);
    const std::vector<Item>& ovs = ovsR.value;

    Addr cur = a;
    // Guard against pathological inputs: each iteration strictly advances
    // cur past at least one coverage interval or gap.
    for (size_t guard = 0; guard < 4 * ovs.size() + 8 && cur < b; ++guard) {
        // Farthest reach of any item covering `cur`.
        Addr reach = cur;
        for (const Item& it : ovs) {
            if (it.addr <= cur && itemEnd(it) > cur && itemEnd(it) > reach)
                reach = static_cast<Addr>(itemEnd(it));
        }
        if (reach > cur) {
            cur = std::min<Addr>(reach, b);
            continue;
        }
        // Gap [cur, gapEnd): next item start after cur, capped at b.
        Addr gapEnd = b;
        for (const Item& it : ovs) {
            if (it.addr > cur && it.addr < gapEnd) gapEnd = it.addr;
        }
        if (gapEnd <= cur) break;  // defensive; cannot happen
        Item u;
        u.addr = cur;
        u.length = static_cast<uint32_t>(std::min<uint64_t>(
            gapEnd - cur, 0xffffffffull));
        u.kind = kItemUnexplored;
        u.typeId = -1;
        if (auto p = db.putItem(u); !p) return Result<void>::failure(p.error);
        cur = gapEnd;
    }
    return Result<void>::success();
}

// claimGaps writes `kind` items over the subranges of [start,end) NOT
// already covered by a non-Unexplored item — used for Data classification
// so strings (and anything else already claimed) stay visible.
Result<uint64_t> claimGaps(ReprojDb& db, Addr start, Addr end, uint8_t kind,
                           size_t* written) {
    if (end <= start) return Result<uint64_t>::success(0);
    auto ovsR = db.itemsInRange(start, end);
    if (!ovsR) return Result<uint64_t>::failure(ovsR.error);
    uint64_t count = 0;
    Addr cur = start;
    for (const Item& it : ovsR.value) {
        if (it.kind == kItemUnexplored) continue;
        const Addr cs = std::max<Addr>(it.addr, start);
        const Addr ce = std::min<Addr>(static_cast<Addr>(itemEnd(it)), end);
        if (cs > cur) {
            auto c = claimRange(db, cur, cs, kind);
            if (!c) return Result<uint64_t>::failure(c.error);
            if (*c) { ++count; if (written) ++*written; }
        }
        if (ce > cur) cur = ce;
    }
    if (cur < end) {
        auto c = claimRange(db, cur, end, kind);
        if (!c) return Result<uint64_t>::failure(c.error);
        if (*c) { ++count; if (written) ++*written; }
    }
    return Result<uint64_t>::success(count);
}

// ---- xref extraction -----------------------------------------------------

struct XrefEdge {
    Addr from;
    Addr to;
    uint8_t kind;
};

// Collects the function's outgoing xrefs from terminators and Call
// stmts. `multi` is the resolveIndirectCallTargets map (Stmt* keys stay
// valid — fn's vectors are not reallocated during collection).
std::vector<XrefEdge> collectXrefs(const Function& fn,
                                   const IndirectCallTargets& multi) {
    std::vector<XrefEdge> out;
    std::set<std::tuple<Addr, Addr, uint8_t>> seen;
    const Addr fnEnd = fn.address + fn.size;
    auto inside = [&](Addr a) { return a >= fn.address && a < fnEnd; };
    auto push = [&](Addr from, Addr to, uint8_t kind) {
        if (to == 0 && kind != kXrefCall) return;  // no null code targets
        if (seen.emplace(from, to, kind).second)
            out.push_back({from, to, kind});
    };

    for (const BasicBlock& block : fn.blocks) {
        const Addr blockFrom = block.term.insnAddr != 0
                                   ? block.term.insnAddr
                                   : block.start;
        for (const Stmt& stmt : block.stmts) {
            if (stmt.kind != StmtKind::Call || !stmt.callee) continue;
            const Addr from = stmt.insnAddr != 0 ? stmt.insnAddr : block.start;
            if (stmt.callee->kind == Expr::Kind::Imm) {
                const Addr to = static_cast<Addr>(
                    static_cast<uint32_t>(stmt.callee->imm));
                if (to != 0) push(from, to, kXrefCall);
                continue;
            }
            // Indirect call: provable multi-target sets become real
            // edges; unresolved ones record to=0 (the "?indirect?"
            // placeholder analogue — see disasm.hpp).
            const auto mi = multi.find(&stmt);
            if (mi == multi.end()) {
                push(from, 0, kXrefCall);
            } else {
                for (Addr t : mi->second) push(from, t, kXrefCall);
            }
        }
        const Terminator& term = block.term;
        switch (term.kind) {
            case TermKind::Jump:
                push(blockFrom, term.target, kXrefJump);
                break;
            case TermKind::CondJump: {
                // An edge leaving the function extent is a conditional
                // tail call (same rule as collectCallTargets).
                const uint8_t kT = inside(term.target) ? kXrefCondJump
                                                        : kXrefTailCall;
                const uint8_t kF = inside(term.fallthrough) ? kXrefCondJump
                                                             : kXrefTailCall;
                push(blockFrom, term.target, kT);
                push(blockFrom, term.fallthrough, kF);
                break;
            }
            case TermKind::TailCall:
                push(blockFrom, term.target, kXrefTailCall);
                break;
            case TermKind::IndirectJump:
                if (term.isSwitch) {
                    for (const auto& [value, target] : term.switchCases)
                        push(blockFrom, target, kXrefJump);
                    if (term.switchDefault != 0)
                        push(blockFrom, term.switchDefault, kXrefJump);
                }
                break;
            default:
                break;  // Fall / Return: no xref
        }
    }
    return out;
}

// ---- function row clearing (invalidation) -------------------------------

// True when addr already has an analyzed function row (endAddr set).
// importFromImage seeds an EMPTY row (end==0) at entry points — that is
// a placeholder, not an analysis result.
Result<bool> functionAnalyzed(ReprojDb& db, Addr addr) {
    auto fr = db.getFunction(addr);
    if (!fr) return Result<bool>::failure(fr.error);
    return Result<bool>::success(fr->has_value() && (*fr)->end > addr);
}

// Deletes addr's functions row, its Code item at addr, and every xref
// originating in [addr,end); restores Unexplored coverage over the
// extent. Returns the extent end (0 when unknown — rows still cleared).
Result<Addr> clearFunctionRows(ReprojDb& db, Addr addr) {
    Addr end = 0;
    {
        auto fr = db.getFunction(addr);
        if (!fr) return Result<Addr>::failure(fr.error);
        if (fr->has_value() && (*fr)->end > addr) end = (*fr)->end;
    }
    {
        auto it = db.getItem(addr);
        if (!it) return Result<Addr>::failure(it.error);
        if (it->has_value() && it->value().kind == kItemCode) {
            if (end == 0 && it->value().length != 0)
                end = addr + it->value().length;
            if (auto d = db.deleteItem(addr); !d)
                return Result<Addr>::failure(d.error);
        }
    }
    if (end == 0) {
        // No extent known: still drop the row, nothing else to clear.
        if (auto d = db.deleteFunction(addr); !d)
            return Result<Addr>::failure(d.error);
        return Result<Addr>::success(0);
    }
    {
        auto xr = db.removeXrefsFromRange(addr, end);
        if (!xr) return Result<Addr>::failure(xr.error);
        if (auto d = db.deleteFunction(addr); !d)
            return Result<Addr>::failure(d.error);
        // Restore Unexplored coverage over the freed extent so the item
        // map has no hole until the next analysis pass re-claims it.
        if (auto r = ensureUnexploredCoverage(db, addr, end); !r)
            return Result<Addr>::failure(r.error);
    }
    return Result<Addr>::success(end);
}

// ---- per-function write --------------------------------------------------

// Builds `sym` through the CFG lifter and writes its functions row, Code
// item, symbol row and xrefs. buildFunction failures are counted, not
// propagated — one bad extent must not sink the whole run.
Result<void> writeFunction(const ElfFile& elf, ReprojDb& db,
                           const ElfSymbol& sym, AnalysisReport& rep) {
    auto fnR = buildFunction(elf, sym);
    if (!fnR) {
        ++rep.functionsFailed;
        if (rep.errors.size() < 16) rep.errors.push_back(fnR.error);
        return Result<void>::success();
    }
    Function& fn = *fnR;

    FunctionRow row;
    row.addr = fn.address;
    row.name = fn.name;
    row.end = fn.address + fn.size;
    row.flags = kFnFlagNone;  // noreturn/thunk detection is deferred work
    if (auto u = db.upsertFunction(row); !u) return u;

    Symbol s;
    s.addr = fn.address;
    s.name = fn.name;
    s.kind = SymbolKind::Function;
    s.size = sym.size;
    s.priority = SymbolPriority::Auto;
    s.src = kSymSrcSymbols;
    if (auto u = db.upsertSymbol(s); !u) return u;

    // Code item covers the decoded extent; bytes past decodeHaltPc stay
    // Unexplored (likely padding/alignment, not code).
    Addr codeEnd = fn.address + fn.size;
    if (fn.decodeHaltPc != 0 && fn.decodeHaltPc < codeEnd)
        codeEnd = fn.decodeHaltPc;
    auto c = claimRange(db, fn.address, codeEnd, kItemCode);
    if (!c) return Result<void>::failure(c.error);
    if (*c) ++rep.itemsWritten;

    // Indirect-call resolution runs on the raw lifted IR (same contract
    // as the CLI callgraph): provable callees become Imm targets, and
    // bounded multi-target sets are recorded for xref emission.
    IndirectCallTargets multi;
    resolveIndirectCallTargets(fn, elf, &multi);
    for (const XrefEdge& e : collectXrefs(fn, multi)) {
        if (auto x = db.addXref(e.from, e.to, e.kind); !x)
            return Result<void>::failure(x.error);
        ++rep.xrefsWritten;
    }
    ++rep.functionsWritten;
    return Result<void>::success();
}

// Resolves the ElfSymbol to build for a seed address: exact function
// symbol, then pre-registered discovered symbol, else a synthesized
// size-0 seed (functionEnd derives the extent from section/symbols).
ElfSymbol symForAddr(const ElfFile& elf, Addr addr, const std::string& name) {
    for (const ElfSymbol* s : elf.functions()) {
        if (s->value == addr) return *s;
    }
    for (const ElfSymbol& s : elf.discoveredSymbols()) {
        if (s.value == addr) return s;
    }
    ElfSymbol sym;
    sym.name = name;
    sym.value = addr;
    sym.size = 0;
    return sym;
}

}  // namespace

// ============================ Analyzer ====================================

void Analyzer::reset() {
    cancelled_.store(false, std::memory_order_relaxed);
    dirty_.clear();
    dirtySet_.clear();
}

Result<AnalysisReport> Analyzer::analyze(const ElfFile& elf, ReprojDb& db,
                                         const AnalysisOptions& opt) {
    AnalysisReport rep;
    cancelled_.store(false, std::memory_order_relaxed);
    auto shouldCancel = [&]() {
        return cancelled_.load(std::memory_order_relaxed) ||
               (opt.shouldCancel && opt.shouldCancel());
    };

    // Persisted dirty set written by db-level invalidators
    // (ReprojDb::retype's caller/callee propagation). Read up front;
    // consumed inside the analysis transaction below — each address gets
    // the same row-clearing as markFunctionDirty() and is re-queued.
    std::vector<Addr> metaDirty;
    {
        auto dm = db.getMeta("dirty_functions");
        if (dm && dm->has_value()) metaDirty = parseDirtyAddrs(**dm);
    }

    // ---- seed the worklist ----
    // map addr -> Seed so entry-point promotion keeps the symbol name.
    std::map<Addr, Seed> byAddr;
    auto addSeed = [&](Addr addr, ElfSymbol sym, int prio) {
        if (addr == 0) return;
        auto [it, inserted] = byAddr.try_emplace(addr, Seed{addr, sym, prio});
        if (!inserted && prio < it->second.prio) it->second.prio = prio;
    };

    if (opt.seedFunctionSymbols) {
        for (const ElfSymbol* s : elf.functions())
            addSeed(s->value, *s, 2);
    }
    // Pre-registered discovered symbols always seed (stripped binaries
    // populate this via ElfFile::addDiscoveredSymbol).
    for (const ElfSymbol& s : elf.discoveredSymbols())
        addSeed(s.value, s, 3);
    if (opt.seedDiscoveredFunctions && elf.functions().empty()) {
        auto disc = discoverFunctions(elf);
        if (disc) {
            for (const ElfSymbol& s : disc.value)
                addSeed(s.value, s, 3);
        }
    }
    if (opt.seedEntryPoints && elf.entry() != 0) {
        ElfSymbol sym = symForAddr(elf, elf.entry(), "entry");
        addSeed(elf.entry(), sym, 1);
    }
    // Dirty addresses from markFunctionDirty() jump the queue.
    for (Addr addr : dirty_) {
        ElfSymbol sym = symForAddr(elf, addr, subName(addr));
        addSeed(addr, sym, 0);
    }
    dirty_.clear();
    dirtySet_.clear();

    // Priority queue: lower prio first, then lower address (deterministic).
    struct Cmp {
        bool operator()(const Seed& a, const Seed& b) const {
            if (a.prio != b.prio) return a.prio > b.prio;
            return a.addr > b.addr;
        }
    };
    std::priority_queue<Seed, std::vector<Seed>, Cmp> worklist;
    for (const auto& kv : byAddr) worklist.push(kv.second);
    rep.seedsQueued = worklist.size();

    // ---- run ----
    const bool ownTx = !db.inTransaction();
    if (ownTx) {
        auto bt = db.beginUserTransaction(opt.transactionName);
        if (!bt) return Result<AnalysisReport>::failure(bt.error);
    }
    auto finish = [&](bool ok, std::string err) -> Result<AnalysisReport> {
        if (ownTx) {
            if (ok) {
                auto c = db.commit();
                if (!c) return Result<AnalysisReport>::failure(c.error);
            } else {
                db.rollback();
            }
        }
        if (!ok) return Result<AnalysisReport>::failure(std::move(err));
        return Result<AnalysisReport>::success(rep);
    };
    // Cancellation is not an error: roll back the partial run and report
    // it through the report flag.
    auto cancelledRun = [&]() -> Result<AnalysisReport> {
        rep.cancelled = true;
        if (ownTx) db.rollback();
        return Result<AnalysisReport>::success(rep);
    };

    // Consume the persisted dirty set inside this transaction: clear each
    // function's rows exactly like markFunctionDirty() so the next pass
    // rebuilds it, enqueue addresses that have no other seed, then empty
    // the set. Addresses already seeded from the ELF need no extra queue
    // entry — clearing their rows is enough for the skip check to fail.
    if (!metaDirty.empty()) {
        for (Addr addr : metaDirty) {
            auto cl = clearFunctionRows(db, addr);
            if (!cl) return finish(false, cl.error);
            if (!byAddr.count(addr)) {
                ElfSymbol sym = symForAddr(elf, addr, subName(addr));
                worklist.push(Seed{addr, sym, 0});
                ++rep.seedsQueued;
            }
        }
        if (auto sm = db.setMeta("dirty_functions", ""); !sm)
            return finish(false, sm.error);
    }

    size_t done = 0;
    while (!worklist.empty()) {
        if (shouldCancel()) return cancelledRun();
        Seed seed = worklist.top();
        worklist.pop();

        // Incremental skip: already-analyzed functions and addresses
        // interior to an existing Code item are left alone. Dirty seeds
        // were cleared by markFunctionDirty so they pass naturally.
        auto analyzed = functionAnalyzed(db, seed.addr);
        if (!analyzed) return finish(false, analyzed.error);
        bool skip = *analyzed;
        if (!skip) {
            auto cov = db.itemsInRange(seed.addr, seed.addr + 1);
            if (!cov) return finish(false, cov.error);
            for (const Item& it : cov.value) {
                if (it.kind == kItemCode && it.addr < seed.addr &&
                    itemEnd(it) > seed.addr) {
                    skip = true;
                    break;
                }
            }
        }
        if (skip) {
            ++rep.functionsSkipped;
        } else {
            if (auto w = writeFunction(elf, db, seed.sym, rep); !w)
                return finish(false, w.error);
        }
        ++done;
        if (opt.progress) opt.progress(done, rep.seedsQueued);
    }

    // ---- data classification ----
    if (opt.classifyStrings) {
        size_t i = 0;
        for (const ElfString& str : elf.strings()) {
            if ((++i & 0x3f) == 0 && shouldCancel()) return cancelledRun();
            const Addr end = str.addr + str.text.size() + 1;  // incl. NUL
            auto c = claimRange(db, str.addr, end, kItemString);
            if (!c) return finish(false, c.error);
            if (*c) { ++rep.itemsWritten; ++rep.stringItems; }
        }
    }
    if (opt.classifyData) {
        // Merge overlapping/adjacent allocated non-exec section ranges,
        // then claim the gaps not already covered (strings win).
        struct Span { Addr addr; Addr end; };
        std::vector<Span> spans;
        for (const ElfSection& s : elf.sections()) {
            if (!(s.flags & kShfAlloc) || (s.flags & kShfExecInstr) ||
                s.size == 0)
                continue;
            spans.push_back({s.addr, s.addr + s.size});
        }
        std::sort(spans.begin(), spans.end(),
                  [](const Span& a, const Span& b) { return a.addr < b.addr; });
        std::vector<Span> merged;
        for (const Span& s : spans) {
            if (!merged.empty() && s.addr <= merged.back().end) {
                merged.back().end = std::max(merged.back().end, s.end);
            } else {
                merged.push_back(s);
            }
        }
        size_t i = 0;
        for (const Span& s : merged) {
            if ((++i & 0x3f) == 0 && shouldCancel()) return cancelledRun();
            size_t before = rep.dataItems;
            auto g = claimGaps(db, s.addr, s.end, kItemData, &rep.dataItems);
            if (!g) return finish(false, g.error);
            rep.itemsWritten += rep.dataItems - before;
        }
    }
    return finish(true, "");
}

Result<void> Analyzer::markFunctionDirty(ReprojDb& db, Addr addr) {
    const bool ownTx = !db.inTransaction();
    if (ownTx) {
        char name[64];
        std::snprintf(name, sizeof(name), "mark function dirty %s",
                      hexAddr(addr).c_str());
        auto bt = db.beginUserTransaction(name);
        if (!bt) return Result<void>::failure(bt.error);
    }
    auto end = clearFunctionRows(db, addr);
    if (!end) {
        if (ownTx) db.rollback();
        return Result<void>::failure(end.error);
    }
    if (dirtySet_.insert(addr).second) dirty_.push_back(addr);
    if (ownTx) {
        auto c = db.commit();
        if (!c) return Result<void>::failure(c.error);
    }
    return Result<void>::success();
}

Result<void> Analyzer::reanalyzeFunction(const ElfFile& elf, ReprojDb& db,
                                         Addr addr) {
    // Resolve the build input: exact function-symbol match first, then
    // discovered symbols, then a synthesized seed for bare addresses.
    ElfSymbol sym;
    bool found = false;
    for (const ElfSymbol* s : elf.functions()) {
        if (s->value == addr) { sym = *s; found = true; break; }
    }
    if (!found) {
        for (const ElfSymbol& s : elf.discoveredSymbols()) {
            if (s.value == addr) { sym = s; found = true; break; }
        }
    }
    if (!found) {
        if (!elf.isExecutableAddress(addr)) {
            return Result<void>::failure(
                "reanalyze: no function or executable address at " +
                hexAddr(addr));
        }
        sym = symForAddr(elf, addr, subName(addr));
    }

    char name[80];
    std::snprintf(name, sizeof(name), "reanalyze %s", hexAddr(addr).c_str());
    const bool ownTx = !db.inTransaction();
    if (ownTx) {
        auto bt = db.beginUserTransaction(name);
        if (!bt) return Result<void>::failure(bt.error);
    }
    auto cleared = clearFunctionRows(db, addr);
    if (!cleared) {
        if (ownTx) db.rollback();
        return Result<void>::failure(cleared.error);
    }
    AnalysisReport rep;  // per-call stats discarded; rows are what matter
    auto w = writeFunction(elf, db, sym, rep);
    if (!w) {
        if (ownTx) db.rollback();
        return Result<void>::failure(w.error);
    }
    if (rep.functionsFailed != 0) {
        // buildFunction refused the extent — the function stays cleared
        // (Unexplored coverage restored by clearFunctionRows).
        if (ownTx) {
            auto c = db.commit();  // keep the clearing; it is honest state
            if (!c) return Result<void>::failure(c.error);
        }
        return Result<void>::failure(
            "reanalyze " + hexAddr(addr) + ": " +
            (rep.errors.empty() ? "build failed" : rep.errors.front()));
    }
    if (ownTx) {
        auto c = db.commit();
        if (!c) return Result<void>::failure(c.error);
    }
    return Result<void>::success();
}

}  // namespace dc
