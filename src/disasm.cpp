#include "dc/disasm.hpp"

#include "dc/cfg.hpp"
#include "dc/passes.hpp"
#include "dc/ir_path_emu.hpp"
#include "dc/rust.hpp"

#include <algorithm>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <deque>
#include <map>
#include <queue>
#include <set>
#include <unordered_map>
#include <thread>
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
// `multiByInsn` is an optional fallback keyed by call instruction
// address: sites the raw-IR pass could not prove but the IR path
// emulator proved on a simplified copy of the same function (the copy
// restructures statements, so Stmt* keys cannot be shared — insnAddr
// survives simplification on the surviving Call stmts).
std::vector<XrefEdge> collectXrefs(const Function& fn,
                                   const IndirectCallTargets& multi,
                                   const std::unordered_map<Addr, std::vector<Addr>>*
                                       multiByInsn = nullptr) {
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
                const Addr to = static_cast<Addr>(stmt.callee->imm);
                if (to != 0) push(from, to, kXrefCall);
                continue;
            }
            // Indirect call: provable multi-target sets become real
            // edges; unresolved ones record to=0 (the "?indirect?"
            // placeholder analogue — see disasm.hpp).
            const auto mi = multi.find(&stmt);
            if (mi != multi.end()) {
                for (Addr t : mi->second) push(from, t, kXrefCall);
                continue;
            }
            const std::vector<Addr>* insnTargets = nullptr;
            if (multiByInsn && stmt.insnAddr != 0) {
                const auto ii = multiByInsn->find(stmt.insnAddr);
                if (ii != multiByInsn->end()) insnTargets = &ii->second;
            }
            if (!insnTargets) {
                push(from, 0, kXrefCall);
            } else {
                for (Addr t : *insnTargets) push(from, t, kXrefCall);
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
                if (term.cond) {
                    // Conditional indirect: only the fall-through edge is
                    // static; the taken edge is computed.
                    const uint8_t kF = inside(term.fallthrough)
                                           ? kXrefCondJump
                                           : kXrefTailCall;
                    push(blockFrom, term.fallthrough, kF);
                } else if (term.isSwitch) {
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

// ---- skip check ----------------------------------------------------------

// True when the seed needs no build on the CURRENT db state: the function
// is already analyzed (endAddr set — an importFromImage placeholder row
// with end==0 does not count), or its entry lies strictly inside an
// existing Code item (interior of a previously claimed extent). db reads
// only; shared by the serial and parallel analyze() loops.
Result<bool> seedSkipped(ReprojDb& db, Addr addr) {
    auto analyzed = functionAnalyzed(db, addr);
    if (!analyzed) return Result<bool>::failure(analyzed.error);
    if (*analyzed) return Result<bool>::success(true);
    auto cov = db.itemsInRange(addr, addr + 1);
    if (!cov) return Result<bool>::failure(cov.error);
    for (const Item& it : cov.value) {
        if (it.kind == kItemCode && it.addr < addr && itemEnd(it) > addr)
            return Result<bool>::success(true);
    }
    return Result<bool>::success(false);
}

// ---- per-function build/write split --------------------------------------

// Outcome of the per-function pipeline. `state`:
//   kSkip   — the dispatch-time skip check fired; no build was run.
//   kOk     — fn/xrefs are ready for writeFnRows.
//   kFailed — buildFunction refused the extent (error carries why).
struct FnBuild {
    enum class State : uint8_t { kSkip, kOk, kFailed };
    State state = State::kSkip;
    Addr addr = 0;                 // seed address (write-time recheck key)
    std::string error;             // buildFunction error text (kFailed)
    Function fn;                   // lifted IR (kOk)
    uint64_t symSize = 0;          // ElfSymbol.size for the Symbol row
    std::vector<XrefEdge> xrefs;   // collectXrefs output (kOk)
};

// Pure half of writeFunction: lift the function, resolve indirect-call
// targets, extract xrefs. Reads only `elf` (const) and per-call state —
// safe to run concurrently on worker threads; ReprojDb is never touched.
FnBuild buildFnRows(const ProgramView& elf, const ElfSymbol& sym) {
    FnBuild out;
    out.addr = sym.value;
    auto fnR = buildFunction(elf, sym);
    if (!fnR) {
        out.state = FnBuild::State::kFailed;
        out.error = std::move(fnR.error);
        return out;
    }
    out.fn = std::move(fnR.value);
    // Indirect-call resolution runs on the raw lifted IR (same contract
    // as the CLI callgraph): provable callees become Imm targets, and
    // bounded multi-target sets are recorded for xref emission. The
    // `multi` Stmt* keys stay valid — fn's vectors are not reallocated
    // before collectXrefs consumes the map.
    IndirectCallTargets multi;
    // Thread the view's arch descriptor so RV64 images resolve call
    // targets with 64-bit address masking (RV32 views resolve to
    // rv32Arch() — identical to the previous default).
    const dc::ArchInfo* viewAi = dc::archById(elf.arch());
    const dc::ArchInfo& arch = viewAi ? *viewAi : dc::rv32Arch();
    resolveIndirectCallTargets(out.fn, elf, &multi, arch);
    // Post-simplify enrichment: raw x64 IR keeps cmp results in flag
    // pseudo-registers, so table-dispatch guards only become parseable
    // after copy propagation. The rewrite pass cannot rerun here —
    // simplification invalidates its Stmt* keys — so the read-only IR
    // path emulator runs on a simplified copy instead and its sites are
    // keyed by instruction address (preserved on surviving Call stmts;
    // every lifter stamps insnAddr per instruction). Only functions with
    // still-unresolved indirect calls pay for the copy.
    std::unordered_map<Addr, std::vector<Addr>> multiByInsn;
    bool anyUnresolved = false;
    for (const auto& b : out.fn.blocks) {
        for (const auto& s : b.stmts) {
            if (s.kind == StmtKind::Call && s.callee &&
                s.callee->kind != Expr::Kind::Imm &&
                multi.find(&s) == multi.end()) {
                anyUnresolved = true;
                break;
            }
        }
        if (anyUnresolved) break;
    }
    if (anyUnresolved) {
        Function simplified = out.fn;
        simplifyFunction(simplified, arch);
        for (const auto& site : resolveIndirectTargets(simplified, elf, arch)) {
            if (site.kind == IrPathSite::Kind::Call && site.siteAddr != 0 &&
                !site.targets.empty() &&
                multiByInsn.find(site.siteAddr) == multiByInsn.end())
                multiByInsn[site.siteAddr] = site.targets;
        }
    }
    out.xrefs = collectXrefs(out.fn, multi, &multiByInsn);
    out.symSize = sym.size;
    out.state = FnBuild::State::kOk;
    return out;
}

// Db-write half: applies a kOk FnBuild in the exact order the serial
// writeFunction used — functions row, symbol row, Code item claim, then
// xrefs. Runs on the analyze() calling thread only (ReprojDb is not
// internally synchronized).
Result<void> writeFnRows(ReprojDb& db, const FnBuild& b,
                         AnalysisReport& rep) {
    const Function& fn = b.fn;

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
    s.size = b.symSize;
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

    for (const XrefEdge& e : b.xrefs) {
        if (auto x = db.addXref(e.from, e.to, e.kind); !x)
            return Result<void>::failure(x.error);
        ++rep.xrefsWritten;
    }
    ++rep.functionsWritten;
    return Result<void>::success();
}

// Serial build+write for the single-function paths (reanalyzeFunction)
// and the analyze() jobs==0 loop. buildFunction failures are counted,
// not propagated — one bad extent must not sink the whole run.
Result<void> writeFunction(const ProgramView& elf, ReprojDb& db,
                           const ElfSymbol& sym, AnalysisReport& rep) {
    FnBuild b = buildFnRows(elf, sym);
    if (b.state != FnBuild::State::kOk) {
        ++rep.functionsFailed;
        if (rep.errors.size() < 16)
            rep.errors.push_back(b.state == FnBuild::State::kFailed
                                     ? b.error
                                     : "internal: empty function build");
        return Result<void>::success();
    }
    return writeFnRows(db, b, rep);
}

// Worker pool for analyze()'s parallel path (AnalysisOptions::jobs > 1).
// Workers run only the pure build half (buildFnRows); completed builds
// are tagged with their worklist sequence number so the calling thread
// can apply db writes strictly in pop order. In-flight builds are
// bounded by the worker count: submit() queues at most `workers` jobs
// ahead of the drain (the caller throttles submission).
// shutdown() is idempotent, always joins, and drops queued (not yet
// started) jobs; a job already running finishes — it only reads `elf` —
// and its result is discarded.
class FnBuildPool {
public:
    explicit FnBuildPool(const ProgramView& elf, unsigned workers)
        : elf_(elf) {
        threads_.reserve(workers);
        for (unsigned i = 0; i < workers; ++i)
            threads_.emplace_back([this] { workerLoop(); });
    }
    FnBuildPool(const FnBuildPool&) = delete;
    FnBuildPool& operator=(const FnBuildPool&) = delete;
    ~FnBuildPool() { shutdown(); }

    void submit(size_t seq, const ElfSymbol& sym) {
        {
            std::lock_guard<std::mutex> lk(mu_);
            queue_.push_back(Job{seq, sym});
        }
        cvWork_.notify_one();
    }

    // Blocks for the next completed build. Returns false only after
    // shutdown() — callers must not waitDone() past shutdown.
    bool waitDone(size_t& seq, FnBuild& build) {
        std::unique_lock<std::mutex> lk(mu_);
        cvDone_.wait(lk, [&] { return !done_.empty() || stop_; });
        if (done_.empty()) return false;
        seq = done_.front().seq;
        build = std::move(done_.front().build);
        done_.pop_front();
        return true;
    }

    void shutdown() {
        {
            std::lock_guard<std::mutex> lk(mu_);
            stop_ = true;
            queue_.clear();  // queued-but-unstarted jobs are dropped
        }
        cvWork_.notify_all();
        cvDone_.notify_all();
        for (auto& t : threads_)
            if (t.joinable()) t.join();
        threads_.clear();
    }

private:
    struct Job {
        size_t seq = 0;
        ElfSymbol sym;
    };
    struct Done {
        size_t seq = 0;
        FnBuild build;
    };

    void workerLoop() {
        for (;;) {
            Job job;
            {
                std::unique_lock<std::mutex> lk(mu_);
                cvWork_.wait(lk, [&] { return stop_ || !queue_.empty(); });
                if (stop_) return;
                if (queue_.empty()) continue;  // defensive: spurious wakeup
                job = std::move(queue_.front());
                queue_.pop_front();
            }
            FnBuild b = buildFnRows(elf_, job.sym);
            {
                std::lock_guard<std::mutex> lk(mu_);
                done_.push_back(Done{job.seq, std::move(b)});
            }
            cvDone_.notify_one();
        }
    }

    const ProgramView& elf_;
    std::vector<std::thread> threads_;
    std::mutex mu_;
    std::condition_variable cvWork_;
    std::condition_variable cvDone_;
    std::deque<Job> queue_;
    std::deque<Done> done_;
    bool stop_ = false;
};

// Resolves the ElfSymbol to build for a seed address: exact function
// symbol, then pre-registered discovered symbol, else a synthesized
// size-0 seed (functionEnd derives the extent from section/symbols).
ElfSymbol symForAddr(const ProgramView& elf, Addr addr, const std::string& name) {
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

Result<AnalysisReport> Analyzer::analyze(const ProgramView& elf, ReprojDb& db,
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
    if (opt.jobs > 1) {
        // Parallel path (AnalysisOptions::jobs): workers run only the
        // pure build half; the calling thread alone touches ReprojDb and
        // applies outcomes strictly in worklist order, so claimRange/
        // itemsInRange see exactly the serial db state and the result
        // is identical to jobs==0. `ready` buffers completed builds by
        // sequence number; head-of-line blocking is expected (builds are
        // the expensive part, writes are cheap).
        const unsigned nWorkers = std::min<unsigned>(
            {opt.jobs, 64u, static_cast<unsigned>(rep.seedsQueued)});
        FnBuildPool pool(elf, nWorkers);
        std::map<size_t, FnBuild> ready;  // seq -> outcome awaiting write
        size_t inflight = 0;   // submitted builds not yet collected
        // Outstanding outcomes (ready + inflight) are capped at
        // nWorkers: bounds both concurrent builds AND buffered Function
        // IR when an early seed's build is the slowest (head-of-line).
        size_t nextSeq = 0;    // seq assigned to the next popped seed
        size_t nextWrite = 0;  // seq of the next outcome to apply
        bool abortRun = false;    // db error — finish(false, abortErr)
        bool cancelRun = false;   // shouldCancel()/cancel() — cancelledRun()
        std::string abortErr;

        while (nextWrite < rep.seedsQueued) {
            // Dispatch: keep at most nWorkers outcomes outstanding.
            // The dispatch-time skip check sees a SUBSET of the serial
            // db state (earlier writes may still be in flight) — safe
            // because skip verdicts are monotone (rows are only added),
            // so a skip here implies a skip in serial order too. Built
            // outcomes are re-checked at write time below.
            while (!abortRun && !cancelRun && !worklist.empty() &&
                   ready.size() + inflight <
                       static_cast<size_t>(nWorkers)) {
                if (shouldCancel()) { cancelRun = true; break; }
                Seed seed = worklist.top();
                worklist.pop();
                const size_t seq = nextSeq++;
                auto sk = seedSkipped(db, seed.addr);
                if (!sk) { abortRun = true; abortErr = sk.error; break; }
                if (*sk) {
                    FnBuild b;  // state stays kSkip
                    b.addr = seed.addr;
                    ready.emplace(seq, std::move(b));
                } else {
                    pool.submit(seq, seed.sym);
                    ++inflight;
                }
            }
            if (abortRun || cancelRun) break;
            // Poll cancel once per applied outcome too — the dispatch
            // loop above stops checking once the worklist drains, and
            // the serial path polls every iteration.
            if (shouldCancel()) { cancelRun = true; break; }

            if (ready.find(nextWrite) == ready.end()) {
                // The next outcome is still building (or queued): block
                // for one completion, then loop — this frees dispatch
                // capacity and/or fills `ready`.
                size_t cseq = 0;
                FnBuild cb;
                if (!pool.waitDone(cseq, cb)) {  // unreachable: pool alive
                    abortRun = true;
                    abortErr = "internal: build pool stopped early";
                    break;
                }
                ready.emplace(cseq, std::move(cb));
                --inflight;
                continue;
            }

            FnBuild b = std::move(ready[nextWrite]);
            ready.erase(nextWrite);
            ++nextWrite;

            if (b.state == FnBuild::State::kSkip) {
                ++rep.functionsSkipped;
            } else {
                // Write-time recheck against the complete prior-write
                // state — exactly what the serial loop observes. A
                // build that serial analysis would have skipped is
                // discarded (its work was speculative).
                auto sk = seedSkipped(db, b.addr);
                if (!sk) { abortRun = true; abortErr = sk.error; break; }
                if (*sk) {
                    ++rep.functionsSkipped;
                } else if (b.state == FnBuild::State::kOk) {
                    if (auto w = writeFnRows(db, b, rep); !w) {
                        abortRun = true;
                        abortErr = w.error;
                        break;
                    }
                } else {  // kFailed — buildFunction refused the extent
                    ++rep.functionsFailed;
                    if (rep.errors.size() < 16)
                        rep.errors.push_back(b.error);
                }
            }
            ++done;
            if (opt.progress) opt.progress(done, rep.seedsQueued);
        }
        // Join workers before any return: queued jobs are dropped,
        // in-flight builds run to completion and their results are
        // discarded — the transaction rollback makes partial writes
        // safe, and no worker touches `db`.
        pool.shutdown();
        if (cancelRun) return cancelledRun();
        if (abortRun) return finish(false, std::move(abortErr));
    } else {
        while (!worklist.empty()) {
            if (shouldCancel()) return cancelledRun();
            Seed seed = worklist.top();
            worklist.pop();

            // Incremental skip: already-analyzed functions and addresses
            // interior to an existing Code item are left alone. Dirty
            // seeds were cleared by markFunctionDirty so they pass
            // naturally.
            auto sk = seedSkipped(db, seed.addr);
            if (!sk) return finish(false, sk.error);
            if (*sk) {
                ++rep.functionsSkipped;
            } else {
                if (auto w = writeFunction(elf, db, seed.sym, rep); !w)
                    return finish(false, w.error);
            }
            ++done;
            if (opt.progress) opt.progress(done, rep.seedsQueued);
        }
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
    // Rust &str slices: fat {ptr,len} pairs recovered by rust.cpp. Runs
    // after the NUL-terminated string scan (those win) and before data
    // classification so slice regions are not swallowed as Data. Gated on
    // the cheap fingerprint so non-Rust images pay nothing.
    if (opt.classifyStrings && opt.recoverRustStrings &&
        fingerprintRust(elf).isRust) {
        size_t i = 0;
        for (const RustStringSlice& s : recoverStringSlices(elf)) {
            if ((++i & 0x3f) == 0 && shouldCancel()) return cancelledRun();
            // Skip slices already covered by a String item (the
            // NUL-terminated scan above or an analyst claim) — items
            // are interval-keyed and a second overlapping claim would
            // split coverage confusingly.
            auto cov = db.itemsInRange(s.addr, s.addr + 1);
            if (!cov) return finish(false, cov.error);
            bool covered = false;
            for (const Item& it : cov.value) {
                if (it.kind == kItemString) { covered = true; break; }
            }
            if (covered) continue;
            // Rust &str data is not NUL-terminated: claim exactly len
            // bytes (recoverStringSlices caps len at maxLen=512).
            auto c = claimRange(db, s.addr, s.addr + s.len, kItemString);
            if (!c) return finish(false, c.error);
            if (*c) { ++rep.itemsWritten; ++rep.stringItems; ++rep.rustStrings; }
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

Result<void> Analyzer::reanalyzeFunction(const ProgramView& elf, ReprojDb& db,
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
