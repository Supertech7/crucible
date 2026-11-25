#pragma once

// Auto-analysis engine (BUILD_PLAN Phase 1, Workstream 3 — dc_disasm
// slice 1): turns a loaded binary into ReprojDb rows — functions, Code/
// Data/String items, and the xref graph — on top of the EXISTING RV32
// pipeline (ElfFile + cfg.cpp discovery + riscv.cpp lifter). The lifter
// is NOT re-platformed onto BinaryImage here; a BinaryImage-native path
// arrives when the lifter moves. Until then analyze() takes the ElfFile
// the lifter needs; db-side image data (segments/symbols/items) is
// expected to come from ReprojDb::importFromImage, but analyze() also
// works on a bare database.
//
// Pipeline per analyze() run:
//   1. Seed a priority worklist: entry point(s) first, then every defined
//      function symbol, then traversal-discovered functions
//      (discoverFunctions sweep — only when the ELF carries no STT_FUNC
//      symbols, mirroring the CLI). "Exports" have no ElfFile analogue
//      (dynsym-defined globals are already inside symbols()); the
//      BinaryImage-native path will supply them.
//   2. Recursive descent: buildFunction() per seed -> functions row +
//      ONE Code item per function ([entry, entry+size); when the decoder
//      halts early the item stops at decodeHaltPc so trailing bytes stay
//      Unexplored) + xrefs + an Auto-priority symbol row.
//   3. Data classification: String items for elf.strings(), then Data
//      items over the gaps of every allocated non-exec section.
//
// Item model: items MAY overlap in the schema (items.addr is the PK and
// itemsInRange is an overlap query), but the analyzer maintains a
// partition wherever possible. Writing a claim over [start,end) SPLITS
// overlapping kItemUnexplored items into their uncovered remainders
// (Unexplored -> Code/Data/String upgrade, never duplicate coverage).
// Non-Unexplored items are analyst/user data: an item already starting
// at the claim address with a different kind BLOCKS the claim (user
// wins); non-start overlaps are left in place (documented slice-1
// limitation — the partition is exact except where analyst items
// intrude).
//
// Xrefs: `from` is the producing instruction's address (Stmt/Terminator
// ::insnAddr, falling back to the block start). Call stmts -> kXrefCall
// (Imm callees; non-Imm callees resolved through
// resolveIndirectCallTargets multi-target sets — unresolved indirect
// calls record kXrefCall to address 0, the "?indirect?" analogue: a
// hook for "indirect call site" without inventing a synthetic address).
// Terminators -> kXrefJump/kXrefCondJump inside the function extent,
// kXrefTailCall for edges leaving it (mirroring collectCallTargets);
// recovered jump-table switches emit kXrefJump per case target.
//
// Transactions: analyze() wraps the WHOLE run in one user transaction
// (default name "auto-analysis") so the entire analysis is a single undo
// step; on cancel it rolls back. reanalyzeFunction() uses
// "reanalyze 0x<addr>", markFunctionDirty() "mark function dirty
// 0x<addr>". If the db is already inside a user transaction the engine
// participates in it instead of opening its own.
//
// Incremental invalidation (Dependency Invalidator seed):
//   markFunctionDirty(db, addr) clears the function's rows (functions
//   row, its Code item, outgoing xrefs in [entry,end)) and enqueues addr
//   for the next analyze() at top priority.
//   reanalyzeFunction(elf, db, addr) clears and immediately rebuilds just
//   that function. Callers' xrefs TO the function are kept — signature-
//   change propagation to callers is deferred work.
//
// Threading: the worklist is a priority queue and per-function build/xref
// extraction is side-effect free outside ReprojDb (buildFunction,
// resolveIndirectCallTargets and collectXrefs only read the const
// ElfFile and per-call state — the same contract the CLI's --jobs worker
// pool already relies on). AnalysisOptions::jobs > 1 therefore fans the
// pure build half out to a small worker pool while the calling thread
// applies db writes strictly in worklist order, so claimRange/
// itemsInRange overlap resolution sees exactly the serial db state and
// the resulting database is identical for any job count. ReprojDb
// itself is not internally synchronized — all db access stays on the
// analyze() calling thread. jobs == 0 (the default) keeps the whole run
// on the calling thread. markFunctionDirty()/reanalyzeFunction() are
// single-function paths and always run serially.

#include "dc/db.hpp"
#include "dc/program_view.hpp"
#include "dc/result.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <unordered_set>
#include <vector>

namespace dc {

struct AnalysisOptions {
    // Seed sources (all default on).
    bool seedEntryPoints = true;
    bool seedFunctionSymbols = true;
    // discoverFunctions() sweep — only consulted when the ELF has no
    // STT_FUNC symbols (same rule as the CLI pipeline).
    bool seedDiscoveredFunctions = true;
    // String items from elf.strings() and Data items over allocated
    // non-exec sections.
    bool classifyStrings = true;
    bool classifyData = true;
    // Rust &str string-slice recovery (rust.cpp recoverStringSlices)
    // folded into String items — only consulted when the image
    // fingerprints as Rust (cheap gate; non-Rust images pay nothing).
    bool recoverRustStrings = true;

    // Called after each worklist item with (processed, queued). `queued`
    // is the seed count known so far (the queue does not grow during a
    // run — cross-function discovery is deferred, see header).
    std::function<void(size_t done, size_t total)> progress;
    // Polled alongside the Analyzer::cancel() flag; return true to abort.
    std::function<bool()> shouldCancel;
    // User-transaction name for the whole run.
    std::string transactionName = "auto-analysis";

    // Worker threads for the per-function build phase. 0 (default) runs
    // everything on the calling thread; >1 enables the worker pool
    // described in the header's Threading note (clamped to 64). Output
    // is identical either way — only wall-clock time differs.
    unsigned jobs = 0;
};

struct AnalysisReport {
    size_t seedsQueued = 0;        // worklist items popped+processed
    size_t functionsWritten = 0;  // buildFunction succeeded, rows written
    size_t functionsFailed = 0;   // buildFunction refused the extent
    size_t functionsSkipped = 0;  // already analyzed (incremental run)
    size_t itemsWritten = 0;      // claimRange writes (Code/Data/String)
    size_t xrefsWritten = 0;
    size_t stringItems = 0;
    size_t rustStrings = 0;   // of stringItems, recovered Rust &str slices
    size_t dataItems = 0;
    // First few buildFunction error strings (capped at 16).
    std::vector<std::string> errors;
    bool cancelled = false;
};

class Analyzer {
public:
    Analyzer() = default;
    Analyzer(const Analyzer&) = delete;
    Analyzer& operator=(const Analyzer&) = delete;

    // Runs the full auto-analysis pass into `db`. The db need not have
    // been importFromImage'd first — seeds come from the ElfFile — but
    // image-derived rows (segments/symbols/entry_points) only exist when
    // the caller imported the image.
    Result<AnalysisReport> analyze(const ProgramView& elf, ReprojDb& db,
                                   const AnalysisOptions& opt = {});

    // Dependency-invalidator seed: clears addr's functions row, its Code
    // item, and every xref originating inside [entry,end), restores
    // Unexplored coverage over the extent, and queues addr for the next
    // analyze() at top priority. Safe on unknown addresses (just queues
    // the seed). Does not need the ElfFile.
    Result<void> markFunctionDirty(ReprojDb& db, Addr addr);

    // Clears addr's rows and immediately rebuilds that one function
    // ("reanalyze 0x<addr>" transaction). The symbol is resolved from
    // elf.functions()/discoveredSymbols() by exact entry match, falling
    // back to a synthesized "sub_<hex>" seed when addr is executable.
    // Fails when addr is not an executable address and no symbol matches.
    Result<void> reanalyzeFunction(const ProgramView& elf, ReprojDb& db,
                                   Addr addr);

    // Asynchronous-cancel token: the next analyze()/reanalyzeFunction()
    // iteration observes it and aborts (rolling back its transaction).
    // analyze() clears the flag on entry, so cancel() only affects the
    // in-flight run.
    void cancel() { cancelled_.store(true, std::memory_order_relaxed); }

    // Drops queued dirty addresses and the cancel flag.
    void reset();

private:
    struct Seed {
        Addr addr = 0;
        ElfSymbol sym;   // buildFunction input (size may be 0)
        int prio = 0;    // lower pops first: dirty < entry < sym < discovered
    };

    std::atomic<bool> cancelled_{false};
    // Addresses queued by markFunctionDirty(), consumed by analyze().
    std::vector<Addr> dirty_;
    std::unordered_set<Addr> dirtySet_;
};

}  // namespace dc
