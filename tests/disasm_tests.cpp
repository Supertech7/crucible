// Unit tests for the auto-analysis engine (dc_disasm slice 1).
// Runs against the make_fixture.py sample.elf (path from argv[1]);
// registered as the dc_disasm_tests CTest with FIXTURES_REQUIRED.
#include "dc/cfg.hpp"
#include "dc/db.hpp"
#include "dc/disasm.hpp"
#include "dc/elf.hpp"
#include "dc/image.hpp"

#include <algorithm>
#include <cstdint>
#include <iostream>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

using namespace dc;

namespace {
int failures = 0;
#define CHECK(condition, ...)                                                          \
    do {                                                                          \
        if (!(condition)) {                                                       \
            std::cerr << __FILE__ << ':' << __LINE__ << ": check failed: "        \
                      << #condition << "\n";                                      \
            ++failures;                                                           \
        }                                                                         \
    } while (false)

const ElfSymbol* findSymbol(const ElfFile& elf, const char* name) {
    for (const ElfSymbol* s : elf.functions()) {
        if (s->name == name) return s;
    }
    return nullptr;
}

// True when `from` lies inside [lo,hi).
bool fromInside(Addr from, Addr lo, Addr hi) { return from >= lo && from < hi; }

void testAnalyzeImported(const ElfFile& elf, const char* path) {
    auto dbR = ReprojDb::open(":memory:");
    CHECK(dbR);
    if (!dbR) return;
    ReprojDb db = std::move(dbR.value);

    BinaryImage img = BinaryImage::fromElf(elf);
    auto imp = db.importFromImage(img);
    if (!imp) std::cerr << "importFromImage error: " << imp.error << "\n";
    CHECK(imp);

    const ElfSymbol* add = findSymbol(elf, "add");
    const ElfSymbol* main = findSymbol(elf, "main");
    const ElfSymbol* max = findSymbol(elf, "max");
    CHECK(add && main && max);
    if (!add || !main || !max) return;

    Analyzer analyzer;
    size_t progressCalls = 0;
    AnalysisOptions opt;
    opt.progress = [&](size_t, size_t) { ++progressCalls; };
    auto rep = analyzer.analyze(elf, db, opt);
    if (!rep) {
        std::cerr << "analyze error: " << rep.error << "\n";
    }
    CHECK(rep);
    if (!rep) return;
    CHECK(!rep->cancelled);
    CHECK(rep->functionsWritten >= elf.functions().size());
    CHECK(rep->functionsFailed == 0);
    CHECK(rep->xrefsWritten > 0);
    CHECK(rep->itemsWritten > 0);
    CHECK(progressCalls > 0);
    if (rep->functionsFailed != 0) {
        for (const auto& e : rep->errors) std::cerr << "  build fail: " << e << "\n";
    }

    // functions rows
    auto fns = db.functions();
    CHECK(fns);
    if (fns) {
        CHECK(fns->size() >= elf.functions().size());
        bool sawAdd = false, sawMain = false;
        for (const FunctionRow& f : *fns) {
            if (f.addr == add->value) {
                sawAdd = true;
                CHECK(f.name == "add");
                CHECK(f.end > f.addr);
            }
            if (f.addr == main->value) {
                sawMain = true;
                CHECK(f.name == "main");
            }
        }
        CHECK(sawAdd && sawMain);
    }

    // Code items cover function extents
    auto addItem = db.getItem(add->value);
    CHECK(addItem && addItem->has_value() &&
          addItem->value().kind == kItemCode);
    auto mainFn = db.getFunction(main->value);
    CHECK(mainFn && mainFn->has_value());
    if (mainFn && mainFn->has_value()) {
        auto mainItem = db.getItem(main->value);
        CHECK(mainItem && mainItem->has_value() &&
              mainItem->value().kind == kItemCode);
    }

    // .text range carries many Code items (per-function granularity)
    {
        Addr textStart = add->value;  // 0x1000, first function
        Addr textEnd = textStart;
        for (const ElfSymbol* s : elf.functions())
            textEnd = std::max<Addr>(textEnd, functionEnd(elf, *s));
        auto range = db.itemsInRange(textStart, textEnd);
        CHECK(range);
        if (range) {
            size_t codeItems = 0;
            for (const Item& it : range.value)
                if (it.kind == kItemCode) ++codeItems;
            CHECK(codeItems >= elf.functions().size() / 2);
        }
    }

    // Known call edge: main -> add (jal inside main's extent)
    {
        auto to = db.xrefsTo(add->value);
        CHECK(to);
        bool sawCall = false;
        Addr mainEnd = mainFn && mainFn->has_value() ? mainFn->value().end
                                                     : functionEnd(elf, *main);
        if (to) {
            for (const Xref& x : to.value) {
                if (x.kind == kXrefCall &&
                    fromInside(x.from, main->value, mainEnd)) {
                    sawCall = true;
                }
            }
        }
        CHECK(sawCall);
    }

    // Strings became String items
    CHECK(!elf.strings().empty());
    size_t stringItems = 0;
    for (const ElfString& str : elf.strings()) {
        auto it = db.getItem(str.addr);
        if (it && it->has_value() && it->value().kind == kItemString)
            ++stringItems;
    }
    CHECK(stringItems >= elf.strings().size() / 2);

    // .rodata carries Data items in the gaps between strings
    {
        auto range = db.itemsInRange(0x3000, 0x3200);
        CHECK(range);
        if (range) {
            bool sawData = false, sawString = false;
            for (const Item& it : range.value) {
                if (it.kind == kItemData) sawData = true;
                if (it.kind == kItemString) sawString = true;
            }
            CHECK(sawData && sawString);
        }
    }

    // Unexplored upgrade: bytes that were Unexplored pre-analysis are now
    // classified (spot-check a mid-.text function and a rodata gap).
    {
        auto it = db.getItem(max->value);
        CHECK(it && it->has_value() && it->value().kind == kItemCode);
    }

    // Incremental: second analyze() is a no-op for functions.
    {
        AnalysisReport rep2;
        auto r2 = analyzer.analyze(elf, db, AnalysisOptions{});
        CHECK(r2);
        if (r2) {
            rep2 = *r2;
            CHECK(rep2.functionsWritten == 0);
            CHECK(rep2.functionsSkipped >= elf.functions().size());
        }
    }

    // Dependency invalidator: dirty -> cleared -> next analyze rebuilds.
    // `main` has an outgoing call edge (main -> add) so its xref removal
    // is observable; callers' xrefs TO main are kept by design.
    const Addr mainEnd =
        (mainFn && mainFn->has_value()) ? mainFn->value().end
                                         : functionEnd(elf, *main);
    CHECK(analyzer.markFunctionDirty(db, main->value));
    {
        auto f = db.getFunction(main->value);
        CHECK(!f->has_value());
        auto it = db.getItem(main->value);
        CHECK(it && it->has_value() && it->value().kind == kItemUnexplored);
        // No xref may originate inside main's old extent anymore.
        auto all = db.items();  // sanity: db still readable
        CHECK(all);
        auto toAdd = db.xrefsTo(add->value);
        CHECK(toAdd);
        if (toAdd) {
            for (const Xref& x : toAdd.value) {
                CHECK(!fromInside(x.from, main->value, mainEnd));
            }
        }
    }
    {
        auto r3 = analyzer.analyze(elf, db, AnalysisOptions{});
        CHECK(r3);
        if (r3) CHECK(r3->functionsWritten >= 1);
        auto f = db.getFunction(main->value);
        CHECK(f && f->has_value() && f->value().name == "main");
        auto it = db.getItem(main->value);
        CHECK(it && it->has_value() && it->value().kind == kItemCode);
        // The main -> add call edge is back.
        auto toAdd = db.xrefsTo(add->value);
        CHECK(toAdd);
        bool sawCall = false;
        if (toAdd) {
            for (const Xref& x : toAdd.value) {
                if (x.kind == kXrefCall &&
                    fromInside(x.from, main->value, mainEnd))
                    sawCall = true;
            }
        }
        CHECK(sawCall);
    }

    // reanalyzeFunction rebuilds a single function in place.
    CHECK(analyzer.reanalyzeFunction(elf, db, add->value));
    {
        auto f = db.getFunction(add->value);
        CHECK(f && f->has_value() && f->value().name == "add");
        auto it = db.getItem(add->value);
        CHECK(it && it->has_value() && it->value().kind == kItemCode);
    }

    // Persisted dirty set (ReprojDb::retype): analyze() consumes it —
    // clears the listed functions' rows, rebuilds them, empties meta.
    {
        char addrBuf[24];
        std::snprintf(addrBuf, sizeof(addrBuf), "0x%llx",
                      static_cast<unsigned long long>(add->value));
        auto rt = db.retype(addrBuf, "uint32_t(uint32_t)");
        CHECK(rt);
        auto dm = db.getMeta("dirty_functions");
        CHECK(dm && dm->has_value() &&
              dm->value().find(addrBuf) != std::string::npos);
        auto r4 = analyzer.analyze(elf, db, AnalysisOptions{});
        CHECK(r4);
        if (r4) CHECK(r4->functionsWritten >= 1);
        // Set consumed.
        dm = db.getMeta("dirty_functions");
        CHECK(dm && (!dm->has_value() || dm->value().empty()));
        // The dirty-marked function was rebuilt.
        auto f = db.getFunction(add->value);
        CHECK(f && f->has_value() && f->value().name == "add");
        auto it = db.getItem(add->value);
        CHECK(it && it->has_value() && it->value().kind == kItemCode);
    }
    (void)path;
}

void testAnalyzeBareDb(const ElfFile& elf) {
    // No importFromImage: analysis still produces functions/items/xrefs.
    auto dbR = ReprojDb::open(":memory:");
    CHECK(dbR);
    if (!dbR) return;
    ReprojDb db = std::move(dbR.value);
    const ElfSymbol* add = findSymbol(elf, "add");
    if (!add) return;
    Analyzer analyzer;
    auto rep = analyzer.analyze(elf, db, AnalysisOptions{});
    CHECK(rep);
    if (!rep) return;
    auto f = db.getFunction(add->value);
    CHECK(f && f->has_value() && f->value().name == "add");
    auto it = db.getItem(add->value);
    CHECK(it && it->has_value() && it->value().kind == kItemCode);
}

void testUndoRestores(const ElfFile& elf) {
    auto dbR = ReprojDb::open(":memory:");
    CHECK(dbR);
    if (!dbR) return;
    ReprojDb db = std::move(dbR.value);
    BinaryImage img = BinaryImage::fromElf(elf);
    auto imp = db.importFromImage(img);
    if (!imp) std::cerr << "importFromImage error: " << imp.error << "\n";
    CHECK(imp);

    const ElfSymbol* add = findSymbol(elf, "add");
    const ElfSymbol* main = findSymbol(elf, "main");
    if (!add || !main) return;

    Analyzer analyzer;
    auto rep = analyzer.analyze(elf, db, AnalysisOptions{});
    CHECK(rep);
    if (!rep) return;
    CHECK(db.canUndo());
    CHECK(db.undoName() == "auto-analysis");

    // One undo reverts the whole run back to the post-import state.
    CHECK(db.undo());
    {
        auto f = db.getFunction(add->value);
        CHECK(!f->has_value());          // import only seeded entry (main)
        auto it = db.getItem(add->value);  // .text segment start (0x1000)
        CHECK(it && it->has_value() && it->value().kind == kItemUnexplored);
        auto to = db.xrefsTo(add->value);
        CHECK(to && to->empty());
        // entry placeholder row survives (it came from import, not analysis)
        auto fm = db.getFunction(main->value);
        CHECK(fm && fm->has_value());
    }
    CHECK(db.canRedo());
    CHECK(db.redo());
    {
        auto f = db.getFunction(add->value);
        CHECK(f && f->has_value() && f->value().name == "add");
    }
}

void testCancel(const ElfFile& elf) {
    auto dbR = ReprojDb::open(":memory:");
    CHECK(dbR);
    if (!dbR) return;
    ReprojDb db = std::move(dbR.value);
    const ElfSymbol* add = findSymbol(elf, "add");
    if (!add) return;
    Analyzer analyzer;
    AnalysisOptions opt;
    opt.shouldCancel = [] { return true; };  // abort on first check
    auto rep = analyzer.analyze(elf, db, opt);
    CHECK(rep);
    if (rep) CHECK(rep->cancelled);
    // Rolled back: nothing was written.
    auto f = db.getFunction(add->value);
    CHECK(!f->has_value());
}

// ---- parallel analyze() (AnalysisOptions::jobs) --------------------------

// Collects every xref row: xrefsFrom() is exact-match, so scan each Code
// item's extent at instruction granularity (RV32/RVC insns are >= 2-byte
// aligned). Only used on the small test fixture.
std::vector<Xref> allXrefs(ReprojDb& db) {
    std::vector<Xref> out;
    auto items = db.items();
    if (!items) return out;
    for (const Item& it : items.value) {
        if (it.kind != kItemCode || it.length == 0) continue;
        const Addr end = it.addr + it.length;
        for (Addr a = it.addr; a + 1 < end; a += 2) {
            auto xs = db.xrefsFrom(a);
            if (xs) out.insert(out.end(), xs->begin(), xs->end());
        }
    }
    std::sort(out.begin(), out.end(), [](const Xref& x, const Xref& y) {
        return std::tie(x.from, x.to, x.kind) <
               std::tie(y.from, y.to, y.kind);
    });
    return out;
}

bool sameItem(const Item& a, const Item& b) {
    return a.addr == b.addr && a.length == b.length && a.kind == b.kind &&
           a.typeId == b.typeId && a.count == b.count;
}
bool sameFnRow(const FunctionRow& a, const FunctionRow& b) {
    return a.addr == b.addr && a.name == b.name && a.end == b.end &&
           a.frameSize == b.frameSize && a.flags == b.flags &&
           a.proto == b.proto;
}
bool sameSymbol(const Symbol& a, const Symbol& b) {
    return a.addr == b.addr && a.name == b.name &&
           static_cast<int>(a.kind) == static_cast<int>(b.kind) &&
           a.size == b.size &&
           static_cast<int>(a.priority) == static_cast<int>(b.priority) &&
           a.src == b.src && a.ord == b.ord;
}
bool sameXref(const Xref& a, const Xref& b) {
    return a.from == b.from && a.to == b.to && a.kind == b.kind;
}
bool sameReport(const AnalysisReport& a, const AnalysisReport& b) {
    return a.seedsQueued == b.seedsQueued &&
           a.functionsWritten == b.functionsWritten &&
           a.functionsFailed == b.functionsFailed &&
           a.functionsSkipped == b.functionsSkipped &&
           a.itemsWritten == b.itemsWritten &&
           a.xrefsWritten == b.xrefsWritten &&
           a.stringItems == b.stringItems &&
           a.dataItems == b.dataItems && a.errors == b.errors &&
           a.cancelled == b.cancelled;
}

// Deep-compares two databases produced by analyze() runs. Prints the
// first difference found; returns true when identical.
bool sameDb(ReprojDb& a, ReprojDb& b, const char* tag) {
    auto countsA = a.tableCounts();
    auto countsB = b.tableCounts();
    CHECK(countsA && countsB);
    if (!countsA || !countsB) return false;
    if (countsA->size() != countsB->size()) {
        std::cerr << tag << ": tableCounts size differs\n";
        return false;
    }
    for (size_t i = 0; i < countsA->size(); ++i) {
        if ((*countsA)[i].table != (*countsB)[i].table ||
            (*countsA)[i].rows != (*countsB)[i].rows) {
            std::cerr << tag << ": tableCounts differ at "
                      << (*countsA)[i].table << " (" << (*countsA)[i].rows
                      << " vs " << (*countsB)[i].rows << ")\n";
            return false;
        }
    }
    auto itemsA = a.items(), itemsB = b.items();
    CHECK(itemsA && itemsB);
    if (!itemsA || !itemsB || itemsA->size() != itemsB->size()) {
        std::cerr << tag << ": items() differ\n";
        return false;
    }
    for (size_t i = 0; i < itemsA->size(); ++i) {
        if (!sameItem((*itemsA)[i], (*itemsB)[i])) {
            std::cerr << tag << ": item " << i << " differs\n";
            return false;
        }
    }
    auto fnsA = a.functions(), fnsB = b.functions();
    CHECK(fnsA && fnsB);
    if (!fnsA || !fnsB || fnsA->size() != fnsB->size()) {
        std::cerr << tag << ": functions() differ\n";
        return false;
    }
    for (size_t i = 0; i < fnsA->size(); ++i) {
        if (!sameFnRow((*fnsA)[i], (*fnsB)[i])) {
            std::cerr << tag << ": function row " << i << " ("
                      << (*fnsA)[i].name << ") differs\n";
            return false;
        }
    }
    auto symsA = a.symbols(), symsB = b.symbols();
    CHECK(symsA && symsB);
    if (!symsA || !symsB || symsA->size() != symsB->size()) {
        std::cerr << tag << ": symbols() differ\n";
        return false;
    }
    for (size_t i = 0; i < symsA->size(); ++i) {
        if (!sameSymbol((*symsA)[i], (*symsB)[i])) {
            std::cerr << tag << ": symbol row " << i << " ("
                      << (*symsA)[i].name << ") differs\n";
            return false;
        }
    }
    std::vector<Xref> xsA = allXrefs(a), xsB = allXrefs(b);
    if (xsA.size() != xsB.size()) {
        std::cerr << tag << ": xref count differs (" << xsA.size() << " vs "
                  << xsB.size() << ")\n";
        return false;
    }
    for (size_t i = 0; i < xsA.size(); ++i) {
        if (!sameXref(xsA[i], xsB[i])) {
            std::cerr << tag << ": xref " << i << " differs\n";
            return false;
        }
    }
    return true;
}

void testParallelDeterminism(const ElfFile& elf) {
    const ElfSymbol* add = findSymbol(elf, "add");
    const ElfSymbol* main = findSymbol(elf, "main");
    CHECK(add && main);
    if (!add || !main) return;

    // Fresh db pair: jobs=0 (serial) vs jobs=4 (parallel) must produce
    // identical databases and identical reports.
    auto openPair = [&]() {
        auto a = ReprojDb::open(":memory:");
        auto b = ReprojDb::open(":memory:");
        CHECK(a && b);
        return std::pair<ReprojDb, ReprojDb>(std::move(a.value),
                                             std::move(b.value));
    };
    auto runPair = [&](unsigned jobsB, AnalysisReport* repA,
                       AnalysisReport* repB, ReprojDb* dbA, ReprojDb* dbB,
                       Analyzer* anA, Analyzer* anB) {
        AnalysisOptions oa, ob;
        ob.jobs = jobsB;
        auto ra = anA->analyze(elf, *dbA, oa);
        auto rb = anB->analyze(elf, *dbB, ob);
        CHECK(ra && rb);
        if (ra && rb) {
            *repA = *ra;
            *repB = *rb;
        }
    };

    {
        auto p = openPair();
        ReprojDb& dbA = p.first;
        ReprojDb& dbB = p.second;
        CHECK(dbA.importFromImage(BinaryImage::fromElf(elf)));
        CHECK(dbB.importFromImage(BinaryImage::fromElf(elf)));
        Analyzer anA, anB;
        AnalysisReport repA, repB;
        runPair(4, &repA, &repB, &dbA, &dbB, &anA, &anB);
        CHECK(repA.functionsWritten > 1);  // multi-function fixture
        CHECK(sameReport(repA, repB));
        CHECK(sameDb(dbA, dbB, "parallel vs serial"));

        // Skip path: a second analyze() on both must skip everything and
        // leave the databases identical.
        {
            AnalysisReport repA2, repB2;
            runPair(4, &repA2, &repB2, &dbA, &dbB, &anA, &anB);
            CHECK(repA2.functionsWritten == 0);
            CHECK(repA2.functionsSkipped >= elf.functions().size());
            CHECK(sameReport(repA2, repB2));
            CHECK(sameDb(dbA, dbB, "second analyze"));
        }

        // Dirty seeds: markFunctionDirty queues at top priority on the
        // next analyze(); parallel and serial must rebuild identically.
        CHECK(anA.markFunctionDirty(dbA, main->value));
        CHECK(anB.markFunctionDirty(dbB, main->value));
        {
            AnalysisReport repA3, repB3;
            runPair(4, &repA3, &repB3, &dbA, &dbB, &anA, &anB);
            CHECK(repA3.functionsWritten >= 1);
            CHECK(sameReport(repA3, repB3));
            CHECK(sameDb(dbA, dbB, "dirty rebuild"));
        }
    }

    // Cancellation mid-run with workers active: the run must roll back
    // cleanly (no partial writes) and join all workers before returning.
    {
        auto p = openPair();
        ReprojDb& dbA = p.first;
        ReprojDb& dbB = p.second;
        CHECK(dbA.importFromImage(BinaryImage::fromElf(elf)));
        CHECK(dbB.importFromImage(BinaryImage::fromElf(elf)));
        Analyzer anA, anB;
        size_t progressA = 0, progressB = 0;
        AnalysisOptions oa, ob;
        ob.jobs = 4;
        // Trip after a couple of writes so both runs cancel mid-flight
        // (the fixture queues well over 4 seeds).
        oa.shouldCancel = [&] { return progressA >= 2; };
        ob.shouldCancel = [&] { return progressB >= 2; };
        oa.progress = [&](size_t, size_t) { ++progressA; };
        ob.progress = [&](size_t, size_t) { ++progressB; };
        auto ra = anA.analyze(elf, dbA, oa);
        auto rb = anB.analyze(elf, dbB, ob);
        CHECK(ra && rb);
        if (ra && rb) {
            CHECK(ra->seedsQueued > 4);
            CHECK(rb->seedsQueued > 4);
            CHECK(ra->cancelled);
            CHECK(rb->cancelled);
        }
        // Rolled back: no analyzed function rows on either db.
        auto fa = dbA.getFunction(add->value);
        auto fb = dbB.getFunction(add->value);
        CHECK(fa && fb);
        if (fa && fb) {
            CHECK(!fa->has_value());
            CHECK(!fb->has_value());
        }
    }
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cerr << "usage: dc_disasm_tests <sample.elf>\n";
        return 2;
    }
    auto elfR = ElfFile::load(argv[1]);
    if (!elfR) {
        std::cerr << "error: " << elfR.error << "\n";
        return 1;
    }
    ElfFile& elf = elfR.value;
    testAnalyzeImported(elf, argv[1]);
    testAnalyzeBareDb(elf);
    testUndoRestores(elf);
    testCancel(elf);
    testParallelDeterminism(elf);
    if (failures == 0) {
        std::cout << "dc_disasm_tests: all checks passed\n";
        return 0;
    }
    std::cerr << "dc_disasm_tests: " << failures << " check(s) failed\n";
    return 1;
}
