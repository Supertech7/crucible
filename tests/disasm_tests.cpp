// Unit tests for the auto-analysis engine (dc_disasm slice 1).
// Runs against the make_fixture.py sample.elf (path from argv[1]);
// registered as the dc_disasm_tests CTest with FIXTURES_REQUIRED.
#include "dc/cfg.hpp"
#include "dc/db.hpp"
#include "dc/disasm.hpp"
#include "dc/elf.hpp"
#include "dc/image.hpp"

#include <cstdint>
#include <iostream>
#include <string>

using namespace dc;

namespace {
int failures = 0;
#define CHECK(condition)                                                          \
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
        auto range = db.itemsInRange(0x2000, 0x2200);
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
    if (failures == 0) {
        std::cout << "dc_disasm_tests: all checks passed\n";
        return 0;
    }
    std::cerr << "dc_disasm_tests: " << failures << " check(s) failed\n";
    return 1;
}
