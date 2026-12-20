// PDB -> --image line-info tests: dc::clidetail::pdbSectionVa() (1-based
// PE section number -> image VA) and pdbLineInfo() (DBI section
// contributions + C13 line programs -> FnSourceLocs/FnLineMarks for a
// built Function). Uses the shared synthetic MSF/PDB fixture
// (pdb_fixture.hpp — the same one dc_pdb_tests uses) with the optional
// extra section contribution covering the C13 line range, plus a
// hand-built BinaryImage standing in for the PE loader's section table.
// Compiles the clidetail sources under test (pdbpipe.cpp + its
// heuristics/callgraph/output helper deps) directly into this
// executable — see the CMakeLists EOF block.

#include "../src/cli/cli_internal.hpp"

#include "dc/image.hpp"
#include "dc/pdb.hpp"

#include "pdb_fixture.hpp"

#include <cstdio>
#include <optional>
#include <string>
#include <vector>

namespace {

int failures = 0;

#define CHECK(condition, ...)                                                          \
    do {                                                                          \
        if (!(condition)) {                                                       \
            std::fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__,           \
                         __LINE__, #condition);                                   \
            ++failures;                                                           \
        }                                                                         \
    } while (false)

using namespace dc::clidetail;

constexpr dc::Addr kImageBase = 0x140000000;
constexpr dc::Addr kTextVa = kImageBase + 0x1000;   // PE section 1 (.text)
constexpr dc::Addr kDataVa = kImageBase + 0x2000;   // PE section 2 (.data)

// Minimal BinaryImage shaped like the PE loader's output: one
// ImageSection per section-table entry, in order, addr = ImageBase+RVA.
dc::BinaryImage makePeImage() {
    dc::BinaryImage img;
    img.setImageBase(kImageBase);
    dc::ImageSection text;
    text.name = ".text";
    text.addr = kTextVa;
    text.size = 0x1000;
    text.fileBacked = true;
    dc::ImageSection data;
    data.name = ".data";
    data.addr = kDataVa;
    data.size = 0x100;
    data.fileBacked = true;
    img.sections.push_back(text);
    img.sections.push_back(data);
    return img;
}

dc::PdbFile loadFixturePdb(bool lineContribution) {
    const std::vector<uint8_t> bytes = pdbfixture::makePdb(lineContribution);
    auto res = dc::PdbFile::load(std::span<const uint8_t>(bytes));
    CHECK(res.ok);
    if (!res.ok) {
        std::fprintf(stderr, "fixture load failed: %s\n", res.error.c_str());
        return dc::PdbFile{};
    }
    return std::move(res.value);
}

dc::Function makeFn(dc::Addr addr, dc::Addr size) {
    dc::Function fn;
    fn.name = "doWork";
    fn.address = addr;
    fn.size = size;
    return fn;
}

// The fixture's C13 program covers section-1 offsets 0x100..0x130:
//   +0x00 line 5  stmt  file[0] = C:\src\alpha.cpp
//   +0x08 line 10 stmt  file[0] = C:\src\alpha.cpp
//   +0x20 line 200 expr file[0] = C:\src\alpha.cpp
//   +0x28 line 7  stmt  file[1] = C:\src\beta.h
// so section-1 VAs kTextVa+0x100..+0x130 carry those four rows.
void testSectionVa() {
    const dc::BinaryImage img = makePeImage();
    CHECK(pdbSectionVa(img, 1).has_value());
    CHECK(pdbSectionVa(img, 1).value() == kTextVa);
    CHECK(pdbSectionVa(img, 2).has_value());
    CHECK(pdbSectionVa(img, 2).value() == kDataVa);
    CHECK(!pdbSectionVa(img, 0).has_value());
    CHECK(!pdbSectionVa(img, 3).has_value());
    CHECK(!pdbSectionVa(img, 0xffff).has_value());
}

void testPdbLineInfo() {
    dc::PdbFile pdb = loadFixturePdb(true);
    CHECK(pdb.contributions().size() == 2);
    const dc::BinaryImage img = makePeImage();

    // Function exactly covering the contributed line range.
    dc::FnSourceLocs sourceLocs;
    dc::FnLineMarks lineMarks;
    const dc::Function fn = makeFn(kTextVa + 0x100, 0x30);
    pdbLineInfo(pdb, img, fn, sourceLocs, lineMarks);

    const auto sit = sourceLocs.find(fn.address);
    CHECK(sit != sourceLocs.end());
    if (sit != sourceLocs.end()) {
        CHECK(sit->second.file == "C:\\src\\alpha.cpp");
        CHECK(sit->second.line == 5);
    }
    const auto lit = lineMarks.find(fn.address);
    CHECK(lit != lineMarks.end());
    if (lit != lineMarks.end()) {
        const auto& marks = lit->second;
        CHECK(marks.size() == 4);
        if (marks.size() == 4) {
            CHECK(marks[0].addr == kTextVa + 0x100);
            CHECK(marks[0].file == "C:\\src\\alpha.cpp");
            CHECK(marks[0].line == 5);
            CHECK(marks[1].addr == kTextVa + 0x108);
            CHECK(marks[1].line == 10);
            CHECK(marks[2].addr == kTextVa + 0x120);
            CHECK(marks[2].line == 200);   // expression range still maps
            CHECK(marks[3].addr == kTextVa + 0x128);
            CHECK(marks[3].file == "C:\\src\\beta.h");
            CHECK(marks[3].line == 7);
        }
    }

    // Partial overlap: [0x0F0, 0x110) clips the contribution's head —
    // the +0x100 and +0x108 rows land inside, +0x120/+0x128 do not.
    dc::FnSourceLocs sl2;
    dc::FnLineMarks lm2;
    const dc::Function partial = makeFn(kTextVa + 0x0F0, 0x20);
    pdbLineInfo(pdb, img, partial, sl2, lm2);
    const auto pl = lm2.find(partial.address);
    CHECK(pl != lm2.end());
    if (pl != lm2.end()) {
        CHECK(pl->second.size() == 2);
        if (pl->second.size() == 2) {
            CHECK(pl->second[0].addr == kTextVa + 0x100);
            CHECK(pl->second[0].line == 5);
            CHECK(pl->second[1].addr == kTextVa + 0x108);
            CHECK(pl->second[1].line == 10);
        }
    }
    // The clipped function's first in-range row still seeds sourceLocs.
    CHECK(sl2.count(partial.address) == 1);

    // Outside every contribution: no module candidates -> no marks.
    dc::FnSourceLocs sl3;
    dc::FnLineMarks lm3;
    const dc::Function outside = makeFn(kTextVa + 0x200, 0x10);
    pdbLineInfo(pdb, img, outside, sl3, lm3);
    CHECK(lm3.empty());
    CHECK(sl3.empty());

    // size == 0 functions are skipped (same guard as the DWARF fallback).
    dc::FnSourceLocs sl4;
    dc::FnLineMarks lm4;
    const dc::Function empty = makeFn(kTextVa + 0x100, 0);
    pdbLineInfo(pdb, img, empty, sl4, lm4);
    CHECK(lm4.empty());
    CHECK(sl4.empty());

    // Without the extra contribution the C13 range is not contributed:
    // the same function gets nothing.
    dc::PdbFile pdbNoContrib = loadFixturePdb(false);
    CHECK(pdbNoContrib.contributions().size() == 1);
    dc::FnSourceLocs sl5;
    dc::FnLineMarks lm5;
    pdbLineInfo(pdbNoContrib, img, fn, sl5, lm5);
    CHECK(lm5.empty());
    CHECK(sl5.empty());
}

void testPdbLineInfoPrecedence() {
    dc::PdbFile pdb = loadFixturePdb(true);
    const dc::BinaryImage img = makePeImage();
    const dc::Function fn = makeFn(kTextVa + 0x100, 0x30);

    // Existing entries win: Go-pclntab/DWARF-style metadata keeps
    // precedence and repeated calls stay idempotent.
    dc::FnSourceLocs sourceLocs;
    dc::FnLineMarks lineMarks;
    dc::SourceLoc existing;
    existing.file = "other.c";
    existing.line = 42;
    sourceLocs[fn.address] = existing;
    dc::LineMark dummy;
    dummy.addr = fn.address;
    dummy.file = "dummy.c";
    dummy.line = 1;
    lineMarks[fn.address] = {dummy};

    pdbLineInfo(pdb, img, fn, sourceLocs, lineMarks);
    CHECK(sourceLocs[fn.address].file == "other.c");
    CHECK(sourceLocs[fn.address].line == 42);
    CHECK(lineMarks[fn.address].size() == 1);
    CHECK(lineMarks[fn.address][0].file == "dummy.c");
}

void testMergePdbTypes() {
    dc::PdbFile pdb = loadFixturePdb(false);
    dc::DwarfTypes dt;
    const size_t beforeCount = dt.tf.count();
    // maxTypes=0 is an explicit no-op.
    mergePdbTypes(pdb, dt, 0);
    CHECK(dt.tf.count() == beforeCount);
    CHECK(dt.byName.empty());
    CHECK(dt.enums.empty());
    // Fixture PDB carries TPI aggregates/enums -> imported into DwarfTypes.
    mergePdbTypes(pdb, dt);
    const size_t afterCount = dt.tf.count();
    CHECK(afterCount > beforeCount);
    CHECK(!dt.byName.empty() || !dt.enums.empty());
    // Subsequent maxTypes=0 call does not mutate existing entries.
    mergePdbTypes(pdb, dt, 0);
    CHECK(dt.tf.count() == afterCount);
}

}  // namespace

int main() {
    testSectionVa();
    testPdbLineInfo();
    testPdbLineInfoPrecedence();
    testMergePdbTypes();
    if (failures == 0) {
        std::printf("dc_pdbpipe_tests: all checks passed\n");
        return 0;
    }
    std::printf("dc_pdbpipe_tests: %d check(s) failed\n", failures);
    return 1;
}
