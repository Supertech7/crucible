// Standalone PDB (MSF 7.0) parser tests: synthetic MSF container built
// in-memory covering the PDB info stream, DBI modules/section
// contributions/optional-debug-header, symbol records and TPI type
// records, plus malformed-input hardening. A real-PDB smoke test runs
// only when a PDB is present on disk. Built as its own executable
// (dc_pdb_tests) like dc_dwarf_tests.

#include "dc/pdb.hpp"

// Synthetic MSF/PDB fixture builders shared with dc_pdbpipe_tests.
#include "pdb_fixture.hpp"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

using namespace pdbfixture;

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

const dc::PdbType* findType(const dc::PdbFile& pdb, uint32_t index) {
    for (const auto& t : pdb.types()) {
        if (t.index == index) return &t;
    }
    return nullptr;
}

void testSynthetic() {
    std::vector<uint8_t> bytes = makePdb();
    auto res = dc::PdbFile::load(std::span<const uint8_t>(bytes));
    CHECK(res.ok);
    if (!res.ok) {
        std::fprintf(stderr, "load failed: %s\n", res.error.c_str());
        return;
    }
    const dc::PdbFile& pdb = res.value;

    // ---- container ----
    CHECK(pdb.blockSize() == 512);
    CHECK(pdb.numStreams() == 8);
    CHECK(pdb.streams()[1].size == pdb.streamData(1).size());
    CHECK(pdb.streamData(0).empty());
    CHECK(pdb.streamData(1).size() >= 28);

    // ---- PDB info ----
    CHECK(pdb.info().version == 20191115);
    CHECK(pdb.info().signature == 0x1234);
    CHECK(pdb.info().age == 7);
    CHECK(pdb.info().guid == "03020100-0504-0706-08090a0b0c0d0e0f");
    CHECK(pdb.info().hasIdStream);

    // ---- DBI: modules ----
    CHECK(pdb.modules().size() == 1);
    if (!pdb.modules().empty()) {
        const auto& m = pdb.modules()[0];
        CHECK(m.index == 0);
        CHECK(m.name == "alpha.obj");
        CHECK(m.objectFile == "alpha.pdb");
        CHECK(m.fileCount == 2);
        CHECK(m.debugStream == 6);
        CHECK(m.symbolBytes == 4);
        CHECK(m.c11Bytes == 0);
        CHECK(m.c13Bytes != 0);
    }

    // ---- DBI: section contributions ----
    CHECK(pdb.contributions().size() == 1);
    if (!pdb.contributions().empty()) {
        const auto& c = pdb.contributions()[0];
        CHECK(c.section == 1);
        CHECK(c.offset == 0x10);
        CHECK(c.size == 0x40);
        CHECK(c.module == 0);
    }
    CHECK(pdb.symbolRecordStream() == 4);

    // ---- PE section headers from optional debug header ----
    CHECK(pdb.sections().size() == 2);
    if (pdb.sections().size() == 2) {
        CHECK(pdb.sections()[0].name == ".text");
        CHECK(pdb.sections()[0].virtualAddress == 0x1000);
        CHECK(pdb.sections()[1].name == ".data");
        CHECK(pdb.sections()[1].virtualAddress == 0x2000);
    }

    // ---- RVA mapping ----
    auto rva = pdb.rvaOf(1, 0x20);
    CHECK(rva.has_value() && *rva == 0x1020);
    auto img = pdb.imageOffsetOf(1, 0x20);
    CHECK(img.has_value() && *img == 0x420);
    CHECK(!pdb.rvaOf(9, 0).has_value());
    CHECK(!pdb.rvaOf(1, 0x99999).has_value());

    // ---- symbols ----
    CHECK(pdb.publics().size() == 1);
    if (!pdb.publics().empty()) {
        CHECK(pdb.publics()[0].name == "gValue");
        CHECK(pdb.publics()[0].section == 1);
        CHECK(pdb.publics()[0].offset == 0x20);
        CHECK(pdb.publics()[0].kind == dc::PdbSymbol::Kind::Public);
    }
    CHECK(pdb.functions().size() == 1);
    if (!pdb.functions().empty()) {
        CHECK(pdb.functions()[0].name == "doWork");
        CHECK(pdb.functions()[0].codeSize == 0x30);
        CHECK(pdb.functions()[0].offset == 0x40);
    }
    CHECK(pdb.dataSymbols().size() == 1);
    if (!pdb.dataSymbols().empty()) {
        CHECK(pdb.dataSymbols()[0].name == "lCounter");
        CHECK(pdb.dataSymbols()[0].section == 2);
        CHECK(pdb.dataSymbols()[0].offset == 0x50);
    }

    // ---- TPI types ----
    CHECK(pdb.typeIndexBegin() == 0x1000);
    CHECK(pdb.types().size() == 9);

    const dc::PdbType* st = findType(pdb, 0x1002);
    CHECK(st != nullptr);
    if (st) {
        CHECK(st->kind == dc::PdbTypeKind::Struct);
        CHECK(st->name == "Test");
        CHECK(st->size == 8);
        CHECK(st->members.size() == 2);
        if (st->members.size() == 2) {
            CHECK(st->members[0].name == "x");
            CHECK(st->members[0].offset == 0);
            CHECK(st->members[0].typeIndex == 0x74);
            CHECK(st->members[1].name == "arr");
            CHECK(st->members[1].offset == 4);
            CHECK(st->members[1].typeIndex == 0x1001);
        }
    }

    const dc::PdbType* en = findType(pdb, 0x1004);
    CHECK(en != nullptr);
    if (en) {
        CHECK(en->kind == dc::PdbTypeKind::Enum);
        CHECK(en->name == "Color");
        CHECK(en->members.size() == 2);
        if (en->members.size() == 2) {
            CHECK(en->members[0].name == "Red");
            CHECK(en->members[0].value == 0);
            CHECK(en->members[1].name == "Green");
            CHECK(en->members[1].value == 1);
        }
    }

    const dc::PdbType* fn = findType(pdb, 0x1005);
    CHECK(fn != nullptr);
    if (fn) {
        CHECK(fn->kind == dc::PdbTypeKind::Function);
        CHECK(fn->returnType == 0x74);
        CHECK(fn->params.size() == 1);
        CHECK(fn->params[0] == 0x1001);
    }

    const dc::PdbType* ptr = findType(pdb, 0x1008);
    CHECK(ptr != nullptr);
    if (ptr) {
        CHECK(ptr->kind == dc::PdbTypeKind::Pointer);
        CHECK(ptr->referent == 0x1002);
    }

    // ---- typeName resolution ----
    CHECK(pdb.typeName(0x1002) == "Test");
    CHECK(pdb.typeName(0x74) == "int32_t");
    CHECK(pdb.typeName(0x1008) == "Test *");
    CHECK(pdb.typeName(0x1007) == "int32_t const");
    CHECK(pdb.typeName(0x1005).find("int32_t(") == 0);
    CHECK(pdb.simpleTypeName(0x40) == "float");
    CHECK(pdb.simpleTypeName(0x9999).empty());

    // ---- DBI FileInfo: module -> source files ----
    CHECK(pdb.sourceFiles().size() == 2);
    if (pdb.sourceFiles().size() == 2) {
        CHECK(pdb.sourceFiles()[0] == "a.cpp");
        CHECK(pdb.sourceFiles()[1] == "b.h");
    }
    CHECK(pdb.moduleFileBegin(0) == 0);
    CHECK(pdb.moduleFileCount(0) == 2);
    CHECK(pdb.moduleFileBegin(9) == 0);
    CHECK(pdb.moduleFileCount(9) == 0);
    {
        auto files = pdb.moduleSourceFiles(0);
        CHECK(files.size() == 2);
        if (files.size() == 2) {
            CHECK(files[0] == "a.cpp");
            CHECK(files[1] == "b.h");
        }
        CHECK(pdb.moduleSourceFiles(9).empty());
    }

    // ---- C13 line info ----
    const dc::PdbModuleLines* ml = pdb.moduleLines(0);
    CHECK(ml != nullptr);
    if (ml) {
        CHECK(ml->hasC13);
        CHECK(ml->files.size() == 2);
        if (ml->files.size() == 2) {
            CHECK(ml->files[0].filePos == 0);
            CHECK(ml->files[0].name == "C:\\src\\alpha.cpp");
            CHECK(ml->files[1].filePos == 8);
            CHECK(ml->files[1].name == "C:\\src\\beta.h");
            CHECK(ml->files[0].checksumKind == 0);
        }
        CHECK(ml->lines.size() == 4);
        if (ml->lines.size() == 4) {
            // sorted by (section, offset)
            CHECK(ml->lines[0].section == 1);
            CHECK(ml->lines[0].offset == 0x100);
            CHECK(ml->lines[0].endOffset == 0x108);
            CHECK(ml->lines[0].file == 0);
            CHECK(ml->lines[0].startLine == 5);
            CHECK(ml->lines[0].endLine == 5);
            CHECK(ml->lines[0].statement);
            CHECK(ml->lines[1].offset == 0x108);
            CHECK(ml->lines[1].startLine == 10);
            CHECK(ml->lines[2].offset == 0x120);
            CHECK(ml->lines[2].startLine == 200);
            CHECK(ml->lines[2].endLine == 200);
            CHECK(!ml->lines[2].statement);  // expression range
            CHECK(ml->lines[3].offset == 0x128);
            CHECK(ml->lines[3].file == 1);
            CHECK(ml->lines[3].endOffset == 0x130);  // contribution end
        }
    }
    CHECK(pdb.moduleLines(9) == nullptr);

    // lineForOffset lookups
    const dc::PdbLineEntry* le = pdb.lineForOffset(0, 1, 0x100);
    CHECK(le != nullptr);
    if (le) {
        CHECK(le->startLine == 5);
        CHECK(le->file == 0);
    }
    le = pdb.lineForOffset(0, 1, 0x110);  // inside entry at 0x108
    CHECK(le != nullptr);
    if (le) CHECK(le->startLine == 10);
    le = pdb.lineForOffset(0, 1, 0x12f);  // inside last entry
    CHECK(le != nullptr);
    if (le) CHECK(le->file == 1);
    CHECK(pdb.lineForOffset(0, 1, 0x130) == nullptr);  // past end
    CHECK(pdb.lineForOffset(0, 1, 0x0ff) == nullptr);  // before first
    CHECK(pdb.lineForOffset(0, 2, 0x100) == nullptr);  // no section 2
    CHECK(pdb.lineForOffset(9, 1, 0x100) == nullptr);  // bad module
}

void testMalformed() {
    // Empty / non-MSF input.
    {
        std::vector<uint8_t> empty;
        CHECK(!dc::PdbFile::load(std::span<const uint8_t>(empty)).ok);
        std::vector<uint8_t> junk(64, 0xAB);
        CHECK(!dc::PdbFile::load(std::span<const uint8_t>(junk)).ok);
    }

    // Valid container, truncated at every interesting boundary: must
    // never crash; either fails to load or yields partial data.
    std::vector<uint8_t> bytes = makePdb();
    for (size_t n : {size_t(0), size_t(31), size_t(55), size_t(56),
                     size_t(100), size_t(511), size_t(512), size_t(513),
                     size_t(1024), size_t(1535), size_t(1536),
                     size_t(2047), size_t(2048), size_t(3000),
                     bytes.size() / 2, bytes.size() - 1}) {
        std::vector<uint8_t> t(bytes.begin(), bytes.begin() + n);
        auto r = dc::PdbFile::load(std::span<const uint8_t>(t));
        (void)r;  // result may be ok or not; only requirement is no crash
    }

    // Corrupt the DBI signature: container still loads, DBI content empty.
    {
        std::vector<uint8_t> t = bytes;
        // DBI stream is stream 3 -> page 5 -> offset 5*512; sig at +0.
        t[5 * 512] = 0x00;
        auto r = dc::PdbFile::load(std::span<const uint8_t>(t));
        CHECK(r.ok);
        if (r.ok) {
            CHECK(r.value.modules().empty());
            CHECK(r.value.contributions().empty());
        }
    }

    // Corrupt TPI typeIndexBegin to something absurd.
    {
        std::vector<uint8_t> t = bytes;
        // TPI stream 2 -> page 4 -> offset 4*512; TypeIndexBegin at +8.
        auto put = [&](size_t off, uint32_t v) {
            for (int i = 0; i < 4; ++i)
                t[off + i] = static_cast<uint8_t>(v >> (8 * i));
        };
        put(4 * 512 + 8, 0x7fffffff);
        auto r = dc::PdbFile::load(std::span<const uint8_t>(t));
        CHECK(r.ok);
        if (r.ok) CHECK(r.value.types().empty());
    }

    // Fuzz-lite: single-byte corruptions must not crash.
    {
        std::vector<uint8_t> t = bytes;
        for (size_t i = 0; i < t.size(); i += 97) {
            t[i] ^= 0xFF;
            auto r = dc::PdbFile::load(std::span<const uint8_t>(t));
            (void)r;
            t[i] ^= 0xFF;
        }
    }
}

// Real-PDB smoke test: runs only when a PDB exists on disk (VS
// BuildTools ships several). Skips silently otherwise.
void testRealPdb() {
    static const char* kCandidates[] = {
        // Module-bearing DLL PDB: exercises per-module ModDiStream
        // symbol records (S_LPROC32/S_GPROC32 live there, not in the
        // DBI record stream).
        "F:/VSBuildTools/Common7/IDE/CommonExtensions/Microsoft/TestWindow/"
        "VsTest/Microsoft.VisualStudio.TestTools.CppUnitTestFramework."
        "Executor.x64.pdb",
        "F:/VSBuildTools/Common7/IDE/CommonExtensions/Microsoft/TestWindow/"
        "VsTest/Microsoft.VisualStudio.TestTools.CppUnitTestFramework."
        "ComInterfaces.pdb",
        // Type-only lib PDB: no DBI modules at all.
        "F:/VSBuildTools/VC/Tools/MSVC/14.52.37025/lib/x64/libcmt.amd64.pdb",
    };
    int loaded = 0;
    for (const char* path : kCandidates) {
        std::ifstream probe(path, std::ios::binary);
        if (!probe) continue;
        probe.close();
        auto res = dc::PdbFile::load(path);
        CHECK(res.ok);
        if (!res.ok) {
            std::fprintf(stderr, "real pdb load failed: %s\n",
                         res.error.c_str());
            continue;
        }
        ++loaded;
        const dc::PdbFile& pdb = res.value;
        CHECK(pdb.numStreams() > 4);
        CHECK(pdb.streamData(1).size() >= 28);
        // Type-only lib PDBs may carry a stub DBI stream (<64 bytes);
        // a real DBI is implied whenever modules were decoded.
        CHECK(pdb.modules().empty() || pdb.streamData(3).size() >= 64);
        CHECK(!pdb.modules().empty() || pdb.publics().empty());
        CHECK(pdb.typeIndexBegin() == 0x1000 ||
              pdb.typeIndexBegin() == 0);
        // Module-bearing PDBs must yield procedure symbols from the
        // per-module ModDiStream symbol regions.
        if (!pdb.modules().empty() && pdb.contributions().size() > 4) {
            CHECK(!pdb.functions().empty());
        }
        // Whatever we decoded must be self-consistent: symbol sections
        // resolve through the section table when one exists.
        for (const auto& s : pdb.publics()) {
            if (s.section != 0) {
                CHECK(pdb.rvaOf(s.section, s.offset).has_value() ||
                      pdb.sections().empty());
            }
        }
        for (const auto& t : pdb.types()) {
            if (t.index < pdb.typeIndexBegin()) continue;
            // Template-heavy C++ names legitimately run to ~1 KB;
            // anything past 8 KB indicates runaway recursion.
            CHECK(pdb.typeName(t.index).size() <= 8192);
        }
    }
    if (loaded == 0) {
        std::fprintf(stderr, "note: no real PDB found; skipping\n");
    }
}

// Real-PDB line-info test: loads a PDB known to carry C13 line info and
// verifies the decoded file/line mapping end-to-end. Skips silently
// when the file is absent (e.g. non-VSBuildTools machines).
void testRealPdbLines() {
    static const char* kCandidates[] = {
        "F:/VSBuildTools/VC/Tools/MSVC/14.52.37025/bin/Hostx86/x64/"
        "clang_rt.asan_dbg_dynamic-x86_64.pdb",
    };
    for (const char* path : kCandidates) {
        std::ifstream probe(path, std::ios::binary);
        if (!probe) continue;
        probe.close();
        auto res = dc::PdbFile::load(path);
        CHECK(res.ok);
        if (!res.ok) {
            std::fprintf(stderr, "line pdb load failed: %s\n",
                         res.error.c_str());
            continue;
        }
        const dc::PdbFile& pdb = res.value;
        // DBI FileInfo: every module's file range must be in bounds.
        uint32_t totalFiles = static_cast<uint32_t>(pdb.sourceFiles().size());
        uint32_t modulesWithLines = 0;
        for (uint32_t i = 0; i < pdb.modules().size(); ++i) {
            const uint32_t b = pdb.moduleFileBegin(i);
            const uint32_t c = pdb.moduleFileCount(i);
            CHECK(b <= totalFiles);
            CHECK(c <= totalFiles - b);
            const dc::PdbModuleLines* ml = pdb.moduleLines(i);
            if (!ml) continue;
            CHECK(ml->hasC13);
            ++modulesWithLines;
            if (ml->files.empty()) continue;
            // FileChecksums names come from the "/names" string table:
            // they must resolve to real-looking paths.
            size_t named = 0;
            for (const auto& f : ml->files) {
                if (!f.name.empty() && f.name.find('.') != std::string::npos) {
                    ++named;
                }
            }
            CHECK(named == ml->files.size());
            // Lines reference valid file indices and sorted offsets.
            for (const auto& l : ml->lines) {
                CHECK(l.file >= -1);
                CHECK(l.file < static_cast<int32_t>(ml->files.size()));
                CHECK(l.startLine > 0);
                CHECK(l.endOffset >= l.offset);
            }
            // At least one decoded address must map back to a line.
            if (!ml->lines.empty()) {
                const dc::PdbLineEntry& e = ml->lines.front();
                const dc::PdbLineEntry* hit =
                    pdb.lineForOffset(i, e.section, e.offset);
                CHECK(hit == &e);
            }
            if (modulesWithLines >= 3) break;  // enough coverage
        }
        CHECK(modulesWithLines > 0);
        return;
    }
    std::fprintf(stderr, "note: no C13 PDB found; skipping\n");
}

}  // namespace

int main() {
    testSynthetic();
    testMalformed();
    testRealPdb();
    testRealPdbLines();
    if (failures == 0) {
        std::printf("dc_pdb_tests: all checks passed\n");
        return 0;
    }
    std::printf("dc_pdb_tests: %d check(s) failed\n", failures);
    return 1;
}
