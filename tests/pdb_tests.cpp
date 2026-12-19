// Standalone PDB (MSF 7.0) parser tests: synthetic MSF container built
// in-memory covering the PDB info stream, DBI modules/section
// contributions/optional-debug-header, symbol records and TPI type
// records, plus malformed-input hardening. A real-PDB smoke test runs
// only when a PDB is present on disk. Built as its own executable
// (dc_pdb_tests) like dc_dwarf_tests.

#include "dc/dwarf.hpp"
#include "dc/emit.hpp"
#include "dc/pdb.hpp"

// Synthetic MSF/PDB fixture builders shared with dc_pdbpipe_tests.
#include "pdb_fixture.hpp"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <optional>
#include <string>
#include <vector>

namespace dc {
namespace detail {
std::string pdbTypeSpelling(const PdbFile& pdb, uint32_t typeIndex,
                            int depth = 0);
std::string pdbFieldNameAtOffset(const PdbFile& pdb, uint32_t typeIndex,
                                 uint64_t offset);
void importPdbTypes(const PdbFile& pdb, DwarfTypes& out,
                    size_t maxTypes = 4096);
std::string dwarfTypeSpelling(const DwarfTypes* dt,
                              const std::string& spelling);
std::string dwarfEnumDeclText(const DwarfTypes* dt,
                              const std::vector<std::string>& spellings);
std::optional<StructOverride> pdbTypeToStructOverride(
    const PdbFile& pdb, uint32_t typeIndex, size_t maxMembers = 256,
    const ArchInfo& arch = rv32Arch());
std::optional<StructOverride> pdbTypeToStructOverrideByName(
    const PdbFile& pdb, const std::string& name, size_t maxMembers = 256,
    const ArchInfo& arch = rv32Arch());
}  // namespace detail
}  // namespace dc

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

// Build a minimal valid MSF 7.0 container carrying only the supplied TPI
// stream (stream 2); streams 0 and 1 are empty.
std::vector<uint8_t> makeTpiOnlyPdb(const std::vector<uint8_t>& tpiStream) {
    constexpr uint32_t kBlock = 512;
    const uint32_t tpiPages =
        static_cast<uint32_t>((tpiStream.size() + kBlock - 1) / kBlock);
    const uint32_t numPages = 3 + tpiPages;  // sb, dir, bm, tpi...
    const uint32_t dirSize = 4 + 3 * 4 + tpiPages * 4;
    std::vector<uint8_t> file(numPages * kBlock, 0);

    uint8_t* sb = file.data();
    static const char kMagic[] =
        "Microsoft C/C++ MSF 7.00\r\n\x1a" "DS";
    std::memcpy(sb, kMagic, 28);
    auto put32 = [&](size_t off, uint32_t v) {
        for (int i = 0; i < 4; ++i)
            sb[off + i] = static_cast<uint8_t>(v >> (8 * i));
    };
    put32(32, kBlock);
    put32(36, 0);
    put32(40, numPages);
    put32(44, dirSize);
    put32(48, 0);
    put32(52, 2);  // block map page

    // Block map (page 2): directory lives on page 1.
    file[2 * kBlock] = 1;

    // Directory (page 1): 3 streams (0, 1 empty; 2 = TPI).
    uint8_t* dir = file.data() + kBlock;
    auto d32 = [&](size_t off, uint32_t v) {
        for (int i = 0; i < 4; ++i)
            dir[off + i] = static_cast<uint8_t>(v >> (8 * i));
    };
    d32(0, 3);
    d32(4, 0);
    d32(8, 0);
    d32(12, static_cast<uint32_t>(tpiStream.size()));
    for (uint32_t i = 0; i < tpiPages; ++i) d32(16 + i * 4, 3 + i);

    if (!tpiStream.empty()) {
        std::memcpy(file.data() + 3 * kBlock, tpiStream.data(),
                    tpiStream.size());
    }
    return file;
}

std::vector<uint8_t> wrapTpiHeader(const TpiBuilder& t) {
    Buf s;
    const uint32_t recBytes = static_cast<uint32_t>(t.recs.b.size());
    s.u32(20040203);
    s.u32(56);
    s.u32(t.begin);
    s.u32(t.begin + t.count);
    s.u32(recBytes);
    s.u16(0xffff);
    s.u16(0xffff);
    s.u32(4);
    s.u32(0x1000);
    s.padTo(56);
    s.b.insert(s.b.end(), t.recs.b.begin(), t.recs.b.end());
    return s.b;
}

void testRichTpiAggregates() {
    TpiBuilder t;

    // 0x1000 LF_BITFIELD: uint32_t : 5 @ bit 2
    {
        Buf p;
        p.u32(0x75);  // uint32_t
        p.u8(5);      // bit size
        p.u8(2);      // bit offset
        t.record(0x1205, p);
    }
    // 0x1001 LF_FIELDLIST (continuation target): second field of Node
    {
        Buf fl;
        fl.u16(0x150d);  // LF_MEMBER
        fl.u16(3);
        fl.u32(0x1000);  // bitfield
        encInt(fl, 4);
        fl.str("flags");
        fl.u16(0x150e);  // LF_STMEMBER
        fl.u16(3);
        fl.u32(0x74);
        fl.str("sCount");
        t.record(0x1203, fl);
    }
    // 0x1002 LF_FIELDLIST (head): first field + LF_INDEX -> 0x1001
    {
        Buf fl;
        fl.u16(0x150d);  // LF_MEMBER
        fl.u16(3);
        fl.u32(0x74);    // int32_t
        encInt(fl, 0);
        fl.str("id");
        fl.u16(0x1404);  // LF_INDEX continuation
        fl.u16(0);
        fl.u32(0x1001);
        t.record(0x1203, fl);
    }
    // 0x1003 LF_STRUCTURE "Node" (forward reference: options = 0x0080)
    {
        Buf p;
        p.u16(0);
        p.u16(0x0080);  // CV_PROP_FORWARD_REFERENCE
        p.u32(0);
        p.u32(0);
        p.u32(0);
        encInt(p, 0);
        p.str("Node");
        t.record(0x1505, p);
    }
    // 0x1004 LF_CLASS "Node" (full definition, size 8)
    {
        Buf p;
        p.u16(3);
        p.u16(0);
        p.u32(0x1002);
        p.u32(0);
        p.u32(0);
        encInt(p, 8);
        p.str("Node");
        t.record(0x1504, p);
    }
    // 0x1005 LF_FIELDLIST for union Value { int32_t i; float f; }
    {
        Buf fl;
        fl.u16(0x150d);
        fl.u16(3);
        fl.u32(0x74);
        encInt(fl, 0);
        fl.str("i");
        fl.u16(0x150d);
        fl.u16(3);
        fl.u32(0x40);  // float
        encInt(fl, 0);
        fl.str("f");
        t.record(0x1203, fl);
    }
    // 0x1006 LF_UNION "Value" (size 4)
    {
        Buf p;
        p.u16(2);
        p.u16(0);
        p.u32(0x1005);
        encInt(p, 4);
        p.str("Value");
        t.record(0x1506, p);
    }
    // 0x1007 LF_POINTER: near64 pointer to Node (size=8 in bits 13..20)
    {
        Buf p;
        p.u32(0x1004);
        p.u32(0x00010000);
        t.record(0x1002, p);
    }
    // 0x1008 LF_POINTER: lvalue reference to int32_t (mode=1, size=8)
    {
        Buf p;
        p.u32(0x74);
        p.u32(0x00010020);  // mode 1 = LValueRef
        t.record(0x1002, p);
    }
    // 0x1009 LF_FIELDLIST for enum Mode { Neg = -1, Big = 0x10000 }
    {
        Buf fl;
        fl.u16(0x1502);  // LF_ENUMERATE
        fl.u16(3);
        fl.u16(0x8000);  // LF_CHAR (-1)
        fl.u8(0xff);
        fl.str("Neg");
        fl.u16(0x1502);
        fl.u16(3);
        fl.u16(0x8004);  // LF_ULONG (0x10000)
        fl.u32(0x10000);
        fl.str("Big");
        t.record(0x1203, fl);
    }
    // 0x100a LF_ENUM "Mode"
    {
        Buf p;
        p.u16(2);
        p.u16(0x0100);  // scoped enum
        p.u32(0x74);
        p.u32(0x1009);
        p.str("Mode");
        t.record(0x1507, p);
    }

    auto bytes = makeTpiOnlyPdb(wrapTpiHeader(t));
    auto res = dc::PdbFile::load(std::span<const uint8_t>(bytes));
    CHECK(res.ok);
    if (!res.ok) return;
    const dc::PdbFile& pdb = res.value;

    // Forward ref vs full definition.
    const dc::PdbType* fwd = pdb.findType(0x1003);
    CHECK(fwd != nullptr && fwd->isForwardRef);
    const dc::PdbType* node = pdb.findTypeByName("Node");
    CHECK(node != nullptr && node->index == 0x1004 && !node->isForwardRef);
    if (node) {
        CHECK(node->kind == dc::PdbTypeKind::Struct);
        CHECK(node->size == 8);
        CHECK(node->members.size() == 3);
        const dc::PdbTypeMember* m0 = dc::PdbFile::memberAtOffset(*node, 0);
        CHECK(m0 != nullptr && m0->name == "id" && m0->typeIndex == 0x74);
        const dc::PdbTypeMember* m4 = dc::PdbFile::memberAtOffset(*node, 4);
        CHECK(m4 != nullptr && m4->name == "flags" && m4->typeIndex == 0x1000);
        CHECK(dc::PdbFile::memberAtOffset(*node, 99) == nullptr);
        CHECK(node->members.size() == 3 && node->members[2].isStatic &&
              node->members[2].name == "sCount");
    }

    // Bitfield.
    const dc::PdbType* bf = pdb.findType(0x1000);
    CHECK(bf != nullptr && bf->kind == dc::PdbTypeKind::BitField);
    if (bf) {
        CHECK(bf->bitSize == 5);
        CHECK(bf->bitOffset == 2);
        CHECK(pdb.typeName(0x1000) == "uint32_t : 5");
    }

    // Union.
    const dc::PdbType* un = pdb.findTypeByName("Value");
    CHECK(un != nullptr && un->kind == dc::PdbTypeKind::Union);
    if (un) {
        CHECK(un->size == 4);
        CHECK(un->members.size() == 2);
        if (un->members.size() == 2) {
            CHECK(un->members[0].name == "i" && un->members[0].offset == 0);
            CHECK(un->members[1].name == "f" && un->members[1].offset == 0);
        }
    }

    // Pointer size & lvalue ref.
    const dc::PdbType* ptr = pdb.findType(0x1007);
    CHECK(ptr != nullptr && ptr->size == 8 && ptr->referent == 0x1004);
    const dc::PdbType* lref = pdb.findType(0x1008);
    CHECK(lref != nullptr && lref->size == 8 && lref->referent == 0x74);

    // Enum with signed negative & unsigned 32-bit values.
    const dc::PdbType* en = pdb.findTypeByName("Mode");
    CHECK(en != nullptr && en->kind == dc::PdbTypeKind::Enum);
    if (en && en->members.size() == 2) {
        CHECK(en->members[0].name == "Neg");
        CHECK(static_cast<int64_t>(en->members[0].value) == -1);
        CHECK(en->members[1].name == "Big");
        CHECK(en->members[1].value == 0x10000);
    }
}

void testMalformedTpiRecords() {
    // Cyclic LF_INDEX continuation: 0x1000 -> 0x1001 -> 0x1000.
    {
        TpiBuilder t;
        {
            Buf fl;
            fl.u16(0x1404);
            fl.u16(0);
            fl.u32(0x1001);
            t.record(0x1203, fl);
        }
        {
            Buf fl;
            fl.u16(0x150d);
            fl.u16(3);
            fl.u32(0x74);
            encInt(fl, 0);
            fl.str("a");
            fl.u16(0x1404);
            fl.u16(0);
            fl.u32(0x1000);
            t.record(0x1203, fl);
        }
        {
            Buf p;
            p.u16(1);
            p.u16(0);
            p.u32(0x1000);
            p.u32(0);
            p.u32(0);
            encInt(p, 4);
            p.str("Cycle");
            t.record(0x1505, p);
        }
        auto bytes = makeTpiOnlyPdb(wrapTpiHeader(t));
        auto res = dc::PdbFile::load(std::span<const uint8_t>(bytes));
        CHECK(res.ok);
        if (res.ok) {
            const dc::PdbType* cyc = res.value.findTypeByName("Cycle");
            CHECK(cyc != nullptr && cyc->members.size() == 1);
        }
    }

    // Truncated aggregate / pointer / array / modifier / bitfield / member
    // records must load without crashing or OOM.
    {
        TpiBuilder t;
        Buf tiny;
        tiny.u8(0x01);
        t.record(0x1505, tiny);  // LF_STRUCTURE
        t.record(0x1504, tiny);  // LF_CLASS
        t.record(0x1506, tiny);  // LF_UNION
        t.record(0x1507, tiny);  // LF_ENUM
        t.record(0x1002, tiny);  // LF_POINTER
        t.record(0x1503, tiny);  // LF_ARRAY
        t.record(0x1001, tiny);  // LF_MODIFIER
        t.record(0x1205, tiny);  // LF_BITFIELD
        Buf badFl;
        badFl.u16(0x150d);  // truncated LF_MEMBER
        badFl.u16(0);
        t.record(0x1203, badFl);
        auto bytes = makeTpiOnlyPdb(wrapTpiHeader(t));
        auto res = dc::PdbFile::load(std::span<const uint8_t>(bytes));
        CHECK(res.ok);
        if (res.ok) {
            CHECK(res.value.types().size() == 9);
            CHECK(res.value.findType(0x1000) != nullptr);
            CHECK(res.value.findType(0x1000)->members.empty());
        }
    }
}

void testPdbEmitConversion() {
    // Build a TPI stream containing:
    //   0x1000: LF_BITFIELD uint32_t : 5 @ 2
    //   0x1001: LF_FIELDLIST for Inner { int32_t a; float b; }
    //   0x1002: LF_STRUCTURE Inner (size 8)
    //   0x1003: LF_STRUCTURE Outer (forward ref)
    //   0x1004: LF_POINTER -> Outer (0x1003)
    //   0x1005: LF_FIELDLIST for Outer { int32_t id; Inner sub; Outer *next; bitfield flags; static int32_t sCount; }
    //   0x1006: LF_STRUCTURE Outer (complete, size 24)
    //   0x1007: LF_FIELDLIST for Color { Neg = -1, Blue = 42 }
    //   0x1008: LF_ENUM Color
    //   0x1009: LF_FIELDLIST for Val { int32_t i; float f; }
    //   0x100a: LF_UNION Val (size 4)
    //   0x100b: LF_POINTER -> Outer (0x1006)
    TpiBuilder t;
    {
        Buf p;
        p.u32(0x75);  // uint32_t
        p.u8(5);
        p.u8(2);
        t.record(0x1205, p);  // 0x1000
    }
    {
        Buf fl;
        fl.u16(0x150d); fl.u16(3); fl.u32(0x74); encInt(fl, 0); fl.str("a");
        fl.u16(0x150d); fl.u16(3); fl.u32(0x40); encInt(fl, 4); fl.str("b");
        t.record(0x1203, fl);  // 0x1001
    }
    {
        Buf p;
        p.u16(2); p.u16(0); p.u32(0x1001); p.u32(0); p.u32(0);
        encInt(p, 8); p.str("Inner");
        t.record(0x1505, p);  // 0x1002
    }
    {
        Buf p;
        p.u16(0); p.u16(0x0080); p.u32(0); p.u32(0); p.u32(0);
        encInt(p, 0); p.str("Outer");
        t.record(0x1505, p);  // 0x1003 (forward ref)
    }
    {
        Buf p;
        p.u32(0x1003); p.u32(0x00010000);  // 8-byte ptr to forward-ref Outer
        t.record(0x1002, p);  // 0x1004
    }
    {
        Buf fl;
        fl.u16(0x150d); fl.u16(3); fl.u32(0x74); encInt(fl, 0); fl.str("id");
        fl.u16(0x150d); fl.u16(3); fl.u32(0x1002); encInt(fl, 4); fl.str("sub");
        fl.u16(0x150d); fl.u16(3); fl.u32(0x1004); encInt(fl, 12); fl.str("next");
        fl.u16(0x150d); fl.u16(3); fl.u32(0x1000); encInt(fl, 20); fl.str("flags");
        fl.u16(0x150e); fl.u16(3); fl.u32(0x74); fl.str("sCount");
        t.record(0x1203, fl);  // 0x1005
    }
    {
        Buf p;
        p.u16(5); p.u16(0); p.u32(0x1005); p.u32(0); p.u32(0);
        encInt(p, 24); p.str("Outer");
        t.record(0x1505, p);  // 0x1006 (complete)
    }
    {
        Buf fl;
        fl.u16(0x1502); fl.u16(3); fl.u16(0x8000); fl.u8(0xff); fl.str("Neg");
        fl.u16(0x1502); fl.u16(3); fl.u16(0x8002); fl.u16(42); fl.str("Blue");
        t.record(0x1203, fl);  // 0x1007
    }
    {
        Buf p;
        p.u16(2); p.u16(0); p.u32(0x74); p.u32(0x1007); p.str("Color");
        t.record(0x1507, p);  // 0x1008
    }
    {
        Buf fl;
        fl.u16(0x150d); fl.u16(3); fl.u32(0x74); encInt(fl, 0); fl.str("i");
        fl.u16(0x150d); fl.u16(3); fl.u32(0x40); encInt(fl, 0); fl.str("f");
        t.record(0x1203, fl);  // 0x1009
    }
    {
        Buf p;
        p.u16(2); p.u16(0); p.u32(0x1009); encInt(p, 4); p.str("Val");
        t.record(0x1506, p);  // 0x100a
    }
    {
        Buf p;
        p.u32(0x1006); p.u32(0x00010000);  // 8-byte ptr to complete Outer
        t.record(0x1002, p);  // 0x100b
    }

    auto bytes = makeTpiOnlyPdb(wrapTpiHeader(t));
    auto res = dc::PdbFile::load(std::span<const uint8_t>(bytes));
    CHECK(res.ok);
    if (!res.ok) return;
    const dc::PdbFile& pdb = res.value;

    // 1. pdbTypeSpelling
    CHECK(dc::detail::pdbTypeSpelling(pdb, 0x74) == "int32_t");
    CHECK(dc::detail::pdbTypeSpelling(pdb, 0x40) == "float");
    CHECK(dc::detail::pdbTypeSpelling(pdb, 0x1002) == "struct Inner");
    CHECK(dc::detail::pdbTypeSpelling(pdb, 0x100b) == "struct Outer *");
    CHECK(dc::detail::pdbTypeSpelling(pdb, 0x1008) == "enum Color");
    CHECK(dc::detail::pdbTypeSpelling(pdb, 0x100a) == "union Val");

    // 2. pdbFieldNameAtOffset (resolving through pointer & forward ref)
    CHECK(dc::detail::pdbFieldNameAtOffset(pdb, 0x1004, 0) == "id");
    CHECK(dc::detail::pdbFieldNameAtOffset(pdb, 0x1004, 4) == "sub");
    CHECK(dc::detail::pdbFieldNameAtOffset(pdb, 0x1004, 12) == "next");
    CHECK(dc::detail::pdbFieldNameAtOffset(pdb, 0x1004, 20) == "flags");
    CHECK(dc::detail::pdbFieldNameAtOffset(pdb, 0x1004, 99).empty());
    CHECK(dc::detail::pdbFieldNameAtOffset(pdb, 0x100a, 0) == "i");

    // 3. importPdbTypes -> DwarfTypes (incl. DWARF-wins preservation)
    dc::DwarfTypes dt;
    // Pre-populate "Inner" to verify existing DWARF entry is preserved.
    dc::TypeId dwarfInner = dt.tf.getIncompleteStruct("Inner");
    dt.byName.emplace("Inner", dwarfInner);
    dc::detail::importPdbTypes(pdb, dt);

    CHECK(dt.byName.count("Inner") == 1 && dt.byName.at("Inner") == dwarfInner);
    CHECK(dt.byName.count("Outer") == 1);
    CHECK(dt.byName.count("Val") == 1);
    CHECK(dt.enums.count("Color") == 1);
    if (dt.byName.count("Outer")) {
        const dc::TypeId oid = dt.byName.at("Outer");
        CHECK(dt.tf.valid(oid));
        CHECK(dc::detail::dwarfTypeSpelling(&dt, "Outer *") == "struct Outer *");
        CHECK(dt.tf.memberByName(oid, "id") >= 0);
        CHECK(dt.tf.memberByName(oid, "sub") >= 0);
        CHECK(dt.tf.memberByName(oid, "next") >= 0);
        CHECK(dt.tf.memberByName(oid, "flags") >= 0);
        CHECK(dt.tf.memberByName(oid, "sCount") < 0);  // static skipped
    }
    const std::string enumDecl =
        dc::detail::dwarfEnumDeclText(&dt, {"enum Color"});
    CHECK(enumDecl.find("enum Color") != std::string::npos);
    CHECK(enumDecl.find("Neg = -1") != std::string::npos);
    CHECK(enumDecl.find("Blue = 42") != std::string::npos);

    // 4. pdbTypeToStructOverride (forward ref upgrade + bitfield + member cap)
    auto ov = dc::detail::pdbTypeToStructOverride(pdb, 0x1004, 256,
                                                  dc::x64Arch());
    CHECK(ov.has_value());
    if (ov) {
        CHECK(ov->name == "Outer");
        CHECK(ov->members.size() == 4);  // static sCount skipped
        if (ov->members.size() == 4) {
            CHECK(ov->members[0].name == "id" && ov->members[0].offset == 0 &&
                  ov->members[0].width == 4 &&
                  ov->members[0].type == "int32_t");
            CHECK(ov->members[1].name == "sub" && ov->members[1].offset == 4 &&
                  ov->members[1].width == 8 &&
                  ov->members[1].type == "struct Inner");
            CHECK(ov->members[2].name == "next" &&
                  ov->members[2].offset == 12 && ov->members[2].width == 8 &&
                  ov->members[2].type == "struct Outer *");
            CHECK(ov->members[3].name == "flags" &&
                  ov->members[3].offset == 20 &&
                  ov->members[3].bitSize == 5 &&
                  ov->members[3].bitOffset == 20 * 8 + 2);
        }
    }
    auto ovCap = dc::detail::pdbTypeToStructOverride(pdb, 0x1006, 2);
    CHECK(ovCap.has_value() && ovCap->members.size() == 2);

    auto ovByName = dc::detail::pdbTypeToStructOverrideByName(pdb, "Val");
    CHECK(ovByName.has_value() && ovByName->name == "Val" &&
          ovByName->members.size() == 2);
    CHECK(!dc::detail::pdbTypeToStructOverrideByName(pdb, "Missing")
               .has_value());

    // 5. Cyclic pointer chain safety: 0x1000 -> 0x1001 -> 0x1000
    {
        TpiBuilder ct;
        {
            Buf p; p.u32(0x1001); p.u32(0x00010000);
            ct.record(0x1002, p);  // 0x1000
        }
        {
            Buf p; p.u32(0x1000); p.u32(0x00010000);
            ct.record(0x1002, p);  // 0x1001
        }
        auto cbytes = makeTpiOnlyPdb(wrapTpiHeader(ct));
        auto cres = dc::PdbFile::load(std::span<const uint8_t>(cbytes));
        CHECK(cres.ok);
        if (cres.ok) {
            CHECK(!dc::detail::pdbTypeSpelling(cres.value, 0x1000).empty());
            CHECK(dc::detail::pdbFieldNameAtOffset(cres.value, 0x1000, 0)
                      .empty());
            CHECK(!dc::detail::pdbTypeToStructOverride(cres.value, 0x1000)
                       .has_value());
            dc::DwarfTypes cdt;
            dc::detail::importPdbTypes(cres.value, cdt);
            CHECK(cdt.byName.empty());
        }
    }
}

int main() {
    testSynthetic();
    testMalformed();
    testRichTpiAggregates();
    testMalformedTpiRecords();
    testPdbEmitConversion();
    testRealPdb();
    testRealPdbLines();
    if (failures == 0) {
        std::printf("dc_pdb_tests: all checks passed\n");
        return 0;
    }
    std::printf("dc_pdb_tests: %d check(s) failed\n", failures);
    return 1;
}
