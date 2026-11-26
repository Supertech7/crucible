// Standalone PDB (MSF 7.0) parser tests: synthetic MSF container built
// in-memory covering the PDB info stream, DBI modules/section
// contributions/optional-debug-header, symbol records and TPI type
// records, plus malformed-input hardening. A real-PDB smoke test runs
// only when a PDB is present on disk. Built as its own executable
// (dc_pdb_tests) like dc_dwarf_tests.

#include "dc/pdb.hpp"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

namespace {

int failures = 0;

#define CHECK(condition)                                                          \
    do {                                                                          \
        if (!(condition)) {                                                       \
            std::fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__,           \
                         __LINE__, #condition);                                   \
            ++failures;                                                           \
        }                                                                         \
    } while (false)

struct Buf {
    std::vector<uint8_t> b;
    void u8(uint8_t v) { b.push_back(v); }
    void u16(uint16_t v) {
        u8(static_cast<uint8_t>(v));
        u8(static_cast<uint8_t>(v >> 8));
    }
    void u32(uint32_t v) {
        for (int i = 0; i < 4; ++i) u8(static_cast<uint8_t>(v >> (8 * i)));
    }
    void bytes(std::initializer_list<uint8_t> v) {
        b.insert(b.end(), v.begin(), v.end());
    }
    void str(const char* s) {
        for (const char* p = s; *p; ++p) u8(static_cast<uint8_t>(*p));
        u8(0);
    }
    void pad4() { while (b.size() % 4) u8(0); }
    void padTo(size_t n) { while (b.size() < n) u8(0); }
};

// CodeView encoded integer: inline u16 when < 0x8000.
void encInt(Buf& b, int64_t v) {
    if (v >= 0 && v < 0x8000) {
        b.u16(static_cast<uint16_t>(v));
    } else {
        b.u16(0x8009);  // LF_QUADWORD
        for (int i = 0; i < 8; ++i) b.u8(static_cast<uint8_t>(v >> (8 * i)));
    }
}

// Type record: {u16 len, u16 kind, payload} padded to 4 bytes.
struct TpiBuilder {
    Buf recs;
    uint32_t count = 0;
    uint32_t begin = 0x1000;

    void record(uint16_t kind, const Buf& payload) {
        // len = kind(2) + payload bytes.
        uint16_t len = static_cast<uint16_t>(2 + payload.b.size());
        recs.u16(len);
        recs.u16(kind);
        recs.b.insert(recs.b.end(), payload.b.begin(), payload.b.end());
        while ((recs.b.size() % 4) != 0) recs.u8(0);
        ++count;
    }
};

Buf makePdbInfoStream() {
    Buf b;
    b.u32(20191115);   // PdbImplVer
    b.u32(0x1234);     // signature
    b.u32(7);          // age
    for (uint8_t i = 0; i < 16; ++i) b.u8(i);  // GUID bytes 00..0f
    // Named-stream map: names block + {count, mapBytes, okWords, ok
    // bits, delWords, del bits, entries{nameOff, streamId}}.
    // "/names" -> stream 7.
    const char* nm = "/names";
    b.u32(7);  // namesSize
    for (const char* p = nm; *p; ++p) b.u8(static_cast<uint8_t>(*p));
    b.u8(0);
    b.u32(1);      // count
    b.u32(8);      // entries byte size
    b.u32(1);      // okWords
    b.u32(1);      // ok bits
    b.u32(0);      // delWords
    b.u32(0);      // name offset in names block
    b.u32(7);      // stream id
    return b;
}

// "/names" string-table stream: {magic, hashVersion, namesSize, names}.
Buf makeNamesStream() {
    Buf s;
    s.u32(0xEFEFEFFE);
    s.u32(1);  // hash version
    const char* n1 = "C:\\src\\alpha.cpp";
    const char* n2 = "C:\\src\\beta.h";
    uint32_t nsz = 0;
    for (const char* p = n1; *p; ++p) ++nsz;
    ++nsz;
    for (const char* p = n2; *p; ++p) ++nsz;
    ++nsz;
    s.u32(nsz);
    for (const char* p = n1; *p; ++p) s.u8(static_cast<uint8_t>(*p));
    s.u8(0);
    for (const char* p = n2; *p; ++p) s.u8(static_cast<uint8_t>(*p));
    s.u8(0);
    return s;
}

// C13 line-info block: a FileChecksums (0xf4) subsection with two
// entries (no checksum payload) and a Lines (0xf2) subsection with two
// blocks covering section 1 offsets 0x100..0x130.
Buf makeC13Block() {
    Buf c;
    // ---- 0xf4 FileChecksums ----
    Buf f4;
    f4.u32(0);   // entry0 @0: nameOffset 0 ("C:\\src\\alpha.cpp")
    f4.u8(0);    // checksum size
    f4.u8(0);    // checksum kind (none)
    f4.u16(0);   // pad to 8
    f4.u32(17);  // entry1 @8: nameOffset 17 ("C:\\src\\beta.h")
    f4.u8(0);
    f4.u8(0);
    f4.u16(0);
    c.u32(0xf4);
    c.u32(static_cast<uint32_t>(f4.b.size()));
    c.b.insert(c.b.end(), f4.b.begin(), f4.b.end());

    // ---- 0xf2 Lines ----
    Buf f2;
    f2.u32(0x100);   // contribution base offset
    f2.u16(1);       // section
    f2.u16(0);       // flags (no columns)
    f2.u32(0x30);    // code size -> contribution ends at 0x130
    // block 1: filePos 0, 3 line entries
    f2.u32(0);       // filePos -> files[0]
    f2.u32(3);       // numLines
    f2.u32(36);      // blockSize = 12 header + 3*8 entries
    f2.u32(0x00);    f2.u32(0x85000005);  // +0x00  line 5  stmt
    f2.u32(0x08);    f2.u32(0x8500000A);  // +0x08  line 10 stmt
    f2.u32(0x20);    f2.u32(0x480000C8);  // +0x20  line 200 expr
    // block 2: filePos 8, 1 line entry
    f2.u32(8);       // filePos -> files[1]
    f2.u32(1);
    f2.u32(20);      // 12 + 8
    f2.u32(0x28);    f2.u32(0x85000007);  // +0x28  line 7  stmt
    c.u32(0xf2);
    c.u32(static_cast<uint32_t>(f2.b.size()));
    c.b.insert(c.b.end(), f2.b.begin(), f2.b.end());
    return c;
}

// Module "modi" debug stream: u32 signature (4 = C13), no local
// symbols (SymBytes = 4 covers just the signature), C13 block, then a
// zero global-refs size.
Buf makeModiStream() {
    Buf s;
    s.u32(4);
    Buf c13 = makeC13Block();
    s.b.insert(s.b.end(), c13.b.begin(), c13.b.end());
    s.u32(0);  // global refs size
    return s;
}

// DBI FileInfo substream: one module with two source files.
Buf makeFileInfoSubstream() {
    Buf f;
    f.u16(1);   // NumModules
    f.u16(2);   // NumSourceFiles (ignored; computed from counts)
    f.u16(0);   // ModIndices[0]
    f.u16(2);   // ModFileCounts[0]
    f.u32(0);   // FileNameOffsets[0]
    f.u32(6);   // FileNameOffsets[1]
    f.str("a.cpp");
    f.str("b.h");
    return f;
}

// TPI stream: header (56B) + 9 type records, indices 0x1000..0x1008.
Buf makeTpiStream(uint32_t& recordBytesOut) {
    TpiBuilder t;

    // 0x1000 LF_FIELDLIST: members of Test { int x; unsigned char arr[4]; }
    {
        Buf fl;
        fl.u16(0x150d);  // LF_MEMBER
        fl.u16(3);       // public
        fl.u32(0x74);    // int32_t
        encInt(fl, 0);
        fl.str("x");
        fl.u16(0x150d);
        fl.u16(3);
        fl.u32(0x1001);  // array type
        encInt(fl, 4);
        fl.str("arr");
        Buf pay;
        pay.b = fl.b;
        t.record(0x1203, pay);  // LF_FIELDLIST
    }
    // 0x1001 LF_ARRAY: unsigned char[4]
    {
        Buf p;
        p.u32(0x20);     // unsigned char
        p.u32(0x74);     // index type int32
        encInt(p, 4);
        p.str("");
        t.record(0x1503, p);  // LF_ARRAY
    }
    // 0x1002 LF_STRUCTURE "Test": 2 members, size 8
    {
        Buf p;
        p.u16(2);        // member count
        p.u16(0);        // options
        p.u32(0x1000);   // field list
        p.u32(0);        // derivation list
        p.u32(0);        // vtable shape
        encInt(p, 8);
        p.str("Test");
        t.record(0x1505, p);  // LF_STRUCTURE
    }
    // 0x1003 LF_FIELDLIST for Color: Red=0, Green=1
    {
        Buf fl;
        fl.u16(0x1502);  // LF_ENUMERATE
        fl.u16(3);
        encInt(fl, 0);
        fl.str("Red");
        fl.u16(0x1502);
        fl.u16(3);
        encInt(fl, 1);
        fl.str("Green");
        Buf pay;
        pay.b = fl.b;
        t.record(0x1203, pay);
    }
    // 0x1004 LF_ENUM "Color": underlying int32
    {
        Buf p;
        p.u16(2);
        p.u16(0);
        p.u32(0x74);
        p.u32(0x1003);
        p.str("Color");
        t.record(0x1507, p);  // LF_ENUM
    }
    // 0x1005 LF_PROCEDURE: int32 f(unsigned char[4])
    {
        Buf p;
        p.u32(0x74);     // return type
        p.u8(0);         // call conv
        p.u8(0);         // func options
        p.u16(1);        // param count
        p.u32(0x1006);   // arg list
        t.record(0x1008, p);  // LF_PROCEDURE
    }
    // 0x1006 LF_ARGLIST: one param, the array type
    {
        Buf p;
        p.u32(1);
        p.u32(0x1001);
        t.record(0x1201, p);  // LF_ARGLIST
    }
    // 0x1007 LF_MODIFIER: const int32
    {
        Buf p;
        p.u32(0x74);
        p.u16(1);
        t.record(0x1001, p);  // LF_MODIFIER
    }
    // 0x1008 LF_POINTER -> Test
    {
        Buf p;
        p.u32(0x1002);
        p.u32(0x00010000);  // attrs: size=8 in bits 13..20
        t.record(0x1002, p);  // LF_POINTER
    }

    recordBytesOut = static_cast<uint32_t>(t.recs.b.size());

    Buf s;
    s.u32(20040203);          // PdbTpiV80
    s.u32(56);                // header size
    s.u32(t.begin);           // type index begin
    s.u32(t.begin + t.count); // type index end
    s.u32(recordBytesOut);
    s.u16(0xffff);            // hash stream index
    s.u16(0xffff);            // hash aux stream index
    s.u32(4);                 // hash key size
    s.u32(0x1000);            // num hash buckets
    s.padTo(56);
    s.b.insert(s.b.end(), t.recs.b.begin(), t.recs.b.end());
    return s;
}

// DBI stream: header + 1 module (64-byte ModuleInfoHeader: Mod u32,
// 28-byte embedded section contribution, Flags/ModDiStream u16,
// SymBytes/C11Bytes/C13Bytes u32, NumFiles u16 + pad, three u32 name
// indices, then module/obj name strings) + 1 section contribution +
// FileInfo substream + opt debug header pointing stream 5 at
// DbgHeaderType::SectionHdr (index 5).
Buf makeDbiStream(uint32_t symStreamIndex, uint32_t modiStreamIndex,
                  uint32_t c13Bytes) {
    Buf fileInfo = makeFileInfoSubstream();

    Buf modi;
    modi.u32(0x1111);  // Mod
    // embedded 28-byte section contribution (SC)
    modi.u16(1);       // ISect
    modi.u16(0);       // pad
    modi.u32(0);       // offset
    modi.u32(0x100);   // size
    modi.u32(0x60000020);  // characteristics
    modi.u16(0);       // imod
    modi.u16(0);       // pad
    modi.u32(0);       // data crc
    modi.u32(0);       // reloc crc
    modi.u16(0);       // flags
    modi.u16(static_cast<uint16_t>(modiStreamIndex));  // ModDiStream
    modi.u32(4);       // SymBytes (signature only)
    modi.u32(0);       // C11Bytes
    modi.u32(c13Bytes);  // C13Bytes
    modi.u16(2);       // num files
    modi.u16(0);       // pad
    modi.u32(0);       // file name offs
    modi.u32(0);       // src file name NI
    modi.u32(0);       // pdb file path NI
    modi.str("alpha.obj");
    modi.str("alpha.pdb");
    modi.pad4();

    Buf seccon;
    seccon.u32(0xF12EBA2D);  // SecContribVer60
    seccon.u16(1);           // ISect
    seccon.u16(0);           // pad
    seccon.u32(0x10);        // offset
    seccon.u32(0x40);        // size
    seccon.u32(0x60000020);  // characteristics
    seccon.u16(0);           // imod
    seccon.u16(0);           // pad
    seccon.u32(0);           // data crc
    seccon.u32(0);           // reloc crc

    Buf optDbg;
    for (int i = 0; i < 11; ++i) {
        optDbg.u16(i == 5 ? 5 : 0xffff);  // SectionHdr -> stream 5
    }

    Buf h;
    h.u32(0xffffffffu);       // VersionSignature
    h.u32(19990903);          // VersionHeader (PdbDbiV70)
    h.u32(2);                 // age
    h.u16(0xffff);            // global symbol stream
    h.u16(0);                 // build number
    h.u16(0xffff);            // public symbol stream
    h.u16(0);                 // pdb dll version
    h.u16(static_cast<uint16_t>(symStreamIndex));  // sym record stream
    h.u16(0);                 // pdb dll rbld
    h.u32(static_cast<uint32_t>(modi.b.size()));
    h.u32(static_cast<uint32_t>(seccon.b.size()));
    h.u32(0);                 // section map
    h.u32(static_cast<uint32_t>(fileInfo.b.size()));  // file info
    h.u32(0);                 // type server map
    h.u32(0);                 // mfc type server
    h.u32(static_cast<uint32_t>(optDbg.b.size()));
    h.u32(0);                 // EC substream
    h.u16(0);                 // flags
    h.u16(0x8664);            // machine (x64)
    h.u32(0);                 // reserved

    Buf s;
    s.b.insert(s.b.end(), h.b.begin(), h.b.end());
    s.b.insert(s.b.end(), modi.b.begin(), modi.b.end());
    s.b.insert(s.b.end(), seccon.b.begin(), seccon.b.end());
    s.b.insert(s.b.end(), fileInfo.b.begin(), fileInfo.b.end());
    s.b.insert(s.b.end(), optDbg.b.begin(), optDbg.b.end());
    return s;
}

// Symbol record stream: S_PUB32 + S_GPROC32 + S_LDATA32.
Buf makeSymStream() {
    Buf s;
    auto rec = [&](uint16_t kind, const Buf& payload) {
        s.u16(static_cast<uint16_t>(2 + payload.b.size()));
        s.u16(kind);
        s.b.insert(s.b.end(), payload.b.begin(), payload.b.end());
    };
    {  // S_PUB32 "gValue" section 1 offset 0x20
        Buf p;
        p.u32(0);       // flags
        p.u32(0x20);    // offset
        p.u16(1);       // segment
        p.str("gValue");
        rec(0x110e, p);
    }
    {  // S_GPROC32 "doWork" section 1 offset 0x40 size 0x30
        Buf p;
        p.u32(0); p.u32(0); p.u32(0);          // parent/end/next
        p.u32(0x30);                           // code size
        p.u32(0); p.u32(0);                    // dbg start/end
        p.u32(0x1005);                         // function type index
        p.u32(0x40);                           // code offset
        p.u16(1);                              // segment
        p.u8(0);                               // flags
        p.str("doWork");
        rec(0x1110, p);
    }
    {  // S_LDATA32 "lCounter" section 2 offset 0x50
        Buf p;
        p.u32(0x74);     // type int32
        p.u32(0x50);     // data offset
        p.u16(2);        // segment
        p.str("lCounter");
        rec(0x110c, p);
    }
    return s;
}

// Stream 5: two COFF section headers (40 bytes each).
Buf makeSectionHeaderStream() {
    Buf s;
    auto coff = [&](const char* name8, uint32_t vs, uint32_t va,
                    uint32_t rawSize, uint32_t rawPtr, uint32_t chars) {
        for (int i = 0; i < 8; ++i) {
            s.u8(static_cast<uint8_t>(name8[i] ? name8[i] : 0));
        }
        s.u32(vs);
        s.u32(va);
        s.u32(rawSize);
        s.u32(rawPtr);
        s.u32(0); s.u32(0); s.u16(0); s.u16(0);  // reloc/lineno ptrs+counts
        s.u32(chars);
    };
    coff(".text", 0x1000, 0x1000, 0x200, 0x400, 0x60000020);
    coff(".data", 0x100, 0x2000, 0x200, 0x600, 0xC0000040);
    return s;
}

// Assemble the streams into a complete MSF 7.0 file.
// Layout: page0 superblock, page1 directory, page2 block map,
// pages 3..9 streams 1..7 (stream 0 is empty).
std::vector<uint8_t> makePdb() {
    constexpr uint32_t kBlock = 512;
    std::vector<std::vector<uint8_t>> streams(8);
    streams[1] = makePdbInfoStream().b;
    uint32_t recBytes = 0;
    streams[2] = makeTpiStream(recBytes).b;
    Buf modiStream = makeModiStream();
    streams[3] =
        makeDbiStream(4, 6, static_cast<uint32_t>(modiStream.b.size() - 8))
            .b;  // sym record stream = 4, modi stream = 6
    streams[4] = makeSymStream().b;
    streams[5] = makeSectionHeaderStream().b;
    streams[6] = modiStream.b;
    streams[7] = makeNamesStream().b;

    // Every stream is < 512 bytes -> one page each.
    const uint32_t numPages = 10;
    const uint32_t dirSize = 4 + 8 * 4 + 7 * 4;  // count + sizes + 7 page lists
    const uint32_t blockMapAddr = 2;
    const uint32_t dirPage = 1;

    std::vector<uint8_t> file(numPages * kBlock, 0);

    // Superblock (page 0).
    uint8_t* sb = file.data();
    static const char kMagic[] =
        "Microsoft C/C++ MSF 7.00\r\n\x1a" "DS";
    std::memcpy(sb, kMagic, 28);
    auto put32 = [&](size_t off, uint32_t v) {
        for (int i = 0; i < 4; ++i) sb[off + i] = static_cast<uint8_t>(v >> (8 * i));
    };
    put32(32, kBlock);
    put32(36, 0);          // free page map
    put32(40, numPages);
    put32(44, dirSize);
    put32(48, 0);          // reserved
    put32(52, blockMapAddr);

    // Directory (page 1): stream count, sizes, then page lists.
    uint8_t* dir = file.data() + dirPage * kBlock;
    auto d32 = [&](size_t off, uint32_t v) {
        for (int i = 0; i < 4; ++i) dir[off + i] = static_cast<uint8_t>(v >> (8 * i));
    };
    d32(0, 8);  // num streams
    size_t off = 4;
    for (size_t i = 0; i < streams.size(); ++i) {
        d32(off, static_cast<uint32_t>(streams[i].size()));
        off += 4;
    }
    for (size_t i = 1; i < streams.size(); ++i) {
        d32(off, static_cast<uint32_t>(2 + i));  // stream i -> page 2+i
        off += 4;
    }

    // Block map (page 2): one u32 -> directory page 1.
    uint8_t* bm = file.data() + blockMapAddr * kBlock;
    for (int i = 0; i < 4; ++i) bm[i] = static_cast<uint8_t>(1 >> (8 * i));

    // Stream data pages.
    for (size_t i = 1; i < streams.size(); ++i) {
        uint8_t* dst = file.data() + (2 + i) * kBlock;
        std::memcpy(dst, streams[i].data(), streams[i].size());
    }
    return file;
}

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
        "F:/VSBuildTools/Common7/IDE/CommonExtensions/Microsoft/TestWindow/"
        "VsTest/Microsoft.VisualStudio.TestTools.CppUnitTestFramework."
        "ComInterfaces.pdb",
        "F:/VSBuildTools/VC/Tools/MSVC/14.52.37025/lib/x64/libcmt.amd64.pdb",
    };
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
        const dc::PdbFile& pdb = res.value;
        CHECK(pdb.numStreams() > 4);
        CHECK(pdb.streamData(1).size() >= 28);
        CHECK(pdb.streamData(3).size() >= 64);
        CHECK(!pdb.modules().empty() || pdb.publics().empty());
        CHECK(pdb.typeIndexBegin() == 0x1000 ||
              pdb.typeIndexBegin() == 0);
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
            CHECK(pdb.typeName(t.index).size() <= 512);
        }
        return;  // one real PDB is enough
    }
    std::fprintf(stderr, "note: no real PDB found; skipping\n");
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
