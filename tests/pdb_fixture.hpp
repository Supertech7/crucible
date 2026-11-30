#pragma once

// Shared synthetic MSF 7.0 / PDB 7.0 fixture builders, extracted from
// pdb_tests.cpp so both dc_pdb_tests and dc_pdbpipe_tests can build the
// same in-memory PDB. All functions are inline; each includer gets its
// own copy. The fixture contains one module ("alpha.obj") with a C13
// line program covering section-1 offsets 0x100..0x130, two source
// files ("a.cpp"/"b.h" in FileInfo; "C:\src\alpha.cpp"/"C:\src\
// beta.h" resolved through the "/names" stream for C13 file entries),
// one DBI section contribution (section 1, offset 0x10, size 0x40,
// module 0), two PE section headers (.text RVA 0x1000, .data RVA
// 0x2000), and a small TPI type table.
//
// makePdb(lineContribution) appends a second DBI section contribution
// (section 1, offset 0x100, size 0x30, module 0) covering exactly the
// C13 line range — pdbpipe_tests needs it because pdbLineInfo()
// discovers contributing modules through DBI section contributions.

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace pdbfixture {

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
inline void encInt(Buf& b, int64_t v) {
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

inline Buf makePdbInfoStream() {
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
inline Buf makeNamesStream() {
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
inline Buf makeC13Block() {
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
inline Buf makeModiStream() {
    Buf s;
    s.u32(4);
    Buf c13 = makeC13Block();
    s.b.insert(s.b.end(), c13.b.begin(), c13.b.end());
    s.u32(0);  // global refs size
    return s;
}

// DBI FileInfo substream: one module with two source files.
inline Buf makeFileInfoSubstream() {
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
inline Buf makeTpiStream(uint32_t& recordBytesOut) {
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
inline Buf makeDbiStream(uint32_t symStreamIndex, uint32_t modiStreamIndex,
                  uint32_t c13Bytes, bool lineContribution = false) {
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
    if (lineContribution) {
        // Second contribution covering exactly the C13 line range
        // (section 1 offsets 0x100..0x130): pdbLineInfo() finds
        // contributing modules through DBI section contributions, so
        // tests exercising it need the line range contributed.
        seccon.u16(1);       // ISect
        seccon.u16(0);       // pad
        seccon.u32(0x100);   // offset
        seccon.u32(0x30);    // size
        seccon.u32(0x60000020);  // characteristics
        seccon.u16(0);       // imod
        seccon.u16(0);       // pad
        seccon.u32(0);       // data crc
        seccon.u32(0);       // reloc crc
    }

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
inline Buf makeSymStream() {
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
inline Buf makeSectionHeaderStream() {
    Buf s;
    auto coff = [&](const char* name8, uint32_t vs, uint32_t va,
                    uint32_t rawSize, uint32_t rawPtr, uint32_t chars) {
        // Bound by strlen: indexing a string literal past its NUL is
        // UB (MSVC happens to pad with zeros; GCC reads adjacent
        // literals and produces garbage section names).
        const size_t nl = std::strlen(name8);
        for (int i = 0; i < 8; ++i) {
            s.u8(static_cast<uint8_t>(i < nl ? name8[i] : 0));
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
// `lineContribution` appends a DBI section contribution covering the
// C13 line range (see makeDbiStream); default keeps the original
// single-contribution layout pdb_tests.cpp asserts on.
inline std::vector<uint8_t> makePdb(bool lineContribution = false) {
    constexpr uint32_t kBlock = 512;
    std::vector<std::vector<uint8_t>> streams(8);
    streams[1] = makePdbInfoStream().b;
    uint32_t recBytes = 0;
    streams[2] = makeTpiStream(recBytes).b;
    Buf modiStream = makeModiStream();
    streams[3] =
        makeDbiStream(4, 6, static_cast<uint32_t>(modiStream.b.size() - 8),
                      lineContribution)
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

}  // namespace pdbfixture
