// Standalone DWARF unit tests: pre-DWARF5 (.debug_info/.debug_line v2-v4)
// parsing, DWARF2-4 .debug_loc loclists, and malformed-input hardening.
// Built as its own executable (dc_dwarf_tests) so it does not disturb the
// shared dc_tests harness.

#include "dc/dwarf.hpp"
#include "dc/emit.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <system_error>
#include <unordered_map>
#include <utility>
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

struct Buf {
    std::vector<uint8_t> b;
    void u8(uint8_t v) { b.push_back(v); }
    void u16(uint16_t v) { u8(static_cast<uint8_t>(v)); u8(static_cast<uint8_t>(v >> 8)); }
    void u32(uint32_t v) {
        for (int i = 0; i < 4; ++i) u8(static_cast<uint8_t>(v >> (8 * i)));
    }
    void u64(uint64_t v) {
        for (int i = 0; i < 8; ++i) u8(static_cast<uint8_t>(v >> (8 * i)));
    }
    void uleb(uint64_t v) {
        do {
            uint8_t x = static_cast<uint8_t>(v & 0x7f);
            v >>= 7;
            if (v) x |= 0x80;
            u8(x);
        } while (v);
    }
    void sleb(int64_t v) {
        for (;;) {
            uint8_t x = static_cast<uint8_t>(v & 0x7f);
            v >>= 7;
            if ((v == 0 && !(x & 0x40)) || (v == -1 && (x & 0x40))) {
                u8(x);
                return;
            }
            u8(x | 0x80);
        }
    }
    void u24(uint32_t v) {
        u8(static_cast<uint8_t>(v));
        u8(static_cast<uint8_t>(v >> 8));
        u8(static_cast<uint8_t>(v >> 16));
    }
    size_t tell() const { return b.size(); }
    void patch32(size_t at, uint32_t v) {
        for (int i = 0; i < 4; ++i) b[at + i] = static_cast<uint8_t>(v >> (8 * i));
    }
};

void pair(Buf& b, uint64_t attr, uint64_t form) {
    b.uleb(attr);
    b.uleb(form);
}

// .debug_abbrev shared by all versions: CU(1), subprogram(2), param(3),
// base_type(4), variable(5). `stmtForm` selects the DW_AT_stmt_list form
// (0x17 sec_offset for DWARF4, 0x06 data4 for DWARF2/3).
std::vector<uint8_t> makeAbbrev(uint64_t stmtForm) {
    Buf b;
    b.uleb(1); b.uleb(0x11); b.u8(1);                          // compile_unit
    pair(b, 0x03, 0x0e);                                      // name strp
    pair(b, 0x10, stmtForm);                                  // stmt_list
    pair(b, 0x11, 0x01);                                      // low_pc addr
    pair(b, 0, 0);
    b.uleb(2); b.uleb(0x2e); b.u8(1);                          // subprogram
    pair(b, 0x11, 0x01);                                      // low_pc addr
    pair(b, 0x12, 0x06);                                      // high_pc data4
    pair(b, 0x49, 0x13);                                      // type ref4
    pair(b, 0x3a, 0x0b);                                      // decl_file data1
    pair(b, 0x3b, 0x0b);                                      // decl_line data1
    pair(b, 0, 0);
    b.uleb(3); b.uleb(0x05); b.u8(0);                          // formal_parameter
    pair(b, 0x03, 0x0e);                                      // name strp
    pair(b, 0x49, 0x13);                                      // type ref4
    pair(b, 0x02, 0x18);                                      // location exprloc
    pair(b, 0, 0);
    b.uleb(4); b.uleb(0x24); b.u8(0);                          // base_type
    pair(b, 0x03, 0x0e);                                      // name strp
    pair(b, 0x0b, 0x0b);                                      // byte_size data1
    pair(b, 0x3e, 0x0b);                                      // encoding data1
    pair(b, 0, 0);
    b.uleb(5); b.uleb(0x34); b.u8(0);                          // variable
    pair(b, 0x03, 0x0e);                                      // name strp
    pair(b, 0x49, 0x13);                                      // type ref4
    pair(b, 0x02, 0x06);                                      // location data4 (.debug_loc)
    pair(b, 0, 0);
    b.uleb(0);
    return b.b;
}

struct Strs {
    std::vector<uint8_t> b;
    uint32_t testC = 0, integer = 0, greet = 0, who = 0, spilled = 0;
    Strs() {
        auto add = [&](const char* s) {
            const uint32_t off = static_cast<uint32_t>(b.size());
            for (const char* p = s; *p; ++p) b.push_back(static_cast<uint8_t>(*p));
            b.push_back(0);
            return off;
        };
        testC = add("test.c");
        integer = add("int");
        greet = add("greet");
        who = add("who");
        spilled = add("spilled");
    }
};

// One CU: base_type int, greet(who:int)->int at [0x2000,0x2020) declared at
// test.c:7, param `who` with an exprloc fbreg -28 location, variable
// `spilled` with a .debug_loc loclist offset (DWARF2-4 form).
// `version` selects the .debug_info CU header layout; `addrSize` the
// address_size field (4 or 8). Returns the section bytes.
std::vector<uint8_t> makeInfo(uint16_t version, uint8_t addrSize,
                              uint64_t stmtForm, const Strs& ss,
                              uint32_t locOffset) {
    Buf b;
    const size_t lenAt = b.tell();
    b.u32(0);                                     // unit_length (patched)
    b.u16(version);
    if (version >= 5) {
        b.u8(1);                                  // DW_UT_compile
        b.u8(addrSize);
        b.u32(0);                                 // abbrev offset
    } else {
        b.u32(0);                                 // abbrev offset
        b.u8(addrSize);                           // addr size
    }
    auto addr = [&](uint64_t v) {
        if (addrSize == 8) b.u64(v); else b.u32(static_cast<uint32_t>(v));
    };
    // CU DIE: name strp, stmt_list, low_pc.
    b.uleb(1); b.u32(ss.testC); b.u32(0); addr(0x1000);
    const size_t intDie = b.tell();
    b.uleb(4); b.u32(ss.integer); b.u8(4); b.u8(5);   // int: size 4, signed
    const size_t greetDie = b.tell();
    b.uleb(2);                                     // subprogram, children
    addr(0x2000);                                  // low_pc
    b.u32(0x20);                                   // high_pc (offset form)
    const size_t retRef = b.tell();
    b.u32(0);                                      // type -> int (patch)
    b.u8(1); b.u8(7);                              // decl_file 1, decl_line 7
    b.uleb(3); b.u32(ss.who);                      // param who
    const size_t whoTy = b.tell();
    b.u32(0);                                      // param type (patch)
    b.uleb(2); b.u8(0x91); b.u8(0x64);             // loc: fbreg -28
    b.uleb(5); b.u32(ss.spilled);                  // var spilled
    const size_t spilledTy = b.tell();
    b.u32(0);                                      // var type (patch)
    b.u32(locOffset);                              // loc: .debug_loc + off
    b.u8(0);                                       // end subprogram children
    b.u8(0);                                       // end CU children
    b.patch32(lenAt, static_cast<uint32_t>(b.tell() - lenAt - 4));
    b.patch32(retRef, static_cast<uint32_t>(intDie));
    b.patch32(whoTy, static_cast<uint32_t>(intDie));
    b.patch32(spilledTy, static_cast<uint32_t>(intDie));
    (void)greetDie;
    (void)stmtForm;  // stmt_form only affects the abbrev table
    return b.b;
}

// .debug_line for DWARF version `ver` (2-5). Rows: 0x2000->line 5,
// 0x2008->line 9, 0x2010->line 12 of file 1 ("test.c"), then end_sequence.
// `addrSize` is the CU address size used for pre-v5 set_address operands
// (the v5 header carries its own address_size field = 4).
std::vector<uint8_t> makeLine(uint16_t ver, uint8_t addrSize) {
    Buf b;
    const size_t lenAt = b.tell();
    b.u32(0);                                     // unit_length (patched)
    b.u16(ver);
    size_t hdrLenAt = 0;
    if (ver >= 5) {
        b.u8(4); b.u8(0);                         // addr size, seg size
    }
    hdrLenAt = b.tell();
    b.u32(0);                                     // header_length (patched)
    const size_t headerStart = b.tell();
    b.u8(1);                                      // minimum_instruction_length
    if (ver >= 4) b.u8(1);                        // maximum_operations_per_instruction
    b.u8(1);                                      // default_is_stmt
    b.u8(0xfb);                                   // line_base (-5)
    b.u8(14);                                     // line_range
    b.u8(13);                                     // opcode_base
    for (int i = 0; i < 12; ++i) b.u8(0);          // standard_opcode_lengths
    if (ver >= 5) {
        b.u8(0);                                  // directory_entry_format_count
        b.uleb(0);                                // directories_count
        b.u8(2);                                  // file_name_entry_format_count
        b.uleb(0x1); b.uleb(0x08);                // (path, string)
        b.uleb(0x2); b.uleb(0x0f);                // (directory_index, udata)
        b.uleb(2);                                // file_names_count
        for (const char* f : {"dummy.c", "test.c"}) {  // file 0, file 1
            for (const char* p = f; *p; ++p) b.u8(*p);
            b.u8(0);
            b.uleb(0);                            // directory_index
        }
    } else {
        b.u8(0);                                  // include_directories: empty
        // file_names: "test.c" at index 1, then the empty-name terminator.
        for (const char* p = "test.c"; *p; ++p) b.u8(*p);
        b.u8(0);
        b.uleb(0); b.uleb(0); b.uleb(0);          // dir, mtime, size
        b.u8(0);                                  // terminator
    }
    const size_t progPos = b.tell();
    b.patch32(hdrLenAt, static_cast<uint32_t>(progPos - headerStart));
    // Program. set_address operand is `addrSize` bytes (v5 header says 4,
    // pre-v5 uses the CU's address size).
    b.u8(0); b.uleb(1 + (ver >= 5 ? 4 : addrSize)); b.u8(2);  // ext set_address
    for (int i = 0; i < (ver >= 5 ? 4 : addrSize); ++i)
        b.u8(static_cast<uint8_t>(static_cast<uint64_t>(0x2000) >> (8 * i)));
    b.u8(4); b.uleb(1);                           // set_file 1
    b.u8(3); b.sleb(4);                           // advance_line +4 -> 5
    b.u8(1);                                      // copy -> row @0x2000
    b.u8(2); b.uleb(8);                           // advance_pc 8
    b.u8(3); b.sleb(4);                           // advance_line +4 -> 9
    b.u8(1);                                      // copy -> row @0x2008
    b.u8(2); b.uleb(8);                           // advance_pc 8
    b.u8(3); b.sleb(3);                           // advance_line +3 -> 12
    b.u8(1);                                      // copy -> row @0x2010
    b.u8(0); b.uleb(1); b.u8(1);                  // end_sequence
    b.patch32(lenAt, static_cast<uint32_t>(b.tell() - lenAt - 4));
    return b.b;
}

// .debug_loc (DWARF2-4 format): {begin,end} address pairs + uleb expr len.
// One entry [0x2000,0x2020) -> fbreg -24 (0x91 0x68), then (0,0) terminator.
std::vector<uint8_t> makeLoc(uint8_t addrSize) {
    Buf b;
    auto addr = [&](uint64_t v) {
        if (addrSize == 8) b.u64(v); else b.u32(static_cast<uint32_t>(v));
    };
    addr(0x2000); addr(0x2020);
    b.uleb(2); b.u8(0x91); b.u8(0x68);            // expr: fbreg -24
    addr(0); addr(0);                             // end of list
    return b.b;
}

void checkFunc(const dc::DwarfInfo& info) {
    CHECK(info.ok);
    CHECK(info.funcs.size() == 1);
    const auto it = info.funcs.find(0x2000);
    CHECK(it != info.funcs.end());
    if (it == info.funcs.end()) return;
    const dc::DwarfFunc& f = it->second;
    // Single-stream parse: the function's CU back-pointer is the base
    // stream, and the CU itself maps to stream 0 at .debug_info offset 0.
    CHECK(f.streamId == 0);
    CHECK(info.cuStreamIds.size() == 1);
    const uint64_t* sid = info.streamIdForCu(0);
    CHECK(sid != nullptr && *sid == 0);
    CHECK(info.streamIdForCu(0x1000) == nullptr);
    CHECK(f.hasRetType);
    CHECK(f.retType == "int32_t");
    CHECK(f.srcFile == "test.c");
    CHECK(f.srcLine == 7);
    CHECK(f.paramsComplete);
    CHECK(f.params.size() == 1);
    if (!f.params.empty()) {
        CHECK(f.params[0].name == "who");
        CHECK(f.params[0].type == "int32_t");
    }
    // locals: `who` param slot (fbreg -28) + `spilled` loclist slot
    // (fbreg -24 from .debug_loc).
    CHECK(f.locals.size() == 2);
    if (f.locals.size() == 2) {
        CHECK(f.locals[0].name == "who");
        CHECK(f.locals[0].isParam);
        CHECK(f.locals[0].fbreg == -28);
        CHECK(f.locals[1].name == "spilled");
        CHECK(!f.locals[1].isParam);
        CHECK(f.locals[1].fbreg == -24);
        CHECK(f.locals[1].type == "int32_t");
    }
    CHECK(f.lines.size() == 4);
    if (f.lines.size() == 4) {
        CHECK(f.lines[0].addr == 0x2000 && f.lines[0].file == "test.c" &&
              f.lines[0].line == 5);
        CHECK(f.lines[1].addr == 0x2008 && f.lines[1].line == 9);
        CHECK(f.lines[2].addr == 0x2010 && f.lines[2].line == 12);
        CHECK(f.lines[3].addr == 0x2010 && f.lines[3].line == 12);
    }
}

// DWARF2/3/4 end-to-end: pre-v5 CU header + pre-v5 line header + .debug_loc.
void testPreDwarf5() {
    using namespace dc;
    const Strs ss;
    for (uint16_t ver : {2, 3, 4}) {
        // DWARF2/3 describe stmt_list as data4; DWARF4 uses sec_offset.
        // Both are 4 bytes under dwarf32.
        const uint64_t stmtForm = ver >= 4 ? 0x17 : 0x06;
        const auto abbrev = makeAbbrev(stmtForm);
        const auto info = makeInfo(ver, 4, stmtForm, ss, 0);
        const auto line = makeLine(ver, 4);
        const auto loc = makeLoc(4);
        const DwarfInfo di = parseDwarfSections(info, abbrev, ss.b, {},
                                                line, {}, {}, loc);
        checkFunc(di);
    }
    // DWARF5 line header paired with a DWARF4 CU still resolves (the v5
    // header carries its own address_size).
    {
        const auto abbrev = makeAbbrev(0x17);
        const auto info = makeInfo(4, 4, 0x17, ss, 0);
        const auto line = makeLine(5, 4);
        const auto loc = makeLoc(4);
        const DwarfInfo di = parseDwarfSections(info, abbrev, ss.b, {},
                                                line, {}, {}, loc);
        checkFunc(di);
    }
}

// 64-bit CU: address_size=8 drives DW_FORM_addr, .debug_loc entry widths,
// and pre-v5 set_address operands.
void testAddrSize8() {
    using namespace dc;
    const Strs ss;
    const auto abbrev = makeAbbrev(0x06);
    const auto info = makeInfo(4, 8, 0x06, ss, 0);
    const auto line = makeLine(4, 8);
    const auto loc = makeLoc(8);
    const DwarfInfo di = parseDwarfSections(info, abbrev, ss.b, {},
                                            line, {}, {}, loc);
    checkFunc(di);
}

// Unsupported CU versions and insane address sizes are skipped by unit
// length; a truncated line header degrades to "no source info" without
// losing the function signature.
void testMalformed() {
    using namespace dc;
    const Strs ss;
    const auto abbrev = makeAbbrev(0x17);
    const auto line = makeLine(4, 4);
    const auto loc = makeLoc(4);

    for (uint16_t badVer : {1, 6, 7, 0xffff}) {
        const auto info = makeInfo(badVer, 4, 0x17, ss, 0);
        const DwarfInfo di = parseDwarfSections(info, abbrev, ss.b, {},
                                                line, {}, {}, loc);
        CHECK(!di.ok);
        CHECK(di.funcs.empty());
    }
    {   // address_size 0 in a v4 CU -> skipped.
        Buf b;
        // Hand-build: reuse makeInfo then corrupt the addr_size byte. The
        // v4 header is len(4) ver(2) abbrev(4) addrsize(1): addr at +10.
        auto info = makeInfo(4, 4, 0x17, ss, 0);
        info[10] = 0;
        const DwarfInfo di = parseDwarfSections(info, abbrev, ss.b, {},
                                                line, {}, {}, loc);
        CHECK(!di.ok);
    }
    {   // header_length larger than the unit -> line table rejected, func
        // signature still recovered.
        auto badLine = makeLine(4, 4);
        // header_length field sits at offset 6 (len4+ver2); set it huge.
        badLine[6] = 0xff; badLine[7] = 0xff; badLine[8] = 0xff;
        badLine[9] = 0x7f;
        const auto info = makeInfo(4, 4, 0x17, ss, 0);
        const DwarfInfo di = parseDwarfSections(info, abbrev, ss.b, {},
                                                badLine, {}, {}, loc);
        CHECK(di.ok);
        CHECK(di.funcs.size() == 1);
        const auto it = di.funcs.find(0x2000);
        CHECK(it != di.funcs.end());
        if (it != di.funcs.end()) {
            CHECK(it->second.srcFile.empty());
            CHECK(it->second.lines.empty());
            CHECK(it->second.retType == "int32_t");
        }
    }
    {   // .debug_line truncated inside the file table -> rejected.
        const auto info = makeInfo(4, 4, 0x17, ss, 0);
        const auto trunc = std::vector<uint8_t>(line.begin(), line.begin() + 20);
        const DwarfInfo di = parseDwarfSections(info, abbrev, ss.b, {},
                                                trunc, {}, {}, loc);
        CHECK(di.ok);
        const auto it = di.funcs.find(0x2000);
        CHECK(it != di.funcs.end());
        if (it != di.funcs.end()) CHECK(it->second.srcFile.empty());
    }
    {   // line_range == 0 would fault the special-opcode math -> rejected.
        auto badLine = makeLine(4, 4);
        // Prologue layout (v4): len4 ver2 hdrlen4 min1 maxops1 stmt1
        // linebase1 -> line_range is at offset 14.
        badLine[14] = 0;
        const auto info = makeInfo(4, 4, 0x17, ss, 0);
        const DwarfInfo di = parseDwarfSections(info, abbrev, ss.b, {},
                                                badLine, {}, {}, loc);
        CHECK(di.ok);
        const auto it = di.funcs.find(0x2000);
        CHECK(it != di.funcs.end());
        if (it != di.funcs.end()) CHECK(it->second.srcFile.empty());
    }
}

// .debug_str_offsets / .debug_addr tables for the DWARF5 indexed-form
// tests. `withHeader` emits the spec contribution header (so the CU's
// *_base attributes point at offset 12, the first entry); without it the
// tables are bare entry arrays and the bases stay 0.
std::vector<uint8_t> makeStrOffsets(bool withHeader,
                                    const std::vector<uint32_t>& offs) {
    Buf b;
    if (withHeader) {
        const size_t lenAt = b.tell();
        b.u32(0);                                     // unit_length
        b.u16(5);                                     // version
        b.u16(0);                                     // padding
        b.u32(static_cast<uint32_t>(offs.size()));   // entry count
        for (uint32_t o : offs) b.u32(o);
        b.patch32(lenAt, static_cast<uint32_t>(b.tell() - lenAt - 4));
    } else {
        for (uint32_t o : offs) b.u32(o);
    }
    return b.b;
}

std::vector<uint8_t> makeAddrTable(bool withHeader,
                                   const std::vector<uint32_t>& addrs) {
    Buf b;
    if (withHeader) {
        const size_t lenAt = b.tell();
        b.u32(0);                                     // unit_length
        b.u16(5);                                     // version
        b.u8(4);                                      // address_size
        b.u8(0);                                      // segment_selector_size
        b.u32(static_cast<uint32_t>(addrs.size()));  // entry count
        for (uint32_t a : addrs) b.u32(a);
        b.patch32(lenAt, static_cast<uint32_t>(b.tell() - lenAt - 4));
    } else {
        for (uint32_t a : addrs) b.u32(a);
    }
    return b.b;
}

// Abbrev table exercising every indexed string form plus addrx:
// CU(1): name strx, low_pc addrx, str_offsets_base/addr_base sec_offset.
// subprogram(2): name strx2, low_pc addrx, high_pc data4, type ref4,
// decl_file/line data1. param(3): name strx1, type ref4, loc exprloc.
// base_type(4): name strx3, byte_size/encoding data1.
// variable(5): name strx4, type ref4, loc exprloc.
std::vector<uint8_t> makeIndexedAbbrev() {
    Buf b;
    b.uleb(1); b.uleb(0x11); b.u8(1);                          // compile_unit
    pair(b, 0x03, 0x1a);                                      // name strx
    pair(b, 0x11, 0x1b);                                      // low_pc addrx
    pair(b, 0x72, 0x17);                                      // str_offsets_base
    pair(b, 0x73, 0x17);                                      // addr_base
    pair(b, 0, 0);
    b.uleb(2); b.uleb(0x2e); b.u8(1);                          // subprogram
    pair(b, 0x03, 0x26);                                      // name strx2
    pair(b, 0x11, 0x1b);                                      // low_pc addrx
    pair(b, 0x12, 0x06);                                      // high_pc data4
    pair(b, 0x49, 0x13);                                      // type ref4
    pair(b, 0x3a, 0x0b);                                      // decl_file data1
    pair(b, 0x3b, 0x0b);                                      // decl_line data1
    pair(b, 0, 0);
    b.uleb(3); b.uleb(0x05); b.u8(0);                          // formal_parameter
    pair(b, 0x03, 0x25);                                      // name strx1
    pair(b, 0x49, 0x13);                                      // type ref4
    pair(b, 0x02, 0x18);                                      // location exprloc
    pair(b, 0, 0);
    b.uleb(4); b.uleb(0x24); b.u8(0);                          // base_type
    pair(b, 0x03, 0x27);                                      // name strx3
    pair(b, 0x0b, 0x0b);                                      // byte_size data1
    pair(b, 0x3e, 0x0b);                                      // encoding data1
    pair(b, 0, 0);
    b.uleb(5); b.uleb(0x34); b.u8(0);                          // variable
    pair(b, 0x03, 0x28);                                      // name strx4
    pair(b, 0x49, 0x13);                                      // type ref4
    pair(b, 0x02, 0x18);                                      // location exprloc
    pair(b, 0, 0);
    b.uleb(0);
    return b.b;
}

// DWARF5 CU whose names/addresses all use indexed forms. strx indices
// select .debug_str_offsets entries [test.c, int, greet, who, spilled];
// addrx indices select .debug_addr entries [0x2000, 0x1000].
// `withBases` writes DW_AT_str_offsets_base/DW_AT_addr_base (=12, the
// first entry past each contribution header) on the CU DIE; without it
// the tables must be headerless and the bases default to 0.
std::vector<uint8_t> makeIndexedInfo(bool withBases) {
    Buf b;
    const size_t lenAt = b.tell();
    b.u32(0);                                     // unit_length (patched)
    b.u16(5);                                     // version
    b.u8(1);                                      // DW_UT_compile
    b.u8(4);                                      // addr size
    b.u32(0);                                     // abbrev offset
    // CU DIE: name strx idx0 ("test.c"), low_pc addrx idx1 (0x1000).
    b.uleb(1);
    b.uleb(0);                                    // strx -> entry 0
    b.uleb(1);                                    // addrx -> entry 1
    // The abbrev always declares the base attributes; headerless tables
    // use base 0 (same as an absent attribute).
    b.u32(withBases ? 12 : 0);                   // str_offsets_base
    b.u32(withBases ? 12 : 0);                   // addr_base
    const size_t intDie = b.tell();
    // base_type int: name strx3 idx1 ("int"), size 4, signed.
    b.uleb(4);
    b.u24(1);                                     // strx3 index 1
    b.u8(4); b.u8(5);
    const size_t greetDie = b.tell();
    // subprogram greet(who:int)->int at [0x2000,0x2020).
    b.uleb(2);
    b.u16(2);                                     // strx2 -> entry 2 ("greet")
    b.uleb(0);                                    // low_pc addrx -> 0x2000
    b.u32(0x20);                                  // high_pc offset form
    const size_t retRef = b.tell();
    b.u32(0);                                     // type -> int (patch)
    b.u8(1); b.u8(7);                             // decl_file 1, decl_line 7
    // param who: strx1 idx3, type int, fbreg -28.
    b.uleb(3);
    b.u8(3);                                      // strx1 -> entry 3 ("who")
    const size_t whoTy = b.tell();
    b.u32(0);                                     // type (patch)
    b.uleb(2); b.u8(0x91); b.u8(0x64);            // loc: fbreg -28
    // var spilled: strx4 idx4, type int, fbreg -24.
    b.uleb(5);
    b.u32(4);                                     // strx4 -> entry 4
    const size_t spilledTy = b.tell();
    b.u32(0);                                     // type (patch)
    b.uleb(2); b.u8(0x91); b.u8(0x68);            // loc: fbreg -24
    b.u8(0);                                      // end subprogram children
    b.u8(0);                                      // end CU children
    b.patch32(lenAt, static_cast<uint32_t>(b.tell() - lenAt - 4));
    b.patch32(retRef, static_cast<uint32_t>(intDie));
    b.patch32(whoTy, static_cast<uint32_t>(intDie));
    b.patch32(spilledTy, static_cast<uint32_t>(intDie));
    (void)greetDie;
    return b.b;
}

void checkIndexedFunc(const dc::DwarfInfo& info) {
    CHECK(info.ok);
    CHECK(info.funcs.size() == 1);
    const auto it = info.funcs.find(0x2000);
    CHECK(it != info.funcs.end());
    if (it == info.funcs.end()) return;
    const dc::DwarfFunc& f = it->second;
    CHECK(f.hasRetType);
    CHECK(f.retType == "int32_t");
    CHECK(f.paramsComplete);
    CHECK(f.params.size() == 1);
    if (!f.params.empty()) {
        CHECK(f.params[0].name == "who");
        CHECK(f.params[0].type == "int32_t");
    }
    CHECK(f.locals.size() == 2);
    if (f.locals.size() == 2) {
        CHECK(f.locals[0].name == "who");
        CHECK(f.locals[0].isParam);
        CHECK(f.locals[0].fbreg == -28);
        CHECK(f.locals[1].name == "spilled");
        CHECK(f.locals[1].fbreg == -24);
    }
}

// DWARF5 indexed forms end-to-end: spec-style contribution headers with
// DW_AT_str_offsets_base/DW_AT_addr_base, and headerless tables with the
// bases defaulting to 0. Both must recover the same signature.
void testIndexedForms() {
    using namespace dc;
    const Strs ss;
    // Entries: index -> .debug_str offset.
    const std::vector<uint32_t> offs = {ss.testC, ss.integer, ss.greet,
                                        ss.who,   ss.spilled};
    const std::vector<uint32_t> addrs = {0x2000, 0x1000};
    for (bool withBases : {true, false}) {
        const auto abbrev = makeIndexedAbbrev();
        const auto info = makeIndexedInfo(withBases);
        const auto strOff = makeStrOffsets(withBases, offs);
        const auto addr = makeAddrTable(withBases, addrs);
        const DwarfInfo di = parseDwarfSections(info, abbrev, ss.b, {},
                                                {}, {}, addr, {}, strOff);
        checkIndexedFunc(di);
    }
    // Missing .debug_str_offsets: names degrade to empty but the CU still
    // parses (previously any strx form abandoned the whole unit).
    {
        const auto abbrev = makeIndexedAbbrev();
        const auto info = makeIndexedInfo(true);
        const auto addr = makeAddrTable(true, addrs);
        const DwarfInfo di = parseDwarfSections(info, abbrev, ss.b, {},
                                                {}, {}, addr, {});
        CHECK(di.ok);
        const auto it = di.funcs.find(0x2000);
        CHECK(it != di.funcs.end());
        if (it != di.funcs.end()) {
            CHECK(it->second.retType == "int32_t");
            CHECK(it->second.params.size() == 1);
            if (!it->second.params.empty())
                CHECK(it->second.params[0].name.empty());
            CHECK(it->second.locals.empty());
        }
    }
    // Out-of-range strx/addrx indices degrade gracefully (empty names,
    // address 0) without abandoning the CU.
    {
        const auto abbrev = makeIndexedAbbrev();
        const auto info = makeIndexedInfo(true);
        // Only entry 0 exists: every strx index >= 1 is out of range.
        const auto strOff = makeStrOffsets(true, {ss.testC});
        const auto addr = makeAddrTable(true, addrs);
        const DwarfInfo di = parseDwarfSections(info, abbrev, ss.b, {},
                                                {}, {}, addr, {}, strOff);
        CHECK(di.ok);
        const auto it = di.funcs.find(0x2000);
        CHECK(it != di.funcs.end());
        if (it != di.funcs.end()) {
            CHECK(it->second.retType == "int32_t");
            CHECK(it->second.params.size() == 1);
            if (!it->second.params.empty())
                CHECK(it->second.params[0].name.empty());
        }
    }
}

// ---- DWARF5 line-header string forms --------------------------------------
//
// .debug_line file entries may carry DW_FORM_line_strp (offsets into
// .debug_line_str) and DW_FORM_strx* (indices into the CU's
// .debug_str_offsets contribution -> .debug_str; there is no
// .debug_line_str_offsets section in DWARF).

// String pools for the line-string tests: `dbg` is .debug_str (CU name,
// base-type name, and the strx targets), `line` is .debug_line_str.
struct LineStrs {
    std::vector<uint8_t> dbg;
    std::vector<uint8_t> line;
    uint32_t cu = 0, intT = 0, dummy = 0, test = 0;
    uint32_t lineDummy = 0, lineTest = 0;
    LineStrs() {
        auto add = [](std::vector<uint8_t>& v, const char* s) {
            const uint32_t off = static_cast<uint32_t>(v.size());
            for (const char* p = s; *p; ++p) v.push_back(static_cast<uint8_t>(*p));
            v.push_back(0);
            return off;
        };
        cu = add(dbg, "cu.c");
        intT = add(dbg, "int");
        dummy = add(dbg, "dummy.c");
        test = add(dbg, "test.c");
        lineDummy = add(line, "dummy.c");
        lineTest = add(line, "test.c");
    }
};

// Abbrev table for the line tests: CU(1) name/strp + stmt_list/sec_offset +
// str_offsets_base/sec_offset; base_type(2); subprogram(3) with
// low_pc/high_pc/type/decl_file/decl_line.
std::vector<uint8_t> makeLineAbbrev() {
    Buf b;
    b.uleb(1); b.uleb(0x11); b.u8(1);                          // compile_unit
    pair(b, 0x03, 0x0e);                                      // name strp
    pair(b, 0x10, 0x17);                                      // stmt_list sec_offset
    pair(b, 0x72, 0x17);                                      // str_offsets_base
    pair(b, 0, 0);
    b.uleb(2); b.uleb(0x24); b.u8(0);                          // base_type
    pair(b, 0x03, 0x0e);                                      // name strp
    pair(b, 0x0b, 0x0b);                                      // byte_size data1
    pair(b, 0x3e, 0x0b);                                      // encoding data1
    pair(b, 0, 0);
    b.uleb(3); b.uleb(0x2e); b.u8(1);                          // subprogram
    pair(b, 0x11, 0x01);                                      // low_pc addr
    pair(b, 0x12, 0x06);                                      // high_pc data4
    pair(b, 0x49, 0x13);                                      // type ref4
    pair(b, 0x3a, 0x0b);                                      // decl_file data1
    pair(b, 0x3b, 0x0b);                                      // decl_line data1
    pair(b, 0, 0);
    b.uleb(0);
    return b.b;
}

// DWARF5 CU: greet-like subprogram at [0x2000,0x2020) returning int,
// declared at file 1 line 7. `strOffBase` is written to the CU DIE's
// DW_AT_str_offsets_base (12 for a contribution-header table, 0 for a
// headerless one).
std::vector<uint8_t> makeLineInfo(const LineStrs& ls, uint32_t strOffBase) {
    Buf b;
    const size_t lenAt = b.tell();
    b.u32(0);                                     // unit_length (patched)
    b.u16(5);                                     // version
    b.u8(1);                                      // DW_UT_compile
    b.u8(4);                                      // addr size
    b.u32(0);                                     // abbrev offset
    // CU DIE: name strp, stmt_list -> .debug_line+0, str_offsets_base.
    b.uleb(1);
    b.u32(ls.cu);
    b.u32(0);
    b.u32(strOffBase);
    const size_t intDie = b.tell();
    // base_type int.
    b.uleb(2);
    b.u32(ls.intT); b.u8(4); b.u8(5);
    // subprogram at 0x2000, declared test.c:7 (file index 1).
    b.uleb(3);
    b.u32(0x2000);                                // low_pc (addr, 4 bytes)
    b.u32(0x20);                                  // high_pc offset form
    const size_t retRef = b.tell();
    b.u32(0);                                     // type -> int (patch)
    b.u8(1); b.u8(7);                             // decl_file 1, decl_line 7
    b.u8(0);                                      // end subprogram children
    b.u8(0);                                      // end CU children
    b.patch32(lenAt, static_cast<uint32_t>(b.tell() - lenAt - 4));
    b.patch32(retRef, static_cast<uint32_t>(intDie));
    return b.b;
}

// DWARF5 .debug_line unit whose two file entries use caller-chosen content
// forms. `fileForms` are (content_type, form) uleb pairs;
// `emitFile(b, idx)` writes one file entry's field payloads in format
// order. File 0 is the primary file, file 1 resolves decl_file=1; the
// program emits the same rows as makeLine() v5.
template <typename Emit>
std::vector<uint8_t> makeLineV5Forms(
    const std::vector<std::pair<uint64_t, uint64_t>>& fileForms,
    Emit&& emitFile) {
    Buf b;
    const size_t lenAt = b.tell();
    b.u32(0);                                     // unit_length (patched)
    b.u16(5);                                     // version
    b.u8(4); b.u8(0);                             // addr size, seg size
    const size_t hdrLenAt = b.tell();
    b.u32(0);                                     // header_length (patched)
    const size_t headerStart = b.tell();
    b.u8(1);                                      // minimum_instruction_length
    b.u8(1);                                      // maximum_operations_per_instruction
    b.u8(1);                                      // default_is_stmt
    b.u8(0xfb);                                   // line_base (-5)
    b.u8(14);                                     // line_range
    b.u8(13);                                     // opcode_base
    for (int i = 0; i < 12; ++i) b.u8(0);          // standard_opcode_lengths
    b.u8(0);                                      // directory_entry_format_count
    b.uleb(0);                                    // directories_count
    b.u8(static_cast<uint8_t>(fileForms.size())); // file_name_entry_format_count
    for (const auto& f : fileForms) {
        b.uleb(f.first);
        b.uleb(f.second);
    }
    b.uleb(2);                                    // file_names_count
    emitFile(b, 0);
    emitFile(b, 1);
    const size_t progPos = b.tell();
    b.patch32(hdrLenAt, static_cast<uint32_t>(progPos - headerStart));
    // Program: rows 0x2000->5, 0x2008->9, 0x2010->12 of file 1.
    b.u8(0); b.uleb(5); b.u8(2);                  // ext set_address
    for (int i = 0; i < 4; ++i)
        b.u8(static_cast<uint8_t>(static_cast<uint64_t>(0x2000) >> (8 * i)));
    b.u8(4); b.uleb(1);                           // set_file 1
    b.u8(3); b.sleb(4);                           // advance_line +4 -> 5
    b.u8(1);                                      // copy
    b.u8(2); b.uleb(8);                           // advance_pc 8
    b.u8(3); b.sleb(4);                           // -> 9
    b.u8(1);
    b.u8(2); b.uleb(8);
    b.u8(3); b.sleb(3);                           // -> 12
    b.u8(1);
    b.u8(0); b.uleb(1); b.u8(1);                  // end_sequence
    b.patch32(lenAt, static_cast<uint32_t>(b.tell() - lenAt - 4));
    return b.b;
}

void checkLineFunc(const dc::DwarfInfo& di, const char* expectFile) {
    CHECK(di.ok);
    CHECK(di.funcs.size() == 1);
    const auto it = di.funcs.find(0x2000);
    CHECK(it != di.funcs.end());
    if (it == di.funcs.end()) return;
    const dc::DwarfFunc& f = it->second;
    CHECK(f.srcFile == expectFile);
    CHECK(f.srcLine == (expectFile[0] != '\0' ? 7 : 0));  // srcLine needs a file
    CHECK(f.retType == "int32_t");
    if (expectFile[0] != '\0') {
        CHECK(f.lines.size() == 4);
        if (!f.lines.empty()) CHECK(f.lines[0].file == expectFile);
    } else {
        CHECK(f.lines.empty());
    }
}

// DWARF5 line file entries via DW_FORM_line_strp into .debug_line_str.
void testLineStrp() {
    using namespace dc;
    const LineStrs ls;
    const auto abbrev = makeLineAbbrev();
    const auto info = makeLineInfo(ls, 0);
    const auto line = makeLineV5Forms(
        {{0x1, 0x1f}, {0x2, 0x0f}},  // (path, line_strp), (dir_idx, udata)
        [&](Buf& b, int idx) {
            b.u32(idx == 0 ? ls.lineDummy : ls.lineTest);
            b.uleb(0);
        });
    const DwarfInfo di = parseDwarfSections(info, abbrev, ls.dbg, ls.line,
                                            line, {}, {}, {}, {});
    checkLineFunc(di, "test.c");
}

// DWARF5 line file entries via every DW_FORM_strx* width: indices select
// .debug_str_offsets entries [dummy.c, test.c] -> .debug_str, resolved
// with the CU's DW_AT_str_offsets_base (=12 past the contribution header).
void testLineStrx() {
    using namespace dc;
    const LineStrs ls;
    const auto abbrev = makeLineAbbrev();
    const auto strOff = makeStrOffsets(true, {ls.dummy, ls.test});
    // strx(0x1a)=uleb, strx1(0x25)=u8, strx2(0x26)=u16, strx3(0x27)=u24,
    // strx4(0x28)=u32.
    struct StrxForm { uint64_t form; int width; };
    for (const StrxForm sf : {StrxForm{0x1a, 0}, StrxForm{0x25, 1},
                              StrxForm{0x26, 2}, StrxForm{0x27, 3},
                              StrxForm{0x28, 4}}) {
        const auto info = makeLineInfo(ls, 12);
        const auto line = makeLineV5Forms(
            {{0x1, sf.form}, {0x2, 0x0f}},
            [&](Buf& b, int idx) {
                switch (sf.width) {
                    case 0: b.uleb(idx); break;
                    case 1: b.u8(static_cast<uint8_t>(idx)); break;
                    case 2: b.u16(static_cast<uint16_t>(idx)); break;
                    case 3:
                        b.u8(static_cast<uint8_t>(idx));
                        b.u8(0); b.u8(0);
                        break;
                    default: b.u32(static_cast<uint32_t>(idx)); break;
                }
                b.uleb(0);  // directory_index
            });
        const DwarfInfo di = parseDwarfSections(info, abbrev, ls.dbg, {},
                                                line, {}, {}, {}, strOff);
        checkLineFunc(di, "test.c");
    }
    // Headerless table: base 0 selects the same entries without a header.
    {
        const auto info = makeLineInfo(ls, 0);
        const auto strOffBare = makeStrOffsets(false, {ls.dummy, ls.test});
        const auto line = makeLineV5Forms(
            {{0x1, 0x1a}, {0x2, 0x0f}},
            [&](Buf& b, int idx) { b.uleb(idx); b.uleb(0); });
        const DwarfInfo di = parseDwarfSections(info, abbrev, ls.dbg, {},
                                                line, {}, {}, {}, strOffBare);
        checkLineFunc(di, "test.c");
    }
}

// Missing or unusable string sections degrade to empty file names while
// the function signature still resolves — never a crash or misparse.
void testLineStrDegrade() {
    using namespace dc;
    const LineStrs ls;
    const auto abbrev = makeLineAbbrev();
    // line_strp forms but no .debug_line_str section.
    {
        const auto info = makeLineInfo(ls, 0);
        const auto line = makeLineV5Forms(
            {{0x1, 0x1f}, {0x2, 0x0f}},
            [&](Buf& b, int idx) {
                b.u32(idx == 0 ? ls.lineDummy : ls.lineTest);
                b.uleb(0);
            });
        const DwarfInfo di = parseDwarfSections(info, abbrev, ls.dbg, {},
                                                line, {}, {}, {}, {});
        checkLineFunc(di, "");
    }
    // strx forms but no .debug_str_offsets section.
    {
        const auto info = makeLineInfo(ls, 12);
        const auto line = makeLineV5Forms(
            {{0x1, 0x1a}, {0x2, 0x0f}},
            [&](Buf& b, int idx) { b.uleb(idx); b.uleb(0); });
        const DwarfInfo di = parseDwarfSections(info, abbrev, ls.dbg, {},
                                                line, {}, {}, {}, {});
        checkLineFunc(di, "");
    }
    // Out-of-range strx index for file 1: file 0 resolves, file 1 (the
    // decl_file target) degrades to empty.
    {
        const auto info = makeLineInfo(ls, 12);
        // Only one entry exists; index 1 is out of range.
        const auto strOff = makeStrOffsets(true, {ls.dummy});
        const auto line = makeLineV5Forms(
            {{0x1, 0x1a}, {0x2, 0x0f}},
            [&](Buf& b, int idx) { b.uleb(idx); b.uleb(0); });
        const DwarfInfo di = parseDwarfSections(info, abbrev, ls.dbg, {},
                                                line, {}, {}, {}, strOff);
        checkLineFunc(di, "");
    }
}

// ---- DWARF5 loclistx / rnglistx ------------------------------------------
//
// .debug_loclists/.debug_rnglists contributions carry a 12-byte dwarf32
// header (unit_length, version=5, address_size, segment_selector_size,
// offset_entry_count) followed by that many offsetSize-byte offsets. Each
// offset is relative to the first offset entry — the position
// DW_AT_*lists_base points at — and yields the target list's section
// offset. DW_FORM_loclistx/DW_FORM_rnglistx operands are ULEB indices into
// that table; DW_FORM_sec_offset operands are section-absolute offsets.

// Bare .debug_addr table (no contribution header): index 0 -> 0x1000,
// 1 -> 0x2010, 2 -> 0x2018. LLE/RLE startx* operands index it directly.
std::vector<uint8_t> makeAddrBare() {
    Buf b;
    b.u32(0x1000); b.u32(0x2010); b.u32(0x2018);
    return b.b;
}

// .debug_loclists: one contribution — header, a one-entry offset table
// (first entry at offset 12, stored offset 4 -> list at 16), then a single
// location list exercising every DW_LLE kind. All entries overlap the
// test function's [0x2000,0x2020) range; each yields a distinct fbreg
// slot for `spilled`.
std::vector<uint8_t> makeLoclists() {
    Buf b;
    const size_t lenAt = b.tell();
    b.u32(0);                                     // unit_length (patched)
    b.u16(5);                                     // version
    b.u8(4);                                      // address_size
    b.u8(0);                                      // segment_selector_size
    b.u32(1);                                     // offset_entry_count
    b.u32(4);                                     // offset[0] -> list at 16
    // The list itself (offset 16).
    b.u8(0x06); b.u32(0x1000);                    // base_address 0x1000
    // offset_pair [0x2000,0x2004) -> fbreg -16
    b.u8(0x04); b.uleb(0x1000); b.uleb(0x1004);
    b.uleb(2); b.u8(0x91); b.u8(0x70);
    b.u8(0x01); b.uleb(0);                        // base_addressx -> addr[0]
    // offset_pair [0x2000,0x2004) again -> fbreg -20
    b.u8(0x04); b.uleb(0x1000); b.uleb(0x1004);
    b.uleb(2); b.u8(0x91); b.u8(0x6c);
    // startx_endx addr[1],addr[2] = [0x2010,0x2018) -> fbreg -24
    b.u8(0x02); b.uleb(1); b.uleb(2);
    b.uleb(2); b.u8(0x91); b.u8(0x68);
    // startx_length addr[1], len 8 = [0x2010,0x2018) -> fbreg -28
    b.u8(0x03); b.uleb(1); b.uleb(8);
    b.uleb(2); b.u8(0x91); b.u8(0x64);
    // start_end [0x2000,0x2004) -> fbreg -32
    b.u8(0x07); b.u32(0x2000); b.u32(0x2004);
    b.uleb(2); b.u8(0x91); b.u8(0x60);
    // start_length 0x2008 len 4 = [0x2008,0x200c) -> fbreg -36
    b.u8(0x08); b.u32(0x2008); b.uleb(4);
    b.uleb(2); b.u8(0x91); b.u8(0x5c);
    // default_location (whole scope) -> fbreg -40
    b.u8(0x05); b.uleb(2); b.u8(0x91); b.u8(0x58);
    b.u8(0x00);                                   // end_of_list
    b.patch32(lenAt, static_cast<uint32_t>(b.tell() - lenAt - 4));
    return b.b;
}

// Abbrev table for the loclistx tests: like makeAbbrev but the variable's
// DW_AT_location uses DW_FORM_loclistx (0x22), and the CU optionally
// carries DW_AT_loclists_base (0x8c, sec_offset).
std::vector<uint8_t> makeLoclistxAbbrev(bool withBase) {
    Buf b;
    b.uleb(1); b.uleb(0x11); b.u8(1);                          // compile_unit
    pair(b, 0x03, 0x0e);                                      // name strp
    pair(b, 0x10, 0x17);                                      // stmt_list
    pair(b, 0x11, 0x01);                                      // low_pc addr
    if (withBase) pair(b, 0x8c, 0x17);                        // loclists_base
    pair(b, 0, 0);
    b.uleb(2); b.uleb(0x2e); b.u8(1);                          // subprogram
    pair(b, 0x11, 0x01);                                      // low_pc addr
    pair(b, 0x12, 0x06);                                      // high_pc data4
    pair(b, 0x49, 0x13);                                      // type ref4
    pair(b, 0x3a, 0x0b);                                      // decl_file data1
    pair(b, 0x3b, 0x0b);                                      // decl_line data1
    pair(b, 0, 0);
    b.uleb(3); b.uleb(0x05); b.u8(0);                          // formal_parameter
    pair(b, 0x03, 0x0e);                                      // name strp
    pair(b, 0x49, 0x13);                                      // type ref4
    pair(b, 0x02, 0x18);                                      // location exprloc
    pair(b, 0, 0);
    b.uleb(4); b.uleb(0x24); b.u8(0);                          // base_type
    pair(b, 0x03, 0x0e);                                      // name strp
    pair(b, 0x0b, 0x0b);                                      // byte_size data1
    pair(b, 0x3e, 0x0b);                                      // encoding data1
    pair(b, 0, 0);
    b.uleb(5); b.uleb(0x34); b.u8(0);                          // variable
    pair(b, 0x03, 0x0e);                                      // name strp
    pair(b, 0x49, 0x13);                                      // type ref4
    pair(b, 0x02, 0x22);                                      // location loclistx
    pair(b, 0, 0);
    b.uleb(0);
    return b.b;
}

// DWARF5 CU for the loclistx tests: greet(who:int)->int at [0x2000,0x2020)
// plus variable `spilled` whose DW_AT_location is a loclistx index.
// `withBase` writes DW_AT_loclists_base=12 (the first offset entry).
std::vector<uint8_t> makeLoclistxInfo(bool withBase, uint64_t index,
                                      const Strs& ss) {
    Buf b;
    const size_t lenAt = b.tell();
    b.u32(0);                                     // unit_length (patched)
    b.u16(5);                                     // version
    b.u8(1);                                      // DW_UT_compile
    b.u8(4);                                      // addr size
    b.u32(0);                                     // abbrev offset
    // CU DIE: name, stmt_list, low_pc 0x1000 (offset_pair base), loclists_base.
    b.uleb(1);
    b.u32(ss.testC);
    b.u32(0);
    b.u32(0x1000);
    if (withBase) b.u32(12);
    const size_t intDie = b.tell();
    b.uleb(4); b.u32(ss.integer); b.u8(4); b.u8(5);   // int
    b.uleb(2);                                     // subprogram, children
    b.u32(0x2000);                                 // low_pc
    b.u32(0x20);                                   // high_pc offset form
    const size_t retRef = b.tell();
    b.u32(0);                                      // type -> int (patch)
    b.u8(1); b.u8(7);                              // decl_file 1, decl_line 7
    b.uleb(3); b.u32(ss.who);                      // param who
    const size_t whoTy = b.tell();
    b.u32(0);                                      // param type (patch)
    b.uleb(2); b.u8(0x91); b.u8(0x64);             // loc: fbreg -28
    b.uleb(5); b.u32(ss.spilled);                  // var spilled
    const size_t spilledTy = b.tell();
    b.u32(0);                                      // var type (patch)
    b.uleb(index);                                 // loc: loclistx index
    b.u8(0);                                       // end subprogram children
    b.u8(0);                                       // end CU children
    b.patch32(lenAt, static_cast<uint32_t>(b.tell() - lenAt - 4));
    b.patch32(retRef, static_cast<uint32_t>(intDie));
    b.patch32(whoTy, static_cast<uint32_t>(intDie));
    b.patch32(spilledTy, static_cast<uint32_t>(intDie));
    return b.b;
}

// Expected `spilled` fbreg slots produced by makeLoclists' seven location
// entries (two offset_pairs, startx_endx, startx_length, start_end,
// start_length, default_location).
constexpr int64_t kSpilledFbregs[] = {-16, -20, -24, -28, -32, -36, -40};

void checkLoclistxFunc(const dc::DwarfInfo& di, int expectedSpilled) {
    CHECK(di.ok);
    CHECK(di.funcs.size() == 1);
    const auto it = di.funcs.find(0x2000);
    CHECK(it != di.funcs.end());
    if (it == di.funcs.end()) return;
    const dc::DwarfFunc& f = it->second;
    CHECK(f.retType == "int32_t");
    CHECK(f.params.size() == 1);
    if (!f.params.empty()) CHECK(f.params[0].name == "who");
    CHECK(static_cast<int>(f.locals.size()) == 1 + expectedSpilled);
    int whoCount = 0, spilledCount = 0;
    for (const dc::DwarfLocal& l : f.locals) {
        if (l.name == "who" && l.fbreg == -28 && l.isParam) ++whoCount;
        if (l.name == "spilled") ++spilledCount;
    }
    CHECK(whoCount == 1);
    CHECK(spilledCount == expectedSpilled);
    if (expectedSpilled == 7) {
        for (int64_t fb : kSpilledFbregs) {
            int n = 0;
            for (const dc::DwarfLocal& l : f.locals)
                if (l.name == "spilled" && l.fbreg == fb) ++n;
            CHECK(n == 1);
        }
    }
}

// DW_FORM_loclistx end-to-end: index 0 selects the single-entry offset
// table; all eight DW_LLE kinds decode into fbreg slots. Also covers the
// missing-DW_AT_loclists_base fallback and degradation paths.
void testLoclistx() {
    using namespace dc;
    const Strs ss;
    const auto loclists = makeLoclists();
    const auto addr = makeAddrBare();

    // With DW_AT_loclists_base=12.
    {
        const auto abbrev = makeLoclistxAbbrev(true);
        const auto info = makeLoclistxInfo(true, 0, ss);
        const DwarfInfo di = parseDwarfSections(info, abbrev, ss.b, {},
                                                {}, loclists, addr, {});
        checkLoclistxFunc(di, 7);
    }
    // Without DW_AT_loclists_base: the lone leading contribution's offset
    // table (right after its 12-byte header) is used instead.
    {
        const auto abbrev = makeLoclistxAbbrev(false);
        const auto info = makeLoclistxInfo(false, 0, ss);
        const DwarfInfo di = parseDwarfSections(info, abbrev, ss.b, {},
                                                {}, loclists, addr, {});
        checkLoclistxFunc(di, 7);
    }
    // Out-of-range loclistx index: the offset table has one entry.
    {
        const auto abbrev = makeLoclistxAbbrev(true);
        const auto info = makeLoclistxInfo(true, 5, ss);
        const DwarfInfo di = parseDwarfSections(info, abbrev, ss.b, {},
                                                {}, loclists, addr, {});
        checkLoclistxFunc(di, 0);
    }
    // Missing .debug_loclists section: same degradation.
    {
        const auto abbrev = makeLoclistxAbbrev(true);
        const auto info = makeLoclistxInfo(true, 0, ss);
        const DwarfInfo di = parseDwarfSections(info, abbrev, ss.b, {},
                                                {}, {}, addr, {});
        checkLoclistxFunc(di, 0);
    }
}

// Abbrev table for the rnglistx tests: CU(1) name strp + optional
// rnglists_base; subprogram(2) with DW_AT_ranges in the caller's form and
// a type ref (no low_pc — the range supplies the bounds); base_type(4).
std::vector<uint8_t> makeRangesAbbrev(bool withBase, uint64_t rangesForm) {
    Buf b;
    b.uleb(1); b.uleb(0x11); b.u8(1);                          // compile_unit
    pair(b, 0x03, 0x0e);                                      // name strp
    if (withBase) pair(b, 0x74, 0x17);                        // rnglists_base
    pair(b, 0, 0);
    b.uleb(2); b.uleb(0x2e); b.u8(0);                          // subprogram
    pair(b, 0x55, rangesForm);                                // ranges
    pair(b, 0x49, 0x13);                                      // type ref4
    pair(b, 0, 0);
    b.uleb(4); b.uleb(0x24); b.u8(0);                          // base_type
    pair(b, 0x03, 0x0e);                                      // name strp
    pair(b, 0x0b, 0x0b);                                      // byte_size data1
    pair(b, 0x3e, 0x0b);                                      // encoding data1
    pair(b, 0, 0);
    b.uleb(0);
    return b.b;
}

// DWARF5 CU whose only subprogram has no DW_AT_low_pc: its DW_AT_ranges
// (`rangesForm`: 0x23 rnglistx index or 0x17 sec_offset) must recover the
// function's [lowPc, highPc) from .debug_rnglists.
std::vector<uint8_t> makeRangesInfo(const Strs& ss, bool withBase,
                                    uint64_t rangesForm, uint64_t rangesVal) {
    Buf b;
    const size_t lenAt = b.tell();
    b.u32(0);                                     // unit_length (patched)
    b.u16(5);                                     // version
    b.u8(1);                                      // DW_UT_compile
    b.u8(4);                                      // addr size
    b.u32(0);                                     // abbrev offset
    // CU DIE: name strp, optional rnglists_base (=12).
    b.uleb(1);
    b.u32(ss.testC);
    if (withBase) b.u32(12);
    const size_t intDie = b.tell();
    b.uleb(4); b.u32(ss.integer); b.u8(4); b.u8(5);   // int
    b.uleb(2);                                     // subprogram (no children)
    if (rangesForm == 0x23) b.uleb(rangesVal);     // rnglistx index
    else b.u32(static_cast<uint32_t>(rangesVal));  // sec_offset
    const size_t retRef = b.tell();
    b.u32(0);                                      // type -> int (patch)
    b.u8(0);                                       // end CU children
    b.patch32(lenAt, static_cast<uint32_t>(b.tell() - lenAt - 4));
    b.patch32(retRef, static_cast<uint32_t>(intDie));
    return b.b;
}

// .debug_rnglists: one contribution, two-entry offset table at 12..19,
// then two single-range lists — list0 [0x2000,0x2010) at offset 20,
// list1 [0x2010,0x2020) at offset 30 (offsets relative to base 12).
std::vector<uint8_t> makeRnglists() {
    Buf b;
    const size_t lenAt = b.tell();
    b.u32(0);                                     // unit_length (patched)
    b.u16(5);                                     // version
    b.u8(4);                                      // address_size
    b.u8(0);                                      // segment_selector_size
    b.u32(2);                                     // offset_entry_count
    b.u32(8);                                     // entry0 -> 12+8 = 20
    b.u32(18);                                    // entry1 -> 12+18 = 30
    // list0: DW_RLE_start_end [0x2000,0x2010) + end_of_list.
    b.u8(0x06); b.u32(0x2000); b.u32(0x2010); b.u8(0x00);
    // list1: DW_RLE_start_end [0x2010,0x2020) + end_of_list.
    b.u8(0x06); b.u32(0x2010); b.u32(0x2020); b.u8(0x00);
    b.patch32(lenAt, static_cast<uint32_t>(b.tell() - lenAt - 4));
    return b.b;
}

// Same contribution but one list carrying two disjoint ranges — the
// function's extent can't be represented as a single window.
std::vector<uint8_t> makeRnglistsMulti() {
    Buf b;
    const size_t lenAt = b.tell();
    b.u32(0); b.u16(5); b.u8(4); b.u8(0);
    b.u32(1);                                     // offset_entry_count
    b.u32(4);                                     // entry0 -> list at 16
    // list: two start_end entries then end_of_list.
    b.u8(0x06); b.u32(0x2000); b.u32(0x2010);
    b.u8(0x06); b.u32(0x2018); b.u32(0x2020);
    b.u8(0x00);
    b.patch32(lenAt, static_cast<uint32_t>(b.tell() - lenAt - 4));
    return b.b;
}

void checkRangeFunc(const dc::DwarfInfo& di, uint32_t lo, uint32_t hi) {
    CHECK(di.ok);
    CHECK(di.funcs.size() == 1);
    const auto it = di.funcs.find(lo);
    CHECK(it != di.funcs.end());
    if (it == di.funcs.end()) return;
    CHECK(it->second.hasHighPc);
    CHECK(it->second.highPc == hi);
    CHECK(it->second.retType == "int32_t");
    CHECK(it->second.params.empty());
}

// DW_FORM_rnglistx / DW_FORM_sec_offset for DW_AT_ranges: the indexed
// form selects an entry in the CU's .debug_rnglists offset table, the
// sec_offset form is section-absolute. Missing bases/sections and
// disjoint ranges degrade to "function skipped", never fatal.
void testRnglistx() {
    using namespace dc;
    const Strs ss;
    const auto rnglists = makeRnglists();

    // rnglistx index 0 -> [0x2000,0x2010); index 1 -> [0x2010,0x2020).
    for (uint64_t idx : {0ull, 1ull}) {
        const uint32_t lo = idx == 0 ? 0x2000 : 0x2010;
        const uint32_t hi = idx == 0 ? 0x2010 : 0x2020;
        const auto abbrev = makeRangesAbbrev(true, 0x23);
        const auto info = makeRangesInfo(ss, true, 0x23, idx);
        const DwarfInfo di = parseDwarfSections(info, abbrev, ss.b, {},
                                                {}, {}, {}, {}, {},
                                                rnglists);
        checkRangeFunc(di, lo, hi);
    }
    // sec_offset (section-absolute) -> list1 at offset 30.
    {
        const auto abbrev = makeRangesAbbrev(true, 0x17);
        const auto info = makeRangesInfo(ss, true, 0x17, 30);
        const DwarfInfo di = parseDwarfSections(info, abbrev, ss.b, {},
                                                {}, {}, {}, {}, {},
                                                rnglists);
        checkRangeFunc(di, 0x2010, 0x2020);
    }
    // No DW_AT_rnglists_base: fallback to the leading contribution header.
    {
        const auto abbrev = makeRangesAbbrev(false, 0x23);
        const auto info = makeRangesInfo(ss, false, 0x23, 0);
        const DwarfInfo di = parseDwarfSections(info, abbrev, ss.b, {},
                                                {}, {}, {}, {}, {},
                                                rnglists);
        checkRangeFunc(di, 0x2000, 0x2010);
    }
    // Out-of-range rnglistx index (table has two entries).
    {
        const auto abbrev = makeRangesAbbrev(true, 0x23);
        const auto info = makeRangesInfo(ss, true, 0x23, 7);
        const DwarfInfo di = parseDwarfSections(info, abbrev, ss.b, {},
                                                {}, {}, {}, {}, {},
                                                rnglists);
        CHECK(di.ok);
        CHECK(di.funcs.empty());
    }
    // Missing .debug_rnglists section.
    {
        const auto abbrev = makeRangesAbbrev(true, 0x23);
        const auto info = makeRangesInfo(ss, true, 0x23, 0);
        const DwarfInfo di = parseDwarfSections(info, abbrev, ss.b, {},
                                                {}, {}, {}, {}, {});
        CHECK(di.ok);
        CHECK(di.funcs.empty());
    }
    // Two disjoint ranges can't be represented as one function window.
    {
        const auto abbrev = makeRangesAbbrev(true, 0x23);
        const auto info = makeRangesInfo(ss, true, 0x23, 0);
        const auto multi = makeRnglistsMulti();
        const DwarfInfo di = parseDwarfSections(info, abbrev, ss.b, {},
                                                {}, {}, {}, {}, {}, multi);
        CHECK(di.ok);
        CHECK(di.funcs.empty());
    }
}

// DWARF bitfield members: DW_TAG_member DIEs carrying DW_AT_bit_size plus
// DW_AT_data_bit_offset (DWARF5) or DW_AT_bit_offset + DW_AT_data_member_
// location (DWARF4). The parser must surface absolute LSB-first bit
// offsets on DwarfMember::bitOffset/bitSize.

struct BitfieldStrs {
    std::vector<uint8_t> b;
    uint32_t testC = 0, intT = 0, uintT = 0, ucharT = 0;
    uint32_t bf = 0, use = 0, p = 0, a = 0, bb = 0, c = 0, d = 0;
    BitfieldStrs() {
        auto add = [&](const char* s) {
            const uint32_t off = static_cast<uint32_t>(b.size());
            for (const char* q = s; *q; ++q) b.push_back(static_cast<uint8_t>(*q));
            b.push_back(0);
            return off;
        };
        testC = add("test.c"); intT = add("int"); uintT = add("unsigned int");
        ucharT = add("unsigned char");
        bf = add("bf"); use = add("use"); p = add("p");
        a = add("a"); bb = add("b"); c = add("c"); d = add("d");
    }
};

// .debug_abbrev for the bitfield CU. `v5` selects DW_AT_data_bit_offset
// (0x6b, no member location) over the DWARF4 bit_offset/data_member_
// location pair. Codes: 1 CU, 2 subprogram, 3 param, 4 base_type,
// 5 pointer_type, 6 structure_type, 7 plain member, 8 bitfield member.
std::vector<uint8_t> makeBitfieldAbbrev(bool v5) {
    Buf b;
    b.uleb(1); b.uleb(0x11); b.u8(1);                    // compile_unit
    pair(b, 0x03, 0x0e); pair(b, 0x11, 0x01);            // name, low_pc
    pair(b, 0, 0);
    b.uleb(2); b.uleb(0x2e); b.u8(1);                    // subprogram
    pair(b, 0x11, 0x01); pair(b, 0x12, 0x06);            // low_pc, high_pc
    pair(b, 0x49, 0x13);                                 // type ref4
    pair(b, 0, 0);
    b.uleb(3); b.uleb(0x05); b.u8(0);                    // formal_parameter
    pair(b, 0x03, 0x0e); pair(b, 0x49, 0x13);            // name, type
    pair(b, 0x02, 0x18);                                 // location exprloc
    pair(b, 0, 0);
    b.uleb(4); b.uleb(0x24); b.u8(0);                    // base_type
    pair(b, 0x03, 0x0e); pair(b, 0x0b, 0x0b);            // name, byte_size
    pair(b, 0x3e, 0x0b);                                 // encoding
    pair(b, 0, 0);
    b.uleb(5); b.uleb(0x0f); b.u8(0);                    // pointer_type
    pair(b, 0x49, 0x13);
    pair(b, 0, 0);
    b.uleb(6); b.uleb(0x13); b.u8(1);                    // structure_type
    pair(b, 0x03, 0x0e); pair(b, 0x0b, 0x0b);            // name, byte_size
    pair(b, 0, 0);
    b.uleb(7); b.uleb(0x0d); b.u8(0);                    // member (plain)
    pair(b, 0x03, 0x0e);                                 // name
    pair(b, 0x38, 0x0b);                                 // data_member_location
    pair(b, 0x49, 0x13);                                 // type
    pair(b, 0, 0);
    b.uleb(8); b.uleb(0x0d); b.u8(0);                    // member (bitfield)
    pair(b, 0x03, 0x0e);                                 // name
    pair(b, 0x49, 0x13);                                 // type
    pair(b, 0x0d, 0x0f);                                 // bit_size udata
    if (v5) {
        pair(b, 0x6b, 0x0f);                             // data_bit_offset
    } else {
        pair(b, 0x38, 0x0b);                             // data_member_location
        pair(b, 0x0c, 0x0f);                             // bit_offset udata
    }
    pair(b, 0, 0);
    b.uleb(0);
    return b.b;
}

// One CU: `struct bf` { unsigned a:1 @bit0, b:3 @bits1-3, unsigned char
// c:5 @bits8-12, int d @byte4 } and `use(struct bf *p)` at 0x2000.
// `version` 4 emits DWARF4 bitfield attributes, 5 emits DWARF5 ones.
std::vector<uint8_t> makeBitfieldInfo(uint16_t version,
                                      const BitfieldStrs& ss) {
    Buf b;
    const size_t lenAt = b.tell();
    b.u32(0);
    b.u16(version);
    if (version >= 5) {
        b.u8(1); b.u8(4); b.u32(0);
    } else {
        b.u32(0); b.u8(4);
    }
    b.uleb(1); b.u32(ss.testC); b.u32(0x1000);
    const size_t uintDie = b.tell();
    b.uleb(4); b.u32(ss.uintT); b.u8(4); b.u8(7);   // unsigned int
    const size_t ucharDie = b.tell();
    b.uleb(4); b.u32(ss.ucharT); b.u8(1); b.u8(8);  // unsigned char
    const size_t bfDie = b.tell();
    b.uleb(6); b.u32(ss.bf); b.u8(8);               // struct bf, size 8
    // a: unsigned int :1 at bit 0
    b.uleb(8); b.u32(ss.a);
    const size_t aTy = b.tell(); b.u32(0);
    b.u8(1);                                        // bit_size 1
    if (version >= 5) {
        b.u8(0);                                    // data_bit_offset 0
    } else {
        b.u8(0);                                    // data_member_location 0
        b.u8(31);                                   // bit_offset (MSB-first)
    }
    // b: unsigned int :3 at bits 1-3
    b.uleb(8); b.u32(ss.bb);
    const size_t bTy = b.tell(); b.u32(0);
    b.u8(3);                                        // bit_size 3
    if (version >= 5) {
        b.u8(1);                                    // data_bit_offset 1
    } else {
        b.u8(0);                                    // data_member_location 0
        b.u8(28);                                   // 32-1-3 = 28
    }
    // c: unsigned char :5 at bits 8-12
    b.uleb(8); b.u32(ss.c);
    const size_t cTy = b.tell(); b.u32(0);
    b.u8(5);                                        // bit_size 5
    if (version >= 5) {
        b.u8(8);                                    // data_bit_offset 8
    } else {
        b.u8(1);                                    // data_member_location 1
        b.u8(3);                                    // 8-3-5 -> bit 8
    }
    // d: plain int member at byte offset 4
    b.uleb(7); b.u32(ss.d); b.u8(4);
    const size_t dTy = b.tell(); b.u32(0);
    b.u8(0);                                        // end bf children
    const size_t bfPtrDie = b.tell();
    b.uleb(5);
    const size_t bfPtrRef = b.tell(); b.u32(0);     // bf* (patch)
    // use(struct bf *p) -> int at [0x2000,0x2020)
    b.uleb(2); b.u32(0x2000); b.u32(0x20);       // low_pc, high_pc
    const size_t retTy = b.tell(); b.u32(0);        // -> unsigned int
    b.uleb(3); b.u32(ss.p);                        // param p
    const size_t pTy = b.tell(); b.u32(0);          // -> bf*
    b.uleb(2); b.u8(0x91); b.u8(0x64);              // loc: fbreg -28
    b.u8(0);                                        // end use children
    b.u8(0);                                        // end CU children
    b.patch32(lenAt, static_cast<uint32_t>(b.tell() - lenAt - 4));
    b.patch32(aTy, static_cast<uint32_t>(uintDie));
    b.patch32(bTy, static_cast<uint32_t>(uintDie));
    b.patch32(cTy, static_cast<uint32_t>(ucharDie));
    b.patch32(dTy, static_cast<uint32_t>(uintDie)); // reuse uint for d? use int
    b.patch32(bfPtrRef, static_cast<uint32_t>(bfDie));
    b.patch32(retTy, static_cast<uint32_t>(uintDie));
    b.patch32(pTy, static_cast<uint32_t>(bfPtrDie));
    return b.b;
}

void checkBitfieldResult(const dc::DwarfInfo& info) {
    CHECK(info.ok);
    const auto it = info.funcs.find(0x2000);
    CHECK(it != info.funcs.end());
    if (it == info.funcs.end()) return;
    const dc::DwarfFunc& f = it->second;
    CHECK(f.params.size() == 1);
    if (f.params.empty()) return;
    const dc::DwarfParam& p = f.params[0];
    CHECK(p.name == "p");
    CHECK(p.structName == "bf");
    CHECK(p.structMembers.size() == 4);
    if (p.structMembers.size() != 4) return;
    const auto& a = p.structMembers[0];
    CHECK(a.name == "a");
    CHECK(a.bitOffset == 0);
    CHECK(a.bitSize == 1);
    const auto& bb = p.structMembers[1];
    CHECK(bb.name == "b");
    CHECK(bb.bitOffset == 1);
    CHECK(bb.bitSize == 3);
    const auto& c = p.structMembers[2];
    CHECK(c.name == "c");
    CHECK(c.bitOffset == 8);
    CHECK(c.bitSize == 5);
    const auto& d = p.structMembers[3];
    CHECK(d.name == "d");
    CHECK(d.bitOffset == -1);
    CHECK(d.bitSize == 0);
    CHECK(d.offset == 4);
    CHECK(d.width == 4);
}

void testBitfields() {
    using namespace dc;
    const BitfieldStrs ss;
    for (uint16_t ver : {4, 5}) {
        const auto abbrev = makeBitfieldAbbrev(ver >= 5);
        const auto info = makeBitfieldInfo(ver, ss);
        const DwarfInfo di = parseDwarfSections(info, abbrev, ss.b, {});
        checkBitfieldResult(di);
    }
}

// ---- Phase 3 WS4: inline instances, member specs, class DIEs, split ----
//
// String pool shared by the new tests.
struct UpStrs {
    std::vector<uint8_t> b;
    uint32_t testC = 0, integer = 0, helper = 0, x = 0;
    uint32_t s = 0, base = 0, meth = 0, v = 0;
    uint32_t skel = 0, dwo = 0;
    UpStrs() {
        auto add = [&](const char* str) {
            const uint32_t off = static_cast<uint32_t>(b.size());
            for (const char* p = str; *p; ++p)
                b.push_back(static_cast<uint8_t>(*p));
            b.push_back(0);
            return off;
        };
        testC = add("test.c"); integer = add("int");
        helper = add("helper"); x = add("x");
        s = add("S"); base = add("Base"); meth = add("meth"); v = add("v");
        skel = add("skel.c"); dwo = add("skel.dwo");
    }
};

// Abbrev table for the inline-instance CU (DWARF4):
//   1 compile_unit(children)  2 subprogram(children)
//   3 formal_parameter        4 base_type
//   5 subprogram abstract decl(children, no low_pc)
//   6 inlined_subroutine      7 subprogram concrete copy
std::vector<uint8_t> makeInlineAbbrev() {
    Buf b;
    b.uleb(1); b.uleb(0x11); b.u8(1);                    // compile_unit
    pair(b, 0x03, 0x0e); pair(b, 0x10, 0x17);            // name, stmt_list
    pair(b, 0x11, 0x01);                                 // low_pc
    pair(b, 0, 0);
    b.uleb(2); b.uleb(0x2e); b.u8(1);                    // subprogram
    pair(b, 0x11, 0x01); pair(b, 0x12, 0x06);            // low/high_pc
    pair(b, 0x49, 0x13);                                 // type ref4
    pair(b, 0x3a, 0x0b); pair(b, 0x3b, 0x0b);            // decl file/line
    pair(b, 0, 0);
    b.uleb(3); b.uleb(0x05); b.u8(0);                    // formal_parameter
    pair(b, 0x03, 0x0e); pair(b, 0x49, 0x13);            // name, type
    pair(b, 0x02, 0x18);                                 // location exprloc
    pair(b, 0, 0);
    b.uleb(4); b.uleb(0x24); b.u8(0);                    // base_type
    pair(b, 0x03, 0x0e); pair(b, 0x0b, 0x0b);            // name, byte_size
    pair(b, 0x3e, 0x0b);                                 // encoding
    pair(b, 0, 0);
    b.uleb(5); b.uleb(0x2e); b.u8(1);                    // abstract subprogram
    pair(b, 0x03, 0x0e); pair(b, 0x49, 0x13);            // name, type
    pair(b, 0x3a, 0x0b); pair(b, 0x3b, 0x0b);            // decl file/line
    pair(b, 0, 0);
    b.uleb(6); b.uleb(0x1d); b.u8(0);                    // inlined_subroutine
    pair(b, 0x11, 0x01); pair(b, 0x12, 0x06);            // low/high_pc
    pair(b, 0x31, 0x13);                                 // abstract_origin ref4
    pair(b, 0x58, 0x0b); pair(b, 0x59, 0x0b);            // call_file/line
    pair(b, 0, 0);
    b.uleb(7); b.uleb(0x2e); b.u8(0);                    // concrete copy
    pair(b, 0x11, 0x01); pair(b, 0x12, 0x06);            // low/high_pc
    pair(b, 0x31, 0x13);                                 // abstract_origin ref4
    pair(b, 0, 0);
    b.uleb(0);
    return b.b;
}

// DWARF4 CU: abstract `helper(int x)->int` declared at test.c:12, caller
// `main`-like subprogram at [0x2000,0x2040) containing an inlined instance
// of helper at [0x2010,0x2020) called from test.c:33, a span-less inline
// DIE (dropped), an inline DIE with a dangling abstract_origin (kept,
// nameless), and a concrete out-of-line copy of helper at [0x3000,0x3020).
std::vector<uint8_t> makeInlineInfo(const UpStrs& ss) {
    Buf b;
    const size_t lenAt = b.tell();
    b.u32(0); b.u16(4); b.u32(0); b.u8(4);               // v4 header
    b.uleb(1); b.u32(ss.testC); b.u32(0); b.u32(0x1000);
    const size_t intDie = b.tell();
    b.uleb(4); b.u32(ss.integer); b.u8(4); b.u8(5);      // int
    // helper: abstract subprogram, children.
    const size_t helperDie = b.tell();
    b.uleb(5); b.u32(ss.helper);
    const size_t hTy = b.tell(); b.u32(0);               // type -> int
    b.u8(1); b.u8(12);                                    // decl 1:12
    b.uleb(3); b.u32(ss.x);                              // param x
    const size_t xTy = b.tell(); b.u32(0);               // -> int
    b.uleb(2); b.u8(0x91); b.u8(0x64);                   // loc fbreg -28
    b.u8(0);                                             // end helper children
    // caller subprogram at 0x2000.
    b.uleb(2); b.u32(0x2000); b.u32(0x40);
    const size_t mTy = b.tell(); b.u32(0);               // -> int
    b.u8(1); b.u8(7);                                    // decl 1:7
    // inlined instance of helper at [0x2010,0x2020).
    b.uleb(6); b.u32(0x2010); b.u32(0x10);
    const size_t ao1 = b.tell(); b.u32(0);               // -> helper
    b.u8(1); b.u8(33);                                   // call_file 1:33
    // span-less inline DIE: low_pc=0, high_pc=0 -> dropped.
    b.uleb(6); b.u32(0); b.u32(0);
    const size_t ao2 = b.tell(); b.u32(0);               // -> helper
    b.u8(1); b.u8(34);
    // inline DIE with dangling abstract_origin -> kept, nameless.
    b.uleb(6); b.u32(0x2050); b.u32(0x10);
    const size_t ao3 = b.tell(); b.u32(0x9999);          // bogus ref
    b.u8(1); b.u8(35);
    b.u8(0);                                             // end caller children
    // concrete out-of-line copy of helper at [0x3000,0x3020).
    b.uleb(7); b.u32(0x3000); b.u32(0x20);
    const size_t ao4 = b.tell(); b.u32(0);               // -> helper
    b.u8(0);                                             // end CU children
    b.patch32(lenAt, static_cast<uint32_t>(b.tell() - lenAt - 4));
    b.patch32(hTy, static_cast<uint32_t>(intDie));
    b.patch32(xTy, static_cast<uint32_t>(intDie));
    b.patch32(mTy, static_cast<uint32_t>(intDie));
    b.patch32(ao1, static_cast<uint32_t>(helperDie));
    b.patch32(ao2, static_cast<uint32_t>(helperDie));
    b.patch32(ao4, static_cast<uint32_t>(helperDie));
    (void)ao3;
    return b.b;
}

void testInlineSites() {
    using namespace dc;
    const UpStrs ss;
    const auto abbrev = makeInlineAbbrev();
    const auto info = makeInlineInfo(ss);
    // .debug_line v4 with "test.c" at file index 1 (makeLine emits it).
    const auto line = makeLine(4, 4);
    const DwarfInfo di = parseDwarfSections(info, abbrev, ss.b, {},
                                            line, {}, {}, {});
    CHECK(di.ok);
    // Two functions: caller at 0x2000 and the concrete copy at 0x3000
    // (signature inherited from the abstract origin, per skill §2).
    CHECK(di.funcs.size() == 2);
    const auto caller = di.funcs.find(0x2000);
    CHECK(caller != di.funcs.end());
    const auto copy = di.funcs.find(0x3000);
    CHECK(copy != di.funcs.end());
    if (copy != di.funcs.end()) {
        CHECK(copy->second.hasRetType);
        CHECK(copy->second.retType == "int32_t");
        CHECK(copy->second.paramsComplete);
        CHECK(copy->second.params.size() == 1);
        if (!copy->second.params.empty()) {
            CHECK(copy->second.params[0].name == "x");
            CHECK(copy->second.params[0].type == "int32_t");
        }
    }
    // Two usable inline sites (span-less DIE dropped): the real instance
    // plus the dangling-origin one.
    CHECK(di.inlineSites.size() == 2);
    if (di.inlineSites.size() == 2) {
        const DwarfInlineSite& s0 = di.inlineSites[0];
        CHECK(s0.streamId == 0);   // single-stream parse
        CHECK(s0.lowPc == 0x2010);
        CHECK(s0.hasHighPc);
        CHECK(s0.highPc == 0x2020);
        CHECK(s0.name == "helper");
        CHECK(s0.hasRetType);
        CHECK(s0.retType == "int32_t");
        CHECK(s0.returnsVoid == false);
        CHECK(s0.paramsComplete);
        CHECK(s0.params.size() == 1);
        if (!s0.params.empty()) {
            CHECK(s0.params[0].name == "x");
            CHECK(s0.params[0].type == "int32_t");
        }
        CHECK(s0.callFile == "test.c");
        CHECK(s0.callLine == 33);
        CHECK(s0.declFile == "test.c");
        CHECK(s0.declLine == 12);
        CHECK(s0.callerLowPc == 0x2000);
        CHECK(s0.contains(0x2010));
        CHECK(s0.contains(0x201f));
        CHECK(!s0.contains(0x2020));
        CHECK(!s0.contains(0x200f));
        const auto ents = s0.entries();
        CHECK(ents.size() == 1 && ents[0] == 0x2010);
        const DwarfInlineSite& s1 = di.inlineSites[1];
        CHECK(s1.lowPc == 0x2050);
        CHECK(s1.name.empty());       // dangling abstract_origin
        CHECK(s1.retType.empty());
        CHECK(s1.callLine == 35);
        CHECK(s1.callerLowPc == 0x2000);
    }
}

// Abbrev table for the class/member-spec CU:
//   1 compile_unit(children)  3 formal_parameter  4 base_type
//   5 class_type(children)    6 structure_type(children)
//   7 inheritance             8 subprogram decl(children)
//   9 subprogram def(specification ref4)
std::vector<uint8_t> makeClassAbbrev() {
    Buf b;
    b.uleb(1); b.uleb(0x11); b.u8(1);                    // compile_unit
    pair(b, 0x03, 0x0e); pair(b, 0x10, 0x17);            // name, stmt_list
    pair(b, 0x11, 0x01);                                 // low_pc
    pair(b, 0, 0);
    b.uleb(3); b.uleb(0x05); b.u8(0);                    // formal_parameter
    pair(b, 0x03, 0x0e); pair(b, 0x49, 0x13);            // name, type
    pair(b, 0x02, 0x18);                                 // location exprloc
    pair(b, 0, 0);
    b.uleb(4); b.uleb(0x24); b.u8(0);                    // base_type
    pair(b, 0x03, 0x0e); pair(b, 0x0b, 0x0b);            // name, byte_size
    pair(b, 0x3e, 0x0b);                                 // encoding
    pair(b, 0, 0);
    b.uleb(5); b.uleb(0x02); b.u8(1);                    // class_type
    pair(b, 0x03, 0x0e); pair(b, 0x0b, 0x0b);            // name, byte_size
    pair(b, 0, 0);
    b.uleb(6); b.uleb(0x13); b.u8(1);                    // structure_type
    pair(b, 0x03, 0x0e); pair(b, 0x0b, 0x0b);            // name, byte_size
    pair(b, 0, 0);
    b.uleb(7); b.uleb(0x1c); b.u8(0);                    // inheritance
    pair(b, 0x49, 0x13); pair(b, 0x38, 0x0b);            // type, member loc
    pair(b, 0, 0);
    b.uleb(8); b.uleb(0x2e); b.u8(1);                    // member decl
    pair(b, 0x03, 0x0e); pair(b, 0x49, 0x13);            // name, type
    pair(b, 0x3a, 0x0b); pair(b, 0x3b, 0x0b);            // decl file/line
    pair(b, 0, 0);
    b.uleb(9); b.uleb(0x2e); b.u8(0);                    // out-of-line def
    pair(b, 0x11, 0x01); pair(b, 0x12, 0x06);            // low/high_pc
    pair(b, 0x47, 0x13);                                 // specification ref4
    pair(b, 0, 0);
    b.uleb(0);
    return b.b;
}

// CU: struct Base; class S : Base { int meth(int v) decl }; out-of-line
// definition of S::meth at [0x4000,0x4020) via DW_AT_specification.
std::vector<uint8_t> makeClassInfo(const UpStrs& ss) {
    Buf b;
    const size_t lenAt = b.tell();
    b.u32(0); b.u16(4); b.u32(0); b.u8(4);               // v4 header
    b.uleb(1); b.u32(ss.testC); b.u32(0); b.u32(0x1000);
    const size_t intDie = b.tell();
    b.uleb(4); b.u32(ss.integer); b.u8(4); b.u8(5);      // int
    const size_t baseDie = b.tell();
    b.uleb(6); b.u32(ss.base); b.u8(4);                  // struct Base
    b.u8(0);                                             // end Base children
    b.uleb(5); b.u32(ss.s); b.u8(8);                     // class S, size 8
    // inheritance: S : Base at offset 0.
    b.uleb(7);
    const size_t inhTy = b.tell(); b.u32(0);
    b.u8(0);
    // meth declaration inside S.
    const size_t methDie = b.tell();
    b.uleb(8); b.u32(ss.meth);
    const size_t mTy = b.tell(); b.u32(0);               // -> int
    b.u8(1); b.u8(20);                                    // decl 1:20
    // param v.
    b.uleb(3); b.u32(ss.v);
    const size_t vTy = b.tell(); b.u32(0);               // -> int
    b.uleb(2); b.u8(0x91); b.u8(0x64);                   // loc fbreg -28
    b.u8(0);                                             // end meth children
    b.u8(0);                                             // end S children
    // out-of-line definition S::meth at [0x4000,0x4020).
    b.uleb(9); b.u32(0x4000); b.u32(0x20);
    const size_t specRef = b.tell(); b.u32(0);           // -> meth decl
    b.u8(0);                                             // end CU children
    b.patch32(lenAt, static_cast<uint32_t>(b.tell() - lenAt - 4));
    b.patch32(inhTy, static_cast<uint32_t>(baseDie));
    b.patch32(mTy, static_cast<uint32_t>(intDie));
    b.patch32(vTy, static_cast<uint32_t>(intDie));
    b.patch32(specRef, static_cast<uint32_t>(methDie));
    return b.b;
}

void testClassAndSpec() {
    using namespace dc;
    const UpStrs ss;
    const auto abbrev = makeClassAbbrev();
    const auto info = makeClassInfo(ss);
    const auto line = makeLine(4, 4);  // file index 1 -> "test.c"
    const DwarfInfo di = parseDwarfSections(info, abbrev, ss.b, {},
                                            line, {}, {}, {});
    CHECK(di.ok);
    // The out-of-line member definition is recovered through
    // DW_AT_specification (previously skipped outright).
    CHECK(di.funcs.size() == 1);
    const auto it = di.funcs.find(0x4000);
    CHECK(it != di.funcs.end());
    if (it != di.funcs.end()) {
        CHECK(it->second.hasRetType);
        CHECK(it->second.retType == "int32_t");
        CHECK(it->second.paramsComplete);
        CHECK(it->second.params.size() == 1);
        if (!it->second.params.empty()) {
            CHECK(it->second.params[0].name == "v");
            CHECK(it->second.params[0].type == "int32_t");
        }
        CHECK(it->second.srcFile == "test.c");
        CHECK(it->second.srcLine == 20);
    }
    // Class metadata: both aggregates recorded; S knows its base and its
    // member function.
    CHECK(di.classes.size() == 2);
    const DwarfClassInfo* sInfo = nullptr;
    const DwarfClassInfo* baseInfo = nullptr;
    for (const auto& c : di.classes) {
        if (c.name == "S") sInfo = &c;
        if (c.name == "Base") baseInfo = &c;
    }
    CHECK(sInfo != nullptr);
    CHECK(baseInfo != nullptr);
    if (sInfo) {
        CHECK(sInfo->tag == 0x02);           // DW_TAG_class_type
        CHECK(sInfo->byteSize == 8);
        CHECK(sInfo->baseClasses.size() == 1);
        if (!sInfo->baseClasses.empty())
            CHECK(sInfo->baseClasses[0] == "Base");
        CHECK(sInfo->baseOffsets.size() == 1);
        if (!sInfo->baseOffsets.empty())
            CHECK(sInfo->baseOffsets[0] == 0);  // inheritance loc data1=0
        CHECK(sInfo->memberFunctions.size() == 1);
        if (!sInfo->memberFunctions.empty())
            CHECK(sInfo->memberFunctions[0] == "meth");
        CHECK(sInfo->members.empty());  // S declares no data members
        CHECK(sInfo->vtableMember.empty());
    }
    if (baseInfo) {
        CHECK(baseInfo->tag == 0x13);        // DW_TAG_structure_type
        CHECK(baseInfo->byteSize == 4);
        CHECK(baseInfo->baseClasses.empty());
        CHECK(baseInfo->memberFunctions.empty());
    }
}

// Abbrev table for the origin-chain CU (DWARF4):
//   1 compile_unit(children)   name strp, stmt_list sec_offset, low_pc addr
//   2 sub_min_org(children)    low_pc, high_pc data4, abstract_origin ref4
//   3 sub_full_org(children)   low_pc, high_pc, type ref4, name strp,
//                              decl_file, decl_line, abstract_origin ref4
//   4 sub_abs(children)        name, type ref4, decl_file, decl_line
//   5 sub_mid                  abstract_origin ref4 (no children)
//   6 param_full               name, type ref4, location exprloc
//   7 param_stub               abstract_origin ref4, location exprloc
//   8 base_type                name, byte_size, encoding
std::vector<uint8_t> makeOriginAbbrev() {
    Buf b;
    b.uleb(1); b.uleb(0x11); b.u8(1);                    // compile_unit
    pair(b, 0x03, 0x0e); pair(b, 0x10, 0x17);            // name, stmt_list
    pair(b, 0x11, 0x01);                                 // low_pc
    pair(b, 0, 0);
    b.uleb(2); b.uleb(0x2e); b.u8(1);                    // minimal concrete
    pair(b, 0x11, 0x01); pair(b, 0x12, 0x06);            // low/high_pc
    pair(b, 0x31, 0x13);                                 // abstract_origin
    pair(b, 0, 0);
    b.uleb(3); b.uleb(0x2e); b.u8(1);                    // full concrete
    pair(b, 0x11, 0x01); pair(b, 0x12, 0x06);            // low/high_pc
    pair(b, 0x49, 0x13);                                 // type ref4
    pair(b, 0x03, 0x0e);                                 // name strp
    pair(b, 0x3a, 0x0b); pair(b, 0x3b, 0x0b);            // decl file/line
    pair(b, 0x31, 0x13);                                 // abstract_origin
    pair(b, 0, 0);
    b.uleb(4); b.uleb(0x2e); b.u8(1);                    // abstract decl
    pair(b, 0x03, 0x0e); pair(b, 0x49, 0x13);            // name, type
    pair(b, 0x3a, 0x0b); pair(b, 0x3b, 0x0b);            // decl file/line
    pair(b, 0, 0);
    b.uleb(5); b.uleb(0x2e); b.u8(0);                    // mid link
    pair(b, 0x31, 0x13);                                 // abstract_origin
    pair(b, 0, 0);
    b.uleb(6); b.uleb(0x05); b.u8(0);                    // formal_parameter
    pair(b, 0x03, 0x0e); pair(b, 0x49, 0x13);            // name, type
    pair(b, 0x02, 0x18);                                 // location exprloc
    pair(b, 0, 0);
    b.uleb(7); b.uleb(0x05); b.u8(0);                    // param stub
    pair(b, 0x31, 0x13);                                 // abstract_origin
    pair(b, 0x02, 0x18);                                 // location exprloc
    pair(b, 0, 0);
    b.uleb(8); b.uleb(0x24); b.u8(0);                    // base_type
    pair(b, 0x03, 0x0e); pair(b, 0x0b, 0x0b);            // name, byte_size
    pair(b, 0x3e, 0x0b);                                 // encoding
    pair(b, 0, 0);
    b.uleb(0);
    return b.b;
}

struct OriginStrs {
    std::vector<uint8_t> b;
    uint32_t testC = 0, integer = 0, chr = 0;
    uint32_t deep = 0, p = 0, cw = 0, q = 0;
    OriginStrs() {
        auto add = [&](const char* str) {
            const uint32_t off = static_cast<uint32_t>(b.size());
            for (const char* p = str; *p; ++p)
                b.push_back(static_cast<uint8_t>(*p));
            b.push_back(0);
            return off;
        };
        testC = add("test.c"); integer = add("int"); chr = add("chr");
        deep = add("deep"); p = add("p"); cw = add("cw"); q = add("q");
    }
};

// DWARF4 CU exercising origin-chain resolution:
//   - `deep`: abstract decl (name/type/param `p` only here) <- mid link
//     <- concrete copy at [0x3000,0x3020) whose only param child is an
//     abstract_origin stub. Depth-2 chain must recover name, return type,
//     and the parameter.
//   - `cw`: abstract decl returning int <- concrete copy at [0x4000,0x4020)
//     declaring its OWN DW_AT_type (chr -> int8_t) and decl line 60.
//     Concrete declarations must win over the origin's.
//   - cycA <-> cycB at [0x5000)/[0x6000): mutual abstract_origin cycle —
//     must terminate and degrade to void/no-params.
// `absDie`/`midDie`/`cwAbsDie` receive the CU-relative DIE offsets so the
// test can aim .debug_names hits at the declaration DIEs.
std::vector<uint8_t> makeOriginInfo(const OriginStrs& ss, uint32_t& absDie,
                                    uint32_t& midDie, uint32_t& cwAbsDie) {
    Buf b;
    const size_t lenAt = b.tell();
    b.u32(0); b.u16(4); b.u32(0); b.u8(4);               // v4 header
    b.uleb(1); b.u32(ss.testC); b.u32(0); b.u32(0x1000);
    const size_t intDie = b.tell();
    b.uleb(8); b.u32(ss.integer); b.u8(4); b.u8(5);      // int
    const size_t chrDie = b.tell();
    b.uleb(8); b.u32(ss.chr); b.u8(1); b.u8(5);          // chr -> int8_t
    // deep: abstract decl with name/type/decl + param p.
    absDie = static_cast<uint32_t>(b.tell());
    b.uleb(4); b.u32(ss.deep);
    const size_t absTy = b.tell(); b.u32(0);             // -> int
    b.u8(1); b.u8(40);                                    // decl 1:40
    const size_t pDie = b.tell();
    b.uleb(6); b.u32(ss.p);
    const size_t pTy = b.tell(); b.u32(0);               // -> int
    b.uleb(2); b.u8(0x91); b.u8(0x64);                   // loc fbreg -28
    b.u8(0);                                             // end deep children
    // mid: bare abstract_origin link to deep.
    midDie = static_cast<uint32_t>(b.tell());
    b.uleb(5);
    const size_t midRef = b.tell(); b.u32(0);            // -> deep
    // concrete copy of deep at [0x3000,0x3020): minimal attrs + a param
    // stub whose abstract_origin reaches deep's formal_parameter.
    b.uleb(2); b.u32(0x3000); b.u32(0x20);
    const size_t concRef = b.tell(); b.u32(0);           // -> mid
    const size_t stubDie = b.tell();
    b.uleb(7);
    const size_t stubRef = b.tell(); b.u32(0);           // -> p
    b.uleb(2); b.u8(0x91); b.u8(0x68);                   // loc fbreg -24
    b.u8(0);                                             // end concrete children
    // cw: abstract decl returning int at decl 1:50, param q.
    cwAbsDie = static_cast<uint32_t>(b.tell());
    b.uleb(4); b.u32(ss.cw);
    const size_t cwAbsTy = b.tell(); b.u32(0);           // -> int
    b.u8(1); b.u8(50);
    const size_t qDie = b.tell();
    b.uleb(6); b.u32(ss.q);
    const size_t qTy = b.tell(); b.u32(0);               // -> int
    b.uleb(2); b.u8(0x91); b.u8(0x64);
    b.u8(0);                                             // end cw-abs children
    // concrete cw at [0x4000,0x4020): own type (chr), name, decl 1:60.
    b.uleb(3); b.u32(0x4000); b.u32(0x20);
    const size_t cwConcTy = b.tell(); b.u32(0);          // -> chr
    b.u32(ss.cw);
    b.u8(1); b.u8(60);
    const size_t cwRef = b.tell(); b.u32(0);             // -> cw-abs
    b.u8(0);                                             // end cw children
    // cycA <-> cycB: mutual abstract_origin cycle, both concrete.
    const size_t cycADie = b.tell();
    b.uleb(2); b.u32(0x5000); b.u32(0x10);
    const size_t cycARef = b.tell(); b.u32(0);           // -> cycB
    b.u8(0);
    const size_t cycBDie = b.tell();
    b.uleb(2); b.u32(0x6000); b.u32(0x10);
    const size_t cycBRef = b.tell(); b.u32(0);           // -> cycA
    b.u8(0);
    b.u8(0);                                             // end CU children
    b.patch32(lenAt, static_cast<uint32_t>(b.tell() - lenAt - 4));
    b.patch32(absTy, static_cast<uint32_t>(intDie));
    b.patch32(pTy, static_cast<uint32_t>(intDie));
    b.patch32(qTy, static_cast<uint32_t>(intDie));
    b.patch32(cwAbsTy, static_cast<uint32_t>(intDie));
    b.patch32(cwConcTy, static_cast<uint32_t>(chrDie));
    b.patch32(midRef, static_cast<uint32_t>(absDie));
    b.patch32(concRef, static_cast<uint32_t>(midDie));
    b.patch32(stubRef, static_cast<uint32_t>(pDie));
    b.patch32(cwRef, static_cast<uint32_t>(cwAbsDie));
    b.patch32(cycARef, static_cast<uint32_t>(cycBDie));
    b.patch32(cycBRef, static_cast<uint32_t>(cycADie));
    (void)stubDie;
    return b.b;
}

void testOriginChains() {
    using namespace dc;
    const OriginStrs ss;
    uint32_t absDie = 0, midDie = 0, cwAbsDie = 0;
    const auto abbrev = makeOriginAbbrev();
    const auto info = makeOriginInfo(ss, absDie, midDie, cwAbsDie);
    const auto line = makeLine(4, 4);  // file index 1 -> "test.c"
    const DwarfInfo di = parseDwarfSections(info, abbrev, ss.b, {},
                                            line, {}, {}, {});
    CHECK(di.ok);
    // Four concrete functions: deep copy, cw copy, and the cycle pair.
    CHECK(di.funcs.size() == 4);
    // Depth-2 chain (concrete -> mid -> abstract): signature recovered
    // entirely from the abstract end; the param stub resolves through
    // its own abstract_origin to deep's formal_parameter.
    const auto deepIt = di.funcs.find(0x3000);
    CHECK(deepIt != di.funcs.end());
    if (deepIt != di.funcs.end()) {
        const DwarfFunc& f = deepIt->second;
        CHECK(f.hasRetType);
        CHECK(f.retType == "int32_t");
        CHECK(!f.returnsVoid);
        CHECK(f.paramsComplete);
        CHECK(f.params.size() == 1);
        if (!f.params.empty()) {
            CHECK(f.params[0].name == "p");
            CHECK(f.params[0].type == "int32_t");
        }
        CHECK(f.srcFile == "test.c");
        CHECK(f.srcLine == 40);
    }
    // Concrete-declared fields win: own DW_AT_type (chr -> int8_t) and
    // decl line 60 override the abstract decl's int / line 50; params
    // still come from the abstract decl (concrete has none).
    const auto cwIt = di.funcs.find(0x4000);
    CHECK(cwIt != di.funcs.end());
    if (cwIt != di.funcs.end()) {
        const DwarfFunc& f = cwIt->second;
        CHECK(f.hasRetType);
        CHECK(f.retType == "int8_t");
        CHECK(f.paramsComplete);
        CHECK(f.params.size() == 1);
        if (!f.params.empty()) {
            CHECK(f.params[0].name == "q");
            CHECK(f.params[0].type == "int32_t");
        }
        CHECK(f.srcFile == "test.c");
        CHECK(f.srcLine == 60);
    }
    // Mutual abstract_origin cycle terminates; no signature anywhere in
    // the chain degrades honestly (void, no params).
    const auto cycAIt = di.funcs.find(0x5000);
    const auto cycBIt = di.funcs.find(0x6000);
    CHECK(cycAIt != di.funcs.end());
    CHECK(cycBIt != di.funcs.end());
    if (cycAIt != di.funcs.end()) {
        CHECK(cycAIt->second.returnsVoid);
        CHECK(!cycAIt->second.hasRetType);
        CHECK(cycAIt->second.paramsComplete);
        CHECK(cycAIt->second.params.empty());
    }

}

// Skeleton-unit abbrev: compile_unit DIE carrying name + DW_AT_dwo_name
// (0x76, strp), no children.
std::vector<uint8_t> makeSkeletonAbbrev() {
    Buf b;
    b.uleb(1); b.uleb(0x11); b.u8(0);                    // compile_unit
    pair(b, 0x03, 0x0e);                                 // name strp
    pair(b, 0x76, 0x0e);                                 // dwo_name strp
    pair(b, 0, 0);
    b.uleb(0);
    return b.b;
}

// DWARF5 skeleton CU (unit_type DW_UT_skeleton = 4).
std::vector<uint8_t> makeSkeletonInfo(const UpStrs& ss) {
    Buf b;
    const size_t lenAt = b.tell();
    b.u32(0); b.u16(5); b.u8(4); b.u8(4); b.u32(0);
    b.uleb(1); b.u32(ss.skel); b.u32(ss.dwo);
    b.patch32(lenAt, static_cast<uint32_t>(b.tell() - lenAt - 4));
    return b.b;
}

void testSplitDwarf() {
    using namespace dc;
    const UpStrs ss;
    // Skeleton unit: dwo name recorded, no functions recovered.
    {
        const auto abbrev = makeSkeletonAbbrev();
        const auto info = makeSkeletonInfo(ss);
        const DwarfInfo di = parseDwarfSections(info, abbrev, ss.b, {});
        CHECK(di.dwoNames.size() == 1);
        if (!di.dwoNames.empty()) CHECK(di.dwoNames[0] == "skel.dwo");
        CHECK(di.funcs.empty());
        CHECK(di.inlineSites.empty());
    }
    // Split-compile unit (DW_UT_split_compile = 5, the .dwo side) parses
    // like a compile unit: reuse the v4-shaped CU under a v5 header.
    {
        const Strs ls;
        const auto abbrev = makeAbbrev(0x17);
        auto info = makeInfo(5, 4, 0x17, ls, 0);
        info[6] = 5;  // unit_type: DW_UT_compile -> DW_UT_split_compile
        const auto line = makeLine(5, 4);
        const auto loc = makeLoc(4);
        const DwarfInfo di = parseDwarfSections(info, abbrev, ls.b, {},
                                                line, {}, {}, loc);
        // The v5 CU reads locations through .debug_loclists (absent here),
        // so `spilled` has no slot — check the signature-level fields.
        CHECK(di.ok);
        CHECK(di.funcs.size() == 1);
        const auto it = di.funcs.find(0x2000);
        CHECK(it != di.funcs.end());
        if (it != di.funcs.end()) {
            CHECK(it->second.hasRetType);
            CHECK(it->second.retType == "int32_t");
            CHECK(it->second.paramsComplete);
            CHECK(it->second.params.size() == 1);
            if (!it->second.params.empty()) {
                CHECK(it->second.params[0].name == "who");
                CHECK(it->second.params[0].type == "int32_t");
            }
            CHECK(it->second.srcFile == "test.c");
            CHECK(it->second.srcLine == 7);
        }
    }
    // A compile-unit-shaped body under DW_UT_type is not a type unit:
    // the extended header consumes DIE bytes and the type-unit tag
    // check (DW_TAG_type_unit) rejects whatever survives — the unit
    // is skipped without disturbing ok/funcs.
    {
        const Strs ls;
        const auto abbrev = makeAbbrev(0x17);
        auto info = makeInfo(5, 4, 0x17, ls, 0);
        info[6] = 2;
        const DwarfInfo di = parseDwarfSections(info, abbrev, ls.b, {},
                                                {}, {}, {}, {});
        CHECK(!di.ok);
        CHECK(di.funcs.empty());
        CHECK(di.typeUnits.empty());
    }
}

// .debug_line flat API: lineForAddr returns the last row at or before an
// address; linesForRange returns the [lo,hi) slice matching
// DwarfFunc::lines.
void testLineApi() {
    using namespace dc;
    const Strs ss;
    const auto abbrev = makeAbbrev(0x17);
    const auto info = makeInfo(4, 4, 0x17, ss, 0);
    const auto line = makeLine(4, 4);
    const DwarfInfo di = parseDwarfSections(info, abbrev, ss.b, {},
                                            line, {}, {}, {});
    CHECK(di.ok);
    // Rows: 0x2000->5, 0x2008->9, 0x2010->12, 0x2010->12 (end_sequence).
    CHECK(di.lineRows.size() == 4);
    const DwarfLineRow* r = di.lineForAddr(0x2004);
    CHECK(r != nullptr);
    if (r) {
        CHECK(r->addr == 0x2000);
        CHECK(r->file == "test.c");
        CHECK(r->line == 5);
    }
    r = di.lineForAddr(0x2015);
    CHECK(r != nullptr);
    if (r) CHECK(r->line == 12);
    CHECK(di.lineForAddr(0x1fff) == nullptr);
    CHECK(di.linesForRange(0x2000, 0x2010).size() == 2);
    CHECK(di.linesForRange(0x2000, 0x2020).size() == 4);
    CHECK(di.linesForRange(0x2008, 0x2009).size() == 1);
    CHECK(di.linesForRange(0x3000, 0x4000).empty());
    // Consistency with the per-function slice.
    const auto it = di.funcs.find(0x2000);
    CHECK(it != di.funcs.end());
    if (it != di.funcs.end()) {
        CHECK(it->second.lines.size() == di.linesForRange(0x2000, 0x2020).size());
    }
}

// ---- Phase 3: DwarfInfo::types (aggregate DIEs -> TypeFactory) ----------
//
// String pool for the type-lattice CU.
struct TyStrs {
    std::vector<uint8_t> b;
    uint32_t cuC = 0, integer = 0, uinteger = 0, floating = 0;
    uint32_t inner = 0, node = 0, u = 0, outer = 0, poly = 0;
    uint32_t a = 0, bb = 0, next = 0, v = 0, i = 0, f = 0;
    uint32_t x = 0, np = 0, y = 0, colorM = 0, arrM = 0, z = 0;
    uint32_t vptr = 0, colorT = 0, red = 0;
    TyStrs() {
        auto add = [&](const char* str) {
            const uint32_t off = static_cast<uint32_t>(b.size());
            for (const char* p = str; *p; ++p)
                b.push_back(static_cast<uint8_t>(*p));
            b.push_back(0);
            return off;
        };
        cuC = add("cu.c"); integer = add("int");
        uinteger = add("unsigned int"); floating = add("float");
        inner = add("Inner"); node = add("Node"); u = add("U");
        outer = add("Outer"); poly = add("Poly");
        a = add("a"); bb = add("b"); next = add("next"); v = add("v");
        i = add("i"); f = add("f");
        x = add("x"); np = add("np"); y = add("y");
        colorM = add("color"); arrM = add("arr"); z = add("z");
        vptr = add("_vptr$Poly"); colorT = add("Color"); red = add("RED");
    }
};

// Abbrev table for the type-lattice CU (DWARF4):
//   1 compile_unit(children)   2 base_type
//   3 pointer_type(type)       4 array_type(children,type)
//   5 subrange_type(count)     6 structure_type(children,name,size)
//   7 union_type(children,name,size)
//   8 class_type(children,name,size)
//   9 member(name,type,loc)    10 member_bf(name,type,bit_size,bit_off)
//  11 inheritance(type,loc)   12 enumeration_type(children,name,size)
//  13 enumerator(name,const_value)
std::vector<uint8_t> makeTypeAbbrev() {
    Buf b;
    b.uleb(1); b.uleb(0x11); b.u8(1);                    // compile_unit
    pair(b, 0x03, 0x0e);                                 // name strp
    pair(b, 0, 0);
    b.uleb(2); b.uleb(0x24); b.u8(0);                    // base_type
    pair(b, 0x03, 0x0e); pair(b, 0x0b, 0x0b);            // name, byte_size
    pair(b, 0x3e, 0x0b);                                 // encoding
    pair(b, 0, 0);
    b.uleb(3); b.uleb(0x0f); b.u8(0);                    // pointer_type
    pair(b, 0x49, 0x13);                                 // type ref4
    pair(b, 0, 0);
    b.uleb(4); b.uleb(0x01); b.u8(1);                    // array_type
    pair(b, 0x49, 0x13);                                 // type ref4
    pair(b, 0, 0);
    b.uleb(5); b.uleb(0x21); b.u8(0);                    // subrange_type
    pair(b, 0x37, 0x0b);                                 // count data1
    pair(b, 0, 0);
    b.uleb(6); b.uleb(0x13); b.u8(1);                    // structure_type
    pair(b, 0x03, 0x0e); pair(b, 0x0b, 0x0b);            // name, byte_size
    pair(b, 0, 0);
    b.uleb(7); b.uleb(0x17); b.u8(1);                    // union_type
    pair(b, 0x03, 0x0e); pair(b, 0x0b, 0x0b);
    pair(b, 0, 0);
    b.uleb(8); b.uleb(0x02); b.u8(1);                    // class_type
    pair(b, 0x03, 0x0e); pair(b, 0x0b, 0x0b);
    pair(b, 0, 0);
    b.uleb(9); b.uleb(0x0d); b.u8(0);                    // member
    pair(b, 0x03, 0x0e); pair(b, 0x49, 0x13);
    pair(b, 0x38, 0x0b);                                 // data_member_location
    pair(b, 0, 0);
    b.uleb(10); b.uleb(0x0d); b.u8(0);                   // bitfield member
    pair(b, 0x03, 0x0e); pair(b, 0x49, 0x13);
    pair(b, 0x0d, 0x0b);                                 // bit_size data1
    pair(b, 0x6b, 0x0b);                                 // data_bit_offset
    pair(b, 0, 0);
    b.uleb(11); b.uleb(0x1c); b.u8(0);                   // inheritance
    pair(b, 0x49, 0x13); pair(b, 0x38, 0x0b);
    pair(b, 0, 0);
    b.uleb(12); b.uleb(0x04); b.u8(1);                   // enumeration_type
    pair(b, 0x03, 0x0e); pair(b, 0x0b, 0x0b);
    pair(b, 0, 0);
    b.uleb(13); b.uleb(0x28); b.u8(0);                   // enumerator
    pair(b, 0x03, 0x0e); pair(b, 0x1c, 0x0b);            // name, const_value
    pair(b, 0, 0);
    b.uleb(0);
    return b.b;
}

// CU layout (RV32, ptr size 4):
//   struct Inner { int a@0; int b@4 }                    size 8
//   struct Node  { Node *next@0; int v@4 }               size 8 (recursive)
//   union  U     { int i@0; float f@0 }                  size 4
//   class  Outer : Inner { int x@8; Node *np@12;
//                          unsigned y:3 @bit128; Color color@20;
//                          int arr[4]@24 }               size 40
//   class  Poly  { _vptr$Poly@0; int z@4 }               size 12 (pad tail)
std::vector<uint8_t> makeTypeInfo(const TyStrs& ss) {
    Buf b;
    const size_t lenAt = b.tell();
    b.u32(0); b.u16(4); b.u32(0); b.u8(4);               // v4 header
    b.uleb(1); b.u32(ss.cuC);                            // CU DIE
    const size_t intDie = b.tell();
    b.uleb(2); b.u32(ss.integer); b.u8(4); b.u8(5);      // int
    const size_t uintDie = b.tell();
    b.uleb(2); b.u32(ss.uinteger); b.u8(4); b.u8(7);     // unsigned int
    const size_t floatDie = b.tell();
    b.uleb(2); b.u32(ss.floating); b.u8(4); b.u8(4);     // float
    const size_t pInnerDie = b.tell();                  // Inner*
    b.uleb(3);
    const size_t pInnerRef = b.tell(); b.u32(0);
    const size_t pNodeDie = b.tell();                   // Node*
    b.uleb(3);
    const size_t pNodeRef = b.tell(); b.u32(0);
    const size_t arrDie = b.tell();                     // int[4]
    b.uleb(4);
    const size_t arrTy = b.tell(); b.u32(0);
    b.uleb(5); b.u8(4);                                  // count 4
    b.u8(0);                                             // end array children
    const size_t enumDie = b.tell();                    // enum Color
    b.uleb(12); b.u32(ss.colorT); b.u8(4);
    b.uleb(13); b.u32(ss.red); b.u8(0);                  // RED = 0
    b.u8(0);                                             // end enum children
    // struct Inner { int a@0; int b@4 }
    const size_t innerDie = b.tell();
    b.uleb(6); b.u32(ss.inner); b.u8(8);
    b.uleb(9); b.u32(ss.a); b.u32(static_cast<uint32_t>(intDie)); b.u8(0);
    b.uleb(9); b.u32(ss.bb); b.u32(static_cast<uint32_t>(intDie)); b.u8(4);
    b.u8(0);                                             // end Inner children
    // struct Node { Node *next@0; int v@4 }
    const size_t nodeDie = b.tell();
    b.uleb(6); b.u32(ss.node); b.u8(8);
    b.uleb(9); b.u32(ss.next); b.u32(static_cast<uint32_t>(pNodeDie));
    b.u8(0);
    b.uleb(9); b.u32(ss.v); b.u32(static_cast<uint32_t>(intDie)); b.u8(4);
    b.u8(0);                                             // end Node children
    // union U { int i@0; float f@0 }
    const size_t uDie = b.tell();
    b.uleb(7); b.u32(ss.u); b.u8(4);
    b.uleb(9); b.u32(ss.i); b.u32(static_cast<uint32_t>(intDie)); b.u8(0);
    b.uleb(9); b.u32(ss.f); b.u32(static_cast<uint32_t>(floatDie)); b.u8(0);
    b.u8(0);                                             // end U children
    // class Outer : Inner { ... } size 40
    const size_t outerDie = b.tell();
    b.uleb(8); b.u32(ss.outer); b.u8(40);
    b.uleb(11);
    const size_t inhTy = b.tell(); b.u32(0);             // -> Inner
    b.u8(0);                                             // base @0
    b.uleb(9); b.u32(ss.x); b.u32(static_cast<uint32_t>(intDie)); b.u8(8);
    b.uleb(9); b.u32(ss.np); b.u32(static_cast<uint32_t>(pNodeDie)); b.u8(12);
    b.uleb(10); b.u32(ss.y);                            // unsigned y:3
    b.u32(static_cast<uint32_t>(uintDie)); b.u8(3); b.u8(128);  // bit 128
    b.uleb(9); b.u32(ss.colorM); b.u32(static_cast<uint32_t>(enumDie));
    b.u8(20);
    b.uleb(9); b.u32(ss.arrM); b.u32(static_cast<uint32_t>(arrDie)); b.u8(24);
    b.u8(0);                                             // end Outer children
    // class Poly { _vptr$Poly@0; int z@4 } size 12 (4-byte tail pad)
    const size_t polyDie = b.tell();
    b.uleb(8); b.u32(ss.poly); b.u8(12);
    b.uleb(9); b.u32(ss.vptr); b.u32(static_cast<uint32_t>(pInnerDie));
    b.u8(0);
    b.uleb(9); b.u32(ss.z); b.u32(static_cast<uint32_t>(intDie)); b.u8(4);
    b.u8(0);                                             // end Poly children
    b.u8(0);                                             // end CU children
    b.patch32(lenAt, static_cast<uint32_t>(b.tell() - lenAt - 4));
    b.patch32(pInnerRef, static_cast<uint32_t>(innerDie));
    b.patch32(pNodeRef, static_cast<uint32_t>(nodeDie));
    b.patch32(arrTy, static_cast<uint32_t>(intDie));
    b.patch32(inhTy, static_cast<uint32_t>(innerDie));
    (void)uDie; (void)outerDie; (void)polyDie;
    return b.b;
}

void testDwarfTypes() {
    using namespace dc;
    const TyStrs ss;
    const auto abbrev = makeTypeAbbrev();
    const auto info = makeTypeInfo(ss);
    const DwarfInfo di = parseDwarfSections(info, abbrev, ss.b, {},
                                            {}, {}, {}, {});
    CHECK(di.ok);
    // ClassInfo surface: five aggregates; Outer knows its base offset,
    // members and bitfield; Poly exposes the vtable member name.
    CHECK(di.classes.size() == 5);
    const DwarfClassInfo* outer = nullptr;
    const DwarfClassInfo* poly = nullptr;
    const DwarfClassInfo* node = nullptr;
    for (const auto& c : di.classes) {
        if (c.name == "Outer") outer = &c;
        if (c.name == "Poly") poly = &c;
        if (c.name == "Node") node = &c;
    }
    CHECK(outer != nullptr);
    CHECK(poly != nullptr);
    CHECK(node != nullptr);
    if (outer) {
        CHECK(outer->byteSize == 40);
        CHECK(outer->baseClasses.size() == 1);
        CHECK(outer->baseClasses[0] == "Inner");
        CHECK(outer->baseOffsets.size() == 1);
        if (!outer->baseOffsets.empty()) CHECK(outer->baseOffsets[0] == 0);
        CHECK(outer->members.size() == 5);
        CHECK(outer->vtableMember.empty());
        bool sawY = false;
        for (const auto& m : outer->members) {
            if (m.name == "y") {
                sawY = true;
                CHECK(m.bitOffset == 128);
                CHECK(m.bitSize == 3);
                CHECK(m.offset == 16);
            }
        }
        CHECK(sawY);
    }
    if (poly) {
        CHECK(poly->byteSize == 12);
        CHECK(poly->vtableMember == "_vptr$Poly");
        CHECK(poly->members.size() == 2);
    }
    if (node) CHECK(node->members.size() == 2);

    // TypeFactory surface.
    const TypeId* innerId = di.types.find("Inner");
    const TypeId* outerId = di.types.find("Outer");
    const TypeId* nodeId = di.types.find("Node");
    const TypeId* uId = di.types.find("U");
    const TypeId* polyId = di.types.find("Poly");
    CHECK(innerId != nullptr);
    CHECK(outerId != nullptr);
    CHECK(nodeId != nullptr);
    CHECK(uId != nullptr);
    CHECK(polyId != nullptr);
    // Enums are interned as member types but are not aggregates, so they
    // do not appear in byName (verified through Outer's `color` member).
    CHECK(di.types.find("Color") == nullptr);
    if (!innerId || !outerId || !nodeId || !uId || !polyId) return;
    const TypeFactory& tf = di.types.tf;
    CHECK(tf.kind(*innerId) == TypeKind::Struct);
    CHECK(tf.kind(*outerId) == TypeKind::Struct);
    CHECK(tf.kind(*uId) == TypeKind::Union);
    CHECK(tf.kind(*polyId) == TypeKind::Struct);
    CHECK(!tf.type(*innerId).forwardDeclared);
    CHECK(!tf.type(*outerId).forwardDeclared);
    CHECK(!tf.type(*nodeId).forwardDeclared);

    // Layouts on a 32-bit target.
    CHECK(tf.sizeOf(*innerId, 32) == 8);
    CHECK(tf.sizeOf(*nodeId, 32) == 8);
    CHECK(tf.sizeOf(*uId, 32) == 4);
    CHECK(tf.sizeOf(*outerId, 32) == 40);
    CHECK(tf.sizeOf(*polyId, 32) == 12);   // includes _pad tail member

    // Inner members.
    const TypeNode& in = tf.type(*innerId);
    CHECK(in.members.size() == 2);
    if (in.members.size() == 2) {
        CHECK(in.members[0].name == "a");
        CHECK(in.members[0].offsetBits == 0);
        CHECK(tf.type(in.members[0].type).kind == TypeKind::Int);
        CHECK(in.members[1].name == "b");
        CHECK(in.members[1].offsetBits == 32);
    }

    // Recursive Node: `next` is a pointer back at the completed Node.
    const TypeNode& nd = tf.type(*nodeId);
    CHECK(nd.members.size() == 2);
    if (nd.members.size() == 2) {
        CHECK(nd.members[0].name == "next");
        CHECK(nd.members[0].offsetBits == 0);
        const TypeId nt = nd.members[0].type;
        CHECK(tf.kind(nt) == TypeKind::Ptr);
        CHECK(tf.resolve(tf.type(nt).child) == *nodeId);
        CHECK(nd.members[1].name == "v");
        CHECK(nd.members[1].offsetBits == 32);
    }

    // Outer: base class as by-value member at offset 0, then real members.
    const TypeNode& ou = tf.type(*outerId);
    CHECK(ou.members.size() == 6);
    if (ou.members.size() == 6) {
        CHECK(ou.members[0].name == "Inner");
        CHECK(ou.members[0].offsetBits == 0);
        CHECK(tf.resolve(ou.members[0].type) == *innerId);
        CHECK(ou.members[1].name == "x");
        CHECK(ou.members[1].offsetBits == 64);
        CHECK(tf.type(ou.members[1].type).kind == TypeKind::Int);
        CHECK(ou.members[2].name == "np");
        CHECK(ou.members[2].offsetBits == 96);
        CHECK(tf.kind(ou.members[2].type) == TypeKind::Ptr);
        CHECK(tf.resolve(tf.type(ou.members[2].type).child) == *nodeId);
        CHECK(ou.members[3].name == "y");
        CHECK(ou.members[3].offsetBits == 128);
        CHECK(ou.members[3].bitWidth == 3);
        CHECK(ou.members[4].name == "color");
        CHECK(ou.members[4].offsetBits == 160);
        CHECK(tf.kind(ou.members[4].type) == TypeKind::Enum);
        CHECK(tf.type(ou.members[4].type).name == "Color");
        CHECK(ou.members[5].name == "arr");
        CHECK(ou.members[5].offsetBits == 192);
        const TypeId at = ou.members[5].type;
        CHECK(tf.kind(at) == TypeKind::Array);
        CHECK(tf.type(at).arrayCount == 4);
        CHECK(tf.type(tf.type(at).child).kind == TypeKind::Int);
    }

    // Poly: vptr pointer member + tail _pad covering byte_size 12.
    const TypeNode& po = tf.type(*polyId);
    CHECK(po.members.size() == 3);
    if (po.members.size() == 3) {
        CHECK(po.members[0].name == "_vptr$Poly");
        CHECK(po.members[0].offsetBits == 0);
        CHECK(tf.kind(po.members[0].type) == TypeKind::Ptr);
        CHECK(po.members[1].name == "z");
        CHECK(po.members[1].offsetBits == 32);
        CHECK(po.members[2].name == "_pad");
        CHECK(po.members[2].offsetBits == 64);
        CHECK(po.members[2].bitWidth == 32);
    }

    // memberIndexAt sanity: bit offset 72 inside Outer hits "x" (index 1).
    CHECK(tf.memberIndexAt(*outerId, 9 * 8, 32) == 1);
}

// ---- .debug_names accelerator index (DWARF5 §6.1) ------------------------
//
// Synthetic DWARF5 .debug_names sections in the final spec layout: a
// counts header (comp/local-TU/foreign-TU counts, bucket_count, name_count,
// abbrev_table_size, augmentation_string_size) followed by derived-offset
// tables — CU offsets, local TU offsets, foreign TU signatures, buckets,
// hashes, string offsets (.debug_str), entry offsets (entry-pool
// relative), the abbrev table, and the entry pool. See the layout comment
// in src/dwarf.cpp.
//
// The fixed abbrev table below mirrors what producers emit:
//   1: CU(data4) + die(data4)        2: TU(data4) + die(data4)
//   3: die(data4) only               4: CU(data4) + die(ref4)
//   5: CU(data4) + die(ref_addr)     6: CU(data4) + die(sec_offset)
//   7: CU(udata) + die(udata)        8: die(ref_addr) only
//   9: CU(data4) + die(strx)         10: CU(data4) + die(data4) + parent(ref_udata)

struct NamesAbbrevDef {
    uint64_t code;
    std::vector<std::pair<uint64_t, uint64_t>> attrs;  // (DW_IDX, form)
};
const NamesAbbrevDef kNamesAbbrevDefs[] = {
    {1,  {{0x01, 0x06}, {0x03, 0x06}}},
    {2,  {{0x02, 0x06}, {0x03, 0x06}}},
    {3,  {{0x03, 0x06}}},
    {4,  {{0x01, 0x06}, {0x03, 0x13}}},
    {5,  {{0x01, 0x06}, {0x03, 0x10}}},
    {6,  {{0x01, 0x06}, {0x03, 0x17}}},
    {7,  {{0x01, 0x0f}, {0x03, 0x0f}}},
    {8,  {{0x03, 0x10}}},
    {9,  {{0x01, 0x06}, {0x03, 0x1a}}},
    {10, {{0x01, 0x06}, {0x03, 0x06}, {0x04, 0x15}}},
};

const NamesAbbrevDef* namesAbbrev(uint64_t code) {
    for (const auto& d : kNamesAbbrevDefs)
        if (d.code == code) return &d;
    return nullptr;
}

// .debug_str blob for the name index: string -> offset map plus bytes.
struct NamesPool {
    std::vector<uint8_t> sec;
    std::unordered_map<std::string, uint32_t> offs;
    uint32_t add(const std::string& s) {
        const auto it = offs.find(s);
        if (it != offs.end()) return it->second;
        const uint32_t o = static_cast<uint32_t>(sec.size());
        sec.insert(sec.end(), s.begin(), s.end());
        sec.push_back(0);
        offs.emplace(s, o);
        return o;
    }
};

// One entry-pool entry: abbrev code plus one raw value per abbrev attr
// (in abbrev order). `vals` must match the abbrev's attribute count.
struct NamesHit {
    uint64_t code;
    std::vector<uint64_t> vals;
};
struct NamesName {
    std::string str;
    std::vector<NamesHit> hits;  // entry-pool chain for this name
};

// Emits one attribute value in the given DW_FORM encoding (the forms used
// by kNamesAbbrevDefs plus a few extras for malformed coverage).
void emitNamesForm(Buf& b, uint64_t form, uint64_t v) {
    switch (form) {
        case 0x0b: b.u8(static_cast<uint8_t>(v)); break;      // data1
        case 0x05: b.u16(static_cast<uint16_t>(v)); break;    // data2
        case 0x07: case 0x14: b.u64(v); break;                // data8/ref8
        case 0x0c: b.u8(static_cast<uint8_t>(v)); break;      // flag
        case 0x19: break;                                     // flag_present
        case 0x25: case 0x29: b.u8(static_cast<uint8_t>(v)); break;
        case 0x26: case 0x2a: b.u16(static_cast<uint16_t>(v)); break;
        case 0x27: case 0x2b:
            b.u8(static_cast<uint8_t>(v)); b.u8(0); b.u8(0); break;
        case 0x0f: case 0x15: case 0x1a: case 0x1b: case 0x22:
        case 0x23:
            b.uleb(v); break;                                 // udata/indexed
        case 0x08: {                                          // string
            for (char c : std::to_string(v)) b.u8(static_cast<uint8_t>(c));
            b.u8(0);
            break;
        }
        default:                                              // 4-byte forms
            b.u32(static_cast<uint32_t>(v));
            break;
    }
}

// Builds the fixed abbrev table used by kNamesAbbrevDefs: (code, tag,
// (idx,form)*, (0,0)) — no has-children byte, per the .debug_names spec.
std::vector<uint8_t> makeNamesAbbrevSec() {
    Buf b;
    for (const auto& d : kNamesAbbrevDefs) {
        b.uleb(d.code);
        b.uleb(0x2e);  // DW_TAG_subprogram (tag value is informational here)
        for (const auto& a : d.attrs) {
            b.uleb(a.first);
            b.uleb(a.second);
        }
        b.uleb(0);
        b.uleb(0);
    }
    b.uleb(0);  // end of abbrev table
    return b.b;
}

// Builds a .debug_names section. `cus`/`localTus` are the CU/TU offset
// table entries (.debug_info offsets); `foreignTus` emits that many
// 8-byte signatures (content irrelevant — the parser skips them).
// `bucketCount` > 0 adds the bucket+hash arrays. `augSize` writes a
// nonzero augmentation_string_size field (align4 bytes of payload).
// String offsets are taken from `pool`; entry offsets are computed from
// the emitted entry pool.
std::vector<uint8_t> makeDebugNames(
    const NamesPool& pool, const std::vector<NamesName>& names,
    uint16_t version = 5, const std::vector<uint32_t>& cus = {0},
    const std::vector<uint32_t>& localTus = {}, uint32_t foreignTus = 0,
    uint32_t bucketCount = 0, uint32_t augSize = 0) {
    const auto abbrevSec = makeNamesAbbrevSec();
    const size_t abbrevSize = abbrevSec.size();

    // Entry pool + per-name entry offsets (relative to pool start).
    Buf poolBuf;
    std::vector<uint32_t> entryRels(names.size());
    for (size_t i = 0; i < names.size(); ++i) {
        entryRels[i] = static_cast<uint32_t>(poolBuf.tell());
        for (const NamesHit& h : names[i].hits) {
            const NamesAbbrevDef* def = namesAbbrev(h.code);
            if (!def || h.vals.size() != def->attrs.size()) continue;
            poolBuf.uleb(h.code);
            for (size_t k = 0; k < def->attrs.size(); ++k)
                emitNamesForm(poolBuf, def->attrs[k].second, h.vals[k]);
        }
        poolBuf.uleb(0);  // end of this name's entry chain
    }

    // Layout sizes (dwarf32: offsetSize = 4).
    const uint64_t augBytes = (static_cast<uint64_t>(augSize) + 3) & ~3ull;
    const uint64_t cuBytes =
        (cus.size() + localTus.size()) * 4 + foreignTus * 8;
    const uint64_t bucketBytes = bucketCount * 4;
    const uint64_t hashBytes = bucketCount != 0 ? names.size() * 4 : 0;
    const uint64_t strOffsBytes = names.size() * 4;
    const uint64_t entryOffsBytes = names.size() * 4;

    Buf b;
    const size_t lenAt = b.tell();
    b.u32(0);                                     // unit_length (patched)
    b.u16(version);
    b.u16(0);                                     // padding
    b.u32(static_cast<uint32_t>(cus.size()));
    b.u32(static_cast<uint32_t>(localTus.size()));
    b.u32(foreignTus);
    b.u32(bucketCount);
    b.u32(static_cast<uint32_t>(names.size()));
    b.u32(static_cast<uint32_t>(abbrevSize));
    b.u32(augSize);
    for (uint64_t i = 0; i < augBytes; ++i) b.u8(0);  // augmentation string
    for (uint32_t c : cus) b.u32(c);
    for (uint32_t t : localTus) b.u32(t);
    for (uint32_t i = 0; i < foreignTus; ++i) b.u64(0x1122334455667788ull + i);
    for (uint32_t i = 0; i < bucketCount; ++i) b.u32(0);   // buckets
    if (bucketCount != 0)
        for (size_t i = 0; i < names.size(); ++i) b.u32(0);  // hashes
    for (const auto& n : names) b.u32(pool.offs.at(n.str));  // string offsets
    for (uint32_t e : entryRels) b.u32(e);                    // entry offsets
    for (uint8_t x : abbrevSec) b.u8(x);                      // abbrev table
    for (uint8_t x : poolBuf.b) b.u8(x);                      // entry pool
    b.patch32(lenAt, static_cast<uint32_t>(b.tell() - lenAt - 4));
    return b.b;
}

// Name recovery through origin chains: .debug_names hits aimed at the
// declaration DIEs (which carry no low_pc) resolve via funcDieAddrs to
// the concrete instance's entry address. Split from testOriginChains
// because the .debug_names fixture helpers are defined further down.
void testOriginChainNames() {
    using namespace dc;
    const OriginStrs ss;
    uint32_t absDie = 0, midDie = 0, cwAbsDie = 0;
    const auto abbrev = makeOriginAbbrev();
    const auto info = makeOriginInfo(ss, absDie, midDie, cwAbsDie);
    const auto line = makeLine(4, 4);
    NamesPool pool;
    std::vector<NamesName> names;
    names.push_back({"deep", {{1, {0, absDie}}}});
    names.push_back({"_Z4deepv", {{1, {0, absDie}}}});
    names.push_back({"midlink", {{1, {0, midDie}}}});
    names.push_back({"cw", {{1, {0, cwAbsDie}}}});
    for (const auto& n : names) pool.add(n.str);
    const auto sec = makeDebugNames(pool, names, 5, {0});
    const DwarfInfo di = parseDwarfSections(
        info, abbrev, pool.sec, {}, line, {}, {}, {}, {}, {}, sec);
    CHECK(di.ok);
    const auto it = di.funcNames.find(0x3000);
    CHECK(it != di.funcNames.end());
    if (it != di.funcNames.end()) {
        // Sorted spellings; hits on both the abstract end and the
        // intermediate link DIE name the concrete instance.
        CHECK(it->second.size() == 3);
        if (it->second.size() == 3) {
            CHECK(it->second[0] == "_Z4deepv");
            CHECK(it->second[1] == "deep");
            CHECK(it->second[2] == "midlink");
        }
    }
    const auto cwNames = di.funcNames.find(0x4000);
    CHECK(cwNames != di.funcNames.end());
    if (cwNames != di.funcNames.end()) {
        CHECK(cwNames->second.size() == 1);
        if (!cwNames->second.empty())
            CHECK(cwNames->second[0] == "cw");
    }
}

void checkNamesHit(const dc::DwarfNameHit& h, uint64_t cu, uint64_t die,
                   bool absolute = false) {
    CHECK(h.cuOffset == cu);
    CHECK(h.dieOffset == die);
    CHECK(h.dieOffsetAbsolute == absolute);
}

// Basic index: two CUs, a local TU, a foreign TU, mixed abbrev forms,
// chained entries, and names exercising every resolution rule.
void testDebugNames() {
    using namespace dc;
    NamesPool pool;

    std::vector<NamesName> names;
    names.push_back({"greet", {{1, {1, 0x2e}}}});        // CU1 -> 0x80
    names.push_back({"_Z5greetv", {{1, {0, 0x30}}}});    // linkage spelling
    names.push_back({"who", {{1, {0, 0x10}}, {1, {1, 0x14}}}});  // chain
    names.push_back({"localt", {{2, {0, 0x50}}}});       // local TU -> 0x100
    names.push_back({"ftu", {{2, {1, 0x60}}}});          // foreign TU: skip
    names.push_back({"ref4die", {{4, {0, 0x44}}}});      // die ref4 form
    names.push_back({"absdie", {{5, {0, 0x1234}}}});     // ref_addr absolute
    names.push_back({"secoff", {{6, {1, 0x55}}}});       // sec_offset absolute
    names.push_back({"udata", {{7, {0, 0x66}}}});        // udata forms
    names.push_back({"absonly", {{8, {0x9999}}}});       // abs, no CU attr
    names.push_back({"strxdie", {{9, {0, 0x77}}}});      // strx form consumed
    names.push_back({"withparent", {{10, {0, 0x88, 3}}}});  // + parent uleb
    names.push_back({"spilled", {{3, {0x55}}}});         // no unit attr, 2 CUs
    names.push_back({"ghost", {}});                      // empty chain: absent

    // Register all strings in the pool.
    for (const auto& n : names) pool.add(n.str);

    const auto sec = makeDebugNames(
        pool, names, 5, {0x40, 0x80}, {0x100}, 1, 4);

    // Need a CU-bearing DwarfInfo: reuse the standard v4 fixture. The
    // name-table strings live in pool.sec, which is passed as .debug_str
    // (the DIE-side strings degrade to garbage — irrelevant here).
    const Strs ss;
    const auto abbrev = makeAbbrev(0x17);
    const auto info = makeInfo(4, 4, 0x17, ss, 0);
    const DwarfInfo di = parseDwarfSections(info, abbrev, pool.sec, {},
                                            {}, {}, {}, {}, {}, {}, sec);
    CHECK(di.ok);
    CHECK(di.hasDebugNames);
    // 14 name-table entries minus the unresolvable ones: "ftu" (foreign
    // TU signature only), "absonly"/"spilled" (no unit attr with 2 CUs),
    // "ghost" (empty entry chain).
    CHECK(di.nameIndex.size() == 10);
    CHECK(di.lookupName("greet").size() == 1);
    {
        const auto h = di.lookupName("greet");
        checkNamesHit(h[0], 0x80, 0x2e);
        // linkage spelling hits CU0's DIE.
        const auto l = di.lookupLinkageName("_Z5greetv");
        CHECK(l.size() == 1);
        checkNamesHit(l[0], 0x40, 0x30);
        // lookupName on the mangled spelling works too (same map).
        const auto m = di.lookupName("_Z5greetv");
        CHECK(m.size() == 1);
        checkNamesHit(m[0], 0x40, 0x30);
    }
    CHECK(di.lookupName("who").size() == 2);
    {
        const auto h = di.lookupName("who");
        checkNamesHit(h[0], 0x40, 0x10);
        checkNamesHit(h[1], 0x80, 0x14);
    }
    CHECK(di.lookupName("localt").size() == 1);
    checkNamesHit(di.lookupName("localt")[0], 0x100, 0x50);
    CHECK(di.lookupName("ftu").empty());       // foreign TU unresolvable
    CHECK(di.lookupName("ref4die").size() == 1);
    checkNamesHit(di.lookupName("ref4die")[0], 0x40, 0x44);
    CHECK(di.lookupName("absdie").size() == 1);
    {
        const auto h = di.lookupName("absdie");
        CHECK(h[0].dieOffsetAbsolute);
        CHECK(h[0].dieOffset == 0x1234);
    }
    CHECK(di.lookupName("secoff").size() == 1);
    CHECK(di.lookupName("secoff")[0].dieOffsetAbsolute);
    CHECK(di.lookupName("udata").size() == 1);
    checkNamesHit(di.lookupName("udata")[0], 0x40, 0x66);
    // "absonly": no CU/TU attr, 2 CUs -> implicit-CU rule doesn't apply.
    CHECK(di.lookupName("absonly").empty());
    CHECK(di.lookupName("strxdie").size() == 1);
    checkNamesHit(di.lookupName("strxdie")[0], 0x40, 0x77);
    CHECK(di.lookupName("withparent").size() == 1);
    checkNamesHit(di.lookupName("withparent")[0], 0x40, 0x88);
    CHECK(di.lookupName("spilled").empty());   // ambiguous unit
    CHECK(di.lookupName("ghost").empty());     // empty entry chain
    CHECK(di.lookupName("nonexistent").empty());
}

// Single-CU index: entries without a unit attribute implicitly refer to
// CU 0; absolute die offsets still resolve.
void testDebugNamesImplicitCu() {
    using namespace dc;
    NamesPool pool;
    std::vector<NamesName> names;
    names.push_back({"solo", {{3, {0x77}}}});          // die only
    names.push_back({"soloabs", {{8, {0x4321}}}});    // abs die only
    for (const auto& n : names) pool.add(n.str);
    const auto sec = makeDebugNames(pool, names, 5, {0x40});
    const Strs ss;
    const auto abbrev = makeAbbrev(0x17);
    const auto info = makeInfo(4, 4, 0x17, ss, 0);
    const DwarfInfo di = parseDwarfSections(info, abbrev, pool.sec, {},
                                            {}, {}, {}, {}, {}, {}, sec);
    CHECK(di.hasDebugNames);
    const auto s = di.lookupName("solo");
    CHECK(s.size() == 1);
    checkNamesHit(s[0], 0x40, 0x77);
    const auto a = di.lookupName("soloabs");
    CHECK(a.size() == 1);
    CHECK(a[0].dieOffsetAbsolute);
    CHECK(a[0].dieOffset == 0x4321);
}

// Augmentation string + multi-unit section: a nonzero augmentation size
// must be skipped (align4), and concatenated index units all decode.
void testDebugNamesMultiUnit() {
    using namespace dc;
    NamesPool pool;
    std::vector<NamesName> n1{{"one", {{1, {0, 0x11}}}}};
    std::vector<NamesName> n2{{"two", {{1, {0, 0x22}}}}};
    pool.add("one");
    pool.add("two");
    auto sec1 = makeDebugNames(pool, n1, 5, {0x10}, {}, 0, 0, 5);  // augSize 5
    auto sec2 = makeDebugNames(pool, n2, 5, {0x20});
    sec1.insert(sec1.end(), sec2.begin(), sec2.end());
    const Strs ss;
    const auto abbrev = makeAbbrev(0x17);
    const auto info = makeInfo(4, 4, 0x17, ss, 0);
    const DwarfInfo di = parseDwarfSections(info, abbrev, pool.sec, {},
                                            {}, {}, {}, {}, {}, {}, sec1);
    CHECK(di.lookupName("one").size() == 1);
    checkNamesHit(di.lookupName("one")[0], 0x10, 0x11);
    CHECK(di.lookupName("two").size() == 1);
    checkNamesHit(di.lookupName("two")[0], 0x20, 0x22);
}

// .debug_names -> funcNames: index hits resolve through the harvested
// subprogram DIE offsets to entry addresses. The makeInfo fixture's
// subprogram DIE (abbrev code 2, "greet") sits at .debug_info offset
// 0x1f in a v4 CU at offset 0; its low_pc is 0x2000. Spellings that hit
// non-subprogram DIEs or unknown offsets produce no funcNames entry.
void testDebugNamesFuncNames() {
    using namespace dc;
    NamesPool pool;
    std::vector<NamesName> names;
    names.push_back({"greet", {{1, {0, 0x1f}}}});        // index spelling
    names.push_back({"_Z5greetv", {{1, {0, 0x1f}}}});    // linkage spelling
    names.push_back({"typename", {{1, {0, 0x18}}}});    // base_type DIE
    names.push_back({"cu_die", {{1, {0, 0x0b}}}});       // compile_unit DIE
    names.push_back({"ghostfn", {{1, {0, 0x999}}}});     // no such DIE
    for (const auto& n : names) pool.add(n.str);
    const auto sec = makeDebugNames(pool, names, 5, {0});
    const Strs ss;
    const auto abbrev = makeAbbrev(0x17);
    const auto info = makeInfo(4, 4, 0x17, ss, 0);
    const DwarfInfo di = parseDwarfSections(info, abbrev, pool.sec, {},
                                            {}, {}, {}, {}, {}, {}, sec);
    CHECK(di.ok);
    CHECK(di.hasDebugNames);
    CHECK(di.funcs.count(0x2000));
    const auto it = di.funcNames.find(0x2000);
    CHECK(it != di.funcNames.end());
    if (it != di.funcNames.end()) {
        // Sorted spellings; both index forms of the same DIE appear.
        CHECK(it->second.size() == 2);
        CHECK(it->second[0] == "_Z5greetv");
        CHECK(it->second[1] == "greet");
    }
    // Non-subprogram DIE hits and unresolvable offsets yield nothing.
    CHECK(di.funcNames.size() == 1);

    // Same fixture without the index: funcDieAddrs is populated by the
    // DIE walk but funcNames stays empty (advisory index absent).
    const DwarfInfo plain = parseDwarfSections(info, abbrev, pool.sec, {},
                                               {}, {}, {}, {}, {}, {});
    CHECK(plain.ok);
    CHECK(!plain.funcDieAddrs.empty());
    CHECK(plain.funcNames.empty());
}

// Malformed/truncated .debug_names inputs: never crash, partial results
// where possible.
void testDebugNamesMalformed() {
    using namespace dc;
    NamesPool pool;
    std::vector<NamesName> names;
    names.push_back({"alpha", {{1, {0, 0x11}}}});
    names.push_back({"beta", {{1, {0, 0x22}}}});
    for (const auto& n : names) pool.add(n.str);
    const auto good = makeDebugNames(pool, names, 5, {0x40}, {}, 0, 4);

    const Strs ss;
    const auto abbrev = makeAbbrev(0x17);
    const auto info = makeInfo(4, 4, 0x17, ss, 0);
    auto parse = [&](const std::vector<uint8_t>& sec) {
        return parseDwarfSections(info, abbrev, pool.sec, {},
                                  {}, {}, {}, {}, {}, {}, sec);
    };

    {   // version != 5: index unit skipped, section still "present".
        auto bad = good;
        bad[4] = 4; bad[5] = 0;
        const DwarfInfo di = parse(bad);
        CHECK(di.hasDebugNames);
        CHECK(di.nameIndex.empty());
    }
    {   // dwarf64 unit_length marker: whole section rejected.
        auto bad = good;
        bad[0] = 0xff; bad[1] = 0xff; bad[2] = 0xff; bad[3] = 0xff;
        const DwarfInfo di = parse(bad);
        CHECK(di.hasDebugNames);
        CHECK(di.nameIndex.empty());
    }
    {   // unit_length larger than the section: rejected outright.
        auto bad = good;
        bad[0] = 0xff; bad[1] = 0xff; bad[2] = 0xff; bad[3] = 0x7f;
        const DwarfInfo di = parse(bad);
        CHECK(di.nameIndex.empty());
    }
    {   // Truncated mid-entry-pool: unit_length claims more than remains.
        const auto trunc = std::vector<uint8_t>(good.begin(), good.end() - 3);
        const DwarfInfo di = parse(trunc);
        CHECK(di.nameIndex.empty());
    }
    {   // Inflated name_count pushes entriesBase past unitEnd: skipped.
        auto bad = good;
        bad[24] = 0xff; bad[25] = 0xff; bad[26] = 0xff; bad[27] = 0x7f;
        const DwarfInfo di = parse(bad);
        CHECK(di.nameIndex.empty());
    }
    {   // Inflated abbrev_table_size likewise.
        auto bad = good;
        bad[28] = 0xff; bad[29] = 0xff; bad[30] = 0xff; bad[31] = 0x7f;
        const DwarfInfo di = parse(bad);
        CHECK(di.nameIndex.empty());
    }
    {   // Out-of-range entry offset for "alpha" only: beta still resolves.
        // Layout: header 36B + aug 0 + cu table 4B + buckets 16B +
        // hashes 8B + strOffs 8B -> entryOffsBase = 72; entry offset for
        // name 0 sits at 72.
        auto bad = good;
        bad[72] = 0xf0; bad[73] = 0xff; bad[74] = 0xff; bad[75] = 0x7f;
        const DwarfInfo di = parse(bad);
        CHECK(di.lookupName("alpha").empty());
        CHECK(di.lookupName("beta").size() == 1);
    }
    {   // Bogus abbrev code in the entry pool: chain abandoned, name absent.
        // Entry pool starts after: 36 + 4 + 16 + 8 + 8 + 8 + abbrevSize.
        // abbrevSize = makeNamesAbbrevSec().size(); compute it directly.
        const auto abbr = makeNamesAbbrevSec();
        const size_t poolStart = 36 + 4 + 16 + 8 + 8 + 8 + abbr.size();
        auto bad = good;
        bad[poolStart] = 0x7f;  // abbrev code not in the table
        const DwarfInfo di = parse(bad);
        CHECK(di.lookupName("alpha").empty());
        CHECK(di.lookupName("beta").size() == 1);
    }
    {   // Out-of-range string offset: name resolves to "" -> skipped.
        // strOffsBase = 36 + 4 + 16 + 8 = 64; name 0's offset at 64.
        auto bad = good;
        bad[64] = 0xff; bad[65] = 0xff; bad[66] = 0xff; bad[67] = 0x7f;
        const DwarfInfo di = parse(bad);
        CHECK(di.lookupName("alpha").empty());
        CHECK(di.lookupName("beta").size() == 1);
    }
    {   // Garbage bytes where the header should be.
        const DwarfInfo di = parse(std::vector<uint8_t>(64, 0xa5));
        CHECK(!di.hasDebugNames || di.nameIndex.empty());
        CHECK(di.ok);  // DIE sections unaffected
    }
    {   // Empty section -> flag clear.
        const DwarfInfo di = parse({});
        CHECK(!di.hasDebugNames);
        CHECK(di.nameIndex.empty());
        CHECK(di.ok);
    }
    {   // Names section without DIE sections: flag set, index empty.
        const DwarfInfo di = parseDwarfSections({}, {}, pool.sec, {},
                                                {}, {}, {}, {}, {}, {}, good);
        CHECK(di.hasDebugNames);
        CHECK(di.nameIndex.empty());
        CHECK(!di.ok);
    }
}

// ---- .debug_aranges (DWARF3+ version-2 layout) ------------------------------
//
// Hand-encoded .debug_aranges contributions: unit_length, version,
// debug_info_offset, address_size, segment_selector_size, then
// (address,length) tuples of address_size bytes each, zero-pair
// terminated. `tuples` are (addr,len) pairs under one header.
std::vector<uint8_t> makeAranges(uint16_t version, uint32_t cuOff,
                                 uint8_t addrSize,
                                 const std::vector<std::pair<uint64_t, uint64_t>>& tuples) {
    Buf b;
    const size_t lenAt = b.tell();
    b.u32(0);                                     // unit_length (patched)
    b.u16(version);
    b.u32(cuOff);                                 // debug_info_offset
    b.u8(addrSize);
    b.u8(0);                                      // segment_selector_size
    auto raw = [&](uint64_t v) {
        if (addrSize == 8) b.u64(v);
        else if (addrSize == 4) b.u32(static_cast<uint32_t>(v));
        else if (addrSize == 2) b.u16(static_cast<uint16_t>(v));
        else for (int i = 0; i < addrSize; ++i)
            b.u8(static_cast<uint8_t>(v >> (8 * i)));
    };
    for (const auto& t : tuples) {
        raw(t.first);
        raw(t.second);
    }
    raw(0); raw(0);                               // set terminator
    b.patch32(lenAt, static_cast<uint32_t>(b.tell() - lenAt - 4));
    return b.b;
}

void testAranges() {
    using namespace dc;
    Strs ss;
    const auto abbrev = makeAbbrev(0x17);
    const auto info = makeInfo(4, 4, 0x17, ss, 0);
    // Two contributions: CU 0 (the makeInfo unit at .debug_info offset 0)
    // covers [0x1000,0x1010) and greet's body [0x2000,0x2020); a second
    // contribution points at a CU offset with no harvested DIEs.
    auto ar = makeAranges(2, 0, 4, {{0x1000, 0x10}, {0x2000, 0x20}});
    const auto ar2 = makeAranges(2, 0xdead, 4, {{0x9000, 0x40}});
    ar.insert(ar.end(), ar2.begin(), ar2.end());
    const DwarfInfo di = parseDwarfSections(info, abbrev, ss.b, {},
                                            {}, {}, {}, {}, {}, {}, {}, ar);
    CHECK(di.ok);
    CHECK(di.aranges.size() == 3);
    if (di.aranges.size() == 3) {
        // Sorted by begin.
        CHECK(di.aranges[0].begin == 0x1000);
        CHECK(di.aranges[0].end == 0x1010);
        CHECK(di.aranges[0].cuOffset == 0);
        CHECK(di.aranges[1].begin == 0x2000);
        CHECK(di.aranges[1].end == 0x2020);
        CHECK(di.aranges[1].cuOffset == 0);
        CHECK(di.aranges[2].begin == 0x9000);
        CHECK(di.aranges[2].end == 0x9040);
        CHECK(di.aranges[2].cuOffset == 0xdead);
    }
    const DwarfArange* r = di.arangeForAddr(0x2005);
    CHECK(r != nullptr);
    if (r) CHECK(r->cuOffset == 0);
    CHECK(di.arangeForAddr(0x1010) == nullptr);   // end is exclusive
    CHECK(di.arangeForAddr(0x9005) != nullptr);
    CHECK(di.arangeForAddr(0x5000) == nullptr);
    CHECK(di.arangeForAddr(0) == nullptr);
    // CU-name resolution through the DIE walk's DW_AT_name capture.
    const std::string* nm = di.cuNameForAddr(0x2005);
    CHECK(nm != nullptr);
    if (nm) CHECK(*nm == "test.c");
    CHECK(di.cuNames.count(0) == 1);
    if (di.cuNames.count(0)) CHECK(di.cuNames.at(0) == "test.c");
    // A range pointing at a CU offset with no DIEs resolves the arange
    // but no name.
    CHECK(di.cuNameForAddr(0x9005) == nullptr);
    CHECK(di.cuNameForAddr(0x5000) == nullptr);
    // Absent section: lookups stay empty.
    const DwarfInfo plain = parseDwarfSections(info, abbrev, ss.b, {},
                                               {}, {}, {}, {}, {}, {}, {});
    CHECK(plain.aranges.empty());
    CHECK(plain.arangeForAddr(0x2000) == nullptr);
    CHECK(plain.cuNameForAddr(0x2000) == nullptr);
}

void testArangesMalformed() {
    using namespace dc;
    Strs ss;
    const auto abbrev = makeAbbrev(0x17);
    const auto info = makeInfo(4, 4, 0x17, ss, 0);
    auto parse = [&](const std::vector<uint8_t>& ar) {
        return parseDwarfSections(info, abbrev, ss.b, {},
                                  {}, {}, {}, {}, {}, {}, {}, ar);
    };
    // Truncated mid-tuple: unit_length claims bytes past the section
    // end, so the contribution is skipped wholesale.
    {
        auto ar = makeAranges(2, 0, 4, {{0x1000, 0x10}, {0x2000, 0x20}});
        ar.resize(ar.size() - 3);
        const DwarfInfo di = parse(ar);
        CHECK(di.ok);
        CHECK(di.aranges.empty());
    }
    // Truncated header (< 8 bytes past unit_length).
    {
        auto ar = makeAranges(2, 0, 4, {{0x1000, 0x10}});
        ar.resize(6);
        const DwarfInfo di = parse(ar);
        CHECK(di.ok);
        CHECK(di.aranges.empty());
    }
    // Bad version: contribution skipped, later valid unit still parses.
    {
        auto ar = makeAranges(99, 0, 4, {{0x1000, 0x10}});
        const auto good = makeAranges(2, 0, 4, {{0x2000, 0x20}});
        ar.insert(ar.end(), good.begin(), good.end());
        const DwarfInfo di = parse(ar);
        CHECK(di.ok);
        CHECK(di.aranges.size() == 1);
        if (di.aranges.size() == 1) {
            CHECK(di.aranges[0].begin == 0x2000);
            CHECK(di.aranges[0].end == 0x2020);
        }
    }
    // Unsupported address size: unit skipped.
    {
        auto ar = makeAranges(2, 0, 3, {{0x1000, 0x10}});
        const DwarfInfo di = parse(ar);
        CHECK(di.ok);
        CHECK(di.aranges.empty());
    }
    // Zero-length (non-terminator) tuples are dropped; a lone terminator
    // yields no ranges.
    {
        const DwarfInfo di = parse(makeAranges(2, 0, 4, {}));
        CHECK(di.ok);
        CHECK(di.aranges.empty());
        const DwarfInfo di2 =
            parse(makeAranges(2, 0, 4, {{0x1000, 0}}));
        CHECK(di2.ok);
        CHECK(di2.aranges.empty());
    }
    // Zero padding between contributions resyncs on the next header.
    {
        auto ar = makeAranges(2, 0, 4, {{0x1000, 0x10}});
        for (int i = 0; i < 8; ++i) ar.push_back(0);
        const auto good = makeAranges(2, 0, 4, {{0x2000, 0x20}});
        ar.insert(ar.end(), good.begin(), good.end());
        const DwarfInfo di = parse(ar);
        CHECK(di.ok);
        CHECK(di.aranges.size() == 2);
    }
    // Garbage length field stops the walk without disturbing DIEs.
    {
        std::vector<uint8_t> ar(64, 0xa5);
        const DwarfInfo di = parse(ar);
        CHECK(di.ok);
        CHECK(di.aranges.empty());
        CHECK(di.funcs.count(0x2000) == 1);
    }
    // No terminator before unit_end: bounded read ends the unit cleanly.
    {
        Buf b;
        const size_t lenAt = b.tell();
        b.u32(0);
        b.u16(2); b.u32(0); b.u8(4); b.u8(0);
        b.u32(0x1000); b.u32(0x10);   // one tuple, no terminator
        // Pad the contribution to its declared length.
        b.patch32(lenAt, static_cast<uint32_t>(b.tell() - lenAt - 4));
        const DwarfInfo di = parse(b.b);
        CHECK(di.ok);
        CHECK(di.aranges.size() == 1);
        if (di.aranges.size() == 1) {
            CHECK(di.aranges[0].begin == 0x1000);
            CHECK(di.aranges[0].end == 0x1010);
        }
    }
    // addrSize 8 tuples parse as 64-bit addresses.
    {
        auto ar = makeAranges(2, 0, 8, {{0x100000000ull, 0x20}});
        const DwarfInfo di = parse(ar);
        CHECK(di.ok);
        CHECK(di.aranges.size() == 1);
        if (di.aranges.size() == 1) {
            CHECK(di.aranges[0].begin == 0x100000000ull);
            CHECK(di.aranges[0].end == 0x100000020ull);
        }
        const DwarfArange* r = di.arangeForAddr(0x100000005ull);
        CHECK(r != nullptr);
        CHECK(di.cuNameForAddr(0x100000005ull) != nullptr);
    }
}

// ---- exposed location/range lists + expression disassembly --------------

// formatLocExpr: common ops decode to readable listings; entry_value
// recurses; unknown opcodes and truncation degrade gracefully.
void testLocExprFormat() {
    using namespace dc;
    auto F = [](std::initializer_list<uint8_t> bytes) {
        return formatLocExpr(std::vector<uint8_t>(bytes), 4, 4);
    };
    CHECK(F({}) == "");
    CHECK(F({0x91, 0x64}) == "DW_OP_fbreg -28");
    CHECK(F({0x91, 0x64, 0x9f}) == "DW_OP_fbreg -28; DW_OP_stack_value");
    CHECK(F({0x53}) == "DW_OP_reg3");
    CHECK(F({0x35}) == "DW_OP_lit5");
    CHECK(F({0x90, 0x05}) == "DW_OP_regx 5");
    CHECK(F({0x70, 0x70}) == "DW_OP_breg0 -16");
    CHECK(F({0x92, 0x05, 0x64}) == "DW_OP_bregx 5, -28");
    CHECK(F({0x9c}) == "DW_OP_call_frame_cfa");
    CHECK(F({0x9f}) == "DW_OP_stack_value");
    CHECK(F({0x93, 0x04}) == "DW_OP_piece 4");
    CHECK(F({0x08, 0x2a}) == "DW_OP_const1u 42");
    CHECK(F({0x9e, 0x02, 0xde, 0xad}) == "DW_OP_implicit_value dead");
    // DW_OP_addr with addrSize=4.
    CHECK(formatLocExpr(std::vector<uint8_t>{0x03, 0x00, 0x20, 0x00, 0x00},
                        4, 4) == "DW_OP_addr 0x2000");
    // DWARF5 entry_value and the GNU spelling recurse into the sub-expr.
    CHECK(F({0xa3, 0x03, 0x53, 0x93, 0x04}) ==
          "DW_OP_entry_value(DW_OP_reg3; DW_OP_piece 4)");
    CHECK(F({0xf3, 0x03, 0x53, 0x93, 0x04}) ==
          "DW_OP_GNU_entry_value(DW_OP_reg3; DW_OP_piece 4)");
    // Unknown opcode ends the listing; truncated operand yields nothing.
    CHECK(F({0xff}) == "DW_OP_0xff");
    CHECK(F({0x91}) == "");
    CHECK(F({0x53, 0x91}) == "DW_OP_reg3");
}

// DwarfInfo::locLists exposes the decoded .debug_loclists contribution:
// the offset-table list at section offset 16 with all seven LLE entries,
// deduplicated against the DIE-referenced copy.
void testLocListsExposed() {
    using namespace dc;
    const Strs ss;
    const auto loclists = makeLoclists();
    const auto addr = makeAddrBare();
    const auto abbrev = makeLoclistxAbbrev(true);
    const auto info = makeLoclistxInfo(true, 0, ss);
    const DwarfInfo di = parseDwarfSections(info, abbrev, ss.b, {},
                                            {}, loclists, addr, {});
    CHECK(di.ok);
    CHECK(di.locLists.size() == 1);
    CHECK(di.rngLists.empty());
    const DwarfLocList* l = di.locListAt(16);
    CHECK(l != nullptr);
    CHECK(di.locListAt(0) == nullptr);
    if (!l) return;
    CHECK(l->version == 5);
    CHECK(l->entries.size() == 7);
    if (l->entries.size() != 7) return;
    // offset_pair entries resolve against the CU base (0x1000) + the
    // LLE_base_address(0x1000) selection: [0x2000,0x2004) etc.
    CHECK(l->entries[0].begin == 0x2000 && l->entries[0].end == 0x2004);
    CHECK(formatLocExpr(l->entries[0].expr, 4, 4) == "DW_OP_fbreg -16");
    CHECK(l->entries[2].begin == 0x2010 && l->entries[2].end == 0x2018);
    CHECK(formatLocExpr(l->entries[2].expr, 4, 4) == "DW_OP_fbreg -24");
    // start_length: absolute begin + uleb length.
    CHECK(l->entries[5].begin == 0x2008 && l->entries[5].end == 0x200c);
    // default_location: whole-scope sentinel end.
    CHECK(l->entries[6].end == ~uint64_t{0});
    CHECK(formatLocExpr(l->entries[6].expr, 4, 4) == "DW_OP_fbreg -40");
}

// DwarfInfo::rngLists exposes every list in the CU's .debug_rnglists
// contribution — including lists no DIE references — through the
// offset table, plus sec_offset-referenced strays.
void testRngListsExposed() {
    using namespace dc;
    const Strs ss;
    const auto rnglists = makeRnglists();
    const auto abbrev = makeRangesAbbrev(true, 0x23);
    const auto info = makeRangesInfo(ss, true, 0x23, 0);
    const DwarfInfo di = parseDwarfSections(info, abbrev, ss.b, {},
                                            {}, {}, {}, {}, {},
                                            rnglists);
    CHECK(di.ok);
    CHECK(di.rngLists.size() == 2);
    CHECK(di.locLists.empty());
    const DwarfRangeList* l0 = di.rngListAt(20);
    const DwarfRangeList* l1 = di.rngListAt(30);
    CHECK(l0 != nullptr);
    CHECK(l1 != nullptr);
    CHECK(di.rngListAt(0) == nullptr);
    if (l0 && l1) {
        CHECK(l0->entries.size() == 1);
        CHECK(l0->entries[0].begin == 0x2000 &&
              l0->entries[0].end == 0x2010);
        CHECK(l1->entries.size() == 1);
        CHECK(l1->entries[0].begin == 0x2010 &&
              l1->entries[0].end == 0x2020);
    }
    // A disjoint multi-range list is still exposed even though no
    // DwarfFunc window can represent it.
    const auto multi = makeRnglistsMulti();
    const DwarfInfo di2 = parseDwarfSections(info, abbrev, ss.b, {},
                                             {}, {}, {}, {}, {}, multi);
    CHECK(di2.ok);
    CHECK(di2.funcs.empty());
    CHECK(di2.rngLists.size() == 1);
    const DwarfRangeList* ml = di2.rngListAt(16);
    CHECK(ml != nullptr);
    if (ml) {
        CHECK(ml->entries.size() == 2);
        CHECK(ml->entries[0].begin == 0x2000 &&
              ml->entries[0].end == 0x2010);
        CHECK(ml->entries[1].begin == 0x2018 &&
              ml->entries[1].end == 0x2020);
    }
}

// DWARF<=4 .debug_loc has no contribution framing: lists are recorded as
// DIEs reference them, tagged with the CU's DWARF version.
void testLocSectionExposed() {
    using namespace dc;
    const Strs ss;
    const auto abbrev = makeAbbrev(0x17);
    const auto info = makeInfo(4, 4, 0x17, ss, 0);
    const auto loc = makeLoc(4);
    const DwarfInfo di = parseDwarfSections(info, abbrev, ss.b, {},
                                            {}, {}, {}, loc);
    CHECK(di.ok);
    CHECK(di.locLists.size() == 1);
    const DwarfLocList* l = di.locListAt(0);
    CHECK(l != nullptr);
    if (!l) return;
    CHECK(l->version == 4);
    CHECK(l->entries.size() == 1);
    if (l->entries.empty()) return;
    CHECK(l->entries[0].begin == 0x2000 && l->entries[0].end == 0x2020);
    CHECK(formatLocExpr(l->entries[0].expr, 4, 4) == "DW_OP_fbreg -24");
}

// Malformed list sections degrade to "no lists", never a crash or a
// failed parse: bad contribution headers, out-of-range table entries,
// truncated .debug_loc streams.
void testListsMalformed() {
    using namespace dc;
    const Strs ss;
    const auto loclists = makeLoclists();
    const auto addr = makeAddrBare();
    const auto abbrev = makeLoclistxAbbrev(true);
    const auto info = makeLoclistxInfo(true, 0, ss);

    // Truncated contribution header (<16 bytes): no framing at all.
    {
        const auto trunc = std::vector<uint8_t>(loclists.begin(),
                                                loclists.begin() + 8);
        const DwarfInfo di = parseDwarfSections(info, abbrev, ss.b, {},
                                                {}, trunc, addr, {});
        CHECK(di.ok);
        CHECK(di.locLists.empty());
    }
    // offset_entry_count = 0: the offset table is empty, so neither the
    // contribution enumeration nor loclistx resolution finds a list.
    // (A corrupt version field is NOT rejected here: listIndexPos treats
    // an unreadable header count as unbounded and still resolves — the
    // same leniency the DIE walk always had.)
    {
        auto bad = loclists;
        bad[8] = 0; bad[9] = 0; bad[10] = 0; bad[11] = 0;
        const DwarfInfo di = parseDwarfSections(info, abbrev, ss.b, {},
                                                {}, bad, addr, {});
        CHECK(di.ok);
        CHECK(di.locLists.empty());
    }
    // Offset table entry pointing past the contribution: skipped.
    {
        auto bad = loclists;
        // offset[0] sits at byte 12; point it far beyond the section.
        bad[12] = 0xff; bad[13] = 0xff; bad[14] = 0xff; bad[15] = 0x7f;
        const DwarfInfo di = parseDwarfSections(info, abbrev, ss.b, {},
                                                {}, bad, addr, {});
        CHECK(di.ok);
        CHECK(di.locLists.empty());
    }
    // Truncated .debug_loc mid-entry: the list decodes to zero entries.
    {
        const auto abbrev4 = makeAbbrev(0x17);
        const auto info4 = makeInfo(4, 4, 0x17, ss, 0);
        const auto loc = makeLoc(4);
        const auto trunc = std::vector<uint8_t>(loc.begin(), loc.begin() + 6);
        const DwarfInfo di = parseDwarfSections(info4, abbrev4, ss.b, {},
                                                {}, {}, {}, trunc);
        CHECK(di.ok);
        const DwarfLocList* l = di.locListAt(0);
        CHECK(l == nullptr || l->entries.empty());
    }
    // Truncated .debug_rnglists: no range lists survive.
    {
        const auto rnglists = makeRnglists();
        const auto trunc = std::vector<uint8_t>(rnglists.begin(),
                                                rnglists.begin() + 10);
        const auto abbrevR = makeRangesAbbrev(true, 0x23);
        const auto infoR = makeRangesInfo(ss, true, 0x23, 0);
        const DwarfInfo di = parseDwarfSections(infoR, abbrevR, ss.b, {},
                                                {}, {}, {}, {}, {},
                                                trunc);
        CHECK(di.ok);
        CHECK(di.rngLists.empty());
    }
}

// ---- location-expression evaluation + loclist range selection ----------
//
// evalLocExpr interprets DW_OP_* bytecode into DwarfLocValue; the
// locEntryFor*/evalLocListAt helpers pick the covering DW_LLE entry
// (default_location = end ~0 is the fallback) and evaluate it.

// Evaluates a brace-init expr with default (dwarf64) widths.
dc::DwarfLocValue ev(std::initializer_list<uint8_t> bytes) {
    return dc::evalLocExpr(std::vector<uint8_t>(bytes));
}

void testEvalLocExpr() {
    using namespace dc;
    // Empty / unknown / truncated / ambiguous streams -> Unknown.
    CHECK(ev({}).kind == DwarfLocKind::Unknown);
    CHECK(ev({0xff}).kind == DwarfLocKind::Unknown);
    CHECK(ev({0x91}).kind == DwarfLocKind::Unknown);        // fbreg, no sleb
    CHECK(ev({0x53, 0x54}).kind == DwarfLocKind::Unknown);  // two bare regs
    CHECK(ev({0x93, 0x04}).kind == DwarfLocKind::Unknown);  // piece, empty
    CHECK(ev({0x53, 0x93, 0x04, 0x54}).kind ==
          DwarfLocKind::Unknown);  // trailing un-pieced location
    CHECK(ev({0x53, 0x06}).kind == DwarfLocKind::Unknown);  // deref
    CHECK(ev({0x53, 0x28, 0x00, 0x00}).kind ==
          DwarfLocKind::Unknown);  // skip: control flow

    // Frame slots: fbreg sleb, cfa, and displacement arithmetic.
    {
        const DwarfLocValue v = ev({0x91, 0x64});  // fbreg -28
        CHECK(v.kind == DwarfLocKind::FrameSlot && v.offset == -28);
        const DwarfLocValue sv = ev({0x91, 0x64, 0x9f});
        CHECK(sv.kind == DwarfLocKind::FrameSlot && sv.offset == -28 &&
              sv.stackValue);
        const DwarfLocValue c = ev({0x9c});  // call_frame_cfa
        CHECK(c.kind == DwarfLocKind::CfaSlot && c.offset == 0);
        const DwarfLocValue cp = ev({0x9c, 0x23, 0x10});  // cfa +16
        CHECK(cp.kind == DwarfLocKind::CfaSlot && cp.offset == 16);
        const DwarfLocValue fp = ev({0x91, 0x64, 0x23, 0x04});  // -28+4
        CHECK(fp.kind == DwarfLocKind::FrameSlot && fp.offset == -24);
    }

    // Registers: regN, regx, bregN, bregx.
    {
        const DwarfLocValue r = ev({0x53});
        CHECK(r.kind == DwarfLocKind::Register && r.reg == 3);
        const DwarfLocValue rx = ev({0x90, 0x05});
        CHECK(rx.kind == DwarfLocKind::Register && rx.reg == 5);
        const DwarfLocValue b = ev({0x70, 0x70});  // breg0 -16
        CHECK(b.kind == DwarfLocKind::RegSlot && b.reg == 0 &&
              b.offset == -16);
        const DwarfLocValue bx = ev({0x92, 0x05, 0x64});  // bregx 5,-28
        CHECK(bx.kind == DwarfLocKind::RegSlot && bx.reg == 5 &&
              bx.offset == -28);
    }

    // Constants: lit/const family, signed forms, folding.
    {
        CHECK(ev({0x35}).kind == DwarfLocKind::Constant &&
              ev({0x35}).value == 5);
        CHECK(ev({0x08, 0x2a}).value == 42);
        CHECK(ev({0x11, 0x7f}).value == ~uint64_t{0});  // consts -1
        // const1u 3 + const1u 4 -> 7; 5 < 6 -> 1.
        CHECK(ev({0x08, 0x03, 0x08, 0x04, 0x22}).value == 7);
        CHECK(ev({0x35, 0x36, 0x2e}).value == 1);  // lt
        // Stack ops: dup + plus folds 5+5.
        CHECK(ev({0x35, 0x12, 0x22}).value == 10);
    }

    // Addresses: DW_OP_addr (addrSize=4), addrx/constx via debugAddr,
    // GNU_encoded_addr, GNU_addr_index.
    {
        const DwarfLocEvalCtx c4{4, 4, {}};
        const DwarfLocValue a = evalLocExpr(
            std::vector<uint8_t>{0x03, 0x00, 0x20, 0x00, 0x00}, c4);
        CHECK(a.kind == DwarfLocKind::Address && a.value == 0x2000);
        // .debug_addr contribution: index0 -> 0x1000, index1 -> 0x2010
        // (two 4-byte entries).
        const std::vector<uint8_t> tbl = {0x00, 0x10, 0x00, 0x00,
                                          0x10, 0x20, 0x00, 0x00};
        const DwarfLocEvalCtx ct{4, 4, tbl};
        const DwarfLocValue ax = evalLocExpr(
            std::vector<uint8_t>{0xa1, 0x01}, ct);
        CHECK(ax.kind == DwarfLocKind::Address && ax.value == 0x2010);
        const DwarfLocValue cx = evalLocExpr(
            std::vector<uint8_t>{0xa2, 0x00}, ct);
        CHECK(cx.kind == DwarfLocKind::Constant && cx.value == 0x1000);
        const DwarfLocValue gx = evalLocExpr(
            std::vector<uint8_t>{0xfb, 0x01}, ct);
        CHECK(gx.kind == DwarfLocKind::Address && gx.value == 0x2010);
        // Out-of-range index / missing table -> Unknown, not address 0.
        CHECK(evalLocExpr(std::vector<uint8_t>{0xa1, 0x09}, c4).kind ==
              DwarfLocKind::Unknown);
        CHECK(evalLocExpr(std::vector<uint8_t>{0xa1, 0x00}, c4).kind ==
              DwarfLocKind::Unknown);
        // GNU_encoded_addr: fmt uleb + addrSize-byte address.
        const DwarfLocValue ge = evalLocExpr(
            std::vector<uint8_t>{0xf1, 0x00, 0x34, 0x12, 0x00, 0x00}, c4);
        CHECK(ge.kind == DwarfLocKind::Address && ge.value == 0x1234);
    }

    // Implicit bytes and entry_value.
    {
        const DwarfLocValue im = ev({0x9e, 0x02, 0xde, 0xad});
        CHECK(im.kind == DwarfLocKind::Implicit &&
              im.bytes == std::vector<uint8_t>({0xde, 0xad}));
        const DwarfLocValue ent = ev({0xa3, 0x01, 0x53});
        CHECK(ent.kind == DwarfLocKind::Register && ent.reg == 3 &&
              ent.entryValue);
        const DwarfLocValue gent = ev({0xf3, 0x03, 0x91, 0x64, 0x9f});
        CHECK(gent.kind == DwarfLocKind::FrameSlot && gent.offset == -28 &&
              gent.entryValue);
    }

    // Piece composition: reg3[0:4) + fbreg-28[0:4); bit_piece offsets.
    {
        const DwarfLocValue p =
            ev({0x53, 0x93, 0x04, 0x91, 0x64, 0x93, 0x04});
        CHECK(p.kind == DwarfLocKind::Pieces && p.pieces.size() == 2);
        if (p.kind == DwarfLocKind::Pieces && p.pieces.size() == 2) {
            CHECK(p.pieces[0].kind == DwarfLocKind::Register &&
                  p.pieces[0].reg == 3 && p.pieces[0].sizeBits == 32);
            CHECK(p.pieces[1].kind == DwarfLocKind::FrameSlot &&
                  p.pieces[1].offset == -28 &&
                  p.pieces[1].sizeBits == 32);
        }
        const DwarfLocValue bp = ev({0x53, 0x9d, 0x08, 0x04});
        CHECK(bp.kind == DwarfLocKind::Pieces && bp.pieces.size() == 1);
        if (bp.kind == DwarfLocKind::Pieces && !bp.pieces.empty()) {
            CHECK(bp.pieces[0].sizeBits == 8 &&
                  bp.pieces[0].bitOffset == 4);
        }
    }
}

// locEntryForAddr/ForRange/evalLocListAt over a hand-built DwarfLocList:
// two ranged entries, one empty (inverted) range, one default_location.
void testLocEntrySelection() {
    using namespace dc;
    auto E = [](std::initializer_list<uint8_t> b) {
        return std::vector<uint8_t>(b);
    };
    DwarfLocList l;
    l.offset = 0;
    l.version = 5;
    l.entries.push_back({0x1000, 0x1010, E({0x91, 0x70})});  // fbreg -16
    l.entries.push_back({0x1010, 0x1020, E({0x53})});       // reg3
    l.entries.push_back({0x2000, 0x2000, E({0x91, 0x60})});  // empty: skip
    l.entries.push_back({0, ~uint64_t{0}, E({0x91, 0x58})});  // fbreg -40

    // Point queries: first containing range wins; end is exclusive.
    CHECK(locEntryForAddr(l, 0x1000) == &l.entries[0]);
    CHECK(locEntryForAddr(l, 0x100f) == &l.entries[0]);
    CHECK(locEntryForAddr(l, 0x1010) == &l.entries[1]);
    CHECK(locEntryForAddr(l, 0x101f) == &l.entries[1]);
    CHECK(locEntryForAddr(l, 0x1020) == &l.entries[3]);  // default
    CHECK(locEntryForAddr(l, 0x0000) == &l.entries[3]);  // default
    CHECK(locEntryForAddr(l, 0x2000) == &l.entries[3]);  // empty skipped

    // Range queries: whole-window containment, else point fallback.
    CHECK(locEntryForRange(l, 0x1000, 0x1010) == &l.entries[0]);
    CHECK(locEntryForRange(l, 0x1010, 0x1020) == &l.entries[1]);
    CHECK(locEntryForRange(l, 0x1008, 0x1018) == &l.entries[0]);
    CHECK(locEntryForRange(l, 0x5000, 0x6000) == &l.entries[3]);

    // Evaluation through the selection helpers.
    CHECK(evalLocListAt(l, 0x1004, {}).kind == DwarfLocKind::FrameSlot);
    const DwarfLocValue dv = evalLocListAt(l, 0x5000, {});
    CHECK(dv.kind == DwarfLocKind::FrameSlot && dv.offset == -40);
    const DwarfLocValue rv = evalLocListAt(l, 0x1015, {});
    CHECK(rv.kind == DwarfLocKind::Register && rv.reg == 3);

    // A list with no applicable entry yields Unknown.
    DwarfLocList none;
    none.entries.push_back({0x1000, 0x1010, E({0x53})});
    CHECK(evalLocListAt(none, 0x2000, {}).kind ==
          DwarfLocKind::Unknown);
}

// End-to-end: the .debug_loclists fixture decoded by parseDwarfSections
// feeds DwarfInfo::locValueAt — per-address locations for the `spilled`
// variable's loclistx-referenced list.
void testLocValueAt() {
    using namespace dc;
    const Strs ss;
    const auto loclists = makeLoclists();
    const auto addr = makeAddrBare();
    const auto abbrev = makeLoclistxAbbrev(true);
    const auto info = makeLoclistxInfo(true, 0, ss);
    const DwarfInfo di = parseDwarfSections(info, abbrev, ss.b, {},
                                            {}, loclists, addr, {});
    CHECK(di.ok);
    const DwarfLocEvalCtx ctx{4, 4, {}};
    // List at section offset 16 (see makeLoclists): entries decode to
    // fbreg -16/-20/-24/-28/-32/-36 plus a default fbreg -40.
    const DwarfLocValue v1 = di.locValueAt(16, 0x2002, ctx);
    CHECK(v1.kind == DwarfLocKind::FrameSlot && v1.offset == -16);
    const DwarfLocValue v2 = di.locValueAt(16, 0x2014, ctx);
    CHECK(v2.kind == DwarfLocKind::FrameSlot && v2.offset == -24);
    const DwarfLocValue v3 = di.locValueAt(16, 0x200a, ctx);
    CHECK(v3.kind == DwarfLocKind::FrameSlot && v3.offset == -36);
    const DwarfLocValue v4 = di.locValueAt(16, 0x2050, ctx);
    CHECK(v4.kind == DwarfLocKind::FrameSlot && v4.offset == -40);
    // Unknown list offset -> Unknown.
    CHECK(di.locValueAt(999, 0x2000, ctx).kind ==
          DwarfLocKind::Unknown);
}

// ---- DW_AT_location recovery: piece composites + frame-base breg ---------
//
// parseLocExpr projects an evaluated location onto LocSlot (an fbreg
// slot or a register). Two recovery paths this exercises:
// DW_OP_piece/bit_piece composites that provably tile one whole object
// collapse to a slot or a register, and DW_OP_breg of the
// DW_AT_frame_base register converts to an fbreg slot. Split
// composites, partial/wrong-width pieces, bit-offset pieces, and breg
// of other registers stay unsupported.

struct LocExprNames {
    std::vector<uint8_t> str;
    std::unordered_map<std::string, uint32_t> off;
    uint32_t add(const char* s) {
        const auto it = off.find(s);
        if (it != off.end()) return it->second;
        const uint32_t o = static_cast<uint32_t>(str.size());
        for (const char* p = s; *p; ++p)
            str.push_back(static_cast<uint8_t>(*p));
        str.push_back(0);
        off[s] = o;
        return o;
    }
};

struct LocExprVar {
    const char* name;
    int size;                    // 4 -> int DIE, 8 -> long DIE
    std::vector<uint8_t> expr;
};

// Abbrev for the location-recovery tests: CU(1) name/stmt_list/low_pc +
// optional DW_AT_frame_base; subprogram(2) with the usual signature
// attrs + optional DW_AT_frame_base; formal_parameter(3); base_type(4);
// variable(5) with an exprloc location. `fbForm`: 0 = no frame_base,
// 1 = exprloc, 2 = data4 (.debug_loc offset).
std::vector<uint8_t> makeLocExprAbbrev(bool cuFb, bool subFb,
                                       int fbForm) {
    Buf b;
    const auto fbPair = [&](Buf& bb) {
        if (fbForm == 1) pair(bb, 0x40, 0x18);   // frame_base exprloc
        else if (fbForm == 2) pair(bb, 0x40, 0x06);  // frame_base data4
    };
    b.uleb(1); b.uleb(0x11); b.u8(1);                          // compile_unit
    pair(b, 0x03, 0x0e);                                      // name strp
    pair(b, 0x10, 0x17);                                      // stmt_list
    pair(b, 0x11, 0x01);                                      // low_pc addr
    if (cuFb) fbPair(b);
    pair(b, 0, 0);
    b.uleb(2); b.uleb(0x2e); b.u8(1);                          // subprogram
    pair(b, 0x11, 0x01);                                      // low_pc addr
    pair(b, 0x12, 0x06);                                      // high_pc data4
    pair(b, 0x49, 0x13);                                      // type ref4
    pair(b, 0x3a, 0x0b);                                      // decl_file data1
    pair(b, 0x3b, 0x0b);                                      // decl_line data1
    if (subFb) fbPair(b);
    pair(b, 0, 0);
    b.uleb(3); b.uleb(0x05); b.u8(0);                          // formal_parameter
    pair(b, 0x03, 0x0e);                                      // name strp
    pair(b, 0x49, 0x13);                                      // type ref4
    pair(b, 0x02, 0x18);                                      // location exprloc
    pair(b, 0, 0);
    b.uleb(4); b.uleb(0x24); b.u8(0);                          // base_type
    pair(b, 0x03, 0x0e);                                      // name strp
    pair(b, 0x0b, 0x0b);                                      // byte_size data1
    pair(b, 0x3e, 0x0b);                                      // encoding data1
    pair(b, 0, 0);
    b.uleb(5); b.uleb(0x34); b.u8(0);                          // variable
    pair(b, 0x03, 0x0e);                                      // name strp
    pair(b, 0x49, 0x13);                                      // type ref4
    pair(b, 0x02, 0x18);                                      // location exprloc
    pair(b, 0, 0);
    b.uleb(0);
    return b.b;
}

// DWARF4 CU: greet(who:int)->int at [0x2000,0x2020) with int/long base
// types and the caller-supplied variable DIEs. `fbCu`/`fbSub` are the
// DW_AT_frame_base payloads (exprloc bytes when fbForm==1, a .debug_loc
// offset when fbForm==2 — only the CU attribute is emitted for form 2).
std::vector<uint8_t> makeLocExprInfo(LocExprNames& n, int fbForm,
                                     const std::vector<uint8_t>* fbCu,
                                     const std::vector<uint8_t>* fbSub,
                                     const std::vector<LocExprVar>& vars) {
    Buf b;
    const size_t lenAt = b.tell();
    b.u32(0);                                     // unit_length (patched)
    b.u16(4);                                     // version
    b.u32(0);                                     // abbrev offset
    b.u8(4);                                      // addr size
    auto expr = [&](const std::vector<uint8_t>& e) {
        b.uleb(e.size());
        for (uint8_t x : e) b.u8(x);
    };
    auto fbAttr = [&](const std::vector<uint8_t>* fb) {
        if (!fb) return;
        if (fbForm == 1) expr(*fb);
        else b.u32(0);                             // data4: .debug_loc + 0
    };
    // CU DIE: name, stmt_list, low_pc, optional frame_base.
    b.uleb(1);
    b.u32(n.add("test.c"));
    b.u32(0);
    b.u32(0x1000);
    if (fbCu) fbAttr(fbCu);
    const size_t intDie = b.tell();
    b.uleb(4); b.u32(n.add("int")); b.u8(4); b.u8(5);    // int32_t
    const size_t longDie = b.tell();
    b.uleb(4); b.u32(n.add("long")); b.u8(8); b.u8(5);   // int64_t
    b.uleb(2);                                     // subprogram, children
    b.u32(0x2000);                                 // low_pc
    b.u32(0x20);                                   // high_pc offset form
    const size_t retRef = b.tell();
    b.u32(0);                                      // type -> int (patch)
    b.u8(1); b.u8(7);                              // decl_file 1, decl_line 7
    if (fbSub) fbAttr(fbSub);
    b.uleb(3); b.u32(n.add("who"));                // param who
    const size_t whoTy = b.tell();
    b.u32(0);                                      // param type (patch)
    expr({0x91, 0x64});                            // loc: fbreg -28
    std::vector<std::pair<size_t, int>> varTy;
    for (const LocExprVar& v : vars) {
        b.uleb(5); b.u32(n.add(v.name));
        varTy.push_back({b.tell(), v.size});
        b.u32(0);                                  // var type (patch)
        expr(v.expr);
    }
    b.u8(0);                                       // end subprogram children
    b.u8(0);                                       // end CU children
    b.patch32(lenAt, static_cast<uint32_t>(b.tell() - lenAt - 4));
    b.patch32(retRef, static_cast<uint32_t>(intDie));
    b.patch32(whoTy, static_cast<uint32_t>(intDie));
    for (const auto& [at, sz] : varTy)
        b.patch32(at, static_cast<uint32_t>(sz == 8 ? longDie : intDie));
    return b.b;
}

// .debug_loc holding the loclist-form DW_AT_frame_base: one entry
// [0x2000,0x2020) -> `DW_OP_bregx 8, +0` (s0 as frame base), then the
// (0,0) terminator.
std::vector<uint8_t> makeBregFrameBaseLoc() {
    Buf b;
    b.u32(0x2000); b.u32(0x2020);
    b.uleb(3); b.u8(0x92); b.u8(0x08); b.u8(0x00);
    b.u32(0); b.u32(0);
    return b.b;
}

// Locates a named local in a DwarfFunc's locals list.
const dc::DwarfLocal* findLocal(const dc::DwarfFunc& f,
                                const std::string& name) {
    for (const dc::DwarfLocal& l : f.locals)
        if (l.name == name) return &l;
    return nullptr;
}

void testLocExprRecovery() {
    using namespace dc;
    // Expression builders (Buf::sleb keeps the encodings honest).
    auto fb = [](int64_t off) {
        Buf e; e.u8(0x91); e.sleb(off); return e.b;
    };
    auto cat = [](std::vector<uint8_t> a, std::vector<uint8_t> b) {
        a.insert(a.end(), b.begin(), b.end());
        return a;
    };
    const std::vector<uint8_t> piece4 = {0x93, 0x04};
    const std::vector<uint8_t> piece8 = {0x93, 0x08};
    const std::vector<uint8_t> bitp32 = {0x9d, 0x20, 0x00};  // bit_piece 32,0
    const std::vector<uint8_t> reg3 = {0x53};
    const std::vector<uint8_t> reg4 = {0x54};
    // DW_OP_bregx 8,-32 / 9,-40 and the frame_base candidate bregx 8,+0.
    const std::vector<uint8_t> fbBreg8 = {0x92, 0x08, 0x00};
    const std::vector<uint8_t> viaBreg8 = {0x92, 0x08, 0x60};
    const std::vector<uint8_t> viaBreg9 = {0x92, 0x09, 0x58};
    const std::vector<uint8_t> fbCfa = {0x9c};

    const std::vector<LocExprVar> vars = {
        // Single fbreg piece covering the whole int: unwraps to a slot.
        {"piece1", 4, cat(fb(-44), piece4)},
        // Two adjacent fbreg pieces tiling an int64: merges to fbreg -60.
        {"piece2", 8, cat(cat(fb(-60), piece4), cat(fb(-56), piece4))},
        // One register piece covering the whole int64: register local.
        {"samereg", 8, cat(reg3, piece8)},
        // Register + stack split: genuinely composite, stays dropped.
        {"splitmix", 8, cat(cat(reg3, piece4), cat(fb(-64), piece4))},
        // Two different registers: can't name one register, dropped.
        {"tworeg", 8, cat(cat(reg3, piece4), cat(reg4, piece4))},
        // Piece smaller than the type: partial coverage, dropped.
        {"partial", 8, cat(fb(-72), piece4)},
        // bit_piece with zero bit offset is byte-aligned: accepted.
        {"bitp", 4, cat(fb(-84), bitp32)},
        // breg of the frame-base register: fbreg -32 when frame_base
        // names reg 8; dropped otherwise.
        {"viabreg", 4, viaBreg8},
        // breg of a different register: never a frame slot.
        {"viabregbad", 4, viaBreg9},
    };

    auto checkCommon = [](const DwarfInfo& di, bool expectBreg,
                          size_t expectLocals) {
        CHECK(di.ok);
        CHECK(di.funcs.size() == 1);
        const auto it = di.funcs.find(0x2000);
        CHECK(it != di.funcs.end());
        if (it == di.funcs.end()) return;
        const DwarfFunc& f = it->second;
        CHECK(f.locals.size() == expectLocals);
        const DwarfLocal* who = findLocal(f, "who");
        CHECK(who && who->isParam && who->fbreg == -28);
        const DwarfLocal* p1 = findLocal(f, "piece1");
        CHECK(p1 && !p1->isParam && p1->fbreg == -44 && p1->width == 4);
        const DwarfLocal* p2 = findLocal(f, "piece2");
        CHECK(p2 && p2->fbreg == -60 && p2->width == 8);
        const DwarfLocal* sr = findLocal(f, "samereg");
        CHECK(sr && sr->reg == 3 && !sr->isParam);
        CHECK(findLocal(f, "splitmix") == nullptr);
        CHECK(findLocal(f, "tworeg") == nullptr);
        CHECK(findLocal(f, "partial") == nullptr);
        const DwarfLocal* bp = findLocal(f, "bitp");
        CHECK(bp && bp->fbreg == -84);
        const DwarfLocal* vb = findLocal(f, "viabreg");
        CHECK((vb != nullptr) == expectBreg);
        if (vb) CHECK(vb->fbreg == -32);
        CHECK(findLocal(f, "viabregbad") == nullptr);
    };

    LocExprNames n1, n2, n3, n4;
    const auto abbrevFb = makeLocExprAbbrev(true, false, 1);
    const auto abbrevSub = makeLocExprAbbrev(false, true, 1);
    const auto abbrevNone = makeLocExprAbbrev(false, false, 0);
    const auto abbrevLoc = makeLocExprAbbrev(true, false, 2);

    // CU-level exprloc frame_base = bregx 8,+0: breg-of-s0 recovers.
    {
        const auto info = makeLocExprInfo(n1, 1, &fbBreg8, nullptr, vars);
        const DwarfInfo di = parseDwarfSections(info, abbrevFb, n1.str, {},
                                                {}, {}, {}, {}, {});
        checkCommon(di, true, 6);
    }
    // Subprogram-level frame_base wins over an absent CU attribute.
    {
        const auto info = makeLocExprInfo(n2, 1, nullptr, &fbBreg8, vars);
        const DwarfInfo di = parseDwarfSections(info, abbrevSub, n2.str, {},
                                                {}, {}, {}, {}, {});
        checkCommon(di, true, 6);
    }
    // CFA frame base: breg locations stay unsupported (no reg match).
    {
        const auto info = makeLocExprInfo(n3, 1, &fbCfa, nullptr, vars);
        const DwarfInfo di = parseDwarfSections(info, abbrevFb, n3.str, {},
                                                {}, {}, {}, {}, {});
        checkCommon(di, false, 5);
    }
    // No frame_base at all: same degradation.
    {
        const auto info = makeLocExprInfo(n4, 0, nullptr, nullptr, vars);
        const DwarfInfo di = parseDwarfSections(info, abbrevNone, n4.str, {},
                                                {}, {}, {}, {}, {});
        checkCommon(di, false, 5);
    }
    // Loclist-form frame_base (.debug_loc data4): the frame-base list is
    // itself recorded into DwarfInfo::locLists like any DIE-referenced
    // location list.
    {
        LocExprNames n5;
        // fbForm==2: the payload bytes are ignored — a non-null pointer
        // only marks that the CU DIE carries the data4 attribute (=0,
        // the .debug_loc offset of makeBregFrameBaseLoc's list).
        const auto info = makeLocExprInfo(n5, 2, &fbBreg8, nullptr, vars);
        const auto loc = makeBregFrameBaseLoc();
        const DwarfInfo di = parseDwarfSections(info, abbrevLoc, n5.str, {},
                                                {}, {}, {}, loc);
        checkCommon(di, true, 6);
        const DwarfLocList* fl = di.locListAt(0);
        CHECK(fl != nullptr);
        if (fl) CHECK(fl->entries.size() == 1);
    }
}

}  // namespace

// ---- DWARF enum recovery (DW_TAG_enumeration_type/enumerator) ----------
//
// String pool for the enum CU.
struct EnumStrs {
    std::vector<uint8_t> b;
    uint32_t cuC = 0, integer = 0, uchar = 0;
    uint32_t colorT = 0, signedT = 0, u8T = 0, emptyT = 0, seqT = 0;
    uint32_t unusedT = 0, st = 0, pick = 0;
    uint32_t red = 0, green = 0, blue = 0, neg = 0, zero = 0, big = 0;
    uint32_t lo = 0, hi = 0, a = 0, bb = 0, c = 0, x = 0, q = 0;
    uint32_t s = 0, p = 0, e = 0;
    EnumStrs() {
        auto add = [&](const char* str) {
            const uint32_t off = static_cast<uint32_t>(b.size());
            for (const char* q = str; *q; ++q)
                b.push_back(static_cast<uint8_t>(*q));
            b.push_back(0);
            return off;
        };
        cuC = add("cu.c"); integer = add("int"); uchar = add("unsigned char");
        colorT = add("Color"); signedT = add("Signed"); u8T = add("U8");
        emptyT = add("Empty"); seqT = add("Seq"); unusedT = add("Unused");
        st = add("S"); pick = add("pick");
        red = add("RED"); green = add("GREEN"); blue = add("BLUE");
        neg = add("NEG"); zero = add("ZERO"); big = add("BIG");
        lo = add("LO"); hi = add("HI");
        a = add("A"); bb = add("B"); c = add("C"); x = add("X"); q = add("Q");
        s = add("s"); p = add("p"); e = add("e");
    }
};

// Abbrev table for the enum CU (DWARF4):
//   1 compile_unit(children)     2 base_type
//   3 pointer_type(type)         4 enumeration_type(children,name,size,type)
//   5 enumeration_type(children,name,size)   (no DW_AT_type)
//   6 enumeration_type(children,size,type)   (anonymous)
//   7 enumerator(name,const_value sdata)
//   8 enumerator(name,const_value data1)
//   9 enumerator(name,const_value data2)
//  10 enumerator(name)                     (implicit value)
//  11 structure_type(children,name,size)  12 member(name,type,loc)
//  13 subprogram(children)                14 formal_parameter
std::vector<uint8_t> makeEnumAbbrev() {
    Buf b;
    b.uleb(1); b.uleb(0x11); b.u8(1);                    // compile_unit
    pair(b, 0x03, 0x0e);                                 // name strp
    pair(b, 0, 0);
    b.uleb(2); b.uleb(0x24); b.u8(0);                    // base_type
    pair(b, 0x03, 0x0e); pair(b, 0x0b, 0x0b);            // name, byte_size
    pair(b, 0x3e, 0x0b);                                 // encoding
    pair(b, 0, 0);
    b.uleb(3); b.uleb(0x0f); b.u8(0);                    // pointer_type
    pair(b, 0x49, 0x13);                                 // type ref4
    pair(b, 0, 0);
    b.uleb(4); b.uleb(0x04); b.u8(1);                    // enumeration_type
    pair(b, 0x03, 0x0e); pair(b, 0x0b, 0x0b);            // name, byte_size
    pair(b, 0x49, 0x13);                                 // type ref4
    pair(b, 0, 0);
    b.uleb(5); b.uleb(0x04); b.u8(1);                    // enumeration_type
    pair(b, 0x03, 0x0e); pair(b, 0x0b, 0x0b);
    pair(b, 0, 0);
    b.uleb(6); b.uleb(0x04); b.u8(1);                    // enumeration_type
    pair(b, 0x0b, 0x0b); pair(b, 0x49, 0x13);            // size, type
    pair(b, 0, 0);
    b.uleb(7); b.uleb(0x28); b.u8(0);                    // enumerator sdata
    pair(b, 0x03, 0x0e); pair(b, 0x1c, 0x0d);
    pair(b, 0, 0);
    b.uleb(8); b.uleb(0x28); b.u8(0);                    // enumerator data1
    pair(b, 0x03, 0x0e); pair(b, 0x1c, 0x0b);
    pair(b, 0, 0);
    b.uleb(9); b.uleb(0x28); b.u8(0);                    // enumerator data2
    pair(b, 0x03, 0x0e); pair(b, 0x1c, 0x05);
    pair(b, 0, 0);
    b.uleb(10); b.uleb(0x28); b.u8(0);                   // enumerator implicit
    pair(b, 0x03, 0x0e);
    pair(b, 0, 0);
    b.uleb(11); b.uleb(0x13); b.u8(1);                   // structure_type
    pair(b, 0x03, 0x0e); pair(b, 0x0b, 0x0b);
    pair(b, 0, 0);
    b.uleb(12); b.uleb(0x0d); b.u8(0);                   // member
    pair(b, 0x03, 0x0e); pair(b, 0x49, 0x13); pair(b, 0x38, 0x0b);
    pair(b, 0, 0);
    b.uleb(13); b.uleb(0x2e); b.u8(1);                   // subprogram
    pair(b, 0x11, 0x01); pair(b, 0x12, 0x06); pair(b, 0x49, 0x13);
    pair(b, 0, 0);
    b.uleb(14); b.uleb(0x05); b.u8(0);                   // formal_parameter
    pair(b, 0x03, 0x0e); pair(b, 0x49, 0x13); pair(b, 0x02, 0x18);
    pair(b, 0, 0);
    b.uleb(0);
    return b.b;
}

// One CU (RV32): base types int/unsigned char; enums Color{RED=0,
// GREEN=1, BLUE=2}, Signed{NEG=-5, ZERO=0, BIG=300}, U8{LO=0, HI=200},
// Empty (memberless), Seq{A,B,C implicit}, Unused{Q=9}, and an anonymous
// enum; struct S { Color c@0; Signed s@4 }; Signed *; and
// pick(Color c, Signed *p, Empty e) -> Color at [0x2000,0x2020).
std::vector<uint8_t> makeEnumInfo(const EnumStrs& ss) {
    Buf b;
    const size_t lenAt = b.tell();
    b.u32(0); b.u16(4); b.u32(0); b.u8(4);               // v4 header
    b.uleb(1); b.u32(ss.cuC);                            // CU DIE
    const size_t intDie = b.tell();
    b.uleb(2); b.u32(ss.integer); b.u8(4); b.u8(5);      // int
    const size_t ucharDie = b.tell();
    b.uleb(2); b.u32(ss.uchar); b.u8(1); b.u8(8);        // unsigned char
    const size_t colorDie = b.tell();
    b.uleb(4); b.u32(ss.colorT); b.u8(4);
    const size_t colorTy = b.tell(); b.u32(0);           // -> int
    b.uleb(8); b.u32(ss.red); b.u8(0);
    b.uleb(8); b.u32(ss.green); b.u8(1);
    b.uleb(8); b.u32(ss.blue); b.u8(2);
    b.u8(0);                                             // end Color
    const size_t signedDie = b.tell();
    b.uleb(4); b.u32(ss.signedT); b.u8(4);
    const size_t signedTy = b.tell(); b.u32(0);          // -> int
    b.uleb(7); b.u32(ss.neg); b.sleb(-5);                // NEG = -5
    b.uleb(8); b.u32(ss.zero); b.u8(0);                  // ZERO = 0
    b.uleb(9); b.u32(ss.big); b.u16(300);                // BIG = 300
    b.u8(0);                                             // end Signed
    const size_t u8Die = b.tell();
    b.uleb(4); b.u32(ss.u8T); b.u8(1);
    const size_t u8Ty = b.tell(); b.u32(0);              // -> unsigned char
    b.uleb(8); b.u32(ss.lo); b.u8(0);                    // LO = 0
    b.uleb(8); b.u32(ss.hi); b.u8(200);                  // HI = 200
    b.u8(0);                                             // end U8
    const size_t emptyDie = b.tell();
    b.uleb(5); b.u32(ss.emptyT); b.u8(4);                // Empty (no type)
    b.u8(0);                                             // no enumerator children
    const size_t seqDie = b.tell();
    b.uleb(4); b.u32(ss.seqT); b.u8(4);
    const size_t seqTy = b.tell(); b.u32(0);             // -> int
    b.uleb(10); b.u32(ss.a);                             // A = 0 implicit
    b.uleb(10); b.u32(ss.bb);                            // B = 1 implicit
    b.uleb(10); b.u32(ss.c);                             // C = 2 implicit
    b.u8(0);                                             // end Seq
    const size_t unusedDie = b.tell();
    b.uleb(4); b.u32(ss.unusedT); b.u8(4);
    const size_t unusedTy = b.tell(); b.u32(0);          // -> int
    b.uleb(8); b.u32(ss.q); b.u8(9);                     // Q = 9
    b.u8(0);                                             // end Unused
    const size_t anonDie = b.tell();                     // anonymous enum
    b.uleb(6); b.u8(4);
    const size_t anonTy = b.tell(); b.u32(0);            // -> int
    b.uleb(8); b.u32(ss.x); b.u8(7);                     // X = 7
    b.u8(0);                                             // end anonymous
    const size_t stDie = b.tell();
    b.uleb(11); b.u32(ss.st); b.u8(8);                   // struct S
    b.uleb(12); b.u32(ss.c);                             // member c
    const size_t mcTy = b.tell(); b.u32(0);              // -> Color
    b.u8(0);                                             // @0
    b.uleb(12); b.u32(ss.s);                             // member s
    const size_t msTy = b.tell(); b.u32(0);              // -> Signed
    b.u8(4);                                             // @4
    b.u8(0);                                             // end S children
    const size_t sPtrDie = b.tell();                     // Signed *
    b.uleb(3);
    const size_t sPtrRef = b.tell(); b.u32(0);
    // pick(Color c, Signed *p, Empty e) -> Color at [0x2000,0x2020)
    b.uleb(13); b.u32(0x2000); b.u32(0x20);
    const size_t retTy = b.tell(); b.u32(0);             // -> Color
    b.uleb(14); b.u32(ss.c);
    const size_t pcTy = b.tell(); b.u32(0);              // -> Color
    b.uleb(2); b.u8(0x91); b.u8(0x64);                   // loc: fbreg -28
    b.uleb(14); b.u32(ss.p);
    const size_t ppTy = b.tell(); b.u32(0);              // -> Signed*
    b.uleb(2); b.u8(0x91); b.u8(0x64);
    b.uleb(14); b.u32(ss.e);
    const size_t peTy = b.tell(); b.u32(0);              // -> Empty
    b.uleb(2); b.u8(0x91); b.u8(0x64);
    b.u8(0);                                             // end pick children
    b.u8(0);                                             // end CU children
    b.patch32(lenAt, static_cast<uint32_t>(b.tell() - lenAt - 4));
    b.patch32(colorTy, static_cast<uint32_t>(intDie));
    b.patch32(signedTy, static_cast<uint32_t>(intDie));
    b.patch32(u8Ty, static_cast<uint32_t>(ucharDie));
    b.patch32(seqTy, static_cast<uint32_t>(intDie));
    b.patch32(unusedTy, static_cast<uint32_t>(intDie));
    b.patch32(anonTy, static_cast<uint32_t>(intDie));
    b.patch32(mcTy, static_cast<uint32_t>(colorDie));
    b.patch32(msTy, static_cast<uint32_t>(signedDie));
    b.patch32(sPtrRef, static_cast<uint32_t>(signedDie));
    b.patch32(retTy, static_cast<uint32_t>(colorDie));
    b.patch32(pcTy, static_cast<uint32_t>(colorDie));
    b.patch32(ppTy, static_cast<uint32_t>(sPtrDie));
    b.patch32(peTy, static_cast<uint32_t>(emptyDie));
    (void)ucharDie; (void)stDie; (void)anonDie;
    (void)u8Die; (void)seqDie; (void)unusedDie;
    return b.b;
}

const dc::DwarfEnum* findEnum(const dc::DwarfTypes& types,
                              const std::string& name) {
    const auto it = types.enums.find(name);
    return it == types.enums.end() ? nullptr : &it->second;
}

void checkEnumValues(const dc::DwarfEnum& e, size_t n,
                     const char* const* names, const int64_t* values) {
    CHECK(e.members.size() == n);
    if (e.members.size() != n) return;
    for (size_t i = 0; i < n; ++i) {
        CHECK(e.members[i].name == names[i]);
        CHECK(e.members[i].value == values[i]);
    }
}

void testDwarfEnums() {
    using namespace dc;
    const EnumStrs ss;
    const auto abbrev = makeEnumAbbrev();
    const auto info = makeEnumInfo(ss);
    const DwarfInfo di = parseDwarfSections(info, abbrev, ss.b, {});
    CHECK(di.ok);

    // DwarfTypes::enums: named enums with enumerators only — memberless
    // (Empty) and anonymous enums are not recorded.
    CHECK(di.types.enums.size() == 5);
    const DwarfEnum* color = findEnum(di.types, "Color");
    const DwarfEnum* signedE = findEnum(di.types, "Signed");
    const DwarfEnum* u8 = findEnum(di.types, "U8");
    const DwarfEnum* seq = findEnum(di.types, "Seq");
    const DwarfEnum* unused = findEnum(di.types, "Unused");
    CHECK(color != nullptr);
    CHECK(signedE != nullptr);
    CHECK(u8 != nullptr);
    CHECK(seq != nullptr);
    CHECK(unused != nullptr);
    CHECK(findEnum(di.types, "Empty") == nullptr);
    if (!color || !signedE || !u8 || !seq || !unused) return;

    CHECK(color->byteSize == 4);
    CHECK(color->underlying == "int32_t");
    {
        const char* names[] = {"RED", "GREEN", "BLUE"};
        const int64_t values[] = {0, 1, 2};
        checkEnumValues(*color, 3, names, values);
    }
    CHECK(signedE->byteSize == 4);
    CHECK(signedE->underlying == "int32_t");
    {
        // sdata -5, data1 0, data2 300 across mixed const_value forms.
        const char* names[] = {"NEG", "ZERO", "BIG"};
        const int64_t values[] = {-5, 0, 300};
        checkEnumValues(*signedE, 3, names, values);
    }
    CHECK(u8->byteSize == 1);
    CHECK(u8->underlying == "uint8_t");   // via DW_AT_type -> unsigned char
    {
        // data1 200 decodes unsigned (255 would be -1 signed).
        const char* names[] = {"LO", "HI"};
        const int64_t values[] = {0, 200};
        checkEnumValues(*u8, 2, names, values);
    }
    CHECK(seq->underlying == "int32_t");
    {
        // Absent DW_AT_const_value: implicit previous + 1 sequence.
        const char* names[] = {"A", "B", "C"};
        const int64_t values[] = {0, 1, 2};
        checkEnumValues(*seq, 3, names, values);
    }
    {
        const char* names[] = {"Q"};
        const int64_t values[] = {9};
        checkEnumValues(*unused, 1, names, values);
    }

    // Enums are not aggregates: byName still excludes them, but the
    // enum TypeIds intern into the lattice for member-type references.
    CHECK(di.types.find("Color") == nullptr);

    // Signature recovery: enum params/return print `enum Name`,
    // pointer-to-enum prints `enum Name *`, and the memberless Empty
    // degrades to its byte_size-derived integer.
    const auto fit = di.funcs.find(0x2000);
    CHECK(fit != di.funcs.end());
    if (fit == di.funcs.end()) return;
    const DwarfFunc& f = fit->second;
    CHECK(f.hasRetType);
    CHECK(f.retType == "enum Color");
    CHECK(f.params.size() == 3);
    if (f.params.size() != 3) return;
    CHECK(f.params[0].name == "C");  // str pool "C" (member A/B/C names)
    CHECK(f.params[0].type == "enum Color");
    CHECK(f.params[1].name == "p");
    CHECK(f.params[1].type == "enum Signed *");
    CHECK(f.params[2].name == "e");
    CHECK(f.params[2].type == "int32_t");

    // Aggregate member types carry the enum spelling too.
    const DwarfClassInfo* sInfo = nullptr;
    for (const auto& c : di.classes)
        if (c.name == "S") sInfo = &c;
    CHECK(sInfo != nullptr);
    if (sInfo) {
        CHECK(sInfo->members.size() == 2);
        if (sInfo->members.size() == 2) {
            CHECK(sInfo->members[0].type == "enum Color");
            CHECK(sInfo->members[1].type == "enum Signed");
        }
    }

    // Emit integration: the same spellings drive `enum Tag { ... };`
    // declarations at program scope — but only for enums a recovered
    // type actually references (Unused stays unemitted).
    dc::ElfFile emptyElf;
    dc::Function fn;
    fn.name = "pick";
    fn.address = 0x1000;
    fn.entry = 0;
    dc::BasicBlock blk;
    blk.id = 0;
    blk.start = 0x1000;
    blk.end = 0x1008;
    blk.stmts.push_back(
        dc::Stmt::makeAssign(dc::rv::A0, dc::Expr::makeImm(7)));
    blk.term.kind = dc::TermKind::Return;
    blk.term.retVal = dc::Expr::makeReg(dc::rv::A0);
    fn.blocks.push_back(blk);
    std::vector<dc::Function> fns = {fn};

    dc::TypeOverrides ov;
    dc::SigOverride so;
    so.returnsValue = true;
    so.hasRetType = true;
    so.retType = "enum Color";
    so.hasParams = true;
    so.params = {"enum Color", "enum Signed *", "int32_t"};
    ov[0x1000] = so;

    dc::FnFrameSlots fs;
    dc::FrameSlot mode{-16, "mode", "enum U8", 1, false};
    fs[0x1000] = {mode};

    dc::StructOverrides stos;
    dc::StructOverride cfg;
    cfg.name = "cfg";
    cfg.members = {{"kind", 0, 4, "enum Seq", -1, 0}};
    stos[0x1000][dc::rv::A1] = cfg;

    const std::string prog = dc::emitProgram(
        fns, emptyElf, true, &ov, &stos, nullptr, &fs, nullptr, nullptr,
        nullptr, dc::rv32Arch(), nullptr, nullptr, nullptr,
        &di.types).text;
    CHECK(prog.find("enum Color {") != std::string::npos);
    CHECK(prog.find("RED = 0,") != std::string::npos);
    CHECK(prog.find("GREEN = 1,") != std::string::npos);
    CHECK(prog.find("enum Signed {") != std::string::npos);
    CHECK(prog.find("NEG = -5,") != std::string::npos);
    CHECK(prog.find("BIG = 300,") != std::string::npos);
    CHECK(prog.find("enum U8 {") != std::string::npos);
    CHECK(prog.find("HI = 200,") != std::string::npos);
    CHECK(prog.find("enum Seq {") != std::string::npos);
    CHECK(prog.find("enum Unused") == std::string::npos);
    CHECK(prog.find("enum Empty") == std::string::npos);
    CHECK(prog.find("enum Color pick(") != std::string::npos);
    CHECK(prog.find("enum Signed * a1") != std::string::npos);
}

// ---- anonymous aggregate member-layout recovery -------------------------
//
// `struct { int a; int b; } *p` parameters and by-value anonymous-struct
// locals carry full member layouts in DWARF but no DW_AT_name. The parser
// must still recover structName/structMembers (synthetic `__anon_<off>`
// tag) so the emitter's struct-override/frame-slot paths can print
// `p->a` / `v.b` member names.

struct AnonStrs {
    std::vector<uint8_t> b;
    uint32_t cuC = 0, integer = 0, p = 0, v = 0;
    uint32_t a = 0, bb = 0, x = 0, y = 0;
    AnonStrs() {
        auto add = [&](const char* s) {
            const uint32_t off = static_cast<uint32_t>(b.size());
            for (const char* q = s; *q; ++q)
                b.push_back(static_cast<uint8_t>(*q));
            b.push_back(0);
            return off;
        };
        cuC = add("cu.c"); integer = add("int");
        p = add("p"); v = add("v");
        a = add("a"); bb = add("b"); x = add("x"); y = add("y");
    }
};

// Abbrev table (DWARF4):
//   1 compile_unit(children): name strp
//   2 base_type: name strp, byte_size data1, encoding data1
//   3 pointer_type: type ref4
//   4 structure_type(children): byte_size data1   (NO name attr)
//   5 member: name strp, type ref4, data_member_location data1
//   6 subprogram(children): low_pc addr, high_pc data4
//   7 formal_parameter: name strp, type ref4
//   8 variable: name strp, type ref4, location exprloc
std::vector<uint8_t> makeAnonAbbrev() {
    Buf b;
    b.uleb(1); b.uleb(0x11); b.u8(1);
    pair(b, 0x03, 0x0e);                                 // name strp
    pair(b, 0, 0);
    b.uleb(2); b.uleb(0x24); b.u8(0);                    // base_type
    pair(b, 0x03, 0x0e); pair(b, 0x0b, 0x0b); pair(b, 0x3e, 0x0b);
    pair(b, 0, 0);
    b.uleb(3); b.uleb(0x0f); b.u8(0);                    // pointer_type
    pair(b, 0x49, 0x13);                                 // type ref4
    pair(b, 0, 0);
    b.uleb(4); b.uleb(0x13); b.u8(1);                    // structure_type
    pair(b, 0x0b, 0x0b);                                 // byte_size data1
    pair(b, 0, 0);
    b.uleb(5); b.uleb(0x0d); b.u8(0);                    // member
    pair(b, 0x03, 0x0e); pair(b, 0x49, 0x13); pair(b, 0x38, 0x0b);
    pair(b, 0, 0);
    b.uleb(6); b.uleb(0x2e); b.u8(1);                    // subprogram
    pair(b, 0x11, 0x01); pair(b, 0x12, 0x06);            // low_pc, high_pc
    pair(b, 0, 0);
    b.uleb(7); b.uleb(0x05); b.u8(0);                    // formal_parameter
    pair(b, 0x03, 0x0e); pair(b, 0x49, 0x13);
    pair(b, 0, 0);
    b.uleb(8); b.uleb(0x34); b.u8(0);                    // variable
    pair(b, 0x03, 0x0e); pair(b, 0x49, 0x13); pair(b, 0x02, 0x18);
    pair(b, 0, 0);
    b.uleb(0);
    return b.b;
}

// One CU (RV32): int base type; anonymous struct S1 { int a@0; int b@4 }
// size 8; S1* ; anonymous struct S2 { int x@0; int y@4 } size 8.
// subprogram at [0x2000,0x2020): param `p` : S1*, variable `v` : S2 at
// fbreg -32.
std::vector<uint8_t> makeAnonInfo(const AnonStrs& ss) {
    Buf b;
    const size_t lenAt = b.tell();
    b.u32(0); b.u16(4); b.u32(0); b.u8(4);               // v4 header
    b.uleb(1); b.u32(ss.cuC);                            // CU DIE
    const size_t intDie = b.tell();
    b.uleb(2); b.u32(ss.integer); b.u8(4); b.u8(5);      // int
    // Anonymous struct S1 { int a@0; int b@4 } size 8.
    const size_t s1Die = b.tell();
    b.uleb(4); b.u8(8);
    b.uleb(5); b.u32(ss.a); b.u32(static_cast<uint32_t>(intDie)); b.u8(0);
    b.uleb(5); b.u32(ss.bb); b.u32(static_cast<uint32_t>(intDie)); b.u8(4);
    b.u8(0);                                             // end S1 children
    // S1 *
    const size_t ptrDie = b.tell();
    b.uleb(3);
    const size_t ptrRef = b.tell(); b.u32(0);
    // Anonymous struct S2 { int x@0; int y@4 } size 8.
    const size_t s2Die = b.tell();
    b.uleb(4); b.u8(8);
    b.uleb(5); b.u32(ss.x); b.u32(static_cast<uint32_t>(intDie)); b.u8(0);
    b.uleb(5); b.u32(ss.y); b.u32(static_cast<uint32_t>(intDie)); b.u8(4);
    b.u8(0);                                             // end S2 children
    // subprogram greet @ [0x2000, 0x2020), void return.
    b.uleb(6);
    b.u32(0x2000); b.u32(0x20);
    b.uleb(7); b.u32(ss.p);                              // param p
    const size_t pTy = b.tell(); b.u32(0);               // -> S1* (patch)
    b.uleb(8); b.u32(ss.v);                              // var v
    const size_t vTy = b.tell(); b.u32(0);               // -> S2 (patch)
    b.uleb(2); b.u8(0x91); b.u8(0x60);                   // loc: fbreg -32
    b.u8(0);                                             // end subprogram
    b.u8(0);                                             // end CU
    b.patch32(lenAt, static_cast<uint32_t>(b.tell() - lenAt - 4));
    b.patch32(ptrRef, static_cast<uint32_t>(s1Die));
    b.patch32(pTy, static_cast<uint32_t>(ptrDie));
    b.patch32(vTy, static_cast<uint32_t>(s2Die));
    (void)s2Die;
    return b.b;
}

void testAnonAggregates() {
    using namespace dc;
    const AnonStrs ss;
    const auto abbrev = makeAnonAbbrev();
    const auto info = makeAnonInfo(ss);
    const DwarfInfo di = parseDwarfSections(info, abbrev, ss.b, {},
                                            {}, {}, {}, {});
    CHECK(di.ok);
    const auto it = di.funcs.find(0x2000);
    CHECK(it != di.funcs.end());
    if (it == di.funcs.end()) return;
    const DwarfFunc& f = it->second;

    // Param `p`: pointer to anonymous struct -> int32_t * spelling plus a
    // synthetic __anon tag and the two member layouts.
    CHECK(f.params.size() == 1);
    if (!f.params.empty()) {
        const DwarfParam& p = f.params[0];
        CHECK(p.name == "p");
        CHECK(p.type == "int32_t *");
        CHECK(p.structName.rfind("__anon_", 0) == 0);
        CHECK(p.structMembers.size() == 2);
        if (p.structMembers.size() == 2) {
            CHECK(p.structMembers[0].name == "a");
            CHECK(p.structMembers[0].offset == 0);
            CHECK(p.structMembers[0].type == "int32_t");
            CHECK(p.structMembers[0].width == 4);
            CHECK(p.structMembers[1].name == "b");
            CHECK(p.structMembers[1].offset == 4);
        }
    }

    // Local `v`: by-value anonymous struct -> struct __anon_N spelling,
    // member layout, fbreg home slot.
    const DwarfLocal* lv = nullptr;
    for (const DwarfLocal& l : f.locals)
        if (l.name == "v") lv = &l;
    CHECK(lv != nullptr);
    if (lv) {
        CHECK(lv->type.rfind("struct __anon_", 0) == 0);
        CHECK(lv->structName.rfind("__anon_", 0) == 0);
        CHECK(lv->fbreg == -32);
        CHECK(lv->width == 8);
        CHECK(lv->structMembers.size() == 2);
        if (lv->structMembers.size() == 2) {
            CHECK(lv->structMembers[0].name == "x");
            CHECK(lv->structMembers[1].name == "y");
        }
        // Distinct DIEs must not share the synthetic tag.
        if (!f.params.empty())
            CHECK(lv->structName != f.params[0].structName);
    }
}

// ---- DWARF typedef recovery (DW_TAG_typedef) ------------------------------
//
// String pool for the typedef CU.
struct TypedefStrs {
    std::vector<uint8_t> b;
    uint32_t cuC = 0, u32n = 0, i32n = 0;
    uint32_t myHandle = 0, handleAlias = 0, bufPtr = 0, colorT = 0, te = 0;
    uint32_t red = 0, useIt = 0, h = 0, a = 0, bp = 0, e = 0, v = 0;
    TypedefStrs() {
        auto add = [&](const char* s) {
            const uint32_t off = static_cast<uint32_t>(b.size());
            for (const char* q = s; *q; ++q)
                b.push_back(static_cast<uint8_t>(*q));
            b.push_back(0);
            return off;
        };
        cuC = add("cu.c"); u32n = add("unsigned int"); i32n = add("int");
        myHandle = add("my_handle"); handleAlias = add("handle_alias");
        bufPtr = add("buf_ptr"); colorT = add("Color"); te = add("te");
        red = add("RED"); useIt = add("use_it");
        h = add("h"); a = add("a"); bp = add("bp"); e = add("e"); v = add("v");
    }
};

// Abbrev table for the typedef CU (DWARF4):
//   1 compile_unit(children): name strp
//   2 base_type: name strp, byte_size data1, encoding data1
//   3 pointer_type: type ref4
//   4 typedef_type: name strp, type ref4          (DW_TAG_typedef 0x16)
//   5 enumeration_type(children,name,size,type)
//   6 enumerator(name,const_value data1)
//   7 subprogram(children): low_pc addr, high_pc data4, type ref4
//   8 formal_parameter: name strp, type ref4, location exprloc
//   9 variable: name strp, type ref4, location exprloc
std::vector<uint8_t> makeTypedefAbbrev() {
    Buf b;
    b.uleb(1); b.uleb(0x11); b.u8(1);                    // compile_unit
    pair(b, 0x03, 0x0e); pair(b, 0, 0);
    b.uleb(2); b.uleb(0x24); b.u8(0);                    // base_type
    pair(b, 0x03, 0x0e); pair(b, 0x0b, 0x0b); pair(b, 0x3e, 0x0b);
    pair(b, 0, 0);
    b.uleb(3); b.uleb(0x0f); b.u8(0);                    // pointer_type
    pair(b, 0x49, 0x13); pair(b, 0, 0);
    b.uleb(4); b.uleb(0x16); b.u8(0);                    // typedef_type
    pair(b, 0x03, 0x0e); pair(b, 0x49, 0x13); pair(b, 0, 0);
    b.uleb(5); b.uleb(0x04); b.u8(1);                    // enumeration_type
    pair(b, 0x03, 0x0e); pair(b, 0x0b, 0x0b); pair(b, 0x49, 0x13);
    pair(b, 0, 0);
    b.uleb(6); b.uleb(0x28); b.u8(0);                    // enumerator data1
    pair(b, 0x03, 0x0e); pair(b, 0x1c, 0x0b); pair(b, 0, 0);
    b.uleb(7); b.uleb(0x2e); b.u8(1);                    // subprogram
    pair(b, 0x11, 0x01); pair(b, 0x12, 0x06); pair(b, 0x49, 0x13);
    pair(b, 0, 0);
    b.uleb(8); b.uleb(0x05); b.u8(0);                    // formal_parameter
    pair(b, 0x03, 0x0e); pair(b, 0x49, 0x13); pair(b, 0x02, 0x18);
    pair(b, 0, 0);
    b.uleb(9); b.uleb(0x34); b.u8(0);                    // variable
    pair(b, 0x03, 0x0e); pair(b, 0x49, 0x13); pair(b, 0x02, 0x18);
    pair(b, 0, 0);
    b.uleb(0);
    return b.b;
}

// One CU (RV32): base types unsigned int/int; typedefs my_handle->u32,
// handle_alias->my_handle (chain), buf_ptr->int* (pointer target stays
// canonical), te->enum Color{RED}; subprogram use_it(my_handle h,
// handle_alias a, buf_ptr bp, te e) -> my_handle at [0x2000,0x2020) plus
// local v : my_handle at fbreg -32.
std::vector<uint8_t> makeTypedefInfo(const TypedefStrs& ss) {
    Buf b;
    const size_t lenAt = b.tell();
    b.u32(0); b.u16(4); b.u32(0); b.u8(4);               // v4 header
    b.uleb(1); b.u32(ss.cuC);                            // CU DIE
    const size_t u32Die = b.tell();
    b.uleb(2); b.u32(ss.u32n); b.u8(4); b.u8(7);         // unsigned int
    const size_t i32Die = b.tell();
    b.uleb(2); b.u32(ss.i32n); b.u8(4); b.u8(5);         // int
    const size_t mhDie = b.tell();                       // typedef my_handle
    b.uleb(4); b.u32(ss.myHandle);
    const size_t mhTy = b.tell(); b.u32(0);              // -> u32
    const size_t haDie = b.tell();                       // typedef handle_alias
    b.uleb(4); b.u32(ss.handleAlias);
    const size_t haTy = b.tell(); b.u32(0);              // -> my_handle
    const size_t bpPtrDie = b.tell();                    // int *
    b.uleb(3);
    const size_t bpPtrRef = b.tell(); b.u32(0);          // -> int
    const size_t bpDie = b.tell();                       // typedef buf_ptr
    b.uleb(4); b.u32(ss.bufPtr);
    const size_t bpTy = b.tell(); b.u32(0);              // -> int*
    const size_t colorDie = b.tell();                    // enum Color
    b.uleb(5); b.u32(ss.colorT); b.u8(4);
    const size_t colorTy = b.tell(); b.u32(0);           // -> int
    b.uleb(6); b.u32(ss.red); b.u8(0);                   // RED = 0
    b.u8(0);                                             // end Color
    const size_t teDie = b.tell();                       // typedef te
    b.uleb(4); b.u32(ss.te);
    const size_t teTy = b.tell(); b.u32(0);              // -> Color
    // use_it(my_handle h, handle_alias a, buf_ptr bp, te e) -> my_handle
    b.uleb(7); b.u32(0x2000); b.u32(0x20);
    const size_t retTy = b.tell(); b.u32(0);             // -> my_handle
    b.uleb(8); b.u32(ss.h);
    const size_t phTy = b.tell(); b.u32(0);              // -> my_handle
    b.uleb(2); b.u8(0x91); b.u8(0x64);                   // loc: fbreg -28
    b.uleb(8); b.u32(ss.a);
    const size_t paTy = b.tell(); b.u32(0);              // -> handle_alias
    b.uleb(2); b.u8(0x91); b.u8(0x68);
    b.uleb(8); b.u32(ss.bp);
    const size_t pbpTy = b.tell(); b.u32(0);             // -> buf_ptr
    b.uleb(2); b.u8(0x91); b.u8(0x6c);
    b.uleb(8); b.u32(ss.e);
    const size_t peTy = b.tell(); b.u32(0);              // -> te
    b.uleb(2); b.u8(0x91); b.u8(0x70);
    // local v : my_handle at fbreg -32
    b.uleb(9); b.u32(ss.v);
    const size_t vTy = b.tell(); b.u32(0);               // -> my_handle
    b.uleb(2); b.u8(0x91); b.u8(0x60);
    b.u8(0);                                             // end use_it
    b.u8(0);                                             // end CU
    b.patch32(lenAt, static_cast<uint32_t>(b.tell() - lenAt - 4));
    b.patch32(mhTy, static_cast<uint32_t>(u32Die));
    b.patch32(haTy, static_cast<uint32_t>(mhDie));
    b.patch32(bpPtrRef, static_cast<uint32_t>(i32Die));
    b.patch32(bpTy, static_cast<uint32_t>(bpPtrDie));
    b.patch32(colorTy, static_cast<uint32_t>(i32Die));
    b.patch32(teTy, static_cast<uint32_t>(colorDie));
    b.patch32(retTy, static_cast<uint32_t>(mhDie));
    b.patch32(phTy, static_cast<uint32_t>(mhDie));
    b.patch32(paTy, static_cast<uint32_t>(haDie));
    b.patch32(pbpTy, static_cast<uint32_t>(bpDie));
    b.patch32(peTy, static_cast<uint32_t>(teDie));
    b.patch32(vTy, static_cast<uint32_t>(mhDie));
    return b.b;
}

void testDwarfTypedefs() {
    using namespace dc;
    const TypedefStrs ss;
    const auto abbrev = makeTypedefAbbrev();
    const auto info = makeTypedefInfo(ss);
    const DwarfInfo di = parseDwarfSections(info, abbrev, ss.b, {},
                                            {}, {}, {}, {});
    CHECK(di.ok);

    // DwarfTypes::typedefs: every named typedef recorded with its
    // underlying spelling — chains keep the alias, pointer targets keep
    // the canonical spelling.
    CHECK(di.types.typedefs.size() == 4);
    const auto td = [&](const char* n) -> const DwarfTypedef* {
        const auto it = di.types.typedefs.find(n);
        return it == di.types.typedefs.end() ? nullptr : &it->second;
    };
    const DwarfTypedef* mh = td("my_handle");
    const DwarfTypedef* ha = td("handle_alias");
    const DwarfTypedef* bp = td("buf_ptr");
    const DwarfTypedef* te = td("te");
    CHECK(mh && mh->underlying == "uint32_t");
    CHECK(ha && ha->underlying == "my_handle");
    CHECK(bp && bp->underlying == "int32_t *");
    CHECK(te && te->underlying == "enum Color");

    // Signature recovery: scalar typedefs spell as aliases, the
    // pointer-target typedef stays canonical, typedef-to-enum aliases.
    const auto fit = di.funcs.find(0x2000);
    CHECK(fit != di.funcs.end());
    if (fit == di.funcs.end()) return;
    const DwarfFunc& f = fit->second;
    CHECK(f.hasRetType);
    CHECK(f.retType == "my_handle");
    CHECK(f.params.size() == 4);
    if (f.params.size() != 4) return;
    CHECK(f.params[0].type == "my_handle");
    CHECK(f.params[1].type == "handle_alias");
    CHECK(f.params[2].type == "int32_t *");
    CHECK(f.params[3].type == "te");
    // Local v : my_handle — typeWidthBytes peels the typedef for width.
    const DwarfLocal* lv = nullptr;
    for (const DwarfLocal& l : f.locals)
        if (l.name == "v" && !l.isParam) lv = &l;
    CHECK(lv != nullptr);
    if (lv) {
        CHECK(lv->type == "my_handle");
        CHECK(lv->width == 4);
        CHECK(lv->fbreg == -32);
    }

    // Emit integration: referenced aliases get `typedef` declarations in
    // dependency order; the unused pointer typedef stays unemitted; the
    // enum underlying of `te` still produces `enum Color { ... };`.
    dc::ElfFile emptyElf;
    dc::Function fn;
    fn.name = "use_it";
    fn.address = 0x1000;
    fn.entry = 0;
    dc::BasicBlock blk;
    blk.id = 0;
    blk.start = 0x1000;
    blk.end = 0x1008;
    blk.stmts.push_back(
        dc::Stmt::makeAssign(dc::rv::A0, dc::Expr::makeImm(7)));
    blk.term.kind = dc::TermKind::Return;
    blk.term.retVal = dc::Expr::makeReg(dc::rv::A0);
    fn.blocks.push_back(blk);
    std::vector<dc::Function> fns = {fn};

    dc::TypeOverrides ov;
    dc::SigOverride so;
    so.returnsValue = true;
    so.hasRetType = true;
    so.retType = "my_handle";
    so.hasParams = true;
    so.params = {"my_handle", "handle_alias", "int32_t *", "te"};
    ov[0x1000] = so;

    dc::FnFrameSlots fs;
    dc::FrameSlot mode{-32, "v", "my_handle", 4, false};
    fs[0x1000] = {mode};

    const std::string prog = dc::emitProgram(
        fns, emptyElf, true, &ov, nullptr, nullptr, &fs, nullptr,
        nullptr, nullptr, dc::rv32Arch(), nullptr, nullptr, nullptr,
        &di.types).text;
    CHECK(prog.find("typedef uint32_t my_handle;") != std::string::npos);
    CHECK(prog.find("typedef my_handle handle_alias;") != std::string::npos);
    CHECK(prog.find("typedef enum Color te;") != std::string::npos);
    CHECK(prog.find("typedef int32_t * buf_ptr;") == std::string::npos);
    CHECK(prog.find("enum Color {") != std::string::npos);
    CHECK(prog.find("my_handle use_it(") != std::string::npos);
    CHECK(prog.find("handle_alias a1") != std::string::npos);
    CHECK(prog.find("my_handle v;") != std::string::npos);
    // Dependency order: handle_alias's decl must follow my_handle's.
    const size_t mhDecl = prog.find("typedef uint32_t my_handle;");
    const size_t haDecl = prog.find("typedef my_handle handle_alias;");
    CHECK(mhDecl != std::string::npos && haDecl != std::string::npos &&
          mhDecl < haDecl);
}

// ---- Pointer-to-aggregate locals (DW_TAG_variable `struct S *p`) --------
//
// A pointer-typed local keeps the pointee's member layout on
// DwarfLocal::pointeeName/pointeeMembers — distinct from the by-value
// aggregate structName/structMembers path. The CLI merge plants it as a
// slot-keyed StructOverride (dwarfPtrSlotKey(fbreg)); recoverStructs
// resolves the registers that provably load the slot and prints
// `p->member` for accesses through them.

struct PtrLocalStrs {
    std::vector<uint8_t> b;
    uint32_t testC = 0, intT = 0, point = 0, x = 0, y = 0, p = 0;
    PtrLocalStrs() {
        auto add = [&](const char* s) {
            const uint32_t off = static_cast<uint32_t>(b.size());
            for (const char* q = s; *q; ++q)
                b.push_back(static_cast<uint8_t>(*q));
            b.push_back(0);
            return off;
        };
        testC = add("test.c"); intT = add("int"); point = add("Point");
        x = add("x"); y = add("y"); p = add("p");
    }
};

// Abbrev (DWARF4): 1 CU(name), 2 subprogram(children: low/high pc),
// 3 base_type, 4 pointer_type, 5 structure_type(children: name,size),
// 6 member(name, data_member_location, type), 7 variable(name, type,
// location exprloc).
std::vector<uint8_t> makePtrLocalAbbrev() {
    Buf b;
    b.uleb(1); b.uleb(0x11); b.u8(1);                    // compile_unit
    pair(b, 0x03, 0x0e); pair(b, 0, 0);                  // name
    b.uleb(2); b.uleb(0x2e); b.u8(1);                    // subprogram
    pair(b, 0x11, 0x01); pair(b, 0x12, 0x06); pair(b, 0, 0);
    b.uleb(3); b.uleb(0x24); b.u8(0);                    // base_type
    pair(b, 0x03, 0x0e); pair(b, 0x0b, 0x0b); pair(b, 0x3e, 0x0b);
    pair(b, 0, 0);
    b.uleb(4); b.uleb(0x0f); b.u8(0);                    // pointer_type
    pair(b, 0x49, 0x13); pair(b, 0, 0);
    b.uleb(5); b.uleb(0x13); b.u8(1);                    // structure_type
    pair(b, 0x03, 0x0e); pair(b, 0x0b, 0x0b); pair(b, 0, 0);
    b.uleb(6); b.uleb(0x0d); b.u8(0);                    // member
    pair(b, 0x03, 0x0e); pair(b, 0x38, 0x0b); pair(b, 0x49, 0x13);
    pair(b, 0, 0);
    b.uleb(7); b.uleb(0x34); b.u8(0);                    // variable
    pair(b, 0x03, 0x0e); pair(b, 0x49, 0x13); pair(b, 0x02, 0x18);
    pair(b, 0, 0);
    b.uleb(0);
    return b.b;
}

// One CU: `struct Point { int x @0; int y @4; }` (size 8), `Point *` and
// subprogram use() at [0x2000,0x2020) with local `p : Point *` at
// fbreg -36.
std::vector<uint8_t> makePtrLocalInfo(const PtrLocalStrs& ss) {
    Buf b;
    const size_t lenAt = b.tell();
    b.u32(0); b.u16(4); b.u32(0); b.u8(4);               // v4 header
    b.uleb(1); b.u32(ss.testC);                          // CU DIE
    const size_t intDie = b.tell();
    b.uleb(3); b.u32(ss.intT); b.u8(4); b.u8(5);         // int
    const size_t ptDie = b.tell();
    b.uleb(5); b.u32(ss.point); b.u8(8);                 // struct Point
    b.uleb(6); b.u32(ss.x); b.u8(0);                     // x @ byte 0
    const size_t xTy = b.tell(); b.u32(0);               // -> int
    b.uleb(6); b.u32(ss.y); b.u8(4);                     // y @ byte 4
    const size_t yTy = b.tell(); b.u32(0);               // -> int
    b.u8(0);                                             // end Point
    const size_t ptrDie = b.tell();
    b.uleb(4);                                           // Point *
    const size_t ptrTy = b.tell(); b.u32(0);             // -> Point
    // use() with local p : Point * at fbreg -36.
    b.uleb(2); b.u32(0x2000); b.u32(0x20);
    b.uleb(7); b.u32(ss.p);
    const size_t pTy = b.tell(); b.u32(0);               // -> Point *
    b.uleb(2); b.u8(0x91); b.sleb(-36);                  // loc: fbreg -36
    b.u8(0);                                             // end use
    b.u8(0);                                             // end CU
    b.patch32(lenAt, static_cast<uint32_t>(b.tell() - lenAt - 4));
    b.patch32(xTy, static_cast<uint32_t>(intDie));
    b.patch32(yTy, static_cast<uint32_t>(intDie));
    b.patch32(ptrTy, static_cast<uint32_t>(ptDie));
    b.patch32(pTy, static_cast<uint32_t>(ptrDie));
    return b.b;
}

void testPtrLocalMembers() {
    using namespace dc;
    const PtrLocalStrs ss;
    const auto abbrev = makePtrLocalAbbrev();
    const auto info = makePtrLocalInfo(ss);
    const DwarfInfo di = parseDwarfSections(info, abbrev, ss.b, {},
                                            {}, {}, {}, {});
    CHECK(di.ok);
    const auto fit = di.funcs.find(0x2000);
    CHECK(fit != di.funcs.end());
    if (fit == di.funcs.end()) return;
    const DwarfFunc& f = fit->second;
    const DwarfLocal* lv = nullptr;
    for (const DwarfLocal& l : f.locals)
        if (l.name == "p" && !l.isParam) lv = &l;
    CHECK(lv != nullptr);
    if (!lv) return;
    CHECK(lv->fbreg == -36);
    CHECK(lv->width == 4);
    CHECK(lv->type == "int32_t *");
    CHECK(lv->structName.empty());        // not a by-value aggregate
    CHECK(lv->structMembers.empty());
    CHECK(lv->pointeeName == "Point");
    CHECK(lv->pointeeMembers.size() == 2);
    if (lv->pointeeMembers.size() == 2) {
        CHECK(lv->pointeeMembers[0].name == "x");
        CHECK(lv->pointeeMembers[0].offset == 0);
        CHECK(lv->pointeeMembers[0].width == 4);
        CHECK(lv->pointeeMembers[0].type == "int32_t");
        CHECK(lv->pointeeMembers[1].name == "y");
        CHECK(lv->pointeeMembers[1].offset == 4);
        CHECK(lv->pointeeMembers[1].width == 4);
    }

    // Emit integration: IR shaped like `p = *(s0-36); p->x; p->y = 7;`.
    // The slot-keyed override (what the CLI merge plants for the DWARF
    // local) names the member accesses through whichever register loads
    // the slot; without it the same IR falls back to element indexing.
    ElfFile emptyElf;
    Function fn;
    fn.name = "use";
    fn.address = 0x2000;
    fn.entry = 0;
    BasicBlock blk;
    blk.id = 0;
    blk.start = 0x2000;
    blk.end = 0x2020;
    const auto slotAddr = [](int64_t off) {
        return Expr::makeBin(BinOp::Sub, Expr::makeReg(rv::S0),
                             Expr::makeImm(off));
    };
    blk.stmts.push_back(Stmt::makeAssign(
        rv::A5, Expr::makeLoad(slotAddr(36), 4, true)));   // p = *(s0-36)
    blk.stmts.push_back(Stmt::makeAssign(
        rv::A0, Expr::makeLoad(Expr::makeReg(rv::A5), 4, true)));  // p->x
    blk.stmts.push_back(Stmt::makeStore(
        Expr::makeBin(BinOp::Add, Expr::makeReg(rv::A5),
                      Expr::makeImm(4)),
        Expr::makeImm(7), 4));                            // p->y = 7
    blk.term.kind = TermKind::Return;
    blk.term.retVal =
        Expr::makeLoad(Expr::makeReg(rv::A5), 4, true);   // return p->x
    fn.blocks.push_back(blk);
    std::vector<Function> fns = {fn};

    StructOverrides sos;
    StructOverride so;
    so.name = "Point";
    so.members = {{"x", 0, 4, "int32_t"}, {"y", 4, 4, "int32_t"}};
    sos[0x2000][dwarfPtrSlotKey(-36)] = so;
    FnFrameSlots fs;
    fs[0x2000] = {FrameSlot{-36, "p", "int32_t *", 4, false}};

    const std::string prog = emitProgram(
        fns, emptyElf, true, nullptr, &sos, nullptr, &fs, nullptr,
        nullptr, nullptr, rv32Arch(), nullptr, nullptr, nullptr,
        &di.types).text;
    CHECK(prog.find("int32_t * p;") != std::string::npos);
    CHECK(prog.find("struct __attribute__((packed)) Point") !=
          std::string::npos);
    CHECK(prog.find("->x") != std::string::npos);
    CHECK(prog.find("->y") != std::string::npos);
    CHECK(prog.find("a5[0]") == std::string::npos);

    // Same IR without the override: uniform int32 accesses degrade to
    // element indexing, never `->member`.
    std::vector<Function> fns2 = {fn};
    const std::string bare = emitProgram(
        fns2, emptyElf, true, nullptr, nullptr, nullptr, &fs, nullptr,
        nullptr, nullptr, rv32Arch(), nullptr, nullptr, nullptr,
        &di.types).text;
    CHECK(bare.find("->x") == std::string::npos);
}

// ---- Cross-file .dwo resolution ------------------------------------------
//
// On-disk fixtures: a minimal ELF32 (ET_REL/EM_RISCV/LE) writer plus a
// temp-directory guard. The skeleton side reuses the DWARF5 skeleton
// unit shape; the .dwo side reuses the standard makeInfo CU.

struct TestElfSection {
    std::string name;
    std::vector<uint8_t> data;
};

// Writes a minimal ELF32 file: ehdr + section payloads + .shstrtab +
// section headers. Sections are SHT_PROGBITS, non-alloc, unlinked —
// exactly what ElfFile::load and loadDwarfAuxFile need.
void writeTestElf32(const std::string& path,
                    const std::vector<TestElfSection>& secs) {
    std::vector<uint8_t> shstr(1, 0);
    std::vector<uint32_t> nameOff(secs.size());
    for (size_t i = 0; i < secs.size(); ++i) {
        nameOff[i] = static_cast<uint32_t>(shstr.size());
        for (const char c : secs[i].name)
            shstr.push_back(static_cast<uint8_t>(c));
        shstr.push_back(0);
    }
    const uint32_t shstrNameOff = static_cast<uint32_t>(shstr.size());
    const std::string shstrName = ".shstrtab";
    for (const char c : shstrName)
        shstr.push_back(static_cast<uint8_t>(c));
    shstr.push_back(0);

    std::vector<uint8_t> img(52, 0);
    const auto put16 = [&](size_t o, uint16_t v) {
        img[o] = static_cast<uint8_t>(v);
        img[o + 1] = static_cast<uint8_t>(v >> 8);
    };
    const auto put32 = [&](size_t o, uint32_t v) {
        for (int k = 0; k < 4; ++k)
            img[o + k] = static_cast<uint8_t>(v >> (8 * k));
    };
    img[0] = 0x7f;
    img[1] = 'E';
    img[2] = 'L';
    img[3] = 'F';
    img[4] = 1;  // ELFCLASS32
    img[5] = 1;  // little-endian
    img[6] = 1;  // EV_CURRENT
    put16(16, 1);    // ET_REL
    put16(18, 243);  // EM_RISCV
    put32(20, 1);
    std::vector<uint32_t> secOff(secs.size()), secSize(secs.size());
    for (size_t i = 0; i < secs.size(); ++i) {
        secOff[i] = static_cast<uint32_t>(img.size());
        secSize[i] = static_cast<uint32_t>(secs[i].data.size());
        img.insert(img.end(), secs[i].data.begin(), secs[i].data.end());
    }
    const uint32_t shstrOff = static_cast<uint32_t>(img.size());
    img.insert(img.end(), shstr.begin(), shstr.end());
    while (img.size() % 4) img.push_back(0);
    const uint32_t shoff = static_cast<uint32_t>(img.size());
    const uint16_t shnum = static_cast<uint16_t>(secs.size() + 2);
    put32(32, shoff);
    put16(40, 52);   // e_ehsize
    put16(42, 32);   // e_phentsize
    put16(44, 0);    // e_phnum
    put16(46, 40);   // e_shentsize
    put16(48, shnum);
    put16(50, static_cast<uint16_t>(shnum - 1));  // e_shstrndx
    const auto shdr = [&](size_t idx, uint32_t noff, uint32_t type,
                          uint32_t off, uint32_t size) {
        const size_t base = shoff + idx * 40;
        img.resize(base + 40);
        put32(base + 0, noff);
        put32(base + 4, type);
        put32(base + 8, 0);   // flags
        put32(base + 12, 0);  // addr
        put32(base + 16, off);
        put32(base + 20, size);
        // link/info/align/entsize remain 0
    };
    // index 0 stays the null section.
    for (size_t i = 0; i < secs.size(); ++i)
        shdr(i + 1, nameOff[i], 1 /*SHT_PROGBITS*/, secOff[i], secSize[i]);
    shdr(secs.size() + 1, shstrNameOff, 3 /*SHT_STRTAB*/, shstrOff,
         static_cast<uint32_t>(shstr.size()));
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(reinterpret_cast<const char*>(img.data()),
              static_cast<std::streamsize>(img.size()));
}

struct XFileTmpDir {
    std::string dir;
    XFileTmpDir() {
        static int counter = 0;
        std::error_code ec;
        const auto base = std::filesystem::temp_directory_path(ec);
        dir = (base / ("dc_dwarf_xfile_" + std::to_string(counter++) +
                       "_" +
                       std::to_string(
                           std::chrono::steady_clock::now()
                               .time_since_epoch()
                               .count())))
                  .string();
        std::filesystem::create_directories(dir, ec);
    }
    ~XFileTmpDir() {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
    std::string path(const std::string& name) const {
        return dir + "/" + name;
    }
};

// Skeleton-side string pool: CU name, comp_dir, dwo_name.
struct SkelStrs {
    std::vector<uint8_t> b;
    uint32_t cuName = 0, compDir = 0, dwoName = 0;
    SkelStrs(const char* cu, const char* cd, const char* dn) {
        const auto add = [&](const char* s) {
            const uint32_t off = static_cast<uint32_t>(b.size());
            for (const char* p = s; *p; ++p)
                b.push_back(static_cast<uint8_t>(*p));
            b.push_back(0);
            return off;
        };
        cuName = add(cu);
        compDir = add(cd);
        dwoName = add(dn);
    }
};

// DWARF5 skeleton abbrev: CU DIE with name/comp_dir/dwo_name strp and
// dwo_id data8, no children.
std::vector<uint8_t> makeDwoSkeletonAbbrev() {
    Buf b;
    b.uleb(1); b.uleb(0x11); b.u8(0);                    // compile_unit
    pair(b, 0x03, 0x0e);                                 // name strp
    pair(b, 0x1b, 0x0e);                                 // comp_dir strp
    pair(b, 0x76, 0x0e);                                 // dwo_name strp
    pair(b, 0x75, 0x07);                                 // dwo_id data8
    pair(b, 0, 0);
    b.uleb(0);
    return b.b;
}

// DWARF5 DW_UT_skeleton CU carrying those attributes.
std::vector<uint8_t> makeDwoSkeletonInfo(const SkelStrs& ss, uint64_t sig) {
    Buf b;
    const size_t lenAt = b.tell();
    b.u32(0); b.u16(5); b.u8(4); b.u8(4); b.u32(0);       // v5 skeleton
    b.uleb(1);
    b.u32(ss.cuName);
    b.u32(ss.compDir);
    b.u32(ss.dwoName);
    b.u64(sig);
    b.patch32(lenAt, static_cast<uint32_t>(b.tell() - lenAt - 4));
    return b.b;
}

// The .dwo-side fixture: the standard greet CU repackaged as a
// DW_UT_split_compile unit (byte 6 of the v5 header is unit_type).
struct DwoFixture {
    Strs strs;
    std::vector<uint8_t> abbrev;
    std::vector<uint8_t> info;
    std::vector<uint8_t> line;
    DwoFixture() {
        abbrev = makeAbbrev(0x17);
        info = makeInfo(5, 4, 0x17, strs, 0);
        info[6] = 5;  // DW_UT_split_compile
        line = makeLine(5, 4);
    }
};

std::vector<TestElfSection> dwoElfSections(const DwoFixture& fx) {
    return {{".debug_info", fx.info},
            {".debug_abbrev", fx.abbrev},
            {".debug_str", fx.strs.b},
            {".debug_line", fx.line}};
}

// Checks the signature-level fields the split-DWARF CU must surface.
void checkDwoFunc(const dc::DwarfInfo& di) {
    const auto it = di.funcs.find(0x2000);
    CHECK(it != di.funcs.end());
    if (it == di.funcs.end()) return;
    // Both callers parse exactly one .dwo stream after the primary:
    // the function's DIEs live in stream 1, and the CU map holds the
    // skeleton (stream 0) plus the .dwo CU (stream 1).
    CHECK(it->second.streamId == 1);
    CHECK(di.cuStreamIds.size() == 2);
    {
        std::vector<uint64_t> sids;
        for (const auto& kv : di.cuStreamIds) sids.push_back(kv.second);
        std::sort(sids.begin(), sids.end());
        CHECK(sids.size() == 2 && sids[0] == 0 && sids[1] == 1);
        // Every recorded offset resolves back through streamIdForCu.
        for (const auto& kv : di.cuStreamIds) {
            const uint64_t* back = di.streamIdForCu(kv.first);
            CHECK(back != nullptr && *back == kv.second);
        }
    }
    CHECK(it->second.hasRetType);
    CHECK(it->second.retType == "int32_t");
    CHECK(it->second.paramsComplete);
    CHECK(it->second.params.size() == 1);
    if (!it->second.params.empty()) {
        CHECK(it->second.params[0].name == "who");
        CHECK(it->second.params[0].type == "int32_t");
    }
    CHECK(it->second.srcFile == "test.c");
    CHECK(it->second.srcLine == 7);
    CHECK(!it->second.lines.empty());
}

void testDwoPathResolution() {
    using namespace dc;
    // comp_dir-relative first, then image dir, image dir/.debug, dirs.
    auto c = resolveDwoPaths("foo.dwo", "/build/dir", "/img/main.elf",
                             {"/dbg"});
    CHECK(c.size() == 4);
    if (c.size() == 4) {
        CHECK(c[0] == "/build/dir/foo.dwo");
        CHECK(c[1] == "/img/foo.dwo");
        CHECK(c[2] == "/img/.debug/foo.dwo");
        CHECK(c[3] == "/dbg/foo.dwo");
    }
    // No comp_dir: image-dir candidates lead.
    c = resolveDwoPaths("foo.dwo", "", "F:/x/main.elf", {});
    CHECK(c.size() == 2);
    if (c.size() == 2) {
        CHECK(c[0] == "F:/x/foo.dwo");
        CHECK(c[1] == "F:/x/.debug/foo.dwo");
    }
    // ".." inside a producer path (comp_dir/image dir) is kept; the same
    // escape under a debug-file directory is dropped.
    c = resolveDwoPaths("../foo.dwo", "/b", "/i/m.elf", {"/dbg"});
    CHECK(c.size() == 2);
    if (c.size() == 2) {
        CHECK(c[0] == "/foo.dwo");   // /b/../foo.dwo normalized
        CHECK(c[1] == "/i/foo.dwo"); // /i/.debug/../foo.dwo normalized
    }
    for (const auto& p : c) CHECK(p.rfind("/dbg", 0) != 0);
    // Absolute dwo_name collapses to itself.
    c = resolveDwoPaths("/abs/foo.dwo", "", "/i/m.elf", {});
    CHECK(c.size() == 1);
    if (!c.empty()) CHECK(c[0] == "/abs/foo.dwo");
    // Windows-style image path + backslash separators normalize.
    c = resolveDwoPaths("foo.dwo", "C:\\build", "D:\\img\\main.elf", {});
    CHECK(c.size() >= 1);
    if (!c.empty()) CHECK(c[0] == "C:/build/foo.dwo");
}

void testDwoFileLoading() {
    using namespace dc;
    XFileTmpDir tmp;
    const DwoFixture fx;
    writeTestElf32(tmp.path("foo.dwo"), dwoElfSections(fx));
    // The aux loader sees the file's .debug_* sections.
    const auto f = loadDwarfAuxFile(tmp.path("foo.dwo"));
    CHECK(f.has_value());
    if (f) {
        CHECK(f->sections.count(".debug_info") == 1);
        CHECK(f->sections.count(".debug_abbrev") == 1);
        CHECK(f->sections.count(".debug_str") == 1);
        CHECK(f->sections.count(".debug_line") == 1);
        CHECK(f->path == tmp.path("foo.dwo"));
    }
    // Non-ELF and missing files degrade to nullopt, never throw.
    {
        std::ofstream out(tmp.path("notelf.bin"), std::ios::binary);
        out << "not an elf";
    }
    CHECK(!loadDwarfAuxFile(tmp.path("notelf.bin")).has_value());
    CHECK(!loadDwarfAuxFile(tmp.path("missing.dwo")).has_value());
}

void testCrossFileDwo() {
    using namespace dc;
    XFileTmpDir tmp;
    const DwoFixture fx;
    writeTestElf32(tmp.path("foo.dwo"), dwoElfSections(fx));
    // Skeleton references foo.dwo via comp_dir + dwo_name.
    const SkelStrs sk("skel.c", tmp.dir.c_str(), "foo.dwo");
    const auto skelAbbrev = makeDwoSkeletonAbbrev();
    const auto skelInfo = makeDwoSkeletonInfo(sk, 0x1234);
    const DwarfInfo first =
        parseDwarfSections(skelInfo, skelAbbrev, sk.b, {});
    CHECK(first.dwoRefs.size() == 1);
    CHECK(first.funcs.empty());
    if (!first.dwoRefs.empty()) {
        CHECK(first.dwoRefs[0].name == "foo.dwo");
        CHECK(first.dwoRefs[0].signature == 0x1234);
        CHECK(first.dwoRefs[0].compDir == tmp.dir);
    }
    // Resolve + load the .dwo, then re-parse with the extra stream.
    DwarfDwoFileSet set;
    loadDwoFiles(first, tmp.path("main.elf"), {}, set);
    CHECK(set.files.size() == 1);
    CHECK(set.streams.size() == 1);
    CHECK(set.links.size() == 1);
    if (!set.links.empty()) {
        CHECK(set.links[0].name == "foo.dwo");
        CHECK(set.links[0].path.find("foo.dwo") != std::string::npos);
    }
    const DwarfInfo di = parseDwarfSections(
        skelInfo, skelAbbrev, sk.b, {}, {}, {}, {}, {}, {}, {}, {}, {},
        {}, {}, {}, set.streams);
    CHECK(di.ok);
    checkDwoFunc(di);
    // Missing .dwo degrades exactly like the in-image-absent case.
    const SkelStrs sk2("skel.c", tmp.dir.c_str(), "missing.dwo");
    const auto skelInfo2 = makeDwoSkeletonInfo(sk2, 0x1234);
    const DwarfInfo first2 =
        parseDwarfSections(skelInfo2, skelAbbrev, sk2.b, {});
    DwarfDwoFileSet set2;
    loadDwoFiles(first2, tmp.path("main.elf"), {}, set2);
    CHECK(set2.streams.empty());
    CHECK(set2.files.empty());
    const DwarfInfo di2 = parseDwarfSections(
        skelInfo2, skelAbbrev, sk2.b, {}, {}, {}, {}, {}, {}, {}, {}, {},
        {}, {}, {}, set2.streams);
    CHECK(di2.funcs.empty());
}

void testCrossFileDwoMulti() {
    using namespace dc;
    XFileTmpDir tmp;
    const DwoFixture fx1, fx2;
    writeTestElf32(tmp.path("one.dwo"), dwoElfSections(fx1));
    writeTestElf32(tmp.path("two.dwo"), dwoElfSections(fx2));
    // One .debug_info carrying TWO skeleton units (self-delimiting
    // concatenation) referencing different .dwo files. Both units share
    // one string pool and the same abbrev table (abbrev offset 0).
    std::vector<uint8_t> pool(1, 0);
    const auto padd = [&](const char* s) {
        const uint32_t off = static_cast<uint32_t>(pool.size());
        for (const char* p = s; *p; ++p)
            pool.push_back(static_cast<uint8_t>(*p));
        pool.push_back(0);
        return off;
    };
    const uint32_t aC = padd("a.c"), bC = padd("b.c");
    const uint32_t cd = padd(tmp.dir.c_str());
    const uint32_t o1 = padd("one.dwo"), o2 = padd("two.dwo");
    const auto unit = [&](uint32_t cuName, uint32_t dwoName,
                          uint64_t sig) {
        Buf b;
        const size_t lenAt = b.tell();
        b.u32(0); b.u16(5); b.u8(4); b.u8(4); b.u32(0);
        b.uleb(1);
        b.u32(cuName); b.u32(cd); b.u32(dwoName); b.u64(sig);
        b.patch32(lenAt, static_cast<uint32_t>(b.tell() - lenAt - 4));
        return b.b;
    };
    auto u1 = unit(aC, o1, 0x1111);
    auto u2 = unit(bC, o2, 0x2222);
    std::vector<uint8_t> info = u1;
    info.insert(info.end(), u2.begin(), u2.end());
    const auto abbrev = makeDwoSkeletonAbbrev();
    const DwarfInfo first = parseDwarfSections(info, abbrev, pool, {});
    CHECK(first.dwoRefs.size() == 2);
    if (first.dwoRefs.size() == 2) {
        CHECK(first.dwoRefs[0].name == "one.dwo");
        CHECK(first.dwoRefs[1].name == "two.dwo");
    }
    DwarfDwoFileSet set;
    loadDwoFiles(first, tmp.path("main.elf"), {}, set);
    CHECK(set.streams.size() == 2);
    CHECK(set.links.size() == 2);
    const DwarfInfo di = parseDwarfSections(
        info, abbrev, pool, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {},
        {}, set.streams);
    CHECK(di.funcs.count(0x2000) == 1);  // same low_pc: one map entry
    CHECK(di.lineRows.size() == 8);      // 4 rows from each .dwo stream
}

// ---- cross-file .dwo loclists/rnglists namespacing ------------------------
//
// Two .dwo files whose .debug_loclists/.debug_rnglists sections are
// layout-identical: each CU's offset table resolves index 0 to a list at
// the SAME section offset (16), but the lists decode to different
// addresses and fbreg slots. The exposed DwarfInfo tables must keep both
// — namespaced by the stream id — instead of dropping one file's lists
// to raw-offset dedup.

// String pool for the .dwo list fixture: CU name, "int", "spilled".
struct DwoListStrs {
    std::vector<uint8_t> b;
    uint32_t cuName = 0, integer = 0, spilled = 0;
    DwoListStrs() {
        const auto add = [&](const char* s) {
            const uint32_t off = static_cast<uint32_t>(b.size());
            for (const char* p = s; *p; ++p)
                b.push_back(static_cast<uint8_t>(*p));
            b.push_back(0);
            return off;
        };
        cuName = add("unit.c");
        integer = add("int");
        spilled = add("spilled");
    }
};

// Abbrev for the .dwo list fixture: CU(1) name strp + loclists_base +
// rnglists_base; base_type(4); subprogram(2) DW_AT_ranges rnglistx with
// one child variable(5) loclistx.
std::vector<uint8_t> makeDwoListAbbrev() {
    Buf b;
    b.uleb(1); b.uleb(0x11); b.u8(1);                          // compile_unit
    pair(b, 0x03, 0x0e);                                      // name strp
    pair(b, 0x8c, 0x17);                                      // loclists_base
    pair(b, 0x74, 0x17);                                      // rnglists_base
    pair(b, 0, 0);
    b.uleb(4); b.uleb(0x24); b.u8(0);                          // base_type
    pair(b, 0x03, 0x0e);                                      // name strp
    pair(b, 0x0b, 0x0b);                                      // byte_size
    pair(b, 0x3e, 0x0b);                                      // encoding
    pair(b, 0, 0);
    b.uleb(2); b.uleb(0x2e); b.u8(1);                          // subprogram
    pair(b, 0x55, 0x23);                                      // ranges rnglistx
    pair(b, 0x49, 0x13);                                      // type ref4
    pair(b, 0, 0);
    b.uleb(5); b.uleb(0x34); b.u8(0);                          // variable
    pair(b, 0x03, 0x0e);                                      // name strp
    pair(b, 0x49, 0x13);                                      // type ref4
    pair(b, 0x02, 0x22);                                      // loc loclistx
    pair(b, 0, 0);
    b.uleb(0);
    return b.b;
}

// DW_UT_split_compile unit for the .dwo list fixture: the CU DIE carries
// name + both list bases (=12, the first offset-table entry); the
// subprogram's bounds come solely from DW_AT_ranges rnglistx 0 and its
// child `spilled` variable locates via loclistx 0.
std::vector<uint8_t> makeDwoListInfo(const DwoListStrs& ss) {
    Buf b;
    const size_t lenAt = b.tell();
    b.u32(0);                                     // unit_length (patched)
    b.u16(5);                                     // version
    b.u8(5);                                      // DW_UT_split_compile
    b.u8(4);                                      // addr size
    b.u32(0);                                     // abbrev offset
    b.uleb(1);                                    // CU DIE
    b.u32(ss.cuName);
    b.u32(12);                                    // loclists_base
    b.u32(12);                                    // rnglists_base
    const size_t intDie = b.tell();
    b.uleb(4); b.u32(ss.integer); b.u8(4); b.u8(5);   // int
    b.uleb(2);                                    // subprogram, children
    b.uleb(0);                                    // ranges: rnglistx 0
    const size_t retRef = b.tell();
    b.u32(0);                                     // type -> int (patch)
    b.uleb(5); b.u32(ss.spilled);                 // var spilled
    const size_t spilledTy = b.tell();
    b.u32(0);                                     // var type (patch)
    b.uleb(0);                                    // loc: loclistx 0
    b.u8(0);                                      // end subprogram children
    b.u8(0);                                      // end CU children
    b.patch32(lenAt, static_cast<uint32_t>(b.tell() - lenAt - 4));
    b.patch32(retRef, static_cast<uint32_t>(intDie));
    b.patch32(spilledTy, static_cast<uint32_t>(intDie));
    return b.b;
}

// .debug_loclists: one contribution whose single offset-table entry
// resolves to a list at section offset 16 — DW_LLE_start_end [lo,hi)
// carrying a DW_OP_fbreg expression (fbSleb is the SLEB128 displacement).
std::vector<uint8_t> makeDwoLoclists(uint32_t lo, uint32_t hi,
                                     uint8_t fbSleb) {
    Buf b;
    const size_t lenAt = b.tell();
    b.u32(0); b.u16(5); b.u8(4); b.u8(0);
    b.u32(1);                                     // offset_entry_count
    b.u32(4);                                     // entry0 -> list at 16
    b.u8(0x07); b.u32(lo); b.u32(hi);             // start_end
    b.uleb(2); b.u8(0x91); b.u8(fbSleb);          // fbreg expr
    b.u8(0x00);                                   // end_of_list
    b.patch32(lenAt, static_cast<uint32_t>(b.tell() - lenAt - 4));
    return b.b;
}

// .debug_rnglists: same layout — the list at offset 16 is a single
// DW_RLE_start_end [lo,hi).
std::vector<uint8_t> makeDwoRnglists(uint32_t lo, uint32_t hi) {
    Buf b;
    const size_t lenAt = b.tell();
    b.u32(0); b.u16(5); b.u8(4); b.u8(0);
    b.u32(1);                                     // offset_entry_count
    b.u32(4);                                     // entry0 -> list at 16
    b.u8(0x06); b.u32(lo); b.u32(hi);             // start_end
    b.u8(0x00);                                   // end_of_list
    b.patch32(lenAt, static_cast<uint32_t>(b.tell() - lenAt - 4));
    return b.b;
}

void testCrossFileDwoListStreams() {
    using namespace dc;
    XFileTmpDir tmp;
    // File A: function [0x2000,0x2010), spilled -> fbreg -16 (0x70).
    // File B: function [0x3000,0x3010), spilled -> fbreg -24 (0x68).
    // Both files' .debug_{loc,rng}lists resolve index 0 to offset 16.
    const auto abbrev = makeDwoListAbbrev();
    const auto writeDwo = [&](const char* name, uint32_t lo, uint32_t hi,
                              uint8_t fbSleb) {
        DwoListStrs ss;
        writeTestElf32(tmp.path(name),
                       {{".debug_info", makeDwoListInfo(ss)},
                        {".debug_abbrev", abbrev},
                        {".debug_str", ss.b},
                        {".debug_loclists",
                         makeDwoLoclists(lo, hi, fbSleb)},
                        {".debug_rnglists", makeDwoRnglists(lo, hi)}});
    };
    writeDwo("one.dwo", 0x2000, 0x2010, 0x70);
    writeDwo("two.dwo", 0x3000, 0x3010, 0x68);
    // Two skeleton units in one .debug_info referencing the two files —
    // same shape as testCrossFileDwoMulti.
    std::vector<uint8_t> pool(1, 0);
    const auto padd = [&](const char* s) {
        const uint32_t off = static_cast<uint32_t>(pool.size());
        for (const char* p = s; *p; ++p)
            pool.push_back(static_cast<uint8_t>(*p));
        pool.push_back(0);
        return off;
    };
    const uint32_t aC = padd("a.c"), bC = padd("b.c");
    const uint32_t cd = padd(tmp.dir.c_str());
    const uint32_t o1 = padd("one.dwo"), o2 = padd("two.dwo");
    const auto unit = [&](uint32_t cuName, uint32_t dwoName,
                          uint64_t sig) {
        Buf b;
        const size_t lenAt = b.tell();
        b.u32(0); b.u16(5); b.u8(4); b.u8(4); b.u32(0);
        b.uleb(1);
        b.u32(cuName); b.u32(cd); b.u32(dwoName); b.u64(sig);
        b.patch32(lenAt, static_cast<uint32_t>(b.tell() - lenAt - 4));
        return b.b;
    };
    auto u1 = unit(aC, o1, 0x1111);
    auto u2 = unit(bC, o2, 0x2222);
    std::vector<uint8_t> info = u1;
    info.insert(info.end(), u2.begin(), u2.end());
    const auto skelAbbrev = makeDwoSkeletonAbbrev();
    const DwarfInfo first = parseDwarfSections(info, skelAbbrev, pool, {});
    CHECK(first.dwoRefs.size() == 2);
    DwarfDwoFileSet set;
    loadDwoFiles(first, tmp.path("main.elf"), {}, set);
    CHECK(set.streams.size() == 2);
    const DwarfInfo di = parseDwarfSections(
        info, skelAbbrev, pool, {}, {}, {}, {}, {}, {}, {}, {}, {}, {},
        {}, {}, set.streams);
    // DIE-side resolution used each file's own tables during the walk:
    // two distinct functions, each with its own spilled fbreg slot.
    CHECK(di.funcs.size() == 2);
    const auto spilledFb = [](const DwarfFunc& f, int64_t& out) -> bool {
        for (const DwarfLocal& l : f.locals)
            if (l.name == "spilled") {
                out = l.fbreg;
                return true;
            }
        return false;
    };
    int64_t fb1 = 0, fb2 = 0;
    const auto it1 = di.funcs.find(0x2000);
    const auto it2 = di.funcs.find(0x3000);
    CHECK(it1 != di.funcs.end() && it1->second.hasHighPc &&
          it1->second.highPc == 0x2010);
    CHECK(it2 != di.funcs.end() && it2->second.hasHighPc &&
          it2->second.highPc == 0x3010);
    CHECK(it1 != di.funcs.end() && spilledFb(it1->second, fb1) &&
          fb1 == -16);
    CHECK(it2 != di.funcs.end() && spilledFb(it2->second, fb2) &&
          fb2 == -24);
    // Stream back-pointers: each function names the .dwo stream its
    // DIEs/locations belong to (one.dwo = 1, two.dwo = 2), and the CU
    // map agrees — two skeleton CUs on stream 0 plus one CU per .dwo.
    CHECK(it1 != di.funcs.end() && it1->second.streamId == 1);
    CHECK(it2 != di.funcs.end() && it2->second.streamId == 2);
    CHECK(di.cuStreamIds.size() == 4);
    {
        std::vector<uint64_t> sids;
        for (const auto& kv : di.cuStreamIds) sids.push_back(kv.second);
        std::sort(sids.begin(), sids.end());
        CHECK(sids.size() == 4 && sids[0] == 0 && sids[1] == 0 &&
              sids[2] == 1 && sids[3] == 2);
    }
    // The exposed tables keep BOTH files' lists at offset 16, namespaced
    // by stream (skeleton = 0, one.dwo = 1, two.dwo = 2).
    CHECK(di.locLists.size() == 2);
    CHECK(di.rngLists.size() == 2);
    const DwarfLocList* l1 = di.locListAt(16, 1);
    const DwarfLocList* l2 = di.locListAt(16, 2);
    CHECK(l1 != nullptr && l2 != nullptr);
    if (l1 && l2) {
        CHECK(l1->offset == 16 && l1->stream == 1);
        CHECK(l2->offset == 16 && l2->stream == 2);
        CHECK(!l1->entries.empty() && !l2->entries.empty());
        if (!l1->entries.empty() && !l2->entries.empty()) {
            CHECK(l1->entries[0].begin == 0x2000 &&
                  l1->entries[0].end == 0x2010);
            CHECK(l2->entries[0].begin == 0x3000 &&
                  l2->entries[0].end == 0x3010);
        }
    }
    const DwarfRangeList* r1 = di.rngListAt(16, 1);
    const DwarfRangeList* r2 = di.rngListAt(16, 2);
    CHECK(r1 != nullptr && r2 != nullptr);
    if (r1 && r2) {
        CHECK(r1->stream == 1 && r2->stream == 2);
        CHECK(!r1->entries.empty() && !r2->entries.empty());
        if (!r1->entries.empty() && !r2->entries.empty()) {
            CHECK(r1->entries[0].begin == 0x2000);
            CHECK(r2->entries[0].begin == 0x3000);
        }
    }
    // Stream 0 (the skeleton) has no loc/rng lists of its own.
    CHECK(di.locListAt(16) == nullptr);
    CHECK(di.locListAt(16, 0) == nullptr);
    CHECK(di.rngListAt(16, 0) == nullptr);
    // locValueAt evaluates through the right stream's list — both via
    // the explicit stream id and through each function's own
    // streamId back-pointer (locValueForFunc).
    const DwarfLocValue v1 = di.locValueAt(16, 0x2005, {}, 1);
    const DwarfLocValue v2 = di.locValueAt(16, 0x3005, {}, 2);
    CHECK(v1.kind == DwarfLocKind::FrameSlot && v1.offset == -16);
    CHECK(v2.kind == DwarfLocKind::FrameSlot && v2.offset == -24);
    const DwarfLocValue w1 =
        di.locValueForFunc(it1->second, 16, 0x2005);
    const DwarfLocValue w2 =
        di.locValueForFunc(it2->second, 16, 0x3005);
    CHECK(w1.kind == DwarfLocKind::FrameSlot && w1.offset == -16);
    CHECK(w2.kind == DwarfLocKind::FrameSlot && w2.offset == -24);
    // ...and the back-pointer form cannot cross streams: func A's id
    // resolves file A's list, so querying file B's address range
    // through func A still reads A's (empty there) coverage — Unknown.
    CHECK(di.locValueForFunc(it1->second, 16, 0x3005).kind ==
          DwarfLocKind::Unknown);
}

void testCrossFileDwoElf() {
    using namespace dc;
    XFileTmpDir tmp;
    const DwoFixture fx;
    writeTestElf32(tmp.path("foo.dwo"), dwoElfSections(fx));
    const SkelStrs sk("skel.c", tmp.dir.c_str(), "foo.dwo");
    writeTestElf32(tmp.path("main.elf"),
                   {{".debug_info", makeDwoSkeletonInfo(sk, 0x1234)},
                    {".debug_abbrev", makeDwoSkeletonAbbrev()},
                    {".debug_str", sk.b}});
    const auto elfRes = ElfFile::load(tmp.path("main.elf"));
    CHECK(elfRes.ok);
    if (!elfRes.ok) return;
    const DwarfInfo di = parseDwarf(elfRes.value);
    CHECK(di.ok);
    checkDwoFunc(di);
    CHECK(di.dwoFiles.size() == 1);
    if (!di.dwoFiles.empty()) {
        CHECK(di.dwoFiles[0].name == "foo.dwo");
        CHECK(di.dwoFiles[0].path.find("foo.dwo") != std::string::npos);
    }
    // Same skeleton but the .dwo absent: tolerant parse, no functions.
    const SkelStrs sk2("skel.c", tmp.dir.c_str(), "missing.dwo");
    const std::string main2 = tmp.path("main2.elf");
    writeTestElf32(main2,
                   {{".debug_info", makeDwoSkeletonInfo(sk2, 0x1234)},
                    {".debug_abbrev", makeDwoSkeletonAbbrev()},
                    {".debug_str", sk2.b}});
    const auto elfRes2 = ElfFile::load(main2);
    CHECK(elfRes2.ok);
    if (!elfRes2.ok) return;
    const DwarfInfo di2 = parseDwarf(elfRes2.value);
    CHECK(di2.funcs.empty());
    CHECK(di2.dwoRefs.size() == 1);
    CHECK(di2.dwoFiles.empty());
}

// zlib CRC-32 for .gnu_debuglink fixture trailers.
uint32_t xfileCrc32(const std::vector<uint8_t>& data) {
    static uint32_t tbl[256];
    static bool init = false;
    if (!init) {
        for (uint32_t i = 0; i < 256; ++i) {
            uint32_t c = i;
            for (int k = 0; k < 8; ++k)
                c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
            tbl[i] = c;
        }
        init = true;
    }
    uint32_t crc = 0xFFFFFFFFu;
    for (const uint8_t b : data) crc = tbl[(crc ^ b) & 0xFF] ^ (crc >> 8);
    return crc ^ 0xFFFFFFFFu;
}

// A full (non-split) debug ELF carrying the standard greet CU.
void writeFullDebugElf(const std::string& path) {
    const Strs ss;
    writeTestElf32(path,
                   {{".debug_info", makeInfo(4, 4, 0x17, ss, 0)},
                    {".debug_abbrev", makeAbbrev(0x17)},
                    {".debug_str", ss.b},
                    {".debug_line", makeLine(4, 4)}});
}

void testDebugLinkFile() {
    using namespace dc;
    XFileTmpDir tmp;
    const std::string dbgPath = tmp.path("dbg.elf");
    writeFullDebugElf(dbgPath);
    // .gnu_debuglink payload: name + NUL + pad-to-4 + crc32(file).
    std::vector<uint8_t> dl;
    const std::string nm = "dbg.elf";
    for (const char c : nm) dl.push_back(static_cast<uint8_t>(c));
    dl.push_back(0);
    while (dl.size() % 4) dl.push_back(0);
    std::ifstream in(dbgPath, std::ios::binary);
    std::vector<uint8_t> dbgBytes((std::istreambuf_iterator<char>(in)),
                                std::istreambuf_iterator<char>());
    const uint32_t crc = xfileCrc32(dbgBytes);
    for (int k = 0; k < 4; ++k)
        dl.push_back(static_cast<uint8_t>(crc >> (8 * k)));
    // Stripped main image: no .debug_info, only the debuglink note.
    const std::string mainPath = tmp.path("main.elf");
    writeTestElf32(mainPath, {{".gnu_debuglink", dl}});
    const auto elfRes = ElfFile::load(mainPath);
    CHECK(elfRes.ok);
    if (!elfRes.ok) return;
    const DwarfInfo di = parseDwarf(elfRes.value);
    CHECK(di.funcs.count(0x2000) == 1);
    CHECK(di.dwoFiles.size() == 1);
    if (!di.dwoFiles.empty()) {
        CHECK(di.dwoFiles[0].name.empty());
        CHECK(di.dwoFiles[0].path.find("dbg.elf") != std::string::npos);
    }
}

void testBuildIdFile() {
    using namespace dc;
    XFileTmpDir tmp;
    // .note.gnu.build-id: namesz=4 "GNU\0", descsz=20, type=3, 20-byte id.
    std::vector<uint8_t> note;
    const auto n32 = [&](uint32_t v) {
        for (int k = 0; k < 4; ++k)
            note.push_back(static_cast<uint8_t>(v >> (8 * k)));
    };
    n32(4); n32(20); n32(3);
    for (const char c : std::string("GNU")) note.push_back(static_cast<uint8_t>(c));
    note.push_back(0);
    for (int i = 0; i < 20; ++i) note.push_back(static_cast<uint8_t>(i));
    // Debug file under <dir>/.debug/.build-id/00/0102...13.debug
    const std::string dbgDir = tmp.dir + "/.debug/.build-id/00";
    std::error_code ec;
    std::filesystem::create_directories(dbgDir, ec);
    const std::string hexId =
        "000102030405060708090a0b0c0d0e0f10111213";
    const std::string dbgPath =
        tmp.dir + "/.debug/.build-id/00/" + hexId.substr(2) + ".debug";
    writeFullDebugElf(dbgPath);
    const std::string mainPath = tmp.path("main.elf");
    writeTestElf32(mainPath, {{".note.gnu.build-id", note}});
    const auto elfRes = ElfFile::load(mainPath);
    CHECK(elfRes.ok);
    if (!elfRes.ok) return;
    const DwarfInfo di = parseDwarf(elfRes.value);
    CHECK(di.funcs.count(0x2000) == 1);
    CHECK(di.dwoFiles.size() == 1);
}

// ---- DWARF type units (DW_UT_type / DW_UT_split_type, .debug_types) -----
//
// Fixture: one type unit describing `struct Point { int x; int y; }`
// (signature 0xAABBCCDDEEFF0011) plus a compile unit whose getX()
// subprogram references that signature through DW_FORM_ref_sig8 and
// takes an int parameter. The type unit's DIEs must feed the same
// classes/typedefs/TypeFactory tables CUs feed; the CU's ref_sig8
// return type stays honestly unresolved (no hasRetType/returnsVoid).

struct TuPool {
    std::vector<uint8_t> b;
    uint32_t cuC = 0, point = 0, x = 0, y = 0, integer = 0;
    uint32_t getX = 0, p = 0, unitNm = 0;
    TuPool() {
        auto add = [&](const char* s) {
            const uint32_t off = static_cast<uint32_t>(b.size());
            for (const char* q = s; *q; ++q)
                b.push_back(static_cast<uint8_t>(*q));
            b.push_back(0);
            return off;
        };
        cuC = add("cu.c");
        point = add("Point");
        x = add("x");
        y = add("y");
        integer = add("int");
        getX = add("getX");
        p = add("p");
        unitNm = add("Point");  // type-unit DIE name
    }
};

// Abbrev table for the TU fixtures: 1=compile_unit, 2=type_unit,
// 3=structure_type, 4=member, 5=subprogram (ref_sig8 type),
// 6=formal_parameter, 7=base_type.
std::vector<uint8_t> makeTuAbbrev() {
    Buf b;
    b.uleb(1); b.uleb(0x11); b.u8(1);                  // compile_unit
    pair(b, 0x03, 0x0e);                               // name strp
    pair(b, 0x11, 0x01);                               // low_pc addr
    pair(b, 0x12, 0x06);                               // high_pc data4
    pair(b, 0, 0);
    b.uleb(2); b.uleb(0x41); b.u8(1);                  // type_unit
    pair(b, 0x03, 0x0e);
    pair(b, 0, 0);
    b.uleb(3); b.uleb(0x13); b.u8(1);                  // structure_type
    pair(b, 0x03, 0x0e);
    pair(b, 0x0b, 0x0b);                               // byte_size data1
    pair(b, 0, 0);
    b.uleb(4); b.uleb(0x0d); b.u8(0);                  // member
    pair(b, 0x03, 0x0e);
    pair(b, 0x38, 0x0f);                               // data_member_location udata
    pair(b, 0x49, 0x13);                               // type ref4
    pair(b, 0, 0);
    b.uleb(5); b.uleb(0x2e); b.u8(1);                  // subprogram
    pair(b, 0x11, 0x01);
    pair(b, 0x12, 0x06);
    pair(b, 0x49, 0x20);                               // type ref_sig8
    pair(b, 0, 0);
    b.uleb(6); b.uleb(0x05); b.u8(0);                  // formal_parameter
    pair(b, 0x03, 0x0e);
    pair(b, 0x49, 0x13);                               // type ref4
    pair(b, 0, 0);
    b.uleb(7); b.uleb(0x24); b.u8(0);                  // base_type
    pair(b, 0x03, 0x0e);
    pair(b, 0x0b, 0x0b);                               // byte_size data1
    pair(b, 0x3e, 0x0b);                               // encoding data1
    pair(b, 0, 0);
    b.uleb(8); b.uleb(0x0f); b.u8(0);                  // pointer_type
    pair(b, 0x49, 0x20);                               // type ref_sig8
    pair(b, 0, 0);
    b.uleb(9); b.uleb(0x05); b.u8(0);                  // formal_parameter
    pair(b, 0x03, 0x0e);
    pair(b, 0x49, 0x20);                               // type ref_sig8
    pair(b, 0, 0);
    b.uleb(0);
    return b.b;
}

constexpr uint64_t kTuSignature = 0xAABBCCDDEEFF0011ull;

// Emits one type unit describing `struct Point { int x; int y; }`.
// `version` 5 writes the DWARF5 header (unit_type=DW_UT_type +
// signature/type_offset trailer); version <=4 writes the DWARF4
// .debug_types header (no unit_type; signature/type_offset trailer
// after address_size). Returns via `structRel`/`sig` nothing — the
// caller reads DwarfInfo::typeUnits for bookkeeping.
void emitPointTypeUnit(Buf& b, const TuPool& s, uint16_t version) {
    const size_t unitStart = b.tell();
    const size_t lenAt = b.tell();
    b.u32(0);                                   // unit_length
    b.u16(version);
    if (version >= 5) {
        b.u8(2);                                // DW_UT_type
        b.u8(4);                                // address_size
        b.u32(0);                               // debug_abbrev_offset
    } else {
        b.u32(0);                               // debug_abbrev_offset
        b.u8(4);                                // address_size
    }
    b.u64(kTuSignature);                        // type_signature
    const size_t typeOffAt = b.tell();
    b.u32(0);                                   // type_offset (patched)
    b.uleb(2); b.u32(s.unitNm);                 // type_unit DIE
    const size_t structPos = b.tell();
    b.uleb(3); b.u32(s.point); b.u8(8);         // struct Point, size 8
    const size_t intPos = b.tell();
    b.uleb(7); b.u32(s.integer); b.u8(4); b.u8(5);  // int base type
    const uint32_t intRef =
        static_cast<uint32_t>(intPos - unitStart);
    b.uleb(4); b.u32(s.x); b.uleb(0); b.u32(intRef);   // member x @0
    b.uleb(4); b.u32(s.y); b.uleb(4); b.u32(intRef);   // member y @4
    b.u8(0);                                    // end struct children
    b.u8(0);                                    // end type_unit children
    b.patch32(typeOffAt,
              static_cast<uint32_t>(structPos - unitStart));
    b.patch32(lenAt, static_cast<uint32_t>(b.tell() - lenAt - 4));
}

// Emits a DWARF5 DW_UT_compile unit: CU "cu.c" [0x1000,+0x40) containing
// subprogram getX(p:int)-><ref_sig8 Point> at [0x2000,+0x20) plus a
// CU-local int base type the parameter references.
void emitPointCu(Buf& b, const TuPool& s) {
    const size_t unitStart = b.tell();
    const size_t lenAt = b.tell();
    b.u32(0); b.u16(5); b.u8(1); b.u8(4); b.u32(0);
    b.uleb(1); b.u32(s.cuC);                     // CU DIE
    b.u32(0x1000); b.u32(0x40);                  // low_pc, high_pc off
    const size_t intPos = b.tell();
    b.uleb(7); b.u32(s.integer); b.u8(4); b.u8(5);  // int base type
    const uint32_t intRef =
        static_cast<uint32_t>(intPos - unitStart);
    b.uleb(5);                                   // subprogram children
    b.u32(0x2000); b.u32(0x20);                  // low_pc, high_pc off
    b.u64(kTuSignature);                         // type ref_sig8 -> TU
    b.uleb(6); b.u32(s.p); b.u32(intRef);        // param p : int
    b.u8(0);                                     // end subprogram
    b.u8(0);                                     // end CU
    b.patch32(lenAt, static_cast<uint32_t>(b.tell() - lenAt - 4));
}

// Emits a DWARF5 CU whose use(p) subprogram at [0x2000,+0x20) returns
// `retSig` and takes `p` typed through a CU-local pointer DIE whose own
// DW_AT_type is DW_FORM_ref_sig8 `pointeeSig` — exercising the
// CU-pointer -> signature -> TU-struct hop for parameter member layouts.
void emitPointPtrCu(Buf& b, const TuPool& s, uint64_t retSig,
                    uint64_t pointeeSig) {
    const size_t unitStart = b.tell();
    const size_t lenAt = b.tell();
    b.u32(0); b.u16(5); b.u8(1); b.u8(4); b.u32(0);
    b.uleb(1); b.u32(s.cuC);                     // CU DIE
    b.u32(0x1000); b.u32(0x40);                  // low_pc, high_pc off
    const size_t ptrPos = b.tell();
    b.uleb(8); b.u64(pointeeSig);                // ptr DIE: -> ref_sig8
    const uint32_t ptrRef =
        static_cast<uint32_t>(ptrPos - unitStart);
    b.uleb(5);                                   // subprogram children
    b.u32(0x2000); b.u32(0x20);                  // low_pc, high_pc off
    b.u64(retSig);                               // return type ref_sig8
    b.uleb(6); b.u32(s.p); b.u32(ptrRef);        // param p : ref4 -> ptr
    b.u8(0);                                     // end subprogram
    b.u8(0);                                     // end CU
    b.patch32(lenAt, static_cast<uint32_t>(b.tell() - lenAt - 4));
}

// Emits a CU whose subprogram return type AND sole parameter are both
// DW_FORM_ref_sig8 values that match no parsed type unit — the honest
// degradation case (no ret type, paramsComplete=false).
void emitDanglingCu(Buf& b, const TuPool& s) {
    const size_t lenAt = b.tell();
    b.u32(0); b.u16(5); b.u8(1); b.u8(4); b.u32(0);
    b.uleb(1); b.u32(s.cuC);
    b.u32(0x1000); b.u32(0x40);
    b.uleb(5);
    b.u32(0x2000); b.u32(0x20);
    b.u64(0xDEADBEEFCAFEBABEull);                // unknown return sig
    b.uleb(9); b.u32(s.p);
    b.u64(0x1234567890ABCDEFull);                // unknown param sig
    b.u8(0);
    b.u8(0);
    b.patch32(lenAt, static_cast<uint32_t>(b.tell() - lenAt - 4));
}

void checkPointTypeUnit(const dc::DwarfInfo& di, uint64_t tuInfoOff,
                        uint64_t tuTypeOffset) {
    using namespace dc;
    CHECK(di.ok);
    // Type-unit bookkeeping: signature, name, type DIE offset, stream.
    CHECK(di.typeUnits.size() == 1);
    if (di.typeUnits.empty()) return;
    const DwarfTypeUnit& tu = di.typeUnits[0];
    CHECK(tu.signature == kTuSignature);
    CHECK(tu.name == "Point");
    CHECK(tu.typeOffset == tuTypeOffset);
    CHECK(tu.infoOffset == tuInfoOff);
    CHECK(tu.streamId == 0);
    // The TU's aggregate DIE fed the shared type tables.
    CHECK(di.classes.size() == 1);
    if (!di.classes.empty()) {
        const DwarfClassInfo& ci = di.classes[0];
        CHECK(ci.name == "Point");
        CHECK(ci.tag == 0x13);
        CHECK(ci.byteSize == 8);
        CHECK(ci.members.size() == 2);
        if (ci.members.size() == 2) {
            CHECK(ci.members[0].name == "x" && ci.members[0].offset == 0);
            CHECK(ci.members[1].name == "y" && ci.members[1].offset == 4);
            CHECK(ci.members[0].type == "int32_t");
        }
    }
    CHECK(di.types.byName.count("Point") == 1);
    CHECK(di.cuStreamIds.count(tuInfoOff) == 1);
}

void testTypeUnits() {
    using namespace dc;
    const TuPool pool;
    const auto abbrev = makeTuAbbrev();
    // DWARF5: type unit first, then the compile unit, one .debug_info.
    {
        Buf info;
        emitPointTypeUnit(info, pool, 5);
        const size_t cuOff = info.tell();
        emitPointCu(info, pool);
        const DwarfInfo di = parseDwarfSections(info.b, abbrev, pool.b,
                                                {});
        checkPointTypeUnit(di, 0, 29);  // 24B v5 hdr + 5B unit DIE
        CHECK(di.cuStreamIds.count(cuOff) == 1);
        CHECK(di.cuNames.size() == 1);
        for (const auto& [off, nm] : di.cuNames) {
            (void)off;
            CHECK(nm == "cu.c");  // TU name goes to typeUnits, not cuNames
        }
        // The CU still harvests; its ref_sig8 return type now resolves
        // through the type-unit pool. The canonical vocabulary has no
        // struct spelling, so the aggregate degrades to int32_t — the
        // same spelling a CU-local struct return produces.
        CHECK(di.funcs.size() == 1);
        const auto it = di.funcs.find(0x2000);
        CHECK(it != di.funcs.end());
        if (it != di.funcs.end()) {
            CHECK(it->second.hasRetType);
            CHECK(it->second.retType == "int32_t");
            CHECK(!it->second.returnsVoid);
            CHECK(it->second.paramsComplete);
            CHECK(it->second.params.size() == 1);
            if (!it->second.params.empty()) {
                CHECK(it->second.params[0].name == "p");
                CHECK(it->second.params[0].type == "int32_t");
            }
        }
    }
    // Compile unit first, type unit second — order must not matter.
    {
        Buf info;
        const size_t cuOff = 0;
        emitPointCu(info, pool);
        const size_t tuOff = info.tell();
        emitPointTypeUnit(info, pool, 5);
        const DwarfInfo di = parseDwarfSections(info.b, abbrev, pool.b,
                                                {});
        checkPointTypeUnit(di, tuOff, 29);
        CHECK(di.cuStreamIds.count(cuOff) == 1);
        CHECK(di.funcs.count(0x2000) == 1);
        // CU-before-TU ordering resolves identically.
        const auto it = di.funcs.find(0x2000);
        if (it != di.funcs.end()) CHECK(it->second.hasRetType);
    }
    // DW_UT_split_type (6) parses identically.
    {
        Buf info;
        const size_t tuStart = info.tell();
        emitPointTypeUnit(info, pool, 5);
        info.b[tuStart + 6] = 6;  // unit_type: DW_UT_type -> split_type
        const DwarfInfo di = parseDwarfSections(info.b, abbrev, pool.b,
                                                {});
        CHECK(di.typeUnits.size() == 1);
        CHECK(di.classes.size() == 1);
        CHECK(di.ok);
    }
    // DWARF4 .debug_types: version-4 header, no unit_type field, and the
    // section supplied via typesSec (17th argument) with no .debug_info.
    {
        Buf types;
        emitPointTypeUnit(types, pool, 4);
        const DwarfInfo di = parseDwarfSections(
            {}, abbrev, pool.b, {}, {}, {}, {}, {}, {}, {}, {}, {},
            {}, {}, {}, {}, types.b);
        CHECK(di.ok);
        CHECK(di.funcs.empty());
        // v4 header is one byte shorter than v5's trailer-inclusive
        // prefix layout used above: 23B header + 5B unit DIE = 28.
        checkPointTypeUnit(di, 0, 28);
    }
    // DWARF4 .debug_types alongside a normal .debug_info CU.
    {
        Buf info;
        const size_t cuOff = 0;
        emitPointCu(info, pool);
        Buf types;
        emitPointTypeUnit(types, pool, 4);
        const DwarfInfo di = parseDwarfSections(
            info.b, abbrev, pool.b, {}, {}, {}, {}, {}, {}, {}, {},
            {}, {}, {}, {}, {}, types.b);
        CHECK(di.funcs.count(0x2000) == 1);
        checkPointTypeUnit(di, 0, 28);
        CHECK(di.cuStreamIds.count(cuOff) == 1);
        // .debug_types TUs resolve ref_sig8 the same as DW_UT_type ones.
        const auto it = di.funcs.find(0x2000);
        if (it != di.funcs.end()) CHECK(it->second.hasRetType);
    }
    // Malformed: a type unit with no DIEs (unit_length ends right after
    // the type_offset trailer) is skipped without disturbing the
    // following compile unit.
    {
        Buf info;
        const size_t lenAt = info.tell();
        info.u32(0); info.u16(5); info.u8(2); info.u8(4); info.u32(0);
        info.u64(kTuSignature); info.u32(0);   // trailer, then no DIEs
        info.patch32(lenAt,
                     static_cast<uint32_t>(info.tell() - lenAt - 4));
        emitPointCu(info, pool);
        const DwarfInfo di = parseDwarfSections(info.b, abbrev, pool.b,
                                                {});
        CHECK(di.typeUnits.empty());
        CHECK(di.funcs.count(0x2000) == 1);
        CHECK(di.ok);
    }
    // Malformed: DW_UT_type whose root DIE is not DW_TAG_type_unit is
    // rejected by the tag check.
    {
        Buf info;
        const size_t lenAt = info.tell();
        info.u32(0); info.u16(5); info.u8(2); info.u8(4); info.u32(0);
        info.u64(kTuSignature); info.u32(0);
        info.uleb(1);                    // compile_unit DIE, not type_unit
        info.u32(pool.cuC); info.u32(0x1000); info.u32(0x40);
        info.u8(0); info.u8(0);
        info.patch32(lenAt, static_cast<uint32_t>(info.tell() - lenAt - 4));
        const DwarfInfo di = parseDwarfSections(info.b, abbrev, pool.b,
                                                {});
        CHECK(di.typeUnits.empty());
        CHECK(di.classes.empty());
        CHECK(!di.ok);
    }
}

// Cross-unit DW_FORM_ref_sig8 resolution: a CU parameter whose type is a
// CU-local pointer DIE referencing the type unit's struct by signature
// must recover the pointee's member layout, and a dangling signature
// must degrade honestly.
void testRefSigResolution() {
    using namespace dc;
    const TuPool pool;
    const auto abbrev = makeTuAbbrev();
    // TU first, then a CU taking `Point *p` (pointer DIE -> ref_sig8)
    // and returning <ref_sig8 Point>: param spelling, pointee members,
    // and return type must all resolve.
    {
        Buf info;
        emitPointTypeUnit(info, pool, 5);
        emitPointPtrCu(info, pool, kTuSignature, kTuSignature);
        const DwarfInfo di = parseDwarfSections(info.b, abbrev, pool.b,
                                                {});
        CHECK(di.funcs.size() == 1);
        const auto it = di.funcs.find(0x2000);
        CHECK(it != di.funcs.end());
        if (it == di.funcs.end()) return;
        const DwarfFunc& f = it->second;
        CHECK(f.hasRetType);
        CHECK(f.retType == "int32_t");
        CHECK(!f.returnsVoid);
        CHECK(f.paramsComplete);
        CHECK(f.params.size() == 1);
        if (f.params.empty()) return;
        const DwarfParam& p = f.params[0];
        CHECK(p.name == "p");
        CHECK(p.type == "int32_t *");
        CHECK(p.structName == "Point");
        CHECK(p.structMembers.size() == 2);
        if (p.structMembers.size() == 2) {
            CHECK(p.structMembers[0].name == "x");
            CHECK(p.structMembers[0].offset == 0);
            CHECK(p.structMembers[0].type == "int32_t");
            CHECK(p.structMembers[1].name == "y");
            CHECK(p.structMembers[1].offset == 4);
        }
    }
    // Same, but the type unit lives in DWARF4 .debug_types while the CU
    // is in .debug_info — the cross-section-stream case.
    {
        Buf info;
        emitPointPtrCu(info, pool, kTuSignature, kTuSignature);
        Buf types;
        emitPointTypeUnit(types, pool, 4);
        const DwarfInfo di = parseDwarfSections(
            info.b, abbrev, pool.b, {}, {}, {}, {}, {}, {}, {}, {},
            {}, {}, {}, {}, {}, types.b);
        const auto it = di.funcs.find(0x2000);
        CHECK(it != di.funcs.end());
        if (it == di.funcs.end()) return;
        CHECK(it->second.paramsComplete);
        CHECK(it->second.params.size() == 1);
        if (!it->second.params.empty()) {
            CHECK(it->second.params[0].type == "int32_t *");
            CHECK(it->second.params[0].structName == "Point");
        }
    }
    // Negative: signatures matching no parsed unit stay degraded —
    // no return type, paramsComplete=false, nothing guessed.
    {
        Buf info;
        emitPointTypeUnit(info, pool, 5);   // TU present but unreferenced
        emitDanglingCu(info, pool);
        const DwarfInfo di = parseDwarfSections(info.b, abbrev, pool.b,
                                                {});
        CHECK(di.funcs.size() == 1);
        const auto it = di.funcs.find(0x2000);
        CHECK(it != di.funcs.end());
        if (it == di.funcs.end()) return;
        const DwarfFunc& f = it->second;
        CHECK(!f.hasRetType);
        CHECK(!f.returnsVoid);
        CHECK(!f.paramsComplete);
        CHECK(f.params.empty());
    }
}

int main() {
    testBitfields();
    testPreDwarf5();
    testAddrSize8();
    testMalformed();
    testIndexedForms();
    testLineStrp();
    testLineStrx();
    testLineStrDegrade();
    testLoclistx();
    testRnglistx();
    testInlineSites();
    testClassAndSpec();
    testOriginChains();
    testOriginChainNames();
    testSplitDwarf();
    testTypeUnits();
    testRefSigResolution();
    testLineApi();
    testDwarfTypes();
    testDebugNames();
    testDebugNamesImplicitCu();
    testDebugNamesMultiUnit();
    testDebugNamesFuncNames();
    testDebugNamesMalformed();
    testAranges();
    testArangesMalformed();
    testLocExprFormat();
    testLocListsExposed();
    testRngListsExposed();
    testLocSectionExposed();
    testListsMalformed();
    testEvalLocExpr();
    testLocEntrySelection();
    testLocValueAt();
    testLocExprRecovery();
    testDwarfEnums();
    testAnonAggregates();
    testDwarfTypedefs();
    testPtrLocalMembers();
    testDwoPathResolution();
    testDwoFileLoading();
    testCrossFileDwo();
    testCrossFileDwoMulti();
    testCrossFileDwoListStreams();
    testCrossFileDwoElf();
    testDebugLinkFile();
    testBuildIdFile();
    if (failures != 0) {
        std::fprintf(stderr, "%d test(s) failed\n", failures);
        return 1;
    }
    std::printf("all dwarf tests passed\n");
    return 0;
}
