// Go pclntab parser tests: synthetic pcHeader/functab/_func/pctab
// fixtures built in-memory for the Go 1.20+ (magic 0xFFFFFFF1),
// 1.18–1.19 (0xFFFFFFF0), 1.16–1.17 (0xFFFFFFFA) and <=1.15
// (0xFFFFFFFB) formats, plus malformed-input hardening and a
// ProgramView locate-path check via a minimal stub view. A real-Go-
// binary smoke test runs only when one is passed on the command line
// (argv[1]) or found at a well-known path. Built as its own executable
// (dc_gopcln_tests) like dc_dwarf_tests/dc_pdb_tests.

#include "dc/gopcln.hpp"
#include "dc/image.hpp"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <optional>
#include <span>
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

// Little-endian buffer writer.
struct Buf {
    std::vector<uint8_t> b;
    void u8(uint8_t v) { b.push_back(v); }
    void u32(uint32_t v) {
        for (int i = 0; i < 4; ++i) b.push_back(static_cast<uint8_t>(v >> (8 * i)));
    }
    void u64(uint64_t v) {
        for (int i = 0; i < 8; ++i)
            b.push_back(static_cast<uint8_t>(v >> (8 * i)));
    }
    void bytes(std::initializer_list<uint8_t> v) {
        b.insert(b.end(), v.begin(), v.end());
    }
    void zeros(size_t n) { b.insert(b.end(), n, 0); }
    void str(const char* s) {
        for (const char* p = s; *p; ++p) b.push_back(static_cast<uint8_t>(*p));
        b.push_back(0);
    }
    void padTo(size_t n) { while (b.size() < n) b.push_back(0); }
};

// Write helpers at absolute offsets.
void poke32(std::vector<uint8_t>& b, size_t off, uint32_t v) {
    for (int i = 0; i < 4; ++i) b[off + i] = static_cast<uint8_t>(v >> (8 * i));
}
void poke64(std::vector<uint8_t>& b, size_t off, uint64_t v) {
    for (int i = 0; i < 8; ++i) b[off + i] = static_cast<uint8_t>(v >> (8 * i));
}
void poke16(std::vector<uint8_t>& b, size_t off, uint16_t v) {
    b[off] = static_cast<uint8_t>(v);
    b[off + 1] = static_cast<uint8_t>(v >> 8);
}

// ------------------------------------------------------------------
// Synthetic Go 1.20+/1.18 pclntab builder (see makeGo118ish below).
// ------------------------------------------------------------------
// Sequential builder for the Go 1.18/1.20 family. NOTE: pc-table
// offset 0 means "absent" (a real pclntab convention), so pctab starts
// with a 4-byte pad. The funcnametab is NOT padded in real linker
// output — the first name sits at offset 0 and nameOff==0 is a valid
// reference; this fixture pads it anyway so both layouts get coverage
// (the unpadded reality is pinned in testNoFuncnamePad).
std::vector<uint8_t> makeGo118ish(uint32_t magic, bool hasStartLine) {
    Buf b;
    b.zeros(72);  // pcHeader: 8 + 8*u64 words
    auto& v = b.b;
    poke32(v, 0, magic);
    v[4] = 0; v[5] = 0; v[6] = 1; v[7] = 8;

    // funcnametab @72: "\0" "main.main\0" "main.foo\0" (nameOffs 1, 11)
    b.u8(0);
    b.str("main.main");
    b.str("main.foo");
    const size_t funcnameOff = 72;
    const size_t cuOff = b.b.size();
    // cutab: u32 {0, 8}
    b.u32(0);
    b.u32(8);
    const size_t filetabOff = b.b.size();
    // filetab: "main.go\0x.go\0"
    const char* files = "main.go\0x.go\0";
    for (int i = 0; i < 13; ++i) b.u8(static_cast<uint8_t>(files[i]));
    const size_t pctabOff = b.b.size();
    // pctab: 4B pad + f0 pcfile@4 {02 80 02 00}, f0 pcln@8 {16 80 02 00},
    //        f1 pcfile@12, f1 pcln@16 {2A 80 02 00}
    b.zeros(4);
    b.bytes({0x02, 0x80, 0x02, 0x00, 0x16, 0x80, 0x02, 0x00,
             0x02, 0x80, 0x02, 0x00, 0x2A, 0x80, 0x02, 0x00});
    const size_t pclnOff = b.b.size();
    // functab: (2*2+1)*4 = 20B {entryoff,funcoff}x2 + end entryoff.
    // funcoffs are relative to pclnOff; _func0 follows functab.
    const size_t fsz = hasStartLine ? 44 : 40;
    const uint32_t f0off = 20, f1off = static_cast<uint32_t>(20 + fsz);
    b.u32(0); b.u32(f0off);
    b.u32(0x200); b.u32(f1off);
    b.u32(0x400);
    const size_t func0Off = b.b.size();  // == pclnOff + 20
    auto putFunc = [&](uint32_t entryOff, uint32_t nameOff, uint32_t args,
                       uint32_t pcfile, uint32_t pcln, uint32_t cu,
                       int32_t startLine) {
        const size_t off = b.b.size();
        b.b.resize(off + fsz);  // zero-fills the tail bytes
        uint8_t* f = v.data() + off;
        auto w32 = [&](int i, uint32_t x) {
            std::memcpy(f + i * 4, &x, 4);
        };
        w32(0, entryOff);
        w32(1, nameOff);
        w32(2, args);
        w32(3, 0);  // deferreturn
        w32(4, 0);  // pcsp
        w32(5, pcfile);
        w32(6, pcln);
        w32(7, 0);  // npcdata
        w32(8, cu); // cuOffset
        if (hasStartLine) w32(9, static_cast<uint32_t>(startLine));
    };
    putFunc(0, 1, 16, 4, 8, 0, 10);         // main.main
    putFunc(0x200, 11, 8, 12, 16, 1, 20);   // main.foo

    // patch header words
    const uint64_t w[8] = {2, 2, 0x401000,
                           static_cast<uint64_t>(funcnameOff),
                           static_cast<uint64_t>(cuOff),
                           static_cast<uint64_t>(filetabOff),
                           static_cast<uint64_t>(pctabOff),
                           static_cast<uint64_t>(pclnOff)};
    for (int i = 0; i < 8; ++i) poke64(v, 8 + i * 8, w[i]);
    (void)func0Off;
    return b.b;
}

void testGo120() {
    auto bytes = makeGo118ish(0xFFFFFFF1, true);
    auto r = dc::GoPclnTab::parse(std::span<const uint8_t>(bytes));
    CHECK(r.ok);
    if (!r.ok) {
        std::fprintf(stderr, "go120 parse failed: %s\n", r.error.c_str());
        return;
    }
    const dc::GoPclnTab& t = r.value;
    CHECK(t.version() == dc::GoPclnVersion::Go120);
    CHECK(t.quantum() == 1);
    CHECK(t.ptrSize() == 8);
    CHECK(!t.bigEndian());
    CHECK(t.textStart() == 0x401000);
    CHECK(t.nfunc() == 2);
    CHECK(t.nfiles() == 2);
    CHECK(t.functions().size() == 2);

    const auto& f0 = t.functions()[0];
    CHECK(f0.entry == 0x401000);
    CHECK(f0.end == 0x401200);
    CHECK(f0.name == "main.main");
    CHECK(f0.file == "main.go");
    CHECK(f0.startLine == 10);
    CHECK(f0.argsSize == 16);

    const auto& f1 = t.functions()[1];
    CHECK(f1.entry == 0x401200);
    CHECK(f1.end == 0x401400);
    CHECK(f1.name == "main.foo");
    CHECK(f1.file == "x.go");
    CHECK(f1.startLine == 20);

    CHECK(t.functionAt(0x401000) == &f0);
    CHECK(t.functionAt(0x4010FF) == &f0);
    CHECK(t.functionAt(0x401200) == &f1);
    CHECK(t.functionAt(0x401500) == nullptr);
    CHECK(t.functionContaining(0x401150) == &f0);
    CHECK(t.functionContaining(0x999999) == &f1);  // nearest preceding

    // lineForPC: pcvalue tables cover [entry, entry+0x100).
    auto l0 = t.lineForPC(0x401000);
    CHECK(l0.valid);
    CHECK(l0.file == "main.go");
    CHECK(l0.line == 10);
    auto l0b = t.lineForPC(0x401080);
    CHECK(l0b.valid && l0b.line == 10);
    auto l1 = t.lineForPC(0x401200);
    CHECK(l1.valid);
    CHECK(l1.file == "x.go");
    CHECK(l1.line == 20);
    auto lbad = t.lineForPC(0x500000);
    CHECK(!lbad.valid);

    // textStart override: fills in a ZERO header field only — a nonzero
    // header value is authoritative. This fixture carries 0x401000, so
    // the override must be ignored.
    auto r2 = dc::GoPclnTab::parse(
        std::span<const uint8_t>(bytes), 0x900000);
    CHECK(r2.ok);
    if (r2.ok) CHECK(r2.value.functions()[0].entry == 0x401000);

    // Zero header field (what real linked binaries store — the runtime
    // resolves entries against moduledata.text at startup): the
    // override fills in.
    auto zeroed = bytes;
    poke64(zeroed, 8 + 2 * 8, 0);  // header word index 2 == textStart
    auto r3 = dc::GoPclnTab::parse(
        std::span<const uint8_t>(zeroed), 0x900000);
    CHECK(r3.ok);
    if (r3.ok) {
        CHECK(r3.value.textStart() == 0x900000);
        CHECK(r3.value.functions()[0].entry == 0x900000);
        CHECK(r3.value.functions()[1].entry == 0x900200);
    }
    // Zero header and no override: entries stay raw text-relative
    // offsets (span-only parse has no image to derive a base from).
    auto r4 = dc::GoPclnTab::parse(std::span<const uint8_t>(zeroed));
    CHECK(r4.ok);
    if (r4.ok) CHECK(r4.value.functions()[0].entry == 0);
}

void testGo118() {
    auto bytes = makeGo118ish(0xFFFFFFF0, false);
    auto r = dc::GoPclnTab::parse(std::span<const uint8_t>(bytes));
    CHECK(r.ok);
    if (!r.ok) {
        std::fprintf(stderr, "go118 parse failed: %s\n", r.error.c_str());
        return;
    }
    const dc::GoPclnTab& t = r.value;
    CHECK(t.version() == dc::GoPclnVersion::Go118);
    CHECK(t.nfunc() == 2);
    CHECK(t.functions()[0].name == "main.main");
    CHECK(t.functions()[0].startLine == -1);  // not recorded pre-1.20
    CHECK(t.functions()[1].file == "x.go");
    auto l = t.lineForPC(0x401200);
    CHECK(l.valid && l.line == 20 && l.file == "x.go");
}

// ------------------------------------------------------------------
// Synthetic Go 1.16/1.17 pclntab (magic fa, ptrSize 8, no textStart;
// functab/_func entries are absolute u64 PCs).
// ------------------------------------------------------------------
// Build go116 sequentially (offsets are computed, not hand-counted).
std::vector<uint8_t> makeGo116Seq() {
    Buf b;
    // header: 8 + 7*8 = 64 bytes
    b.zeros(64);
    auto& v = b.b;
    poke32(v, 0, 0xFFFFFFFA);
    v[4] = 0; v[5] = 0; v[6] = 1; v[7] = 8;

    // funcnametab @64: "\0" pad (nameOff 0 = absent) then names at 1, 8
    b.u8(0);
    b.str("main.a");  // -> nameOff 1
    b.str("main.b");  // -> nameOff 8
    const size_t funcnameOff = 64;
    const size_t cuOff = b.b.size();

    // cutab: 2 x u32 {0, 8}
    b.u32(0); b.u32(8);
    const size_t filetabOff = b.b.size();

    // filetab: "main.go\0x.go\0" 13B
    const char* files = "main.go\0x.go\0";
    for (int i = 0; i < 13; ++i) b.u8(static_cast<uint8_t>(files[i]));
    const size_t pctabOff = b.b.size();

    // pctab: 4B pad (offset 0 = no table) then f0 pcfile@4, pcln@8;
    //        f1 pcfile@12, pcln@16.
    b.zeros(4);
    b.bytes({0x02, 0x80, 0x02, 0x00, 0x16, 0x80, 0x02, 0x00,
             0x02, 0x80, 0x02, 0x00, 0x2A, 0x80, 0x02, 0x00});
    const size_t pclnOff = b.b.size();

    // functab: (2*2+1)*8 = 40B: {entry u64, funcoff u64} x2 + term u64
    // func0 entry 0x500000, func1 0x500200, end 0x500400
    // funcoffs relative to pclnOff; _funcs follow functab (40B).
    const uint64_t f0off = 40, f1off = 40 + 48;  // _func sizes below
    b.u64(0x500000); b.u64(f0off);
    b.u64(0x500200); b.u64(f1off);
    b.u64(0x500400);
    const size_t func0Off = b.b.size();  // pclnOff+40
    // _func0: entry u64, then 8 u32 fields, then funcID byte
    b.u64(0x500000);
    b.u32(1);   // nameOff -> "main.a"
    b.u32(8);   // args
    b.u32(0);   // deferreturn
    b.u32(0);   // pcsp
    b.u32(4);   // pcfile -> pctab+4
    b.u32(8);   // pcln   -> pctab+8
    b.u32(0);   // npcdata
    b.u32(0);   // cuOffset
    b.u8(0);    // funcID
    b.zeros(7); // pad to 48
    // _func1
    b.u64(0x500200);
    b.u32(8);   // nameOff -> "main.b"
    b.u32(8);
    b.u32(0);
    b.u32(0);
    b.u32(12);  // pcfile -> pctab+12
    b.u32(16);  // pcln   -> pctab+16
    b.u32(0);
    b.u32(1);   // cuOffset = 1 -> cutab[1] = 8 -> "x.go"
    b.u8(0);
    b.zeros(7);

    // patch header words
    const uint64_t w[7] = {2, 2,
                           static_cast<uint64_t>(funcnameOff),
                           static_cast<uint64_t>(cuOff),
                           static_cast<uint64_t>(filetabOff),
                           static_cast<uint64_t>(pctabOff),
                           static_cast<uint64_t>(pclnOff)};
    for (int i = 0; i < 7; ++i) poke64(v, 8 + i * 8, w[i]);
    (void)func0Off;
    return b.b;
}

void testGo116() {
    auto bytes = makeGo116Seq();
    auto r = dc::GoPclnTab::parse(std::span<const uint8_t>(bytes));
    CHECK(r.ok);
    if (!r.ok) {
        std::fprintf(stderr, "go116 parse failed: %s\n", r.error.c_str());
        return;
    }
    const dc::GoPclnTab& t = r.value;
    CHECK(t.version() == dc::GoPclnVersion::Go116);
    CHECK(t.ptrSize() == 8);
    CHECK(t.textStart() == 0);  // no textStart word pre-1.18
    CHECK(t.nfunc() == 2);
    CHECK(t.functions()[0].entry == 0x500000);
    CHECK(t.functions()[0].end == 0x500200);
    CHECK(t.functions()[0].name == "main.a");
    CHECK(t.functions()[0].file == "main.go");
    CHECK(t.functions()[0].startLine == -1);
    CHECK(t.functions()[1].name == "main.b");
    CHECK(t.functions()[1].file == "x.go");
    auto l = t.lineForPC(0x500200);
    CHECK(l.valid && l.line == 20 && l.file == "x.go");
}

// ------------------------------------------------------------------
// Synthetic Go <=1.15 pclntab (magic fb): nfunc u64 @8, functab of
// u64 {entry, funcoff} pairs + terminator, u32 filetab offset array,
// all offsets absolute into the blob.
// ------------------------------------------------------------------
// Build go12 (<=1.15) with absolute offsets into a pre-sized buffer.
// Layout: header 16B | functab 24B | fileoff u32 | pad | filetab
// (count+entry) | pctab 8B | name | pad | file string | _func 40B.
std::vector<uint8_t> makeGo12Seq() {
    Buf b;
    b.zeros(144);
    auto& v = b.b;
    poke32(v, 0, 0xFFFFFFFB);  // go12magic
    v[4] = 0; v[5] = 0; v[6] = 1; v[7] = 8;  // pads, quantum, ptrSize
    poke64(v, 8, 1);           // nfunc = 1 (u64 @8)
    // functab @16: {entry=0x600000, funcoff=104}, terminator 0x600100
    poke64(v, 16, 0x600000);
    poke64(v, 24, 104);
    poke64(v, 32, 0x600100);
    // filetabPos @40 -> filetab @48
    poke32(v, 40, 48);
    // filetab @48: count=2, filetab[4*1] @52 -> "main.go" @96
    poke32(v, 48, 2);
    poke32(v, 52, 96);
    // pctab @56 (absolute offsets into the blob):
    //   pcfile @56 {04 80 02 00} -> fileno 1; pcln @60 {16 80 02 00} -> 10
    v[56] = 0x04; v[57] = 0x80; v[58] = 0x02; v[59] = 0x00;
    v[60] = 0x16; v[61] = 0x80; v[62] = 0x02; v[63] = 0x00;
    // func name "main.old\0" @64 (funcnametab == whole blob)
    const char* nm = "main.old";
    for (int i = 0; i <= 8; ++i) v[64 + i] = static_cast<uint8_t>(nm[i]);
    // file name "main.go\0" @96
    const char* fn = "main.go";
    for (int i = 0; i <= 7; ++i) v[96 + i] = static_cast<uint8_t>(fn[i]);
    // _func @104: entry u64, nameoff@112=64, args, deferret, pcsp,
    // pcfile=56, pcln=60, npcdata, funcID/pad/nfuncdata
    poke64(v, 104, 0x600000);
    poke32(v, 112, 64);   // nameOff absolute -> "main.old"
    poke32(v, 116, 8);    // args
    poke32(v, 120, 0);    // deferreturn
    poke32(v, 124, 0);    // pcsp
    poke32(v, 128, 56);   // pcfile -> pctab @56
    poke32(v, 132, 60);   // pcln   -> pctab @60
    poke32(v, 136, 0);    // npcdata
    // funcID @140 + pad + nfuncdata already zero
    return b.b;
}

void testGo12() {
    auto bytes = makeGo12Seq();
    auto r = dc::GoPclnTab::parse(std::span<const uint8_t>(bytes));
    CHECK(r.ok);
    if (!r.ok) {
        std::fprintf(stderr, "go12 parse failed: %s\n", r.error.c_str());
        return;
    }
    const dc::GoPclnTab& t = r.value;
    CHECK(t.version() == dc::GoPclnVersion::Go12);
    CHECK(t.nfunc() == 1);
    CHECK(t.nfiles() == 2);
    CHECK(t.functions()[0].entry == 0x600000);
    CHECK(t.functions()[0].end == 0x600100);
    CHECK(t.functions()[0].name == "main.old");
    CHECK(t.functions()[0].file == "main.go");
    CHECK(t.functions()[0].startLine == -1);
    auto l = t.lineForPC(0x600040);
    CHECK(l.valid && l.file == "main.go" && l.line == 10);
}

// ------------------------------------------------------------------
// Malformed input hardening.
// ------------------------------------------------------------------
void testMalformed() {
    {
        std::vector<uint8_t> e;
        auto r = dc::GoPclnTab::parse(std::span<const uint8_t>(e));
        CHECK(!r.ok);
    }
    {
        std::vector<uint8_t> s(8, 0);
        auto r = dc::GoPclnTab::parse(std::span<const uint8_t>(s));
        CHECK(!r.ok);
    }
    auto good = makeGo118ish(0xFFFFFFF1, true);

    // Bad magic.
    {
        auto b = good;
        b[0] = 0x00;
        CHECK(!dc::GoPclnTab::parse(std::span<const uint8_t>(b)).ok);
        b = good;
        b[0] = 0xF2;  // not a pclntab magic
        CHECK(!dc::GoPclnTab::parse(std::span<const uint8_t>(b)).ok);
    }
    // Bad pad / quantum / ptrSize.
    {
        auto b = good;
        b[4] = 1;
        CHECK(!dc::GoPclnTab::parse(std::span<const uint8_t>(b)).ok);
        b = good;
        b[6] = 3;
        CHECK(!dc::GoPclnTab::parse(std::span<const uint8_t>(b)).ok);
        b = good;
        b[7] = 2;
        CHECK(!dc::GoPclnTab::parse(std::span<const uint8_t>(b)).ok);
    }
    // Truncations at every interesting boundary must fail cleanly.
    // (functab sits at pclnOff=133 in this fixture; _func1 ends the
    // buffer.)
    const std::vector<size_t> cuts = {16,  40,  64,  72,  92,  100,
                                      113, 133, 145, 153, 197, 240,
                                      good.size() - 1};
    for (size_t n : cuts) {
        std::vector<uint8_t> t(good.begin(), good.begin() + n);
        auto r = dc::GoPclnTab::parse(std::span<const uint8_t>(t));
        CHECK(!r.ok);
    }
    // Absurd nfunc.
    {
        auto b = good;
        poke64(b, 8, 0x1000000);
        CHECK(!dc::GoPclnTab::parse(std::span<const uint8_t>(b)).ok);
    }
    // Unsorted functab entries (functab @133: e0,f0,e1,f1,end).
    {
        auto b = good;
        poke32(b, 133, 0x200);   // func0 entryoff > func1's
        poke32(b, 141, 0);
        auto r = dc::GoPclnTab::parse(std::span<const uint8_t>(b));
        CHECK(!r.ok);
    }
    // funcoff out of range (func0 funcoff @137).
    {
        auto b = good;
        poke32(b, 137, 0xFFFFFFF0);
        CHECK(!dc::GoPclnTab::parse(std::span<const uint8_t>(b)).ok);
    }
    // Table offsets out of order (filetabOff word -> beyond pctabOff).
    {
        auto b = good;
        poke64(b, 8 + 5 * 8, 200);
        CHECK(!dc::GoPclnTab::parse(std::span<const uint8_t>(b)).ok);
    }
    // Random single/multi-byte corruption: must never crash; result may
    // be ok or fail.
    {
        std::vector<uint8_t> t = good;
        for (size_t i = 0; i < t.size(); i += 31) {
            t[i] ^= 0xA5;
            auto r = dc::GoPclnTab::parse(std::span<const uint8_t>(t));
            (void)r;
            t[i] ^= 0xA5;
        }
    }
    // Same for the legacy format.
    {
        auto lg = makeGo12Seq();
        std::vector<uint8_t> t = lg;
        for (size_t i = 0; i < t.size(); i += 17) {
            t[i] ^= 0x5A;
            auto r = dc::GoPclnTab::parse(std::span<const uint8_t>(t));
            (void)r;
            t[i] ^= 0x5A;
        }
    }
}

// ------------------------------------------------------------------
// ProgramView locate path: minimal stub view serving raw bytes.
// ------------------------------------------------------------------
struct StubView : dc::ProgramView {
    std::vector<uint8_t> mem;
    dc::Addr base = 0;
    std::vector<dc::ElfSection> secs;
    std::vector<dc::ElfSymbol> syms;
    std::vector<dc::ElfSymbol> objs;

    std::optional<std::span<const uint8_t>> view(dc::Addr addr,
                                                size_t len) const override {
        if (addr < base || addr + len > base + mem.size() ||
            addr + len < addr) {
            return std::nullopt;
        }
        size_t off = static_cast<size_t>(addr - base);
        return std::span<const uint8_t>(mem.data() + off, len);
    }
    std::optional<uint32_t> readU32(dc::Addr a) const override {
        auto s = view(a, 4);
        if (!s) return std::nullopt;
        return static_cast<uint32_t>((*s)[0]) |
               (static_cast<uint32_t>((*s)[1]) << 8) |
               (static_cast<uint32_t>((*s)[2]) << 16) |
               (static_cast<uint32_t>((*s)[3]) << 24);
    }
    std::optional<uint16_t> readU16(dc::Addr a) const override {
        auto s = view(a, 2);
        if (!s) return std::nullopt;
        return static_cast<uint16_t>((*s)[0] | ((*s)[1] << 8));
    }
    bool isExecutableAddress(dc::Addr) const override { return false; }
    dc::Addr sectionEnd(dc::Addr) const override { return 0; }
    bool isReadOnlyData(dc::Addr, size_t) const override { return false; }
    dc::Addr entry() const override { return 0; }
    dc::ArchId arch() const override { return dc::ArchId::X64; }
    uint64_t fingerprint() const override { return 0; }
    const std::vector<dc::ElfSymbol>& symbols() const override {
        return syms;
    }
    std::vector<const dc::ElfSymbol*> functions() const override {
        return {};
    }
    const dc::ElfSymbol* functionAt(dc::Addr) const override {
        return nullptr;
    }
    const std::vector<dc::ElfSymbol>& objects() const override {
        return objs;
    }
    const dc::ElfSymbol* objectAt(dc::Addr) const override { return nullptr; }
    const std::vector<dc::ElfString>& strings() const override {
        static const std::vector<dc::ElfString> e;
        return e;
    }
    const dc::ElfString* stringAt(dc::Addr) const override {
        return nullptr;
    }
    const std::vector<dc::ElfExternal>& externals() const override {
        static const std::vector<dc::ElfExternal> e;
        return e;
    }
    const dc::ElfExternal* externAt(dc::Addr,
                                    int32_t*) const override {
        return nullptr;
    }
    const dc::ElfExternal* pltExternAt(dc::Addr) const override {
        return nullptr;
    }
    const std::vector<dc::ElfSymbol>& discoveredSymbols() const override {
        static const std::vector<dc::ElfSymbol> e;
        return e;
    }
    const std::vector<dc::ElfSection>& sections() const override {
        return secs;
    }
};

dc::ElfSection mkSec(const char* name, dc::Addr addr, dc::Addr size) {
    dc::ElfSection s;
    s.name = name;
    s.addr = addr;
    s.size = size;
    s.flags = 0x2;  // SHF_ALLOC
    return s;
}

void testProgramViewLocate() {
    auto pcln = makeGo118ish(0xFFFFFFF1, true);

    // 1. Dedicated .gopclntab section at its start.
    {
        StubView v;
        v.base = 0x1000;
        v.mem = pcln;
        v.secs = {mkSec(".text", 0x8000, 0x100),
                  mkSec(".gopclntab", 0x1000, pcln.size())};
        // .text is unmapped in `mem` — view() fails for it; that's fine,
        // the named section is tried first anyway. To keep the scan
        // honest, map .text too: prepend 0x8000-0x1000 gap? Simpler:
        // give .text addr inside mem range but exec flag only.
        v.secs[0].addr = 0x1000 + pcln.size();
        v.mem.resize(v.secs[0].addr - v.base + 0x100, 0);
        auto r = dc::GoPclnTab::parse(v);
        CHECK(r.ok);
        if (r.ok) CHECK(r.value.nfunc() == 2);
    }

    // 2. runtime.pclntab symbol inside a generic .rdata section, table
    //    not at section start.
    {
        StubView v;
        v.base = 0x2000;
        std::vector<uint8_t> blob(0x40, 0xCC);
        blob.insert(blob.end(), pcln.begin(), pcln.end());
        v.mem = blob;
        v.secs = {mkSec(".rdata", 0x2000, blob.size())};
        dc::ElfSymbol sym;
        sym.name = "runtime.pclntab";
        sym.value = 0x2000 + 0x40;
        v.objs.push_back(sym);
        auto r = dc::GoPclnTab::parse(v);
        CHECK(r.ok);
        if (r.ok) {
            CHECK(r.value.nfunc() == 2);
            CHECK(r.value.functions()[0].name == "main.main");
        }
    }

    // 3. No symbol, no named section: magic scan finds it inside .data.
    {
        StubView v;
        v.base = 0x3000;
        std::vector<uint8_t> blob(0x80, 0x11);
        blob.insert(blob.end(), pcln.begin(), pcln.end());
        v.mem = blob;
        v.secs = {mkSec(".data", 0x3000, blob.size())};
        auto r = dc::GoPclnTab::parse(v);
        CHECK(r.ok);
        if (r.ok) CHECK(r.value.functions()[1].name == "main.foo");
    }

    // 4. Empty view -> clean failure.
    {
        StubView v;
        v.base = 0x4000;
        v.mem = {1, 2, 3, 4};
        v.secs = {mkSec(".text", 0x4000, 4)};
        auto r = dc::GoPclnTab::parse(v);
        CHECK(!r.ok);
    }
}

void testNoFuncnamePad() {
    // Real linker output (verified on Go 1.27 ELF+PE): the funcnametab
    // starts with the first name directly — no NUL pad — and the first
    // functab entry carries nameOff==0. The parser must resolve it.
    auto bytes = makeGo118ish(0xFFFFFFF1, true);
    // Rebuild the funcnametab region without the leading pad: fixture
    // layout is funcnametab @72 " main.main main.foo " with name
    // offsets 1/11. Strip byte 72 and shift every table that follows
    // back by one, then rewrite the header offsets and the two _func
    // nameOff fields (1->0, 11->10).
    // Simpler and more robust: patch in place — move the tail over the
    // pad byte and fix every offset the move invalidates.
    std::vector<uint8_t> v(bytes.begin(), bytes.end());
    const size_t funcnameOff = 72;
    v.erase(v.begin() + funcnameOff);  // drop the NUL pad
    // Header words: funcnameOff stays 72; cu/filetab/pctab/pcln each
    // shrink by 1. They are u64 header words 3..7 (offsets 8+i*8).
    for (int i = 4; i < 8; ++i) {
        uint64_t w = 0;
        for (int k = 0; k < 8; ++k)
            w |= static_cast<uint64_t>(v[8 + i * 8 + k]) << (8 * k);
        poke64(v, 8 + i * 8, w - 1);
    }
    // functab funcoffs are relative to pclnOff — unaffected by the
    // shift (everything before pclnOff shifted together). The _func
    // records themselves moved with the region, so only their nameOff
    // fields need rewriting: entry0 1->0, entry1 11->10. _func0 sits at
    // pclnOff+f0off; locate via the (shifted) header pclnOff word and
    // the functab's first funcoff.
    uint64_t pclnOff = 0;
    for (int k = 0; k < 8; ++k)
        pclnOff |= static_cast<uint64_t>(v[8 + 7 * 8 + k]) << (8 * k);
    uint32_t f0off = 0, f1off = 0;
    std::memcpy(&f0off, v.data() + pclnOff + 4, 4);
    std::memcpy(&f1off, v.data() + pclnOff + 12, 4);
    poke32(v, static_cast<size_t>(pclnOff + f0off + 4), 0);   // f0 nameOff
    poke32(v, static_cast<size_t>(pclnOff + f1off + 4), 10);  // f1 nameOff

    auto r = dc::GoPclnTab::parse(std::span<const uint8_t>(v));
    CHECK(r.ok);
    if (!r.ok) {
        std::fprintf(stderr, "no-pad parse failed: %s\n",
                     r.error.c_str());
        return;
    }
    CHECK(r.value.functions().size() == 2);
    CHECK(r.value.functions()[0].name == "main.main");
    CHECK(r.value.functions()[1].name == "main.foo");
    // And the nameOff==0 record carries a valid zero offset.
    CHECK(r.value.functions()[0].nameOff == 0);
}

void testProgramViewTextBase() {
    // Real linked binaries store textStart=0 in the pcHeader (verified
    // against Go 1.27 toolchain output: the field is a file-format
    // placeholder, with the runtime resolving entries against
    // moduledata.text at startup). parse(view) must derive the base
    // from the image or every functab entry stays a raw text-relative
    // offset — outside the image's text, undecodable.
    auto pclnZero = makeGo118ish(0xFFFFFFF1, true);
    poke64(pclnZero, 8 + 2 * 8, 0);  // zero header textStart word

    // 1. Canonical .text section supplies the base.
    {
        StubView v;
        v.base = 0x1000;
        v.mem = pclnZero;
        v.secs = {mkSec(".gopclntab", 0x1000, pclnZero.size())};
        dc::ElfSection text = mkSec(".text", 0x500000, 0x1000);
        text.flags |= 0x4;  // SHF_EXECINSTR
        v.secs.push_back(text);
        auto r = dc::GoPclnTab::parse(v);
        CHECK(r.ok);
        if (r.ok) {
            CHECK(r.value.textStart() == 0x500000);
            CHECK(r.value.functions()[0].entry == 0x500000);
            CHECK(r.value.functions()[1].entry == 0x500200);
        }
    }

    // 2. No canonical section: the runtime.text symbol wins.
    {
        StubView v;
        v.base = 0x2000;
        v.mem = pclnZero;
        v.secs = {mkSec(".gopclntab", 0x2000, pclnZero.size())};
        dc::ElfSymbol sym;
        sym.name = "runtime.text";
        sym.value = 0x600000;
        v.syms.push_back(sym);
        auto r = dc::GoPclnTab::parse(v);
        CHECK(r.ok);
        if (r.ok) {
            CHECK(r.value.textStart() == 0x600000);
            CHECK(r.value.functions()[0].entry == 0x600000);
        }
    }

    // 3. Neither section name nor symbol: lowest executable section.
    {
        StubView v;
        v.base = 0x3000;
        v.mem = pclnZero;
        dc::ElfSection hi = mkSec(".text.unlikely", 0x450000, 0x1000);
        hi.flags |= 0x4;
        dc::ElfSection lo = mkSec(".fini", 0x480000, 0x100);
        lo.flags |= 0x4;
        v.secs = {mkSec(".gopclntab", 0x3000, pclnZero.size()), hi, lo};
        auto r = dc::GoPclnTab::parse(v);
        CHECK(r.ok);
        if (r.ok) CHECK(r.value.textStart() == 0x450000);
    }

    // 4. A nonzero header field is authoritative: derivation never
    //    replaces it even when the image disagrees.
    {
        auto pclnHdr = makeGo118ish(0xFFFFFFF1, true);  // header 0x401000
        StubView v;
        v.base = 0x4000;
        v.mem = pclnHdr;
        v.secs = {mkSec(".gopclntab", 0x4000, pclnHdr.size())};
        dc::ElfSection text = mkSec(".text", 0x500000, 0x1000);
        text.flags |= 0x4;
        v.secs.push_back(text);
        auto r = dc::GoPclnTab::parse(v);
        CHECK(r.ok);
        if (r.ok) {
            CHECK(r.value.textStart() == 0x401000);
            CHECK(r.value.functions()[0].entry == 0x401000);
        }
    }

    // 5. Nothing derivable (no symbols, no canonical/exec sections):
    //    parse still succeeds with raw offsets — graceful degradation.
    {
        StubView v;
        v.base = 0x5000;
        v.mem = pclnZero;
        v.secs = {mkSec(".gopclntab", 0x5000, pclnZero.size())};
        auto r = dc::GoPclnTab::parse(v);
        CHECK(r.ok);
        if (r.ok) CHECK(r.value.functions()[0].entry == 0);
    }
}

// ------------------------------------------------------------------
// Go build ID + .go.buildinfo fixtures.
// ------------------------------------------------------------------

// modinfo payload: sentinel-framed tab-separated records (path/mod/
// dep/build), exactly what the linker embeds between the 16-byte
// sentinels. Ends with '\n' so the framing check (mod[len-17]=='\n')
// holds after the trailing sentinel is appended.
std::string makeModInfo() {
    static const char kStart[16] = {
        '\x30', '\x77', '\xaf', '\x0c', '\x92', '\x74', '\x08', '\x02',
        '\x41', '\xe1', '\xc1', '\x07', '\xe6', '\xd6', '\x18', '\xe6'};
    static const char kEnd[16] = {
        '\xf9', '\x32', '\x43', '\x31', '\x86', '\x18', '\x20', '\x72',
        '\x00', '\x82', '\x42', '\x10', '\x41', '\x16', '\xd8', '\xf2'};
    std::string inner;
    inner += "path\texample.com/mymod/cmd/tool\n";
    inner += "mod\texample.com/mymod\tv1.2.3\n";
    inner += "dep\tgithub.com/foo/bar\tv1.4.2\th1:abc123=\n";
    inner += "dep\tgolang.org/x/sys\tv0.13.0\n";
    inner += "build\t-buildmode=exe\n";
    inner += "build\t-compiler=gc\n";
    inner += "build\tCGO_ENABLED=0\n";
    inner += "build\tGOARCH=amd64\n";
    inner += "build\tGOOS=linux\n";
    inner += "build\tvcs.revision=0123abcd4567\n";
    inner += "build\tvcs.time=2024-01-02T03:04:05Z\n";
    inner += "build\tvcs.modified=false\n";
    inner += "build\t-ldflags=\"-s -w\"\n";  // quoted value -> unquoted
    return std::string(kStart, 16) + inner + std::string(kEnd, 16);
}

void putUvarint(Buf& b, uint64_t v) {
    do {
        uint8_t x = static_cast<uint8_t>(v & 0x7F);
        v >>= 7;
        if (v) x |= 0x80;
        b.u8(x);
    } while (v);
}
void putBytes(Buf& b, const std::string& s) {
    for (char c : s) b.u8(static_cast<uint8_t>(c));
}

// Inline-form (Go 1.18+) buildinfo blob: magic + 32B header +
// uvarint-length-prefixed vers and mod strings. `padBefore` bytes of
// leading padding let callers place the magic at a chosen alignment.
std::vector<uint8_t> makeBuildInfoInline(const std::string& vers,
                                         const std::string& mod,
                                         size_t padBefore = 0) {
    Buf b;
    b.zeros(padBefore);
    static const uint8_t magic[14] = {0xFF, 'G', 'o', ' ', 'b', 'u',
                                      'i', 'l', 'd', 'i', 'n', 'f', ':'};
    b.bytes({magic[0], magic[1], magic[2], magic[3], magic[4], magic[5],
             magic[6], magic[7], magic[8], magic[9], magic[10], magic[11],
             magic[12], magic[13]});
    b.u8(8);  // ptrSize (unused by inline form but always written)
    b.u8(2);  // flags: little-endian | inline form
    b.zeros(16);  // bytes 16..31 of the 32-byte header
    putUvarint(b, vers.size());
    putBytes(b, vers);
    putUvarint(b, mod.size());
    putBytes(b, mod);
    return b.b;
}

// Pointer-form (pre-Go1.18) buildinfo blob placed inside a flat StubView
// memory image. `blobAddr` is where the magic lands; the Go string
// headers + data for vers/mod are appended after the blob and the
// header's versPtr/modPtr fields are patched to point at them.
struct PtrFormFixture {
    StubView v;
    dc::Addr blobAddr = 0;
    dc::Addr versData = 0;
    dc::Addr modData = 0;
};

PtrFormFixture makeBuildInfoPtrForm() {
    PtrFormFixture f;
    f.v.base = 0x10000;
    // Layout: blob at +0 (magic must be 16-aligned -> base is), then
    // vers/mod Go-string headers and data after it.
    Buf b;
    static const uint8_t magic[14] = {0xFF, 'G', 'o', ' ', 'b', 'u',
                                      'i', 'l', 'd', 'i', 'n', 'f', ':'};
    b.bytes({magic[0], magic[1], magic[2], magic[3], magic[4], magic[5],
             magic[6], magic[7], magic[8], magic[9], magic[10], magic[11],
             magic[12], magic[13]});
    b.u8(8);  // ptrSize
    b.u8(0);  // flags: little-endian | pointer form
    const size_t versPtrOff = b.b.size();  // 16
    b.zeros(8);  // versPtr placeholder
    const size_t modPtrOff = b.b.size();   // 24
    b.zeros(8);  // modPtr placeholder
    // Go string headers + data, appended right after the 32B header.
    const std::string vers = "go1.16.15";
    const std::string mod = makeModInfo();
    const dc::Addr hdrVers = f.v.base + b.b.size();  // == base+32
    // vers header: {data ptr, len}
    b.zeros(16);
    const dc::Addr versDataAddr = f.v.base + b.b.size();
    poke64(b.b, b.b.size() - 16, versDataAddr);
    poke64(b.b, b.b.size() - 8, vers.size());
    putBytes(b, vers);
    const dc::Addr modHdrAddr = f.v.base + b.b.size();
    const dc::Addr modDataAddr = modHdrAddr + 16;
    b.zeros(16);
    poke64(b.b, b.b.size() - 16, modDataAddr);
    poke64(b.b, b.b.size() - 8, mod.size());
    putBytes(b, mod);
    // patch the header pointers (LE u64)
    poke64(b.b, versPtrOff, hdrVers);
    poke64(b.b, modPtrOff, modHdrAddr);
    f.v.mem = b.b;
    f.blobAddr = f.v.base;
    f.versData = versDataAddr;
    f.modData = modDataAddr;
    f.v.secs = {mkSec(".go.buildinfo", f.v.base, f.v.mem.size())};
    return f;
}

// ELF .note.go.buildid note section: {namesz,descsz,type}=LE u32s,
// name "Go\0\0" (namesz 4), desc = build ID bytes, all 4-byte aligned.
std::vector<uint8_t> makeBuildIDNote(const std::string& id) {
    Buf b;
    auto w32 = [&](uint32_t v) { b.u32(v); };
    w32(4);                    // namesz
    w32(static_cast<uint32_t>(id.size()));  // descsz
    w32(4);                    // type = NT_GO_BUILDID
    b.bytes({'G', 'o', 0, 0}); // name (padded to 4)
    putBytes(b, id);
    while (b.b.size() % 4) b.u8(0);  // desc pad to 4
    // A sibling note that must be skipped (GOPKGLIST type 1).
    w32(4);
    w32(3);
    w32(1);
    b.bytes({'G', 'o', 0, 0});
    b.bytes({'a', 'b', 'c'});
    b.u8(0);  // pad to 4
    return b.b;
}

void testBuildInfoInline() {
    StubView v;
    v.base = 0x10000;
    // .go.buildinfo at base+0x100 (16-aligned addr), note section too.
    auto blob = makeBuildInfoInline("go1.24.1", makeModInfo());
    auto note = makeBuildIDNote(
        "abcd1234/efgh5678/ijkl9012/mnop3456");
    v.mem.assign(0x400, 0);
    std::memcpy(v.mem.data() + 0x100, blob.data(), blob.size());
    std::memcpy(v.mem.data() + 0x300, note.data(), note.size());
    v.secs = {mkSec(".text", v.base, 0x100),
              mkSec(".go.buildinfo", v.base + 0x100, blob.size()),
              mkSec(".note.go.buildid", v.base + 0x300, note.size())};
    auto bi = dc::parseGoBuildInfo(v);
    CHECK(bi.found);
    CHECK(bi.goVersion == "go1.24.1");
    CHECK(bi.addr == v.base + 0x100);
    CHECK(bi.buildID == "abcd1234/efgh5678/ijkl9012/mnop3456");
    CHECK(bi.modulePath == "example.com/mymod");
    CHECK(bi.moduleVersion == "v1.2.3");
    CHECK(bi.deps.size() == 2);
    if (bi.deps.size() == 2) {
        CHECK(bi.deps[0].path == "github.com/foo/bar");
        CHECK(bi.deps[0].version == "v1.4.2");
        CHECK(bi.deps[1].path == "golang.org/x/sys");
    }
    CHECK(bi.settings.size() == 9);
    const std::string* cgo = bi.setting("CGO_ENABLED");
    CHECK(cgo != nullptr && *cgo == "0");
    const std::string* goos = bi.setting("GOOS");
    CHECK(goos != nullptr && *goos == "linux");
    const std::string* ld = bi.setting("-ldflags");
    CHECK(ld != nullptr && *ld == "-s -w");  // quoted -> unquoted
    CHECK(bi.setting("no.such.key") == nullptr);
}

void testBuildInfoPointerForm() {
    auto f = makeBuildInfoPtrForm();
    auto bi = dc::parseGoBuildInfo(f.v);
    CHECK(bi.found);
    CHECK(bi.goVersion == "go1.16.15");
    CHECK(bi.modulePath == "example.com/mymod");
    CHECK(bi.moduleVersion == "v1.2.3");
    const std::string* cgo = bi.setting("CGO_ENABLED");
    CHECK(cgo != nullptr && *cgo == "0");
    CHECK(bi.deps.size() == 2);
    // No build ID note/marker in this fixture.
    CHECK(bi.buildID.empty());
}

void testBuildIDMarker() {
    // Mach-O/PE form: `\xff Go build ID: "<id>"\n \xff` in .text, plus
    // a `go:buildid` symbol variant.
    StubView v;
    v.base = 0x20000;
    const std::string id = "AAAABBBB/CCCCDDDD/EEEEFFFF/GGGGHHHH";
    // marker[0] is 0xFF; build the byte string explicitly.
    std::vector<uint8_t> m;
    m.push_back(0xFF);
    const char* rest = " Go build ID: \"";
    for (const char* p = rest; *p; ++p) m.push_back((uint8_t)*p);
    for (char c : id) m.push_back((uint8_t)c);
    m.push_back('"');
    m.push_back('\n');
    m.push_back(' ');
    m.push_back(0xFF);
    v.mem.assign(0x400, 0);
    std::memcpy(v.mem.data() + 0x40, m.data(), m.size());
    v.secs = {mkSec(".text", v.base, v.mem.size())};
    auto bi = dc::parseGoBuildInfo(v);
    CHECK(bi.buildID == id);
    CHECK(!bi.found);  // no buildinfo blob

    // go:buildid symbol pointing at the marker.
    StubView v2;
    v2.base = 0x30000;
    v2.mem.assign(0x400, 0);
    std::memcpy(v2.mem.data() + 0x80, m.data(), m.size());
    v2.secs = {mkSec(".text", v2.base, v2.mem.size())};
    dc::ElfSymbol sym;
    sym.name = "go:buildid";
    sym.value = v2.base + 0x80;
    v2.syms.push_back(sym);
    auto bi2 = dc::parseGoBuildInfo(v2);
    CHECK(bi2.buildID == id);
}

void testBuildInfoNegative() {
    {
        StubView v;  // empty
        auto bi = dc::parseGoBuildInfo(v);
        CHECK(!bi.found);
        CHECK(bi.buildID.empty());
        CHECK(bi.goVersion.empty());
        CHECK(bi.settings.empty());
    }
    {
        // Magic present but NOT 16-aligned -> must not parse.
        StubView v;
        v.base = 0x40000;
        auto blob = makeBuildInfoInline("go1.20.0", makeModInfo(), 8);
        v.mem = blob;
        v.secs = {mkSec(".go.buildinfo", v.base, blob.size())};
        auto bi = dc::parseGoBuildInfo(v);
        CHECK(!bi.found);
    }
    {
        // Aligned magic but corrupt header (bad ptrSize) -> no parse.
        StubView v;
        v.base = 0x50000;
        auto blob = makeBuildInfoInline("go1.20.0", "x", 0);
        blob[14] = 3;  // invalid ptrSize
        v.mem = blob;
        v.secs = {mkSec(".go.buildinfo", v.base, blob.size())};
        auto bi = dc::parseGoBuildInfo(v);
        CHECK(!bi.found);
    }
    {
        // Truncated blob -> clean failure, no crash.
        StubView v;
        v.base = 0x60000;
        auto blob = makeBuildInfoInline("go1.20.0", makeModInfo(), 0);
        blob.resize(40);
        v.mem = blob;
        v.secs = {mkSec(".go.buildinfo", v.base, blob.size())};
        auto bi = dc::parseGoBuildInfo(v);
        CHECK(!bi.found);
    }
    {
        // Non-Go image: random bytes -> nothing found.
        StubView v;
        v.base = 0x70000;
        v.mem.assign(0x200, 0x41);
        v.secs = {mkSec(".data", v.base, v.mem.size())};
        auto bi = dc::parseGoBuildInfo(v);
        CHECK(!bi.found);
        CHECK(bi.buildID.empty());
    }
}

// Real-Go-binary smoke test: runs only when a binary is supplied as
// argv[1] or exists at a well-known location. Skips silently otherwise
// (same convention as pdb_tests' real-PDB probe).
void testRealGoBinary(const char* path) {
    std::ifstream probe(path, std::ios::binary);
    if (!probe) return;
    probe.close();
    // Load via the format dispatcher and hand the image view to the
    // parser. BinaryImage::load sniffs ELF/PE/Mach-O.
    auto img = dc::BinaryImage::load(path);
    if (!img) {
        std::fprintf(stderr, "real go binary: image load failed: %s\n",
                     img.error.c_str());
        return;
    }
    dc::ImageProgramView view(*img);
    auto r = dc::GoPclnTab::parse(view);
    CHECK(r.ok);
    if (!r.ok) {
        std::fprintf(stderr, "real go binary pclntab parse failed: %s\n",
                     r.error.c_str());
        return;
    }
    const dc::GoPclnTab& t = r.value;
    CHECK(t.nfunc() > 0);
    CHECK(!t.functions().empty());
    CHECK(!t.functions()[0].name.empty());
    // At least one function should carry a file/line.
    bool anyLine = false;
    for (const auto& f : t.functions()) {
        if (!f.file.empty()) anyLine = true;
    }
    CHECK(anyLine);
    auto l = t.lineForPC(t.functions()[0].entry);
    (void)l;  // informational; tables may legitimately miss edge PCs
    // Entries must be image virtual addresses inside executable text —
    // the textStart=0-in-file regression listed them as raw offsets.
    CHECK(view.isExecutableAddress(t.functions()[0].entry));
    CHECK(view.isExecutableAddress(t.functions().back().entry));
}

}  // namespace

int main(int argc, char** argv) {
    testGo120();
    testGo118();
    testGo116();
    testGo12();
    testMalformed();
    testProgramViewLocate();
    testNoFuncnamePad();
    testProgramViewTextBase();
    testBuildInfoInline();
    testBuildInfoPointerForm();
    testBuildIDMarker();
    testBuildInfoNegative();

    if (argc > 1) {
        testRealGoBinary(argv[1]);
    } else {
        static const char* kCandidates[] = {
            "C:/Program Files/Go/bin/go.exe",
            "C:/Go/bin/go.exe",
            "F:/Go/bin/go.exe",
        };
        bool ran = false;
        for (const char* p : kCandidates) {
            std::ifstream probe(p, std::ios::binary);
            if (probe) {
                probe.close();
                testRealGoBinary(p);
                ran = true;
                break;
            }
        }
        if (!ran) {
            std::fprintf(stderr, "note: no real Go binary found; skipping\n");
        }
    }

    if (failures == 0) {
        std::printf("gopcln tests: all checks passed\n");
        return 0;
    }
    std::fprintf(stderr, "gopcln tests: %d check(s) failed\n", failures);
    return 1;
}
