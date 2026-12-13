// Language-detection / metadata-enrichment pipeline tests (Phase 3
// WS5 wiring): dc::clidetail::detectLanguage() Go-vs-Rust-vs-unknown
// precedence, the pclntab -> discovered-symbol conversion
// (goPclnFunctions), and the Rust-augmented string view
// (rustAugmentedView). Uses the same minimal StubView pattern as
// gopcln_tests/rust_tests. Compiles the clidetail sources under test
// (heuristics.cpp + its callgraph.cpp/output.cpp helper deps) directly
// into this executable — see the CMakeLists EOF block.

#include "../src/cli/cli_internal.hpp"

#include "dc/gopcln.hpp"
#include "dc/rust.hpp"

#include <cstdint>
#include <cstdio>
#include <cstring>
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

// ------------------------------------------------------------------
// Minimal stub ProgramView (same shape as gopcln_tests/rust_tests).
// ------------------------------------------------------------------
struct StubView : dc::ProgramView {
    std::vector<uint8_t> mem;
    dc::Addr base = 0;
    std::vector<dc::ElfSection> secs;
    std::vector<dc::ElfSymbol> syms;
    std::vector<dc::ElfSymbol> objs;
    std::vector<dc::ElfString> strs;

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
        return strs;
    }
    const dc::ElfString* stringAt(dc::Addr addr) const override {
        // Same contract as RustStringView: exact start then interior.
        const dc::ElfString* best = nullptr;
        for (const dc::ElfString& s : strs) {
            if (s.addr == addr) return &s;
            if (s.addr < addr &&
                static_cast<uint64_t>(addr - s.addr) <
                    static_cast<uint64_t>(s.text.size())) {
                best = &s;
            } else if (s.addr > addr) {
                break;
            }
        }
        return best;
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

dc::ElfSection mkSec(const char* name, dc::Addr addr, dc::Addr size,
                     uint32_t flags) {
    dc::ElfSection s;
    s.name = name;
    s.addr = addr;
    s.size = size;
    s.flags = flags;
    return s;
}

constexpr uint32_t kAlloc = 0x2;
constexpr uint32_t kWrite = 0x1;
constexpr uint32_t kExec = 0x4;

// ------------------------------------------------------------------
// Little-endian helpers + the Go 1.20 pclntab fixture (same layout as
// gopcln_tests' makeGo118ish: two funcs, main.main/main.foo).
// ------------------------------------------------------------------
void poke32(std::vector<uint8_t>& b, size_t off, uint32_t v) {
    for (int i = 0; i < 4; ++i)
        b[off + i] = static_cast<uint8_t>(v >> (8 * i));
}
void poke64(std::vector<uint8_t>& b, size_t off, uint64_t v) {
    for (int i = 0; i < 8; ++i)
        b[off + i] = static_cast<uint8_t>(v >> (8 * i));
}

struct Buf {
    std::vector<uint8_t> b;
    void u8(uint8_t v) { b.push_back(v); }
    void u32(uint32_t v) {
        for (int i = 0; i < 4; ++i)
            b.push_back(static_cast<uint8_t>(v >> (8 * i)));
    }
    void zeros(size_t n) { b.insert(b.end(), n, 0); }
    void str(const char* s) {
        for (const char* p = s; *p; ++p) b.push_back(static_cast<uint8_t>(*p));
        b.push_back(0);
    }
};

std::vector<uint8_t> makeGo120Pcln() {
    Buf b;
    b.zeros(72);  // pcHeader
    auto& v = b.b;
    poke32(v, 0, 0xFFFFFFF1);  // go12magic... Go1.20 magic
    v[4] = 0; v[5] = 0; v[6] = 1; v[7] = 8;

    b.u8(0);            // funcnametab pad (nameOff 0 = absent)
    b.str("main.main"); // nameOff 1
    b.str("main.foo");  // nameOff 11
    const size_t funcnameOff = 72;
    const size_t cuOff = b.b.size();
    b.u32(0); b.u32(8);  // cutab
    const size_t filetabOff = b.b.size();
    const char* files = "main.go\0x.go\0";
    for (int i = 0; i < 13; ++i) b.u8(static_cast<uint8_t>(files[i]));
    const size_t pctabOff = b.b.size();
    b.zeros(4);
    b.b.insert(b.b.end(), {0x02, 0x80, 0x02, 0x00, 0x16, 0x80, 0x02, 0x00,
                           0x02, 0x80, 0x02, 0x00, 0x2A, 0x80, 0x02, 0x00});
    const size_t pclnOff = b.b.size();
    const size_t fsz = 44;  // hasStartLine
    const uint32_t f0off = 20, f1off = static_cast<uint32_t>(20 + fsz);
    b.u32(0); b.u32(f0off);
    b.u32(0x200); b.u32(f1off);
    b.u32(0x400);
    auto putFunc = [&](uint32_t entryOff, uint32_t nameOff, uint32_t args,
                       uint32_t pcfile, uint32_t pcln, uint32_t cu,
                       int32_t startLine) {
        const size_t off = b.b.size();
        b.b.resize(off + fsz);
        uint8_t* f = v.data() + off;
        auto w32 = [&](int i, uint32_t x) {
            std::memcpy(f + i * 4, &x, 4);
        };
        w32(0, entryOff);
        w32(1, nameOff);
        w32(2, args);
        w32(3, 0);
        w32(4, 0);
        w32(5, pcfile);
        w32(6, pcln);
        w32(7, 0);
        w32(8, cu);
        w32(9, static_cast<uint32_t>(startLine));
    };
    putFunc(0, 1, 16, 4, 8, 0, 10);
    putFunc(0x200, 11, 8, 12, 16, 1, 20);

    const uint64_t w[8] = {2, 2, 0x401000,
                           static_cast<uint64_t>(funcnameOff),
                           static_cast<uint64_t>(cuOff),
                           static_cast<uint64_t>(filetabOff),
                           static_cast<uint64_t>(pctabOff),
                           static_cast<uint64_t>(pclnOff)};
    for (int i = 0; i < 8; ++i) poke64(v, 8 + i * 8, w[i]);
    return b.b;
}

// A view carrying a Go pclntab in .gopclntab plus a .text section that
// contains the pclntab's function entries (0x401000..0x401400).
StubView makeGoView() {
    StubView v;
    v.base = 0x1000;
    v.mem = makeGo120Pcln();
    v.secs = {mkSec(".text", 0x401000, 0x400, kAlloc | kExec),
              mkSec(".gopclntab", v.base, v.mem.size(), kAlloc)};
    return v;
}

// ------------------------------------------------------------------
// detectLanguage tests.
// ------------------------------------------------------------------
void testDetectGo() {
    StubView v = makeGoView();
    auto li = dc::clidetail::detectLanguage(v);
    CHECK(li.kind == dc::clidetail::LanguageInfo::Kind::Go);
    CHECK(li.tag == "go");
    CHECK(li.hint.find("language: go") == 0);
    CHECK(li.hint.find("pclntab") != std::string::npos);
    CHECK(li.go.has_value());
    CHECK(li.go->nfunc() == 2);
}

void testDetectGoBeatsRust() {
    // A view with BOTH a pclntab and strong Rust evidence must report
    // Go — the function table is authoritative.
    StubView v = makeGoView();
    // Append a .comment section carrying a rustc version string. mem
    // must cover it: extend the flat image.
    const size_t commentOff = v.mem.size();
    v.mem.push_back(0);
    const char* rustc = "rustc version 1.75.0 (82e1608df 2023-12-21)";
    for (const char* p = rustc; *p; ++p) v.mem.push_back(*p);
    v.mem.push_back(0);
    v.secs.push_back(mkSec(".comment", v.base + commentOff,
                           v.mem.size() - commentOff, 0));
    auto li = dc::clidetail::detectLanguage(v);
    CHECK(li.kind == dc::clidetail::LanguageInfo::Kind::Go);
    CHECK(li.tag == "go");
}

void testDetectRust() {
    StubView v;
    v.base = 0x20000;
    Buf b;
    b.str("GCC: (GNU) 12.2.0");
    b.str("rustc version 1.75.0 (82e1608df 2023-12-21)");
    v.mem = b.b;
    v.secs = {mkSec(".comment", v.base, v.mem.size(), 0)};
    auto li = dc::clidetail::detectLanguage(v);
    CHECK(li.kind == dc::clidetail::LanguageInfo::Kind::Rust);
    CHECK(li.tag == "rust");
    CHECK(li.hint.find("language: rust") == 0);
    CHECK(li.hint.find("1.75.0") != std::string::npos);
    CHECK(!li.go.has_value());
    CHECK(li.rust.isRust);
}

void testDetectUnknown() {
    StubView v;
    v.base = 0x30000;
    Buf b;
    b.str("Hello, world!");
    b.str("int main(int argc, char** argv) { return 0; }");
    b.zeros(16);
    v.mem = b.b;
    v.secs = {mkSec(".rodata", v.base, v.mem.size(), kAlloc)};
    auto li = dc::clidetail::detectLanguage(v);
    CHECK(li.kind == dc::clidetail::LanguageInfo::Kind::Unknown);
    CHECK(li.tag == "unknown");
    CHECK(li.hint == "language: unknown");
    CHECK(!li.go.has_value());
    CHECK(!li.rust.isRust);
}

// ------------------------------------------------------------------
// goPclnFunctions: pclntab -> ElfSymbol records.
// ------------------------------------------------------------------
void testGoPclnFunctions() {
    StubView v = makeGoView();
    auto parsed = dc::GoPclnTab::parse(v);
    CHECK(parsed.ok);
    if (!parsed.ok) return;
    std::vector<dc::ElfSymbol> out;
    const size_t n =
        dc::clidetail::goPclnFunctions(parsed.value, out, v);
    CHECK(n == 2);
    CHECK(out.size() == 2);
    if (out.size() != 2) return;
    CHECK(out[0].name == "main.main");
    CHECK(out[0].value == 0x401000);
    CHECK(out[0].size == 0x200);
    CHECK(out[0].info == 0x12);  // STB_GLOBAL|STT_FUNC
    CHECK(out[1].name == "main.foo");
    CHECK(out[1].value == 0x401200);
    CHECK(out[1].size == 0x200);
    // shndx points at the .text section (index 0 in makeGoView).
    CHECK(out[0].shndx == 0);
}

// ------------------------------------------------------------------
// rustAugmentedView: recovered &str slices join the string table.
// ------------------------------------------------------------------
// Rust fixture: .comment carries the rustc version (fingerprint),
// .rodata holds a referenced string, .data.rel.ro holds the {ptr,len}
// fat pointer — the SliceFixture layout from rust_tests.
struct RustViewFixture {
    StubView v;
    dc::Addr strHello = 0;
    dc::Addr strUnref = 0;

    RustViewFixture() {
        v.base = 0x10000;
        v.mem.assign(0x2000, 0);
        // .comment at base+0x1800: rustc version evidence.
        const char* rustc = "rustc version 1.75.0 (82e1608df 2023-12-21)";
        size_t co = 0x1800;
        for (const char* p = rustc; *p; ++p) v.mem[co++] = *p;
        v.mem[co] = 0;
        // .rodata string at +0x10.
        const char* msg = "Hello, Rust world!";
        std::memcpy(v.mem.data() + 0x10, msg, std::strlen(msg));
        // unreferenced string at +0x60 (no fat pointer -> not a slice).
        const char* un = "unreferenced rust string";
        std::memcpy(v.mem.data() + 0x60, un, std::strlen(un));
        strHello = v.base + 0x10;
        strUnref = v.base + 0x60;
        // fat pointer {ptr,len} at +0x1000 (.data.rel.ro).
        const uint64_t ptr = strHello;
        const uint64_t len = std::strlen(msg);
        for (int i = 0; i < 8; ++i) {
            v.mem[0x1000 + i] = static_cast<uint8_t>(ptr >> (8 * i));
            v.mem[0x1008 + i] = static_cast<uint8_t>(len >> (8 * i));
        }
        v.secs = {
            mkSec(".comment", v.base + 0x1800, co - 0x1800 + 1, 0),
            mkSec(".rodata", v.base, 0x1000, kAlloc),
            mkSec(".data.rel.ro", v.base + 0x1000, 0x1000,
                  kAlloc | kWrite),
        };
    }
};

void testRustAugmentedView() {
    RustViewFixture f;
    auto fp = dc::fingerprintRust(f.v);
    CHECK(fp.isRust);
    if (!fp.isRust) return;

    // Non-Rust fingerprint -> nullptr.
    {
        dc::RustFingerprint notRust;
        CHECK(dc::clidetail::rustAugmentedView(f.v, notRust) == nullptr);
    }

    auto aug = dc::clidetail::rustAugmentedView(f.v, fp);
    CHECK(aug != nullptr);
    if (!aug) return;

    // The recovered slice is now in the string table.
    const dc::ElfString* s = aug->stringAt(f.strHello);
    CHECK(s != nullptr);
    if (s) CHECK(s->text == "Hello, Rust world!");
    // Interior addresses resolve to the containing string.
    const dc::ElfString* s2 = aug->stringAt(f.strHello + 7);
    CHECK(s2 != nullptr);
    if (s2) CHECK(s2->addr == f.strHello);
    // The unreferenced string was not recovered.
    CHECK(aug->stringAt(f.strUnref) == nullptr);
    // strings() is sorted and contains the slice.
    const auto& strs = aug->strings();
    CHECK(!strs.empty());
    bool found = false;
    for (const auto& e : strs) {
        if (e.addr == f.strHello) {
            found = true;
            CHECK(e.text == "Hello, Rust world!");
        }
    }
    CHECK(found);
    // Everything else delegates to the inner view.
    CHECK(aug->entry() == f.v.entry());
    CHECK(aug->arch() == f.v.arch());
    CHECK(aug->sections().size() == f.v.sections().size());
}

void testRustAugmentedViewNoSlices() {
    // Rust fingerprint but no recoverable slices -> nullptr.
    StubView v;
    v.base = 0x40000;
    Buf b;
    b.str("rustc version 1.75.0 (82e1608df 2023-12-21)");
    b.zeros(32);
    v.mem = b.b;
    v.secs = {mkSec(".comment", v.base, v.mem.size(), 0)};
    auto fp = dc::fingerprintRust(v);
    CHECK(fp.isRust);
    if (!fp.isRust) return;
    CHECK(dc::clidetail::rustAugmentedView(v, fp) == nullptr);
}

// ------------------------------------------------------------------
// --sig FILE CLI glue: corpus summary/match report formatting,
// fallback-name recognition, and the discovered-vector rename pass.
// ------------------------------------------------------------------

void testSigReportFormatting() {
    using namespace dc::clidetail;
    dc::SigCorpus corpus;
    dc::FuncSignature s1;
    s1.name = "memcpy";
    s1.arch = dc::ArchId::RV32;
    s1.tokens = {"mv|r64,r64", "ret"};
    dc::FuncSignature s2;
    s2.name = "x64_only";
    s2.arch = dc::ArchId::X64;
    s2.tokens = {"push|r64", "pop|r64"};
    corpus.sigs = {s1, s2};

    CHECK(sigCorpusSummary("c.sig", corpus, dc::ArchId::RV32) ==
          "sig: c.sig: 2 sigs (1 for arch rv32)");
    CHECK(sigCorpusSummary("c.sig", corpus, dc::ArchId::X64) ==
          "sig: c.sig: 2 sigs (1 for arch x64)");

    dc::SigMatch m;
    m.sigIndex = 0;
    m.addr = 0x4010;
    m.score = 0.8666;
    CHECK(formatSigMatchLine(corpus, m) ==
          "sig: memcpy @ 0x00004010 score=0.87");
    // Out-of-range sigIndex degrades to "?" rather than crashing.
    dc::SigMatch bad;
    bad.sigIndex = 99;
    bad.addr = 0x20;
    bad.score = 1.0;
    CHECK(formatSigMatchLine(corpus, bad) ==
          "sig: ? @ 0x00000020 score=1.00");

    std::vector<dc::SigMatch> matches{m};
    const std::string report =
        formatSigMatchReport("c.sig", corpus, matches, dc::ArchId::RV32);
    CHECK(report.find("sig: c.sig: 2 sigs (1 for arch rv32)\n") == 0);
    CHECK(report.find("sig: memcpy @ 0x00004010 score=0.87\n") !=
          std::string::npos);
    // Empty match list still yields the corpus summary line.
    CHECK(formatSigMatchReport("c.sig", corpus, {}, dc::ArchId::RV32) ==
          "sig: c.sig: 2 sigs (1 for arch rv32)\n");
}

void testSigFallbackNames() {
    using namespace dc::clidetail;
    // "entry" and both sub_ spellings at the right address qualify.
    CHECK(isSigFallbackName("entry", 0x1000));
    CHECK(isSigFallbackName("sub_1000", 0x1000));   // hex == dec here
    CHECK(isSigFallbackName("sub_1a2b", 0x1a2b));   // hex form
    CHECK(isSigFallbackName("sub_6699", 0x1a2b));   // dec form of 0x1a2b
    // Wrong address, real names, and near-misses do not.
    CHECK(!isSigFallbackName("sub_1000", 0x2000));
    CHECK(!isSigFallbackName("sub_1a2b", 0x1000));
    CHECK(!isSigFallbackName("memcpy", 0x1000));
    CHECK(!isSigFallbackName("sub_", 0x1000));
    CHECK(!isSigFallbackName("sub_xyz", 0x1000));
    CHECK(!isSigFallbackName("entry_", 0x1000));
    CHECK(!isSigFallbackName("myentry", 0x1000));
}

void testApplySigFunctionNames() {
    using namespace dc::clidetail;
    dc::SigCorpus corpus;
    dc::FuncSignature s;
    s.name = "matched_fn";
    s.arch = dc::ArchId::RV32;
    corpus.sigs = {s};

    // Two discovered fallbacks + one real-named function.
    std::vector<dc::ElfSymbol> discovered(3);
    discovered[0].name = "sub_1000";
    discovered[0].value = 0x1000;
    discovered[1].name = "sub_2000";
    discovered[1].value = 0x2000;
    discovered[2].name = "real_name";
    discovered[2].value = 0x3000;
    std::vector<const dc::ElfSymbol*> functions;
    for (auto& d : discovered) functions.push_back(&d);

    std::vector<dc::SigMatch> matches;
    dc::SigMatch m1;
    m1.sigIndex = 0;
    m1.addr = 0x1000;
    m1.score = 0.9;
    matches.push_back(m1);
    dc::SigMatch m2;
    m2.sigIndex = 0;
    m2.addr = 0x2000;
    m2.score = 0.8;
    matches.push_back(m2);
    dc::SigMatch m3;
    m3.sigIndex = 0;
    m3.addr = 0x3000;  // matches a NON-fallback name: report only
    m3.score = 0.7;
    matches.push_back(m3);

    // Same sig name at two addresses: first (highest score) wins, the
    // second keeps its fallback name rather than emitting a duplicate.
    const size_t renamed =
        applySigFunctionNames(corpus, matches, functions, discovered,
                              nullptr);
    CHECK(renamed == 1);
    CHECK(discovered[0].name == "matched_fn");
    CHECK(discovered[1].name == "sub_2000");
    CHECK(discovered[2].name == "real_name");

    // A corpus name in the generated namespace is never applied.
    dc::SigCorpus bad;
    dc::FuncSignature g;
    g.name = "sub_dead";
    g.arch = dc::ArchId::RV32;
    bad.sigs = {g};
    std::vector<dc::ElfSymbol> d2(1);
    d2[0].name = "sub_4000";
    d2[0].value = 0x4000;
    std::vector<const dc::ElfSymbol*> f2{&d2[0]};
    dc::SigMatch gm;
    gm.sigIndex = 0;
    gm.addr = 0x4000;
    gm.score = 0.9;
    CHECK(applySigFunctionNames(bad, {gm}, f2, d2, nullptr) == 0);
    CHECK(d2[0].name == "sub_4000");

    // A corpus name already carried by another function stays taken.
    dc::SigCorpus clash;
    dc::FuncSignature c;
    c.name = "taken_name";
    c.arch = dc::ArchId::RV32;
    clash.sigs = {c};
    std::vector<dc::ElfSymbol> d3(2);
    d3[0].name = "taken_name";
    d3[0].value = 0x5000;
    d3[1].name = "sub_6000";
    d3[1].value = 0x6000;
    std::vector<const dc::ElfSymbol*> f3{&d3[0], &d3[1]};
    dc::SigMatch cm;
    cm.sigIndex = 0;
    cm.addr = 0x6000;
    cm.score = 0.9;
    CHECK(applySigFunctionNames(clash, {cm}, f3, d3, nullptr) == 0);
    CHECK(d3[1].name == "sub_6000");
}

// ------------------------------------------------------------------
// RTTI vtable -> Class::vfuncN fallback naming (dc/vtable.cpp +
// clidetail::applyVtableFunctionNames).
// ------------------------------------------------------------------

// Hand-built RttiInventory: class A ("1A") with a two-slot vtable whose
// slot 0 carries a mangled _Z symbol and slot 1 is anonymous; class
// a::b::B shares slot-0's target (first attribution must win) plus one
// unique target; one vtable has no resolvable class name and must be
// skipped entirely.
dc::RttiInventory makeVtableInventory() {
    dc::RttiInventory inv;
    dc::RttiName a;
    a.encoded = "1A";
    a.demangled = "A";
    dc::RttiName b;
    b.encoded = "N1a1b1BE";
    b.demangled = "a::b::B";
    inv.names = {a, b};
    dc::RttiVtableRef vtA;
    vtA.addressPoint = 0x4000;
    vtA.typeInfoIndex = 0;  // names[0] = "A"
    dc::RttiMethodSlot m0;
    m0.slotAddr = 0x4000;
    m0.index = 0;
    m0.target = 0x1000;
    m0.function = "_ZN1A3fooEi";  // demangles to A::foo(int)
    dc::RttiMethodSlot m1;
    m1.slotAddr = 0x4004;
    m1.index = 1;
    m1.target = 0x1008;
    m1.function = "sub_1008";     // stripped-discovery spelling: not promoted
    m1.heuristic = false;
    vtA.methods = {m0, m1};
    dc::RttiVtableRef vtB;
    vtB.addressPoint = 0x4100;
    vtB.typeInfoIndex = 1;  // names[1] = "a::b::B"
    dc::RttiMethodSlot bm0;
    bm0.slotAddr = 0x4100;
    bm0.index = 0;
    bm0.target = 0x1000;    // shared with A's slot 0: first wins
    dc::RttiMethodSlot bm1;
    bm1.slotAddr = 0x4104;
    bm1.index = 1;
    bm1.target = 0x1010;
    vtB.methods = {bm0, bm1};
    dc::RttiVtableRef vtAnon;
    vtAnon.addressPoint = 0x4200;
    vtAnon.typeInfoIndex = ~size_t{0};
    dc::RttiMethodSlot am;
    am.slotAddr = 0x4200;
    am.index = 0;
    am.target = 0x1020;
    vtAnon.methods = {am};
    inv.vtables = {vtA, vtB, vtAnon};
    return inv;
}

void testVtableFunctionNames() {
    const auto seeds = dc::vtableFunctionNames(makeVtableInventory());
    // A::foo via the demangled _Z symbol; A::vfunc1 positional (the
    // sub_1008 "symbol" is a fallback spelling, not a method name);
    // a::b::B::vfunc1 for B's unique slot; the shared 0x1000 keeps A's
    // earlier attribution; the nameless vtable contributes nothing.
    CHECK(seeds.size() == 3);
    if (seeds.size() != 3) return;
    CHECK(seeds[0].addr == 0x1000);
    CHECK(seeds[0].name == "A::foo");
    CHECK(seeds[1].addr == 0x1008);
    CHECK(seeds[1].name == "A::vfunc1");
    CHECK(seeds[2].addr == 0x1010);
    CHECK(seeds[2].name == "a::b::B::vfunc1");
}

void testApplyVtableFunctionNames() {
    using namespace dc::clidetail;
    std::vector<dc::VtableNameSeed> seeds;
    seeds.push_back({0x1000, "A::vfunc0"});
    seeds.push_back({0x1008, "A::vfunc1"});
    seeds.push_back({0x1010, "sub_dead"});   // generated namespace: skipped
    seeds.push_back({0x1010, "B::vfunc0"});  // dup addr: first wins anyway

    std::vector<dc::ElfSymbol> discovered(3);
    discovered[0].name = "sub_1000";
    discovered[0].value = 0x1000;
    discovered[1].name = "sub_1008";
    discovered[1].value = 0x1008;
    discovered[2].name = "real_name";
    discovered[2].value = 0x2000;
    std::vector<const dc::ElfSymbol*> functions;
    for (auto& d : discovered) functions.push_back(&d);

    const size_t renamed =
        applyVtableFunctionNames(seeds, functions, discovered, nullptr);
    CHECK(renamed == 2);
    CHECK(discovered[0].name == "A::vfunc0");
    CHECK(discovered[1].name == "A::vfunc1");
    CHECK(discovered[2].name == "real_name");
}

}  // namespace

int main() {
    testDetectGo();
    testDetectGoBeatsRust();
    testDetectRust();
    testDetectUnknown();
    testGoPclnFunctions();
    testRustAugmentedView();
    testRustAugmentedViewNoSlices();
    testSigReportFormatting();
    testSigFallbackNames();
    testApplySigFunctionNames();
    testVtableFunctionNames();
    testApplyVtableFunctionNames();

    if (failures == 0) {
        std::printf("lang tests: all checks passed\n");
        return 0;
    }
    std::fprintf(stderr, "lang tests: %d check(s) failed\n", failures);
    return 1;
}
