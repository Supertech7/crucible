// Rust metadata recovery tests: synthetic ProgramView fixtures —
// fingerprint evidence (.comment rustc version strings, panic/stdlib
// strings, rust_* symbols), &str {ptr,len} slice recovery over crafted
// rodata + pointer-table sections, UTF-8/length validation, dedup and
// option caps, malformed/truncated inputs, and the static enum-layout
// table. A real-binary smoke test runs only when a binary is passed as
// argv[1]. Built as its own executable (dc_rust_tests) like
// dc_gopcln_tests.

#include "dc/rust.hpp"
#include "dc/image.hpp"
#include "dc/arch.hpp"
#include "dc/ir.hpp"
#include "dc/passes.hpp"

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
    void u16(uint16_t v) {
        b.push_back(static_cast<uint8_t>(v));
        b.push_back(static_cast<uint8_t>(v >> 8));
    }
    void u32(uint32_t v) {
        for (int i = 0; i < 4; ++i)
            b.push_back(static_cast<uint8_t>(v >> (8 * i)));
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

void poke64(std::vector<uint8_t>& b, size_t off, uint64_t v) {
    for (int i = 0; i < 8; ++i)
        b[off + i] = static_cast<uint8_t>(v >> (8 * i));
}
void poke32(std::vector<uint8_t>& b, size_t off, uint32_t v) {
    for (int i = 0; i < 4; ++i) b[off + i] = static_cast<uint8_t>(v >> (8 * i));
}

// ------------------------------------------------------------------
// Minimal stub ProgramView (same shape as gopcln_tests' StubView):
// flat byte memory at `base`, sections/symbols served verbatim.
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
// Fingerprint tests.
// ------------------------------------------------------------------
void testFingerprintComment() {
    StubView v;
    v.base = 0x10000;
    Buf b;
    b.str("GCC: (GNU) 12.2.0");
    b.str("rustc version 1.75.0 (82e1608df 2023-12-21)");
    v.mem = b.b;
    // .comment is normally non-alloc; the scanner must still read it.
    v.secs = {mkSec(".comment", v.base, v.mem.size(), 0)};
    auto fp = dc::fingerprintRust(v);
    CHECK(fp.isRust);
    CHECK(fp.strongHits >= 1);
    CHECK(fp.rustcVersion == "1.75.0");
    CHECK(fp.channel == "stable");
    CHECK(!fp.evidence.empty());
    CHECK(dc::looksLikeRust(v));
}

void testFingerprintEmbeddedVersion() {
    StubView v;
    v.base = 0x20000;
    Buf b;
    b.zeros(0x40);
    b.str("rustc/1.80.0-nightly (0123abcd 2024-05-01)");
    b.str("some other data");
    v.mem = b.b;
    v.secs = {mkSec(".rodata", v.base, v.mem.size(), kAlloc)};
    auto fp = dc::fingerprintRust(v);
    CHECK(fp.isRust);
    CHECK(fp.rustcVersion == "1.80.0");
    CHECK(fp.channel == "nightly");
}

void testFingerprintWeakOnly() {
    StubView v;
    v.base = 0x30000;
    Buf b;
    b.str("panicked at 'index out of bounds', src/main.rs:10:5");
    b.str("library/core/src/panic.rs");
    b.str("RUST_BACKTRACE=1 enables backtraces");
    b.str("note: run with RUST_BACKTRACE=full");
    v.mem = b.b;
    v.secs = {mkSec(".rodata", v.base, v.mem.size(), kAlloc)};
    auto fp = dc::fingerprintRust(v);
    CHECK(fp.isRust);            // >=2 weak hits
    CHECK(fp.strongHits == 0);
    CHECK(fp.rustcVersion.empty());
}

void testFingerprintNegative() {
    StubView v;
    v.base = 0x40000;
    Buf b;
    b.str("Hello, world!");
    b.str("int main(int argc, char** argv) { return 0; }");
    b.zeros(16);
    // Fake build-id-ish note bytes: must NOT count as Rust evidence.
    b.bytes({'G', 'N', 'U', 0, 0x04, 0, 0, 0, 1, 2, 3, 4});
    v.mem = b.b;
    v.secs = {mkSec(".rodata", v.base, v.mem.size(), kAlloc),
              mkSec(".note.gnu.build-id", v.base + 0x80, 12, kAlloc)};
    // The note section overlaps nothing real; give it its own bytes by
    // extending mem — simpler: place note content inside mem range.
    v.mem.resize(0x100, 0);
    std::memcpy(v.mem.data() + 0x80, "GNU\0\x04\0\0\0\x01\x02\x03\x04", 12);
    auto fp = dc::fingerprintRust(v);
    CHECK(!fp.isRust);
    CHECK(!dc::looksLikeRust(v));
}

void testFingerprintSingleWeak() {
    // One weak hit alone must not flip isRust.
    StubView v;
    v.base = 0x50000;
    Buf b;
    b.str("panicked at 'boom', src/lib.rs:1:1");
    b.zeros(32);
    v.mem = b.b;
    v.secs = {mkSec(".rodata", v.base, v.mem.size(), kAlloc)};
    auto fp = dc::fingerprintRust(v);
    CHECK(!fp.isRust);
    CHECK(fp.weakHits == 1);
}

void testFingerprintSymbols() {
    StubView v;
    v.base = 0x60000;
    v.mem = {0, 0, 0, 0};
    v.secs = {mkSec(".text", v.base, 4, kAlloc | kExec)};
    dc::ElfSymbol s1;
    s1.name = "rust_eh_personality";
    s1.value = v.base;
    v.syms.push_back(s1);
    dc::ElfSymbol s2;
    s2.name = "_ZN4main4main17h0123abcd5678ef00E";  // legacy Rust mangling
    s2.value = v.base + 1;
    v.syms.push_back(s2);
    auto fp = dc::fingerprintRust(v);
    CHECK(fp.isRust);
    CHECK(fp.strongHits >= 1);   // rust_eh_personality is strong
}

// ------------------------------------------------------------------
// String-slice recovery fixture.
// Layout: base=0x10000, .rodata @0x10000 (0x1000), .data.rel.ro
// @0x11000 (0x1000, ALLOC|WRITE to mimic relro).
// Strings (offsets into .rodata):
//   0x10 "Hello, Rust world!"   (18)
//   0x40 "héllo wörld"          UTF-8 (13 bytes)
//   0x60 "unreferenced string"  (no fat pointer -> not recovered)
//   0x80 "\xFF\xFE bad utf8 !!" invalid UTF-8
//   0xA0 "tiny"                  below default minLen? (4 -> kept if
//                                 referenced; we won't reference it)
// Pointer table in .data.rel.ro @0x11000:
//   +0x00: {ptr=0x10010, len=18}          -> "Hello, Rust world!"
//   +0x10: {ptr=0x10010, len=18}          -> duplicate ref, dedup'd
//   +0x20: {ptr=0x10040, len=13}          -> UTF-8 string
//   +0x30: {ptr=0x10040, len=99}          -> len mismatch, rejected
//   +0x40: {ptr=0x10080, len=17}          -> invalid UTF-8, rejected
//   +0x50: {ptr=0x1FFFFF, len=18}         -> dangling ptr, rejected
//   +0x60: 32-bit shape {u32 ptr=0x10010, u32 len=18} on a high base
//          can't collide; also add a genuine 32-bit pair below.
// ------------------------------------------------------------------
struct SliceFixture {
    StubView v;
    dc::Addr strHello = 0;
    dc::Addr strUtf8 = 0;
    dc::Addr strUnref = 0;
    dc::Addr strBadUtf8 = 0;
    dc::Addr strTiny = 0;
    dc::Addr refHello = 0;
    dc::Addr refUtf8 = 0;

    SliceFixture() {
        v.base = 0x10000;
        v.mem.assign(0x2000, 0);
        auto put = [&](size_t off, const char* s) {
            size_t n = std::strlen(s);
            std::memcpy(v.mem.data() + off, s, n);
            return off;
        };
        // .rodata content at v.mem offset 0.
        put(0x10, "Hello, Rust world!");
        // UTF-8: "héllo wörld" = 68 C3 A9 6C 6C 6F 20 77 C3 B6 72 6C 64
        static const uint8_t utf8[] = {'h', 0xC3, 0xA9, 'l', 'l', 'o', ' ',
                                       'w', 0xC3, 0xB6, 'r', 'l', 'd'};
        std::memcpy(v.mem.data() + 0x40, utf8, sizeof(utf8));
        put(0x60, "unreferenced string here");
        // invalid UTF-8 run: 0xFF 0xFE then ascii
        v.mem[0x80] = 0xFF;
        v.mem[0x81] = 0xFE;
        put(0x82, " bad utf8 !!");
        put(0xA0, "tiny");
        strHello = v.base + 0x10;
        strUtf8 = v.base + 0x40;
        strUnref = v.base + 0x60;
        strBadUtf8 = v.base + 0x80;
        strTiny = v.base + 0xA0;

        // .data.rel.ro at base+0x1000 -> mem offset 0x1000.
        size_t t = 0x1000;
        auto pair64 = [&](uint64_t ptr, uint64_t len) {
            poke64(v.mem, t, ptr);
            poke64(v.mem, t + 8, len);
            t += 16;
        };
        pair64(strHello, 18);   // +0x00
        pair64(strHello, 18);   // +0x10 dup
        pair64(strUtf8, 13);    // +0x20
        pair64(strUtf8, 99);    // +0x30 len mismatch
        pair64(strBadUtf8, 17); // +0x40 invalid utf8 candidate? note:
                                  // 0xFF is not stringish so no cand
        pair64(0x1FFFFF, 18);     // +0x50 dangling
        // 32-bit shape at +0x60: {u32 ptr, u32 len}
        poke32(v.mem, t, static_cast<uint32_t>(strHello));
        poke32(v.mem, t + 4, 18);
        t += 8;
        refHello = v.base + 0x1000;
        refUtf8 = v.base + 0x1020;

        v.secs = {
            mkSec(".rodata", v.base, 0x1000, kAlloc),
            mkSec(".data.rel.ro", v.base + 0x1000, 0x1000, kAlloc | kWrite),
        };
    }
};

void testStringSlices() {
    SliceFixture f;
    auto rs = dc::recoverStringSlices(f.v);
    CHECK(rs.size() == 2);
    if (rs.size() == 2) {
        CHECK(rs[0].addr == f.strHello);
        CHECK(rs[0].len == 18);
        CHECK(rs[0].preview == "Hello, Rust world!");
        CHECK(rs[0].refAddr == f.refHello);
        CHECK(rs[1].addr == f.strUtf8);
        CHECK(rs[1].len == 13);
        CHECK(rs[1].refAddr == f.refUtf8);
    }
}

void testStringSlicesCaps() {
    SliceFixture f;
    // minLen above every fixture string -> nothing.
    {
        dc::RustSliceOptions o;
        o.minLen = 100;
        auto rs = dc::recoverStringSlices(f.v, o);
        CHECK(rs.empty());
    }
    // maxResults=1 -> at most one entry.
    {
        dc::RustSliceOptions o;
        o.maxResults = 1;
        auto rs = dc::recoverStringSlices(f.v, o);
        CHECK(rs.size() == 1);
    }
    // maxCandidates=1 -> only the first candidate can match.
    {
        dc::RustSliceOptions o;
        o.maxCandidates = 1;
        auto rs = dc::recoverStringSlices(f.v, o);
        CHECK(rs.size() <= 1);
    }
}

void testStringSlicesUnreferencedNotReturned() {
    SliceFixture f;
    auto rs = dc::recoverStringSlices(f.v);
    for (const auto& r : rs) {
        CHECK(r.addr != f.strUnref);
        CHECK(r.addr != f.strBadUtf8);
        CHECK(r.addr != f.strTiny);
    }
}

// A standalone rodata with strings but NO pointer table -> empty.
void testStringSlicesNoRefs() {
    StubView v;
    v.base = 0x70000;
    Buf b;
    b.zeros(0x20);
    b.str("a perfectly fine rust string");
    b.zeros(0x20);
    v.mem = b.b;
    v.secs = {mkSec(".rodata", v.base, v.mem.size(), kAlloc)};
    auto rs = dc::recoverStringSlices(v);
    CHECK(rs.empty());
}

// 32-bit pointer shape: base under 4GiB, {u32 ptr,u32 len} pair.
void testStringSlices32Bit() {
    StubView v;
    v.base = 0x8000;
    v.mem.assign(0x1000, 0);
    const char* msg = "thirty two bit str";
    size_t mlen = std::strlen(msg);
    std::memcpy(v.mem.data() + 0x10, msg, mlen);
    // pointer table at +0x800
    poke32(v.mem, 0x800, 0x8010);
    poke32(v.mem, 0x804, static_cast<uint32_t>(mlen));
    v.secs = {
        mkSec(".rodata", v.base, 0x400, kAlloc),
        mkSec(".data", v.base + 0x800, 0x100, kAlloc | kWrite),
    };
    auto rs = dc::recoverStringSlices(v);
    CHECK(rs.size() == 1);
    if (rs.size() == 1) {
        CHECK(rs[0].addr == v.base + 0x10);
        CHECK(rs[0].len == mlen);
        CHECK(rs[0].refAddr == v.base + 0x800);
    }
}

// ------------------------------------------------------------------
// Malformed / hostile input hardening.
// ------------------------------------------------------------------
void testMalformed() {
    {
        StubView v;  // empty everything
        auto fp = dc::fingerprintRust(v);
        CHECK(!fp.isRust);
        CHECK(dc::recoverStringSlices(v).empty());
    }
    {
        // Section claims bytes the view cannot serve.
        StubView v;
        v.base = 0x90000;
        v.mem = {1, 2, 3, 4};
        v.secs = {mkSec(".rodata", v.base, 0x1000, kAlloc),
                  mkSec(".data", v.base + 0x2000, 0x1000, kAlloc | kWrite)};
        auto fp = dc::fingerprintRust(v);
        CHECK(!fp.isRust);
        CHECK(dc::recoverStringSlices(v).empty());
    }
    {
        // Truncated section sizes at every boundary.
        SliceFixture f;
        const std::vector<size_t> cuts = {1, 7, 0x10, 0x41, 0x1000,
                                          0x1010, f.v.mem.size() - 1};
        for (size_t n : cuts) {
            StubView t;
            t.base = f.v.base;
            t.mem.assign(f.v.mem.begin(), f.v.mem.begin() + n);
            t.secs = f.v.secs;
            auto rs = dc::recoverStringSlices(t);
            for (const auto& r : rs) {
                CHECK(r.addr >= t.base);
                CHECK(r.len <= 512);
            }
            auto fp = dc::fingerprintRust(t);
            (void)fp;
        }
    }
    {
        // Random corruption of the fixture must never crash.
        SliceFixture f;
        for (size_t i = 0; i < f.v.mem.size(); i += 13) {
            f.v.mem[i] ^= 0xA5;
            (void)dc::recoverStringSlices(f.v);
            (void)dc::fingerprintRust(f.v);
            f.v.mem[i] ^= 0xA5;
        }
    }
    {
        // Zero option values are clamped, not fatal.
        SliceFixture f;
        dc::RustSliceOptions o;
        o.maxResults = 0;
        o.maxCandidates = 0;
        auto rs = dc::recoverStringSlices(f.v, o);
        CHECK(rs.size() == 1);  // clamps keep it functional
    }
}

// ------------------------------------------------------------------
// Enum layout metadata.
// ------------------------------------------------------------------
void testEnumLayouts() {
    const auto& ls = dc::rustEnumLayouts();
    CHECK(!ls.empty());
    const dc::RustEnumLayout* optRef = dc::rustEnumLayout("Option<&T>");
    CHECK(optRef != nullptr);
    if (optRef) {
        CHECK(optRef->size == 8);
        CHECK(std::string(optRef->nicheKind) == "non-null-pointer");
    }
    const dc::RustEnumLayout* optVec = dc::rustEnumLayout("Option<Vec<T>>");
    CHECK(optVec != nullptr);
    if (optVec) CHECK(optVec->size == 24);
    CHECK(dc::rustEnumLayout("Option<NonZeroU64>") != nullptr);
    CHECK(dc::rustEnumLayout("Option<bool>") != nullptr);
    CHECK(dc::rustEnumLayout("No Such Type") == nullptr);

    // Result<T,E> niche variants: the general T-niche rule plus the
    // concrete special cases. Sizes are 0 (type-dependent) except the
    // bool/bool one-byte layouts.
    const dc::RustEnumLayout* resT =
        dc::rustEnumLayout("Result<T, E> (T has niche, E doesn't)");
    CHECK(resT != nullptr);
    if (resT) CHECK(resT->size == 0);  // type-dependent
    CHECK(dc::rustEnumLayout("Result<T, E> (E has niche, T doesn't)") !=
          nullptr);
    const dc::RustEnumLayout* resBB =
        dc::rustEnumLayout("Result<bool, bool>");
    CHECK(resBB != nullptr);
    if (resBB) {
        CHECK(resBB->size == 1);
        CHECK(std::string(resBB->nicheKind) == "invalid-value");
    }
    const dc::RustEnumLayout* resB0 =
        dc::rustEnumLayout("Result<bool, ()>");
    CHECK(resB0 != nullptr);
    if (resB0) CHECK(resB0->size == 1);
    CHECK(dc::rustEnumLayout("Result<T, E> (neither has niche)") != nullptr);

    // Multi-variant niche-enum shapes.
    const dc::RustEnumLayout* boolNiche =
        dc::rustEnumLayout("enum { .., bool, .. } (bool niche)");
    CHECK(boolNiche != nullptr);
    if (boolNiche) CHECK(boolNiche->size == 1);
    const dc::RustEnumLayout* charNiche =
        dc::rustEnumLayout("enum { .., char, .. } (char niche)");
    CHECK(charNiche != nullptr);
    if (charNiche) CHECK(charNiche->size == 4);
}

// ------------------------------------------------------------------
// Niche-enum register naming through inferRegTypes (the pass consumes
// dc::rustEnumLayouts via applyRustEnumNames; gated on isRust).
// ------------------------------------------------------------------
namespace {

dc::Function oneBlockFn(const char* name, std::vector<dc::Stmt> stmts) {
    dc::Function fn;
    fn.name = name;
    fn.address = 0x1000;
    dc::BasicBlock b;
    b.id = 0;
    b.start = 0x1000;
    b.end = 0x1000 + 4 * static_cast<uint32_t>(stmts.size() + 1);
    b.stmts = std::move(stmts);
    b.term.kind = dc::TermKind::Return;
    fn.blocks.push_back(std::move(b));
    return fn;
}

}  // namespace

void testNicheEnumNaming() {
    using namespace dc;
    const ArchInfo& a64 = rv64Arch();
    RustFingerprint rust;
    rust.isRust = true;
    RustFingerprint notRust;

    // Byte register loaded unsigned (uint8_t) and Eq/Ne-tested against
    // niche tags. T0 keeps its scalar type; only the niche-tested reg
    // is renamed.
    // Scratch dst regs for the compare results (avoids ABI arg regs).
    static const uint32_t kTmp[] = {rv::T1, rv::T2, rv::S0, rv::S1,
                                    rv::T3, rv::T4};
    const auto byteFn = [](std::initializer_list<int64_t> cmps) {
        std::vector<Stmt> stmts;
        stmts.push_back(Stmt::makeAssign(rv::T0,
            Expr::makeLoad(Expr::makeReg(rv::A1), 1, false)));
        size_t ti = 0;
        for (int64_t c : cmps) {
            stmts.push_back(Stmt::makeAssign(kTmp[ti++],
                Expr::makeBin(BinOp::Ne, Expr::makeReg(rv::T0),
                              Expr::makeImm(c))));
        }
        return oneBlockFn("byte", std::move(stmts));
    };

    // Canonical Option<bool>: only niche tag 2.
    {
        auto types = inferRegTypes(byteFn({2}), nullptr, nullptr, nullptr,
                                   a64, &rust);
        CHECK(types.at(rv::T0) == "Option<bool>");
        // Payload-range compares (0/1) are not tags.
        auto types2 = inferRegTypes(byteFn({0, 1, 2}), nullptr, nullptr,
                                    nullptr, a64, &rust);
        CHECK(types2.at(rv::T0) == "Option<bool>");
    }
    // A lone non-2 tag is too weak — stays scalar (also pins the
    // conservative rule against plain-integer compares).
    {
        auto types = inferRegTypes(byteFn({3}), nullptr, nullptr, nullptr,
                                   a64, &rust);
        CHECK(types.at(rv::T0) == "uint8_t");
        auto types2 = inferRegTypes(byteFn({200}), nullptr, nullptr,
                                    nullptr, a64, &rust);
        CHECK(types2.at(rv::T0) == "uint8_t");
    }
    // Two or more distinct tags >= 2 -> multi-variant niche enum.
    {
        auto types = inferRegTypes(byteFn({2, 3}), nullptr, nullptr,
                                   nullptr, a64, &rust);
        CHECK(types.at(rv::T0) == "enum (bool niche)");
        auto types2 = inferRegTypes(byteFn({2, 3, 4, 5}), nullptr, nullptr,
                                    nullptr, a64, &rust);
        CHECK(types2.at(rv::T0) == "enum (bool niche)");
        // Non-adjacent tags still prove >2 states.
        auto types3 = inferRegTypes(byteFn({3, 7}), nullptr, nullptr,
                                    nullptr, a64, &rust);
        CHECK(types3.at(rv::T0) == "enum (bool niche)");
        // Duplicate tests of the same tag do not count twice.
        auto types4 = inferRegTypes(byteFn({2, 2, 3}), nullptr, nullptr,
                                    nullptr, a64, &rust);
        CHECK(types4.at(rv::T0) == "enum (bool niche)");
    }
    // No Rust fingerprint -> scalar names preserved.
    {
        auto plain = inferRegTypes(byteFn({2, 3}), nullptr, nullptr,
                                   nullptr, a64);
        CHECK(plain.at(rv::T0) == "uint8_t");
        auto notRustT = inferRegTypes(byteFn({2, 3}), nullptr, nullptr,
                                      nullptr, a64, &notRust);
        CHECK(notRustT.at(rv::T0) == "uint8_t");
    }
    // Signed byte: -2 is byte 0xFE (254); {2,-2} -> two tags -> enum.
    {
        std::vector<Stmt> stmts;
        stmts.push_back(Stmt::makeAssign(rv::T0,
            Expr::makeLoad(Expr::makeReg(rv::A1), 1, true)));
        stmts.push_back(Stmt::makeAssign(rv::T1,
            Expr::makeBin(BinOp::Ne, Expr::makeReg(rv::T0),
                          Expr::makeImm(2))));
        stmts.push_back(Stmt::makeAssign(rv::T2,
            Expr::makeBin(BinOp::Ne, Expr::makeReg(rv::T0),
                          Expr::makeImm(-2))));
        auto fn = oneBlockFn("sbyte", std::move(stmts));
        // Canonical scalar name before Rust naming, then the enum name.
        const auto plain = inferRegTypes(fn, nullptr, nullptr, nullptr,
                                         a64);
        auto types = inferRegTypes(fn, nullptr, nullptr, nullptr, a64,
                                   &rust);
        CHECK(plain.at(rv::T0) == "int8_t");
        CHECK(types.at(rv::T0) == "enum (bool niche)");
    }

    // char niche: 4-byte register tested against invalid-char tags.
    // rustc's niche interval starts at 0x110000.
    const auto charFn = [](std::initializer_list<int64_t> cmps) {
        std::vector<Stmt> stmts;
        stmts.push_back(Stmt::makeAssign(rv::T0,
            Expr::makeLoad(Expr::makeReg(rv::A1), 4, false)));
        size_t ti = 0;
        for (int64_t c : cmps) {
            stmts.push_back(Stmt::makeAssign(kTmp[ti++],
                Expr::makeBin(BinOp::Ne, Expr::makeReg(rv::T0),
                              Expr::makeImm(c))));
        }
        return oneBlockFn("chr", std::move(stmts));
    };
    {
        // Only tag 0x110000 -> canonical Option<char>.
        auto types = inferRegTypes(charFn({0x110000}), nullptr, nullptr,
                                   nullptr, a64, &rust);
        CHECK(types.at(rv::T0) == "Option<char>");
        // Payload-range compares alongside don't affect it.
        auto types2 = inferRegTypes(charFn({0x41, 0x110000}), nullptr,
                                    nullptr, nullptr, a64, &rust);
        CHECK(types2.at(rv::T0) == "Option<char>");
        // Two distinct tags -> char-niche enum.
        auto types3 = inferRegTypes(charFn({0x110000, 0x110001}),
                                    nullptr, nullptr, nullptr, a64,
                                    &rust);
        CHECK(types3.at(rv::T0) == "enum (char niche)");
        // A lone non-canonical tag is too weak.
        auto types4 = inferRegTypes(charFn({0x110001}), nullptr, nullptr,
                                    nullptr, a64, &rust);
        CHECK(types4.at(rv::T0) != "Option<char>");
        CHECK(types4.at(rv::T0) != "enum (char niche)");
        // Negative immediates are never niche evidence.
        auto types5 = inferRegTypes(charFn({-1, -2}), nullptr, nullptr,
                                    nullptr, a64, &rust);
        CHECK(types5.at(rv::T0) != "Option<char>");
        CHECK(types5.at(rv::T0) != "enum (char niche)");
        // Far-out values outside the plausible tag window are ignored.
        auto types6 = inferRegTypes(charFn({0x110000, 0x7FFFFFFF}),
                                    nullptr, nullptr, nullptr, a64,
                                    &rust);
        CHECK(types6.at(rv::T0) == "Option<char>");
    }
}

// Real-binary smoke test: runs only when a binary path is supplied as
// argv[1]. Informational — asserts only API-level sanity (caps hold,
// no crash) since the input may not be Rust at all.
void testRealBinary(const char* path) {
    std::ifstream probe(path, std::ios::binary);
    if (!probe) return;
    probe.close();
    auto img = dc::BinaryImage::load(path);
    if (!img) {
        std::fprintf(stderr, "real binary: image load failed: %s\n",
                     img.error.c_str());
        return;
    }
    dc::ImageProgramView view(*img);
    auto fp = dc::fingerprintRust(view);
    std::fprintf(stderr,
                 "real binary: isRust=%d version='%s' channel='%s' "
                 "evidence=%zu\n",
                 fp.isRust ? 1 : 0, fp.rustcVersion.c_str(),
                 fp.channel.c_str(), fp.evidence.size());
    dc::RustSliceOptions o;
    o.maxResults = 64;
    auto rs = dc::recoverStringSlices(view, o);
    CHECK(rs.size() <= 64);
    for (const auto& r : rs) {
        CHECK(r.len >= o.minLen);
        CHECK(r.len <= o.maxLen);
    }
}

}  // namespace

int main(int argc, char** argv) {
    testFingerprintComment();
    testFingerprintEmbeddedVersion();
    testFingerprintWeakOnly();
    testFingerprintNegative();
    testFingerprintSingleWeak();
    testFingerprintSymbols();
    testStringSlices();
    testStringSlicesCaps();
    testStringSlicesUnreferencedNotReturned();
    testStringSlicesNoRefs();
    testStringSlices32Bit();
    testMalformed();
    testEnumLayouts();
    testNicheEnumNaming();

    if (argc > 1) {
        testRealBinary(argv[1]);
    }

    if (failures == 0) {
        std::printf("rust tests: all checks passed\n");
        return 0;
    }
    std::fprintf(stderr, "rust tests: %d check(s) failed\n", failures);
    return 1;
}
