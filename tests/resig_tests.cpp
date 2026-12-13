// .resig masked byte-pattern signature tests: CRC-16/CCITT-FALSE
// reference vectors, buildResigEntry/buildResig over a stub RV32
// ProgramView (terminator + aligned-pointer masking, kept-byte floor,
// explicit-target size hints), codec round-trip + malformed-input
// rejection, and matchResig prefix scoring. Self-contained — the view
// is a hand-rolled ProgramView over emitted RV32 words, same pattern
// as sigdb_tests.cpp. See CMakeLists.txt dc_resig_tests block.

#include "dc/resig.hpp"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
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

// ------------------------------------------------------------------
// Minimal stub ProgramView (same shape as sigdb_tests.cpp).
// ------------------------------------------------------------------
struct StubView : dc::ProgramView {
    std::vector<uint8_t> mem;
    dc::Addr base = 0;
    std::vector<dc::ElfSection> secs;
    std::vector<dc::ElfSymbol> syms;
    std::vector<dc::ElfSymbol> discovered;
    dc::ArchId archId = dc::ArchId::RV32;

    std::optional<std::span<const uint8_t>> view(dc::Addr addr,
                                                size_t len) const override {
        if (addr < base || addr + len > base + mem.size() || addr + len < addr)
            return std::nullopt;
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
    dc::Addr sectionEnd(dc::Addr addr) const override {
        for (const auto& s : secs)
            if (addr >= s.addr && addr - s.addr < s.size) return s.addr + s.size;
        return 0;
    }
    bool isReadOnlyData(dc::Addr, size_t) const override { return false; }
    dc::Addr entry() const override { return 0; }
    dc::ArchId arch() const override { return archId; }
    uint64_t fingerprint() const override { return 0; }
    const std::vector<dc::ElfSymbol>& symbols() const override { return syms; }
    std::vector<const dc::ElfSymbol*> functions() const override {
        std::vector<const dc::ElfSymbol*> out;
        for (const auto& s : syms) out.push_back(&s);
        return out;
    }
    const dc::ElfSymbol* functionAt(dc::Addr addr) const override {
        for (const auto& s : syms)
            if (s.value == addr) return &s;
        for (const auto& s : discovered)
            if (s.value == addr) return &s;
        return nullptr;
    }
    const std::vector<dc::ElfSymbol>& objects() const override {
        static const std::vector<dc::ElfSymbol> e;
        return e;
    }
    const dc::ElfSymbol* objectAt(dc::Addr) const override { return nullptr; }
    const std::vector<dc::ElfString>& strings() const override {
        static const std::vector<dc::ElfString> e;
        return e;
    }
    const dc::ElfString* stringAt(dc::Addr) const override { return nullptr; }
    const std::vector<dc::ElfExternal>& externals() const override {
        static const std::vector<dc::ElfExternal> e;
        return e;
    }
    const dc::ElfExternal* externAt(dc::Addr, int32_t*) const override {
        return nullptr;
    }
    const dc::ElfExternal* pltExternAt(dc::Addr) const override {
        return nullptr;
    }
    const std::vector<dc::ElfSymbol>& discoveredSymbols() const override {
        return discovered;
    }
    const std::vector<dc::ElfSection>& sections() const override {
        return secs;
    }
};

dc::ElfSection mkSec(const char* name, dc::Addr addr, dc::Addr size,
                     uint32_t flags, uint32_t type = 0) {
    dc::ElfSection s;
    s.name = name;
    s.addr = addr;
    s.size = size;
    s.flags = flags;
    s.type = type;
    return s;
}

constexpr uint32_t kAlloc = 0x2;
constexpr uint32_t kExec = 0x4;
constexpr uint32_t kNobits = 8;

void emit32(std::vector<uint8_t>& code, uint32_t w) {
    for (int i = 0; i < 4; ++i)
        code.push_back(static_cast<uint8_t>(w >> (8 * i)));
}
uint32_t rType(uint32_t funct7, uint32_t rs2, uint32_t rs1, uint32_t f3,
               uint32_t rd, uint32_t op) {
    return (funct7 << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) |
           (rd << 7) | op;
}
uint32_t iType(int32_t imm, uint32_t rs1, uint32_t f3, uint32_t rd,
               uint32_t op) {
    return (static_cast<uint32_t>(imm & 0xfff) << 20) | (rs1 << 15) |
           (f3 << 12) | (rd << 7) | op;
}
uint32_t sType(int32_t imm, uint32_t rs2, uint32_t rs1, uint32_t f3,
               uint32_t op) {
    return (((static_cast<uint32_t>(imm) >> 5) & 0x7f) << 25) |
           (rs2 << 20) | (rs1 << 15) | (f3 << 12) |
           ((static_cast<uint32_t>(imm) & 0x1f) << 7) | op;
}
uint32_t jType(int32_t imm, uint32_t rd) {
    const uint32_t u = static_cast<uint32_t>(imm);
    return (((u >> 20) & 1) << 31) | (((u >> 1) & 0x3ff) << 21) |
           (((u >> 11) & 1) << 20) | (((u >> 12) & 0xff) << 12) |
           (rd << 7) | 0x6f;
}
constexpr uint32_t kNop = 0x00000013;  // addi x0, x0, 0

// Same synthetic function as sigdb_tests: prologue, body, jal ra call,
// jalr ret. 6 insns x 4B = 24 bytes.
std::vector<uint8_t> makeFuncA() {
    std::vector<uint8_t> c;
    emit32(c, iType(-16, 2, 0, 2, 0x13));              // addi sp,sp,-16
    emit32(c, sType(0, 10, 2, 2, 0x23));               // sw a0,0(sp)
    emit32(c, rType(0, 12, 11, 0, 10, 0x33));          // add a0,a1,a2
    emit32(c, iType(4, 11, 2, 10, 0x03));              // lw a0,4(a1)
    emit32(c, jType(8, 1));                            // jal ra,+8
    emit32(c, iType(0, 1, 0, 0, 0x67));                // jalr x0,0(ra)
    return c;
}
std::vector<uint8_t> makeFuncB() {
    std::vector<uint8_t> c;
    emit32(c, iType(1, 10, 0, 10, 0x13));
    emit32(c, iType(1, 11, 0, 11, 0x13));
    emit32(c, rType(0x20, 12, 10, 0, 10, 0x33));
    emit32(c, rType(1, 12, 10, 4, 10, 0x33));
    emit32(c, rType(1, 0, 0, 0, 0, 0x33));
    emit32(c, iType(0, 1, 0, 0, 0x67));
    return c;
}

dc::ElfSymbol mkSym(const char* name, dc::Addr addr, dc::Addr size) {
    dc::ElfSymbol s;
    s.name = name;
    s.value = addr;
    s.size = size;
    s.info = 0x12;
    return s;
}

std::string tmpPath(const char* leaf) {
    return (std::filesystem::temp_directory_path() / leaf).string();
}

// Independent CRC-16/CCITT-FALSE reference (check value for "123456789"
// is 0x29B1 per the CRC catalogue).
uint16_t crc16ref(const uint8_t* d, size_t n) {
    uint16_t c = 0xFFFF;
    for (size_t i = 0; i < n; ++i) {
        c ^= static_cast<uint16_t>(d[i]) << 8;
        for (int k = 0; k < 8; ++k)
            c = (c & 0x8000) ? static_cast<uint16_t>((c << 1) ^ 0x1021)
                             : static_cast<uint16_t>(c << 1);
    }
    return c;
}

uint16_t entryCrc(const dc::ResigEntry& e) {
    uint16_t c = 0xFFFF;
    for (size_t i = 0; i < e.bytes.size(); ++i) {
        if (e.mask[i] == 0) continue;
        c ^= static_cast<uint16_t>(e.bytes[i]) << 8;
        for (int k = 0; k < 8; ++k)
            c = (c & 0x8000) ? static_cast<uint16_t>((c << 1) ^ 0x1021)
                             : static_cast<uint16_t>(c << 1);
    }
    return c;
}

size_t keptOf(const dc::ResigEntry& e) {
    size_t n = 0;
    for (uint8_t m : e.mask)
        if (m != 0) ++n;
    return n;
}

struct TwoFuncView {
    StubView v;
    dc::Addr a = 0x1000;
    dc::Addr b = 0;
};

TwoFuncView makeTwoFuncView() {
    TwoFuncView t;
    const std::vector<uint8_t> fa = makeFuncA();
    const std::vector<uint8_t> fb = makeFuncB();
    t.b = t.a + fa.size();
    t.v.base = t.a;
    t.v.mem = fa;
    t.v.mem.insert(t.v.mem.end(), fb.begin(), fb.end());
    t.v.secs = {mkSec(".text", t.a, t.v.mem.size(), kAlloc | kExec)};
    t.v.syms = {mkSym("func_a", t.a, fa.size()),
                mkSym("func_b", t.b, fb.size())};
    return t;
}

bool sameEntries(const dc::ResigBundle& x, const dc::ResigBundle& y) {
    if (x.entries.size() != y.entries.size()) return false;
    for (size_t i = 0; i < x.entries.size(); ++i) {
        const dc::ResigEntry& a = x.entries[i];
        const dc::ResigEntry& b = y.entries[i];
        if (a.name != b.name || a.arch != b.arch || a.features != b.features ||
            a.bytes != b.bytes || a.mask != b.mask || a.crc != b.crc ||
            a.tails != b.tails || a.tailRefs != b.tailRefs)
            return false;
    }
    return true;
}

// ------------------------------------------------------------------
// CRC-16/CCITT-FALSE reference vectors.
// ------------------------------------------------------------------
void testCrc() {
    static const char kCheck[] = "123456789";
    CHECK(crc16ref(reinterpret_cast<const uint8_t*>(kCheck), 9) == 0x29B1);
    CHECK(crc16ref(nullptr, 0) == 0xFFFF);  // init value, empty input
    // "A" -> 0xB915 per catalogue.
    CHECK(crc16ref(reinterpret_cast<const uint8_t*>("A"), 1) == 0xB915);
}

// ------------------------------------------------------------------
// buildResigEntry on func_a: extent, mask/crc consistency, terminator
// wildcarding (jal ra call at offset 16 -> last 4 bytes masked; the
// jalr ret at offset 20 stays significant).
// ------------------------------------------------------------------
void testBuildEntry() {
    TwoFuncView t = makeTwoFuncView();
    auto e = dc::buildResigEntry(t.v, t.a);
    CHECK(e.ok);
    if (!e.ok) return;
    CHECK(e.value.name == "func_a");
    CHECK(e.value.arch == dc::ArchId::RV32);
    CHECK(e.value.bytes.size() == 24);
    CHECK(e.value.mask.size() == e.value.bytes.size());
    CHECK(keptOf(e.value) >= 8);
    CHECK(e.value.crc == entryCrc(e.value));
    // jal ra,+8 (Call stmt) occupies bytes 16..19: trailing 4 masked.
    for (size_t i = 16; i < 20; ++i) CHECK(e.value.mask[i] == 0);
    // jalr ret at 20..23 is a Return terminator: NOT masked.
    for (size_t i = 20; i < 24; ++i) CHECK(e.value.mask[i] == 0xFF);
    // Prologue bytes stay significant.
    for (size_t i = 0; i < 16; ++i) CHECK(e.value.mask[i] == 0xFF);
    // kSigFeatCalls advisory bit set (function contains a call).
    CHECK((e.value.features & dc::kSigFeatCalls) != 0);
}

// ------------------------------------------------------------------
// Pointer-window masking: two consecutive nop words at offset 16..23
// form a u64 whose value is the base of a file-backed alloc section;
// the aligned window must be wildcarded and the value recorded in
// tails. The identical word pair at offset 8 is inside the first-16
// keep zone and must stay significant.
// ------------------------------------------------------------------
void testPointerMask() {
    StubView v;
    v.base = 0x1000;
    // 4 nops (0..15), 2 nops forming the pointer pair (16..23), ret.
    for (int i = 0; i < 6; ++i) emit32(v.mem, kNop);
    emit32(v.mem, iType(0, 1, 0, 0, 0x67));  // jalr x0,0(ra) -> Return
    const dc::Addr ptrSec = 0x1300000013ull;  // u64 LE of two kNop words
    v.secs = {mkSec(".text", v.base, v.mem.size(), kAlloc | kExec),
              mkSec(".data", ptrSec, 0x1000, kAlloc)};
    v.syms = {mkSym("ptr_fn", v.base, v.mem.size())};

    auto e = dc::buildResigEntry(v, v.base);
    CHECK(e.ok);
    if (!e.ok) return;
    CHECK(e.value.bytes.size() == 28);
    // u64 window at offset 16 masked.
    for (size_t i = 16; i < 24; ++i) CHECK(e.value.mask[i] == 0);
    // Same value at offset 8 is inside first-16 keep zone: significant.
    for (size_t i = 8; i < 16; ++i) CHECK(e.value.mask[i] == 0xFF);
    // ret insn (Return terminator) stays significant.
    for (size_t i = 24; i < 28; ++i) CHECK(e.value.mask[i] == 0xFF);
    CHECK(e.value.tails.size() == 1);
    if (!e.value.tails.empty()) {
        char expect[24];
        std::snprintf(expect, sizeof(expect), "0x%llx",
                      static_cast<unsigned long long>(ptrSec));
        CHECK(e.value.tails[0] == expect);
    }
    CHECK(e.value.crc == entryCrc(e.value));
}

// NOBITS sections must NOT trigger pointer masking.
void testNobitsNoMask() {
    StubView v;
    v.base = 0x1000;
    for (int i = 0; i < 6; ++i) emit32(v.mem, kNop);
    emit32(v.mem, iType(0, 1, 0, 0, 0x67));
    v.secs = {mkSec(".text", v.base, v.mem.size(), kAlloc | kExec),
              mkSec(".bss", 0x1300000013ull, 0x1000, kAlloc, kNobits)};
    v.syms = {mkSym("ptr_fn", v.base, v.mem.size())};
    auto e = dc::buildResigEntry(v, v.base);
    CHECK(e.ok);
    if (!e.ok) return;
    for (size_t i = 16; i < 24; ++i) CHECK(e.value.mask[i] == 0xFF);
    CHECK(e.value.tails.empty());
}

// ------------------------------------------------------------------
// buildResig: view-driven enumeration + explicit-target overload with
// a size hint.
// ------------------------------------------------------------------
void testBuildBundle() {
    TwoFuncView t = makeTwoFuncView();
    auto b = dc::buildResig(t.v);
    CHECK(b.ok);
    if (!b.ok) return;
    CHECK(b.value.version == 2);
    CHECK(b.value.entries.size() == 2);
    if (b.value.entries.size() == 2) {
        CHECK(b.value.entries[0].name == "func_a");
        CHECK(b.value.entries[1].name == "func_b");
    }

    // Explicit targets: size hint truncates the extent like
    // exportSignatureRange; duplicate/zero addrs are ignored.
    std::vector<dc::SigBuildTarget> targets = {
        {t.a, "", 8}, {t.b, "named_b", 0}, {t.a, "dup", 0}, {0, "zero", 0}};
    auto eb = dc::buildResig(t.v, targets);
    CHECK(eb.ok);
    if (!eb.ok) return;
    CHECK(eb.value.entries.size() == 2);
    if (eb.value.entries.size() == 2) {
        CHECK(eb.value.entries[0].bytes.size() == 8);
        CHECK(eb.value.entries[0].name == "func_a");  // symbol fallback
        CHECK(eb.value.entries[1].name == "named_b");
        CHECK(eb.value.entries[1].bytes.size() == 24);
    }

    // minKeptBytes floor drops degenerate entries.
    dc::ResigBuildOptions opt;
    opt.minKeptBytes = 1000;
    auto fb = dc::buildResig(t.v, opt);
    CHECK(fb.ok);
    CHECK(fb.value.entries.empty());
}

// ------------------------------------------------------------------
// Codec: round-trip preserves every field; malformed inputs reject.
// ------------------------------------------------------------------
void testCodec() {
    TwoFuncView t = makeTwoFuncView();
    auto b = dc::buildResig(t.v);
    CHECK(b.ok);
    if (!b.ok) return;
    // Give entries some tails/features variety via the pointer case.
    StubView pv;
    pv.base = 0x2000;
    for (int i = 0; i < 6; ++i) emit32(pv.mem, kNop);
    emit32(pv.mem, iType(0, 1, 0, 0, 0x67));
    pv.secs = {mkSec(".text", pv.base, pv.mem.size(), kAlloc | kExec),
                mkSec(".data", 0x1300000013ull, 0x1000, kAlloc)};
    pv.syms = {mkSym("ptr_fn", pv.base, pv.mem.size())};
    auto pe = dc::buildResigEntry(pv, pv.base);
    CHECK(pe.ok);
    if (pe.ok) b.value.entries.push_back(std::move(pe.value));

    const std::string path = tmpPath("dc_resig_roundtrip.bin");
    auto sv = dc::saveResigFile(path, b.value);
    CHECK(sv.ok);
    auto ld = dc::loadResigFile(path);
    CHECK(ld.ok);
    if (ld.ok) CHECK(sameEntries(b.value, ld.value));
    std::filesystem::remove(path);

    // Empty bundle round-trips.
    dc::ResigBundle empty;
    empty.version = 1;
    const std::string epath = tmpPath("dc_resig_empty.bin");
    CHECK(dc::saveResigFile(epath, empty).ok);
    auto el = dc::loadResigFile(epath);
    CHECK(el.ok);
    if (el.ok) CHECK(el.value.entries.empty());
    std::filesystem::remove(epath);
}

void writeFile(const std::string& path, const std::vector<uint8_t>& d) {
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    f.write(reinterpret_cast<const char*>(d.data()),
            static_cast<std::streamsize>(d.size()));
}

std::vector<uint8_t> readFile(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    return std::vector<uint8_t>(std::istreambuf_iterator<char>(f),
                                std::istreambuf_iterator<char>());
}

void testCodecMalformed() {
    TwoFuncView t = makeTwoFuncView();
    auto b = dc::buildResig(t.v);
    CHECK(b.ok);
    if (!b.ok) return;
    const std::string good = tmpPath("dc_resig_good.bin");
    CHECK(dc::saveResigFile(good, b.value).ok);
    const std::vector<uint8_t> bytes = readFile(good);
    CHECK(bytes.size() > 16);

    const std::string bad = tmpPath("dc_resig_bad.bin");

    // Bad magic.
    {
        auto d = bytes;
        d[0] = 'X';
        writeFile(bad, d);
        CHECK(!dc::loadResigFile(bad).ok);
    }
    // Unsupported version (2 is current; 3 must reject).
    {
        auto d = bytes;
        d[4] = 3;
        writeFile(bad, d);
        CHECK(!dc::loadResigFile(bad).ok);
    }
    // Truncated mid-record.
    {
        auto d = bytes;
        d.resize(d.size() - 3);
        writeFile(bad, d);
        CHECK(!dc::loadResigFile(bad).ok);
    }
    // Trailing bytes.
    {
        auto d = bytes;
        d.push_back(0);
        writeFile(bad, d);
        CHECK(!dc::loadResigFile(bad).ok);
    }
    // Absurd entry count (u32 max) with no payload.
    {
        std::vector<uint8_t> d = {'D', 'C', 'R', 'S', 1, 0, 0, 0,
                                  0xff, 0xff, 0xff, 0xff};
        writeFile(bad, d);
        CHECK(!dc::loadResigFile(bad).ok);
    }
    // Missing file.
    CHECK(!dc::loadResigFile(tmpPath("dc_resig_no_such_file.bin")).ok);
    std::filesystem::remove(good);
    std::filesystem::remove(bad);
}

// ------------------------------------------------------------------
// matchResig: identical head scores 1.0; different function rejected;
// arch filter; minScore gate.
// ------------------------------------------------------------------
void testMatch() {
    TwoFuncView t = makeTwoFuncView();
    auto b = dc::buildResig(t.v);
    CHECK(b.ok);
    if (!b.ok || b.value.entries.empty()) return;

    auto m = dc::matchResig(t.v, b.value);
    CHECK(m.ok);
    if (!m.ok) return;
    CHECK(!m.value.empty());
    if (!m.value.empty()) {
        CHECK(m.value.front().score == 1.0);
        CHECK(m.value.front().addr == t.a);
        CHECK(m.value.front().funcName == "func_a");
        CHECK(m.value.front().keptBytes >= 8);
    }
    // func_b's entry may or may not match func_a's bytes; ordering is
    // score desc / entry asc — just require determinism of the top hit.
    auto m2 = dc::matchResig(t.v, b.value);
    CHECK(m2.ok);
    if (m2.ok && !m.value.empty() && !m2.value.empty())
        CHECK(m2.value.front().addr == m.value.front().addr &&
              m2.value.front().score == m.value.front().score);

    // minScore above 1.0 rejects everything.
    dc::ResigMatchOptions strict;
    strict.minScore = 1.1;
    auto ms = dc::matchResig(t.v, b.value, strict);
    CHECK(ms.ok);
    CHECK(ms.value.empty());

    // Cross-arch view: RV32 entries never match an RV64 view.
    StubView v64;
    v64.archId = dc::ArchId::RV64;
    v64.base = t.a;
    v64.mem = t.v.mem;
    v64.secs = t.v.secs;
    v64.syms = t.v.syms;
    auto mc = dc::matchResig(v64, b.value);
    CHECK(mc.ok);
    CHECK(mc.value.empty());
}

// A candidate shorter than the entry pattern is skipped, not scored
// on a partial overlap: func_a's 24-byte pattern vs an 8-byte tail
// function yields no match for that candidate.
void testShortCandidate() {
    TwoFuncView t = makeTwoFuncView();
    auto ea = dc::buildResigEntry(t.v, t.a);
    CHECK(ea.ok);
    if (!ea.ok) return;
    dc::ResigBundle b;
    b.version = 1;
    b.entries.push_back(std::move(ea.value));

    // View containing ONLY a truncated func_a (first 8 bytes).
    StubView v;
    v.base = t.a;
    const std::vector<uint8_t> fa = makeFuncA();
    v.mem.assign(fa.begin(), fa.begin() + 8);
    v.secs = {mkSec(".text", v.base, v.mem.size(), kAlloc | kExec)};
    v.syms = {mkSym("tiny", v.base, v.mem.size())};
    auto m = dc::matchResig(v, b);
    CHECK(m.ok);
    CHECK(m.value.empty());
}

// ------------------------------------------------------------------
// Tail references (codec v2): a caller whose masked pointer window
// holds the callee's entry address gets tailRefs resolved at build
// time, and matchResig's useTailRefs pass confirms the reference.
// The pointer word 0x00001020 decodes as `sh x0,0(x0)` (STORE opcode,
// funct3=1) so the linear decode survives it.
// ------------------------------------------------------------------
void testTailRefs() {
    StubView v;
    v.base = 0x1000;
    // The tail value must equal the callee's entry address AND, seen
    // as an instruction word inside the caller, decode cleanly. A
    // 4-aligned address gives low2=00 (illegal); ≡3 mod 4 gives a
    // 32-bit insn — 0x1003 decodes as `lh x0,0(x0)` (LOAD funct3=1).
    // So the callee sits unaligned at 0x1003 behind 3 filler bytes.
    v.mem = {0x13, 0x00, 0x00};
    const dc::Addr callee = 0x1003;
    const std::vector<uint8_t> fb = makeFuncB();
    v.mem.insert(v.mem.end(), fb.begin(), fb.end());
    const dc::Addr caller = 0x101c;  // 4-aligned, past callee's 24B
    // caller: 4 nops, pointer word (== callee addr), 2 nops, ret.
    for (int i = 0; i < 4; ++i) emit32(v.mem, kNop);
    emit32(v.mem, 0x00001003u);
    emit32(v.mem, kNop);
    emit32(v.mem, kNop);
    emit32(v.mem, iType(0, 1, 0, 0, 0x67));  // jalr x0,0(ra) -> Return
    v.secs = {mkSec(".text", v.base, v.mem.size(), kAlloc | kExec)};
    v.syms = {mkSym("caller", caller, 32),
              mkSym("callee", callee, fb.size())};

    auto b = dc::buildResig(v);
    CHECK(b.ok);
    if (!b.ok || b.value.entries.size() != 2) return;
    CHECK(b.value.version == 2);
    const dc::ResigEntry& ce = b.value.entries[0];
    CHECK(ce.tails.size() == 1);
    if (!ce.tails.empty())
        CHECK(ce.tails[0] == "0x1003");
    CHECK(ce.tailRefs.size() == ce.tails.size());
    if (ce.tailRefs.size() == 1)
        CHECK(ce.tailRefs[0] == 1);  // callee is entry index 1
    CHECK(b.value.entries[1].tailRefs.empty());

    // Codec round-trip preserves tailRefs.
    const std::string path = tmpPath("dc_resig_tailrefs.bin");
    CHECK(dc::saveResigFile(path, b.value).ok);
    auto ld = dc::loadResigFile(path);
    CHECK(ld.ok);
    if (ld.ok) {
        CHECK(ld.value.entries.size() == 2);
        if (ld.value.entries.size() == 2) {
            CHECK(ld.value.entries[0].tailRefs == ce.tailRefs);
            CHECK(ld.value.entries[0].tails == ce.tails);
        }
    }
    std::filesystem::remove(path);

    // matchResig without tail refs: fields stay zero.
    auto m0 = dc::matchResig(v, b.value);
    CHECK(m0.ok);
    if (m0.ok && !m0.value.empty()) {
        CHECK(m0.value.front().tailTotal == 0);
        CHECK(m0.value.front().tailHits == 0);
    }

    // With useTailRefs the caller's match confirms its callee ref.
    dc::ResigMatchOptions opt;
    opt.useTailRefs = true;
    auto m = dc::matchResig(v, b.value, opt);
    CHECK(m.ok);
    if (!m.ok) return;
    bool sawCaller = false;
    for (const dc::ResigMatch& hit : m.value) {
        if (hit.entry == 0 && hit.addr == caller) {
            sawCaller = true;
            CHECK(hit.tailTotal == 1);
            CHECK(hit.tailHits == 1);
        }
        if (hit.entry == 1)
            CHECK(hit.tailTotal == 0);
    }
    CHECK(sawCaller);
}

// A v1 bundle (no tailRefs on the wire) still loads; entries simply
// carry empty tailRefs and the tail-ref pass is a no-op.
void testV1Compat() {
    const std::string path = tmpPath("dc_resig_v1.bin");
    // Header + zero entries, version 1.
    const std::vector<uint8_t> d = {'D', 'C', 'R', 'S', 1, 0, 0, 0,
                                    0, 0, 0, 0};
    writeFile(path, d);
    auto ld = dc::loadResigFile(path);
    CHECK(ld.ok);
    if (ld.ok) {
        CHECK(ld.value.version == 1);
        CHECK(ld.value.entries.empty());
    }
    std::filesystem::remove(path);
}

}  // namespace

int main() {
    testCrc();
    testBuildEntry();
    testPointerMask();
    testNobitsNoMask();
    testBuildBundle();
    testCodec();
    testCodecMalformed();
    testMatch();
    testShortCandidate();
    testTailRefs();
    testV1Compat();
    if (failures == 0) {
        std::printf("dc_resig_tests: all checks passed\n");
        return 0;
    }
    std::fprintf(stderr, "dc_resig_tests: %d check(s) failed\n", failures);
    return 1;
}
