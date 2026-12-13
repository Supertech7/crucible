// Signature-corpus builder tests: buildSignatures over a StubView
// carrying hand-encoded RV32 (view-driven + explicit-target overloads,
// size hints, minTokens/stats), text+binary round-trips through the
// existing sig.hpp serializers, mergeCorpora dedup/name-conflict
// resolution, and degenerate inputs. Links dc (sig.cpp + sigdb.cpp) +
// dc_arch (rv32Backend) — see CMakeLists EOF.

#include "dc/sigdb.hpp"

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
// Minimal stub ProgramView (same shape as sig_tests.cpp).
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
                     uint32_t flags) {
    dc::ElfSection s;
    s.name = name;
    s.addr = addr;
    s.size = size;
    s.flags = flags;
    return s;
}

constexpr uint32_t kAlloc = 0x2;
constexpr uint32_t kExec = 0x4;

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

// Same synthetic function as sig_tests: prologue, body, jal, ret.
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

bool sameSigs(const dc::SigCorpus& x, const dc::SigCorpus& y) {
    if (x.sigs.size() != y.sigs.size()) return false;
    for (size_t i = 0; i < x.sigs.size(); ++i) {
        const dc::FuncSignature& a = x.sigs[i];
        const dc::FuncSignature& b = y.sigs[i];
        if (a.name != b.name || a.arch != b.arch ||
            a.features != b.features || a.tokens != b.tokens)
            return false;
    }
    return true;
}

// Two functions back to back in one .text; func_b also registered as a
// discovered (size-0) symbol to exercise that path.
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

// ------------------------------------------------------------------
// buildSignatures: view-driven enumeration.
// ------------------------------------------------------------------
void testBuildFromView() {
    TwoFuncView t = makeTwoFuncView();
    dc::SigBuildStats stats;
    auto corpus = dc::buildSignatures(t.v, {}, &stats);
    CHECK(corpus.ok);
    if (!corpus.ok) return;
    CHECK(corpus.value.sigs.size() == 2);
    CHECK(stats.exported == 2);
    CHECK(stats.failed == 0);
    CHECK(stats.skipped == 0);
    if (corpus.value.sigs.size() == 2) {
        CHECK(corpus.value.sigs[0].name == "func_a");
        CHECK(corpus.value.sigs[0].arch == dc::ArchId::RV32);
        CHECK(corpus.value.sigs[0].tokens.size() == 6);
        CHECK(corpus.value.sigs[1].name == "func_b");
        // Feature bits: func_a has prologue + calls.
        CHECK((corpus.value.sigs[0].features & dc::kSigFeatPrologue) != 0);
        CHECK((corpus.value.sigs[0].features & dc::kSigFeatCalls) != 0);
    }
    // The built corpus must round-trip through the matcher: every sig
    // matches its own function at score 1.0.
    auto matches = dc::matchSignatures(t.v, corpus.value);
    CHECK(matches.ok);
    if (matches.ok) {
        CHECK(matches.value.size() == 2);
        for (const auto& m : matches.value) CHECK(m.score == 1.0);
    }
}

// Discovered (traversal-found, unnamed) symbols get "sub_<hex>" names.
void testBuildDiscoveredUnnamed() {
    const dc::Addr base = 0x3000;
    const std::vector<uint8_t> code = makeFuncA();
    StubView v;
    v.base = base;
    v.mem = code;
    v.secs = {mkSec(".text", base, code.size(), kAlloc | kExec)};
    dc::ElfSymbol d;
    d.name = "";  // discovered symbols may be unnamed
    d.value = base;
    d.size = code.size();
    v.discovered.push_back(d);

    auto corpus = dc::buildSignatures(v);
    CHECK(corpus.ok);
    if (!corpus.ok) return;
    CHECK(corpus.value.sigs.size() == 1);
    if (!corpus.value.sigs.empty()) {
        CHECK(corpus.value.sigs[0].name.size() > 4);
        CHECK(corpus.value.sigs[0].name.substr(0, 4) == "sub_");
    }
}

// Explicit targets: size hint truncates the extent; minTokens drops
// short results; duplicate/zero addrs are ignored.
void testBuildTargets() {
    TwoFuncView t = makeTwoFuncView();

    // Size hint of 3 insns (12 bytes) -> 3 tokens.
    std::vector<dc::SigBuildTarget> targets = {
        {t.a, "hinted", 12},
        {t.a, "dup", 0},      // same addr -> ignored (first wins)
        {0, "null", 0},       // addr 0 -> ignored
        {t.b, "", 0},         // unnamed -> symbol lookup "func_b"
    };
    dc::SigBuildOptions opt;
    opt.minTokens = 1;  // let the 3-token truncated sig through
    dc::SigBuildStats stats;
    auto corpus = dc::buildSignatures(t.v, targets, opt, &stats);
    CHECK(corpus.ok);
    if (!corpus.ok) return;
    CHECK(corpus.value.sigs.size() == 2);
    CHECK(stats.exported == 2);
    if (corpus.value.sigs.size() == 2) {
        CHECK(corpus.value.sigs[0].name == "hinted");
        CHECK(corpus.value.sigs[0].tokens.size() == 3);
        CHECK(corpus.value.sigs[1].name == "func_b");
        CHECK(corpus.value.sigs[1].tokens.size() == 6);
    }

    // Default minTokens=4 drops the truncated sig.
    auto corpus2 = dc::buildSignatures(t.v, targets);
    CHECK(corpus2.ok);
    if (corpus2.ok) {
        CHECK(corpus2.value.sigs.size() == 1);
        if (!corpus2.value.sigs.empty())
            CHECK(corpus2.value.sigs[0].name == "func_b");
    }
}

// Empty/degenerate inputs.
void testBuildEmpty() {
    StubView v;  // no sections, no symbols
    v.base = 0x1000;
    auto corpus = dc::buildSignatures(v);
    CHECK(corpus.ok);
    if (corpus.ok) CHECK(corpus.value.sigs.empty());

    // Targets pointing at unmapped memory fail per-function, not fatally.
    std::vector<dc::SigBuildTarget> targets = {{0xdead, "ghost", 0}};
    dc::SigBuildStats stats;
    auto c2 = dc::buildSignatures(v, targets, {}, &stats);
    CHECK(c2.ok);
    if (c2.ok) CHECK(c2.value.sigs.empty());
    // Unmapped memory decodes to zero tokens: not an export failure,
    // just below the default minTokens floor.
    CHECK(stats.failed == 0);
    CHECK(stats.skipped == 1);

    // minTokens=0 admits even a 1-token sig; nothing here decodes, so
    // the corpus stays empty but the call must not fail.
    dc::SigBuildOptions opt;
    opt.minTokens = 0;
    auto c3 = dc::buildSignatures(v, opt);
    CHECK(c3.ok);
}

// ------------------------------------------------------------------
// Serialization round-trips: text and binary, both directions.
// ------------------------------------------------------------------
void testBuildRoundTrips() {
    TwoFuncView t = makeTwoFuncView();
    auto corpus = dc::buildSignatures(t.v);
    CHECK(corpus.ok);
    if (!corpus.ok) return;

    // sigCorpusToText -> parseSigText.
    const std::string text = dc::sigCorpusToText(corpus.value);
    CHECK(text.rfind("DCSG 1\n", 0) == 0);
    auto parsed = dc::parseSigText(text);
    CHECK(parsed.ok);
    if (parsed.ok) CHECK(sameSigs(parsed.value, corpus.value));

    // saveSigTextFile -> loadSigFile (text auto-detect).
    const std::string txtPath = tmpPath("dc_sigdb_test.dcsig.txt");
    CHECK(dc::saveSigTextFile(txtPath, corpus.value).ok);
    auto loadedTxt = dc::loadSigFile(txtPath);
    CHECK(loadedTxt.ok);
    if (loadedTxt.ok) CHECK(sameSigs(loadedTxt.value, corpus.value));

    // saveSigFile -> loadSigFile (binary).
    const std::string binPath = tmpPath("dc_sigdb_test.dcsig.bin");
    CHECK(dc::saveSigFile(binPath, corpus.value).ok);
    auto loadedBin = dc::loadSigFile(binPath);
    CHECK(loadedBin.ok);
    if (loadedBin.ok) CHECK(sameSigs(loadedBin.value, corpus.value));

    // Whitespace in a name cannot round-trip through text format.
    dc::SigCorpus bad;
    dc::FuncSignature s;
    s.name = "bad name";
    s.arch = dc::ArchId::RV32;
    s.tokens = {"add|r32,r32,r32", "ret"};
    bad.sigs.push_back(s);
    const std::string badPath = tmpPath("dc_sigdb_bad.dcsig.txt");
    CHECK(!dc::saveSigTextFile(badPath, bad).ok);

    if (!std::getenv("SIGDB_KEEP")) {
        std::error_code ec;
        std::filesystem::remove(txtPath, ec);
        std::filesystem::remove(binPath, ec);
        std::filesystem::remove(badPath, ec);
    }
}

// ------------------------------------------------------------------
// mergeCorpora: dedup, name conflicts, minTokens.
// ------------------------------------------------------------------

dc::FuncSignature mkSig(const char* name, std::vector<std::string> toks,
                        dc::ArchId arch = dc::ArchId::RV32) {
    dc::FuncSignature s;
    s.name = name;
    s.arch = arch;
    s.tokens = std::move(toks);
    return s;
}

void testMerge() {
    dc::SigCorpus a, b;
    // A: two sigs — "alpha" (tokens T1), "beta" (tokens T2).
    a.sigs.push_back(mkSig("alpha", {"addi|r32,r32,-is", "sw|m32(is,r32)",
                                     "add|r32,r32,r32", "ret"}));
    a.sigs.push_back(mkSig("beta", {"mul|r32,r32,r32", "add|r32,r32,r32",
                                    "sub|r32,r32,r32", "ret"}));
    // B: "alpha2" with the SAME tokens as alpha (dedup -> keep "alpha"),
    // "alpha" with DIFFERENT tokens (name conflict), "gamma" new.
    b.sigs.push_back(mkSig("alpha2", {"addi|r32,r32,-is", "sw|m32(is,r32)",
                                      "add|r32,r32,r32", "ret"}));
    b.sigs.push_back(mkSig("alpha", {"xor|r32,r32,r32", "and|r32,r32,r32",
                                     "ret", "ret"}));
    b.sigs.push_back(mkSig("gamma", {"lw|r32,m32(is,r32)", "jal|r32,t",
                                     "jalr|r32,m(t,r32)", "nop"}));
    // Below-threshold entries dropped by default minTokens=4.
    b.sigs.push_back(mkSig("tiny", {"ret"}));

    // Default: first corpus wins name conflicts, token dedup first-wins.
    auto m = dc::mergeCorpora(a, b);
    CHECK(m.ok);
    if (!m.ok) return;
    // Expected: alpha (A's tokens), beta, gamma. alpha2 deduped away,
    // B's conflicting "alpha" dropped, "tiny" filtered.
    CHECK(m.value.sigs.size() == 3);
    if (m.value.sigs.size() == 3) {
        CHECK(m.value.sigs[0].name == "alpha");
        CHECK(m.value.sigs[0].tokens[0] == "addi|r32,r32,-is");
        CHECK(m.value.sigs[1].name == "beta");
        CHECK(m.value.sigs[2].name == "gamma");
    }

    // preferSecond: B's "alpha" (different tokens) replaces A's at the
    // incumbent's position; order stays stable.
    dc::SigMergeOptions opt;
    opt.preferSecond = true;
    auto m2 = dc::mergeCorpora(a, b, opt);
    CHECK(m2.ok);
    if (m2.ok) {
        CHECK(m2.value.sigs.size() == 3);
        if (m2.value.sigs.size() == 3) {
            CHECK(m2.value.sigs[0].name == "alpha");
            CHECK(m2.value.sigs[0].tokens[0] == "xor|r32,r32,r32");
            CHECK(m2.value.sigs[1].name == "beta");
            CHECK(m2.value.sigs[2].name == "gamma");
        }
    }

    // minTokens=0 keeps "tiny"; identical-token dedup still applies.
    dc::SigMergeOptions opt0;
    opt0.minTokens = 0;
    auto m3 = dc::mergeCorpora(a, b, opt0);
    CHECK(m3.ok);
    if (m3.ok) CHECK(m3.value.sigs.size() == 4);

    // Arch separation: same name+tokens on a different arch do NOT
    // conflict or dedup.
    dc::SigCorpus c;
    c.sigs.push_back(mkSig("alpha", {"addi|r32,r32,-is", "sw|m32(is,r32)",
                                     "add|r32,r32,r32", "ret"},
                           dc::ArchId::X64));
    auto m4 = dc::mergeCorpora(a, c);
    CHECK(m4.ok);
    if (m4.ok) {
        CHECK(m4.value.sigs.size() == 3);  // alpha(rv32), beta, alpha(x64)
        CHECK(m4.value.sigs[2].arch == dc::ArchId::X64);
    }
}

void testMergeEmpty() {
    dc::SigCorpus empty;
    dc::SigCorpus one;
    one.sigs.push_back(mkSig("solo", {"ret", "ret", "ret", "ret"}));

    auto m1 = dc::mergeCorpora(empty, empty);
    CHECK(m1.ok);
    if (m1.ok) CHECK(m1.value.sigs.empty());

    auto m2 = dc::mergeCorpora(empty, one);
    CHECK(m2.ok);
    if (m2.ok && m2.value.sigs.size() == 1)
        CHECK(m2.value.sigs[0].name == "solo");

    auto m3 = dc::mergeCorpora(one, one);  // self-merge dedups
    CHECK(m3.ok);
    if (m3.ok) CHECK(m3.value.sigs.size() == 1);
}

}  // namespace

int main() {
    testBuildFromView();
    testBuildDiscoveredUnnamed();
    testBuildTargets();
    testBuildEmpty();
    testBuildRoundTrips();
    testMerge();
    testMergeEmpty();

    if (failures == 0) {
        std::printf("sigdb_tests: all checks passed\n");
        return 0;
    }
    std::fprintf(stderr, "sigdb_tests: %d check(s) failed\n", failures);
    return 1;
}
