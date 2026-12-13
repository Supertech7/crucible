// Signature-recognition tests (Phase 6 WS1 first slice): normalized
// token shapes per arch, export -> corpus -> match round-trips over a
// StubView carrying real RV32 encodings, mutation tolerance, corpus
// serialization (binary + text, malformed inputs), and option caps.
// Links dc (src/sig.cpp) + dc_arch (rv32Backend) — see CMakeLists EOF.

#include "dc/sig.hpp"

#include "dc/arch_backend.hpp"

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
// Minimal stub ProgramView (same shape as lang_tests/rust_tests).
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

// Append a 32-bit RV32 instruction word (little-endian) to `code`.
void emit32(std::vector<uint8_t>& code, uint32_t w) {
    for (int i = 0; i < 4; ++i)
        code.push_back(static_cast<uint8_t>(w >> (8 * i)));
}

// RISC-V field helpers for hand-built encodings.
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
uint32_t uType(uint32_t imm20, uint32_t rd, uint32_t op) {
    return (imm20 << 12) | (rd << 7) | op;
}
// jal rd, imm — imm is the raw J-immediate field value (already shifted
// into place by the caller via jalImm()).
uint32_t jType(int32_t imm, uint32_t rd) {
    const uint32_t u = static_cast<uint32_t>(imm);
    return (((u >> 20) & 1) << 31) | (((u >> 1) & 0x3ff) << 21) |
           (((u >> 11) & 1) << 20) | (((u >> 12) & 0xff) << 12) |
           (rd << 7) | 0x6f;
}

// A small synthetic function: prologue, body, jal, ret.
//   addi sp, sp, -16 ; sw a0, 0(sp) ; add a0, a1, a2 ;
//   lw a0, 4(a1)     ; jal ra, +8      ; jalr x0, 0(ra)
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

// A different function: no shared mnemonic sequence.
std::vector<uint8_t> makeFuncB() {
    std::vector<uint8_t> c;
    emit32(c, iType(1, 10, 0, 10, 0x13));              // addi a0,a0,1
    emit32(c, iType(1, 11, 0, 11, 0x13));              // addi a1,a1,1
    emit32(c, rType(0x20, 12, 10, 0, 10, 0x33));     // sub a0,a0,a2
    emit32(c, rType(1, 12, 10, 4, 10, 0x33));        // xor a0,a0,a2
    emit32(c, rType(1, 0, 0, 0, 0, 0x33));             // mul a0,zero,zero
    emit32(c, iType(0, 1, 0, 0, 0x67));                // jalr x0,0(ra)
    return c;
}

StubView makeView(dc::Addr base, const std::vector<uint8_t>& code,
                  const std::vector<dc::ElfSymbol>& syms) {
    StubView v;
    v.base = base;
    v.mem = code;
    v.secs = {mkSec(".text", base, code.size(), kAlloc | kExec)};
    v.syms = syms;
    return v;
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

// ------------------------------------------------------------------
// Normalization unit checks (no backend needed).
// ------------------------------------------------------------------
void testNormalize() {
    using dc::normalizeInsnText;
    using dc::ArchId;
    CHECK(normalizeInsnText(ArchId::RV32, "add a0, a1, a2") ==
          "add|r32,r32,r32");
    CHECK(normalizeInsnText(ArchId::RV32, "lw a0, 4(a1)") ==
          "lw|r32,m32(is,r32)");
    CHECK(normalizeInsnText(ArchId::RV32, "jal ra, 0x401000") ==
          "jal|r32,t");
    CHECK(normalizeInsnText(ArchId::RV32, "jalr zero, 0(ra)") ==
          "jalr|r32,m(t,r32)");
    CHECK(normalizeInsnText(ArchId::RV32, "addi sp, sp, -16") ==
          "addi|r32,r32,-is");
    CHECK(normalizeInsnText(ArchId::RV32, "flw fa0, 8(a0)") ==
          "flw|f,m32(is,r32)");
    // x86-64 Zydis INTEL shapes.
    {
        const std::string t = normalizeInsnText(
            ArchId::X64, "mov rax, qword ptr [rsp+8]");
        if (t != "mov|r64,m64(r64,is)")
            std::fprintf(stderr, "x64 mov token: '%s'\n", t.c_str());
        CHECK(t == "mov|r64,m64(r64,is)");
    }
    CHECK(normalizeInsnText(ArchId::X64, "call 0x401000") == "call|t");
    CHECK(normalizeInsnText(ArchId::X64, "add eax, ecx, 5") ==
          "add|r32,r32,is");
    // AArch64 shapes.
    CHECK(normalizeInsnText(ArchId::AARCH64, "add x0, x1, #8") ==
          "add|r64,r64,is");
    CHECK(normalizeInsnText(ArchId::AARCH64, "b.eq 0x8000") == "b.eq|t");
    CHECK(normalizeInsnText(ArchId::AARCH64, "ret") == "ret");
    // Case-insensitivity + whitespace tolerance.
    CHECK(normalizeInsnText(ArchId::RV32, "  ADD   a0 , a1 , a2 ") ==
          "add|r32,r32,r32");
}

// ------------------------------------------------------------------
// Export + match over real RV32 bytes.
// ------------------------------------------------------------------
void testExportAndMatch() {
    const dc::Addr base = 0x1000;
    std::vector<uint8_t> code = makeFuncA();
    StubView v = makeView(base, code,
                          {mkSym("func_a", base, code.size())});

    auto sig = dc::exportSignature(v, base, "func_a");
    CHECK(sig.ok);
    if (!sig.ok) return;
    CHECK(sig.value.arch == dc::ArchId::RV32);
    CHECK(sig.value.name == "func_a");
    CHECK(sig.value.tokens.size() == 6);
    if (sig.value.tokens.size() == 6) {
        CHECK(sig.value.tokens[0] == "addi|r32,r32,-is");
        CHECK(sig.value.tokens[5] == "jalr|r32,m(t,r32)");
    }

    dc::SigCorpus corpus;
    corpus.sigs.push_back(sig.value);
    auto matches = dc::matchSignatures(v, corpus);
    CHECK(matches.ok);
    if (!matches.ok) return;
    CHECK(matches.value.size() == 1);
    if (!matches.value.empty()) {
        CHECK(matches.value[0].addr == base);
        CHECK(matches.value[0].funcName == "func_a");
        CHECK(matches.value[0].score == 1.0);
        CHECK(matches.value[0].sigIndex == 0);
    }
}

void testMutationTolerance() {
    const dc::Addr base = 0x2000;
    std::vector<uint8_t> codeA = makeFuncA();
    StubView vA = makeView(base, codeA, {mkSym("func_a", base, codeA.size())});
    auto sig = dc::exportSignature(vA, base);
    CHECK(sig.ok);
    if (!sig.ok) return;
    dc::SigCorpus corpus;
    corpus.sigs.push_back(sig.value);

    // Mutant 1: different immediates inside the same buckets
    // (addi sp,-16 -> addi sp,-8: both "-is"; lw offset 4 -> 8, "is"):
    // normalization must still match 1:1.
    std::vector<uint8_t> mut1;
    emit32(mut1, iType(-8, 2, 0, 2, 0x13));
    emit32(mut1, sType(0, 10, 2, 2, 0x23));
    emit32(mut1, rType(0, 12, 11, 0, 10, 0x33));
    emit32(mut1, iType(8, 11, 2, 10, 0x03));
    emit32(mut1, jType(8, 1));
    emit32(mut1, iType(0, 1, 0, 0, 0x67));
    // Contiguous layout: mut1 sits right after func_a's bytes.
    const dc::Addr mut1Addr = base + codeA.size();
    StubView both;
    both.base = base;
    both.mem = codeA;
    both.mem.insert(both.mem.end(), mut1.begin(), mut1.end());
    both.secs = {mkSec(".text", base, both.mem.size(), kAlloc | kExec)};
    both.syms = {mkSym("func_a", base, codeA.size()),
                 mkSym("mut1", mut1Addr, mut1.size())};
    auto m1 = dc::matchSignatures(both, corpus);
    CHECK(m1.ok);
    if (m1.ok) {
        CHECK(m1.value.size() == 2);
        for (const auto& m : m1.value) CHECK(m.score == 1.0);
    }

    // Mutant 2: one mnemonic changed (add -> sub via funct7=0x20):
    // LCS drops by one token out of six -> still above thresholds.
    std::vector<uint8_t> mut2;
    emit32(mut2, iType(-16, 2, 0, 2, 0x13));
    emit32(mut2, sType(0, 10, 2, 2, 0x23));
    emit32(mut2, rType(0x20, 12, 11, 0, 10, 0x33));  // sub a0,a1,a2
    emit32(mut2, iType(4, 11, 2, 10, 0x03));
    emit32(mut2, jType(8, 1));
    emit32(mut2, iType(0, 1, 0, 0, 0x67));
    const dc::Addr mut2Addr = base + codeA.size();
    StubView both2;
    both2.base = base;
    both2.mem = codeA;
    both2.mem.insert(both2.mem.end(), mut2.begin(), mut2.end());
    both2.secs = {mkSec(".text", base, both2.mem.size(), kAlloc | kExec)};
    both2.syms = {mkSym("func_a", base, codeA.size()),
                  mkSym("mut2", mut2Addr, mut2.size())};
    auto m2 = dc::matchSignatures(both2, corpus);
    CHECK(m2.ok);
    if (m2.ok) {
        CHECK(m2.value.size() == 2);
        for (const auto& m : m2.value) {
            if (m.addr == mut2Addr) {
                CHECK(m.score > 0.7 && m.score < 1.0);
            } else {
                CHECK(m.score == 1.0);
            }
        }
    }
}

void testNoMatch() {
    const dc::Addr base = 0x4000;
    std::vector<uint8_t> codeA = makeFuncA();
    StubView vA = makeView(base, codeA, {mkSym("func_a", base, codeA.size())});
    auto sig = dc::exportSignature(vA, base);
    CHECK(sig.ok);
    if (!sig.ok) return;
    dc::SigCorpus corpus;
    corpus.sigs.push_back(sig.value);

    std::vector<uint8_t> codeB = makeFuncB();
    const dc::Addr bAddr = base + codeA.size();
    StubView both;
    both.base = base;
    both.mem = codeA;
    both.mem.insert(both.mem.end(), codeB.begin(), codeB.end());
    both.secs = {mkSec(".text", base, both.mem.size(), kAlloc | kExec)};
    both.syms = {mkSym("func_a", base, codeA.size()),
                 mkSym("func_b", bAddr, codeB.size())};
    auto m = dc::matchSignatures(both, corpus);
    CHECK(m.ok);
    if (!m.ok) return;
    // func_b shares only the trailing jalr ret -> score far below bar.
    for (const auto& mm : m.value)
        CHECK(mm.addr != bAddr);
}

void testArchMismatch() {
    const dc::Addr base = 0x5000;
    std::vector<uint8_t> code = makeFuncA();
    StubView v = makeView(base, code, {mkSym("f", base, code.size())});
    auto sig = dc::exportSignature(v, base);
    CHECK(sig.ok);
    if (!sig.ok) return;
    sig.value.arch = dc::ArchId::X64;  // wrong arch for the view
    dc::SigCorpus corpus;
    corpus.sigs.push_back(sig.value);
    auto m = dc::matchSignatures(v, corpus);
    CHECK(m.ok);
    if (m.ok) CHECK(m.value.empty());
}

// ------------------------------------------------------------------
// Corpus serialization: binary + text round-trips, malformed inputs.
// ------------------------------------------------------------------
void testCorpusRoundTrip() {
    const dc::Addr base = 0x6000;
    std::vector<uint8_t> code = makeFuncA();
    StubView v = makeView(base, code, {mkSym("rt", base, code.size())});
    auto sig = dc::exportSignature(v, base);
    CHECK(sig.ok);
    if (!sig.ok) return;
    dc::SigCorpus corpus;
    corpus.sigs.push_back(sig.value);

    const std::string binPath = tmpPath("dc_sig_test_bin.dcsig");
    const std::string txtPath = tmpPath("dc_sig_test_txt.dcsig");
    CHECK(dc::saveSigFile(binPath, corpus).ok);
    auto loaded = dc::loadSigFile(binPath);
    if (!loaded.ok)
        std::fprintf(stderr, "bin load error: %s\n", loaded.error.c_str());
    CHECK(loaded.ok);
    if (loaded.ok) {
        CHECK(loaded.value.sigs.size() == 1);
        CHECK(loaded.value.sigs[0].name == "rt");
        CHECK(loaded.value.sigs[0].tokens == sig.value.tokens);
        CHECK(loaded.value.sigs[0].arch == dc::ArchId::RV32);
    }

    // Text form: parse -> same tokens; toText -> parse -> same.
    const std::string text = dc::sigCorpusToText(corpus);
    CHECK(text.find("DCSG 1") == 0);
    auto parsed = dc::parseSigText(text);
    CHECK(parsed.ok);
    if (parsed.ok)
        CHECK(parsed.value.sigs[0].tokens == sig.value.tokens);
    CHECK(dc::saveSigFile(txtPath, corpus).ok);
    auto loadedTxt = dc::loadSigFile(txtPath);
    if (!loadedTxt.ok)
        std::fprintf(stderr, "txt load error: %s\n", loadedTxt.error.c_str());
    CHECK(loadedTxt.ok);

    // Keep the files for debugging when SIG_KEEP=1.
    if (!std::getenv("SIG_KEEP")) {
        std::error_code ec;
        std::filesystem::remove(binPath, ec);
        std::filesystem::remove(txtPath, ec);
    }
}

void testMalformedCorpus() {
    const std::string dir = std::filesystem::temp_directory_path().string();
    auto write = [&](const char* name, const std::string& data) {
        const std::string p = dir + "/" + name;
        std::ofstream f(p, std::ios::binary | std::ios::trunc);
        f.write(data.data(), static_cast<std::streamsize>(data.size()));
        return p;
    };

    // Bad magic.
    {
        const std::string p = write("dc_sig_bad1.dcsig", "NOPE12345");
        auto r = dc::loadSigFile(p);
        CHECK(!r.ok);
        std::filesystem::remove(p);
    }
    // Binary magic + version but truncated header.
    {
        std::string d = "DCSG";
        d.push_back(1);
        d.append(3, '\0');
        d.append(2, '\0');  // count truncated
        const std::string p = write("dc_sig_bad2.dcsig", d);
        auto r = dc::loadSigFile(p);
        CHECK(!r.ok);
        std::filesystem::remove(p);
    }
    // Binary with count=1 but no record.
    {
        std::string d = "DCSG";
        d.push_back(1);
        d.append(3, '\0');
        const uint32_t one = 1;
        for (int i = 0; i < 4; ++i) d.push_back(static_cast<char>(one >> (8 * i)));
        const std::string p = write("dc_sig_bad3.dcsig", d);
        auto r = dc::loadSigFile(p);
        CHECK(!r.ok);
        std::filesystem::remove(p);
    }
    // Text without header.
    {
        const std::string p = write("dc_sig_bad4.dcsig", "sig rv32 0 f add|r32\n");
        auto r = dc::loadSigFile(p);
        CHECK(!r.ok);
        std::filesystem::remove(p);
    }
    // Text with unknown arch.
    {
        const std::string p = write(
            "dc_sig_bad5.dcsig", "DCSG 1\nsig mips 0 f add|r32\n");
        auto r = dc::loadSigFile(p);
        CHECK(!r.ok);
        std::filesystem::remove(p);
    }
    // Text sig line with zero tokens.
    {
        const std::string p = write(
            "dc_sig_bad6.dcsig", "DCSG 1\nsig rv32 0 lonely\n");
        auto r = dc::loadSigFile(p);
        CHECK(!r.ok);
        std::filesystem::remove(p);
    }
    // Missing file.
    CHECK(!dc::loadSigFile(dir + "/dc_sig_nonexistent.dcsig").ok);
}

// ------------------------------------------------------------------
// Caps and option gates.
// ------------------------------------------------------------------
void testCapsAndOptions() {
    const dc::Addr base = 0x7000;
    std::vector<uint8_t> code = makeFuncA();
    StubView v = makeView(base, code, {mkSym("cap", base, code.size())});
    auto sig = dc::exportSignature(v, base);
    CHECK(sig.ok);
    if (!sig.ok) return;
    dc::SigCorpus corpus;
    corpus.sigs.push_back(sig.value);

    // minSigLen above the sig length -> no candidates.
    {
        dc::SigMatchOptions opt;
        opt.minSigLen = 100;
        auto m = dc::matchSignatures(v, corpus, opt);
        CHECK(m.ok);
        if (m.ok) CHECK(m.value.empty());
    }
    // Impossible score threshold -> no matches.
    {
        dc::SigMatchOptions opt;
        opt.minScore = 1.5;
        auto m = dc::matchSignatures(v, corpus, opt);
        CHECK(m.ok);
        if (m.ok) CHECK(m.value.empty());
    }
    // Verification budget exhausted -> no matches.
    {
        dc::SigMatchOptions opt;
        opt.maxVerifications = 0;
        auto m = dc::matchSignatures(v, corpus, opt);
        CHECK(m.ok);
        if (m.ok) CHECK(m.value.empty());
    }
    // Function cap 0 candidates.
    {
        dc::SigMatchOptions opt;
        opt.maxFunctions = 0;  // 0 means unlimited; use 1 func only anyway
        auto m = dc::matchSignatures(v, corpus, opt);
        CHECK(m.ok);
        if (m.ok) CHECK(m.value.size() == 1);
    }
    // Short sig filtered by default minSigLen.
    {
        dc::FuncSignature shortSig;
        shortSig.arch = dc::ArchId::RV32;
        shortSig.name = "tiny";
        // Non-adjacent tokens: only reachable because sub-3 sigs index
        // single tokens as anchors too.
        shortSig.tokens = {"add|r32,r32,r32", "jalr|r32,m(t,r32)"};
        dc::SigCorpus c2;
        c2.sigs.push_back(shortSig);
        auto m = dc::matchSignatures(v, c2);
        CHECK(m.ok);
        if (m.ok) CHECK(m.value.empty());
        // ...but reachable when the caller lowers the bar.
        dc::SigMatchOptions opt;
        opt.minSigLen = 2;
        opt.minScore = 0.5;
        opt.minCoverage = 0.1;
        auto m2 = dc::matchSignatures(v, c2, opt);
        CHECK(m2.ok);
        if (m2.ok) CHECK(!m2.value.empty());
    }
}

// Discovered (stripped) functions are candidates too.
void testDiscoveredSymbols() {
    const dc::Addr base = 0x8000;
    std::vector<uint8_t> code = makeFuncA();
    StubView v;
    v.base = base;
    v.mem = code;
    v.secs = {mkSec(".text", base, code.size(), kAlloc | kExec)};
    // No defined syms; one discovered symbol at base.
    dc::ElfSymbol d = mkSym("", base, code.size());
    v.discovered.push_back(d);
    auto sig = dc::exportSignature(v, base);
    CHECK(sig.ok);
    if (!sig.ok) return;
    CHECK(sig.value.name.rfind("sub_", 0) == 0);
    dc::SigCorpus corpus;
    corpus.sigs.push_back(sig.value);
    auto m = dc::matchSignatures(v, corpus);
    CHECK(m.ok);
    if (m.ok) CHECK(m.value.size() == 1);
}

}  // namespace

int main() {
    testNormalize();
    testExportAndMatch();
    testMutationTolerance();
    testNoMatch();
    testArchMismatch();
    testCorpusRoundTrip();
    testMalformedCorpus();
    testCapsAndOptions();
    testDiscoveredSymbols();

    if (failures == 0) {
        std::printf("sig tests: all checks passed\n");
        return 0;
    }
    std::fprintf(stderr, "sig tests: %d check(s) failed\n", failures);
    return 1;
}
