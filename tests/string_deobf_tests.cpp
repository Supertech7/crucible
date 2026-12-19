// Unit tests for dc::deobfuscateStrings and dc::scorePrintableUtf8.
//
// Uses a minimal in-memory ProgramView so the tests run standalone with no
// external fixtures.

#include "dc/string_deobf.hpp"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace {

int failures = 0;

#define CHECK(condition)                                                  \
    do {                                                                  \
        if (!(condition)) {                                               \
            std::fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__,   \
                         __LINE__, #condition);                           \
            ++failures;                                                   \
        }                                                                 \
    } while (false)

using namespace dc;

// Minimal read-only in-memory ProgramView for testing.
class MemProgramView final : public ProgramView {
public:
    struct Region {
        Addr base = 0;
        std::vector<uint8_t> data;
    };

    void addRegion(Addr base, std::vector<uint8_t> data) {
        regions_.push_back(Region{base, std::move(data)});
    }

    std::optional<std::span<const uint8_t>> view(
        Addr addr, size_t length) const override {
        if (length == 0) return std::span<const uint8_t>{};
        for (const Region& r : regions_) {
            const Addr end = r.base + static_cast<Addr>(r.data.size());
            if (addr >= r.base && addr <= end &&
                length <= static_cast<size_t>(end - addr)) {
                const size_t off = static_cast<size_t>(addr - r.base);
                return std::span<const uint8_t>(r.data.data() + off, length);
            }
        }
        return std::nullopt;
    }

    std::optional<uint32_t> readU32(Addr addr) const override {
        auto sp = view(addr, 4);
        if (!sp || sp->size() < 4) return std::nullopt;
        const uint8_t* p = sp->data();
        return static_cast<uint32_t>(p[0]) |
               (static_cast<uint32_t>(p[1]) << 8u) |
               (static_cast<uint32_t>(p[2]) << 16u) |
               (static_cast<uint32_t>(p[3]) << 24u);
    }

    std::optional<uint16_t> readU16(Addr addr) const override {
        auto sp = view(addr, 2);
        if (!sp || sp->size() < 2) return std::nullopt;
        const uint8_t* p = sp->data();
        return static_cast<uint16_t>(
            static_cast<uint16_t>(p[0]) |
            static_cast<uint16_t>(static_cast<uint16_t>(p[1]) << 8u));
    }

    bool isExecutableAddress(Addr) const override { return false; }

    Addr sectionEnd(Addr addr) const override {
        for (const Region& r : regions_) {
            const Addr end = r.base + static_cast<Addr>(r.data.size());
            if (addr >= r.base && addr < end) return end;
        }
        return 0;
    }

    bool isReadOnlyData(Addr addr, size_t length) const override {
        return view(addr, length).has_value();
    }

    Addr entry() const override { return 0x1000; }
    ArchId arch() const override { return ArchId::RV32; }
    uint64_t fingerprint() const override { return 0; }
    const std::vector<ElfSymbol>& symbols() const override { return syms_; }
    std::vector<const ElfSymbol*> functions() const override { return {}; }
    const ElfSymbol* functionAt(Addr) const override { return nullptr; }
    const std::vector<ElfSymbol>& objects() const override { return syms_; }
    const ElfSymbol* objectAt(Addr) const override { return nullptr; }
    const std::vector<ElfString>& strings() const override { return strs_; }
    const ElfString* stringAt(Addr) const override { return nullptr; }
    const std::vector<ElfExternal>& externals() const override { return exts_; }
    const ElfExternal* externAt(Addr, int32_t*) const override { return nullptr; }
    const ElfExternal* pltExternAt(Addr) const override { return nullptr; }
    const std::vector<ElfSymbol>& discoveredSymbols() const override { return syms_; }
    const std::vector<ElfSection>& sections() const override { return secs_; }

private:
    std::vector<Region> regions_;
    std::vector<ElfSymbol> syms_;
    std::vector<ElfString> strs_;
    std::vector<ElfExternal> exts_;
    std::vector<ElfSection> secs_;
};

std::vector<uint8_t> xorSingleEnc(const std::string& plain, uint8_t key) {
    std::vector<uint8_t> out;
    out.reserve(plain.size() + 1);
    for (char c : plain) {
        out.push_back(static_cast<uint8_t>(static_cast<uint8_t>(c) ^ key));
    }
    out.push_back(key);  // encoded NUL terminator
    return out;
}

std::vector<uint8_t> xorRollingEnc(const std::string& plain,
                                   const std::vector<uint8_t>& key) {
    std::vector<uint8_t> out;
    out.reserve(plain.size() + 1);
    for (size_t i = 0; i < plain.size(); ++i) {
        out.push_back(static_cast<uint8_t>(
            static_cast<uint8_t>(plain[i]) ^ key[i % key.size()]));
    }
    out.push_back(key[plain.size() % key.size()]);  // encoded NUL
    return out;
}

std::vector<uint8_t> addEnc(const std::string& plain, uint8_t delta) {
    // Encodes by subtracting `delta` so AddKey(+delta) restores plaintext.
    std::vector<uint8_t> out;
    out.reserve(plain.size() + 1);
    for (char c : plain) {
        out.push_back(static_cast<uint8_t>((static_cast<uint8_t>(c) - delta) & 0xFFu));
    }
    out.push_back(static_cast<uint8_t>((0u - delta) & 0xFFu));
    return out;
}

std::vector<uint8_t> subEnc(const std::string& plain, uint8_t delta) {
    // Encodes by adding `delta` so SubKey(-delta) restores plaintext.
    std::vector<uint8_t> out;
    out.reserve(plain.size() + 1);
    for (char c : plain) {
        out.push_back(static_cast<uint8_t>((static_cast<uint8_t>(c) + delta) & 0xFFu));
    }
    out.push_back(delta);
    return out;
}

void testSingleByteXor() {
    MemProgramView pv;
    const std::string secret = "Hello, world!";
    pv.addRegion(0x4000, xorSingleEnc(secret, 0x5Au));

    DecryptorCallSite site;
    site.callSite = 0x1020;
    site.bufAddr = 0x4000;
    site.key = 0x5Au;
    site.method = StringDeobfMethod::XorSingle;

    const auto out = deobfuscateStrings(pv, {site});
    CHECK(out.size() == 1);
    if (out.size() == 1) {
        CHECK(out[0].callSite == 0x1020);
        CHECK(out[0].targetAddr == 0x4000);
        CHECK(out[0].text == secret);
        CHECK(out[0].method == "xor-single");
        CHECK(out[0].steps == secret.size() + 1);
        CHECK(out[0].confidence >= 0.90f);
    }

    // Auto mode should also recover single-byte XOR cleanly.
    site.method = StringDeobfMethod::Auto;
    const auto autoOut = deobfuscateStrings(pv, {site});
    CHECK(autoOut.size() == 1);
    if (autoOut.size() == 1) {
        CHECK(autoOut[0].text == secret);
    }
}

void testRollingKeyXor() {
    MemProgramView pv;
    const std::string secret = "secret_api_token_42";
    const std::vector<uint8_t> key = {0x13u, 0x37u, 0x55u, 0xA2u};
    pv.addRegion(0x5000, xorRollingEnc(secret, key));

    DecryptorCallSite site;
    site.callSite = 0x2004;
    site.bufAddr = 0x5000;
    site.keyBytes = key;
    site.method = StringDeobfMethod::XorRolling;

    const auto out = deobfuscateStrings(pv, {site});
    CHECK(out.size() == 1);
    if (out.size() == 1) {
        CHECK(out[0].text == secret);
        CHECK(out[0].method == "xor-rolling");
        CHECK(out[0].confidence >= 0.90f);
    }

    // Also test packed little-endian scalar key in Auto mode.
    DecryptorCallSite packedSite;
    packedSite.callSite = 0x2010;
    packedSite.bufAddr = 0x5000;
    packedSite.key = 0xA2553713ull;
    packedSite.method = StringDeobfMethod::Auto;

    const auto packedOut = deobfuscateStrings(pv, {packedSite});
    CHECK(packedOut.size() == 1);
    if (packedOut.size() == 1) {
        CHECK(packedOut[0].text == secret);
        CHECK(packedOut[0].method == "xor-rolling");
    }
}

void testAddSubDecryption() {
    MemProgramView pv;
    const std::string s1 = "AddKeyDecoded";
    const std::string s2 = "SubKeyDecoded";
    pv.addRegion(0x6000, addEnc(s1, 7u));
    pv.addRegion(0x6100, subEnc(s2, 11u));

    DecryptorCallSite addSite;
    addSite.callSite = 0x3000;
    addSite.bufAddr = 0x6000;
    addSite.key = 7u;
    addSite.method = StringDeobfMethod::AddKey;

    DecryptorCallSite subSite;
    subSite.callSite = 0x3010;
    subSite.bufAddr = 0x6100;
    subSite.key = 11u;
    subSite.method = StringDeobfMethod::SubKey;

    const auto out = deobfuscateStrings(pv, {addSite, subSite});
    CHECK(out.size() == 2);
    if (out.size() == 2) {
        CHECK(out[0].text == s1);
        CHECK(out[0].method == "add");
        CHECK(out[1].text == s2);
        CHECK(out[1].method == "sub");
    }
}

void testNonPrintableAndUtf8Scoring() {
    CHECK(scorePrintableUtf8("Hello, world!", 3) >= 0.90f);
    CHECK(scorePrintableUtf8("caf\xC3\xA9", 3) >= 0.85f);  // valid UTF-8 "café"
    CHECK(scorePrintableUtf8("ab", 3) == 0.0f);            // too short
    CHECK(scorePrintableUtf8(std::string("abc\x01" "def", 7), 1) == 0.0f);
    CHECK(scorePrintableUtf8(std::string("abc\x7F" "def", 7), 1) == 0.0f);
    CHECK(scorePrintableUtf8(std::string("bad\xFF" "utf8", 8), 1) == 0.0f);
    CHECK(scorePrintableUtf8(std::string("\xC0\xAF", 2), 1) == 0.0f);  // overlong
    CHECK(scorePrintableUtf8("~!@#", 1) < 0.70f);  // low-confidence symbols

    MemProgramView pv;
    pv.addRegion(0x7000, {0x01u, 0x02u, 0x03u, 0x04u, 0x05u});
    DecryptorCallSite site;
    site.callSite = 0x3100;
    site.bufAddr = 0x7000;
    site.length = 5;
    site.key = 0xAAu;
    site.method = StringDeobfMethod::XorSingle;

    const auto out = deobfuscateStrings(pv, {site});
    CHECK(out.empty());
}

void testBoundsEnforcement() {
    MemProgramView pv;
    const std::string longStr = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    pv.addRegion(0x8000, xorSingleEnc(longStr, 0x33u));

    DecryptorCallSite site;
    site.callSite = 0x4000;
    site.bufAddr = 0x8000;
    site.key = 0x33u;
    site.method = StringDeobfMethod::XorSingle;

    // maxStringLen clamps decoded output.
    StringDeobfOptions lenOpt;
    lenOpt.maxStringLen = 8;
    const auto lenOut = deobfuscateStrings(pv, {site}, lenOpt);
    CHECK(lenOut.size() == 1);
    if (lenOut.size() == 1) {
        CHECK(lenOut[0].text == "ABCDEFGH");
        CHECK(lenOut[0].steps <= 8);
    }

    // maxSteps = 0 produces no results.
    StringDeobfOptions zeroOpt;
    zeroOpt.maxSteps = 0;
    CHECK(deobfuscateStrings(pv, {site}, zeroOpt).empty());

    // Tight step budget stops early across multiple sites.
    StringDeobfOptions stepOpt;
    stepOpt.maxSteps = 5;
    stepOpt.minStringLen = 3;
    const auto stepOut = deobfuscateStrings(pv, {site, site}, stepOpt);
    CHECK(stepOut.size() == 1);
    if (stepOut.size() == 1) {
        CHECK(stepOut[0].text == "ABCDE");
        CHECK(stepOut[0].steps == 5);
    }

    // maxStrings caps total returned entries.
    StringDeobfOptions countOpt;
    countOpt.maxStrings = 2;
    const auto countOut = deobfuscateStrings(pv, {site, site, site, site}, countOpt);
    CHECK(countOut.size() == 2);
}

void testEmulateHookAndSafety() {
    MemProgramView pv;
    pv.addRegion(0x9000, {0x00u, 0x00u, 0x00u, 0x00u});

    DecryptorCallSite site;
    site.callSite = 0x5000;
    site.funcAddr = 0x1200;
    site.bufAddr = 0x9000;
    site.method = StringDeobfMethod::Emulate;

    StringDeobfOptions opt;
    opt.maxSteps = 100;
    opt.maxStringLen = 10;
    opt.emulateHook = [](const ProgramView&,
                         const DecryptorCallSite&,
                         uint64_t maxSteps,
                         size_t,
                         std::string& outBytes,
                         uint64_t& outSteps) -> bool {
        CHECK(maxSteps == 100);
        outBytes = std::string("emu_recovered_string\0junk", 25);
        outSteps = 42;
        return true;
    };

    const auto out = deobfuscateStrings(pv, {site}, opt);
    CHECK(out.size() == 1);
    if (out.size() == 1) {
        CHECK(out[0].text == "emu_recove");  // clamped by maxStringLen = 10
        CHECK(out[0].method == "emulate");
        CHECK(out[0].steps == 42);
    }

    // Unmapped / zero-address site must fail safely without crashing.
    DecryptorCallSite badSite;
    badSite.callSite = 0x5100;
    badSite.bufAddr = 0xDEADBEEFull;
    badSite.key = 0x42u;
    CHECK(deobfuscateStrings(pv, {badSite}).empty());
}

}  // namespace

int main() {
    testSingleByteXor();
    testRollingKeyXor();
    testAddSubDecryption();
    testNonPrintableAndUtf8Scoring();
    testBoundsEnforcement();
    testEmulateHookAndSafety();

    if (failures != 0) {
        std::fprintf(stderr, "string_deobf_tests: %d failure(s)\n", failures);
        return 1;
    }
    std::printf("string_deobf_tests: ok\n");
    return 0;
}
