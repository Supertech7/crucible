// Bounded-emulation unpacking tests (dc::unpackEmulate, BUILD_PLAN
// Phase 6 WS4). A stub RV64 ProgramView (same hand-rolled shape as
// resig_tests.cpp) carries tiny hand-encoded decoder-stub programs:
// store known bytes to a buffer then return; an infinite-budget fuel
// check; an unmapped store; and arch/entry rejection paths. Requires
// linking dc_rv64_emu (+dc_arch) — see the CMake target note in
// src/unpack.cpp. Self-contained CHECK harness.

#include "dc/unpack.hpp"

#include <cstdint>
#include <cstdio>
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
// Minimal stub ProgramView (same shape as resig_tests.cpp).
// ------------------------------------------------------------------
struct StubView : dc::ProgramView {
    std::vector<uint8_t> mem;
    dc::Addr base = 0;
    std::vector<dc::ElfSection> secs;
    std::vector<dc::ElfSymbol> syms;
    std::vector<dc::ElfSymbol> discovered;
    dc::ArchId archId = dc::ArchId::RV64;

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

// ------------------------------------------------------------------
// RV64I encoders (little-endian emit).
// ------------------------------------------------------------------
void emit32(std::vector<uint8_t>& code, uint32_t w) {
    for (int i = 0; i < 4; ++i)
        code.push_back(static_cast<uint8_t>(w >> (8 * i)));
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
constexpr uint32_t kAddi = 0x13, kLui = 0x37, kSb = 0x23, kJalr = 0x67;

constexpr dc::Addr kText = 0x1000;
constexpr dc::Addr kBuf = 0x8000;    // .bss, NOBITS
constexpr dc::Addr kEntry = kText;

// Writes "Hi!" (bytes 48 69 21) to [kBuf, kBuf+3) then returns via
// jalr x0, 0(ra) — ra was primed with the halt sentinel by reset().
// 8 instructions.
std::vector<uint8_t> makeStoreStub() {
    std::vector<uint8_t> c;
    emit32(c, uType(0x8, 5, kLui));              // lui x5, 0x8 -> x5 = 0x8000
    emit32(c, iType(72, 0, 0, 6, kAddi));        // addi x6, x0, 'H'
    emit32(c, sType(0, 6, 5, 0, kSb));           // sb x6, 0(x5)
    emit32(c, iType(105, 0, 0, 6, kAddi));       // addi x6, x0, 'i'
    emit32(c, sType(1, 6, 5, 0, kSb));           // sb x6, 1(x5)
    emit32(c, iType(33, 0, 0, 6, kAddi));        // addi x6, x0, '!'
    emit32(c, sType(2, 6, 5, 0, kSb));           // sb x6, 2(x5)
    emit32(c, iType(0, 1, 0, 0, kJalr));         // jalr x0, 0(ra) -> halt
    return c;
}

// Stores one byte to an unmapped address (0x20000000) — the sb faults.
std::vector<uint8_t> makeUnmappedStub() {
    std::vector<uint8_t> c;
    emit32(c, uType(0x20000, 5, kLui));          // lui x5, 0x20000 -> 0x20000000
    emit32(c, iType(65, 0, 0, 6, kAddi));        // addi x6, x0, 'A'
    emit32(c, sType(0, 6, 5, 0, kSb));           // sb x6, 0(x5) -> fault
    emit32(c, iType(0, 1, 0, 0, kJalr));
    return c;
}

StubView makeView(const std::vector<uint8_t>& code) {
    StubView v;
    v.base = kText;
    v.mem = code;
    v.secs = {mkSec(".text", kText, code.size(), kAlloc | kExec),
              mkSec(".bss", kBuf, 0x100, kAlloc, kNobits)};
    return v;
}

// ------------------------------------------------------------------
// Region dump: the stub writes "Hi!" then returns; the post-run
// snapshot of [kBuf, kBuf+4) must match (NOBITS tail reads as 0).
// ------------------------------------------------------------------
void testRegionDump() {
    StubView v = makeView(makeStoreStub());
    dc::UnpackOptions opt;
    opt.entry = kEntry;
    opt.hasDumpRegion = true;
    opt.dumpAddr = kBuf;
    opt.dumpSize = 4;
    opt.captureWrites = false;   // isolate the region-dump path

    dc::UnpackResult r = dc::unpackEmulate(v, opt);
    CHECK(r.ok);
    CHECK(r.arch == dc::ArchId::RV64);
    CHECK(r.stop == dc::UnpackStop::Returned);
    CHECK(r.steps == 8);
    CHECK(r.dumpAddr == kBuf);
    CHECK(r.dumpBytes == 4);
    CHECK(!r.dumpTruncated);
    CHECK(r.dump.size() == 4);
    if (r.dump.size() == 4) {
        CHECK(r.dump[0] == 'H');
        CHECK(r.dump[1] == 'i');
        CHECK(r.dump[2] == '!');
        CHECK(r.dump[3] == 0);
    }
    CHECK(r.sectionsMapped == 2);
    CHECK(r.stackMapped);
    CHECK(r.writes.empty());
}

// ------------------------------------------------------------------
// Write capture: the three sb stores merge into one interval
// [kBuf, kBuf+3) whose final bytes are "Hi!".
// ------------------------------------------------------------------
void testWriteCapture() {
    StubView v = makeView(makeStoreStub());
    dc::UnpackOptions opt;
    opt.entry = kEntry;
    opt.captureWrites = true;
    // No dump region: pure write-capture mode.

    dc::UnpackResult r = dc::unpackEmulate(v, opt);
    CHECK(r.ok);
    CHECK(r.stop == dc::UnpackStop::Returned);
    // The stub also stores nothing else; stack is only read/written by
    // call/ret — jalr x0,0(ra) does not push — so exactly one write
    // interval is expected (the three sb's merge contiguously).
    CHECK(r.writes.size() == 1);
    if (r.writes.size() == 1) {
        CHECK(r.writes[0].addr == kBuf);
        CHECK(r.writes[0].bytes.size() == 3);
        if (r.writes[0].bytes.size() == 3) {
            CHECK(r.writes[0].bytes[0] == 'H');
            CHECK(r.writes[0].bytes[1] == 'i');
            CHECK(r.writes[0].bytes[2] == '!');
        }
    }
    CHECK(r.writeBytesCovered == 3);
    CHECK(r.writesDropped == 0);
}

// ------------------------------------------------------------------
// Fuel exhaustion: maxSteps=3 lets three instructions execute, then the
// budget stop fires cleanly (ok stays true — a bounded stop, not a
// fault).
// ------------------------------------------------------------------
void testFuelExhaustion() {
    StubView v = makeView(makeStoreStub());
    dc::UnpackOptions opt;
    opt.entry = kEntry;
    opt.maxSteps = 3;
    opt.captureWrites = false;

    dc::UnpackResult r = dc::unpackEmulate(v, opt);
    CHECK(r.ok);
    CHECK(r.stop == dc::UnpackStop::FuelExhausted);
    CHECK(r.steps >= 3);          // budget counts the attempted step too
    CHECK(r.pc != 0);
}

// ------------------------------------------------------------------
// Unmapped store: the sb to 0x20000000 faults; the run reports
// UnmappedMemory with the engine's detail text.
// ------------------------------------------------------------------
void testUnmappedWrite() {
    StubView v = makeView(makeUnmappedStub());
    dc::UnpackOptions opt;
    opt.entry = kEntry;
    opt.captureWrites = false;

    dc::UnpackResult r = dc::unpackEmulate(v, opt);
    CHECK(r.ok);
    CHECK(r.stop == dc::UnpackStop::UnmappedMemory);
    CHECK(r.steps == 3);          // lui + addi + faulting sb
    CHECK(!r.detail.empty());
}

// ------------------------------------------------------------------
// Rejection paths: unsupported arch and missing entry never run.
// ------------------------------------------------------------------
void testRejections() {
    StubView v = makeView(makeStoreStub());

    v.archId = dc::ArchId::X86;    // planned arch, no emu backend
    dc::UnpackOptions opt;
    opt.entry = kEntry;
    dc::UnpackResult r = dc::unpackEmulate(v, opt);
    CHECK(!r.ok);
    CHECK(r.stop == dc::UnpackStop::UnsupportedArch);
    CHECK(r.steps == 0);

    v.archId = dc::ArchId::RV64;
    dc::UnpackOptions noEntry;
    noEntry.entry = 0;             // view.entry() is also 0
    dc::UnpackResult r2 = dc::unpackEmulate(v, noEntry);
    CHECK(!r2.ok);
    CHECK(r2.stop == dc::UnpackStop::NoEntry);
}

}  // namespace

int main() {
    testRegionDump();
    testWriteCapture();
    testFuelExhaustion();
    testUnmappedWrite();
    testRejections();
    if (failures == 0) {
        std::printf("dc_unpack_tests: all checks passed\n");
        return 0;
    }
    std::fprintf(stderr, "dc_unpack_tests: %d check(s) failed\n", failures);
    return 1;
}
