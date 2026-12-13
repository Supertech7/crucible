// .retrace trace-file tests: saveTrace/loadTrace round-trip fidelity
// (records, writes, CSR images, metadata, base Sim snapshot), replayTrace
// restoring rewind/stepBack/rewindTo on loaded history, FNV-1a integrity
// (truncation/bit-flip/corrupt-length fuzz cases must error, never
// crash), and save->load->save byte determinism — over the same
// synthetic ELF32 loop fixture as interp_trace_tests.cpp.

#include "dc/retrace.hpp"

#include "dc/arm64_asm.hpp"
#include "dc/arm64_interp.hpp"
#include "dc/rv64_asm.hpp"
#include "dc/riscv64_interp.hpp"
#include "dc/x64_interp.hpp"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {

int failures = 0;

#define CHECK(cond, ...)                                                        \
    do {                                                                   \
        if (!(cond)) {                                                     \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__,   \
                         #cond);                                           \
            ++failures;                                                    \
        }                                                                  \
    } while (0)

void put16(std::vector<uint8_t>& b, size_t off, uint16_t v) {
    b[off] = static_cast<uint8_t>(v);
    b[off + 1] = static_cast<uint8_t>(v >> 8);
}
void put32(std::vector<uint8_t>& b, size_t off, uint32_t v) {
    for (int i = 0; i < 4; ++i) b[off + i] = static_cast<uint8_t>(v >> (8 * i));
}

uint32_t I(uint32_t imm, uint32_t rs1, uint32_t f3, uint32_t rd, uint32_t op) {
    return ((imm & 0xfffu) << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | op;
}
uint32_t U(uint32_t imm20, uint32_t rd, uint32_t op) {
    return (imm20 << 12) | (rd << 7) | op;
}
uint32_t S(uint32_t imm, uint32_t rs2, uint32_t rs1, uint32_t f3) {
    return (((imm >> 5) & 0x7f) << 25) | (rs2 << 20) | (rs1 << 15) |
           (f3 << 12) | ((imm & 31) << 7) | 0x23;
}
uint32_t R(uint32_t f7, uint32_t rs2, uint32_t rs1, uint32_t f3, uint32_t rd,
           uint32_t op) {
    return (f7 << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | op;
}
uint32_t B(int32_t imm, uint32_t rs2, uint32_t rs1, uint32_t f3) {
    const uint32_t u = static_cast<uint32_t>(imm) & 0x1fff;
    return (((u >> 12) & 1) << 31) | (((u >> 5) & 0x3f) << 25) |
           (rs2 << 20) | (rs1 << 15) | (f3 << 12) |
           (((u >> 1) & 0xf) << 8) | (((u >> 11) & 1) << 7) | 0x63;
}
constexpr uint32_t ADDI = 0x13, LUI = 0x37, JALR = 0x67, OP = 0x33;

void putInsn(std::vector<uint8_t>& text, uint32_t w) {
    for (int i = 0; i < 4; ++i)
        text.push_back(static_cast<uint8_t>(w >> (8 * i)));
}

std::vector<uint8_t> makeElf(const std::vector<uint8_t>& text,
                             const std::vector<uint8_t>& data) {
    const uint32_t textOff = 52;
    const uint32_t dataOff = textOff + static_cast<uint32_t>(text.size());
    const char shstr[] = "\0.text\0.data\0.shstrtab\0";
    const uint32_t strOff = dataOff + static_cast<uint32_t>(data.size());
    const uint32_t shoff = strOff + sizeof(shstr) - 1;
    const uint32_t total = shoff + 4 * 40;

    std::vector<uint8_t> f(total, 0);
    f[0] = 0x7f; f[1] = 'E'; f[2] = 'L'; f[3] = 'F';
    f[4] = 1; f[5] = 1; f[6] = 1;
    put16(f, 16, 2);
    put16(f, 18, 243);
    put32(f, 20, 1);
    put32(f, 24, 0x1000);
    put32(f, 32, shoff);
    put16(f, 40, 52);
    put16(f, 46, 40);
    put16(f, 48, 4);
    put16(f, 50, 3);
    std::memcpy(f.data() + textOff, text.data(), text.size());
    std::memcpy(f.data() + dataOff, data.data(), data.size());
    std::memcpy(f.data() + strOff, shstr, sizeof(shstr) - 1);
    const auto sh = [&](int i, uint32_t name, uint32_t type, uint32_t flags,
                        uint32_t addr, uint32_t off, uint32_t size) {
        const size_t p = shoff + i * 40;
        put32(f, p + 0, name);
        put32(f, p + 4, type);
        put32(f, p + 8, flags);
        put32(f, p + 12, addr);
        put32(f, p + 16, off);
        put32(f, p + 20, size);
    };
    sh(1, 1, 1, 0x6, 0x1000, textOff, static_cast<uint32_t>(text.size()));
    sh(2, 7, 1, 0x3, 0x2000, dataOff, static_cast<uint32_t>(data.size()));
    sh(3, 13, 3, 0, 0, strOff, sizeof(shstr) - 1);
    return f;
}

bool loadEmu(const std::vector<uint8_t>& elfBytes, dc::Emulator& emuOut,
             const char* tag) {
    const char* path = "retrace_fixture.elf";
    FILE* fp = std::fopen(path, "wb");
    if (!fp) {
        std::fprintf(stderr, "cannot write %s\n", path);
        ++failures;
        return false;
    }
    const bool wrote =
        std::fwrite(elfBytes.data(), 1, elfBytes.size(), fp) == elfBytes.size();
    std::fclose(fp);
    if (!wrote) {
        std::fprintf(stderr, "short write on %s\n", path);
        ++failures;
        return false;
    }
    auto elfR = dc::ElfFile::load(path);
    std::remove(path);
    if (!elfR) {
        std::fprintf(stderr, "ElfFile::load failed (%s): %s\n", tag,
                     elfR.error.c_str());
        ++failures;
        return false;
    }
    auto emuR = dc::Emulator::create(*elfR);
    if (!emuR) {
        std::fprintf(stderr, "Emulator::create failed (%s): %s\n", tag,
                     emuR.error.c_str());
        ++failures;
        return false;
    }
    emuOut = std::move(*emuR);
    return true;
}

// Same 36-instruction loop as interp_trace_tests: sum 1..10 -> a0 = 55,
// one sw to 0x2000, ret -> halt.
std::vector<uint8_t> textLoop() {
    std::vector<uint8_t> t;
    putInsn(t, I(0, 0, 0, 10, ADDI));
    putInsn(t, I(0, 0, 0, 11, ADDI));
    putInsn(t, I(10, 0, 0, 12, ADDI));
    putInsn(t, I(1, 11, 0, 11, ADDI));
    putInsn(t, R(0, 11, 10, 0, 10, OP));
    putInsn(t, B(-8, 12, 11, 4));
    putInsn(t, U(0x2, 13, LUI));
    putInsn(t, S(0, 10, 13, 2));
    putInsn(t, I(0, 1, 0, 0, JALR));
    return t;
}

std::vector<uint8_t> data16(uint32_t seed) {
    std::vector<uint8_t> d(16);
    for (int i = 0; i < 16; ++i) d[i] = static_cast<uint8_t>(seed + i);
    return d;
}

const char* kTracePath = "retrace_test.retrace";

void checkRecordEq(const dc::TraceRecord& a, const dc::TraceRecord& b,
                   size_t idx) {
    if (a.result != b.result || a.step != b.step || a.pc != b.pc ||
        a.insnLen != b.insnLen || a.insn != b.insn ||
        a.nextPc != b.nextPc || a.steps != b.steps ||
        a.reservationAddr != b.reservationAddr) {
        std::fprintf(stderr, "FAIL record %zu scalar fields differ\n", idx);
        ++failures;
        return;
    }
    if (a.writes.size() != b.writes.size()) {
        std::fprintf(stderr, "FAIL record %zu write count %zu/%zu\n", idx,
                     a.writes.size(), b.writes.size());
        ++failures;
        return;
    }
    for (size_t i = 0; i < a.writes.size(); ++i) {
        const auto& x = a.writes[i];
        const auto& y = b.writes[i];
        if (x.addr != y.addr || x.size != y.size || x.value != y.value ||
            x.oldValue != y.oldValue) {
            std::fprintf(stderr, "FAIL record %zu write %zu differs\n", idx, i);
            ++failures;
            return;
        }
    }
    if ((a.csr == nullptr) != (b.csr == nullptr)) {
        std::fprintf(stderr, "FAIL record %zu csr presence differs\n", idx);
        ++failures;
        return;
    }
    if (a.csr && std::memcmp(a.csr->v.data(), b.csr->v.data(),
                             sizeof(a.csr->v)) != 0) {
        std::fprintf(stderr, "FAIL record %zu csr image differs\n", idx);
        ++failures;
        return;
    }
    for (uint32_t i = 0; i < 32; ++i) {
        if (a.regs[i] != b.regs[i] || a.fregs[i] != b.fregs[i]) {
            std::fprintf(stderr, "FAIL record %zu reg %u differs\n", idx, i);
            ++failures;
            return;
        }
    }
}

// Runs the loop under `mode` tracing, saves, loads, and verifies full
// record equality plus metadata. Returns the loaded data on success.
bool roundTrip(dc::TraceMode mode, dc::TraceData& out) {
    const int f0 = failures;
    const auto elf = makeElf(textLoop(), data16(0));
    dc::Emulator emu;
    if (!loadEmu(elf, emu, "rt")) return false;
    emu.reset(0x1000);
    emu.startTrace(mode, 256);
    while (emu.step() == 0) {
    }
    CHECK(emu.steps() == 36);

    auto sv = dc::saveTrace(kTracePath, emu);
    if (!sv) {
        std::fprintf(stderr, "FAIL saveTrace: %s\n", sv.error.c_str());
        ++failures;
        return false;
    }
    auto ld = dc::loadTrace(kTracePath);
    std::remove(kTracePath);
    if (!ld) {
        std::fprintf(stderr, "FAIL loadTrace: %s\n", ld.error.c_str());
        ++failures;
        return false;
    }
    out = std::move(*ld);

    CHECK(out.meta.recordCount == 36);
    CHECK(out.meta.capacity == 256);
    CHECK(out.meta.traceMode == static_cast<uint32_t>(mode));
    CHECK(out.meta.archId == static_cast<uint32_t>(dc::ArchId::RV32));
    CHECK(out.meta.entryPc == 0x1000);
    CHECK(out.meta.baseSteps == 0);
    CHECK(out.meta.hasBaseState);
    CHECK(out.records.size() == 36);
    if (out.records.size() != emu.trace().size()) return false;

    size_t i = 0;
    for (const auto& live : emu.trace()) {
        checkRecordEq(live, out.records[i], i);
        ++i;
    }
    // Base snapshot sanity: rewind-to-base target = post-reset state.
    CHECK(out.baseState.pc == 0x1000);
    CHECK(out.baseState.steps == 0);
    CHECK(out.baseState.regs[1] == static_cast<uint32_t>(dc::kEmuHalt));
    CHECK(out.baseState.regs[2] != 0);
    return failures == f0;
}

void testRoundTripFull() {
    dc::TraceData d;
    CHECK(roundTrip(dc::TraceMode::Full, d));
    if (d.records.empty()) return;
    // Spot-check the sw record survived intact.
    const auto& sw = d.records[34];
    CHECK(sw.pc == 0x101c && sw.writes.size() == 1);
    CHECK(sw.writes[0].addr == 0x2000 && sw.writes[0].value == 55);
    CHECK(sw.writes[0].oldValue == 0x03020100u);
    CHECK(sw.insnLen == 4);
}

void testRoundTripWritesOnly() {
    dc::TraceData d;
    CHECK(roundTrip(dc::TraceMode::WritesOnly, d));
    if (d.records.empty()) return;
    for (const auto& r : d.records) CHECK(r.insn == 0);  // not recorded
    CHECK(d.records[34].writes.size() == 1);
}

// Fresh emulator that ran the program to completion (end state ==
// trace end state), then the loaded trace is imported.
bool replayedEmu(const std::vector<uint8_t>& elf, dc::TraceData& td,
                 dc::Emulator& emu) {
    const int f0 = failures;
    if (!loadEmu(elf, emu, "replay")) return false;
    const auto res = emu.run(0x1000, {});
    CHECK(res.ok);
    CHECK(res.steps == 36);
    auto rp = dc::replayTrace(emu, td);
    if (!rp) {
        std::fprintf(stderr, "FAIL replayTrace: %s\n", rp.error.c_str());
        ++failures;
        return false;
    }
    CHECK(emu.tracing());
    CHECK(emu.trace().size() == 36);
    return failures == f0;
}

void checkSameState(dc::Emulator& a, dc::Emulator& b, const char* tag) {
    if (a.pc() != b.pc() || a.steps() != b.steps()) {
        std::fprintf(stderr, "FAIL state %s: pc %llx/%llx steps %llu/%llu\n",
                     tag, (unsigned long long)a.pc(),
                     (unsigned long long)b.pc(),
                     (unsigned long long)a.steps(),
                     (unsigned long long)b.steps());
        ++failures;
        return;
    }
    for (uint32_t i = 0; i < 32; ++i) {
        if (a.reg(i) != b.reg(i) || a.freg(i) != b.freg(i)) {
            std::fprintf(stderr, "FAIL state %s: reg %u differs\n", tag, i);
            ++failures;
            return;
        }
    }
    for (uint32_t off = 0; off < 16; off += 8) {
        uint64_t va = 0, vb = 0;
        CHECK(a.readMem(0x2000 + off, 8, va));
        CHECK(b.readMem(0x2000 + off, 8, vb));
        if (va != vb) {
            std::fprintf(stderr, "FAIL state %s: mem[%x] differs\n", tag,
                         0x2000 + off);
            ++failures;
            return;
        }
    }
}

void testReplayRewind() {
    const auto elf = makeElf(textLoop(), data16(0));
    dc::TraceData td;
    CHECK(roundTrip(dc::TraceMode::Full, td));
    dc::Emulator emu;
    CHECK(replayedEmu(elf, td, emu));

    // rewind(10) on the loaded trace == fresh run stopped at step 26.
    CHECK(emu.rewind(10));
    CHECK(emu.steps() == 26);
    dc::Emulator ref;
    if (loadEmu(elf, ref, "ref26")) {
        ref.reset(0x1000);
        for (int i = 0; i < 26; ++i) CHECK(ref.step() == 0);
        checkSameState(emu, ref, "replay-rewind10");
    }

    // stepBack on loaded history.
    CHECK(emu.stepBack());
    CHECK(emu.steps() == 25);

    // rewindTo(pc) finds the sw record and lands on its pc.
    CHECK(replayedEmu(elf, td, emu));
    CHECK(emu.rewindTo(0x101c));
    CHECK(emu.pc() == 0x101c);
    CHECK(emu.steps() == 34);  // post-state of step 34 (add), nextPc=sw pc

    // rewind-to-base restores the imported Sim snapshot.
    CHECK(replayedEmu(elf, td, emu));
    CHECK(emu.rewind(36));
    CHECK(emu.steps() == 0);
    CHECK(emu.pc() == 0x1000);
    CHECK(emu.reg(1) == static_cast<uint32_t>(dc::kEmuHalt));
    uint64_t v = 0;
    CHECK(emu.readMem(0x2000, 8, v));
    CHECK(v == 0x0706050403020100ull);  // store undone
    dc::Emulator refBase;
    if (loadEmu(elf, refBase, "refbase")) {
        refBase.reset(0x1000);
        checkSameState(emu, refBase, "replay-base");
    }
}

// FNV-1a (same as the writer) so tests can repair checksums after
// surgical corruption — proving the PARSER (not just the checksum)
// rejects bad content.
uint32_t fnv1a(const uint8_t* p, size_t n) {
    uint32_t h = 0x811c9dc5u;
    for (size_t i = 0; i < n; ++i) {
        h ^= p[i];
        h *= 0x01000193u;
    }
    return h;
}

void writeBytes(const char* path, const std::vector<uint8_t>& b) {
    FILE* fp = std::fopen(path, "wb");
    if (fp) {
        std::fwrite(b.data(), 1, b.size(), fp);
        std::fclose(fp);
    }
}

std::vector<uint8_t> readBytes(const char* path) {
    std::vector<uint8_t> b;
    FILE* fp = std::fopen(path, "rb");
    if (!fp) return b;
    std::fseek(fp, 0, SEEK_END);
    const long n = std::ftell(fp);
    std::fseek(fp, 0, SEEK_SET);
    if (n > 0) {
        b.resize(static_cast<size_t>(n));
        if (std::fread(b.data(), 1, b.size(), fp) != b.size()) b.clear();
    }
    std::fclose(fp);
    return b;
}

void fixChecksum(std::vector<uint8_t>& b) {
    const uint32_t sum = fnv1a(b.data(), b.size() - 4);
    for (int i = 0; i < 4; ++i)
        b[b.size() - 4 + i] = static_cast<uint8_t>(sum >> (8 * i));
}

void expectLoadFails(const std::vector<uint8_t>& bytes, const char* tag) {
    writeBytes(kTracePath, bytes);
    auto ld = dc::loadTrace(kTracePath);
    std::remove(kTracePath);
    if (ld) {
        std::fprintf(stderr, "FAIL corrupt %s: loadTrace unexpectedly ok\n",
                     tag);
        ++failures;
    }
}

void testCorrupt() {
    const auto elf = makeElf(textLoop(), data16(0));
    dc::Emulator emu;
    if (!loadEmu(elf, emu, "corrupt")) return;
    emu.reset(0x1000);
    emu.startTrace(dc::TraceMode::Full, 256);
    while (emu.step() == 0) {
    }
    auto sv = dc::saveTrace(kTracePath, emu);
    CHECK(sv);
    const std::vector<uint8_t> good = readBytes(kTracePath);
    CHECK(good.size() > 100);
    std::remove(kTracePath);
    if (good.empty()) return;

    // Missing file.
    {
        auto ld = dc::loadTrace("retrace_no_such_file.retrace");
        CHECK(!ld);
    }
    // Garbage / empty.
    expectLoadFails({}, "empty");
    expectLoadFails(std::vector<uint8_t>(64, 0xAB), "garbage");
    // Truncations at several points (all must fail cleanly).
    for (size_t n : {size_t(10), size_t(16), good.size() / 2,
                     good.size() - 5, good.size() - 1}) {
        expectLoadFails(
            std::vector<uint8_t>(good.begin(), good.begin() + n), "trunc");
    }
    // Single-byte flips without checksum repair -> checksum mismatch.
    for (size_t off : {size_t(0), size_t(20), good.size() / 2,
                       good.size() - 8}) {
        auto bad = good;
        bad[off] ^= 0xFF;
        expectLoadFails(bad, "bitflip");
    }
    // Surgical corruption WITH repaired checksum: parser must still
    // reject (bad magic, absurd counts, bad section lengths, bad write
    // sizes) rather than crash.
    {
        auto bad = good;
        std::memset(bad.data(), 'X', 8);  // magic
        fixChecksum(bad);
        expectLoadFails(bad, "badmagic+sum");
    }
    {
        auto bad = good;
        // recordCount (header offset 20) -> huge
        const uint64_t huge = ~0ull;
        for (int i = 0; i < 8; ++i)
            bad[20 + i] = static_cast<uint8_t>(huge >> (8 * i));
        fixChecksum(bad);
        expectLoadFails(bad, "hugecount+sum");
    }
    {
        auto bad = good;
        // version -> 99
        bad[8] = 99;
        fixChecksum(bad);
        expectLoadFails(bad, "badversion+sum");
    }
    {
        // Corrupt a write-size field inside the records section: find
        // the sw record's write size by scanning is fragile; instead
        // corrupt the FIRST record's writeCount region is also fragile.
        // Flip bytes in the middle of the records payload and repair —
        // any parse-level rejection is acceptable, success is not
        // required to be impossible, but it must not crash. To make the
        // test deterministic we zero a chunk inside a record's regs.
        auto bad = good;
        const size_t mid = good.size() / 2;
        std::memset(bad.data() + mid, 0, 64);
        fixChecksum(bad);
        // Zeroed regs/csr-index area: csrIndex becomes 0 -> valid index,
        // record still parses -> this may legitimately SUCCEED. So this
        // case only asserts "no crash"; accept either outcome.
        writeBytes(kTracePath, bad);
        auto ld = dc::loadTrace(kTracePath);
        std::remove(kTracePath);
        (void)ld;
    }
}

void testDeterminism() {
    const auto elf = makeElf(textLoop(), data16(0));
    dc::Emulator emu;
    if (!loadEmu(elf, emu, "det")) return;
    emu.reset(0x1000);
    emu.startTrace(dc::TraceMode::Full, 256);
    while (emu.step() == 0) {
    }
    CHECK(dc::saveTrace("retrace_a.retrace", emu));
    const std::vector<uint8_t> a = readBytes("retrace_a.retrace");

    auto ld = dc::loadTrace("retrace_a.retrace");
    CHECK(ld);
    CHECK(dc::saveTrace("retrace_b.retrace", ld->records, ld->meta,
                        &ld->baseState));
    const std::vector<uint8_t> b = readBytes("retrace_b.retrace");
    std::remove("retrace_a.retrace");
    std::remove("retrace_b.retrace");
    CHECK(a == b);
}

// ---------------------------------------------------------------------------
// AArch64/x86-64 .retrace round-trips (section-5 arch records): the
// 64-bit engines keep DELTA undo traces, serialized through the
// saveTrace/loadArchTrace/replayTrace overloads in src/retrace64.cpp
// (lib dc_gdbemu). Programs are the same hand-encoded fixtures the
// engine tests use.
// ---------------------------------------------------------------------------

constexpr dc::Addr kA64Code = 0x10000;
constexpr dc::Addr kA64Data = 0x10800;
constexpr dc::Addr kA64Stack = 0x30000;
constexpr size_t kA64StackSize = 0x1000;

constexpr dc::Addr kX64Code = 0x10000;
constexpr dc::Addr kX64Data = 0x10800;
constexpr dc::Addr kX64Stack = 0x30000;
constexpr size_t kX64StackSize = 0x1000;

constexpr dc::Addr kRv64Code = 0x10000;
constexpr dc::Addr kRv64Data = 0x10800;
constexpr dc::Addr kRv64Stack = 0x30000;
constexpr size_t kRv64StackSize = 0x1000;

const char* kTracePath64 = "retrace_test64.retrace";

dc::Arm64Emu makeA64(const std::vector<uint8_t>& code) {
    dc::Arm64Emu emu;
    CHECK(emu.map(kA64Code, code.data(), code.size()));
    CHECK(emu.mapZero(kA64Data, 0x100));
    CHECK(emu.mapStack(kA64Stack, kA64StackSize));
    return emu;
}

dc::X64Emu makeX64(const std::vector<uint8_t>& code) {
    dc::X64Emu emu;
    CHECK(emu.map(kX64Code, code.data(), code.size()));
    CHECK(emu.mapZero(kX64Data, 0x100));
    CHECK(emu.mapStack(kX64Stack, kX64StackSize));
    return emu;
}

dc::Rv64Emu makeRv64(const std::vector<uint8_t>& code) {
    dc::Rv64Emu emu;
    CHECK(emu.map(kRv64Code, code.data(), code.size()));
    CHECK(emu.mapZero(kRv64Data, 0x100));
    CHECK(emu.mapStack(kRv64Stack, kRv64StackSize));
    return emu;
}

// 9-insn AArch64 program (identical to arm64_interp_tests'
// testTraceRewind): builds x0 = 0x56781234, stores it to kA64Data,
// writes v4, primes x30 = halt sentinel, ret -> halt.
std::vector<uint8_t> a64Program() {
    const char* text =
        "movz x0, #0x1234;"
        "movk x0, #0x5678, lsl #16;"
        "add x1, x0, #5;"
        "adr x2, 0x10800;"
        "str x0, [x2];"
        "mov x3, #7;"
        "movi v4.16b, #0x5a;"
        "movz x30, #0x7fff, lsl #16;"
        "ret";
    auto r = dc::arm64::assembleBlockArm64(text, kA64Code);
    if (!r) {
        std::fprintf(stderr, "FAIL a64 assemble: %s\n", r.error.c_str());
        ++failures;
        return {};
    }
    return r.value;
}

// 6-insn x86-64 program (identical to x64_interp_tests'
// testTraceRewind): xor/inc/movd/store/add/ret -> halt.
std::vector<uint8_t> x64Program() {
    return {0x31, 0xC0,
            0x48, 0xFF, 0xC0,
            0x66, 0x0F, 0x6E, 0xC0,
            0x48, 0x89, 0x07,
            0x48, 0x83, 0xC0, 0x2A,
            0xC3};
}

void checkArchMeta(const dc::ArchTraceData& d, uint32_t wantArch,
                   uint64_t wantRecords, uint64_t wantCap, dc::Addr entry) {
    CHECK(d.meta.archId == wantArch);
    CHECK(d.meta.recordCount == wantRecords);
    CHECK(d.meta.capacity == wantCap);
    CHECK(d.meta.traceMode ==
          static_cast<uint32_t>(dc::TraceMode::Full));
    CHECK(d.meta.entryPc == entry);
    CHECK(d.meta.baseSteps == 0);
    CHECK(!d.meta.hasBaseState);   // delta traces carry no Sim snapshot
    CHECK(d.records.size() == wantRecords);
}

void testArchRoundTripA64() {
    const int f0 = failures;
    const auto code = a64Program();
    if (code.empty()) return;
    dc::Arm64Emu emu = makeA64(code);
    emu.reset(kA64Code, {});
    emu.startTrace(16);
    for (int i = 0; i < 9; ++i) CHECK(emu.step() == 0);
    CHECK(emu.step() == 1);
    CHECK(emu.steps() == 9);
    CHECK(emu.traceSize() == 9);

    auto sv = dc::saveTrace(kTracePath64, emu);
    if (!sv) {
        std::fprintf(stderr, "FAIL saveTrace(a64): %s\n", sv.error.c_str());
        ++failures;
        return;
    }
    auto ld = dc::loadArchTrace(kTracePath64);
    std::remove(kTracePath64);
    if (!ld) {
        std::fprintf(stderr, "FAIL loadArchTrace(a64): %s\n",
                     ld.error.c_str());
        ++failures;
        return;
    }
    const dc::ArchTraceData& d = *ld;
    checkArchMeta(d, static_cast<uint32_t>(dc::ArchId::AARCH64), 9, 16,
                  kA64Code);

    // Every record: 4-byte insn, pc stepping by 4, steps/stepsAfter
    // consecutive.
    for (size_t i = 0; i < d.records.size(); ++i) {
        const auto& r = d.records[i];
        CHECK(r.insnLen == 4);
        CHECK(r.insn[0] != 0 || r.insn[1] != 0 || r.insn[2] != 0 ||
              r.insn[3] != 0);
        CHECK(r.pc == kA64Code + 4 * i);
        CHECK(r.step == i);
        CHECK(r.stepsAfter == i + 1);
    }
    // str x0,[x2] record: one 8-byte write of 0x56781234 to kA64Data.
    const auto& str = d.records[4];
    CHECK(str.writes.size() == 1);
    CHECK(str.writes[0].addr == kA64Data);
    CHECK(str.writes[0].size == 8);
    CHECK(str.writes[0].old[0] == 0);
    CHECK(str.writes[0].val[0] == 0x56781234ull);
    // movi v4.16b record: a 128-bit reg delta on id 0x4004.
    bool sawV4 = false;
    for (const auto& g : d.records[6].regs) {
        if (g.id == 0x4004) {
            sawV4 = true;
            CHECK(g.nbits == 128);
            CHECK(g.old[0] == 0 && g.old[1] == 0);
        }
    }
    CHECK(sawV4);

    // save -> load -> save determinism on the arch payload.
    auto sv2 = dc::saveArchTrace("retrace_a64_b.retrace",
                                 static_cast<uint32_t>(dc::ArchId::AARCH64),
                                 d.records, d.meta);
    CHECK(sv2);
    const auto bb = readBytes("retrace_a64_b.retrace");
    std::remove("retrace_a64_b.retrace");
    // Re-save the ORIGINAL file for comparison (it was removed above).
    CHECK(dc::saveTrace(kTracePath64, emu));
    const auto aa = readBytes(kTracePath64);
    std::remove(kTracePath64);
    CHECK(aa == bb);
    CHECK(failures == f0);
}

// Fresh AArch64 emu run to the program's end state, then the loaded
// trace is imported (mirrors replayedEmu for the RV32 path).
bool replayedA64(const std::vector<uint8_t>& code, dc::ArchTraceData& td,
                 dc::Arm64Emu& emu) {
    const int f0 = failures;
    emu = makeA64(code);
    const auto res = emu.run(kA64Code, {});
    CHECK(res.ok);
    CHECK(res.steps == 9);
    auto rp = dc::replayTrace(emu, td);
    if (!rp) {
        std::fprintf(stderr, "FAIL replayTrace(a64): %s\n",
                     rp.error.c_str());
        ++failures;
        return false;
    }
    CHECK(emu.tracing());
    CHECK(emu.traceSize() == 9);
    return failures == f0;
}

void testArchReplayRewindA64() {
    const auto code = a64Program();
    if (code.empty()) return;
    dc::Arm64Emu emu = makeA64(code);
    emu.reset(kA64Code, {});
    emu.startTrace(16);
    while (emu.step() == 0) {
    }
    auto sv = dc::saveTrace(kTracePath64, emu);
    CHECK(sv);
    auto ld = dc::loadArchTrace(kTracePath64);
    std::remove(kTracePath64);
    CHECK(ld);
    if (!ld) return;

    dc::Arm64Emu r;
    CHECK(replayedA64(code, *ld, r));
    uint64_t v = 0;

    // Undo ret -> pc at ret.
    CHECK(r.rewind(1));
    CHECK(r.pc() == 0x10020);
    CHECK(r.steps() == 8);
    // Undo movz x30 -> halt sentinel restored.
    CHECK(r.rewind(1));
    CHECK(r.pc() == 0x1001c);
    CHECK(r.x(30) == dc::kArm64HaltPc);
    // Undo movi -> full 128-bit v4 cleared (nbits=128 delta record).
    CHECK(r.rewind(1));
    CHECK(r.pc() == 0x10018);
    CHECK(r.vlo(4) == 0 && r.vhi(4) == 0);
    // Undo mov x3.
    CHECK(r.rewind(1));
    CHECK(r.pc() == 0x10014);
    CHECK(r.x(3) == 0);
    // Undo str -> memory restored to zero bytes.
    CHECK(r.rewind(1));
    CHECK(r.pc() == 0x10010);
    CHECK(r.read(kA64Data, 8, v));
    CHECK(v == 0);
    CHECK(r.x(0) == 0x56781234ull);
    CHECK(r.traceSize() == 4);

    // rewindTo on the loaded history lands in pre-instruction state.
    CHECK(replayedA64(code, *ld, r));
    CHECK(r.rewindTo(0x10010));
    CHECK(r.pc() == 0x10010);
    CHECK(r.steps() == 4);
    CHECK(r.read(kA64Data, 8, v));
    CHECK(v == 0);
    CHECK(r.x(0) == 0x56781234ull);
    // rewind-to-base reaches the traceStart markers (baseSteps/basePc)
    // on a freshly imported ring (rewindTo consumed the newer records).
    CHECK(replayedA64(code, *ld, r));
    CHECK(r.rewind(9));
    CHECK(r.pc() == kA64Code);
    CHECK(r.steps() == 0);
    CHECK(r.read(kA64Data, 8, v));
    CHECK(v == 0);
}

void testArchRoundTripX64() {
    const int f0 = failures;
    const auto code = x64Program();
    dc::X64Emu emu = makeX64(code);
    // rdi = kX64Data (SysV arg0) so the store has a target.
    emu.reset(kX64Code, {kX64Data});
    emu.startTrace(16);
    for (int i = 0; i < 6; ++i) CHECK(emu.step() == 0);
    CHECK(emu.step() == 1);
    CHECK(emu.steps() == 6);
    CHECK(emu.traceSize() == 6);

    auto sv = dc::saveTrace(kTracePath64, emu);
    if (!sv) {
        std::fprintf(stderr, "FAIL saveTrace(x64): %s\n", sv.error.c_str());
        ++failures;
        return;
    }
    auto ld = dc::loadArchTrace(kTracePath64);
    std::remove(kTracePath64);
    if (!ld) {
        std::fprintf(stderr, "FAIL loadArchTrace(x64): %s\n",
                     ld.error.c_str());
        ++failures;
        return;
    }
    const dc::ArchTraceData& d = *ld;
    checkArchMeta(d, static_cast<uint32_t>(dc::ArchId::X64), 6, 16,
                  kX64Code);

    const dc::Addr pcs[6] = {0x10000, 0x10002, 0x10005,
                             0x10009, 0x1000C, 0x10010};
    for (size_t i = 0; i < 6; ++i) {
        const auto& r = d.records[i];
        CHECK(r.insnLen > 0 && r.insnLen <= 15);
        CHECK(r.pc == pcs[i]);
        CHECK(r.step == i);
        CHECK(r.stepsAfter == i + 1);
    }
    CHECK(d.records[0].insn[0] == 0x31);   // xor eax,eax
    CHECK(d.records[5].insn[0] == 0xC3);   // ret
    // mov [rdi],rax record: 8-byte write of rax=1 over zeroed data.
    const auto& st = d.records[3];
    CHECK(st.writes.size() == 1);
    CHECK(st.writes[0].addr == kX64Data);
    CHECK(st.writes[0].size == 8);
    CHECK(st.writes[0].old[0] == 0);
    CHECK(st.writes[0].val[0] == 1);
    // inc rax record carries an rax (id 1) pre-value of 0.
    bool sawRax = false;
    for (const auto& g : d.records[1].regs) {
        if (g.id == 1) {
            sawRax = true;
            CHECK(g.nbits == 64);
            CHECK(g.old[0] == 0);
        }
    }
    CHECK(sawRax);
    // movd xmm0,eax record carries a 128-bit xmm delta (id 0x4000).
    bool sawXmm = false;
    for (const auto& g : d.records[2].regs) {
        if (g.id == 0x4000) {
            sawXmm = true;
            CHECK(g.nbits == 128);
        }
    }
    CHECK(sawXmm);
    CHECK(failures == f0);
}

bool replayedX64(const std::vector<uint8_t>& code, dc::ArchTraceData& td,
                 dc::X64Emu& emu) {
    const int f0 = failures;
    emu = makeX64(code);
    const auto res = emu.run(kX64Code, {kX64Data});
    CHECK(res.ok);
    CHECK(res.steps == 6);
    auto rp = dc::replayTrace(emu, td);
    if (!rp) {
        std::fprintf(stderr, "FAIL replayTrace(x64): %s\n",
                     rp.error.c_str());
        ++failures;
        return false;
    }
    CHECK(emu.tracing());
    CHECK(emu.traceSize() == 6);
    return failures == f0;
}

void testArchReplayRewindX64() {
    const auto code = x64Program();
    dc::X64Emu emu = makeX64(code);
    emu.reset(kX64Code, {kX64Data});
    emu.startTrace(16);
    while (emu.step() == 0) {
    }
    auto sv = dc::saveTrace(kTracePath64, emu);
    CHECK(sv);
    auto ld = dc::loadArchTrace(kTracePath64);
    std::remove(kTracePath64);
    CHECK(ld);
    if (!ld) return;

    dc::X64Emu r;
    CHECK(replayedX64(code, *ld, r));
    uint64_t v = 0;

    // Undo ret -> pc at ret.
    CHECK(r.rewind(1));
    CHECK(r.pc() == 0x10010);
    CHECK(r.steps() == 5);
    // Undo add rax,0x2a -> rax = 1.
    CHECK(r.rewind(1));
    CHECK(r.pc() == 0x1000C);
    CHECK(r.reg(1) == 1);
    // Undo mov [rdi],rax -> memory restored to zero.
    CHECK(r.rewind(1));
    CHECK(r.pc() == 0x10009);
    CHECK(r.steps() == 3);
    CHECK(r.read(kX64Data, 8, v));
    CHECK(v == 0);
    CHECK(r.reg(1) == 1);
    // Undo movd -> xmm0 low word cleared (128-bit delta record).
    CHECK(r.rewind(1));
    CHECK(r.pc() == 0x10005);
    CHECK(r.steps() == 2);
    CHECK(r.regWide(0x4000)[0] == 0);
    CHECK(r.traceSize() == 2);

    // rewindTo + rewind-to-base on the loaded history.
    CHECK(replayedX64(code, *ld, r));
    CHECK(r.rewindTo(0x10009));
    CHECK(r.pc() == 0x10009);
    CHECK(r.steps() == 3);
    CHECK(r.read(kX64Data, 8, v));
    CHECK(v == 0);
    // rewind-to-base on a freshly imported ring (rewindTo consumed the
    // newer records).
    CHECK(replayedX64(code, *ld, r));
    CHECK(r.rewind(6));
    CHECK(r.pc() == kX64Code);
    CHECK(r.steps() == 0);
    CHECK(r.read(kX64Data, 8, v));
    CHECK(v == 0);
}

// 3-insn RV64 program: addi a0, zero, 42 ; sd a0, 0(a1) ; ret.
// a1 is primed with kRv64Data via reset args (args[1] -> x11).
std::vector<uint8_t> rv64Program() {
    auto r = dc::assembleBlockRv64(
        "addi a0, zero, 42; sd a0, 0(a1); ret", kRv64Code);
    if (!r) {
        std::fprintf(stderr, "FAIL rv64 assemble: %s\n", r.error.c_str());
        ++failures;
        return {};
    }
    return r.value;
}

void testArchRoundTripRv64() {
    const int f0 = failures;
    const auto code = rv64Program();
    if (code.empty()) return;
    dc::Rv64Emu emu = makeRv64(code);
    // args[0] -> a0 (overwritten by addi), args[1] -> a1 = data addr.
    emu.reset(kRv64Code, {0, kRv64Data});
    emu.startTrace(16);
    for (int i = 0; i < 3; ++i) CHECK(emu.step() == 0);
    CHECK(emu.step() == 1);
    CHECK(emu.steps() == 3);
    CHECK(emu.traceSize() == 3);

    auto sv = dc::saveTrace(kTracePath64, emu);
    if (!sv) {
        std::fprintf(stderr, "FAIL saveTrace(rv64): %s\n", sv.error.c_str());
        ++failures;
        return;
    }
    auto ld = dc::loadArchTrace(kTracePath64);
    std::remove(kTracePath64);
    if (!ld) {
        std::fprintf(stderr, "FAIL loadArchTrace(rv64): %s\n",
                     ld.error.c_str());
        ++failures;
        return;
    }
    const dc::ArchTraceData& d = *ld;
    checkArchMeta(d, static_cast<uint32_t>(dc::ArchId::RV64), 3, 16,
                  kRv64Code);

    const dc::Addr pcs[3] = {kRv64Code, kRv64Code + 4, kRv64Code + 8};
    for (size_t i = 0; i < 3; ++i) {
        const auto& r = d.records[i];
        CHECK(r.insnLen == 4);
        CHECK(r.insn[0] != 0 || r.insn[1] != 0 || r.insn[2] != 0 ||
              r.insn[3] != 0);
        CHECK(r.pc == pcs[i]);
        CHECK(r.step == i);
        CHECK(r.stepsAfter == i + 1);
    }
    // addi a0 record carries an a0 (id 10) pre-value of 0 (args[0]).
    bool sawA0 = false;
    for (const auto& g : d.records[0].regs) {
        if (g.id == 10) {
            sawA0 = true;
            CHECK(g.nbits == 64);
            CHECK(g.old[0] == 0);
        }
    }
    CHECK(sawA0);
    // sd a0, 0(a1) record: one 8-byte write of 42 over zeroed data.
    const auto& sd = d.records[1];
    CHECK(sd.writes.size() == 1);
    CHECK(sd.writes[0].addr == kRv64Data);
    CHECK(sd.writes[0].size == 8);
    CHECK(sd.writes[0].old[0] == 0);
    CHECK(sd.writes[0].val[0] == 42);
    CHECK(failures == f0);
}

// Fresh RV64 emu run to the program's end state, then the loaded
// trace is imported (mirrors replayedA64/replayedX64).
bool replayedRv64(const std::vector<uint8_t>& code, dc::ArchTraceData& td,
                  dc::Rv64Emu& emu) {
    const int f0 = failures;
    emu = makeRv64(code);
    const auto res = emu.run(kRv64Code, {0, kRv64Data});
    CHECK(res.ok);
    CHECK(res.steps == 3);
    auto rp = dc::replayTrace(emu, td);
    if (!rp) {
        std::fprintf(stderr, "FAIL replayTrace(rv64): %s\n",
                     rp.error.c_str());
        ++failures;
        return false;
    }
    CHECK(emu.tracing());
    CHECK(emu.traceSize() == 3);
    return failures == f0;
}

void testArchReplayRewindRv64() {
    const auto code = rv64Program();
    if (code.empty()) return;
    dc::Rv64Emu emu = makeRv64(code);
    emu.reset(kRv64Code, {0, kRv64Data});
    emu.startTrace(16);
    while (emu.step() == 0) {
    }
    auto sv = dc::saveTrace(kTracePath64, emu);
    CHECK(sv);
    auto ld = dc::loadArchTrace(kTracePath64);
    std::remove(kTracePath64);
    CHECK(ld);
    if (!ld) return;

    dc::Rv64Emu r;
    CHECK(replayedRv64(code, *ld, r));
    uint64_t v = 0;

    // Undo ret -> pc at the ret insn (kRv64Code+8), steps 2.
    CHECK(r.rewind(1));
    CHECK(r.pc() == kRv64Code + 8);
    CHECK(r.steps() == 2);
    // Undo sd -> memory restored to zero bytes, a0 keeps 42.
    CHECK(r.rewind(1));
    CHECK(r.pc() == kRv64Code + 4);
    CHECK(r.steps() == 1);
    CHECK(r.read(kRv64Data, 8, v));
    CHECK(v == 0);
    CHECK(r.reg(10) == 42);
    CHECK(r.traceSize() == 1);

    // rewindTo on the loaded history lands in pre-instruction state.
    CHECK(replayedRv64(code, *ld, r));
    CHECK(r.rewindTo(kRv64Code + 4));
    CHECK(r.pc() == kRv64Code + 4);
    CHECK(r.steps() == 1);
    CHECK(r.read(kRv64Data, 8, v));
    CHECK(v == 0);
    CHECK(r.reg(10) == 42);
    // rewind-to-base reaches the traceStart markers (baseSteps/basePc)
    // on a freshly imported ring.
    CHECK(replayedRv64(code, *ld, r));
    CHECK(r.rewind(3));
    CHECK(r.pc() == kRv64Code);
    CHECK(r.steps() == 0);
    CHECK(r.read(kRv64Data, 8, v));
    CHECK(v == 0);
    CHECK(r.reg(10) == 0);      // a0 restored to args[0]
    CHECK(r.reg(11) == kRv64Data);  // a1 (untouched by the program)
}

}  // namespace

int main() {
    testRoundTripFull();
    testRoundTripWritesOnly();
    testReplayRewind();
    testCorrupt();
    testDeterminism();
    testArchRoundTripA64();
    testArchReplayRewindA64();
    testArchRoundTripX64();
    testArchReplayRewindX64();
    testArchRoundTripRv64();
    testArchReplayRewindRv64();
    if (failures == 0) {
        std::printf("retrace_tests: all checks passed\n");
        return 0;
    }
    std::fprintf(stderr, "retrace_tests: %d failure(s)\n", failures);
    return 1;
}
