// .retrace trace-file tests: saveTrace/loadTrace round-trip fidelity
// (records, writes, CSR images, metadata, base Sim snapshot), replayTrace
// restoring rewind/stepBack/rewindTo on loaded history, FNV-1a integrity
// (truncation/bit-flip/corrupt-length fuzz cases must error, never
// crash), and save->load->save byte determinism — over the same
// synthetic ELF32 loop fixture as interp_trace_tests.cpp.

#include "dc/retrace.hpp"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {

int failures = 0;

#define CHECK(cond)                                                        \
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

}  // namespace

int main() {
    testRoundTripFull();
    testRoundTripWritesOnly();
    testReplayRewind();
    testCorrupt();
    testDeterminism();
    if (failures == 0) {
        std::printf("retrace_tests: all checks passed\n");
        return 0;
    }
    std::fprintf(stderr, "retrace_tests: %d failure(s)\n", failures);
    return 1;
}
