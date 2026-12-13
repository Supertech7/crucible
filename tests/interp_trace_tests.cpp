// Emulator execution-trace + rewind tests (BUILD_PLAN Phase 5
// time-travel groundwork): TraceRecord contents per TraceMode, bounded
// ring wraparound, rewind() restoring regs/fregs/pc/steps and undoing
// memory writes, rewind-to-base, PcOnly having no rewind, and
// step()/stepOver() re-recording after a rewind — all over a synthetic
// ELF32 written to a temp file (no external fixture required).

#include "dc/interp.hpp"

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

// RISC-V encoders (RV32IM subset used by the tests).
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

// Builds a minimal ELF32 ET_EXEC image: .text at 0x1000 (exec), .data at
// 0x2000 (writable), .shstrtab. Returns the file bytes.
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
    const char* path = "interp_trace_fixture.elf";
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

// Loop program (entry 0x1000), 36 instructions total:
//   0x1000: addi a0, x0, 0     ; sum = 0
//   0x1004: addi a1, x0, 0     ; i = 0
//   0x1008: addi a2, x0, 10    ; limit
//   0x100c: addi a1, a1, 1     ; i++
//   0x1010: add  a0, a0, a1    ; sum += i
//   0x1014: blt  a1, a2, -8    ; -> 0x100c
//   0x1018: lui  a3, 0x2       ; a3 = 0x2000
//   0x101c: sw   a0, 0(a3)     ; mem[0x2000] = sum = 55
//   0x1020: jalr x0, 0(ra)     ; ret -> halt
// Result: a0 = 55, a1 = 10, mem32[0x2000] = 55.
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

// Runs `n` steps on a fresh emulator (no trace) — the reference oracle.
bool refRun(const std::vector<uint8_t>& elf, uint64_t n,
            dc::Emulator& out) {
    if (!loadEmu(elf, out, "ref")) return false;
    out.reset(0x1000);
    for (uint64_t i = 0; i < n; ++i)
        if (out.step() != 0) return false;
    return true;
}

// Full architectural comparison over regs, fregs, pc, steps and the
// 16-byte .data window.
void checkSameState(dc::Emulator& a, dc::Emulator& b,
                    const char* tag) {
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
            std::fprintf(stderr, "FAIL state %s: reg %u %x/%x freg %016llx/%016llx\n",
                         tag, i, a.reg(i), b.reg(i),
                         (unsigned long long)a.freg(i),
                         (unsigned long long)b.freg(i));
            ++failures;
            return;
        }
    }
    for (uint32_t off = 0; off < 16; off += 8) {
        uint64_t va = 0, vb = 0;
        CHECK(a.readMem(0x2000 + off, 8, va));
        CHECK(b.readMem(0x2000 + off, 8, vb));
        if (va != vb) {
            std::fprintf(stderr, "FAIL state %s: mem[%x] %llx/%llx\n", tag,
                         0x2000 + off, (unsigned long long)va,
                         (unsigned long long)vb);
            ++failures;
            return;
        }
    }
}

void testTraceRecords() {
    const auto elf = makeElf(textLoop(), data16(0));
    dc::Emulator emu;
    if (!loadEmu(elf, emu, "loop")) return;
    emu.reset(0x1000);
    emu.startTrace(dc::TraceMode::Full, 256);
    CHECK(emu.tracing());
    CHECK(emu.traceCapacity() == 256);
    while (emu.step() == 0) {
    }
    CHECK(emu.pc() == dc::kEmuHalt);
    CHECK(emu.steps() == 36);

    const auto& tr = emu.trace();
    CHECK(tr.size() == 36);
    CHECK(tr.front().step == 1 && tr.front().pc == 0x1000);
    CHECK(tr.front().insnLen == 4);
    CHECK(tr.front().insn == I(0, 0, 0, 10, ADDI));  // addi a0,x0,0
    CHECK(tr.back().step == 36 && tr.back().pc == 0x1020);
    CHECK(tr.back().result == 0);
    CHECK(tr.back().nextPc == dc::kEmuHalt);
    for (const auto& r : tr) {
        CHECK(r.result == 0);
        CHECK(r.step >= 1 && r.step <= 36);
        CHECK(r.csr != nullptr);
    }
    // Post-step snapshots reflect the machine: after the last step ra is
    // still the halt sentinel and a0/a1 hold the loop results.
    CHECK(tr.back().regs[1] == static_cast<uint32_t>(dc::kEmuHalt));
    CHECK(tr.back().regs[10] == 55);
    CHECK(tr.back().regs[11] == 10);
    CHECK(tr.back().regs[12] == 10);

    // The sw at 0x101c is the only memory write: addr 0x2000, size 4,
    // value 55, oldValue = seed dword 0x03020100 (data16(0)).
    size_t swRecs = 0;
    for (const auto& r : tr) {
        for (const auto& w : r.writes) {
            ++swRecs;
            CHECK(w.addr == 0x2000 && w.size == 4);
            CHECK(w.value == 55);
            CHECK(w.oldValue == 0x03020100u);
        }
    }
    CHECK(swRecs == 1);
    const auto& swRec = tr[34];  // step 35 = sw
    CHECK(swRec.pc == 0x101c && swRec.writes.size() == 1);

    // clearTrace stops recording and drops the ring.
    emu.clearTrace();
    CHECK(!emu.tracing());
    CHECK(emu.trace().empty());
}

void testRewindMidLoop() {
    const auto elf = makeElf(textLoop(), data16(0));
    dc::Emulator emu;
    if (!loadEmu(elf, emu, "loop-rewind")) return;
    emu.reset(0x1000);
    emu.startTrace(dc::TraceMode::Full, 256);
    while (emu.step() == 0) {
    }
    CHECK(emu.steps() == 36);

    // Rewind 10 steps: must equal a fresh run stopped at step 26.
    CHECK(emu.rewind(10));
    CHECK(emu.steps() == 26);
    dc::Emulator ref;
    CHECK(refRun(elf, 26, ref));
    checkSameState(emu, ref, "rewind10");

    // Step forward again across the undone region: deterministic replay
    // must reproduce the original tail (sw + ret) and re-record it.
    for (int i = 0; i < 10; ++i) CHECK(emu.step() == 0);
    CHECK(emu.step() == 1);
    CHECK(emu.pc() == dc::kEmuHalt);
    CHECK(emu.steps() == 36);
    dc::Emulator refFull;
    CHECK(refRun(elf, 36, refFull));
    checkSameState(emu, refFull, "replay-tail");
    CHECK(emu.trace().size() == 36);
    CHECK(emu.trace().back().step == 36);
}

void testRewindAcrossWrites() {
    const auto elf = makeElf(textLoop(), data16(0));
    dc::Emulator emu;
    if (!loadEmu(elf, emu, "loop-undo")) return;
    emu.reset(0x1000);
    emu.startTrace(dc::TraceMode::WritesOnly, 256);
    while (emu.step() == 0) {
    }
    uint64_t v = 0;
    CHECK(emu.readMem(0x2000, 8, v));
    // Low dword = 55 (the sw); high dword = untouched seed bytes 4..7.
    CHECK(v == 0x0706050400000037ull);

    // Undo the last three instructions (lui, sw, ret): the store must be
    // reverted to the seed bytes while regs reflect step 33.
    CHECK(emu.rewind(3));
    CHECK(emu.steps() == 33);
    CHECK(emu.pc() == 0x1018);
    CHECK(emu.reg(10) == 55 && emu.reg(11) == 10);
    CHECK(emu.readMem(0x2000, 8, v));
    CHECK(v == 0x0706050403020100ull);  // untouched seed
    dc::Emulator ref;
    CHECK(refRun(elf, 33, ref));
    checkSameState(emu, ref, "undo3");

    // stepBack() is rewind(1): undo the final blt (step 33).
    CHECK(emu.stepBack());
    CHECK(emu.steps() == 32);
    dc::Emulator ref32;
    CHECK(refRun(elf, 32, ref32));
    checkSameState(emu, ref32, "stepback");

    // rewind(0) is a no-op success; rewind beyond history fails cleanly.
    CHECK(emu.rewind(0));
    CHECK(emu.steps() == 32);
    CHECK(!emu.rewind(1000));
    CHECK(emu.steps() == 32);
}

void testRewindToBase() {
    const auto elf = makeElf(textLoop(), data16(0));
    dc::Emulator emu;
    if (!loadEmu(elf, emu, "loop-base")) return;
    emu.reset(0x1000);
    emu.startTrace(dc::TraceMode::Full, 256);
    while (emu.step() == 0) {
    }
    CHECK(emu.rewind(36));  // == trace size -> back to the reset state
    CHECK(emu.steps() == 0);
    CHECK(emu.pc() == 0x1000);
    CHECK(emu.reg(1) == static_cast<uint32_t>(dc::kEmuHalt));
    CHECK(emu.reg(2) != 0);  // sp restored
    CHECK(emu.trace().empty());
    uint64_t v = 0;
    CHECK(emu.readMem(0x2000, 8, v));
    CHECK(v == 0x0706050403020100ull);  // all writes undone

    // Re-run from the rewound base: same result as a fresh emulator.
    while (emu.step() == 0) {
    }
    dc::Emulator ref;
    CHECK(refRun(elf, 36, ref));
    checkSameState(emu, ref, "base-rerun");
}

void testWraparound() {
    const auto elf = makeElf(textLoop(), data16(0));
    dc::Emulator emu;
    if (!loadEmu(elf, emu, "loop-wrap")) return;
    emu.reset(0x1000);
    emu.startTrace(dc::TraceMode::Full, 8);
    while (emu.step() == 0) {
    }
    const auto& tr = emu.trace();
    CHECK(tr.size() == 8);
    CHECK(tr.front().step == 29);  // oldest 28 records dropped
    CHECK(tr.back().step == 36);

    // Rewind within retained history works.
    CHECK(emu.rewind(4));
    CHECK(emu.steps() == 32);
    dc::Emulator ref;
    CHECK(refRun(elf, 32, ref));
    checkSameState(emu, ref, "wrap-rewind4");

    // Re-running to the end re-wraps; rewinding to the (now unreachable)
    // base and beyond retained history must fail without corrupting state.
    while (emu.step() == 0) {
    }
    CHECK(emu.steps() == 36);
    CHECK(emu.trace().size() == 8);
    CHECK(!emu.rewind(8));   // n == size but ring wrapped: base unreachable
    CHECK(!emu.rewind(9));
    CHECK(emu.steps() == 36);
    CHECK(emu.pc() == dc::kEmuHalt);
    // n == size - 1 is the deepest legal rewind: lands on step 29's state.
    CHECK(emu.rewind(7));
    CHECK(emu.steps() == 29);
    dc::Emulator ref29;
    CHECK(refRun(elf, 29, ref29));
    checkSameState(emu, ref29, "wrap-rewind7");
}

void testPcOnlyAndReset() {
    const auto elf = makeElf(textLoop(), data16(0));
    dc::Emulator emu;
    if (!loadEmu(elf, emu, "loop-pconly")) return;

    // PcOnly: records exist but carry no state and cannot rewind.
    emu.reset(0x1000);
    emu.startTrace(dc::TraceMode::PcOnly, 64);
    for (int i = 0; i < 5; ++i) CHECK(emu.step() == 0);
    CHECK(emu.trace().size() == 5);
    CHECK(emu.trace()[0].pc == 0x1000 && emu.trace()[0].step == 1);
    CHECK(emu.trace()[0].writes.empty());
    CHECK(emu.trace()[0].regs[1] == 0);  // no state snapshot (ra would be kEmuHalt)
    CHECK(!emu.rewind(1));
    CHECK(!emu.stepBack());
    CHECK(emu.steps() == 5);

    // reset() discards an active trace (run() goes through reset()).
    emu.startTrace(dc::TraceMode::Full, 64);
    CHECK(emu.step() == 0);
    CHECK(emu.trace().size() == 1);
    emu.reset(0x1000);
    CHECK(!emu.tracing());
    CHECK(emu.trace().empty());
    const auto res = emu.run(0x1000, {});
    CHECK(res.ok);
    CHECK(emu.trace().empty());  // run() reset cleared it again
}

}  // namespace

int main() {
    testTraceRecords();
    testRewindMidLoop();
    testRewindAcrossWrites();
    testRewindToBase();
    testWraparound();
    testPcOnlyAndReset();
    if (failures == 0) {
        std::printf("interp_trace_tests: all checks passed\n");
        return 0;
    }
    std::fprintf(stderr, "interp_trace_tests: %d failure(s)\n", failures);
    return 1;
}
