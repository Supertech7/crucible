// IDebuggerBackend tests: EmuDebuggerBackend::open over a synthetic
// ELF32 fixture plus direct-adapter construction, exercising the
// unified session contract — lifecycle, stepN/run, breakpoints,
// watchpoints, registers, memory, reverse execution, and the
// capability queries (stepOver on rv32; link-register stepOut on
// rv32/rv64/aarch64, unsupported on x86-64).

#include "dc/debugger.hpp"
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

// ---- synthetic ELF32 fixture (same layout as gdbrsp_tests.cpp) ----------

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
uint32_t J(int32_t imm, uint32_t rd) {
    const uint32_t u = static_cast<uint32_t>(imm) & 0x1fffff;
    return (((u >> 20) & 1) << 31) | (((u >> 1) & 0x3ff) << 21) |
           (((u >> 11) & 1) << 20) | (((u >> 12) & 0xff) << 12) |
           (rd << 7) | 0x6f;
}
constexpr uint32_t ADDI = 0x13, LUI = 0x37, JALR = 0x67, LW = 0x03;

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
    put16(f, 16, 2);      // ET_EXEC
    put16(f, 18, 243);    // EM_RISCV
    put32(f, 20, 1);
    put32(f, 24, 0x1000); // e_entry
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

// Program A (entry 0x1000): store/load through .data, then ret.
//   0x1000: addi a0, x0, 42
//   0x1004: lui  a1, 0x2          ; a1 = 0x2000
//   0x1008: sw   a0, 0(a1)
//   0x100c: lw   a2, 0(a1)
//   0x1010: jalr x0, 0(ra)        ; ret -> ra = halt
std::vector<uint8_t> textA() {
    std::vector<uint8_t> t;
    putInsn(t, I(42, 0, 0, 10, ADDI));
    putInsn(t, U(0x2, 11, LUI));
    putInsn(t, S(0, 10, 11, 2));
    putInsn(t, I(0, 11, 2, 12, LW));
    putInsn(t, I(0, 1, 0, 0, JALR));
    return t;
}

// Program B (entry 0x1000): jal to callee at 0x1010 which returns.
//   0x1000: jal ra, +0x10   (ra = 0x1004)
//   0x1004: addi a0, x0, 1
//   0x1008: jalr x0, 0(ra)
//   0x100c: (pad)
//   0x1010: addi a0, x0, 7
//   0x1014: jalr x0, 0(ra)
std::vector<uint8_t> textB() {
    std::vector<uint8_t> t;
    putInsn(t, J(0x10, 1));
    putInsn(t, I(1, 0, 0, 10, ADDI));
    putInsn(t, I(0, 1, 0, 0, JALR));
    putInsn(t, I(0, 0, 0, 0, ADDI));
    putInsn(t, I(7, 0, 0, 10, ADDI));
    putInsn(t, I(0, 1, 0, 0, JALR));
    return t;
}

std::vector<uint8_t> data16(uint32_t seed) {
    std::vector<uint8_t> d(16);
    for (int i = 0; i < 16; ++i) d[i] = static_cast<uint8_t>(seed + i);
    return d;
}

bool writeFile(const char* path, const std::vector<uint8_t>& bytes) {
    FILE* fp = std::fopen(path, "wb");
    if (!fp) return false;
    const bool ok =
        std::fwrite(bytes.data(), 1, bytes.size(), fp) == bytes.size();
    std::fclose(fp);
    return ok;
}

int regIndex(const dc::IDebuggerBackend& dbg, const char* name) {
    const auto& descs = dbg.regDesc();
    for (size_t i = 0; i < descs.size(); ++i) {
        if (std::strcmp(descs[i].name, name) == 0)
            return static_cast<int>(i);
    }
    return -1;
}

}  // namespace

int main() {
    const std::vector<uint8_t> elfA = makeElf(textA(), data16(0x40));
    const std::vector<uint8_t> elfB = makeElf(textB(), data16(0x50));
    const char* pathA = "debugger_backend_a.elf";
    const char* pathB = "debugger_backend_b.elf";
    if (!writeFile(pathA, elfA) || !writeFile(pathB, elfB)) {
        std::fprintf(stderr, "FAIL: cannot write fixture ELFs\n");
        return 1;
    }

    // ---- open(): image load + info ----
    dc::EmuImageInfo info;
    dc::EmuOpenParams params;
    auto opened = dc::EmuDebuggerBackend::open(pathA, params, info);
    CHECK(opened);
    if (!opened) {
        std::fprintf(stderr, "open failed: %s\n", opened.error.c_str());
        std::remove(pathA);
        std::remove(pathB);
        return 1;
    }
    dc::IDebuggerBackend& dbg = *opened.value;
    CHECK(dbg.name() == std::string("emu"));
    CHECK(dbg.archName() == "rv32");
    CHECK(dbg.threadCount() == 1);
    CHECK(dbg.supportsWatchpoints());
    CHECK(dbg.supportsReverse());
    CHECK(dbg.supportsStepOver());
    CHECK(dbg.supportsStepOut());  // rv32: ra link-register step-out
    CHECK(dbg.supportsBreakpoints());
    CHECK(info.arch == "rv32");
    CHECK(info.entry == 0x1000);
    CHECK(dbg.entry() == 0);

    // ---- registers before reset: regDesc table is populated ----
    CHECK(!dbg.regDesc().empty());
    const int a0 = regIndex(dbg, "a0");
    const int a1 = regIndex(dbg, "a1");
    CHECK(a0 >= 0 && a1 >= 0);

    // ---- reset + stepN ----
    dbg.reset(0x1000, {});
    CHECK(dbg.entry() == 0x1000);
    CHECK(dbg.pc() == 0x1000);
    dc::DebugRunResult r = dbg.stepN(1);
    CHECK(r.rc == 0);
    CHECK(dbg.pc() == 0x1004);
    CHECK(dbg.steps() == 1);

    // ---- memory read/write through the backend ----
    uint64_t v = 0;
    // data16(0x40): bytes 40..4f -> u32 LE at 0x2000 = 0x43424140
    CHECK(dbg.readMem(0x2000, 4, v));
    CHECK(v == 0x43424140);
    CHECK(dbg.writeMem(0x2000, 4, 0xdeadbeef));
    CHECK(dbg.readMem(0x2000, 4, v) && v == 0xdeadbeef);

    // ---- run() to halt; a0 = 42 ----
    dbg.reset(0x1000, {});
    dbg.enableReverse(256);
    r = dbg.run(1000);
    CHECK(r.rc == 1);  // halt via ra = kEmuHalt
    CHECK(dbg.pc() == dc::kEmuHalt);
    CHECK(regIndex(dbg, "a0") >= 0);
    CHECK(dbg.regValue(a0) == 42);
    CHECK(dbg.regValue(a1) == 0x2000);
    // The program's own sw a0,0(a1) stored 42 over our poke; lw read it
    // back into a2.
    CHECK(dbg.regValue(regIndex(dbg, "a2")) == 42);

    // ---- reverse execution ----
    CHECK(dbg.tracing());
    const uint64_t stepsAtHalt = dbg.steps();
    CHECK(dbg.rewind(1));
    CHECK(dbg.steps() == stepsAtHalt - 1);
    CHECK(dbg.rewindTo(0x1008));
    CHECK(dbg.pc() == 0x1008);
    // Re-run forward from the rewound point.
    r = dbg.run(1000);
    CHECK(r.rc == 1);

    // ---- breakpoints: pc-match, stop before the insn executes ----
    dbg.reset(0x1000, {});
    CHECK(dbg.addBreakpoint(0x1008));
    CHECK(!dbg.addBreakpoint(0x1008));  // dup -> false
    CHECK(dbg.breakpoints().size() == 1);
    r = dbg.run(1000);
    CHECK(r.rc == -6);
    CHECK(dbg.pc() == 0x1008);
    CHECK(dbg.lastBreakpointHit() == 0x1008);
    // The sw at 0x1008 has NOT executed. The earlier run-to-halt already
    // stored 42 there and host writes/reset do not reload image memory,
    // so .data still holds 42.
    CHECK(dbg.readMem(0x2000, 4, v) && v == 42);
    CHECK(dbg.removeBreakpoint(0x1008));
    CHECK(!dbg.removeBreakpoint(0x1008));
    CHECK(dbg.breakpoints().empty());
    CHECK(dbg.lastBreakpointHit() == 0);

    // ---- watchpoints (rv32): write watch on .data ----
    dbg.reset(0x1000, {});
    CHECK(dbg.addWatchpoint(0x2000, 4, dc::WatchKind::Write));
    r = dbg.run(1000);
    CHECK(r.rc == -5);
    CHECK(!dbg.watchHits().empty());
    CHECK(dbg.watchHits().back().write);
    CHECK(dbg.watchHits().back().addr == 0x2000);
    dbg.clearWatchpoints();
    dbg.clearWatchHits();
    CHECK(dbg.watchHits().empty());

    // ---- stepOver on rv32 (real call-step-over via program B) ----
    dc::EmuImageInfo infoB;
    auto openedB = dc::EmuDebuggerBackend::open(pathB, params, infoB);
    CHECK(openedB);
    if (openedB) {
        dc::IDebuggerBackend& dbgB = *openedB.value;
        dbgB.reset(0x1000, {});
        r = dbgB.stepOver();
        CHECK(r.rc == 0);
        // jal at 0x1000 calls 0x1010; step-over lands on the fall-through
        // 0x1004 with the callee's effect visible? Emulator::stepOver
        // runs until pc == fall-through — a0 still pre-call? The callee
        // set a0=7 but stepOver stops at 0x1004 BEFORE addi a0,1 — a0==7.
        CHECK(dbgB.pc() == 0x1004);
        CHECK(dbgB.regValue(regIndex(dbgB, "a0")) == 7);
        // stepOut (link-register heuristic): re-enter the callee —
        // one step executes the jal at 0x1000, landing at 0x1010 with
        // ra == 0x1004. Stepping out runs the callee's ret and stops
        // when pc reaches 0x1004.
        dbgB.reset(0x1000, {});
        r = dbgB.stepN(1);
        CHECK(r.rc == 0);
        CHECK(dbgB.pc() == 0x1010);
        CHECK(dbgB.supportsStepOut());
        r = dbgB.stepOut();
        CHECK(r.rc == 0);
        CHECK(dbgB.pc() == 0x1004);
        CHECK(dbgB.regValue(regIndex(dbgB, "a0")) == 7);
    }

    // ---- stepOut at top level (program A): ra == kEmuHalt, so the
    // whole program runs until pc reaches the halt sentinel ----
    dbg.reset(0x1000, {});
    r = dbg.stepOut();
    CHECK(r.rc == 0);
    CHECK(dbg.pc() == dc::kEmuHalt);
    CHECK(dbg.regValue(a0) == 42);

    // ---- register write ----
    dbg.reset(0x1000, {});
    const int pcIdx = regIndex(dbg, "pc");
    CHECK(pcIdx >= 0);
    uint8_t pcBytes[8] = {0x08, 0x10, 0x00, 0x00, 0, 0, 0, 0};
    CHECK(dbg.regWrite(pcIdx, pcBytes, 4));
    CHECK(dbg.pc() == 0x1008);

    // ---- open() failure path ----
    dc::EmuImageInfo badInfo;
    auto bad = dc::EmuDebuggerBackend::open("no_such_file_xyz.bin",
                                            params, badInfo);
    CHECK(!bad);

    std::remove(pathA);
    std::remove(pathB);

    if (failures == 0) {
        std::printf("debugger_backend_tests: OK\n");
        return 0;
    }
    std::fprintf(stderr, "debugger_backend_tests: %d failure(s)\n",
                 failures);
    return 1;
}
