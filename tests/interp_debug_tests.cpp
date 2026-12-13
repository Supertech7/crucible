// Emulator debugger-stepping tests (BUILD_PLAN Phase 5 groundwork):
// InsnInfo call/ret decode via stepInsn, Emulator::reset/step/stepOver,
// register/CSR/freg accessors, wide readMem/writeMem, the bounded memory
// access log, and watchpoint hit recording — all over a synthetic ELF32
// written to a temp file (no external fixture required).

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
// J-format: imm is the byte offset; only small non-negative offsets used.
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
    // ELF header.
    f[0] = 0x7f; f[1] = 'E'; f[2] = 'L'; f[3] = 'F';
    f[4] = 1;   // ELFCLASS32
    f[5] = 1;   // ELFDATA2LSB
    f[6] = 1;   // EV_CURRENT
    put16(f, 16, 2);      // ET_EXEC
    put16(f, 18, 243);    // EM_RISCV
    put32(f, 20, 1);      // e_version
    put32(f, 24, 0x1000); // e_entry
    put32(f, 32, shoff);  // e_shoff
    put16(f, 40, 52);     // e_ehsize
    put16(f, 46, 40);     // e_shentsize
    put16(f, 48, 4);      // e_shnum
    put16(f, 50, 3);      // e_shstrndx
    // Section contents.
    std::memcpy(f.data() + textOff, text.data(), text.size());
    std::memcpy(f.data() + dataOff, data.data(), data.size());
    std::memcpy(f.data() + strOff, shstr, sizeof(shstr) - 1);
    // Section headers: null, .text, .data, .shstrtab.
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

// Writes bytes to a temp file and loads them as an ElfFile + Emulator.
bool loadEmu(const std::vector<uint8_t>& elfBytes, dc::Emulator& emuOut,
             const char* tag) {
    const char* path = "interp_debug_fixture.elf";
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
    putInsn(t, I(0, 0, 0, 0, ADDI));  // pad at 0x100c
    putInsn(t, I(7, 0, 0, 10, ADDI));
    putInsn(t, I(0, 1, 0, 0, JALR));
    return t;
}

std::vector<uint8_t> data16(uint32_t seed) {
    std::vector<uint8_t> d(16);
    for (int i = 0; i < 16; ++i) d[i] = static_cast<uint8_t>(seed + i);
    return d;
}

void testInsnInfo() {
    // Raw Sim + flat memory: InsnInfo reporting needs no ELF.
    struct FlatMem : dc::MemAccess {
        std::vector<uint8_t> b = std::vector<uint8_t>(0x8000, 0);
        bool read(dc::Addr a, uint32_t n, uint32_t& out) override {
            out = 0;
            for (uint32_t i = 0; i < n; ++i)
                out |= static_cast<uint32_t>(b[a + i]) << (8 * i);
            return true;
        }
        bool write(dc::Addr a, uint32_t n, uint32_t v) override {
            for (uint32_t i = 0; i < n; ++i)
                b[a + i] = static_cast<uint8_t>(v >> (8 * i));
            return true;
        }
    } mem;
    dc::Sim s;
    s.pc = 0x1000;
    const auto put = [&](uint32_t addr, uint32_t w) {
        for (int i = 0; i < 4; ++i)
            mem.b[addr + i] = static_cast<uint8_t>(w >> (8 * i));
    };
    dc::InsnInfo info;

    put(0x1000, J(0x10, 1));  // jal ra, +0x10
    CHECK(dc::stepInsn(s, mem, dc::kStepBudget, &info) == 0);
    CHECK(info.len == 4 && info.isCall && !info.isRet);
    CHECK(s.pc == 0x1010);

    put(0x2000, I(0, 1, 0, 0, JALR));  // jalr x0, 0(ra)
    s.pc = 0x2000;
    s.regs[1] = 0x3000;
    CHECK(dc::stepInsn(s, mem, dc::kStepBudget, &info) == 0);
    CHECK(info.len == 4 && info.isRet && !info.isCall);
    CHECK(s.pc == 0x3000);

    // Non-call non-ret: addi.
    s.pc = 0x3100;
    put(0x3100, I(5, 0, 0, 10, ADDI));
    CHECK(dc::stepInsn(s, mem, dc::kStepBudget, &info) == 0);
    CHECK(info.len == 4 && !info.isCall && !info.isRet);

    // jal x0 is a jump (no link), not a call.
    s.pc = 0x3200;
    put(0x3200, J(0x10, 0));
    CHECK(dc::stepInsn(s, mem, dc::kStepBudget, &info) == 0);
    CHECK(info.isCall == false && info.isRet == false);
    CHECK(s.pc == 0x3210);

    // jalr with rd != x0 is a call, not a ret.
    s.pc = 0x4000;
    s.regs[5] = 0x5000;
    put(0x4000, I(0, 5, 0, 6, JALR));
    CHECK(dc::stepInsn(s, mem, dc::kStepBudget, &info) == 0);
    CHECK(info.isCall && !info.isRet);
    CHECK(s.pc == 0x5000);

    // Default nullptr info keeps old callers working (zeros -> decode
    // fault since opcode 0 is not a legal RV32 encoding here).
    CHECK(dc::stepInsn(s, mem) == -1);
}

void testRunBackwardCompat() {
    dc::Emulator emu;
    if (!loadEmu(makeElf(textA(), data16(0x11)), emu, "progA")) return;
    const auto res = emu.run(0x1000, {});
    CHECK(res.ok);
    CHECK(res.steps == 5);
    CHECK(res.a0 == 42);
    CHECK(res.pc == dc::kEmuHalt);
}

void testManualStepLoop() {
    dc::Emulator emu;
    if (!loadEmu(makeElf(textA(), data16(0x11)), emu, "progA-step")) return;
    emu.reset(0x1000);
    CHECK(emu.pc() == 0x1000);
    CHECK(emu.steps() == 0);
    CHECK(emu.reg(1) == static_cast<uint32_t>(dc::kEmuHalt));

    // Five instructions execute cleanly; the ret lands on kEmuHalt and
    // the next step reports halt (rc 1) without executing.
    const dc::Addr wantPc[] = {0x1004, 0x1008, 0x100c, 0x1010, dc::kEmuHalt};
    for (int i = 0; i < 5; ++i) {
        CHECK(emu.step() == 0);
        CHECK(emu.pc() == wantPc[i]);
        CHECK(emu.lastInsn().len == 4);
        CHECK(!emu.lastInsn().isCall);
        CHECK(emu.lastInsn().isRet == (i == 4));  // only the last is `ret`
    }
    CHECK(emu.step() == 1);
    CHECK(emu.pc() == dc::kEmuHalt);
    CHECK(emu.steps() == 5);
    CHECK(emu.reg(10) == 42);
    CHECK(emu.reg(12) == 42);
}

void testAccessLogAndWatchpoints() {
    dc::Emulator emu;
    if (!loadEmu(makeElf(textA(), data16(0x11)), emu, "progA-log")) return;
    emu.setAccessLogCapacity(128);
    emu.addWatchpoint(0x2000, 4, dc::WatchKind::Write);
    emu.addWatchpoint(0x2000, 4, dc::WatchKind::Read);
    emu.addWatchpoint(0x1000, 4, dc::WatchKind::Read);  // code: must not hit
    const auto res = emu.run(0x1000, {});
    CHECK(res.ok);

    const auto& log = emu.accessLog();
    CHECK(!log.empty());
    size_t writes = 0, dataReads = 0, fetches = 0;
    for (const auto& e : log) {
        CHECK(e.step >= 1 && e.step <= res.steps);
        if (e.fetch) ++fetches;
        if (e.write && e.addr == 0x2000 && e.size == 4 && e.value == 42)
            ++writes;
        if (!e.write && !e.fetch && e.addr == 0x2000 && e.value == 42)
            ++dataReads;
    }
    CHECK(fetches >= 5);
    CHECK(writes == 1);
    CHECK(dataReads == 1);
    CHECK(log.size() <= 128);

    // Watchpoints: exactly one write hit and one read hit at 0x2000; the
    // .text read watchpoint produced none (fetches excluded).
    const auto& hits = emu.watchHits();
    size_t whits = 0, rhits = 0;
    for (const auto& h : hits) {
        CHECK(h.watchAddr == 0x2000);
        if (h.write) ++whits; else ++rhits;
    }
    CHECK(whits == 1);
    CHECK(rhits == 1);

    // External (non-instruction) accesses are not logged.
    const size_t before = emu.accessLog().size();
    uint32_t tmp = 0;
    CHECK(emu.read(0x2000, 4, tmp));
    CHECK(tmp == 42);
    CHECK(emu.accessLog().size() == before);
}

void testBoundedLog() {
    dc::Emulator emu;
    if (!loadEmu(makeElf(textA(), data16(0)), emu, "progA-bounded")) return;
    emu.setAccessLogCapacity(4);
    const auto res = emu.run(0x1000, {});
    CHECK(res.ok);
    CHECK(emu.accessLog().size() == 4);
    // Oldest events dropped: the surviving tail ends with the last step.
    CHECK(emu.accessLog().back().step == res.steps);
}

void testStepOver() {
    // Step-over on a non-call instruction executes exactly one insn.
    dc::Emulator emuA;
    if (!loadEmu(makeElf(textA(), data16(0)), emuA, "progA-over")) return;
    emuA.reset(0x1000);
    CHECK(emuA.stepOver() == 0);
    CHECK(emuA.pc() == 0x1004);
    CHECK(emuA.steps() == 1);
    CHECK(emuA.lastInsn().isCall == false);

    // Step-over on jal runs the callee and stops at the fall-through.
    dc::Emulator emuB;
    if (!loadEmu(makeElf(textB(), data16(0)), emuB, "progB-over")) return;
    emuB.reset(0x1000);
    CHECK(emuB.stepOver() == 0);
    CHECK(emuB.pc() == 0x1004);          // fall-through after the jal
    CHECK(emuB.reg(10) == 7);            // callee's a0 result
    CHECK(emuB.reg(1) == 0x1004);        // ra = return address
    CHECK(emuB.steps() == 3);            // jal + callee addi + callee ret
    CHECK(emuB.lastInsn().isRet);

    // Stepping into the fall-through continues normally.
    CHECK(emuB.step() == 0);
    CHECK(emuB.pc() == 0x1008);
    CHECK(emuB.reg(10) == 1);

    // A `ret` (jalr x0, *) is not a call: stepOver executes it as a
    // single instruction even though it jumps away.
    dc::Emulator emuC;
    if (!loadEmu(makeElf(textA(), data16(0)), emuC, "progA-ret")) return;
    emuC.reset(0x1000);
    while (emuC.pc() != 0x1010) CHECK(emuC.step() == 0);
    CHECK(emuC.stepOver() == 0);   // one insn: the ret itself
    CHECK(emuC.pc() == dc::kEmuHalt);
    CHECK(emuC.steps() == 5);
    CHECK(emuC.lastInsn().isRet);
}

void testRegAndMemAccessors() {
    dc::Emulator emu;
    if (!loadEmu(makeElf(textA(), data16(0)), emu, "progA-acc")) return;
    const auto res = emu.run(0x1000, {});
    CHECK(res.ok);

    emu.setReg(10, 0x1234);
    CHECK(emu.reg(10) == 0x1234);
    emu.setReg(0, 0xdead);   // x0 stays 0
    CHECK(emu.reg(0) == 0);
    emu.setReg(42, 0x55);    // masked to reg 10
    CHECK(emu.reg(10) == 0x55);

    emu.setFreg(3, 0x3ff0000000000000ull);
    CHECK(emu.freg(3) == 0x3ff0000000000000ull);

    emu.setCsr(0x340, 0x00c0ffee);  // mscratch
    CHECK(emu.csr(0x340) == 0x00c0ffee);
    CHECK(emu.csr(0xc00) == static_cast<uint32_t>(res.steps));  // cycle

    uint64_t v = 0;
    CHECK(emu.readMem(0x2000, 4, v));
    CHECK(v == 42);
    CHECK(emu.readMem(0x2000, 8, v));
    // .data seed was 0 here: bytes 4..7 are 4,5,6,7 -> hi dword 0x07060504.
    CHECK(v == (static_cast<uint64_t>(42) |
                (static_cast<uint64_t>(0x07060504) << 32)));
    CHECK(emu.writeMem(0x2004, 4, 0xaabbccdd));
    CHECK(emu.readMem(0x2004, 4, v));
    CHECK(v == 0xaabbccdd);
    CHECK(!emu.readMem(0x3000, 4, v));   // unmapped
    CHECK(!emu.writeMem(0x3000, 4, 1));
    CHECK(!emu.readMem(0x2000, 0, v));
    CHECK(!emu.readMem(0x2000, 9, v));
}

}  // namespace

int main() {
    testInsnInfo();
    testRunBackwardCompat();
    testManualStepLoop();
    testAccessLogAndWatchpoints();
    testBoundedLog();
    testStepOver();
    testRegAndMemAccessors();
    if (failures == 0) {
        std::printf("interp_debug_tests: all checks passed\n");
        return 0;
    }
    std::fprintf(stderr, "interp_debug_tests: %d failure(s)\n", failures);
    return 1;
}
