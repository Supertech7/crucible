// GDB RSP server tests (BUILD_PLAN Phase 5): packet framing
// ($...#csum, ACK/NAK, escapes, RLE, `}` unescape), the command subset
// (handshake, regs, memory, breakpoints/watchpoints, continue/step,
// kill/detach), and the in-memory GdbPipe transport — all over the
// synthetic ELF32 fixture pattern from interp_debug_tests.cpp.

#include "dc/gdbrsp.hpp"
#include "dc/debugger.hpp"  // IDebuggerBackend (GdbRspServer::debuggerBackend)
#include "dc/arm64_interp.hpp"
#include "dc/riscv64_interp.hpp"
#include "dc/x64_interp.hpp"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>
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

// ---- synthetic ELF32 fixture (same layout as interp_debug_tests) ---------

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
                             const std::vector<uint8_t>& data,
                             bool withPhdrs = false) {
    // With program headers: e_phoff=52, three Elf32_Phdrs (32 bytes
    // each) sit between the ELF header and .text. PT_LOAD #0 maps the
    // header+phdr region at vaddr 0x800 so AT_PHDR resolves to
    // 0x800 + 52 = 0x834; #1/.text -> 0x1000; #2/.data -> 0x2000.
    const uint32_t phnum = withPhdrs ? 3 : 0;
    const uint32_t textOff = 52 + phnum * 32;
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
    if (withPhdrs) {
        put32(f, 28, 52);      // e_phoff
        put16(f, 42, 32);      // e_phentsize = sizeof(Elf32_Phdr)
        put16(f, 44, 3);       // e_phnum
    }
    put32(f, 32, shoff);
    put16(f, 40, 52);
    put16(f, 46, 40);
    put16(f, 48, 4);
    put16(f, 50, 3);
    if (withPhdrs) {
        const auto ph = [&](int i, uint32_t type, uint32_t off,
                            uint32_t vaddr, uint32_t filesz,
                            uint32_t flags) {
            const size_t p = 52 + i * 32;
            put32(f, p + 0, type);
            put32(f, p + 4, off);
            put32(f, p + 8, vaddr);
            put32(f, p + 16, filesz);   // p_filesz
            put32(f, p + 20, filesz);   // p_memsz
            put32(f, p + 24, flags);    // p_flags
        };
        ph(0, 1, 0, 0x800, textOff, 4);              // R: hdr+phdrs
        ph(1, 1, textOff, 0x1000,
           static_cast<uint32_t>(text.size()), 5);   // R+X: .text
        ph(2, 1, dataOff, 0x2000,
           static_cast<uint32_t>(data.size()), 6);   // RW: .data
    }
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

// Writes bytes to `path` (used to give the server a loadable
// exec-file for ELF-derived annexes). Returns false on IO error.
bool writeFile(const char* path, const std::vector<uint8_t>& bytes) {
    FILE* fp = std::fopen(path, "wb");
    if (!fp) return false;
    const bool ok =
        std::fwrite(bytes.data(), 1, bytes.size(), fp) == bytes.size();
    std::fclose(fp);
    return ok;
}

bool loadEmu(const std::vector<uint8_t>& elfBytes, dc::Emulator& emuOut,
             const char* tag) {
    const char* path = "gdbrsp_fixture.elf";
    if (!writeFile(path, elfBytes)) return false;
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

// ---- RSP framing helpers ----------------------------------------------------

std::string framePacket(const std::string& payload) {
    uint32_t sum = 0;
    for (const unsigned char c : payload) sum += c;
    char buf[3];
    std::snprintf(buf, sizeof(buf), "%02x", sum & 0xff);
    return "$" + payload + "#" + buf;
}

// Reads one framed reply: skips ACK/NAK and noise bytes until '$', then
// collects until '#' + 2 hex digits (checksum not verified here).
std::string readReply(dc::GdbTransport& t) {
    std::string out;
    uint8_t b = 0;
    for (;;) {
        if (!t.read(&b, 1)) return {};
        if (b == '$') break;
    }
    for (;;) {
        if (!t.read(&b, 1)) return {};
        if (b == '#') {
            uint8_t c0 = 0, c1 = 0;
            if (!t.read(&c0, 1) || !t.read(&c1, 1)) return {};
            break;
        }
        out += static_cast<char>(b);
    }
    return out;
}

void sendRaw(dc::GdbTransport& t, const std::string& s) {
    t.write(reinterpret_cast<const uint8_t*>(s.data()), s.size());
}

std::string roundTrip(dc::GdbTransport& t, const std::string& payload) {
    sendRaw(t, framePacket(payload));
    return readReply(t);
}

// Hex-encodes a string the way qRcmd/qThreadExtraInfo payloads are
// carried on the wire.
std::string toHex(const std::string& s) {
    static const char* k = "0123456789abcdef";
    std::string out;
    for (const unsigned char c : s) {
        out += k[c >> 4];
        out += k[c & 15];
    }
    return out;
}
// Decodes '}' escapes in an RSP payload (inverse of the server's
// cmdAuxvRead escaping; RLE '*c n' never appears in our replies).
std::string unescapeRsp(const std::string& s) {
    std::string out;
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '}' && i + 1 < s.size()) {
            out += static_cast<char>(s[i + 1] ^ 0x20);
            ++i;
        } else {
            out += s[i];
        }
    }
    return out;
}

// Reads a little-endian u32 at `addr` via emu.readMem; 0 on failure.
uint32_t readU32(dc::Emulator& emu, uint32_t addr) {
    uint64_t v = 0;
    if (!emu.readMem(addr, 4, v)) return 0;
    return static_cast<uint32_t>(v);
}

std::string fromHex(const std::string& hex) {
    std::string out;
    for (size_t i = 0; i + 1 < hex.size(); i += 2) {
        auto hv = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        const int hi = hv(hex[i]), lo = hv(hex[i + 1]);
        if (hi < 0 || lo < 0) return {};
        out += static_cast<char>((hi << 4) | lo);
    }
    return out;
}

// dispatch()-level fixture: no transport traffic happens for pure
// command queries, so reads/writes are never invoked.
struct NullTransport : dc::GdbTransport {
    bool read(uint8_t*, size_t) override { return false; }
    bool write(const uint8_t*, size_t) override { return true; }
};

// Convenience: emulator + server + null transport for dispatch tests.
struct Fixture {
    NullTransport io;
    dc::Emulator emu;
    dc::GdbRspServer srv{io, emu};
    bool ok = false;
    explicit Fixture(const std::vector<uint8_t>& text, const char* tag) {
        ok = loadEmu(makeElf(text, data16(0x11)), emu, tag);
        if (ok) srv.reset(0x1000);
    }
};

// ---- tests ------------------------------------------------------------------

void testHandshakeAndThreads() {
    Fixture f(textA(), "progA-handshake");
    CHECK(f.ok);
    CHECK(f.srv.dispatch("?") == "T05thread:1;");
    CHECK(f.srv.lastStopReason() == dc::GdbStopReason::Entry);
    const std::string sup = f.srv.dispatch("qSupported");
    CHECK(sup.find("PacketSize=") == 0);
    CHECK(sup.find("qXfer:auxv:read+") != std::string::npos);
    CHECK(sup.find("qXfer:memory-map:read+") != std::string::npos);
    CHECK(sup.find("no-resumed+") != std::string::npos);
    CHECK(f.srv.dispatch("QStartNoAckMode") == "OK");
    CHECK(f.srv.dispatch("QDisableRandomization") == "OK");
    CHECK(f.srv.dispatch("qAttached") == "1");
    CHECK(f.srv.dispatch("qC") == "QC1");
    CHECK(f.srv.dispatch("qfThreadInfo") == "m1");
    CHECK(f.srv.dispatch("qsThreadInfo") == "l");
    CHECK(f.srv.dispatch("Hg0") == "OK");
    CHECK(f.srv.dispatch("Hc-1") == "OK");
    CHECK(f.srv.dispatch("Hg1") == "OK");    // the real thread id
    CHECK(f.srv.dispatch("Hg2") == "E01");   // unknown thread
    CHECK(f.srv.dispatch("Hg") == "E01");    // malformed
    CHECK(f.srv.dispatch("qOffsets") == "Text=0;Data=0;Bss=0");
    CHECK(f.srv.dispatch("qSymbol::") == "OK");
    CHECK(f.srv.dispatch("qFooBar") == "");       // unknown q -> empty
    CHECK(f.srv.dispatch("vMustReplyEmpty") == "");
    CHECK(f.srv.dispatch("vCont?") == "vCont;c;C;s;S;t;r");
}

void testRegs() {
    Fixture f(textA(), "progA-regs");
    CHECK(f.ok);
    // `g`: 33 x 8 hex chars = 264. Registers are raw little-endian
    // bytes (RSP target-byte-order), so x1 = kEmuHalt (0x7fff0000)
    // appears as "0000ff7f" and pc = 0x1000 as "00100000".
    const std::string g = f.srv.dispatch("g");
    CHECK(g.size() == 264);
    CHECK(g.substr(0, 8) == "00000000");                    // x0
    CHECK(g.substr(8, 8) == "0000ff7f");                    // x1 = ra = kEmuHalt
    CHECK(g.substr(8 * 10, 8) == "00000000");               // a0
    CHECK(g.substr(8 * 32, 8) == "00100000");               // pc = 0x1000

    CHECK(f.srv.dispatch("p1") == "0000ff7f");             // ra
    CHECK(f.srv.dispatch("pA") == "00000000");             // a0
    CHECK(f.srv.dispatch("p20") == "00100000");            // pc (reg 32)
    CHECK(f.srv.dispatch("p21") == "E01");                 // out of range

    CHECK(f.srv.dispatch("P1=2a000000") == "OK");
    CHECK(f.emu.reg(1) == 0x2a);
    CHECK(f.srv.dispatch("P20=04100000") == "OK");        // pc write
    CHECK(f.emu.pc() == 0x1004);
    CHECK(f.srv.dispatch("P20=00100000") == "OK");        // restore
    CHECK(f.emu.pc() == 0x1000);
    CHECK(f.srv.dispatch("P21=00000001") == "E01");       // out of range
    CHECK(f.srv.dispatch("P0=00000001") == "OK");         // x0: no-op
    CHECK(f.emu.reg(0) == 0);

    // G: write all regs (LE byte fields). Build 264-hex payload:
    // x1 = 0x1234, pc = 0x1008 — honored via setPc.
    std::string gh(264, '0');
    gh.replace(8, 8, "34120000");       // x1
    gh.replace(256, 8, "08100000");     // pc
    CHECK(f.srv.dispatch("G" + gh) == "OK");
    CHECK(f.emu.reg(1) == 0x1234);
    CHECK(f.emu.pc() == 0x1008);
    CHECK(f.srv.dispatch("G1234") == "E01");  // too short
    CHECK(f.srv.dispatch("P20=xyz") == "E01");  // bad hex value
}

void testMemory() {
    Fixture f(textA(), "progA-mem");
    CHECK(f.ok);
    f.srv.dispatch("M2000,4:aabbccdd");
    CHECK(f.srv.dispatch("m2000,4") == "aabbccdd");
    // Unaligned multi-byte read spanning the 8-byte readMem chunks:
    // bytes 0x2001..0x2004 = bb cc dd 15 (0x15 = data seed at +4).
    CHECK(f.srv.dispatch("m2001,4") == "bbccdd15");
    // .data seed at 0x2004.. is 0x15..0x18? data16(0x11): bytes 0x11..0x20.
    // After M write of 4 bytes at 0x2000, 0x2004 = 0x15.
    CHECK(f.srv.dispatch("m2004,1") == "15");
    // X binary write: byte 0x05 must be `}`-escaped on the wire — but
    // dispatch() takes the DECODED payload, so pass raw 0x05 directly.
    CHECK(f.srv.dispatch(std::string("X2005,1:") +
                         std::string(1, static_cast<char>(0x05))) == "OK");
    CHECK(f.srv.dispatch("m2005,1") == "05");
    // Errors.
    CHECK(f.srv.dispatch("m3000,4") == "E01");   // unmapped
    CHECK(f.srv.dispatch("m2000") == "E01");     // malformed
    CHECK(f.srv.dispatch("M2000,4:aabb") == "E01");  // short data
    CHECK(f.srv.dispatch("M3000,1:00") == "E01");    // unmapped write
    // Chunked writes are atomic per <=8-byte Emulator::writeMem chunk:
    // .data spans 0x2000..0x200f, so a 4-byte write at 0x200e crosses
    // the region edge and fails without committing anything.
    CHECK(f.srv.dispatch("M200e,4:aabbccdd") == "E01");
    CHECK(f.srv.dispatch("m200e,2") == "1f20");  // seed bytes intact
    // A write fully inside the region but >8 bytes exercises the
    // multi-chunk path (0x2000..0x2007, then 0x2008..0x200b). Lengths
    // are hex on the wire: 'c' = 12 bytes.
    CHECK(f.srv.dispatch("M2000,c:000102030405060708090a0b") == "OK");
    CHECK(f.srv.dispatch("m2008,4") == "08090a0b");
    // X binary write crossing the same edge also fails cleanly.
    CHECK(f.srv.dispatch(std::string("X200e,4:") +
                         std::string("\xaa\xbb\xcc\xdd", 4)) == "E01");
    // Region permissions: .text (SHF_ALLOC|SHF_EXECINSTR, no SHF_WRITE)
    // is read-only — debugger pokes fail while reads still work; the
    // private stack and .data (SHF_WRITE) accept writes.
    CHECK(!f.emu.regionWritable(0));   // .text @ 0x1000
    CHECK(f.emu.regionWritable(1));    // .data @ 0x2000
    CHECK(f.emu.regionWritable(2));    // stack @ 0x7ff00000
    CHECK(f.srv.dispatch("m1000,4").size() == 8);   // reads unaffected
    CHECK(f.srv.dispatch("M1000,4:aabbccdd") == "E01");  // rom write
    CHECK(f.srv.dispatch(std::string("X1000,4:") +
                         std::string("\xaa\xbb\xcc\xdd", 4)) == "E01");
    // .text bytes unchanged by the refused pokes (addi a0,x0,42 =
    // 0x02a00513 -> LE "1305a002").
    CHECK(f.srv.dispatch("m1000,4") == "1305a002");
    // Stack is writable.
    CHECK(f.srv.dispatch("M7ff0fff0,4:aabbccdd") == "OK");
    CHECK(f.srv.dispatch("m7ff0fff0,4") == "aabbccdd");
}

void testStepAndContinue() {
    Fixture f(textA(), "progA-run");
    CHECK(f.ok);
    // Single steps through the 5-insn program.
    CHECK(f.srv.dispatch("s") == "T05thread:1;");
    CHECK(f.emu.pc() == 0x1004);
    CHECK(f.srv.lastStopReason() == dc::GdbStopReason::Step);
    CHECK(f.srv.dispatch("s") == "T05thread:1;");
    CHECK(f.srv.dispatch("s") == "T05thread:1;");
    CHECK(f.srv.dispatch("s") == "T05thread:1;");
    CHECK(f.srv.dispatch("s") == "T05thread:1;");  // ret -> kEmuHalt
    CHECK(f.emu.pc() == dc::kEmuHalt);
    CHECK(f.srv.dispatch("s") == "W00");           // halt reported
    CHECK(f.srv.lastStopReason() == dc::GdbStopReason::Exit);
    CHECK(f.srv.exited());
}

void testBreakpoints() {
    Fixture f(textA(), "progA-bp");
    CHECK(f.ok);
    CHECK(f.srv.dispatch("Z01008,1") == "OK");   // sw bp kind=hw? ignored
    CHECK(f.srv.hasBreakpoint(0x1008));
    CHECK(f.srv.breakpointCount() == 1);
    // The Z0/Z1 set lives in the IDebuggerBackend view the continue
    // path runs through — verify the two stay in lockstep.
    {
        dc::IDebuggerBackend& be = f.srv.debuggerBackend();
        CHECK(be.archName() == "rv32");
        CHECK(be.supportsStepOver());
        CHECK(be.supportsStepOut());
        const auto bps = be.breakpoints();
        CHECK(bps.size() == 1 && bps[0] == 0x1008);
    }
    // Continue: executes 0x1000, 0x1004 then stops at 0x1008.
    CHECK(f.srv.dispatch("c") == "T05thread:1;");
    CHECK(f.srv.lastStopReason() == dc::GdbStopReason::Breakpoint);
    CHECK(f.emu.pc() == 0x1008);
    // `?` reports the same stop.
    CHECK(f.srv.dispatch("?") == "T05thread:1;");
    // Step over the breakpoint (executes the sw), then continue to exit.
    CHECK(f.srv.dispatch("s") == "T05thread:1;");
    CHECK(f.emu.pc() == 0x100c);
    CHECK(f.srv.dispatch("c") == "W00");
    CHECK(f.srv.exited());
    // Remove and re-check.
    CHECK(f.srv.dispatch("z01008,1") == "OK");
    CHECK(!f.srv.hasBreakpoint(0x1008));
    CHECK(f.srv.debuggerBackend().breakpoints().empty());

    // Z0 (software) and Z1 (hardware) exec breakpoints both map onto
    // the same pc-match set.
    Fixture fz(textA(), "progA-z01");
    CHECK(fz.ok);
    CHECK(fz.srv.dispatch("Z01004,1") == "OK");
    CHECK(fz.srv.dispatch("Z1100c,1") == "OK");
    CHECK(fz.srv.breakpointCount() == 2);
    CHECK(fz.srv.dispatch("c") == "T05thread:1;");  // stops at 0x1004
    CHECK(fz.emu.pc() == 0x1004);
    CHECK(fz.srv.dispatch("c") == "T05thread:1;");  // steps over, hits 0x100c
    CHECK(fz.emu.pc() == 0x100c);
    CHECK(fz.srv.dispatch("z01004,1") == "OK");
    CHECK(fz.srv.dispatch("z1100c,1") == "OK");
    CHECK(fz.srv.breakpointCount() == 0);
}

void testWatchpoints() {
    Fixture f(textA(), "progA-wp");
    CHECK(f.ok);
    // Z2 = write watchpoint, addr 0x2000 len 4.
    CHECK(f.srv.dispatch("Z22000,4") == "OK");
    // Standard watchpoint stop field: `watch:ADDR;` (single hex addr).
    CHECK(f.srv.dispatch("c") == "T05watch:2000;thread:1;");
    CHECK(f.srv.lastStopReason() == dc::GdbStopReason::Watchpoint);
    const dc::WatchHit* hit = f.srv.lastWatchHit();
    CHECK(hit != nullptr);
    CHECK(hit->watchAddr == 0x2000);
    CHECK(hit->write);
    CHECK(hit->pc == 0x1008);
    // Continue past it: lw at 0x100c is a READ — Z2 shouldn't refire,
    // program exits.
    CHECK(f.srv.dispatch("c") == "W00");
    // Read watchpoint Z3 would have fired on the lw.
    Fixture f2(textA(), "progA-wp2");
    CHECK(f2.ok);
    CHECK(f2.srv.dispatch("Z32000,4") == "OK");
    // Read watchpoint -> `rwatch:ADDR;` stop field.
    CHECK(f2.srv.dispatch("c") == "T05rwatch:2000;thread:1;");
    const dc::WatchHit* hit2 = f2.srv.lastWatchHit();
    CHECK(hit2 != nullptr && !hit2->write && hit2->pc == 0x100c);
    CHECK(f2.srv.dispatch("z32000,4") == "OK");
    // Access watchpoint Z4 fires on both the sw and the lw; the first
    // hit is the write at 0x1008 -> `awatch:ADDR;`.
    Fixture f3(textA(), "progA-wp3");
    CHECK(f3.ok);
    CHECK(f3.srv.dispatch("Z42000,4") == "OK");
    CHECK(f3.srv.dispatch("c") == "T05awatch:2000;thread:1;");
}

void testStepOverMode() {
    Fixture f(textB(), "progB-over");
    CHECK(f.ok);
    f.srv.setStepOverMode(true);
    // `s` on the jal at 0x1000 runs the whole call: lands at 0x1004.
    CHECK(f.srv.dispatch("s") == "T05thread:1;");
    CHECK(f.emu.pc() == 0x1004);
    CHECK(f.emu.reg(10) == 7);
    CHECK(f.srv.lastStopReason() == dc::GdbStopReason::Step);
    // Without stepOverMode, `s` is a single instruction.
    Fixture f2(textB(), "progB-step");
    CHECK(f2.ok);
    CHECK(f2.srv.dispatch("s") == "T05thread:1;");
    CHECK(f2.emu.pc() == 0x1010);  // stepped INTO the callee
    // The backend view's link-register stepOut agrees: inside the
    // callee (pc 0x1010, ra 0x1004) it runs to the return address.
    {
        dc::DebugRunResult r = f2.srv.debuggerBackend().stepOut();
        CHECK(r.rc == 0);
        CHECK(f2.emu.pc() == 0x1004);
        CHECK(f2.emu.reg(10) == 7);
    }
}

void testVContAndErrors() {
    Fixture f(textA(), "progA-vcont");
    CHECK(f.ok);
    CHECK(f.srv.dispatch("vCont;c") == "W00");
    CHECK(f.srv.exited());

    Fixture f2(textA(), "progA-vcont2");
    CHECK(f2.ok);
    CHECK(f2.srv.dispatch("vCont;s") == "T05thread:1;");
    CHECK(f2.emu.pc() == 0x1004);
    // Address-qualified resumes now set pc and run.
    CHECK(f2.srv.dispatch("vCont;c:1000") == "W00");
    CHECK(f2.srv.exited());
    Fixture f3(textA(), "progA-vcont3");
    CHECK(f3.ok);
    CHECK(f3.srv.dispatch("vCont;s:1000") == "T05thread:1;");
    CHECK(f3.emu.pc() == 0x1004);
    CHECK(f3.srv.dispatch("c1000") == "W00");           // c<addr>
    CHECK(f3.srv.exited());
    Fixture f4(textA(), "progA-vcont4");
    CHECK(f4.ok);
    CHECK(f4.srv.dispatch("s1000") == "T05thread:1;");  // s<addr>
    CHECK(f4.emu.pc() == 0x1004);
    CHECK(f4.srv.dispatch("C02") == "W00");             // sig ignored
    CHECK(f4.srv.exited());
    Fixture f5(textA(), "progA-vcont5");
    CHECK(f5.ok);
    CHECK(f5.srv.dispatch("S0b;1010") == "T05thread:1;");// S<sig>;<addr>
    CHECK(f5.emu.pc() == dc::kEmuHalt);
    Fixture f6(textA(), "progA-vcont6");
    CHECK(f6.ok);
    CHECK(f6.srv.dispatch("vCont;C05:1004") == "W00");  // sig+addr resume
    CHECK(f6.srv.exited());
    CHECK(f5.srv.dispatch("sxyz") == "E01");
    CHECK(f2.srv.dispatch("Z9,1000,4") == "E01");      // bad bp type
    CHECK(f2.srv.dispatch("z0") == "E01");             // malformed
    CHECK(f2.srv.dispatch("vCont;rx") == "E01");       // bad range
    CHECK(f2.srv.dispatch("vCont;t1") == "E01");       // t takes no arg

    // vCont per-action thread qualifiers: ":<tid>" for tids 1/0/-1 is
    // accepted and ignored (single-thread stub); other tids -> E01.
    Fixture f7(textA(), "progA-vcont7");
    CHECK(f7.ok);
    CHECK(f7.srv.dispatch("vCont;c:1000:1") == "W00");
    CHECK(f7.srv.exited());
    Fixture f8(textA(), "progA-vcont8");
    CHECK(f8.ok);
    CHECK(f8.srv.dispatch("vCont;s:1000:-1") == "T05thread:1;");
    CHECK(f8.emu.pc() == 0x1004);
    Fixture f9(textA(), "progA-vcont9");
    CHECK(f9.ok);
    CHECK(f9.srv.dispatch("vCont;C05:1004:1") == "W00");
    CHECK(f9.srv.exited());
    Fixture f10(textA(), "progA-vcont10");
    CHECK(f10.ok);
    CHECK(f10.srv.dispatch("vCont;c:1000:2") == "E01");   // bad tid
    CHECK(f10.srv.dispatch("vCont;r1000,100c:1") == "T05thread:1;");
    CHECK(f10.emu.pc() == 0x100c);
}

void testVContRangeAndStop() {
    // Program A pcs: 0x1000,0x1004,0x1008,0x100c,0x1010 then halt.
    Fixture f(textA(), "progA-range");
    CHECK(f.ok);
    // Range [0x1000,0x100c): steps 0x1000->0x1004->0x1008->0x100c, stops
    // when pc reaches the exclusive end.
    CHECK(f.srv.dispatch("vCont;r1000,100c") == "T05thread:1;");
    CHECK(f.emu.pc() == 0x100c);
    CHECK(f.srv.lastStopReason() == dc::GdbStopReason::Continue);
    // Empty range degenerates to a single step.
    CHECK(f.srv.dispatch("vCont;r100c,100c") == "T05thread:1;");
    CHECK(f.emu.pc() == 0x1010);
    // Range [0x1010,0x2000): the ret lands on kEmuHalt which is out of
    // range -> plain stop; the NEXT run command reports W00.
    CHECK(f.srv.dispatch("vCont;r1010,2000") == "T05thread:1;");
    CHECK(f.emu.pc() == dc::kEmuHalt);
    CHECK(f.srv.dispatch("c") == "W00");
    CHECK(f.srv.exited());

    // 't' action: stop reply without running.
    Fixture f2(textA(), "progA-vct");
    CHECK(f2.ok);
    CHECK(f2.srv.dispatch("vCont;t") == "T05thread:1;");
    CHECK(f2.emu.pc() == 0x1000);
    CHECK(f2.srv.dispatch("vCont;c;1") == "W00");  // thread-id suffix ok
    CHECK(f2.srv.exited());

    // Breakpoint inside the range still stops the range step.
    Fixture f3(textA(), "progA-rangebp");
    CHECK(f3.ok);
    CHECK(f3.srv.dispatch("Z01004,1") == "OK");
    CHECK(f3.srv.dispatch("vCont;r1000,1010") == "T05thread:1;");
    CHECK(f3.srv.lastStopReason() == dc::GdbStopReason::Breakpoint);
    CHECK(f3.emu.pc() == 0x1004);
}

void testQXfer() {
    Fixture f(textA(), "progA-xfer");
    CHECK(f.ok);
    // features annex: whole XML fits in one chunk -> 'l' reply.
    const std::string xml =
        f.srv.dispatch("qXfer:features:read:target.xml:0,fff");
    CHECK(xml.size() > 2 && xml[0] == 'l');
    CHECK(xml.find("riscv:rv32") != std::string::npos);
    CHECK(xml.find("org.gnu.gdb.riscv.cpu") != std::string::npos);
    CHECK(xml.find("name=\"pc\"") != std::string::npos);
    CHECK(xml.find("name=\"a0\"") != std::string::npos);
    CHECK(xml.find("name=\"zero\"") != std::string::npos);
    // 33 registers declared.
    size_t regCount = 0;
    for (size_t pos = 0; (pos = xml.find("<reg ", pos)) != std::string::npos;
         ++pos)
        ++regCount;
    CHECK(regCount == 33);
    // Chunked read: small window -> 'm' then 'l'.
    const std::string c1 =
        f.srv.dispatch("qXfer:features:read:target.xml:0,10");
    CHECK(c1.size() == 17 && c1[0] == 'm');  // 'm' + 16 bytes
    const std::string c2 =
        f.srv.dispatch("qXfer:features:read:target.xml:10,10");
    CHECK(c2.size() == 17 && c2[0] == 'm');
    // Offset past the end -> empty 'l' chunk.
    CHECK(f.srv.dispatch("qXfer:features:read:target.xml:fff0,10") == "l");
    // threads annex: GDB's real request uses an EMPTY object name.
    CHECK(f.srv.dispatch("qXfer:threads:read::0,fff") ==
          "l<threads><thread id=\"1\"/></threads>");
    CHECK(f.srv.dispatch("qXfer:threads:read:read:0,fff") ==
          "l<threads><thread id=\"1\"/></threads>");
    // qXfer:auxv:read before any argv layout: empty object ('l').
    CHECK(f.srv.dispatch("qXfer:auxv:read::0,fff") == "l");
    CHECK(f.srv.dispatch("qXfer:auxv:read:read:0,fff") == "l");
    // libraries annex: empty list (empty or "read" object).
    CHECK(f.srv.dispatch("qXfer:libraries:read::0,fff") == "l");
    CHECK(f.srv.dispatch("qXfer:libraries:read:read:0,fff") == "l");
    // exec-file annex: unsupported until setExecFile() supplies a path.
    CHECK(f.srv.dispatch("qXfer:exec-file:read:exec-file:0,fff") == "");
    f.srv.setExecFile("progA.elf");
    CHECK(f.srv.execFile() == "progA.elf");
    CHECK(f.srv.dispatch("qXfer:exec-file:read:exec-file:0,fff") ==
          "lprogA.elf");
    // Chunked: window smaller than the path.
    CHECK(f.srv.dispatch("qXfer:exec-file:read:exec-file:0,4") ==
          "mprog");
    CHECK(f.srv.dispatch("qXfer:exec-file:read:exec-file:4,a") ==
          "lA.elf");
    CHECK(f.srv.dispatch("qXfer:exec-file:read:exec-file:fff0,10") ==
          "l");
    // "read"/empty object names are also accepted.
    CHECK(f.srv.dispatch("qXfer:exec-file:read:read:0,fff") ==
          "lprogA.elf");
    // memory-map annex: ELF sections + private stack as <memory> elems.
    // Point execFile_ at a REAL file so the server can re-parse the
    // ELF for SHF_WRITE classification (rom vs ram).
    const char* mmElf = "gdbrsp_mm_fixture.elf";
    CHECK(writeFile(mmElf, makeElf(textA(), data16(0x11))));
    f.srv.setExecFile(mmElf);
    const std::string mm =
        f.srv.dispatch("qXfer:memory-map:read:memory-map:0,fff");
    std::remove(mmElf);
    CHECK(mm.size() > 2 && mm[0] == 'l');
    CHECK(mm.find("<memory-map>") != std::string::npos);
    CHECK(mm.find("type=\"ram\"") != std::string::npos);
    // .text has SHF_ALLOC|SHF_EXECINSTR but no SHF_WRITE -> rom;
    // .data (SHF_WRITE) and the private stack stay ram.
    CHECK(mm.find("type=\"rom\"") != std::string::npos);
    CHECK(mm.find("start=\"0x1000\"") != std::string::npos);   // .text
    CHECK(mm.find("start=\"0x2000\"") != std::string::npos);   // .data
    CHECK(mm.find("start=\"0x7ff00000\"") != std::string::npos);  // stack
    CHECK(f.srv.dispatch("qXfer:osdata:read:processes:0,fff") == "");
    // Signal packets.
    CHECK(f.srv.dispatch("QPassSignals:05;0b") == "OK");
    CHECK(f.srv.dispatch("QPassSignals") == "OK");
    CHECK(f.srv.dispatch("qFatalSignals") == "04,05,0b");
    // Malformed range -> E01.
    CHECK(f.srv.dispatch("qXfer:features:read:target.xml:xyz") == "E01");
    CHECK(f.srv.dispatch("qXfer:features:read") == "");
    // Misc query additions.
    CHECK(f.srv.dispatch("qThreadExtraInfo,1").size() == 56);  // hex str
    CHECK(f.srv.dispatch("qThreadExtraInfo,1").substr(0, 8) == "72697363");
    CHECK(f.srv.dispatch("qThreadExtraInfo,0") ==
          f.srv.dispatch("qThreadExtraInfo,1"));   // wildcard tid ok
    CHECK(f.srv.dispatch("qThreadExtraInfo,2") == "");  // unknown tid
    // vCtrlC -> stop reply; vKill -> OK + killed.
    CHECK(f.srv.dispatch("vCtrlC") == "T05thread:1;");
    CHECK(f.srv.dispatch("vKill") == "OK");
    CHECK(f.srv.killed());
}

void testReverseStep() {
    Fixture f(textA(), "progA-rev");
    CHECK(f.ok);
    // qSupported negotiates reverse debugging and starts the trace.
    const std::string sup = f.srv.dispatch("qSupported");
    CHECK(sup.find("ReverseStep+") != std::string::npos);
    CHECK(sup.find("ReverseContinue+") != std::string::npos);
    CHECK(f.srv.reverseEnabled());
    CHECK(f.emu.tracing());
    CHECK(f.emu.traceMode() == dc::TraceMode::WritesOnly);
    // Malformed/unknown reverse-ish packets.
    CHECK(f.srv.dispatch("b") == "");
    CHECK(f.srv.dispatch("bsx") == "");
    CHECK(f.srv.dispatch("bc ") == "");
    // Run to exit, then walk back one instruction at a time.
    CHECK(f.srv.dispatch("c") == "W00");
    CHECK(f.emu.pc() == dc::kEmuHalt);
    // bs undoes jalr@0x1010 -> pc back at the ret insn, pre-state.
    CHECK(f.srv.dispatch("bs") == "T05thread:1;");
    CHECK(f.emu.pc() == 0x1010);
    CHECK(f.srv.lastStopReason() == dc::GdbStopReason::Step);
    CHECK(f.emu.reg(10) == 42);  // a0 survives (addi still "executed")
    // bs undoes lw@0x100c.
    CHECK(f.srv.dispatch("bs") == "T05thread:1;");
    CHECK(f.emu.pc() == 0x100c);
    // bs undoes sw@0x1008 -> the store is reverted to seed bytes.
    CHECK(f.srv.dispatch("bs") == "T05thread:1;");
    CHECK(f.emu.pc() == 0x1008);
    uint64_t v = 0;
    CHECK(f.emu.readMem(0x2000, 4, v));
    CHECK(v == 0x14131211u);  // data16(0x11) seed, sw undone
    CHECK(f.emu.reg(11) == 0x2000);  // a1 still live
    // bs undoes lui@0x1004 -> a1 cleared.
    CHECK(f.srv.dispatch("bs") == "T05thread:1;");
    CHECK(f.emu.pc() == 0x1004);
    CHECK(f.emu.reg(11) == 0);
    // bs undoes addi@0x1000 -> back at the entry state.
    CHECK(f.srv.dispatch("bs") == "T05thread:1;");
    CHECK(f.emu.pc() == 0x1000);
    CHECK(f.emu.steps() == 0);
    CHECK(f.emu.reg(10) == 0);
    // One more bs runs off the beginning of the replay log.
    CHECK(f.srv.dispatch("bs") == "T05replaylog:begin;thread:1;");
    CHECK(f.srv.lastStopReason() == dc::GdbStopReason::ReplayEnd);
    // Forward stepping from the base re-records the trace.
    CHECK(f.srv.dispatch("s") == "T05thread:1;");
    CHECK(f.emu.pc() == 0x1004);
    CHECK(f.emu.tracing());
}

void testReverseContinue() {
    // Breakpoint: bc rewinds until the bp pc in pre-instruction state.
    Fixture f(textA(), "progA-bc");
    CHECK(f.ok);
    f.srv.dispatch("qSupported");
    CHECK(f.srv.dispatch("Z01008,1") == "OK");  // bp at the sw
    CHECK(f.srv.dispatch("c") == "T05thread:1;");
    CHECK(f.emu.pc() == 0x1008);
    CHECK(f.srv.dispatch("s") == "T05thread:1;");  // execute sw -> 0x100c
    CHECK(f.srv.dispatch("c") == "W00");
    // bc: undo jalr, lw, then stop at bp 0x1008 (sw undone -> seed mem).
    CHECK(f.srv.dispatch("bc") == "T05thread:1;");
    CHECK(f.srv.lastStopReason() == dc::GdbStopReason::Breakpoint);
    CHECK(f.emu.pc() == 0x1008);
    uint64_t v = 0;
    CHECK(f.emu.readMem(0x2000, 4, v));
    CHECK(v == 0x14131211u);
    // bc again runs off the log begin.
    CHECK(f.srv.dispatch("bc") == "T05replaylog:begin;thread:1;");
    CHECK(f.srv.lastStopReason() == dc::GdbStopReason::ReplayEnd);
    CHECK(f.emu.pc() == 0x1000);
    CHECK(f.emu.steps() == 0);

    // Write watchpoint: bc/bs report the RESTORED old value.
    Fixture f2(textA(), "progA-bcwp");
    CHECK(f2.ok);
    f2.srv.dispatch("qSupported");
    CHECK(f2.srv.dispatch("Z22000,4") == "OK");
    CHECK(f2.srv.dispatch("c") == "T05watch:2000;thread:1;");
    // Forward stop: sw executed, a0=42 stored at 0x2000.
    CHECK(f2.emu.pc() == 0x100c);
    CHECK(f2.emu.readMem(0x2000, 4, v));
    CHECK(v == 42);
    // bs undoes the sw: watch hit synthesized with oldValue = seed.
    CHECK(f2.srv.dispatch("bs") == "T05watch:2000;thread:1;");
    CHECK(f2.srv.lastStopReason() == dc::GdbStopReason::Watchpoint);
    const dc::WatchHit* hit = f2.srv.lastWatchHit();
    CHECK(hit != nullptr);
    CHECK(hit->watchAddr == 0x2000);
    CHECK(hit->write);
    CHECK(hit->pc == 0x1008);
    CHECK(hit->value == 0x14131211u);  // restored OLD value, not 42
    CHECK(f2.emu.pc() == 0x1008);
    CHECK(f2.emu.readMem(0x2000, 4, v));
    CHECK(v == 0x14131211u);
    // Read watchpoints cannot fire in reverse (no undo data for reads).
    Fixture f3(textA(), "progA-bcrw");
    CHECK(f3.ok);
    f3.srv.dispatch("qSupported");
    CHECK(f3.srv.dispatch("Z32000,4") == "OK");
    CHECK(f3.srv.dispatch("c") == "T05rwatch:2000;thread:1;");  // lw hit
    CHECK(f3.emu.pc() == 0x1010);
    // bs undoes the lw: no synthesized hit -> plain step stop.
    CHECK(f3.srv.dispatch("bs") == "T05thread:1;");
    CHECK(f3.srv.lastStopReason() == dc::GdbStopReason::Step);
    CHECK(f3.emu.pc() == 0x100c);
}

void testRewindTo() {
    Fixture f(textA(), "progA-rwto");
    CHECK(f.ok);
    f.srv.dispatch("qSupported");
    CHECK(f.srv.dispatch("c") == "W00");
    // rewindTo lands in the pre-instruction state at the pc: undoing
    // jalr/lw/sw leaves pc=0x1008 with a0/a1 set and seed memory.
    CHECK(f.emu.rewindTo(0x1008));
    CHECK(f.emu.pc() == 0x1008);
    CHECK(f.emu.steps() == 2);
    CHECK(f.emu.reg(10) == 42);
    CHECK(f.emu.reg(11) == 0x2000);
    uint64_t v = 0;
    CHECK(f.emu.readMem(0x2000, 4, v));
    CHECK(v == 0x14131211u);
    // No record ran at 0x9999 -> false, state untouched.
    CHECK(!f.emu.rewindTo(0x9999));
    CHECK(f.emu.pc() == 0x1008);
    // Trace base pc rewinds fully.
    CHECK(f.emu.rewindTo(0x1000));
    CHECK(f.emu.pc() == 0x1000);
    CHECK(f.emu.steps() == 0);
}

void testArgsAndVRun() {
    Fixture f(textA(), "progA-args");
    CHECK(f.ok);
    f.srv.setExecFile("progA.elf");
    const uint32_t sp0 = f.emu.reg(2);
    CHECK(sp0 != 0);
    // A packets: (arglen,argnum,arghex) triples, all hex. Per the RSP
    // spec each packet sets ONE argv element and packets accumulate —
    // GDB sends one per argument.
    // argv[0]="prog" (4 bytes), argv[1]="hi there" (8 bytes).
    CHECK(f.srv.dispatch("A4,0,70726f67") == "OK");
    CHECK(f.srv.argv().size() == 1);
    CHECK(f.srv.argv()[0] == "prog");
    CHECK(f.srv.dispatch("A8,1,6869207468657265") == "OK");
    CHECK(f.srv.argv().size() == 2);
    CHECK(f.srv.argv()[1] == "hi there");
    // The collected argv was laid out on the stack and mapped to the
    // argument registers: a0 = argc = 2, a1 = &argv[0], sp below the
    // block, a2..a7 cleared.
    CHECK(f.emu.reg(10) == 2);                    // a0 = argc
    CHECK(f.emu.reg(11) != 0 && f.emu.reg(11) < sp0);  // a1 = argv ptr
    CHECK(f.emu.reg(2) < sp0);                    // sp moved below block
    CHECK(f.emu.reg(12) == 0 && f.emu.reg(17) == 0);  // a2..a7 = 0
    // argv[0] pointer -> "prog\0", argv[1] -> "hi there\0", argv[2] NULL.
    uint64_t p0 = 0, p1 = 0, p2 = 0, argc = 0;
    CHECK(f.emu.readMem(f.emu.reg(11), 4, p0));
    CHECK(f.emu.readMem(f.emu.reg(11) + 4, 4, p1));
    CHECK(f.emu.readMem(f.emu.reg(11) + 8, 4, p2));
    CHECK(f.emu.readMem(f.emu.reg(2), 4, argc));
    CHECK(argc == 2);
    CHECK(p2 == 0);
    CHECK(p0 != 0 && p1 != 0);
    char buf[16] = {};
    uint64_t w = 0;
    CHECK(f.emu.readMem(p0, 4, w));
    std::memcpy(buf, &w, 4);
    CHECK(std::string(buf) == "prog");
    buf[0] = buf[1] = buf[2] = buf[3] = 0;
    CHECK(f.emu.readMem(p1, 4, w));
    std::memcpy(buf, &w, 4);
    CHECK(std::string(buf) == "hi t");
    CHECK(f.emu.readMem(p1 + 4, 4, w));
    std::memcpy(buf + 4, &w, 4);
    CHECK(std::string(buf) == "hi there");
    // auxv on the stack: pairs begin right after
    // [argc][argv0..1][NULL][envp NULL] — a1 = base+4, so auxv is at
    // a1 + 8 + 4*argc bytes. ELF32 pairs are (type,value) u32s:
    // AT_PHDR(3), AT_PHENT(4), AT_PHNUM(5), AT_PAGESZ(6),
    // AT_ENTRY(9), AT_RANDOM(25), AT_NULL(0). The fixture ELF has no
    // program headers, so PHDR/PHENT/PHNUM are 0; entry is 0x1000.
    const uint32_t auxv = f.emu.reg(11) + 8 + 4 * 2;
    CHECK(readU32(f.emu, auxv + 0) == 3);    // AT_PHDR
    CHECK(readU32(f.emu, auxv + 4) == 0);    //   = 0 (no phdrs)
    CHECK(readU32(f.emu, auxv + 8) == 4);    // AT_PHENT
    CHECK(readU32(f.emu, auxv + 16) == 5);   // AT_PHNUM
    CHECK(readU32(f.emu, auxv + 24) == 6);   // AT_PAGESZ
    CHECK(readU32(f.emu, auxv + 28) == 0x1000);
    CHECK(readU32(f.emu, auxv + 32) == 9);   // AT_ENTRY
    CHECK(readU32(f.emu, auxv + 36) == 0x1000);
    CHECK(readU32(f.emu, auxv + 40) == 25);  // AT_RANDOM
    const uint32_t rndAddr = readU32(f.emu, auxv + 44);
    CHECK(rndAddr != 0 && (rndAddr & 15) == 0);
    CHECK(readU32(f.emu, auxv + 48) == 0);   // AT_NULL
    CHECK(readU32(f.emu, auxv + 52) == 0);
    // AT_RANDOM points at a readable 16-byte block on the stack.
    CHECK(f.emu.readMem(rndAddr, 4, w));
    CHECK(f.emu.readMem(rndAddr + 12, 4, w));
    // qXfer:auxv:read serves the same pairs as raw binary ('l' + 56
    // bytes; '}'-escaped framing bytes decoded by unescapeRsp).
    {
        const std::string av = unescapeRsp(
            f.srv.dispatch("qXfer:auxv:read::0,fff"));
        CHECK(av.size() == 57 && av[0] == 'l');
        CHECK(av.substr(1, 8) ==
              std::string("\x03\x00\x00\x00\x00\x00\x00\x00", 8));
        CHECK(av.substr(1 + 24, 8) ==
              std::string("\x06\x00\x00\x00\x00\x10\x00\x00", 8));
        CHECK(av.substr(1 + 48, 8) == std::string(8, '\0'));
        // Chunked read honors 'm'/'l' boundaries (offsets are bytes).
        const std::string c1 =
            f.srv.dispatch("qXfer:auxv:read::0,10");
        CHECK(c1.size() >= 11 && c1[0] == 'm');
        CHECK(unescapeRsp(c1.substr(1)) ==
              unescapeRsp(av.substr(1, 16)));
        CHECK(f.srv.dispatch("qXfer:auxv:read::fff0,10") == "l");
    }
    // Sparse argnum grows the vector; entries ACCUMULATE across
    // packets (holes become empty strings, counted in argc).
    CHECK(f.srv.dispatch("A1,3,41") == "OK");
    CHECK(f.srv.argv().size() == 4);
    CHECK(f.srv.argv()[3] == "A");
    CHECK(f.srv.dispatch("A1,0,42") == "OK");
    CHECK(f.srv.argv().size() == 4);       // accumulate, not replace
    CHECK(f.srv.argv()[0] == "B");
    CHECK(f.srv.argv()[3] == "A");
    CHECK(f.emu.reg(10) == 4);              // argc includes the holes
    // Malformed variants: rejected, stored argv untouched.
    CHECK(f.srv.dispatch("A1,0,zz") == "E01");     // bad hex
    CHECK(f.srv.dispatch("A1,0") == "E01");        // missing field
    CHECK(f.srv.argv()[0] == "B");
    // Bare `A` clears the stored argv and zeroes a0/a1 — and drops the
    // auxv annex payload with it.
    CHECK(f.srv.dispatch("A") == "OK");
    CHECK(f.srv.argv().empty());
    CHECK(f.emu.reg(10) == 0);
    CHECK(f.emu.reg(11) == 0);
    CHECK(f.srv.dispatch("qXfer:auxv:read::0,fff") == "l");

    // vRun: empty filename re-runs the last reset() target.
    CHECK(f.srv.dispatch("c") == "W00");
    CHECK(f.srv.exited());
    CHECK(f.srv.dispatch("vRun;") == "T05thread:1;");
    CHECK(!f.srv.exited());
    CHECK(f.emu.pc() == 0x1000);
    CHECK(f.srv.dispatch("c") == "W00");
    // Filename matching execFile_ also re-runs; hex-encoded. The
    // filename becomes argv[0] (argc=1) for this invocation.
    CHECK(f.srv.dispatch("vRun;70726f67412e656c66") == "T05thread:1;");
    CHECK(f.emu.pc() == 0x1000);
    CHECK(f.srv.argv().size() == 1 && f.srv.argv()[0] == "progA.elf");
    CHECK(f.emu.reg(10) == 1);              // argc = 1
    // vRun with arguments: file;arg1;arg2 -> argv = {file, arg1, arg2}.
    CHECK(f.srv.dispatch("vRun;70726f67412e656c66;61;62") ==
          "T05thread:1;");
    CHECK(f.srv.argv().size() == 3);
    CHECK(f.srv.argv()[0] == "progA.elf");
    CHECK(f.srv.argv()[1] == "a");
    CHECK(f.srv.argv()[2] == "b");
    CHECK(f.emu.reg(10) == 3);
    // A different filename cannot be loaded -> unsupported.
    CHECK(f.srv.dispatch("vRun;6f746865722e656c66") == "");
    // Non-hex filename -> E01.
    CHECK(f.srv.dispatch("vRun;zz") == "E01");
    CHECK(f.srv.dispatch("vRun") == "");           // no ';' -> unsupported
}

void testAuxvPhdr() {
    // Fixture WITH program headers served as a real exec-file: the
    // server must resolve AT_PHDR to the phdr table's vaddr
    // (0x800 + e_phoff 52 = 0x834), PHENT=32, PHNUM=3 — and AT_ENTRY
    // to e_entry 0x1000 — both on the stack and in the annex.
    const auto elfBytes = makeElf(textA(), data16(0x11), true);
    const char* elfPath = "gdbrsp_phdr_fixture.elf";
    CHECK(writeFile(elfPath, elfBytes));
    dc::Emulator emu;
    CHECK(loadEmu(elfBytes, emu, "progA-phdr"));
    NullTransport io;
    dc::GdbRspServer srv(io, emu);
    srv.reset(0x1000);
    srv.setExecFile(elfPath);
    CHECK(srv.dispatch("A4,0,70726f67") == "OK");   // argv[0]="prog"
    const uint32_t auxv = emu.reg(11) + 8 + 4;      // argc == 1
    CHECK(readU32(emu, auxv + 0) == 3);    // AT_PHDR
    CHECK(readU32(emu, auxv + 4) == 0x834);
    CHECK(readU32(emu, auxv + 8) == 4);    // AT_PHENT
    CHECK(readU32(emu, auxv + 12) == 32);
    CHECK(readU32(emu, auxv + 16) == 5);   // AT_PHNUM
    CHECK(readU32(emu, auxv + 20) == 3);
    CHECK(readU32(emu, auxv + 24) == 6);   // AT_PAGESZ
    CHECK(readU32(emu, auxv + 28) == 0x1000);
    CHECK(readU32(emu, auxv + 32) == 9);   // AT_ENTRY
    CHECK(readU32(emu, auxv + 36) == 0x1000);
    CHECK(readU32(emu, auxv + 40) == 25);  // AT_RANDOM
    // The annex carries the same first pair: type 3, value 0x834.
    const std::string av = unescapeRsp(
        srv.dispatch("qXfer:auxv:read::0,fff"));
    CHECK(av.size() == 57 && av[0] == 'l');
    CHECK(av[1] == '\x03');
    const uint32_t phdrVal =
        static_cast<unsigned char>(av[5]) |
        (static_cast<unsigned char>(av[6]) << 8) |
        (static_cast<unsigned char>(av[7]) << 16) |
        (static_cast<unsigned char>(av[8]) << 24);
    CHECK(phdrVal == 0x834);
    std::remove(elfPath);
}

void testQCmd() {
    Fixture f(textA(), "progA-qcmd");
    CHECK(f.ok);
    auto qcmd = [&](const std::string& cmd) {
        return fromHex(f.srv.dispatch("qRcmd," + toHex(cmd)));
    };
    // help lists the command set.
    const std::string help = qcmd("help");
    CHECK(help.find("freg") != std::string::npos);
    CHECK(help.find("setcsr") != std::string::npos);
    // f-registers start cleared; setfreg writes raw 64-bit patterns.
    CHECK(qcmd("freg 3") == "0000000000000000\n");
    CHECK(qcmd("setfreg 3 0xdeadbeef12345678") ==
          "deadbeef12345678\n");
    CHECK(f.emu.freg(3) == 0xdeadbeef12345678ull);
    CHECK(qcmd("freg 3") == "deadbeef12345678\n");
    CHECK(qcmd("setfreg 3 0xdeadbeef") == "00000000deadbeef\n");
    // CSRs: mstatus (0x300) is writable; cycle (0xc00) reads the step
    // counter and ignores writes.
    CHECK(qcmd("csr 0x300") == "00000000\n");
    CHECK(qcmd("setcsr 0x300 0x1800") == "00001800\n");
    CHECK(f.emu.csr(0x300) == 0x1800);
    CHECK(qcmd("csr 0xc00") == "00000000\n");   // steps == 0 at entry
    f.srv.dispatch("s");
    CHECK(qcmd("csr 0xc00") == "00000001\n");   // one step executed
    CHECK(qcmd("setcsr 0xc00 0x99") == "00000001\n");  // write ignored
    // Errors: bad index/address, unknown command, bad packet hex.
    CHECK(qcmd("freg 32").find("error:") == 0);
    CHECK(qcmd("csr 0x1000").find("error:") == 0);
    CHECK(qcmd("bogus").find("error:") == 0);
    CHECK(f.srv.dispatch("qRcmd,zz") == "E01");   // bad hex payload
    CHECK(f.srv.dispatch("qRcmd,") == "E01");     // empty command
}

void testFaults() {
    // SIGSEGV (Tb): fetch fault — pc set to an unmapped address.
    Fixture f(textA(), "progA-fault-fetch");
    CHECK(f.ok);
    CHECK(f.srv.dispatch("P20=00300000") == "OK");  // pc = unmapped
    CHECK(f.srv.dispatch("s") == "Tbthread:1;");
    CHECK(f.srv.lastStopReason() == dc::GdbStopReason::Fault);
    CHECK(f.srv.dispatch("?") == "Tbthread:1;");   // '?' re-reports it

    // SIGSEGV (Tb): data fault — lw a2,0(a1) at 0x100c with a1 unmapped.
    Fixture f2(textA(), "progA-fault-data");
    CHECK(f2.ok);
    CHECK(f2.srv.dispatch("P20=0c100000") == "OK");  // pc -> the lw
    CHECK(f2.srv.dispatch("P11=00300000") == "OK");  // a1 = unmapped
    CHECK(f2.srv.dispatch("s") == "Tbthread:1;");
    CHECK(f2.srv.lastStopReason() == dc::GdbStopReason::Fault);

    // SIGILL (T4): reserved 32-bit encoding 0xffffffff. The bytes are
    // planted in WRITABLE .data (debugger pokes into read-only .text
    // are refused — see testMemory) and pc is aimed there.
    Fixture f3(textA(), "progA-fault-ill32");
    CHECK(f3.ok);
    CHECK(f3.srv.dispatch(std::string("X2000,4:") +
                          std::string("\xff\xff\xff\xff", 4)) == "OK");
    CHECK(f3.srv.dispatch("P20=00200000") == "OK");  // pc -> the bad insn
    CHECK(f3.srv.dispatch("s") == "T4thread:1;");
    CHECK(f3.srv.lastStopReason() == dc::GdbStopReason::Fault);
    CHECK(f3.srv.dispatch("?") == "T4thread:1;");

    // SIGILL (T4): reserved compressed halfword 0x0000 (c.unimp).
    Fixture f4(textA(), "progA-fault-cill");
    CHECK(f4.ok);
    CHECK(f4.srv.dispatch(std::string("X2000,2:") +
                          std::string("\x00\x00", 2)) == "OK");
    CHECK(f4.srv.dispatch("P20=00200000") == "OK");
    CHECK(f4.srv.dispatch("s") == "T4thread:1;");
    CHECK(f4.srv.lastStopReason() == dc::GdbStopReason::Fault);

    // 'F' fault-reply packet: the sig/addr head is accepted and any
    // ';'-separated regnum=value fields are applied like P writes.
    Fixture f5(textA(), "progA-freply");
    CHECK(f5.ok);
    CHECK(f5.srv.dispatch("F4b0;A=2a000000;20=04100000") == "OK");
    CHECK(f5.emu.reg(10) == 0x2a);   // a0
    CHECK(f5.emu.pc() == 0x1004);    // pc (reg 32)
    CHECK(f5.srv.dispatch("F4b0") == "OK");        // sig/addr only
    CHECK(f5.srv.dispatch("F") == "E01");          // empty -> error
    CHECK(f5.srv.dispatch("F4b0;A=zz") == "E01");  // bad hex value
    CHECK(f5.srv.dispatch("F4b0;21=00000001") == "E01");  // reg >= 33
    CHECK(f5.srv.dispatch("F4b0;A") == "E01");     // no '='
    CHECK(f5.srv.dispatch("Fzz") == "E01");        // non-hex head junk
}

void testKillDetach() {
    Fixture f(textA(), "progA-kill");
    CHECK(f.ok);
    CHECK(f.srv.dispatch("k") == "OK");
    CHECK(f.srv.killed());
    Fixture f2(textA(), "progA-detach");
    CHECK(f2.ok);
    CHECK(f2.srv.dispatch("D") == "OK");
    CHECK(f2.srv.detached());
}

// ---- transport-level tests ---------------------------------------------------

void testPipeServe() {
    dc::Emulator emu;
    CHECK(loadEmu(makeElf(textA(), data16(0x11)), emu, "progA-pipe"));
    auto pipe = dc::GdbPipe::create();
    dc::GdbRspServer srv(*pipe.target, emu);
    int rc = -1;
    std::thread th([&] { rc = srv.serve(0x1000); });

    dc::GdbTransport& c = *pipe.client;
    // '?' status at entry.
    CHECK(roundTrip(c, "?") == "T05thread:1;");
    // Handshake + thread queries.
    CHECK(roundTrip(c, "qSupported").find("PacketSize=") == 0);
    CHECK(roundTrip(c, "qfThreadInfo") == "m1");
    // Breakpoint at the sw, then continue -> bp stop.
    CHECK(roundTrip(c, "Z01008,1") == "OK");
    CHECK(roundTrip(c, "c") == "T05thread:1;");
    CHECK(srv.lastStopReason() == dc::GdbStopReason::Breakpoint);
    // g: pc should be 0x1008 -> last 8 hex chars.
    const std::string g = roundTrip(c, "g");
    CHECK(g.size() == 264);
    CHECK(g.substr(256) == "08100000");  // pc = 0x1008 (LE bytes)
    // Memory read/write round trip.
    CHECK(roundTrip(c, "m2000,4") == "11121314");  // data16(0x11) seed
    CHECK(roundTrip(c, "M2000,2:dead") == "OK");
    CHECK(roundTrip(c, "m2000,2") == "dead");
    // Continue to exit.
    CHECK(roundTrip(c, "c") == "W00");
    CHECK(srv.exited());
    // Detach ends serve().
    CHECK(roundTrip(c, "D") == "OK");
    th.join();
    CHECK(rc == 0);
}

void testPipeMalformedAndEscapes() {
    dc::Emulator emu;
    CHECK(loadEmu(makeElf(textA(), data16(0x11)), emu, "progA-mal"));
    auto pipe = dc::GdbPipe::create();
    dc::GdbRspServer srv(*pipe.target, emu);
    std::thread th([&] { srv.serve(0x1000); });
    dc::GdbTransport& c = *pipe.client;

    // Bare escapes: '!' -> OK packet, '?' -> stop reply, Ctrl-C -> stop.
    sendRaw(c, "!");
    CHECK(readReply(c) == "OK");
    sendRaw(c, "?");
    CHECK(readReply(c) == "T05thread:1;");
    sendRaw(c, std::string(1, '\x03'));
    CHECK(readReply(c) == "T05thread:1;");

    // Bad checksum -> '-' NAK, then the corrected packet is answered.
    sendRaw(c, "$g#00");  // wrong csum for 'g' (real is 0x67)
    uint8_t nak = 0;
    CHECK(c.read(&nak, 1) && nak == '-');
    CHECK(roundTrip(c, "g").size() == 264);

    // `}` escape inside X binary data: payload byte 0x05 arrives as
    // `}` + (0x05 ^ 0x20) = `}` + '%'.
    // X2004,1:}<05^20>  -> writes 0x05 at 0x2004.
    std::string body = "X2004,1:}";
    body += static_cast<char>(0x05 ^ 0x20);
    CHECK(roundTrip(c, body) == "OK");
    CHECK(roundTrip(c, "m2004,1") == "05");

    // RLE: `m2000,4` encoded as m2 + `*0\x02` + ,4 ('0' x3).
    std::string rle = "m2*0";
    rle += static_cast<char>(2);
    rle += ",4";
    CHECK(roundTrip(c, rle) == "11121314");

    // Noise bytes before a packet are ignored.
    sendRaw(c, "\x00\x01\x02" + framePacket("qC"));
    CHECK(readReply(c) == "QC1");

    CHECK(roundTrip(c, "D") == "OK");
    th.join();
}

void testPipeKillAndEof() {
    // 'k' ends serve() with OK.
    {
        dc::Emulator emu;
        CHECK(loadEmu(makeElf(textA(), data16(0)), emu, "progA-killpipe"));
        auto pipe = dc::GdbPipe::create();
        dc::GdbRspServer srv(*pipe.target, emu);
        std::thread th([&] { srv.serve(0x1000); });
        CHECK(roundTrip(*pipe.client, "k") == "OK");
        th.join();
        CHECK(srv.killed());
    }
    // Transport EOF ends serve() with rc 1.
    {
        dc::Emulator emu;
        CHECK(loadEmu(makeElf(textA(), data16(0)), emu, "progA-eof"));
        auto pipe = dc::GdbPipe::create();
        dc::GdbRspServer srv(*pipe.target, emu);
        int rc = -1;
        std::thread th([&] { rc = srv.serve(0x1000); });
        pipe.client.reset();  // close -> target read fails
        th.join();
        CHECK(rc == 1);
    }
}

// ---- 64-bit adapter tests (Arm64GdbEmu / X64GdbEmu) ------------------------
//
// Raw-image fixtures: the engines take flat mapped regions (no ELF
// loader exists for them), so each fixture maps a tiny code page plus
// a private stack and resets at the code base.

// AArch64 program at 0x1000: movz x0, #42 ; ret (x30 = halt sentinel).
struct Arm64Fixture {
    NullTransport io;
    dc::Arm64Emu emu;
    dc::Arm64GdbEmu gad{emu};
    dc::GdbRspServer srv{io, gad};
    bool ok = false;
    Arm64Fixture() {
        const uint32_t insns[2] = {0xD2800540u, 0xD65F03C0u};  // movz; ret
        uint8_t code[8];
        for (int i = 0; i < 2; ++i)
            for (int j = 0; j < 4; ++j)
                code[i * 4 + j] =
                    static_cast<uint8_t>(insns[i] >> (8 * j));
        ok = emu.map(0x1000, code, sizeof(code)) &&
             emu.mapStack(0x70000000, 0x100000);
        if (ok) srv.reset(0x1000, {});
    }
};

// x86-64 program at 0x1000: xor eax,eax ; inc rax ; ret.
//   31 C0       xor eax, eax   (sets ZF)
//   48 FF C0    inc rax
//   C3          ret            ([rsp] = halt sentinel from reset)
struct X64Fixture {
    NullTransport io;
    dc::X64Emu emu;
    dc::X64GdbEmu xad{emu};
    dc::GdbRspServer srv{io, xad};
    bool ok = false;
    X64Fixture() {
        static const uint8_t code[] = {0x31, 0xC0, 0x48, 0xFF, 0xC0, 0xC3};
        ok = emu.map(0x1000, code, sizeof(code)) &&
             emu.mapStack(0x70000000, 0x100000);
        if (ok) srv.reset(0x1000, {});
    }
};

void testArm64Stub() {
    Arm64Fixture f;
    CHECK(f.ok);
    CHECK(f.srv.dispatch("?") == "T05thread:1;");

    // g: 34 regs — 33 x 8B + pstate 4B = 268B = 536 hex chars.
    const std::string g = f.srv.dispatch("g");
    CHECK(g.size() == 536);
    CHECK(g.substr(0, 16) == "0000000000000000");        // x0
    CHECK(g.substr(32 * 16, 16) == "0010000000000000");   // pc = 0x1000
    CHECK(g.substr(33 * 16, 8) == "00000000");            // pstate
    // sp is reg 31 — compare the g-blob field against p31 for
    // consistency (the exact stack-top value is engine-defined).
    CHECK(g.substr(31 * 16, 16) == f.srv.dispatch("p1f"));  // reg 31 = sp
    CHECK(f.emu.sp() != 0);

    // p/P single-reg access (64-bit LE fields).
    CHECK(f.srv.dispatch("p0") == "0000000000000000");    // x0
    CHECK(f.srv.dispatch("p20") == "0010000000000000");   // pc (reg 32)
    CHECK(f.srv.dispatch("p21") == "00000000");           // pstate (reg 33)
    CHECK(f.srv.dispatch("p22") == "E01");                // out of range
    CHECK(f.srv.dispatch("P0=2a00000000000000") == "OK"); // x0 = 0x2a
    CHECK(f.srv.dispatch("p0") == "2a00000000000000");
    // pstate roundtrip: bit 28 (V) -> hex value 0x10000000 -> LE "00000010".
    CHECK(f.srv.dispatch("P21=00000010") == "OK");
    CHECK(f.srv.dispatch("p21") == "00000010");

    // Target XML generated from regDesc().
    const std::string xml = f.srv.dispatch("qXfer:features:read::0,fff");
    CHECK(xml.size() > 1);
    CHECK(xml.find("aarch64") != std::string::npos);
    CHECK(xml.find("x0") != std::string::npos);
    CHECK(xml.find("pstate") != std::string::npos);

    // Unsupported-on-64-bit packets decline cleanly. bs/bc ARE
    // supported (Arm64Emu delta trace) but with no history yet they
    // report the start of the replay log.
    CHECK(f.srv.dispatch("Z2000,4") == "");   // watchpoints: RV32 only
    CHECK(f.srv.dispatch("bs") == "T05replaylog:begin;thread:1;");
    CHECK(f.srv.dispatch("qRcmd,zz") == "E01");
    const std::string sup = f.srv.dispatch("qSupported");
    CHECK(sup.find("ReverseStep+") != std::string::npos);
    CHECK(sup.find("ReverseContinue+") != std::string::npos);

    // Step the movz, then continue through ret -> halt.
    CHECK(f.srv.dispatch("s") == "T05thread:1;");
    CHECK(f.srv.dispatch("p0") == "2a00000000000000");  // x0 = 42
    CHECK(f.srv.dispatch("c") == "W00");
    CHECK(f.srv.exited());
}

void testX64Stub() {
    X64Fixture f;
    CHECK(f.ok);
    CHECK(f.srv.dispatch("?") == "T05thread:1;");

    // g: 56 regs / 532 bytes = 1064 hex chars.
    const std::string g = f.srv.dispatch("g");
    CHECK(g.size() == 1064);
    CHECK(g.substr(0, 16) == "0000000000000000");        // rax
    // rip = reg 16 -> hex offset 16*16 = 256.
    CHECK(g.substr(256, 16) == "0010000000000000");      // rip = 0x1000
    // xmm0 = reg 39 -> offset 39*16 = 624, 32 hex chars.
    CHECK(g.substr(624, 32) ==
          "00000000000000000000000000000000");

    CHECK(f.srv.dispatch("p0") == "0000000000000000");   // rax
    CHECK(f.srv.dispatch("p10") == "0010000000000000");  // rip (reg 16)
    CHECK(f.srv.dispatch("p27") ==
          "00000000000000000000000000000000");           // xmm0 (reg 39)
    CHECK(f.srv.dispatch("P0=2a00000000000000") == "OK");
    CHECK(f.srv.dispatch("p0") == "2a00000000000000");
    // xmm0 write: 16 raw LE bytes -> same 32 hex chars back.
    CHECK(f.srv.dispatch("P27=000102030405060708090a0b0c0d0e0f") == "OK");
    CHECK(f.srv.dispatch("p27") ==
          "000102030405060708090a0b0c0d0e0f");

    const std::string xml = f.srv.dispatch("qXfer:features:read::0,fff");
    CHECK(xml.find("x86-64") != std::string::npos);
    CHECK(xml.find("rax") != std::string::npos);
    CHECK(xml.find("xmm0") != std::string::npos);

    CHECK(f.srv.dispatch("Z2000,4") == "");
    // bs is supported (X64Emu delta trace); empty history -> replaylog.
    CHECK(f.srv.dispatch("bs") == "T05replaylog:begin;thread:1;");

    // Step xor eax,eax -> ZF=1 in eflags (reg 17).
    CHECK(f.srv.dispatch("s") == "T05thread:1;");
    // ZF=bit6 + PF=bit2 (result 0 has even parity) -> 0x44.
    CHECK(f.srv.dispatch("p11") == "44000000");
    // Continue: inc rax -> rax=1, ret -> halt.
    CHECK(f.srv.dispatch("c") == "W00");
    CHECK(f.srv.dispatch("p0") == "0100000000000000");  // rax = 1
    CHECK(f.srv.exited());
}

// bs/bc over the Arm64Emu delta trace: run to exit, walk back one
// insn at a time, verify regs/mem/pc/steps, then bc to a breakpoint.
void testArm64Reverse() {
    Arm64Fixture f;
    CHECK(f.ok);
    const std::string sup = f.srv.dispatch("qSupported");
    CHECK(sup.find("ReverseStep+") != std::string::npos);
    CHECK(sup.find("ReverseContinue+") != std::string::npos);
    CHECK(f.srv.reverseEnabled());
    CHECK(f.emu.tracing());
    CHECK(f.emu.traceCapacity() == 65536);
    CHECK(f.srv.dispatch("c") == "W00");
    CHECK(f.emu.pc() == dc::kArm64HaltPc);
    CHECK(f.emu.steps() == 2);

    // bs undoes ret -> pc at the ret insn (0x1004), x0 keeps 42.
    CHECK(f.srv.dispatch("bs") == "T05thread:1;");
    CHECK(f.srv.lastStopReason() == dc::GdbStopReason::Step);
    CHECK(f.emu.pc() == 0x1004);
    CHECK(f.emu.x(0) == 42);
    // bs undoes movz -> entry state.
    CHECK(f.srv.dispatch("bs") == "T05thread:1;");
    CHECK(f.emu.pc() == 0x1000);
    CHECK(f.emu.x(0) == 0);
    CHECK(f.emu.steps() == 0);
    // One more bs runs off the beginning of the replay log.
    CHECK(f.srv.dispatch("bs") == "T05replaylog:begin;thread:1;");
    CHECK(f.srv.lastStopReason() == dc::GdbStopReason::ReplayEnd);

    // Forward re-records the trace; bc stops at a breakpoint.
    CHECK(f.srv.dispatch("s") == "T05thread:1;");   // movz -> 0x1004
    CHECK(f.srv.dispatch("s") == "T05thread:1;");   // ret  -> halt pc
    CHECK(f.srv.dispatch("c") == "W00");
    CHECK(f.srv.dispatch("Z01004,1") == "OK");      // bp at the ret insn
    // bc: undo ret -> pc 0x1004 hits the bp in pre-ret state.
    CHECK(f.srv.dispatch("bc") == "T05thread:1;");
    CHECK(f.srv.lastStopReason() == dc::GdbStopReason::Breakpoint);
    CHECK(f.emu.pc() == 0x1004);
    CHECK(f.emu.x(0) == 42);
    CHECK(f.emu.steps() == 1);
    // bc again runs off the log begin.
    CHECK(f.srv.dispatch("bc") == "T05replaylog:begin;thread:1;");
    CHECK(f.srv.lastStopReason() == dc::GdbStopReason::ReplayEnd);
    CHECK(f.emu.pc() == 0x1000);
    CHECK(f.emu.steps() == 0);
}

// bs/bc over the X64Emu delta trace (xor/inc/ret fixture).
void testX64Reverse() {
    X64Fixture f;
    CHECK(f.ok);
    const std::string sup = f.srv.dispatch("qSupported");
    CHECK(sup.find("ReverseStep+") != std::string::npos);
    CHECK(f.srv.reverseEnabled());
    CHECK(f.emu.tracing());
    CHECK(f.srv.dispatch("c") == "W00");
    CHECK(f.emu.pc() == dc::kX64HaltPc);
    CHECK(f.emu.steps() == 3);

    // bs undoes ret -> rip at ret (0x1005); rsp restored by the undo.
    CHECK(f.srv.dispatch("bs") == "T05thread:1;");
    CHECK(f.srv.lastStopReason() == dc::GdbStopReason::Step);
    CHECK(f.emu.pc() == 0x1005);
    CHECK(f.emu.reg(1) == 1);            // rax
    // bs undoes inc -> rax = 0.
    CHECK(f.srv.dispatch("bs") == "T05thread:1;");
    CHECK(f.emu.pc() == 0x1002);
    CHECK(f.emu.reg(1) == 0);
    // bs undoes xor -> entry state, eflags back to 0.
    CHECK(f.srv.dispatch("bs") == "T05thread:1;");
    CHECK(f.emu.pc() == 0x1000);
    CHECK(f.emu.steps() == 0);
    CHECK(f.srv.dispatch("p11") == "00000000");   // eflags reg 17
    CHECK(f.srv.dispatch("bs") == "T05replaylog:begin;thread:1;");
    CHECK(f.srv.lastStopReason() == dc::GdbStopReason::ReplayEnd);

    // bc to a breakpoint at the inc insn.
    CHECK(f.srv.dispatch("s") == "T05thread:1;");   // xor -> 0x1002
    CHECK(f.srv.dispatch("s") == "T05thread:1;");   // inc -> 0x1005
    CHECK(f.srv.dispatch("c") == "W00");
    CHECK(f.srv.dispatch("Z01002,1") == "OK");
    CHECK(f.srv.dispatch("bc") == "T05thread:1;");
    CHECK(f.srv.lastStopReason() == dc::GdbStopReason::Breakpoint);
    CHECK(f.emu.pc() == 0x1002);
    CHECK(f.emu.reg(1) == 0);            // inc undone
}

// RV64 program at 0x1000: addi a0, zero, 42 ; ret (ra = halt sentinel).
//   addi x10, x0, 42 -> (42<<20)|(10<<7)|0x13 = 0x02A00513
//   ret = jalr x0, 0(ra) = 0x00008067
struct Rv64Fixture {
    NullTransport io;
    dc::Rv64Emu emu;
    dc::Rv64GdbEmu rad{emu};
    dc::GdbRspServer srv{io, rad};
    bool ok = false;
    Rv64Fixture() {
        const uint32_t insns[2] = {0x02A00513u, 0x00008067u};
        uint8_t code[8];
        for (int i = 0; i < 2; ++i)
            for (int j = 0; j < 4; ++j)
                code[i * 4 + j] =
                    static_cast<uint8_t>(insns[i] >> (8 * j));
        ok = emu.map(0x1000, code, sizeof(code)) &&
             emu.mapStack(0x70000000, 0x100000);
        if (ok) srv.reset(0x1000, {});
    }
};

void testRv64Stub() {
    Rv64Fixture f;
    CHECK(f.ok);
    CHECK(f.srv.dispatch("?") == "T05thread:1;");

    // g: 33 regs x 8B = 264B = 528 hex chars.
    const std::string g = f.srv.dispatch("g");
    CHECK(g.size() == 528);
    CHECK(g.substr(0, 16) == "0000000000000000");        // zero (x0)
    CHECK(g.substr(1 * 16, 16) ==
          "0000ff7f00000000");                           // ra = halt pc
    CHECK(g.substr(2 * 16, 16) != "0000000000000000");   // sp primed
    CHECK(g.substr(32 * 16, 16) == "0010000000000000");  // pc = 0x1000

    // p/P single-reg access (64-bit LE fields). Reg indices match the
    // architectural x numbers: a0 = reg 10 -> "pA".
    CHECK(f.srv.dispatch("p0") == "0000000000000000");
    CHECK(f.srv.dispatch("pA") == "0000000000000000");   // a0
    CHECK(f.srv.dispatch("p20") == "0010000000000000");  // pc (reg 32)
    CHECK(f.srv.dispatch("p21") == "E01");               // out of range
    CHECK(f.srv.dispatch("PA=2a00000000000000") == "OK");
    CHECK(f.srv.dispatch("pA") == "2a00000000000000");
    // x0 writes are architecturally dropped.
    CHECK(f.srv.dispatch("P0=2a00000000000000") == "OK");
    CHECK(f.srv.dispatch("p0") == "0000000000000000");

    // Target XML generated from regDesc(): riscv:rv64 + ABI names.
    const std::string xml = f.srv.dispatch("qXfer:features:read::0,fff");
    CHECK(xml.size() > 1);
    CHECK(xml.find("riscv:rv64") != std::string::npos);
    CHECK(xml.find("a0") != std::string::npos);
    CHECK(xml.find("org.gnu.gdb.riscv.cpu") != std::string::npos);

    // Watchpoints are unsupported; bs IS supported (Rv64Emu delta
    // trace) but with no history yet it reports the start of the
    // replay log.
    CHECK(f.srv.dispatch("Z2000,4") == "");
    CHECK(f.srv.dispatch("bs") == "T05replaylog:begin;thread:1;");
    const std::string sup = f.srv.dispatch("qSupported");
    CHECK(sup.find("ReverseStep+") != std::string::npos);
    CHECK(sup.find("ReverseContinue+") != std::string::npos);

    // Step addi -> a0 = 42; continue through ret -> halt.
    CHECK(f.srv.dispatch("s") == "T05thread:1;");
    CHECK(f.srv.dispatch("pA") == "2a00000000000000");
    CHECK(f.srv.dispatch("c") == "W00");
    CHECK(f.srv.exited());
}

// bs/bc over the Rv64Emu delta trace (addi/ret fixture — same shape
// as testArm64Reverse).
void testRv64Reverse() {
    Rv64Fixture f;
    CHECK(f.ok);
    const std::string sup = f.srv.dispatch("qSupported");
    CHECK(sup.find("ReverseStep+") != std::string::npos);
    CHECK(sup.find("ReverseContinue+") != std::string::npos);
    CHECK(f.srv.reverseEnabled());
    CHECK(f.emu.tracing());
    CHECK(f.emu.traceCapacity() == 65536);
    CHECK(f.srv.dispatch("c") == "W00");
    CHECK(f.emu.pc() == dc::kRv64HaltPc);
    CHECK(f.emu.steps() == 2);

    // bs undoes ret -> pc at the ret insn (0x1004), a0 keeps 42.
    CHECK(f.srv.dispatch("bs") == "T05thread:1;");
    CHECK(f.srv.lastStopReason() == dc::GdbStopReason::Step);
    CHECK(f.emu.pc() == 0x1004);
    CHECK(f.emu.reg(10) == 42);
    // bs undoes addi -> entry state.
    CHECK(f.srv.dispatch("bs") == "T05thread:1;");
    CHECK(f.emu.pc() == 0x1000);
    CHECK(f.emu.reg(10) == 0);
    CHECK(f.emu.steps() == 0);
    // One more bs runs off the beginning of the replay log.
    CHECK(f.srv.dispatch("bs") == "T05replaylog:begin;thread:1;");
    CHECK(f.srv.lastStopReason() == dc::GdbStopReason::ReplayEnd);

    // Forward re-records the trace; bc stops at a breakpoint.
    CHECK(f.srv.dispatch("s") == "T05thread:1;");   // addi -> 0x1004
    CHECK(f.srv.dispatch("s") == "T05thread:1;");   // ret  -> halt pc
    CHECK(f.srv.dispatch("c") == "W00");
    CHECK(f.srv.dispatch("Z01004,1") == "OK");      // bp at the ret insn
    // bc: undo ret -> pc 0x1004 hits the bp in pre-ret state.
    CHECK(f.srv.dispatch("bc") == "T05thread:1;");
    CHECK(f.srv.lastStopReason() == dc::GdbStopReason::Breakpoint);
    CHECK(f.emu.pc() == 0x1004);
    CHECK(f.emu.reg(10) == 42);
    CHECK(f.emu.steps() == 1);
    // bc again runs off the log begin.
    CHECK(f.srv.dispatch("bc") == "T05replaylog:begin;thread:1;");
    CHECK(f.srv.lastStopReason() == dc::GdbStopReason::ReplayEnd);
    CHECK(f.emu.pc() == 0x1000);
    CHECK(f.emu.steps() == 0);
}

void testArm64Argv() {
    Arm64Fixture f;
    CHECK(f.ok);
    // `A` packet: arglen,argnum,arg(hex) — one argv element per packet.
    CHECK(f.srv.dispatch("A2,0,6869") == "OK");   // argv[0] = "hi"
    // 64-bit layout: argc/argv live on the stack only (sp -> block).
    const uint64_t sp = f.emu.sp();
    uint64_t v = 0;
    CHECK(f.emu.read(sp, 8, v));
    CHECK(v == 1);                                 // argc = 1
    CHECK(f.emu.read(sp + 8, 8, v));
    CHECK(v != 0);                                 // argv[0] pointer
    // auxv annex: 4 pairs x 16 bytes (PAGESZ/ENTRY/RANDOM/NULL) = 64B.
    const std::string aux = f.srv.dispatch("qXfer:auxv:read::0,fff");
    CHECK(aux.size() >= 65);                       // 'l' + 64 bytes
    CHECK(aux[0] == 'l');
    CHECK(f.srv.dispatch("c") == "W00");
}

}  // namespace

int main() {
    auto run = [](const char* name, void (*fn)()) {
        std::fprintf(stderr, "-- %s\n", name);
        fn();
    };
    run("handshake", testHandshakeAndThreads);
    run("regs", testRegs);
    run("memory", testMemory);
    run("step", testStepAndContinue);
    run("breakpoints", testBreakpoints);
    run("watchpoints", testWatchpoints);
    run("stepOver", testStepOverMode);
    run("vcont", testVContAndErrors);
    run("vcontRange", testVContRangeAndStop);
    run("qXfer", testQXfer);
    run("argsVRun", testArgsAndVRun);
    run("auxvPhdr", testAuxvPhdr);
    run("qcmd", testQCmd);
    run("reverseStep", testReverseStep);
    run("reverseContinue", testReverseContinue);
    run("rewindTo", testRewindTo);
    run("faults", testFaults);
    run("killdetach", testKillDetach);
    run("pipeServe", testPipeServe);
    run("pipeMalformed", testPipeMalformedAndEscapes);
    run("pipeKillEof", testPipeKillAndEof);
    run("arm64Stub", testArm64Stub);
    run("x64Stub", testX64Stub);
    run("arm64Reverse", testArm64Reverse);
    run("x64Reverse", testX64Reverse);
    run("arm64Argv", testArm64Argv);
    run("rv64Stub", testRv64Stub);
    run("rv64Reverse", testRv64Reverse);
    if (failures == 0) {
        std::printf("gdbrsp_tests: all checks passed\n");
        return 0;
    }
    std::fprintf(stderr, "gdbrsp_tests: %d failure(s)\n", failures);
    return 1;
}
