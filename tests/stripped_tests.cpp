// Unit tests for stripped-binary function discovery.
// This file is owned by the stripped-traversal workstream; add tests here,
// not in tests/tests.cpp. runStrippedTests() returns the failure count.
#include "dc/cfg.hpp"
#include "dc/elf.hpp"
#include "dc/ir.hpp"
#include "dc/riscv.hpp"

#include <cstdint>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <optional>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace {
int failures = 0;
#define CHECK(condition)                                                          \
    do {                                                                          \
        if (!(condition)) {                                                       \
            std::cerr << __FILE__ << ':' << __LINE__ << ": check failed: "        \
                      << #condition << "\n";                                      \
            ++failures;                                                           \
        }                                                                         \
    } while (false)

// --- Minimal hand-assembled ELF32 builder (no symtab: naturally stripped) ---

constexpr uint32_t RA = 1;
constexpr uint32_t T0 = 5;
constexpr uint32_t T1 = 6;
constexpr uint32_t A0 = 10;
constexpr uint32_t A1 = 11;

uint32_t addiW(uint32_t rd, uint32_t rs1, int imm) {
    return (static_cast<uint32_t>(imm & 0xfff) << 20) | (rs1 << 15) | (rd << 7) | 0x13;
}
uint32_t andiW(uint32_t rd, uint32_t rs1, int imm) {
    return (static_cast<uint32_t>(imm & 0xfff) << 20) | (rs1 << 15) | (7u << 12) | (rd << 7) | 0x13;
}
uint32_t slliW(uint32_t rd, uint32_t rs1, uint32_t shamt) {
    return (shamt << 20) | (rs1 << 15) | (1u << 12) | (rd << 7) | 0x13;
}
uint32_t luiW(uint32_t rd, uint32_t imm20) {
    return ((imm20 & 0xfffff) << 12) | (rd << 7) | 0x37;
}
uint32_t jalrW(uint32_t rd, uint32_t rs1, int imm = 0) {
    return (static_cast<uint32_t>(imm & 0xfff) << 20) | (rs1 << 15) | (rd << 7) | 0x67;
}
uint32_t addW(uint32_t rd, uint32_t rs1, uint32_t rs2) {
    return (rs2 << 20) | (rs1 << 15) | (rd << 7) | 0x33;
}
uint32_t retW() { return 0x00008067; }  // jalr x0, 0(ra)
uint32_t jalW(uint32_t rd, int imm) {
    const uint32_t u = static_cast<uint32_t>(imm) & 0x1fffff;
    return (((u >> 20) & 1) << 31) | (((u >> 1) & 0x3ff) << 21) |
           (((u >> 11) & 1) << 20) | (((u >> 12) & 0xff) << 12) | (rd << 7) | 0x6f;
}
uint32_t bltW(uint32_t rs1, uint32_t rs2, int imm) {
    const uint32_t u = static_cast<uint32_t>(imm) & 0x1fff;
    return (((u >> 12) & 1) << 31) | (((u >> 5) & 0x3f) << 25) | (rs2 << 20) |
           (rs1 << 15) | (4u << 12) | (((u >> 1) & 0xf) << 8) |
           (((u >> 11) & 1) << 7) | 0x63;
}
uint16_t cLi(uint32_t rd, int imm) {
    const uint32_t u = static_cast<uint32_t>(imm) & 0x3f;
    return static_cast<uint16_t>((0b010u << 13) | (((u >> 5) & 1) << 12) | (rd << 7) |
                                 ((u & 31) << 2) | 0b01);
}
uint16_t cAddi(uint32_t rd, int imm) {
    const uint32_t u = static_cast<uint32_t>(imm) & 0x3f;
    return static_cast<uint16_t>((0b000u << 13) | (((u >> 5) & 1) << 12) | (rd << 7) |
                                 ((u & 31) << 2) | 0b01);
}
uint16_t cJr(uint32_t rs1) {
    return static_cast<uint16_t>((0b100u << 13) | (rs1 << 7) | 0b10);
}
uint16_t cJal(int imm) {
    const uint32_t u = static_cast<uint32_t>(imm) & 0xfff;
    return static_cast<uint16_t>((0b001u << 13) | (((u >> 11) & 1) << 12) |
                                 (((u >> 4) & 1) << 11) | (((u >> 8) & 3) << 9) |
                                 (((u >> 10) & 1) << 8) | (((u >> 6) & 1) << 7) |
                                 (((u >> 7) & 1) << 6) | (((u >> 1) & 7) << 3) |
                                 (((u >> 5) & 1) << 2) | 0b01);
}

struct TestElf {
    uint32_t entry = 0x1000;
    std::vector<uint8_t> text;

    void w(uint32_t word) {
        for (int i = 0; i < 4; ++i) text.push_back(static_cast<uint8_t>(word >> (8 * i)));
    }
    void h(uint16_t half) {
        text.push_back(static_cast<uint8_t>(half));
        text.push_back(static_cast<uint8_t>(half >> 8));
    }

    // Header + .text at 0x1000 (file offset 0x1000) + .shstrtab; no symtab,
    // no program headers — the loader must see sections but zero symbols.
    std::vector<uint8_t> bytes() const {
        const uint32_t textOff = 0x1000;
        const uint32_t shstrOff = textOff + static_cast<uint32_t>(text.size());
        const std::string shstr("\0.text\0.shstrtab\0", 17);
        const uint32_t shoff = (shstrOff + static_cast<uint32_t>(shstr.size()) + 3) & ~3u;
        std::vector<uint8_t> d(shoff + 3 * 40, 0);
        const auto put16 = [&](size_t off, uint16_t v) {
            d[off] = static_cast<uint8_t>(v);
            d[off + 1] = static_cast<uint8_t>(v >> 8);
        };
        const auto put32 = [&](size_t off, uint32_t v) {
            for (int i = 0; i < 4; ++i) d[off + i] = static_cast<uint8_t>(v >> (8 * i));
        };
        d[0] = 0x7f; d[1] = 'E'; d[2] = 'L'; d[3] = 'F';
        d[4] = 1; d[5] = 1; d[6] = 1;
        put16(16, 2);    // ET_EXEC
        put16(18, 243);  // EM_RISCV
        put32(20, 1);
        put32(24, entry);
        put32(32, shoff);
        put16(40, 52);   // ehsize
        put16(46, 40);   // shentsize
        put16(48, 3);    // shnum
        put16(50, 2);    // shstrndx
        for (size_t i = 0; i < text.size(); ++i) d[textOff + i] = text[i];
        for (size_t i = 0; i < shstr.size(); ++i) d[shstrOff + i] = static_cast<uint8_t>(shstr[i]);
        // section 1: .text (SHT_PROGBITS, AX)
        put32(shoff + 40 + 0, 1);             // sh_name -> ".text"
        put32(shoff + 40 + 4, 1);             // sh_type
        put32(shoff + 40 + 8, 0x6);           // sh_flags
        put32(shoff + 40 + 12, 0x1000);       // sh_addr
        put32(shoff + 40 + 16, textOff);      // sh_offset
        put32(shoff + 40 + 20, static_cast<uint32_t>(text.size()));
        put32(shoff + 40 + 32, 4);            // sh_addralign
        // section 2: .shstrtab (SHT_STRTAB)
        put32(shoff + 80 + 0, 7);             // sh_name -> ".shstrtab"
        put32(shoff + 80 + 4, 3);             // sh_type
        put32(shoff + 80 + 16, shstrOff);
        put32(shoff + 80 + 20, static_cast<uint32_t>(shstr.size()));
        put32(shoff + 80 + 32, 1);
        return d;
    }
};

std::optional<dc::ElfFile> loadText(const TestElf& t, const char* path) {
    const auto d = t.bytes();
    {
        std::ofstream out(path, std::ios::binary);
        out.write(reinterpret_cast<const char*>(d.data()), static_cast<std::streamsize>(d.size()));
    }
    std::string error;
    auto elf = dc::ElfFile::load(path, error);
    std::remove(path);
    if (!elf) std::cerr << "test ELF load failed: " << error << "\n";
    return elf;
}

void expectSymbols(const std::vector<dc::ElfSymbol>& syms,
                   const std::vector<std::pair<uint32_t, uint32_t>>& want) {
    if (syms.size() != want.size()) {
        std::cerr << "  got " << syms.size() << " symbols, want " << want.size() << ":";
        for (const auto& s : syms) {
            std::cerr << " [0x" << std::hex << s.value << " +0x" << s.size << std::dec
                      << " " << s.name << "]";
        }
        std::cerr << "\n";
    }
    CHECK(syms.size() == want.size());
    for (size_t i = 0; i < want.size() && i < syms.size(); ++i) {
        std::ostringstream name;
        name << "sub_" << std::hex << want[i].first;
        CHECK(syms[i].value == want[i].first);
        CHECK(syms[i].size == want[i].second);
        CHECK(syms[i].name == name.str());
    }
}

// Entry function plus one unreachable function: the linear sweep must find
// both, with explicit non-overlapping extents (last one ends at section end).
void testDiscoveryBasic() {
    TestElf t;
    t.w(addiW(A0, 0, 1));  // 0x1000
    t.w(retW());           // 0x1004
    t.w(addiW(A0, 0, 2));  // 0x1008  (not reachable from entry)
    t.w(retW());           // 0x100c
    auto elf = loadText(t, "dc_stripped_basic.elf");
    CHECK(elf.has_value());
    if (!elf) return;
    CHECK(elf->functions().empty());
    std::string error;
    const auto syms = dc::discoverFunctions(*elf, error);
    expectSymbols(syms, {{0x1000, 8}, {0x1008, 8}});
    // Synthesized symbols must feed the existing pipeline unchanged.
    for (const auto& s : syms) {
        std::string buildError;
        auto fn = dc::buildFunction(*elf, s, buildError);
        CHECK(fn.has_value());
        if (fn) CHECK(fn->blocks.size() == 1);
    }
}

// RVC mixed lengths: a 32-bit instruction at a 2-mod-4 address, and a 2-byte
// instruction as the final bytes of the section (readU32 alone cannot see it).
void testRvcMixedLengths() {
    TestElf t;
    t.h(cLi(A0, 1));        // 0x1000  entry
    t.h(cJr(RA));           // 0x1002
    t.h(cAddi(A0, 1));      // 0x1004
    t.w(addW(A0, A0, A1));  // 0x1006  32-bit at a 2-mod-4 address
    t.h(cJr(RA));           // 0x100a  last 2 bytes of .text
    auto elf = loadText(t, "dc_stripped_rvc.elf");
    CHECK(elf.has_value());
    if (!elf) return;
    std::string error;
    const auto syms = dc::discoverFunctions(*elf, error);
    expectSymbols(syms, {{0x1000, 4}, {0x1004, 8}});
}

// A branch target after a ret belongs to the SAME function (max pattern):
// the sweep must not split reachable code into separate candidates.
void testSweepBranchTargets() {
    TestElf t;
    t.w(addiW(A0, 0, 1));   // 0x1000  entry
    t.w(retW());            // 0x1004
    t.w(bltW(A0, A1, 8));   // 0x1008 -> 0x1010
    t.w(retW());            // 0x100c
    t.w(addW(A0, A1, 0));   // 0x1010  branch target after the ret
    t.w(retW());            // 0x1014
    t.w(addiW(A0, 0, 2));   // 0x1018  next function
    t.w(retW());            // 0x101c
    auto elf = loadText(t, "dc_stripped_branch.elf");
    CHECK(elf.has_value());
    if (!elf) return;
    std::string error;
    const auto syms = dc::discoverFunctions(*elf, error);
    expectSymbols(syms, {{0x1000, 8}, {0x1008, 16}, {0x1018, 8}});
    if (syms.size() == 3) {
        std::string buildError;
        auto fn = dc::buildFunction(*elf, syms[1], buildError);
        CHECK(fn.has_value());
        if (fn) CHECK(fn->blocks.size() == 3);
    }
}

// Back-edge loop: traversal must terminate (visited guard) and keep the whole
// loop in one function.
void testLoopGuard() {
    TestElf t;
    t.w(addiW(A0, 0, 1));    // 0x1000  entry
    t.w(addiW(A0, A0, -1));  // 0x1004
    t.w(bltW(0, A0, -8));    // 0x1008 -> 0x1000 (back edge)
    t.w(retW());             // 0x100c
    auto elf = loadText(t, "dc_stripped_loop.elf");
    CHECK(elf.has_value());
    if (!elf) return;
    std::string error;
    const auto syms = dc::discoverFunctions(*elf, error);
    expectSymbols(syms, {{0x1000, 16}});
    if (syms.size() == 1) {
        std::string buildError;
        auto fn = dc::buildFunction(*elf, syms[0], buildError);
        CHECK(fn.has_value());
        if (fn) CHECK(fn->blocks.size() == 2);
    }
}

// Direct call targets become function starts BEFORE the sweep runs: the dead
// stub between caller and callee must not swallow the callee.
void testCallTargets() {
    TestElf t;
    t.w(jalW(RA, 12));      // 0x1000  entry: call 0x100c
    t.w(retW());            // 0x1004
    t.w(addiW(A1, 0, 5));   // 0x1008  dead stub (unreachable)
    t.w(addW(A0, A0, A1));  // 0x100c  callee
    t.w(retW());            // 0x1010
    auto elf = loadText(t, "dc_stripped_calls.elf");
    CHECK(elf.has_value());
    if (!elf) return;
    std::string error;
    const auto syms = dc::discoverFunctions(*elf, error);
    expectSymbols(syms, {{0x1000, 8}, {0x1008, 4}, {0x100c, 8}});
}

// c.jal at a 2-byte pc records its target (pc + imm) as a function start; the
// stub before the callee must stop at that start, not run through it.
void testRvcCall() {
    TestElf t;
    t.h(cLi(A0, 1));        // 0x1000  entry
    t.h(cJr(RA));           // 0x1002
    t.h(cAddi(A0, 1));      // 0x1004
    t.h(cJal(8));           // 0x1006  call 0x100e
    t.h(cJr(RA));           // 0x1008
    t.h(cLi(A1, 2));        // 0x100a  dead stub
    t.h(cLi(A0, 0));        // 0x100c
    t.w(addW(A0, A0, A1));  // 0x100e  callee
    t.w(retW());            // 0x1012
    auto elf = loadText(t, "dc_stripped_rvccall.elf");
    CHECK(elf.has_value());
    if (!elf) return;
    std::string error;
    const auto syms = dc::discoverFunctions(*elf, error);
    expectSymbols(syms, {{0x1000, 4}, {0x1004, 6}, {0x100a, 4}, {0x100e, 8}});
}

// A tail jump (jal x0) to an address below the function start is external:
// its target becomes a function start even though the sweep would otherwise
// merge it into the preceding dead stub.
void testTailJumpTarget() {
    TestElf t;
    t.w(addiW(A1, 0, 9));   // 0x1000  dead stub
    t.w(addW(A0, A0, A1));  // 0x1004  tail-jump target
    t.w(retW());            // 0x1008
    t.w(addiW(A0, 0, 5));   // 0x100c  entry
    t.w(addiW(A1, 0, 7));   // 0x1010
    t.w(jalW(0, -16));      // 0x1014  tail jump -> 0x1004
    t.w(addiW(A0, 0, 1));   // 0x1018  next function
    t.w(retW());            // 0x101c
    TestElf tt;
    tt.entry = 0x100c;
    tt.text = t.text;
    auto elf = loadText(tt, "dc_stripped_tail.elf");
    CHECK(elf.has_value());
    if (!elf) return;
    std::string error;
    const auto syms = dc::discoverFunctions(*elf, error);
    expectSymbols(syms, {{0x1000, 4}, {0x1004, 8}, {0x100c, 12}, {0x1018, 8}});
}

// A tableless computed goto with resolvable arms (base + (a&1)*8) followed
// by another function: both arms belong to the jumping function, but the
// arm claim must stop at the arms — not run to the section end and swallow
// the next function.
void testComputedGotoArms() {
    TestElf t;
    t.w(andiW(T0, A0, 1));     // 0x1000  t0 = a & 1
    t.w(slliW(T0, T0, 3));     // 0x1004  t0 *= 8 (arm stride)
    t.w(luiW(T1, 1));          // 0x1008  t1 = 0x1000
    t.w(addiW(T1, T1, 0x18));  // 0x100c  t1 = 0x1018 (arm0)
    t.w(addW(T1, T1, T0));     // 0x1010  t1 = arm0 + (a&1)*8
    t.w(jalrW(0, T1));         // 0x1014  jr t1 (indirect, no table)
    t.w(addiW(A0, 0, 111));    // 0x1018  arm0
    t.w(retW());               // 0x101c
    t.w(addiW(A0, 0, 222));    // 0x1020  arm1
    t.w(retW());               // 0x1024
    t.w(addiW(A0, 0, 3));      // 0x1028  next function (must stay separate)
    t.w(retW());               // 0x102c
    auto elf = loadText(t, "dc_stripped_arms.elf");
    CHECK(elf.has_value());
    if (!elf) return;
    std::string error;
    const auto syms = dc::discoverFunctions(*elf, error);
    expectSymbols(syms, {{0x1000, 0x28}, {0x1028, 8}});
    if (syms.size() == 2) {
        std::string buildError;
        auto fn = dc::buildFunction(*elf, syms[0], buildError);
        CHECK(fn.has_value());
        if (fn) {
            CHECK(fn->hasIndirectJump);
            CHECK(fn->blocks.size() == 3);  // entry + both arms
        }
    }
}

// Inline data inside .text — pointer-table words, ASCII-ish bytes, and nop
// padding — must not be discovered as functions, and must not swallow the
// real functions around it (previously each decodable run became a phantom
// sub_ function, and a padding run could merge with the next function).
void testInlineDataRejected() {
    TestElf t;
    t.w(addiW(A0, 0, 1));            // 0x1000  entry func
    t.w(retW());                     // 0x1004
    for (int i = 0; i < 6; ++i) {
        t.w(0x00001000 + i * 4);     // 0x1008..0x1020  pointer-table-like data
    }
    t.w(0x44415441);                 // 0x1020  "DATA"-ish bytes
    t.w(0x21212121);                 // 0x1024
    t.w(0x64656164);                 // 0x1028  "dead"
    t.w(0x00000000);                 // 0x102c  undecodable barrier
    t.w(addiW(A0, 0, 2));            // 0x1030  real func after the data
    t.w(retW());                     // 0x1034
    for (int i = 0; i < 4; ++i) {
        t.w(0x00000013);             // 0x1038..0x1048  nop padding
    }
    t.w(addiW(A0, 0, 3));            // 0x1048  real func after the padding
    t.w(retW());                     // 0x104c
    auto elf = loadText(t, "dc_stripped_data.elf");
    CHECK(elf.has_value());
    if (!elf) return;
    std::string error;
    const auto syms = dc::discoverFunctions(*elf, error);
    expectSymbols(syms, {{0x1000, 0x30}, {0x1030, 0x18}, {0x1048, 8}});
}

// A decodable data run that ends in something ret-like must still be
// rejected when its direct call/branch targets land outside executable
// memory — the signature of bytes that only look like code.
void testDataWithBogusCall() {
    TestElf t;
    t.w(addiW(A0, 0, 1));   // 0x1000  entry func
    t.w(retW());            // 0x1004
    t.w(addiW(A1, 0, 7));   // 0x1008  data-ish run ...
    t.w(0x12345678);        // 0x100c  (decodes unpredictably)
    t.w(jalW(RA, 0x70000)); // 0x1010  jal ra -> non-executable target
    t.w(addiW(A0, 0, 2));   // 0x1014  real func
    t.w(retW());            // 0x1018
    auto elf = loadText(t, "dc_stripped_boguscall.elf");
    CHECK(elf.has_value());
    if (!elf) return;
    std::string error;
    const auto syms = dc::discoverFunctions(*elf, error);
    // The run at 0x1008 contains a call to a non-executable address, so it
    // is rejected wholesale; only the entry and the trailing function remain.
    expectSymbols(syms, {{0x1000, 0x14}, {0x1014, 8}});
}

}  // namespace

int runStrippedTests() {
    failures = 0;
    testDiscoveryBasic();
    testRvcMixedLengths();
    testSweepBranchTargets();
    testLoopGuard();
    testCallTargets();
    testRvcCall();
    testTailJumpTarget();
    testComputedGotoArms();
    testInlineDataRejected();
    testDataWithBogusCall();
    if (failures != 0) std::cerr << failures << " stripped test(s) failed\n";
    return failures;
}
