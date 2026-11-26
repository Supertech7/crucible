// AArch64 IArchBackend tests (dc_arm): decode/format round-trips on
// hand-encoded A64 words (encodings cross-checked against capstone 5.0.9),
// lift smoke over the supported subset, unsupported-encoding rejection
// (FP/SIMD, unallocated), and the backendFor() self-registration.
// Built as its own executable (dc_arm_tests) like dc_x86_tests.

#include "dc/arch_backend.hpp"
#include "dc/arm64.hpp"
#include "dc/arm64_asm.hpp"

#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

namespace {

int failures = 0;

#define CHECK(condition)                                                          \
    do {                                                                          \
        if (!(condition)) {                                                       \
            std::fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__,           \
                         __LINE__, #condition);                                   \
            ++failures;                                                           \
        }                                                                         \
    } while (false)

using dc::Addr;
using dc::DecodedInsn;
using dc::Insn;
using dc::InsnId;
using dc::LiftedInsn;
using dc::StmtKind;
using dc::TermKind;

constexpr Addr kPc = 0x1000;

// Little-endian bytes of one A64 word.
std::vector<uint8_t> bytesOf(uint32_t w) {
    return {static_cast<uint8_t>(w), static_cast<uint8_t>(w >> 8),
            static_cast<uint8_t>(w >> 16), static_cast<uint8_t>(w >> 24)};
}

// Decode `word` at kPc; CHECKs success.
DecodedInsn decWord(const dc::IArchBackend& be, uint32_t w) {
    auto d = be.decode(bytesOf(w), kPc);
    CHECK(d.ok);
    if (!d.ok) {
        std::fprintf(stderr, "  decode failed for 0x%08x: %s\n", w,
                     d.error.c_str());
        return {};
    }
    CHECK(d.value.bytes.size() == 4);
    CHECK(d.value.insn.length == 4);
    CHECK(d.value.insn.word == w);
    CHECK(d.value.insn.id == InsnId::Invalid);
    return std::move(d.value);
}

void expectDisasm(const dc::IArchBackend& be, uint32_t w,
                  const std::string& want) {
    DecodedInsn d = decWord(be, w);
    if (d.bytes.empty()) return;
    const std::string got = be.formatDecoded(d);
    if (got != want) {
        std::fprintf(stderr, "  0x%08x: disasm mismatch:\n    got  %s\n"
                     "    want %s\n", w, got.c_str(), want.c_str());
        ++failures;
    }
}

void expectDecodeFail(const dc::IArchBackend& be, uint32_t w) {
    auto d = be.decode(bytesOf(w), kPc);
    if (d.ok) {
        std::fprintf(stderr, "  0x%08x: expected decode failure, got ok\n", w);
        ++failures;
    }
}

// Syscall pseudo base for arm64 system markers (arm64_common.hpp).
constexpr uint32_t kScArmBase = 0x8000;

bool hasSyscall(const LiftedInsn& l, uint32_t num) {
    for (const auto& s : l.stmts) {
        if (s.kind == StmtKind::Syscall && s.syscallNum == num) return true;
    }
    return false;
}

// Assemble `text` at kPc via the backend; returns the word (0 on failure).
uint32_t asmWord(const dc::IArchBackend& be, const char* text) {
    auto r = be.assemble(text, kPc);
    if (!r.ok || r.value.size() != 4) {
        std::fprintf(stderr, "  assemble failed for '%s': %s\n", text,
                     r.ok ? "bad byte count" : r.error.c_str());
        ++failures;
        return 0;
    }
    uint32_t w = 0;
    for (int i = 0; i < 4; ++i)
        w |= static_cast<uint32_t>(r.value[i]) << (8 * i);
    return w;
}

// Assemble -> decode -> disassemble -> re-assemble must reproduce the word.
void expectAsmRoundTrip(const dc::IArchBackend& be, const char* text) {
    const uint32_t w1 = asmWord(be, text);
    if (w1 == 0) return;
    DecodedInsn d = decWord(be, w1);
    if (d.bytes.empty()) {
        std::fprintf(stderr, "  assembled word 0x%08x does not decode\n", w1);
        return;
    }
    const std::string dis = be.formatDecoded(d);
    const uint32_t w2 = asmWord(be, dis.c_str());
    if (w1 != w2) {
        std::fprintf(stderr, "  round-trip mismatch for '%s' -> '%s': "
                     "0x%08x != 0x%08x\n", text, dis.c_str(), w1, w2);
        ++failures;
    }
}

void expectAsmWord(const dc::IArchBackend& be, const char* text,
                   uint32_t want) {
    const uint32_t got = asmWord(be, text);
    if (got != want) {
        std::fprintf(stderr, "  assemble '%s': got 0x%08x, want 0x%08x\n",
                     text, got, want);
        ++failures;
    }
}

void expectAsmFail(const dc::IArchBackend& be, const char* text) {
    auto r = be.assemble(text, kPc);
    if (r.ok) {
        std::fprintf(stderr, "  assemble '%s': expected failure, got ok\n",
                     text);
        ++failures;
    }
}

}  // namespace

int main() {
    const dc::IArchBackend& be = dc::arm64Backend();

    // Identity / descriptor.
    CHECK(be.archId() == dc::ArchId::AARCH64);
    CHECK(be.archInfo().id == dc::ArchId::AARCH64);
    CHECK(be.archInfo().addrBits == 64);
    CHECK(be.archInfo().name == "arm64");
    CHECK(be.registerFile().size() == 65);   // 31 x + xzr + sp + 32 v
    CHECK(be.callingConventions().intArgRegs.size() == 8);
    CHECK(be.callingConventions().fpArgRegs.size() == 8);
    CHECK(be.callingConventions().retReg == 1);        // x0
    CHECK(be.callingConventions().fpRetReg == 0x4000); // v0
    CHECK(be.callingConventions().stackPointer == 33); // sp
    CHECK(be.callingConventions().framePointer == 30); // x29
    CHECK(be.callingConventions().linkRegister == 31); // x30
    CHECK(be.callingConventions().zeroReg == 32);      // xzr
    CHECK(be.callingConventions().isCallerSaved(1));
    CHECK(be.callingConventions().isCalleeSaved(20));  // x19
    CHECK(be.callingConventions().isCalleeSaved(33));  // sp

    // ---- decode+format: system/hints ------------------------------------
    expectDisasm(be, 0xD503201F, "nop");
    expectDisasm(be, 0xD503203F, "yield");
    expectDisasm(be, 0xD503205F, "wfe");
    expectDisasm(be, 0xD503207F, "wfi");
    expectDisasm(be, 0xD503209F, "sev");
    expectDisasm(be, 0xD50320BF, "sevl");
    expectDisasm(be, 0xD4000001, "svc #0");
    expectDisasm(be, 0xD4200000, "brk #0");
    expectDisasm(be, 0xD4400000, "hlt #0");
    expectDisasm(be, 0xD50342DF, "msr daifset, #2");
    expectDisasm(be, 0xD53B4200, "mrs x0, s3_3_c4_c2_0");
    expectDisasm(be, 0xD5033F9F, "dsb sy");
    expectDisasm(be, 0xD5033FBF, "dmb sy");
    expectDisasm(be, 0xD5033FDF, "isb");
    expectDisasm(be, 0xD5033F5F, "clrex");
    expectDisasm(be, 0xD69F03E0, "eret");

    // ---- DP immediate ------------------------------------------------------
    expectDisasm(be, 0x10000040, "adr x0, 0x1008");
    expectDisasm(be, 0xB0000001, "adrp x1, 0x2000");
    expectDisasm(be, 0x91002020, "add x0, x1, #8");
    expectDisasm(be, 0x91402020, "add x0, x1, #0x8000");
    expectDisasm(be, 0xD10083FF, "sub sp, sp, #32");
    expectDisasm(be, 0x11002020, "add w0, w1, #8");
    expectDisasm(be, 0xB1000420, "adds x0, x1, #1");
    expectDisasm(be, 0x92401C20, "and x0, x1, #0xff");
    expectDisasm(be, 0x12001C20, "and w0, w1, #0xff");
    expectDisasm(be, 0xB2401FE0, "mov x0, #0xff");
    expectDisasm(be, 0xD2401C20, "eor x0, x1, #0xff");
    expectDisasm(be, 0xF2401C20, "ands x0, x1, #0xff");
    expectDisasm(be, 0x92824680, "mov x0, #0xffffffffffffedcb");
    expectDisasm(be, 0xD2824680, "mov x0, #0x1234");
    expectDisasm(be, 0xF2A24680, "movk x0, #0x1234, lsl #16");
    expectDisasm(be, 0x12824680, "mov w0, #0xffffedcb");
    expectDisasm(be, 0x52824680, "mov w0, #0x1234");
    expectDisasm(be, 0xD3483C20, "ubfx x0, x1, #8, #8");
    expectDisasm(be, 0xD340FC20, "mov x0, x1");
    expectDisasm(be, 0x93483C20, "sbfx x0, x1, #8, #8");
    expectDisasm(be, 0xB3483C20, "bfi x0, x1, #8, #8");
    expectDisasm(be, 0x93C22020, "extr x0, x1, x2, #8");
    expectDisasm(be, 0x93C12420, "ror x0, x1, #9");

    // ---- branches ----------------------------------------------------------
    expectDisasm(be, 0x14000004, "b 0x1010");
    expectDisasm(be, 0x94000004, "bl 0x1010");
    expectDisasm(be, 0x54000080, "b.eq 0x1010");
    expectDisasm(be, 0x54000081, "b.ne 0x1010");
    expectDisasm(be, 0xB4000080, "cbz x0, 0x1010");
    expectDisasm(be, 0x35000080, "cbnz w0, 0x1010");
    expectDisasm(be, 0x36280080, "tbz w0, #5, 0x1010");
    expectDisasm(be, 0xB7280080, "tbnz x0, #37, 0x1010");
    expectDisasm(be, 0xD61F0000, "br x0");
    expectDisasm(be, 0xD63F0020, "blr x1");
    expectDisasm(be, 0xD65F03C0, "ret");

    // ---- loads / stores ----------------------------------------------------
    expectDisasm(be, 0xF9400020, "ldr x0, [x1]");
    expectDisasm(be, 0xF9000420, "str x0, [x1, #8]");
    expectDisasm(be, 0x39400020, "ldrb w0, [x1]");
    expectDisasm(be, 0x39000020, "strb w0, [x1]");
    expectDisasm(be, 0x79400020, "ldrh w0, [x1]");
    expectDisasm(be, 0x79000020, "strh w0, [x1]");
    expectDisasm(be, 0x39800020, "ldrsb x0, [x1]");
    expectDisasm(be, 0x79800020, "ldrsh x0, [x1]");
    expectDisasm(be, 0xB9800020, "ldrsw x0, [x1]");
    expectDisasm(be, 0xF85F8020, "ldur x0, [x1, #-8]");
    expectDisasm(be, 0xB85F8020, "ldur w0, [x1, #-8]");
    expectDisasm(be, 0xF81F8020, "stur x0, [x1, #-8]");
    expectDisasm(be, 0xF8408420, "ldr x0, [x1], #8");
    expectDisasm(be, 0xF8408C20, "ldr x0, [x1, #8]!");
    expectDisasm(be, 0xF8400820, "ldtr x0, [x1]");
    expectDisasm(be, 0xF8627820, "ldr x0, [x1, x2, uxtx #3]");
    expectDisasm(be, 0xB8626820, "ldr w0, [x1, x2]");
    expectDisasm(be, 0x58000040, "ldr x0, 0x1008");
    expectDisasm(be, 0x98000040, "ldrsw x0, 0x1008");
    expectDisasm(be, 0x18000040, "ldr w0, 0x1008");
    expectDisasm(be, 0xF9800020, "prfm pldl1keep, [x1]");
    expectDisasm(be, 0xA9BF07E0, "stp x0, x1, [sp, #-16]!");
    expectDisasm(be, 0xA8C107E0, "ldp x0, x1, [sp], #16");
    expectDisasm(be, 0xA9400440, "ldp x0, x1, [x2]");
    expectDisasm(be, 0x28000440, "stnp w0, w1, [x2]");
    expectDisasm(be, 0x29400440, "ldp w0, w1, [x2]");
    expectDisasm(be, 0x29BF07E0, "stp w0, w1, [sp, #-8]!");
    expectDisasm(be, 0x69400440, "ldpsw x0, x1, [x2]");

    // ---- DP register --------------------------------------------------------
    expectDisasm(be, 0x8B020020, "add x0, x1, x2");
    expectDisasm(be, 0xCB020C20, "sub x0, x1, x2, lsl #3");
    expectDisasm(be, 0xAB020020, "adds x0, x1, x2");
    expectDisasm(be, 0x8B224C20, "add x0, x1, w2, uxtw #3");
    expectDisasm(be, 0x8B22CC20, "add x0, x1, w2, sxtw #3");
    expectDisasm(be, 0x8A020020, "and x0, x1, x2");
    expectDisasm(be, 0xAA020020, "orr x0, x1, x2");
    expectDisasm(be, 0xCA421420, "eor x0, x1, x2, lsr #5");
    expectDisasm(be, 0xAA020C20, "orr x0, x1, x2, lsl #3");
    expectDisasm(be, 0x0A020020, "and w0, w1, w2");
    expectDisasm(be, 0x8A220020, "bic x0, x1, x2");
    expectDisasm(be, 0xAA220020, "orn x0, x1, x2");
    expectDisasm(be, 0xCA220020, "eon x0, x1, x2");
    expectDisasm(be, 0xEA220020, "bics x0, x1, x2");
    expectDisasm(be, 0xEA02003F, "tst x1, x2");
    expectDisasm(be, 0x9A020020, "adc x0, x1, x2");
    expectDisasm(be, 0xDA020020, "sbc x0, x1, x2");
    expectDisasm(be, 0x9A823020, "csel x0, x1, x2, lo");
    expectDisasm(be, 0x9A823420, "csinc x0, x1, x2, lo");
    expectDisasm(be, 0xBA423024, "ccmn x1, x2, #4, lo");
    expectDisasm(be, 0xFA423824, "ccmp x1, #2, #4, lo");
    expectDisasm(be, 0x9AC20820, "udiv x0, x1, x2");
    expectDisasm(be, 0x9AC20C20, "sdiv x0, x1, x2");
    expectDisasm(be, 0x9AC12020, "lsl x0, x1, x1");
    expectDisasm(be, 0x9AC12420, "lsr x0, x1, x1");
    expectDisasm(be, 0x9AC12820, "asr x0, x1, x1");
    expectDisasm(be, 0x9AC12C20, "ror x0, x1, x1");
    expectDisasm(be, 0xDAC00020, "rbit x0, x1");
    expectDisasm(be, 0xDAC00C20, "rev x0, x1");
    expectDisasm(be, 0xDAC01020, "clz x0, x1");
    expectDisasm(be, 0xDAC01420, "cls x0, x1");
    expectDisasm(be, 0x1B027C20, "mul w0, w1, w2");
    expectDisasm(be, 0x9B027C20, "mul x0, x1, x2");
    expectDisasm(be, 0x9B020C20, "madd x0, x1, x2, x3");
    expectDisasm(be, 0x9B028C20, "msub x0, x1, x2, x3");
    expectDisasm(be, 0x9B02FC20, "mneg x0, x1, x2");

    // ---- mov aliases ---------------------------------------------------------
    expectDisasm(be, 0xAA0103E0, "mov x0, x1");       // orr x0, xzr, x1
    expectDisasm(be, 0xAA2103E0, "mvn x0, x1");       // orn x0, xzr, x1

    // ---- scalar FP / SIMD load-store ----------------------------------------
    // (encodings verified against capstone 5.0.7)
    expectDisasm(be, 0xBD000020, "str s0, [x1]");
    expectDisasm(be, 0xBD400020, "ldr s0, [x1]");
    expectDisasm(be, 0xFD000020, "str d0, [x1]");
    expectDisasm(be, 0xFD400020, "ldr d0, [x1]");
    expectDisasm(be, 0xBD000420, "str s0, [x1, #4]");
    expectDisasm(be, 0xFD400420, "ldr d0, [x1, #8]");
    expectDisasm(be, 0xBC5FC020, "ldur s0, [x1, #-4]");
    expectDisasm(be, 0xBC1FC420, "str s0, [x1], #-4");
    expectDisasm(be, 0xFC408C20, "ldr d0, [x1, #8]!");
    expectDisasm(be, 0xFD0003E0, "str d0, [sp]");
    expectDisasm(be, 0x1C000020, "ldr s0, 0x1004");
    expectDisasm(be, 0x5CFFFE01, "ldr d1, 0xfc0");
    expectDisasm(be, 0xFC626820, "ldr d0, [x1, x2]");
    expectDisasm(be, 0xBC224820, "str s0, [x1, w2, uxtw]");
    expectDisasm(be, 0xBC62D820, "ldr s0, [x1, w2, sxtw #2]");
    expectDisasm(be, 0x2C400440, "ldnp s0, s1, [x2]");
    expectDisasm(be, 0x2DFE0440, "ldp s0, s1, [x2, #-16]!");
    expectDisasm(be, 0x6C810440, "stp d0, d1, [x2], #16");
    expectDisasm(be, 0x6D408440, "ldp d0, d1, [x2, #8]");

    // ---- scalar FP data processing -------------------------------------------
    expectDisasm(be, 0x9E660000, "fmov x0, d0");
    expectDisasm(be, 0x9E670000, "fmov d0, x0");
    expectDisasm(be, 0x1E260000, "fmov w0, s0");
    expectDisasm(be, 0x1E270020, "fmov s0, w1");
    expectDisasm(be, 0x1E204020, "fmov s0, s1");
    expectDisasm(be, 0x1E604020, "fmov d0, d1");
    expectDisasm(be, 0x1E2E1000, "fmov s0, #0x3f800000");
    expectDisasm(be, 0x1E624020, "fcvt s0, d1");
    expectDisasm(be, 0x1E22C020, "fcvt d0, s1");
    expectDisasm(be, 0x1E20C020, "fabs s0, s1");
    expectDisasm(be, 0x1E60C020, "fabs d0, d1");
    expectDisasm(be, 0x1E21C020, "fsqrt s0, s1");
    expectDisasm(be, 0x1E214020, "fneg s0, s1");
    expectDisasm(be, 0x1E614020, "fneg d0, d1");
    expectDisasm(be, 0x1E222820, "fadd s0, s1, s2");
    expectDisasm(be, 0x1E220820, "fmul s0, s1, s2");
    expectDisasm(be, 0x1E621820, "fdiv d0, d1, d2");
    expectDisasm(be, 0x1E223820, "fsub s0, s1, s2");
    expectDisasm(be, 0x1E224820, "fmax s0, s1, s2");
    expectDisasm(be, 0x1E625820, "fmin d0, d1, d2");
    expectDisasm(be, 0x1E222020, "fcmp s1, s2");
    expectDisasm(be, 0x1E202028, "fcmp s1, #0.0");
    expectDisasm(be, 0x1E622030, "fcmpe d1, d2");
    expectDisasm(be, 0x1E220425, "fccmp s1, s2, #5, eq");
    expectDisasm(be, 0x1E621435, "fccmpe d1, d2, #5, ne");
    expectDisasm(be, 0x1E220C20, "fcsel s0, s1, s2, eq");
    expectDisasm(be, 0x1E65BC83, "fcsel d3, d4, d5, lt");
    expectDisasm(be, 0x1E220020, "scvtf s0, w1");
    expectDisasm(be, 0x9E620020, "scvtf d0, x1");
    expectDisasm(be, 0x1E230020, "ucvtf s0, w1");
    expectDisasm(be, 0x1E380020, "fcvtzs w0, s1");
    expectDisasm(be, 0x1E390020, "fcvtzu w0, s1");
    expectDisasm(be, 0x1E200020, "fcvtns w0, s1");
    expectDisasm(be, 0x9E700020, "fcvtms x0, d1");
    expectDisasm(be, 0x1E240020, "fcvtas w0, s1");
    expectDisasm(be, 0x9E650020, "fcvtau x0, d1");
    expectDisasm(be, 0x9E380020, "fcvtzs x0, s1");

    // ---- scalar FP fused multiply-add -----------------------------------------
    expectDisasm(be, 0x1F020C20, "fmadd s0, s1, s2, s3");
    expectDisasm(be, 0x1F028C20, "fmsub s0, s1, s2, s3");
    expectDisasm(be, 0x1F220C20, "fnmadd s0, s1, s2, s3");
    expectDisasm(be, 0x1F228C20, "fnmsub s0, s1, s2, s3");
    expectDisasm(be, 0x1F420C20, "fmadd d0, d1, d2, d3");
    expectDisasm(be, 0x1F428C20, "fmsub d0, d1, d2, d3");
    expectDisasm(be, 0x1F620C20, "fnmadd d0, d1, d2, d3");
    expectDisasm(be, 0x1F628C20, "fnmsub d0, d1, d2, d3");

    // ---- scalar FP fixed-point conversions ------------------------------------
    expectDisasm(be, 0x1E18F020, "fcvtzs w0, s1, #4");
    expectDisasm(be, 0x9E59E020, "fcvtzu x0, d1, #8");
    expectDisasm(be, 0x1E02F020, "scvtf s0, w1, #4");
    expectDisasm(be, 0x9E43C020, "ucvtf d0, x1, #16");
    expectDisasm(be, 0x9E18A020, "fcvtzs x0, s1, #24");

    // ---- fjcvtzs / frint ---------------------------------------------------------
    expectDisasm(be, 0x1E7E0020, "fjcvtzs w0, d1");
    expectDisasm(be, 0x1E7E0141, "fjcvtzs w1, d10");
    expectDisasm(be, 0x1E244020, "frintn s0, s1");
    expectDisasm(be, 0x1E64C020, "frintp d0, d1");
    expectDisasm(be, 0x1E25C020, "frintz s0, s1");
    expectDisasm(be, 0x1E67C020, "frinti d0, d1");
    expectDisasm(be, 0x1E254020, "frintm s0, s1");
    expectDisasm(be, 0x1E274020, "frintx s0, s1");
    expectDisasm(be, 0x1E264020, "frinta s0, s1");
    expectDisasm(be, 0x1E284020, "frint32z s0, s1");
    expectDisasm(be, 0x1E294020, "frint64z s0, s1");
    expectDisasm(be, 0x1E28C020, "frint32x s0, s1");
    expectDisasm(be, 0x1E29C020, "frint64x s0, s1");

    // ---- crc32 ---------------------------------------------------------------
    expectDisasm(be, 0x1AC24020, "crc32b w0, w1, w2");
    expectDisasm(be, 0x1AC24420, "crc32h w0, w1, w2");
    expectDisasm(be, 0x1AC24820, "crc32w w0, w1, w2");
    expectDisasm(be, 0x9AC24C20, "crc32x w0, w1, x2");
    expectDisasm(be, 0x1AC25020, "crc32cb w0, w1, w2");
    expectDisasm(be, 0x1AC25420, "crc32ch w0, w1, w2");
    expectDisasm(be, 0x1AC25820, "crc32cw w0, w1, w2");
    expectDisasm(be, 0x9AC25C20, "crc32cx w0, w1, x2");

    // ---- long multiply --------------------------------------------------------
    expectDisasm(be, 0x9B217C00, "smull x0, w0, w1");
    expectDisasm(be, 0x9BA27C20, "umull x0, w1, w2");
    expectDisasm(be, 0x9B210800, "smaddl x0, w0, w1, x2");
    expectDisasm(be, 0x9BA51883, "umaddl x3, w4, w5, x6");
    expectDisasm(be, 0x9B218800, "smsubl x0, w0, w1, x2");
    expectDisasm(be, 0x9BA9A907, "umsubl x7, w8, w9, x10");
    expectDisasm(be, 0x9B21FC00, "smnegl x0, w0, w1");
    expectDisasm(be, 0x9BA7FCC5, "umnegl x5, w6, w7");

    // ---- exclusive / ordered load-store ---------------------------------------
    expectDisasm(be, 0x885F7C20, "ldxr w0, [x1]");
    expectDisasm(be, 0x88017C60, "stxr w1, w0, [x3]");
    expectDisasm(be, 0xC85FFC20, "ldaxr x0, [x1]");
    expectDisasm(be, 0x8801FC60, "stlxr w1, w0, [x3]");
    expectDisasm(be, 0x887F0860, "ldxp w0, w2, [x3]");
    expectDisasm(be, 0x88210860, "stxp w1, w0, w2, [x3]");
    expectDisasm(be, 0xC87F8860, "ldaxp x0, x2, [x3]");
    expectDisasm(be, 0xC8218860, "stlxp w1, x0, x2, [x3]");
    expectDisasm(be, 0xC8DFFC20, "ldar x0, [x1]");
    expectDisasm(be, 0xC8DF7C20, "ldlar x0, [x1]");
    expectDisasm(be, 0x889FFC20, "stlr w0, [x1]");
    expectDisasm(be, 0x889F7C20, "stllr w0, [x1]");
    expectDisasm(be, 0x085F7C20, "ldxrb w0, [x1]");

    // ---- cas -------------------------------------------------------------------
    expectDisasm(be, 0x88A07C61, "cas w0, w1, [x3]");
    expectDisasm(be, 0xC8A07C61, "cas x0, x1, [x3]");
    expectDisasm(be, 0x08A07C61, "casb w0, w1, [x3]");
    expectDisasm(be, 0x48A07C61, "cash w0, w1, [x3]");
    expectDisasm(be, 0x88A0FC61, "casl w0, w1, [x3]");
    expectDisasm(be, 0x88E07C61, "casa w0, w1, [x3]");
    expectDisasm(be, 0x88E0FC61, "casal w0, w1, [x3]");

    // ---- LSE atomics -------------------------------------------------------------
    expectDisasm(be, 0xB8290020, "ldadd w9, w0, [x1]");
    expectDisasm(be, 0xB8A90020, "ldadda w9, w0, [x1]");
    expectDisasm(be, 0xB8690020, "ldaddl w9, w0, [x1]");
    expectDisasm(be, 0xB8E90020, "ldaddal w9, w0, [x1]");
    expectDisasm(be, 0x38290020, "ldaddb w9, w0, [x1]");
    expectDisasm(be, 0xB8298020, "swp w9, w0, [x1]");
    expectDisasm(be, 0xF8298020, "swp x9, x0, [x1]");
    expectDisasm(be, 0xF8294020, "ldsmax x9, x0, [x1]");

    // ---- Advanced SIMD (NEON) vector data processing --------------------------
    // (encodings verified against capstone 5.0.7)
    expectDisasm(be, 0x4E228420, "add v0.16b, v1.16b, v2.16b");
    expectDisasm(be, 0x4EA58483, "add v3.4s, v4.4s, v5.4s");
    expectDisasm(be, 0x4EE884E6, "add v6.2d, v7.2d, v8.2d");
    expectDisasm(be, 0x6E228420, "sub v0.16b, v1.16b, v2.16b");
    expectDisasm(be, 0x4E221C20, "and v0.16b, v1.16b, v2.16b");
    expectDisasm(be, 0x4EA21C20, "orr v0.16b, v1.16b, v2.16b");
    expectDisasm(be, 0x6E221C20, "eor v0.16b, v1.16b, v2.16b");
    expectDisasm(be, 0x4EA29C20, "mul v0.4s, v1.4s, v2.4s");
    expectDisasm(be, 0x4EA26420, "smax v0.4s, v1.4s, v2.4s");
    expectDisasm(be, 0x4E623420, "cmgt v0.8h, v1.8h, v2.8h");
    expectDisasm(be, 0x4E22D420, "fadd v0.4s, v1.4s, v2.4s");
    expectDisasm(be, 0x0E22D420, "fadd v0.2s, v1.2s, v2.2s");
    expectDisasm(be, 0x4E62D420, "fadd v0.2d, v1.2d, v2.2d");
    expectDisasm(be, 0x4E22F420, "fmax v0.4s, v1.4s, v2.4s");
    expectDisasm(be, 0x4E22CC20, "fmla v0.4s, v1.4s, v2.4s");
    expectDisasm(be, 0x4E021820, "uzp1 v0.16b, v1.16b, v2.16b");
    expectDisasm(be, 0x4E022820, "trn1 v0.16b, v1.16b, v2.16b");
    expectDisasm(be, 0x4E853883, "zip1 v3.4s, v4.4s, v5.4s");
    expectDisasm(be, 0x4EC25820, "uzp2 v0.2d, v1.2d, v2.2d");
    expectDisasm(be, 0x6E020020, "ext v0.16b, v1.16b, v2.16b, #0");

    // ---- AdvSIMD structure load/store (encodings vs capstone 5.0.7) ---------
    // multiple structures, contiguous
    expectDisasm(be, 0x4C007000, "st1 {v0.16b}, [x0]");
    expectDisasm(be, 0x0C007000, "st1 {v0.8b}, [x0]");
    expectDisasm(be, 0x4C407000, "ld1 {v0.16b}, [x0]");
    expectDisasm(be, 0x0C407000, "ld1 {v0.8b}, [x0]");
    expectDisasm(be, 0x4CDF7000, "ld1 {v0.16b}, [x0], #16");
    expectDisasm(be, 0x4C9F7000, "st1 {v0.16b}, [x0], #16");
    expectDisasm(be, 0x4C9E7000, "st1 {v0.16b}, [x0], x30");
    expectDisasm(be, 0x4CC02000,
                 "ld1 {v0.16b, v1.16b, v2.16b, v3.16b}, [x0], x0");
    // multiple structures, interleaved
    expectDisasm(be, 0x4CDF0000,
                 "ld4 {v0.16b, v1.16b, v2.16b, v3.16b}, [x0], #64");
    expectDisasm(be, 0x4C9F0000,
                 "st4 {v0.16b, v1.16b, v2.16b, v3.16b}, [x0], #64");
    expectDisasm(be, 0x4CDF4000,
                 "ld3 {v0.16b, v1.16b, v2.16b}, [x0], #48");
    expectDisasm(be, 0x4CDF8000, "ld2 {v0.16b, v1.16b}, [x0], #32");
    expectDisasm(be, 0x0CDF0000,
                 "ld4 {v0.8b, v1.8b, v2.8b, v3.8b}, [x0], #32");
    // multiple structures, contiguous multi-register
    expectDisasm(be, 0x4CDF2000,
                 "ld1 {v0.16b, v1.16b, v2.16b, v3.16b}, [x0], #64");
    expectDisasm(be, 0x4CDF6000,
                 "ld1 {v0.16b, v1.16b, v2.16b}, [x0], #48");
    expectDisasm(be, 0x4CDFA000, "ld1 {v0.16b, v1.16b}, [x0], #32");
    // single structure, lane-indexed
    expectDisasm(be, 0x4D000000, "st1 {v0.b}[8], [x0]");
    expectDisasm(be, 0x4D400000, "ld1 {v0.b}[8], [x0]");
    expectDisasm(be, 0x4D402000, "ld3 {v0.b, v1.b, v2.b}[8], [x0]");
    expectDisasm(be, 0x4D602000, "ld4 {v0.b, v1.b, v2.b, v3.b}[8], [x0]");
    expectDisasm(be, 0x4D200000, "st2 {v0.b, v1.b}[8], [x0]");
    expectDisasm(be, 0x4D405000, "ld1 {v0.h}[6], [x0]");
    expectDisasm(be, 0x4D009000, "st1 {v0.s}[3], [x0]");
    expectDisasm(be, 0x4D40A000, "ld3 {v0.s, v1.s, v2.s}[2], [x0]");
    expectDisasm(be, 0x4D9F3000, "st3 {v0.b, v1.b, v2.b}[12], [x0], #3");
    expectDisasm(be, 0x4D9F7000, "st3 {v0.h, v1.h, v2.h}[6], [x0], #6");
    expectDisasm(be, 0x4DFF7000,
                 "ld4 {v0.h, v1.h, v2.h, v3.h}[6], [x0], #8");
    expectDisasm(be, 0x4DFF3000,
                 "ld4 {v0.b, v1.b, v2.b, v3.b}[12], [x0], #4");
    expectDisasm(be, 0x4DC00000, "ld1 {v0.b}[8], [x0], x0");
    expectDisasm(be, 0x4DE06000,
                 "ld4 {v0.h, v1.h, v2.h, v3.h}[4], [x0], x0");
    expectDisasm(be, 0x0D407000, "ld3 {v0.h, v1.h, v2.h}[2], [x0]");
    // broadcast (replicate) loads
    expectDisasm(be, 0x0D40C000, "ld1r {v0.8b}, [x0]");
    expectDisasm(be, 0x4D40C000, "ld1r {v0.16b}, [x0]");
    expectDisasm(be, 0x0D60C000, "ld2r {v0.8b, v1.8b}, [x0]");
    expectDisasm(be, 0x4D60C000, "ld2r {v0.16b, v1.16b}, [x0]");
    expectDisasm(be, 0x4D40E000,
                 "ld3r {v0.16b, v1.16b, v2.16b}, [x0]");
    expectDisasm(be, 0x0DC0C000, "ld1r {v0.8b}, [x0], x0");
    expectDisasm(be, 0x0D40C400, "ld1r {v0.4h}, [x0]");
    expectDisasm(be, 0x0DDC0000, "ld1 {v0.b}[0], [x0], x28");

    // ---- AdvSIMD 01111 space: VecIndexed / VecShiftImm / VecModImm -------
    // Encodings + expected text generated against capstone (shape-deduped).
    expectDisasm(be, 0x0F001067, "fmla v7.4h, v3.4h, v0.h[0]");
    expectDisasm(be, 0x0F005067, "fmls v7.4h, v3.4h, v0.h[0]");
    expectDisasm(be, 0x0F009067, "fmul v7.4h, v3.4h, v0.h[0]");
    expectDisasm(be, 0x0F402067, "smlal v7.4s, v3.4h, v0.h[0]");
    expectDisasm(be, 0x0F403067, "sqdmlal v7.4s, v3.4h, v0.h[0]");
    expectDisasm(be, 0x0F406067, "smlsl v7.4s, v3.4h, v0.h[0]");
    expectDisasm(be, 0x0F407067, "sqdmlsl v7.4s, v3.4h, v0.h[0]");
    expectDisasm(be, 0x0F408067, "mul v7.4h, v3.4h, v0.h[0]");
    expectDisasm(be, 0x0F40A067, "smull v7.4s, v3.4h, v0.h[0]");
    expectDisasm(be, 0x0F40B067, "sqdmull v7.4s, v3.4h, v0.h[0]");
    expectDisasm(be, 0x0F40C067, "sqdmulh v7.4h, v3.4h, v0.h[0]");
    expectDisasm(be, 0x0F40D067, "sqrdmulh v7.4h, v3.4h, v0.h[0]");
    expectDisasm(be, 0x0F800067, "fmlal v7.2s, v3.2h, v0.h[0]");
    expectDisasm(be, 0x0F801067, "fmla v7.2s, v3.2s, v0.s[0]");
    expectDisasm(be, 0x0F802067, "smlal v7.2d, v3.2s, v0.s[0]");
    expectDisasm(be, 0x0F803067, "sqdmlal v7.2d, v3.2s, v0.s[0]");
    expectDisasm(be, 0x0F804067, "fmlsl v7.2s, v3.2h, v0.h[0]");
    expectDisasm(be, 0x0F805067, "fmls v7.2s, v3.2s, v0.s[0]");
    expectDisasm(be, 0x0F806067, "smlsl v7.2d, v3.2s, v0.s[0]");
    expectDisasm(be, 0x0F807067, "sqdmlsl v7.2d, v3.2s, v0.s[0]");
    expectDisasm(be, 0x0F808067, "mul v7.2s, v3.2s, v0.s[0]");
    expectDisasm(be, 0x0F809067, "fmul v7.2s, v3.2s, v0.s[0]");
    expectDisasm(be, 0x0F80A067, "smull v7.2d, v3.2s, v0.s[0]");
    expectDisasm(be, 0x0F80B067, "sqdmull v7.2d, v3.2s, v0.s[0]");
    expectDisasm(be, 0x0F80C067, "sqdmulh v7.2s, v3.2s, v0.s[0]");
    expectDisasm(be, 0x0F80D067, "sqrdmulh v7.2s, v3.2s, v0.s[0]");
    expectDisasm(be, 0x0F0004A7, "movi v7.2s, #5");
    expectDisasm(be, 0x0F0014A7, "orr v7.2s, #5");
    expectDisasm(be, 0x0F0084A7, "movi v7.4h, #5");
    expectDisasm(be, 0x0F0094A7, "orr v7.4h, #5");
    expectDisasm(be, 0x0F00E4A7, "movi v7.8b, #5");
    expectDisasm(be, 0x0F00F4A7, "fmov v7.2s, #2.62500000");
    expectDisasm(be, 0x0F00FCA7, "fmov v7.4h, #2.62500000");
    expectDisasm(be, 0x0F0804A7, "sshr v7.8b, v5.8b, #8");
    expectDisasm(be, 0x0F0814A7, "ssra v7.8b, v5.8b, #8");
    expectDisasm(be, 0x0F0824A7, "srshr v7.8b, v5.8b, #8");
    expectDisasm(be, 0x0F0834A7, "srsra v7.8b, v5.8b, #8");
    expectDisasm(be, 0x0F0854A7, "shl v7.8b, v5.8b, #0");
    expectDisasm(be, 0x0F0874A7, "sqshl v7.8b, v5.8b, #0");
    expectDisasm(be, 0x0F0884A7, "shrn v7.8b, v5.8h, #8");
    expectDisasm(be, 0x0F088CA7, "rshrn v7.8b, v5.8h, #8");
    expectDisasm(be, 0x0F0894A7, "sqshrn v7.8b, v5.8h, #8");
    expectDisasm(be, 0x0F089CA7, "sqrshrn v7.8b, v5.8h, #8");
    expectDisasm(be, 0x0F08A4A7, "sshll v7.8h, v5.8b, #0");
    expectDisasm(be, 0x0F1004A7, "sshr v7.4h, v5.4h, #0x10");
    expectDisasm(be, 0x0F1014A7, "ssra v7.4h, v5.4h, #0x10");
    expectDisasm(be, 0x0F1024A7, "srshr v7.4h, v5.4h, #0x10");
    expectDisasm(be, 0x0F1034A7, "srsra v7.4h, v5.4h, #0x10");
    expectDisasm(be, 0x0F1054A7, "shl v7.4h, v5.4h, #0");
    expectDisasm(be, 0x0F1074A7, "sqshl v7.4h, v5.4h, #0");
    expectDisasm(be, 0x0F1084A7, "shrn v7.4h, v5.4s, #0x10");
    expectDisasm(be, 0x0F108CA7, "rshrn v7.4h, v5.4s, #0x10");
    expectDisasm(be, 0x0F1094A7, "sqshrn v7.4h, v5.4s, #0x10");
    expectDisasm(be, 0x0F109CA7, "sqrshrn v7.4h, v5.4s, #0x10");
    expectDisasm(be, 0x0F10A4A7, "sshll v7.4s, v5.4h, #0");
    expectDisasm(be, 0x0F10E4A7, "scvtf v7.4h, v5.4h, #0x10");
    expectDisasm(be, 0x0F10FCA7, "fcvtzs v7.4h, v5.4h, #0x10");
    expectDisasm(be, 0x0F2004A7, "sshr v7.2s, v5.2s, #0x20");
    expectDisasm(be, 0x0F2014A7, "ssra v7.2s, v5.2s, #0x20");
    expectDisasm(be, 0x0F2024A7, "srshr v7.2s, v5.2s, #0x20");
    expectDisasm(be, 0x0F2034A7, "srsra v7.2s, v5.2s, #0x20");
    expectDisasm(be, 0x0F2054A7, "shl v7.2s, v5.2s, #0");
    expectDisasm(be, 0x0F2074A7, "sqshl v7.2s, v5.2s, #0");
    expectDisasm(be, 0x0F2084A7, "shrn v7.2s, v5.2d, #0x20");
    expectDisasm(be, 0x0F208CA7, "rshrn v7.2s, v5.2d, #0x20");
    expectDisasm(be, 0x0F2094A7, "sqshrn v7.2s, v5.2d, #0x20");
    expectDisasm(be, 0x0F209CA7, "sqrshrn v7.2s, v5.2d, #0x20");
    expectDisasm(be, 0x0F20A4A7, "sshll v7.2d, v5.2s, #0");
    expectDisasm(be, 0x0F20E4A7, "scvtf v7.2s, v5.2s, #0x20");
    expectDisasm(be, 0x0F20FCA7, "fcvtzs v7.2s, v5.2s, #0x20");
    expectDisasm(be, 0x2F009067, "fmulx v7.4h, v3.4h, v0.h[0]");
    expectDisasm(be, 0x2F400067, "mla v7.4h, v3.4h, v0.h[0]");
    expectDisasm(be, 0x2F402067, "umlal v7.4s, v3.4h, v0.h[0]");
    expectDisasm(be, 0x2F404067, "mls v7.4h, v3.4h, v0.h[0]");
    expectDisasm(be, 0x2F406067, "umlsl v7.4s, v3.4h, v0.h[0]");
    expectDisasm(be, 0x2F40A067, "umull v7.4s, v3.4h, v0.h[0]");
    expectDisasm(be, 0x2F40D067, "sqrdmlah v7.4h, v3.4h, v0.h[0]");
    expectDisasm(be, 0x2F40F067, "sqrdmlsh v7.4h, v3.4h, v0.h[0]");
    expectDisasm(be, 0x2F800067, "mla v7.2s, v3.2s, v0.s[0]");
    expectDisasm(be, 0x2F802067, "umlal v7.2d, v3.2s, v0.s[0]");
    expectDisasm(be, 0x2F804067, "mls v7.2s, v3.2s, v0.s[0]");
    expectDisasm(be, 0x2F806067, "umlsl v7.2d, v3.2s, v0.s[0]");
    expectDisasm(be, 0x2F808067, "fmlal2 v7.2s, v3.2h, v0.h[0]");
    expectDisasm(be, 0x2F809067, "fmulx v7.2s, v3.2s, v0.s[0]");
    expectDisasm(be, 0x2F80A067, "umull v7.2d, v3.2s, v0.s[0]");
    expectDisasm(be, 0x2F80C067, "fmlsl2 v7.2s, v3.2h, v0.h[0]");
    expectDisasm(be, 0x2F80D067, "sqrdmlah v7.2s, v3.2s, v0.s[0]");
    expectDisasm(be, 0x2F80F067, "sqrdmlsh v7.2s, v3.2s, v0.s[0]");
    expectDisasm(be, 0x2F0004A7, "mvni v7.2s, #5");
    expectDisasm(be, 0x2F0014A7, "bic v7.2s, #5");
    expectDisasm(be, 0x2F0084A7, "mvni v7.4h, #5");
    expectDisasm(be, 0x2F0094A7, "bic v7.4h, #5");
    expectDisasm(be, 0x2F00E4A7, "movi d7, #0x00000000ff00ff");
    expectDisasm(be, 0x2F0804A7, "ushr v7.8b, v5.8b, #8");
    expectDisasm(be, 0x2F0814A7, "usra v7.8b, v5.8b, #8");
    expectDisasm(be, 0x2F0824A7, "urshr v7.8b, v5.8b, #8");
    expectDisasm(be, 0x2F0834A7, "ursra v7.8b, v5.8b, #8");
    expectDisasm(be, 0x2F0844A7, "sri v7.8b, v5.8b, #8");
    expectDisasm(be, 0x2F0854A7, "sli v7.8b, v5.8b, #0");
    expectDisasm(be, 0x2F0864A7, "sqshlu v7.8b, v5.8b, #0");
    expectDisasm(be, 0x2F0874A7, "uqshl v7.8b, v5.8b, #0");
    expectDisasm(be, 0x2F0884A7, "sqshrun v7.8b, v5.8h, #8");
    expectDisasm(be, 0x2F088CA7, "sqrshrun v7.8b, v5.8h, #8");
    expectDisasm(be, 0x2F0894A7, "uqshrn v7.8b, v5.8h, #8");
    expectDisasm(be, 0x2F089CA7, "uqrshrn v7.8b, v5.8h, #8");
    expectDisasm(be, 0x2F08A4A7, "ushll v7.8h, v5.8b, #0");
    expectDisasm(be, 0x2F1004A7, "ushr v7.4h, v5.4h, #0x10");
    expectDisasm(be, 0x2F1014A7, "usra v7.4h, v5.4h, #0x10");
    expectDisasm(be, 0x2F1024A7, "urshr v7.4h, v5.4h, #0x10");
    expectDisasm(be, 0x2F1034A7, "ursra v7.4h, v5.4h, #0x10");
    expectDisasm(be, 0x2F1044A7, "sri v7.4h, v5.4h, #0x10");
    expectDisasm(be, 0x2F1054A7, "sli v7.4h, v5.4h, #0");
    expectDisasm(be, 0x2F1064A7, "sqshlu v7.4h, v5.4h, #0");
    expectDisasm(be, 0x2F1074A7, "uqshl v7.4h, v5.4h, #0");
    expectDisasm(be, 0x2F1084A7, "sqshrun v7.4h, v5.4s, #0x10");
    expectDisasm(be, 0x2F108CA7, "sqrshrun v7.4h, v5.4s, #0x10");
    expectDisasm(be, 0x2F1094A7, "uqshrn v7.4h, v5.4s, #0x10");
    expectDisasm(be, 0x2F109CA7, "uqrshrn v7.4h, v5.4s, #0x10");
    expectDisasm(be, 0x2F10A4A7, "ushll v7.4s, v5.4h, #0");
    expectDisasm(be, 0x2F10E4A7, "ucvtf v7.4h, v5.4h, #0x10");
    expectDisasm(be, 0x2F10FCA7, "fcvtzu v7.4h, v5.4h, #0x10");
    expectDisasm(be, 0x2F2004A7, "ushr v7.2s, v5.2s, #0x20");
    expectDisasm(be, 0x2F2014A7, "usra v7.2s, v5.2s, #0x20");
    expectDisasm(be, 0x2F2024A7, "urshr v7.2s, v5.2s, #0x20");
    expectDisasm(be, 0x2F2034A7, "ursra v7.2s, v5.2s, #0x20");
    expectDisasm(be, 0x2F2044A7, "sri v7.2s, v5.2s, #0x20");
    expectDisasm(be, 0x2F2054A7, "sli v7.2s, v5.2s, #0");
    expectDisasm(be, 0x2F2064A7, "sqshlu v7.2s, v5.2s, #0");
    expectDisasm(be, 0x2F2074A7, "uqshl v7.2s, v5.2s, #0");
    expectDisasm(be, 0x2F2084A7, "sqshrun v7.2s, v5.2d, #0x20");
    expectDisasm(be, 0x2F208CA7, "sqrshrun v7.2s, v5.2d, #0x20");
    expectDisasm(be, 0x2F2094A7, "uqshrn v7.2s, v5.2d, #0x20");
    expectDisasm(be, 0x2F209CA7, "uqrshrn v7.2s, v5.2d, #0x20");
    expectDisasm(be, 0x2F20A4A7, "ushll v7.2d, v5.2s, #0");
    expectDisasm(be, 0x2F20E4A7, "ucvtf v7.2s, v5.2s, #0x20");
    expectDisasm(be, 0x2F20FCA7, "fcvtzu v7.2s, v5.2s, #0x20");
    expectDisasm(be, 0x4F001067, "fmla v7.8h, v3.8h, v0.h[0]");
    expectDisasm(be, 0x4F005067, "fmls v7.8h, v3.8h, v0.h[0]");
    expectDisasm(be, 0x4F009067, "fmul v7.8h, v3.8h, v0.h[0]");
    expectDisasm(be, 0x4F402067, "smlal2 v7.4s, v3.8h, v0.h[0]");
    expectDisasm(be, 0x4F403067, "sqdmlal2 v7.4s, v3.8h, v0.h[0]");
    expectDisasm(be, 0x4F406067, "smlsl2 v7.4s, v3.8h, v0.h[0]");
    expectDisasm(be, 0x4F407067, "sqdmlsl2 v7.4s, v3.8h, v0.h[0]");
    expectDisasm(be, 0x4F408067, "mul v7.8h, v3.8h, v0.h[0]");
    expectDisasm(be, 0x4F40A067, "smull2 v7.4s, v3.8h, v0.h[0]");
    expectDisasm(be, 0x4F40B067, "sqdmull2 v7.4s, v3.8h, v0.h[0]");
    expectDisasm(be, 0x4F40C067, "sqdmulh v7.8h, v3.8h, v0.h[0]");
    expectDisasm(be, 0x4F40D067, "sqrdmulh v7.8h, v3.8h, v0.h[0]");
    expectDisasm(be, 0x4F800067, "fmlal v7.4s, v3.4h, v0.h[0]");
    expectDisasm(be, 0x4F801067, "fmla v7.4s, v3.4s, v0.s[0]");
    expectDisasm(be, 0x4F802067, "smlal2 v7.2d, v3.4s, v0.s[0]");
    expectDisasm(be, 0x4F803067, "sqdmlal2 v7.2d, v3.4s, v0.s[0]");
    expectDisasm(be, 0x4F804067, "fmlsl v7.4s, v3.4h, v0.h[0]");
    expectDisasm(be, 0x4F805067, "fmls v7.4s, v3.4s, v0.s[0]");
    expectDisasm(be, 0x4F806067, "smlsl2 v7.2d, v3.4s, v0.s[0]");
    expectDisasm(be, 0x4F807067, "sqdmlsl2 v7.2d, v3.4s, v0.s[0]");
    expectDisasm(be, 0x4F808067, "mul v7.4s, v3.4s, v0.s[0]");
    expectDisasm(be, 0x4F809067, "fmul v7.4s, v3.4s, v0.s[0]");
    expectDisasm(be, 0x4F80A067, "smull2 v7.2d, v3.4s, v0.s[0]");
    expectDisasm(be, 0x4F80B067, "sqdmull2 v7.2d, v3.4s, v0.s[0]");
    expectDisasm(be, 0x4F80C067, "sqdmulh v7.4s, v3.4s, v0.s[0]");
    expectDisasm(be, 0x4F80D067, "sqrdmulh v7.4s, v3.4s, v0.s[0]");
    expectDisasm(be, 0x4FC01067, "fmla v7.2d, v3.2d, v0.d[0]");
    expectDisasm(be, 0x4FC05067, "fmls v7.2d, v3.2d, v0.d[0]");
    expectDisasm(be, 0x4FC09067, "fmul v7.2d, v3.2d, v0.d[0]");
    expectDisasm(be, 0x4F0004A7, "movi v7.4s, #5");
    expectDisasm(be, 0x4F0014A7, "orr v7.4s, #5");
    expectDisasm(be, 0x4F0084A7, "movi v7.8h, #5");
    expectDisasm(be, 0x4F0094A7, "orr v7.8h, #5");
    expectDisasm(be, 0x4F00E4A7, "movi v7.16b, #5");
    expectDisasm(be, 0x4F00F4A7, "fmov v7.4s, #2.62500000");
    expectDisasm(be, 0x4F00FCA7, "fmov v7.8h, #2.62500000");
    expectDisasm(be, 0x4F0804A7, "sshr v7.16b, v5.16b, #8");
    expectDisasm(be, 0x4F0814A7, "ssra v7.16b, v5.16b, #8");
    expectDisasm(be, 0x4F0824A7, "srshr v7.16b, v5.16b, #8");
    expectDisasm(be, 0x4F0834A7, "srsra v7.16b, v5.16b, #8");
    expectDisasm(be, 0x4F0854A7, "shl v7.16b, v5.16b, #0");
    expectDisasm(be, 0x4F0874A7, "sqshl v7.16b, v5.16b, #0");
    expectDisasm(be, 0x4F0884A7, "shrn2 v7.16b, v5.8h, #8");
    expectDisasm(be, 0x4F088CA7, "rshrn2 v7.16b, v5.8h, #8");
    expectDisasm(be, 0x4F0894A7, "sqshrn2 v7.16b, v5.8h, #8");
    expectDisasm(be, 0x4F089CA7, "sqrshrn2 v7.16b, v5.8h, #8");
    expectDisasm(be, 0x4F08A4A7, "sshll2 v7.8h, v5.16b, #0");
    expectDisasm(be, 0x4F1004A7, "sshr v7.8h, v5.8h, #0x10");
    expectDisasm(be, 0x4F1014A7, "ssra v7.8h, v5.8h, #0x10");
    expectDisasm(be, 0x4F1024A7, "srshr v7.8h, v5.8h, #0x10");
    expectDisasm(be, 0x4F1034A7, "srsra v7.8h, v5.8h, #0x10");
    expectDisasm(be, 0x4F1054A7, "shl v7.8h, v5.8h, #0");
    expectDisasm(be, 0x4F1074A7, "sqshl v7.8h, v5.8h, #0");
    expectDisasm(be, 0x4F1084A7, "shrn2 v7.8h, v5.4s, #0x10");
    expectDisasm(be, 0x4F108CA7, "rshrn2 v7.8h, v5.4s, #0x10");
    expectDisasm(be, 0x4F1094A7, "sqshrn2 v7.8h, v5.4s, #0x10");
    expectDisasm(be, 0x4F109CA7, "sqrshrn2 v7.8h, v5.4s, #0x10");
    expectDisasm(be, 0x4F10A4A7, "sshll2 v7.4s, v5.8h, #0");
    expectDisasm(be, 0x4F10E4A7, "scvtf v7.8h, v5.8h, #0x10");
    expectDisasm(be, 0x4F10FCA7, "fcvtzs v7.8h, v5.8h, #0x10");
    expectDisasm(be, 0x4F2004A7, "sshr v7.4s, v5.4s, #0x20");
    expectDisasm(be, 0x4F2014A7, "ssra v7.4s, v5.4s, #0x20");
    expectDisasm(be, 0x4F2024A7, "srshr v7.4s, v5.4s, #0x20");
    expectDisasm(be, 0x4F2034A7, "srsra v7.4s, v5.4s, #0x20");
    expectDisasm(be, 0x4F2054A7, "shl v7.4s, v5.4s, #0");
    expectDisasm(be, 0x4F2074A7, "sqshl v7.4s, v5.4s, #0");
    expectDisasm(be, 0x4F2084A7, "shrn2 v7.4s, v5.2d, #0x20");
    expectDisasm(be, 0x4F208CA7, "rshrn2 v7.4s, v5.2d, #0x20");
    expectDisasm(be, 0x4F2094A7, "sqshrn2 v7.4s, v5.2d, #0x20");
    expectDisasm(be, 0x4F209CA7, "sqrshrn2 v7.4s, v5.2d, #0x20");
    expectDisasm(be, 0x4F20A4A7, "sshll2 v7.2d, v5.4s, #0");
    expectDisasm(be, 0x4F20E4A7, "scvtf v7.4s, v5.4s, #0x20");
    expectDisasm(be, 0x4F20FCA7, "fcvtzs v7.4s, v5.4s, #0x20");
    expectDisasm(be, 0x4F4004A7, "sshr v7.2d, v5.2d, #0x40");
    expectDisasm(be, 0x4F4014A7, "ssra v7.2d, v5.2d, #0x40");
    expectDisasm(be, 0x4F4024A7, "srshr v7.2d, v5.2d, #0x40");
    expectDisasm(be, 0x4F4034A7, "srsra v7.2d, v5.2d, #0x40");
    expectDisasm(be, 0x4F4054A7, "shl v7.2d, v5.2d, #0");
    expectDisasm(be, 0x4F4074A7, "sqshl v7.2d, v5.2d, #0");
    expectDisasm(be, 0x4F40E4A7, "scvtf v7.2d, v5.2d, #0x40");
    expectDisasm(be, 0x4F40FCA7, "fcvtzs v7.2d, v5.2d, #0x40");
    expectDisasm(be, 0x6F009067, "fmulx v7.8h, v3.8h, v0.h[0]");
    expectDisasm(be, 0x6F400067, "mla v7.8h, v3.8h, v0.h[0]");
    expectDisasm(be, 0x6F402067, "umlal2 v7.4s, v3.8h, v0.h[0]");
    expectDisasm(be, 0x6F404067, "mls v7.8h, v3.8h, v0.h[0]");
    expectDisasm(be, 0x6F406067, "umlsl2 v7.4s, v3.8h, v0.h[0]");
    expectDisasm(be, 0x6F40A067, "umull2 v7.4s, v3.8h, v0.h[0]");
    expectDisasm(be, 0x6F40D067, "sqrdmlah v7.8h, v3.8h, v0.h[0]");
    expectDisasm(be, 0x6F40F067, "sqrdmlsh v7.8h, v3.8h, v0.h[0]");
    expectDisasm(be, 0x6F800067, "mla v7.4s, v3.4s, v0.s[0]");
    expectDisasm(be, 0x6F802067, "umlal2 v7.2d, v3.4s, v0.s[0]");
    expectDisasm(be, 0x6F804067, "mls v7.4s, v3.4s, v0.s[0]");
    expectDisasm(be, 0x6F806067, "umlsl2 v7.2d, v3.4s, v0.s[0]");
    expectDisasm(be, 0x6F808067, "fmlal2 v7.4s, v3.4h, v0.h[0]");
    expectDisasm(be, 0x6F809067, "fmulx v7.4s, v3.4s, v0.s[0]");
    expectDisasm(be, 0x6F80A067, "umull2 v7.2d, v3.4s, v0.s[0]");
    expectDisasm(be, 0x6F80C067, "fmlsl2 v7.4s, v3.4h, v0.h[0]");
    expectDisasm(be, 0x6F80D067, "sqrdmlah v7.4s, v3.4s, v0.s[0]");
    expectDisasm(be, 0x6F80F067, "sqrdmlsh v7.4s, v3.4s, v0.s[0]");
    expectDisasm(be, 0x6FC09067, "fmulx v7.2d, v3.2d, v0.d[0]");
    expectDisasm(be, 0x6F0004A7, "mvni v7.4s, #5");
    expectDisasm(be, 0x6F0014A7, "bic v7.4s, #5");
    expectDisasm(be, 0x6F0084A7, "mvni v7.8h, #5");
    expectDisasm(be, 0x6F0094A7, "bic v7.8h, #5");
    expectDisasm(be, 0x6F00E4A7, "movi v7.2d, #0x00000000ff00ff");
    expectDisasm(be, 0x6F00F4A7, "fmov v7.2d, #2.62500000");
    expectDisasm(be, 0x6F0804A7, "ushr v7.16b, v5.16b, #8");
    expectDisasm(be, 0x6F0814A7, "usra v7.16b, v5.16b, #8");
    expectDisasm(be, 0x6F0824A7, "urshr v7.16b, v5.16b, #8");
    expectDisasm(be, 0x6F0834A7, "ursra v7.16b, v5.16b, #8");
    expectDisasm(be, 0x6F0844A7, "sri v7.16b, v5.16b, #8");
    expectDisasm(be, 0x6F0854A7, "sli v7.16b, v5.16b, #0");
    expectDisasm(be, 0x6F0864A7, "sqshlu v7.16b, v5.16b, #0");
    expectDisasm(be, 0x6F0874A7, "uqshl v7.16b, v5.16b, #0");
    expectDisasm(be, 0x6F0884A7, "sqshrun2 v7.16b, v5.8h, #8");
    expectDisasm(be, 0x6F088CA7, "sqrshrun2 v7.16b, v5.8h, #8");
    expectDisasm(be, 0x6F0894A7, "uqshrn2 v7.16b, v5.8h, #8");
    expectDisasm(be, 0x6F089CA7, "uqrshrn2 v7.16b, v5.8h, #8");
    expectDisasm(be, 0x6F08A4A7, "ushll2 v7.8h, v5.16b, #0");
    expectDisasm(be, 0x6F1004A7, "ushr v7.8h, v5.8h, #0x10");
    expectDisasm(be, 0x6F1014A7, "usra v7.8h, v5.8h, #0x10");
    expectDisasm(be, 0x6F1024A7, "urshr v7.8h, v5.8h, #0x10");
    expectDisasm(be, 0x6F1034A7, "ursra v7.8h, v5.8h, #0x10");
    expectDisasm(be, 0x6F1044A7, "sri v7.8h, v5.8h, #0x10");
    expectDisasm(be, 0x6F1054A7, "sli v7.8h, v5.8h, #0");
    expectDisasm(be, 0x6F1064A7, "sqshlu v7.8h, v5.8h, #0");
    expectDisasm(be, 0x6F1074A7, "uqshl v7.8h, v5.8h, #0");
    expectDisasm(be, 0x6F1084A7, "sqshrun2 v7.8h, v5.4s, #0x10");
    expectDisasm(be, 0x6F108CA7, "sqrshrun2 v7.8h, v5.4s, #0x10");
    expectDisasm(be, 0x6F1094A7, "uqshrn2 v7.8h, v5.4s, #0x10");
    expectDisasm(be, 0x6F109CA7, "uqrshrn2 v7.8h, v5.4s, #0x10");
    expectDisasm(be, 0x6F10A4A7, "ushll2 v7.4s, v5.8h, #0");
    expectDisasm(be, 0x6F10E4A7, "ucvtf v7.8h, v5.8h, #0x10");
    expectDisasm(be, 0x6F10FCA7, "fcvtzu v7.8h, v5.8h, #0x10");
    expectDisasm(be, 0x6F2004A7, "ushr v7.4s, v5.4s, #0x20");
    expectDisasm(be, 0x6F2014A7, "usra v7.4s, v5.4s, #0x20");
    expectDisasm(be, 0x6F2024A7, "urshr v7.4s, v5.4s, #0x20");
    expectDisasm(be, 0x6F2034A7, "ursra v7.4s, v5.4s, #0x20");
    expectDisasm(be, 0x6F2044A7, "sri v7.4s, v5.4s, #0x20");
    expectDisasm(be, 0x6F2054A7, "sli v7.4s, v5.4s, #0");
    expectDisasm(be, 0x6F2064A7, "sqshlu v7.4s, v5.4s, #0");
    expectDisasm(be, 0x6F2074A7, "uqshl v7.4s, v5.4s, #0");
    expectDisasm(be, 0x6F2084A7, "sqshrun2 v7.4s, v5.2d, #0x20");
    expectDisasm(be, 0x6F208CA7, "sqrshrun2 v7.4s, v5.2d, #0x20");
    expectDisasm(be, 0x6F2094A7, "uqshrn2 v7.4s, v5.2d, #0x20");
    expectDisasm(be, 0x6F209CA7, "uqrshrn2 v7.4s, v5.2d, #0x20");
    expectDisasm(be, 0x6F20A4A7, "ushll2 v7.2d, v5.4s, #0");
    expectDisasm(be, 0x6F20E4A7, "ucvtf v7.4s, v5.4s, #0x20");
    expectDisasm(be, 0x6F20FCA7, "fcvtzu v7.4s, v5.4s, #0x20");
    expectDisasm(be, 0x6F4004A7, "ushr v7.2d, v5.2d, #0x40");
    expectDisasm(be, 0x6F4014A7, "usra v7.2d, v5.2d, #0x40");
    expectDisasm(be, 0x6F4024A7, "urshr v7.2d, v5.2d, #0x40");
    expectDisasm(be, 0x6F4034A7, "ursra v7.2d, v5.2d, #0x40");
    expectDisasm(be, 0x6F4044A7, "sri v7.2d, v5.2d, #0x40");
    expectDisasm(be, 0x6F4054A7, "sli v7.2d, v5.2d, #0");
    expectDisasm(be, 0x6F4064A7, "sqshlu v7.2d, v5.2d, #0");
    expectDisasm(be, 0x6F4074A7, "uqshl v7.2d, v5.2d, #0");
    expectDisasm(be, 0x6F40E4A7, "ucvtf v7.2d, v5.2d, #0x40");
    expectDisasm(be, 0x6F40FCA7, "fcvtzu v7.2d, v5.2d, #0x40");

    // ---- unsupported / unallocated ------------------------------------------
    // AdvSIMD indexed dot-product ops: decoded encodings are known-valid but
    // have no IR op yet -> rejected like the other crypto/dot mnemonics.
    expectDecodeFail(be, 0x0F80E067);   // sdot v7.2s, v3.8b, v0.4b[0]
    expectDecodeFail(be, 0x0F80F067);   // usdot v7.2s, v3.8b, v0.4b[0]
    expectDecodeFail(be, 0x2F80E067);   // udot v7.2s, v3.8b, v0.4b[0]
    expectDecodeFail(be, 0x0F00F067);   // sudot v7.2s, v3.8b, v0.4b[0]
    expectDecodeFail(be, 0x0F40F067);   // bfdot v7.2s, v3.4h, v0.2h[0]
    expectDecodeFail(be, 0x0FC0F067);   // bfmlalb v7.4s, v3.8h, v0.h[0]
    expectDecodeFail(be, 0x4FC0F067);   // bfmlalt v7.4s, v3.8h, v0.h[0]
    expectDecodeFail(be, 0x1E226800);   // fmaxnm s0, s0, s0 (no IR op)
    expectDecodeFail(be, 0xADC00440);   // ldp q0, q1 (SIMD vector pair)
    expectDecodeFail(be, 0x00000000);   // udf/unallocated space
    expectDecodeFail(be, 0xFFFFFFFF);   // all-ones: unallocated
    // SIMD load/store: invalid encodings rejected
    expectDecodeFail(be, 0x4C417000);   // rm != 0 without writeback
    expectDecodeFail(be, 0x4CE07000);   // R=1 in multiple-structure space
    expectDecodeFail(be, 0x4CA07000);   // ditto (bit21 set, imm8=0xa0)
    expectDecodeFail(be, 0x4D80C000);   // broadcast forms are loads only
    expectDecodeFail(be, 0x4D00E000);   // broadcast opc4=0xF unallocated
    expectDecodeFail(be, 0x4D009400);   // .d lane index requires S==0
    expectDecodeFail(be, 0x4D00A800);   // .s/.d: size<1> must be 0
    expectDecodeFail(be, 0x4D5F7000);   // rm=31 without writeback

    // ---- lift smoke ----------------------------------------------------------
    {
        DecodedInsn d = decWord(be, 0x8B020020);   // add x0, x1, x2
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.term.kind == TermKind::Fall);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 1);   // x0
    }
    {
        DecodedInsn d = decWord(be, 0x94000004);   // bl +0x10
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Call);
    }
    {
        DecodedInsn d = decWord(be, 0xD65F03C0);   // ret
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.term.kind == TermKind::Return);
    }
    {
        DecodedInsn d = decWord(be, 0xB4000080);   // cbz x0, +0x10
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.term.kind == TermKind::CondJump);
        CHECK(l.term.target == kPc + 0x10);
        CHECK(l.term.fallthrough == kPc + 4);
    }
    {
        DecodedInsn d = decWord(be, 0xF9400020);   // ldr x0, [x1]
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
    }
    {
        // AdvSIMD lane-wise add: assigns v0 (0x4000) a Concat-built value.
        DecodedInsn d = decWord(be, 0x4E228420);   // add v0.16b, v1.16b, v2.16b
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 0x4000);
    }
    {
        // uzp1 (permute, no lane-wise form) -> intrinsic assign to v0.
        DecodedInsn d = decWord(be, 0x4E021820);   // uzp1 v0.16b, v1.16b, v2.16b
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 0x4000);
    }
    {
        // movi v0.16b -> lane-wise splat (Assign of Concat/Imm tree, no
        // intrinsic call).
        DecodedInsn d = decWord(be, 0x4F00E400);   // movi v0.16b, #0
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 0x4000);
    }
    {
        // sshr v0.16b, v1.16b, #8 -> lane-wise Sar assigns.
        DecodedInsn d = decWord(be, 0x4F080420);   // sshr v0.16b, v1.16b, #8
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 0x4000);
    }
    {
        // sqshl (saturating) stays on the intrinsic path.
        DecodedInsn d = decWord(be, 0x4F087420);   // sqshl v0.16b, v1.16b, #0
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
    }
    {
        // fmla v0.4s, v1.4s, v2.s[1] -> lane-wise FP mul+add.
        DecodedInsn d = decWord(be, 0x4F811020);   // fmla v0.4s, v1.4s, v1.s[0]
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 0x4000);
    }
    {
        // smlal v0.4s, v1.4h, v2.h[0] -> lane-wise widening multiply.
        DecodedInsn d = decWord(be, 0x0F422020);   // smlal v0.4s, v1.4h, v2.h[0]
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 0x4000);
    }
    {
        // ld1 {v0.16b}, [x0], #16: vector load + base writeback.
        DecodedInsn d = decWord(be, 0x4CDF7000);
        LiftedInsn l = be.liftDecoded(d);
        bool sawV0 = false, sawX0 = false;
        for (const auto& s : l.stmts) {
            if (s.kind == StmtKind::Assign && s.dst == 0x4000) sawV0 = true;
            if (s.kind == StmtKind::Assign && s.dst == 1) sawX0 = true;
        }
        CHECK(sawV0 && sawX0);
    }
    {
        // st1 {v0.16b}, [x0]: one 16-byte store (two 8-byte halves).
        DecodedInsn d = decWord(be, 0x4C007000);
        LiftedInsn l = be.liftDecoded(d);
        int stores = 0;
        for (const auto& s : l.stmts)
            if (s.kind == StmtKind::Store) ++stores;
        CHECK(stores == 2);
    }
    {
        // ld4 interleaved .16b: four register assigns, lane-wise loads.
        DecodedInsn d = decWord(be, 0x4CDF0000);
        LiftedInsn l = be.liftDecoded(d);
        bool v[4] = {};
        for (const auto& s : l.stmts)
            if (s.kind == StmtKind::Assign && s.dst >= 0x4000 &&
                s.dst <= 0x4003) v[s.dst - 0x4000] = true;
        CHECK(v[0] && v[1] && v[2] && v[3]);
    }
    {
        // ld1r broadcast: assign v0 a replicated value.
        DecodedInsn d = decWord(be, 0x4D40C000);
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 0x4000);
    }
    {
        // ld1 {v0.b}[8], [x0]: lane insert preserving other lanes ->
        // assign to v0 containing Concat nodes.
        DecodedInsn d = decWord(be, 0x4D400000);
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 0x4000);
    }
    {
        // svc -> opaque syscall marker, never dropped.
        DecodedInsn d = decWord(be, 0xD4000001);
        LiftedInsn l = be.liftDecoded(d);
        CHECK(hasSyscall(l, kScArmBase +
            static_cast<uint32_t>(dc::arm64::Op::Svc) * 0x10000u));
    }
    {
        // Flag-setting op writes the NZCV pseudo-registers.
        DecodedInsn d = decWord(be, 0xAB020020);   // adds x0, x1, x2
        LiftedInsn l = be.liftDecoded(d);
        bool sawN = false, sawZ = false, sawC = false, sawV = false;
        for (const auto& s : l.stmts) {
            if (s.kind == StmtKind::Assign) {
                sawN |= (s.dst == 0x600);
                sawZ |= (s.dst == 0x601);
                sawC |= (s.dst == 0x602);
                sawV |= (s.dst == 0x603);
            }
        }
        CHECK(sawN && sawZ && sawC && sawV);
    }
    {
        // FP scalar load: assigns the v register (0x4000+n) with an
        // FP-typed load (fpSize == access width).
        DecodedInsn d = decWord(be, 0xBD400020);   // ldr s0, [x1]
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 0x4000);
        CHECK(l.stmts[0].value && l.stmts[0].value->fpSize == 4);
    }
    {
        // FP scalar store: fpSize marks the FP-typed store.
        DecodedInsn d = decWord(be, 0xFD000020);   // str d0, [x1]
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Store);
        CHECK(l.stmts[0].fpSize == 8);
    }
    {
        // fmov s0, w1 -> FMvWX unop into v0.
        DecodedInsn d = decWord(be, 0x1E270020);
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 0x4000);
        CHECK(l.stmts[0].value && l.stmts[0].value->kind == dc::Expr::Kind::Un &&
              l.stmts[0].value->unOp == dc::UnOp::FMvWX);
    }
    {
        // stxr: store + status=0 + opaque atomicity marker.
        DecodedInsn d = decWord(be, 0x88017C60);   // stxr w1, w0, [x3]
        LiftedInsn l = be.liftDecoded(d);
        bool sawStore = false, sawStatus = false;
        for (const auto& s : l.stmts) {
            if (s.kind == StmtKind::Store) sawStore = true;
            if (s.kind == StmtKind::Assign && s.dst == 2 &&
                s.value && s.value->kind == dc::Expr::Kind::Imm &&
                s.value->imm == 0) sawStatus = true;
        }
        CHECK(sawStore && sawStatus);
        CHECK(hasSyscall(l, kScArmBase +
            static_cast<uint32_t>(dc::arm64::Op::Exclusive) * 0x10000u));
    }
    {
        // cas: Ws gets the loaded old value + opaque marker.
        DecodedInsn d = decWord(be, 0x88A07C61);   // cas w0, w1, [x3]
        LiftedInsn l = be.liftDecoded(d);
        bool sawLoadAssign = false;
        for (const auto& s : l.stmts) {
            // cas w-size: old value is zext32(load) — accept any assign to Ws.
            if (s.kind == StmtKind::Assign && s.dst == 1)
                sawLoadAssign = true;
        }
        CHECK(sawLoadAssign);
        CHECK(hasSyscall(l, kScArmBase +
            static_cast<uint32_t>(dc::arm64::Op::Cas) * 0x10000u));
    }
    {
        // ldadd: old value to w9, RMW store, opaque marker.
        DecodedInsn d = decWord(be, 0xB8290020);   // ldadd w9, w0, [x1]
        LiftedInsn l = be.liftDecoded(d);
        bool sawAssign = false, sawStore = false;
        for (const auto& s : l.stmts) {
            if (s.kind == StmtKind::Assign && s.dst == 10) sawAssign = true;
            if (s.kind == StmtKind::Store) sawStore = true;
        }
        CHECK(sawAssign && sawStore);
        CHECK(hasSyscall(l, kScArmBase +
            static_cast<uint32_t>(dc::arm64::Op::Atomic) * 0x10000u));
    }
    {
        // smull: 64-bit product of sign-extended W operands into x0.
        DecodedInsn d = decWord(be, 0x9B217C00);   // smull x0, w0, w1
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 1);
    }
    {
        // crc32b: intrinsic with three args.
        // crc32b w0, w1, w2 -> w0 = zext32(crc32(...)) — intrinsic is wrapped.
        DecodedInsn d = decWord(be, 0x1AC24020);
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 1);
        const dc::Expr* v = l.stmts[0].value.get();
        // zext32() = ZeroExt(Extract(e,0,32),64); peel both layers.
        if (v && v->kind == dc::Expr::Kind::ZeroExt) v = v->lhs.get();
        if (v && v->kind == dc::Expr::Kind::Extract) v = v->lhs.get();
        CHECK(v && v->kind == dc::Expr::Kind::Intrinsic);
    }
    {
        // fcmp writes all four NZCV flags.
        DecodedInsn d = decWord(be, 0x1E222020);   // fcmp s1, s2
        LiftedInsn l = be.liftDecoded(d);
        int flagAssigns = 0;
        for (const auto& s : l.stmts) {
            if (s.kind == StmtKind::Assign && s.dst >= 0x600 && s.dst <= 0x603)
                ++flagAssigns;
        }
        CHECK(flagAssigns == 4);
    }
    {
        // fmadd s0, s1, s2, s3 -> Fma expr into v0 (0x4000).
        DecodedInsn d = decWord(be, 0x1F020C20);
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 0x4000);
        const dc::Expr* v = l.stmts[0].value.get();
        CHECK(v && v->kind == dc::Expr::Kind::Fma);
        CHECK(v->fmaOp == 0);   // fmadd
        CHECK(v->width == 4);
    }
    {
        // fjcvtzs w0, d1 -> W0 = zext32(intrinsic); opaque intrinsic expr.
        DecodedInsn d = decWord(be, 0x1E7E0020);
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 1);
        const dc::Expr* v = l.stmts[0].value.get();
        // zext32() = ZeroExt(Extract(e,0,32),64); peel both layers.
        if (v && v->kind == dc::Expr::Kind::ZeroExt) v = v->lhs.get();
        if (v && v->kind == dc::Expr::Kind::Extract) v = v->lhs.get();
        CHECK(v && v->kind == dc::Expr::Kind::Intrinsic);
    }
    {
        // frintz d0, d1 -> v0 = intrinsic(frint).
        DecodedInsn d = decWord(be, 0x1E65C020);
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 0x4000);
        const dc::Expr* v = l.stmts[0].value.get();
        CHECK(v && v->kind == dc::Expr::Kind::Intrinsic);
    }
    {
        // fcvtzs w0, s1, #4 -> fixed-point intrinsic with 3 args.
        DecodedInsn d = decWord(be, 0x1E18F020);
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 1);
        const dc::Expr* v = l.stmts[0].value.get();
        if (v && v->kind == dc::Expr::Kind::ZeroExt) v = v->lhs.get();
        if (v && v->kind == dc::Expr::Kind::Extract) v = v->lhs.get();
        CHECK(v && v->kind == dc::Expr::Kind::Intrinsic);
    }

    // ---- assembler -------------------------------------------------------------
    CHECK(be.canAssemble());

    // Known encodings (cross-checked).
    expectAsmWord(be, "mov x0, #0", 0xD2800000u);
    expectAsmWord(be, "ret", 0xD65F03C0u);
    expectAsmWord(be, "nop", 0xD503201Fu);
    expectAsmWord(be, "movz x0, #0x1234", 0xD2824680u);
    expectAsmWord(be, "add x0, x1, x2", 0x8B020020u);
    expectAsmWord(be, "ldr x0, [x1]", 0xF9400020u);
    expectAsmWord(be, "str w0, [sp, #-4]!", 0xB81FCFE0u);
    expectAsmWord(be, "b #8", 0x14000002u);
    expectAsmWord(be, "bl #0x100", 0x94000040u);
    expectAsmWord(be, "b.eq #4", 0x54000020u);
    expectAsmWord(be, "cbz x0, #8", 0xB4000040u);
    expectAsmWord(be, "tbz w0, #3, #8", 0x36180040u);
    expectAsmWord(be, "adr x0, #8", 0x10000040u);
    expectAsmWord(be, "svc #0", 0xD4000001u);
    expectAsmWord(be, "stp x29, x30, [sp, #-16]!", 0xA9BF7BFDu);
    expectAsmWord(be, "ldp x0, x1, [sp], #16", 0xA8C107E0u);
    expectAsmWord(be, "fmov s0, w1", 0x1E270020u);
    expectAsmWord(be, "fadd s0, s1, s2", 0x1E222820u);
    expectAsmWord(be, "fcmp s1, s2", 0x1E222020u);
    expectAsmWord(be, "smull x0, w0, w1", 0x9B217C00u);
    expectAsmWord(be, "crc32b w0, w1, w2", 0x1AC24020u);

    // AdvSIMD '01111' assembler: words verified against capstone 5.0.7.
    // VecModImm.
    expectAsmWord(be, "movi v7.2s, #5", 0x0F0004A7u);
    expectAsmWord(be, "orr v7.2s, #5", 0x0F0014A7u);
    expectAsmWord(be, "movi v7.4h, #5", 0x0F0084A7u);
    expectAsmWord(be, "orr v7.4h, #5", 0x0F0094A7u);
    expectAsmWord(be, "movi v7.8b, #5", 0x0F00E4A7u);
    expectAsmWord(be, "fmov v7.2s, #2.625", 0x0F00F4A7u);
    expectAsmWord(be, "fmov v7.4h, #2.625", 0x0F00FCA7u);
    expectAsmWord(be, "mvni v7.2s, #5", 0x2F0004A7u);
    // VecShiftImm.
    expectAsmWord(be, "sshr v7.8b, v5.8b, #8", 0x0F0804A7u);
    expectAsmWord(be, "ssra v7.8b, v5.8b, #8", 0x0F0814A7u);
    expectAsmWord(be, "srshr v7.8b, v5.8b, #8", 0x0F0824A7u);
    expectAsmWord(be, "srsra v7.8b, v5.8b, #8", 0x0F0834A7u);
    expectAsmWord(be, "shl v7.8b, v5.8b, #0", 0x0F0854A7u);
    expectAsmWord(be, "sqshl v7.8b, v5.8b, #0", 0x0F0874A7u);
    expectAsmWord(be, "shrn v7.8b, v5.8h, #8", 0x0F0884A7u);
    expectAsmWord(be, "rshrn v7.8b, v5.8h, #8", 0x0F088CA7u);
    expectAsmWord(be, "sqshrn v7.8b, v5.8h, #8", 0x0F0894A7u);
    expectAsmWord(be, "sqrshrn v7.8b, v5.8h, #8", 0x0F089CA7u);
    expectAsmWord(be, "sshll v7.8h, v5.8b, #0", 0x0F08A4A7u);
    expectAsmWord(be, "sshr v7.4h, v5.4h, #16", 0x0F1004A7u);
    expectAsmWord(be, "shrn v7.4h, v5.4s, #16", 0x0F1084A7u);
    expectAsmWord(be, "scvtf v7.4h, v5.4h, #16", 0x0F10E4A7u);
    expectAsmWord(be, "fcvtzs v7.4h, v5.4h, #16", 0x0F10FCA7u);
    expectAsmWord(be, "sshr v7.2s, v5.2s, #32", 0x0F2004A7u);
    expectAsmWord(be, "sshll v7.2d, v5.2s, #0", 0x0F20A4A7u);
    expectAsmWord(be, "scvtf v7.2s, v5.2s, #32", 0x0F20E4A7u);
    // VecIndexed.
    expectAsmWord(be, "fmla v7.4h, v3.4h, v0.h[0]", 0x0F001067u);
    expectAsmWord(be, "fmls v7.4h, v3.4h, v0.h[0]", 0x0F005067u);
    expectAsmWord(be, "fmul v7.4h, v3.4h, v0.h[0]", 0x0F009067u);
    expectAsmWord(be, "smlal v7.4s, v3.4h, v0.h[0]", 0x0F402067u);
    expectAsmWord(be, "sqdmlal v7.4s, v3.4h, v0.h[0]", 0x0F403067u);
    expectAsmWord(be, "smlsl v7.4s, v3.4h, v0.h[0]", 0x0F406067u);
    expectAsmWord(be, "mul v7.4h, v3.4h, v0.h[0]", 0x0F408067u);
    expectAsmWord(be, "smull v7.4s, v3.4h, v0.h[0]", 0x0F40A067u);
    expectAsmWord(be, "sqdmull v7.4s, v3.4h, v0.h[0]", 0x0F40B067u);
    expectAsmWord(be, "sqdmulh v7.4h, v3.4h, v0.h[0]", 0x0F40C067u);
    expectAsmWord(be, "sqrdmulh v7.4h, v3.4h, v0.h[0]", 0x0F40D067u);
    expectAsmWord(be, "fmlal v7.2s, v3.2h, v0.h[0]", 0x0F800067u);
    expectAsmWord(be, "fmla v7.2s, v3.2s, v0.s[0]", 0x0F801067u);
    expectAsmWord(be, "smlal v7.2d, v3.2s, v0.s[0]", 0x0F802067u);
    expectAsmWord(be, "fmlsl v7.2s, v3.2h, v0.h[0]", 0x0F804067u);
    expectAsmWord(be, "fmls v7.2s, v3.2s, v0.s[0]", 0x0F805067u);
    expectAsmWord(be, "smlsl v7.2d, v3.2s, v0.s[0]", 0x0F806067u);
    expectAsmWord(be, "mul v7.2s, v3.2s, v0.s[0]", 0x0F808067u);
    expectAsmWord(be, "fmul v7.2s, v3.2s, v0.s[0]", 0x0F809067u);
    expectAsmWord(be, "smull v7.2d, v3.2s, v0.s[0]", 0x0F80A067u);
    expectAsmWord(be, "fmulx v7.4h, v3.4h, v0.h[0]", 0x2F009067u);
    expectAsmWord(be, "mla v7.4h, v3.4h, v0.h[0]", 0x2F400067u);
    expectAsmWord(be, "umlal v7.4s, v3.4h, v0.h[0]", 0x2F402067u);
    expectAsmWord(be, "mls v7.4h, v3.4h, v0.h[0]", 0x2F404067u);
    expectAsmWord(be, "umlsl v7.4s, v3.4h, v0.h[0]", 0x2F406067u);
    expectAsmWord(be, "umull v7.4s, v3.4h, v0.h[0]", 0x2F40A067u);
    expectAsmWord(be, "sqrdmlah v7.4h, v3.4h, v0.h[0]", 0x2F40D067u);
    expectAsmWord(be, "sqrdmlsh v7.4h, v3.4h, v0.h[0]", 0x2F40F067u);
    expectAsmWord(be, "mla v7.2s, v3.2s, v0.s[0]", 0x2F800067u);
    expectAsmWord(be, "umlal v7.2d, v3.2s, v0.s[0]", 0x2F802067u);
    expectAsmWord(be, "mls v7.2s, v3.2s, v0.s[0]", 0x2F804067u);
    expectAsmWord(be, "umlsl v7.2d, v3.2s, v0.s[0]", 0x2F806067u);
    expectAsmWord(be, "fmlal2 v7.2s, v3.2h, v0.h[0]", 0x2F808067u);
    expectAsmWord(be, "fmulx v7.2s, v3.2s, v0.s[0]", 0x2F809067u);
    expectAsmWord(be, "umull v7.2d, v3.2s, v0.s[0]", 0x2F80A067u);
    expectAsmWord(be, "fmlsl2 v7.2s, v3.2h, v0.h[0]", 0x2F80C067u);
    expectAsmWord(be, "sqrdmlah v7.2s, v3.2s, v0.s[0]", 0x2F80D067u);
    expectAsmWord(be, "sqrdmlsh v7.2s, v3.2s, v0.s[0]", 0x2F80F067u);

    // Assemble -> decode -> disasm -> re-assemble round-trips.
    static const char* const kAsmCases[] = {
        "mov x0, #0",
        "mov x1, #0x1234",
        "mov x2, #-1",
        "movz x3, #0xabcd, lsl #16",
        "movk x4, #0x55",
        "mov x5, x6",
        "mov w7, w8, lsl #5",
        "mvn x9, x10",
        "neg x11, x12",
        "add x0, x1, x2",
        "add x0, x1, x2, lsl #3",
        "add x0, x1, w2, uxtw #2",
        "adds w3, w4, #42",
        "sub sp, sp, #16",
        "cmp x0, #7",
        "cmn w1, w2",
        "and x0, x1, x2",
        "and x0, x1, #0xff",
        "orr x0, x1, #0xff00",
        "eor w0, w1, w2, lsr #4",
        "tst x0, x1",
        "bic x0, x1, x2",
        "lsl x0, x1, #5",
        "lsr x0, x1, #5",
        "asr x0, x1, #5",
        "lsl x0, x1, x2",
        "lsr w0, w1, w2",
        "asr x0, x1, x2",
        "ror x0, x1, #13",
        "ror x0, x1, x2",
        "extr x0, x1, x2, #7",
        "ubfx x0, x1, #4, #8",
        "sbfx x0, x1, #4, #8",
        "bfi x0, x1, #4, #8",
        "ubfm x0, x1, #4, #20",
        "sbfm x0, x1, #4, #20",
        "bfm x0, x1, #4, #20",
        "sxtb x0, x1",
        "sxth x0, x1",
        "sxtw x0, x1",
        "csel x0, x1, x2, eq",
        "csinc x0, x1, x2, ne",
        "csinv x0, x1, x2, hs",
        "csneg x0, x1, x2, lo",
        "ccmp x0, x1, #5, eq",
        "ccmn w0, #3, #10, ne",
        "adc x0, x1, x2",
        "sbc x0, x1, x2",
        "adcs x0, x1, x2",
        "sbcs x0, x1, x2",
        "udiv x0, x1, x2",
        "sdiv x0, x1, x2",
        "rbit x0, x1",
        "rev x0, x1",
        "rev16 w0, w1",
        "rev32 x0, x1",
        "clz x0, x1",
        "cls x0, x1",
        "mul x0, x1, x2",
        "madd x0, x1, x2, x3",
        "msub x0, x1, x2, x3",
        "mneg x0, x1, x2",
        "smull x0, w1, w2",
        "umull x0, w1, w2",
        "smaddl x0, w1, w2, x3",
        "umsubl x0, w1, w2, x3",
        "smnegl x0, w1, w2",
        "crc32b w0, w1, w2",
        "crc32h w0, w1, w2",
        "crc32w w0, w1, w2",
        "crc32x w0, w1, x2",
        "crc32cb w0, w1, w2",
        "crc32cx w0, w1, x2",
        "b #0x40",
        "bl #0x40",
        "b.eq #0x40",
        "b.ne #0x40",
        "cbz x0, #0x40",
        "cbnz w0, #0x40",
        "tbz x0, #5, #0x40",
        "tbnz w0, #5, #0x40",
        "br x30",
        "blr x30",
        "ret",
        "ret x0",
        "adr x0, #0x20",
        "adrp x0, #0x1000",
        "ldr x0, #0x20",
        "ldr w0, [x1]",
        "ldr x0, [x1, #8]",
        "ldr x0, [x1, #-8]",
        "str x0, [x1, #8]",
        "ldur x0, [x1, #-8]",
        "stur x0, [x1, #-8]",
        "ldrb w0, [x1]",
        "ldrh w0, [x1]",
        "strb w0, [x1, #3]",
        "strh w0, [x1, #2]",
        "ldrsb x0, [x1]",
        "ldrsb w0, [x1]",
        "ldrsh x0, [x1]",
        "ldrsw x0, [x1]",
        "ldr x0, [x1], #8",
        "ldr x0, [x1, #8]!",
        "ldr x0, [x1, x2]",
        "ldr x0, [x1, w2, uxtw]",
        "ldr x0, [x1, x2, lsl #3]",
        "ldp x0, x1, [sp, #-16]!",
        "ldp x0, x1, [sp], #16",
        "stp x0, x1, [sp]",
        "ldnp w0, w1, [x2]",
        "stnp x0, x1, [x2, #16]",
        "ldpsw x0, x1, [x2]",
        "ldr s0, [x1]",
        "ldr d0, [x1, #8]",
        "str s0, [x1]",
        "str d0, [x1]",
        "ldur s0, [x1, #-4]",
        "ldr s0, [x1], #4",
        "fmov s0, s1",
        "fmov d0, d1",
        "fmov s0, w1",
        "fmov d0, x1",
        "fmov w0, s1",
        "fmov x0, d1",
        "fmov s0, #0x3f800000",
        "fneg s0, s1",
        "fabs d0, d1",
        "fsqrt s0, s1",
        "fcvt s0, d1",
        "fcvt d0, s1",
        "fadd s0, s1, s2",
        "fsub d0, d1, d2",
        "fmul s0, s1, s2",
        "fdiv d0, d1, d2",
        "fmax s0, s1, s2",
        "fmin d0, d1, d2",
        "fcmp s0, s1",
        "fcmp d0, #0.0",
        "fcmpe s0, s1",
        "fccmp s0, s1, #4, eq",
        "fccmpe d0, d1, #4, ne",
        "fcsel s0, s1, s2, eq",
        "scvtf s0, w1",
        "scvtf d0, x1",
        "ucvtf s0, w1",
        "fcvtzs w0, s1",
        "fcvtzu x0, d1",
        "fcvtns w0, s1",
        "fcvtms x0, d1",
        "fcvtps w0, s1",
        "fcvtpu x0, d1",
        "fcvtas w0, s1",
        "fcvtau x0, d1",
        "fmadd s0, s1, s2, s3",
        "fmsub d0, d1, d2, d3",
        "fnmadd s0, s1, s2, s3",
        "fnmsub d4, d5, d6, d7",
        "fjcvtzs w0, d1",
        "fjcvtzs w3, d9",
        "frintn s0, s1",
        "frintm s2, s3",
        "frinta d0, d1",
        "frintx s4, s5",
        "frint32z s0, s1",
        "frint64z d0, d1",
        "frintp s2, s3",
        "frintz d4, d5",
        "frinti s0, s1",
        "frint32x s2, s3",
        "frint64x d0, d1",
        "fcvtzs w0, s1, #4",
        "fcvtzu x0, d1, #8",
        "scvtf s0, w1, #4",
        "ucvtf d0, x1, #16",
        "fcvtzs x0, s1, #32",
        "nop",
        "yield",
        "wfe",
        "sev",
        "dsb sy",
        "dmb sy",
        "isb",
        "clrex",
        "msr daifset, #2",
        "msr daifclr, #2",
        "eret",
        "drps",
        "svc #0",
        "hvc #1",
        "smc #2",
        "brk #3",
        "hlt #4",
        "dcps1",
        "dcps2",
        "dcps3",
        "mrs x0, s3_0_c4_c2_0",
        "msr s3_3_c4_c2_0, x0",
        // AdvSIMD '01111' round-trips (disasm text re-assembles).
        "movi v0.16b, #0x25",
        "mvni v0.8h, #0x12, lsl #8",
        "orr v1.4s, #0x45, lsl #24",
        "bic v2.2s, #0x80, lsl #16",
        "movi v3.4s, #0x7f, msl #8",
        "mvni v4.2s, #0x01, msl #16",
        "movi v5.2d, #0x0000ff000000ff00",
        "movi d6, #0x000000000000ff00",
        "fmov v7.4s, #1.50000000",
        "fmov v8.8h, #-2.00000000",
        "fmov v9.2d, #4.00000000",
        "sshr v0.16b, v1.16b, #3",
        "ushr v2.8h, v3.8h, #9",
        "ssra v4.4s, v5.4s, #17",
        "sri v6.2d, v7.2d, #33",
        "sli v8.16b, v9.16b, #5",
        "sqshl v10.8h, v11.8h, #7",
        "uqshl v12.4s, v13.4s, #11",
        "shl v14.2d, v15.2d, #63",
        "shrn v16.8b, v17.8h, #4",
        "rshrn2 v18.8h, v19.4s, #9",
        "sqshrun v20.4h, v21.4s, #2",
        "sshll v22.8h, v23.8b, #0",
        "ushll2 v24.4s, v25.8h, #6",
        "scvtf v26.4h, v27.4h, #8",
        "fcvtzu v28.2s, v29.2s, #20",
        "fmla v0.4h, v1.4h, v2.h[3]",
        "fmls v3.8h, v4.8h, v5.h[7]",
        "fmul v6.2s, v7.2s, v8.s[2]",
        "fmulx v9.4s, v10.4s, v11.s[1]",
        "mul v12.4h, v13.4h, v14.h[5]",
        "mla v15.8h, v16.8h, v14.h[2]",
        "mls v18.2s, v19.2s, v20.s[3]",
        "sqdmulh v21.8h, v22.8h, v13.h[0]",
        "sqrdmlah v24.4s, v25.4s, v26.s[2]",
        "smlal v27.4s, v28.4h, v9.h[6]",
        "smlal2 v30.4s, v31.8h, v0.h[1]",
        "umlal v1.2d, v2.2s, v3.s[3]",
        "smull2 v4.2d, v5.4s, v6.s[0]",
        "sqdmull v7.4s, v8.4h, v9.h[4]",
        "fmlal v10.2s, v11.2h, v12.h[2]",
        "fmlsl2 v13.4s, v14.4h, v15.h[3]",
        "fmla v16.2d, v17.2d, v18.d[1]",
    };
    for (const char* t : kAsmCases) expectAsmRoundTrip(be, t);

    // Multi-line block assembly.
    {
        auto r = dc::arm64::assembleBlockArm64(
            "mov x0, #1\nadd x0, x0, #1 // bump", kPc);
        CHECK(r.ok);
        if (r.ok) {
            CHECK(r.value.size() == 8);
            if (r.value.size() == 8) {
                const uint32_t w0 = static_cast<uint32_t>(r.value[0]) |
                    (static_cast<uint32_t>(r.value[1]) << 8) |
                    (static_cast<uint32_t>(r.value[2]) << 16) |
                    (static_cast<uint32_t>(r.value[3]) << 24);
                const uint32_t w1 = static_cast<uint32_t>(r.value[4]) |
                    (static_cast<uint32_t>(r.value[5]) << 8) |
                    (static_cast<uint32_t>(r.value[6]) << 16) |
                    (static_cast<uint32_t>(r.value[7]) << 24);
                CHECK(w0 == 0xD2800020u);   // mov x0, #1
                CHECK(w1 == 0x91000400u);   // add x0, x0, #1
            }
        }
    }
    {
        // Block errors report the line number.
        auto r = dc::arm64::assembleBlockArm64("nop\nbogus insn", kPc);
        CHECK(!r.ok);
        if (!r.ok)
            CHECK(r.error.find("line 2") != std::string::npos);
    }

    // Bad input must fail cleanly.
    expectAsmFail(be, "bogus");
    expectAsmFail(be, "add x0, x1");
    expectAsmFail(be, "add x0, x1, x2, x3, x4");
    expectAsmFail(be, "mov x0, #0x123456789abcdef0");  // not a bitmask/lane
    expectAsmFail(be, "ldr x0, [x1, #0x100000]");       // out of range
    expectAsmFail(be, "b #0x10000000");                // out of range
    expectAsmFail(be, "fmov q0, q1");                  // quad rejected
    expectAsmFail(be, "");
    // AdvSIMD '01111' rejects.
    expectAsmFail(be, "movi v0.4s, #300");             // imm > 255
    expectAsmFail(be, "movi v0.4s, #5, lsl #4");       // bad shift
    expectAsmFail(be, "mvni v0.16b, #5");              // no .b mvni
    expectAsmFail(be, "orr v0.2d, #5");                // no .d orr form
    expectAsmFail(be, "movi v0.1d, #0");               // .d needs .2d
    expectAsmFail(be, "fmov v0.16b, #1.0");            // no .b fmov
    expectAsmFail(be, "fmov v0.4s, #1.1");             // not imm8-encodable
    expectAsmFail(be, "sshr v0.8b, v1.8b, #9");        // shift > esize
    expectAsmFail(be, "shl v0.8b, v1.8h, #1");         // mismatched arr
    expectAsmFail(be, "shrn v0.8b, v1.8b, #4");        // narrow needs wide src
    expectAsmFail(be, "sshll v0.8h, v1.8h, #0");       // long needs narrow src
    expectAsmFail(be, "fmla v0.4s, v1.4s, v2.s[4]");   // .s index max 3
    expectAsmFail(be, "fmla v0.4h, v1.4h, v2.h[8]");   // .h index max 7
    expectAsmFail(be, "fmla v0.2d, v1.2d, v2.d[2]");   // .d index max 1
    expectAsmFail(be, "fmla v0.4h, v1.4h, v16.h[0]");  // vm > 15 for .h
    expectAsmFail(be, "mul v0.4s, v1.4s, v2.h[0]");    // wrong elem letter
    expectAsmFail(be, "smlal v0.4s, v1.8h, v2.h[0]");  // widen needs '2' suffix
    expectAsmFail(be, "smlal2 v0.4s, v1.4h, v2.h[0]"); // '2' needs wide src
    expectAsmFail(be, "sdot v0.4s, v1.4s, v2.s[0]");   // decoder rejects sdot
    expectAsmFail(be, "fcmla v0.4h, v1.4h, v2.h[0]");  // decoder rejects fcmla

    // ---- backendFor() self-registration --------------------------------------
    CHECK(dc::backendFor(dc::ArchId::AARCH64) == &be);

    if (failures == 0) {
        std::printf("dc_arm_tests: all checks passed\n");
        return 0;
    }
    std::printf("dc_arm_tests: %d check(s) failed\n", failures);
    return 1;
}
