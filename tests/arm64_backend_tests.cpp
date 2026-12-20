// AArch64 IArchBackend tests (dc_arm): decode/format round-trips on
// hand-encoded A64 words (encodings cross-checked against capstone 5.0.9),
// lift smoke over the supported subset, unsupported-encoding rejection
// (FP/SIMD, unallocated), and the backendFor() self-registration.
// Built as its own executable (dc_arm_tests) like dc_x86_tests.

#include "dc/arch_backend.hpp"
#include "dc/arm32.hpp"
#include "dc/arm64.hpp"
#include "dc/arm64_asm.hpp"

#include <cstdint>
#include <cstdio>
#include <string>
#include <unordered_set>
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

// True when `e` or any descendant is a Un node with `op`.
bool exprHasUnOp(const dc::ExprPtr& e, dc::UnOp op) {
    if (!e) return false;
    if (e->kind == dc::Expr::Kind::Un && e->unOp == op) return true;
    if (exprHasUnOp(e->lhs, op) || exprHasUnOp(e->rhs, op) ||
        exprHasUnOp(e->selElse, op))
        return true;
    for (const auto& a : e->args)
        if (exprHasUnOp(a, op)) return true;
    return false;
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

// Syscall pseudo base for arm64 system markers (dc/ir.hpp encoding).
constexpr uint32_t kScArmBase = dc::kScA64OpaqueBase;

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
    expectDisasm(be, 0xD61F03E0, "br xzr");
    expectDisasm(be, 0xD63F0020, "blr x1");
    expectDisasm(be, 0xD63F03E0, "blr xzr");
    expectDisasm(be, 0xD65F03E0, "ret xzr");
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
    expectDisasm(be, 0x9B427C20, "smulh x0, x1, x2");
    expectDisasm(be, 0x9BC27C20, "umulh x0, x1, x2");

    // ---- mov aliases ---------------------------------------------------------
    expectDisasm(be, 0xAA0103E0, "mov x0, x1");       // orr x0, xzr, x1
    expectDisasm(be, 0xAA2103E0, "mvn x0, x1");       // orn x0, xzr, x1

    // ---- scalar FP / SIMD load-store ----------------------------------------
    // (encodings verified against capstone 5.0.7)
    expectDisasm(be, 0x3D000020, "str b0, [x1]");
    expectDisasm(be, 0x7D000020, "str h0, [x1]");
    expectDisasm(be, 0x7D400020, "ldr h0, [x1]");
    expectDisasm(be, 0xBD000020, "str s0, [x1]");
    expectDisasm(be, 0xBD400020, "ldr s0, [x1]");
    expectDisasm(be, 0xFD000020, "str d0, [x1]");
    expectDisasm(be, 0xFD400020, "ldr d0, [x1]");
    expectDisasm(be, 0x3D800020, "str q0, [x1]");
    expectDisasm(be, 0x3DC00020, "ldr q0, [x1]");

    // ---- MTE boundary forms ------------------------------------------------
    // Encodings verified with aarch64-linux-gnu-objdump.
    expectDisasm(be, 0xD9600000, "ldg x0, [x0]");
    expectDisasm(be, 0xD9600800, "stzg x0, [x0]");
    expectDisasm(be, 0xD9200800, "stg x0, [x0]");
    expectDisasm(be, 0xD9A00800, "st2g x0, [x0]");
    expectDisasm(be, 0xD9E00800, "stz2g x0, [x0]");
    expectDisasm(be, 0xD9200400, "stg x0, [x0], #0");
    expectDisasm(be, 0xD9200C00, "stg x0, [x0, #0]!");
    expectDisasm(be, 0xD9BFE860, "st2g x0, [x3, #-32]");
    expectDisasm(be, 0x9AC11000, "irg x0, x0, x1");
    expectDisasm(be, 0x9AC11401, "gmi x1, x0, x1");

    // FEAT_MOPS memory copy/set stages and scalar AdvSIMD forms.
    expectDisasm(be, 0x19010443, "cpyfp [x3]!, [x1]!, x2!");
    expectDisasm(be, 0x19410443, "cpyfm [x3]!, [x1]!, x2!");
    expectDisasm(be, 0x19810443, "cpyfe [x3]!, [x1]!, x2!");
    expectDisasm(be, 0x19C10443, "setp [x3]!, x2!, x1");
    expectDisasm(be, 0x19C14443, "setm [x3]!, x2!, x1");
    expectDisasm(be, 0x19C18443, "sete [x3]!, x2!, x1");
    expectDisasm(be, 0x1D010443, "cpyp [x3]!, [x1]!, x2!");
    expectDisasm(be, 0x1D410443, "cpym [x3]!, [x1]!, x2!");
    expectDisasm(be, 0x1D810443, "cpye [x3]!, [x1]!, x2!");
    expectDisasm(be, 0x5EF1BBDF, "addp d31, v30.2d");
    expectDisasm(be, 0x5EF1BAFF, "addp d31, v23.2d");
    expectDisasm(be, 0x7EE08BFF, "cmge d31, d31, #0");

    // Predicated byte-vector memory, loop predicates, and SME ZA stores.
    expectDisasm(be, 0xA400A020, "ld1b {z0.b}, p0/z, [x1]");
    expectDisasm(be, 0xA401A021, "ld1b {z1.b}, p0/z, [x1, #1, mul vl]");
    expectDisasm(be, 0xE400E060, "st1b {z0.b}, p0, [x3]");
    expectDisasm(be, 0xE401E061, "st1b {z1.b}, p0, [x3, #1, mul vl]");
    expectDisasm(be, 0xA4024421, "ld1b {z1.b}, p1/z, [x1, x2]");
    expectDisasm(be, 0xE4024401, "st1b {z1.b}, p1, [x0, x2]");
    expectDisasm(be, 0x25221FE0, "whilelo p0.b, xzr, x2");
    expectDisasm(be, 0xE1206200, "str za[w15, 0], [x16]");
    expectDisasm(be, 0xE1206201, "str za[w15, 1], [x16, #1, mul vl]");

    // ---- SVE/SME boundary forms (VL-dependent or predicate state) --------
    // Encodings verified with aarch64-linux-gnu-objdump.
    expectDisasm(be, 0x0420E3E6, "cntb x6");
    expectDisasm(be, 0x04E0E3E0, "cntd x0");
    expectDisasm(be, 0x04305A10, "addsvl x16, x16, #16");
    expectDisasm(be, 0x05203820, "mov z0.b, w1");
    expectDisasm(be, 0x2518E3E0, "ptrue p0.b");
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
    expectDisasm(be, 0xAD408440, "ldp q0, q1, [x2, #16]");
    expectDisasm(be, 0xAD007C1F, "stp q31, q31, [x0]");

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

    // ---- AdvSIMD 01110 space: VecThreeSame/Misc/Permute -------------------
    // Encodings + text verified against capstone.
expectDisasm(be, 0x0E220020u, "saddl v0.8h, v1.8b, v2.8b");
expectDisasm(be, 0x4E220020u, "saddl2 v0.8h, v1.16b, v2.16b");
expectDisasm(be, 0x0E222020u, "ssubl v0.8h, v1.8b, v2.8b");
expectDisasm(be, 0x4E222020u, "ssubl2 v0.8h, v1.16b, v2.16b");
expectDisasm(be, 0x0E224020u, "addhn v0.8b, v1.8h, v2.8h");
expectDisasm(be, 0x4E224020u, "addhn2 v0.16b, v1.8h, v2.8h");
expectDisasm(be, 0x0E226020u, "subhn v0.8b, v1.8h, v2.8h");
expectDisasm(be, 0x4E226020u, "subhn2 v0.16b, v1.8h, v2.8h");
expectDisasm(be, 0x0E228020u, "smlal v0.8h, v1.8b, v2.8b");
expectDisasm(be, 0x4E228020u, "smlal2 v0.8h, v1.16b, v2.16b");
expectDisasm(be, 0x0E22A020u, "smlsl v0.8h, v1.8b, v2.8b");
expectDisasm(be, 0x4E22A020u, "smlsl2 v0.8h, v1.16b, v2.16b");
expectDisasm(be, 0x0E22C020u, "smull v0.8h, v1.8b, v2.8b");
expectDisasm(be, 0x4E22C020u, "smull2 v0.8h, v1.16b, v2.16b");
expectDisasm(be, 0x0E22E020u, "pmull v0.8h, v1.8b, v2.8b");
expectDisasm(be, 0x4E22E020u, "pmull2 v0.8h, v1.16b, v2.16b");
expectDisasm(be, 0x0E620020u, "saddl v0.4s, v1.4h, v2.4h");
expectDisasm(be, 0x4E620020u, "saddl2 v0.4s, v1.8h, v2.8h");
expectDisasm(be, 0x0E624020u, "addhn v0.4h, v1.4s, v2.4s");
expectDisasm(be, 0x4E624020u, "addhn2 v0.8h, v1.4s, v2.4s");
expectDisasm(be, 0x0EA20020u, "saddl v0.2d, v1.2s, v2.2s");
expectDisasm(be, 0x4EA20020u, "saddl2 v0.2d, v1.4s, v2.4s");
expectDisasm(be, 0x0EA24020u, "addhn v0.2s, v1.2d, v2.2d");
expectDisasm(be, 0x4EA24020u, "addhn2 v0.4s, v1.2d, v2.2d");
expectDisasm(be, 0x2E220020u, "uaddl v0.8h, v1.8b, v2.8b");
expectDisasm(be, 0x6E220020u, "uaddl2 v0.8h, v1.16b, v2.16b");
expectDisasm(be, 0x2E228020u, "umlal v0.8h, v1.8b, v2.8b");
expectDisasm(be, 0x6E228020u, "umlal2 v0.8h, v1.16b, v2.16b");
expectDisasm(be, 0x2E22A020u, "umlsl v0.8h, v1.8b, v2.8b");
expectDisasm(be, 0x6E22A020u, "umlsl2 v0.8h, v1.16b, v2.16b");
expectDisasm(be, 0x2E22C020u, "umull v0.8h, v1.8b, v2.8b");
expectDisasm(be, 0x6E22C020u, "umull2 v0.8h, v1.16b, v2.16b");
expectDisasm(be, 0x2E620020u, "uaddl v0.4s, v1.4h, v2.4h");
expectDisasm(be, 0x6E620020u, "uaddl2 v0.4s, v1.8h, v2.8h");
expectDisasm(be, 0x2EA20020u, "uaddl v0.2d, v1.2s, v2.2s");
expectDisasm(be, 0x6EA20020u, "uaddl2 v0.2d, v1.4s, v2.4s");
expectDisasm(be, 0x0E200020u, "saddl v0.8h, v1.8b, v0.8b");
expectDisasm(be, 0x0E250020u, "saddl v0.8h, v1.8b, v5.8b");
expectDisasm(be, 0x0E3F0020u, "saddl v0.8h, v1.8b, v31.8b");
expectDisasm(be, 0x4E200020u, "saddl2 v0.8h, v1.16b, v0.16b");
expectDisasm(be, 0x4E250020u, "saddl2 v0.8h, v1.16b, v5.16b");
expectDisasm(be, 0x4E3F0020u, "saddl2 v0.8h, v1.16b, v31.16b");
expectDisasm(be, 0x0E201020u, "saddw v0.8h, v1.8h, v0.8b");
expectDisasm(be, 0x0E251020u, "saddw v0.8h, v1.8h, v5.8b");
expectDisasm(be, 0x0E3F1020u, "saddw v0.8h, v1.8h, v31.8b");
expectDisasm(be, 0x4E201020u, "saddw2 v0.8h, v1.8h, v0.16b");
expectDisasm(be, 0x4E251020u, "saddw2 v0.8h, v1.8h, v5.16b");
expectDisasm(be, 0x4E3F1020u, "saddw2 v0.8h, v1.8h, v31.16b");
expectDisasm(be, 0x0E202020u, "ssubl v0.8h, v1.8b, v0.8b");
expectDisasm(be, 0x0E252020u, "ssubl v0.8h, v1.8b, v5.8b");
expectDisasm(be, 0x0E3F2020u, "ssubl v0.8h, v1.8b, v31.8b");
expectDisasm(be, 0x4E202020u, "ssubl2 v0.8h, v1.16b, v0.16b");
expectDisasm(be, 0x4E252020u, "ssubl2 v0.8h, v1.16b, v5.16b");
expectDisasm(be, 0x4E3F2020u, "ssubl2 v0.8h, v1.16b, v31.16b");
expectDisasm(be, 0x0E203020u, "ssubw v0.8h, v1.8h, v0.8b");
expectDisasm(be, 0x0E253020u, "ssubw v0.8h, v1.8h, v5.8b");
expectDisasm(be, 0x0E3F3020u, "ssubw v0.8h, v1.8h, v31.8b");
expectDisasm(be, 0x4E203020u, "ssubw2 v0.8h, v1.8h, v0.16b");
expectDisasm(be, 0x4E253020u, "ssubw2 v0.8h, v1.8h, v5.16b");
expectDisasm(be, 0x4E3F3020u, "ssubw2 v0.8h, v1.8h, v31.16b");
expectDisasm(be, 0x0E204020u, "addhn v0.8b, v1.8h, v0.8h");
expectDisasm(be, 0x0E254020u, "addhn v0.8b, v1.8h, v5.8h");
expectDisasm(be, 0x0E3F4020u, "addhn v0.8b, v1.8h, v31.8h");
expectDisasm(be, 0x4E204020u, "addhn2 v0.16b, v1.8h, v0.8h");
expectDisasm(be, 0x4E254020u, "addhn2 v0.16b, v1.8h, v5.8h");
expectDisasm(be, 0x4E3F4020u, "addhn2 v0.16b, v1.8h, v31.8h");
expectDisasm(be, 0x0E205020u, "sabal v0.8h, v1.8b, v0.8b");
expectDisasm(be, 0x0E255020u, "sabal v0.8h, v1.8b, v5.8b");
expectDisasm(be, 0x0E3F5020u, "sabal v0.8h, v1.8b, v31.8b");
expectDisasm(be, 0x4E205020u, "sabal2 v0.8h, v1.16b, v0.16b");
expectDisasm(be, 0x4E255020u, "sabal2 v0.8h, v1.16b, v5.16b");
expectDisasm(be, 0x4E3F5020u, "sabal2 v0.8h, v1.16b, v31.16b");
expectDisasm(be, 0x0E206020u, "subhn v0.8b, v1.8h, v0.8h");
expectDisasm(be, 0x0E256020u, "subhn v0.8b, v1.8h, v5.8h");
expectDisasm(be, 0x0E3F6020u, "subhn v0.8b, v1.8h, v31.8h");
expectDisasm(be, 0x4E206020u, "subhn2 v0.16b, v1.8h, v0.8h");
expectDisasm(be, 0x4E256020u, "subhn2 v0.16b, v1.8h, v5.8h");
expectDisasm(be, 0x4E3F6020u, "subhn2 v0.16b, v1.8h, v31.8h");
expectDisasm(be, 0x0E207020u, "sabdl v0.8h, v1.8b, v0.8b");
expectDisasm(be, 0x0E257020u, "sabdl v0.8h, v1.8b, v5.8b");
expectDisasm(be, 0x0E3F7020u, "sabdl v0.8h, v1.8b, v31.8b");
expectDisasm(be, 0x4E207020u, "sabdl2 v0.8h, v1.16b, v0.16b");
expectDisasm(be, 0x4E257020u, "sabdl2 v0.8h, v1.16b, v5.16b");
expectDisasm(be, 0x4E3F7020u, "sabdl2 v0.8h, v1.16b, v31.16b");
expectDisasm(be, 0x0E208020u, "smlal v0.8h, v1.8b, v0.8b");
expectDisasm(be, 0x0E258020u, "smlal v0.8h, v1.8b, v5.8b");
expectDisasm(be, 0x0E3F8020u, "smlal v0.8h, v1.8b, v31.8b");
expectDisasm(be, 0x4E208020u, "smlal2 v0.8h, v1.16b, v0.16b");
expectDisasm(be, 0x4E258020u, "smlal2 v0.8h, v1.16b, v5.16b");
expectDisasm(be, 0x4E3F8020u, "smlal2 v0.8h, v1.16b, v31.16b");
expectDisasm(be, 0x0E20A020u, "smlsl v0.8h, v1.8b, v0.8b");
expectDisasm(be, 0x0E25A020u, "smlsl v0.8h, v1.8b, v5.8b");
expectDisasm(be, 0x0E3FA020u, "smlsl v0.8h, v1.8b, v31.8b");
expectDisasm(be, 0x4E20A020u, "smlsl2 v0.8h, v1.16b, v0.16b");
expectDisasm(be, 0x4E25A020u, "smlsl2 v0.8h, v1.16b, v5.16b");
expectDisasm(be, 0x4E3FA020u, "smlsl2 v0.8h, v1.16b, v31.16b");
expectDisasm(be, 0x0E20C020u, "smull v0.8h, v1.8b, v0.8b");
expectDisasm(be, 0x0E25C020u, "smull v0.8h, v1.8b, v5.8b");
expectDisasm(be, 0x0E3FC020u, "smull v0.8h, v1.8b, v31.8b");
expectDisasm(be, 0x4E20C020u, "smull2 v0.8h, v1.16b, v0.16b");
expectDisasm(be, 0x4E25C020u, "smull2 v0.8h, v1.16b, v5.16b");
expectDisasm(be, 0x4E3FC020u, "smull2 v0.8h, v1.16b, v31.16b");
expectDisasm(be, 0x0E20E020u, "pmull v0.8h, v1.8b, v0.8b");
expectDisasm(be, 0x0E25E020u, "pmull v0.8h, v1.8b, v5.8b");
expectDisasm(be, 0x0E3FE020u, "pmull v0.8h, v1.8b, v31.8b");
expectDisasm(be, 0x4E20E020u, "pmull2 v0.8h, v1.16b, v0.16b");
expectDisasm(be, 0x4E25E020u, "pmull2 v0.8h, v1.16b, v5.16b");
expectDisasm(be, 0x4E3FE020u, "pmull2 v0.8h, v1.16b, v31.16b");
expectDisasm(be, 0x0E600020u, "saddl v0.4s, v1.4h, v0.4h");
expectDisasm(be, 0x0E650020u, "saddl v0.4s, v1.4h, v5.4h");
expectDisasm(be, 0x0E7F0020u, "saddl v0.4s, v1.4h, v31.4h");
expectDisasm(be, 0x4E600020u, "saddl2 v0.4s, v1.8h, v0.8h");
expectDisasm(be, 0x4E650020u, "saddl2 v0.4s, v1.8h, v5.8h");
expectDisasm(be, 0x4E7F0020u, "saddl2 v0.4s, v1.8h, v31.8h");
expectDisasm(be, 0x0EA00020u, "saddl v0.2d, v1.2s, v0.2s");
expectDisasm(be, 0x0EA50020u, "saddl v0.2d, v1.2s, v5.2s");
expectDisasm(be, 0x0EBF0020u, "saddl v0.2d, v1.2s, v31.2s");
expectDisasm(be, 0x4EA00020u, "saddl2 v0.2d, v1.4s, v0.4s");
expectDisasm(be, 0x4EA50020u, "saddl2 v0.2d, v1.4s, v5.4s");
expectDisasm(be, 0x4EBF0020u, "saddl2 v0.2d, v1.4s, v31.4s");
expectDisasm(be, 0x2E200020u, "uaddl v0.8h, v1.8b, v0.8b");
expectDisasm(be, 0x2E250020u, "uaddl v0.8h, v1.8b, v5.8b");
expectDisasm(be, 0x2E3F0020u, "uaddl v0.8h, v1.8b, v31.8b");
expectDisasm(be, 0x6E200020u, "uaddl2 v0.8h, v1.16b, v0.16b");
expectDisasm(be, 0x6E250020u, "uaddl2 v0.8h, v1.16b, v5.16b");
expectDisasm(be, 0x6E3F0020u, "uaddl2 v0.8h, v1.16b, v31.16b");
expectDisasm(be, 0x2E201020u, "uaddw v0.8h, v1.8h, v0.8b");
expectDisasm(be, 0x2E251020u, "uaddw v0.8h, v1.8h, v5.8b");
expectDisasm(be, 0x2E3F1020u, "uaddw v0.8h, v1.8h, v31.8b");
expectDisasm(be, 0x6E201020u, "uaddw2 v0.8h, v1.8h, v0.16b");
expectDisasm(be, 0x6E251020u, "uaddw2 v0.8h, v1.8h, v5.16b");
expectDisasm(be, 0x6E3F1020u, "uaddw2 v0.8h, v1.8h, v31.16b");
expectDisasm(be, 0x2E202020u, "usubl v0.8h, v1.8b, v0.8b");
expectDisasm(be, 0x2E252020u, "usubl v0.8h, v1.8b, v5.8b");
expectDisasm(be, 0x2E3F2020u, "usubl v0.8h, v1.8b, v31.8b");
expectDisasm(be, 0x6E202020u, "usubl2 v0.8h, v1.16b, v0.16b");
expectDisasm(be, 0x6E252020u, "usubl2 v0.8h, v1.16b, v5.16b");
expectDisasm(be, 0x6E3F2020u, "usubl2 v0.8h, v1.16b, v31.16b");
expectDisasm(be, 0x2E203020u, "usubw v0.8h, v1.8h, v0.8b");
expectDisasm(be, 0x2E253020u, "usubw v0.8h, v1.8h, v5.8b");
expectDisasm(be, 0x2E3F3020u, "usubw v0.8h, v1.8h, v31.8b");
expectDisasm(be, 0x6E203020u, "usubw2 v0.8h, v1.8h, v0.16b");
expectDisasm(be, 0x6E253020u, "usubw2 v0.8h, v1.8h, v5.16b");
expectDisasm(be, 0x6E3F3020u, "usubw2 v0.8h, v1.8h, v31.16b");
expectDisasm(be, 0x2E204020u, "raddhn v0.8b, v1.8h, v0.8h");
expectDisasm(be, 0x2E254020u, "raddhn v0.8b, v1.8h, v5.8h");
expectDisasm(be, 0x2E3F4020u, "raddhn v0.8b, v1.8h, v31.8h");
expectDisasm(be, 0x6E204020u, "raddhn2 v0.16b, v1.8h, v0.8h");
expectDisasm(be, 0x6E254020u, "raddhn2 v0.16b, v1.8h, v5.8h");
expectDisasm(be, 0x6E3F4020u, "raddhn2 v0.16b, v1.8h, v31.8h");
expectDisasm(be, 0x2E205020u, "uabal v0.8h, v1.8b, v0.8b");
expectDisasm(be, 0x2E255020u, "uabal v0.8h, v1.8b, v5.8b");
expectDisasm(be, 0x2E3F5020u, "uabal v0.8h, v1.8b, v31.8b");
expectDisasm(be, 0x6E205020u, "uabal2 v0.8h, v1.16b, v0.16b");
expectDisasm(be, 0x6E255020u, "uabal2 v0.8h, v1.16b, v5.16b");
expectDisasm(be, 0x6E3F5020u, "uabal2 v0.8h, v1.16b, v31.16b");
expectDisasm(be, 0x2E206020u, "rsubhn v0.8b, v1.8h, v0.8h");
expectDisasm(be, 0x2E256020u, "rsubhn v0.8b, v1.8h, v5.8h");
expectDisasm(be, 0x2E3F6020u, "rsubhn v0.8b, v1.8h, v31.8h");
expectDisasm(be, 0x6E206020u, "rsubhn2 v0.16b, v1.8h, v0.8h");
expectDisasm(be, 0x6E256020u, "rsubhn2 v0.16b, v1.8h, v5.8h");
expectDisasm(be, 0x6E3F6020u, "rsubhn2 v0.16b, v1.8h, v31.8h");
expectDisasm(be, 0x2E207020u, "uabdl v0.8h, v1.8b, v0.8b");
expectDisasm(be, 0x2E257020u, "uabdl v0.8h, v1.8b, v5.8b");
expectDisasm(be, 0x2E3F7020u, "uabdl v0.8h, v1.8b, v31.8b");
expectDisasm(be, 0x6E207020u, "uabdl2 v0.8h, v1.16b, v0.16b");
expectDisasm(be, 0x6E257020u, "uabdl2 v0.8h, v1.16b, v5.16b");
expectDisasm(be, 0x6E3F7020u, "uabdl2 v0.8h, v1.16b, v31.16b");
expectDisasm(be, 0x2E208020u, "umlal v0.8h, v1.8b, v0.8b");
expectDisasm(be, 0x2E258020u, "umlal v0.8h, v1.8b, v5.8b");
expectDisasm(be, 0x2E3F8020u, "umlal v0.8h, v1.8b, v31.8b");
expectDisasm(be, 0x6E208020u, "umlal2 v0.8h, v1.16b, v0.16b");
expectDisasm(be, 0x6E258020u, "umlal2 v0.8h, v1.16b, v5.16b");
expectDisasm(be, 0x6E3F8020u, "umlal2 v0.8h, v1.16b, v31.16b");
expectDisasm(be, 0x2E20A020u, "umlsl v0.8h, v1.8b, v0.8b");
expectDisasm(be, 0x2E25A020u, "umlsl v0.8h, v1.8b, v5.8b");
expectDisasm(be, 0x2E3FA020u, "umlsl v0.8h, v1.8b, v31.8b");
expectDisasm(be, 0x6E20A020u, "umlsl2 v0.8h, v1.16b, v0.16b");
expectDisasm(be, 0x6E25A020u, "umlsl2 v0.8h, v1.16b, v5.16b");
expectDisasm(be, 0x6E3FA020u, "umlsl2 v0.8h, v1.16b, v31.16b");
expectDisasm(be, 0x2E20C020u, "umull v0.8h, v1.8b, v0.8b");
expectDisasm(be, 0x2E25C020u, "umull v0.8h, v1.8b, v5.8b");
expectDisasm(be, 0x2E3FC020u, "umull v0.8h, v1.8b, v31.8b");
expectDisasm(be, 0x6E20C020u, "umull2 v0.8h, v1.16b, v0.16b");
expectDisasm(be, 0x6E25C020u, "umull2 v0.8h, v1.16b, v5.16b");
expectDisasm(be, 0x6E3FC020u, "umull2 v0.8h, v1.16b, v31.16b");
expectDisasm(be, 0x0E200820u, "rev64 v0.8b, v1.8b");
expectDisasm(be, 0x4E200820u, "rev64 v0.16b, v1.16b");
expectDisasm(be, 0x0E201820u, "rev16 v0.8b, v1.8b");
expectDisasm(be, 0x4E201820u, "rev16 v0.16b, v1.16b");
expectDisasm(be, 0x0E202820u, "saddlp v0.4h, v1.8b");
expectDisasm(be, 0x4E202820u, "saddlp v0.8h, v1.16b");
expectDisasm(be, 0x0E212820u, "xtn v0.8b, v1.8h");
expectDisasm(be, 0x4E212820u, "xtn2 v0.16b, v1.8h");
expectDisasm(be, 0x0E203820u, "suqadd v0.8b, v1.8b");
expectDisasm(be, 0x4E203820u, "suqadd v0.16b, v1.16b");
expectDisasm(be, 0x0E303820u, "saddlv h0, v1.8b");
expectDisasm(be, 0x4E303820u, "saddlv h0, v1.16b");
expectDisasm(be, 0x0E204820u, "cls v0.8b, v1.8b");
expectDisasm(be, 0x4E204820u, "cls v0.16b, v1.16b");
expectDisasm(be, 0x0E214820u, "sqxtn v0.8b, v1.8h");
expectDisasm(be, 0x4E214820u, "sqxtn2 v0.16b, v1.8h");
expectDisasm(be, 0x0E205820u, "cnt v0.8b, v1.8b");
expectDisasm(be, 0x4E205820u, "cnt v0.16b, v1.16b");
expectDisasm(be, 0x0E206820u, "sadalp v0.4h, v1.8b");
expectDisasm(be, 0x4E206820u, "sadalp v0.8h, v1.16b");
expectDisasm(be, 0x0E216820u, "fcvtn v0.4h, v1.4s");
expectDisasm(be, 0x4E216820u, "fcvtn2 v0.8h, v1.4s");
expectDecodeFail(be, 0x4E286820u);   // aesmc (crypto, unsupported)
expectDisasm(be, 0x0E207820u, "sqabs v0.8b, v1.8b");
expectDisasm(be, 0x4E207820u, "sqabs v0.16b, v1.16b");
expectDisasm(be, 0x0E217820u, "fcvtl v0.4s, v1.4h");
expectDisasm(be, 0x4E217820u, "fcvtl2 v0.4s, v1.8h");
expectDecodeFail(be, 0x4E287820u);   // aesimc (crypto, unsupported)
expectDisasm(be, 0x0E208820u, "cmgt v0.8b, v1.8b, #0");
expectDisasm(be, 0x4E208820u, "cmgt v0.16b, v1.16b, #0");
expectDisasm(be, 0x0E209820u, "cmeq v0.8b, v1.8b, #0");
expectDisasm(be, 0x4E209820u, "cmeq v0.16b, v1.16b, #0");
expectDisasm(be, 0x0E20A820u, "cmlt v0.8b, v1.8b, #0");
expectDisasm(be, 0x4E20A820u, "cmlt v0.16b, v1.16b, #0");
expectDisasm(be, 0x0E30A820u, "smaxv b0, v1.8b");
expectDisasm(be, 0x4E30A820u, "smaxv b0, v1.16b");
expectDisasm(be, 0x0E31A820u, "sminv b0, v1.8b");
expectDisasm(be, 0x4E31A820u, "sminv b0, v1.16b");
expectDisasm(be, 0x0E20B820u, "abs v0.8b, v1.8b");
expectDisasm(be, 0x4E20B820u, "abs v0.16b, v1.16b");
expectDisasm(be, 0x0E31B820u, "addv b0, v1.8b");
expectDisasm(be, 0x4E31B820u, "addv b0, v1.16b");
expectDisasm(be, 0x0E21C820u, "fcvtas v0.2s, v1.2s");
expectDisasm(be, 0x4E21C820u, "fcvtas v0.4s, v1.4s");
expectDisasm(be, 0x0E21D820u, "scvtf v0.2s, v1.2s");
expectDisasm(be, 0x4E21D820u, "scvtf v0.4s, v1.4s");
expectDisasm(be, 0x0E21E820u, "frint32z v0.2s, v1.2s");
expectDisasm(be, 0x4E21E820u, "frint32z v0.4s, v1.4s");
expectDisasm(be, 0x0E30F820u, "fmaxv h0, v1.4h");
expectDisasm(be, 0x4E30F820u, "fmaxv h0, v1.8h");
expectDisasm(be, 0x0E602820u, "saddlp v0.2s, v1.4h");
expectDisasm(be, 0x4E602820u, "saddlp v0.4s, v1.8h");
expectDisasm(be, 0x0E612820u, "xtn v0.4h, v1.4s");
expectDisasm(be, 0x4E612820u, "xtn2 v0.8h, v1.4s");
expectDisasm(be, 0x0E606820u, "sadalp v0.2s, v1.4h");
expectDisasm(be, 0x4E606820u, "sadalp v0.4s, v1.8h");
expectDisasm(be, 0x0E616820u, "fcvtn v0.2s, v1.2d");
expectDisasm(be, 0x4E616820u, "fcvtn2 v0.4s, v1.2d");
expectDisasm(be, 0x0E617820u, "fcvtl v0.2d, v1.2s");
expectDisasm(be, 0x4E617820u, "fcvtl2 v0.2d, v1.4s");
expectDisasm(be, 0x0E608820u, "cmgt v0.4h, v1.4h, #0");
expectDisasm(be, 0x4E608820u, "cmgt v0.8h, v1.8h, #0");
expectDisasm(be, 0x0EA12820u, "xtn v0.2s, v1.2d");
expectDisasm(be, 0x4EA12820u, "xtn2 v0.4s, v1.2d");
expectDisasm(be, 0x0EA16820u, "bfcvtn v0.4h, v1.4s");
expectDisasm(be, 0x4EA16820u, "bfcvtn2 v0.8h, v1.4s");
expectDisasm(be, 0x2E200820u, "rev32 v0.8b, v1.8b");
expectDisasm(be, 0x6E200820u, "rev32 v0.16b, v1.16b");
expectDisasm(be, 0x2E202820u, "uaddlp v0.4h, v1.8b");
expectDisasm(be, 0x6E202820u, "uaddlp v0.8h, v1.16b");
expectDisasm(be, 0x2E212820u, "sqxtun v0.8b, v1.8h");
expectDisasm(be, 0x6E212820u, "sqxtun2 v0.16b, v1.8h");
expectDisasm(be, 0x2E214820u, "uqxtn v0.8b, v1.8h");
expectDisasm(be, 0x6E214820u, "uqxtn2 v0.16b, v1.8h");
expectDisasm(be, 0x2E206820u, "uadalp v0.4h, v1.8b");
expectDisasm(be, 0x6E206820u, "uadalp v0.8h, v1.16b");
expectDisasm(be, 0x2E20B820u, "neg v0.8b, v1.8b");
expectDisasm(be, 0x6E20B820u, "neg v0.16b, v1.16b");
expectDisasm(be, 0x2E21C820u, "fcvtau v0.2s, v1.2s");
expectDisasm(be, 0x6E21C820u, "fcvtau v0.4s, v1.4s");
expectDisasm(be, 0x6E30F820u, "fmaxv s0, v1.4s");
expectDisasm(be, 0x2E616820u, "fcvtxn v0.2s, v1.2d");
expectDisasm(be, 0x6E616820u, "fcvtxn2 v0.4s, v1.2d");
expectDisasm(be, 0x0E603820u, "suqadd v0.4h, v1.4h");
expectDisasm(be, 0x4E603820u, "suqadd v0.8h, v1.8h");
expectDisasm(be, 0x2E603820u, "usqadd v0.4h, v1.4h");
expectDisasm(be, 0x6E603820u, "usqadd v0.8h, v1.8h");
expectDisasm(be, 0x0E0900A3u, "tbl v3.8b, {v5.16b}, v9.8b");
expectDisasm(be, 0x4E0900A3u, "tbl v3.16b, {v5.16b}, v9.16b");
expectDisasm(be, 0x0E0904A3u, "dup v3.8b, v5.b[4]");
expectDisasm(be, 0x4E0904A3u, "dup v3.16b, v5.b[4]");
expectDisasm(be, 0x0E090CA3u, "dup v3.8b, w5");
expectDisasm(be, 0x4E090CA3u, "dup v3.16b, w5");
expectDisasm(be, 0x0E0910A3u, "tbx v3.8b, {v5.16b}, v9.8b");
expectDisasm(be, 0x4E0910A3u, "tbx v3.16b, {v5.16b}, v9.16b");
expectDisasm(be, 0x0E0918A3u, "uzp1 v3.8b, v5.8b, v9.8b");
expectDisasm(be, 0x4E0918A3u, "uzp1 v3.16b, v5.16b, v9.16b");
expectDisasm(be, 0x4E091CA3u, "mov v3.b[4], w5");
expectDisasm(be, 0x0E0920A3u, "tbl v3.8b, {v5.16b, v6.16b}, v9.8b");
expectDisasm(be, 0x4E0920A3u, "tbl v3.16b, {v5.16b, v6.16b}, v9.16b");
expectDisasm(be, 0x0E0928A3u, "trn1 v3.8b, v5.8b, v9.8b");
expectDisasm(be, 0x4E0928A3u, "trn1 v3.16b, v5.16b, v9.16b");
expectDisasm(be, 0x0E092CA3u, "smov w3, v5.b[4]");
expectDisasm(be, 0x4E092CA3u, "smov x3, v5.b[4]");
expectDisasm(be, 0x0E0930A3u, "tbx v3.8b, {v5.16b, v6.16b}, v9.8b");
expectDisasm(be, 0x4E0930A3u, "tbx v3.16b, {v5.16b, v6.16b}, v9.16b");
expectDisasm(be, 0x0E0938A3u, "zip1 v3.8b, v5.8b, v9.8b");
expectDisasm(be, 0x4E0938A3u, "zip1 v3.16b, v5.16b, v9.16b");
expectDisasm(be, 0x0E093CA3u, "umov w3, v5.b[4]");
expectDisasm(be, 0x0E0940A3u, "tbl v3.8b, {v5.16b, v6.16b, v7.16b}, v9.8b");
expectDisasm(be, 0x4E0940A3u, "tbl v3.16b, {v5.16b, v6.16b, v7.16b}, v9.16b");
expectDisasm(be, 0x0E0950A3u, "tbx v3.8b, {v5.16b, v6.16b, v7.16b}, v9.8b");
expectDisasm(be, 0x4E0950A3u, "tbx v3.16b, {v5.16b, v6.16b, v7.16b}, v9.16b");
expectDisasm(be, 0x0E0958A3u, "uzp2 v3.8b, v5.8b, v9.8b");
expectDisasm(be, 0x4E0958A3u, "uzp2 v3.16b, v5.16b, v9.16b");
expectDisasm(be, 0x0E0960A3u, "tbl v3.8b, {v5.16b, v6.16b, v7.16b, v8.16b}, v9.8b");
expectDisasm(be, 0x4E0960A3u, "tbl v3.16b, {v5.16b, v6.16b, v7.16b, v8.16b}, v9.16b");
expectDisasm(be, 0x0E0968A3u, "trn2 v3.8b, v5.8b, v9.8b");
expectDisasm(be, 0x4E0968A3u, "trn2 v3.16b, v5.16b, v9.16b");
expectDisasm(be, 0x0E0970A3u, "tbx v3.8b, {v5.16b, v6.16b, v7.16b, v8.16b}, v9.8b");
expectDisasm(be, 0x4E0970A3u, "tbx v3.16b, {v5.16b, v6.16b, v7.16b, v8.16b}, v9.16b");
expectDisasm(be, 0x0E0978A3u, "zip2 v3.8b, v5.8b, v9.8b");
expectDisasm(be, 0x4E0978A3u, "zip2 v3.16b, v5.16b, v9.16b");
expectDisasm(be, 0x0E010420u, "dup v0.8b, v1.b[0]");
expectDisasm(be, 0x0E020420u, "dup v0.4h, v1.h[0]");
expectDisasm(be, 0x0E040420u, "dup v0.2s, v1.s[0]");
expectDisasm(be, 0x0E090420u, "dup v0.8b, v1.b[4]");
expectDisasm(be, 0x0E110420u, "dup v0.8b, v1.b[8]");
expectDisasm(be, 0x4E010420u, "dup v0.16b, v1.b[0]");
expectDisasm(be, 0x4E020420u, "dup v0.8h, v1.h[0]");
expectDisasm(be, 0x4E040420u, "dup v0.4s, v1.s[0]");
expectDisasm(be, 0x4E080420u, "dup v0.2d, v1.d[0]");
expectDisasm(be, 0x4E090420u, "dup v0.16b, v1.b[4]");
expectDisasm(be, 0x4E110420u, "dup v0.16b, v1.b[8]");
expectDisasm(be, 0x4E180420u, "dup v0.2d, v1.d[1]");
expectDisasm(be, 0x6E020420u, "mov v0.h[0], v1.h[0]");
expectDisasm(be, 0x0E010C20u, "dup v0.8b, w1");
expectDisasm(be, 0x0E020C20u, "dup v0.4h, w1");
expectDisasm(be, 0x0E040C20u, "dup v0.2s, w1");
expectDisasm(be, 0x0E090C20u, "dup v0.8b, w1");
expectDisasm(be, 0x0E110C20u, "dup v0.8b, w1");
expectDisasm(be, 0x4E010C20u, "dup v0.16b, w1");
expectDisasm(be, 0x4E020C20u, "dup v0.8h, w1");
expectDisasm(be, 0x4E040C20u, "dup v0.4s, w1");
expectDisasm(be, 0x4E080C20u, "dup v0.2d, x1");
expectDisasm(be, 0x4E090C20u, "dup v0.16b, w1");
expectDisasm(be, 0x4E110C20u, "dup v0.16b, w1");
expectDisasm(be, 0x4E180C20u, "dup v0.2d, x1");
expectDisasm(be, 0x6E020C20u, "mov v0.h[0], v1.h[0]");
expectDisasm(be, 0x6E021420u, "mov v0.h[0], v1.h[1]");
expectDisasm(be, 0x4E011C20u, "mov v0.b[0], w1");
expectDisasm(be, 0x4E021C20u, "mov v0.h[0], w1");
expectDisasm(be, 0x4E041C20u, "mov v0.s[0], w1");
expectDisasm(be, 0x4E081C20u, "mov v0.d[0], x1");
expectDisasm(be, 0x4E091C20u, "mov v0.b[4], w1");
expectDisasm(be, 0x4E111C20u, "mov v0.b[8], w1");
expectDisasm(be, 0x4E181C20u, "mov v0.d[1], x1");
expectDisasm(be, 0x6E021C20u, "mov v0.h[0], v1.h[1]");
expectDisasm(be, 0x6E022420u, "mov v0.h[0], v1.h[2]");
expectDisasm(be, 0x0E012C20u, "smov w0, v1.b[0]");
expectDisasm(be, 0x0E022C20u, "smov w0, v1.h[0]");
expectDisasm(be, 0x0E092C20u, "smov w0, v1.b[4]");
expectDisasm(be, 0x0E112C20u, "smov w0, v1.b[8]");
expectDisasm(be, 0x4E012C20u, "smov x0, v1.b[0]");
expectDisasm(be, 0x4E022C20u, "smov x0, v1.h[0]");
expectDisasm(be, 0x4E042C20u, "smov x0, v1.s[0]");
expectDisasm(be, 0x4E092C20u, "smov x0, v1.b[4]");
expectDisasm(be, 0x4E112C20u, "smov x0, v1.b[8]");
expectDisasm(be, 0x6E022C20u, "mov v0.h[0], v1.h[2]");
expectDisasm(be, 0x6E023420u, "mov v0.h[0], v1.h[3]");
expectDisasm(be, 0x0E013C20u, "umov w0, v1.b[0]");
expectDisasm(be, 0x0E023C20u, "umov w0, v1.h[0]");
expectDisasm(be, 0x0E043C20u, "mov w0, v1.s[0]");
expectDisasm(be, 0x0E093C20u, "umov w0, v1.b[4]");
expectDisasm(be, 0x0E113C20u, "umov w0, v1.b[8]");
expectDisasm(be, 0x4E083C20u, "mov x0, v1.d[0]");
expectDisasm(be, 0x4E183C20u, "mov x0, v1.d[1]");
expectDisasm(be, 0x6E023C20u, "mov v0.h[0], v1.h[3]");
expectDisasm(be, 0x6E024420u, "mov v0.h[0], v1.h[4]");
expectDisasm(be, 0x6E024C20u, "mov v0.h[0], v1.h[4]");
expectDisasm(be, 0x2E030020u, "ext v0.8b, v1.8b, v3.8b, #0");
expectDisasm(be, 0x6E030020u, "ext v0.16b, v1.16b, v3.16b, #0");
expectDisasm(be, 0x2E030820u, "ext v0.8b, v1.8b, v3.8b, #1");
expectDisasm(be, 0x6E030820u, "ext v0.16b, v1.16b, v3.16b, #1");
expectDisasm(be, 0x2E031020u, "ext v0.8b, v1.8b, v3.8b, #2");
expectDisasm(be, 0x6E031020u, "ext v0.16b, v1.16b, v3.16b, #2");
expectDisasm(be, 0x2E031820u, "ext v0.8b, v1.8b, v3.8b, #3");
expectDisasm(be, 0x6E031820u, "ext v0.16b, v1.16b, v3.16b, #3");
expectDisasm(be, 0x2E032020u, "ext v0.8b, v1.8b, v3.8b, #4");
expectDisasm(be, 0x6E032020u, "ext v0.16b, v1.16b, v3.16b, #4");
expectDisasm(be, 0x2E032820u, "ext v0.8b, v1.8b, v3.8b, #5");
expectDisasm(be, 0x6E032820u, "ext v0.16b, v1.16b, v3.16b, #5");
expectDisasm(be, 0x2E033020u, "ext v0.8b, v1.8b, v3.8b, #6");
expectDisasm(be, 0x6E033020u, "ext v0.16b, v1.16b, v3.16b, #6");
expectDisasm(be, 0x2E033820u, "ext v0.8b, v1.8b, v3.8b, #7");
expectDisasm(be, 0x6E033820u, "ext v0.16b, v1.16b, v3.16b, #7");
expectDisasm(be, 0x6E034020u, "ext v0.16b, v1.16b, v3.16b, #8");
expectDisasm(be, 0x6E034820u, "ext v0.16b, v1.16b, v3.16b, #9");
expectDisasm(be, 0x6E035020u, "ext v0.16b, v1.16b, v3.16b, #0xa");
expectDisasm(be, 0x6E035820u, "ext v0.16b, v1.16b, v3.16b, #0xb");
expectDisasm(be, 0x6E036020u, "ext v0.16b, v1.16b, v3.16b, #0xc");
expectDisasm(be, 0x6E036820u, "ext v0.16b, v1.16b, v3.16b, #0xd");
expectDisasm(be, 0x6E037020u, "ext v0.16b, v1.16b, v3.16b, #0xe");
expectDisasm(be, 0x6E037820u, "ext v0.16b, v1.16b, v3.16b, #0xf");
expectDisasm(be, 0x0E401820u, "uzp1 v0.4h, v1.4h, v0.4h");
expectDisasm(be, 0x4E401820u, "uzp1 v0.8h, v1.8h, v0.8h");
expectDisasm(be, 0x0E402820u, "trn1 v0.4h, v1.4h, v0.4h");
expectDisasm(be, 0x4E402820u, "trn1 v0.8h, v1.8h, v0.8h");
expectDisasm(be, 0x0E403820u, "zip1 v0.4h, v1.4h, v0.4h");
expectDisasm(be, 0x4E403820u, "zip1 v0.8h, v1.8h, v0.8h");
expectDisasm(be, 0x0E405820u, "uzp2 v0.4h, v1.4h, v0.4h");
expectDisasm(be, 0x4E405820u, "uzp2 v0.8h, v1.8h, v0.8h");
expectDisasm(be, 0x0E406820u, "trn2 v0.4h, v1.4h, v0.4h");
expectDisasm(be, 0x4E406820u, "trn2 v0.8h, v1.8h, v0.8h");
expectDisasm(be, 0x0E407820u, "zip2 v0.4h, v1.4h, v0.4h");
expectDisasm(be, 0x4E407820u, "zip2 v0.8h, v1.8h, v0.8h");
expectDisasm(be, 0x0E400420u, "fmaxnm v0.4h, v1.4h, v0.4h");
expectDisasm(be, 0x4E400420u, "fmaxnm v0.8h, v1.8h, v0.8h");
expectDisasm(be, 0x0E401420u, "fadd v0.4h, v1.4h, v0.4h");
expectDisasm(be, 0x4E401420u, "fadd v0.8h, v1.8h, v0.8h");
expectDisasm(be, 0x0E402420u, "fcmeq v0.4h, v1.4h, v0.4h");
expectDisasm(be, 0x4E402420u, "fcmeq v0.8h, v1.8h, v0.8h");
expectDisasm(be, 0x0E801820u, "uzp1 v0.2s, v1.2s, v0.2s");
expectDisasm(be, 0x4E801820u, "uzp1 v0.4s, v1.4s, v0.4s");
expectDisasm(be, 0x0E802820u, "trn1 v0.2s, v1.2s, v0.2s");
expectDisasm(be, 0x4E802820u, "trn1 v0.4s, v1.4s, v0.4s");
expectDisasm(be, 0x0E803820u, "zip1 v0.2s, v1.2s, v0.2s");
expectDisasm(be, 0x4E803820u, "zip1 v0.4s, v1.4s, v0.4s");
expectDisasm(be, 0x0E805820u, "uzp2 v0.2s, v1.2s, v0.2s");
expectDisasm(be, 0x4E805820u, "uzp2 v0.4s, v1.4s, v0.4s");
expectDisasm(be, 0x0E806820u, "trn2 v0.2s, v1.2s, v0.2s");
expectDisasm(be, 0x4E806820u, "trn2 v0.4s, v1.4s, v0.4s");
expectDisasm(be, 0x0E807820u, "zip2 v0.2s, v1.2s, v0.2s");
expectDisasm(be, 0x4E807820u, "zip2 v0.4s, v1.4s, v0.4s");
expectDisasm(be, 0x4EC01820u, "uzp1 v0.2d, v1.2d, v0.2d");
expectDisasm(be, 0x4EC02820u, "trn1 v0.2d, v1.2d, v0.2d");
expectDisasm(be, 0x4EC03820u, "zip1 v0.2d, v1.2d, v0.2d");
expectDisasm(be, 0x4EC05820u, "uzp2 v0.2d, v1.2d, v0.2d");
expectDisasm(be, 0x4EC06820u, "trn2 v0.2d, v1.2d, v0.2d");
expectDisasm(be, 0x4EC07820u, "zip2 v0.2d, v1.2d, v0.2d");
expectDisasm(be, 0x0EC00420u, "fminnm v0.4h, v1.4h, v0.4h");
expectDisasm(be, 0x4EC00420u, "fminnm v0.8h, v1.8h, v0.8h");
expectDisasm(be, 0x0EC01420u, "fsub v0.4h, v1.4h, v0.4h");
expectDisasm(be, 0x4EC01420u, "fsub v0.8h, v1.8h, v0.8h");
expectDisasm(be, 0x2E400420u, "fmaxnmp v0.4h, v1.4h, v0.4h");
expectDisasm(be, 0x6E400420u, "fmaxnmp v0.8h, v1.8h, v0.8h");
expectDisasm(be, 0x2E401420u, "faddp v0.4h, v1.4h, v0.4h");
expectDisasm(be, 0x6E401420u, "faddp v0.8h, v1.8h, v0.8h");
expectDisasm(be, 0x2E402420u, "fcmge v0.4h, v1.4h, v0.4h");
expectDisasm(be, 0x6E402420u, "fcmge v0.8h, v1.8h, v0.8h");
expectDisasm(be, 0x2EC00420u, "fminnmp v0.4h, v1.4h, v0.4h");
expectDisasm(be, 0x6EC00420u, "fminnmp v0.8h, v1.8h, v0.8h");
expectDisasm(be, 0x2EC01420u, "fabd v0.4h, v1.4h, v0.4h");
expectDisasm(be, 0x6EC01420u, "fabd v0.8h, v1.8h, v0.8h");
expectDisasm(be, 0x2EC02420u, "fcmgt v0.4h, v1.4h, v0.4h");
expectDisasm(be, 0x6EC02420u, "fcmgt v0.8h, v1.8h, v0.8h");

    // ---- AdvSIMD 01110 assembler round-trips (word-exact) --------------
    expectAsmWord(be, "saddl v0.8h, v1.8b, v2.8b", 0x0E220020u);
    expectAsmWord(be, "saddl2 v0.8h, v1.16b, v2.16b", 0x4E220020u);
    expectAsmWord(be, "ssubl v0.8h, v1.8b, v2.8b", 0x0E222020u);
    expectAsmWord(be, "ssubl2 v0.8h, v1.16b, v2.16b", 0x4E222020u);
    expectAsmWord(be, "addhn v0.8b, v1.8h, v2.8h", 0x0E224020u);
    expectAsmWord(be, "addhn2 v0.16b, v1.8h, v2.8h", 0x4E224020u);
    expectAsmWord(be, "subhn v0.8b, v1.8h, v2.8h", 0x0E226020u);
    expectAsmWord(be, "subhn2 v0.16b, v1.8h, v2.8h", 0x4E226020u);
    expectAsmWord(be, "smlal v0.8h, v1.8b, v2.8b", 0x0E228020u);
    expectAsmWord(be, "smlal2 v0.8h, v1.16b, v2.16b", 0x4E228020u);
    expectAsmWord(be, "smlsl v0.8h, v1.8b, v2.8b", 0x0E22A020u);
    expectAsmWord(be, "smlsl2 v0.8h, v1.16b, v2.16b", 0x4E22A020u);
    expectAsmWord(be, "smull v0.8h, v1.8b, v2.8b", 0x0E22C020u);
    expectAsmWord(be, "smull2 v0.8h, v1.16b, v2.16b", 0x4E22C020u);
    expectAsmWord(be, "pmull v0.8h, v1.8b, v2.8b", 0x0E22E020u);
    expectAsmWord(be, "pmull2 v0.8h, v1.16b, v2.16b", 0x4E22E020u);
    expectAsmWord(be, "saddl v0.4s, v1.4h, v2.4h", 0x0E620020u);
    expectAsmWord(be, "saddl2 v0.4s, v1.8h, v2.8h", 0x4E620020u);
    expectAsmWord(be, "addhn v0.4h, v1.4s, v2.4s", 0x0E624020u);
    expectAsmWord(be, "addhn2 v0.8h, v1.4s, v2.4s", 0x4E624020u);
    expectAsmWord(be, "saddl v0.2d, v1.2s, v2.2s", 0x0EA20020u);
    expectAsmWord(be, "saddl2 v0.2d, v1.4s, v2.4s", 0x4EA20020u);
    expectAsmWord(be, "addhn v0.2s, v1.2d, v2.2d", 0x0EA24020u);
    expectAsmWord(be, "addhn2 v0.4s, v1.2d, v2.2d", 0x4EA24020u);
    expectAsmWord(be, "uaddl v0.8h, v1.8b, v2.8b", 0x2E220020u);
    expectAsmWord(be, "uaddl2 v0.8h, v1.16b, v2.16b", 0x6E220020u);
    expectAsmWord(be, "umlal v0.8h, v1.8b, v2.8b", 0x2E228020u);
    expectAsmWord(be, "umlal2 v0.8h, v1.16b, v2.16b", 0x6E228020u);
    expectAsmWord(be, "umlsl v0.8h, v1.8b, v2.8b", 0x2E22A020u);
    expectAsmWord(be, "umlsl2 v0.8h, v1.16b, v2.16b", 0x6E22A020u);
    expectAsmWord(be, "umull v0.8h, v1.8b, v2.8b", 0x2E22C020u);
    expectAsmWord(be, "umull2 v0.8h, v1.16b, v2.16b", 0x6E22C020u);
    expectAsmWord(be, "uaddl v0.4s, v1.4h, v2.4h", 0x2E620020u);
    expectAsmWord(be, "uaddl2 v0.4s, v1.8h, v2.8h", 0x6E620020u);
    expectAsmWord(be, "uaddl v0.2d, v1.2s, v2.2s", 0x2EA20020u);
    expectAsmWord(be, "uaddl2 v0.2d, v1.4s, v2.4s", 0x6EA20020u);
    expectAsmWord(be, "saddl v0.8h, v1.8b, v0.8b", 0x0E200020u);
    expectAsmWord(be, "saddl v0.8h, v1.8b, v5.8b", 0x0E250020u);
    expectAsmWord(be, "saddl v0.8h, v1.8b, v31.8b", 0x0E3F0020u);
    expectAsmWord(be, "saddl2 v0.8h, v1.16b, v0.16b", 0x4E200020u);
    expectAsmWord(be, "saddl2 v0.8h, v1.16b, v5.16b", 0x4E250020u);
    expectAsmWord(be, "saddl2 v0.8h, v1.16b, v31.16b", 0x4E3F0020u);
    expectAsmWord(be, "saddw v0.8h, v1.8h, v0.8b", 0x0E201020u);
    expectAsmWord(be, "saddw v0.8h, v1.8h, v5.8b", 0x0E251020u);
    expectAsmWord(be, "saddw v0.8h, v1.8h, v31.8b", 0x0E3F1020u);
    expectAsmWord(be, "saddw2 v0.8h, v1.8h, v0.16b", 0x4E201020u);
    expectAsmWord(be, "saddw2 v0.8h, v1.8h, v5.16b", 0x4E251020u);
    expectAsmWord(be, "saddw2 v0.8h, v1.8h, v31.16b", 0x4E3F1020u);
    expectAsmWord(be, "ssubl v0.8h, v1.8b, v0.8b", 0x0E202020u);
    expectAsmWord(be, "ssubl v0.8h, v1.8b, v5.8b", 0x0E252020u);
    expectAsmWord(be, "ssubl v0.8h, v1.8b, v31.8b", 0x0E3F2020u);
    expectAsmWord(be, "ssubl2 v0.8h, v1.16b, v0.16b", 0x4E202020u);
    expectAsmWord(be, "ssubl2 v0.8h, v1.16b, v5.16b", 0x4E252020u);
    expectAsmWord(be, "ssubl2 v0.8h, v1.16b, v31.16b", 0x4E3F2020u);
    expectAsmWord(be, "ssubw v0.8h, v1.8h, v0.8b", 0x0E203020u);
    expectAsmWord(be, "ssubw v0.8h, v1.8h, v5.8b", 0x0E253020u);
    expectAsmWord(be, "ssubw v0.8h, v1.8h, v31.8b", 0x0E3F3020u);
    expectAsmWord(be, "ssubw2 v0.8h, v1.8h, v0.16b", 0x4E203020u);
    expectAsmWord(be, "ssubw2 v0.8h, v1.8h, v5.16b", 0x4E253020u);
    expectAsmWord(be, "ssubw2 v0.8h, v1.8h, v31.16b", 0x4E3F3020u);
    expectAsmWord(be, "addhn v0.8b, v1.8h, v0.8h", 0x0E204020u);
    expectAsmWord(be, "addhn v0.8b, v1.8h, v5.8h", 0x0E254020u);
    expectAsmWord(be, "addhn v0.8b, v1.8h, v31.8h", 0x0E3F4020u);
    expectAsmWord(be, "addhn2 v0.16b, v1.8h, v0.8h", 0x4E204020u);
    expectAsmWord(be, "addhn2 v0.16b, v1.8h, v5.8h", 0x4E254020u);
    expectAsmWord(be, "addhn2 v0.16b, v1.8h, v31.8h", 0x4E3F4020u);
    expectAsmWord(be, "sabal v0.8h, v1.8b, v0.8b", 0x0E205020u);
    expectAsmWord(be, "sabal v0.8h, v1.8b, v5.8b", 0x0E255020u);
    expectAsmWord(be, "sabal v0.8h, v1.8b, v31.8b", 0x0E3F5020u);
    expectAsmWord(be, "sabal2 v0.8h, v1.16b, v0.16b", 0x4E205020u);
    expectAsmWord(be, "sabal2 v0.8h, v1.16b, v5.16b", 0x4E255020u);
    expectAsmWord(be, "sabal2 v0.8h, v1.16b, v31.16b", 0x4E3F5020u);
    expectAsmWord(be, "subhn v0.8b, v1.8h, v0.8h", 0x0E206020u);
    expectAsmWord(be, "subhn v0.8b, v1.8h, v5.8h", 0x0E256020u);
    expectAsmWord(be, "subhn v0.8b, v1.8h, v31.8h", 0x0E3F6020u);
    expectAsmWord(be, "subhn2 v0.16b, v1.8h, v0.8h", 0x4E206020u);
    expectAsmWord(be, "subhn2 v0.16b, v1.8h, v5.8h", 0x4E256020u);
    expectAsmWord(be, "subhn2 v0.16b, v1.8h, v31.8h", 0x4E3F6020u);
    expectAsmWord(be, "sabdl v0.8h, v1.8b, v0.8b", 0x0E207020u);
    expectAsmWord(be, "sabdl v0.8h, v1.8b, v5.8b", 0x0E257020u);
    expectAsmWord(be, "sabdl v0.8h, v1.8b, v31.8b", 0x0E3F7020u);
    expectAsmWord(be, "sabdl2 v0.8h, v1.16b, v0.16b", 0x4E207020u);
    expectAsmWord(be, "sabdl2 v0.8h, v1.16b, v5.16b", 0x4E257020u);
    expectAsmWord(be, "sabdl2 v0.8h, v1.16b, v31.16b", 0x4E3F7020u);
    expectAsmWord(be, "smlal v0.8h, v1.8b, v0.8b", 0x0E208020u);
    expectAsmWord(be, "smlal v0.8h, v1.8b, v5.8b", 0x0E258020u);
    expectAsmWord(be, "smlal v0.8h, v1.8b, v31.8b", 0x0E3F8020u);
    expectAsmWord(be, "smlal2 v0.8h, v1.16b, v0.16b", 0x4E208020u);
    expectAsmWord(be, "smlal2 v0.8h, v1.16b, v5.16b", 0x4E258020u);
    expectAsmWord(be, "smlal2 v0.8h, v1.16b, v31.16b", 0x4E3F8020u);
    expectAsmWord(be, "smlsl v0.8h, v1.8b, v0.8b", 0x0E20A020u);
    expectAsmWord(be, "smlsl v0.8h, v1.8b, v5.8b", 0x0E25A020u);
    expectAsmWord(be, "smlsl v0.8h, v1.8b, v31.8b", 0x0E3FA020u);
    expectAsmWord(be, "smlsl2 v0.8h, v1.16b, v0.16b", 0x4E20A020u);
    expectAsmWord(be, "smlsl2 v0.8h, v1.16b, v5.16b", 0x4E25A020u);
    expectAsmWord(be, "smlsl2 v0.8h, v1.16b, v31.16b", 0x4E3FA020u);
    expectAsmWord(be, "smull v0.8h, v1.8b, v0.8b", 0x0E20C020u);
    expectAsmWord(be, "smull v0.8h, v1.8b, v5.8b", 0x0E25C020u);
    expectAsmWord(be, "smull v0.8h, v1.8b, v31.8b", 0x0E3FC020u);
    expectAsmWord(be, "smull2 v0.8h, v1.16b, v0.16b", 0x4E20C020u);
    expectAsmWord(be, "smull2 v0.8h, v1.16b, v5.16b", 0x4E25C020u);
    expectAsmWord(be, "smull2 v0.8h, v1.16b, v31.16b", 0x4E3FC020u);
    expectAsmWord(be, "pmull v0.8h, v1.8b, v0.8b", 0x0E20E020u);
    expectAsmWord(be, "pmull v0.8h, v1.8b, v5.8b", 0x0E25E020u);
    expectAsmWord(be, "pmull v0.8h, v1.8b, v31.8b", 0x0E3FE020u);
    expectAsmWord(be, "pmull2 v0.8h, v1.16b, v0.16b", 0x4E20E020u);
    expectAsmWord(be, "pmull2 v0.8h, v1.16b, v5.16b", 0x4E25E020u);
    expectAsmWord(be, "pmull2 v0.8h, v1.16b, v31.16b", 0x4E3FE020u);
    expectAsmWord(be, "saddl v0.4s, v1.4h, v0.4h", 0x0E600020u);
    expectAsmWord(be, "saddl v0.4s, v1.4h, v5.4h", 0x0E650020u);
    expectAsmWord(be, "saddl v0.4s, v1.4h, v31.4h", 0x0E7F0020u);
    expectAsmWord(be, "saddl2 v0.4s, v1.8h, v0.8h", 0x4E600020u);
    expectAsmWord(be, "saddl2 v0.4s, v1.8h, v5.8h", 0x4E650020u);
    expectAsmWord(be, "saddl2 v0.4s, v1.8h, v31.8h", 0x4E7F0020u);
    expectAsmWord(be, "saddl v0.2d, v1.2s, v0.2s", 0x0EA00020u);
    expectAsmWord(be, "saddl v0.2d, v1.2s, v5.2s", 0x0EA50020u);
    expectAsmWord(be, "saddl v0.2d, v1.2s, v31.2s", 0x0EBF0020u);
    expectAsmWord(be, "saddl2 v0.2d, v1.4s, v0.4s", 0x4EA00020u);
    expectAsmWord(be, "saddl2 v0.2d, v1.4s, v5.4s", 0x4EA50020u);
    expectAsmWord(be, "saddl2 v0.2d, v1.4s, v31.4s", 0x4EBF0020u);
    expectAsmWord(be, "uaddl v0.8h, v1.8b, v0.8b", 0x2E200020u);
    expectAsmWord(be, "uaddl v0.8h, v1.8b, v5.8b", 0x2E250020u);
    expectAsmWord(be, "uaddl v0.8h, v1.8b, v31.8b", 0x2E3F0020u);
    expectAsmWord(be, "uaddl2 v0.8h, v1.16b, v0.16b", 0x6E200020u);
    expectAsmWord(be, "uaddl2 v0.8h, v1.16b, v5.16b", 0x6E250020u);
    expectAsmWord(be, "uaddl2 v0.8h, v1.16b, v31.16b", 0x6E3F0020u);
    expectAsmWord(be, "uaddw v0.8h, v1.8h, v0.8b", 0x2E201020u);
    expectAsmWord(be, "uaddw v0.8h, v1.8h, v5.8b", 0x2E251020u);
    expectAsmWord(be, "uaddw v0.8h, v1.8h, v31.8b", 0x2E3F1020u);
    expectAsmWord(be, "uaddw2 v0.8h, v1.8h, v0.16b", 0x6E201020u);
    expectAsmWord(be, "uaddw2 v0.8h, v1.8h, v5.16b", 0x6E251020u);
    expectAsmWord(be, "uaddw2 v0.8h, v1.8h, v31.16b", 0x6E3F1020u);
    expectAsmWord(be, "usubl v0.8h, v1.8b, v0.8b", 0x2E202020u);
    expectAsmWord(be, "usubl v0.8h, v1.8b, v5.8b", 0x2E252020u);
    expectAsmWord(be, "usubl v0.8h, v1.8b, v31.8b", 0x2E3F2020u);
    expectAsmWord(be, "usubl2 v0.8h, v1.16b, v0.16b", 0x6E202020u);
    expectAsmWord(be, "usubl2 v0.8h, v1.16b, v5.16b", 0x6E252020u);
    expectAsmWord(be, "usubl2 v0.8h, v1.16b, v31.16b", 0x6E3F2020u);
    expectAsmWord(be, "usubw v0.8h, v1.8h, v0.8b", 0x2E203020u);
    expectAsmWord(be, "usubw v0.8h, v1.8h, v5.8b", 0x2E253020u);
    expectAsmWord(be, "usubw v0.8h, v1.8h, v31.8b", 0x2E3F3020u);
    expectAsmWord(be, "usubw2 v0.8h, v1.8h, v0.16b", 0x6E203020u);
    expectAsmWord(be, "usubw2 v0.8h, v1.8h, v5.16b", 0x6E253020u);
    expectAsmWord(be, "usubw2 v0.8h, v1.8h, v31.16b", 0x6E3F3020u);
    expectAsmWord(be, "raddhn v0.8b, v1.8h, v0.8h", 0x2E204020u);
    expectAsmWord(be, "raddhn v0.8b, v1.8h, v5.8h", 0x2E254020u);
    expectAsmWord(be, "raddhn v0.8b, v1.8h, v31.8h", 0x2E3F4020u);
    expectAsmWord(be, "raddhn2 v0.16b, v1.8h, v0.8h", 0x6E204020u);
    expectAsmWord(be, "raddhn2 v0.16b, v1.8h, v5.8h", 0x6E254020u);
    expectAsmWord(be, "raddhn2 v0.16b, v1.8h, v31.8h", 0x6E3F4020u);
    expectAsmWord(be, "uabal v0.8h, v1.8b, v0.8b", 0x2E205020u);
    expectAsmWord(be, "uabal v0.8h, v1.8b, v5.8b", 0x2E255020u);
    expectAsmWord(be, "uabal v0.8h, v1.8b, v31.8b", 0x2E3F5020u);
    expectAsmWord(be, "uabal2 v0.8h, v1.16b, v0.16b", 0x6E205020u);
    expectAsmWord(be, "uabal2 v0.8h, v1.16b, v5.16b", 0x6E255020u);
    expectAsmWord(be, "uabal2 v0.8h, v1.16b, v31.16b", 0x6E3F5020u);
    expectAsmWord(be, "rsubhn v0.8b, v1.8h, v0.8h", 0x2E206020u);
    expectAsmWord(be, "rsubhn v0.8b, v1.8h, v5.8h", 0x2E256020u);
    expectAsmWord(be, "rsubhn v0.8b, v1.8h, v31.8h", 0x2E3F6020u);
    expectAsmWord(be, "rsubhn2 v0.16b, v1.8h, v0.8h", 0x6E206020u);
    expectAsmWord(be, "rsubhn2 v0.16b, v1.8h, v5.8h", 0x6E256020u);
    expectAsmWord(be, "rsubhn2 v0.16b, v1.8h, v31.8h", 0x6E3F6020u);
    expectAsmWord(be, "uabdl v0.8h, v1.8b, v0.8b", 0x2E207020u);
    expectAsmWord(be, "uabdl v0.8h, v1.8b, v5.8b", 0x2E257020u);
    expectAsmWord(be, "uabdl v0.8h, v1.8b, v31.8b", 0x2E3F7020u);
    expectAsmWord(be, "uabdl2 v0.8h, v1.16b, v0.16b", 0x6E207020u);
    expectAsmWord(be, "uabdl2 v0.8h, v1.16b, v5.16b", 0x6E257020u);
    expectAsmWord(be, "uabdl2 v0.8h, v1.16b, v31.16b", 0x6E3F7020u);
    expectAsmWord(be, "umlal v0.8h, v1.8b, v0.8b", 0x2E208020u);
    expectAsmWord(be, "umlal v0.8h, v1.8b, v5.8b", 0x2E258020u);
    expectAsmWord(be, "umlal v0.8h, v1.8b, v31.8b", 0x2E3F8020u);
    expectAsmWord(be, "umlal2 v0.8h, v1.16b, v0.16b", 0x6E208020u);
    expectAsmWord(be, "umlal2 v0.8h, v1.16b, v5.16b", 0x6E258020u);
    expectAsmWord(be, "umlal2 v0.8h, v1.16b, v31.16b", 0x6E3F8020u);
    expectAsmWord(be, "umlsl v0.8h, v1.8b, v0.8b", 0x2E20A020u);
    expectAsmWord(be, "umlsl v0.8h, v1.8b, v5.8b", 0x2E25A020u);
    expectAsmWord(be, "umlsl v0.8h, v1.8b, v31.8b", 0x2E3FA020u);
    expectAsmWord(be, "umlsl2 v0.8h, v1.16b, v0.16b", 0x6E20A020u);
    expectAsmWord(be, "umlsl2 v0.8h, v1.16b, v5.16b", 0x6E25A020u);
    expectAsmWord(be, "umlsl2 v0.8h, v1.16b, v31.16b", 0x6E3FA020u);
    expectAsmWord(be, "umull v0.8h, v1.8b, v0.8b", 0x2E20C020u);
    expectAsmWord(be, "umull v0.8h, v1.8b, v5.8b", 0x2E25C020u);
    expectAsmWord(be, "umull v0.8h, v1.8b, v31.8b", 0x2E3FC020u);
    expectAsmWord(be, "umull2 v0.8h, v1.16b, v0.16b", 0x6E20C020u);
    expectAsmWord(be, "umull2 v0.8h, v1.16b, v5.16b", 0x6E25C020u);
    expectAsmWord(be, "umull2 v0.8h, v1.16b, v31.16b", 0x6E3FC020u);
    expectAsmWord(be, "rev64 v0.8b, v1.8b", 0x0E200820u);
    expectAsmWord(be, "rev64 v0.16b, v1.16b", 0x4E200820u);
    expectAsmWord(be, "rev16 v0.8b, v1.8b", 0x0E201820u);
    expectAsmWord(be, "rev16 v0.16b, v1.16b", 0x4E201820u);
    expectAsmWord(be, "saddlp v0.4h, v1.8b", 0x0E202820u);
    expectAsmWord(be, "saddlp v0.8h, v1.16b", 0x4E202820u);
    expectAsmWord(be, "xtn v0.8b, v1.8h", 0x0E212820u);
    expectAsmWord(be, "xtn2 v0.16b, v1.8h", 0x4E212820u);
    expectAsmWord(be, "suqadd v0.8b, v1.8b", 0x0E203820u);
    expectAsmWord(be, "suqadd v0.16b, v1.16b", 0x4E203820u);
    expectAsmWord(be, "saddlv h0, v1.8b", 0x0E303820u);
    expectAsmWord(be, "saddlv h0, v1.16b", 0x4E303820u);
    expectAsmWord(be, "cls v0.8b, v1.8b", 0x0E204820u);
    expectAsmWord(be, "cls v0.16b, v1.16b", 0x4E204820u);
    expectAsmWord(be, "sqxtn v0.8b, v1.8h", 0x0E214820u);
    expectAsmWord(be, "sqxtn2 v0.16b, v1.8h", 0x4E214820u);
    expectAsmWord(be, "cnt v0.8b, v1.8b", 0x0E205820u);
    expectAsmWord(be, "cnt v0.16b, v1.16b", 0x4E205820u);
    expectAsmWord(be, "sadalp v0.4h, v1.8b", 0x0E206820u);
    expectAsmWord(be, "sadalp v0.8h, v1.16b", 0x4E206820u);
    expectAsmWord(be, "fcvtn v0.4h, v1.4s", 0x0E216820u);
    expectAsmWord(be, "fcvtn2 v0.8h, v1.4s", 0x4E216820u);
    expectAsmWord(be, "sqabs v0.8b, v1.8b", 0x0E207820u);
    expectAsmWord(be, "sqabs v0.16b, v1.16b", 0x4E207820u);
    expectAsmWord(be, "fcvtl v0.4s, v1.4h", 0x0E217820u);
    expectAsmWord(be, "fcvtl2 v0.4s, v1.8h", 0x4E217820u);
    expectAsmWord(be, "cmgt v0.8b, v1.8b, #0", 0x0E208820u);
    expectAsmWord(be, "cmgt v0.16b, v1.16b, #0", 0x4E208820u);
    expectAsmWord(be, "cmeq v0.8b, v1.8b, #0", 0x0E209820u);
    expectAsmWord(be, "cmeq v0.16b, v1.16b, #0", 0x4E209820u);
    expectAsmWord(be, "cmlt v0.8b, v1.8b, #0", 0x0E20A820u);
    expectAsmWord(be, "cmlt v0.16b, v1.16b, #0", 0x4E20A820u);
    expectAsmWord(be, "smaxv b0, v1.8b", 0x0E30A820u);
    expectAsmWord(be, "smaxv b0, v1.16b", 0x4E30A820u);
    expectAsmWord(be, "sminv b0, v1.8b", 0x0E31A820u);
    expectAsmWord(be, "sminv b0, v1.16b", 0x4E31A820u);
    expectAsmWord(be, "abs v0.8b, v1.8b", 0x0E20B820u);
    expectAsmWord(be, "abs v0.16b, v1.16b", 0x4E20B820u);
    expectAsmWord(be, "addv b0, v1.8b", 0x0E31B820u);
    expectAsmWord(be, "addv b0, v1.16b", 0x4E31B820u);
    expectAsmWord(be, "fcvtas v0.2s, v1.2s", 0x0E21C820u);
    expectAsmWord(be, "fcvtas v0.4s, v1.4s", 0x4E21C820u);
    expectAsmWord(be, "scvtf v0.2s, v1.2s", 0x0E21D820u);
    expectAsmWord(be, "scvtf v0.4s, v1.4s", 0x4E21D820u);
    expectAsmWord(be, "frint32z v0.2s, v1.2s", 0x0E21E820u);
    expectAsmWord(be, "frint32z v0.4s, v1.4s", 0x4E21E820u);
    expectAsmWord(be, "fmaxv h0, v1.4h", 0x0E30F820u);
    expectAsmWord(be, "fmaxv h0, v1.8h", 0x4E30F820u);
    expectAsmWord(be, "saddlp v0.2s, v1.4h", 0x0E602820u);
    expectAsmWord(be, "saddlp v0.4s, v1.8h", 0x4E602820u);
    expectAsmWord(be, "xtn v0.4h, v1.4s", 0x0E612820u);
    expectAsmWord(be, "xtn2 v0.8h, v1.4s", 0x4E612820u);
    expectAsmWord(be, "sadalp v0.2s, v1.4h", 0x0E606820u);
    expectAsmWord(be, "sadalp v0.4s, v1.8h", 0x4E606820u);
    expectAsmWord(be, "fcvtn v0.2s, v1.2d", 0x0E616820u);
    expectAsmWord(be, "fcvtn2 v0.4s, v1.2d", 0x4E616820u);
    expectAsmWord(be, "fcvtl v0.2d, v1.2s", 0x0E617820u);
    expectAsmWord(be, "fcvtl2 v0.2d, v1.4s", 0x4E617820u);
    expectAsmWord(be, "cmgt v0.4h, v1.4h, #0", 0x0E608820u);
    expectAsmWord(be, "cmgt v0.8h, v1.8h, #0", 0x4E608820u);
    expectAsmWord(be, "xtn v0.2s, v1.2d", 0x0EA12820u);
    expectAsmWord(be, "xtn2 v0.4s, v1.2d", 0x4EA12820u);
    expectAsmWord(be, "bfcvtn v0.4h, v1.4s", 0x0EA16820u);
    expectAsmWord(be, "bfcvtn2 v0.8h, v1.4s", 0x4EA16820u);
    expectAsmWord(be, "rev32 v0.8b, v1.8b", 0x2E200820u);
    expectAsmWord(be, "rev32 v0.16b, v1.16b", 0x6E200820u);
    expectAsmWord(be, "uaddlp v0.4h, v1.8b", 0x2E202820u);
    expectAsmWord(be, "uaddlp v0.8h, v1.16b", 0x6E202820u);
    expectAsmWord(be, "sqxtun v0.8b, v1.8h", 0x2E212820u);
    expectAsmWord(be, "sqxtun2 v0.16b, v1.8h", 0x6E212820u);
    expectAsmWord(be, "uqxtn v0.8b, v1.8h", 0x2E214820u);
    expectAsmWord(be, "uqxtn2 v0.16b, v1.8h", 0x6E214820u);
    expectAsmWord(be, "uadalp v0.4h, v1.8b", 0x2E206820u);
    expectAsmWord(be, "uadalp v0.8h, v1.16b", 0x6E206820u);
    expectAsmWord(be, "neg v0.8b, v1.8b", 0x2E20B820u);
    expectAsmWord(be, "neg v0.16b, v1.16b", 0x6E20B820u);
    expectAsmWord(be, "fcvtau v0.2s, v1.2s", 0x2E21C820u);
    expectAsmWord(be, "fcvtau v0.4s, v1.4s", 0x6E21C820u);
    expectAsmWord(be, "fmaxv s0, v1.4s", 0x6E30F820u);
    expectAsmWord(be, "fcvtxn v0.2s, v1.2d", 0x2E616820u);
    expectAsmWord(be, "fcvtxn2 v0.4s, v1.2d", 0x6E616820u);
    expectAsmWord(be, "suqadd v0.4h, v1.4h", 0x0E603820u);
    expectAsmWord(be, "suqadd v0.8h, v1.8h", 0x4E603820u);
    expectAsmWord(be, "usqadd v0.4h, v1.4h", 0x2E603820u);
    expectAsmWord(be, "usqadd v0.8h, v1.8h", 0x6E603820u);
    expectAsmWord(be, "tbl v3.8b, {v5.16b}, v9.8b", 0x0E0900A3u);
    expectAsmWord(be, "tbl v3.16b, {v5.16b}, v9.16b", 0x4E0900A3u);
    expectAsmWord(be, "dup v3.8b, v5.b[4]", 0x0E0904A3u);
    expectAsmWord(be, "dup v3.16b, v5.b[4]", 0x4E0904A3u);
    expectAsmWord(be, "tbx v3.8b, {v5.16b}, v9.8b", 0x0E0910A3u);
    expectAsmWord(be, "tbx v3.16b, {v5.16b}, v9.16b", 0x4E0910A3u);
    expectAsmWord(be, "uzp1 v3.8b, v5.8b, v9.8b", 0x0E0918A3u);
    expectAsmWord(be, "uzp1 v3.16b, v5.16b, v9.16b", 0x4E0918A3u);
    expectAsmWord(be, "mov v3.b[4], w5", 0x4E091CA3u);
    expectAsmWord(be, "tbl v3.8b, {v5.16b, v6.16b}, v9.8b", 0x0E0920A3u);
    expectAsmWord(be, "tbl v3.16b, {v5.16b, v6.16b}, v9.16b", 0x4E0920A3u);
    expectAsmWord(be, "trn1 v3.8b, v5.8b, v9.8b", 0x0E0928A3u);
    expectAsmWord(be, "trn1 v3.16b, v5.16b, v9.16b", 0x4E0928A3u);
    expectAsmWord(be, "smov w3, v5.b[4]", 0x0E092CA3u);
    expectAsmWord(be, "smov x3, v5.b[4]", 0x4E092CA3u);
    expectAsmWord(be, "tbx v3.8b, {v5.16b, v6.16b}, v9.8b", 0x0E0930A3u);
    expectAsmWord(be, "tbx v3.16b, {v5.16b, v6.16b}, v9.16b", 0x4E0930A3u);
    expectAsmWord(be, "zip1 v3.8b, v5.8b, v9.8b", 0x0E0938A3u);
    expectAsmWord(be, "zip1 v3.16b, v5.16b, v9.16b", 0x4E0938A3u);
    expectAsmWord(be, "umov w3, v5.b[4]", 0x0E093CA3u);
    expectAsmWord(be, "tbl v3.8b, {v5.16b, v6.16b, v7.16b}, v9.8b", 0x0E0940A3u);
    expectAsmWord(be, "tbl v3.16b, {v5.16b, v6.16b, v7.16b}, v9.16b", 0x4E0940A3u);
    expectAsmWord(be, "tbx v3.8b, {v5.16b, v6.16b, v7.16b}, v9.8b", 0x0E0950A3u);
    expectAsmWord(be, "tbx v3.16b, {v5.16b, v6.16b, v7.16b}, v9.16b", 0x4E0950A3u);
    expectAsmWord(be, "uzp2 v3.8b, v5.8b, v9.8b", 0x0E0958A3u);
    expectAsmWord(be, "uzp2 v3.16b, v5.16b, v9.16b", 0x4E0958A3u);
    expectAsmWord(be, "tbl v3.8b, {v5.16b, v6.16b, v7.16b, v8.16b}, v9.8b", 0x0E0960A3u);
    expectAsmWord(be, "tbl v3.16b, {v5.16b, v6.16b, v7.16b, v8.16b}, v9.16b", 0x4E0960A3u);
    expectAsmWord(be, "trn2 v3.8b, v5.8b, v9.8b", 0x0E0968A3u);
    expectAsmWord(be, "trn2 v3.16b, v5.16b, v9.16b", 0x4E0968A3u);
    expectAsmWord(be, "tbx v3.8b, {v5.16b, v6.16b, v7.16b, v8.16b}, v9.8b", 0x0E0970A3u);
    expectAsmWord(be, "tbx v3.16b, {v5.16b, v6.16b, v7.16b, v8.16b}, v9.16b", 0x4E0970A3u);
    expectAsmWord(be, "zip2 v3.8b, v5.8b, v9.8b", 0x0E0978A3u);
    expectAsmWord(be, "zip2 v3.16b, v5.16b, v9.16b", 0x4E0978A3u);
    expectAsmWord(be, "dup v0.8b, v1.b[0]", 0x0E010420u);
    expectAsmWord(be, "dup v0.4h, v1.h[0]", 0x0E020420u);
    expectAsmWord(be, "dup v0.2s, v1.s[0]", 0x0E040420u);
    expectAsmWord(be, "dup v0.8b, v1.b[4]", 0x0E090420u);
    expectAsmWord(be, "dup v0.8b, v1.b[8]", 0x0E110420u);
    expectAsmWord(be, "dup v0.16b, v1.b[0]", 0x4E010420u);
    expectAsmWord(be, "dup v0.8h, v1.h[0]", 0x4E020420u);
    expectAsmWord(be, "dup v0.4s, v1.s[0]", 0x4E040420u);
    expectAsmWord(be, "dup v0.2d, v1.d[0]", 0x4E080420u);
    expectAsmWord(be, "dup v0.16b, v1.b[4]", 0x4E090420u);
    expectAsmWord(be, "dup v0.16b, v1.b[8]", 0x4E110420u);
    expectAsmWord(be, "dup v0.2d, v1.d[1]", 0x4E180420u);
    expectAsmWord(be, "mov v0.h[0], v1.h[0]", 0x6E020420u);
    expectAsmWord(be, "mov v0.h[0], v1.h[1]", 0x6E021420u);
    expectAsmWord(be, "mov v0.b[0], w1", 0x4E011C20u);
    expectAsmWord(be, "mov v0.h[0], w1", 0x4E021C20u);
    expectAsmWord(be, "mov v0.s[0], w1", 0x4E041C20u);
    expectAsmWord(be, "mov v0.d[0], x1", 0x4E081C20u);
    expectAsmWord(be, "mov v0.b[4], w1", 0x4E091C20u);
    expectAsmWord(be, "mov v0.b[8], w1", 0x4E111C20u);
    expectAsmWord(be, "mov v0.d[1], x1", 0x4E181C20u);
    expectAsmWord(be, "mov v0.h[0], v1.h[2]", 0x6E022420u);
    expectAsmWord(be, "smov w0, v1.b[0]", 0x0E012C20u);
    expectAsmWord(be, "smov w0, v1.h[0]", 0x0E022C20u);
    expectAsmWord(be, "smov w0, v1.b[4]", 0x0E092C20u);
    expectAsmWord(be, "smov w0, v1.b[8]", 0x0E112C20u);
    expectAsmWord(be, "smov x0, v1.b[0]", 0x4E012C20u);
    expectAsmWord(be, "smov x0, v1.h[0]", 0x4E022C20u);
    expectAsmWord(be, "smov x0, v1.s[0]", 0x4E042C20u);
    expectAsmWord(be, "smov x0, v1.b[4]", 0x4E092C20u);
    expectAsmWord(be, "smov x0, v1.b[8]", 0x4E112C20u);
    expectAsmWord(be, "mov v0.h[0], v1.h[3]", 0x6E023420u);
    expectAsmWord(be, "umov w0, v1.b[0]", 0x0E013C20u);
    expectAsmWord(be, "umov w0, v1.h[0]", 0x0E023C20u);
    expectAsmWord(be, "mov w0, v1.s[0]", 0x0E043C20u);
    expectAsmWord(be, "umov w0, v1.b[4]", 0x0E093C20u);
    expectAsmWord(be, "umov w0, v1.b[8]", 0x0E113C20u);
    expectAsmWord(be, "mov x0, v1.d[0]", 0x4E083C20u);
    expectAsmWord(be, "mov x0, v1.d[1]", 0x4E183C20u);
    expectAsmWord(be, "mov v0.h[0], v1.h[4]", 0x6E024420u);
    expectAsmWord(be, "ext v0.8b, v1.8b, v3.8b, #0", 0x2E030020u);
    expectAsmWord(be, "ext v0.16b, v1.16b, v3.16b, #0", 0x6E030020u);
    expectAsmWord(be, "ext v0.8b, v1.8b, v3.8b, #1", 0x2E030820u);
    expectAsmWord(be, "ext v0.16b, v1.16b, v3.16b, #1", 0x6E030820u);
    expectAsmWord(be, "ext v0.8b, v1.8b, v3.8b, #2", 0x2E031020u);
    expectAsmWord(be, "ext v0.16b, v1.16b, v3.16b, #2", 0x6E031020u);
    expectAsmWord(be, "ext v0.8b, v1.8b, v3.8b, #3", 0x2E031820u);
    expectAsmWord(be, "ext v0.16b, v1.16b, v3.16b, #3", 0x6E031820u);
    expectAsmWord(be, "ext v0.8b, v1.8b, v3.8b, #4", 0x2E032020u);
    expectAsmWord(be, "ext v0.16b, v1.16b, v3.16b, #4", 0x6E032020u);
    expectAsmWord(be, "ext v0.8b, v1.8b, v3.8b, #5", 0x2E032820u);
    expectAsmWord(be, "ext v0.16b, v1.16b, v3.16b, #5", 0x6E032820u);
    expectAsmWord(be, "ext v0.8b, v1.8b, v3.8b, #6", 0x2E033020u);
    expectAsmWord(be, "ext v0.16b, v1.16b, v3.16b, #6", 0x6E033020u);
    expectAsmWord(be, "ext v0.8b, v1.8b, v3.8b, #7", 0x2E033820u);
    expectAsmWord(be, "ext v0.16b, v1.16b, v3.16b, #7", 0x6E033820u);
    expectAsmWord(be, "ext v0.16b, v1.16b, v3.16b, #8", 0x6E034020u);
    expectAsmWord(be, "ext v0.16b, v1.16b, v3.16b, #9", 0x6E034820u);
    expectAsmWord(be, "ext v0.16b, v1.16b, v3.16b, #0xa", 0x6E035020u);
    expectAsmWord(be, "ext v0.16b, v1.16b, v3.16b, #0xb", 0x6E035820u);
    expectAsmWord(be, "ext v0.16b, v1.16b, v3.16b, #0xc", 0x6E036020u);
    expectAsmWord(be, "ext v0.16b, v1.16b, v3.16b, #0xd", 0x6E036820u);
    expectAsmWord(be, "ext v0.16b, v1.16b, v3.16b, #0xe", 0x6E037020u);
    expectAsmWord(be, "ext v0.16b, v1.16b, v3.16b, #0xf", 0x6E037820u);
    expectAsmWord(be, "uzp1 v0.4h, v1.4h, v0.4h", 0x0E401820u);
    expectAsmWord(be, "uzp1 v0.8h, v1.8h, v0.8h", 0x4E401820u);
    expectAsmWord(be, "trn1 v0.4h, v1.4h, v0.4h", 0x0E402820u);
    expectAsmWord(be, "trn1 v0.8h, v1.8h, v0.8h", 0x4E402820u);
    expectAsmWord(be, "zip1 v0.4h, v1.4h, v0.4h", 0x0E403820u);
    expectAsmWord(be, "zip1 v0.8h, v1.8h, v0.8h", 0x4E403820u);
    expectAsmWord(be, "uzp2 v0.4h, v1.4h, v0.4h", 0x0E405820u);
    expectAsmWord(be, "uzp2 v0.8h, v1.8h, v0.8h", 0x4E405820u);
    expectAsmWord(be, "trn2 v0.4h, v1.4h, v0.4h", 0x0E406820u);
    expectAsmWord(be, "trn2 v0.8h, v1.8h, v0.8h", 0x4E406820u);
    expectAsmWord(be, "zip2 v0.4h, v1.4h, v0.4h", 0x0E407820u);
    expectAsmWord(be, "zip2 v0.8h, v1.8h, v0.8h", 0x4E407820u);
    expectAsmWord(be, "fmaxnm v0.4h, v1.4h, v0.4h", 0x0E400420u);
    expectAsmWord(be, "fmaxnm v0.8h, v1.8h, v0.8h", 0x4E400420u);
    expectAsmWord(be, "fadd v0.4h, v1.4h, v0.4h", 0x0E401420u);
    expectAsmWord(be, "fadd v0.8h, v1.8h, v0.8h", 0x4E401420u);
    expectAsmWord(be, "fcmeq v0.4h, v1.4h, v0.4h", 0x0E402420u);
    expectAsmWord(be, "fcmeq v0.8h, v1.8h, v0.8h", 0x4E402420u);
    expectAsmWord(be, "uzp1 v0.2s, v1.2s, v0.2s", 0x0E801820u);
    expectAsmWord(be, "uzp1 v0.4s, v1.4s, v0.4s", 0x4E801820u);
    expectAsmWord(be, "trn1 v0.2s, v1.2s, v0.2s", 0x0E802820u);
    expectAsmWord(be, "trn1 v0.4s, v1.4s, v0.4s", 0x4E802820u);
    expectAsmWord(be, "zip1 v0.2s, v1.2s, v0.2s", 0x0E803820u);
    expectAsmWord(be, "zip1 v0.4s, v1.4s, v0.4s", 0x4E803820u);
    expectAsmWord(be, "uzp2 v0.2s, v1.2s, v0.2s", 0x0E805820u);
    expectAsmWord(be, "uzp2 v0.4s, v1.4s, v0.4s", 0x4E805820u);
    expectAsmWord(be, "trn2 v0.2s, v1.2s, v0.2s", 0x0E806820u);
    expectAsmWord(be, "trn2 v0.4s, v1.4s, v0.4s", 0x4E806820u);
    expectAsmWord(be, "zip2 v0.2s, v1.2s, v0.2s", 0x0E807820u);
    expectAsmWord(be, "zip2 v0.4s, v1.4s, v0.4s", 0x4E807820u);
    expectAsmWord(be, "uzp1 v0.2d, v1.2d, v0.2d", 0x4EC01820u);
    expectAsmWord(be, "trn1 v0.2d, v1.2d, v0.2d", 0x4EC02820u);
    expectAsmWord(be, "zip1 v0.2d, v1.2d, v0.2d", 0x4EC03820u);
    expectAsmWord(be, "uzp2 v0.2d, v1.2d, v0.2d", 0x4EC05820u);
    expectAsmWord(be, "trn2 v0.2d, v1.2d, v0.2d", 0x4EC06820u);
    expectAsmWord(be, "zip2 v0.2d, v1.2d, v0.2d", 0x4EC07820u);
    expectAsmWord(be, "fminnm v0.4h, v1.4h, v0.4h", 0x0EC00420u);
    expectAsmWord(be, "fminnm v0.8h, v1.8h, v0.8h", 0x4EC00420u);
    expectAsmWord(be, "fsub v0.4h, v1.4h, v0.4h", 0x0EC01420u);
    expectAsmWord(be, "fsub v0.8h, v1.8h, v0.8h", 0x4EC01420u);
    expectAsmWord(be, "fmaxnmp v0.4h, v1.4h, v0.4h", 0x2E400420u);
    expectAsmWord(be, "fmaxnmp v0.8h, v1.8h, v0.8h", 0x6E400420u);
    expectAsmWord(be, "faddp v0.4h, v1.4h, v0.4h", 0x2E401420u);
    expectAsmWord(be, "faddp v0.8h, v1.8h, v0.8h", 0x6E401420u);
    expectAsmWord(be, "fcmge v0.4h, v1.4h, v0.4h", 0x2E402420u);
    expectAsmWord(be, "fcmge v0.8h, v1.8h, v0.8h", 0x6E402420u);
    expectAsmWord(be, "fminnmp v0.4h, v1.4h, v0.4h", 0x2EC00420u);
    expectAsmWord(be, "fminnmp v0.8h, v1.8h, v0.8h", 0x6EC00420u);
    expectAsmWord(be, "fabd v0.4h, v1.4h, v0.4h", 0x2EC01420u);
    expectAsmWord(be, "fabd v0.8h, v1.8h, v0.8h", 0x6EC01420u);
    expectAsmWord(be, "fcmgt v0.4h, v1.4h, v0.4h", 0x2EC02420u);
    expectAsmWord(be, "fcmgt v0.8h, v1.8h, v0.8h", 0x6EC02420u);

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
    expectDecodeFail(be, 0xED408440);   // FP pair opc==3 is reserved
    expectDecodeFail(be, 0xBD800020);   // scalar FP size!=0 with opc[1]=1
    expectDecodeFail(be, 0x04FFFFFF);   // unrecognized SVE encoding
    expectDecodeFail(be, 0xD9200000);   // stg has no op2==0 encoding
    expectDecodeFail(be, 0x19011443);   // cpyfp with nonzero op2 low bits
    expectDecodeFail(be, 0x7E208BFF);   // scalar cmge is only valid for .d
    expectDecodeFail(be, 0x68553FE7);   // ldnpsw: LDPSW has no non-temporal
                                       // form (opc==1 && mode==0 unallocated)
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
        CHECK(l.stmts[0].value &&
              l.stmts[0].value->kind == dc::Expr::Kind::Concat);
        if (l.stmts[0].value &&
            l.stmts[0].value->kind == dc::Expr::Kind::Concat) {
            // 16 byte lanes: the root is upper-15-lanes : lane0.
            CHECK(l.stmts[0].value->concatHiBits == 120);
            CHECK(l.stmts[0].value->concatLoBits == 8);
            CHECK(l.stmts[0].value->bits == 128);
        }
    }
    {
        // uzp1 (lane-wise tier 2) -> Concat-built assign to v0.
        DecodedInsn d = decWord(be, 0x4E021820);   // uzp1 v0.16b, v1.16b, v2.16b
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 0x4000);
    }
    {
        // sqadd v0.16b, v1.16b, v2.16b -> lane-wise saturating select.
        DecodedInsn d = decWord(be, 0x4E220C20);
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 0x4000);
        CHECK(l.stmts[0].value &&
              l.stmts[0].value->kind == dc::Expr::Kind::Concat);
    }
    {
        // uqsub v0.8h, v1.8h, v2.8h -> lane-wise saturating select.
        DecodedInsn d = decWord(be, 0x6E622C20);
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 0x4000);
    }
    {
        // addp v0.16b, v1.16b, v2.16b -> lane-wise pairwise sums.
        DecodedInsn d = decWord(be, 0x4E22BC20);
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 0x4000);
    }
    {
        // saddlp v0.8h, v1.16b -> pairwise widening add.
        DecodedInsn d = decWord(be, 0x4E202820);
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 0x4000);
    }
    {
        // uadalp v0.4s, v1.8h -> pairwise widening accumulate.
        DecodedInsn d = decWord(be, 0x6E606820);
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 0x4000);
    }
    {
        // trn2 v0.8h, v1.8h, v2.8h -> lane-wise permutation.
        DecodedInsn d = decWord(be, 0x4E426820);
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 0x4000);
    }
    {
        // zip2 v0.16b, v1.16b, v2.16b -> lane-wise permutation.
        DecodedInsn d = decWord(be, 0x4E027820);
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 0x4000);
    }
    {
        // movi v0.16b -> lane-wise splat (Assign of Concat/Imm tree, no
        // intrinsic call). Constant lanes fold to Imm nodes, so the Concat
        // itself must carry the byte-lane layout.
        DecodedInsn d = decWord(be, 0x4F00E400);   // movi v0.16b, #0
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 0x4000);
        CHECK(l.stmts[0].value &&
              l.stmts[0].value->kind == dc::Expr::Kind::Concat);
        if (l.stmts[0].value &&
            l.stmts[0].value->kind == dc::Expr::Kind::Concat) {
            CHECK(l.stmts[0].value->concatHiBits == 120);
            CHECK(l.stmts[0].value->concatLoBits == 8);
            CHECK(l.stmts[0].value->bits == 128);
        }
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
        // svc #0 -> modeled Linux syscall marker, never dropped.
        DecodedInsn d = decWord(be, 0xD4000001);
        LiftedInsn l = be.liftDecoded(d);
        CHECK(hasSyscall(l, dc::kScA64Syscall));
    }
    {
        // brk #0x3e8 keeps its opaque trap side effect but terminates the
        // static fallthrough edge; unlike a real ret it reads no result reg.
        DecodedInsn d = decWord(be, 0xD4207D00);
        LiftedInsn l = be.liftDecoded(d);
        CHECK(!l.stmts.empty() && l.stmts[0].kind == StmtKind::Syscall);
        CHECK(hasSyscall(l, kScArmBase +
            dc::kScA64OpBrk * 0x10000u + 0x3e8));
        CHECK(l.term.kind == TermKind::Return && l.term.trap);
        std::unordered_set<uint32_t> termReads;
        dc::collectTermReadsAll(l.term, termReads, false, dc::arm64Arch());
        CHECK(termReads.empty());
    }
    {
        // dmb sy keeps the barrier option in the stable opaque encoding.
        DecodedInsn d = decWord(be, 0xD5033FBF);
        LiftedInsn l = be.liftDecoded(d);
        CHECK(hasSyscall(l, kScArmBase +
            dc::kScA64OpDmb * 0x10000u + 15));
    }
    {
        // op0==0/1 system instructions are PSTATE/cache/GCS maintenance,
        // not MRS/MSR register transfers. The decoder keeps them alive in
        // the system carrier and the lifter must reclassify the opaque
        // marker using the packed op0 field.
        LiftedInsn l = be.liftDecoded(decWord(be, 0xD503467F));  // smstop
        CHECK(hasSyscall(l, kScArmBase +
            dc::kScA64OpPstate * 0x10000u + 0x6c8c));
        l = be.liftDecoded(decWord(be, 0xD50B7423));  // dc zva, x3
        CHECK(hasSyscall(l, kScArmBase +
            dc::kScA64OpSysMaint * 0x10000u + 0x28ed));
        l = be.liftDecoded(decWord(be, 0xD52B773F));  // gcspopm
        CHECK(hasSyscall(l, kScArmBase +
            dc::kScA64OpSysMaint * 0x10000u + 0x2eed));

        // A genuine unknown register transfer stays in the MRS class and
        // carries its packed system-register operand in the low 16 bits.
        l = be.liftDecoded(decWord(be, 0xD53B4200));  // mrs x0, s3_3_c4_c2_0
        CHECK(hasSyscall(l, kScArmBase +
            dc::kScA64OpMrs * 0x10000u + 0x048f));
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
            dc::kScA64OpExclusive * 0x10000u));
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
            dc::kScA64OpCas * 0x10000u));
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
            dc::kScA64OpAtomic * 0x10000u));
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

    // ---- AdvSIMD permute/copy + fp convert lane-wise lifts ------------------
    {
        // tbl v3.8b, {v5.16b}, v9.8b -> per-byte Select tree -> Concat.
        DecodedInsn d = decWord(be, 0x0E0900A3);
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 0x4003);
        CHECK(l.stmts[0].value &&
              l.stmts[0].value->kind == dc::Expr::Kind::Concat);
    }
    {
        // tbx v3.16b, {v5.16b, v6.16b}, v9.16b -> lane-wise (at budget).
        DecodedInsn d = decWord(be, 0x4E0930A3);
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 0x4003);
        CHECK(l.stmts[0].value &&
              l.stmts[0].value->kind == dc::Expr::Kind::Concat);
    }
    {
        // tbl v3.16b, {v5..v8.16b}, v9.16b: 16 lanes x 64 table bytes
        // exceeds the Select budget -> stays an intrinsic.
        DecodedInsn d = decWord(be, 0x4E0960A3);
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 0x4003);
        CHECK(l.stmts[0].value &&
              l.stmts[0].value->kind == dc::Expr::Kind::Intrinsic);
    }
    {
        // ext v0.16b, v1.16b, v3.16b, #5 -> Concat+Extract.
        DecodedInsn d = decWord(be, 0x6E032820);
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 0x4000);
        CHECK(l.stmts[0].value &&
              l.stmts[0].value->kind == dc::Expr::Kind::Extract);
    }
    {
        // dup v0.8b, v1.b[4] -> broadcast lane.
        DecodedInsn d = decWord(be, 0x0E090420);
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 0x4000);
    }
    {
        // dup v0.16b, w1 -> GPR broadcast.
        DecodedInsn d = decWord(be, 0x4E090C20);
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 0x4000);
    }
    {
        // dup v0.2d, x1 -> 64-bit GPR broadcast.
        DecodedInsn d = decWord(be, 0x4E180C20);
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 0x4000);
    }
    {
        // mov v0.b[4], w1 -> element insert preserving lanes.
        DecodedInsn d = decWord(be, 0x4E091C20);
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 0x4000);
    }
    {
        // mov v0.h[0], v1.h[1] -> vector element insert.
        DecodedInsn d = decWord(be, 0x6E021420);
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 0x4000);
    }
    {
        // smov w0, v1.b[4] -> sign-extended extract into GPR x0 (id 1).
        DecodedInsn d = decWord(be, 0x0E092C20);
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 1);
        CHECK(l.stmts[0].value &&
              l.stmts[0].value->kind == dc::Expr::Kind::ZeroExt);
    }
    {
        // smov x3, v5.b[4] -> sign-extended extract into GPR x3 (id 4).
        DecodedInsn d = decWord(be, 0x4E092CA3);
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 4);
    }
    {
        // umov w3, v5.b[4] -> zero-extended extract into GPR x3 (id 4).
        DecodedInsn d = decWord(be, 0x0E093CA3);
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 4);
    }
    {
        // mov w0, v1.s[0] (umov alias) -> GPR x0.
        DecodedInsn d = decWord(be, 0x0E043C20);
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 1);
    }
    {
        // fcvtl v0.2d, v1.2s -> FCvtDS per lane.
        DecodedInsn d = decWord(be, 0x0E617820);
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 0x4000);
        CHECK(l.stmts[0].value &&
              l.stmts[0].value->kind == dc::Expr::Kind::Concat);
    }
    {
        // fcvtl2 v0.2d, v1.4s -> upper-half source lanes.
        DecodedInsn d = decWord(be, 0x4E617820);
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 0x4000);
    }
    {
        // fcvtn v0.2s, v1.2d -> FCvtSD per lane.
        DecodedInsn d = decWord(be, 0x0E616820);
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 0x4000);
    }
    {
        // fcvtn2 v0.4s, v1.2d -> upper-half dst lanes, low half preserved.
        DecodedInsn d = decWord(be, 0x4E616820);
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 0x4000);
    }
    {
        // fcvtn v0.4h, v1.4s (fp32->fp16): FCvtHS per lane.
        DecodedInsn d = decWord(be, 0x0E216820);
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 0x4000);
        CHECK(l.stmts[0].value &&
              l.stmts[0].value->kind == dc::Expr::Kind::Concat);
        CHECK(exprHasUnOp(l.stmts[0].value, dc::UnOp::FCvtHS));
    }
    {
        // fcvtn2 v0.8h, v1.4s (fp32->fp16 upper dst half).
        DecodedInsn d = decWord(be, 0x4E216820);
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 0x4000);
        CHECK(exprHasUnOp(l.stmts[0].value, dc::UnOp::FCvtHS));
    }
    {
        // fcvtl v0.4s, v1.4h (fp16->fp32): FCvtSH per lane.
        DecodedInsn d = decWord(be, 0x0E217820);
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 0x4000);
        CHECK(exprHasUnOp(l.stmts[0].value, dc::UnOp::FCvtSH));
    }
    {
        // fcvtl2 v0.4s, v1.8h (fp16->fp32 upper src half).
        DecodedInsn d = decWord(be, 0x4E217820);
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 0x4000);
        CHECK(exprHasUnOp(l.stmts[0].value, dc::UnOp::FCvtSH));
    }
    {
        // bfcvtn v0.4h, v1.4s (fp32->bf16): FCvtBS per lane.
        DecodedInsn d = decWord(be, 0x0EA16820);
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 0x4000);
        CHECK(exprHasUnOp(l.stmts[0].value, dc::UnOp::FCvtBS));
    }
    {
        // bfcvtn2 v0.8h, v1.4s (fp32->bf16 upper dst half).
        DecodedInsn d = decWord(be, 0x4EA16820);
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 0x4000);
        CHECK(exprHasUnOp(l.stmts[0].value, dc::UnOp::FCvtBS));
    }
    {
        // fcvtxn v0.2s, v1.2d (fp64->fp32 round-to-odd): FCvtTO per lane.
        DecodedInsn d = decWord(be, 0x2E616820);
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 0x4000);
        CHECK(exprHasUnOp(l.stmts[0].value, dc::UnOp::FCvtTO));
    }
    {
        // fcvtxn2 v0.4s, v1.2d (round-to-odd upper dst half).
        DecodedInsn d = decWord(be, 0x6E616820);
        LiftedInsn l = be.liftDecoded(d);
        CHECK(l.stmts.size() == 1);
        CHECK(l.stmts[0].kind == StmtKind::Assign);
        CHECK(l.stmts[0].dst == 0x4000);
        CHECK(exprHasUnOp(l.stmts[0].value, dc::UnOp::FCvtTO));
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
    expectAsmWord(be, "ldp q0, q1, [x2, #16]", 0xAD408440u);
    expectAsmWord(be, "stp q31, q31, [x0]", 0xAD007C1Fu);
    expectAsmWord(be, "str b0, [x1]", 0x3D000020u);
    expectAsmWord(be, "str h0, [x1]", 0x7D000020u);
    expectAsmWord(be, "ldr h0, [x1]", 0x7D400020u);
    expectAsmWord(be, "str q0, [x1]", 0x3D800020u);
    expectAsmWord(be, "ldr q0, [x1]", 0x3DC00020u);
    expectAsmWord(be, "ldr q0, 0x1004", 0x9C000020u);
    expectAsmWord(be, "fmov s0, w1", 0x1E270020u);
    expectAsmWord(be, "fadd s0, s1, s2", 0x1E222820u);
    expectAsmWord(be, "fcmp s1, s2", 0x1E222020u);
    expectAsmWord(be, "smull x0, w0, w1", 0x9B217C00u);
    expectAsmWord(be, "smulh x0, x1, x2", 0x9B427C20u);
    expectAsmWord(be, "umulh x0, x1, x2", 0x9BC27C20u);
    expectAsmWord(be, "br xzr", 0xD61F03E0u);
    expectAsmWord(be, "blr xzr", 0xD63F03E0u);
    expectAsmWord(be, "ret xzr", 0xD65F03E0u);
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

    // ---- AdvSIMD structure load/store assembler (capstone-verified) ------
    // multiple structures, contiguous
    expectAsmWord(be, "st1 {v0.16b}, [x0]", 0x4C007000u);
    expectAsmWord(be, "st1 {v0.8b}, [x0]", 0x0C007000u);
    expectAsmWord(be, "ld1 {v0.16b}, [x0]", 0x4C407000u);
    expectAsmWord(be, "ld1 {v0.8b}, [x0]", 0x0C407000u);
    expectAsmWord(be, "ld1 {v0.16b}, [x0], #16", 0x4CDF7000u);
    expectAsmWord(be, "st1 {v0.16b}, [x0], #16", 0x4C9F7000u);
    expectAsmWord(be, "st1 {v0.16b}, [x0], x30", 0x4C9E7000u);
    expectAsmWord(be, "ld1 {v0.16b, v1.16b, v2.16b, v3.16b}, [x0], x0",
                  0x4CC02000u);
    expectAsmWord(be, "ld1 {v0.16b, v1.16b, v2.16b, v3.16b}, [x0], #64",
                  0x4CDF2000u);
    expectAsmWord(be, "ld1 {v0.16b, v1.16b, v2.16b}, [x0], #48",
                  0x4CDF6000u);
    expectAsmWord(be, "ld1 {v0.16b, v1.16b}, [x0], #32", 0x4CDFA000u);
    // multiple structures, interleaved
    expectAsmWord(be, "ld4 {v0.16b, v1.16b, v2.16b, v3.16b}, [x0], #64",
                  0x4CDF0000u);
    expectAsmWord(be, "st4 {v0.16b, v1.16b, v2.16b, v3.16b}, [x0], #64",
                  0x4C9F0000u);
    expectAsmWord(be, "ld3 {v0.16b, v1.16b, v2.16b}, [x0], #48",
                  0x4CDF4000u);
    expectAsmWord(be, "ld2 {v0.16b, v1.16b}, [x0], #32", 0x4CDF8000u);
    expectAsmWord(be, "ld4 {v0.8b, v1.8b, v2.8b, v3.8b}, [x0], #32",
                  0x0CDF0000u);
    // single structure, lane-indexed
    expectAsmWord(be, "st1 {v0.b}[8], [x0]", 0x4D000000u);
    expectAsmWord(be, "ld1 {v0.b}[8], [x0]", 0x4D400000u);
    expectAsmWord(be, "ld3 {v0.b, v1.b, v2.b}[8], [x0]", 0x4D402000u);
    expectAsmWord(be, "ld4 {v0.b, v1.b, v2.b, v3.b}[8], [x0]",
                  0x4D602000u);
    expectAsmWord(be, "st2 {v0.b, v1.b}[8], [x0]", 0x4D200000u);
    expectAsmWord(be, "ld1 {v0.h}[6], [x0]", 0x4D405000u);
    expectAsmWord(be, "st1 {v0.s}[3], [x0]", 0x4D009000u);
    expectAsmWord(be, "ld3 {v0.s, v1.s, v2.s}[2], [x0]", 0x4D40A000u);
    expectAsmWord(be, "st3 {v0.b, v1.b, v2.b}[12], [x0], #3", 0x4D9F3000u);
    expectAsmWord(be, "st3 {v0.h, v1.h, v2.h}[6], [x0], #6", 0x4D9F7000u);
    expectAsmWord(be, "ld4 {v0.h, v1.h, v2.h, v3.h}[6], [x0], #8",
                  0x4DFF7000u);
    expectAsmWord(be, "ld4 {v0.b, v1.b, v2.b, v3.b}[12], [x0], #4",
                  0x4DFF3000u);
    expectAsmWord(be, "ld1 {v0.b}[8], [x0], x0", 0x4DC00000u);
    expectAsmWord(be, "ld4 {v0.h, v1.h, v2.h, v3.h}[4], [x0], x0",
                  0x4DE06000u);
    expectAsmWord(be, "ld3 {v0.h, v1.h, v2.h}[2], [x0]", 0x0D407000u);
    // broadcast (replicate) loads
    expectAsmWord(be, "ld1r {v0.8b}, [x0]", 0x0D40C000u);
    expectAsmWord(be, "ld1r {v0.16b}, [x0]", 0x4D40C000u);
    expectAsmWord(be, "ld2r {v0.8b, v1.8b}, [x0]", 0x0D60C000u);
    expectAsmWord(be, "ld2r {v0.16b, v1.16b}, [x0]", 0x4D60C000u);
    expectAsmWord(be, "ld3r {v0.16b, v1.16b, v2.16b}, [x0]", 0x4D40E000u);
    expectAsmWord(be, "ld1r {v0.8b}, [x0], x0", 0x0DC0C000u);
    expectAsmWord(be, "ld1r {v0.4h}, [x0]", 0x0D40C400u);
    expectAsmWord(be, "ld1 {v0.b}[0], [x0], x28", 0x0DDC0000u);
    // saturating / pairwise / permute three-same + misc (capstone 5.0.7)
    expectAsmWord(be, "sqadd v0.16b, v1.16b, v2.16b", 0x4E220C20u);
    expectAsmWord(be, "sqadd v0.4s, v1.4s, v2.4s", 0x4EA20C20u);
    expectAsmWord(be, "uqadd v0.8h, v1.8h, v2.8h", 0x6E620C20u);
    expectAsmWord(be, "sqsub v0.16b, v1.16b, v2.16b", 0x4E222C20u);
    expectAsmWord(be, "uqsub v0.8h, v1.8h, v2.8h", 0x6E622C20u);
    expectAsmWord(be, "addp v0.16b, v1.16b, v2.16b", 0x4E22BC20u);
    expectAsmWord(be, "addp v0.4s, v1.4s, v2.4s", 0x4EA2BC20u);
    expectAsmWord(be, "saddlp v0.8h, v1.16b", 0x4E202820u);
    expectAsmWord(be, "uaddlp v0.4s, v1.8h", 0x6E602820u);
    expectAsmWord(be, "sadalp v0.8h, v1.16b", 0x4E206820u);
    expectAsmWord(be, "uadalp v0.4s, v1.8h", 0x6E606820u);
    expectAsmWord(be, "saddlp v0.4h, v1.8b", 0x0E202820u);
    expectAsmWord(be, "uzp2 v0.4s, v1.4s, v2.4s", 0x4E825820u);
    expectAsmWord(be, "trn2 v0.8h, v1.8h, v2.8h", 0x4E426820u);
    expectAsmWord(be, "zip2 v0.16b, v1.16b, v2.16b", 0x4E027820u);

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
        // AdvSIMD structure load/store round-trips (disasm text re-assembles).
        "st1 {v0.16b}, [x0]",
        "ld1 {v0.8b}, [x0]",
        "ld1 {v0.16b}, [x0], #16",
        "st1 {v0.16b}, [x0], x30",
        "ld1 {v0.16b, v1.16b, v2.16b, v3.16b}, [x0], x0",
        "ld1 {v0.16b, v1.16b, v2.16b, v3.16b}, [x0], #64",
        "ld4 {v0.16b, v1.16b, v2.16b, v3.16b}, [x0], #64",
        "st4 {v0.16b, v1.16b, v2.16b, v3.16b}, [x0], #64",
        "ld3 {v0.16b, v1.16b, v2.16b}, [x0], #48",
        "ld2 {v0.16b, v1.16b}, [x0], #32",
        "ld4 {v0.8b, v1.8b, v2.8b, v3.8b}, [x0], #32",
        "st1 {v0.b}[8], [x0]",
        "ld1 {v0.b}[8], [x0]",
        "ld3 {v0.b, v1.b, v2.b}[8], [x0]",
        "ld4 {v0.b, v1.b, v2.b, v3.b}[8], [x0]",
        "st2 {v0.b, v1.b}[8], [x0]",
        "ld1 {v0.h}[6], [x0]",
        "st1 {v0.s}[3], [x0]",
        "ld3 {v0.s, v1.s, v2.s}[2], [x0]",
        "st3 {v0.b, v1.b, v2.b}[12], [x0], #3",
        "st3 {v0.h, v1.h, v2.h}[6], [x0], #6",
        "ld4 {v0.h, v1.h, v2.h, v3.h}[6], [x0], #8",
        "ld4 {v0.b, v1.b, v2.b, v3.b}[12], [x0], #4",
        "ld1 {v0.b}[8], [x0], x0",
        "ld4 {v0.h, v1.h, v2.h, v3.h}[4], [x0], x0",
        "ld3 {v0.h, v1.h, v2.h}[2], [x0]",
        "ld1r {v0.8b}, [x0]",
        "ld1r {v0.16b}, [x0]",
        "ld2r {v0.8b, v1.8b}, [x0]",
        "ld2r {v0.16b, v1.16b}, [x0]",
        "ld3r {v0.16b, v1.16b, v2.16b}, [x0]",
        "ld1r {v0.8b}, [x0], x0",
        "ld1r {v0.4h}, [x0]",
        "ld1 {v0.b}[0], [x0], x28",
        "sqadd v0.16b, v1.16b, v2.16b",
        "uqadd v0.8h, v1.8h, v2.8h",
        "sqsub v0.16b, v1.16b, v2.16b",
        "uqsub v0.8h, v1.8h, v2.8h",
        "addp v0.16b, v1.16b, v2.16b",
        "addp v0.4s, v1.4s, v2.4s",
        "saddlp v0.8h, v1.16b",
        "uaddlp v0.4s, v1.8h",
        "sadalp v0.8h, v1.16b",
        "uadalp v0.4s, v1.8h",
        "saddlp v0.4h, v1.8b",
        "uzp2 v0.4s, v1.4s, v2.4s",
        "trn2 v0.8h, v1.8h, v2.8h",
        "zip2 v0.16b, v1.16b, v2.16b",
        // AdvSIMD permute/copy lane-wise forms (tbl/tbx/ext/dup/ins/mov/
        // smov/umov/fcvtl/fcvtn).
        "tbl v3.8b, {v5.16b}, v9.8b",
        "tbl v3.16b, {v5.16b}, v9.16b",
        "tbl v3.8b, {v5.16b, v6.16b}, v9.8b",
        "tbl v3.16b, {v5.16b, v6.16b, v7.16b}, v9.16b",
        "tbx v3.8b, {v5.16b}, v9.8b",
        "tbx v3.16b, {v5.16b, v6.16b, v7.16b, v8.16b}, v9.16b",
        "ext v0.8b, v1.8b, v3.8b, #5",
        "ext v0.16b, v1.16b, v3.16b, #5",
        "dup v0.8b, v1.b[4]",
        "dup v0.16b, v1.b[8]",
        "dup v0.8h, v1.h[2]",
        "dup v0.4s, v1.s[1]",
        "dup v0.2d, v1.d[1]",
        "dup v0.8b, w1",
        "dup v0.4h, w1",
        "dup v0.2s, w1",
        "dup v0.16b, w1",
        "dup v0.2d, x1",
        "mov v0.b[4], w1",
        "mov v0.h[0], w1",
        "mov v0.s[0], w1",
        "mov v0.d[0], x1",
        "mov v0.b[0], w1",
        "mov v0.h[0], v1.h[1]",
        "mov v0.h[0], v1.h[4]",
        "mov v0.s[2], v1.s[3]",
        "mov v0.d[1], v1.d[0]",
        "smov w0, v1.b[4]",
        "smov x0, v1.s[0]",
        "umov w0, v1.b[4]",
        "umov w0, v1.h[2]",
        "mov w0, v1.s[0]",
        "mov x0, v1.d[1]",
        "fcvtl v0.4s, v1.4h",
        "fcvtl2 v0.4s, v1.8h",
        "fcvtl v0.2d, v1.2s",
        "fcvtl2 v0.2d, v1.4s",
        "fcvtn v0.4h, v1.4s",
        "fcvtn2 v0.8h, v1.4s",
        "fcvtn v0.2s, v1.2d",
        "fcvtn2 v0.4s, v1.2d",
        "fcvtxn v0.2s, v1.2d",
        "bfcvtn v0.4h, v1.4s",
        "bfcvtn2 v0.8h, v1.4s",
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

    // ---- VecThreeSame compare-lane regression (fuzz-found crash) ----------
    // dc_fuzz --iterations 2304 --seed 1 (FUZZ_DECODE_ARCH=arm64) segfaulted
    // inside vecThreeSameLane's compare dispatch: the copU switch was lowered
    // by MSVC /O2 to an unchecked jump table whose index was loaded with a
    // QWORD read of a stack slot only ever written as a DWORD — the upper
    // dword picked up stale bytes from previous liftInsn frames and became
    // a wild table index. The lifter now selects the BinOp at classify time
    // (no switch). Sweep every (U,Q,sz,opc) three-same encoding through
    // decode+format+lift, then replay an interleaved logical/cmp sequence
    // so spill-slot reuse across calls is exercised like the fuzz stream.
    {
        unsigned lifted = 0;
        for (uint32_t U = 0; U < 2; ++U)
            for (uint32_t Q = 0; Q < 2; ++Q)
                for (uint32_t sz = 0; sz < 4; ++sz)
                    for (uint32_t opc = 0; opc < 32; ++opc) {
                        // 0 Q 001110 1 sz 2 Rm 1 opc 5 1 Rn Rd ; rm=2 rn=1 rd=0
                        const uint32_t w =
                            0x0E000000u | 0x00200000u | 0x400u |
                            (Q << 30) | (U << 29) | (sz << 22) |
                            (2u << 16) | (opc << 11) | (1u << 5);
                        auto d = be.decode(bytesOf(w), kPc);
                        if (!d.ok) continue;
                        (void)be.formatDecoded(*d);
                        LiftedInsn l = be.liftDecoded(*d);
                        CHECK(!l.stmts.empty());
                        ++lifted;
                    }
        CHECK(lifted > 0);
    }
    {
        // Interleaved replay: 'and' (logical three-same) spills a stack
        // pointer through the same frame slot the compare path uses;
        // alternating it with every cmp three-same form must stay safe.
        const uint32_t andW = 0x4E221C20u;   // and v0.16b, v1.16b, v2.16b
        const uint32_t cmpWs[] = {
            0x4E223420u,  // cmgt  v0.16b, v1.16b, v2.16b  (U0 sz0 opc6)
            0x4E623420u,  // cmgt  v0.8h,  v1.8h,  v2.8h   (U0 sz1 opc6)
            0x4EA23420u,  // cmgt  v0.4s,  v1.4s,  v2.4s   (U0 sz2 opc6)
            0x4EE28C20u,  // cmgt  v0.2d,  v1.2d,  v2.2d   (U0 sz3 opc17)
            0x6E623420u,  // cmhi  v0.8h,  v1.8h,  v2.8h   (U1 sz1 opc6)
            0x4E623C20u,  // cmge  v0.8h,  v1.8h,  v2.8h   (U0 sz1 opc7)
            0x6E623C20u,  // cmhs  v0.8h,  v1.8h,  v2.8h   (U1 sz1 opc7)
            0x4E628C20u,  // cmtst v0.8h,  v1.8h,  v2.8h   (U0 sz1 opc17)
            0x6E628C20u,  // cmeq  v0.8h,  v1.8h,  v2.8h   (U1 sz1 opc17)
            0x4EE29C20u,  // cmeq  v0.2d,  v1.2d,  v2.2d   (U0 sz3 opc19)
            0x6EE28C20u,  // cmge  v0.2d,  v1.2d,  v2.2d   (U1 sz3 opc17)
        };
        for (int rep = 0; rep < 128; ++rep) {
            for (uint32_t w : cmpWs) {
                auto d = be.decode(bytesOf(w), kPc);
                if (!d.ok) continue;
                (void)be.formatDecoded(*d);
                (void)be.liftDecoded(*d);
            }
            auto d = be.decode(bytesOf(andW), kPc);
            CHECK(d.ok);
            (void)be.liftDecoded(*d);
        }
    }

    // ---- lifter regression tests (verified against Unicorn) --------------
    // Each block pins one bug found by tests/arm64_exec_difftest.py.

    const auto liftAsm = [&](const char* text) -> LiftedInsn {
        const uint32_t w = asmWord(be, text);
        return be.liftDecoded(decWord(be, w));
    };
    const auto isFlagDst = [](uint32_t d) {
        return d >= 0x600 && d <= 0x603;   // kFlagN..kFlagV
    };

    {
        // ret xN (N != lr): an indirect branch carrying the real target,
        // not TermKind::Return (which always targets x30).
        LiftedInsn l = liftAsm("ret x8");
        CHECK(l.term.kind == TermKind::IndirectJump);
        CHECK(l.term.targetExpr &&
              l.term.targetExpr->kind == dc::Expr::Kind::Reg);
        CHECK(l.term.targetExpr->reg == 9);   // x8 -> id 9
    }
    {
        // ret / ret x30 still lift to Return.
        CHECK(liftAsm("ret").term.kind == TermKind::Return);
        CHECK(liftAsm("ret x30").term.kind == TermKind::Return);
    }
    {
        // ret/br/blr xzr: field 31 is the zero register (target 0),
        // NOT x30 — ARM pseudocode reads X[n] which is 0 for n==31.
        // Caught by arm64_exec_difftest case_00107 (unicorn faults at
        // pc=0; we used to return to x30). Raw words: field 31 << 5
        // encodes the zero register (the assembler also accepts xzr).
        const auto liftWord = [&](uint32_t w) -> LiftedInsn {
            return be.liftDecoded(decWord(be, w));
        };
        const uint32_t zr = 31u << 5;
        LiftedInsn l = liftWord(0xd65f0000u | zr);   // ret xzr
        CHECK(l.term.kind == TermKind::IndirectJump);
        CHECK(l.term.targetExpr &&
              l.term.targetExpr->kind == dc::Expr::Kind::Imm &&
              l.term.targetExpr->imm == 0);
        l = liftWord(0xd61f0000u | zr);              // br xzr
        CHECK(l.term.kind == TermKind::IndirectJump);
        CHECK(l.term.targetExpr &&
              l.term.targetExpr->kind == dc::Expr::Kind::Imm &&
              l.term.targetExpr->imm == 0);
        l = liftWord(0xd63f0000u | zr);              // blr xzr
        CHECK(l.term.kind == TermKind::IndirectJump);
        CHECK(l.term.targetExpr &&
              l.term.targetExpr->kind == dc::Expr::Kind::Imm &&
              l.term.targetExpr->imm == 0);
    }
    {
        // Post-index ldr accesses the OLD base: the load address is the
        // bare base register; imm feeds only the writeback.
        LiftedInsn l = liftAsm("ldr x0, [x1], #8");
        CHECK(l.stmts.size() == 2);
        if (l.stmts.size() == 2) {
            CHECK(l.stmts[0].kind == StmtKind::Assign);
            CHECK(l.stmts[0].dst == 1);   // x0
            CHECK(l.stmts[0].value &&
                  l.stmts[0].value->kind == dc::Expr::Kind::Load);
            if (l.stmts[0].value)
                CHECK(l.stmts[0].value->lhs &&
                      l.stmts[0].value->lhs->kind == dc::Expr::Kind::Reg &&
                      l.stmts[0].value->lhs->reg == 2);   // x1, no +8
            CHECK(l.stmts[1].kind == StmtKind::Assign);
            CHECK(l.stmts[1].dst == 2);   // writeback x1
        }
    }
    {
        // Pre-index ldr: access runs BEFORE the writeback assign so a
        // fault leaves the base unchanged (hw rollback).
        LiftedInsn l = liftAsm("ldr x0, [x1, #8]!");
        CHECK(l.stmts.size() == 2);
        if (l.stmts.size() == 2) {
            CHECK(l.stmts[0].kind == StmtKind::Assign && l.stmts[0].dst == 1);
            CHECK(l.stmts[0].value &&
                  l.stmts[0].value->kind == dc::Expr::Kind::Load);
            CHECK(l.stmts[1].kind == StmtKind::Assign && l.stmts[1].dst == 2);
        }
    }
    {
        // Post-index load with rt==rn: the base is snapshotted into a
        // scratch reg first; writeback = old_base + imm.
        LiftedInsn l = liftAsm("ldr x3, [x3], #8");
        CHECK(l.stmts.size() == 3);
        if (l.stmts.size() == 3) {
            CHECK(l.stmts[0].kind == StmtKind::Assign &&
                  l.stmts[0].dst == 0x1000);          // kArmTmp
            // The load still addresses the OLD base via Reg(4); the
            // snapshot only feeds the writeback (stmt[2]).
            CHECK(l.stmts[1].kind == StmtKind::Assign &&
                  l.stmts[1].dst == 4 &&              // x3
                  l.stmts[1].value &&
                  l.stmts[1].value->kind == dc::Expr::Kind::Load &&
                  l.stmts[1].value->lhs &&
                  l.stmts[1].value->lhs->kind == dc::Expr::Kind::Reg &&
                  l.stmts[1].value->lhs->reg == 4);
            CHECK(l.stmts[2].kind == StmtKind::Assign &&
                  l.stmts[2].dst == 4 &&
                  l.stmts[2].value &&
                  l.stmts[2].value->kind == dc::Expr::Kind::Bin &&
                  l.stmts[2].value->binOp == dc::BinOp::Add &&
                  l.stmts[2].value->lhs &&
                  l.stmts[2].value->lhs->kind == dc::Expr::Kind::Reg &&
                  l.stmts[2].value->lhs->reg == 0x1000);
        }
    }
    {
        // ldr xzr still executes the access: staged into kArmTmp2
        // (0x1001) instead of dropping the stmt.
        LiftedInsn l = liftAsm("ldr xzr, [x1]");
        CHECK(l.stmts.size() == 1);
        if (!l.stmts.empty())
            CHECK(l.stmts[0].kind == StmtKind::Assign &&
                  l.stmts[0].dst == 0x1001 &&
                  l.stmts[0].value &&
                  l.stmts[0].value->kind == dc::Expr::Kind::Load);
    }
    {
        // ldp rt==rt2: the rt2 (second/upper-address) half is emitted
        // FIRST so the register keeps the FIRST loaded value.
        LiftedInsn l = liftAsm("ldp x5, x5, [x6]");
        CHECK(l.stmts.size() == 2);
        if (l.stmts.size() == 2) {
            CHECK(l.stmts[0].kind == StmtKind::Assign &&
                  l.stmts[0].dst == 6);
            CHECK(l.stmts[1].kind == StmtKind::Assign &&
                  l.stmts[1].dst == 6);
            // stmts[0] loads from base+8 (the rt2 half).
            CHECK(l.stmts[0].value &&
                  l.stmts[0].value->kind == dc::Expr::Kind::Load &&
                  l.stmts[0].value->lhs &&
                  l.stmts[0].value->lhs->kind == dc::Expr::Kind::Bin);
        }
    }
    {
        // MTE allocation tags are hardening metadata. LDG/IRG preserve the
        // exact underlying address dataflow; tag-only effects are silent.
        const auto liftWord = [&](uint32_t w) -> LiftedInsn {
            return be.liftDecoded(decWord(be, w));
        };
        LiftedInsn l = liftWord(0xD9600000u);  // ldg x0, [x0]
        CHECK(l.stmts.size() == 1);
        if (l.stmts.size() == 1) {
            CHECK(l.stmts[0].kind == StmtKind::Assign &&
                  l.stmts[0].dst == 1 &&
                  l.stmts[0].value &&
                  l.stmts[0].value->kind == dc::Expr::Kind::Reg &&
                  l.stmts[0].value->reg == 1);
        }

        // STZG emits the exact two 64-bit zero stores for one granule.
        l = liftWord(0xD9600800u);  // stzg x0, [x0]
        CHECK(l.stmts.size() == 2);
        if (l.stmts.size() == 2) {
            CHECK(l.stmts[0].kind == StmtKind::Store &&
                  l.stmts[0].width == 8);
            CHECK(l.stmts[1].kind == StmtKind::Store &&
                  l.stmts[1].width == 8);
        }

        // STZ2G emits four exact zero stores for two granules.
        l = liftWord(0xD9E00800u);  // stz2g x0, [x0]
        CHECK(l.stmts.size() == 4);
        if (l.stmts.size() == 4) {
            for (size_t i = 0; i < 4; ++i)
                CHECK(l.stmts[i].kind == StmtKind::Store &&
                      l.stmts[i].width == 8);
        }

        // Post-index tag stores write back even when imm==0.
        l = liftWord(0xD9200400u);  // stg x0, [x0], #0
        CHECK(l.stmts.size() == 1);
        if (l.stmts.size() == 1)
            CHECK(l.stmts[0].kind == StmtKind::Assign &&
                  l.stmts[0].dst == 1);

        // IRG's random allocation tag is metadata; the address bits are the
        // input base exactly.
        l = liftWord(0x9AC11000u);  // irg x0, x0, x1
        CHECK(l.stmts.size() == 1);
        if (l.stmts.size() == 1)
            CHECK(l.stmts[0].kind == StmtKind::Assign &&
                  l.stmts[0].dst == 1 &&
                  l.stmts[0].value &&
                  l.stmts[0].value->kind == dc::Expr::Kind::Reg &&
                  l.stmts[0].value->reg == 1);

        // GMI is exact integer arithmetic and needs no unsupported marker.
        l = liftWord(0x9AC11401u);  // gmi x1, x0, x1
        CHECK(l.stmts.size() == 1);
        if (!l.stmts.empty())
            CHECK(l.stmts[0].kind == StmtKind::Assign &&
                  l.stmts[0].dst == 2 &&
                  l.stmts[0].value &&
                  l.stmts[0].value->kind == dc::Expr::Kind::Bin &&
                  l.stmts[0].value->binOp == dc::BinOp::Or);
    }
    {
        const auto liftWord = [&](uint32_t w) -> LiftedInsn {
            return be.liftDecoded(decWord(be, w));
        };

        // User-visible system registers share the volatile CSR state
        // channel: MRS reads the state lvalue, MSR writes it, and neither
        // degenerates to an opaque marker.
        LiftedInsn l = liftWord(0xD53BD040u);  // mrs x0, tpidr_el0
        CHECK(l.stmts.size() == 1);
        if (l.stmts.size() == 1) {
            CHECK(l.stmts[0].kind == StmtKind::Assign &&
                  l.stmts[0].dst == 1);
            CHECK(l.stmts[0].value &&
                  l.stmts[0].value->kind == dc::Expr::Kind::Un &&
                  l.stmts[0].value->unOp == dc::UnOp::CsrRead);
            CHECK(l.stmts[0].value && l.stmts[0].value->lhs &&
                  l.stmts[0].value->lhs->kind == dc::Expr::Kind::Imm &&
                  l.stmts[0].value->lhs->imm == dc::kCsrA64TpidrEl0);
        }
        l = liftWord(0xD51BD053u);  // msr tpidr_el0, x19
        CHECK(l.stmts.size() == 1);
        if (l.stmts.size() == 1) {
            CHECK(l.stmts[0].kind == StmtKind::Store &&
                  l.stmts[0].width == 8);
            CHECK(l.stmts[0].addr &&
                  l.stmts[0].addr->kind == dc::Expr::Kind::Un &&
                  l.stmts[0].addr->unOp == dc::UnOp::CsrAddr);
            CHECK(l.stmts[0].addr && l.stmts[0].addr->lhs &&
                  l.stmts[0].addr->lhs->kind == dc::Expr::Kind::Imm &&
                  l.stmts[0].addr->lhs->imm == dc::kCsrA64TpidrEl0);
            CHECK(l.stmts[0].value &&
                  l.stmts[0].value->kind == dc::Expr::Kind::Reg &&
                  l.stmts[0].value->reg == 20);  // x19 -> id 20
        }
    }
    {
        const auto liftWord = [&](uint32_t w) -> LiftedInsn {
            return be.liftDecoded(decWord(be, w));
        };

        // Linux svc #0 is a modeled syscall boundary: x8/x0..x5 are the
        // implicit inputs and x0 alone is the kernel-clobbered result.
        LiftedInsn l = liftWord(0xD4000001u);  // svc #0
        CHECK(l.stmts.size() == 2);
        if (l.stmts.size() == 2) {
            CHECK(l.stmts[0].kind == StmtKind::Syscall &&
                  l.stmts[0].syscallNum == dc::kScA64Syscall);
            CHECK(l.stmts[1].kind == StmtKind::Assign &&
                  l.stmts[1].dst == 1 &&
                  l.stmts[1].value &&
                  l.stmts[1].value->kind == dc::Expr::Kind::Opaque);
        }
        std::unordered_set<uint32_t> reads, defs;
        dc::collectStmtReadsAll(l.stmts[0], reads, dc::arm64Arch());
        dc::collectStmtDefs(l.stmts[0], defs, dc::arm64Arch());
        CHECK(reads.count(9) == 1);  // x8 syscall number
        for (uint32_t r = 1; r <= 6; ++r) CHECK(reads.count(r) == 1);
        CHECK(reads.count(7) == 0 && reads.count(8) == 0);
        CHECK(defs.size() == 1 && defs.count(1) == 1);
    }
    {
        const auto liftWord = [&](uint32_t w) -> LiftedInsn {
            return be.liftDecoded(decWord(be, w));
        };

        // MOPS copy stages are explicit opaque memory side effects and
        // conservatively write back dst/source/count plus PSTATE.C.
        LiftedInsn l = liftWord(0x19010443u);  // cpyfp [x3]!, [x1]!, x2!
        CHECK(l.stmts.size() == 5);
        if (l.stmts.size() == 5) {
            CHECK(l.stmts[0].kind == StmtKind::Syscall &&
                  l.stmts[0].syscallNum == dc::kScUnsupported);
            for (size_t i = 1; i < 5; ++i)
                CHECK(l.stmts[i].kind == StmtKind::Assign);
        }

        // SETP does not write back its value register: only dst/count/C.
        l = liftWord(0x19C10443u);  // setp [x3]!, x2!, x1
        CHECK(l.stmts.size() == 4);
        if (l.stmts.size() == 4)
            CHECK(l.stmts[0].kind == StmtKind::Syscall);

        // Scalar ADDP is exact: no opaque marker, and the destination V
        // register receives a two-lane concat whose low lane is a 64-bit add.
        l = liftWord(0x5EF1BBDFu);  // addp d31, v30.2d
        CHECK(l.stmts.size() == 1);
        if (!l.stmts.empty()) {
            CHECK(l.stmts[0].kind == StmtKind::Assign &&
                  l.stmts[0].dst == 0x4000u + 31 &&
                  l.stmts[0].value &&
                  l.stmts[0].value->kind == dc::Expr::Kind::Concat);
            if (l.stmts[0].value &&
                l.stmts[0].value->kind == dc::Expr::Kind::Concat) {
                CHECK(l.stmts[0].value->concatHiBits == 64);
                CHECK(l.stmts[0].value->concatLoBits == 64);
            }
        }

        // Scalar CMGE is exact integer comparison/mask generation.
        l = liftWord(0x7EE08BFFu);  // cmge d31, d31, #0
        CHECK(l.stmts.size() == 1);
        if (!l.stmts.empty()) {
            CHECK(l.stmts[0].kind == StmtKind::Assign &&
                  l.stmts[0].dst == 0x4000u + 31 &&
                  l.stmts[0].value &&
                  l.stmts[0].value->kind == dc::Expr::Kind::Concat);
            if (l.stmts[0].value &&
                l.stmts[0].value->kind == dc::Expr::Kind::Concat) {
                CHECK(l.stmts[0].value->concatHiBits == 64);
                CHECK(l.stmts[0].value->concatLoBits == 64);
            }
        }
    }
    {
        // SVE scalar broadcasts are exact in the modeled low 128 bits.
        const auto liftWord = [&](uint32_t w) -> LiftedInsn {
            return be.liftDecoded(decWord(be, w));
        };
        LiftedInsn l = liftWord(0x05203820u);  // mov z0.b, w1
        CHECK(l.stmts.size() == 1);
        if (!l.stmts.empty())
            CHECK(l.stmts[0].kind == StmtKind::Assign &&
                  l.stmts[0].dst == 0x4000 &&
                  l.stmts[0].value &&
                  l.stmts[0].value->kind == dc::Expr::Kind::Concat);

        // VL-dependent scalar results are explicit opaque values plus the
        // unsupported-vector side-effect marker.
        l = liftWord(0x0420E3E6u);  // cntb x6
        CHECK(l.stmts.size() == 2);
        if (l.stmts.size() == 2) {
            CHECK(l.stmts[0].kind == StmtKind::Syscall &&
                  l.stmts[0].syscallNum == dc::kScVector);
            CHECK(l.stmts[1].kind == StmtKind::Assign &&
                  l.stmts[1].dst == 7 &&
                  l.stmts[1].value &&
                  l.stmts[1].value->kind == dc::Expr::Kind::Opaque);
        }

        // ptrue writes unmodeled predicate state: preserve only the marker.
        l = liftWord(0x2518E3E0u);
        CHECK(l.stmts.size() == 1);
        if (!l.stmts.empty())
            CHECK(l.stmts[0].kind == StmtKind::Syscall &&
                  l.stmts[0].syscallNum == dc::kScVector);
    }
    {
        // Scalar SIMD B/H memory forms are raw bit-container accesses:
        // exact byte widths, but no float/double fpSize metadata.
        LiftedInsn l = liftAsm("ldr h0, [x1]");
        CHECK(l.stmts.size() == 1);
        if (!l.stmts.empty()) {
            CHECK(l.stmts[0].kind == StmtKind::Assign &&
                  l.stmts[0].dst == 0x4000 &&
                  l.stmts[0].value &&
                  l.stmts[0].value->kind == dc::Expr::Kind::Load &&
                  l.stmts[0].value->width == 2 &&
                  l.stmts[0].value->fpSize == 0);
        }
        l = liftAsm("str b0, [x1]");
        CHECK(l.stmts.size() == 1);
        if (!l.stmts.empty()) {
            CHECK(l.stmts[0].kind == StmtKind::Store &&
                  l.stmts[0].width == 1 && l.stmts[0].fpSize == 0);
        }
    }
    {
        // ldp q: each destination is a 128-bit little-endian Concat(high,
        // low) container; the upper-address register half is still emitted
        // first so rt==rt2 keeps the lower-address value.
        LiftedInsn l = liftAsm("ldp q0, q1, [x2]");
        CHECK(l.stmts.size() == 2);
        if (l.stmts.size() == 2) {
            CHECK(l.stmts[0].kind == StmtKind::Assign &&
                  l.stmts[0].dst == 0x4001 &&
                  l.stmts[0].value &&
                  l.stmts[0].value->kind == dc::Expr::Kind::Concat);
            CHECK(l.stmts[1].kind == StmtKind::Assign &&
                  l.stmts[1].dst == 0x4000 &&
                  l.stmts[1].value &&
                  l.stmts[1].value->kind == dc::Expr::Kind::Concat);
        }
    }
    {
        // stp q lowers to low/high 64-bit stores for each vector register.
        LiftedInsn l = liftAsm("stp q2, q3, [x4]");
        CHECK(l.stmts.size() == 4);
        if (l.stmts.size() == 4) {
            for (const auto& st : l.stmts) {
                CHECK(st.kind == StmtKind::Store && st.width == 8);
                CHECK(st.value && st.value->kind == dc::Expr::Kind::Extract);
            }
        }
    }
    {
        // ldp with rt==rn: base snapshotted; both loads use the snapshot.
        LiftedInsn l = liftAsm("ldp x3, x4, [x3], #16");
        bool sawSnap = false, sawOldBaseLoad = false;
        for (const auto& s : l.stmts) {
            if (s.kind == StmtKind::Assign && s.dst == 0x1000) sawSnap = true;
            if (s.value && s.value->kind == dc::Expr::Kind::Load &&
                dc::exprReadsReg(s.value->lhs, 0x1000))
                sawOldBaseLoad = true;
        }
        CHECK(sawSnap && sawOldBaseLoad);
    }
    {
        // bfm is a dst-preserving rotate-insert: the result expr reads
        // BOTH the destination (old value) and the source register.
        LiftedInsn l = liftAsm("bfm w0, w1, #4, #5");
        CHECK(l.stmts.size() == 1);
        if (!l.stmts.empty()) {
            CHECK(l.stmts[0].dst == 1);
            // W-form result is wrapped: ZeroExt(Extract(or,0,32)).
            const dc::ExprPtr& v = l.stmts[0].value;
            const dc::ExprPtr orE =
                (v && v->kind == dc::Expr::Kind::ZeroExt && v->lhs &&
                 v->lhs->kind == dc::Expr::Kind::Extract)
                    ? v->lhs->lhs : v;
            CHECK(orE && orE->kind == dc::Expr::Kind::Bin &&
                  orE->binOp == dc::BinOp::Or);
            CHECK(dc::exprReadsReg(orE, 1));  // x0 (dst, preserved bits)
            CHECK(dc::exprReadsReg(orE, 2));  // w1 (src)
        }
    }
    {
        // extr w0, w1, w2, #3: concat is {Rn:Rm} with Rn the HIGH half —
        // result = rm>>3 | rn<<(32-3), zero-extended for the W form.
        LiftedInsn l = liftAsm("extr w0, w1, w2, #3");
        CHECK(l.stmts.size() == 1);
        if (!l.stmts.empty() && l.stmts[0].value) {
            const dc::ExprPtr& v = l.stmts[0].value;
            CHECK(v->kind == dc::Expr::Kind::ZeroExt);
            // zext32 wraps the Or in an Extract: ZeroExt(Extract(or,0,32)).
            const dc::ExprPtr orE =
                (v->lhs && v->lhs->kind == dc::Expr::Kind::Extract)
                    ? v->lhs->lhs : dc::ExprPtr{};
            CHECK(orE && orE->kind == dc::Expr::Kind::Bin &&
                  orE->binOp == dc::BinOp::Or);
            if (orE && orE->kind == dc::Expr::Kind::Bin) {
                const dc::ExprPtr& lo = orE->lhs;   // rm >> lsb
                const dc::ExprPtr& hi = orE->rhs;   // rn << (w-lsb)
                CHECK(lo && lo->kind == dc::Expr::Kind::Bin &&
                      lo->binOp == dc::BinOp::Shr);
                CHECK(hi && hi->kind == dc::Expr::Kind::Bin &&
                      hi->binOp == dc::BinOp::Shl);
                if (lo && lo->rhs)
                    CHECK(lo->rhs->kind == dc::Expr::Kind::Imm &&
                          lo->rhs->imm == 3);
                if (hi && hi->rhs)
                    CHECK(hi->rhs->kind == dc::Expr::Kind::Imm &&
                          hi->rhs->imm == 29);
                // rm=w2 (id 3) feeds the shift-right; rn=w1 (id 2) the
                // shift-left — the operand order the old lifter swapped.
                CHECK(dc::exprReadsReg(lo, 3));
                CHECK(!dc::exprReadsReg(lo, 2));
                CHECK(dc::exprReadsReg(hi, 2));
                CHECK(!dc::exprReadsReg(hi, 3));
            } else {
                CHECK(false);
            }
        }
    }
    {
        // Flag stmts precede the result assign so flag exprs see the
        // PRE-instruction operand values even when rd aliases rn/rm.
        LiftedInsn l = liftAsm("subs w3, w1, w2, lsl #24");
        int lastFlag = -1, firstDst = -1;
        for (size_t i = 0; i < l.stmts.size(); ++i) {
            if (isFlagDst(l.stmts[i].dst)) lastFlag = static_cast<int>(i);
            if (l.stmts[i].dst == 4 && firstDst < 0)   // w3 -> id 4
                firstDst = static_cast<int>(i);
        }
        CHECK(lastFlag >= 0 && firstDst > lastFlag);
    }
    {
        // adcs with S=1: the carry-in is snapshotted into kArmTmp before
        // the flag assigns overwrite kFlagC.
        LiftedInsn l = liftAsm("adcs x0, x1, x2");
        bool sawCin = false;
        for (const auto& s : l.stmts) {
            if (s.kind == StmtKind::Assign && s.dst == 0x1000 &&
                s.value && s.value->kind == dc::Expr::Kind::Reg &&
                s.value->reg == 0x602)   // kFlagC
                sawCin = true;
        }
        CHECK(sawCin);
    }
    {
        // ccmp: the condition is evaluated into kArmTmp BEFORE the flag
        // assigns so it sees the OLD flags.
        LiftedInsn l = liftAsm("ccmp x0, x1, #4, eq");
        bool sawCondSnap = false;
        for (const auto& s : l.stmts) {
            if (s.kind == StmtKind::Assign && s.dst == 0x1000 &&
                s.value && s.value->kind == dc::Expr::Kind::Reg)
                sawCondSnap = true;
        }
        CHECK(sawCondSnap);
    }

    // ---- backendFor() self-registration --------------------------------------
    CHECK(dc::backendFor(dc::ArchId::AARCH64) == &be);

    // ---- ARM32 (A32) & Thumb-16/Thumb-2 vertical slice -----------------------
    {
        // A32 nop (0xe320f000)
        auto nop = dc::arm32::decodeArm32(0xe320f000u, 0x1000);
        CHECK(nop && nop->op == dc::arm32::Op::Nop);
        CHECK(dc::arm32::formatInsn(*nop) == "nop");
        CHECK(dc::arm32::liftArm32(*nop).stmts.empty());

        // A32 mov r0, #42 (0xe3a0002a)
        auto mov = dc::arm32::decodeArm32(0xe3a0002au, 0x1004);
        CHECK(mov && mov->op == dc::arm32::Op::Mov && mov->hasImm && mov->imm == 42);
        CHECK(dc::arm32::formatInsn(*mov) == "mov r0, #42");
        auto movL = dc::arm32::liftArm32(*mov);
        CHECK(movL.stmts.size() == 1 &&
              movL.stmts[0].dst == dc::arm32::gprId(0));

        // A32 add r2, r0, r1 (0xe0802001)
        auto add = dc::arm32::decodeArm32(0xe0802001u, 0x1008);
        CHECK(add && add->op == dc::arm32::Op::Add && !add->hasImm &&
              add->rd == 2 && add->rn == 0 && add->rm == 1);
        CHECK(dc::arm32::formatInsn(*add) == "add r2, r0, r1");
        auto addL = dc::arm32::liftArm32(*add);
        CHECK(addL.stmts.size() == 1 &&
              addL.stmts[0].dst == dc::arm32::gprId(2));

        // A32 ldr r3, [sp, #4] (0xe59d3004) / str r3, [sp, #4] (0xe58d3004)
        auto ldr = dc::arm32::decodeArm32(0xe59d3004u, 0x100c);
        CHECK(ldr && ldr->op == dc::arm32::Op::Ldr && ldr->rd == 3 &&
              ldr->rn == 13 && ldr->imm == 4);
        CHECK(dc::arm32::formatInsn(*ldr) == "ldr r3, [sp, #4]");
        auto str = dc::arm32::decodeArm32(0xe58d3004u, 0x1010);
        CHECK(str && str->op == dc::arm32::Op::Str && str->rd == 3 &&
              str->rn == 13 && str->imm == 4);
        auto strL = dc::arm32::liftArm32(*str);
        CHECK(strL.stmts.size() == 1 &&
              strL.stmts[0].kind == dc::StmtKind::Store);

        // A32 push {r4, lr} (0xe92d4010) / pop {r4, pc} (0xe8bd8010)
        auto push = dc::arm32::decodeArm32(0xe92d4010u, 0x1014);
        CHECK(push && push->op == dc::arm32::Op::Push &&
              push->regMask == 0x4010u);
        auto pushL = dc::arm32::liftArm32(*push);
        CHECK(pushL.stmts.size() == 3);  // sp adjust + 2 stores
        auto pop = dc::arm32::decodeArm32(0xe8bd8010u, 0x1018);
        CHECK(pop && pop->op == dc::arm32::Op::Pop && pop->regMask == 0x8010u);
        auto popL = dc::arm32::liftArm32(*pop);
        CHECK(popL.term.kind == dc::TermKind::Return);

        // A32 b +0x10 (0xea000004 -> target = pc + 8 + 16 = 0x1034)
        auto br = dc::arm32::decodeArm32(0xea000004u, 0x101c);
        CHECK(br && br->op == dc::arm32::Op::B && br->target == 0x1034);
        CHECK(dc::arm32::liftArm32(*br).term.kind == dc::TermKind::Jump);

        // A32 bx lr (0xe12fff1e) -> Return
        auto bxlr = dc::arm32::decodeArm32(0xe12fff1eu, 0x1020);
        CHECK(bxlr && bxlr->op == dc::arm32::Op::Bx && bxlr->rn == 14);
        CHECK(dc::arm32::liftArm32(*bxlr).term.kind == dc::TermKind::Return);

        // A32 beq target (0x0a000002 -> CondJump)
        auto beq = dc::arm32::decodeArm32(0x0a000002u, 0x1024);
        CHECK(beq && beq->op == dc::arm32::Op::B &&
              beq->cond == dc::arm32::Cond::EQ);
        CHECK(dc::arm32::liftArm32(*beq).term.kind == dc::TermKind::CondJump);

        // Thumb-16 movs r0, #7 (0x2007)
        auto tmov = dc::arm32::decodeThumb16(0x2007u, 0x2000);
        CHECK(tmov && tmov->op == dc::arm32::Op::Mov && tmov->isThumb &&
              tmov->setFlags && tmov->rd == 0 && tmov->imm == 7);
        CHECK(dc::arm32::formatInsn(*tmov) == "movs r0, #7");
        CHECK(dc::arm32::liftArm32(*tmov).stmts.size() == 3);  // assign + N + Z

        // Thumb-16 push {r4, lr} (0xb510) / pop {r4, pc} (0xbd10)
        auto tpush = dc::arm32::decodeThumb16(0xb510u, 0x2002);
        CHECK(tpush && tpush->op == dc::arm32::Op::Push &&
              tpush->regMask == 0x4010u);
        auto tpop = dc::arm32::decodeThumb16(0xbd10u, 0x2004);
        CHECK(tpop && tpop->op == dc::arm32::Op::Pop &&
              tpop->regMask == 0x8010u);
        CHECK(dc::arm32::liftArm32(*tpop).term.kind == dc::TermKind::Return);

        // Thumb-16 bne +4 (0xd102 -> target = 0x2006 + 4 + 4 = 0x200e)
        auto tbne = dc::arm32::decodeThumb16(0xd102u, 0x2006);
        CHECK(tbne && tbne->op == dc::arm32::Op::B &&
              tbne->cond == dc::arm32::Cond::NE && tbne->target == 0x200e);
        CHECK(dc::arm32::liftArm32(*tbne).term.kind == dc::TermKind::CondJump);

        // Thumb-16 bx lr (0x4770) -> Return
        auto tbxlr = dc::arm32::decodeThumb16(0x4770u, 0x2008);
        CHECK(tbxlr && tbxlr->op == dc::arm32::Op::Bx && tbxlr->rn == 14);
        CHECK(dc::arm32::liftArm32(*tbxlr).term.kind == dc::TermKind::Return);

        // Thumb-2 32-bit BL +0x10 (hw1=0xf000, hw2=0xf808 -> target=0x200c+4+16=0x2020)
        const uint8_t tblBytes[4] = {0x00, 0xf0, 0x08, 0xf8};
        auto tbl = dc::arm32::decodeThumb(tblBytes, 0x200c);
        CHECK(tbl && tbl->op == dc::arm32::Op::Bl && tbl->length == 4 &&
              tbl->target == 0x2020);
        auto tblL = dc::arm32::liftArm32(*tbl);
        CHECK(tblL.stmts.size() == 1 &&
              tblL.stmts[0].kind == dc::StmtKind::Call);
    }

    // ---- Bounded native ARM32 (A32) emulator slice ---------------------------
    {
        auto emitW = [](std::vector<uint8_t>& buf, uint32_t w) {
            buf.push_back(static_cast<uint8_t>(w & 0xffu));
            buf.push_back(static_cast<uint8_t>((w >> 8u) & 0xffu));
            buf.push_back(static_cast<uint8_t>((w >> 16u) & 0xffu));
            buf.push_back(static_cast<uint8_t>((w >> 24u) & 0xffu));
        };

        // Test 1: mov r0, #10; add r0, r0, #32; bx lr -> r0 == 42
        std::vector<uint8_t> prog1;
        emitW(prog1, 0xe3a0000au);  // mov r0, #10
        emitW(prog1, 0xe2800020u);  // add r0, r0, #32
        emitW(prog1, 0xe12fff1eu);  // bx lr
        dc::arm32::EmuState st1;
        std::vector<uint8_t> mem1(256, 0);
        CHECK(dc::arm32::emulateArm32(prog1.data(), prog1.size(), 0x1000, st1, mem1));
        CHECK(st1.halted && st1.steps == 3 && st1.regs[0] == 42);

        // Test 2: cmp + beq skip, str/ldr and push/pop round-trip
        std::vector<uint8_t> prog2;
        emitW(prog2, 0xe3a00005u);  // 0x1000: mov r0, #5
        emitW(prog2, 0xe3500005u);  // 0x1004: cmp r0, #5
        emitW(prog2, 0x0a000000u);  // 0x1008: beq +0 -> 0x1008+8+0 = 0x1010
        emitW(prog2, 0xe3a00063u);  // 0x100c: mov r0, #99 (skipped)
        emitW(prog2, 0xe58d0000u);  // 0x1010: str r0, [sp]
        emitW(prog2, 0xe59d1000u);  // 0x1014: ldr r1, [sp]
        emitW(prog2, 0xe92d0003u);  // 0x1018: push {r0, r1}
        emitW(prog2, 0xe8bd000cu);  // 0x101c: pop {r2, r3}
        emitW(prog2, 0xe12fff1eu);  // 0x1020: bx lr
        dc::arm32::EmuState st2;
        st2.regs[13] = 0x10c0;  // sp inside mem2 ([0x1000, 0x1100))
        std::vector<uint8_t> mem2(256, 0);
        CHECK(dc::arm32::emulateArm32(prog2.data(), prog2.size(), 0x1000, st2, mem2));
        CHECK(st2.halted && st2.regs[0] == 5 && st2.regs[1] == 5 &&
              st2.regs[2] == 5 && st2.regs[3] == 5 && st2.regs[13] == 0x10c0);
    }

    // ---- Thumb-2 movw/movt, Thumb-16 cbz/cbnz, and emulateThumb -------------
    {
        auto emitH = [](std::vector<uint8_t>& buf, uint16_t h) {
            buf.push_back(static_cast<uint8_t>(h & 0xffu));
            buf.push_back(static_cast<uint8_t>((h >> 8u) & 0xffu));
        };

        // movw r0, #0x5678: imm4=5, i=0, imm3=6, Rd=0, imm8=0x78
        //   hw1 = 0xf245, hw2 = 0x6078
        // movt r0, #0x1234: imm4=1, i=0, imm3=2, Rd=0, imm8=0x34
        //   hw1 = 0xf2c1, hw2 = 0x2034
        std::vector<uint8_t> mwmt;
        emitH(mwmt, 0xf245u); emitH(mwmt, 0x6078u);
        emitH(mwmt, 0xf2c1u); emitH(mwmt, 0x2034u);
        auto dMw = dc::arm32::decodeThumb(mwmt, 0x2000);
        CHECK(dMw && dMw->op == dc::arm32::Op::Movw && dMw->rd == 0 &&
              static_cast<uint32_t>(dMw->imm) == 0x5678u);
        CHECK(dc::arm32::formatInsn(*dMw) == "movw r0, #22136");
        auto dMt = dc::arm32::decodeThumb(
            std::span<const uint8_t>(mwmt.data() + 4, 4), 0x2004);
        CHECK(dMt && dMt->op == dc::arm32::Op::Movt && dMt->rd == 0 &&
              static_cast<uint32_t>(dMt->imm) == 0x1234u);

        // cbz r1, +4 (0xb111 -> target = pc+4+4) and cbnz r2, +4 (0xb912)
        auto dCbz = dc::arm32::decodeThumb16(0xb111u, 0x2008);
        CHECK(dCbz && dCbz->op == dc::arm32::Op::Cbz && dCbz->rn == 1 &&
              dCbz->target == 0x2010);
        auto dCbnz = dc::arm32::decodeThumb16(0xb912u, 0x200a);
        CHECK(dCbnz && dCbnz->op == dc::arm32::Op::Cbnz && dCbnz->rn == 2 &&
              dCbnz->target == 0x2012);

        // Execute: movw r0,#0x5678; movt r0,#0x1234; movs r1,#0;
        //          cbz r1, skip (to bx lr); movs r0,#0; bx lr
        std::vector<uint8_t> tprog;
        emitH(tprog, 0xf245u); emitH(tprog, 0x6078u);  // 0x2000: movw r0, #0x5678
        emitH(tprog, 0xf2c1u); emitH(tprog, 0x2034u);  // 0x2004: movt r0, #0x1234
        emitH(tprog, 0x2100u);                         // 0x2008: movs r1, #0
        emitH(tprog, 0xb109u);                         // 0x200a: cbz r1, 0x2010 (skip movs+nop)
        emitH(tprog, 0x2000u);                         // 0x200c: movs r0, #0 (skipped)
        emitH(tprog, 0xbf00u);                         // 0x200e: nop
        emitH(tprog, 0x4770u);                         // 0x2010: bx lr
        dc::arm32::EmuState tst;
        std::vector<uint8_t> tmem(256, 0);
        CHECK(dc::arm32::emulateThumb(tprog.data(), tprog.size(), 0x2000, tst, tmem));
        CHECK(tst.halted && tst.regs[0] == 0x12345678u && tst.regs[1] == 0);

        // Thumb-2 32-bit str.w / ldr.w unsigned-immediate round-trip:
        // str.w r0, [sp, #0x10] (f8cd 0010); movs r0, #0 (2000);
        // ldr.w r0, [sp, #0x10] (f8dd 0010); bx lr (4770)
        std::vector<uint8_t> lsprog;
        emitH(lsprog, 0xf8cdu); emitH(lsprog, 0x0010u);
        emitH(lsprog, 0x2000u);
        emitH(lsprog, 0xf8ddu); emitH(lsprog, 0x0010u);
        emitH(lsprog, 0x4770u);

        auto dStrW = dc::arm32::decodeThumb(lsprog, 0x3000);
        CHECK(dStrW && dStrW->op == dc::arm32::Op::Str && dStrW->length == 4 &&
              dStrW->rn == 13 && dStrW->rd == 0 && dStrW->imm == 0x10);
        CHECK(dc::arm32::formatInsn(*dStrW) == "str r0, [sp, #16]");

        auto dLdrW = dc::arm32::decodeThumb(
            std::span<const uint8_t>(lsprog.data() + 6, 4), 0x3006);
        CHECK(dLdrW && dLdrW->op == dc::arm32::Op::Ldr && dLdrW->length == 4 &&
              dLdrW->rn == 13 && dLdrW->rd == 0 && dLdrW->imm == 0x10);
        CHECK(dc::arm32::formatInsn(*dLdrW) == "ldr r0, [sp, #16]");

        dc::arm32::EmuState lsst;
        lsst.regs[0] = 0xdeadbeefu;
        lsst.regs[13] = 0x30c0u;
        std::vector<uint8_t> lsmem(256, 0);
        CHECK(dc::arm32::emulateThumb(lsprog.data(), lsprog.size(), 0x3000, lsst, lsmem));
        CHECK(lsst.halted && lsst.regs[0] == 0xdeadbeefu && lsst.steps == 4);
    }

    if (failures == 0) {
        std::printf("dc_arm_tests: all checks passed\n");
        return 0;
    }
    std::printf("dc_arm_tests: %d check(s) failed\n", failures);
    return 1;
}
