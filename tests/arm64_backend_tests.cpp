// AArch64 IArchBackend tests (dc_arm): decode/format round-trips on
// hand-encoded A64 words (encodings cross-checked against capstone 5.0.9),
// lift smoke over the supported subset, unsupported-encoding rejection
// (FP/SIMD, unallocated), and the backendFor() self-registration.
// Built as its own executable (dc_arm_tests) like dc_x86_tests.

#include "dc/arch_backend.hpp"
#include "dc/arm64.hpp"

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

    // ---- unsupported / unallocated ------------------------------------------
    expectDecodeFail(be, 0x1E602800);   // fadd d0, d0, d0 (FP/SIMD)
    expectDecodeFail(be, 0x00000000);   // udf/unallocated space
    expectDecodeFail(be, 0xFFFFFFFF);   // all-ones: unallocated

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

    // ---- backendFor() self-registration --------------------------------------
    CHECK(dc::backendFor(dc::ArchId::AARCH64) == &be);

    if (failures == 0) {
        std::printf("dc_arm_tests: all checks passed\n");
        return 0;
    }
    std::printf("dc_arm_tests: %d check(s) failed\n", failures);
    return 1;
}
