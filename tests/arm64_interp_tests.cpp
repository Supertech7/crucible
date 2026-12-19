// AArch64 execution-engine tests (Arm64Emu, lifted-IR interpreter).
// Programs are assembled in-place with the dc_arm assembler
// (dc/arm64_asm.hpp) and executed against mapped code/data/stack
// regions. Self-contained CHECK harness like the other backend tests.

#include "dc/arm64_asm.hpp"
#include "dc/arm64_interp.hpp"

#include <cstdint>
#include <cstdio>
#include <string>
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
using dc::Arm64Emu;

constexpr Addr kCode = 0x10000;
constexpr Addr kData = 0x10800;
constexpr Addr kStack = 0x30000;
constexpr size_t kStackSize = 0x1000;

// Assembles `text` at `pc`; CHECKs success and returns the bytes.
std::vector<uint8_t> assembleOrDie(const char* text, Addr pc) {
    auto r = dc::arm64::assembleBlockArm64(text, pc);
    if (!r) {
        std::fprintf(stderr, "assemble failed: %s\n", r.error.c_str());
        ++failures;
        return {};
    }
    return r.value;
}

Arm64Emu makeMachine(const std::vector<uint8_t>& code, Addr codeAddr) {
    Arm64Emu emu;
    CHECK(emu.map(codeAddr, code.data(), code.size()));
    CHECK(emu.mapZero(kData, 0x100));
    CHECK(emu.mapStack(kStack, kStackSize));
    return emu;
}

// ---------------------------------------------------------------------------
// Test 1: integer ALU + flag-setting cmp + b.cond + adr + str/ldr + bl/ret
// call + ret-to-halt. Exercises the full step() path.
// ---------------------------------------------------------------------------
void testAluBranchCall() {
    // Layout (each insn 4 bytes; branch operands are #byte-offsets):
    //  0x10000 movz x0, #0x1234
    //  0x10004 movk x0, #0x5678, lsl #16     x0 = 0x56781234
    //  0x10008 add  x1, x0, #5              x1 = 0x56781239
    //  0x1000c sub  x2, x1, x0              x2 = 5
    //  0x10010 cmp  x2, #5                  Z=1
    //  0x10014 b.eq #8                       -> 0x1001c (skip next)
    //  0x10018 mov  x3, #9                   (skipped)
    //  0x1001c mov  x4, #0x55
    //  0x10020 adr  x5, 0x10800
    //  0x10024 str  x0, [x5]
    //  0x10028 ldr  x6, [x5]
    //  0x1002c str  w2, [x5, #8]
    //  0x10030 bl   #0x10                    -> 0x10040, x30 = 0x10034
    //  0x10034 add  x8, x0, #1               (x0 = callee result)
    //  0x10038 movz x30, #0x7fff, lsl #16    x30 = halt sentinel
    //  0x1003c ret                           -> halt
    //  0x10040 add  x0, x0, #7               callee
    //  0x10044 ret                           -> 0x10034
    const char* text =
        "movz x0, #0x1234;"
        "movk x0, #0x5678, lsl #16;"
        "add x1, x0, #5;"
        "sub x2, x1, x0;"
        "cmp x2, #5;"
        "b.eq #8;"
        "mov x3, #9;"
        "mov x4, #0x55;"
        "adr x5, 0x10800;"
        "str x0, [x5];"
        "ldr x6, [x5];"
        "str w2, [x5, #8];"
        "bl #0x10;"
        "add x8, x0, #1;"
        "movz x30, #0x7fff, lsl #16;"
        "ret;"
        "add x0, x0, #7;"
        "ret";
    const auto code = assembleOrDie(text, kCode);
    CHECK(!code.empty());
    if (code.empty()) return;

    Arm64Emu emu = makeMachine(code, kCode);
    const auto res = emu.run(kCode);
    CHECK(res.ok);
    CHECK(!res.faulted && !res.unsupported && !res.syscall);
    if (!res.ok) {
        std::fprintf(stderr, "run failed: pc=%llx steps=%llu err=%s\n",
                     (unsigned long long)res.pc,
                     (unsigned long long)res.steps,
                     emu.lastError().c_str());
        return;
    }
    // Executed insns: idx 0-5, 7-12 (skip idx6), 16,17, 13,14,15 = 17.
    CHECK(res.steps == 17);
    CHECK(emu.x(0) == 0x5678123bull);   // 0x56781234 + 7 (callee)
    CHECK(emu.x(1) == 0x56781239ull);
    CHECK(emu.x(2) == 5);
    CHECK(emu.x(3) == 0);               // skipped mov never ran
    CHECK(emu.x(4) == 0x55);
    CHECK(emu.x(5) == kData);
    CHECK(emu.x(6) == 0x56781234ull);   // ldr round-trip
    CHECK(emu.x(8) == 0x5678123cull);   // x0+1 after call
    CHECK(emu.flagZ() == 1);            // cmp x2,#5 -> equal
    CHECK(emu.flagN() == 0);
    // Data memory: [kData] = x0 pre-call value, [kData+8] = w2 = 5.
    uint64_t v = 0;
    CHECK(emu.read(kData, 8, v));
    CHECK(v == 0x56781234ull);
    CHECK(emu.read(kData + 8, 4, v));
    CHECK(v == 5);
}

// ---------------------------------------------------------------------------
// Test 2: cbz/cbnz + movn + stack sp-relative str/ldr + ret halt.
// ---------------------------------------------------------------------------
void testBranchesStack() {
    //  0x20000 movz x0, #0
    //  0x20004 cbnz x0, #8      x0==0 -> fall through to 0x20008
    //  0x20008 movz x1, #7
    //  0x2000c cbz  x0, #8      taken -> 0x20014
    //  0x20010 movz x2, #9      (skipped)
    //  0x20014 movn x3, #0       x3 = ~0
    //  0x20018 str  x3, [sp]
    //  0x2001c ldr  x4, [sp]
    //  0x20020 movz x30, #0x7fff, lsl #16
    //  0x20024 ret
    const char* text =
        "movz x0, #0;"
        "cbnz x0, #8;"
        "movz x1, #7;"
        "cbz x0, #8;"
        "movz x2, #9;"
        "movn x3, #0;"
        "str x3, [sp];"
        "ldr x4, [sp];"
        "movz x30, #0x7fff, lsl #16;"
        "ret";
    const auto code = assembleOrDie(text, 0x20000);
    CHECK(!code.empty());
    if (code.empty()) return;

    Arm64Emu emu = makeMachine(code, 0x20000);
    const auto res = emu.run(0x20000);
    CHECK(res.ok);
    if (!res.ok) {
        std::fprintf(stderr, "run2 failed: pc=%llx steps=%llu err=%s\n",
                     (unsigned long long)res.pc,
                     (unsigned long long)res.steps,
                     emu.lastError().c_str());
        return;
    }
    CHECK(res.steps == 9);   // 10 slots minus the skipped insn
    CHECK(emu.x(0) == 0);
    CHECK(emu.x(1) == 7);
    CHECK(emu.x(2) == 0);    // skipped
    CHECK(emu.x(3) == ~uint64_t{0});
    CHECK(emu.x(4) == ~uint64_t{0});
    // sp was primed to stackTop (base+size-16).
    CHECK(emu.sp() == kStack + kStackSize - 16);
}

// ---------------------------------------------------------------------------
// Test 3: args in x0..x7 + W-form zero-extension + sign-extended load.
// ---------------------------------------------------------------------------
void testArgsAndWForms() {
    //  0x21000 add  x9, x0, x1        ; args
    //  0x21004 add  w10, w9, #1       ; W result zero-extends
    //  0x21008 ldr  x11, [x5]? -- need a pointer; use adr
    // Simpler: compute, store via sp, ldrsw-style sign check via ldrsb.
    //  0x21000 add  x9, x0, x1
    //  0x21004 add  w10, w9, #1
    //  0x21008 str  w10, [sp]
    //  0x2100c ldrsb x11, [sp]        ; sign-extend low byte
    //  0x21010 movz x30, #0x7fff, lsl #16
    //  0x21014 ret
    const char* text =
        "add x9, x0, x1;"
        "add w10, w9, #1;"
        "str w10, [sp];"
        "ldrsb x11, [sp];"
        "movz x30, #0x7fff, lsl #16;"
        "ret";
    const auto code = assembleOrDie(text, 0x21000);
    CHECK(!code.empty());
    if (code.empty()) return;

    Arm64Emu emu = makeMachine(code, 0x21000);
    // args: x0 = 100, x1 = 200 -> x9 = 300, w10 = 301 (0x12d).
    // ldrsb of low byte 0x2d = 45 (positive).
    const auto res = emu.run(0x21000, {100, 200});
    CHECK(res.ok);
    if (!res.ok) {
        std::fprintf(stderr, "run3 failed: pc=%llx err=%s\n",
                     (unsigned long long)res.pc, emu.lastError().c_str());
        return;
    }
    CHECK(emu.x(9) == 300);
    CHECK(emu.x(10) == 301);
    CHECK(emu.x(11) == 45);
    CHECK(res.x0 == 100);   // x0 preserved (args aren't clobbered)
}

// ---------------------------------------------------------------------------
// Test 4: fault / syscall / unsupported paths.
// ---------------------------------------------------------------------------
void testStopConditions() {
    // svc -> -3 (syscall/exception), not a fault.
    {
        const auto code = assembleOrDie("svc #0", 0x22000);
        CHECK(!code.empty());
        Arm64Emu emu = makeMachine(code, 0x22000);
        const auto res = emu.run(0x22000);
        CHECK(res.syscall);
        CHECK(!res.ok && !res.faulted && !res.unsupported);
    }
    // Fetch from unmapped memory -> fault.
    {
        const auto code = assembleOrDie("nop", 0x22000);
        CHECK(!code.empty());
        Arm64Emu emu = makeMachine(code, 0x22000);
        emu.mapZero(0x23000, 0x100);
        const auto res = emu.run(0x24000);   // unmapped pc
        CHECK(res.faulted);
        CHECK(!res.ok);
    }
    // Unsupported IR (mrs -> opaque assign path hits syscall first ->
    // -3; an Opaque-free unsupported is a vector intrinsic — instead
    // verify an undecodable word faults at decode).
    {
        Arm64Emu emu;
        const uint32_t bad = 0xffffffffu;   // unallocated encoding
        CHECK(emu.map(0x25000, &bad, 4));
        const auto res = emu.run(0x25000);
        CHECK(res.faulted);
    }
}

// ---------------------------------------------------------------------------
// Test 5: AdvSIMD/NEON — 128-bit v-reg file, lane-wise IR (evalWide) and
// the evalVecInsn mnemonic-dispatch fallback.
// ---------------------------------------------------------------------------
void testNeon() {
    // ---- Run A: three-same logic, shifts, unary misc, narrow/widen,
    // saturating adds (regs v0..v25). ----
    const char* textA =
        "movi v0.16b, #0x5a;"          // all bytes 0x5a
        "movi v1.16b, #0x0f;"          // all bytes 0x0f
        "add v2.16b, v0.16b, v1.16b;"  // 0x69
        "eor v3.16b, v0.16b, v1.16b;"  // 0x55
        "sub v4.16b, v1.16b, v0.16b;"  // 0xb5
        "and v5.16b, v0.16b, v1.16b;"  // 0x0a
        "orr v6.16b, v0.16b, v1.16b;"  // 0x5f
        "bic v7.16b, v0.16b, v1.16b;"  // 0x50
        "shl v8.16b, v0.16b, #3;"      // 0x5a<<3 -> 0xd0
        "ushr v9.16b, v0.16b, #1;"     // 0x2d
        "sshr v10.16b, v0.16b, #1;"    // 0x2d
        "cnt v11.16b, v0.16b;"         // popcount(0x5a) = 4
        "clz v12.16b, v0.16b;"         // clz8(0x5a) = 1
        "cls v13.16b, v0.16b;"         // cls8(0x5a) = 0
        "movi v14.8h, #0x34;"          // h lanes 0x0034
        "xtn v15.8b, v14.8h;"          // low byte of each h -> 0x34
        "sqxtn v16.8b, v14.8h;"        // same (in range)
        "movi v17.8h, #0x80;"
        "movi v18.8h, #0x80;"
        "addhn v19.8b, v17.8h, v18.8h;"// (0x80+0x80)>>8 = 1 per byte
        "ushll v20.8h, v0.8b, #4;"     // 0x5a<<4 = 0x5a0 per h lane
        "sshll v21.8h, v0.8b, #4;"     // same (0x5a positive)
        "movi v22.16b, #0x7f;"
        "movi v23.16b, #1;"
        "sqadd v24.16b, v22.16b, v23.16b;"  // sat -> 0x7f
        "uqadd v25.16b, v22.16b, v23.16b;"  // 0x80
        "movz x30, #0x7fff, lsl #16;"
        "ret";
    const auto codeA = assembleOrDie(textA, kCode);
    CHECK(!codeA.empty());
    if (codeA.empty()) return;
    {
        Arm64Emu emu = makeMachine(codeA, kCode);
        const auto res = emu.run(kCode);
        CHECK(res.ok);
        if (!res.ok) {
            std::fprintf(stderr, "neonA failed: pc=%llx steps=%llu err=%s\n",
                         (unsigned long long)res.pc,
                         (unsigned long long)res.steps,
                         emu.lastError().c_str());
            return;
        }
        auto allB = [](uint64_t v, uint8_t b) {
            return v == (uint64_t{b} * 0x0101010101010101ull);
        };
        CHECK(allB(emu.vlo(2), 0x69) && emu.vhi(2) == emu.vlo(2));
        CHECK(allB(emu.vlo(3), 0x55));
        CHECK(allB(emu.vlo(4), 0xb5));
        CHECK(allB(emu.vlo(5), 0x0a));
        CHECK(allB(emu.vlo(6), 0x5f));
        CHECK(allB(emu.vlo(7), 0x50));
        CHECK(allB(emu.vlo(8), 0xd0));
        CHECK(allB(emu.vlo(9), 0x2d));
        CHECK(allB(emu.vlo(10), 0x2d));
        CHECK(allB(emu.vlo(11), 4));
        CHECK(allB(emu.vlo(12), 1));
        CHECK(allB(emu.vlo(13), 0));
        // narrow: v15/v16 .8b -> low 64 bits only
        CHECK(emu.vlo(15) == 0x3434343434343434ull && emu.vhi(15) == 0);
        CHECK(emu.vlo(16) == 0x3434343434343434ull && emu.vhi(16) == 0);
        CHECK(emu.vlo(19) == 0x0101010101010101ull && emu.vhi(19) == 0);
        // widen .8h
        CHECK(emu.vlo(20) == 0x05a005a005a005a0ull);
        CHECK(emu.vhi(20) == 0x05a005a005a005a0ull);
        CHECK(emu.vlo(21) == 0x05a005a005a005a0ull);
        // saturating
        CHECK(allB(emu.vlo(24), 0x7f));
        CHECK(allB(emu.vlo(25), 0x80));
    }

    // ---- Run B: permute/ext/dup/tbl + indexed multiply. ----
    const char* textB =
        "movi v0.16b, #0x5a;"
        "movi v1.16b, #0x0f;"
        "ext v26.16b, v0.16b, v1.16b, #4;"
        "movz w3, #0x3344;"
        "movk w3, #0x1122, lsl #16;"
        "dup v27.4s, w3;"
        "dup v28.8h, v0.h[2];"
        "uzp1 v29.8b, v0.8b, v1.8b;"
        "trn1 v30.8b, v0.8b, v1.8b;"
        "zip1 v31.8b, v0.8b, v1.8b;"
        "movi v4.16b, #5;"
        "tbl v5.16b, {v0.16b, v1.16b}, v4.16b;"
        "movi v6.4s, #2;"
        "movi v7.4s, #3;"
        "movi v8.4s, #4;"
        "mul v9.4s, v6.4s, v8.s[1];"      // 2*4 = 8
        "movi v10.4s, #1;"
        "mla v10.4s, v6.4s, v8.s[1];"     // 1 + 8 = 9
        "movi v11.4h, #2;"
        "movi v12.8h, #3;"
        "smlal v13.4s, v11.4h, v12.h[2];" // 0 + 2*3 = 6 per s lane
        "smull v14.4s, v11.4h, v12.h[2];" // 6 per s lane
        "sqdmulh v15.8h, v11.8h, v12.8h;" // three-reg: 2*256*256>>16 sat
        "movz x30, #0x7fff, lsl #16;"
        "ret";
    const auto codeB = assembleOrDie(textB, 0x21000);
    CHECK(!codeB.empty());
    if (codeB.empty()) return;
    {
        Arm64Emu emu = makeMachine(codeB, 0x21000);
        const auto res = emu.run(0x21000);
        CHECK(res.ok);
        if (!res.ok) {
            std::fprintf(stderr, "neonB failed: pc=%llx steps=%llu err=%s\n",
                         (unsigned long long)res.pc,
                         (unsigned long long)res.steps,
                         emu.lastError().c_str());
            return;
        }
        // ext: 16-byte window at byte 4 of {v1:v0} -> 12x0x5a + 4x0x0f
        CHECK(emu.vlo(26) == 0x5a5a5a5a5a5a5a5aull);
        CHECK(emu.vhi(26) == 0x0f0f0f0f5a5a5a5aull);
        // dup
        CHECK(emu.vlo(27) == 0x1122334411223344ull &&
              emu.vhi(27) == 0x1122334411223344ull);
        CHECK(emu.vlo(28) == 0x5a5a5a5a5a5a5a5aull &&
              emu.vhi(28) == 0x5a5a5a5a5a5a5a5aull);
        // uzp1/trn1/zip1 .8b
        CHECK(emu.vlo(29) == 0x0f0f0f0f5a5a5a5aull && emu.vhi(29) == 0);
        CHECK(emu.vlo(30) == 0x0f5a0f5a0f5a0f5aull && emu.vhi(30) == 0);
        CHECK(emu.vlo(31) == 0x0f5a0f5a0f5a0f5aull && emu.vhi(31) == 0);
        // tbl: idx 5 -> table byte 5 = v0[5] = 0x5a
        CHECK(emu.vlo(5) == 0x5a5a5a5a5a5a5a5aull &&
              emu.vhi(5) == 0x5a5a5a5a5a5a5a5aull);
        // indexed mul/mla/smlal/smull .4s
        CHECK(emu.vlo(9) == 0x0000000800000008ull &&
              emu.vhi(9) == 0x0000000800000008ull);
        CHECK(emu.vlo(10) == 0x0000000900000009ull &&
              emu.vhi(10) == 0x0000000900000009ull);
        CHECK(emu.vlo(13) == 0x0000000600000006ull &&
              emu.vhi(13) == 0x0000000600000006ull);
        CHECK(emu.vlo(14) == 0x0000000600000006ull &&
              emu.vhi(14) == 0x0000000600000006ull);
        // sqdmulh .8h: sat(2*256*256 >> 16) = 2 per h lane? v11=2,v12=3
        // -> 2*2*3=12 >>16 = 0. Expect zeros.
        CHECK(emu.vlo(15) == 0 && emu.vhi(15) == 0);
    }
}

// FP vector ops: scvtf/fadd/fmul/fmla/fcvtzs/fabs/fneg through the
// lane-wise IR and/or evalVecInsn paths.
void testNeonCmpMasks() {
    // cmgt-family lane masks must be FULL-WIDTH all-ones per lane (difftest
    // divergences showed zero or narrow-truncated masks). Uniform lanes
    // suffice: the mask width is data-independent.
    const char* text =
        "movi v0.16b, #5;"
        "movi v1.16b, #3;"
        "cmgt v2.2d, v0.2d, v1.2d;"    // 5>3 -> all-ones per 64-bit lane
        "cmgt v3.4s, v0.4s, v1.4s;"    // all-ones per 32-bit lane
        "cmgt v4.8h, v0.8h, v1.8h;"    // all-ones per 16-bit lane
        "cmgt v5.16b, v0.16b, v1.16b;" // all-ones per byte lane
        "cmgt v6.8b, v0.8b, v1.8b;"    // Q=0: low 4 bytes ones, hi zeroed
        "cmeq v7.2d, v0.2d, v1.2d;"    // 5!=3 -> all-zero
        "movi v8.16b, #3;"
        "cmeq v9.2d, v1.2d, v8.2d;"    // 3==3 -> all-ones
        "movz x30, #0x7fff, lsl #16;"
        "ret";
    const auto code = assembleOrDie(text, kCode);
    CHECK(!code.empty());
    if (code.empty()) return;
    Arm64Emu emu = makeMachine(code, kCode);
    const auto res = emu.run(kCode);
    CHECK(res.ok);
    if (!res.ok) {
        std::fprintf(stderr, "cmgt-mask run failed: err=%s\n",
                     emu.lastError().c_str());
        return;
    }
    CHECK(emu.vlo(2) == ~uint64_t{0} && emu.vhi(2) == ~uint64_t{0});
    CHECK(emu.vlo(3) == 0xffffffffffffffffull);   // 2x32-bit lanes of ones
    CHECK(emu.vlo(4) == 0xffffffffffffffffull);   // 4x16-bit lanes of ones
    CHECK(emu.vlo(5) == 0xffffffffffffffffull);   // 8 byte lanes of ones
    CHECK(emu.vhi(5) == 0xffffffffffffffffull);
    CHECK(emu.vlo(6) == 0xffffffffffffffffull && emu.vhi(6) == 0);
    CHECK(emu.vlo(7) == 0 && emu.vhi(7) == 0);
    CHECK(emu.vlo(9) == ~uint64_t{0} && emu.vhi(9) == ~uint64_t{0});
    if (emu.vlo(2) != ~uint64_t{0})
        std::fprintf(stderr, "cmgt.2d v2lo=%llx v2hi=%llx\n",
                     (unsigned long long)emu.vlo(2),
                     (unsigned long long)emu.vhi(2));
    if (emu.vlo(3) != 0xffffffffffffffffull)
        std::fprintf(stderr, "cmgt.4s v3lo=%llx\n",
                     (unsigned long long)emu.vlo(3));
    if (emu.vlo(5) != 0xffffffffffffffffull)
        std::fprintf(stderr, "cmgt.16b v5lo=%llx v5hi=%llx\n",
                     (unsigned long long)emu.vlo(5),
                     (unsigned long long)emu.vhi(5));
}

void testNeonFp() {
    const char* text =
        "movi v0.4s, #3;"
        "scvtf v1.4s, v0.4s;"          // 3.0f = 0x40400000
        "fadd v2.4s, v1.4s, v1.4s;"    // 6.0  = 0x40c00000
        "fmul v3.4s, v1.4s, v1.4s;"    // 9.0  = 0x41100000
        "movi v4.4s, #0;"              // zero acc
        "fmla v4.4s, v1.4s, v2.4s;"    // 0 + 3*6 = 18 = 0x41900000
        "fmls v5.4s, v1.4s, v2.4s;"    // 0 - 3*6 = -18 = 0xc1900000
        "fcvtzs v6.4s, v2.4s;"         // 6
        "fabs v7.4s, v3.4s;"           // 9.0
        "fneg v8.4s, v1.4s;"           // -3.0
        "orr v9.16b, v1.16b, v1.16b;"   // vector copy v1 -> v9
        "movz x30, #0x7fff, lsl #16;"
        "ret";
    const auto code = assembleOrDie(text, kCode);
    CHECK(!code.empty());
    if (code.empty()) return;

    Arm64Emu emu = makeMachine(code, kCode);
    const auto res = emu.run(kCode);
    CHECK(res.ok);
    if (!res.ok) {
        std::fprintf(stderr, "neon fp failed: pc=%llx err=%s\n",
                     (unsigned long long)res.pc, emu.lastError().c_str());
        return;
    }
    const uint64_t f3 = 0x4040000040400000ull;
    const uint64_t f6 = 0x40c0000040c00000ull;
    const uint64_t f9 = 0x4110000041100000ull;
    const uint64_t f18 = 0x4190000041900000ull;
    const uint64_t fm18 = 0xc1900000c1900000ull;
    const uint64_t fm3 = 0xc0400000c0400000ull;
    const uint64_t i6 = 0x0000000600000006ull;
    CHECK(emu.vlo(1) == f3 && emu.vhi(1) == f3);
    CHECK(emu.vlo(2) == f6 && emu.vhi(2) == f6);
    CHECK(emu.vlo(3) == f9 && emu.vhi(3) == f9);
    CHECK(emu.vlo(4) == f18 && emu.vhi(4) == f18);
    CHECK(emu.vlo(5) == fm18 && emu.vhi(5) == fm18);
    CHECK(emu.vlo(6) == i6 && emu.vhi(6) == i6);
    CHECK(emu.vlo(7) == f9 && emu.vhi(7) == f9);
    CHECK(emu.vlo(8) == fm3 && emu.vhi(8) == fm3);
    CHECK(emu.vlo(9) == f3 && emu.vhi(9) == f3);
}

// ---------------------------------------------------------------------------
// Test 7: execution trace + rewind — step forward, stepBack/rewind(n)/
// rewindTo restoring GPRs, the v-register file, memory stores, pc and
// steps. Layout (each insn 4 bytes):
//  0x10000 movz x0, #0x1234
//  0x10004 movk x0, #0x5678, lsl #16   x0 = 0x56781234
//  0x10008 add  x1, x0, #5
//  0x1000c adr  x2, 0x10800
//  0x10010 str  x0, [x2]               mem[kData] = x0
//  0x10014 mov  x3, #7
//  0x10018 movi v4.16b, #0x5a
//  0x1001c movz x30, #0x7fff, lsl #16  x30 = halt sentinel
//  0x10020 ret                         -> halt
// ---------------------------------------------------------------------------
void testTraceRewind() {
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
    const auto code = assembleOrDie(text, kCode);
    if (code.empty()) return;
    Arm64Emu emu = makeMachine(code, kCode);
    emu.reset(kCode, {});
    CHECK(!emu.tracing());
    CHECK(!emu.rewind(1));          // no trace -> false
    emu.startTrace(16);
    CHECK(emu.tracing());
    CHECK(emu.traceCapacity() == 16);

    for (int i = 0; i < 9; ++i) CHECK(emu.step() == 0);
    CHECK(emu.step() == 1);         // halt sentinel
    CHECK(emu.pc() == dc::kArm64HaltPc);
    CHECK(emu.steps() == 9);
    CHECK(emu.traceSize() == 9);
    uint64_t v = 0;
    CHECK(emu.read(kData, 8, v));
    CHECK(v == 0x56781234ull);
    CHECK(emu.vlo(4) == 0x5a5a5a5a5a5a5a5aull);
    CHECK(emu.vhi(4) == 0x5a5a5a5a5a5a5a5aull);

    // stepBack undoes ret (no architectural writes) -> pc at ret.
    CHECK(emu.stepBack());
    CHECK(emu.pc() == 0x10020);
    CHECK(emu.steps() == 8);
    // Undo movz x30 -> x30 back to the reset-primed sentinel (same
    // value here, but the delta path still runs).
    CHECK(emu.stepBack());
    CHECK(emu.pc() == 0x1001c);
    CHECK(emu.x(30) == dc::kArm64HaltPc);
    // Undo movi -> full 128-bit v4 cleared.
    CHECK(emu.stepBack());
    CHECK(emu.pc() == 0x10018);
    CHECK(emu.vlo(4) == 0 && emu.vhi(4) == 0);
    // Undo mov x3.
    CHECK(emu.stepBack());
    CHECK(emu.pc() == 0x10014);
    CHECK(emu.x(3) == 0);
    // Undo str -> memory restored to the zero-filled pre-store bytes.
    CHECK(emu.stepBack());
    CHECK(emu.pc() == 0x10010);
    CHECK(emu.read(kData, 8, v));
    CHECK(v == 0);
    CHECK(emu.x(0) == 0x56781234ull);   // str wrote no regs

    // rewind(4) undoes adr/add/movk/movz -> trace base.
    CHECK(emu.rewind(4));
    CHECK(emu.pc() == kCode);
    CHECK(emu.steps() == 0);
    CHECK(emu.x(0) == 0 && emu.x(1) == 0 && emu.x(2) == 0);
    CHECK(emu.traceSize() == 0);
    CHECK(!emu.rewind(1));              // empty trace
    CHECK(!emu.rewind(99));

    // Re-run forward; the new trace re-records from the base.
    for (int i = 0; i < 5; ++i) CHECK(emu.step() == 0);   // through str
    CHECK(emu.pc() == 0x10014);
    CHECK(emu.read(kData, 8, v));
    CHECK(v == 0x56781234ull);

    // rewindTo lands in the pre-instruction state at the pc.
    CHECK(emu.rewindTo(0x10010));
    CHECK(emu.pc() == 0x10010);
    CHECK(emu.steps() == 4);
    CHECK(emu.read(kData, 8, v));
    CHECK(v == 0);                        // str undone
    CHECK(emu.x(0) == 0x56781234ull);
    CHECK(!emu.rewindTo(0x9999));         // unreachable
    CHECK(emu.pc() == 0x10010);
    CHECK(emu.rewindTo(kCode));           // trace base
    CHECK(emu.pc() == kCode);
    CHECK(emu.steps() == 0);

    // Ring wraparound: capacity 2 keeps only the newest records. The
    // delta records are self-contained, so the whole retained ring is
    // still undoable — it just cannot reach past the oldest record.
    Arm64Emu emu2 = makeMachine(code, kCode);
    emu2.reset(kCode, {});
    emu2.startTrace(2);
    for (int i = 0; i < 4; ++i) CHECK(emu2.step() == 0);
    CHECK(emu2.traceSize() == 2);
    CHECK(emu2.rewind(2));                // undoes add+adr (retained)
    CHECK(emu2.pc() == 0x10008);
    CHECK(emu2.steps() == 2);
    CHECK(emu2.x(1) == 0 && emu2.x(2) == 0);
    CHECK(emu2.x(0) == 0x56781234ull);   // movz/movk dropped but x0
                                         // was never re-written — the
                                         // live value IS the pre-add
                                         // value, so it survives.
    CHECK(!emu2.rewind(1));               // empty trace now
    CHECK(!emu2.rewind(3));
}

// ---------------------------------------------------------------------------
// Test: pre-index writeback with imm==0 still writes back when a load
// destination aliases the base register (difftest-found: the writeback
// used to be skipped on imm==0, leaving the loaded value in rn).
// ---------------------------------------------------------------------------
void testWritebackZeroAliasing() {
    //  0x24000 movz x24, #0x800          ; x24 = 0x800
    //  0x24004 movk x24, #1, lsl #16     ; x24 = kData (0x10800)
    //  0x24008 ldpsw x14, x24, [x24, #0]! ; x14=sext([kData]),
    //                                        x24=writeback=kData
    //  0x2400c movz x3, #0x800
    //  0x24010 movk x3, #1, lsl #16      ; x3 = kData
    //  0x24014 ldr  x3, [x3, #0]!        ; x3=writeback=kData
    //  0x24018 movz x30, #0x7fff, lsl #16
    //  0x2401c ret
    const char* text =
        "movz x24, #0x800;"
        "movk x24, #1, lsl #16;"
        "ldpsw x14, x24, [x24, #0]!;"
        "movz x3, #0x800;"
        "movk x3, #1, lsl #16;"
        "ldr x3, [x3, #0]!;"
        "movz x30, #0x7fff, lsl #16;"
        "ret";
    const auto code = assembleOrDie(text, 0x24000);
    CHECK(!code.empty());
    if (code.empty()) return;

    Arm64Emu emu = makeMachine(code, 0x24000);
    // kData: s32 pair 0x11111111 / 0x22222222, then a qword whose
    // loaded value would differ from the writeback result.
    CHECK(emu.write(kData, 4, 0x11111111));
    CHECK(emu.write(kData + 4, 4, 0x22222222));
    CHECK(emu.write(kData + 8, 8, 0x5555555555555555));
    const auto res = emu.run(0x24000);
    CHECK(res.ok);
    if (!res.ok) {
        std::fprintf(stderr, "wb0 failed: pc=%llx err=%s\n",
                     (unsigned long long)res.pc, emu.lastError().c_str());
        return;
    }
    CHECK(emu.x(14) == 0x11111111);
    CHECK(emu.x(24) == kData);       // writeback wins, not 0x22222222
    CHECK(emu.x(3) == kData);        // single ldr: writeback wins
}

// ---------------------------------------------------------------------------
// Test: crc32 family (incl. Castagnoli 'C' variants — regression for the
// wrong-polynomial bug where 'C' forms complemented the CRC-32 result)
// plus integer ccmp/ccmn flag select.
// ---------------------------------------------------------------------------
void testCrc32Ccmp() {
    // Expected values verified against Unicorn 2.1.4:
    //   acc w1 = 0x12345678, data x2 = 0xcafebabe
    //   crc32b  -> 0x721553d3   crc32cb -> 0xe53ef57a
    //   crc32x  -> 0x713f8b99   crc32cx -> 0x7e1b1695
    // ccmp w1,#3,#4,eq with Z=1 (cond true)  -> NZCV = 4 (Z only)
    // ccmn w1,w2,#0xa,ne with Z=1 (cond false) -> computed add flags:
    //   0x12345678 + 0xcafebabe = 0xdd331136 -> N=1,Z=0,C=0,V=0
    //   (verified end-to-end vs Unicorn: final NZCV = 0b1000)
    const char* text =
        "movz w1, #0x5678;"
        "movk w1, #0x1234, lsl #16;"
        "movz x2, #0xbabe;"
        "movk x2, #0xcafe, lsl #16;"
        "crc32b  w3, w1, w2;"
        "crc32cb w4, w1, w2;"
        "crc32x  w5, w1, x2;"
        "crc32cx w6, w1, x2;"
        "cmp w0, w0;"
        "ccmp w1, #3, #4, eq;"
        "ccmn w1, w2, #0xa, ne;"
        "movz x30, #0x7fff, lsl #16;"
        "ret";
    const auto code = assembleOrDie(text, 0x25000);
    CHECK(!code.empty());
    if (code.empty()) return;

    Arm64Emu emu = makeMachine(code, 0x25000);
    const auto res = emu.run(0x25000);
    CHECK(res.ok);
    if (!res.ok) {
        std::fprintf(stderr, "crc/ccmp failed: pc=%llx err=%s\n",
                     (unsigned long long)res.pc, emu.lastError().c_str());
        return;
    }
    CHECK(emu.x(3) == 0x721553d3ull);
    CHECK(emu.x(4) == 0xe53ef57aull);   // Castagnoli, not ~crc32
    CHECK(emu.x(5) == 0x713f8b99ull);
    CHECK(emu.x(6) == 0x7e1b1695ull);
    // ccmp cond-true path: NZCV taken from the immediate (4 = C).
    // ccmn cond-false path: computed add flags (N only).
    CHECK(emu.flagN() == 1);
    CHECK(emu.flagZ() == 0);
    CHECK(emu.flagC() == 0);
    CHECK(emu.flagV() == 0);
}

// ---------------------------------------------------------------------------
// Acquire/release exclusives: ldar is a plain acquire load — NO natural
// alignment requirement (Unicorn 2.1.4 executes it at any alignment),
// while the reservation load ldxr DOES fault when misaligned. The
// exclusive-space encodings are emitted as raw words (the assembler
// has no exclusive mnemonics).
//   ldar x0, [x5] : size=11 001000 110(Rs=11111) 1(o0) 11111(Rt2) 00101 00000
//   ldxr x0, [x5] : size=11 001000 010           0      11111      00101 00000
// ---------------------------------------------------------------------------
void testExclusiveAcquireRelease() {
    const uint32_t ldar_x0_x5 = 0xc8dffca0u;   // ldar x0, [x5]
    const uint32_t ldxr_x0_x5 = 0xc85f7ca0u;   // ldxr x0, [x5]
    const Addr pc = 0x25000;
    // adr x5, kData+4  -> x5 = 0x10804 (4 mod 8: misaligned for 8-byte
    // exclusive-class accesses, legal for a normal acquire load).
    const auto head = assembleOrDie("adr x5, 0x10804", pc);
    CHECK(head.size() == 4);
    const auto tail = assembleOrDie("movz x30, #0x7fff, lsl #16; ret",
                                    pc + 8);
    CHECK(tail.size() == 8);
    if (head.size() != 4 || tail.size() != 8) return;

    auto withInsn = [&](uint32_t raw) {
        std::vector<uint8_t> code = head;
        for (int i = 0; i < 4; ++i)
            code.push_back(static_cast<uint8_t>(raw >> (8 * i)));
        code.insert(code.end(), tail.begin(), tail.end());
        return code;
    };

    {   // ldar at a misaligned address: must NOT fault (matches Unicorn).
        const auto code = withInsn(ldar_x0_x5);
        Arm64Emu emu = makeMachine(code, pc);
        const auto res = emu.run(pc);
        CHECK(res.ok);
        if (!res.ok)
            std::fprintf(stderr, "ldar misaligned failed: pc=%llx err=%s\n",
                         (unsigned long long)res.pc,
                         emu.lastError().c_str());
    }
    {   // ldxr at a misaligned address: alignment fault.
        const auto code = withInsn(ldxr_x0_x5);
        Arm64Emu emu = makeMachine(code, pc);
        const auto res = emu.run(pc);
        CHECK(res.faulted);
        CHECK(!res.ok);
    }
}

// ---------------------------------------------------------------------------
// FP16/BF16 narrow/widen conversion regression test:
//   fcvtn  v1.4h, v0.4s  (UnOp::FCvtHS: fp32 -> fp16)
//   fcvtl  v2.4s, v1.4h  (UnOp::FCvtSH: fp16 -> fp32)
//   bfcvtn v3.4h, v0.4s  (UnOp::FCvtBS: fp32 -> bf16, ARMv8.6-A U=0)
//   fcvt   h4, s0        (UnOp::FCvtHS: scalar fp32 -> fp16)
//   fcvt   s5, h4        (UnOp::FCvtSH: scalar fp16 -> fp32)
// Catches the bug where FCvtHS ran h2f() on raw fp32 bits.
// ---------------------------------------------------------------------------
void testFp16Cvt() {
    constexpr uint32_t fcvtn_v1_4h_v0_4s  = 0x0E216801u;
    constexpr uint32_t fcvtl_v2_4s_v1_4h  = 0x0E217822u;
    constexpr uint32_t bfcvtn_v3_4h_v0_4s = 0x0EA16803u;
    constexpr uint32_t fcvt_h4_s0         = 0x1E23C004u;
    constexpr uint32_t fcvt_s5_h4         = 0x1EE24085u;
    const Addr pc = 0x26000;
    const auto head = assembleOrDie("dup v0.4s, w0", pc);
    const auto tail = assembleOrDie(
        "movz x30, #0x7fff, lsl #16; ret",
        pc + 24);
    CHECK(head.size() == 4);
    CHECK(tail.size() == 8);
    if (head.size() != 4 || tail.size() != 8) return;

    std::vector<uint8_t> code = head;
    for (uint32_t raw : {fcvtn_v1_4h_v0_4s, fcvtl_v2_4s_v1_4h,
                         bfcvtn_v3_4h_v0_4s, fcvt_h4_s0, fcvt_s5_h4}) {
        for (int i = 0; i < 4; ++i)
            code.push_back(static_cast<uint8_t>(raw >> (8 * i)));
    }
    code.insert(code.end(), tail.begin(), tail.end());

    // 1.5f (0x3FC00000) -> fp16 0x3E00 -> 1.5f (0x3FC00000), bf16 0x3FC0
    {
        Arm64Emu emu = makeMachine(code, pc);
        const auto res = emu.run(pc, {0x3FC00000u});
        CHECK(res.ok);
        if (!res.ok) {
            std::fprintf(stderr, "testFp16Cvt(1.5f) failed: pc=%llx err=%s\n",
                         (unsigned long long)res.pc, emu.lastError().c_str());
            return;
        }
        CHECK((emu.vlo(1) & 0xffffu) == 0x3E00u);
        CHECK((emu.vlo(2) & 0xffffffffu) == 0x3FC00000u);
        CHECK((emu.vlo(3) & 0xffffu) == 0x3FC0u);
        CHECK((emu.vlo(4) & 0xffffu) == 0x3E00u);
        CHECK((emu.vlo(5) & 0xffffffffu) == 0x3FC00000u);
    }
    // -2.25f (0xC0100000) -> fp16 0xC080 -> -2.25f (0xC0100000), bf16 0xC010
    {
        Arm64Emu emu = makeMachine(code, pc);
        const auto res = emu.run(pc, {0xC0100000u});
        CHECK(res.ok);
        if (!res.ok) {
            std::fprintf(stderr, "testFp16Cvt(-2.25f) failed: pc=%llx err=%s\n",
                         (unsigned long long)res.pc, emu.lastError().c_str());
            return;
        }
        CHECK((emu.vlo(1) & 0xffffu) == 0xC080u);
        CHECK((emu.vlo(2) & 0xffffffffu) == 0xC0100000u);
        CHECK((emu.vlo(3) & 0xffffu) == 0xC010u);
        CHECK((emu.vlo(4) & 0xffffu) == 0xC080u);
        CHECK((emu.vlo(5) & 0xffffffffu) == 0xC0100000u);
    }
}

}  // namespace

int main() {
    testAluBranchCall();
    testBranchesStack();
    testArgsAndWForms();
    testStopConditions();
    testNeon();
    testNeonCmpMasks();
    testNeonFp();
    testTraceRewind();
    testWritebackZeroAliasing();
    testCrc32Ccmp();
    testExclusiveAcquireRelease();
    testFp16Cvt();
    if (failures == 0) {
        std::printf("arm64_interp_tests: all checks passed\n");
        return 0;
    }
    std::printf("arm64_interp_tests: %d check(s) failed\n", failures);
    return 1;
}
