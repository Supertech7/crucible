// x86-64 execution-engine tests (X64Emu, lifted-IR interpreter).
// Programs are hand-encoded byte strings mapped as code regions and
// executed against mapped data/stack regions (the x64 backend has no
// assembler — see dc_x86_tests for the encoding conventions). Runs the
// same fetch -> decode -> lift -> interpret path as production.
// Self-contained CHECK harness like the other backend tests.

#include "dc/x64_interp.hpp"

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
using dc::X64Emu;

constexpr Addr kCode = 0x10000;
constexpr Addr kData = 0x10800;
constexpr Addr kStack = 0x30000;
constexpr size_t kStackSize = 0x1000;

X64Emu makeMachine(const std::vector<uint8_t>& code, Addr codeAddr) {
    X64Emu emu;
    CHECK(emu.map(codeAddr, code.data(), code.size()));
    CHECK(emu.mapZero(kData, 0x100));
    CHECK(emu.mapStack(kStack, kStackSize));
    return emu;
}

// ---------------------------------------------------------------------------
// Test 1: integer ALU + flags + taken jcc + rip-relative store/load +
// call/ret through the implicit stack push + ret-to-halt.
// ---------------------------------------------------------------------------
void testAluBranchCall() {
    // Offsets (bytes):
    //  0   mov rbx, 0x5678            48 BB imm64
    //  10  mov rax, 0x1234            48 B8 imm64
    //  20  add rax, rbx               48 01 D8        rax = 0x68ac
    //  23  sub rax, rbx               48 29 D8        rax = 0x1234
    //  26  cmp rax, rax               48 39 C0        ZF = 1
    //  29  jz +7                      74 07           taken (skips next)
    //  31  mov rcx, 9                 48 C7 C1 ...    (skipped)
    //  38  lea rdi, [rip+0x7d3]       48 8D 3D ...    rdi = kData
    //  45  mov [rdi], rax             48 89 07
    //  48  mov rcx, [rdi]             48 8B 0F        rcx = 0x1234
    //  51  call +5                    E8 05 00 00 00  -> +61
    //  56  add rax, 1                 48 83 C0 01
    //  60  ret                        C3              -> halt sentinel
    //  61  add rax, 7                 48 83 C0 07    callee
    //  65  ret                        C3              -> 0x10038
    // (The accumulator imm32 forms `sub`/`cmp rax,imm32` — opcodes 2D/3D —
    // are outside the lifter's coverage and lift to the unsupported
    // marker, so the test sticks to reg-reg and 83 /n imm8 forms.)
    const std::vector<uint8_t> code = {
        0x48, 0xBB, 0x78, 0x56, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x48, 0xB8, 0x34, 0x12, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x48, 0x01, 0xD8,
        0x48, 0x29, 0xD8,
        0x48, 0x39, 0xC0,
        0x74, 0x07,
        0x48, 0xC7, 0xC1, 0x09, 0x00, 0x00, 0x00,
        0x48, 0x8D, 0x3D, 0xD3, 0x07, 0x00, 0x00,
        0x48, 0x89, 0x07,
        0x48, 0x8B, 0x0F,
        0xE8, 0x05, 0x00, 0x00, 0x00,
        0x48, 0x83, 0xC0, 0x01,
        0xC3,
        0x48, 0x83, 0xC0, 0x07,
        0xC3,
    };
    X64Emu emu = makeMachine(code, kCode);
    const auto res = emu.run(kCode);
    CHECK(res.ok);
    CHECK(!res.faulted && !res.unsupported && !res.syscall);
    if (!res.ok) {
        std::fprintf(stderr, "run1 failed: pc=%llx steps=%llu err=%s\n",
                     (unsigned long long)res.pc,
                     (unsigned long long)res.steps,
                     emu.lastError().c_str());
        return;
    }
    // mov,mov,add,sub,cmp,jz,(skip),lea,mov,mov,call,add7,ret,add1,ret
    CHECK(res.steps == 14);
    CHECK(emu.reg(4) == 0x5678);          // rbx
    CHECK(emu.reg(1) == 0x123c);          // rax: 0x1234 + 7 + 1
    CHECK(emu.reg(2) == 0x1234);          // rcx: ldr round-trip
    CHECK(emu.reg(8) == kData);           // rdi
    CHECK(emu.flagZF() == 0);             // add rax,1 cleared ZF
    CHECK(emu.flagCF() == 0);
    uint64_t v = 0;
    CHECK(emu.read(kData, 8, v));
    CHECK(v == 0x1234);
}

// ---------------------------------------------------------------------------
// Test 2: SysV arg registers + push/pop stack balance + ret halt.
// ---------------------------------------------------------------------------
void testArgsAndStack() {
    //  0   mov rax, rdi      48 89 F8
    //  3   add rax, rsi      48 01 F0        rax = arg0 + arg1
    //  6   push rax          50
    //  7   pop rcx           59
    //  8   mov rax, rcx      48 89 C8
    //  11  sub rax, 1        48 83 E8 01
    //  15  ret               C3              -> halt sentinel
    const std::vector<uint8_t> code = {
        0x48, 0x89, 0xF8,
        0x48, 0x01, 0xF0,
        0x50,
        0x59,
        0x48, 0x89, 0xC8,
        0x48, 0x83, 0xE8, 0x01,
        0xC3,
    };
    X64Emu emu = makeMachine(code, kCode);
    const auto res = emu.run(kCode, {0x1111, 0x2222});
    CHECK(res.ok);
    if (!res.ok) {
        std::fprintf(stderr, "run2 failed: pc=%llx err=%s\n",
                     (unsigned long long)res.pc, emu.lastError().c_str());
        return;
    }
    CHECK(res.steps == 7);
    CHECK(emu.reg(1) == 0x3332);          // 0x1111 + 0x2222 - 1
    CHECK(emu.reg(2) == 0x3333);          // rcx = pre-decrement value
    CHECK(emu.reg(8) == 0x1111);          // rdi arg preserved
    // push/pop balanced: rsp back at the sentinel slot, then ret popped
    // it, so rsp == stackTop.
    CHECK(emu.reg(5) == kStack + kStackSize);
}

// ---------------------------------------------------------------------------
// Test 3: scalar SSE — movq/addsd/movq + cvttsd2si intrinsic.
// ---------------------------------------------------------------------------
void testScalarFp() {
    //  0   mov rax, 0x3ff8000000000000   48 B8 imm64   (1.5)
    //  10  mov rbx, 0x4002000000000000   48 BB imm64   (2.25)
    //  20  movq xmm0, rax                66 48 0F 6E C0
    //  24  movq xmm1, rbx                66 48 0F 6E CB
    //  28  addsd xmm0, xmm1              F2 0F 58 C1
    //  31  movq rax, xmm0                66 48 0F 7E C0
    //  35  ret                           C3
    const std::vector<uint8_t> code = {
        0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF8, 0x3F,
        0x48, 0xBB, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x40,
        0x66, 0x48, 0x0F, 0x6E, 0xC0,
        0x66, 0x48, 0x0F, 0x6E, 0xCB,
        0xF2, 0x0F, 0x58, 0xC1,
        0x66, 0x48, 0x0F, 0x7E, 0xC0,
        0xC3,
    };
    X64Emu emu = makeMachine(code, kCode);
    const auto res = emu.run(kCode);
    CHECK(res.ok);
    if (!res.ok) {
        std::fprintf(stderr, "run3 failed: pc=%llx err=%s\n",
                     (unsigned long long)res.pc, emu.lastError().c_str());
        return;
    }
    CHECK(res.steps == 7);
    CHECK(emu.reg(1) == 0x400e000000000000ull);   // 3.75
    CHECK(emu.regWide(0x4000)[0] == 0x400e000000000000ull);

    // cvttsd2si rax, xmm1 with xmm1 = 3.7 -> 3 (trunc, intrinsic 8).
    const std::vector<uint8_t> code2 = {
        0x48, 0xBB, 0x9A, 0x99, 0x99, 0x99, 0x99, 0x99, 0x0D, 0x40,
        0x66, 0x48, 0x0F, 0x6E, 0xCB,
        0xF2, 0x48, 0x0F, 0x2C, 0xC1,
        0xC3,
    };
    X64Emu emu2 = makeMachine(code2, kCode);
    const auto res2 = emu2.run(kCode);
    CHECK(res2.ok);
    CHECK(emu2.reg(1) == 3);
}

// ---------------------------------------------------------------------------
// Test 4: packed int — movd/paddd/movd with a wrapping lane.
// ---------------------------------------------------------------------------
void testPackedInt() {
    //  0   mov eax, 0xffffffff      B8 imm32
    //  5   mov ebx, 1               BB imm32
    //  10  movd xmm0, eax           66 0F 6E C0
    //  14  movd xmm1, ebx           66 0F 6E CB
    //  18  paddd xmm0, xmm1         66 0F FE C1   dword0 wraps to 0
    //  22  movd eax, xmm0           66 0F 7E C0
    //  26  ret                      C3
    const std::vector<uint8_t> code = {
        0xB8, 0xFF, 0xFF, 0xFF, 0xFF,
        0xBB, 0x01, 0x00, 0x00, 0x00,
        0x66, 0x0F, 0x6E, 0xC0,
        0x66, 0x0F, 0x6E, 0xCB,
        0x66, 0x0F, 0xFE, 0xC1,
        0x66, 0x0F, 0x7E, 0xC0,
        0xC3,
    };
    X64Emu emu = makeMachine(code, kCode);
    const auto res = emu.run(kCode);
    CHECK(res.ok);
    if (!res.ok) {
        std::fprintf(stderr, "run4 failed: pc=%llx err=%s\n",
                     (unsigned long long)res.pc, emu.lastError().c_str());
        return;
    }
    CHECK(res.steps == 7);
    CHECK(emu.reg(0) == 0);                 // 0xffffffff + 1 wraps
    const auto x0 = emu.regWide(0x4000);
    CHECK(x0.size() == 2);
    CHECK(x0[0] == 0 && x0[1] == 0);
}

// ---------------------------------------------------------------------------
// Test 5: 64/32-bit div + idiv intrinsics (128/64 div paths).
// ---------------------------------------------------------------------------
void testDiv() {
    //  0   mov rax, 0xffffffffffffffff   48 B8 imm64
    //  10  xor rdx, rdx                  48 31 D2
    //  13  mov rcx, 3                    48 C7 C1 imm32
    //  20  div rcx                       48 F7 F1     rax=q rdx=r
    //  23  mov rbx, rax                  48 89 C3
    //  26  mov rax, 7                    48 C7 C0 imm32
    //  33  xor rdx, rdx                  48 31 D2
    //  36  mov rcx, -3                   48 C7 C1 imm32
    //  43  idiv rcx                      48 F7 F9
    //  46  ret                           C3
    const std::vector<uint8_t> code = {
        0x48, 0xB8, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0x48, 0x31, 0xD2,
        0x48, 0xC7, 0xC1, 0x03, 0x00, 0x00, 0x00,
        0x48, 0xF7, 0xF1,
        0x48, 0x89, 0xC3,
        0x48, 0xC7, 0xC0, 0x07, 0x00, 0x00, 0x00,
        0x48, 0x31, 0xD2,
        0x48, 0xC7, 0xC1, 0xFD, 0xFF, 0xFF, 0xFF,
        0x48, 0xF7, 0xF9,
        0xC3,
    };
    X64Emu emu = makeMachine(code, kCode);
    const auto res = emu.run(kCode);
    CHECK(res.ok);
    if (!res.ok) {
        std::fprintf(stderr, "run5 failed: pc=%llx err=%s\n",
                     (unsigned long long)res.pc, emu.lastError().c_str());
        return;
    }
    CHECK(res.steps == 10);
    CHECK(emu.reg(4) == 0x5555555555555555ull);   // (2^64-1)/3
    CHECK(emu.reg(1) == ~uint64_t{1});             // 7 / -3 = -2
    CHECK(emu.reg(3) == 1);                        // rem = 7 - (-2)(-3)
}

// ---------------------------------------------------------------------------
// Test 6: stop conditions — syscall/hlt/ud2 -> -3, unmapped fetch -> fault.
// ---------------------------------------------------------------------------
void testStopConditions() {
    {
        const std::vector<uint8_t> code = {0x0F, 0x05};   // syscall
        X64Emu emu = makeMachine(code, kCode);
        const auto res = emu.run(kCode);
        CHECK(res.syscall);
        CHECK(!res.ok && !res.faulted && !res.unsupported);
    }
    {
        const std::vector<uint8_t> code = {0xF4};         // hlt
        X64Emu emu = makeMachine(code, kCode);
        const auto res = emu.run(kCode);
        CHECK(res.syscall);
    }
    {
        const std::vector<uint8_t> code = {0x0F, 0x0B};   // ud2
        X64Emu emu = makeMachine(code, kCode);
        const auto res = emu.run(kCode);
        CHECK(res.syscall);
    }
    {
        // Fetch from unmapped memory -> fault (not a decode failure).
        const std::vector<uint8_t> code = {0x90};         // nop
        X64Emu emu = makeMachine(code, kCode);
        emu.mapZero(0x23000, 0x100);
        const auto res = emu.run(0x24000);
        CHECK(res.faulted);
        CHECK(!res.ok);
    }
}

}  // namespace

int main() {
    testAluBranchCall();
    testArgsAndStack();
    testScalarFp();
    testPackedInt();
    testDiv();
    testStopConditions();
    if (failures == 0) {
        std::printf("x64_interp_tests: all checks passed\n");
        return 0;
    }
    std::printf("x64_interp_tests: %d check(s) failed\n", failures);
    return 1;
}
