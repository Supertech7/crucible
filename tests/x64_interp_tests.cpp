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

#define CHECK(condition, ...)                                                          \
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
    // are covered by the lifter now; the test sticks to reg-reg and
    // 83 /n imm8 forms for readability.)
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
// Test 5b: div/idiv #DE — zero divisor and quotient overflow fault the
// instruction atomically (no quotient/remainder writes commit), at
// every width. Matches Unicorn's UC_ERR_EXCEPTION.
// ---------------------------------------------------------------------------
void testDivDE() {
    {
        //  0  mov eax, 100      B8 imm32
        //  5  xor edx, edx      31 D2
        //  7  mov ecx, 7        B9 imm32
        // 12  div ecx           F7 F1     eax=14 edx=2 (valid)
        // 14  mov ecx, 0        B9 imm32
        // 19  div ecx           F7 F1     #DE (zero divisor)
        // 21  ret               C3        (unreached)
        const std::vector<uint8_t> code = {
            0xB8, 0x64, 0x00, 0x00, 0x00,
            0x31, 0xD2,
            0xB9, 0x07, 0x00, 0x00, 0x00,
            0xF7, 0xF1,
            0xB9, 0x00, 0x00, 0x00, 0x00,
            0xF7, 0xF1,
            0xC3,
        };
        X64Emu emu = makeMachine(code, kCode);
        const auto res = emu.run(kCode);
        CHECK(res.faulted);
        CHECK(!res.ok);
        if (!res.faulted) {
            std::fprintf(stderr, "divDE zero-divisor not faulted: "
                         "err=%s\n", emu.lastError().c_str());
            return;
        }
        CHECK(res.pc == kCode + 19);          // faulting insn pc
        CHECK(emu.reg(1) == 14);               // eax = 100/7
        CHECK(emu.reg(3) == 2);                // edx = 100%7
    }
    {
        //  0  xor eax, eax       31 C0
        //  2  mov edx, 1         BA imm32   dividend edx:eax = 2^32
        //  7  mov ecx, 1         B9 imm32
        // 12  div ecx            F7 F1      q = 2^32 -> #DE (overflow)
        // 15  ret                C3
        const std::vector<uint8_t> code = {
            0x31, 0xC0,
            0xBA, 0x01, 0x00, 0x00, 0x00,
            0xB9, 0x01, 0x00, 0x00, 0x00,
            0xF7, 0xF1,
            0xC3,
        };
        X64Emu emu = makeMachine(code, kCode);
        const auto res = emu.run(kCode);
        CHECK(res.faulted);
        CHECK(res.pc == kCode + 12);
        CHECK(emu.reg(1) == 0);                // eax unchanged (atomic)
        CHECK(emu.reg(3) == 1);                // edx unchanged
    }
    {
        //  0  xor eax, eax       31 C0
        //  2  mov edx, -1        BA imm32   dividend = -2^32
        //  7  mov ecx, -1        B9 imm32
        // 12  idiv ecx           F7 F9      q = 2^32 -> #DE
        // 15  ret                C3
        const std::vector<uint8_t> code = {
            0x31, 0xC0,
            0xBA, 0xFF, 0xFF, 0xFF, 0xFF,
            0xB9, 0xFF, 0xFF, 0xFF, 0xFF,
            0xF7, 0xF9,
            0xC3,
        };
        X64Emu emu = makeMachine(code, kCode);
        const auto res = emu.run(kCode);
        CHECK(res.faulted);
        CHECK(res.pc == kCode + 12);
    }
    {
        // 16-bit div uses dx:ax. mov ax,0x1000 with dx=0, div cx(0x100)
        // -> ax=0x10 dx=0 (quotient fits); then div by cx=0 -> #DE.
        const std::vector<uint8_t> code = {
            0x31, 0xC0,                   // xor eax,eax (ax=0)
            0x66, 0xB8, 0x00, 0x10,       // mov ax, 0x1000
            0x31, 0xD2,                   // xor edx,edx (dx=0)
            0x66, 0xB9, 0x00, 0x01,       // mov cx, 0x100
            0x66, 0xF7, 0xF1,             // div cx  -> ax=0x10 dx=0
            0x66, 0xB9, 0x00, 0x00,       // mov cx, 0
            0x66, 0xF7, 0xF1,             // div cx  -> #DE
            0xC3,
        };
        X64Emu emu = makeMachine(code, kCode);
        const auto res = emu.run(kCode);
        CHECK(res.faulted);
        CHECK(res.pc == kCode + 19);          // second div cx
        CHECK(emu.reg(1) == 0x10);             // ax = 0x1000/0x100
    }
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

// ---------------------------------------------------------------------------
// Test 7: regression coverage for the Unicorn-differential fixes —
// sub-64 CF/OF (incl. the Add(x,x)->Shl(x,1) wrap bug), cwd, xadd
// same-register, 1-op imul, movsxd/movsx 64-bit dst, sar, xlat,
// loop, pop rsp, ret imm16 ordering.
// ---------------------------------------------------------------------------
void testFixedBugs() {
    // (a) add di,di with carry: 66 BF imm16 (mov di,0x8000) +
    //     66 01 FF (add di,di). CF must be 1 — the IR canonicalizes
    //     Add(x,x) to Shl(x,1) whose 64-bit Imm operand used to make
    //     the wrapped-sum compare fold to 0.
    {
        const std::vector<uint8_t> code = {
            0x66, 0xBF, 0x00, 0x80,   // mov di, 0x8000
            0x66, 0x01, 0xFF,         // add di, di -> di=0, CF=1
            0xC3,
        };
        X64Emu emu = makeMachine(code, kCode);
        const auto res = emu.run(kCode);
        CHECK(res.ok);
        CHECK(emu.reg(8) == 0);              // rdi low16 wrapped to 0
        CHECK(emu.flagCF() == 1);
    }
    // (b) add edi,edi with carry (w=32 same canonicalization bug).
    {
        const std::vector<uint8_t> code = {
            0xBF, 0x00, 0x00, 0x00, 0x80,   // mov edi, 0x80000000
            0x01, 0xFF,                     // add edi, edi -> CF=1
            0xC3,
        };
        X64Emu emu = makeMachine(code, kCode);
        const auto res = emu.run(kCode);
        CHECK(res.ok);
        CHECK(emu.reg(8) == 0);
        CHECK(emu.flagCF() == 1);
    }
    // (c) cwd (66 99): dx = sign of ax. ax=0x8000 -> dx=0xffff;
    //     ax=0x1234 -> dx=0. (Was: dx sign-extended from AL.)
    {
        const std::vector<uint8_t> code = {
            0x66, 0xB8, 0x00, 0x80,   // mov ax, 0x8000
            0x66, 0x99,               // cwd -> dx=0xffff
            0xC3,
        };
        X64Emu emu = makeMachine(code, kCode);
        CHECK(emu.run(kCode).ok);
        CHECK((emu.reg(3) & 0xffff) == 0xffff);
        const std::vector<uint8_t> code2 = {
            0x66, 0xB8, 0x34, 0x12,   // mov ax, 0x1234
            0x66, 0x99,               // cwd -> dx=0
            0xC3,
        };
        X64Emu emu2 = makeMachine(code2, kCode);
        CHECK(emu2.run(kCode).ok);
        CHECK((emu2.reg(3) & 0xffff) == 0);
    }
    // (d) xadd rdi,rdi (48 0F C1 FF — C0 is the 8-bit-only form):
    //     same-register dst/src must end with the SUM (temp), not
    //     the old value — dst is written first, then src=temp
    //     would clobber it.
    {
        const std::vector<uint8_t> code = {
            0x48, 0xBF, 0x34, 0x12, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x48, 0x0F, 0xC1, 0xFF,   // xadd rdi, rdi -> 0x2468
            0xC3,
        };
        X64Emu emu = makeMachine(code, kCode);
        CHECK(emu.run(kCode).ok);
        CHECK(emu.reg(8) == 0x2468);
    }
    // (d2) xadd al,al (0F C0 C0 — C0 is ALWAYS the 8-bit form, even
    //      under REX.W): al=0x34 -> 0x68.
    {
        const std::vector<uint8_t> code = {
            0xB8, 0x34, 0x00, 0x00, 0x00,   // mov eax, 0x34
            0x0F, 0xC0, 0xC0,               // xadd al, al -> 0x68
            0xC3,
        };
        X64Emu emu = makeMachine(code, kCode);
        CHECK(emu.run(kCode).ok);
        CHECK((emu.reg(1) & 0xff) == 0x68);
    }
    // (e) 1-op imul r/m16 (66 F7 EB): DX:AX = AX * r/m16 — the old
    //     code wrongly computed src*src. ax=3, bx=4 -> ax=12, dx=0.
    {
        const std::vector<uint8_t> code = {
            0x66, 0xB8, 0x03, 0x00,   // mov ax, 3
            0x66, 0xBB, 0x04, 0x00,   // mov bx, 4
            0x66, 0xF7, 0xEB,         // imul bx -> ax=12 dx=0
            0xC3,
        };
        X64Emu emu = makeMachine(code, kCode);
        CHECK(emu.run(kCode).ok);
        CHECK((emu.reg(1) & 0xffff) == 12);
        CHECK((emu.reg(3) & 0xffff) == 0);
    }
    // (f) movsxd rax, ebx (48 63 C3) with ebx=0x80000001 ->
    //     rax=0xffffffff80000001 (sign-extend, not zero-extend).
    {
        const std::vector<uint8_t> code = {
            0xBB, 0x01, 0x00, 0x00, 0x80,   // mov ebx, 0x80000001
            0x48, 0x63, 0xC3,               // movsxd rax, ebx
            0xC3,
        };
        X64Emu emu = makeMachine(code, kCode);
        CHECK(emu.run(kCode).ok);
        CHECK(emu.reg(1) == 0xffffffff80000001ull);
    }
    // (g) sar rax,1 (48 C1 F8 01) is ARITHMETIC: 0x8000.. -> 0xC000...
    //     (was computed as a logical shift right).
    {
        const std::vector<uint8_t> code = {
            0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80,
            0x48, 0xC1, 0xF8, 0x01,   // sar rax, 1
            0xC3,
        };
        X64Emu emu = makeMachine(code, kCode);
        CHECK(emu.run(kCode).ok);
        CHECK(emu.reg(1) == 0xc000000000000000ull);
    }
    // (h) xlat (D7): al = [rbx + al]. al=0x41, [kData+0x41]=0x5a.
    {
        const std::vector<uint8_t> code = {
            0xB8, 0x41, 0x00, 0x00, 0x00,         // mov eax, 0x41
            0x48, 0xBB, 0x00, 0x08, 0x01, 0x00,
            0x00, 0x00, 0x00, 0x00,               // mov rbx, kData
            0xC6, 0x43, 0x41, 0x5A,               // mov byte [rbx+0x41],0x5a
            0xD7,                                 // xlat
            0xC3,
        };
        X64Emu emu = makeMachine(code, kCode);
        CHECK(emu.run(kCode).ok);
        CHECK((emu.reg(1) & 0xff) == 0x5a);
    }
    // (i) loop (E2 FE): rcx counts 3 -> 0, falls through.
    {
        const std::vector<uint8_t> code = {
            0xB9, 0x03, 0x00, 0x00, 0x00,   // mov ecx, 3
            0xE2, 0xFE,                     // loop $-2
            0xC3,
        };
        X64Emu emu = makeMachine(code, kCode);
        const auto res = emu.run(kCode);
        CHECK(res.ok);
        CHECK(res.steps == 5);              // mov + 3x loop + ret
        CHECK(emu.reg(2) == 0);
    }
    // (j) pop rsp (5C): rsp <- [rsp]. Point it back at the sentinel
    //     slot so the trailing ret still halts.
    {
        const std::vector<uint8_t> code = {
            0x48, 0xB8, 0xF8, 0x0F, 0x03, 0x00,
            0x00, 0x00, 0x00, 0x00,         // mov rax, 0x30ff8
            0x50,                           // push rax
            0x5C,                           // pop rsp -> rsp=0x30ff8
            0xC3,                           // ret -> sentinel halt
        };
        X64Emu emu = makeMachine(code, kCode);
        const auto res = emu.run(kCode);
        CHECK(res.ok);
        CHECK(res.steps == 4);
    }
    // (k) btr rax,5 (48 0F BA F8 05): the bit mask must be built in
    //     the 64-bit domain — a 32-bit-folded mask made BitNot clear
    //     bits 32..63 (rax=-1 -> ~0x20, not 0x00000000FFFFFFDF).
    {
        const std::vector<uint8_t> code = {
            0x48, 0x83, 0xC8, 0xFF,         // or rax, -1 -> rax=-1
            0x48, 0x0F, 0xBA, 0xF8, 0x05,   // btr rax, 5
            0xC3,
        };
        X64Emu emu = makeMachine(code, kCode);
        CHECK(emu.run(kCode).ok);
        CHECK(emu.reg(1) == 0xffffffffffffffdfull);
    }
    // (k2) bt/bts r64, imm31-family: the CF bit extract must not be
    //      folded by Expr::makeBin's 32-bit-domain And-rule —
    //      (x >>u 31) & 1 is NOT identity on a 64-bit operand. With
    //      rax = 1<<32 (bit31 clear, high bits set) the old fold read
    //      CF = (rax >> 31) != 0 = 1; verified vs Unicorn
    //      `bt qword [rax],0xdf` (imm wraps mod 64 -> 31).
    {
        const std::vector<uint8_t> code = {
            0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
                                                // mov rax, 0x100000000
            0x48, 0x0F, 0xBA, 0xE0, 0x1F,   // bt rax, 31 -> CF = bit31 = 0
            0x48, 0x0F, 0xBA, 0xE0, 0xDF,   // bt rax, 0xdf -> idx 31, CF = 0
            0xC3,
        };
        X64Emu emu = makeMachine(code, kCode);
        CHECK(emu.run(kCode).ok);
        CHECK(emu.flagCF() == 0);
        CHECK(emu.reg(1) == 0x100000000ull);  // bt does not write back
    }
    {
        // bts rax,0xdf (idx wraps to 31): CF = old bit31 = 0, bit31 set.
        const std::vector<uint8_t> code = {
            0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
                                                // mov rax, 0x100000000
            0x48, 0x0F, 0xBA, 0xE8, 0xDF,   // bts rax, 0xdf (/5, imm 223)
            0xC3,
        };
        X64Emu emu = makeMachine(code, kCode);
        CHECK(emu.run(kCode).ok);
        CHECK(emu.flagCF() == 0);
        CHECK(emu.reg(1) == 0x180000000ull);  // bit31 set, bit32 kept
    }
    // (k3) shift/rotate with a masked-to-0 IMM count still performs
    //      the operand-size write: a w32 register dst is zero-extended
    //      into its 64-bit register even though the value is
    //      unchanged (verified vs Unicorn: `ror ecx,0` clears
    //      rcx[63:32]; `ror rcx,0`/`ror cx,0`/`ror cl,0` are true
    //      nops). The old count==0 early-return skipped the write
    //      entirely and preserved the stale high bits.
    {
        const std::vector<uint8_t> code = {
            0x48, 0xB9, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11,
                                                // mov rcx, 0x1122334455667788
            0xC1, 0xC9, 0x00,               // ror ecx, 0 -> rcx zext32
            0xC3,
        };
        X64Emu emu = makeMachine(code, kCode);
        CHECK(emu.run(kCode).ok);
        CHECK(emu.reg(2) == 0x55667788ull);
    }
    {
        const std::vector<uint8_t> code = {
            0x48, 0xB9, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11,
                                                // mov rcx, 0x1122334455667788
            0xC1, 0xE1, 0x00,               // shl ecx, 0 -> rcx zext32
            0xC3,
        };
        X64Emu emu = makeMachine(code, kCode);
        CHECK(emu.run(kCode).ok);
        CHECK(emu.reg(2) == 0x55667788ull);
    }
    {
        // w64/w16/w8 count-0 forms are true nops — the write is the
        // identity or a partial-register merge of the same value.
        const std::vector<uint8_t> code = {
            0x48, 0xB9, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11,
                                                // mov rcx, 0x1122334455667788
            0x48, 0xC1, 0xC9, 0x00,          // ror rcx, 0 -> nop
            0x66, 0xC1, 0xC9, 0x00,          // ror cx, 0   -> nop
            0xC0, 0xC9, 0x00,                // ror cl, 0   -> nop
            0xC3,
        };
        X64Emu emu = makeMachine(code, kCode);
        CHECK(emu.run(kCode).ok);
        CHECK(emu.reg(2) == 0x1122334455667788ull);
    }
    // (m) rcl/rcr through carry — imm and CL counts. The lifter
    //     snapshots the operand AND the incoming CF into scratch
    //     pseudos: a flagVal(kFlagCF) leaf inside the result/OF exprs
    //     would otherwise observe the already-committed NEW CF when the
    //     later stmts evaluate (verified: `rcl al,cl` on 0x80/CF=0 gave
    //     al=1 instead of 0, and `rcr` count==1 computed OF=0 always).
    {
        // mov rax,0x80 ; mov ecx,1 ; stc ; rcl al,cl ; ... check via
        // a second variant below. rcl al,1 with CF=1: {1:1000_0000}
        // rol 1 -> al=0x01, CF=1, OF = msb(0x01)^1 = 1.
        const std::vector<uint8_t> code = {
            0x48, 0xB8, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0xB9, 0x01, 0x00, 0x00, 0x00,
            0xF9,                           // stc
            0xD2, 0xD0,                     // rcl al, cl (cl=1)
            0xC3,
        };
        X64Emu emu = makeMachine(code, kCode);
        const auto res = emu.run(kCode);
        CHECK(res.ok);
        CHECK(res.steps == 5);
        CHECK(emu.reg(1) == 0x01);         // rax: al = 0x01
        CHECK(emu.flagCF() == 1);
        CHECK(emu.flagOF() == 1);
    }
    {
        // rcr al,cl with cl=1, CF=1 on al=0x80: {1:1000_0000} ror 1 ->
        // al=0xC0, CF=0, OF = msb(0xC0)^0 = 1.
        const std::vector<uint8_t> code = {
            0x48, 0xB8, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0xB9, 0x01, 0x00, 0x00, 0x00,
            0xF9,                           // stc
            0xD2, 0xD8,                     // rcr al, cl
            0xC3,
        };
        X64Emu emu = makeMachine(code, kCode);
        const auto res = emu.run(kCode);
        CHECK(res.ok);
        CHECK(res.steps == 5);
        CHECK(emu.reg(1) == 0xC0);
        CHECK(emu.flagCF() == 0);
        CHECK(emu.flagOF() == 1);
    }
    {
        // rcl al,cl count==0 (cl=0): operand and ALL flags preserved.
        const std::vector<uint8_t> code = {
            0x48, 0xB8, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0xB9, 0x00, 0x00, 0x00, 0x00,
            0xD2, 0xD0,                     // rcl al, cl (cl=0 -> nop)
            0xC3,
        };
        X64Emu emu = makeMachine(code, kCode);
        const auto res = emu.run(kCode);
        CHECK(res.ok);
        CHECK(res.steps == 4);
        CHECK(emu.reg(1) == 0x80);
        CHECK(emu.flagCF() == 0);
        CHECK(emu.flagOF() == 0);
    }
    {
        // rcl rax,cl count==2 with CF=1 on 0x8000000000000000:
        // step1 -> rax=1,CF=1 (old msb); step2 -> rax=3,CF=0.
        // OF is undefined for count>1 (modeled 0).
        const std::vector<uint8_t> code = {
            0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80,
            0xB9, 0x02, 0x00, 0x00, 0x00,
            0xF9,                           // stc
            0x48, 0xD3, 0xD0,               // rcl rax, cl
            0xC3,
        };
        X64Emu emu = makeMachine(code, kCode);
        const auto res = emu.run(kCode);
        CHECK(res.ok);
        CHECK(res.steps == 5);
        CHECK(emu.reg(1) == 0x3);
        CHECK(emu.flagCF() == 0);
    }
    // (m2) shl/shr/sar r,cl with masked count == 0: dst AND all flags
    //      preserved. The lifter used to recompute ZF/SF/PF from the
    //      unchanged dst pattern (verified vs Unicorn `sar eax,cl`
    //      with cl&31==0 keeps the flags set by a prior cmp).
    {
        // mov eax,0x80000000 ; mov ecx,32 (cl&31==0) ; cmp eax,eax
        // (ZF=1,SF=0,PF=1,CF=0,OF=0) ; sar eax,cl -> count 0 -> all
        // flags preserved. The old code recomputed ZF=isZero(0x80000000)
        // =0 and SF=msb=1 — both wrong.
        const std::vector<uint8_t> code = {
            0xB8, 0x00, 0x00, 0x00, 0x80,   // mov eax, 0x80000000
            0xB9, 0x20, 0x00, 0x00, 0x00,   // mov ecx, 32
            0x39, 0xC0,                     // cmp eax, eax -> ZF=1
            0xD3, 0xF8,                     // sar eax, cl (count 0)
            0xC3,
        };
        X64Emu emu = makeMachine(code, kCode);
        const auto res = emu.run(kCode);
        CHECK(res.ok);
        CHECK(res.steps == 5);
        CHECK(emu.reg(1) == 0x80000000);   // rax
        CHECK(emu.flagZF() == 1);
        CHECK(emu.flagSF() == 0);
        CHECK(emu.flagPF() == 1);
        CHECK(emu.flagCF() == 0);
        CHECK(emu.flagOF() == 0);
    }
    // (m3) w16 shld/shrd count mask is 5 bits (0..31), not 4: count==16
    //      yields the source operand on both engines (verified vs
    //      Unicorn `shld bp,sp,0x10` -> bp=sp). imm16 previously masked
    //      to 0 (nop) under the wrong 4-bit mask.
    {
        // mov ebx,0xAAAA1111 ; mov edx,0xBBBB2222 ;
        // shld bx,dx,16 -> bx = dx = 0x2222, upper rbx preserved.
        const std::vector<uint8_t> code = {
            0xBB, 0x11, 0x11, 0xAA, 0xAA,   // mov ebx, 0xAAAA1111
            0xBA, 0x22, 0x22, 0xBB, 0xBB,   // mov edx, 0xBBBB2222
            0x66, 0x0F, 0xA4, 0xD3, 0x10,   // shld bx, dx, 16
            0xC3,
        };
        X64Emu emu = makeMachine(code, kCode);
        const auto res = emu.run(kCode);
        CHECK(res.ok);
        CHECK(res.steps == 4);
        CHECK(emu.reg(4) == 0xAAAA2222);  // rbx
    }
    {
        // shrd bx,dx,cl with cl=0x30 (cl&31==16) -> bx = dx.
        const std::vector<uint8_t> code = {
            0xBB, 0x11, 0x11, 0xAA, 0xAA,   // mov ebx, 0xAAAA1111
            0xBA, 0x22, 0x22, 0xBB, 0xBB,   // mov edx, 0xBBBB2222
            0xB9, 0x30, 0x00, 0x00, 0x00,   // mov ecx, 0x30
            0x66, 0x0F, 0xAD, 0xD3,         // shrd bx, dx, cl
            0xC3,
        };
        X64Emu emu = makeMachine(code, kCode);
        const auto res = emu.run(kCode);
        CHECK(res.ok);
        CHECK(res.steps == 5);
        CHECK(emu.reg(4) == 0xAAAA2222);  // rbx
    }
    // (m4) sar r/m8, imm with masked count > width (8): the result
    //      saturates to the sign bit, not 0 — the lifter treated any
    //      const count > w as a zero result (verified vs Unicorn
    //      `sar cl,0x18` on cl=0x87 -> 0xff, CF=msb=1).
    {
        // mov ecx,0x387 ; sar cl,0x18 (count 24 > 8) -> cl = 0xff,
        // CF = msb(cl)=1, SF=1, ZF=0, OF=0.
        const std::vector<uint8_t> code = {
            0xB9, 0x87, 0x03, 0x00, 0x00,   // mov ecx, 0x387
            0xC0, 0xF9, 0x18,               // sar cl, 0x18
            0xC3,
        };
        X64Emu emu = makeMachine(code, kCode);
        const auto res = emu.run(kCode);
        CHECK(res.ok);
        CHECK(res.steps == 3);
        CHECK((emu.reg(2) & 0xFF) == 0xFF);   // cl saturated to sign
        CHECK(emu.flagCF() == 1);             // sign bit keeps shifting out
        CHECK(emu.flagSF() == 1);
        CHECK(emu.flagZF() == 0);
        CHECK(emu.flagOF() == 0);
    }
    {
        // Positive operand: sar al,0x18 -> al = 0x00, CF = msb(al)=0.
        const std::vector<uint8_t> code = {
            0xB8, 0x07, 0x00, 0x00, 0x00,   // mov eax, 7
            0xC0, 0xF8, 0x18,               // sar al, 0x18
            0xC3,
        };
        X64Emu emu = makeMachine(code, kCode);
        const auto res = emu.run(kCode);
        CHECK(res.ok);
        CHECK(res.steps == 3);
        CHECK((emu.reg(1) & 0xFF) == 0x00);
        CHECK(emu.flagCF() == 0);
        CHECK(emu.flagSF() == 0);
    }
    // (l) ret imm16 (C2 08 00): pops BEFORE adding imm16 — the pushed
    //     haltPc must be fetched, not [rsp+0x20] garbage.
    {
        const std::vector<uint8_t> code = {
            0x48, 0xB8, 0x00, 0x00, 0xFF, 0x7F, 0x00,
            0x00, 0x00, 0x00,               // mov rax, haltPc (0x7fff0000)
            0x50,                           // push rax
            0xC2, 0x08, 0x00,               // ret 8
        };
        X64Emu emu = makeMachine(code, kCode);
        const auto res = emu.run(kCode);
        CHECK(res.ok);
        CHECK(res.steps == 3);
    }
}

// ---------------------------------------------------------------------------
// Test: execution trace + rewind — step forward, stepBack/rewind(n)/
// rewindTo restoring GPRs, EFLAGS pseudo-regs, an xmm register, memory
// stores, rip and steps. rdi is primed with kData via reset args.
// Layout (bytes):
//  0x10000 31 C0          xor eax, eax        rax=0, ZF=1
//  0x10002 48 FF C0       inc rax             rax=1
//  0x10005 66 0F 6E C0    movd xmm0, eax      xmm0 = 1
//  0x10009 48 89 07       mov [rdi], rax      [kData] = 1
//  0x1000C 48 83 C0 2A    add rax, 0x2a       rax=0x2b
//  0x10010 C3             ret                 -> halt sentinel
// ---------------------------------------------------------------------------
void testTraceRewind() {
    const std::vector<uint8_t> code = {
        0x31, 0xC0,
        0x48, 0xFF, 0xC0,
        0x66, 0x0F, 0x6E, 0xC0,
        0x48, 0x89, 0x07,
        0x48, 0x83, 0xC0, 0x2A,
        0xC3,
    };
    X64Emu emu = makeMachine(code, kCode);
    CHECK(!emu.tracing());
    CHECK(!emu.rewind(1));          // no trace -> false
    // rdi = kData (SysV arg0) so the store has a target. reset()
    // clears any trace, so startTrace comes after it.
    emu.reset(kCode, {kData});
    emu.startTrace(16);
    CHECK(emu.tracing());
    CHECK(emu.traceCapacity() == 16);

    for (int i = 0; i < 6; ++i) CHECK(emu.step() == 0);
    CHECK(emu.step() == 1);         // halt sentinel
    CHECK(emu.pc() == dc::kX64HaltPc);
    CHECK(emu.steps() == 6);
    CHECK(emu.traceSize() == 6);
    CHECK(emu.reg(1) == 0x2b);                    // rax
    CHECK(emu.regWide(0x4000)[0] == 1);           // xmm0 low
    uint64_t v = 0;
    CHECK(emu.read(kData, 8, v));
    CHECK(v == 1);

    // stepBack undoes ret (rsp restore + rip) -> pc at ret.
    CHECK(emu.stepBack());
    CHECK(emu.pc() == 0x10010);
    CHECK(emu.steps() == 5);
    CHECK(emu.reg(1) == 0x2b);
    // Undo add -> rax back to 1, flags restored.
    CHECK(emu.stepBack());
    CHECK(emu.pc() == 0x1000C);
    CHECK(emu.reg(1) == 1);
    // Undo mov [rdi],rax -> memory restored to zero bytes.
    CHECK(emu.stepBack());
    CHECK(emu.pc() == 0x10009);
    CHECK(emu.read(kData, 8, v));
    CHECK(v == 0);
    CHECK(emu.reg(1) == 1);
    // Undo movd -> xmm0 cleared.
    CHECK(emu.stepBack());
    CHECK(emu.pc() == 0x10005);
    CHECK(emu.regWide(0x4000)[0] == 0);
    // Undo inc -> rax = 0.
    CHECK(emu.stepBack());
    CHECK(emu.pc() == 0x10002);
    CHECK(emu.reg(1) == 0);
    // Undo xor -> entry state (regs were all zero anyway).
    CHECK(emu.stepBack());
    CHECK(emu.pc() == kCode);
    CHECK(emu.steps() == 0);
    CHECK(emu.traceSize() == 0);
    CHECK(!emu.rewind(1));
    CHECK(!emu.rewind(99));

    // Re-run forward; rewindTo lands in pre-instruction state.
    for (int i = 0; i < 4; ++i) CHECK(emu.step() == 0);   // through store
    CHECK(emu.pc() == 0x1000C);
    CHECK(emu.read(kData, 8, v));
    CHECK(v == 1);
    CHECK(emu.rewindTo(0x10009));
    CHECK(emu.pc() == 0x10009);
    CHECK(emu.steps() == 3);             // 3 insns completed before it
    CHECK(emu.read(kData, 8, v));
    CHECK(v == 0);                        // store undone
    CHECK(emu.reg(1) == 1);
    CHECK(!emu.rewindTo(0x9999));
    CHECK(emu.pc() == 0x10009);
    CHECK(emu.rewindTo(kCode));           // trace base
    CHECK(emu.pc() == kCode);
    CHECK(emu.steps() == 0);

    // Ring wraparound: capacity 2 keeps the newest records only; the
    // retained ring is still fully undoable (delta records are
    // self-contained) but cannot reach the dropped prefix.
    X64Emu emu2 = makeMachine(code, kCode);
    emu2.reset(kCode, {kData});
    emu2.startTrace(2);
    for (int i = 0; i < 4; ++i) CHECK(emu2.step() == 0);
    CHECK(emu2.traceSize() == 2);
    // Retained records: movd (pc 0x10005) + store (pc 0x10009).
    CHECK(emu2.rewind(2));
    CHECK(emu2.pc() == 0x10005);
    CHECK(emu2.steps() == 2);
    CHECK(emu2.reg(1) == 1);           // inc's record dropped; rax=1
                                      // is the correct pre-movd value
    CHECK(emu2.regWide(0x4000)[0] == 0);   // movd undone -> xmm0 = 0
    CHECK(emu2.read(kData, 8, v));
    CHECK(v == 0);                     // store undone
    CHECK(!emu2.rewind(1));            // empty trace now
}

}  // namespace

// ---------------------------------------------------------------------------
// Test: pcmpistri intrinsic (kIntrinsicPcmpistri = 21) — known-answer
// vectors through the real decode -> lift -> interpret path. pcmpistri
// xmm0, xmm1, imm = 66 0F 3A 63 C1 ib. Operand data staged through
// kData/kData+16 with movdqu loads.
// ---------------------------------------------------------------------------
void testPcmpistri() {
    // mov rax,kData / movdqu xmm0,[rax] / mov rax,kData+16 / movdqu
    // xmm1,[rax] / pcmpistri xmm0,xmm1,IB / ret
    const auto build = [](uint8_t ib) {
        return std::vector<uint8_t>{
            0x48, 0xB8, 0x00, 0x08, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
            0xF3, 0x0F, 0x6F, 0x00,
            0x48, 0xB8, 0x10, 0x08, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
            0xF3, 0x0F, 0x6F, 0x08,
            0x66, 0x0F, 0x3A, 0x63, 0xC1, ib,
            0xC3,
        };
    };
    const auto runCase = [&](uint8_t ib, uint64_t aLo, uint64_t aHi,
                             uint64_t bLo, uint64_t bHi) {
        X64Emu emu = makeMachine(build(ib), kCode);
        CHECK(emu.write(kData, 8, aLo));
        CHECK(emu.write(kData + 8, 8, aHi));
        CHECK(emu.write(kData + 16, 8, bLo));
        CHECK(emu.write(kData + 24, 8, bHi));
        const auto res = emu.run(kCode);
        if (!res.ok) {
            std::fprintf(stderr, "pcmpistri run failed: err=%s\n",
                         emu.lastError().c_str());
            ++failures;
        }
        return emu;
    };
    // "0123456789abcdef" in little-endian qwords.
    const uint64_t sLo = 0x3736353433323130ull, sHi = 0x6665646362613938ull;

    // equal-each (ctrl 0x08), identical non-null vectors: res2 all ones.
    {
        X64Emu emu = runCase(0x08, sLo, sHi, sLo, sHi);
        CHECK(emu.reg(2) == 0);          // lsb index scan -> bit 0
        CHECK(emu.reg(0x600) == 1);      // CF: res2 nonzero
        CHECK(emu.reg(0x603) == 1);      // OF: res2 bit 0
        CHECK(emu.reg(0x602) == 0);      // SF: no null in src1
        CHECK(emu.reg(0x601) == 0);      // ZF: no null in src2
    }
    // msb scan (ctrl 0x48): highest set bit of 0xFFFF -> 15.
    {
        X64Emu emu = runCase(0x48, sLo, sHi, sLo, sHi);
        CHECK(emu.reg(2) == 15);
    }
    // negative polarity (ctrl 0x18): complement of all-ones -> empty,
    // index 16, CF clear.
    {
        X64Emu emu = runCase(0x18, sLo, sHi, sLo, sHi);
        CHECK(emu.reg(2) == 16);
        CHECK(emu.reg(0x600) == 0);
    }
    // Null-truncated equal-each: src1 "abc efghijklmnop" (null at 3),
    // src2 "abcX fghijklmnp" (null at 4). Diagonal forcing: positions
    // 0-2 match, position 3 one-valid -> 0, positions 4+ both-invalid
    // -> 1. res2 = 0xFFF7; SF=ZF=1.
    {
        const uint64_t aLo = 0x6867666500636261ull, aHi = 0x706f6e6d6c6b6a69ull;
        const uint64_t bLo = 0x6867660058636261ull, bHi = 0x706f6e6d6c6b6a69ull;
        X64Emu emu = runCase(0x08, aLo, aHi, bLo, bHi);
        CHECK(emu.reg(2) == 0);
        CHECK(emu.reg(0x600) == 1);
        CHECK(emu.reg(0x602) == 1);      // SF: null in src1
        CHECK(emu.reg(0x601) == 1);      // ZF: null in src2
        // OF = res2 bit 0 = 1 (position 0 matched).
        CHECK(emu.reg(0x603) == 1);
    }
    // equal-any strchr shape (ctrl 0x00): src1 "q ...", src2
    // "abcq ..." — only bit 0 can set, and 'q' appears at b[3].
    {
        // Hardware-verified: result bits index SECOND-operand
        // positions — 'q' sits at position 3 of src2, so rcx = 3 and
        // res2 bit 0 is clear (src2[0] = 'a' matches nothing).
        X64Emu emu = runCase(0x00, 0x71, 0, 0x71636261, 0);
        CHECK(emu.reg(2) == 3);
        CHECK(emu.reg(0x600) == 1);
        CHECK(emu.reg(0x603) == 0);
        CHECK(emu.reg(0x602) == 1);
        CHECK(emu.reg(0x601) == 1);
    }
    // equal-any miss: needle byte absent from the haystack -> res2
    // empty, index 16, CF clear.
    {
        X64Emu emu = runCase(0x00, 0x7A, 0, 0x71636261, 0);  // 'z'
        CHECK(emu.reg(2) == 16);
        CHECK(emu.reg(0x600) == 0);
    }
    // msb scan of the hit case pins the invalid-pair forcing: positions
    // 4-15 of src2 are invalid zeros and positions 1-15 of src1 are
    // invalid zeros — if zero==zero invalid pairs falsely matched, the
    // msb would be 15 instead of 3.
    {
        X64Emu emu = runCase(0x40, 0x71, 0, 0x71636261, 0);
        CHECK(emu.reg(2) == 3);
    }
    // Reversed operands pin the orientation beyond doubt: haystack in
    // src1, needle in src2 — the result indexes the needle positions,
    // so only bit 0 sets (src2[0] = 'q' appears in the haystack).
    {
        X64Emu emu = runCase(0x00, 0x71636261, 0, 0x71, 0);
        CHECK(emu.reg(2) == 0);
        CHECK(emu.reg(0x603) == 1);   // OF = res2 bit 0 = 1
    }
}

// pslldq by exactly 8 bytes exercises the 64-bit zero half of the lane
// shift concat. Execution already evaluated immediates as 64-bit values;
// this pins the architectural boundary while the backend/emission tests
// pin the explicit metadata needed by print-time width proof.
void testSimdByteShiftWidth() {
    const uint64_t pattern = 0x1122334455667788ull;
    const std::vector<uint8_t> code = {
        0x48, 0xB8, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11,
        0x66, 0x48, 0x0F, 0x6E, 0xD0,       // movq xmm2, rax
        0x66, 0x0F, 0x73, 0xFA, 0x08,       // pslldq xmm2, 8
        0x48, 0xB8, 0x00, 0x08, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xF3, 0x0F, 0x7F, 0x10,             // movdqu [rax], xmm2
        0xC3,
    };
    X64Emu emu = makeMachine(code, kCode);
    const auto res = emu.run(kCode);
    CHECK(res.ok);
    if (!res.ok) {
        std::fprintf(stderr, "pslldq run failed: err=%s\n",
                     emu.lastError().c_str());
        return;
    }
    uint64_t lo = 0, hi = 0;
    CHECK(emu.read(kData, 8, lo));
    CHECK(emu.read(kData + 8, 8, hi));
    CHECK(lo == 0);
    CHECK(hi == pattern);
    const auto x2 = emu.regWide(0x4002);
    CHECK(x2.size() >= 2);
    CHECK(x2[0] == 0);
    CHECK(x2[1] == pattern);
}

// pcmpistrm xmm0, xmm1, imm = 66 0F 3A 62 C1 ib. Same matrix and flags
// as pcmpistri, but the result is a bit/byte mask written to xmm0; ecx
// is architecturally untouched.
void testPcmpistrm() {
    const auto build = [](uint8_t ib) {
        return std::vector<uint8_t>{
            0x48, 0xB8, 0x00, 0x08, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
            0xF3, 0x0F, 0x6F, 0x00,
            0x48, 0xB8, 0x10, 0x08, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
            0xF3, 0x0F, 0x6F, 0x08,
            0xB9, 0x55, 0x00, 0x00, 0x00,   // mov ecx, 0x55
            0x66, 0x0F, 0x3A, 0x62, 0xC1, ib,
            0xC3,
        };
    };
    const auto runCase = [&](uint8_t ib, uint64_t aLo, uint64_t aHi,
                             uint64_t bLo, uint64_t bHi) {
        X64Emu emu = makeMachine(build(ib), kCode);
        CHECK(emu.write(kData, 8, aLo));
        CHECK(emu.write(kData + 8, 8, aHi));
        CHECK(emu.write(kData + 16, 8, bLo));
        CHECK(emu.write(kData + 24, 8, bHi));
        const auto res = emu.run(kCode);
        if (!res.ok) {
            std::fprintf(stderr, "pcmpistrm run failed: err=%s\n",
                         emu.lastError().c_str());
            ++failures;
        }
        return emu;
    };

    // Needle 'q' in src1 hits byte 3 of src2 "abcq": bit-mask output is
    // IntRes2 == 1<<3 zero-extended into xmm0, while ecx keeps 0x55.
    {
        X64Emu emu = runCase(0x02, 0x71, 0, 0x71636261, 0);
        const auto x0 = emu.regWide(0x4000);
        CHECK(x0.size() >= 2);
        CHECK(x0[0] == 8);
        CHECK(x0[1] == 0);
        CHECK(emu.reg(2) == 0x55);
        CHECK(emu.reg(0x600) == 1);   // CF: IntRes2 nonzero
        CHECK(emu.reg(0x603) == 0);   // OF: result bit 0 is clear
        CHECK(emu.reg(0x602) == 1);   // SF: src1 is null-terminated
        CHECK(emu.reg(0x601) == 1);   // ZF: src2 is null-terminated
    }
    // imm[6]=1 expands result bits to byte lanes: only byte 3 is 0xff.
    {
        X64Emu emu = runCase(0x42, 0x71, 0, 0x71636261, 0);
        const auto x0 = emu.regWide(0x4000);
        CHECK(x0.size() >= 2);
        CHECK(x0[0] == 0x00000000ff000000ull);
        CHECK(x0[1] == 0);
        CHECK(emu.reg(2) == 0x55);
    }
    // Miss negative control: empty IntRes2 writes a zero mask and CF=0.
    {
        X64Emu emu = runCase(0x02, 0x7A, 0, 0x71636261, 0);  // 'z'
        const auto x0 = emu.regWide(0x4000);
        CHECK(x0.size() >= 2);
        CHECK(x0[0] == 0);
        CHECK(x0[1] == 0);
        CHECK(emu.reg(0x600) == 0);
    }
}

// Regression test for x87 fprem (truncating quotient via fmod) vs fprem1
// (IEEE-754 round-to-nearest-even quotient via remainder).
void testX87Fprem1() {
    auto runOp = [](uint8_t opByte) -> uint64_t {
        const std::vector<uint8_t> code = {
            0xDD, 0x07,        // fld qword ptr [rdi]   ; st(0) = 3.0
            0xDD, 0x06,        // fld qword ptr [rsi]   ; st(0) = 5.0, st(1) = 3.0
            0xD9, opByte,      // fprem (F8) or fprem1 (F5)
            0xDD, 0x1A,        // fstp qword ptr [rdx]
            0xC3,              // ret
        };
        X64Emu emu = makeMachine(code, kCode);
        const uint64_t threeBits = 0x4008000000000000ull;  // 3.0
        const uint64_t fiveBits  = 0x4014000000000000ull;  // 5.0
        CHECK(emu.write(kData, 8, threeBits));
        CHECK(emu.write(kData + 8, 8, fiveBits));
        const auto res = emu.run(kCode, {kData, kData + 8, kData + 16});
        CHECK(res.ok);
        uint64_t outBits = 0;
        CHECK(emu.read(kData + 16, 8, outBits));
        return outBits;
    };
    // fprem(5.0, 3.0) = 2.0 (0x4000000000000000)
    CHECK(runOp(0xF8) == 0x4000000000000000ull);
    // fprem1(5.0, 3.0) = -1.0 (0xBFF0000000000000)
    CHECK(runOp(0xF5) == 0xBFF0000000000000ull);
}

int main() {
    testAluBranchCall();
    testArgsAndStack();
    testScalarFp();
    testPackedInt();
    testDiv();
    testDivDE();
    testStopConditions();
    testFixedBugs();
    testPcmpistri();
    testPcmpistrm();
    testSimdByteShiftWidth();
    testTraceRewind();
    testX87Fprem1();
    if (failures == 0) {
        std::printf("x64_interp_tests: all checks passed\n");
        return 0;
    }
    std::printf("x64_interp_tests: %d check(s) failed\n", failures);
    return 1;
}
