#include "dc/arch.hpp"

#include "dc/ir.hpp"

namespace dc {

namespace {

// Integer register ABI names — identical to the table in regName()
// (src/ir.cpp). FP names follow the same psABI mapping regName uses:
// f0-f7=ft0-7, f8-f9=fs0-1, f10-f17=fa0-7, f18-f27=fs2-11, f28-f31=ft8-11.
std::string rvFpName(uint32_t idx) {
    if (idx < 8) return "ft" + std::to_string(idx);
    if (idx < 10) return "fs" + std::to_string(idx - 8);
    if (idx < 18) return "fa" + std::to_string(idx - 10);
    if (idx < 28) return "fs" + std::to_string(idx - 16);
    return "ft" + std::to_string(idx - 20);
}

RegisterFile buildRv32Regs() {
    static const char* kIntNames[32] = {
        "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2",
        "s0",   "s1", "a0", "a1", "a2", "a3", "a4", "a5",
        "a6",   "a7", "s2", "s3", "s4", "s5", "s6", "s7",
        "s8",   "s9", "s10", "s11", "t3", "t4", "t5", "t6",
    };
    RegisterFile file;
    file.entries.reserve(64);
    for (uint32_t i = 0; i < 32; ++i)
        file.entries.push_back({i, kIntNames[i], false});
    for (uint32_t i = 0; i < rv::FP_COUNT; ++i)
        file.entries.push_back({rv::fpRegAt(i), rvFpName(i), true});
    file.buildIndex();
    return file;
}

CallingConv buildRv32Conv() {
    CallingConv conv;
    for (uint32_t r = rv::A0; r <= rv::A7; ++r) conv.intArgRegs.push_back(r);
    for (uint32_t r = rv::FA0; r <= rv::FA7; ++r) conv.fpArgRegs.push_back(r);
    conv.retReg = rv::A0;
    conv.fpRetReg = rv::FA0;
    conv.stackPointer = rv::SP;
    conv.framePointer = rv::S0;
    conv.linkRegister = rv::RA;
    conv.zeroReg = rv::X0;
    conv.intRegCount = 32;
    conv.fpRegCount = rv::FP_COUNT;
    conv.variadic = false;
    // Ordinary psABI scratch/temporary registers exposed through the arch
    // descriptor; syscall effects are not derived from this list.
    for (uint32_t r = rv::T0; r <= rv::T2; ++r) conv.scratchRegs.push_back(r);
    for (uint32_t r = rv::T3; r <= rv::T6; ++r) conv.scratchRegs.push_back(r);

    // Integer caller-saved: ra, t0-t2, a0-a7, t3-t6 — exactly the id ranges
    // isCallerSaved() tests in src/ir.cpp. Callee-saved: sp, s0-s11.
    conv.callerSaved.insert(rv::RA);
    for (uint32_t r = rv::T0; r <= rv::T2; ++r) conv.callerSaved.insert(r);
    for (uint32_t r = rv::A0; r <= rv::A7; ++r) conv.callerSaved.insert(r);
    for (uint32_t r = rv::T3; r <= rv::T6; ++r) conv.callerSaved.insert(r);
    conv.calleeSaved.insert(rv::SP);
    conv.calleeSaved.insert(rv::S0);
    conv.calleeSaved.insert(rv::S1);
    for (uint32_t r = rv::S2; r <= rv::S11; ++r) conv.calleeSaved.insert(r);

    // FP: caller-saved unless the psABI index is fs0/fs1 (f8-f9) or
    // fs2-fs11 (f18-f27); the callee-saved set is exactly that complement,
    // mirroring the index tests in isCallerSaved/isCalleeSaved.
    for (uint32_t i = 0; i < rv::FP_COUNT; ++i) {
        const uint32_t id = rv::fpRegAt(i);
        const bool fpCalleeSaved = (i >= 8 && i < 10) || (i >= 18 && i < 28);
        if (fpCalleeSaved)
            conv.calleeSaved.insert(id);
        else
            conv.callerSaved.insert(id);
    }
    conv.buildMasks();
    return conv;
}

const ArchInfo& rv32Info() {
    static const ArchInfo kRv32 = [] {
        ArchInfo a;
        a.id = ArchId::RV32;
        a.addrBits = 32;
        a.name = "rv32";
        a.regs = buildRv32Regs();
        a.conv = buildRv32Conv();
        return a;
    }();
    return kRv32;
}

}  // namespace

const ArchInfo& rv32Arch() { return rv32Info(); }

const ArchInfo& rv64Arch() {
    static const ArchInfo kRv64 = [] {
        ArchInfo a;
        a.id = ArchId::RV64;
        a.addrBits = 64;
        a.name = "rv64";
        // Identical register file and calling convention to RV32: the
        // psABI assigns the same x0..x31 roles and a0..a7/fa0..fa7 argument
        // registers; only the data width (addrBits) differs.
        a.regs = buildRv32Regs();
        a.conv = buildRv32Conv();
        return a;
    }();
    return kRv64;
}

// ---------------------------------------------------------------------------
// x86-64 (System V AMD64 psABI) descriptor for the dc_x86 backend.
// ---------------------------------------------------------------------------

namespace {

// GPR register ids follow the Zydis GPR64 enum order (see arch.hpp).
constexpr uint32_t kX64Rax = 1;
constexpr uint32_t kX64Rcx = 2;
constexpr uint32_t kX64Rdx = 3;
constexpr uint32_t kX64Rbx = 4;
constexpr uint32_t kX64Rsp = 5;
constexpr uint32_t kX64Rbp = 6;
constexpr uint32_t kX64Rsi = 7;
constexpr uint32_t kX64Rdi = 8;
constexpr uint32_t kX64R8 = 9;
constexpr uint32_t kX64R9 = 10;
constexpr uint32_t kX64R10 = 11;
constexpr uint32_t kX64R11 = 12;
constexpr uint32_t kX64R12 = 13;
constexpr uint32_t kX64R15 = 16;
constexpr uint32_t kX64Xmm0 = 0x4000;
constexpr uint32_t kX64Xmm15 = 0x400F;

RegisterFile buildX64Regs() {
    static const char* kGprNames[16] = {
        "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
        "r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15",
    };
    RegisterFile file;
    file.entries.reserve(32);
    for (uint32_t i = 0; i < 16; ++i)
        file.entries.push_back({i + 1, kGprNames[i], false});
    for (uint32_t i = 0; i < 16; ++i)
        file.entries.push_back({kX64Xmm0 + i, "xmm" + std::to_string(i), true});
    file.buildIndex();
    return file;
}

CallingConv buildX64Conv() {
    CallingConv conv;
    // System V AMD64: integer args rdi, rsi, rdx, rcx, r8, r9; FP/SSE args
    // xmm0..xmm7 as an independent sequence.
    conv.intArgRegs = {kX64Rdi, kX64Rsi, kX64Rdx, kX64Rcx, kX64R8, kX64R9};
    for (uint32_t i = 0; i < 8; ++i) conv.fpArgRegs.push_back(kX64Xmm0 + i);
    conv.retReg = kX64Rax;
    conv.fpRetReg = kX64Xmm0;
    conv.stackPointer = kX64Rsp;
    conv.framePointer = kX64Rbp;
    conv.linkRegister = 0;   // x86 has no link register (call pushes retaddr)
    conv.zeroReg = 0;        // no hard-wired zero register; id 0 unused
    conv.intRegCount = 16;
    conv.fpRegCount = 16;
    conv.variadic = false;

    // SysV caller-saved GPRs: rax, rcx, rdx, rsi, rdi, r8-r11. All XMM
    // registers are volatile in the SysV psABI.
    conv.callerSaved.insert(kX64Rax);
    conv.callerSaved.insert(kX64Rcx);
    conv.callerSaved.insert(kX64Rdx);
    conv.callerSaved.insert(kX64Rsi);
    conv.callerSaved.insert(kX64Rdi);
    for (uint32_t r = kX64R8; r <= kX64R11; ++r) conv.callerSaved.insert(r);
    for (uint32_t i = 0; i < 16; ++i)
        conv.callerSaved.insert(kX64Xmm0 + i);
    // Callee-saved: rbx, rsp, rbp, r12-r15.
    conv.calleeSaved.insert(kX64Rbx);
    conv.calleeSaved.insert(kX64Rsp);
    conv.calleeSaved.insert(kX64Rbp);
    for (uint32_t r = kX64R12; r <= kX64R15; ++r) conv.calleeSaved.insert(r);
    conv.buildMasks();
    return conv;
}

}  // namespace

const ArchInfo& x64Arch() {
    static const ArchInfo kX64 = [] {
        ArchInfo a;
        a.id = ArchId::X64;
        a.addrBits = 64;
        a.name = "x64";
        a.regs = buildX64Regs();
        a.conv = buildX64Conv();
        return a;
    }();
    return kX64;
}

// ---------------------------------------------------------------------------
// AArch64 (ARMv8-A AAPCS64) descriptor for the dc_arm backend.
// ---------------------------------------------------------------------------

namespace {

// Integer register ids: x0..x30 -> 1..31, xzr -> 32, sp -> 33 (see
// arch.hpp). FP/SIMD ids: v0..v31 -> 0x4000..0x401F.
constexpr uint32_t kA64X0 = 1;    // x0 .. x30 -> 1..31
constexpr uint32_t kA64Xzr = 32;
constexpr uint32_t kA64Sp = 33;
constexpr uint32_t kA64V0 = 0x4000;

RegisterFile buildArm64Regs() {
    RegisterFile file;
    file.entries.reserve(33 + 32);
    for (uint32_t i = 0; i < 31; ++i)
        file.entries.push_back({kA64X0 + i, "x" + std::to_string(i), false});
    file.entries.push_back({kA64Xzr, "xzr", false});
    file.entries.push_back({kA64Sp, "sp", false});
    for (uint32_t i = 0; i < 32; ++i)
        file.entries.push_back({kA64V0 + i, "v" + std::to_string(i), true});
    file.buildIndex();
    return file;
}

CallingConv buildArm64Conv() {
    CallingConv conv;
    // AAPCS64: integer args x0..x7, FP/SIMD args v0..v7 (independent
    // sequences), return x0 / v0.
    for (uint32_t i = 0; i < 8; ++i) {
        conv.intArgRegs.push_back(kA64X0 + i);       // x0..x7 -> 1..8
        conv.fpArgRegs.push_back(kA64V0 + i);         // v0..v7
    }
    conv.retReg = kA64X0;          // x0
    conv.fpRetReg = kA64V0;        // v0
    conv.stackPointer = kA64Sp;
    conv.framePointer = kA64X0 + 29;  // x29 -> 30
    conv.linkRegister = kA64X0 + 30;  // x30 -> 31
    conv.zeroReg = kA64Xzr;
    conv.intRegCount = 33;         // x0..x30 + xzr + sp
    conv.fpRegCount = 32;
    conv.variadic = false;

    // Caller-saved ints: x0..x18 (args + temporaries incl. x16/x17 IP
    // regs) and x30 (link register — bl clobbers it). Callee-saved:
    // x19..x29 and sp. xzr belongs to neither set (hard-wired zero).
    for (uint32_t r = kA64X0; r <= kA64X0 + 18; ++r)
        conv.callerSaved.insert(r);
    conv.callerSaved.insert(kA64X0 + 30);  // x30
    for (uint32_t r = kA64X0 + 19; r <= kA64X0 + 29; ++r)
        conv.calleeSaved.insert(r);
    conv.calleeSaved.insert(kA64Sp);
    // Ordinary caller-saved temporary registers exposed through the arch
    // descriptor; this is not an svc/brk clobber model.
    for (uint32_t r = kA64X0 + 8; r <= kA64X0 + 18; ++r)
        conv.scratchRegs.push_back(r);

    // FP/SIMD: AAPCS64 makes v8..v15's low 64 bits callee-saved in
    // non-variadic calls; the v1 decoder rejects FP entirely, so keep the
    // conservative choice — every v reg caller-saved.
    for (uint32_t i = 0; i < 32; ++i) conv.callerSaved.insert(kA64V0 + i);
    conv.buildMasks();
    return conv;
}

}  // namespace

const ArchInfo& arm64Arch() {
    static const ArchInfo kA64 = [] {
        ArchInfo a;
        a.id = ArchId::AARCH64;
        a.addrBits = 64;
        a.name = "arm64";
        a.regs = buildArm64Regs();
        a.conv = buildArm64Conv();
        return a;
    }();
    return kA64;
}

// ---------------------------------------------------------------------------
// IA-32 (x86-32) descriptor for the dc_x86 32-bit slice.
// ---------------------------------------------------------------------------

namespace {

RegisterFile buildX86Regs() {
    static const char* kGprNames[8] = {
        "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi",
    };
    RegisterFile file;
    file.entries.reserve(16);
    for (uint32_t i = 0; i < 8; ++i)
        file.entries.push_back({i + 1, kGprNames[i], false});
    for (uint32_t i = 0; i < 8; ++i)
        file.entries.push_back({kX64Xmm0 + i, "xmm" + std::to_string(i), true});
    file.buildIndex();
    return file;
}

CallingConv buildX86Conv() {
    CallingConv conv;
    // cdecl/stdcall pass arguments on the stack; return in eax / xmm0.
    conv.retReg = kX64Rax;
    conv.fpRetReg = kX64Xmm0;
    conv.stackPointer = kX64Rsp;
    conv.framePointer = kX64Rbp;
    conv.linkRegister = 0;
    conv.zeroReg = 0;
    conv.intRegCount = 8;
    conv.fpRegCount = 8;
    conv.variadic = false;

    // Caller-saved: eax, ecx, edx, xmm0..xmm7.
    conv.callerSaved.insert(kX64Rax);
    conv.callerSaved.insert(kX64Rcx);
    conv.callerSaved.insert(kX64Rdx);
    for (uint32_t i = 0; i < 8; ++i)
        conv.callerSaved.insert(kX64Xmm0 + i);
    // Callee-saved: ebx, esp, ebp, esi, edi.
    conv.calleeSaved.insert(kX64Rbx);
    conv.calleeSaved.insert(kX64Rsp);
    conv.calleeSaved.insert(kX64Rbp);
    conv.calleeSaved.insert(kX64Rsi);
    conv.calleeSaved.insert(kX64Rdi);
    conv.buildMasks();
    return conv;
}

// ---------------------------------------------------------------------------
// ARM32 (AAPCS32) descriptor for the dc_arm 32-bit / Thumb-2 slice.
// ---------------------------------------------------------------------------

constexpr uint32_t kA32R0 = 1;    // r0..r12 -> 1..13
constexpr uint32_t kA32Sp = 14;
constexpr uint32_t kA32Lr = 15;
constexpr uint32_t kA32Pc = 16;

RegisterFile buildArm32Regs() {
    RegisterFile file;
    file.entries.reserve(16);
    for (uint32_t i = 0; i < 13; ++i)
        file.entries.push_back({kA32R0 + i, "r" + std::to_string(i), false});
    file.entries.push_back({kA32Sp, "sp", false});
    file.entries.push_back({kA32Lr, "lr", false});
    file.entries.push_back({kA32Pc, "pc", false});
    file.buildIndex();
    return file;
}

CallingConv buildArm32Conv() {
    CallingConv conv;
    // AAPCS32: integer args r0..r3, return r0.
    for (uint32_t i = 0; i < 4; ++i)
        conv.intArgRegs.push_back(kA32R0 + i);
    conv.retReg = kA32R0;
    conv.fpRetReg = 0;
    conv.stackPointer = kA32Sp;
    conv.framePointer = kA32R0 + 11;  // r11
    conv.linkRegister = kA32Lr;
    conv.zeroReg = 0;
    conv.intRegCount = 16;
    conv.fpRegCount = 0;
    conv.variadic = false;

    // Caller-saved: r0..r3, r12 (IP), lr. Callee-saved: r4..r11, sp.
    for (uint32_t r = kA32R0; r <= kA32R0 + 3; ++r)
        conv.callerSaved.insert(r);
    conv.callerSaved.insert(kA32R0 + 12);  // r12
    conv.callerSaved.insert(kA32Lr);
    for (uint32_t r = kA32R0 + 4; r <= kA32R0 + 11; ++r)
        conv.calleeSaved.insert(r);
    conv.calleeSaved.insert(kA32Sp);
    conv.scratchRegs.push_back(kA32R0 + 12);
    conv.buildMasks();
    return conv;
}

}  // namespace

const ArchInfo& x86Arch() {
    static const ArchInfo kX86 = [] {
        ArchInfo a;
        a.id = ArchId::X86;
        a.addrBits = 32;
        a.name = "x86";
        a.regs = buildX86Regs();
        a.conv = buildX86Conv();
        return a;
    }();
    return kX86;
}

const ArchInfo& arm32Arch() {
    static const ArchInfo kArm32 = [] {
        ArchInfo a;
        a.id = ArchId::ARM;
        a.addrBits = 32;
        a.name = "arm32";
        a.regs = buildArm32Regs();
        a.conv = buildArm32Conv();
        return a;
    }();
    return kArm32;
}

const ArchInfo* archById(ArchId id) {
    switch (id) {
        case ArchId::RV32: return &rv32Info();
        case ArchId::RV64: return &rv64Arch();
        case ArchId::X86: return &x86Arch();
        case ArchId::X64: return &x64Arch();
        case ArchId::ARM: return &arm32Arch();
        case ArchId::AARCH64: return &arm64Arch();
        default: return nullptr;  // SLEIGH: TBD
    }
}

}  // namespace dc
