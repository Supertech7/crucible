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
    // Trap-handler clobbers beyond the argument registers: t0..t6 — the
    // same set collectStmtDefs unions with a0..a7 for Syscall defs.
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

const ArchInfo* archById(ArchId id) {
    switch (id) {
        case ArchId::RV32: return &rv32Info();
        case ArchId::RV64: return &rv64Arch();
        default: return nullptr;  // X86/X64/ARM/AARCH64/SLEIGH: TBD
    }
}

}  // namespace dc
