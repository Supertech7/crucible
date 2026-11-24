#pragma once

// Architecture abstraction foundation (BUILD_PLAN Phase 0, Workstream 2).
//
// This header is DATA-ONLY: it describes an architecture's register file and
// calling convention so later slices can migrate hardcoded `rv::*` queries in
// passes/emit to an injected `const ArchInfo&`. No decode/lift/format hooks
// live here yet — those arrive with the IArchBackend work.
//
// Register-id scheme (unchanged from ir.hpp): integer architectural
// registers keep the IR numbering 0..31 for RV32 (x0..t6); the FP register
// file lives in its own id range starting at 0x4000 (f0..f31 -> 0x4000..0x401F,
// fa0..fa7 -> 0x400A..0x4011). Ids outside the architectural file —
// frame slots 0x100+, CSE temporaries 0x1000+, SSA splits 0x2000+ — are
// pseudo-registers, not described by RegisterFile, and every predicate
// returns false for them (matching isCallerSaved/isArgReg today).

#include <cstdint>
#include <string>
#include <unordered_set>
#include <vector>

namespace dc {

// Universal address type going forward. RV32 wraps at 32 bits; RV64/X64
// use the full width. maskAddr() applies the per-arch wrap.
using Addr = uint64_t;

// Supported/planned backends (BUILD_PLAN Phase 2 ordering:
// RV32 -> RV64 -> x86/x86-64 -> ARM/AArch64, plus the Tier-2 SLEIGH bridge).
// Only RV32 has a descriptor today; archById() returns nullptr for the rest.
enum class ArchId : uint8_t {
    RV32,     // implemented (this header's only live descriptor)
    RV64,     // planned Tier-1
    X86,      // planned Tier-1
    X64,      // planned Tier-1
    ARM,      // planned Tier-1 (ARMv7/Thumb-2)
    AARCH64,  // planned Tier-1 (ARMv8/v9)
    SLEIGH,   // planned Tier-2 (libsla adapter)
};

// One architectural register: its IR id, ABI spelling ("a0", "fa3", ...),
// and which register file it belongs to.
struct RegisterInfo {
    uint32_t id = 0;
    std::string name;
    bool isFp = false;
};

// The architectural register file of an ArchInfo. Entries are sorted by id;
// find() returns nullptr for ids not in the file (pseudo-registers, other
// architectures' ids). RV32 holds 64 entries: 32 integer + 32 FP.
struct RegisterFile {
    std::vector<RegisterInfo> entries;

    const RegisterInfo* find(uint32_t id) const {
        for (const auto& r : entries)
            if (r.id == id) return &r;
        return nullptr;
    }
    // True when id names an FP-file register (f0.. on RV32). Pseudo-register
    // ids are never members, so this is false for them.
    bool isFp(uint32_t id) const {
        const RegisterInfo* r = find(id);
        return r && r->isFp;
    }
    // True when id names an integer-file register. Replaces the
    // `r < 32`-style "architectural integer register" tests (pseudo-register
    // ids are >= 0x100 and never members).
    bool isInt(uint32_t id) const {
        const RegisterInfo* r = find(id);
        return r && !r->isFp;
    }
    // Index of an FP-file register within the FP sequence (rv::fpRegIndex
    // equivalent); SIZE_MAX when id is not an FP register.
    size_t fpRegIndex(uint32_t id) const {
        if (!isFp(id)) return static_cast<size_t>(-1);
        size_t n = 0;
        for (const auto& r : entries) {
            if (!r.isFp) continue;
            if (r.id == id) return n;
            ++n;
        }
        return static_cast<size_t>(-1);
    }
    // Id of the i-th FP-file entry (ABI order of `entries`); 0 when out of
    // range. Replaces rv::fpRegAt for descriptor-driven code.
    uint32_t fpRegAt(size_t i) const {
        size_t n = 0;
        for (const auto& r : entries) {
            if (!r.isFp) continue;
            if (n == i) return r.id;
            ++n;
        }
        return 0;
    }
    // All FP-file register ids in file order — replaces `for (r = rv::F0;
    // r <= rv::F31; ++r)` loops over the contiguous RV32 FP id range.
    std::vector<uint32_t> fpIds() const {
        std::vector<uint32_t> out;
        for (const auto& r : entries)
            if (r.isFp) out.push_back(r.id);
        return out;
    }
    // All integer-file register ids in file order.
    std::vector<uint32_t> intIds() const {
        std::vector<uint32_t> out;
        for (const auto& r : entries)
            if (!r.isFp) out.push_back(r.id);
        return out;
    }
    size_t size() const { return entries.size(); }
    bool empty() const { return entries.empty(); }
};

// What passes/emit hardcode today via isCallerSaved/isCalleeSaved/isArgReg/
// argRegIndex/isFpReg/isFpArgReg. All sets contain ONLY architectural ids;
// pseudo-register ids are never members, so the predicates below return
// false for them exactly as the free functions in ir.cpp do.
struct CallingConv {
    // Integer argument registers in ABI order (RV32: a0..a7 = ids 10..17).
    std::vector<uint32_t> intArgRegs;
    // FP argument registers in ABI order (RV32: fa0..fa7 = ids 0x400A..0x4011),
    // an independent sequence from intArgRegs per the psABI.
    std::vector<uint32_t> fpArgRegs;
    uint32_t retReg = 0;        // integer return register (a0 = 10)
    uint32_t fpRetReg = 0;      // FP return register (fa0 = 0x400A)
    uint32_t stackPointer = 0;  // sp  (RV32: 2)
    uint32_t framePointer = 0;  // fp/s0 (RV32: 8)
    uint32_t linkRegister = 0;  // ra  (RV32: 1)
    uint32_t zeroReg = 0;       // hard-wired zero register (RV32: x0 = 0)
    uint32_t intRegCount = 0;   // architectural integer registers (32)
    uint32_t fpRegCount = 0;    // architectural FP registers (32; 0 = none)
    bool variadic = false;      // callee may consume a varargs save area

    // Scratch registers clobbered by trap handlers (ecall/ebreak) in
    // addition to intArgRegs. RV32: t0..t6 — the IR's Syscall def model is
    // intArgRegs U scratchRegs (a0..a7 + t0..t6). Empty = no extra clobbers.
    std::vector<uint32_t> scratchRegs;

    bool isScratchReg(uint32_t reg) const {
        for (uint32_t r : scratchRegs)
            if (r == reg) return true;
        return false;
    }

    // Exact caller/callee-saved membership, mirroring src/ir.cpp:
    //   caller-saved ints : ra, t0-t2, a0-a7, t3-t6
    //   callee-saved ints : sp, s0-s11
    //   caller-saved FP   : all f regs except fs0-fs1 (f8-f9) and
    //                       fs2-fs11 (f18-f27)
    //   callee-saved FP   : fs0-fs1 and fs2-fs11 only
    // x0 (id 0) belongs to neither set, as today.
    std::unordered_set<uint32_t> callerSaved;
    std::unordered_set<uint32_t> calleeSaved;

    bool isCallerSaved(uint32_t reg) const {
        return callerSaved.find(reg) != callerSaved.end();
    }
    bool isCalleeSaved(uint32_t reg) const {
        return calleeSaved.find(reg) != calleeSaved.end();
    }
    // Integer argument registers only (mirrors isArgReg).
    bool isArgReg(uint32_t reg) const {
        for (uint32_t r : intArgRegs)
            if (r == reg) return true;
        return false;
    }
    // FP argument registers only (mirrors rv::isFpArgReg).
    bool isFpArgReg(uint32_t reg) const {
        for (uint32_t r : fpArgRegs)
            if (r == reg) return true;
        return false;
    }
    // Sets index (0..n-1) and returns true when reg is an integer arg reg.
    bool argRegIndex(uint32_t reg, int& index) const {
        for (size_t i = 0; i < intArgRegs.size(); ++i)
            if (intArgRegs[i] == reg) {
                index = static_cast<int>(i);
                return true;
            }
        return false;
    }
    // Sets index (0..n-1) and returns true when reg is an FP arg reg.
    bool fpArgRegIndex(uint32_t reg, int& index) const {
        for (size_t i = 0; i < fpArgRegs.size(); ++i)
            if (fpArgRegs[i] == reg) {
                index = static_cast<int>(i);
                return true;
            }
        return false;
    }
    // ABI-order lookup by slot index. Slots past the declared sequence fall
    // back to first+j — reproducing the contiguous RV32 id arithmetic
    // (`rv::A0 + j`, `rv::fpArgRegAt(j)`) for hand-built IR that carries
    // more argument slots than the ABI sequence declares.
    uint32_t intArgRegAt(int i) const {
        if (i < 0) return 0;
        if (static_cast<size_t>(i) < intArgRegs.size())
            return intArgRegs[static_cast<size_t>(i)];
        return intArgRegs.empty() ? 0u
                                  : intArgRegs.front() + static_cast<uint32_t>(i);
    }
    uint32_t fpArgRegAt(int i) const {
        if (i < 0) return 0;
        if (static_cast<size_t>(i) < fpArgRegs.size())
            return fpArgRegs[static_cast<size_t>(i)];
        return fpArgRegs.empty() ? 0u
                                 : fpArgRegs.front() + static_cast<uint32_t>(i);
    }
};

// Static description of one architecture. Data-only in this slice:
// decode/lift/formatInsn hooks are deliberately absent — they belong to the
// IArchBackend interface (Phase 2) once lifters are per-arch.
struct ArchInfo {
    ArchId id = ArchId::RV32;
    uint8_t addrBits = 32;      // address-space width; RV32 = 32, RV64/X64 = 64
    std::string name;           // backend tag, e.g. "rv32"
    RegisterFile regs;
    CallingConv conv;
};

// The RV32 descriptor, built from the rv:: constants in ir.hpp. The single
// shared instance — callers hold `const ArchInfo&`.
const ArchInfo& rv32Arch();

// Descriptor lookup by id. Returns nullptr for architectures that have no
// descriptor yet (everything except RV32 at this slice).
const ArchInfo* archById(ArchId id);

// Address-width helpers. maskAddr truncates an Addr to the architecture's
// address width: RV32 wraps at 32 bits (e.g. 0x1_0000_0000 + 5 -> 5),
// 64-bit arches pass through unchanged.
inline Addr maskAddr(Addr addr, uint8_t addrBits) {
    if (addrBits >= 64) return addr;
    return addr & ((Addr{1} << addrBits) - 1);
}
inline Addr maskAddr(Addr addr, const ArchInfo& arch) {
    return maskAddr(addr, arch.addrBits);
}

}  // namespace dc
