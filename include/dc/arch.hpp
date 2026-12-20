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

#include <array>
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
// RV32 and RV64 have descriptors; archById() returns nullptr for the rest.
enum class ArchId : uint8_t {
    RV32,     // implemented
    RV64,     // implemented (LP64D descriptor; decoder/lifter in dc_arch)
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
    static constexpr uint32_t kDenseIntLimit = 128;
    static constexpr uint32_t kDenseFpBase = 0x4000;
    static constexpr uint32_t kDenseFpLimit = 64;

    std::vector<RegisterInfo> entries;
    std::vector<uint32_t> intIdsCache_;
    std::vector<uint32_t> fpIdsCache_;
    std::array<int16_t, kDenseIntLimit> denseInt_{};
    std::array<int16_t, kDenseFpLimit> denseFp_{};
    bool indexed_ = false;
    bool hasOverflow_ = false;

    void buildIndex() {
        denseInt_.fill(-1);
        denseFp_.fill(-1);
        intIdsCache_.clear();
        fpIdsCache_.clear();
        hasOverflow_ = false;
        for (size_t i = 0; i < entries.size(); ++i) {
            const auto& r = entries[i];
            if (r.isFp)
                fpIdsCache_.push_back(r.id);
            else
                intIdsCache_.push_back(r.id);
            if (r.id < kDenseIntLimit) {
                denseInt_[r.id] = static_cast<int16_t>(i);
            } else if (r.id >= kDenseFpBase &&
                       r.id < kDenseFpBase + kDenseFpLimit) {
                denseFp_[r.id - kDenseFpBase] = static_cast<int16_t>(i);
            } else {
                hasOverflow_ = true;
            }
        }
        indexed_ = true;
    }

    const RegisterInfo* find(uint32_t id) const {
        if (indexed_) {
            if (id < kDenseIntLimit) {
                const int16_t idx = denseInt_[id];
                return idx >= 0 ? &entries[static_cast<size_t>(idx)] : nullptr;
            }
            if (id >= kDenseFpBase && id < kDenseFpBase + kDenseFpLimit) {
                const int16_t idx = denseFp_[id - kDenseFpBase];
                return idx >= 0 ? &entries[static_cast<size_t>(idx)] : nullptr;
            }
            if (!hasOverflow_) return nullptr;
        }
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
    const std::vector<uint32_t>& fpIds() const {
        return fpIdsCache_;
    }
    // All integer-file register ids in file order.
    const std::vector<uint32_t>& intIds() const {
        return intIdsCache_;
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

    // Architectural scratch/temporary registers exposed for plugins and
    // arch-description consumers. This is NOT a syscall clobber list:
    // kernel-boundary register effects are modeled exactly by
    // collectSyscallDefs in ir.cpp. Empty = no separately classified
    // scratch registers.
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
    uint64_t callerSavedLowMask_ = 0;
    uint64_t callerSavedFpMask_ = 0;
    uint64_t calleeSavedLowMask_ = 0;
    uint64_t calleeSavedFpMask_ = 0;
    bool masksBuilt_ = false;

    void buildMasks() {
        callerSavedLowMask_ = 0;
        callerSavedFpMask_ = 0;
        calleeSavedLowMask_ = 0;
        calleeSavedFpMask_ = 0;
        for (uint32_t r : callerSaved) {
            if (r < 64)
                callerSavedLowMask_ |= (uint64_t{1} << r);
            else if (r >= 0x4000u && r < 0x4040u)
                callerSavedFpMask_ |= (uint64_t{1} << (r - 0x4000u));
        }
        for (uint32_t r : calleeSaved) {
            if (r < 64)
                calleeSavedLowMask_ |= (uint64_t{1} << r);
            else if (r >= 0x4000u && r < 0x4040u)
                calleeSavedFpMask_ |= (uint64_t{1} << (r - 0x4000u));
        }
        masksBuilt_ = true;
    }

    bool isCallerSaved(uint32_t reg) const {
        if (masksBuilt_) {
            if (reg < 64)
                return (callerSavedLowMask_ & (uint64_t{1} << reg)) != 0;
            if (reg >= 0x4000u && reg < 0x4040u)
                return (callerSavedFpMask_ & (uint64_t{1} << (reg - 0x4000u))) != 0;
        }
        return callerSaved.find(reg) != callerSaved.end();
    }
    bool isCalleeSaved(uint32_t reg) const {
        if (masksBuilt_) {
            if (reg < 64)
                return (calleeSavedLowMask_ & (uint64_t{1} << reg)) != 0;
            if (reg >= 0x4000u && reg < 0x4040u)
                return (calleeSavedFpMask_ & (uint64_t{1} << (reg - 0x4000u))) != 0;
        }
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

// The RV64 (LP64) descriptor: same 32 integer + 32 FP register ids and the
// same integer calling convention as RV32 (the psABI register assignments
// are identical; only the element width differs, carried by addrBits=64).
// The FP register file is listed for completeness even though the current
// RV64 decoder rejects the F/D extension.
const ArchInfo& rv64Arch();

// The x86-64 (System V AMD64 psABI) descriptor used by the dc_x86 backend.
// Register-id scheme (dc_x86, documented in libs/dc_x86):
//   integer GPRs : ids 1..16 in Zydis GPR64 enum order
//                  (rax=1, rcx=2, rdx=3, rbx=4, rsp=5, rbp=6, rsi=7,
//                   rdi=8, r8..r15=9..16) — id 0 stays unused so generic
//                  `reg != 0`/"no register" tests keep their meaning.
//   XMM regs     : ids 0x4000..0x400F (isFp=true; xmm0..15).
//   EFLAGS pseudo-registers are NOT architectural file members; the
//   lifter uses the dc_x86-internal ids 0x600+ (CF/ZF/SF/OF/PF) which
//   sit between the frame-slot range (<=0x500) and CSE temps (0x1000+).
const ArchInfo& x64Arch();

// The AArch64 (ARMv8-A AAPCS64) descriptor used by the dc_arm backend.
// Register-id scheme (dc_arm, documented in libs/dc_arm):
//   integer regs : ids 1..31 for x0..x30 (architectural field number n
//                  maps to id n+1), id 32 = xzr (zero register),
//                  id 33 = sp. Id 0 stays unused so generic
//                  `reg != 0`/"no register" tests keep their meaning.
//   SIMD/FP regs : ids 0x4000..0x401F (isFp=true; v0..v31) — declared for
//                  ABI completeness; the v1 decoder rejects FP/SIMD.
//   NZCV flag pseudo-registers are NOT file members; the lifter uses
//   dc_arm-internal ids 0x600..0x603 (N/Z/C/V), same convention as dc_x86.
const ArchInfo& arm64Arch();

// The IA-32 (x86-32) descriptor: eax..edi (ids 1..8, matching the Zydis
// GPR32/GPR64 order shared with x64Arch), xmm0..xmm7 (0x4000..0x4007).
const ArchInfo& x86Arch();

// The ARM32 (AAPCS32) descriptor: r0..r12 (ids 1..13), sp (14), lr (15),
// pc (16). Id 0 stays unused so generic `reg != 0` tests keep working.
const ArchInfo& arm32Arch();

// Descriptor lookup by id. Returns nullptr for architectures that have no
// descriptor yet (SLEIGH).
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

// ---------------------------------------------------------------------------
// Emitted-C type-name helpers
// ---------------------------------------------------------------------------
//
// Canonical type names are <stdint.h> spellings only — never `long` /
// `unsigned long`, which are 32-bit under MSVC's LLP64 model. Names are
// selected by DATA width in bits, not by the access that produced the
// value: a width-4 load is int32_t on every arch, while a full-register
// ("word") value is int32_t on RV32 and int64_t on RV64/X64/ARM64.
//
// The word width is the architecture's integer data width. For every
// supported target it equals addrBits (RV32=32, RV64/X64/ARM64=64), so
// wordIntType/wordUintType key off arch.addrBits; a future arch whose
// data width diverges from its address width would add a dataBits field.

// Signed/unsigned stdint name for a data width in bits. Widths above 32
// map to the 64-bit names (the widest integer type the emitter knows);
// sub-byte widths are not representable and also fall through.
inline const char* intTypeForWidth(unsigned bits) {
    if (bits <= 8) return "int8_t";
    if (bits <= 16) return "int16_t";
    if (bits <= 32) return "int32_t";
    return "int64_t";
}
inline const char* uintTypeForWidth(unsigned bits) {
    if (bits <= 8) return "uint8_t";
    if (bits <= 16) return "uint16_t";
    if (bits <= 32) return "uint32_t";
    return "uint64_t";
}

// Integer word width in bits (arch.addrBits — see the note above).
inline unsigned wordBits(const ArchInfo& arch) { return arch.addrBits; }

// Signed/unsigned C type name for a full-register ("word") value:
// int32_t/uint32_t on RV32, int64_t/uint64_t on RV64 and later 64-bit
// targets.
inline const char* wordIntType(const ArchInfo& arch) {
    return intTypeForWidth(wordBits(arch));
}
inline const char* wordUintType(const ArchInfo& arch) {
    return uintTypeForWidth(wordBits(arch));
}
// Signedness-selected word type name.
inline const char* wordTypeName(bool isUnsigned, const ArchInfo& arch) {
    return isUnsigned ? wordUintType(arch) : wordIntType(arch);
}

}  // namespace dc
