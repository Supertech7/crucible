#pragma once

// AArch64 (A64) execution engine for the dc_arm lifted IR (Phase: emulate).
//
// Architecture: decode -> arm64::liftInsn -> interpret. Each machine
// instruction is decoded with arm64::decodeInsn, lifted to IR v2
// (Stmt/Terminator), and executed against a register file + sparse
// little-endian memory. No passes run — the engine consumes the raw
// per-instruction lift, so every architectural effect the lifter models
// (including NZCV pseudo-registers kFlagN/Z/C/V = 0x600..0x603 and
// SP-vs-XZR field-31 resolution) is honored exactly.
//
// This mirrors the conventions of the RV32 Emulator (include/dc/interp.hpp)
// without sharing code: Region memory is the same contiguous
// base+bytes model, run()/reset() prime x0..x7 args, sp, and the link
// register (x30) with a halt sentinel.
//
// Register ids follow the arm64Arch() descriptor: x0..x30 -> 1..31,
// xzr -> 32, sp -> 33, v0..v31 -> 0x4000..0x401F, NZCV -> 0x600..0x603.
// Values are 64-bit; vector (128-bit) values keep only the low 64 bits —
// AdvSIMD lane ops above 64 bits are NOT modeled (see "Unsupported").
//
// Stmt::Call semantics: the AAPCS64 link register x30 (IR id 31) is
// written with pc+4 and control transfers to the evaluated callee —
// matching how the lifter emits `bl`/`blr x30` (the link write is
// implicit in the Call statement, exactly like RV64 `jal ra`).
//
// Unsupported / approximations (all funnel to a distinct step() code):
//   * Expr::Kind::Opaque / Ssa, FP min/max NaN-edge cases, vector
//     kIntrinsicA64 selectors (vecSel >= 0x1000), unimplemented intrinsic
//     sub-ops, Expr::Kind::Fma rounding edge cases -> -4 (unsupported).
//   * Exception/system instructions (svc/hvc/smc/brk/hlt/dcps/msr/mrs/
//     non-nop hints/barriers/daif/eret/drps) -> -3 (syscall/exception).
//     Exclusive/CAS/LSE-atomic marker syscalls are treated as NOPs after
//     their already-emitted load/store stmts execute (single-hart
//     approximation — no reservation tracking).
//   * Memory faults (unmapped fetch/load/store) and decode failures -> -1.
//   * Step budget exhaustion -> -2. Halt sentinel reached -> +1.
//   * 128-bit vector values truncate to 64 bits (Concat/Extract above
//     bit 63 lose the high half); scalar FP uses raw IEEE bit patterns
//     in the v register file, evaluated through dc::fp semantics.

#include "dc/arm64.hpp"
#include "dc/result.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

namespace dc {

// Default per-run instruction budget (matches kStepBudget scale).
inline constexpr uint64_t kArm64StepBudget = 10000000;
// Sentinel link-register value that halts run()/step() (checked before
// fetch). Distinct from the RV32 kEmuHalt only by namespace.
inline constexpr Addr kArm64HaltPc = 0x000000007fff0000ull;

class Arm64Emu {
public:
    // One contiguous mapped region (same model as Emulator::Region):
    // bytes are little-endian; accesses may span region boundaries byte
    // by byte but every touched byte must be mapped.
    struct Region {
        Addr base = 0;
        std::vector<uint8_t> bytes;
    };

    // Maps `size` bytes at `base`, initialized from `data` (nullptr or
    // size==0 -> zero-filled). Returns false on overlap with an existing
    // region or size==0. `data` may be nullptr only when size==0.
    bool map(Addr base, const void* data, size_t size);
    // Zero-filled convenience overload.
    bool mapZero(Addr base, size_t size) { return map(base, nullptr, size); }
    // Maps a private stack region [base, base+size) and records
    // stackTop = base + size - 16 for reset() to prime sp (mirroring
    // Emulator's stackTop_ convention: the stored value already has the
    // 16-byte AAPCS64 alignment subtracted). Returns map()'s result.
    bool mapStack(Addr base, size_t size);

    const std::vector<Region>& regions() const { return regions_; }

    // Byte-granular little-endian memory access, sizes 1..8. Cross-region
    // accesses are allowed when every byte is mapped.
    bool read(Addr addr, uint32_t size, uint64_t& out) const;
    bool write(Addr addr, uint32_t size, uint64_t val);

    // Register file access by IR id (see file header for the id map).
    // Reads of uninitialized registers yield 0; writes to xzr (id 32)
    // are dropped. v registers and NZCV pseudo-registers share the file.
    uint64_t reg(uint32_t id) const;
    void setReg(uint32_t id, uint64_t v);
    // Architectural shortcuts: x(i) is x0..x30 (i in 0..30).
    uint64_t x(uint32_t i) const { return reg(i + 1); }
    void setX(uint32_t i, uint64_t v) { setReg(i + 1, v); }
    uint64_t sp() const { return reg(33); }
    void setSp(uint64_t v) { setReg(33, v); }
    // NZCV pseudo-registers (0x600..0x603).
    uint64_t flagN() const { return reg(0x600); }
    uint64_t flagZ() const { return reg(0x601); }
    uint64_t flagC() const { return reg(0x602); }
    uint64_t flagV() const { return reg(0x603); }

    Addr pc() const { return pc_; }
    void setPc(Addr pc) { pc_ = pc; }
    uint64_t steps() const { return steps_; }
    Addr haltPc() const { return haltPc_; }
    void setHaltPc(Addr pc) { haltPc_ = pc; }
    const std::string& lastError() const { return lastError_; }

    // Clears regs/memory-state counters and primes execution exactly like
    // run(): all registers zeroed, args into x0..x(n-1) (n<=8), sp =
    // stackTop - 16, x30 = haltPc, pc = entry, steps = 0. Memory regions
    // are NOT cleared.
    void reset(Addr entry, const std::vector<uint64_t>& args = {});
    // Runs until halt/fault/budget/syscall; mirrors Emulator::run.
    // `args` land in x0..x7 per AAPCS64.
    struct Result {
        bool ok = false;           // reached haltPc via x30/pc
        bool faulted = false;      // fetch/decode/memory fault
        bool unsupported = false;  // unimplemented IR/opcode (-4)
        bool syscall = false;      // exception/system insn (-3)
        Addr pc = 0;               // pc at stop
        uint64_t steps = 0;
        uint64_t x0 = 0;           // architectural return register
    };
    Result run(Addr entry, const std::vector<uint64_t>& args = {},
               uint64_t stepBudget = kArm64StepBudget);

    // Executes one instruction. Returns:
    //    0  continue
    //    1  halted (pc == haltPc, checked before fetch)
    //   -1  fault: instruction fetch/decode or data-memory failure
    //   -2  step budget exceeded
    //   -3  exception/system instruction (svc/brk/msr/mrs/...)
    //   -4  unsupported IR node or intrinsic (see file header)
    int step(uint64_t stepBudget = kArm64StepBudget);

private:
    // Evaluates one Expr to a 64-bit value. Returns false and fills
    // lastError_ on unsupported nodes (Opaque/Ssa/vector intrinsics/...)
    // — the caller maps that to step() -4.
    bool evalExpr(const ExprPtr& e, uint64_t& out);
    bool evalExprDepth(const ExprPtr& e, uint64_t& out, int depth);
    bool evalBin(const ExprPtr& e, uint64_t& out, int depth);
    bool evalUn(const ExprPtr& e, uint64_t& out, int depth);
    bool evalFlag(const ExprPtr& e, uint64_t& out, int depth);
    bool evalFpBin(BinOp op, uint64_t a, uint64_t b, uint64_t& out);
    bool evalFpUn(UnOp op, uint64_t v, uint64_t& out);
    // Executes one Stmt; false -> lastError_ set (memory fault text is
    // distinguished by the caller via memFault_).
    bool execStmt(const Stmt& s, const arm64::Insn& insn, Addr pc);
    // Memory helpers used by execStmt/evalExpr.
    bool memRead(Addr addr, uint32_t size, uint64_t& out) const;
    bool memWrite(Addr addr, uint32_t size, uint64_t val);
    // kIntrinsicA64 evaluation (scalar subset; vector selectors reject).
    bool evalIntrinsic(const ExprPtr& e, uint64_t& out);
    // FP convert/move intrinsic detail decode (bit-packed spec from
    // arm64_lift.cpp FpCvt fallback).
    bool evalFpCvtDetail(uint64_t detail, uint64_t src, uint64_t fbits,
                         bool hasFbits, uint64_t& out);

    std::vector<Region> regions_;
    Addr stackTop_ = 0;   // sp value primed by reset(); 0 = no stack
    std::unordered_map<uint32_t, uint64_t> regs_;
    Addr pc_ = 0;
    Addr haltPc_ = kArm64HaltPc;
    uint64_t steps_ = 0;
    bool memFault_ = false;    // last execStmt failure was a bad access
    std::string lastError_;
    // Per-step call state: a Stmt::Call writes x30=pc+4 and jumps.
    bool callPending_ = false;
    Addr callTarget_ = 0;
};

}  // namespace dc
