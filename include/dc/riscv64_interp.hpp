#pragma once

// RV64 execution engine for the dc_arch rv64 backend (Phase: emulate).
//
// Architecture: fetch -> rv64Backend().decode -> liftDecoded ->
// interpret. Each machine instruction is decoded with the RV64 backend
// (RV64IMAC plus the Zba/Zbb/Zbs/Zicond subset implemented in
// libs/dc_arch/src/rv64_decode.cpp; FP and XLEN-dependent bitmanip are
// rejected at decode), lifted to IR v2 (Stmt/Terminator), and executed
// against a 64-bit register file and sparse little-endian memory. No
// passes run — the engine consumes the raw per-instruction lift, so
// every architectural effect the lifter models is honored exactly.
//
// This is the same decode -> lift -> interpret shape as Arm64Emu
// (include/dc/arm64_interp.hpp) and X64Emu, and it shares its semantic
// core with the tests/rv64_emu_run.cpp execution-differential oracle
// (which predates this engine and keeps its own copy — the two are
// intentionally independent so the difftest stays an oracle).
//
// Register ids follow the RV64 IR convention: x0..x31 -> 0..31 (x0 is
// architecturally hard-wired: reads yield 0, writes are dropped after
// storing). The only pseudo-register the RV64I/M/C/A lifter emits is
// kRv64CsrTmp (0x1000), a scratch slot used to stage atomic/sc.w
// results — exposed through reg()/setReg() like a normal id. FP
// registers, CSRs, and the A-extension .d/.q atomic forms are NOT
// modeled (decode rejects the encodings; masked stores and unpaired
// sc.w placeholders fault).
//
// Stmt::Call semantics: jal/jalr link writes (implicit ra = pc +
// insnLen) are performed by the Call statement itself — matching how
// the lifter emits them. `ret` (Terminator::Return) jumps to ra & ~1.
//
// Step() return codes mirror the other engines:
//    0  continue
//    1  halted (pc == haltPc, checked before fetch)
//   -1  fault: instruction fetch/decode or data-memory failure
//   -2  step budget exceeded
//   -3  exception instruction (ecall/ebreak)
//   -4  unsupported IR node or expression (FP/CSR/Intrinsic/Opaque
//       nodes the I/M/C/A lifter never emits, masked stores)
// lastFaultKind() refines -1/-4 for the GDB adapter's signal
// classification (see the .cpp for the exact mapping).

#include "dc/ir.hpp"   // Addr, Expr/Stmt/ExprPtr (IR v2 surface)

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace dc {

struct DecodedInsn;  // dc/arch_backend.hpp (dc_arch) — .cpp only

// Default per-run instruction budget (matches kStepBudget scale).
inline constexpr uint64_t kRv64StepBudget = 10000000;
// Sentinel ra value that halts run()/step() (checked before fetch) —
// the same address the RV32 kEmuHalt and kArm64HaltPc use.
inline constexpr Addr kRv64HaltPc = 0x000000007fff0000ull;
// Lifter pseudo-register staging atomic/sc.w results (same id as
// libs/dc_arch/src/rv64_lift.cpp's kCsrTmp).
inline constexpr uint32_t kRv64CsrTmp = 0x1000;

// Fault classification recorded by step() for the last non-zero rc.
// Only meaningful when step() returned -1 or -4.
enum class Rv64FaultKind : uint8_t {
    None = 0,
    Fetch,       // instruction fetch failed (unmapped/misaligned pc)
    Decode,      // encoding rejected by rv64Backend().decode
    Data,        // data-memory access fault (load/store/AMO/fetch-adjacent)
    Unsupported, // IR/expression node the engine does not implement
};

class Rv64Emu {
public:
    // One contiguous mapped region (same model as Arm64Emu::Region):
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
    // stackTop = base + size - 16 for reset() to prime sp=x2 (mirroring
    // Arm64Emu::mapStack's convention: the stored value already has the
    // 16-byte ABI alignment subtracted). Returns map()'s result.
    bool mapStack(Addr base, size_t size);

    const std::vector<Region>& regions() const { return regions_; }

    // Byte-granular little-endian memory access, sizes 1..8. Cross-region
    // accesses are allowed when every byte is mapped. Unlike the RV32
    // Emulator there is no per-region writability — every mapped byte is
    // writable (same permissive model as Arm64Emu/X64Emu).
    bool read(Addr addr, uint32_t size, uint64_t& out) const;
    bool write(Addr addr, uint32_t size, uint64_t val);

    // Register file access by IR id (see file header): x0..x31 -> 0..31,
    // kRv64CsrTmp -> 0x1000. Reads of uninitialized registers yield 0;
    // writes to x0 are dropped (architecturally hard-wired).
    uint64_t reg(uint32_t id) const;
    void setReg(uint32_t id, uint64_t v);
    // Architectural shortcuts: x(i) is x0..x31 (i in 0..31).
    uint64_t x(uint32_t i) const { return reg(i); }
    void setX(uint32_t i, uint64_t v) { setReg(i, v); }

    Addr pc() const { return pc_; }
    void setPc(Addr pc) { pc_ = pc; }
    uint64_t steps() const { return steps_; }
    Addr haltPc() const { return haltPc_; }
    void setHaltPc(Addr pc) { haltPc_ = pc; }
    const std::string& lastError() const { return lastError_; }
    // Fault kind of the last step() that returned -1/-4 (None after a
    // successful/continuing step or reset).
    Rv64FaultKind lastFaultKind() const { return lastFault_; }

    // Clears regs/counters and primes execution exactly like run():
    // all registers zeroed, args into a0..a(n-1) (n<=8, i.e. x10..x17),
    // ra = haltPc, sp = stackTop (when a stack region was mapped),
    // pc = entry, steps = 0. Memory regions are NOT cleared.
    void reset(Addr entry, const std::vector<uint64_t>& args = {});
    // Runs until halt/fault/budget/syscall; mirrors Arm64Emu::run.
    // `args` land in a0..a7 per the RISC-V psABI.
    struct Result {
        bool ok = false;           // reached haltPc via ra/pc
        bool faulted = false;      // fetch/decode/memory fault
        bool unsupported = false;  // unimplemented IR/opcode (-4)
        bool syscall = false;      // ecall/ebreak reached (-3)
        Addr pc = 0;               // pc at stop
        uint64_t steps = 0;
        uint64_t a0 = 0;           // architectural return register (x10)
    };
    Result run(Addr entry, const std::vector<uint64_t>& args = {},
               uint64_t stepBudget = kRv64StepBudget);

    // Executes one instruction. Returns:
    //    0  continue
    //    1  halted (pc == haltPc, checked before fetch)
    //   -1  fault: instruction fetch/decode or data-memory failure
    //   -2  step budget exceeded
    //   -3  exception instruction (ecall/ebreak; privileged-return
    //       markers are NOPs)
    //   -4  unsupported IR node or expression
    int step(uint64_t stepBudget = kRv64StepBudget);

private:
    // Evaluates one Expr to a 64-bit value. Returns false and records
    // the failure kind in lastFault_ (Data for memory-read failures,
    // Unsupported for unimplemented node kinds/register ids).
    bool evalExpr(const dc::ExprPtr& e, uint64_t& out, int depth = 0);
    // Atomic-store handling (lr/sc/AMO .w forms the lifter emits).
    // Returns 0 continue, <0 fault (lastFault_ = Data), or sets
    // lastFault_ = Unsupported for unknown atomic ops.
    int execAtomicStore(const dc::Stmt& s, uint64_t addr,
                        uint64_t operand);
    // Executes one decoded+lifted instruction. Returns the step()
    // convention codes (0/1/-1/-3/-4) with lastFault_ set on faults.
    int execInsn(const dc::DecodedInsn& d);
    // Interval-intersection reservation invalidation (mirrors
    // src/interp.cpp: any store touching [res, res+4) clears it).
    void clearReservationOnWrite(uint64_t addr, uint64_t size);

    std::vector<Region> regions_;
    Addr stackTop_ = 0;   // sp value primed by reset(); 0 = no stack
    uint64_t regs_[32] = {};
    uint64_t scratch_ = 0;         // kRv64CsrTmp staging slot
    uint64_t reservationAddr_ = ~0ull;  // LR reservation (kNoReservation)
    int pendingOpaque_ = -1;       // dst reg of an Assign(Opaque) awaiting
                                   // its paired sc.w atomic store (-1 none)
    bool jumped_ = false;          // a Call stmt already set pc_ this insn
    Addr pc_ = 0;
    Addr haltPc_ = kRv64HaltPc;
    uint64_t steps_ = 0;
    Rv64FaultKind lastFault_ = Rv64FaultKind::None;
    std::string lastError_;
};

}  // namespace dc
