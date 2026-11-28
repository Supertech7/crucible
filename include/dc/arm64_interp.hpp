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
// GPR values are 64-bit; v registers are a full 128-bit file (vlo/vhi
// accessors). Scalar FP/SIMD writes zero the upper bits of the v
// register, matching AArch64.
//
// Stmt::Call semantics: the AAPCS64 link register x30 (IR id 31) is
// written with pc+4 and control transfers to the evaluated callee —
// matching how the lifter emits `bl`/`blr x30` (the link write is
// implicit in the Call statement, exactly like RV64 `jal ra`).
//
// Unsupported / approximations (all funnel to a distinct step() code):
//   * Expr::Kind::Opaque / Ssa, unimplemented kIntrinsicA64 vector
//     sub-ops (the fallback intrinsic emitted when the lifter cannot
//     lower an AdvSIMD op lane-wise — see arm64_lift.cpp liftVec),
//     FP estimate intrinsics (frecpe/frsqrte/urecpe/ursqrte/frecps/
//     frsqrts), Expr::Kind::Fma rounding edge cases -> -4 (unsupported).
//   * Exception/system instructions (svc/hvc/smc/brk/hlt/dcps/msr/mrs/
//     non-nop hints/barriers/daif/eret/drps) -> -3 (syscall/exception).
//     Exclusive/CAS/LSE-atomic marker syscalls are treated as NOPs after
//     their already-emitted load/store stmts execute (single-hart
//     approximation — no reservation tracking).
//   * Memory faults (unmapped fetch/load/store) and decode failures -> -1.
//   * Step budget exhaustion -> -2. Halt sentinel reached -> +1.
//   * Scalar FP uses raw IEEE bit patterns in the v register file,
//     evaluated through dc::fp semantics. Vector (AdvSIMD) state is a
//     full 128-bit file per v0..v31; lane-wise IR (Extract/Concat/
//     Select/Bin/Un trees) is evaluated at up to 256 bits so `ext`'s
//     two-register window works. Ops the lifter cannot lower lane-wise
//     arrive as kIntrinsicA64 fallback markers; the emu re-decodes the
//     operation from the instruction (the IR selector does not carry
//     the U/opcode bits) and implements the common AdvSIMD subset —
//     integer lane ALU/shifts/saturating arithmetic, widening/
//     narrowing, permute (tbl/tbx), bit-select, unary/compare/
//     reduction forms, vector int<->FP converts, and FP lane ops for
//     .s/.d (fp16/bf16 only for the fcvtl/fcvtn-family converts).
//     Remaining vector mnemonics -> -4.

#include "dc/arm64.hpp"
#include "dc/result.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <string>
#include <unordered_map>
#include <vector>

namespace dc {

// Default per-run instruction budget (matches kStepBudget scale).
inline constexpr uint64_t kArm64StepBudget = 10000000;
// Sentinel link-register value that halts run()/step() (checked before
// fetch). Distinct from the RV32 kEmuHalt only by namespace.
inline constexpr Addr kArm64HaltPc = 0x000000007fff0000ull;

// ---- Trace record types (see Arm64Emu::startTrace above) ----

// One memory store committed by a traced instruction: `old` holds the
// pre-store bytes, little-endian, in the low `size` bytes (size <= 8 —
// memWrite's granularity); `val` holds the stored bytes the same way
// (masked to `size` bytes). `val` is export/display data — rewind()
// only consumes `old`.
struct Arm64MemWriteRecord {
    Addr addr = 0;
    uint32_t size = 0;
    uint64_t old = 0;
    uint64_t val = 0;
};

// Pre-instruction value of one register written during a traced step.
// `id` is the IR register id: 1..33 for the regs_ file (x0..x30=1..31,
// sp=33, NZCV=0x600..0x603, ...) or 0x4000..0x401F for v registers
// (oldLo/oldHi carry the full 128 bits; ignored for regs_ ids).
struct Arm64RegRecord {
    uint32_t id = 0;
    uint64_t oldLo = 0;
    uint64_t oldHi = 0;
};

// One traced instruction. `pc`/`steps` are the PRE-instruction values
// (rewind restores exactly these); `nextPc` is the post-step pc kept
// for inspection. `result` mirrors step()'s return code — faulted and
// syscall steps are recorded too (their partial writes are undone on
// rewind, matching Emulator::recordStep).
struct Arm64TraceRecord {
    int result = 0;
    uint64_t step = 0;        // steps_ before this instruction
    uint64_t stepsAfter = 0;  // steps_ after this instruction
    Addr pc = 0;              // pc of the executed instruction
    Addr nextPc = 0;          // pc after the instruction
    // Raw fetched instruction bytes (little-endian, insnLen <= 4 —
    // A64 instructions are always 4 bytes; insnLen == 0 on a fetch
    // fault). Export/display data only; rewind() ignores it. A
    // self-modifying store to the insn's own pc can make these differ
    // from the bytes actually executed (the fetch is re-read at step
    // time, before decode — the common case is exact).
    uint32_t insnLen = 0;
    std::array<uint8_t, 16> insn{};
    std::vector<Arm64MemWriteRecord> writes;
    std::vector<Arm64RegRecord> regs;
};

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
    // For v ids (0x4000..0x401F) reg()/setReg() see the LOW 64 bits;
    // setReg on a v id zeroes the upper half (scalar-write semantics).
    uint64_t reg(uint32_t id) const;
    void setReg(uint32_t id, uint64_t v);
    // Full 128-bit vector register access. `i` is the architectural
    // index 0..31 (NOT the IR id). reset() clears the file.
    uint64_t vlo(uint32_t i) const { return vregs_[i][0]; }
    uint64_t vhi(uint32_t i) const { return vregs_[i][1]; }
    void setV(uint32_t i, uint64_t lo, uint64_t hi) {
        vregs_[i][0] = lo;
        vregs_[i][1] = hi;
    }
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

    // ---- Execution trace + rewind (bs/bc support) ----
    //
    // Unlike the RV32 Emulator's post-step full-state snapshots, this
    // engine records DELTAS: each Arm64TraceRecord holds the pre-step
    // values of only the registers the instruction wrote (first write
    // wins within a step) plus every memory store's pre-store bytes.
    // Records are therefore small (a typical ALU insn touches 1-2
    // regs, 0 stores) and rewind() applies the undos newest-first —
    // O(touched state) per undone instruction instead of O(full file).
    //
    // startTrace(capacity) begins recording one record per step();
    // call it AFTER reset() (reset() and run() discard any active
    // trace). capacity bounds the FIFO: when full the oldest records
    // drop off. capacity 0 disables recording. rewind(nSteps) undoes
    // the nSteps most recent traced instructions — memory stores are
    // reverted to their recorded old bytes (reverse order) and every
    // touched register returns to its pre-instruction value, leaving
    // pc()/steps() at the undone instruction's start. Because every
    // record carries absolute pre-instruction deltas, the whole
    // retained ring is always undoable — rewinding past the oldest
    // retained record (dropped history) is what fails. rewindTo(pc)
    // rewinds to just before the most recent retained instruction
    // executed at `pc` (or the trace base when `pc` is the startTrace
    // pc and the ring is unwrapped); returns false when unreachable.
    //
    // Coverage/limits: architectural GPRs (x0..x30), sp, the NZCV
    // pseudo-registers, and the full 128-bit v0..v31 file are traced.
    // haltPc_/stackTop_ are host configuration, not per-step state —
    // setHaltPc()/mapStack() changes mid-trace are not undone (same
    // caveat as Emulator::setPc register pokes). Host-side reg()/write()
    // pokes while stopped are likewise not trace records.
    // .retrace import/export lives in dc/retrace.hpp + the dc_gdbemu
    // glue (src/retrace64.cpp) — it serializes this delta trace
    // verbatim, so every traced register id (GPRs, sp, NZCV, the full
    // 128-bit v file) round-trips exactly.
    void startTrace(uint64_t capacity = 4096);
    void clearTrace();
    bool tracing() const { return traceOn_; }
    uint64_t traceCapacity() const { return traceCap_; }
    uint64_t traceSize() const { return trace_.size(); }
    const std::deque<Arm64TraceRecord>& trace() const { return trace_; }
    bool rewind(uint64_t nSteps);
    bool stepBack() { return rewind(1); }
    bool rewindTo(Addr pc);
    // Trace-start markers captured by startTrace (steps_/pc at that
    // moment). Used by .retrace export for the file's baseSteps/
    // entryPc metadata; also restored by importTrace.
    uint64_t traceStartSteps() const { return traceStartSteps_; }
    Addr traceStartPc() const { return traceStartPc_; }
    // Trace import (.retrace replay — see dc/retrace.hpp): installs a
    // previously serialized delta trace so rewind()/stepBack()/
    // rewindTo() operate on the loaded history. `capacity` bounds
    // future recording exactly like startTrace (0 disables recording
    // but keeps the ring queryable — rewind then fails, matching
    // startTrace semantics); `baseSteps`/`basePc` restore the
    // traceStart markers rewindTo()'s base check uses. The LIVE
    // machine state is untouched — its memory/regs should already
    // match the trace's end state (re-run the program) for rewind()'s
    // write-undo to be correct.
    void importTrace(std::deque<Arm64TraceRecord> records,
                     uint64_t capacity, uint64_t baseSteps, Addr basePc);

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
    // kIntrinsicA64 evaluation (scalar subset; vector selectors reject —
    // they are handled by evalVecInsn from the decoded instruction).
    bool evalIntrinsic(const ExprPtr& e, uint64_t& out);
    // Wide (up to 256-bit) expression evaluation for v-register
    // destinations: lane-wise Extract/Concat/Select/Bin/Un trees plus
    // scalar subexpressions. `out` holds the value little-endian across
    // four 64-bit limbs; bits above the expression's natural width are 0.
    bool evalWide(const ExprPtr& e, uint64_t out[4], int depth);
    // Fallback vector intrinsic: the lifter's kIntrinsicA64 marker for
    // AdvSIMD ops it cannot lower lane-wise. The packed vecSel() selector
    // lacks the U/opcode fields, so the operation is re-derived from the
    // decoded `in` (same mnemonic tables the lifter used). Returns false
    // -> step() -4 for unimplemented mnemonics.
    bool evalVecInsn(const arm64::Insn& in, uint64_t out[4]);
    // FP convert/move intrinsic detail decode (bit-packed spec from
    // arm64_lift.cpp FpCvt fallback).
    bool evalFpCvtDetail(uint64_t detail, uint64_t src, uint64_t fbits,
                         bool hasFbits, uint64_t& out);

    std::vector<Region> regions_;
    Addr stackTop_ = 0;   // sp value primed by reset(); 0 = no stack
    std::unordered_map<uint32_t, uint64_t> regs_;
    // 128-bit vector register file v0..v31 (see header). Scalar views go
    // through regs_[0x4000+i] for API compatibility ONLY inside
    // reg()/setReg(); all internal vector traffic uses vregs_.
    uint64_t vregs_[32][2] = {};
    Addr pc_ = 0;
    Addr haltPc_ = kArm64HaltPc;
    uint64_t steps_ = 0;
    bool memFault_ = false;    // last execStmt failure was a bad access
    std::string lastError_;
    // Per-step call state: a Stmt::Call writes x30=pc+4 and jumps.
    bool callPending_ = false;
    Addr callTarget_ = 0;
    // ---- Trace internals (see the public API block above) ----
    // step() sets inStep_ around stepExec() so memWrite/setReg record
    // undo data only for emulated accesses — host pokes stay silent.
    bool inStep_ = false;
    bool traceOn_ = false;
    uint64_t traceCap_ = 0;
    // steps_/pc at startTrace — the rewind-to-base validity check and
    // the rewindTo() base target (the ring may have wrapped past them).
    uint64_t traceStartSteps_ = 0;
    Addr traceStartPc_ = 0;
    std::deque<Arm64TraceRecord> trace_;
    // Undo data staged by the in-flight instruction.
    std::vector<Arm64MemWriteRecord> pendingWrites_;
    std::vector<Arm64RegRecord> pendingRegs_;
    // Fetched insn bytes staged by stepExec for the trace record
    // (traceInsnLen_ == 0 means "not captured" — fetch fault or
    // tracing off). Reset by step() on every traced step.
    uint32_t traceInsnLen_ = 0;
    std::array<uint8_t, 16> traceInsn_{};
    // Records the pre-write value of `id` once per traced step.
    void noteRegOld(uint32_t id);
    // Captures the post-step deltas into a record and enforces the
    // ring capacity. Called from step() for every rc != 1.
    void recordStep(int rc, Addr pcBefore, uint64_t stepsBefore);
    // Reverts one record's writes (reverse order) and register deltas,
    // then restores pc_/steps_ to the record's pre-instruction values.
    void undoRecord(const Arm64TraceRecord& r);
    // Writes `size` (<=8) bytes directly into the regions, bypassing
    // trace hooks. Used only by undoRecord().
    void restoreMem(Addr addr, uint32_t size, uint64_t old);
    // Inner step body (fetch/decode/lift/execute); wrapped by step()
    // which adds the trace hooks.
    int stepExec(uint64_t stepBudget);
};

}  // namespace dc
