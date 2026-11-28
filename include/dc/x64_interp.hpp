#pragma once

// x86-64 (x64) execution engine for the dc_x86 lifted IR.
//
// Architecture: fetch -> x64Backend().decode -> liftDecoded -> interpret.
// Each machine instruction is decoded with Zydis (through the dc_x86
// IArchBackend) and lifted to IR v2 (Stmt/Terminator), then executed
// against a register file + sparse little-endian memory. No passes run —
// the engine consumes the raw per-instruction lift, so every architectural
// effect the lifter models (including the lazy EFLAGS pseudo-registers
// kFlagCF/ZF/SF/OF/PF/DF = 0x600..0x605 and the partial-register
// Concat/Extract writeback) is honored exactly.
//
// This mirrors the AArch64 engine (include/dc/arm64_interp.hpp) without
// sharing code: Region memory is the same contiguous base+bytes model,
// run()/reset() prime the SysV integer argument registers (rdi, rsi,
// rdx, rcx, r8, r9), rsp, and a halt sentinel return address on the
// stack.
//
// Register ids follow the x64Arch() descriptor / x64_common.hpp scheme:
//   GPRs    : ids 1..16 in Zydis GPR64 enum order
//             (rax=1, rcx=2, rdx=3, rbx=4, rsp=5, rbp=6, rsi=7, rdi=8,
//              r8..r15=9..16).
//   XMM     : ids 0x4000..0x400F (xmm0..xmm15), each a 128-bit value.
//   XMM ext : ids 0x688..0x697 (xmm16..xmm31 low chunks, EVEX only).
//   YMM hi  : ids 0x620..0x63F (bits [255:128] of ymm0..ymm31).
//   ZMM hi2 : ids 0x640..0x65F (bits [383:256] of zmm0..zmm31).
//   ZMM hi3 : ids 0x660..0x67F (bits [511:384] of zmm0..zmm31).
//             The four chunk ranges above are each 128 bits wide; a
//             ymmN/zmmN operand is a Concat across them (see
//             libs/dc_x86/src/x64_common.hpp).
//   K masks : ids 0x680..0x687 (k0..k7 writemasks, 64-bit values).
//   Flags   : pseudo-registers 0x600..0x605 (CF, ZF, SF, OF, PF, DF) —
//             NOT architectural registers; the lifter maintains them
//             lazily. kScratchReg = 0x60F is a lifter temporary.
//   x87     : ids 0x611..0x61C (TOP, TMP0/1, 8 phys slots, FSW).
//
// Unlike the 64-bit-container engines, register values here are genuine
// bit vectors of up to 512 bits (zmm lanes are Concat trees over the
// 128-bit pseudo chunks above), so the evaluator implements Extract,
// Concat, ZeroExt and SignExt at arbitrary width.
//
// Stmt::Call semantics: a near `call` pushes the return address
// (pc + insn length) onto the stack — rsp -= 8, [rsp] = retaddr — then
// transfers to the evaluated callee. This mirrors real hardware (the
// lifter emits ONLY the Call stmt; the push is implicit, exactly like
// the arm64 engine's implicit x30 link write). TermKind::Return pops
// [rsp] into rip and adds 8 to rsp.
//
// reset() primes rsp so that [rsp] holds haltPc_: a top-level `ret`
// returns to the sentinel and halts, matching Emulator conventions.
// SysV integer args land in rdi, rsi, rdx, rcx, r8, r9 (ids 8,7,3,2,9,10).
//
// Unsupported / approximations (all funnel to a distinct step() code):
//   * Expr::Kind::Opaque / Ssa, unknown Intrinsic ids, Expr nodes wider
//     than 512 bits, Mul/Div/Rem on >64-bit operands, and any eval
//     failure -> -4 (unsupported).
//   * Instructions the lifter does not model (incl. syscall/sysenter/
//     int3/hlt/ud2 and every opaque-marker encoding) arrive as
//     Stmt::Syscall(0xffff) -> -3 (syscall/trap/unsupported-insn).
//   * Memory faults (unmapped fetch/load/store, stack push/pop faults)
//     and decode failures -> -1.
//   * Step budget exhaustion -> -2. Halt sentinel reached -> +1.
//   * `ret imm16` (C2): the lifter emits `rsp += imm16` BEFORE the
//     Return terminator, so the emulated pop reads [rsp+imm16] rather
//     than [rsp] — plain `ret` (C3, imm16 == 0) is exact; nonzero
//     imm16 is a documented imprecision.
//   * Intrinsic approximations: rdpid reads as 0; div/idiv #DE (zero
//     divisor / quotient overflow) faults the instruction like
//     hardware (step -1, atomic — no quotient/remainder writes
//     commit); x87 transcendentals (kIntrinsicX87Fn) use libm and
//     fprem/fprem1 are approximated by fmod; mul/div/idiv flag outputs
//     follow the lifter's documented imprecisions.
//   * Segment overrides, alignment faults, and everything else listed
//     as opaque in libs/dc_x86/src/x64_lift.cpp are out of scope —
//     they surface as -3 markers or -4 eval failures, never silent
//     wrong answers.

#include "dc/arch.hpp"
#include "dc/ir.hpp"   // ExprPtr, Stmt, BinOp, UnOp, FlagOp, fp helpers

#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <string>
#include <unordered_map>
#include <vector>

namespace dc {

// Default per-run instruction budget (matches kStepBudget scale).
inline constexpr uint64_t kX64StepBudget = 10000000;
// Sentinel return address that halts run()/step() (pushed onto the
// stack by reset(); checked before fetch like kArm64HaltPc).
inline constexpr Addr kX64HaltPc = 0x000000007fff0000ull;

// ---- Trace record types (see X64Emu::startTrace below) ----

// One memory store committed by a traced instruction: `old` holds the
// pre-store bytes, little-endian across up to 8 words (writeBits moves
// up to 64 bytes per call — zmm stores); `val` holds the stored bytes
// the same way (masked to `size` bytes). `val` is export/display data
// — rewind() only consumes `old`.
struct X64MemWriteRecord {
    Addr addr = 0;
    uint32_t size = 0;                    // bytes (1..64)
    std::array<uint64_t, 8> old{};        // pre-store bytes, LE
    std::array<uint64_t, 8> val{};        // stored bytes, LE
};

// Pre-instruction value of one register written during a traced step.
// `id` is the IR register id (GPRs 1..16, flags 0x600.., vector chunks
// 0x4000.., k-masks, x87 — anything setRegVal accepts); oldW/oldNbits
// reproduce the exact stored X64Emu::Bits (an absent register records
// the canonical zero value with nbits = regWidth(id), which reads
// identically — X64Emu::Bits is nested, so the record stores its
// fields rather than the type).
struct X64RegRecord {
    uint32_t id = 0;
    uint32_t oldNbits = 0;
    std::array<uint64_t, 8> oldW{};
};

// One traced instruction. `pc`/`step` are the PRE-instruction values
// (rewind restores exactly these); `nextPc` is the post-step pc kept
// for inspection. `result` mirrors step()'s return code — faulted and
// syscall steps are recorded too (their partial writes are undone on
// rewind, matching Emulator::recordStep).
struct X64TraceRecord {
    int result = 0;
    uint64_t step = 0;        // steps_ before this instruction
    uint64_t stepsAfter = 0;  // steps_ after this instruction
    Addr pc = 0;              // pc of the executed instruction
    Addr nextPc = 0;          // pc after the instruction
    // Raw fetched instruction bytes (little-endian, insnLen <= 15 —
    // x86-64 max insn length; insnLen == 0 on a fetch/decode fault).
    // Export/display data only; rewind() ignores it.
    uint32_t insnLen = 0;
    std::array<uint8_t, 16> insn{};
    std::vector<X64MemWriteRecord> writes;
    std::vector<X64RegRecord> regs;
};

class X64Emu {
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
    // stackTop = base + size for reset() to prime rsp and plant the
    // halt sentinel return address at [rsp]. Returns map()'s result.
    bool mapStack(Addr base, size_t size);

    const std::vector<Region>& regions() const { return regions_; }

    // Byte-granular little-endian memory access, sizes 1..8. Cross-region
    // accesses are allowed when every byte is mapped. (Vector-width
    // accesses up to 64 bytes exist internally; use regWide()/step()
    // coverage or read two qwords for 16-byte checks in tests.)
    bool read(Addr addr, uint32_t size, uint64_t& out) const;
    bool write(Addr addr, uint32_t size, uint64_t val);

    // Register file access by IR id (see file header for the id map).
    // Reads of uninitialized registers yield 0. GPR/flag/x87/mask ids
    // hold 64-bit values; xmm/ymm/zmm chunk ids hold 128-bit values.
    // reg() returns the low 64 bits; regWide() returns every meaningful
    // 64-bit word of the stored value (little-endian order).
    uint64_t reg(uint32_t id) const;
    void setReg(uint32_t id, uint64_t v);
    std::vector<uint64_t> regWide(uint32_t id) const;
    // Full-width register write: `words` are the little-endian 64-bit
    // chunks of the value (up to the id's architectural width — 128
    // bits for xmm, 64 for GPRs/flags). Missing high words read as 0.
    // Complements regWide() for debugger/host access to vector regs.
    void setRegWide(uint32_t id, const std::vector<uint64_t>& words);
    // GPR shortcuts: gpr(i) is the Zydis GPR64-order register
    // (0=rax, 1=rcx, 2=rdx, 3=rbx, 4=rsp, 5=rbp, 6=rsi, 7=rdi,
    //  8..15=r8..r15) -> IR id i+1.
    uint64_t gpr(uint32_t i) const { return reg(i + 1); }
    void setGpr(uint32_t i, uint64_t v) { setReg(i + 1, v); }
    uint64_t rsp() const { return reg(5); }
    void setRsp(uint64_t v) { setReg(5, v); }
    // EFLAGS pseudo-registers (0x600..0x605).
    uint64_t flagCF() const { return reg(0x600); }
    uint64_t flagZF() const { return reg(0x601); }
    uint64_t flagSF() const { return reg(0x602); }
    uint64_t flagOF() const { return reg(0x603); }
    uint64_t flagPF() const { return reg(0x604); }
    uint64_t flagDF() const { return reg(0x605); }

    Addr pc() const { return pc_; }
    void setPc(Addr pc) { pc_ = pc; }
    uint64_t steps() const { return steps_; }
    Addr haltPc() const { return haltPc_; }
    void setHaltPc(Addr pc) { haltPc_ = pc; }
    const std::string& lastError() const { return lastError_; }

    // Clears regs/memory-state counters and primes execution exactly like
    // run(): all registers zeroed, args into rdi/rsi/rdx/rcx/r8/r9
    // (n<=6), [rsp] = haltPc with rsp = stackTop - 8, pc = entry,
    // steps = 0. Memory regions are NOT cleared.
    void reset(Addr entry, const std::vector<uint64_t>& args = {});
    // Runs until halt/fault/budget/syscall; mirrors Arm64Emu::run.
    // `args` land in the SysV integer argument registers.
    struct Result {
        bool ok = false;           // reached haltPc via ret/fallthrough
        bool faulted = false;      // fetch/decode/memory fault
        bool unsupported = false;  // unimplemented IR/intrinsic (-4)
        bool syscall = false;      // syscall/trap/opaque-insn marker (-3)
        Addr pc = 0;               // pc at stop
        uint64_t steps = 0;
        uint64_t rax = 0;          // architectural return register
    };
    Result run(Addr entry, const std::vector<uint64_t>& args = {},
               uint64_t stepBudget = kX64StepBudget);

    // Executes one instruction. Returns:
    //    0  continue
    //    1  halted (pc == haltPc, checked before fetch)
    //   -1  fault: instruction fetch/decode or data-memory failure
    //   -2  step budget exceeded
    //   -3  syscall/trap/unsupported-instruction marker
    //   -4  unsupported IR node or intrinsic (see file header)
    int step(uint64_t stepBudget = kX64StepBudget);

    // ---- Execution trace + rewind (bs/bc support) ----
    //
    // Same delta design as Arm64Emu::startTrace (see
    // include/dc/arm64_interp.hpp): each X64TraceRecord holds the
    // pre-step values of only the registers the instruction wrote
    // (first write wins within a step — every architectural write
    // funnels through setRegVal) plus every memory store's pre-store
    // bytes (writeBits moves up to 64B per call). Records stay small
    // and rewind() costs O(touched state) per undone instruction.
    //
    // startTrace(capacity) begins recording one record per step();
    // call it AFTER reset() (reset() and run() discard any active
    // trace). capacity bounds the FIFO: when full the oldest records
    // drop off. capacity 0 disables recording. rewind(nSteps) undoes
    // the nSteps most recent traced instructions — stores revert to
    // their recorded old bytes and every touched register (GPRs,
    // EFLAGS pseudo-regs, xmm/ymm/zmm chunks, k-masks, x87 slots)
    // returns to its pre-instruction value. pc()/steps() land at the
    // undone instruction's start. Because every record carries
    // absolute pre-instruction deltas, the whole retained ring is
    // always undoable — rewinding past the oldest retained record
    // (dropped history) is what fails. rewindTo(pc) rewinds to just
    // before the most recent retained instruction at `pc` (or the
    // trace base when the ring is unwrapped).
    //
    // Coverage/limits: every register id setRegVal accepts is traced,
    // including the 512-bit zmm chunks. gprShadow_ is per-instruction
    // scratch rebuilt by every step — not traced. haltPc_/stackTop_
    // are host configuration (see Arm64Emu). Host-side reg()/write()
    // pokes while stopped are not trace records.
    // .retrace import/export lives in dc/retrace.hpp + the dc_gdbemu
    // glue (src/retrace64.cpp) — it serializes this delta trace
    // verbatim, so every traced register id (GPRs, EFLAGS pseudo-regs,
    // xmm/ymm/zmm chunks, k-masks, x87 slots) round-trips exactly.
    void startTrace(uint64_t capacity = 4096);
    void clearTrace();
    bool tracing() const { return traceOn_; }
    uint64_t traceCapacity() const { return traceCap_; }
    uint64_t traceSize() const { return trace_.size(); }
    const std::deque<X64TraceRecord>& trace() const { return trace_; }
    bool rewind(uint64_t nSteps);
    bool stepBack() { return rewind(1); }
    bool rewindTo(Addr pc);
    // Trace-start markers captured by startTrace (steps_/pc at that
    // moment) — see Arm64Emu::traceStartSteps for the contract.
    uint64_t traceStartSteps() const { return traceStartSteps_; }
    Addr traceStartPc() const { return traceStartPc_; }
    // Trace import (.retrace replay — see dc/retrace.hpp): installs a
    // previously serialized delta trace so rewind()/stepBack()/
    // rewindTo() operate on the loaded history. Same contract as
    // Arm64Emu::importTrace: `capacity` bounds future recording
    // (0 disables recording but keeps the ring queryable),
    // `baseSteps`/`basePc` restore the traceStart markers, and the
    // LIVE machine state is untouched — re-run the program first so
    // memory matches the trace's end state.
    void importTrace(std::deque<X64TraceRecord> records, uint64_t capacity,
                     uint64_t baseSteps, Addr basePc);

    // Register values are bit vectors of up to 512 bits (zmm): eight
    // little-endian 64-bit words plus the meaningful width in bits.
    // Values are kept masked to `nbits` by every producer. Public so
    // the .cpp's free helper functions can manipulate them; treat as
    // an implementation detail.
    struct Bits {
        std::array<uint64_t, 8> w{};
        uint32_t nbits = 0;
    };

private:

    // Evaluates one Expr to a bit vector. Returns false and fills
    // lastError_ on unsupported nodes (Opaque/Ssa/unknown intrinsic/
    // >512-bit concat) — the caller maps that to step() -4.
    bool evalExpr(const ExprPtr& e, Bits& out);
    bool evalExprDepth(const ExprPtr& e, Bits& out, int depth);
    bool evalBin(const ExprPtr& e, Bits& out, int depth);
    bool evalUn(const ExprPtr& e, Bits& out, int depth);
    bool evalFlag(const ExprPtr& e, Bits& out, int depth);
    bool evalFpBin(BinOp op, uint64_t a, uint64_t b, uint32_t resBits,
                   Bits& out);
    bool evalFpUn(UnOp op, uint64_t v, uint32_t resBits, Bits& out);
    // Executes one Stmt; false -> lastError_ set (memory fault text is
    // distinguished by the caller via memFault_).
    bool execStmt(const Stmt& s, uint32_t insnLen, Addr pc);
    // Memory helpers used by execStmt/evalExpr. readBits/writeBits move
    // up to 64 bytes (512-bit vector accesses); the public read()/write()
    // are the <=8-byte wrappers.
    bool memRead(Addr addr, uint32_t size, uint64_t& out) const;
    bool memWrite(Addr addr, uint32_t size, uint64_t val);
    bool readBits(Addr addr, uint32_t nbytes, Bits& out) const;
    bool writeBits(Addr addr, const Bits& val, uint32_t nbytes);
    // kIntrinsic* evaluation (dc_x86-local ids 1..18 — see x64_interp.cpp).
    bool evalIntrinsic(const ExprPtr& e, Bits& out, int depth);
    // Register file: stores normalized to the architectural width of
    // each id (64 for GPR/flags/masks/x87, 128 for vector chunks).
    uint32_t regWidth(uint32_t id) const;
    Bits regVal(uint32_t id) const;
    void setRegVal(uint32_t id, const Bits& v);
    // Reg read used by the Expr evaluator: returns the per-instruction
    // snapshot (gprShadow_) when the id was written by an earlier Assign
    // stmt of the SAME instruction, else the live value.
    Bits shadowedReg(uint32_t id) const;

    std::vector<Region> regions_;
    Addr stackTop_ = 0;   // rsp sentinel base primed by reset(); 0 = none
    std::unordered_map<uint32_t, Bits> regs_;
    Addr pc_ = 0;
    Addr haltPc_ = kX64HaltPc;
    uint64_t steps_ = 0;
    bool memFault_ = false;    // last execStmt failure was a bad access
    std::string lastError_;
    // Per-step call state: a Stmt::Call pushes retaddr and jumps.
    bool callPending_ = false;
    Addr callTarget_ = 0;
    // Per-instruction snapshot of GPR ids (1..16) targeted by Assign
    // stmts. The raw lift reuses operand exprs (e.g. regE(kRax)) across
    // sibling assigns — 64-bit mul/div emit `assign(rax, ...)` BEFORE
    // `assign(rdx, intrinsic{a,h,...})`, and the second intrinsic must
    // still see the PRE-instruction rax (hardware reads all inputs
    // before writing outputs). While non-empty, shadowedReg() serves
    // these ids from the snapshot during stmt execution only; it is
    // cleared before the terminator is evaluated (loop/jcxz-style
    // dec-then-branch needs the post-write value there) and rebuilt on
    // every step().
    std::unordered_map<uint32_t, Bits> gprShadow_;
    // ---- Trace internals (see the public API block above) ----
    // step() sets inStep_ around stepExec() so writeBits/memWrite/
    // setRegVal record undo data only for emulated accesses — host
    // pokes stay silent.
    bool inStep_ = false;
    bool traceOn_ = false;
    uint64_t traceCap_ = 0;
    // steps_/pc at startTrace — the rewind-to-base validity check and
    // the rewindTo() base target.
    uint64_t traceStartSteps_ = 0;
    Addr traceStartPc_ = 0;
    std::deque<X64TraceRecord> trace_;
    // Undo data staged by the in-flight instruction.
    std::vector<X64MemWriteRecord> pendingWrites_;
    std::vector<X64RegRecord> pendingRegs_;
    // Fetched insn bytes staged by stepExec for the trace record
    // (traceInsnLen_ == 0 means "not captured" — fetch fault or
    // tracing off). Reset by step() on every traced step.
    uint32_t traceInsnLen_ = 0;
    std::array<uint8_t, 16> traceInsn_{};
    // Records the pre-write value of `id` once per traced step.
    void noteRegOld(uint32_t id);
    // Captures the staged deltas into a record and enforces the ring
    // capacity. Called from step() for every rc != 1.
    void recordStep(int rc, Addr pcBefore, uint64_t stepsBefore);
    // Reverts one record's writes (reverse order) and register deltas,
    // then restores pc_/steps_ to the record's pre-instruction values.
    void undoRecord(const X64TraceRecord& r);
    // Writes `nbytes` (<=64) old bytes directly into the regions,
    // bypassing trace hooks. Used only by undoRecord().
    void restoreMem(Addr addr, uint32_t nbytes,
                    const std::array<uint64_t, 8>& old);
    // Inner step body (fetch/decode/lift/execute); wrapped by step()
    // which adds the trace hooks.
    int stepExec(uint64_t stepBudget);
};

}  // namespace dc
