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
// registers and the A-extension .d/.q atomic forms are NOT modeled
// (decode rejects the encodings; masked stores and unpaired sc.w
// placeholders fault).
//
// Zicsr CSRs ARE modeled as a flat 64-bit register file (XLEN=64),
// mirroring the RV32 Sim::csr model in src/interp.cpp: sstatus (0x100)
// is a masked read/write view of mstatus (0x300), cycle/time/instret
// and mcycle/minstret read the step counter and ignore writes, and
// every other CSR is a plain read/write slot (unimplemented CSRs
// read as last-written / 0 — the same permissive model the RV32
// emulator uses).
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
//   -4  unsupported IR node or expression (FP/Intrinsic/Opaque
//       nodes the I/M/C/A lifter never emits, masked stores,
//       CsrAddr outside a Store address)
// Privileged SYSTEM markers are NOT nops: wfi/sfence.vma/fence.i are
// single-hart nops, but mret/sret/uret execute the privileged return —
// mstatus/ustatus bit updates (MPIE->MIE, SPIE->SIE, UPIE->UIE, MPP/SPP
// cleared, MPRV cleared) and pc = mepc/sepc/uepc — mirroring the RV32
// Sim model in src/interp.cpp. CSR writes are traced/rewound like any
// other CSR store.
// lastFaultKind() refines -1/-4 for the GDB adapter's signal
// classification (see the .cpp for the exact mapping).

#include "dc/ir.hpp"   // Addr, Expr/Stmt/ExprPtr (IR v2 surface)

#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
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

// ---- Trace record types (see Rv64Emu::startTrace below) ----
// Same delta-undo shape as Arm64MemWriteRecord/Arm64TraceRecord
// (include/dc/arm64_interp.hpp): pre-write register and memory values
// only, so rewind() is O(touched state) per undone instruction.

// One memory store committed by a traced instruction: `old` holds the
// pre-store bytes, little-endian, in the low `size` bytes (size <= 8 —
// write()'s granularity); `val` holds the stored bytes the same way
// (masked to `size` bytes). `val` is export/display data — rewind()
// only consumes `old`.
struct Rv64MemWriteRecord {
    Addr addr = 0;
    uint32_t size = 0;
    uint64_t old = 0;
    uint64_t val = 0;
};

// Pre-instruction value of one register written during a traced step.
// `id` is the IR register id: 0..31 for the regs_ file (x0 never
// appears — its writes are dropped before noteRegOld), kRv64CsrTmp
// (0x1000) for the atomic/sc.w scratch slot, or kCsrTraceBase + slot
// for a CSR write (the .cpp's trace pseudo-id range).
struct Rv64RegRecord {
    uint32_t id = 0;
    uint64_t old = 0;
};

// One traced instruction. `pc`/`steps` are the PRE-instruction values
// (rewind restores exactly these); `nextPc` is the post-step pc kept
// for inspection. `result` mirrors step()'s return code — faulted and
// syscall steps are recorded too (their partial writes are undone on
// rewind, matching Arm64Emu::recordStep).
struct Rv64TraceRecord {
    int result = 0;
    uint64_t step = 0;        // steps_ before this instruction
    uint64_t stepsAfter = 0;  // steps_ after this instruction
    Addr pc = 0;              // pc of the executed instruction
    Addr nextPc = 0;          // pc after the instruction
    // Raw fetched instruction bytes (little-endian, insnLen 2 or 4 —
    // RV64C compressed insns are 2 bytes; insnLen == 0 on a fetch
    // fault). Export/display data only; rewind() ignores it. A
    // self-modifying store to the insn's own pc can make these differ
    // from the bytes actually executed (the fetch is re-read at step
    // time — the common case is exact).
    uint32_t insnLen = 0;
    std::array<uint8_t, 16> insn{};
    std::vector<Rv64MemWriteRecord> writes;
    std::vector<Rv64RegRecord> regs;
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

    // Zicsr CSR file access by 12-bit CSR number (see file header for
    // the model). Reads apply the sstatus/counter rules; writes go
    // through the same masking/ignore rules as csrrw execution.
    uint64_t csr(uint32_t id) const;
    void setCsr(uint32_t id, uint64_t v);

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
    //   -3  exception instruction (ecall/ebreak; wfi/sfence.vma/
    //       fence.i markers are NOPs, mret/sret/uret execute the
    //       privileged return)
    //   -4  unsupported IR node or expression
    int step(uint64_t stepBudget = kRv64StepBudget);

    // ---- Execution trace + rewind (bs/bc support) ----
    //
    // Same delta-undo design as Arm64Emu (see include/dc/
    // arm64_interp.hpp): each Rv64TraceRecord holds the pre-step values
    // of only the registers the instruction wrote (first write wins
    // within a step) plus every memory store's pre-store bytes, and
    // rewind() applies the undos newest-first — O(touched state) per
    // undone instruction instead of O(full file).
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
    // Coverage/limits: the x0..x31 file, the kRv64CsrTmp scratch
    // slot, and CSR writes (recorded under kCsrTraceBase + slot pseudo
    // ids — see the .cpp) are traced; pc/steps are carried by the
    // record itself.
    // haltPc_/stackTop_/reservationAddr_ are host configuration, not
    // per-step state — setHaltPc()/mapStack() changes mid-trace and the
    // LR reservation are not undone (same caveat class as
    // Arm64Emu::setPc register pokes). Host-side reg()/write() pokes
    // while stopped are likewise not trace records.
    // .retrace import/export lives in dc/retrace.hpp + the dc_gdbemu
    // glue (src/retrace64.cpp) — it serializes this delta trace
    // verbatim, so every traced register id (x0..x31, kRv64CsrTmp,
    // and the kCsrTraceBase CSR pseudo-ids) round-trips exactly.
    void startTrace(uint64_t capacity = 4096);
    void clearTrace();
    bool tracing() const { return traceOn_; }
    uint64_t traceCapacity() const { return traceCap_; }
    uint64_t traceSize() const { return trace_.size(); }
    const std::deque<Rv64TraceRecord>& trace() const { return trace_; }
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
    void importTrace(std::deque<Rv64TraceRecord> records,
                     uint64_t capacity, uint64_t baseSteps, Addr basePc);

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
    // Inner step body (halt check/fetch/decode/execInsn); wrapped by
    // step() which adds the trace hooks. Same return codes as step().
    int stepExec(uint64_t stepBudget);
    // Records the pre-write value of `id` once per traced step.
    // Cheap early-out: two branches when tracing is off.
    void noteRegOld(uint32_t id);
    // Same for a CSR slot: records the pre-write value under the
    // kCsrTraceBase pseudo-id so undoRecord/retrace round-trip CSR
    // changes like register writes.
    void noteCsrOld(uint32_t slot);
    // Captures the post-step deltas into a record and enforces the
    // ring capacity. Called from step() for every rc != 1.
    void recordStep(int rc, Addr pcBefore, uint64_t stepsBefore);
    // Reverts one record's writes (reverse order) and register deltas,
    // then restores pc_/steps_ to the record's pre-instruction values.
    void undoRecord(const Rv64TraceRecord& r);
    // Writes `size` (<=8) bytes directly into the regions, bypassing
    // trace hooks. Used only by undoRecord().
    void restoreMem(Addr addr, uint32_t size, uint64_t old);

    std::vector<Region> regions_;
    Addr stackTop_ = 0;   // sp value primed by reset(); 0 = no stack
    uint64_t regs_[32] = {};
    uint64_t scratch_ = 0;         // kRv64CsrTmp staging slot
    uint64_t csr_[4096] = {};      // Zicsr CSR file (see file header)
    uint64_t reservationAddr_ = ~0ull;  // LR reservation (kNoReservation)
    uint32_t reservationWidth_ = 4;  // cell width of the reserving LR
    int pendingOpaque_ = -1;       // dst reg of an Assign(Opaque) awaiting
                                   // its paired sc atomic store (-1 none)
    bool jumped_ = false;          // a Call stmt already set pc_ this insn
    Addr pc_ = 0;
    Addr haltPc_ = kRv64HaltPc;
    uint64_t steps_ = 0;
    Rv64FaultKind lastFault_ = Rv64FaultKind::None;
    std::string lastError_;
    // ---- Trace internals (see the public API block above) ----
    // step() sets inStep_ around stepExec() so write()/setReg() record
    // undo data only for emulated accesses — host pokes stay silent.
    bool inStep_ = false;
    bool traceOn_ = false;
    uint64_t traceCap_ = 0;
    // steps_/pc at startTrace — the rewind-to-base validity check and
    // the rewindTo() base target (the ring may have wrapped past them).
    uint64_t traceStartSteps_ = 0;
    Addr traceStartPc_ = 0;
    std::deque<Rv64TraceRecord> trace_;
    // Undo data staged by the in-flight instruction.
    std::vector<Rv64MemWriteRecord> pendingWrites_;
    std::vector<Rv64RegRecord> pendingRegs_;
    // Fetched insn bytes staged by stepExec for the trace record
    // (traceInsnLen_ == 0 means "not captured" — fetch fault or
    // tracing off). Reset by step() on every traced step.
    uint32_t traceInsnLen_ = 0;
    std::array<uint8_t, 16> traceInsn_{};
};

}  // namespace dc
