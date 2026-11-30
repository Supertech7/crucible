#pragma once

#include <array>
#include <cstdint>
#include <deque>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "dc/elf.hpp"
#include "dc/result.hpp"

namespace dc {

// Byte-granular memory interface for the RV32IMC interpreter. Read/write
// span multiple bytes little-endian; implementations may back it with any
// region map (the differential test shares a stack with native code; the
// CLI emulator maps ELF sections plus a private stack).
struct MemAccess {
    virtual ~MemAccess() = default;
    virtual bool read(Addr addr, uint32_t size, uint32_t& out) = 0;
    virtual bool write(Addr addr, uint32_t size, uint32_t val) = 0;
};

struct Sim {
    uint32_t regs[32] = {};
    // FP register file: raw IEEE bit patterns. Single-precision values use
    // the low 32 bits; double-precision uses all 64.
    uint64_t fregs[32] = {};
    // Zicsr CSR file (addresses 0x000-0xFFF). cycle/time/instret and their
    // high halves are synthesized from the step counter on access.
    uint32_t csr[4096] = {};
    Addr pc = 0;
    uint64_t steps = 0;
    // RV32A reservation (single-hart model): the address of the most recent
    // lr.w, or kNoReservation when none is held. sc.w succeeds iff its
    // address matches; any write to the reserved word clears it.
    uint64_t reservationAddr = kNoReservation;
    static constexpr uint64_t kNoReservation = ~0ull;
};

// Independent RV32C expander (reference side; deliberately written in a
// different style than the decompiler's). Returns false for reserved,
// RV64-only, and floating-point encodings.
bool expandCompressed(uint16_t h, uint32_t& w);

// One instruction. Returns 0 = continue, 1 = halted at RA sentinel,
// -1 = fault, -2 = step budget exceeded, -3 = ecall/ebreak reached
// (execution cannot cross a syscall boundary — not a fault).
// Budget is tracked in Sim::steps; callers compare against their own
// limit via stepBudgetExceeded().
inline constexpr uint64_t kStepBudget = 10000000;

// Optional per-instruction metadata reported by stepInsn when a non-null
// InsnInfo is supplied (the default nullptr keeps existing callers
// unchanged). On entry the struct is zeroed; fields are filled once the
// instruction has been fetched and decoded — a fetch/decode fault leaves
// len == 0.
struct InsnInfo {
    uint32_t len = 0;     // instruction length in bytes (2 or 4)
    // jal/jalr with rd != x0 — pushes a return address. jal x0 and
    // jalr x0,* are jumps/returns, not calls.
    bool isCall = false;
    bool isRet = false;   // jalr x0, 0(rs1) — the standard return idiom
};
int stepInsn(Sim& s, MemAccess& mem, uint64_t stepBudget = kStepBudget,
             InsnInfo* info = nullptr);

// ---- Debugger-grade stepping support (Phase 5 groundwork) ----

// One memory access performed by the emulated CPU while an instruction
// executes under Emulator::step/run/stepOver with access logging enabled.
// Instruction-fetch reads are recorded too; `fetch` marks them so callers
// can separate code reads from data reads. Fetch detection is a heuristic:
// a data read whose address equals the instruction's own pc is also
// flagged (architecturally rare — pc is not a GPR source).
struct MemAccessEvent {
    uint64_t step = 0;    // 1-based instruction counter (Sim::steps)
    Addr pc = 0;          // pc of the executing instruction
    bool write = false;
    bool fetch = false;   // instruction fetch (read at the insn's pc)
    Addr addr = 0;
    uint32_t size = 0;
    uint32_t value = 0;   // little-endian bytes stored or loaded
};

// Direction filter for Emulator::addWatchpoint.
enum class WatchKind : uint8_t { Read = 1, Write = 2, ReadWrite = 3 };

// A watchpoint hit: which watchpoint matched and the access that hit it.
// Fetches never produce hits (code reads are not data watchpoints).
struct WatchHit {
    Addr watchAddr = 0;   // base address of the matched watchpoint
    Addr pc = 0;          // pc of the accessing instruction
    bool write = false;
    Addr addr = 0;        // accessed address
    uint32_t size = 0;
    uint32_t value = 0;   // little-endian bytes stored or loaded
};

// Sentinel PC/RA value that halts execution (checked before fetch).
inline constexpr Addr kEmuHalt = 0x7fff0000;

// ---- Execution trace + time-travel rewind (Phase 5 groundwork) ----

// Detail level for Emulator::startTrace. All modes except PcOnly record
// enough state for rewind(); PcOnly is a cheap coverage log with no
// time-travel support.
enum class TraceMode : uint8_t {
    PcOnly = 0,      // step counter + pc (+ insn length) only; no rewind
    WritesOnly = 1,  // + memory writes (old+new) and post-step reg/CSR state
    Full = 2,        // + up to 4 raw fetched insn bytes
};

// One memory store performed by a traced instruction. `value` is the
// little-endian bytes stored; `oldValue` is what the bytes held before the
// store — the undo data rewind() uses to restore memory.
struct MemWriteRecord {
    Addr addr = 0;
    uint32_t size = 0;      // 1..4 (MemAccess::write granularity)
    uint32_t value = 0;
    uint32_t oldValue = 0;
};

// Copy-on-write image of the 4096-entry CSR file. Trace records share one
// image until a step actually modifies a CSR, so the 16 KiB cost is paid
// once per CSR write instead of once per step.
struct TraceCsrImage {
    std::array<uint32_t, 4096> v{};
};

// One traced instruction (one step()/stepOver() increment of Sim::steps).
// `pc`/`step` describe the instruction; the remaining fields are the
// post-execution machine state needed by rewind(). Records are kept in a
// bounded FIFO (see Emulator::startTrace): when the ring is full the
// oldest record drops off, after which rewind() can no longer reach the
// dropped prefix.
struct TraceRecord {
    int result = 0;         // step() return code (0 ok, <0 fault/budget/syscall)
    uint64_t step = 0;      // Sim::steps after this instruction (1-based)
    Addr pc = 0;            // pc of the executed instruction
    uint32_t insnLen = 0;   // 0 on decode/fetch fault, else 2 or 4
    uint32_t insn = 0;      // up to 4 fetched bytes LE (Full mode only)
    // Memory stores committed by this instruction, in execution order
    // (WritesOnly/Full; always empty in PcOnly).
    std::vector<MemWriteRecord> writes;
    // Post-step architectural state (WritesOnly/Full; zeroed in PcOnly).
    // regs/fregs are full files; csr is a shared COW image.
    uint32_t regs[32] = {};
    uint64_t fregs[32] = {};
    Addr nextPc = 0;                  // pc after the instruction
    uint64_t steps = 0;               // == step (kept for symmetry)
    uint64_t reservationAddr = Sim::kNoReservation;
    std::shared_ptr<TraceCsrImage> csr;
};

// RV32IMC emulator over an ELF image: alloc sections become memory regions
// (file bytes for PROGBITS, zeros for NOBITS), plus a private stack. Stores
// to any mapped region succeed; unmapped accesses fault.
class Emulator : public MemAccess {
public:
    // Builds regions from the ELF's allocated sections. Fails only when the
    // ELF has no alloc sections at all.
    static Result<Emulator> create(const ElfFile& elf);

    // Runs `entry` with args in a0..a(n-1) (n <= 8), ra = kEmuHalt,
    // sp = stack top - 16. Returns a0 on normal halt; throws nothing —
    // check `faulted`/`steps` on the result.
#if defined(__GNUC__) || defined(__clang__)
    // GCC 15 promotes -Wchanges-meaning to a hard error: this nested
    // `Result` shadows the dc::Result template used by create() above.
    // The shadowing is intentional (Emulator::Result is the run() result
    // type); silence the diagnostic around the declaration only.
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wchanges-meaning"
#endif
    struct Result {
        bool ok = false;        // reached kEmuHalt
        bool faulted = false;   // bad memory/encoding (budget exhaustion
                                // leaves all three flags false)
        bool syscall = false;   // stopped at ecall/ebreak (pc = that insn)
        uint32_t a0 = 0;
        Addr pc = 0;            // pc at halt/fault
        uint64_t steps = 0;
    };
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif
    Result run(Addr entry, const std::vector<uint32_t>& args,
               uint64_t stepBudget = kStepBudget);

    // Resets the machine and primes execution state exactly like run()
    // does (regs/fregs/csr cleared, sp = stack top, ra = kEmuHalt, args in
    // a0..a7, pc = entry, steps = 0). Also clears the access log and
    // watchpoint hit FIFO; configured watchpoints and the access-log
    // capacity are kept. Afterwards step()/stepOver() drive
    // debugger-style single stepping; run() is reset() + a step loop.
    void reset(Addr entry, const std::vector<uint32_t>& args = {});

    // Executes exactly one instruction; return codes match stepInsn
    // (0 continue, 1 halt, -1 fault, -2 budget, -3 syscall). Memory
    // accesses performed are appended to the access log (when enabled)
    // and checked against watchpoints. lastInsn() reports the decoded
    // instruction metadata afterwards.
    int step(uint64_t stepBudget = kStepBudget);

    // Executes one instruction; when it is a call (InsnInfo::isCall —
    // jal/jalr that writes a link register), keeps stepping until pc
    // reaches the call's
    // fall-through address — i.e. step-over-call. Returns 0 on success,
    // otherwise the same codes as step(). Nested calls are followed
    // implicitly; a callee that tail-calls away or never returns ends at
    // the step budget (-2). Watchpoint hits do not stop stepOver — poll
    // watchHits() between calls for watchpoint-aware stepping.
    int stepOver(uint64_t stepBudget = kStepBudget);

    // Register-file accessors for debugger views. GPR indices are masked
    // to 5 bits; index 0 always reads 0. f-register accessors exchange raw
    // IEEE bit patterns (FLEN=64 NaN boxing applies on writes through the
    // emulated .s/.d insns, not here — callers store full-width patterns).
    void setReg(uint32_t i, uint32_t v) { sim_.regs[i & 31] = v; sim_.regs[0] = 0; }
    uint64_t freg(uint32_t i) const { return sim_.fregs[i & 31]; }
    void setFreg(uint32_t i, uint64_t bits) { sim_.fregs[i & 31] = bits; }
    // CSR access honors the synthesized counter CSRs (cycle/time/instret
    // read as the step counter); writes go through csrWrite so counter
    // CSR writes are ignored exactly as in emulated code.
    uint32_t csr(uint32_t i) const;
    void setCsr(uint32_t i, uint32_t v);

    // Byte-granular little-endian memory helpers for debugger views
    // (sizes 1..8). These run outside instruction execution: they are
    // never recorded in the access log and never trigger watchpoints.
    // readMem requires every byte to be mapped; writeMem additionally
    // requires every byte to land in a writable region (see Region::
    // writable — SHF_WRITE sections and the stack; read-only sections
    // refuse debugger pokes while emulated stores remain permissive).
    bool readMem(Addr addr, uint32_t size, uint64_t& out);
    bool writeMem(Addr addr, uint32_t size, uint64_t val);

    // Access log: a bounded FIFO of every memory access performed while an
    // instruction executes under step()/run()/stepOver(). Capacity 0
    // (default) disables recording; the oldest events drop off when full.
    // Calls to read()/write() outside instruction execution (e.g. via
    // readMem or a debugger's own inspection) are never recorded.
    void setAccessLogCapacity(uint64_t capacity) { accessLogCap_ = capacity; }
    uint64_t accessLogCapacity() const { return accessLogCap_; }
    const std::deque<MemAccessEvent>& accessLog() const { return accessLog_; }
    void clearAccessLog() { accessLog_.clear(); }

    // Watchpoints: an access whose byte range intersects
    // [addr, addr+size) and whose direction matches `kind` appends a
    // WatchHit to a bounded FIFO (kMaxWatchHits entries). Instruction
    // fetches never trigger hits. Watchpoints are checked only for
    // accesses inside step()/run()/stepOver(), not external read/write.
    bool addWatchpoint(Addr addr, uint32_t size, WatchKind kind);
    void clearWatchpoints() { watchpoints_.clear(); }
    const std::deque<WatchHit>& watchHits() const { return watchHits_; }
    void clearWatchHits() { watchHits_.clear(); }

    // Metadata of the most recently executed instruction (step/stepOver).
    const InsnInfo& lastInsn() const { return lastInsn_; }

    // ---- Execution trace + rewind ----
    //
    // startTrace() begins recording one TraceRecord per executed
    // instruction under step()/stepOver(). It captures the current Sim as
    // the rewind base state, so call it AFTER reset() (reset() and run()
    // discard any active trace — a new execution invalidates old step
    // numbering). capacity bounds the record FIFO: when full, the oldest
    // records drop off (wraparound policy — the trace always holds the
    // most recent `capacity` steps). capacity 0 disables recording.
    //
    // rewind(nSteps) restores the machine to the state nSteps traced
    // instructions ago: memory writes are undone via their recorded
    // oldValue (applied in exact reverse order), registers/fregs/pc/
    // steps/reservation/CSR come from the target record's post-step
    // snapshot, and the undone tail of the trace is discarded so a
    // subsequent step() re-records from the rewound point. Returns false
    // (no state change) when tracing is off, the mode is PcOnly, nSteps
    // is 0 is NOT an error (returns true), or nSteps exceeds the retained
    // history — including rewinding to the trace base after the ring has
    // wrapped. stepBack() is rewind(1).
    //
    // When tracing is off there is zero recording overhead: step() pays
    // only a branch, and write() skips old-value capture.
    void startTrace(TraceMode mode = TraceMode::Full,
                    uint64_t capacity = 4096);
    void clearTrace();
    bool tracing() const { return traceOn_; }
    TraceMode traceMode() const { return traceMode_; }
    uint64_t traceCapacity() const { return traceCap_; }
    const std::deque<TraceRecord>& trace() const { return trace_; }
    bool rewind(uint64_t nSteps);
    bool stepBack() { return rewind(1); }
    // rewindTo(pc) is a targeted rewind: it finds the most recent
    // retained TraceRecord whose instruction pc == `pc` and rewinds to
    // just before that instruction executed — afterwards pc() == `pc`
    // and regs/fregs/memory/CSR reflect the pre-instruction state (the
    // same post-state rewind() produces for that point). When no
    // retained record ran at `pc` but `pc` equals the trace base pc,
    // it rewinds to the base; otherwise it returns false (no state
    // change). Returns false too when tracing is off, the mode is
    // PcOnly, or the ring has wrapped past the needed history.
    bool rewindTo(Addr pc);

    // Trace import (used by dc::replayTrace / .retrace files): installs
    // a previously recorded trace ring so rewind()/stepBack()/rewindTo()
    // operate on the loaded history. `baseState` must be the Sim
    // snapshot captured when the trace started (see traceBaseState());
    // it becomes the rewind-to-base target, so pass the real base when
    // known — a default Sim makes base rewind restore zeros. The
    // emulator's LIVE state is not modified: memory must already
    // reflect the trace's final state (re-run the program) for
    // rewind()'s write-undo to be correct. Importing while a trace is
    // active replaces it; capacity 0 disables recording but keeps the
    // ring queryable.
    void importTrace(std::deque<TraceRecord> records, TraceMode mode,
                     uint64_t capacity, const Sim& baseState);
    // Sim snapshot captured by startTrace — the state rewind-to-base
    // restores. Meaningful only while/after a trace was started.
    const Sim& traceBaseState() const { return traceBase_; }

    // Machine state accessors for debugger views.
    Addr pc() const { return sim_.pc; }
    // Minimal additive setter for debugger-driven pc writes (GDB RSP
    // `P`/`G` packets, address-qualified resume, `vRun`). Direct writes
    // bypass the trace machinery: while a trace is active a pc write is
    // not a trace record, so rewind() semantics across it are
    // undefined (same caveat as other host-side register pokes).
    void setPc(Addr pc) { sim_.pc = pc; }
    uint64_t steps() const { return sim_.steps; }
    const Sim& sim() const { return sim_; }

    // MemAccess
    bool read(Addr addr, uint32_t size, uint32_t& out) override;
    bool write(Addr addr, uint32_t size, uint32_t val) override;

    uint32_t reg(uint32_t i) const { return sim_.regs[i & 31]; }

    // Debugger view: extents of the mapped memory regions, for protocol
    // annexes that describe the address space (e.g. GDB RSP
    // qXfer:memory-map:read). Regions are reported in creation order —
    // ELF alloc sections first, the private stack last. Indices are
    // valid for [0, regionCount()).
    size_t regionCount() const { return regions_.size(); }
    Addr regionBase(size_t i) const { return regions_[i].base; }
    uint64_t regionSize(size_t i) const { return regions_[i].bytes.size(); }
    // Whether debugger-side writes (writeMem) may target this region.
    bool regionWritable(size_t i) const { return regions_[i].writable; }

private:
    struct Region {
        Addr base = 0;
        std::vector<uint8_t> bytes;
        // SHF_WRITE-derived writability (set by create() from the ELF
        // section flags; the private stack is always writable). Gates
        // only Emulator::writeMem — debugger pokes via GDB RSP M/X and
        // similar host-side writes refuse non-writable regions
        // (read-only .text/.rodata report failure, matching what a
        // memory-map annex advertises as rom). Emulated stores through
        // write() stay permissive: the interpreter deliberately does
        // not fault on writes to mapped read-only regions.
        bool writable = true;
    };
    struct Watchpoint {
        Addr addr = 0;
        uint32_t size = 0;
        WatchKind kind = WatchKind::Write;
    };
    std::vector<Region> regions_;
    Addr stackTop_ = 0;
    Sim sim_;
    // Debugger stepping state. inStep_ gates access-log/watchpoint
    // recording so external MemAccess calls stay silent.
    bool inStep_ = false;
    InsnInfo lastInsn_{};
    uint64_t accessLogCap_ = 0;
    std::deque<MemAccessEvent> accessLog_;
    std::vector<Watchpoint> watchpoints_;
    std::deque<WatchHit> watchHits_;
    static constexpr uint64_t kMaxWatchHits = 4096;
    // Execution-trace state (see the public API block above). traceBase_
    // is a full Sim snapshot taken at startTrace; traceStartStep_ is
    // sim_.steps at that moment, used to detect whether the ring still
    // reaches back to the base (rewind-to-base is only valid unwrapped).
    TraceMode traceMode_ = TraceMode::PcOnly;
    uint64_t traceCap_ = 0;
    bool traceOn_ = false;
    uint64_t traceStartStep_ = 0;
    Sim traceBase_{};
    std::deque<TraceRecord> trace_;
    // Stores committed by the in-flight instruction, awaiting recordStep.
    std::vector<MemWriteRecord> pendingWrites_;
    // CSR COW image matching the most recently recorded post-step state.
    std::shared_ptr<TraceCsrImage> csrNow_;
    // Records one completed memory access (call only on success, and only
    // meaningful while inStep_).
    void noteAccess(bool write, Addr addr, uint32_t size, uint32_t value);
    // ---- Trace internals ----
    // Captures the post-step state into a TraceRecord and enforces the
    // ring capacity. Called from step() for every non-halt result.
    void recordStep(int rc, Addr pcBefore, uint32_t insnRaw);
    // Writes `size` (<=4) bytes directly into the regions, bypassing
    // access-log/watchpoint/trace recording. Used only by rewind() to
    // apply recorded oldValues.
    void patchMem(Addr addr, uint32_t size, uint32_t val);
};

}  // namespace dc
