#pragma once

// .retrace — serialized execution-trace files (BUILD_PLAN Phase 5
// time-travel trace store, compact-binary slice).
//
// A .retrace file captures an Emulator's trace ring (the TraceRecord
// history produced by startTrace/step) plus the metadata needed to
// inspect or replay it later: architecture id, trace mode, ring
// capacity at record time, record count, and — when available — the
// Sim snapshot the trace was based on (the rewind-to-base state).
//
// Layout (little-endian, version 1):
//
//   [0..7]   magic "DCRTRACE"
//   [8..11]  u32 format version (currently 1)
//   [12..15] u32 header block length (headerLen)
//   [16..]   header block (headerLen bytes; fields below, rest skipped)
//            then a sequence of TLV sections:
//              u32 sectionId, u64 sectionLen, payload[sectionLen]
//              id 1 = base Sim snapshot (fixed size)
//              id 2 = CSR image table (dedup'd COW images)
//              id 3 = record array
//              id 4 = comment string (u32 len + bytes)
//            unknown section ids are skipped (forward compat)
//   [end-4..end] u32 FNV-1a checksum over all preceding bytes
//
// The loader is fuzz-hardened: every length is bounds-checked against
// the file size, counts are validated against remaining bytes before
// allocation, and any truncation/corruption/checksum mismatch yields a
// clean Result error — never a crash.
//
// Replay model: replayTrace() installs the loaded records into an
// Emulator's trace ring (Emulator::importTrace) so rewind()/stepBack()/
// rewindTo() operate on the loaded history. The emulator's LIVE state
// is not modified by the import — its memory must already reflect the
// trace's final state (re-run the same program on a fresh emulator)
// because rewind() restores memory by applying recorded oldValues.
// When the file carries a base Sim snapshot, rewind-to-base restores
// that exact state; without one, base rewind is unreachable (same rule
// as a wrapped ring).
//
// TODO(parent): --trace FILE / --replay FILE CLI flags — wire
// saveTrace()/loadTrace()/replayTrace() into src/cli (e.g. record a
// trace during --emulate, or --replay FILE to time-travel a saved run).

#include <array>
#include <cstdint>
#include <deque>
#include <string>
#include <vector>

#include "dc/interp.hpp"
#include "dc/result.hpp"

namespace dc {

// File-level metadata recovered by loadTrace (also accepted by
// saveTrace's records+meta overload for callers building a file
// without a live Emulator).
struct TraceFileMeta {
    uint32_t archId = 0xffffffffu;  // ArchId value; 0xffffffff = unknown
    uint32_t traceMode = 0;         // TraceMode value
    uint64_t recordCount = 0;
    uint64_t capacity = 0;          // ring capacity at record time
    uint64_t baseSteps = 0;         // Sim::steps at trace start
    uint64_t entryPc = 0;           // trace base pc (== baseState.pc)
    bool hasBaseState = false;      // base Sim snapshot present in file
    std::string comment;            // optional free-form note
};

// Everything loadTrace() recovers: metadata, the optional base Sim
// snapshot (valid iff meta.hasBaseState), and the record array with
// CSR images already re-shared (records that referenced the same COW
// image in the file share one TraceCsrImage here too).
struct TraceData {
    TraceFileMeta meta;
    Sim baseState{};
    std::vector<TraceRecord> records;
};

// Serialize an emulator's current trace ring plus its trace-base Sim
// snapshot. Fails (clean error) when the emulator has no active trace
// or the file cannot be written.
Result<void> saveTrace(const std::string& path, const Emulator& emu);

// Serialize an explicit record set. `meta` supplies the header fields;
// `baseState` (may be nullptr) supplies the rewind-to-base Sim snapshot
// and sets meta.hasBaseState on write. Record CSR images are dedup'd
// by pointer identity, matching the emulator's COW sharing.
Result<void> saveTrace(const std::string& path,
                       const std::vector<TraceRecord>& records,
                       TraceFileMeta meta, const Sim* baseState);

// Parse and validate a .retrace file. Never crashes on malformed
// input: bad magic/version, truncation, count/length mismatches, and
// checksum failures all return !ok with a descriptive error.
Result<TraceData> loadTrace(const std::string& path);

// Install `trace` into `emu`'s trace ring so rewind()/stepBack()/
// rewindTo() work on the loaded history (PcOnly traces import but
// cannot rewind, matching live behavior). `emu`'s live machine state is
// untouched — its memory should already match the trace's end state
// (re-run the program first) for rewind()'s write-undo to be correct.
Result<void> replayTrace(Emulator& emu, const TraceData& trace);

// Convenience overload: replay raw records without file metadata.
// Without a baseState, rewind-to-base is unreachable; meta fields
// default to "unknown".
Result<void> replayTrace(Emulator& emu,
                         const std::vector<TraceRecord>& records,
                         const TraceFileMeta& meta = {},
                         const Sim* baseState = nullptr);

// ---------------------------------------------------------------------------
// Arch-generic (64-bit engine) trace records — section id 5
// ---------------------------------------------------------------------------
//
// Arm64Emu (AArch64), X64Emu (x86-64), and Rv64Emu (RV64) keep
// per-step DELTA undo records — the pre-write value of each register
// the instruction touched plus each store's pre-store bytes — rather
// than the RV32 Emulator's post-step full-state snapshots. The
// .retrace format carries those deltas verbatim in a dedicated TLV
// section (id 5), so every register id the engine traces round-trips
// exactly: AArch64 GPRs/sp/NZCV and the full 128-bit v0..v31 file;
// x86-64 GPRs, EFLAGS pseudo-regs, xmm/ymm/zmm chunks, k-masks, and
// x87 slots; RV64 x0..x31 plus the kRv64CsrTmp scratch slot. There is
// NO base Sim snapshot for these files (meta.hasBaseState == false):
// delta records hold absolute pre-instruction values, so the retained
// ring is self-sufficient for rewind() — the same argument the
// engines' own rewind() makes. meta.baseSteps/meta.entryPc carry the
// traceStart markers rewindTo()'s base check needs.
//
// Format stays version 1: section id 5 is additive (older loaders skip
// unknown sections and then fail cleanly on the missing RV32 record
// section). RV32 files are byte-for-byte unchanged.
//
// Per-record payload (all little-endian):
//   u32 result, u64 step(pre), u64 stepsAfter, u64 pc, u64 nextPc,
//   u32 insnLen + insn[insnLen] (<=16 bytes; 0 = not captured),
//   u32 nWrites { u64 addr, u32 size(1..64),
//                 u64 old[ceil(size/8)], u64 val[ceil(size/8)] },
//   u32 nRegs   { u32 id, u32 nbits(1..512),
//                 u64 old[ceil(nbits/64)] }.
// Register `old` words are the engine's pre-instruction value; how
// they map back onto Arm64RegRecord/X64RegRecord is defined by the
// per-engine glue in src/retrace64.cpp.

struct ArchMemWrite {
    Addr addr = 0;
    uint32_t size = 0;                     // bytes, 1..64
    std::array<uint64_t, 8> old{};         // pre-store bytes, LE
    std::array<uint64_t, 8> val{};         // stored bytes, LE
};

struct ArchRegWrite {
    uint32_t id = 0;                       // engine IR register id
    uint32_t nbits = 0;                    // meaningful width, <=512
    std::array<uint64_t, 8> old{};         // pre-insn value, LE words
};

struct ArchTraceRecord {
    int result = 0;
    uint64_t step = 0;        // steps_ before the instruction
    uint64_t stepsAfter = 0;  // steps_ after the instruction
    Addr pc = 0;              // pc of the executed instruction
    Addr nextPc = 0;          // pc after the instruction
    uint32_t insnLen = 0;     // <=16; 0 = not captured
    std::array<uint8_t, 16> insn{};
    std::vector<ArchMemWrite> writes;
    std::vector<ArchRegWrite> regs;
};

struct ArchTraceData {
    TraceFileMeta meta;
    std::vector<ArchTraceRecord> records;
};

// Serialize an arch-generic record set as a .retrace file (section 5).
// `archId` is the ArchId value written to the header (ArchId::AARCH64 /
// ArchId::X64). meta.recordCount/hasBaseState are set by the writer;
// meta.baseSteps/meta.entryPc should carry the trace-start markers
// (Arm64Emu/X64Emu::traceStartSteps/traceStartPc) so rewindTo()'s base
// check survives the round-trip.
Result<void> saveArchTrace(const std::string& path, uint32_t archId,
                           const std::vector<ArchTraceRecord>& records,
                           TraceFileMeta meta);

// Parse a .retrace file containing section-5 records. Fails cleanly on
// RV32-format files (no section 5), truncation, count/length
// mismatches, and checksum errors — same guarantees as loadTrace.
Result<ArchTraceData> loadArchTrace(const std::string& path);

// Per-engine convenience wrappers — declared here, defined in
// src/retrace64.cpp (lib dc_gdbemu) because lib dc cannot link
// dc_arm_emu/dc_x64_emu/dc_rv64_emu (they reach back into dc — a
// static-lib cycle, see gdbrsp.hpp). saveTrace fills meta from the
// live trace ring (archId, capacity, recordCount, traceMode =
// Full-equivalent, baseSteps/entryPc = traceStart markers);
// replayTrace converts the records back and installs them via
// Arm64Emu/X64Emu/Rv64Emu::importTrace. replayTrace rejects files
// whose meta.archId names a different arch.
class Arm64Emu;
class X64Emu;
class Rv64Emu;
Result<void> saveTrace(const std::string& path, const Arm64Emu& emu);
Result<void> saveTrace(const std::string& path, const X64Emu& emu);
Result<void> saveTrace(const std::string& path, const Rv64Emu& emu);
Result<void> replayTrace(Arm64Emu& emu, const ArchTraceData& trace);
Result<void> replayTrace(X64Emu& emu, const ArchTraceData& trace);
Result<void> replayTrace(Rv64Emu& emu, const ArchTraceData& trace);

}  // namespace dc
