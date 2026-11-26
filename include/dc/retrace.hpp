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

}  // namespace dc
