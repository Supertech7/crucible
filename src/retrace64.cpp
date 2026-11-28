// .retrace glue for the 64-bit execution engines
// (Arm64Emu/X64Emu/Rv64Emu).
//
// This file lives in lib dc_gdbemu (NOT dc) because dc::Arm64Emu /
// dc::X64Emu / dc::Rv64Emu live in dc_arm_emu/dc_x64_emu/dc_rv64_emu,
// which reach back into dc through dc_arch/dc_x86 — linking them into
// dc itself would create a static-library cycle (same constraint as
// src/gdbemu_adapters.cpp).
//
// The engines keep per-step DELTA undo records (pre-write register and
// memory values); the .retrace section-5 payload (see
// include/dc/retrace.hpp) serializes those deltas verbatim, so the
// conversion below is a field rename, not a re-encoding:
//
//   Arm64MemWriteRecord{addr,size,old,val} -> ArchMemWrite (old/val in
//       word 0; arm64 stores are <=8 bytes so one word always suffices)
//   Arm64RegRecord{id,oldLo,oldHi} -> ArchRegWrite{nbits=128 for v-reg
//       ids 0x4000..0x401F else 64, old={oldLo[,oldHi]}}
//   X64MemWriteRecord{addr,size,old[8],val[8]} -> ArchMemWrite (words
//       copied up to ceil(size/8))
//   X64RegRecord{id,oldNbits,oldW[8]} -> ArchRegWrite{nbits=oldNbits,
//       old=oldW}
//   Rv64MemWriteRecord{addr,size,old,val} -> ArchMemWrite (same
//       single-word shape as Arm64)
//   Rv64RegRecord{id,old} -> ArchRegWrite{nbits=64, old={old}}
//       (x0..x31 and kRv64CsrTmp are all 64-bit slots)
//
// insnLen/insn (fetched instruction bytes) and stepsAfter (post-step
// Sim::steps equivalent) round-trip for display/metadata; rewind()
// ignores them, exactly like the engines' own undo path.
//
// Known gaps (documented, not silent):
//   * haltPc_/stackTop_ are host configuration, not per-step state —
//     a .retrace does not restore them (same caveat as the engines'
//     own rewind; setHaltPc()/mapStack() mid-trace is not undone).
//   * gprShadow_ (x64) is per-instruction scratch, never traced.
//   * There is no base Sim snapshot: rewind-to-base relies on the
//     traceStart markers stored in meta.baseSteps/meta.entryPc, which
//     are only meaningful while the imported ring still reaches the
//     trace start (unwrapped) — identical semantics to the live
//     engines' rewindTo().

#include "dc/retrace.hpp"

#include "dc/arm64_interp.hpp"
#include "dc/riscv64_interp.hpp"
#include "dc/x64_interp.hpp"

#include <cstring>

namespace dc {
namespace {

constexpr uint32_t kArm64MaxWriteBytes = 8;   // memWrite granularity

// Words needed to hold `nbits` meaningful bits (1..8 for <=512 bits).
uint32_t archWords(uint32_t nbits) {
    return nbits == 0 ? 0 : (nbits + 63) / 64;
}

// ---------------- Arm64Emu ----------------

ArchTraceRecord arm64ToArch(const Arm64TraceRecord& r) {
    ArchTraceRecord a;
    a.result = r.result;
    a.step = r.step;
    a.stepsAfter = r.stepsAfter;
    a.pc = r.pc;
    a.nextPc = r.nextPc;
    a.insnLen = r.insnLen;
    a.insn = r.insn;
    a.writes.reserve(r.writes.size());
    for (const Arm64MemWriteRecord& w : r.writes) {
        ArchMemWrite aw;
        aw.addr = w.addr;
        aw.size = w.size;
        aw.old[0] = w.old;
        aw.val[0] = w.val;
        a.writes.push_back(aw);
    }
    a.regs.reserve(r.regs.size());
    for (const Arm64RegRecord& g : r.regs) {
        ArchRegWrite ag;
        ag.id = g.id;
        if (g.id >= 0x4000 && g.id < 0x4020) {
            ag.nbits = 128;                 // full v register
            ag.old[0] = g.oldLo;
            ag.old[1] = g.oldHi;
        } else {
            ag.nbits = 64;                  // regs_ file is u64-wide
            ag.old[0] = g.oldLo;
        }
        a.regs.push_back(ag);
    }
    return a;
}

// Converts one arch record back. Returns false with `err` set when the
// record cannot be represented by Arm64TraceRecord (only possible for
// hand-built/foreign files: stores wider than memWrite's 8 bytes).
bool archToArm64(const ArchTraceRecord& a, Arm64TraceRecord& r,
                 std::string& err) {
    r = Arm64TraceRecord{};
    r.result = a.result;
    r.step = a.step;
    r.stepsAfter = a.stepsAfter;
    r.pc = a.pc;
    r.nextPc = a.nextPc;
    const uint32_t ilen =
        a.insnLen > sizeof(r.insn) ? static_cast<uint32_t>(sizeof(r.insn))
                                   : a.insnLen;
    std::memcpy(r.insn.data(), a.insn.data(), ilen);
    r.insnLen = ilen;
    r.writes.reserve(a.writes.size());
    for (const ArchMemWrite& w : a.writes) {
        if (w.size == 0 || w.size > kArm64MaxWriteBytes) {
            err = "retrace: write wider than 8 bytes cannot be "
                  "represented by Arm64Emu";
            return false;
        }
        Arm64MemWriteRecord wr;
        wr.addr = w.addr;
        wr.size = w.size;
        wr.old = w.old[0];
        wr.val = w.val[0];
        r.writes.push_back(wr);
    }
    r.regs.reserve(a.regs.size());
    for (const ArchRegWrite& g : a.regs) {
        Arm64RegRecord gr;
        gr.id = g.id;
        gr.oldLo = g.old[0];
        // oldHi is only consumed for v-register ids (0x4000..0x401F);
        // scalar ids ignore it, so a short word count degrades to 0.
        gr.oldHi = archWords(g.nbits) > 1 ? g.old[1] : 0;
        r.regs.push_back(gr);
    }
    return true;
}

// ---------------- Rv64Emu ----------------

ArchTraceRecord rv64ToArch(const Rv64TraceRecord& r) {
    ArchTraceRecord a;
    a.result = r.result;
    a.step = r.step;
    a.stepsAfter = r.stepsAfter;
    a.pc = r.pc;
    a.nextPc = r.nextPc;
    a.insnLen = r.insnLen;
    a.insn = r.insn;
    a.writes.reserve(r.writes.size());
    for (const Rv64MemWriteRecord& w : r.writes) {
        ArchMemWrite aw;
        aw.addr = w.addr;
        aw.size = w.size;
        aw.old[0] = w.old;
        aw.val[0] = w.val;
        a.writes.push_back(aw);
    }
    a.regs.reserve(r.regs.size());
    for (const Rv64RegRecord& g : r.regs) {
        ArchRegWrite ag;
        ag.id = g.id;
        ag.nbits = 64;                  // regs_ file + scratch_ are u64
        ag.old[0] = g.old;
        a.regs.push_back(ag);
    }
    return a;
}

// Converts one arch record back. Returns false with `err` set when the
// record cannot be represented by Rv64TraceRecord (only possible for
// hand-built/foreign files: stores wider than write()'s 8 bytes).
bool archToRv64(const ArchTraceRecord& a, Rv64TraceRecord& r,
                std::string& err) {
    r = Rv64TraceRecord{};
    r.result = a.result;
    r.step = a.step;
    r.stepsAfter = a.stepsAfter;
    r.pc = a.pc;
    r.nextPc = a.nextPc;
    const uint32_t ilen =
        a.insnLen > sizeof(r.insn) ? static_cast<uint32_t>(sizeof(r.insn))
                                   : a.insnLen;
    std::memcpy(r.insn.data(), a.insn.data(), ilen);
    r.insnLen = ilen;
    r.writes.reserve(a.writes.size());
    for (const ArchMemWrite& w : a.writes) {
        if (w.size == 0 || w.size > kArm64MaxWriteBytes) {
            err = "retrace: write wider than 8 bytes cannot be "
                  "represented by Rv64Emu";
            return false;
        }
        Rv64MemWriteRecord wr;
        wr.addr = w.addr;
        wr.size = w.size;
        wr.old = w.old[0];
        wr.val = w.val[0];
        r.writes.push_back(wr);
    }
    r.regs.reserve(a.regs.size());
    for (const ArchRegWrite& g : a.regs) {
        Rv64RegRecord gr;
        gr.id = g.id;
        // All traced RV64 register ids are 64-bit slots; a foreign
        // file's wider nbits degrades to the low word (undoRecord
        // ignores unknown ids anyway).
        gr.old = g.old[0];
        r.regs.push_back(gr);
    }
    return true;
}

// ---------------- X64Emu ----------------

ArchTraceRecord x64ToArch(const X64TraceRecord& r) {
    ArchTraceRecord a;
    a.result = r.result;
    a.step = r.step;
    a.stepsAfter = r.stepsAfter;
    a.pc = r.pc;
    a.nextPc = r.nextPc;
    a.insnLen = r.insnLen;
    a.insn = r.insn;
    a.writes.reserve(r.writes.size());
    for (const X64MemWriteRecord& w : r.writes) {
        ArchMemWrite aw;
        aw.addr = w.addr;
        aw.size = w.size;
        const uint32_t nw = archWords(w.size * 8);
        for (uint32_t i = 0; i < nw && i < 8; ++i) {
            aw.old[i] = w.old[i];
            aw.val[i] = w.val[i];
        }
        a.writes.push_back(aw);
    }
    a.regs.reserve(r.regs.size());
    for (const X64RegRecord& g : r.regs) {
        ArchRegWrite ag;
        ag.id = g.id;
        ag.nbits = g.oldNbits;
        const uint32_t nw = archWords(g.oldNbits);
        for (uint32_t i = 0; i < nw && i < 8; ++i) ag.old[i] = g.oldW[i];
        a.regs.push_back(ag);
    }
    return a;
}

bool archToX64(const ArchTraceRecord& a, X64TraceRecord& r,
               std::string& err) {
    (void)err;   // every arch record is representable (<=64B/<=512b)
    r = X64TraceRecord{};
    r.result = a.result;
    r.step = a.step;
    r.stepsAfter = a.stepsAfter;
    r.pc = a.pc;
    r.nextPc = a.nextPc;
    const uint32_t ilen =
        a.insnLen > sizeof(r.insn) ? static_cast<uint32_t>(sizeof(r.insn))
                                   : a.insnLen;
    std::memcpy(r.insn.data(), a.insn.data(), ilen);
    r.insnLen = ilen;
    r.writes.reserve(a.writes.size());
    for (const ArchMemWrite& w : a.writes) {
        X64MemWriteRecord wr;
        wr.addr = w.addr;
        wr.size = w.size;   // loader already bounded size to 1..64
        const uint32_t nw = archWords(w.size * 8);
        for (uint32_t i = 0; i < nw && i < 8; ++i) {
            wr.old[i] = w.old[i];
            wr.val[i] = w.val[i];
        }
        r.writes.push_back(wr);
    }
    r.regs.reserve(a.regs.size());
    for (const ArchRegWrite& g : a.regs) {
        X64RegRecord gr;
        gr.id = g.id;
        gr.oldNbits = g.nbits;   // loader bounded to <=512
        const uint32_t nw = archWords(g.nbits);
        for (uint32_t i = 0; i < nw && i < 8; ++i) gr.oldW[i] = g.old[i];
        // Keep the Bits invariant (masked to nbits): a foreign file
        // could carry stray high bits in the top word — mask them off
        // exactly like maskVal() does for live records.
        const uint32_t rem = g.nbits & 63;
        if (rem != 0 && nw > 0 && nw <= 8)
            gr.oldW[nw - 1] &= (uint64_t{1} << rem) - 1;
        r.regs.push_back(gr);
    }
    return true;
}

// Shared meta fill for saveTrace(emu): the delta ring has no base
// Sim; baseSteps/entryPc carry the traceStart markers rewindTo needs.
template <typename Emu>
TraceFileMeta archTraceMeta(const Emu& emu, uint32_t archId) {
    TraceFileMeta meta;
    meta.archId = archId;
    // The records carry insn bytes + write/reg deltas — the closest
    // TraceMode equivalent is Full (the mode field is informational;
    // the engines have no PcOnly/WritesOnly distinction).
    meta.traceMode = static_cast<uint32_t>(TraceMode::Full);
    meta.capacity = emu.traceCapacity();
    meta.baseSteps = emu.traceStartSteps();
    meta.entryPc = emu.traceStartPc();
    return meta;
}

// archId gate shared by both replayTrace overloads: accept the file's
// own arch or "unknown" (0xffffffff — hand-built ArchTraceData).
Result<void> checkArchId(const TraceFileMeta& meta, uint32_t want,
                         const char* engine) {
    if (meta.archId != want && meta.archId != 0xffffffffu) {
        return Result<void>::failure(
            std::string("retrace: file archId ") +
            std::to_string(meta.archId) + " does not match " + engine);
    }
    return Result<void>::success();
}

}  // namespace

Result<void> saveTrace(const std::string& path, const Arm64Emu& emu) {
    if (!emu.tracing() && emu.traceSize() == 0)
        return Result<void>::failure("emulator has no trace to save");
    std::vector<ArchTraceRecord> records;
    records.reserve(emu.traceSize());
    for (const Arm64TraceRecord& r : emu.trace())
        records.push_back(arm64ToArch(r));
    const uint32_t archId = static_cast<uint32_t>(ArchId::AARCH64);
    TraceFileMeta meta = archTraceMeta(emu, archId);
    return saveArchTrace(path, archId, records, meta);
}

Result<void> saveTrace(const std::string& path, const X64Emu& emu) {
    if (!emu.tracing() && emu.traceSize() == 0)
        return Result<void>::failure("emulator has no trace to save");
    std::vector<ArchTraceRecord> records;
    records.reserve(emu.traceSize());
    for (const X64TraceRecord& r : emu.trace())
        records.push_back(x64ToArch(r));
    const uint32_t archId = static_cast<uint32_t>(ArchId::X64);
    TraceFileMeta meta = archTraceMeta(emu, archId);
    return saveArchTrace(path, archId, records, meta);
}

Result<void> saveTrace(const std::string& path, const Rv64Emu& emu) {
    if (!emu.tracing() && emu.traceSize() == 0)
        return Result<void>::failure("emulator has no trace to save");
    std::vector<ArchTraceRecord> records;
    records.reserve(emu.traceSize());
    for (const Rv64TraceRecord& r : emu.trace())
        records.push_back(rv64ToArch(r));
    const uint32_t archId = static_cast<uint32_t>(ArchId::RV64);
    TraceFileMeta meta = archTraceMeta(emu, archId);
    return saveArchTrace(path, archId, records, meta);
}

Result<void> replayTrace(Arm64Emu& emu, const ArchTraceData& td) {
    auto gate = checkArchId(td.meta,
                            static_cast<uint32_t>(ArchId::AARCH64),
                            "Arm64Emu");
    if (!gate) return gate;
    std::deque<Arm64TraceRecord> records;
    records.resize(td.records.size());
    for (size_t i = 0; i < td.records.size(); ++i) {
        Arm64TraceRecord r;
        std::string err;
        if (!archToArm64(td.records[i], r, err))
            return Result<void>::failure(err);
        records[i] = std::move(r);
    }
    emu.importTrace(std::move(records), td.meta.capacity, td.meta.baseSteps,
                    td.meta.entryPc);
    return Result<void>::success();
}

Result<void> replayTrace(X64Emu& emu, const ArchTraceData& td) {
    auto gate = checkArchId(td.meta, static_cast<uint32_t>(ArchId::X64),
                            "X64Emu");
    if (!gate) return gate;
    std::deque<X64TraceRecord> records;
    records.resize(td.records.size());
    for (size_t i = 0; i < td.records.size(); ++i) {
        X64TraceRecord r;
        std::string err;
        if (!archToX64(td.records[i], r, err))
            return Result<void>::failure(err);
        records[i] = std::move(r);
    }
    emu.importTrace(std::move(records), td.meta.capacity, td.meta.baseSteps,
                    td.meta.entryPc);
    return Result<void>::success();
}

Result<void> replayTrace(Rv64Emu& emu, const ArchTraceData& td) {
    auto gate = checkArchId(td.meta, static_cast<uint32_t>(ArchId::RV64),
                            "Rv64Emu");
    if (!gate) return gate;
    std::deque<Rv64TraceRecord> records;
    records.resize(td.records.size());
    for (size_t i = 0; i < td.records.size(); ++i) {
        Rv64TraceRecord r;
        std::string err;
        if (!archToRv64(td.records[i], r, err))
            return Result<void>::failure(err);
        records[i] = std::move(r);
    }
    emu.importTrace(std::move(records), td.meta.capacity, td.meta.baseSteps,
                    td.meta.entryPc);
    return Result<void>::success();
}

}  // namespace dc
