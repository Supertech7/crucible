// Bounded-emulation unpacking / string dumping — see
// include/dc/unpack.hpp for the contract. This TU references the
// instruction-level engines (Rv64Emu/X64Emu/Arm64Emu live in the
// dc_rv64_emu/dc_x64_emu/dc_arm_emu static libs; dc::Emulator for the
// RV32 ElfFile path lives in lib dc itself). It therefore belongs in a
// target that links those emu libs (e.g. riscv-decomp, or a dedicated
// unpack test exe) — NOT in libdc, which would create a static-lib
// cycle (dc_rv64_emu -> dc_arch -> dc).

#include "dc/unpack.hpp"

#include "dc/arm64_interp.hpp"
#include "dc/elf.hpp"
#include "dc/interp.hpp"
#include "dc/riscv64_interp.hpp"
#include "dc/x64_interp.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace dc {
namespace {

// SHF_ALLOC / SHT_NOBITS — same values ProgramView documents on
// ElfSection (kept file-local like entropy.cpp does).
constexpr uint32_t kShfAlloc = 0x2;
constexpr uint32_t kShtNoBits = 8;

// Trace ring sizing for write capture: the engines' trace FIFOs hold
// the most recent `capacity` per-instruction records; we re-harvest the
// whole retained ring every kHarvestInterval steps, so a record is
// always consumed long before it can be evicted (capacity = 4x the
// harvest interval leaves generous slack).
constexpr uint64_t kTraceCapacity = 65536;
constexpr uint64_t kHarvestInterval = 16384;
// Chunk size for the sparse/partial view() fallback when mapping a
// section whose whole-span view is not backed.
constexpr size_t kSectionChunk = 1u << 20;

Addr alignUp(Addr v, Addr a) {
    return (v + a - 1) / a * a;   // a is a power of two in all uses
}

// ---------------------------------------------------------------------------
// Write interval set: merged disjoint [begin,end) coverage with a total
// byte count. add() is idempotent — re-adding covered bytes costs ~0 —
// which is what makes periodic trace re-harvesting cheap.
// ---------------------------------------------------------------------------
struct WriteSet {
    std::map<Addr, Addr> iv;   // begin -> end, disjoint, sorted
    uint64_t covered = 0;

    // Returns the number of NEWLY covered bytes.
    uint64_t add(Addr a, uint64_t n) {
        if (n == 0) return 0;
        const Addr b = a;
        Addr e = a + n;
        if (e < a) e = ~Addr(0);   // saturate on wrap
        auto it = iv.lower_bound(b);
        if (it != iv.begin()) {
            auto p = std::prev(it);
            if (p->second >= b) it = p;   // overlap or touch
        }
        Addr mb = b, me = e;
        uint64_t oldCover = 0;
        auto eraseIt = it;
        while (eraseIt != iv.end() && eraseIt->first <= e) {
            mb = std::min(mb, eraseIt->first);
            me = std::max(me, eraseIt->second);
            oldCover += eraseIt->second - eraseIt->first;
            ++eraseIt;
        }
        iv.erase(it, eraseIt);
        iv[mb] = me;
        const uint64_t added = (me - mb) - oldCover;
        covered += added;
        return added;
    }

    // True when [a, a+n) is already fully covered.
    bool covers(Addr a, uint64_t n) const {
        Addr e = a + n;
        if (e < a) e = ~Addr(0);
        auto it = iv.upper_bound(a);
        if (it == iv.begin()) return false;
        --it;
        return it->second >= e;
    }
};

// ---------------------------------------------------------------------------
// Engine read adapters: the three 64-bit engines expose read(addr,size,&v)
// (sizes 1..8); the RV32 Emulator exposes readMem with the same shape.
// ---------------------------------------------------------------------------
bool emuRead(Rv64Emu& e, Addr a, uint32_t s, uint64_t& v) { return e.read(a, s, v); }
bool emuRead(X64Emu& e, Addr a, uint32_t s, uint64_t& v) { return e.read(a, s, v); }
bool emuRead(Arm64Emu& e, Addr a, uint32_t s, uint64_t& v) { return e.read(a, s, v); }
bool emuRead(Emulator& e, Addr a, uint32_t s, uint64_t& v) {
    return e.readMem(a, s, v);
}

// Reads n bytes at `addr` little-endian into out[0..n); returns the
// number of bytes successfully read (stops at the first unmapped byte).
template <typename E>
size_t readBytes(E& emu, Addr addr, size_t n, std::vector<uint8_t>& out) {
    out.assign(n, 0);
    size_t done = 0;
    while (done < n) {
        const uint32_t chunk =
            static_cast<uint32_t>(std::min<size_t>(8, n - done));
        uint64_t v = 0;
        if (!emuRead(emu, addr + done, chunk, v)) break;
        for (uint32_t i = 0; i < chunk; ++i)
            out[done + i] = static_cast<uint8_t>(v >> (8 * i));
        done += chunk;
    }
    return done;
}

// ---------------------------------------------------------------------------
// Trace harvest: every engine's trace record carries `writes`, a vector of
// {addr, size[, value/old/val]} records — the shared field names let one
// template serve Rv64TraceRecord/X64TraceRecord/Arm64TraceRecord and the
// RV32 TraceRecord alike.
// ---------------------------------------------------------------------------
void harvestWrite(WriteSet& ws, Addr addr, uint64_t size,
                  const UnpackOptions& opt, UnpackResult& res) {
    if (size == 0) return;
    if (ws.covers(addr, size)) return;   // already recorded
    if (ws.covered + size > opt.maxWriteBytes) {
        ++res.writesDropped;
        res.writesTruncated = true;
        return;
    }
    ws.add(addr, size);
    res.writeBytesCovered = ws.covered;
}

template <typename Emu>
void harvestTrace(const Emu& emu, WriteSet& ws, const UnpackOptions& opt,
                  UnpackResult& res) {
    for (const auto& rec : emu.trace())
        for (const auto& w : rec.writes) harvestWrite(ws, w.addr, w.size, opt, res);
}

// ---------------------------------------------------------------------------
// Section mapping for the three region-based 64-bit engines (identical
// map/mapZero/mapStack surface). maxEnd tracks the highest section end
// (mapped or not) so the private stack lands above the whole image.
// ---------------------------------------------------------------------------
template <typename E>
void mapSections(E& emu, const ProgramView& view, const UnpackOptions& opt,
                 UnpackResult& res, Addr& maxEnd) {
    uint64_t mapped = 0;
    for (const ElfSection& sec : view.sections()) {
        if (!(sec.flags & kShfAlloc) || sec.size == 0) continue;
        if (sec.addr > ~Addr(0) - sec.size) {   // end would wrap
            ++res.sectionsSkipped;
            continue;
        }
        const Addr secEnd = sec.addr + sec.size;
        maxEnd = std::max(maxEnd, secEnd);
        if (mapped + sec.size > opt.maxMappedBytes) {
            ++res.sectionsSkipped;
            continue;
        }
        bool ok = false;
        size_t mappedSize = 0;
        if (sec.type == kShtNoBits) {
            ok = emu.mapZero(sec.addr, static_cast<size_t>(sec.size));
            mappedSize = static_cast<size_t>(sec.size);
        } else if (auto bytes =
                       view.view(sec.addr, static_cast<size_t>(sec.size));
                   bytes) {
            // Whole-section view is backed: map straight from the span
            // (map() copies into the engine's region).
            ok = emu.map(sec.addr, bytes->data(), bytes->size());
            mappedSize = bytes->size();
        } else {
            // Sparse/partial backing: assemble the contiguous prefix in
            // bounded chunks; a leading gap maps nothing.
            std::vector<uint8_t> buf;
            Addr off = 0;
            while (off < sec.size) {
                const size_t len = static_cast<size_t>(
                    std::min<Addr>(kSectionChunk, sec.size - off));
                auto chunk = view.view(sec.addr + off, len);
                if (!chunk) break;
                buf.insert(buf.end(), chunk->begin(), chunk->end());
                off += len;
            }
            if (!buf.empty()) {
                ok = emu.map(sec.addr, buf.data(), buf.size());
                mappedSize = buf.size();
            }
        }
        if (ok) {
            ++res.sectionsMapped;
            mapped += mappedSize;
        } else {
            ++res.sectionsSkipped;
        }
    }
}

// Maps a private stack above the image. Candidates are tried in order;
// mapStack() fails on overlap, so the first success wins. Returns true
// when a stack was mapped.
template <typename E>
bool mapPrivateStack(E& emu, const UnpackOptions& opt, Addr maxEnd) {
    if (opt.stackSize == 0) return false;
    std::vector<Addr> candidates;
    if (maxEnd != 0 && maxEnd <= ~Addr(0) - 0x100000 - 0x1000) {
        candidates.push_back(alignUp(maxEnd + 0x10000, 0x1000));
    }
    candidates.push_back(0x10000000);
    candidates.push_back(0x40000000);
    candidates.push_back(0x70000000);
    for (Addr base : candidates)
        if (emu.mapStack(base, opt.stackSize)) return true;
    return false;
}

UnpackStop classifyStop(int rc, const std::string& err) {
    switch (rc) {
        case 1:  return UnpackStop::Returned;        // halt sentinel
        case -2: return UnpackStop::FuelExhausted;   // step budget
        case -3: return UnpackStop::Syscall;
        case -4: return UnpackStop::UnsupportedInsn;
        case -1:
            // Engines report decode failures through lastError();
            // everything else under -1 is a fetch/data-memory fault.
            if (err.find("decode") != std::string::npos)
                return UnpackStop::DecodeError;
            return UnpackStop::UnmappedMemory;
        default:
            return UnpackStop::UnmappedMemory;
    }
}

// Shared tail: classify the step() result, snapshot the optional dump
// region, and materialize captured write intervals.
template <typename E>
void finishRun(E& emu, const UnpackOptions& opt, UnpackResult& res, int rc) {
    res.pc = emu.pc();
    res.steps = emu.steps();
    res.detail = emu.lastError();
    res.stop = classifyStop(rc, res.detail);
    res.ok = true;   // every classified stop is a clean bounded stop

    if (opt.hasDumpRegion) {
        res.dumpAddr = opt.dumpAddr;
        size_t want = opt.dumpSize;
        if (want > opt.maxDumpBytes) {
            want = opt.maxDumpBytes;
            res.dumpTruncated = true;
        }
        const size_t got = readBytes(emu, opt.dumpAddr, want, res.dump);
        res.dumpBytes = got;
        if (got < want) res.dumpTruncated = true;
    }
}

// Materializes the harvested write intervals into final-byte records.
template <typename E>
void materializeWrites(E& emu, WriteSet& ws, const UnpackOptions& opt,
                       UnpackResult& res) {
    (void)opt;
    for (const auto& [b, e] : ws.iv) {
        const size_t n = static_cast<size_t>(e - b);
        if (n == 0) continue;
        UnpackWrite w;
        w.addr = b;
        w.bytes.resize(n);
        const size_t got = readBytes(emu, b, n, w.bytes);
        w.bytes.resize(got);
        if (!w.bytes.empty()) res.writes.push_back(std::move(w));
    }
}

// Generic driver for the three region-based 64-bit engines
// (Rv64Emu/X64Emu/Arm64Emu share the map/mapZero/mapStack/reset/step/
// read/lastError/startTrace(capacity)/trace surface used here).
template <typename E>
UnpackResult runEngine64(E& emu, ArchId arch, const ProgramView& view,
                         const UnpackOptions& opt, Addr entry) {
    UnpackResult res;
    res.arch = arch;

    Addr maxEnd = 0;
    mapSections(emu, view, opt, res, maxEnd);
    res.stackMapped = mapPrivateStack(emu, opt, maxEnd);

    emu.reset(entry, opt.args);
    // Trace must start AFTER reset(): reset()/run() discard any active
    // trace (same contract as the debugger APIs).
    if (opt.captureWrites) emu.startTrace(kTraceCapacity);

    WriteSet ws;
    uint64_t nextHarvest = kHarvestInterval;
    int rc = 0;
    for (;;) {
        rc = emu.step(opt.maxSteps);
        if (opt.captureWrites && emu.steps() >= nextHarvest) {
            harvestTrace(emu, ws, opt, res);
            nextHarvest = emu.steps() + kHarvestInterval;
        }
        if (rc != 0) break;
    }
    if (opt.captureWrites) harvestTrace(emu, ws, opt, res);   // final sweep

    finishRun(emu, opt, res, rc);
    if (opt.captureWrites) materializeWrites(emu, ws, opt, res);
    return res;
}

// RV32 path: dc::Emulator is only constructible from an ElfFile (its
// create() builds regions + a fixed private stack itself), so this path
// requires the ProgramView to actually be an ElfFile — ImageProgramView
// RV32 images report UnsupportedArch. opt.stackSize/maxMappedBytes do
// not apply (create() owns the address space). Trace mode WritesOnly
// records the same {addr,size} write deltas the 64-bit engines emit.
UnpackResult unpackRv32(const ProgramView& view, const UnpackOptions& opt,
                        Addr entry) {
    UnpackResult res;
    res.arch = ArchId::RV32;
    const ElfFile* elf = dynamic_cast<const ElfFile*>(&view);
    if (!elf) {
        res.stop = UnpackStop::UnsupportedArch;
        res.detail = "RV32 view is not an ElfFile (ImageProgramView has "
                     "no Emulator binding)";
        return res;
    }
    auto made = Emulator::create(*elf);
    if (!made) {
        res.stop = UnpackStop::UnsupportedArch;
        res.detail = made.error;
        return res;
    }
    Emulator emu = std::move(made.value);

    std::vector<uint32_t> args32;
    args32.reserve(opt.args.size());
    for (uint64_t a : opt.args) args32.push_back(static_cast<uint32_t>(a));
    emu.reset(entry, args32);
    // Trace must start AFTER reset() — reset() discards any active trace.
    if (opt.captureWrites)
        emu.startTrace(TraceMode::WritesOnly, kTraceCapacity);

    WriteSet ws;
    uint64_t nextHarvest = kHarvestInterval;
    int rc = 0;
    for (;;) {
        rc = emu.step(opt.maxSteps);
        if (opt.captureWrites && emu.steps() >= nextHarvest) {
            harvestTrace(emu, ws, opt, res);
            nextHarvest = emu.steps() + kHarvestInterval;
        }
        if (rc != 0) break;
    }
    if (opt.captureWrites) harvestTrace(emu, ws, opt, res);

    // Emulator has no lastError(); a -1 covers both decode and memory
    // faults, so classify conservatively as UnmappedMemory (documented
    // RV32 limitation — the 64-bit engines distinguish via lastError).
    res.pc = emu.pc();
    res.steps = emu.steps();
    res.stop = classifyStop(rc, "");
    res.ok = true;

    if (opt.hasDumpRegion) {
        res.dumpAddr = opt.dumpAddr;
        size_t want = opt.dumpSize;
        if (want > opt.maxDumpBytes) {
            want = opt.maxDumpBytes;
            res.dumpTruncated = true;
        }
        const size_t got = readBytes(emu, opt.dumpAddr, want, res.dump);
        res.dumpBytes = got;
        if (got < want) res.dumpTruncated = true;
    }
    if (opt.captureWrites) materializeWrites(emu, ws, opt, res);
    return res;
}

}  // namespace

UnpackResult unpackEmulate(const ProgramView& view,
                           const UnpackOptions& opt) {
    UnpackResult res;
    res.arch = view.arch();
    const Addr entry = opt.entry != 0 ? opt.entry : view.entry();
    if (entry == 0) {
        res.stop = UnpackStop::NoEntry;
        res.detail = "no entry: opt.entry and view.entry() are both 0";
        return res;
    }
    switch (view.arch()) {
        case ArchId::RV64: {
            Rv64Emu emu;
            return runEngine64(emu, ArchId::RV64, view, opt, entry);
        }
        case ArchId::X64: {
            X64Emu emu;
            return runEngine64(emu, ArchId::X64, view, opt, entry);
        }
        case ArchId::AARCH64: {
            Arm64Emu emu;
            return runEngine64(emu, ArchId::AARCH64, view, opt, entry);
        }
        case ArchId::RV32:
            return unpackRv32(view, opt, entry);
        default:
            res.stop = UnpackStop::UnsupportedArch;
            res.detail = "no emulation backend for this arch";
            return res;
    }
}

}  // namespace dc
