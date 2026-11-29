#pragma once

// Bounded-emulation unpacking / string dumping (BUILD_PLAN Phase 6,
// deobfuscation WS4 second slice — the "recover the payload" half that
// pairs with the entropy scanner in dc/entropy.hpp).
//
// unpackEmulate() maps a ProgramView's allocated sections into one of
// the instruction-level execution engines (Rv64Emu / X64Emu /
// Arm64Emu; RV32 falls back to dc::Emulator when the view is an
// ElfFile), primes a private stack, and single-steps from a caller-
// supplied entry under a hard instruction budget. It is strictly
// bounded and deterministic: no wall-clock limit is needed because the
// step cap is the bound, emulation has no real side effects (memory is
// a private region map seeded from the image), and every stop is
// reported, never fatal.
//
// Two output modes:
//   * Region dump (UnpackOptions::hasDumpRegion): after emulation stops,
//     the final bytes of [dumpAddr, dumpAddr+dumpSize) are read back —
//     the classic "unpack stub decrypted this buffer in place" case.
//   * Write capture (UnpackOptions::captureWrites, default on): every
//     store the traced instructions commit is harvested into merged
//     address intervals; the final bytes of each interval are read back
//     as UnpackWrite records — a sparse dump of everything the stub
//     wrote, for stubs that scatter output or write past a known
//     buffer.
//
// Conservative by design: the library never decides a region "looks
// like" a decoder stub — the caller (CLI --unpack, or an
// entropy-scan-driven heuristic) picks the entry. Unsupported
// instructions, decode failures, unmapped accesses, syscalls, and
// budget exhaustion are reported via UnpackResult::stop, not thrown.

#include "dc/arch.hpp"
#include "dc/program_view.hpp"
#include "dc/result.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace dc {

// Why emulation stopped. Every value is a clean, bounded stop — none
// is a crash; `detail` carries the engine's lastError() text when
// present.
enum class UnpackStop : uint8_t {
    Returned = 0,       // pc reached the halt sentinel (ret to ra/sp)
    FuelExhausted,      // maxSteps instruction budget consumed
    UnmappedMemory,     // fetch/load/store hit unmapped memory (-1)
    DecodeError,        // instruction encoding rejected by the decoder
    UnsupportedInsn,    // IR node/intrinsic the engine does not model (-4)
    Syscall,            // ecall/ebreak/svc/syscall-class instruction (-3)
    UnsupportedArch,    // view.arch() has no emulation backend here
    NoEntry,            // neither opt.entry nor view.entry() resolved
};

struct UnpackOptions {
    // Entry pc to start emulation at. 0 -> view.entry(); still 0 ->
    // UnpackStop::NoEntry.
    Addr entry = 0;
    // Hard instruction budget. Engines count one step per fetched
    // instruction; the run stops with FuelExhausted once it is spent.
    // Default ~2M — comfortably covers a unpack/decrypt stub, far below
    // anything that could run away (there is no wall-clock escape).
    uint64_t maxSteps = 2000000;
    // Arguments primed into the ABI arg registers (a0.. / rdi.. / x0..)
    // by each engine's reset().
    std::vector<uint64_t> args;
    // Private stack region size mapped above the highest image section.
    // 0 disables stack mapping (stubs that never touch sp still run;
    // call/ret stubs will fault on the stack access). Engines plant
    // their halt sentinel through mapStack()+reset(). Ignored on the
    // RV32 path: dc::Emulator::create() owns a fixed private stack.
    size_t stackSize = 1u << 20;
    // Total cap on bytes mapped from the image (file-backed section
    // bytes + zero-filled NOBITS). Sections that would exceed the cap
    // are skipped and counted in UnpackResult::sectionsSkipped.
    uint64_t maxMappedBytes = 256ull << 20;

    // ---- Region dump mode (optional) ----
    // When hasDumpRegion is true, after emulation stops the final bytes
    // of [dumpAddr, dumpAddr+dumpSize) are read back into
    // UnpackResult::dump. dumpSize is clamped to maxDumpBytes.
    bool hasDumpRegion = false;
    Addr dumpAddr = 0;
    size_t dumpSize = 0;
    size_t maxDumpBytes = 64ull << 20;

    // ---- Write-capture mode ----
    // When captureWrites is true (default), every store committed by a
    // traced instruction is harvested into merged [addr,addr+size)
    // intervals; after the run the final bytes of each interval are
    // read back as UnpackResult::writes (sorted by address). Stores
    // past maxWriteBytes total coverage are dropped and counted in
    // writesDropped (writesTruncated set). Disable to skip the trace
    // overhead when only a fixed dump region is wanted.
    bool captureWrites = true;
    uint64_t maxWriteBytes = 64ull << 20;
};

// One contiguous written range with its final post-run bytes.
struct UnpackWrite {
    Addr addr = 0;
    std::vector<uint8_t> bytes;   // final memory contents, little-endian order
};

struct UnpackResult {
    // True when emulation actually ran to a bounded stop (any UnpackStop
    // except UnsupportedArch/NoEntry). A stopped run with partial
    // results is still ok — inspect `stop`.
    bool ok = false;
    ArchId arch = ArchId::RV32;
    UnpackStop stop = UnpackStop::UnsupportedArch;
    Addr pc = 0;               // pc at stop
    uint64_t steps = 0;        // instructions executed
    std::string detail;        // engine lastError() / reason text

    // Region-dump output (hasDumpRegion only).
    Addr dumpAddr = 0;
    std::vector<uint8_t> dump;
    size_t dumpBytes = 0;          // bytes successfully read back
    bool dumpTruncated = false;    // hit maxDumpBytes or an unmapped tail

    // Write-capture output (captureWrites only), sorted by addr.
    std::vector<UnpackWrite> writes;
    uint64_t writeBytesCovered = 0;  // total interval coverage (<= cap)
    uint64_t writesDropped = 0;      // stores skipped past maxWriteBytes
    bool writesTruncated = false;

    // Mapping report.
    size_t sectionsMapped = 0;
    size_t sectionsSkipped = 0;
    bool stackMapped = false;
};

// Maps the view's allocated sections (PROGBITS via view(), NOBITS
// zero-filled) plus an optional private stack, then emulates forward
// from the resolved entry under opt.maxSteps. Never throws; every
// failure mode lands in UnpackResult::stop/detail.
UnpackResult unpackEmulate(const ProgramView& view,
                           const UnpackOptions& opt = {});

}  // namespace dc
