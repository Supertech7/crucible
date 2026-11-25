#pragma once

// IArchBackend — the per-architecture plugin contract (BUILD_PLAN Phase 2,
// Workstream 1). One backend per ArchId owns instruction decode, text
// formatting, IR-v2 lifting, and (optionally) assembly for its ISA.
//
// Scope notes for this slice:
//   * The interface references the existing core IR types — `Insn`,
//     `LiftedInsn`, `ArchInfo`/`RegisterFile`/`CallingConv` — which live in
//     include/dc/. `Insn` is the RV32/RV64-shaped decoded form (a 32-bit
//     instruction word plus operand fields; RISC-V words are always 32-bit
//     or 16-bit compressed, so the u32 `word` field is sufficient for both
//     RISC-V backends). Variable-length ISAs (x86) will widen `Insn` or
//     carry an arch-specific payload inside DecodedInsn when they land.
//   * Optional capabilities are expressed as virtuals WITH default bodies
//     (assemble/canAssemble, stepBackend) so adding hooks later never
//     breaks existing implementors. Pure-virtual hooks are only the ones
//     every backend must provide.
//   * Nothing in the decompiler pipeline consumes this interface yet —
//     Phase-2c/d rewires cfg/passes/emit to it. The RV32 backend is a
//     pure-delegation adapter over src/riscv.cpp + src/riscv_asm.cpp.

#include "dc/arch.hpp"
#include "dc/result.hpp"
#include "dc/riscv.hpp"

#include <cstdint>
#include <functional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace dc {

class IArchStepBackend;  // defined by the Phase-5 debugger slice

// A successfully decoded instruction: the architecture-shaped decoded
// fields plus the raw input bytes consumed. `bytes` holds the exact bytes
// the decoder read (little-endian order as they appear in memory), which
// lets callers patch or re-encode without re-deriving the length.
struct DecodedInsn {
    Insn insn;                     // decoded fields; rv::Insn layout for RISC-V
    std::vector<uint8_t> bytes;    // raw bytes consumed (2 or 4 for RV32)
};

// Optional symbol resolver for formatInsn: maps an address to a display
// symbol (Phase-1 xref/symbol integration). Backends that cannot use it
// ignore the argument.
using InsnSymResolver = std::function<std::string(Addr addr)>;

class IArchBackend {
public:
    virtual ~IArchBackend() = default;

    // Which architecture this backend implements.
    virtual ArchId archId() const = 0;

    // The static architecture descriptor (address width, register file,
    // calling convention). This is the same `ArchInfo` the passes/emit
    // pipeline already consumes via rv32Arch()/archById().
    virtual const ArchInfo& archInfo() const = 0;

    // Convenience accessors over archInfo() — defaults cover every
    // backend whose descriptor is an ArchInfo.
    virtual const RegisterFile& registerFile() const { return archInfo().regs; }
    virtual const CallingConv& callingConventions() const { return archInfo().conv; }

    // Decode ONE instruction starting at `pc`. `bytes` is the remaining
    // instruction stream at pc; the backend consumes only what the
    // instruction needs and reports short reads via Result::error. The
    // returned DecodedInsn::bytes records exactly what was consumed, so
    // the next fetch is pc + bytes.size() (== insn.length for RISC-V).
    virtual Result<DecodedInsn> decode(std::span<const uint8_t> bytes,
                                       Addr pc) const = 0;

    // Render one decoded instruction as text. `symResolver`, when
    // non-null, maps an address to a display symbol; backends without
    // symbol-aware formatting ignore it (the default RV32 adapter does).
    virtual std::string formatInsn(const Insn& insn,
                                   const InsnSymResolver* symResolver = nullptr)
        const = 0;

    // Lift one decoded instruction to IR v2 (statements + terminator).
    // This is the liftInsn() contract cfg.cpp already uses.
    virtual LiftedInsn lift(const Insn& insn) const = 0;

    // -----------------------------------------------------------------
    // DecodedInsn-based hooks (added for variable-length ISAs).
    //
    // `Insn` is RISC-V-shaped (one 32-bit word + fixed operand fields);
    // x86-64 instructions are 1-15 bytes with implicit flag state and do
    // not fit it. Backends whose decoded form cannot be recovered from
    // `Insn` alone override these hooks: `DecodedInsn::bytes` carries the
    // raw encoding, which is everything a stateless re-decode needs.
    // The defaults forward to the Insn-based hooks, so RV32/RV64 (and
    // every existing caller that only holds an `Insn`) are unaffected.
    // New pipeline code should prefer these hooks and keep the
    // DecodedInsn returned by decode().
    // -----------------------------------------------------------------
    virtual std::string formatDecoded(const DecodedInsn& decoded,
                                      const InsnSymResolver* symResolver = nullptr)
        const {
        return formatInsn(decoded.insn, symResolver);
    }
    virtual LiftedInsn liftDecoded(const DecodedInsn& decoded) const {
        return lift(decoded.insn);
    }

    // Maximum number of bytes decode() may consume for ONE instruction:
    // 4 for fixed-width RISC-V (2-byte compressed forms decode from the
    // same window), 15 for variable-length x86-64. Pipeline fetch loops
    // size their byte window with this so backends whose instructions
    // exceed 4 bytes (x86-64) still decode. The default preserves the
    // historical RISC-V behavior for every existing implementor.
    virtual size_t maxInsnBytes() const { return 4; }

    // Smallest instruction this backend can decode, in bytes: 2 for
    // RISC-V (compressed halfword floor), 1 for x86-64. Decode loops use
    // it to bound the final fetch so a 1-byte instruction at the very
    // end of an extent is still attempted (and genuinely undecodable
    // tails still surface as decode halts).
    virtual size_t minInsnBytes() const { return 2; }

    // Assemble assembler text at `pc` into raw bytes. OPTIONAL: backends
    // without an assembler inherit the default failure. `canAssemble()`
    // reports support up front.
    virtual Result<std::vector<uint8_t>> assemble(std::string_view /*asmText*/,
                                                  Addr /*pc*/) const {
        return Result<std::vector<uint8_t>>::failure(
            archInfo().name + " backend: assembly not supported");
    }
    virtual bool canAssemble() const { return false; }

    // OPTIONAL native single-step hook (Phase 5 debugger / evalStep in
    // the BUILD_PLAN contract). Implementors that support native stepping
    // return a backend-specific step object; the default nullptr keeps
    // the hook source-compatible with every existing implementor. The
    // concrete step-state protocol lands with the debugger slice.
    virtual const IArchStepBackend* stepBackend() const { return nullptr; }
};

// The RV32 backend singleton (RV32I/M/F/D/C + Zicsr/system forms the
// existing decoder knows). Always available.
const IArchBackend& rv32Backend();

// The RV64 backend singleton (RV64I/M/A(.w)/C + Zicsr + the Zba/Zbb/Zbs/
// Zicond subset implemented in libs/dc_arch/src/rv64_decode.cpp; FP and
// XLEN-dependent bitmanip are rejected at decode). Always available.
const IArchBackend& rv64Backend();

// The x86-64 backend singleton (Zydis decoder/formatter; SysV psABI
// descriptor; bounded IR lifter — see libs/dc_x86 for coverage). Lives in
// the dc_x86 library; always available once linked.
const IArchBackend& x64Backend();

// The AArch64 backend singleton (ARMv8-A A64 decoder/formatter/lifter;
// hand-rolled, no external decoder — see libs/dc_arm). Lives in the
// dc_arm library; always available once linked.
const IArchBackend& arm64Backend();

// Registry lookup by ArchId. Returns nullptr for architectures whose
// backend has not landed yet (X86/ARM/AARCH64/SLEIGH in Phase 2+);
// callers treat nullptr as "unsupported", not as an error.
const IArchBackend* backendFor(ArchId id);

// Self-registration hook for backends that live in a SEPARATE library
// from dc_arch (e.g. dc_x86). dc_arch cannot reference x64Backend()
// directly — that would make dc_arch depend on dc_x86, whose objects in
// turn depend on dc_arch (a static-lib cycle every consumer would have
// to resolve). Instead the foreign backend calls this once (from a
// static initializer in its own TU, or lazily on first use) and
// backendFor() picks it up. RV32/RV64 remain hardcoded in backendFor();
// the registry is only consulted for ids the switch does not cover.
// Registration is expected during static initialization / first use,
// before concurrent backendFor() traffic; it is not synchronized.
void registerArchBackend(ArchId id, const IArchBackend& backend);

}  // namespace dc
