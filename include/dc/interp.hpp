#pragma once

#include <cstdint>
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
    virtual bool read(uint32_t addr, uint32_t size, uint32_t& out) = 0;
    virtual bool write(uint32_t addr, uint32_t size, uint32_t val) = 0;
};

struct Sim {
    uint32_t regs[32] = {};
    // FP register file: raw IEEE bit patterns. Single-precision values use
    // the low 32 bits; double-precision uses all 64.
    uint64_t fregs[32] = {};
    // Zicsr CSR file (addresses 0x000-0xFFF). cycle/time/instret and their
    // high halves are synthesized from the step counter on access.
    uint32_t csr[4096] = {};
    uint32_t pc = 0;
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
int stepInsn(Sim& s, MemAccess& mem, uint64_t stepBudget = kStepBudget);

// Sentinel PC/RA value that halts execution (checked before fetch).
inline constexpr uint32_t kEmuHalt = 0x7fff0000;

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
    struct Result {
        bool ok = false;        // reached kEmuHalt
        bool faulted = false;   // bad memory/encoding (budget exhaustion
                                // leaves all three flags false)
        bool syscall = false;   // stopped at ecall/ebreak (pc = that insn)
        uint32_t a0 = 0;
        uint32_t pc = 0;        // pc at halt/fault
        uint64_t steps = 0;
    };
    Result run(uint32_t entry, const std::vector<uint32_t>& args,
               uint64_t stepBudget = kStepBudget);

    // MemAccess
    bool read(uint32_t addr, uint32_t size, uint32_t& out) override;
    bool write(uint32_t addr, uint32_t size, uint32_t val) override;

    uint32_t reg(uint32_t i) const { return sim_.regs[i & 31]; }

private:
    struct Region {
        uint32_t base = 0;
        std::vector<uint8_t> bytes;
    };
    std::vector<Region> regions_;
    uint32_t stackTop_ = 0;
    Sim sim_;
};

}  // namespace dc
