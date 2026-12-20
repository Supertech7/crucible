#pragma once

// ARM32 (A32) and core Thumb-16 / Thumb-2 decode, format, and IR lift API.
//
// Self-contained vertical slice living alongside the AArch64 backend in
// dc_arm (no external disassembler dependency). Uses a fixed 32-bit word
// encoding for A32, 16-bit halfword for Thumb-16, and 32-bit halfword
// pair for Thumb-2 BL.
//
// Register-id scheme (r0..r15 -> IR ids 1..16; flags in the shared
// 0x600..0x603 pseudo-register range used by dc_arm / dc_x86):
//   r0..r12 -> 1..13, sp (r13) -> 14, lr (r14) -> 15, pc (r15) -> 16
//   N=0x600, Z=0x601, C=0x602, V=0x603

#include "dc/ir.hpp"
#include "dc/result.hpp"
#include "dc/riscv.hpp"  // LiftedInsn

#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace dc {
namespace arm32 {

inline constexpr uint32_t kRegBase = 1;
inline constexpr uint32_t kSp = kRegBase + 13;
inline constexpr uint32_t kLr = kRegBase + 14;
inline constexpr uint32_t kPc = kRegBase + 15;

inline constexpr uint32_t kFlagN = 0x600;
inline constexpr uint32_t kFlagZ = 0x601;
inline constexpr uint32_t kFlagC = 0x602;
inline constexpr uint32_t kFlagV = 0x603;

inline constexpr uint32_t gprId(uint8_t n) {
    return kRegBase + static_cast<uint32_t>(n & 15u);
}

enum class Cond : uint8_t {
    EQ = 0, NE = 1, CS = 2, CC = 3,
    MI = 4, PL = 5, VS = 6, VC = 7,
    HI = 8, LS = 9, GE = 10, LT = 11,
    GT = 12, LE = 13, AL = 14, NV = 15,
};

enum class Op : uint16_t {
    Invalid,
    Nop,
    Mov,
    Mvn,
    Add,
    Sub,
    Rsb,
    And,
    Orr,
    Eor,
    Cmp,
    Tst,
    Ldr,
    Str,
    Push,
    Pop,
    B,
    Bl,
    Bx,
    Cbz,
    Cbnz,
    Movw,
    Movt,
};

struct Insn {
    Addr pc = 0;
    uint32_t raw = 0;
    uint8_t length = 4;
    bool isThumb = false;
    bool hasImm = false;
    bool setFlags = false;
    bool preIndex = true;
    bool addOffset = true;
    bool writeBack = false;
    Cond cond = Cond::AL;
    Op op = Op::Invalid;
    uint8_t rd = 0;
    uint8_t rn = 0;
    uint8_t rm = 0;
    uint16_t regMask = 0;
    int32_t imm = 0;
    Addr target = 0;
};

const char* condName(Cond c);
const char* opName(Op op);

// Decode a single 32-bit little-endian A32 instruction word.
Result<Insn> decodeArm32(uint32_t word, Addr pc);

// Decode a single 16-bit Thumb instruction halfword.
Result<Insn> decodeThumb16(uint16_t hw, Addr pc);

// Decode a Thumb stream (supports 32-bit Thumb-2 BL and 16-bit Thumb core).
Result<Insn> decodeThumb(std::span<const uint8_t> bytes, Addr pc);

// Human-readable disassembly text for a decoded ARM32/Thumb instruction.
std::string formatInsn(const Insn& insn);

// Lift a decoded ARM32/Thumb instruction into Crucible IR.
LiftedInsn liftArm32(const Insn& insn);

// Bounded native ARM32 (A32) interpreter state.
struct EmuState {
    std::array<uint32_t, 16> regs{};
    bool n = false;
    bool z = false;
    bool c = false;
    bool v = false;
    bool halted = false;
    uint32_t steps = 0;
};

// Execute A32 machine code in `[baseAddr, baseAddr + codeLen)` for at most
// `maxSteps` instructions, using `mem` (also mapped at `baseAddr`) for
// bounds-checked LDR/STR/PUSH/POP accesses. Returns true if execution stayed
// valid (halting cleanly on `bx`/pop-pc to 0 or outside code, or hitting
// `maxSteps` with no decode/memory error).
bool emulateArm32(const uint8_t* code, size_t codeLen, uint32_t baseAddr,
                  EmuState& state, std::vector<uint8_t>& mem,
                  uint32_t maxSteps = 256);

// Execute Thumb-16 / Thumb-2 machine code in `[baseAddr, baseAddr + codeLen)`
// for at most `maxSteps` instructions using `decodeThumb()`.
bool emulateThumb(const uint8_t* code, size_t codeLen, uint32_t baseAddr,
                  EmuState& state, std::vector<uint8_t>& mem,
                  uint32_t maxSteps = 256);

}  // namespace arm32
}  // namespace dc
