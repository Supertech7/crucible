#pragma once

// Architecture-neutral instruction scanning for CLI/search consumers.
// Pattern parsing and presentation remain with the caller; this helper owns
// only backend decode/format, decoded lengths, and text-matching primitives.

#include "dc/arch_backend.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <span>
#include <string>

namespace dc {

struct SearchInstruction {
    DecodedInsn decoded;
    std::string text;
    size_t length = 0;
};

using SearchInstructionCallback =
    std::function<void(const SearchInstruction& instruction)>;

// Linearly decode bytes mapped at base. Successful decodes advance by the
// authoritative DecodedInsn::bytes length (insn.length is the fallback).
// Failures resynchronize by backend.minInsnBytes(). The callback is invoked
// synchronously; the instruction reference is valid only for that call.
void scanSearchInstructions(const IArchBackend& backend, Addr base,
                            std::span<const uint8_t> bytes,
                            const SearchInstructionCallback& emit);

// Match an immediate against standalone decimal/hex tokens in formatted
// operands. Hex matching is ASCII case-insensitive (Zydis prints uppercase
// digits while the RISC-V formatters print lowercase). This deliberately
// does not inspect Insn::imm: non-RISC-V backends may use that field as an
// encoding cache key rather than an operand value.
bool searchTextHasImmediate(const std::string& text, int32_t want);

// Return the mnemonic token from formatted disassembly. Common x86 prefix
// tokens are skipped so "lock add" and "rep movsq" match add/movsq.
std::string searchFormattedMnemonic(const std::string& text);

}  // namespace dc
