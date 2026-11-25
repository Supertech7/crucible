#pragma once

// In-place RV32 assembler (BUILD_PLAN Phase 1, "in-place assembler"
// deliverable): turns assembler text into raw instruction bytes for
// ReprojDb::patchBytes. It is the inverse of src/riscv.cpp's
// decodeInsn/expandRvc/disasmText — every emitted word MUST decode
// cleanly through decodeInsn (RVC halfwords through expandRvc first).
//
// Operand conventions (documented — there are no labels):
//   * Branches and jal take an ABSOLUTE TARGET ADDRESS operand
//     (`beq a0, a1, 0x1010`, `jal ra, 0x2000`); the pc-relative offset is
//     computed as target - pc and must be even and in range
//     (B: +-4094, J: +-1MiB-2, C.B: +-254, C.J: +-2046). `j`/`call`/
//     `tail`/`jr`/`ret` are the usual pseudoinstruction aliases.
//   * `lui`/`auipc`/`c.lui` accept the immediate FIELD value per GNU as
//     (`lui a0, 0x12345` -> a0 = 0x12345000). The already-shifted form is
//     also accepted when the operand is a multiple of 0x1000 and does not
//     fit the signed field width, so disasmText output
//     (`lui a0, 305418240`) re-assembles to the same word.
//   * Memory/jalr operands use `imm(reg)` (`lw a0, 4(sp)`,
//     `jalr ra, 0(ra)`); `(reg)` and a bare register mean imm = 0.
//   * Compressed instructions are explicit `c.`-prefixed mnemonics
//     (c.addi, c.li, c.lw, c.j, ...); there is no automatic compression —
//     `nop` emits the canonical 4-byte addi x0,x0,0. `beqz`/`bnez` are
//     accepted as aliases for c.beqz/c.bnez.
//   * `li` may emit TWO instructions (lui+addi) when the value does not
//     fit simm12, so assembleInsn's byte vector is not always 2/4 bytes.
//
// Coverage: complete RV32I + RV32M + the system/Zicsr forms the decoder
// knows (ecall/ebreak/mret/sret/uret/wfi/fence/fence.i/pause/
// sfence.vma, csrrw/s/c + imm). RVC covers the RV32C integer subset
// expandRvc supports — no FP or RV64-only forms. Unsupported mnemonics
// (FP, atomics, Zbb/Zba/Zbs, OP-32, ...) fail with a clear Result::error.

#include "dc/arch.hpp"
#include "dc/result.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace dc {

// Assembles ONE instruction line (comments '#...' stripped). `pc` is the
// address the instruction will occupy — required for auipc/jal/branch
// pc-relative operands and 4-byte alignment checks (RVC forms need only
// 2-byte alignment). Returns the emitted bytes little-endian (2 for RVC,
// 4 for base insns, 8 for expanded `li`).
Result<std::vector<uint8_t>> assembleInsn(std::string_view text, Addr pc);

// Assembles a multi-line block: lines are separated by '\n' or ';',
// '#' starts a comment, blank lines are skipped. Instructions are laid
// out consecutively from `pc` (each emitted length advances pc, so
// pc-relative operands in later lines resolve correctly). Errors report
// "line N, col M".
Result<std::vector<uint8_t>> assembleBlock(std::string_view text, Addr pc);

// Byte-level hex patching helper (no decode): accepts "DE AD BE EF",
// "0xDEADBEEF", "deadbeef", or mixed whitespace/0x-prefixed byte tokens.
// '?' nibbles are NOT supported (use --search for patterns).
Result<std::vector<uint8_t>> assembleHexPatch(std::string_view hex);

}  // namespace dc
