#pragma once

// In-place RV64 assembler for the dc_arch RV64 backend — the RV64
// counterpart of include/dc/riscv_asm.hpp (which is RV32-only and lives
// in the dc library). Rv64Backend::assemble/canAssemble delegate here.
//
// Operand conventions are IDENTICAL to the RV32 assembler:
//   * Branches and jal take an ABSOLUTE TARGET ADDRESS operand; the
//     pc-relative offset is computed as target - pc (B: +-4094,
//     J: +-1MiB-2, C.B: +-254, C.J: +-2046).
//   * `lui`/`auipc`/`c.lui` accept the GNU-as field value or the
//     already-shifted multiple-of-0x1000 form.
//   * Memory/jalr operands use `imm(reg)`; `(reg)` and a bare register
//     mean imm = 0.
//   * Compressed instructions are explicit `c.`-prefixed mnemonics;
//     `beqz`/`bnez` are aliases for c.beqz/c.bnez. There is NO `c.jal`
//     on RV64 (that quadrant-1 slot is c.addiw).
//   * `li` accepts the full 64-bit range (decimal or 0x-hex, including
//     values >= 2^63 written as unsigned hex). Expansion: 1 insn when
//     the value fits simm12, 2 insns (lui+addiw) when it is a
//     sign-extended-32-bit value, otherwise a slli+addi Horner chain
//     over signed 12-bit digits (at most 11 instructions).
//
// Coverage: RV64I + RV64M + RV64A .w-width atomics (lr.w/sc.w/amo*.w
// with optional .aq/.rl/.aqrl suffixes) + Zicsr/system forms + the
// Zba/Zbb/Zbs/Zicond subsets rv64_decode.cpp implements (shNadd[.uw],
// add.uw, slli.uw, andn/orn/xnor/min/max/clz/ctz/cpop/sext.b/sext.h/
// zext.h/rol/ror/rori/orc.b/rev8, bclr/bext/binv/bset + immediate
// forms, czero.eqz/nez) + the integer RV64C subset (all shared RV32C
// forms plus c.ld/c.sd/c.ldsp/c.sdsp/c.addiw/c.addw/c.subw/c.sub/
// c.xor/c.or/c.and). FP mnemonics, .d atomics, and the XLEN-dependent
// bitmanip the decoder rejects (pack/packh/clmul*/xperm*/brev8/zip/
// unzip, c.fld/c.fsd/c.fldsp/c.fsdsp/c.flw*/c.fsw*) fail with a clean
// Result::error — every emitted word MUST decode via decodeInsnRv64.

#include "dc/arch_backend.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace dc {

// Assembles ONE instruction line (comments '#...' stripped). `pc` is
// the address the instruction will occupy — required for auipc/jal/
// branch pc-relative operands and alignment checks (RVC forms need only
// 2-byte alignment). Returns the emitted bytes little-endian (2 for
// RVC, 4 for base insns, up to 44 for expanded `li`).
Result<std::vector<uint8_t>> assembleInsnRv64(std::string_view text,
                                               Addr pc);

// Assembles a multi-line block: lines are separated by '\n' or ';',
// '#' starts a comment, blank lines are skipped. Instructions are laid
// out consecutively from `pc` (each emitted length advances pc, so
// pc-relative operands in later lines resolve correctly). Errors report
// "line N, col M".
Result<std::vector<uint8_t>> assembleBlockRv64(std::string_view text,
                                               Addr pc);

}  // namespace dc
