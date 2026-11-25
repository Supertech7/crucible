#pragma once

// IR path emulation for indirect dispatch recovery (BUILD_PLAN Phase 3
// WS3, Ghidra EmulateFunction::emulatePath analogue on IR v2).
//
// Given a lifted Function, enumerate the provable target set of every
// indirect dispatch site — IndirectJump terminators (computed gotos /
// unrecovered jump tables) and Call statements with a non-Imm callee —
// by evaluating index-bounded table loads against read-only image memory.
//
// Soundness contract (all-or-nothing per site):
//   * The index proof is a MUST-fact over-approximation: every runtime
//     index value is guaranteed to be a member of the enumerated set
//     (env-proven value sets, `x & m` mask bounds, or dominating
//     CondJump guard ranges intersected across converging paths).
//   * Every enumerated table slot must read successfully through the
//     ProgramView, and every resulting target must be an executable
//     address — any failure discards the whole site (a partial set would
//     under-approximate and could hide real targets).
//   * Guard-derived bounds are only trusted on a clean CFG: no
//     non-switch IndirectJump (unknown edges) and no decode gap, so
//     dominance really is dominance.
//
// This is a read-only analysis: it never mutates the Function.

#include "dc/arch.hpp"
#include "dc/ir.hpp"
#include "dc/program_view.hpp"

#include <cstdint>
#include <utility>
#include <vector>

namespace dc {

struct IrPathSite {
    enum class Kind : uint8_t { Jump, Call };

    Kind kind = Kind::Jump;
    // Dispatch instruction address: Stmt::insnAddr for calls,
    // Terminator::insnAddr for jumps (0 when unattributed — hand-built IR).
    Addr siteAddr = 0;
    // Kind::Call only: pointer to the Call Stmt inside fn.blocks. Stable
    // while fn is not mutated (same contract as IndirectCallTargets).
    const Stmt* call = nullptr;
    // Containing block.
    const BasicBlock* block = nullptr;
    // Sorted unique candidate target addresses; every member verified
    // executable. Empty sites are never reported.
    std::vector<Addr> targets;
    // Table slot index -> resolved target, in enumeration order. Present
    // only when the dispatch was proven through a word table (both Jump
    // and Call sites); lets a consumer rebuild switch case labels.
    std::vector<std::pair<uint32_t, Addr>> indexed;
};

using IrPathSites = std::vector<IrPathSite>;

// Enumerates provable indirect-dispatch targets for `fn`. Returns one
// entry per site with a non-empty proven target set; sites that fail any
// all-or-nothing check are omitted entirely.
IrPathSites resolveIndirectTargets(const Function& fn,
                                   const ProgramView& elf,
                                   const ArchInfo& arch = rv32Arch());

}  // namespace dc
