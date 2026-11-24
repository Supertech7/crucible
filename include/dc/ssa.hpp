#pragma once

#include "dc/ir.hpp"

#include <cstdint>
#include <map>
#include <tuple>
#include <utility>
#include <vector>

namespace dc {

// One SSA version of a register: a live-in value, a statement definition, or a
// phi merge at a control-flow join. `id` indexes SsaForm::versions.
struct SsaVersion {
    uint32_t id = 0;
    uint32_t reg = 0;
    int block = -1;      // -1 = live-in at entry; else defining block id
    int stmt = -1;       // -1 = live-in or phi; else defining statement index
    bool isPhi = false;
    std::vector<uint32_t> phiArgs;  // phi: incoming version id per predecessor
    // For a statement definition: the assigned value (register IR). Null for
    // live-in values, phis, and call/syscall clobbers.
    ExprPtr value;
};

// SSA form constructed from the register IR: versioned definitions, phi nodes
// at joins, and a use-def map for every register read. The register IR itself
// is not mutated; this is the dataflow substrate for propagation and (later)
// type recovery.
struct SsaForm {
    std::vector<SsaVersion> versions;  // index == version id
    // readVersion[{block, stmt, reg}] = version id read at that point.
    // stmt == block.stmts.size() denotes the terminator's reads.
    std::map<std::tuple<int, int, uint32_t>, uint32_t> readVersion;
    // defStmts[{block, reg}] = sorted statement indices that define reg in that
    // block (Assign or call/syscall clobber). Used to detect redefinition
    // between a definition and a use (propagation invalidation).
    std::map<std::pair<int, uint32_t>, std::vector<int>> defStmts;

    const SsaVersion& version(uint32_t id) const { return versions.at(id); }
    // Number of distinct versions of a register (live-in + defs + phis).
    int countVersions(uint32_t reg) const;
};

// Construct SSA form: dominance-frontier phi placement + renaming over the
// register CFG. Call clobbers and live-in parameters are modeled as defs.
SsaForm constructSsa(const Function& fn, const ArchInfo& arch = rv32Arch());

}  // namespace dc
