#pragma once

// Deterministic per-function IR / CFG complexity metrics.
//
// Computes structural and control-flow counts directly from a lifted
// dc::Function without modifying the IR. Reused by triage, CI, GUI, and
// MCP consumers that need per-function summaries beyond aggregate --stats.

#include "dc/ir.hpp"

#include <cstddef>
#include <string>
#include <vector>

namespace dc {

struct FunctionMetrics {
    std::string name;
    Addr address = 0;
    Addr size = 0;
    size_t blocks = 0;
    size_t edges = 0;
    size_t stmts = 0;
    // Standard McCabe cyclomatic complexity for a single-component CFG:
    //   blocks == 0 ? 0 : edges - blocks + 2
    // Clamped to at least 1 for any non-empty function.
    size_t cyclomatic = 0;
    size_t directCalls = 0;
    size_t indirectCalls = 0;
    size_t tailCalls = 0;
    size_t switches = 0;
    size_t unresolvedIndirectJumps = 0;
    size_t syscalls = 0;
    size_t loads = 0;
    size_t stores = 0;
    size_t returns = 0;
    bool hasIndirectJump = false;
};

// Computes structural/CFG metrics for a single lifted function.
FunctionMetrics computeFunctionMetrics(const Function& fn);

// Serializes a list of FunctionMetrics as a JSON array string using
// dc::Json / dc::jsonDump (no external JSON dependency).
std::string formatFunctionMetricsJson(const std::vector<FunctionMetrics>& metrics);

}  // namespace dc
