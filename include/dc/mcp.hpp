#pragma once

#include "dc/arch.hpp"
#include "dc/result.hpp"

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace dc {

// Result of an in-process CLI invocation: the child-equivalent exit code
// and merged stdout+stderr text (the spawn path merges 2>&1 the same way).
struct CliCaptureResult {
    int exitCode = -1;
    std::string output;
};

// Optional fast path for tools/call: run the CLI pipeline in-process,
// reusing cached session state. Returns a failed Result when the call
// cannot be served in-process; the server then falls back to spawning a
// child.
using CliRunner =
    std::function<Result<CliCaptureResult>(
        const std::vector<std::string>& args)>;

// Default input-mode flags applied to image-capable MCP tool targets.
// `image` mirrors a server-startup --image; `arch` mirrors
// --arch/--arch-id and is emitted only for image-mode targets.
// `imageArgs` carries the backend-selection flags those arch values may
// depend on (--sleigh/--sleigh-cspec/--sleigh-variant/--plugin), likewise
// only for image-mode targets that use the startup arch. Per-call
// image/arch arguments can override the mode and architecture.
struct McpTargetDefaults {
    bool image = false;
    std::optional<ArchId> arch;
    std::vector<std::string> imageArgs;
};

// Optional Model Context Protocol (MCP) interface: a JSON-RPC 2.0 server
// over newline-delimited JSON on stdin/stdout (the MCP stdio transport).
//
// Each tools/call is dispatched either in-process (when the host provides
// a CliRunner — main.cpp's runCliInProcess, which caches the expensive
// ELF/discovery/DWARF prefix across calls) or by re-invoking this same
// executable as a child process with the equivalent CLI flags, so every
// tool reuses the exact pipeline main() implements (ELF load, discovery,
// DWARF merge, passes, emission, project save/load). Session-scoped
// overrides
// (--rename/--type/--load equivalents) accumulate server-side and are
// prepended to every subsequent invocation.
//
// `inProcess`, when set, is tried before spawning a child process for each
// tools/call; nullopt results (or exceptions) fall back to the spawn path.
// Returns the process exit code (0 on clean EOF/shutdown).
int runMcpServer(const std::string& exePath, const std::string& argv0,
                 const std::string& defaultPath,
                 std::optional<Addr> rawBase, CliRunner inProcess = {},
                 McpTargetDefaults targetDefaults = {});

// Best-effort absolute path of the running executable, used to re-invoke
// the CLI for tool calls. Returns empty when it cannot be determined;
// callers should fall back to argv[0].
std::string currentExePath();

}  // namespace dc
