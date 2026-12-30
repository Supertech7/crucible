# Crucible MCP + OrcaRouter Guide

Crucible ships with a built-in **78-tool MCP (Model Context Protocol) server** (`riscv-decomp --mcp <binary>`) over stdio JSON-RPC 2.0, giving any MCP-capable AI agent direct access to decompilation, cross-references, signatures, `.reproj` edits, and live debugging.

Pairing Crucible's MCP server with **OrcaRouter** lets you run those 78 tools against 200+ models—including `orcarouter/free` ($0), `orcarouter/auto` (adaptive routing), and `orca/orcacyber-ultra-1.0` / `orca/orcacyber-zero-1.5` (security research models)—through one API key.

Get an OrcaRouter API key (free models available to start):
<https://www.orcarouter.ai/ref/ref_0c78ce8ee87ba029a826>

Running coding or security agents (Claude Code, Codex CLI, Cursor, Cline, OpenCode) or authorized red teaming? Check out **OrcaPod** (Agentic Red Teaming, isolated Cloud Workers & Coding Agent Connect):
<https://www.orcarouter.ai/ref/ref_0c78ce8ee87ba029a826/pod>

---

## 1. Register Crucible's MCP Server

Copy the `mcpServers` block from [`docs/mcp-orcarouter.json`](mcp-orcarouter.json) into your MCP client (Claude Code, Codex CLI, Cursor, Cline, OpenCode, etc.):

```json
{
  "mcpServers": {
    "crucible": {
      "command": "riscv-decomp",
      "args": ["--mcp", "/path/to/target.elf"]
    }
  }
}
```

*(On Windows, point `command` to `build-msvc\\riscv-decomp.exe` or add it to `PATH`.)*

### Target formats

By default MCP calls use Crucible's legacy RV32 ELF/raw pipeline. For ELF64, PE, Mach-O, firmware, or explicit-architecture raw input, either:

- start the server with `--image` (and optionally `--arch rv64`, `--arch x64`, `--arch aarch64`, etc.; plugin backends use `--arch-id N` together with `--plugin`) so image mode is the session default:

  ```json
  "args": ["--mcp", "--image", "--arch", "rv64", "/path/to/target.bin"]
  ```

- or pass per-call tool arguments such as `"image": true` and `"arch": "rv64"` on image-capable tools (`decompile`, `list_functions`, `emulate`, `disasm`, `get_cfg`, signature/metadata tools, and related analysis tools). `"image": false` overrides an image-mode server for one call. `arch` is primarily needed for raw input; ELF64/PE/Mach-O containers carry their own architecture metadata.

Startup `--sleigh`/`--sleigh-cspec`/`--sleigh-variant` and `--plugin` backend-selection flags are propagated with image-mode calls that use the startup architecture, so launch the server with those flags when analyzing a SLEIGH or plugin-backend target. An explicit per-call `arch` is an override and does not inherit those startup backend flags.

`xrefs`, `refs`, `search`, `db_decompile`, and project save/load remain ELF32-bound and intentionally do not advertise multi-architecture target arguments.

---

## 2. Point Your Agent at OrcaRouter

### OpenAI-compatible MCP clients (Codex CLI, Cursor, Cline, OpenCode)
```powershell
$env:OPENAI_BASE_URL = "https://api.orcarouter.ai/v1"
$env:OPENAI_API_KEY  = "sk-orca-..."
$env:OPENAI_MODEL    = "orcarouter/auto"   # or orcarouter/free / orca/orcacyber-ultra-1.0
```

### Anthropic-protocol MCP clients (Claude Code)
```powershell
$env:ANTHROPIC_BASE_URL = "https://api.orcarouter.ai"
$env:ANTHROPIC_API_KEY  = "sk-orca-..."
```

*(Or run OrcaRouter's one-line installer: `irm https://api.orcarouter.ai/install.ps1 | iex`.)*

---

## 3. Recommended Security Controls for Reverse Engineering

- **OrcaRouter Agent Firewall:** Allow read-only Crucible MCP tools (decompile, xrefs, strings, list functions) automatically, and require human approval for mutating or live-debug tools (`dbg_*`, rename/type writes).
- **Zero Data Retention (ZDR):** Enable ZDR on your OrcaRouter workspace when analyzing proprietary or client binaries so prompts and decompiled pseudo-C are never logged.
- **Local GPU Hybrid (`Orca Connect`):** Route sensitive binary analysis to your own GPU as `local/<rig>/<model>` ($0/call) through the same API key.
