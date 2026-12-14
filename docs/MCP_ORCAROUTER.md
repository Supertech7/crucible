# Crucible MCP + OrcaRouter Guide

Crucible ships with a built-in **78-tool MCP (Model Context Protocol) server** (`riscv-decomp --mcp <binary>`) over stdio JSON-RPC 2.0, giving any MCP-capable AI agent direct access to decompilation, cross-references, signatures, `.reproj` edits, and live debugging.

Pairing Crucible's MCP server with **OrcaRouter** lets you run those 78 tools against 200+ models—including `orcarouter/free` ($0), `orcarouter/auto` (adaptive routing), and `orca/orcacyber-ultra-1.0` / `orca/orcacyber-zero-1.5` (security research models)—through one API key.

Get an OrcaRouter API key (free models available to start):
<https://www.orcarouter.ai/ref/ref_0c78ce8ee87ba029a826>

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

*(On Windows, point `command` to `build-msvc\\riscv-decomp.exe` or add it to `PATH`. For PE/Mach-O/ELF64 x86-64/AArch64 targets, pass `--image` if required by your workflow.)*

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
