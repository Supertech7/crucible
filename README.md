# Crucible

<p align="center">
  <img src="docs/images/crucible-hero.png" alt="Crucible — multi-architecture binary decompiler" width="760">
</p>


A multi-architecture binary decompiler that melts machine code down to its
essence: it lifts binaries to an internal IR, runs SSA construction and
optimization passes, recovers control flow, and emits readable pseudo-C.
Self-contained C++20 — the engine, CLI, debugger, emulators, and agent
interfaces have no third-party runtime dependencies beyond an auto-fetched
z3 binary (see [Building](#building)).

> **Naming note:** the project is Crucible; builds and dist packages now stage
> both `crucible` and the legacy `riscv-decomp` CLI binary (the project started
> as a RISC-V-only decompiler) for backward compatibility with existing scripts,
> MCP configs, and tests.

```console
$ crucible --func main program.elf
/* main @ 0x10492 (main.c:12) */
int main(int argc, char** argv) {
    ...
}
```

## Highlights

- **Four first-class architectures** — RV32IMC/RVC, RV64, x86-64, and
  AArch64 all have decode/lift backends feeding one shared IR pipeline.
  x86-64 decode is Zydis-based with EVEX/AVX-512 lifting.
- **Control-flow structuring** — loops, if/else chains, and jump-table
  switch recovery covering sparse labels, ranged values, fallthrough,
  shared tails, and nested switches.
- **Type recovery** — struct/bitfield/enum inference, ABI-liveness
  signature recovery (including FP params and variadics), RTTI class
  hierarchies for both Itanium and MSVC C++ ABIs.
- **Deobfuscation** — MBA (mixed boolean-arithmetic) simplification backed
  by z3, opaque-predicate elimination, control-flow unflattening.
- **Debug info** — automatic DWARF4/DWARF5 parsing, PDB procedure
  inventories, Go pclntab, Rust fingerprints; demangling for Itanium,
  MSVC, Rust, and Swift symbol schemes.
- **Emulation & debugging** — per-arch emulators with reversible execution
  (rewind over an undo ring), a GDB-remote stub with reverse-execution
  support, and native process debugging on Windows (win32) and Linux
  (ptrace).
- **MCP server** — 80 Model Context Protocol tools (`--mcp`) exposing
  decompilation, xrefs, signatures, project editing, VM/bytecode disassembly,
  and live debug sessions to AI agents.
- **Collaboration** — Qt 6 GUI front-end (`re-gui`), a `.reproj` SQLite
  project database with undo/redo and comments, and a sync server
  (`re-server` / `re-collab`) for shared analysis.
- **Extensibility** — a SLEIGH bridge that parses compiled Ghidra `.sla`
  files and lifts a bounded p-code subset, plus a plugin SDK for custom
  architecture backends (C ABI).
- **Analysis inventory** — function/string/object discovery, entropy and
  unpacking analysis, per-function CFG complexity metrics (`dc::metrics`),
  per-function Graphviz DOT export (`--dump-cfg-dot`), FID/bsim binary
  similarity, signature matching, binary diffing, SARIF reporting (including
  indirect-flow and syscall findings), and a headless batch runner for CI.
- **Broad ISA & VM coverage** — 62 built-in firmware profiles (`--profiles`),
  native/header-only slices for x86-32, x86-16, ARM32/Thumb-2, eBPF,
  WebAssembly, EVM, JVM, Dalvik, Lua 5.4, .NET CIL, and Python `.pyc`
  (3.11–3.13), plus unified `--vm <arch|auto>` dispatch with container
  auto-detection.

## Input formats

ELF32/ELF64, PE/PE+, Mach-O (incl. universal slices), COFF objects, static
archives, Intel HEX, Motorola S-Record, and flat raw firmware blobs
(`--raw 0xADDR --arch …`). The default path handles RV32 ELF directly;
everything else goes through the generic `--image` loader.

## Building

**Requirements:** CMake ≥ 3.25, a C++20 compiler (MSVC 2022+ on Windows;
GCC/Clang on Linux — verified on g++ 15), Ninja or Make. Python 3 is needed
only for generating test fixtures. Qt 6.5+ is optional and only affects
`re-gui`.

```powershell
# Windows
cmake -S . -B build-msvc -G Ninja
cmake --build build-msvc
ctest --test-dir build-msvc
```

```bash
# Linux / WSL2
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build
```

The first configure downloads the pinned z3 5.4.1 release binary from the
upstream Z3Prover release and SHA256-verifies it (the artifacts are
deliberately not stored in git — see `third_party/z3/README.md`). If the
files already exist nothing is downloaded, so offline reconfigures work.
Everything else — SQLite, Zydis, the SLEIGH runtime — is vendored source.

## Quick start

```console
# List functions in a binary
crucible --list sample.elf

# Decompile one function (by name or address)
crucible --func add sample.elf
crucible --func 0x1000 sample.elf

# Decompile everything to a file
crucible --all --output out.c sample.elf

# Non-RISC-V input goes through the generic image loader
crucible --image --list prog.exe        # PE x86-64
crucible --image --func main a64.elf    # ELF64 AArch64

# Raw firmware blob
crucible --image --raw 0x1000 --arch rv64 blob.bin

# Emulate a function, or attach a GDB client to the stub
crucible --emulate --func main sample.elf
crucible --gdb 1234 sample.elf          # target remote :1234

# Run as an MCP server for AI-agent-driven analysis
crucible --mcp sample.elf
```

Pseudo-C goes to stdout; diagnostics, stats, and progress go to stderr, so
`crucible --all binary.elf > out.c` captures clean output. The legacy
`riscv-decomp` binary accepts the exact same flags.

## Components

| Component | Purpose |
|---|---|
| `crucible` (legacy `riscv-decomp`) | Command-line decompiler — the primary user-facing tool |
| `re-gui` | Qt 6 desktop front-end (optional, `-DDC_GUI=ON`) with a live socket bridge for MCP `gui_*` tools |
| `re-server` / `re-collab` | `.reproj` collaboration sync daemon and CLI client |
| `re-headless` | CI/CD batch decompilation runner (Windows) |
| `re-siggen` | Signature corpus generator |

## Documentation

- [`docs/USER_MANUAL.md`](docs/USER_MANUAL.md) — full command reference,
  output guide, MCP/debugging sessions, project files, supported-ISA
  details, and known limitations
- [`docs/features/README.md`](docs/features/README.md) — architecture
  deep-dive and roadmap
- [`AGENTS.md`](AGENTS.md) — engineering knowledge base (invariants,
  pitfalls, validation history) maintained for agentic contributors

## MCP & AI Assistant Integration

Crucible's 80-tool MCP server (`crucible --mcp sample.elf`) connects directly
to AI coding and security agents (Claude Code, Codex CLI, Cursor, Cline,
OpenCode) backed by **OrcaRouter** (200+ models, `orcarouter/free`,
`orcarouter/auto`, and `orca/orcacyber-ultra-1.0`), **OpenAI**, or local
**Ollama**:

- **MCP setup & config:** [`docs/MCP_ORCAROUTER.md`](docs/MCP_ORCAROUTER.md) and [`docs/mcp-orcarouter.json`](docs/mcp-orcarouter.json)
- **Get an OrcaRouter API key (free models to start):** <https://www.orcarouter.ai/ref/ref_0c78ce8ee87ba029a826>
- **OrcaPod workspace plan (Agentic Red Teaming, Cloud Workers & Coding Agent Connect):** <https://www.orcarouter.ai/ref/ref_0c78ce8ee87ba029a826/pod>
- **CLI helper (`tools/crucible_ai.py`, zero dependencies):** reads `tools/ai_providers.json` to `explain`, `rename`, or `audit` decompiled pseudo-C:

```bash
export ORCAROUTER_API_KEY=sk-orca-...
crucible --func main sample.elf | python tools/crucible_ai.py explain
python tools/crucible_ai.py audit --binary prog.exe --image --func main --model orca/orcacyber-ultra-1.0
```

## Testing

`ctest` runs 270+ tests: unit suites, per-function end-to-end decompilation
checks, switch/jump-table fixtures, DWARF/parser tests, SLEIGH and plugin
SDK coverage, debugger/RPC/collab integration tests, and per-architecture
execution difftests checking each emulator against an independent Unicorn
oracle where available.

## Status

Actively developed research-grade software. The output is pseudocode, not
recompilable C; see the *Known limitations* section of the user manual for
the precise current boundaries (per-architecture emulation coverage,
remaining opaque instruction classes, and reduced feature sets on some
input paths).

## License

Copyright 2026 Supertech7. Licensed under [Apache-2.0](LICENSE).
Vendored components retain their own licenses: z3 (MIT), Zydis (MIT),
SQLite (public domain).
