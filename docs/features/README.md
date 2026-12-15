# Crucible architecture and feature guide

This directory contains design notes, competitive analyses, and historical
planning documents. The authoritative quick start is the top-level
[`README.md`](../../README.md); the authoritative command reference is
[`docs/USER_MANUAL.md`](../USER_MANUAL.md). Engineering invariants and
validated implementation details live in [`AGENTS.md`](../../AGENTS.md).

Crucible is no longer the minimal RV32 experiment described by the oldest
notes in this directory. It is a multi-architecture native decompiler and
analysis workbench for RV32/RV64, x86-64, and AArch64 inputs. The output is
still research-grade pseudo-C rather than recompilable C, but the pipeline
now includes binary-image loading, architecture plugins, SSA/dataflow
optimization, control-flow structuring, type and frame recovery, metadata
parsers, emulation, debugger fronts, project persistence, collaboration,
signatures, diffing, MCP/RPC automation, and sample/fuzz corpora.

## Current pipeline

```text
input binary
  │  ELF / PE / Mach-O / COFF / archive / Intel HEX / S-Record / raw image
  ▼
BinaryImage / ElfFile / ProgramView
  │  format adapters, relocation/application state, symbols, strings,
  │  sections, bytes, image-scope metadata
  ▼
architecture backend (IArchBackend)
  │  RV32/RV64, x86-64, or AArch64 decode + lift
  ▼
register IR + CFG
  │  immutable expression DAGs, basic blocks, terminators, discovery,
  │  direct/indirect control-flow recovery
  ▼
SSA and dataflow passes
  │  liveness, reaching definitions, constant/copy propagation, forwarding,
  │  dead code elimination, frame/type/call recovery, opaque-predicate and
  │  CFG deobfuscation, switch and indirect-target recovery
  ▼
emission preparation
  │  call preparation, join/threaded-tail duplication, external arm-entry
  │  tail duplication, irreducible-entry splitting, final expression cleanup
  ▼
structurer + C emitter
  │  dominance/postdominance, loop detection, if/else/for/while/switch
  │  recovery, honest goto fallback, source/type/name metadata rendering
  ▼
pseudo-C text + structured EmitDocument metadata
```

## Source map

| Area | Location | Notes |
|---|---|---|
| Public IR/CFG/pass/emit contracts | `include/dc/` | Stable invariants are documented in headers and `AGENTS.md`. |
| Core analyses | `src/passes/` | SSA consumers, dataflow, frames, types, switches, deobfuscation, emission preparation. |
| C emission | `src/emit/` | Structurer, expression printing, type/object recovery, source marks, document finalization. |
| CLI and batch pipelines | `src/main.cpp`, `src/cli/` | ELF32 path, generic-image path, RPC/headless/search/diff/database/project commands. |
| Architecture backends | `libs/dc_arch/`, `libs/dc_x86/`, `libs/dc_arm/` | Decode/lift plugins and shared architecture metadata. |
| Emulation/debugging | `src/interp.cpp`, `src/*64_interp.cpp`, `src/gdb*`, `src/debugger*` | RV32 interpreter plus RV64/x64/AArch64 engines and GDB/RSP adapters. |
| Automation interfaces | `src/mcp.cpp`, `src/rpcproto.cpp`, `src/cli/rpc.cpp` | MCP tools and line-oriented RPC transport. |
| Collaboration/projects | `src/collab*`, `src/metadb*`, `src/reproj*` | `.reproj` metadata, sync daemon/client, project import/export. |
| Optional desktop GUI | `apps/re-gui/` | Qt 6 front end, `-DDC_GUI=ON`. |
| Sample corpus generators | `samples/`, `tools/samplegen-rs/` | Python reference generator and hardened Rust CLI/GUI workbench. |
| Tests and fuzzing | `tests/`, `tests/fuzz/` | CTest end-to-end/unit coverage, differential harnesses, process-isolated fuzz campaigns. |

## Feature-status snapshot

Broadly working and regression-tested:

- multi-architecture decompilation of ELF/PE/Mach-O/raw/firmware inputs;
- recursive stripped-binary discovery and multi-architecture image targets;
- SSA/dataflow cleanup, frame recovery, scalar/pointer/type recovery, and
  call-signature inference;
- jump-table and compare-chain switch recovery, bounded indirect-target
  recovery, trampoline/constant-dispatcher collapse, opaque-predicate
  folding, and exact pruning once indirect control flow is resolved;
- control-flow structuring with an explicit goto fallback rather than
  dropping blocks or inventing semantics;
- DWARF4/DWARF5, PDB-enough-for-symbols, Go pclntab, Rust/RTTI/vtable and
  other metadata-assisted naming/type recovery;
- MCP/RPC automation, batch/headless operation, signatures, diffing,
  collaboration state, and reproducible sample/fuzz corpora.

Important boundaries remain:

- pseudo-C is readable analysis output, not promised recompilable C;
- x87 and parts of AArch64 vector/FP16 emulation are incomplete;
- RV64 does not use the normal RV32 `--emulate`/`--gdb` engine;
- relocation application and some generic-image feature coverage remain
  incomplete;
- PDB support does not yet provide deep type recovery;
- debugging/collaboration sessions have documented single-client and
  threading restrictions;
- real-world static x64 output still has irreducible/DAG-join control-flow
  cases that require careful region ordering or bounded multi-block
  duplication rather than blind node splitting.

See [`docs/USER_MANUAL.md`](../USER_MANUAL.md) for the user-facing support
matrix and exact command constraints.

## Documents in this directory

- [`BUILD_PLAN.md`](BUILD_PLAN.md) — historical long-range interactive
  disassembler/decompiler/debugger plan. Useful as context, but file paths,
  line counts, test counts, and phase status are not authoritative.
- [`GHIDRA_GAP_ANALYSIS.md`](GHIDRA_GAP_ANALYSIS.md),
  [`Ghidra_Features.md`](Ghidra_Features.md),
  [`IDA_Pro_Features.md`](IDA_Pro_Features.md), and
  [`IDA9.5_README.md`](IDA9.5_README.md) — competitive/feature references.
  They are not statements of Crucible support.
- [`SLEIGH_DECISION.md`](SLEIGH_DECISION.md) — rationale and constraints for
  the optional SLEIGH integration.
- [`decompiler_stats.pdf`](decompiler_stats.pdf) — generated statistics
  artifact; regenerate rather than editing by hand.

When implementation and these documents disagree, trust the source,
`AGENTS.md` validation entries, and the current test suite.

## Active engineering frontier

The highest-value correctness/quality work is currently:

1. real-world x64 structuring: join/region ordering and carefully bounded
   multi-block DAG duplication for jump-threaded scan cascades;
2. deeper type recovery and PDB aggregate reconstruction;
3. more complete relocation application and generic-image feature parity;
4. debugger/collaboration concurrency and multi-client hardening;
5. optional GUI/Python-binding CI coverage and release packaging;
6. continued fuzz corpus expansion for malformed metadata, transport, and
   project-file edge cases.

Long-term maintainability work includes splitting oversized translation
units (especially CLI/pipeline/emitter areas), introducing a compiler-warning
budget, and compacting or indexing the large operational knowledge files.
