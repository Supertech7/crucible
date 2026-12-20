# Crucible Release Notes — 2026-12-20

Summary of engineering changes from `599aecd..f2015ef` plus Wave-9 additions
(`vm_sections.hpp` extractors and Thumb-2 `ldr.w`/`str.w`).

## Core Fixes & UB/Hygiene

- **64-bit session cache key (`src/cli/pipeline.cpp`)**: `contextKey()` now formats `*opt.rawBase` as 64-bit hex (`0x%016llx`), eliminating low-32-bit collisions for 64-bit raw load bases.
- **Container-safe `--profile` (`src/cli/pipeline.cpp`)**: `--profile NAME` only defaults `opt.rawBase` when the input does not match a known container magic (ELF, PE/MZ, Mach-O/fat).
- **Signed overflow guard (`src/emit/emit_structs.cpp`)**: guarded `fb = -a->rhs->imm` against `INT64_MIN` before negation (avoiding UB and sentinel collision).
- **Exact pointer base typing (`src/passes/type_inference.cpp`)**: `isNamedPtrType()` now strips qualifiers/stars and matches exact primitive base tokens instead of substring `.find(...)` (preventing false negatives like `struct character *`).
- **MCP `deobfuscate_strings` cap (`src/mcp.cpp`)**: `dopt.maxStringLen` now honors requested `len` up to `kMaxDeobfLen` instead of silently capping at `256`.
- **Relocation test alignment (`tests/tests.cpp`)**: updated stale expectation for `ET_EXEC`/`ET_DYN` relocation application in `src/elf64.cpp`.
- **Repo cleanup**: removed unreferenced root repro artifacts (`fuzz_orig.bin`, `raw_lb.bin`).

## Performance Optimizations

- **`ExprArena` inline-slot buckets (`src/ir.cpp`)**: replaced per-bucket `std::vector` heap allocation with an inline `first` slot + overflow `extra` vector for hash-consed expressions.
- **DAG visited-set memoization (`src/ir.cpp`)**: added visited-set guards to `exprReadsReg`, `collectReads`, and `collectExprImms` (fast-pathing leaves without allocation).
- **`RegisterFile` & `CallingConv` fast paths (`include/dc/arch.hpp`, `src/arch.cpp`)**: added dense register ID lookup arrays, cached `intIds()`/`fpIds()` references, and `uint64_t` caller/callee-saved bitmasks.
- **CSE & pass cleanups (`src/passes/`)**:
  - `detail_cse.cpp`: replaced O(N²) `tried`/`uniq`/`cand` linear scans with `std::unordered_map<const Expr*, ...>` preserving deterministic order.
  - `detail_ssa.cpp`: hoisted `DefInfo` (`reads` + `hasLoad`) computation out of the `loadRegs`/`frameRegs` fixpoint loops.
  - `simplify.cpp`: replaced per-`Assign` `std::unordered_set` allocation in dead-store cover invalidation with direct `exprReadsReg()`.
  - `type_inference.cpp`: converted `retValDefs` lookup buckets from `std::vector` scans to `std::unordered_set<const Expr*>`.
  - `emit_prep.cpp`: replaced O(deg²) `std::find` dedup on `adj[u]` with `sort` + `unique`.
- **Opt-in PCH (`CMakeLists.txt`)**: added `option(DC_USE_PCH "Enable precompiled headers for core dc library" OFF)` for faster clean rebuilds when enabled.

## Features & Wiring

- **Per-function metrics (`include/dc/metrics.hpp`, `src/metrics.cpp`, `tests/metrics_tests.cpp`)**: deterministic `computeFunctionMetrics()` (McCabe cyclomatic complexity `E - N + 2`, blocks, edges, statements, calls, switches, unresolved indirect jumps, syscalls, loads, stores, returns) and `formatFunctionMetricsJson()`.
- **Per-function CFG DOT export (`--dump-cfg-dot`)**: added `dumpCfgDot()` in `src/cli/output.cpp`, CLI flag in `src/cli/argparse.cpp`, hooks in `pipeline.cpp`/`imagepipe.cpp`, and optional `"dot": bool` parameter on MCP `get_cfg`.
- **SARIF structural findings (`src/cli/sarif.cpp`)**: added `sarifFunctionFindings()` and 7-arg `writeSarifReport(..., built)` emitting `unresolved-indirect-jump` (`warning`), `unresolved-indirect-call` (`note`), and `syscall-site` (`note`).
- **PDB TPI deduplication & auto-merge (`src/emit/emit_internal.hpp`, `src/cli/pdbpipe.cpp`, `src/cli/imagepipe.cpp`)**: shared `resolvePdbAggregate()` across `emit_types.cpp`/`emit_structs.cpp` and wired `mergePdbTypes()` into image-pipeline emission (DWARF keeps precedence on tag collisions).
- **GUI triage exports (`apps/re-gui/src/MainWindow.{hpp,cpp}`)**: wired `WorkspaceController::exportTriageReportJson` and `exportTriageReportHtml` into `File` menu actions and Command Palette (`Ctrl+K/P`).
- **Unified VM/bytecode dispatch (`include/dc/vm_dispatch.hpp`, `--vm <arch|auto>`)**: disassembles and lifts 8 targets (`ebpf`, `wasm`, `evm`, `jvm`, `dalvik`, `luavm`, `cil`, `pyc`) with `detectVmContainer()` magic sniffing (`\x00asm`, `dex\n`, JVM `.class`, CPython 3.11–3.13 `.pyc`, ELF `EM_BPF`).
- **MCP tools (`src/mcp.cpp`)**: added `list_vm_targets` and `disassemble_vm` (bringing the total to **80 MCP tools**) and refreshed stale RV32-only descriptions.
- **Wave-9 additions**:
  - `include/dc/vm_sections.hpp`: bounded container section extractors for Wasm Code section (`id = 10`) and ELF64 `EM_BPF` executable `SHT_PROGBITS` sections, wired into CLI `--vm`.
  - Thumb-2 `ldr.w` / `str.w` decode, format, lift, and `emulateThumb` execution support (`libs/dc_arm/`).

## Architecture Expansion

- **Tier-1 native backends (4)**: `rv32`, `rv64`, `x64`, `aarch64`.
- **Native / header-only ISA & VM slices (11)**:
  - Native: `x86-32` (`emulateX86_32`, `X86CallConvInfo`), `x86-16` (real mode), `ARM32/Thumb-2` (`emulateArm32`, `emulateThumb`, `movw`/`movt`, `cbz`/`cbnz`, `ldr.w`/`str.w`).
  - Header-only VMs: `ebpf` (+ `ebpf_helpers.hpp`), `wasm`, `evm`, `jvm`, `dalvik`, `luavm`, `cil`, `pyc` (3.11–3.13).
- **Tier-2 SLEIGH firmware profile catalog**: expanded from 9 to **62 CLI `--profiles`** (4 native + 58 SLEIGH across embedded/DSP, enterprise/legacy, retro/console, FPGA soft-cores, and niche targets).
- **Documentation**: updated `README.md`, `docs/USER_MANUAL.md`, `docs/FIRMWARE_PROFILES.md`, and dark-theme `docs/crucible-architectures.pdf`.

## Verification Summary

- MSVC `/W4` clean across `build-warn` and `build-gui-verify` (`re-gui`): **0 errors, 0 warnings**.
- `ctest` passing on all unit, backend, emulation, metrics, PDB, and MCP suites; `crucible --profiles` reports **62 profiles**; `--vm auto` verified end-to-end.
