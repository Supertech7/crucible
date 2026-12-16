---
name: riscv-decomp-re-expert
description: >-
  Reverse-engineering expert workflow for analyzing binaries with Crucible
  (the riscv-decomp CLI/MCP/emulator toolchain) and for diagnosing which
  pipeline stage is at fault when pseudo-C output is wrong. Use when decompiling
  or auditing a target binary in this repo, unpacking/emulating samples with
  riscv-decomp, triaging bad decompiler output, or driving decompiler fixes
  from binary-analysis findings.
---

# Reverse-Engineering with Crucible — Expert Workflow

Crucible (CLI binary still `riscv-decomp`) is both the analysis tool and the
product under development in this repo. This skill covers (A) using it as an
expert reverse engineer and (B) the diagnostic ladder for turning bad output
into correctly-scoped decompiler fixes. For general RE methodology, malware
safety, and anti-analysis catalogs, the user-level `reverse-engineering-expert`
skill applies; the five `riscv-decomp-*` invariant skills govern editing.

## 1. Capability map — match the job to the tool

| Need | Crucible capability |
| :--- | :--- |
| Decompile RV32/RV64/x86-64/AArch64 | `--func` / `--all` (ELF32 RV32 direct; everything else via `--image`) |
| PE/Mach-O/COFF/archive/hex/srec/raw firmware | `--image` loader; raw blobs: `--image --raw 0xADDR --arch <arch>` |
| Inventory/triage | `--list`, `--list-objects`, `--list-strings`, `--json`, `--entropy`, `--rtti`, `--fid` |
| Packed/encrypted regions | `--entropy` → `--unpack ADDR` bounded-emulation unpacker + `--unpack-dump ADDR:SIZE` |
| Recon / xref work | `--xrefs`, `--refs TARGET`, `--search PAT` (bytes/str/imm/mn/re pattern syntax), `--list-callers`/`--list-callees`, `--path FROM TO`, `--dot` |
| Obfuscated logic (MBA, opaque predicates, flattened CFG) | z3-backed deobfuscation passes run in the pipeline — inspect with `--dump-ir` before/after |
| Validate semantics dynamically | `--emulate FUNC [ARGS]` per-arch interpreters; `--trace`/`--replay`/`--rewind` reversible execution |
| Interactive debugging without a real target | `--gdb PORT` RSP stub (RV32/AArch64/x86-64) — attach any GDB client |
| Debug a real process | MCP `debug_start` with `pid`/`exe` (win32 backend on Windows, ptrace on Linux) |
| Stateful agent-driven analysis | `--mcp binary` — 78 MCP tools: analysis/project/debug/gui-bridge |
| Iterative analyst refinement | `--rename`, `--type FUNC=SIG` (interprocedural), `--save`/`--load`, `.reproj` database + `--db-decompile` |
| Library/family identification | `--sig CORPUS` signature matching, `--diff A B` structural diffing, `--meta-export`/`--meta-import` cross-binary knowledge transfer |
| CI/findings reporting | `--sarif` export, `.reproj` findings round-trip |

**Critical input-mode pitfall (documented in the manual):** `--arch` is consumed
only by the generic image loader — `riscv-decomp --raw 0x1000 --arch rv64 blob`
silently uses the legacy RV32 path. The correct form is
`riscv-decomp --image --raw 0x1000 --arch rv64 blob`. ELF32-only features
(`--xrefs`/`--refs`/`--search`/`--load`/`--save`/call-graph flags/`--db-decompile`)
are rejected under `--image` — check the manual's input-modes table before
scripting.

## 2. The expert analysis workflow with Crucible

1. **Triage first, always:** `--list` + `--list-strings` + `--entropy` + `--rtti`
   + `--json` before decompiling anything. High-entropy regions, RTTI inventory,
   and the string table usually answer "what kind of binary is this" in one pass.
2. **Map before reading:** `--list-callees`/`--path`/`--dot` around the entry and
   interesting imports/strings — decide which functions matter before reading any.
3. **Decompile targeted, then expand:** `--func X` first; `--with-callees
   --depth 1` for local context; `--all --output out.c` only when whole-program
   extraction is genuinely needed. Use `--rename`/`--type` as understanding
   develops — `--type` overrides are interprocedural and propagate to call sites.
4. **Persist analyst work:** `--save` project files or `--reproj` +
   `--db-decompile` — never let a renaming/typing session evaporate; binary
   analysis is iterative across sessions.
5. **Validate semantics dynamically whenever a claim matters:** `--emulate FUNC
   args...` with concrete inputs — the emulator IS the lifter's truth. If
   emulation disagrees with your reading of the pseudo-C, believe the emulation
   and suspect the emitter/structuring, not the lift.
6. **Unpacking:** `--entropy` locates packed regions; `--unpack ENTRY` +
   `--unpack-dump` runs the stub in the emulator (no host execution, immune to
   userland anti-debug) and dumps the revealed memory. Write-then-execute
   transitions are the unpacking boundary.
7. **MCP for multi-step agent work:** prefer `riscv-decomp --mcp binary` over
   repeated CLI invocations when the analysis is interactive — sessions
   accumulate renames/types into later calls, and `debug_start` holds live
   emulation/native debug sessions (`debug_step`/`debug_read_mem`/`debug_rewind`/…).

## 3. The diagnostic ladder — when pseudo-C is wrong

The core discipline: **localize the defect to exactly one pipeline stage before
touching anything.** Crucible emits stage-by-stage ground truth — use it:

```
--dump-disasm   decoder ground truth    → compare against reference disassembly
                                        (objdump/capstone/zydis or manual decode)
--dump-ir       lifted IR pre-passes    → semantics preserved? width/flags correct?
--dump-cfg      CFG pre-structuring     → edges correct? jump tables resolved?
final pseudo-C  structuring+emission    → structure/precedence/cast correctness
```

1. **Reproduce minimally.** `--func` on the smallest wrong function. If the
   defect needs a fixture: `tests/make_fixture.py` / a raw blob reproducing the
   instruction pattern.
2. **Bisect the pipeline** with the dump flags above. The first stage whose
   output is wrong owns the bug; everything downstream is a victim, not a cause.
   - Disassembly wrong → decoder/lifter (per-arch backend: `src/arch.cpp`,
     `src/disasm.cpp`, `src/arm64_interp.cpp`/x86-64 Zydis lifting, SLEIGH bridge).
   - IR correct but post-pass IR wrong → a pass violated semantics
     (over-aggressive DCE, bad folding, aliasing unsoundness).
   - IR right, structure wrong → Structurer (loop classification, switch
     recovery, unreachable elimination).
   - Structure right, text wrong → emitter (precedence, casts, pointer scaling,
     width suffixes).
   - Types/names wrong → inference/DWARF seeding/signature application order.
3. **Consult the binding invariant skill BEFORE editing the owning area:**
   - IR/SSA/dataflow/frame/interprocedural passes → `riscv-decomp-ssa-and-passes`
   - Register types, pointer candidacy, width propagation, return types →
     `riscv-decomp-type-and-pointer-recovery`
   - Structurer/`ExprPrinter`/emission formatting → `riscv-decomp-structuring-and-emitter`
   - DWARF parsing/seeding → `riscv-decomp-dwarf`
   - Test harness, CTest regexes, differential runner → `riscv-decomp-testing-and-differential`
   Also grep the repo `AGENTS.md` engineering knowledge base and
   `docs/BUG_FIXES.md` — the defect class is often already documented with its
   root cause.
4. **Pin before fixing:** write the failing unit test or differential fixture
   first (with negative controls — see the testing skill). Fix. Verify the pin
   passes without weakening any memory/behavioral check.
5. **Verify end-to-end, not just unit-level:** real compiler output
   (`gcc -O0/-O2`/clang/MSVC binaries) is the only evidence that counts —
   `.\build.ps1` full build + ctest; `.\run_e2e_checks.ps1` fast smoke.
   Unit tests missed whole defect classes historically (see the DWARF skill).

## 4. Decompiler-improvement principles specific to this repo

- The pipeline's deobfuscation (z3-backed MBA simplification, opaque-predicate
  elimination, CFG unflattening) runs inside the pass chain — when analyzing
  protected binaries, `--dump-ir` comparisons before/after tell you whether the
  passes fired. Solver-unprovable cases must stay unsimplified; never force
  results.
- Emulation coverage varies by input path (engine matrix in the manual §Emulation):
  RV32 ELF32 has the full interpreter + watchpoints; AArch64/x86-64 use
  lifted-IR engines; `--unpack` covers RV32/RV64/x86-64/AArch64. State engine
  limits honestly in analysis reports.
- Cross-validation habit: difftests check each emulator against Unicorn where
  available. When a lift looks wrong, the difftest harness is the reproduction
  scaffold — extend it rather than hand-verifying.
- Every decompiler defect fixed from a real-world binary analysis should end
  with the invariant recorded in `docs/BUG_FIXES.md`/`AGENTS.md` and, where a
  guardrail generalizes, in the matching `riscv-decomp-*` skill.

## 5. Analysis-reporting expectations in this repo

When the task is analyzing a target (not fixing the tool), deliver: triage
summary (format/arch/toolchain/entropy/protections), capability assessment with
confidence labels, key functions with addresses and evidence, IOCs/IOBs where
relevant, and explicit open questions. Never present decompiler output as fact —
label what was emulation-verified vs statically inferred (see the user-level
`reverse-engineering-expert` skill for the full methodology).
