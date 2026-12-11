# Decompiler project review — 2026-12-11

Verified empirically on DESKTOP-9BOGO1B at commit `5ec04f9` (main), with the three uncommitted WIP files in place. Full rebuild (68/68 targets clean) + full ctest run: **284/285 pass, 1331 s wall**.

## Headline: the suite is red — `dc_fuzz_smoke_corpus` segfaults

**Defect:** a self-chaining load stream overflows the 1 MB default stack in the post-lift pipeline (inside `buildOne`, before any IR dump). This is a **pre-existing bug at clean HEAD** — I verified it reproduces with your WIP stashed, so it is not caused by the current uncommitted changes.

**Minimal repro** (left in the repo root as `raw_lb.bin` — 23 bytes×4):

```
python -c "open('raw_lb.bin','wb').write(b'\x03\x03\x03\x03' * 23)"
riscv-decomp --raw 0x1000 --arch rv64 --dump-ir raw_lb.bin   # exit 127, zero output
```

`0x03030303` decodes as `lb t1, 48(t1)` — each instruction consumes and redefines `t1`, forming a def-use chain whose IR nesting grows linearly (~2N−1 levels for N instructions). Measured threshold: **N=19 prints fine, N=20 crashes**. A same-length NOP sled does not crash. The chain is already fully inline-expanded in the dumped IR (e.g. at N=5: `*(int8_t*)(...(*(int8_t*)(t1+48)+48)...)`), so some recursive consumer of that deep tree — printing, folding, or type/purity analysis — recurses ~40 levels deep with very large stack frames (overflow at depth ~40 implies roughly 25 KB/frame, or recursion that re-descends per level). With a 64 MB stack (`/STACK:67108864`) the same input completes cleanly, so the recursion is bounded but far too frame-hungry for the default stack.

**Where it is not:** `resolveRegExprs` is properly bounded (depth cap 16, node budget 4096) — the blow-up is in a different recursive consumer of the expanded chain, downstream of lifting and before `dumpIR`.

**Why it matters beyond the crash itself:**
1. It's user-facing through the real CLI, not just the fuzz harness.
2. `dc_fuzz_smoke_corpus` (seed 7, 1200 iters) hits it deterministically — the suite cannot currently go green.
3. Real compilers do emit self-dependent load chains (pointer chasing: `p = *p` loops unrolled), so this isn't only a fuzzer construct.
4. Your own BUILD_PLAN classifies parser crashes as P0; this is the same severity class one stage deeper.

**Suggested direction:** audit recursive expression-tree consumers in the pass chain (emit_prep substitution output, type inference, purity/depth walks) for frame size and re-descent; an explicit depth guard on stored expression trees (or iterative worklist conversion of the hot walkers) closes the class, not just the instance. The `fuzz_orig.bin` mutant (197 bytes, exact preserved corpus mutant) is also left in the repo root for the full-input repro.

## Architecture

The layering is sound and matches the documented plan: format loaders (ELF/PE/Mach-O/COFF/PDB/DWARF/archive) → `ProgramView` → per-arch lifters (native RV32/64, x86-64, AArch64 + SLEIGH bridge for mips32/ppc32) → shared IR (hash-consed, immutable) → pass pipeline (`src/passes/`, well-decomposed: arith, cse, switch, type_inference, unflatten, opaque_predicates, mbam, …) → emitter (`src/emit/`). Applications (GUI, server, collab) sit on top of the engine library; Qt is quarantined to `apps/re-gui` per the dependency discipline.

Highlights worth crediting:
- **IR hash-consing is implemented** (`Expr::intern`, weak-entry pool with sweeps) — the stale `docs/CODE_REVIEW_SUGGESTIONS.txt` still demands it, but it's done. That document should be deleted or regenerated; most of its numbered items are already fixed (cli/ split exists, `dc::Result` exists, fuzz coverage exists).
- **Differential testing culture** is exceptional: per-arch IR difftests (x64/rv64/arm64), exec difftests vs real hardware behavior, realbench corpus validation (93/93 binaries syntax-clean per AGENTS.md records), opaque-marker stability contracts with append-only public encodings.
- The AGENTS.md knowledge file (3119 lines) captures hard-won structural measurements (e.g. "don't move flag canonicalization into the IR pipeline — it exploded 185→443 lines") that prevent regressions-in-good-faith.

## Code quality

Sampled `ir.hpp/ir.cpp`, `passes/arith.cpp`, `emit/emit_print.cpp`, `arm64_interp.cpp`, `archive.cpp`, `mcp.cpp`, `cli/pipeline.cpp`. Consistent strengths: precise contract comments (e.g. NaN-payload-preserving float printing, sign-extension semantics of table entries), careful boundary arithmetic, negative-control regression tests, lenient-but-bounded parsers.

Concrete nits found:
- `include/dc/ir.hpp`: the `FMvXD` rationale comment block is duplicated (once above `FMvDX`, once above `FMvXD`) — copy-paste artifact.
- `src/main.cpp` is 1842 lines, dominated by a ~1000-line `parseCliArgs` — the cli/ split happened for subcommands but the top-level parser didn't move.
- MSVC warnings: repeated C4100 unreferenced `arch` parameter in `src/passes/detail_recovery.cpp` (12 sites), C4996 `getenv` in `passes_internal.hpp`. Trivially fixable; their presence suggests warnings aren't treated as errors anywhere.
- MCP `decompile` tool schema still describes itself as "RV32IMC/RVC ELF" — the surface is multi-arch now; tool descriptions lag the engine.
- Root clutter: untracked `nul` (a `> nul` redirect accident), `scan_arm64_decode_tmp.obj`, `stagetest.obj`. Gitignored, but worth deleting.

## Security posture

Good: MCP server is stdio JSON-RPC (no network exposure); GUI bridge binds 127.0.0.1 only; vendored deps are pinned with provenance docs (Z3 5.4.1 w/ commit hash, SQLite amalgamation with extension loading compiled out); the fuzz harness covers every untrusted-input parser explicitly. The collab server has real TLS. No credential handling concerns observed.

## Testing infrastructure

285 ctest entries mixing C++ unit binaries, python end-to-end checks, exec difftests, realbench, and fuzz smoke tests. Genuinely strong. Two structural gaps:

1. **No CI.** Zero `.github/workflows`, no `.devin` blueprint — all validation is local and manual. At 146 commits/week, one forgotten local run is exactly how the current red suite slipped in. A GitHub Actions workflow running the fast subset (excluding realbench/long difftests) per push is the single highest-leverage improvement available.
2. **The fuzz smoke tests have no crash-blocking CI either**, and `dc_fuzz` runs in-process (a crash kills the runner, losing coverage of everything after it). The driver's own comment notes this; running iterations in isolated batches would turn crashes into per-mutant failures.

## Repo/docs hygiene

- `AGENTS.md` (3119 lines) and `BUG_FIXES.md` (306 fixes) are unusually valuable but grow monotonically — consider periodic compaction; AGENTS.md is already faster to grep than to read.
- `docs/CODE_REVIEW_SUGGESTIONS.txt` is stale enough to mislead (see above).
- `docs/features/` mixes competitive analyses (IDA/Ghidra) with the build plan; fine, but MANUAL.md/USER_MANUAL.md duplication should be settled.

## Recommendations, ordered

1. Fix the stack-overflow (P0 class) — repro artifacts in repo root; then re-run the full suite to green.
2. Add CI running the non-realbench subset per push.
3. Delete/regenerate `docs/CODE_REVIEW_SUGGESTIONS.txt`; fix the duplicated `FMvXD` comment and the stale MCP tool description.
4. Consider moving the giant CLI parser out of `main.cpp`; enable a warnings-as-errors budget for C4100-class warnings.
5. Batch-isolate fuzz iterations so one crashing mutant doesn't end the run.

---

*Method note: full rebuild + full ctest run; crash isolated with the harness's own FUZZ_TRACE/FUZZ_FEED machinery, a linker-map RVA resolution, a 64 MB-stack control, length bisection (18 ok / 20 crash), NOP-sled control, and a stash/rebuild verification that the defect predates the current WIP.*
