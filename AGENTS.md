# riscv-decomp — agent knowledge

## Build & validate (Windows, MSVC)
- Build: `cmd.exe //c "call F:\VSBuildTools\VC\Auxiliary\Build\vcvars64.bat >nul && cmake --build build-rel --config Release -j 8"`
- Unit tests: run exes directly (`dc_tests dc_x86_tests dc_arm_tests dc_ir_path_emu_tests dc_ir_path_switch_tests dc_switch_ranges_tests dc_x64_interp_tests dc_arm_interp_tests`), exit 0 = pass. CLI suites via ctest: `callgraph_queries dot_callgraph reproj_cli dc_disasm_tests image_checks emulate_image_checks`.
- Realbench: `ctest -R real_binary_benchmark` in build-rel (~6-10 min). Report at `build-rel/realbench/report.md`. Correctness gate: 93/93 binaries, 0 failures, 93/93 syntax-clean. **Wall time is noise-dominated (323k-560k ms across clean runs)** — never attribute perf changes to it without interleaved idle-system A/B measurement via python subprocess timing.
- Decompiling needs `libz3.dll` copied next to the working dir or in PATH: `cp build-rel/libz3.dll .` then remove after.
- Difftests (x64/arm64/rv64, ~44k cases) only cover lifter/evaluator semantics — they do NOT invoke analysis passes (resolveIndirectCallTargets, emulator, structurer). Skip unless lifter/eval changes.
- x64 probe compile in WSL: `x86_64-linux-gnu-gcc -O2 -static -fno-pie`. WARNING: gcc aggressively optimizes away test constructs — small switches become cmp-chains or branchless arithmetic, const fp-table indirect calls become inlined switches. Always verify the probe binary actually contains the pattern (objdump) before trusting decompiler comparisons.

## Hard-won findings
- gcc jump-threading merges switch-case if-chain tails into SHARED continuation blocks; cases enter the shared chain at different points. Cone-proof vetoes are CORRECT for these — the blocks genuinely aren't per-case cones. Fixing large-switch structuring requires jump-threading reversal (tail duplication/unthreading), NOT cone-cap or veto changes. The kMaxConeBlocks budget (now 96) never binds in practice; vetoes fire first.
- `unsigned __int128` is the emitted-C container for <=128-bit vectors; 256/512-bit vectors still emit opaque `__dc_wide_vector` placeholders (milestone M4 gap).
- Performance measurement: Git Bash `time` measures the shell, not the process — useless. Use python `subprocess` wall timing, interleave baseline/experiment runs, idle system only (parallel builds destroy measurements).
- insnAddr is stamped by all lifters (x64/arm64 fixed in prior milestone); it survives simplification and keys the db/disasm post-simplify xref fallback.

## M4 wide-slice emission (implemented)
- `ExprPrinter::printWideSlice` (emit_internal.hpp) prints bits [lo,lo+bits) of arbitrary-width exprs as u128 C: Concat navigation via lane metadata, bitwise-op distribution (And/Or/Xor only — carries don't distribute), dc_load128 byte-rebased memory windows, Extract composition, ZeroExt, Imm. `exprWidth` infers structural widths; x64 ymm/zmm lane pseudos (0x620..0x67F) are structurally 128-bit (same ranges x64_interp.cpp hardcodes).
- Wide stores (width 32/64) in stmtText decompose into dc_store128 chunks; unsliceable shapes emit an honest comment marker instead of the old truncating narrow store.
- dc_load128/dc_store128 helpers are now emitted for ALL archs (moved out of the x64/AARCH64 gate) since slice printing is arch-generic.
- Temps assigned only provably-128-bit values are typed `unsigned __int128` by a post-pass at the end of inferRegTypes (type_inference.cpp) — without it the local truncates the container.
- Regression tests: testWideSliceEmission in tests/tests.cpp.

## KNOWN FOLLOW-ON: xmm lane narrowing (pre-existing, NOT caused by M4)
extract(load256, 0, 128) assigned to an xmm reg becomes zext-to-128 of a 64-bit load somewhere in the simplify pipeline — the hi 64 bits of the low xmm lane are zeroed even when a wide concat consumes them (memcpy copies zeros into bytes [8,16) of each 32B block). Reproduced with synthetic IR in the unit harness, so it is a generic pass (not lifter-specific). Baseline binary shows identical behavior. Finding the exact narrowing pass (possible candidates: emit_prep FP-scalarism, possible-ones width narrowing in arith.cpp) is the next debugging task for full AVX memcpy correctness.
