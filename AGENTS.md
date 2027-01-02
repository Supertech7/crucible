# riscv-decomp — agent knowledge

## How to use this file (read first)

This is an append-mostly knowledge log for agent sessions: each `##`
section is one implementation or investigation entry, loosely
reverse-chronological in the top half; the bottom half (from "xmm16+
extended-register container fix" down) is the x64 vector-compression
arc in session order. Do NOT read end-to-end - grep for the subsystem
you are touching. Section titles are stable anchors; line numbers rot.

Operational rules that have burned sessions before:

- **MSVC builds need vcvars64 in the shell**: `cmd.exe //c "call
  F:\VSBuildTools\VC\Auxiliary\Build\vcvars64.bat >nul && cmake
  --build build-msvc"`. A plain bash shell silently configures MinGW
  GCC instead - wrong toolchain, wrong warning surface.
- **cmd.exe quoting**: `|` inside a `ctest -E` regex is a pipe
  operator under cmd. Run ctest from bash directly, or single-quote
  carefully - a mangled exclusion regex silently runs the FULL suite
  including hour-scale corpus fuzz campaigns.
- **Never run parallel builds during realbench** - phase 3 has a hard
  1800s timeout and silently records zero rows under load while ctest
  still exits 0. See "Build & validate (Windows, MSVC)".
- **Never bind string_view to a temporary** (substr of a temporary
  string). Passes locally for months, fails in CI. `/RTC1 /Od /MDd`
  debug builds expose it. See "string_view-of-temporary dangling
  pitfall".
- **libz3 binaries are NOT in git** - CMake downloads+verifies them at
  configure time; do not re-vendor. Decompiling needs `libz3.dll`
  beside the exe or on PATH. See "libz3 binaries are NOT in git".
- **Implicit ABI-register reads defect class**: any pass enumerating
  register reads must use `collectStmtReadsAll`/`collectStmtDefs`/
  `collectTermReadsAll` (ir.cpp), never hand-rolled scans. Full rule:
  docs/BUG_FIXES.md summary block.
- **decompile_* CTest expectations are regexes on pseudo-C** - update
  them deliberately when output legitimately improves; never weaken to
  force green. See "Legacy decompile CTest regex maintenance".
- **Warning budget**: `python tools/check_warnings.py <build-log>`
  compares MSVC warning counts against tests/warning_budget.json;
  regenerate with `--update` on a known-clean tree.

Topic map (grep the quoted titles):

- Active structurer frontier: "Post-compression frontier",
  "Dispatch-entry switch-index snapshots", "Non-postdominating
  arm-entry tail duplication", "emission CFG: resolved-switch pruning"
- x64/aarch64 vector compression: "Lane-vector volume arc",
  "vpcmpb compression VALIDATED", "Width-fragmentation",
  "Lane-matcher residual - ROOT CAUSE SOLVED"
- Type/frame recovery: "Affine/64-bit frame recovery", "T1 print-level
  conversion-noise reduction"; invariants also in
  .agents/skills/riscv-decomp-type-and-pointer-recovery
- Debug metadata: "Go pclntab textStart/nameOff reality fixes",
  "PE/Mach-O naming-enrichment gate restructure"; DWARF invariants in
  .agents/skills/riscv-decomp-dwarf
- Interfaces: "MCP multi-architecture image targets"; GUI/collab in
  docs/USER_MANUAL.md sections 8-9
- Tooling infra: "tools/samplegen-rs - Rust sample-corpus workbench",
  tests/fuzz/README.md for the fuzz harness layout


## MCP multi-architecture image targets (VALIDATED)

MCP image-capable analysis tools now expose optional boolean `image` and
string `arch` schema arguments instead of being confined to the legacy
ELF32 surface. `image:true` appends `--image`; server startup `--mcp
--image` makes that the default for image-capable calls, and per-call
`image:false` is a real override back to the ELF32 pipeline. `arch` is
accepted only when the effective call is image-mode (so it cannot silently
no-op), is forwarded as `--arch`, and unknown names surface honestly as
tool errors from CLI validation. Startup `--arch`/`--arch-id` values are
propagated through `McpTargetDefaults` (named arches as `--arch`, plugin
ids 7..15 as `--arch-id`). There is intentionally no per-call numeric
`arch_id` schema field yet; plugin-backend selection is a startup-target
mode.

The ELF32-bound tools are capability-honest rather than globally forced
into image mode: `xrefs`, `refs`, `search`, `db_decompile`, and project
save use `argvFor(..., false)`, omit `image`/`arch` from their schemas,
stay on the legacy pipeline even on an image-mode server, and reject an
explicit unsupported `image:true`/`arch` as a protocol argument error.
Project load remains a session override for the ELF32 project format.
`debug_start` is different by design: it has `arch` but no `image` flag
because its persistent `--rpc` child already loads through the image-like
`EmuDebuggerBackend` path (rv32/rv64/aarch64/x86-64 execution engines).

Startup backend-selection flags are target state too: `--sleigh`,
`--sleigh-cspec`, `--sleigh-variant`, and repeatable `--plugin` are copied
into image-mode tool invocations that use the startup architecture. An
explicit per-call `arch` is an override and deliberately drops those
startup backend flags; otherwise a startup MIPS/PPC SLEIGH spec would
force every later raw `rv64`/`x64` call back onto the wrong backend.
Dynamic-backend calls must be process-isolated: `runCliInProcess` declines
argv containing `--sleigh` or `--plugin` because the image pipeline
registers borrowed backend pointers only for the call lifetime. Built-in
`--image` architectures still run in-process; they bypass and do not
contaminate the ELF32 PipelineContext cache.

End-to-end pins in `tests/check_mcp.py`: schema presence/absence, legacy
ELF64 rejection vs `image:true` inventory and typed RV64 decompile, arch
without image (`-32602`) and invalid-arch honesty, `debug_start` rv64
arch forwarding, startup-image default plus `image:false` override,
ELF32-only xrefs behavior on an image-mode server, a raw `addiw a0,a1,0;
ret` blob proving explicit/startup `rv64` arch is semantically load
bearing (default RV32 discovers only the ret at +4), startup MIPS SLEIGH
spec propagation plus explicit-arch override away from it, and startup
toy-plugin `--plugin`/`--arch-id 7` inventory+decompile. CMake passes the
RV64 ELF64 fixture and `$<TARGET_FILE:dc_test_plugin>` into the harness.

Validation: final MSVC Release build of `riscv-decomp`, `dc_tests`, and
`dc_gopcln_tests`; both unit binaries pass; final
`python tests/check_mcp.py --decomp ... --elf ... --rv64elf ... --plugin
...` passes; final `ctest -R '^mcp_server$'` passes including fixture
setup. A full `ctest -LE slow` run during this arc passed 288/288
(including realbench, image checks, and fuzz smoke); subsequent edits
were confined to the MCP target plumbing covered by the final targeted
tests. `docs/CODE_REVIEW_SUGGESTIONS.txt`, `docs/MANUAL.md`, and
`docs/MCP_ORCAROUTER.md` now describe the supported surface and the
ELF32-only boundary.

## Motorola S-record standards compliance (VALIDATED)

`src/firmware.cpp` previously verified Motorola S-record checksums with
Intel HEX's two's-complement-zero rule, while the test fixture writer
shared the same mistake, so standards-compliant files were rejected and
the tests self-passed. The correct rule is the ones' complement of the
count+address+data sum: the inclusive low byte (including checksum) is
`0xFF`. Termination records are standard-width exact: S7 terminates S3
with a 32-bit entry address, S8 terminates S2 with 24 bits, and S9
terminates S1 with 16 bits. Do not generalize S9 to a 32-bit entry �
S3/S7 is the 32-bit pair.

Regression coverage in `testBinaryImageFirmware`: the independent
reference data record
`S1130000285F245F2212226A000424290008237C2A` plus standard
`S9030000FC` termination loads with the expected bytes and entry; the
same data record with Intel-style checksum `...2B` is rejected, and an
S7-width address encoded as S9 is rejected. Validation: MSVC Release
build, `dc_tests` all pass, direct CLI load of the reference pair and
`samples/firmware.srec` succeeds, and `python samples/generate_samples.py
--verify` passes 46/46 (45 positive rows plus the intentional x86-32
rejection row).

## Affine/64-bit frame recovery (post-13b2023, VALIDATED)

`recoverFrame` no longer depends on one canonical `sp/fp � constant`
expression tree. `affineRegOffset` in `src/passes/detail_recovery.cpp`
recognizes coefficient-+1 register arithmetic under re-associated
Add/Sub nesting (`(sp - 8) - 24` is exactly `sp - 32`), accumulates the
constant with machine-word wrap semantics, rejects any second/wrong
register, and is depth-capped. Raw lifter expressions can retain those
shapes even though `Expr::makeBin` folds test-constructed ones, so the
regression pin builds raw `Expr` nodes directly.

Width handling is architecture-aware: only a full machine word
(`arch.addrBits / 8`) promotes to a bare slot register � width 4 on
32-bit targets, width 8 on 64-bit targets. Sub-word accesses must stay
raw or reject the frame; promoting a width-4 access on RV64/x64 would
round-trip the untruncated 64-bit slot and lose the store width. x64
frame-pointer epilogues are also recognized both as `fp = *(sp + k)`
and the leave/pop shape `rbp = *(rbp)`/`rbp = *(rsp)`. Pass the active
`ArchInfo` explicitly to `spAdjustOf`/`spOffsetOf`/`fpOffsetOf`; their
RV32 defaults exist only for legacy call sites.

Regression pins in `tests/tests.cpp`: width-8 RV64 closed save/restore
frames vanish completely, raw nested affine adjustments recover, x64
push/mov/leave-shaped frames recover, width-4-on-RV64 aborts without a
partial rewrite, and mixed width-8 locals round-trip through slot
registers. Fresh validation after audit cleanup: MSVC Release build of
`riscv-decomp`/`dc_tests`/`dc_gopcln_tests`; `dc_tests` and
`dc_gopcln_tests` both pass.

## PE/Mach-O naming-enrichment gate restructure (post-55d8f1e, VALIDATED)

The "PE pclntab/PDB names never apply" gate was three independent
defects; the fix restructures how runImagePipeline obtains the
inventory. Diagnosis evidence and repro fixtures: samples/README.md
known-issue 2 (Go PE/stripped-PE binaries, MSVC PE+PDB pair).

The three layers, all required for the symptom:
1. imagepipe.cpp gated ALL naming enrichment inside
   `if (functions.empty())`, but pe.cpp parsePdata/macho.cpp
   LC_FUNCTION_STARTS mint fn_<hex> entries into img.symbols at load
   time, so image inventories are never empty on PE/Mach-O.
2. The fallback-spelling recognizers (isSigFallbackName,
   isGeneratedSymbolName, pdbpipe's isFallbackName) accepted sub_*/
   entry but not fn_<hex> — even dead code could not have matched.
3. renameFallbackFunctions writes only to the CLI-local `discovered`
   vector (empty for symbolized images) or the legacy ElfFile;
   ImageProgramView SNAPSHOTS its symbol tables at construction, so
   image-resident entries were immutable by enrichment time.

Fix architecture (imagepipe.cpp runImagePipeline): enrichment is
consolidated into a PROBE-SCOPE before the authoritative view exists.
A temporary ImageProgramView probe lenses the table-driven channels
(GoPclnTab::parse/discoverFunctions/matchSignatures all need only a
read-only view), every channel seeds a precedence-ordered
addr->name map (pclntab > PDB > DWARF .debug_names > vtable/RTTI >
--sig > metadb; first emplace wins, generated-namespace spellings
rejected), renames apply to img.symbols fallback-spellings-only
(isSigFallbackName now covers fn_<hex>), and pclntab entries nothing
covers — PE leaf functions without unwind info, ~300 on go-hello.exe —
are APPENDED to img.symbols. The authoritative ImageProgramView is
constructed AFTER the mutation, so inventory, buildFunction header
names, emission call-site names, xrefs and callgraph all resolve
enriched names with zero downstream edits. Deferred --rename (phase B)
retries against the enriched tables, so user renames can now target
pclntab-added names. ImageProgramView conversion is first-wins-by-
address, so appending additions never displaces pdata entries. Traversal
discovery for empty inventories is unchanged (CLI-local `discovered`);
pickDwarfFuncName moved out of its anonymous namespace for the seeding;
applyPdbFunctionNames + its isFallbackName helper were deleted as dead
code (PDB names seed the unified map instead). reproj benefits without
edits: applySigHitNamesToDb uses the shared isSigFallbackName.

Measured effects (samples corpus): go-hello.exe inventory 1588 -> 1888
functions with real pclntab names; stripped Go PE identical AND
decompiles with runtime_morestack_noctxt call-site names + (hello.go:N)
line annotations; hello-debug.exe lists fib/main instead of fn_*;
gcc-mingw.exe (no enrichment sources) unchanged. KNOWN LIMITATION:
PluginBridge copies img BEFORE enrichment (plugins see phase-A names
only) — reordering is blocked by plugin-registered arch backends being
needed by the arch gate; cosmetic only.

Validation: full MSVC build; ctest -LE slow 288/288 including
real_binary_benchmark (349.28 s); samples corpus 46/46 including the new
Go darwin Mach-O cross-compile rows (stripped darwin renames every
LC_FUNCTION_STARTS fn_* end-to-end — zero fn_ residue, real pclntab
extents); dead-code removal of applyPdbFunctionNames rebuild-verified
behavior-identical. Rename-matrix spot checks: --rename by pclntab name,
by address, on pdata-covered entries, and from fn_ spellings all land.

## Go pclntab textStart/nameOff reality fixes (post-3205e7e, VALIDATED)

Two parser defects in `src/gopcln.cpp`, both invisible until Go binaries
are STRIPPED (`-ldflags="-s -w"`), because non-stripped binaries carry
`.symtab` and the correct symtab addresses mask every pclntab mistake.
Both were fixture-mirrors-parser bugs: the synthetic fixtures in
tests/gopcln_tests.cpp encoded the parser's wrong assumptions, so tests
self-passed forever — the same anti-pattern as the S-record checksum
bug (standards-compliant files rejected, in-tree fixture sharing the
wrong rule). When writing parser fixtures, derive them from real
toolchain output bytes, not from the parser's own model.

1. **textStart=0 in real binaries.** Real linked Go binaries store
   `pcHeader.textStart = 0` in the file image (verified byte-level on
   Go 1.27.5 ELF+PE output: go120 magic 0xfffffff1, `functab[0].entryoff
   == 0`, `runtime.text == .text` section start). The field is a
   file-format placeholder — the runtime resolves functab entry offsets
   against `moduledata.text` at startup; debug/gosym expects callers to
   pass the .text section address. The parser used the zero verbatim, so
   every Go>=1.18 pclntab entry was a raw text-relative offset: stripped
   binaries listed `main.fib @ 0x98e40` OUTSIDE the image (text at
   0x400000+), decompile failed "no decodable instructions", and the
   `gf.entry == 0` guard in goPclnFunctions silently dropped functab
   entry 0. Fix: `GoPclnTab::parse(view)` derives the base in the view's
   coordinate space — `runtime.text` symbol, else `.text`/`__text`
   section, else lowest SHF_EXECINSTR section — and passes it through
   the textStartOverride plumbing (previously std::nullopt at every call
   site). Override semantics are now fill-in-only-if-zero: a nonzero
   header field is authoritative, so behavior changes only in the
   previously broken case. NOTE the correct base is the `.text` SECTION
   start (0x401000), NOT the RX PT_LOAD segment base (0x400000) — the
   segment includes the ELF header, a segment-base fallback is off by
   0x1000.
2. **nameOff==0 is a valid reference.** The parser treated it as
   "absent" because the synthetic fixtures pad funcnametab with a
   leading NUL. Real linkers do not pad: the first name sits at offset 0
   (`internal/abi.BoundsDecode` on ELF; on PE it is `go:buildid`, the
   linker's build-ID carrier function at text start). Fix: resolve
   whatever nameOff references, bounded only by the region size —
   padded tables yield empty names naturally at the NUL.

Validation: full MSVC build; `ctest -LE slow` 288/288 including
real_binary_benchmark (93/93 binaries, 9792 functions, 0 hard failures,
93/93 syntax-clean, 93 truth executions). Regression coverage:
testProgramViewTextBase (derivation order: .text section / runtime.text
symbol / lowest-exec / nonzero-header-wins / graceful degradation),
testNoFuncnamePad (unpadded funcnametab surgery), strengthened
testRealGoBinary (now RUNS for the first time — it auto-discovers
C:/Program Files/Go/bin/go.exe installed 2026-12-14 — and pins first+
last entries inside executable image text). End-to-end repro fixtures
in the generated `samples/` corpus: `go-hello-stripped-linux-x64` now
lists `main.fib @ 0x499e40` (exactly .text 0x401000 + 0x98e40) and
decompiles with correct `(hello.go:6)` line annotations; verification
matrix 42/42 at the time. The PE/Mach-O enrichment gate mentioned here
as still open was fixed by post-55d8f1e; see the entry above.

## T1 print-level conversion-noise reduction (type lattice arc, VALIDATED)

Corpus census across 93 realbench outputs counted 432,908 textual `intptr_t`
cast sites and classified them: the dominant volume was not failed type
inference but redundant print-level conversion hops. Integer→pointer
conversion on every target compiler IS the intptr_t conversion followed by
reinterpretation, so `(T *)(intptr_t)(x)` carries a textual no-op whenever
`x` already prints as a scalar integer; pointer-typed operands cast
pointer-to-pointer directly. T1 removes the redundant hop emitter-side only
— no inference changes, representation-identical machine semantics.

Gate predicates on `ExprPrinter` (emit_internal.hpp):

- `printsPtrConvertible(e)`: recursive — false only when a wide-container
  leaf can reach the printed text. 128-bit lane containers print as
  `unsigned __int128` and gcc REJECTS integer128→pointer conversions, so
  the truncating hop is load-bearing there (real corpus case:
  `((struct S_rbp *)(intptr_t)(xmm0))->f_0` in x64 glibc). Width-0/unknown
  concat shapes conservatively count as convertible.
- `scalarIntText(e, text)`: additionally text-aware for print-time
  substitutions the expression shape cannot foresee — string literals print
  `"..."` (char *) and frame-slot addresses print `&name`, both pointer
  values in C. Required wherever the operand feeds an integer-parameter
  helper (dc_load128/store128) or byte arithmetic (masked lane stores,
  const-init memcpy compression) rather than a pointer cast.

Gated emission sites: memory load/store fallbacks (via `ptrDerefText`),
FP load/store fallbacks, struct-field access and bitfield casts (wide
bases keep the hop via `vector128Reg`/typeName checks), atomic helper cell
casts, indirect-call targets, all four computed-goto emission sites,
compound-assign immediate steps, masked lane-store byte arithmetic,
const-init memcpy compression, dc_load128/dc_store128 address casts.
Deliberately untouched: reconcileReturn/reconcileCallReturn/pointer-scalar
assignment reconciliation (real domain crossings, low volume, deliberate
idioms), select/string coercions, scalar/array-object address casts
(pointer→integer is a genuine conversion), string-literal casts.

Pitfalls pinned by validation: (1) "not pointer-typed" is NOT "scalar
integer" — vector register bases in struct access need the hop or gcc
hard-errors; (2) the expr-shape gate alone misses string/frame-slot print
substitutions — `dc_load128((" glibc: .bss"))` passes a char* to a
uintptr_t parameter; (3) in typed fixtures vector-copy bases are usually
pointer-typed, so the dc_load128/store128 elision legitimately retains the
cast there — tests.cpp wide-copy pins were correctly reverted after an
initial mis-update.

Measured impact: corpus-wide across all 93 realbench outputs `intptr_t`
sites 432,908 → 41,068 (-90.5%); per-arch x64 15,436 / aarch64 15,320 /
rv64 10,100 / rv32 212 survivors. Static-glibc probes: math_static_rv64_O2
41,314 → 3,290 (-92.0%); math_static_x64_O2 61,398 → 4,927 (-92.0%).
Survivors are the legitimate classes: reconcile double-hops, string-literal
integer conversions, object-address casts — all real domain crossings
requiring T2/T3 inference work, not print noise.

Validation: full MSVC build; `ctest -LE slow` 288/288 including
`real_binary_benchmark` — realbench 93/93 binaries, 9,792 functions, 0 hard
failures, 0 decompile-reported failures, 93/93 gcc syntax-clean, 93 truth
rows. Pin updates were intent-preserving representation changes: syscall
arity pins (`(int64_t)(x0)` not `(intptr_t)(x0)`), computed-goto cast form,
mips/ppc sleigh byte-load/indirect pins, stripped-tests canonicalization
lambdas, one bitfield FP-fallback pin.

## RV64A .d atomics + Zbb word-form count ops (VALIDATED)

Small scalar mop-up closing the two deliberate-opaque RV64 classes. Both
were decode-level `InsnId::Unsupported` traps that kept CFG discovery
alive but dropped all semantics; both are now modeled exactly.

**RV64A .d atomics (the dominant scalar class — 34 sites in one static
glibc binary, ~78 corpus-wide with clzw).** The IR atomic store now
carries its cell width: `Stmt::makeAtomicStore` takes a width parameter
defaulting to 4, so RV32/RV64 .w callers are unchanged. Decode maps
funct3 == 3 under opcode 0x2f to the same `InsnId::Atomic` as funct3 == 2
(lr.d keeps the rs2-reserved-zero check). The lifter reads the width back
out of funct3: `.w` results stay sign-extended width-4 loads, `.d`
results are width-8 loads, and the atomic store gets width 4 or 8.
Width-aware consumers:

- `Rv64Emu::execAtomicStore` — alignment masks, memory access widths,
  min/max signedness (int32 for .w, int64 for .d), and value masking all
  key off `s.width`; the reservation tracks its cell width in the new
  `reservationWidth_` member so overlapping-write invalidation covers
  exactly the reserved cell. SC semantics preserved: invalidates the
  reservation regardless of outcome, failing SC performs no access.
- `tests/rv64_emu_run.cpp` (the Unicorn differential replica) mirrors
  the same width parameterization — the two implementations must not
  drift.
- The emitter prints width-correct helper calls: `dc_lr_d/dc_sc_d/
  dc_amo_*d` operating on `uint64_t*`, with `.d` mnemonics in comments.
  The width-8 helpers join the prelude demand block only when a width-8
  atomic exists (`anyAtomicD` scan flag); `dc_resv` is now
  `void* volatile` so both cell widths share it.
- The assembler encodes the `.d` forms (funct3 field added to the
  kAtomics table); `rv64_exec_difftest.py` now generates `.d` forms in
  the random mix — Unicorn executes them natively as oracle.

Validation: targeted decode/lift/asm tests pass; hand-built positive
controls prove exact lr.d width-8 load, amoadd.d RMW, sc.d success AND
failure reservation semantics, and the signedness-sensitive
amomin/amomaxu/amominu/amomax chain byte-identical against Unicorn 2.1.4
(register file + memory hash both match); 400-case random differential
with `.d` in the mix — 0 divergences; fast ctest suite 276/276;
ir_difftest_rv64 300/300; FULL REALBENCH VALIDATED: 93/93 binaries, 0
hard failures, 93/93 syntax-clean, 93 truth executions. Corpus census
delta: RV64 scalar `/* unsupported instruction */` 78 -> **0** (zero
remaining scalar gaps — the 6,277-vector-site RVV frontier is a separate
feature arc); 69 dc_*.d helper calls in corpus output; gcc builds clean.
CAS loops print recognizably:

    a3 = *(uint64_t *)(intptr_t)(a4);
    dc_lr_d((uint64_t *)(intptr_t)(a4)); /* lr.d */
    if (a3 != a5) break;
    a2 = 0 /* unknown */;
    dc_sc_d((uint64_t *)(intptr_t)(a4), s1); /* sc.d */

**Zbb word forms clzw/ctzw/cpopw** (5 sites in one corpus binary, inside
malloc): OP-IMM-32 space, decode as new `InsnId::ClzW/CtzW/CPopW`, lift
as width-32 count ops (`makeUn(op, reg, 32)` — countBits carries the
domain width; emitter/interpreters were already width-exact). insn.imm
keeps the raw imm12 selector, same convention as the OP-IMM row.

KNOWN FOLLOW-ON (pre-existing, shared with .w): the sc result register
prints as `0 /* unknown */` because the lifter pairs Assign(rd, Opaque)
with the atomic store for the interpreter's benefit; the emitted helper
already returns the exact success flag, so fusing `rd = dc_sc_*(...)`
at print time would recover precision in every CAS loop. Not a mop-up
regression — an emitter enhancement candidate.

AArch64 residue verdict: the only scalar unsupported class is FEAT_MOPS
copy/set (9 straight-line cpyp/cpym/cpye + setp/setm/sete sites in one
binary). Per-step progress is implementation-defined BY THE ARCHITECTURE,
so single-instruction exact modeling is impossible in principle; the
useful model is sequence-level memcpy/memset expansion (the glibc
pattern is the straight-line triple + ret), which is feature work, not
mop-up. Everything else in the AArch64 residue is SVE/SME vector
territory. RV64 ebreaks are legitimate trap terminals, correctly
rendered.

## Switch-inside-loop arm inlining (VALIDATED)

The switch-inside-loop veto analysis (see the superseded "veto evidence"
section) is resolved. Corpus instrumentation on `_dl_relocate_object_no_relro`
(static glibc x64, dispatch `cur=442444`) classified every vetoed arm exit:
9/10 were direct innermost-loop-header targets in the continuation chain
(`ctx-header`) and 1/10 an outer-loop header (`outer-target`) — zero loop-exit
or pre-header edges. Two cooperating changes implement the fix in
`src/emit/emit_emit.cpp`:

1. The loopEntry/consumed-no-position veto in switch-arm establishment now
   consults `loopExact(e)`: an exit is inlinable when it targets the innermost
   loop context's header/latch (`advance()` emits `continue`, which in C
   passes through switches and binds the enclosing loop — exact) or any
   enclosing outer loop's header/latch (`advance()` emits a plain
   continuation-label goto — also exact inside a switch, since goto does not
   bind). Neither needs a block label on the target, so the
   consumed-without-position veto does not apply to them either. Pre-header
   exits keep the veto (a goto there re-runs init), as do exits with no
   loop-aware representation.
2. New `swArmDepth_` emission state, incremented around both arm-emission
   `emitSeq` calls (main loop and dup probe). When `advance()`/`actionText()`
   classify an edge to the innermost loop's exit block while inside a switch
   arm, they now lower it to `goto L_<exit>` instead of `break` — `break`
   inside a switch binds the switch, not the loop, so this was a latent
   miscompile class for any arm that inlined with a loop-exit edge even
   before this batch. `continue` needed no such guard (it passes through
   switches). Nested loops structured inside an arm make the break-goto
   lowering slightly conservative (a correct goto where a break would bind
   the nested loop correctly) — output-volume-only cost, not a miscompile.

Validation: full MSVC + gcc builds clean; pinned switch suite 47/47; full
legacy suite `ctest -R '^decompile_'` 134/134; probe output for
`_dl_relocate_object_no_relro` is gcc-syntax-clean with verified-correct
`continue`/outer-cont-goto placement (labels retrofit inside loop bodies,
`L_cont_` labels at loop-body ends). FULL REALBENCH VALIDATED: 93/93
binaries, 9792 functions, 0 hard failures, 0 decompiler-reported failures,
93/93 syntax-clean, 93 truth executions. Corpus aggregate: `goto L_` count
88542 -> 78910 (**-9632**), switches 33 -> 108 (+75 newly structured
dispatches), lines 1414296 -> 1422525 and bytes 60536895 -> 61106523 (the
cost of inlined arm prefixes and case structure replacing goto chains).

Residual classes documented for the next increment: inter-case trampoline
exits (arm exits directly into another case entry), pre-header re-entry
edges (e.g. `case 1: goto L_442470` re-entering the loop nest with
recomputed values — needs loop-restart representation, not continue), and
shared consumed/default tails already owned by outer stops. The
`coneToJoin` disabled-in-loop-context hammer (`if (!ctx_.empty()) return
false;`) is unchanged — arms whose exits need the branching-cone proof
inside loops still cannot certify joins there.

## string_view-of-temporary dangling pitfall (post-532587e, permanent)

Never bind a `std::string_view` to the result of `std::string::substr` (or
any other temporary `std::string`): the temporary dies at the end of the
full expression and the view dangles. The killer property is that the bug
looks deterministic — the temporary's small-string-optimization bytes often
survive on the stack through shallow release-build calls, so the code passes
tests for months, then fails only for a different compiler version,
optimization level, or call-site stack depth. This exact bug in scanRtti's
`_ZTS` pass (`std::string_view body = sym.name.substr(4)`) produced a
pass-locally/fail-in-CI split on `dc_demangle_tests` that survived two
rounds of "impossible" instrumentation (correct symbols, correct demangler,
zero output) before a `/RTC1` debug build reproduced it locally. Audit
pattern when touching string_view-heavy code: `string_view x = <expr>.substr(`
is only safe when `<expr>` is itself a string_view or an lvalue that
outlives x. Validation trick worth remembering: MSVC `/RTC1 /Od /MDd`
builds reuse stack aggressively enough to expose dangling-view reads that
release builds hide — a cheap local UB detector when CI disagrees with
local release results.

## libz3 binaries are NOT in git (post-slim, permanent)

The repository history was rewritten on 2026-12-13 to strip the vendored
`third_party/z3/lib/libz3.{dll,lib,so}` artifacts (plus stray committed
`*.obj` build junk); clone size dropped ~33 MiB -> ~9 MiB. Do not re-vendor
or commit those binaries — they are gitignored on purpose. CMake downloads
them at configure time from the pinned upstream z3-5.4.1 release zip when
missing and SHA256-verifies the extracted bits; upgrading z3 means bumping
the asset names + hash pins in the `CMakeLists.txt` fetch block (see
`third_party/z3/README.md`). Pre-rewrite history exists in the local bundle
`../decompiler-backup-pre-slim.bundle` if ever needed. Note the upstream
glibc zip's `libz3.so` carries its symbol table — the formerly vendored
`.so` was the same build stripped — so Linux builds now link a slightly
larger but functionally identical library.

## Deep load-chain stack overflow remediation (uncommitted, VALIDATED)

The P0 recursive-print stack overflow is fixed in two cooperating layers; do
not treat either layer as sufficient by itself:

1. `Expr` carries cached structural height (`depth`, leaf = 1), computed once
   in `Expr::intern`. `detail::kMaxInlineExprDepth` is 24 and is a composition
   budget for optimization-pass output, not a sanitizer for input expressions.
   `substituteSsa`, adjacent same-destination assignment composition,
   post-fixpoint self-reference inlining, tainted register environments,
   store-to-load forwarding, multi-block leaf path conditions, leaf-call host
   insertion, and leaf/inline evaluators reject or taint out compositions
   above that budget. `substRegEnv` itself must remain exact because
   inline-body construction uses it as a mandatory correctness
   transformation; optional consumers are responsible for depth-bailing.
2. `ExprPrinter::print` is split into per-kind helpers. MSVC Release frame
   measurements after the split were print dispatcher 184 bytes, `Bin` 1168,
   `Concat` 912, `SignExt` 672, `Load` 592, `Extract` 528 (down from about
   24.7 KiB for the monolithic frame). Printing is still recursive, so the
   depth budget remains load-bearing.

Correctness pitfall fixed in the same batch: redundant-load elimination must
never record `r = *(r + off)` as a reusable fact. Immediately after the write,
the same syntactic address denotes a different memory location; an intervening
write to an unrelated register does not make reuse safe. The unit regression
in `testRedundantLoadElim` pins both loads surviving.

Raw-architecture pitfall: `--arch` is honored only with `--image`. The correct
RV64 flat repro form is `riscv-decomp --image --raw 0x1000 --arch rv64 blob`;
`riscv-decomp --raw 0x1000 --arch rv64 blob` remains on the legacy RV32IMC/RVC
path.

Validation after the final pass edits: full MSVC Release all-target build;
`dc_tests`, `dc_x86_tests`, `dc_arm_tests`, `dc_ir_path_emu_tests`,
`dc_ir_path_switch_tests`, `dc_switch_ranges_tests`, `dc_x64_interp_tests`,
and `dc_arm_interp_tests` all pass; `raw_deep_chain` passes; exact
`FUZZ_FEED=../fuzz_orig.bin` repro exits 0; the original in-process
`dc_fuzz_smoke_corpus` now passes (184.54 s); `dc_fuzz_batches` passes; the
CI-selected fast subset is 275/275 in 212.43 s after that full all-target
build; realbench is 93/93 binaries, 9792 functions, 0 hard failures,
0 decompiler-reported failures, 93/93 syntax-clean, 93 truth rows (ctest
wall 471.91 s). The same worktree also contains the unrelated RV64/AArch64
sign-extending PIC-table recovery fix, so corpus switch-count/size movement
cannot be attributed to the depth batch.

## Concat lane-width recovery + arm64 IR-difftest opaque markers (VALIDATED)

The residual degraded `__dc_concat` class is closed corpus-wide: the
realbench outputs now contain **zero `__dc_concat` uses and zero macro
definitions** (the pre-batch census had 209 textual hits across 8 files,
concentrated in `math/algo_static_x64_O2` plus scalar ADDP/CMGE sites in
AArch64 glibc). This was not one universal SSA-width inference blocker; it
was three precise layout/printing issues:

1. Concat operands may be wider than their semantic lane. Explicit concat
   widths truncate the operands during evaluation, but the printer formerly
   printed the whole operand in scalar context; a 256-bit ymm forest used as
   the low 64-bit lane collapsed into the deliberately unshifted concat
   marker. `ExprPrinter::concatOperandSliceText` now slices over-wide concat
   operands structurally through `printWideSlice` before falling back to the
   historical scalar print.
2. Masked wide-vector stores reused the full value for lane zero. That is
   only safe for genuine scalar integers; for a wide concat it emitted the
   unshifted opaque marker rather than a truncation. Lane zero is now sliced
   like every other lane. Unknown-width layouts must still print the honest
   `__dc_concat` marker — the negative regression test pins that behavior.
3. Some architectural lane widths cannot be inferred structurally because
   constant lanes fold to bare immediates and conversion intrinsics carry no
   reliable natural-width metadata. The x64 lifter now records exact concat
   widths for `pslldq/psrldq` byte shifts, fxsave x87/XMM/reserved slots,
   scalar FP arithmetic and int<->FP conversion merges, scalar
   `cvtss2sd/cvtsd2ss`, and the low-qword packed `cvtps2pd/cvtdq2pd` forms.
   AArch64 scalar `ADDP Dd,Vn.2d` / `CMGE Dd,Dn,#0` writes are explicit
   64:64 concats (the scalar D write zeroes the upper lane).

Encoding pitfall pinned by tests: legacy SSE byte shifts are `66 0F 73 /7`
for `pslldq` and `/3` for `psrldq`; `/2` is the bit-shift `psrlq`, not a
byte shift. Verify probe encodings with objdump before trusting test names.

Validation/metrics: full MSVC build; `dc_tests`, `dc_x86_tests`,
`dc_x64_interp_tests`, `dc_arm_tests`, and `dc_arm_interp_tests` pass;
`ctest -R '^ir_difftest_x64$'` passes (260.96 s); `ctest -R
'^ir_difftest_arm64$'` passes; full legacy `ctest -R '^decompile_'` is
134/134; full realbench is 93/93 binaries, 9792 functions, 0 hard failures,
0 decompiler-reported failures, 93/93 syntax-clean, 93 truth executions.
Corpus aggregate changed from 60,448,098 to 60,536,895 bytes (+88,797, the
cost of exact wide assembly replacing compact but incorrect placeholders),
lines 1,414,304 -> 1,414,296, gotos 88,542 and switches 33 unchanged. x64
remains at zero generic ebreak/unsupported text. Current non-x64 marker
census: AArch64 27 unsupported/0 ebreak, RV64 117 unsupported/24 ebreak,
RV32 zero.

The AArch64 IR difftest failure exposed during this batch was a harness
bug, not a lifter regression: it decoded atomic opaque markers by
subtracting a stale hardcoded `0x8000` and comparing against the backend's
internal `arm64::Op` enum values. The public contract is
`kScA64OpaqueBase` (`0x40000000`) plus the stable `kScA64Op*` numbering in
`include/dc/ir.hpp`. After decoding `Exclusive/Cas/Atomic` with those
constants, the markers correctly act as single-hart NOPs and
excl64/cas64/lse64 pass 300/300 cases each.

## Demand-driven helper preludes (post-509341d, VALIDATED)


The large unconditional helper battery is gone. `emitProgram` now collects
memory/vector/FP/width/flag helper definitions into a side buffer and emits
only a sentinel in the prelude. After all function bodies have been printed
(but before concatenation, so `SourceSpan` offsets still describe final
bytes), it scans the fixed prelude plus body text for whole `dc_`/`__dc_`
identifier tokens, closes helper-internal dependencies (for example
`dc_store128`/FP bitcast helpers need `dc_memcpy`, and `dc_fclass_s` needs
`dc_f2u32`), and replaces the sentinel with only the required one-line
definitions. False-positive token hits are safe because they merely retain
a helper; false negatives would be syntax failures, so the scan deliberately
avoids trying to parse C call syntax.

Covered candidates: `dc_memcpy`, `dc_load128`/`dc_store128`, the large
x64/AArch64 lane/permute/compare/blend helper set, FP bit-move/fclass/
conversion helpers, and the `__dc_zext/sext/extract/concat/wide_vector` plus
lazy-flag macros. Widening intrinsics were already individually demand-driven;
atomic/clmul/syscall helper groups remain small group-level demand blocks.
The scan is print-text-based because many helpers are introduced by print-time
compression and wide-slice emission rather than stable IR-node kinds.

Focused measurements: `bitops_x64_O2` output 50645 -> 25955 bytes (prelude
26672 -> 1982 bytes); `widths_x64_O2` 45114 -> 20424; `bitops_rv64_O2`
10796 -> 9829. Full-corpus aggregate after validation: bytes 61744961 ->
60448098 (-1296863), lines 1419118 -> 1414304 (-4814), while `goto L_`
count 88542 and switch count 33 are unchanged. Per-arch byte reductions:
x64 -622973, AArch64 -623493, RV64 -40850, RV32 -9547.

Validation: full build; `dc_tests` passes (including
`testDemandHelperPrelude` positive/negative dependency-closure pins); full
legacy suite `ctest -R '^decompile_'` 134/134; direct WSL
`x86_64-linux-gnu-gcc -fsyntax-only` probe passes. FULL REALBENCH VALIDATED:
93/93 binaries, 9792 functions, 0 hard failures, 0 decompiler-reported
failures, 93/93 syntax-clean, 93 truth executions, total wall 352055 ms
(noise-dominated). x64 remains zero generic ebreak/unsupported text.

## x64 residual instruction census closed (post-4983656, VALIDATED)

The x64 `/* ebreak */` tail is now closed corpus-wide. The pre-change
`DC_X64_LIFT_TRACE=1` histogram for the remaining static-glibc sites was
small and exact: correct static traps (`hlt`/`ud2`), CET `saveprevssp`,
SSE4.2 `pcmpistrm`, and `xsave`/`xsavec` — not a broad instruction-table
gap. The batch makes four distinct soundness/display decisions:

1. `hlt`/`ud0`/`ud1`/`ud2` no longer carry the generic unsupported
   syscall marker at all. The trap-flagged `Return` is itself the side
   effect/control-flow exit; emission already prints `__builtin_trap()`.
   Both the concrete `X64Emu` and the IR differential walker now stop on
   `term.trap` before applying ordinary return-address semantics.
2. `saveprevssp` joins `incssp`/`rstorssp` as silent CET shadow-stack
   bookkeeping. It has no application-visible register dataflow in the
   current model.
3. `xsave`/`xsave64`/`xsavec`/`xsavec64` use stable architecture-specific
   opaque markers `kScX64Xsave=12` and `kScX64Xsavec=13`, printed as
   `/* xsave processor-state save (opaque) */` or the xsavec spelling.
   This is intentionally still opaque: the architectural xstate image is
   XCR0/CPUID-sized and compaction-dependent, so a fixed-width memory
   write would be dishonest. These are not traps and no longer pollute
   the ebreak census.
4. `pcmpistrm`/`vpcmpistrm` reuse the proven intrinsic-21 byte string
   matrix (the same IntRes2/flag evidence as `pcmpistri`). XMM0 receives
   either the zero-extended low 16-bit bit mask (`imm[6]==0`) or the
   all-ones/all-zero byte expansion (`imm[6]==1`, the PBLENDVB-style
   mask); ECX is architecturally untouched. Only byte elements with
   equal-any/equal-each aggregation are lifted; word elements and other
   aggregations remain generic-opaque negative controls. Hardware probe
   pins: needle `q` in src1 vs `abcq` in src2 gives bit mask `1<<3`,
   byte-expanded mask `0xff` at byte 3, ECX preserved at `0x55`, CF from
   nonzero IntRes2, and the no-match case produces mask 0/CF 0.

Validation: full build; `dc_tests`, `dc_x86_tests`,
`dc_x64_interp_tests` pass. `ctest -R '^ir_difftest_x64$'` passes
(206.75s). FULL REALBENCH VALIDATED: 93/93 binaries, 9792 functions,
0 hard failures, 0 decompiler-reported failures, 93/93 syntax-clean,
93 truth executions, total wall 329136 ms (noise-dominated). Corpus x64
outputs now have ZERO `/* ebreak */` and zero `unsupported instruction`
text (the old 13 unique static-glibc sites are gone). Aggregate corpus
size moved only 61744262 -> 61744961 bytes (+699); lines 1419139 ->
1419118 and `goto L_` count 88548 -> 88542, so the batch did not cause a
structuring/volume regression. AArch64 remains zero generic ebreak after
its marker batch; the 24 aggregate corpus ebreaks now reported are RV64
sites and are a separate census item, not an x64 regression.

## Switch-inside-loop veto evidence (analysis only, no fix yet)

Instrumented pre-vote arm tracing around `_dl_relocate_object_no_relro`
showed that the obvious "switch in a loop" reproduction is not sufficient.
For the `cur=443344` dispatch, `joinG` and even the pre-vote global join
are absent because almost every arm is rejected before join voting. The
dominant rejection is not the broad loop cone veto: many exits are direct
`loopEntry` targets (for example `e90`, `e736`, `e749`, `e114`) in the
continuation/latch chain, while other shared arms are already
`consumed`/`stop` owned. One remaining non-ARM body exits directly into
another case-entry trampoline, so it cannot define a unique join either.
Other nearby dispatches have a different residual shape: most arms already
exit toward one block (for example 561), yet inter-case trampoline edges
and the shared consumed/default body still prevent a global join.

Implication: do not spend time on a minimal fixture that merely places an
ordinary switch inside a loop and expects the loopBlocks cone proof to be
the first blocker. The corpus shape requires loop-aware treatment of
latch/header/exit edges plus inter-case reentry. A plausible direction is
to reuse the existing `advance()` classification (loop latch/header as
`continue`, loop exit as `break`, outer-loop or consumed target as a
specialized goto) when assessing arm exits, instead of blanket-vetoing
every `loopEntry` exit. That must be proven arm-by-arm: continuing a loop
from inside one case is only valid if the emitted switch structure really
preserves that path. Diagnostic instrumentation was reverted; no source
fix or fixture is committed yet.

## AArch64 stable opaque system markers (post-bc83ab2, VALIDATED)

AArch64 opaque system/atomic markers no longer depend on the backend's
internal `arm64::Op` enum ordinals and no longer collapse to misleading
`/* ebreak */` text. `include/dc/ir.hpp` now owns a stable append-only
encoding: `kScA64OpaqueBase (0x40000000) + public_op*0x10000 + payload`.
The range is deliberately clear of the legacy `0xffff` unsupported markers
and the plugin high-marker space. Payloads preserve the architecturally
meaningful low 16 bits: exception immediates, barrier options, or the
packed system-instruction encoding for MRS/MSR/system-maintenance forms.
`sysScNum` in `arm64_common.hpp` is the only internal-Op-to-public-op map.

System-instruction classification correction: only `op0==2/3` is MRS/MSR
register-transfer space. `op0==0/1` covers PSTATE/cache/GCS/prediction
maintenance. The decoder intentionally keeps those encodings in the
Msr/Mrs carrier so CFG construction does not truncate valid library
routines, but the lifter now reclassifies them through packed `imm2` as
`Pstate`/`SysMaint`; they are never treated as register accesses. This is
still display/encoding stabilization only: atomics, barriers, privileged
state, cache maintenance, and traps remain opaque side effects, not modeled
semantics.

Current post-HINT census correction for `algo_static_aarch64_O2`: the
pre-change output had 440 opaque visible markers, not the older stale
640/119 split — 189 generic `/* ebreak */`, 9 `/* unsupported instruction */`
(FEAT_MOPS), and 242 `/* unsupported vector instruction */`. The vector
class is SVE/SME-boundary opacity, not primarily an AdvSIMD table gap:
`kScVector` is emitted only by `Op::Sve`; objdump static sites are dominated
by st1b x111, ld1b x64, whilelo x15, ld1 x12, cntd x8, cntb x5, ptrue x4,
cnt x2, addsvl x2. The 189 generic ebreaks reclassify exactly as atomic
load/store x96 + cas x5 + atomic RMW x14, dmb x49, PSTATE x4 (smstop),
system maintenance x14 (dc zva/GCS), and brk x7. No unknown-MRS/MSR marker
survives in this corpus binary; user-visible system registers are already
on the CSR-state channel. MOPS x9 remains `/* unsupported instruction */`,
which is accurate because its implementation-defined copy/set state machine
is unmodeled.

Validation: `dc_tests`, `dc_arm_tests`, `dc_arm_interp_tests`,
`dc_x86_tests`, and `dc_badedge_tests` pass; full legacy suite
`ctest -R '^decompile_'` 134/134. Direct probe of `algo_static_aarch64_O2`:
962 functions, 76792 statements, 0 failures; output lines 137965 and
goto-count 8456 unchanged, while `/* ebreak */` went 189 -> 0 and the 189
statements were exactly reclassified as above. FULL REALBENCH VALIDATED:
93/93 binaries, 9792 functions, 0 hard failures, 0 decompiler-reported
failures, 93/93 syntax-clean, 93 truth executions, total wall 330345 ms
(noise-dominated). Corpus output line count, `goto L_` count, and switch
count are unchanged (1419139 / 88548 / 33); total output bytes moved
61734116 -> 61744262 solely because the replacement comments are longer.

## Switch-arm shared-cycle emission vetoes (post-5510c67, VALIDATED)

`decompile_swconem` was a structuring regression, not stale regex debt. Its
case-1/default control flow enters a shared test diamond; the diamond's
escape arm enters the default body, and the default body jumps back into
the diamond. That is a cross-arm cycle, not an acyclic jump-threaded tail.
Two quality-oriented emission-preparation passes compounded the shape:

1. `duplicateThreadedTails` could copy only the slice before another arm
   entry even when that arm flowed back into the copied region, splitting
   the cycle at an arbitrary point instead of privatizing a true tail.
2. `splitIrreducibleEntries` could then duplicate the natural loop across
   switch-case boundaries, copying arm-entry bodies into synthetic loop
   fragments and degrading case 1 to a bare goto.

Both fixes are vetoes only: they decline a duplication/split transform, so
they cannot change semantics. In `duplicateThreadedTails`, a candidate
region is not duplicated when it exits into another arm entry that can
re-enter the same region without passing back through the dispatch. The
dispatch remains a clip point because re-entry on the next switch iteration
is not a cross-arm cycle within one execution; acyclic inter-case
fallthrough therefore remains duplicable. In `splitBadEdgeLoop`,
full-graph dominators veto a split when a resolved switch dispatch outside
the candidate loop dominates the bad-edge target AND the loop body contains
one of that dispatch's arm entries. Full-graph dominance is required because
`filteredLoopBodies` deliberately uses a filtered/rooted view in which the
clean bypass distinction is invisible. Fixture 7's dispatch-into-loop shape
still splits: the clean non-switch path means the dispatch does not dominate
the cycle target. A loop wholly private to one arm normally contains no arm
entry and also remains splittable.

Regression coverage is fixture 12 (`emitSwitchEscapeCycle`) in
`tests/badedge_tests.cpp`, with default-first successor order matching the
real fixture. It requires case 1 to inline `a0 += 1` before jumping to the
shared diamond, no `case 1: goto` degradation, and exactly one occurrence
of the shared cycle bodies. `decompile_swconem` now passes with the shared
diamond emitted once after the switch.

Validation: full legacy suite `ctest -R '^decompile_'` 134/134, focused
switch/bad-edge suite 50/50, `dc_badedge_tests`, `dc_tests`, `dc_x86_tests`,
`dc_arm_tests`, `dc_ir_path_switch_tests`, and `dc_switch_ranges_tests` all
pass. FULL REALBENCH VALIDATED: 93/93 binaries, 9792 functions, 0 hard
failures, 0 decompiler failures, 93/93 syntax-clean, 93 truth executions,
total wall 317767 ms (noise-dominated). Per-binary output sizes, line
counts, goto counts, and semicolon/statement-count proxies were
unchanged across all 93 corpus outputs; the largest x64 binary was byte-identical.

## Legacy decompile CTest regex maintenance (post-5f2137b)

Repaired nine stale `decompile_*` expectations without touching decompiler
code: the signed-`intptr_t` negative checks now exclude the leading-u
`uintptr_t` helper spelling, ustash pass-through callers expect the
recovered `int32_t *` parameter and explicit call-boundary cast, `strref`
accepts the current string-address cast chain, and `poke_ret` only rejects
indented function-body `return` statements rather than the unconditional
`dc_load128` helper body's return. After that regex-only batch,
`ctest -R '^decompile_'` was 133/134. The remaining `decompile_swconem`
failure was NOT stale regex debt: commit 28c8661 intentionally tightened it
to require private case-prefix inlining, and output had regressed to
`case 1: goto L_1dcc` while remaining semantically valid. The regex was
correctly left strict; the structurer bug is fixed by the batch above.

## x64 lazy-flag unsigned comparison display recovery (post-9735a6d, VALIDATED)

Recovered native unsigned comparisons from x64 lazy EFLAGS boolean algebra
as a DISPLAY-ONLY emitter normalization. `Flag(CarrySub,a,b)` prints as
`a <u b`; the exact cmp/ZF composite `(a <u b) | ((a - b) == 0)` prints as
`a <=u b`, including the `Add(a,+k)` spelling produced when the original
subtrahend was a negative immediate. Complement forms used by ja/jae and
condition tidying invert algebraically (`!(a <=u b)` -> `a >u b`,
`CF == 0` -> `a >=u b`). The matcher is deliberately strict: the equality
half must be an UNWRAPPED subtraction of the same operand pair, mismatched
pairs are rejected, impure operands are not collapsed (would erase one
load/evaluation), and extracted/masked narrow zero tests are left opaque
unless the operands themselves prove the same domain. These rules are in a
dedicated `normalizeUnsignedFlagCompareText` RulePool in
`src/passes/arith.cpp`, invoked from `ExprPrinter`; they are NOT in
`defaultRulePool`.

HARD-WON STRUCTURER MEASUREMENT: do not move this canonicalization into
the IR pipeline prematurely. An IR-level experiment (same rules in
`defaultRulePool`) made comparisons visible to loop/structuring logic and
exploded `__libc_start_main_impl` in `algo_static_x64_O2` from 185 lines /
13 gotos to 443 lines / 27 gotos through large shared-tail duplication;
whole-file lines, gotos, and statement counts also increased slightly. The
final display-only form keeps those structural counts EXACTLY identical to
baseline (203364 lines, 13170 gotos, 172168 text statements) while removing
every use. Type inference already treats `Flag(CarrySub)` as comparison
evidence and switch recovery has `normalizeUnsignedGuardCmp`, so the IR
canonicalization is not currently needed for those consumers. Revisit only
after the join-consumption/tail-duplication artifacts are fixed.

Measured on fresh full `algo_static_x64_O2`: canonical LF output size
10373657 -> 10367725 bytes (-5932); `__dc_flag_carry_sub` uses 3892 -> 0
(the macro definition remains because helper emission is unconditional);
uint64-comparison-shaped text 3102 -> 6460. Remaining flag helper uses are
overflow_sub x1318, carry_add x1209, overflow_add x829. `_Exit` now reads
`if (((uint64_t)(rax) > (uint64_t)(-0x1000)))` instead of the verbose
CarrySub/subtraction-zero boolean chain, with no CFG restructuring.
Regression coverage in `testX64UnsignedFlagCompareRecovery` checks jb,
jbe, ja/jae complement forms, negative-immediate Add canonicalization,
mismatched operand pairs, impure operands, narrowed zero tests, and
end-to-end emission. Focused dc_tests/dc_x86_tests/dc_arm_tests and
dc_x64_interp_tests pass. FULL REALBENCH VALIDATED: 93/93 binaries, 0
hard failures, 0 decompiler failures, 93/93 syntax-clean, 93 truth
executions; total wall 325920 ms (noise-dominated).

## RISC-V Linux ecall/ebreak boundary + syscall arity (post-23bbae6, VALIDATED)

Implemented the exact Linux user-space RISC-V syscall model. `ecall` is a
real kernel boundary: a7 is the syscall number, only a0..a5 are syscall
input registers, a0 is the result, and every other user register is
preserved. The lifter emits the side-effect marker plus an explicit opaque
a0 assignment instead of pretending a helper computes the result. `ebreak`
keeps its opaque synchronous-trap side effect but now terminates the CFG
with the shared trap-flagged `TermKind::Return` representation, so dead
post-trap bytes are pruned and emission prints `/* ebreak */ ;` plus an
explicit `__builtin_trap()` exit rather than a bogus fallthrough return.
Centralized `collectSyscallReads`/`collectSyscallDefs` encode this model,
so SSA, liveness, aliasing, frame recovery, type inference, signatures,
and emission all consume the same facts. Architectural a6 is deliberately
absent from syscall inputs: it is an ordinary function-call ABI register,
not a Linux syscall argument register.

Constant-number arity refinement now covers RV64 through
`annotateSyscallArgCounts`: must-constant a7 values select entries in the
asm-generic table, and a7 survives the boundary because the result is in
separate a0. The shared asm-generic table was expanded beyond rseq/293 to
kexec_file_load/294 and the modern common 424+ range shared with x86-64;
`rv64LinuxSyscallArgCount` additionally special-cases
`riscv_flush_icache`/259 as three arguments. RV32 intentionally remains
conservative: 64-bit syscall arguments occupy register pairs there, so a
logical C-argument count is not always a machine-register prefix count.
Unknown or conflicting numbers correctly keep the full a0..a5 contract.
`dc_ecall(nr,a1..a6)` is now a void side-effect sink whose positional a6
parameter corresponds to architectural a5; ignored slots print as zero.

Measured on fresh full `algo_static_rv64_O2`: statements 65593 -> 65189
(-404), output 3925425 -> 3895660 bytes (-29765), emitted text statements
18484 -> 18372, ebreak comments 17 -> 8, gotos 7808 -> 7806, functions
unchanged at 908. In the output scan 68/141 syscall invocations have at
least one zeroed architecturally ignored slot (222 slots total); the
remaining 73 no-zero-slot sites are six-input or unknown/dynamic-number
calls. `__getpid` is now
`int64_t __getpid(void)` and `_Exit` is exactly `void _Exit(int64_t a0)`
ending in the explicit trap; dynamic `__syscall_cancel` still conservatively
passes all six inputs. FULL REALBENCH VALIDATED: 93/93 binaries, 0 hard
failures, 0 decompiler failures, 93/93 syntax-clean, 93 truth executions;
total wall 328964 ms (noise-dominated). dc_tests plus focused x86/ARM/RV
backend, interpreter, CFG, IR difftest, and RV32/RV64 execution difftest
suites pass. A broad legacy `ctest -R '^decompile_'` probe still has 10
pre-existing regex-expectation failures in syscall-free fixtures (naive
`intptr_t` substring matching against `uintptr_t`, plus stale exact-output
regexes); they predate this batch and are test-maintenance debt, not a
syscall regression. Residual limitations: syscall results and memory
effects remain opaque; a7 still prints as a register rather than a syscall
name/number constant; dead prologue/epilogue stores survive around noreturn
syscalls because syscall memory effects are conservative; RV32 needs a
width-aware register-pair arity model before table refinement is sound.

## x64 hlt/ud0/ud1/ud2 trap exits (post-433b99d, VALIDATED)

Modeled x64 unconditional trap instructions as static no-normal-continuation
exits. `hlt`, `ud0`, `ud1`, and `ud2` still keep their opaque side-effect
marker (they are not lifted as ordinary dataflow), but the lifter now marks a
trap-flagged `TermKind::Return`, reusing the AArch64 `brk` representation
rather than adding a new terminator kind. `int`, `int1`, `int3`, and `into`
deliberately remain fallthrough opaque gates because they are resumable or
conditional in the architectural model. The user-space caveat is documented
in the lifter: exception/interrupt handlers can technically resume execution
(and kernel-mode `hlt` genuinely can), but decompiled control flow cannot
represent that boundary; compilers emit the ud family for unreachable traps
and glibc uses `hlt` exactly after fatal syscall-error paths.

Corpus census on `algo_static_x64_O2` found 6 `hlt` and 3 `ud2` (no ud0/ud1);
fresh output now has exactly 9 `__builtin_trap()` lines. `_Exit` no longer
structures as a bogus retry loop around `exit_group`: the syscall error path
falls through to one trap exit and the signature remains
`void _Exit(int64_t rdi)`. `abort` is now correctly `void abort(void)` and
ends in a trap; the two `*_buffer_flush.cold` ud2 bodies are zero-parameter
void trap functions. Focused full-output measurement: statements 131770 ->
131763 (-7), output 10374223 -> 10373657 bytes (-566), ebreak comments
unchanged at 13 (surviving trap opcodes still use the generic opaque marker),
gotos 13016 -> 13018 (+2 — control-flow truth, not a readability win). FULL
REALBENCH VALIDATED: 93/93 binaries, 0 hard failures, 0 decompiler failures,
93/93 syntax-clean, 93 truth executions; total wall 390336 ms
(noise-dominated). dc_tests, dc_x86_tests, and dc_x64_interp_tests pass.
Regression coverage checks direct lifting of all four trap mnemonics and an
end-to-end ud2 CFG case that prunes trailing dead bytes without confusing the
trap with a decodeHalt fallback.

## x64 syscall-number arity refinement (post-e09f18f, VALIDATED)

Extended the AArch64 syscall-arity architecture to x86-64. The shared
`annotateSyscallArgCounts` pass now performs must-constant propagation of
rax for `kScX64Syscall`, using exact 64-bit evaluation and the stable
Linux x86-64 syscall ABI arity table (classic contiguous numbers 0..335,
reserved holes 336..423, common modern syscalls 424..470). Unknown or
conflicting numbers keep the conservative all-six-argument contract. The
x64 transfer is deliberately different from AArch64: rax is both syscall
number and kernel result register, so the constant proof is killed at
every syscall boundary; AArch64 x8 survives svc. Exact reads feed the
same SSA/liveness/frame/signature pipeline, and `dc_x64_syscall` prints
zero in architecturally ignored fixed helper slots rather than bogus
live register uses. The lifter's exact kernel-clobber model is unchanged:
reads rax+rdi/rsi/rdx/r10/r8/r9 as required by proven arity, clobbers
only rax/rcx/r11.

Measured on fresh full `algo_static_x64_O2`: statements 132065 -> 131770
(-295), output 10393358 -> 10374223 bytes (-19135). Directly inspectable
constant sites all matched the ABI table (futex/mmap=6, prctl=5,
rt_sigprocmask/rseq=4, read/write/fcntl=3, arch_prctl/ioctl/etc=2,
close/brk/exit/exit_group=1, getpid/gettid=0); the residual all-six
sites are the genuinely dynamic cancellation syscalls or six-argument
calls. `__getpid` is now `int64_t __getpid(void)`, `_Exit` exactly
`void _Exit(int64_t rdi)`, close takes only rdi, and read/write take
exactly rdi/rsi/rdx. FULL REALBENCH VALIDATED: 93/93 binaries, 0 hard
failures, 0 decompiler failures, 93/93 syntax-clean, 93 truth
executions; total wall 410165 ms (noise-dominated). dc_tests,
dc_x86_tests, dc_x64_interp_tests, dc_arm_tests, dc_arm_interp_tests,
ir-path/switch suites pass. Residual limitations after the follow-on trap
batch: syscall results and memory effects remain opaque; dynamic cancellation
syscall numbers correctly stay conservative. (`_Exit`'s hlt retry-loop
artifact was fixed by the trap terminator batch documented above.)

## aarch64 syscall-number arity refinement (post-9391074, VALIDATED)

Modeled AArch64 Linux syscalls now carry per-site `syscallArgCount`
metadata. `annotateSyscallArgCounts` runs inside simplification and emit
preparation, propagating a must-constant x8 value forward through the CFG
with exact 64-bit evaluation (never the legacy 32-bit evalConst — high
bits are part of the syscall number). Known nr values use the stable
asm-generic ABI arity table (initially through rseq/293, later extended
to kexec_file_load/294 and the common modern 424+ range); newer/unknown
numbers keep the conservative all-six-argument contract. Exact reads feed SSA,
liveness, aliasing, frame recovery, type inference, and signatures; the
`dc_a64_syscall` text prints zero in architecturally ignored slots. This
is not register-liveness guessing: the kernel ABI table decides how many
input registers the syscall can depend on. Also fixed the callee-template
arity scanner to pass the real target ArchInfo rather than implicitly
using rv32 for every architecture.

Measured on fresh full `algo_static_aarch64_O2`: statements 77019 ->
76792 (-227), output 5448216 -> 5432617 bytes (-15599), failures 0.
`__getpid`/`gettid` are now zero-argument wrappers, `_Exit` is exactly
`void _Exit(int64_t x0)`, and open/read/write/close/mmap family wrappers
show only their real input prefix. In the output scan 74/139 syscall
helper invocations have at least one zeroed don't-care slot; all directly
inspectable constant sites matched their expected arity (futex/mmap=6,
prctl=5, openat/rt_sigprocmask=4, read/write=3, close/exit/brk=1,
getpid/gettid=0). Residual limitations: the syscall result x0 is still
opaque, x8 is still printed as a register rather than a syscall name/nr,
unknown/nonconstant x8 sites keep all six arguments and memory effects of
every syscall remain conservatively opaque. FULL REALBENCH VALIDATED: 93/93 binaries, 0 hard failures, 0
decompiler failures, 93/93 syntax-clean, 93 truth executions; total wall
436101 ms (noise-dominated). Unit/focused suites pass.


## aarch64 brk trap exits + no-normal-exit signatures (post-72a914d, VALIDATED)

`brk` now keeps its opaque trap side effect but terminates the static CFG:
the lifter marks a trap-flagged `TermKind::Return` (deliberately not a new
TermKind), so block splitting, unreachable-code pruning, and structurer
exit handling reuse the existing Return machinery. The flag is semantic,
not cosmetic: trap exits do not read a0/x0, do not participate in return
type/fact inference, cannot have trailing assignments folded into retVal,
and emit `__builtin_trap(); /* trap: no normal continuation */` instead of
`return`. Signal handlers can technically resume after BRK, but decompiled
control flow cannot model that kernel-mediated boundary; the documented
static model is no ordinary fallthrough (glibc uses `brk #0x3e8` exactly
as a noreturn trap). Also fixed return-value inference for trap-only/
no-exit functions: internal result-register writes/calls/syscalls are not
evidence of a caller-visible value unless at least one normal exit exists.
`_Exit` and `abort` now decompile as `void` and end in explicit trap lines
instead of bogus retry loops or fallthrough returns. Targeted output:
blocks 21030 -> 21026, statements 77033 -> 77019, syscalls 584 -> 579 on
`algo_static_aarch64_O2`; ebreak comments 192 -> 189 (dead post-trap code
removed; surviving brk barrier/system markers still print ebreak). FULL
REALBENCH VALIDATED: 93/93 binaries, 0 hard failures, 0 decompiler
failures, 93/93 syntax-clean, 93 truth executions; total wall 486796 ms
(noise-dominated). Unit/focused suites pass: dc_tests, dc_arm_tests,
dc_arm_interp_tests, dc_x86_tests, dc_x64_interp_tests, ir-path/switch
suites.

## aarch64 Linux syscall boundary + canonical syscall effects (post-f3925eb, VALIDATED)

Implemented `svc #0` as a real AArch64 Linux syscall boundary instead of
an opaque ebreak: x8 is the syscall number, x0..x5 are arguments, x0 is
the result, and Linux restores every other user register. The lifter emits
`kScA64Syscall` plus an opaque x0 result; emission prints a side-effecting
`dc_a64_syscall(x8,x0..x5)` helper. IR dumps name it `a64_syscall`.
Centralized the register model in `syscallHasAbiEffects`,
`collectSyscallReads`, and `collectSyscallDefs` (ir.cpp) and migrated the
SSA/liveness/signature/type/frame/alias/switch/emit recovery users away
from hand-rolled RV-only a0..a7+t0..t6 lists. This also corrected the
pre-existing x64 SYSCALL model in passes: reads rax+rdi/rsi/rdx/r10/r8/r9
and clobbers only rax/rcx/r11 rather than the SysV function-call set.
Measured on fresh full `algo_static_aarch64_O2`: ebreak comments 333 ->
192, `dc_a64_syscall` references 142 (123 objdump svc sites plus tail/CFG
duplication), unsupported remains 9 (MOPS), vector remains 242. `_Exit`
now shows the actual Linux syscall/error dataflow, including the TPIDR
errno store; note the all-six-argument conservative model can still pull
unused x4/x5 into syscall-wrapper signatures — proper arity requires
nr-constant specialization plus a syscall table. FULL REALBENCH VALIDATED:
93/93 binaries, 0 hard failures, 0 decompiler failures, 93/93 syntax-
clean, 93 truth executions, total wall 356462 ms (noise-dominated).

Residual-vector census correction: the 242 vector markers are almost
entirely honest SVE/SME opacity, not AdvSIMD table gaps. Locations:
__memcpy_a64fx 95, __memset_a64fx 45, __memmove_a64fx 43, SME save/
disable 36, SVE memcpy/memmove 14, small unwind tails. Objdump shows
ld1b/st1b/whilelo/ptrue/cnt[bhd] dominate. Do not extend fixed-width
AdvSIMD tables for these; scalable predicate/vector-length semantics need
a dedicated SVE model or must remain honestly opaque.

## aarch64 system-register + MTE dataflow repair (post-e8c6c8f, validating)

Implemented the first residual-system batch after the HINT fix:
1. User-visible MRS/MSR system registers now use the existing volatile
   CSR-state emission channel instead of opaque ebreak+zero. Covered:
   tpidr_el0/tpidr2_el0 (the malloc TLS/arena state), fpcr/fpsr,
   dczid_el0/ctr_el0/midr_el1, gcspr_el0. Virtual CSR indices start at
   0x1000 so they cannot collide with architectural 12-bit RISC-V CSRs;
   emit declares e.g. `static volatile uint64_t csr_tpidr_el0` once per
   program. TPIDR dataflow in `__libc_malloc2` now reaches the TLS arena
   loads/stores instead of degenerating to `(0 + 0x50)`-class accesses.
2. MTE allocation tags are treated as hardening metadata: ldg/irg now
   preserve the exact underlying address bits, tag-only stg/st2g are
   silent except writeback, and stzg/stz2g retain exact data-zeroing
   stores. This is a decompiler readability/dataflow model, NOT a proof
   of tag-checking semantics. GMI was already exact arithmetic.
Measured on a fresh full `algo_static_aarch64_O2` output: ebreak comments
640 -> 333, unsupported-instruction comments 110/119 -> 9 (the 9 residue
is exactly the MOPS memcpy/memset/memmove stage instructions), vector
markers unchanged at 242, output syntax-checks with gcc (warnings only).
`dc_arm_tests`, `dc_arm_interp_tests`, and `dc_tests` pass before the
virtual-index adjustment; rebuild+rerun after that adjustment before
commit. Remaining ebreak classes: svc Linux syscalls (123 objdump sites),
dmb/dsb/isb barriers, brk/hlt, dc zva/gva/gzva, GCS/SME PSTATE ops, and a
not-yet-exactly-classified residue. Next high-value batch: model `svc #0`
as the AArch64 Linux syscall boundary (x8 nr, x0..x5 args, x0 result)
with pass/read/write/clobber/emission support; do not treat barriers as
PAC/BTI-style no-ops without a memory-ordering design.


## aarch64 ebreak mystery SOLVED — PAC/BTI security markers, not NEON

The 3162 aarch64 ebreaks were NOT a NEON lifting gap: objdump census
showed autiasp x1150 + paciasp x865 + bti x486 — ARMv8.3/8.5 pointer-
authentication and branch-target HINT-space instructions. They decode
as Op::Hint but only imm==0 (nop) was skipped; the rest became opaque
Syscall ebreaks. Fix: the entire HINT space is now silent in
arm64_lift.cpp — sound because PAC/BTI affect runtime hardening only,
never algorithmic dataflow (standard decompiler treatment). Result:
ebreaks 3162 -> 640 (-80%) on algo_static_aarch64_O2. FULL REALBENCH
VALIDATED post-commit: 93/93 binaries, 0 hard failures, 0 decompiler-
reported failures, 93/93 syntax-clean, 93 truth executions; total wall
370938 ms (noise-dominated). SUPERSEDED CENSUS NOTE: the residual counts
in the newest top section replace older intermediate 640/119 numbers. In
the current tree the vector residue is SVE/SME-boundary opacity (not a
primarily AdvSIMD table gap), MTE support removed most of the old generic
unsupported class, and the surviving non-vector opaque markers have stable
distinct AArch64 labels rather than `ebreak`.


## Post-compression frontier — NEXT-GOAL execution plan (census-complete)

The volume campaign ENDED at e481965: 10.33MB canonical output, 93/93
syntax-clean, verbose-assembly class eliminated (zero vtmp lines >1500
chars; longest lines are legitimate data tables). The frontier is now
structural. Fresh census data (algo_static_*_O2 outputs):

| arch | size | lines>1000 | ebreak | gotos |
| aarch64 | 5.4MB | 106 | 3162 (!!) | 8444 |
| rv64 | 3.9MB | 48 | 9 | 7808 |
| x64 | 10.3MB | 90 | 13 | 13016 |

ITEM 4 (parity) IS THE AARCH64 NEON GAP — 3162 ebreaks vs x64 13. NOT a
compression issue: 1825 vN_hi companion decls prove AdvSIMD partially
lifts (lane extract/concat model + arm64_simd_tables.hpp exist —
table-driven coverage in libs/dc_arm/src/arm64_lift.cpp, 2767 lines).
Next session: census which encodings miss the tables (need decode-level
tooling, not objdump — WSL x64 objdump cannot read aarch64; use qemu-
aarch64 objdump or the decompiler's own disassembler), then extend
tables. v0_hi context lines directly precede many ebreaks.

ITEM 1 (structurer/gotos) is the dominant readability frontier: 13k
gotos x64, 8.4k aarch64, 7.8k rv64. Prior mapped groundwork: jump-
threading reversal / duplicateThreadedTails implemented, join-
consumption artifact documented, 157 residual indirect gotos triaged
(see historical sections). Multi-session arc.

ITEM 2 (recompilation validation) is RESEARCH-GRADE, not a session
item: pseudo-C is not standalone-runnable — memory image reconstruction,
syscall layer, init semantics all missing. verify_corpus.sh compiles
syntax-only + executes ORIGINALS for truth hashes. Do not attempt
without a dedicated milestone scope.

ITEM 3 tails (x64): 13 ebreaks + 4 unsupported corpus-wide (instruction
families uncensused — use the x64 ebreak tracer infrastructure), 64
__dc_concat degraded lines (unproven-width nonzero concat extracts —
width-inference gap), on-demand helper emission (helpers currently
unconditional in every output file).


## xmm16+ extended-register container fix (post-a2dbace, 90->93 syntax)

The last 3 syntax failures (algo/hello/math_static_x64_O2) were xmm16_hi
undeclared — and a CORRECTNESS bug beyond syntax: xmm16_hi was referenced
349x in hello_static but never assigned. Root cause: the two vector
container models diverge. Architectural xmm0-15 are SPLIT — scalar low
lane + xmmN_hi companion for bits [127:64]. EVEX extended xmm16-31
pseudo chunks (ids 0x688-0x697) are UNIFIED unsigned __int128 containers
— writes go full-width into one local, no companion exists. vector128Reg
covered both classes but vectorSplitReg/vectorReg128Text/the hi-half
extract print path assumed the split model universally. Fix: extXmmPseudo
discriminator — vectorReg128Text returns the bare container cast for
extended regs; hi-half extracts of extended containers fall through to
the generic exact 128-bit slicing instead of the companion. Syntax-clean
corpus-wide: 93/93.


## compare-gather generalized matcher + x64 syscall syntax fix (post-341fbc5)

Item 4a complete: matchCmpGatherG (emit_internal.hpp) generalizes the
vpcmp compare-mask gather matcher to the full matrix — 16/32 lanes,
masked (Select(Extract(km,i,1), cmp, 0)) and unmasked forms, all ten
predicates (Eq/Ne + signed/unsigned Lt/Le/Gt/Ge), splat-immediate or
vector b operands, unified/companion coordinate modes. Helpers
dc_cmpmaskg8x256/dc_cmpmaskg8x128 take (op, km) — op encodes the
predicate (0-9, >=6 signed byte domain), km the lane-conditioning mask
(all-ones when unmasked). Verified 400k trials WSL. Corpus:
10,706,031 -> 10,328,378 bytes; the entire verbose-vtmp class is now
ELIMINATED (zero lines >1500 chars; longest lines are legitimate static
data tables). The compression floor is reached — residual output mass
is data tables, not vector assembly.

Item 3d root cause (fix in same commit batch): ALL 27 x64 syntax
failures were dc_x64_syscall naming rax/rdi/rsi/rdx/r10/r8/r9 bare while
analyzeSignature never declares regs with no other use. Fixed by
extending the existing ecall declaration pattern (emit_emit.cpp
~3973): scan for kScX64Syscall statements, force-declare the seven
syscall argument ids {1,8,7,3,11,9,10} as locals when not params.


## Item-1 arc state: shift/mul matchers + pmuludq correctness bug FIXED (validation in flight)

Committed-in-progress arc atop 220d2e4:
1. **pmuludq/pmuldq EVEN-DWORD correctness bug fixed**: the lifter
   multiplied the ODD dwords (indices 2j+1) of each qword; hardware uses
   the LOW (even) dwords (2j) — verified against probe execution
   (_mm_mul_epu32 output matches even-dword math exactly). Latent because
   difftest coverage only checked lifting success. Also implemented
   PMULDQ/VPMULDQ lifting (SSE4.1 signed variant) which was entirely
   missing (ebreak), and PMULLD/VPMULLD legacy-VEX lifting (also ebreak —
   only EVEX forms were covered).
2. Shift matcher extension: psrad lanes are Sar(SignExt(lane), imm) —
   the lifter sign-extends lanes into the wide domain for arithmetic
   shifts. Op-aware extension stripping: Sar strips only SignExt, Shr
   only ZeroExt, Shl either (sound per-lane for imm < width).
3. Widening-multiply compression (dc_pmuldq32x128/dc_pmuludq32x128,
   helpers WSL-verified 100k trials): lanes are qword-width with dword
   operand extraction — laneExtractAtStride generalized with a stride
   parameter. Signess detection subtlety: zext wrappers FOLD AWAY on
   proven-32-bit operands while sext wrappers cannot fold, so absence of
   all wrappers proves the unsigned-positive domain (unsigned helper
   exact); mixed trees detect from surviving wrappers.
4. RESIDUAL RECLASSIFIED: the ~430 verbose vtmp lines are NOT
   shift/mul — they are broadcast/zero-extend-widening/interleave shapes
   (vpmovzxdq/vpbroadcast/vpunpck class: `(x & 0xffffffff)` replicated
   across qword lanes with mask trimming). That is a fresh matcher
   family — see item-2 notes.

Probe methodology refined: wmulprobe.c/shmulprobe.c in build-rel cover
the mul/shift families end-to-end; probe output compiles syntax-clean.

## # concat-asm RESOLVED: lane-0 extract fold + packed-shift/mul matchers

The multi-session concat-asm anomaly (identical trees compressing in
harness but not corpus) is SOLVED. Root cause: lane-0 operand extraction
Extract(x, 0, w) FOLDS AWAY ENTIRELY when the source carries width
metadata exactly equal to w. x64 xmm regs are demand-narrowed to 32 bits
by passes (visible as Reg cb32 in sexpr dumps), so dword lane-0 operand
extracts fold to the bare register — laneExtractAt required an Extract
node and rejected the whole tree. Width-correlated perfectly: byte lanes
never hit the fold (reg width 32 != 8), w32 lanes always did — explains
padd8 firing 800x while padd32 never fired. Ymm forms compress because
the 256-bit window slicing keeps extraction structure.

Fix: laneExtractAt accepts the bare node as the lane-0 base (sound: the
compressed helper slices [0,128) of the base and extracts lanes
internally; nonzero-lane extracts never fold since loBit != 0). ONE fix
in the shared helper lifts every lane-matcher family. Results on
algo_static_x64_O2: pcmpeq32 1->246, padd32 1->6, corpus -58KB net.

DIAGNOSTIC METHOD (the breakthrough): end-to-end repro binaries, not
harness IR construction. Build a tiny static binary in WSL exercising
the exact instruction shape (x86_64-linux-gnu-gcc -O2 -static -mavx2),
decompile in seconds, iterate. padprobe.c in build-rel has
paddd_xmm/paddd_ymm reference shapes. Harness reproductions systematically
miss pipeline-introduced mutations (the fold!) because they construct
idealized IR.

ALSO IMPLEMENTED this arc: packed-shift matcher (dc_psll/rl/ra 16/32/64,
9 helpers WSL-verified 180k trials, count must be Imm < lane width so
x86 clamping never engages) and packed-multiply matcher (dc_pmull16/32,
helpers verified 160k trials, sign/zero-ext operand wrappers transparent
for the lane-truncated low product). BOTH HAVE LOW FIRE RATES on the big
corpus binary (13+2 invocations) despite hundreds of verbose lines that
look like exact matches — the residual blocker for these two families
is unknown but structural-analysis-resistant; use the end-to-end repro
method: build wsl probe binaries with vpsrad/vpmulld xmm shapes, capture
the exact IR deviation, extend the matchers. ~430 verbose vtmp lines /
214KB remain in this class on algo_static_x64_O2.

## # Movemask/permute/dead-temp/compress arc state (uncommitted, validation in flight)

Post-window-fix compression arc, all in the working tree atop dffc1ac:
1. **Dead DAG-temp filtering** (emit_print.cpp): hoisted dcmN temp
   declarations whose names never appear in the final RHS or later decls
   are dropped at the assembly point. The parser must handle two-word
   `unsigned __int128` decl types. −312KB on algo_static_x64_O2.
   KEY INSIGHT: DAG hoisting does NOT block print-time IR matchers (they
   inspect IR directly) — it only littered dead textual declarations.
2. **Two-source vector permutes** (`dc_vpermt2w{8,16,32,64}x128`): lane i
   of the result picks element (ix>>(i*8))&0xff, bit4 selecting source
   b vs a. Matcher needs extraction-preserving stripping (unmaskLane
   over-strips position-0 lanes to bare registers). All width helpers
   randomized-WSL-verified.
3. **pmovmskb sign-bit gathers** (`dc_pmovmskb8x128`/`8x256`): the lifter
   assembles bit i = sign of byte lane i via Or(Shl(Zext(Extract(v,
   i*8+7,1)),i)). Lane 0 folds away its shl — accept bare lane-0 terms
   only at position 7. The 32-lane ymm form has two coordinate modes:
   unified (absolute positions 135..255 on one wide base — slices print
   via laneVectorText(base, 0/128)) or companion (half-local positions
   7..127 on xmmN/xmmN_hi+ymmN_hi containers — print via vectorWideText).
   hiMode consistency enforced per group — mixed coordinates on one base
   would misread bits. Both helpers randomized-WSL-verified 100k trials.
   Corpus: 11,886,535 → 11,261,019 bytes, 471+472 invocations.
4. **vpcmp compare-mask gathers** (`dc_cmpmask8x256`, op 0=eq 1=neq):
   bit i = byte-lane compare result of two vectors or a splat constant
   (memchr/strlen scans). Lifter shape: Or(Shl(Select(Bin(Eq/Ne,
   ext(xtr(a,i*8,8)), ext(xtr(b,i*8,8))), 1, 0), i)) — Select may fold
   to the bare compare, exts may peel. Soundness rules: ext kinds must
   match across the two vector sides; splat imm operand byte-exact
   (<256, or <128 against sign-extended lanes, imm==0 always safe);
   splat prints via splatLaneConstantText (replicated-byte u128
   constant — NOT a bare imm, byte lanes above 0 would read zero!).
   Helper verified 200k trials. Census target: ~243 lines/~600KB.
5. REGRESSION tests for all shapes in tests/tests.cpp (vecperm/vecmm/
   vecymm/veccm harnesses). WSL invocation gotcha: Git Bash mangles
   /mnt/f/... args into C:/Program Files/Git/mnt/... — invoke with
   MSYS_NO_PATHCONV=1 wsl.exe -e bash /mnt/f/... when driving the
   realbench verify_corpus.sh manually.

## # Build & validate (Windows, MSVC)
- Build: `cmd.exe //c "call F:\VSBuildTools\VC\Auxiliary\Build\vcvars64.bat >nul && cmake --build build-rel --config Release -j 8"`
- Unit tests: run exes directly (`dc_tests dc_x86_tests dc_arm_tests dc_ir_path_emu_tests dc_ir_path_switch_tests dc_switch_ranges_tests dc_x64_interp_tests dc_arm_interp_tests`), exit 0 = pass. CLI suites via ctest: `callgraph_queries dot_callgraph reproj_cli dc_disasm_tests image_checks emulate_image_checks`.
- Realbench: `ctest -R real_binary_benchmark` in build-rel (~6-10 min). **NEVER run parallel builds/benchmarks during realbench**: phase 3 (WSL syntax+execution, verify_corpus.sh) has a hard 1800s timeout — under parallel-machine load it silently produces ZERO syntax/truth rows (report header loses the syntax-clean line, executions recorded 0) while ctest still exits 0. The machine must be idle for the whole run. Report at `build-rel/realbench/report.md`. Correctness gate: 93/93 binaries, 0 failures, 93/93 syntax-clean. **Wall time is noise-dominated (323k-560k ms across clean runs)** — never attribute perf changes to it without interleaved idle-system A/B measurement via python subprocess timing.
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

## xmm narrowing bug � investigation state (in progress)

The pre-existing narrowing of xmm low-lane loads (bytes 8-15 lost) is now
confirmed **not a lifter bug**: `libs/dc_x86/src/x64_lift.cpp` (NOTE: the x64
lifter lives in libs/dc_x86/src/, NOT src/ � 9856 lines, Zydis-based) emits
the correct shape `xmm0 = Extract(Load32, 0, 128)` via `assignVec` (ymm
writes split xmmN <- bits[0,128), kYmmHiBase+N <- bits[128,256)). The
narrowing to a 64-bit load happens in some pass.

Evidence from real corpus output (algo_static_x64_O2): every xmm vector
load narrows � `vtmp = (u128)(*(uint64_t*)(rdi))` feeding xmm lanes means
xmm_hi = 0 always; ymmHi lanes correctly use dc_load128(+16). The narrowing
is THE vector-correctness bottleneck � it poisons all xmm vector loads
in real code, not just copies.

Bisect harness: `testXmmNarrowBisect` in tests/tests.cpp constructs the
exact lifter shape and reports max load width + xmm0 assignment shape after
each pipeline stage (raw/prepareCalls/simplify). Run dc_tests and read
stderr lines starting with `bisect[`.

Pipeline order (src/cli/imagepipe.cpp ~1938): prepareCalls ->
simplifyFunction -> foldConstDataLoads -> recoverFrame -> foldConstCalls ->
foldPow2DivRem. Suspects for demand-driven narrowing: possible-bits logic in
src/passes/arith.cpp (~line 584) or load forwarding in simplify.cpp.

## xmm narrowing bug � ROOT CAUSE FOUND AND FIXED

Bisect verdict (testXmmNarrowBisect): the IR shape `xmm0 = extract(load32,0,128)`
survives raw/prepareCalls/simplify intact; `foldRedundantMasks` (inside
emitFunction's own pipeline) legitimately drops the extract because the xmm
container is exactly 128 bits � `xmm0 = load32` is equivalent after container
truncation. The actual bug was emission-side: `print()` of the resulting
256-bit load scalarizes to `*(uint64_t*)` (64 bits), zeroing bits [127:64].
Fix: `vectorWideText` (src/emit/emit_internal.hpp) now routes over-wide values
through `printWideSlice(e, 0, 128)` � the container keeps exactly the low 128
bits sliced structurally (dc_load128 for memory shapes) instead of the scalar
truncation. Lesson: emission of wide loads NEVER uses print() directly; slice
first.

## xmm narrowing � FULL FIX details (session 3)

Two-part fix, both required:
1. `vectorWideText` (src/emit/emit_internal.hpp): over-wide values (width >
   128) now route through `printWideSlice(e, 0, 128)` � container keeps the
   low 128 bits exactly instead of scalar print truncation.
2. Declaration-fold exclusion (src/emit/emit_emit.cpp ~line 4190): x64/AArch64
   FP (vector) registers no longer fold first-assignments into scalar
   declarations � the fold prints plain scalar init and can't initialize the
   xmm_hi companion. Body assignments flow through the vtmp path which splits
   both lanes exactly.

Result on copy1 probe: all 32 bytes of the ymm copy now exact � vtmp =
dc_load128(rsi) for the low lane, tmp1568 = dc_load128(rsi+16) for the high,
both store chunks width-exact. Regression test: testXmmNarrowBisect stage-5
assertions in tests/tests.cpp. NOTE: the x64 lifter is libs/dc_x86/src/
x64_lift.cpp (Zydis-based), NOT in src/.

## FP-return classification fix + vmovsd lifter gap (in progress, uncommitted)

Item 3 of post-milestone work: void vector functions masqueraded as
double-returning because xmm0 is live-out with vector data. Fix in
classifyExit (src/passes/detail_ssa.cpp): `wideVectorDataShape` disqualifies
FP-return evidence when the defining value is (1) root-wide (Extract>64 /
Concat>64 / Load>8 bytes) AND (2) free of scalar-FP semantic ops AND (3)
free of FP-register reads. All three required � conservative. Validated
against lifter ground truth: movsd merge forms read the destination xmm
(spared), FP arithmetic carries FAddD etc. (spared), xorpd idioms read xmm
regs (spared); only pure vmovdqu-style memory copies match all three.

Adjacent lifter gap found+fixed: `vmovsd/vmovss xmm, m64` LOAD forms and
the corresponding stores (2-operand VEX forms) never lifted � body was
`/* ebreak */`. liftVmovScalar now handles both 2-operand forms; the load
form zeroes bits [127:64] per spec (Concat(Imm0, load)). ALSO: scalar FP
move loads now carry fpSize (4/8) at all three load sites � x64 lifter
previously NEVER set fpSize, making scalar FP loads indistinguishable from
vector/integer loads. Probe matrix all correct: fp_arith/fp_load/fp_neg =
double; vcopy/copy1/zcopy/int_ret = void/int. fp_load now prints a typed
`*(double*)` load. Regression test: testVectorReturnClassification.

## Item 2 (lane-variable vector compute) � investigation state

Probe findings (build-rel/vlane, vpsllvd/vpermd intrinsics): per-lane
variable shifts ALREADY flow through emission � the x64 lifter decomposes
them lane-wise (liftSimdVarShift, libs/dc_x86/src/x64_lift.cpp ~3609).
Output is verbose but substantially correct. REMAINING BUG being fixed:
Extract windows landing inside [0,128) of a proven >128-bit source (the
reconstructed 256-bit input vector concat) entered the 128-bit slice path,
which prints the source via sliceOperandText � degrading wide concat trees
to the truncating 64-bit `__dc_concat` macro (a bitwise-or with no shift �
deliberately-degraded placeholder). Bits [127:64) of the real value read
as zero. FIX (uncommitted): Extract printing in emit_internal.hpp now
routes proven-wide sources (exprWidth > 128) through printWideSlice FIRST
for any window width, falling back to historical behavior on failure.
Known accepted limitation: vector-COMPUTE shapes in xmm0 at exit still
classify double (fp-neg-sparing means compute reads xmm regs � memcpy
class is fixed, compute class needs lane-demand analysis � not worth it).
vpermd permutes: cross-lane data-dependent movement � genuinely hard,
untouched. `__dc_concat` macro semantics remain deliberately degraded for
unsliceable wide shapes.

## Goal session (post-6384b65): high-value well-scoped items

Committed: 6384b65 structural slicing for proven-wide extract sources.
IN PROGRESS (uncommitted): zero-window folding in emit_internal.hpp �
provablyZeroWindow helper (Imm zero-extend / Concat metadata navigate /
And either-side), hooked at Extract print top; Imm constant-slice case in
printWideSlice before width gate. Motivation: dominant remaining corpus
fallback class is Concat(0,0) vector-zero idiom in glibc memcmp/strlen
byte compares � __dc_concat(0,0) extracts correct-but-hideous, and nonzero
lanes in unproven-width concats are still semantically lossy. NOT DONE
YET: build/test/validate/commit. Remaining queue after this: (a) AVX-512
masked-EVEX probe validation; (b) fp_load full-container ugly return
cleanup; (c) unproven-width nonzero concat extracts � width inference gap;
(d) lane-aware arithmetic distribution (vpadd/vpsub at aligned boundaries).

## fp-return cleanup state (uncommitted work after 4661642)

4661642 committed: zero-window folding. THEN two more uncommitted fixes:
(1) returnStmt in emit_print.cpp: double returns with exprWidth>64 slice
low lane via printWideSlice + self-contained union pun (no dc_u64d helper
dependency). fp_load now exact. fp_neg cosmetically verbose but exact.
(2) concatOperandPrintWidth in emit_internal.hpp: concat width fallback
infers FMv bit-move widths (XW/WX=32, XD/DX=64) � lets fp_arith-class
concat returns prove 64+64=128. NOTE: also affects concatUsesPlaceholder
globally � more concats print real C instead of the macro (sound: widths
are definitionally exact). UNVALIDATED � build in progress. If fp_arith
still doesn't wrap: the pun node may not be the direct rhs, or width
inference still incomplete. Remaining queue: AVX-512 masked-EVEX probe
(evxprobe.c source in /tmp on WSL side � may need recreation from this
AGENTS.md pattern: masked_store/masked_load/mask_merge with _mm512_mask*
intrinsics at -mavx512f -mavx512vl); SSA-fragmented concat trees (the 456
remaining macro lines � print-time forward substitution, deep); fp_neg
cosmetic verbosity.

## AVX-512 masked-EVEX probe verdict (evxprobe: mask_storeu/maskz_loadu/mask_add epi64)

Masked EVEX forms LIFT and decompose with exact structure: per-lane
mask-bit conditionals `if ((mask >> n) & 1)` are correct; maskz_loadu
lane memory windows are byte-exact (dc_load128(rdi+56) etc for lane 7).
TWO gaps (neither EVEX-specific, both instances of known issues):
(1) masked_store lanes all store the same truncated full-concat value �
Extract(zmm, n*64, 64) slicing fails because concat operand widths are
unproven when operands are SSA temps/regs (dynamic width by design) �
the SSA-fragmentation problem; (2) input vector lanes above bit 64 live
in ymmHi/zmmHi pseudos that function inputs never initialize, so they
materialize as zero temps � vector input-boundary modeling gap. Both are
the correct next correctness targets after the fp-return commit.
mask_merge still misclassifies double (documented vector-compute gap).

## FP-arith concat width resolution (post-b917d16)

ROOT CAUSE of fp_arith concat widths not proving: the concat rhs is not
an FMvXD node at all � it is the raw FAddD binop, which sliceOperandText
pun-wraps at PRINT time via fpBitsText when bit-slice operands are
FP-valued. Fix: concatOperandPrintWidth now infers FP-arithmetic widths
(FAdd/Sub/Mul/Div/Min/Max D=64 S=32; comparisons/conversions excluded as
they produce integers). fp_arith return now bit-exact: union-pun of the
uint64-truncated proper u128 shift-or concat. COSMETIC remaining: the
slice of a concat window fitting entirely in the low operand still prints
the whole concat shift-or then truncates, instead of navigating to the
operand directly � printWideSlice delegates w<=128 to the scalar Extract
print which never navigates Concat structurally. Exact but verbose.

## UNCOMMITTED WORK IN TREE — concat navigation verbosity fix (DO NOT COMMIT YET)

printWideSlice in emit_internal.hpp: added early Concat navigation for
windows entirely inside one operand (before the w<=128 delegation) —
exactness-preserving by construction. RESULTS: fp_load return now compact
(pun of pun roundtrip but small). fp_arith REGRESSED: union-pun wrap
missing again — returns bare u128 concat assembly = the value-conversion
bug is back. THEORY: navigation recurses into rhs (FAddD); slice probably
now returns EMPTY (perhaps exprWidth of the FP-binop subtree is 0 or the
extract print path fails), so the returnStmt wrap no longer fires — and
the raw concat print leaks through unwrapped. INVESTIGATE FIRST: print
printWideSlice output for the fp_arith retVal shape (Concat(Extract(xmm0,
64,64), FAddD, 64,64) at window [0,64)) — check whether recursion into
the FAddD returns empty and why. Likely fix: exprWidth Bin case should
use FP-arith widths (like concatOperandPrintWidth) OR slice of FP-valued
nodes should print via fpBitsText directly. If unfixable quickly, revert
the navigation (git diff to see it) — fp_load improvement is nice-to-have
but correctness beats cosmetics. After resolution: validate + commit,
then remaining goal items: vector input-boundary lane modeling (masked_
store lanes read zeros — ymmHi/zmmHi pseudos uninitialized at function
entry), SSA-fragmented concat trees (453 macro lines — print-time forward
substitution of single-use temps).

## RESOLVED + VALIDATION IN FLIGHT (supersedes "UNCOMMITTED WORK IN TREE")

The concat-navigation verbosity fix IS in the tree uncommitted, WITH its
companion fix, and probes confirm correct:
- printWideSlice navigates Concat windows entirely inside one operand
  (with empty-fallback to historical handling)
- exprWidth Bin case: FP-arith result widths intrinsic to op (D=64,S=32)
  — THE missing piece: FP-add operands are width-mismatched (128-bit xmm
  container vs 64-bit memory load) so operand-width inference yielded 0
  and slice recursion died empty, silently disabling the returnStmt wrap
  (the fp_arith regression). Root cause chain fully understood.
Probe results: fp_arith and fp_load both return compact exact union-pun
forms. dc_tests/x64i running + realbench IN FLIGHT — WHEN GREEN: commit
emit_internal.hpp + AGENTS.md as "decompiler: concat-operand navigation
in wide slicing + intrinsic FP-result widths". THEN remaining goal items:
(1) vector input-boundary lane modeling — masked_store lanes read zeros
because ymmHi/zmmHi pseudos are uninitialized at function entry; fix is
in lifter/emission boundary modeling; (2) SSA-fragmented concat trees —
453 corpus macro lines — needs print-time forward substitution of
single-use temps (deep, multi-session). Cosmetic verbosity item is DONE
pending this commit.

## Input-boundary lane modeling — precise diagnosis (implement next)

ROOT CAUSE found: parameter/input tracking (paramUseBit/paramUseReg,
detail_ssa.cpp ~1130-1160) only knows ABI argument registers — xmm0-7 as
FP args. When a vector argument arrives in ymm0/zmm0, upper lanes ARE
real input data but live in pseudos (kYmmHiBase+N=0x620+N ymm[255:128],
0x640+zmm[383:256], 0x660+zmm[511:384]) that no pass treats as inputs.
Nothing writes them in-function, so copy-propagation/const-prop folds
their reads to zero — lanes silently zero (the masked_store lane bug).
FIX SKETCH: where FP-arg registers seed function input state/signature,
also seed the lane pseudos of vector-capable arg registers as live inputs
(read-before-write), and stop zero-folding pseudo-reg reads that have no
in-function definition. Key files: detail_ssa.cpp (input/liveness seeding,
analyzeSignature), x64_lift.cpp:82-99 lane-id layout documentation,
type_inference.cpp param typing. Watch for: xmm16+/ymm16+ extended regs
(kXmmExtBase) same issue. Validate with evxprobe masked_store: lanes 1-7
must read distinct lane values not the same truncated concat.
Cosmetic verbosity item COMPLETE (324bc38); this is the active goal item.

## Input-lane modeling implementation state (uncommitted, build in flight)

Cosmetic verbosity COMPLETE (324bc38). Active item: vector input-boundary
lane modeling. MECHANISM fully cracked: lane pseudo reads survive SSA
fine, but regName had no names for 0x620-0x67f (printed tmpNNNN = decimal
id!) and analyzeSignature filters liveIn[entry] to ABI-only args, so lane
reads fell into locals as never-assigned zero-init temps. THE `= 0` on
locals is load-bearing for the differential contract — do not remove it
wholesale. IMPLEMENTED (uncommitted): (1) regName in ir.cpp: lane pseudos
name ymmN_hi/zmmN_hi2/zmmN_hi3; (2) analyzeSignature in passes.cpp: x64
lane pseudos live-in at entry append to params AFTER all ABI args (not
positional); (3) typeName in emit_types.cpp: lane pseudos default
unsigned __int128; (4) concatOperandPrintWidth/concat{Hi,Lo}PrintWidth/
concatUsesPlaceholder/flattenConcatLeaves{,Impl}/repeatedSplatBase in
emit_internal.hpp converted static→const-member, and concatOperandPrint
Width infers Reg width 128 when exprWidth proves exactly 128 (vector
class regs only — scalar regs stay deliberately dynamic). PROBE RESULTS:
lanein test reads ymm0_hi as proper param (int64_t before type fix);
masked_store now shows all four lane params and lane concat built from
REAL inputs (zmm0_hi3/hi2/ymm0_hi) instead of zero temps. REMAINING:
verify per-lane store slicing extracts distinct lanes (the concat operands
now width-provable → printWideSlice should navigate); validate +
realbench + commit; arity audit — callers counting callee params
positionally (emit_emit.cpp:3726/3964 regTypes fallback counts non-fp as
int params — lane pseudos in params could inflate — WATCH in realbench).
Diagnostic probe testLaneInputProbe in tests.cpp prints output, no asserts
— convert to real regression test or remove before commit.

## Input-lane modeling VALIDATED — commit pending (supersedes prior state)

ALL PIECES IN TREE, realbench PASSED (428s), dc_tests/x64i passed:
(5) CRITICAL extra bug found+fixed in emit_print.cpp masked-store lane
expansion: `ebits >= 64` condition skipped extraction entirely for 64-bit
lanes — every lane stored the full wide value truncated to its low lane.
Now lanes>0 extract properly. masked_store output CORRECT for all 8
lanes: lane0=full concat low bits, lane1=xmm0_hi, lane2-3=ymm0_hi lo/hi64,
lane4-5=zmm0_hi2 lo/hi, lane6-7=zmm0_hi3 lo/hi. Lane params typed
unsigned __int128 (typeName lane check moved BEFORE the types-map lookup
in emit_types.cpp — inference was overriding with int64_t).
testLaneInputProbe converted to real assertions (ymm0_hi param present,
r8=ymm0_hi, no zero-init). PENDING: dc_tests rebuild had suspicious
grep-count output — verify build success then run tests, measure corpus
impact (lane params appearing — check arity sanity), COMMIT everything
(ir.cpp, passes.cpp, emit_types.cpp, emit_internal.hpp, emit_print.cpp,
tests.cpp, AGENTS.md). REMAINING GOAL ITEM after commit: SSA-fragmented
concat trees (453 macro lines — deepest item, print-time forward
substitution of single-use temps). NOTE: masked_store lane0 still prints
full-concat-truncated (correct but verbose — concat is 512-bit, low 64
are what store needs — cosmetic).

## SSA-fragmentation item REFRAMED — empirical corpus classification

Corpus measurement (build-rel/realbench/bin/algo_static_x64_O2, correct
path — realbench builds corpus in WSL into build-rel/realbench/bin):
455 concat-macro lines remain, ZERO involve tmpNNN operands. NOT SSA
fragmentation. Dominant shapes: __dc_concat(ymm16_hi/zmm16_hiX, tmp1672)
in glibc memset/memcmp AVX-512 families. TWO distinct root causes:
(1) MEMSET family: vpbroadcastb-class EVEX broadcast NEVER LIFTS —
body has ebreak, lanes never written, so ymm16_hi/zmm16 hi lanes are
FALSE input params (input modeling works correctly but exposes the
lifter gap) and tmp1672 (xmm16 low container) is zero-init. The fill
byte broadcast is entirely lost. FIXING THE BROADCAST LIFT is the
single highest-value remaining vector fix — it should eliminate most
false lane inputs AND the concat macros in memset-family functions.
(2) MEMCMP byte-compare family: extraction navigates structurally but
the LOW lane is tmp1672-class temp (never-written xmm container copy)
whose width is unprovable -> macro fallback -> extraction of bits 64+
through the lossy macro is SEMANTICALLY WRONG (macro result is 64-bit,
shifting by 64+ yields zeros). Soundness note: printing should prefer
honest unsliceable-placeholder over wrong-value macro when extracting
BEYOND bit 64 of a macro-printed concat — CHECK whether this case can
produce wrong-but-plausible output; may warrant hardening.
NEXT ACTIONS: (a) disassemble memset ebreak site to identify exact
unlifted broadcast form; (b) implement EVEX broadcast-from-GPR lifting
(vpbroadcastb/w/d/q zmm, r32/64); (c) remeasure corpus; (d) then commit
everything including pending input-lane work (ssh-agent still down —
commit.gpgsign=true with ssh format, key needs passphrase; user
notified; repo history unsigned).

## EVEX broadcast lifting IMPLEMENTED (uncommitted, validation in flight)

Root cause confirmed by disassembly: vpbroadcastb %esi,%zmm16 at memset
entry never lifted -> ebreak -> false lane inputs + lost fill byte.
FIX in libs/dc_x86/src/x64_lift.cpp: new liftEvexBroadcast() (inserted
just before liftEvexMove ~line 7864) + dispatch cases in liftEvex()
whitelist right after VMOVDQA64 case. Handles GPR src via
readGprPattern(gprId, eb) (32-bit ops zero-extend architecturally),
xmm0-31 src via extract of xmmChunkId low bits, mem src via eb-width
load; splat via existing evexSplat(elem, eb, contBits); masking via
existing evexApplyMask; write via writeEvex. Dispatch routing VERIFIED:
run() intercepts HAS_EVEX before main switch. Build clean. PENDING:
(a) inspect corpus_new.txt memset output (decompile running) — success
= no ebreak, no false ymm16/zmm16 params, stores derive from fill
byte; (b) measure concat count vs 455 baseline; (c) dc_tests/x64i/
realbench validation; (d) commit (ssh-agent still down — may need
user). REMAINING known gaps: memcmp-family byte extraction through
lossy macro at bits 64+ is SEMANTICALLY WRONG (zeroes) — needs either
low-lane width proof or honest-placeholder hardening; vpermd-class
cross-lane permutes still unmodeled.

## Extended-xmm container fix (uncommitted, build in flight — shell f76ee1)

memset probe showed lanes ymm16_hi/zmm16_hi2/hi3 = dc_splat8(rsi byte)
correctly, but the LOW chunk printed tmp1672 = __dc_wide_vector().
tmp1672 = decimal 0x688 = kXmmExtBase — the xmm16-31 low-chunk pseudos
missed 128-bit container treatment everywhere (vector128Reg checks
architectural isFp only). FIXED at 4 sites: (1) ir.cpp regName —
0x688-0x697 name as xmm16..xmm31 (inserted BEFORE the ymm check);
(2) passes.cpp analyzeSignature input-lane detection — range extended
with (r >= 0x688 && r < 0x698); (3) emit_types.cpp typeName — same
extension, unsigned __int128; (4) emit_internal.hpp vector128Reg —
ext chunks return true. PENDING VALIDATION: rebuild memset output —
success = xmm16 low chunk also splat-typed, no __dc_wide_vector in
memset, concat count below 464 baseline; then dc_tests/x64i/realbench
and commit everything (broadcast + ext-chunk + input-lane work — ALL
uncommitted in tree). ssh-agent still down for signing.

## Validation in flight (shell b03efc) — corpus numbers measured

Broadcast + ext-chunk fixes MEASURED on corpus: concat-macro lines
464 -> 302, wide-vector placeholders down to 4 corpus-wide. memset
family: false lane-input params ELIMINATED, fill byte flows exactly
(dc_splat8(rsi) in all hi lanes). KNOWN REMAINING GAP: xmm16 low chunk
still prints __dc_wide_vector() — ext chunks are UNSPLIT 128-bit
containers but emission partly treats them like architectural xmm
(split double-lo + companion hi — witness spurious xmm16_hi = 0 decl);
the Extract(splat512, 0, 128) slice navigation also fails for the low
lane. Cosmetic-ish, one lane of one family. ALSO still open: memcmp-
family byte extraction through lossy macro at bits 64+ (semantically
wrong zeros — consider honest-placeholder hardening); vpermd-class
permutes. WHEN VALIDATION PASSES: commit EVERYTHING in tree
(input-lane modeling + masked-store lane extraction + broadcast
lifting + ext-chunk containers) — retry ssh signing, else report
blocked. Goal items status: cosmetic verbosity DONE (324bc38), input-
lane modeling DONE (validated), SSA-fragmentation item RESOLVED by
reframe — the 455 lines were lifter gaps, not fragmentation.

## Post-goal follow-up session — Not-distribution committed, ext-chunk slicing in validation

COMMITTED 01b9073: UnOp::BitNot distribution in printWideSlice — vpandn
shapes (~a & b) no longer fall to lossy macro; corpus concat 302 -> 34,
extract-macro 135 -> 1, xmm high bits genuinely flow. THE FIX PATTERN
for residual "wide value in narrow container" bugs (applied thrice now):
foldRedundantMasks legally drops Extract(wide, 0, 128) on container
writes — emission must re-slice at print time. Sites: vectorWideText
(split path), unsplit-container assignment path in emit_print.cpp,
decl-init wrap in emit_emit.cpp (Expr::makeExtract re-materialization).
vectorSplitReg vs vector128Reg distinction: split = architectural fp
regs (double-lo + companion-hi); unsplit = lane pseudos + ext xmm
chunks (single u128 container, NO companion decl). IN VALIDATION
(shell e796e1): ext-chunk assignment/decl slicing — memset xmm16 now
dc_splat8-exact across ALL four chunks, corpus placeholders 4 -> 2.
Concat lines stable at 34 (mostly benign zero-high lookup chains).
WHEN GREEN: commit (unsigned, ssh-agent still down). REMAINING:
vpermd-class cross-lane permutes (genuinely hard, data-dependent lane
movement); concat(0, x) verbosity fold (benign); nested-cast verbosity
in distributed bitwise output (cosmetic).

## Masked-load slicing root cause + vpcmp predicate family (validation in flight)

Session work (uncommitted): (1) EVEX vpcmp/vpcmpu predicate compare
family implemented — vpcmpnequb-class memcmp compares lift (signed +
unsigned lanes, all 8 imm8 predicates); before, the whole memcmp-evex
hot path was opaque ebreaks. (2) ROOT CAUSE of masked-load slice
failure found by instrumented bisect (n20 ok / n24 fail pattern was a
red herring — failure was leaf-level, not depth): copyprop folds the
select's zero lane Extract(imm0,0,8) to bare Imm(0); exprWidth(Imm)=64
mismatched the 8-bit load lane in the Select width equality check ->
whole tree width-unprovable -> seam recursion dies at leaves ->
placeholder. FIX: machine constants are width-polymorphic — Select
width adopts sibling branch width when one branch is Imm. (3) depth
cap in printWideSlice raised 24 -> 64 (lane trees legitimately recurse
~20 deep through seam assembly). (4) Regression test testMaskedLoad
SliceProbe — lane counts 2..32 must slice without placeholder. KEY
INVESTIGATION TECHNIQUE: maskedLoadProbeN parametric harness +
DC_TRACE_SLICE failure-site tracing — extremely effective after static
analysis stalled; remember escapes: never put backslash-n inside
python-heredoc-generated C++ strings, use chr(92). Probe artifacts:
build-rel/cmpprobe (byte-exact memcmp tail repro via .byte directives —
inline-asm quoting in WSL is hopeless, base64 the sources). PENDING:
full validation (dc_tests/x86/x64i/realbench), corpus remeasure
(expect memcmp family + concat count improvements), commit unsigned.
STILL OPEN: vpermd cross-lane permutes; seam-assembly verbosity is
O(n^2)-ish nested-cast noise (correct but ugly — an iterative lane
printer would be the cosmetic rewrite); ymm18_hi assignment prints
correctly but extremely deep nesting.

## vpternlog lifting implemented (uncommitted, build in flight — shell 7a2fae)

Committed c0117d0 (vpcmp predicates + width polymorphism). Remaining
memcmp ebreaks were vpternlogd — implemented liftEvexTernlog before
liftEvexBroadcast in x64_lift.cpp + dispatch cases after VPBROADCASTQ.
Truth table index (src1<<2)|(src2<<1)|dst; DNF synthesis with
complement trick (invert when ones>4, at most 4 terms); masking via
evexApplyMask with eb 32/64 for d/q; vis layout [dst,src1,src2,imm8].
PORTABILITY TRAP: __builtin_popcount does not exist on MSVC — use a
bit loop (fixed). makeUn(UnOp::BitNot, x) matches existing usage.
Real usage in glibc: 0xfe (OR3), 0xde. PENDING: build+probe memcmp
ebreak count (was 12 in function / corpus total 1136), validation
batch, corpus remeasure, commit. STILL OPEN after this: vpermd-class
permutes (hard); seam-assembly verbosity (cosmetic); remaining ebreak
inventory corpus-wide worth re-triaging after ternlog lands.

## EVEX min/max + vptestm implemented (uncommitted, validation in flight — shell 1230f9)

Committed 208f594 (vpternlog). EVEX integer min/max (kEvMinU/MaxU/
MinS/MaxS kinds in evexAluInfo + lanes — UNSIGNED kinds must use
LtU/GtU compare ops: at eb==64 there is no wider domain where signed
compares agree — caught pre-build) and vptestmb/w/d/q (mask bit =
per-lane AND-nonzero, liftEvexTestM modeled on liftEvexKCompare).
RESULT: __memcmp_evex_movbe ebreaks 12 -> 0 — the glibc memcmp-evex
hot path fully lifts; corpus ebreaks 1136 -> 987; function decompiles
to a structured 200-line body. PENDING: validation gate then commit.
REMAINING documented items: vpermd-class permutes (hard); seam
verbosity (cosmetic); corpus ebreak inventory re-triage.

## vptestnm inversion added (uncommitted, full validation in shell b531f7)

Committed cee478b. Corpus ebreak-region vector-instruction triage
(proper objdump regex: mnemonic is the LAST hex-bytes-then-tab
column) showed vptestnmb at 85 uses — the inverted mask test.
Extended liftEvexTestM: NM forms flip lane test Ne -> Eq. Also in
histogram: vpmovmskb 186 (investigate — VEX form lifted? EVEX
binaries may use forms that miss), vmovntdq 56 (non-temporal store
EVEX form), vmovdqu64 314 + vmovdqa64 125 mostly noise since those
lift — presence is not causation. PENDING: validation gate + commit.

## M3 jump-table recovery — root cause chain (in progress, uncommitted instrumentation)

INVESTIGATION TRAIL (probe: build-rel/swprobe2 — gcc -O2 -static -fno-pie
-fcf-protection=none, 12-case switch, shared threaded tail):
1. Corpus realbench .c outputs have ZERO structured switches on ALL
   arches (rv64/x64/aarch64) — 130-243 unresolved `goto *` per binary.
   Unit tests pass because they hand-build clean rv32 IR. grep gotcha:
   emission format is `switch (` with space; fn names like
   __printf_buffer_to_file_switch( fake-match `switch(`.
2. DC_TRACE_SW=1 instrumentation in recoverSwitches (src/passes/switch.cpp,
   TEMPORARY — remove before final commit): classification SUCCEEDS
   (base 0x486010 eb8) — matchTableAddr handles (idx<<3)+imm shapes.
   Attempt A FINDS the guard predecessor but parseSwitchBound FAILS:
   raw pre-simplify x64 guard cond is lazy-flags arithmetic, not clean
   comparisons. Trace shows top kind=Bin binop=Eq.
3. x64 flags model: LAZY EFLAGS pseudo-regs kFlagCF/ZF/SF/OF/PF
   (0x600..0x604); jcc reads them. At 64-bit width cmp emits dedicated
   Expr::Kind::Flag nodes — FlagOp::CarrySub(a,b) IS LtU(a,b)
   semantically (FlagOp in auxOp field). Narrow widths use arithmetic
   expansions (LtU for borrow, maskTo(Sub)==0 for ZF etc).
4. ORDERING CONSTRAINT (comment in Attempt A): recovery must run
   pre-simplify because leader splitting needs per-instruction stmts;
   post-simplify case bodies fold away. So "just run it later" is not
   the fix — the parse must learn flag shapes.
5. parseSwitchBound (detail_recovery.cpp:100) accepts only
   idx <LtU|LeU|GeU|GtU> Imm with LogNot/Eq0/Ne0 unwraps.
6. Expr field names: Extract uses loBit/bits (NOT count); Flag uses
   auxOp for the FlagOp. Kind enum: Imm0 Reg1 Ssa2 Bin3 Un4 Load5
   Select6. BinOp enum: Eq16 Ne17 Lt18..LtU22 GeU25 (counting from
   Add0: Add Sub Mul MulH MulHSU MulHU Div DivU Rem RemU And Or Xor
   Shl Shr Sar Eq Ne Lt Le Gt Ge LtU LeU GtU GeU).
NEXT: read the dumped expr tree (build in shell), design a flag-shape
rewriter (Flag(CarrySub)->LtU + boolean combo algebra for ja/jbe/etc),
implement, verify probe resolves, THEN tackle the actual M3 threading
problem (shared tails) which is still untested since switches never
got far enough. ALSO REMEMBER: remove all DC_TRACE_SW instrumentation.

## M3 trace findings round 2 (instrumented build, uncommitted)

Trace verdicts on swprobe2 (12-case gcc switch):
- Pass forms INVERT across pipeline rounds: pass1 guard=Ext[0,32)(Reg)
  vs idx=bare Reg; passes2-3 guard=bare vs idx=Zext(Reg); pass4 both
  bare -> parsed=1 count=12 correct. sameExpr mismatch blocks 1-3.
  SOUNDNESS NOTE for wrapper stripping: guard-wider-than-index-use is
  sound (bound only tightens); guard-narrower-than-index is unsound in
  theory (zext-bounded low bits dont bound full reg) but correct in
  practice for x86-64 compiler code (32-bit ops zero upper bits — the
  lifter just doesnt carry the fact in bare Reg nodes). Proper fix:
  resolve reaching defs or width metadata; NOT blind stripping.
- STILL no commit after parsed=1: no commit-fail traces fired ->
  failure is PRE-commit in Attempt A (edgeOk / blockAt.count(default
  Addr)) OR commit never invoked. Bisect trace added: swcommit ENTER +
  swattA edgeOk/defInMap. HYPOTHESIS: default edge goes to swprobe.cold
  at 0x401180 — gcc cold-split SEPARATE function/symbol — if not a
  block of this fn, blockAt.count fails and Attempt A can never commit.
  Check autoDefault param semantics if so.
- Compile-error trap again: python regex blob repair failed silently,
  stale binary misled for a cycle. VERIFY zero error C lines AND the
  swattA trace line format matches the new build before reading traces.
REMAINING PIPELINE QUESTION: why 4 recovery rounds per function —
pipeline order vs emitFunction reentry — understand before designing.

## M3 switch recovery BREAKTHROUGH + corpus gap analysis (validating for commit)

SHIPPED (uncommitted, validation in flight):
1. normalizeUnsignedGuardCmp (detail_recovery.cpp) — truth-table
   canonicalizer for lazy-flags guard algebra: evaluates boolean
   expressions over cmp atoms as functions of the 3 unsigned outcomes
   LT/EQ/GT (atoms: unsigned comparisons, Flag(CarrySub), masked-Sub
   zero tests incl ZeroExt/Extract/mask-And wrappers; boolean And/Or/
   Xor/LogNot/Eq0/Ne0 composition; all atoms must share one operand
   pair; result mask maps back to canonical LtU/LeU/GtU/GeU/Eq/Ne).
   Hooked in Attempt A before parseSwitchBound. THIS is the critical
   x64 unblock — without it NOTHING parses on flags architectures.
2. External-default path in Attempt A: when the guard out-edge leaves
   the function (gcc cold-split — swprobe.cold is a separate symbol,
   never a block), keep the guard uncollapsed and recover with
   autoDefault (modal table target fills the dead default arm) — sound
   because the preserved guard still proves in-range.
RESULT: probes now emit `switch (rdi)` with all cases + correct breaks,
shared tails structure ONCE after the switch, mid-entry threading
becomes intra-body labels (correct). First x86-64 jump tables ever
structured. Unit suites + probe pass. INSTRUMENTATION FULLY REMOVED.

CORPUS GAP (the next blocker, precisely characterized):
realbench stays 0 switches / unchanged goto counts because corpus
indirect jumps are `goto *((void*)(rax))` — the target is a BARE
REGISTER: the table load happens in another instruction/block, so the
within-block substitution in recoverSwitches never sees the load shape.
recoverIrPathSwitches (src/emit.cpp:535, runs emit-time via
resolveIndirectTargets path-emulation engine) EXISTS for exactly this
cross-block case but ALSO produces zero corpus switches — its failure
mode is UNINVESTIGATED (likely bounds proofs over path conditions; note
rv64/aarch64 corpora are also 0, so lazy-flags is not the whole story
or the failure is elsewhere entirely). NEXT: instrument
resolveIndirectTargets/recoverIrPathSwitches on a corpus binary
(algo_static_x64_O2 has 163 bare-reg indirect gotos — pick one, trace
why no Jump site proves). ALSO OPEN: passes1-3 wrapper inversion
(guard vs idx zext forms mismatch sameExpr; pass4 converges — works
but fragile); orphan goto-label chains cosmetic; enum case labels
cosmetic.

## movslq PIC-table unblock implemented (uncommitted, corpus test in shell 09db75)

Committed fdfa7d0 (guard normalization + external defaults). Corpus
investigation found modern gcc -static x86-64 has ZERO jmp *mem(,%r,8)
memory-operand tables — everything is movslq+add+notrack jmp *%reg,
e.g. handle_amd @ 401c60: cmp $0x7/ja/lea base/movslq (%rdx,%rsi,4)/
add %rdx/notrack jmp. The movslq wraps the load as
SignExt(Extract[0,32)(Load32)) which classifyTableTarget's
kind==Load check never matched — THE corpus-wide blocker for the
dominant PIC table form. FIX (3+1 sites): TableDispatch.signEntries
field; classifyTableTarget unwraps the SignExt(Extract) when Extract
is the identity window; slot readers sign-extend entries before the
anchor add (commitSwitch in switch.cpp, ir_path_emu.cpp emu engine,
detail_eval.cpp call tables — negative offsets are backward jumps and
zero-extension would wrap them to top-of-memory). NOTE many corpus
`goto *(rax)` are NOT switches — _start callback tails, init/fini
arrays — the movslq-table subset is the real target population.
PENDING: corpus switch count measurement, validation, commit.

## ROOT CAUSE chain for corpus switches — precise (movslq fix insufficient alone)

movslq unwrap implemented (uncommitted, 4 files) but corpus still 0 —
trace evidence (DC_TRACE_SW+DC_TRACE_SWFN=handle_amd, dumpSwT tree
dumper in switch.cpp — RE-ADDED, currently in tree): the resolved jump
target is Bin(Add, Reg(r1), Imm(0x488300)) — the lea anchor DOES
substitute (pure arithmetic) but the movslq result register NEVER does.
substRegEnvTaintedRec DOES recurse into Load nodes — so the block is in
exprEnvFromStmts env CONSTRUCTION: it must exclude or null load-valued
defs (sound in general: moving a load past intervening stores changes
semantics). NEXT STEP: read exprEnvFromStmts (detail_eval.cpp:426) —
confirm the load exclusion, then implement the rodata-aware exception:
within-block load defs whose substituted address is a pure constant AND
whose memory the image marks read-only MAY substitute soundly (rodata
can't be stored to — it faults — so position independence holds).
ProgramView has isReadOnlyData-style queries (see proveVtablePtr usage
in emit_recover.cpp). VERIFY the exact env-builder mechanism first —
maybe loads are included but only once, or excluded by a purity check.
Trace infrastructure in tree is TEMPORARY — remove before commit.

## substRegEnvTainted v2-recursion fix (uncommitted, verify in shell 114a80)

CONFIRMED ROOT CAUSE for corpus movslq tables (stmt-dump evidence):
the movslq assign st1 is Sext(->64)(Ext[0,32)(Load32(Add(Reg(r3),
Shl(Reg(r7),2))))) — the table-base register hides behind THREE v2
wrapper layers. substRegEnvTaintedRec (detail_eval.cpp) only recursed
Reg/Bin/Un/Load/Select/Fma — everything else hit `else { out = e; }`
pass-through, so base registers inside SignExt/Extract/ZeroExt/Concat/
Flag nodes NEVER resolved and matchTableAddr could never prove a
constant base. FIX: recursor now descends Extract/ZeroExt/SignExt/
Concat/Flag with correct remakes (makeExtract(l,loBit,bits),
makeZeroExt(l,bits), makeSignExt(l,bits,srcBits), makeConcat(l,r,
concatHiBits,concatLoBits), makeFlag(auxOp,l,r)). GENERIC fix — every
consumer of the substitution machinery benefits. PENDING: verify
classification succeeds on handle_amd, corpus measurement, unit
validation, realbench, REMOVE TRACE INFRASTRUCTURE (dumpSwT/swtg/
DC_TRACE_SW in switch.cpp — currently in tree), commit. Trace stmt
dump also showed block layout: st0=lea imm, st1=movslq, st2-6=flag
writes (r600-604), st7=final add — flags use pseudo-regs as expected.

## CLASSIFICATION FIXED but attempts still failing — state at compaction point

v2-recursion fix VERIFIED: all 3 handle_amd dispatch sites classify
(base 488300/488320/488360 eb4 sign1). BUT corpus output still has 0
switches — parse/commit/attempts downstream still fail. UNKNOWN why.
NEXT: extend DC_TRACE_SW tracing into Attempt A outcome for the movslq
sites (parsed? edgeOk? commit vetoes?) — same pattern as before
(swattA/swcommit trace points were removed; re-add minimal versions).
Trace infra currently in tree: dumpSwT + swtg dumps gated on
DC_TRACE_SW + DC_TRACE_SWFN (substring match on fn name).
handle_amd guard shape: `cmp $0x7,%esi (after sub 0xbd rebase); ja
default` — direct-predecessor Attempt-A shape. The rebased index means
td.idx is Sub(rsi,0xbd) or a rebased reg — sameExpr matching against
the normalized guard operand may be the next failure. ALSO the prior
session note applies: wrapper-inversion across passes fragile.
Uncommitted files: switch.cpp (trace+signEntries slot fix),
detail_eval.cpp (v2 recursion+signEntries), detail_recovery.cpp
(classify unwrap+signEntries), passes_internal.hpp (signEntries field),
ir_path_emu.cpp (signEntries), AGENTS.md. Realbench was green BEFORE
the v2-recursion fix — needs revalidation after. Tests must pass:
dc_tests, dc_ir_path_switch_tests, dc_switch_ranges_tests.
REMAINING GOAL: corpus switches > 0, then vector mop-up
(vpmovmskb/vmovntdq), then done.

## DOUBLE-COUNTING BUG in recovery substitution — the commit blocker (analysis complete)

Trace evidence: substituted target became Add(Sext(Ext(Load)),
Imm(0x910600)) — the table base 0x488300 DOUBLED. Root cause: the hop
loop in recoverSwitches first expands the terminator register through
RAW defs (target = Add(Reg(rax), Reg(rdx)) where inner rax is the
PRE-add value), then substRegEnvTainted resolves those inner regs
through benv — but benv[rax] is the END-OF-BLOCK composed value (the
POST-add Add(movslq,imm)), so rdx/imm gets counted twice. End-of-block
env substitution is only sound for registers never redefined in the
block; the defs-hop expansion deliberately exposes mid-block positions
where it is WRONG. CONSEQUENCE: td.anchor doubles, computed slot
targets are wrong addresses, target-not-leader vetoes fire — nothing
commits even when classification+parse succeed. CORRECT FIX: the
end-of-block benv already contains the correctly-composed final value
of the terminator register (env composition at exprEnvFromStmts:379
eagerly substitutes each assign in order) — substitute the terminator
targetExpr DIRECTLY through benv FIRST (no hop expansion); use the
defs-hop only as fallback for regs missing/tainted in env, and when
falling back do NOT re-substitute the result through benv for
redefined registers (or restrict to regs defined exactly once in the
block — single-definition regs are substitution-safe). Implement in
recoverSwitches dispatch processing in switch.cpp. NOTE the python
edit for swA parse tracing FAILED to apply (assertion) in the last
batch but build ran anyway — trace shows classification working;
swA/swCOMMIT traces NOT in tree. The dumpSwT/swtg infra IS in tree.

## Double-count fix IMPLEMENTED (uncommitted, unbuilt at time of writing)

recoverSwitches now substitutes the terminator targetExpr directly
through the end-of-block env FIRST (sound: env composition is
order-correct), with the legacy hop+benv path retained only when every
register in the hopped target is defined at most once in the block
(single-definition = substitution-stable). Files uncommitted:
switch.cpp detail_eval.cpp detail_recovery.cpp passes_internal.hpp
ir_path_emu.cpp AGENTS.md. PENDING: build, handle_amd trace verify
(anchor should be 488300 NOT 910600), corpus switch count, unit tests,
realbench, strip trace infra, commit.

## CORPUS SWITCHES ACHIEVED — validation in shell 6c2738, commit pending

Full unblock chain (all required, all in tree uncommitted, trace infra
STRIPPED — verified 0 fprintf/traceSw refs in switch.cpp):
1. v2-recursion in substRegEnvTaintedRec (detail_eval.cpp)
2. movslq SignExt(Extract) unwrap + signEntries slot sign-extension
   (detail_recovery.cpp, passes_internal.hpp, switch.cpp, ir_path_emu,
   detail_eval call tables)
3. double-count fix: direct end-of-block env substitution first,
   single-definition-only fallback (switch.cpp)
MEASURED: corpus 0 -> 6 switches, indirect gotos 163 -> 157. handle_amd
has 2 structured switches incl mask-bounded forms. REMAINING 157 gotos
need per-shape triage (many are non-switch indirect tails: _start
callbacks, init/fini; some are residual table shapes — one site in
handle_amd still printed `goto *((void*)(rax + 0x488300))` — partial
substitution residue worth investigating). VALIDATION PENDING then
commit. AFTER COMMIT — remaining goal items: vector mop-up
(vpmovmskb forms/vmovntdq), then per-shape switch triage round 2.

## Post-8194908 triage: remaining 157 indirect gotos classified by shape

8194908 committed (movslq unblock chain: v2-recursion + double-count fix
+ signEntries). Corpus: 6 switches, 157 gotos. TRIAGE of the 157:
- 79x `goto *((void*)(intptr_t)(rax + 0x488300))` — PARTIAL-resolution
  residue: the anchor imm substituted but the movslq load stayed a bare
  register in the FINAL emitted IR. SINGLE DOMINANT SHAPE — likely one
  mechanism: either stores/calls in the dispatch block invalidate the
  load-containing env composition mid-block (exprEnvFromStmts
  invalidates loads across stores), or these sites' blocks split the
  movslq/add across block boundaries. NEXT-SESSION TARGET: pick one
  site, dump block stmts, identify why rax never composes. Fixing this
  one shape could roughly halve remaining indirect gotos.
- 78x bare-register gotos — cross-block resolution territory (ir_path
  engine) or genuine non-table indirects (init/fini callbacks in
  register_tm_clones etc are NOT switches — leave those).
M3 proper (tail duplication/unthreading) and vector mop-up
(vpmovmskb 186 occurrences / vmovntdq 56) still queued per user
direction "M3 then vector mop-up".

## Residual-shape evidence (handle_amd site near L_401c5d, uncommitted investigation)

The 79x `rax + 0x488300` residuals: emission shows the dispatch region
as an if-BODY (guarded) containing the full sequence:
    rdx = 0x488300;
    rax = (int64_t)(int32_t)(*(uint32_t*)(rdx + (rsi << 2)));   // movslq
    tmp1536 = __dc_flag_carry_add(rax, rdx);  // flag writes, no stores
    ...terminator prints goto *(rax + 0x488300)
So rdx resolves in the terminator but rax stays bare => benv[rax] is
MISSING OR TAINTED at substitution time (or recovery commit vetoed and
the partial substitution came from ordinary simplify-time constant
propagation, NOT recovery). Hypotheses ranked: (1) recovery DID
classify but commit vetoed (index freshness? slot targets not block
leaders? guard-parse fail on the OR-shape `(rsi<7)|(rsi-7==0)` — note
the probe's guard normalized fine, but THIS one has the rebase
`rsi = (uint32)(rsi - 189)` between cmp and use — the index-vs-guard
operand matching may fail across the rebase); (2) benv[rax] tainted by
load-invalidation rules; (3) movslq/jmp in different basic blocks than
expected. NEXT: re-add minimal tracing (swA parsed/commit-veto lines)
for this exact site and read which fires. The probe-derived guard
normalizer handles pure cmp shapes; rebase chains across the compare
are the likely parse gap. All prior work committed: 8194908 + docs.

## Residual rebase-guard switches: TWO root causes fixed (uncommitted, validating)

Site 401c79 in handle_amd (sub $0xbd,%esi; cmp $7; ja; movslq table):
trace showed classify OK but (1) parse fail + (2) freshness veto in
commit. TWO independent bugs, both fixed:

1. FRESHNESS (the big one): cross-block index resolution produces
   Sub(rsi,0xbd) whose leaf rsi is clobbered by the very rebase assign
   that defines it — self-referential defs CORRECTLY veto since the
   resolved form is stale at the terminator. FIX in commitSwitch: when
   resolved-form freshness fails, fall back to the RAW dispatch-local
   td.idx (correct at the terminator by construction — it is what the
   table address itself uses), requiring only dispatch-block-local
   freshness. Result: `switch (rsi)` emission with cases8 — the exact
   correct form. This bug blocked EVERY rebase-shaped guarded table
   regardless of parse success (the commit path is shared).

2. PARSE WIDTH-WRAPPER MISMATCH: guard operand shape was
   Ext32(Zext64(Ext32(Bin32(Sub,Ext32(r7),0xbd)))) vs composed index
   Zext64(Ext32(Bin32(...))) — the cmp reads esi (extra outer Extract32)
   while the table index is the full zext64. FIX: canonIdxCmpOp in
   detail_recovery.cpp strips numeric-identity wrappers
   (Ext[0,w)(Zext x) where x<=w bits; Zext of exact-width operand) on
   BOTH sides inside parseSwitchBound's sameExpr comparison. parsed=1
   count=8 after fix. NOTE ordering trap: exactExprWidth lives in an
   anonymous namespace AFTER parseSwitchBound — canonIdxCmpOp is
   forward-declared before parseSwitchBound and defined after
   exactExprWidth.

handle_amd now 3 switches (was 2), residual tablebase gotos in fn 0-1.
TRACE INFRA IN TREE AGAIN (swA/cmit/swcls + dumpSwT + traceHit gated on
DC_TRACE_SW/DC_TRACE_SWBLK) — MUST STRIP before commit. Corpus
measurement in flight.

## Raw-fallback SOUNDNESS GATE — critical invariant (validation in shell 293cd2)

The raw-index freshness fallback in commitSwitch is NOT generically
sound — the switch_ranges stale-index fixture
(testStaleIndexInOuterGuardRejects, tests/switch_ranges_tests.cpp:462)
exposed it. THE INVARIANT: freshness of the printed index is the
linchpin linking the proven bounds to the printed expression — the
proof and the print must denote the SAME VALUE. Falling back to the raw
td.idx switches the printed form to something the guards may never have
constrained: in the fixture, guards constrain post-clobber a0 but the
raw index t1 = pre-clobber-a0 - 5 is a DIFFERENT value — committing
switch(t1) with the proven ranges misroutes out-of-range indices that
the original program dispatches arbitrarily. GATE: commitSwitch takes
rawFallbackOk, true ONLY from the Attempt-A call sites and ONLY when
the parse succeeded against the ENVI-composed index (parsedComposed).
The soundness chain for that path: (1) composed td.idx IS the raw index
register's end-of-guard-block value by construction; (2) the syntactic
parse match against the guard operand proves it equals the constrained
cmp-time value; (3) dispatch-block freshness carries it unchanged to
the terminator. All other attempts (B chains/C mask/D SMT/affine) pass
false — the hard veto stands. handle_amd's movslq rebase sites still
recover (3 switches) because the composed-parse path applies. LESSON
for future work: any change to index resolution/printing in this file
must re-derive the proof-print value link, not just printability.
Corpus before gate: 11 switches/23 residual — POST-GATE NUMBERS NEED
REMEASUREMENT. All debug tracing stripped (0 fprintf in switch.cpp).

## M3 structurer architecture findings (analysis complete, implementation pending)

KEY DISCOVERY: tiny shared-body tail duplication ALREADY EXISTS —
`dupArm` in src/emit/emit_emit.cpp ~2079: non-adjacent goto arms whose
target body is small/private get duplicated under their own label,
transactionally (unmark region, re-emit, rollback on any failure).
Gates: 384 bytes/8 lines, tail must be goto/break/case-free,
continuation must resolve to joinBlock/nextBody/-1. Run absorption
handles CONSECUTIVE same-target cases (`case 2: case 3:` grouping).

WHY handle_amd case arms still print `goto L_401dd9` / end in
`goto L_401c3f`: the post-switch continuation L_401c3f NEVER becomes
the join — no arm emits `break` at all. The goto-to-join suppression
never engages because joinBlock != the actual shared continuation (or
join analysis fails outright — the continuation is shared with
non-switch paths like the stage-1 cmp-189 fallthrough, so it is not a
clean post-switch merge). THE REAL M3 BLOCKER is join establishment
for continuations shared between switch arms and pre-switch paths —
not tail duplication per se. INVESTIGATE NEXT: why joinG/candidatesFor
reject the shared continuation; possibly the join must be the nearest
common post-dominator even when shared with pre-switch edges (the
dominance math should already handle that — a join is a join whether
the predecessors are switch arms or not, PROVIDED the pre-switch path
also falls into it in emission order). Once joinBlock = L_401c3f, the
arms print break, the dupArm tails become goto-free, and both artifacts
collapse in one move. Also note kMaxConeBlocks=96 never binds — vetoes
fire first, consistent with prior analysis.

## Vector mop-up verdict + EVEX-move lift (committed after validation)

MOP-UP TRIAGE RESULTS: vpmovmskb/vmovntdq(VEX)/palignr/prefetch/fences
ALL ALREADY LIFT — the occurrence counts in ebreak REGIONS were
incidental, not causative. Real causes found by per-function objdump
inventory: (1) EVEX zmm width moves — vmovups zmm (173x corpus) and
vmovntdq zmm (32x) missing from liftEvexMove/dispatch — FIXED: added
VMOVUPS/VMOVUPD/VMOVNTDQ to liftEvex switch + eb widths (UPS/NTDQ=32,
UPD=64 — eb only matters for {k}-mask granularity, copies bitwise).
MEASURED: corpus ebreaks 912 -> 679; memcpy/memset_avx512_no_vzeroupper
ebreaks 136+57 -> 0. REMAINING leaderboard: strcmp/strncmp/strcasecmp_
sse42 48x3 = pcmpistri (146 total — imm 0x1a equal-each negative 99x,
imm 0x3a negative-masked 47x, imm 0x02/0x12 equal-any 6x), strchr_sse2_
no_bsf 19 (NO unusual insns — data16 nops? investigate), _IO_default_
xsgetn 12, pthread locks 10x2. PCMPISTRI SEMANTICS (felixcloutier):
valid element = index below least-significant null (null itself
invalid); CF=IntRes2!=0, ZF=null in src2, SF=null in src1,
OF=IntRes2[0], AF/PF reset; ECX=index of lsb/msb(imm8[6]) set bit or 16.
equal-each: diagonal compare, both-invalid forced TRUE, one-valid
forced FALSE. negative: complement all; negative-masked: complement
only reg/mem-valid bits.

## pcmpistri lifter IMPLEMENTED (uncommitted, build in shell 58eff4)

Equal-each byte-mode only (imm[3:2]==10b — 146/152 corpus uses); other
modes honestly opaque. Implementation in x64_lift.cpp after liftPalignr:
per-byte validity chains (valid[i] = no null at positions 0..i — the
null itself invalid), diagonal compare with SDM forcing (both-valid =
real compare, both-invalid force TRUE, one-valid force FALSE), polarity
(01 negative complement-all, 11 negative-masked complement only where
src2 valid), ECX index scan (imm[6]: 0=lsb-chain scan downward from 15
building selects so LOWEST index wins final select — VERIFY: loop from
15 downto 0 means later selects (low i) wrap earlier — correct for
lsb-first; msb loop upward — highest wins), flags CF=IntRes2!=0 / ZF=
null-in-src2 (running chain tail) / SF=null-in-src1 / OF=IntRes2[0] /
AF/PF=0, ECX written via writeGpr(ecxId, maskTo(idx,32), 32).
Dispatch: main switch PALIGNR case group. VALIDATION NEEDED: difftest
coverage does not exist for this instruction — unit test or corpus
comparison required; strcmp_sse42 output before/after is the real
check. REMAINING after this: strchr_sse2_no_bsf 19 ebreaks (no unusual
insns — investigate data16/prefix or pmovmskb shapes), _IO_default_
xsgetn 12, pthread locks 10x2. Session goal priority after mop-up:
back to M3 join-establishment analysis (documented).

## pcmpistri VALIDATED + strchr_no_bsf ebreak mystery (open question)

pcmpistri: dc_tests/x86/x64i PASS, ir_difftest_x64 + x64_exec_difftest
PASS, realbench 93/93 clean. Corpus ebreaks 679 -> 533; strcmp/
strncmp/strcasecmp_sse42 all fully lift (zero ebreaks, mostly-
structured output). COMMITTED after this note.

STRCHR_SSE2_NO_BSF MYSTERY (19 ebreaks, UNRESOLVED — investigated):
objdump inventory shows ONLY ordinary instructions (test/mov/and/lea/
pcmpeqb/pmovmskb/pshufd/punpcklbw/movd/nop forms/xchg) — probe
np.c verified movd/pshufd/punpcklbw all lift clean (zero ebreaks in
main). NOP/ENDBR are unconditional ok=true. So NO single-instruction
explanation fits. Evidence: ebreaks cluster in RUNS of 3-10
consecutive (output lines 101-106) and near goto targets (L_433d80
region = pure test/jne bit-scan chain that definitely lifts). One
xchg %ax,%ax at 433d7e. HYPOTHESES ranked: (1) CFG recovery fails to
reach blocks — trailing unrecovered bytes emit as linear ebreak runs
(the consecutive-runs pattern fits!); (2) partial-register (al/cl/
dl byte) ops in some shape the lifter rejects — 8-bit test/mov are
everywhere though; (3) duplicated tail emission amplifying one real
failure. NEXT STEP: use --dump-disasm on algo_static_x64_O2, diff the
disassembly against structured-output reachability for the strchr
extent, or add one-shot tracing that prints the address+mnemonic at
each makeSyscall(1) — the runs-of-consecutive pattern is the key
fingerprint. ebreak IR = makeSyscall(1) (0=ecall 1=ebreak pseudo
numbers in ir.hpp ~line 630). np.c probe + binary in build-rel/ if
regeneration needed.

## ebreak tracer added (uncommitted, build in shell c15b49) + CORRUPTION INCIDENT

INCIDENT LESSON: programmatic python rewrite of x64_lift.cpp TRUNCATED
the file to 1 line (read-modify-write newline corruption — the second
surgery script's readlines/writelines round-trip). Recovery was trivial
BECAUSE everything was committed — git checkout restored pcmpistri
intact. NEW RULE: never shell-rewrite x64_lift.cpp wholesale; use the
edit tool for surgical changes; verify wc -l after ANY programmatic
edit before building.

TRACER (re-applied via edit tool): DC_X64_LIFT_TRACE=1 env makes
liftInstruction fprintf stderr `x64lift[hexpc] decode-fail|lift-fail
MNEMONIC` for every instruction emitting kUnsupportedSyscall. Answers
the strchr_no_bsf mystery (all individual instructions probe-lift yet
19 output ebreaks — structural or form-specific cause) and all future
ebreak attribution instantly. NEXT: decompile algo_static_x64_O2 with
the env set, histogram the trace, cross-ref pcs against the victim
functions (strchr 433c10-434003, _IO_default_xsgetn, pthread locks).
The tracer is env-gated and silent by default — committable as a
permanent facility.

## EBREAK ROOT CAUSES FOUND (tracer evidence, definitive)

DC_X64_LIFT_TRACE corpus run on algo_static_x64_O2 (1046 lift-failures —
note one insn traces once per lift attempt incl. inlined clones, so
counts exceed output ebreaks; ranking is what matters):

  271 syscall    — Linux syscall sites in pthread/IO code — need a
                   dc_syscall-style lifting decision
  242 test + 158 and + share of mov 44/or 26 — HIGH-BYTE REGISTER FORMS
                   (test $0x8,%ah / and $0xfe,%dh etc). CONFIRMED by
                   objdump at traced pcs (420f2b, 4254c4, 42c8a0,
                   42c8a5, 461442). glibc bit-scan idiom: test/and on
                   ah/dh checks bits [8,16) of pmovmskb masks without
                   shifting — this is the strchr_sse2_no_bsf mystery
                   SOLVED (not structural at all). LIFTER GAP: operand
                   read/write helpers lack the ah/bh/ch/dh = bits [8,16)
                   mapping. Read = Extract(rax,8,8); write = merge.
                   Contained fix in the operand machinery — highest-
                   value remaining lifter item (~400 corpus failures).
   50 movhps + 14 movlpd + 12 movhpd — high/low packed moves, unlifted
   42 xtest      — RTM transactional (lock elision in pthread code)
   34 kortestd   — EVEX mask test-family unlifted (kortestw/q too?)
   30 incsspq + 18 rdsspq — CET shadow-stack (near-no-op semantics,
                   could lift as no-op like endbr64)
   16 fld        — x87 load forms
   12 pcmpistri  — residual: either non-equal-each modes (6 equal-any
                   uses) or memory-operand form rejection — check which

NEXT-SESSION PLAN: implement high-byte register read/write in the x64
lifter operand helpers first (biggest win, well-scoped); then syscall
lifting decision (futex/read/write semantics vs opaque intrinsic);
incsspq/rdsspq as no-ops are trivial. Tracer is committed and
permanent: DC_X64_LIFT_TRACE=1.

## High-byte register support IMPLEMENTED (validation in flight)

FIX (3 edit-tool edits, x64_lift.cpp): (1) readOpPattern — high-byte
regs read as Extract(regE(parent), 8, 8), gprId already canonicalizes
to parent; (2) canWriteDst — dropped high-byte rejection; (3) writeDst
— high-byte writes go through writeGprBits(id, 8, 8, val) (pre-existing
helper from div/idiv AH support — Concat merge preserving bits [0,8)
and [16,64)). UNCHANGED (correctly rejecting): shift-CL detection,
lea/cmov/bsf/bswap dsts (architecturally impossible), pmovmskb-class
wide dsts. test/and/or/xor/mov flow through the generic ALU/mov paths
(readOpPattern + writeDst) so the 3 core edits covered everything.

MEASURED: corpus ebreaks 533 -> 315 (-41%). lift-trace: test 242->0,
and 158->0, mov 44->0, or 26->0. strchr_sse2_no_bsf 19->0 (mystery
SOLVED — was never structural). _IO_default_xsgetn/init_cpu_features
off the leaderboard. NEW leaderboard: pthread locks (syscall+xtest),
printf_fphex 7, libc_setup_tls 5. REMAINING trace: syscall 271,
movhps 50, xtest 42, kortestd 34, incsspq 30, rdsspq 18. Session arc
total: 1136 -> 315 (-72%).

## Syscall/CET/movhps/kortest/xtest/vmovaps batch (uncommitted, validating)

BATCH CONTENTS (x64_lift.cpp + emit + ir.hpp):
1. SYSCALL: kScX64Syscall=10 in ir.hpp; lifter emits marker + honest
   register modeling — rax=Opaque (kernel result), rcx=imm(pc+len)
   (architectural return rip), r11=Opaque (rflags snapshot). Print
   path renders dc_x64_syscall(rax,rdi,rsi,rdx,r10,r8,r9) bare stmt
   (ids rax=1 rdx=3 rsi=7 rdi=8 r8=9 r9=10 r10=11); helper decl in
   emit_emit preamble (void sink — register contract already modeled).
   Emulator unaffected (keys on StmtKind::Syscall, stops either way).
2. CET: incsspd/q = no-op (shadow stack not application-visible);
   rdsspd/q = opaque write (kernel-managed value).
3. movhps/movhpd/movlps/movlpd (+VEX): liftMovHiLo — mem-load merge
   (preserve other half), mem-store extract, reg-reg aliases movlhps/
   movhlps semantics; VEX 3-op load keeps src1 half (not dst!).
4. kortestb/w/d/q: tmp=OR(src1,src2) at width w; ZF=(tmp==0),
   CF=(tmp==all-ones-at-w), OF/SF/PF reset. kortestd was 34 corpus.
5. xtest: ZF=makeOpaque() — honest dynamic HTM state (glibc RTM memcpy/
   memset epilogues use it to skip vzeroupper in transactions).
6. vmovaps/vmovapd EVEX zmm: added to liftEvexMove/dispatch (aligned =
   identical value model) — 8 corpus.
DEFERRED: vmovq/vmovd xmm16-31 extraction (extended-container), fld/
fstp x87 (16+10), pcmpistri equal-any 0x02/0x12 (12 uses, 256-compare
matrix), hlt/ud2 (correct as opaque traps). NOTE: ir.hpp edit forces
near-full rebuild (~8min); zombie riscv-decomp.exe processes can hold
the exe lock mid-build — taskkill before linking if LNK1104.

## M3 tail duplication — duplicateThreadedTails IMPLEMENTED (validation in flight)

Pass lives in src/passes/emit_prep.cpp (duplicateThreadedTails +
duplicateRegionForEntries + forwardReach), declared in passes.hpp, hooked
in emitFunction before splitIrreducibleEntries at BOTH sites (emitFunction
+ emitProgram lockstep path, stage("threaded-tails")). Reverses gcc
jump-threading: per-arm clipped forward reach (stop at dispatch + other
arm entries — CRITICAL, unclipped reach degenerates to universal for
switches in loops) partitions blocks into private/universal/partial;
non-keeper arms get private verbatim copies of their partial region with
entry edges retargeted (copy mechanics cloned from splitBadEdgeLoop:
synthetic 0xefff addresses, addrMap remap, succ fixups). One attempt per
arm (done-set) — failure is shape-deterministic, retry never helps.
Correctness unconditional: copies execute identically for ANY entrant;
exclusivity analysis affects structuring quality only.

PROVEN: fixture 9 in tests/badedge_tests.cpp (threaded chain entered at
two depths) — case arms inline with duplicated tails, join emits once.
Corpus: +168 synthetic-label references in algo_static (duplication fires)
but arms still print `goto L_join` — see next entry for why.

## KEY STRUCTURER FINDING — join-consumption artifact (the NEXT fix)

Even with perfect duplication, switch arms emit `goto L_<join>` instead of
`break` whenever the join block is itself a case-arm target — commonly the
DEFAULT arm (default: falls straight into the continuation). The join gets
consumed inside the switch as the default arm's body, so (a) it can't
emit after the switch, (b) every other arm's `r == joinBlock` check fails
or the break would land wrong. Corpus evidence: `default: L_401c3f:` in
handle_amd-class shapes; fixture 9 shows identical shape. THE FIX (not yet
implemented): in the arm emission loop (emit_emit.cpp ~line 2207-2250),
bodies whose body.id == joinBlock should emit as bare break/empty — the
join belongs after the switch, never inside. Verify against: what happens
when default == join but the join is also reached by fallthrough arms;
check emitSeq return protocol. Multi-session structuring work continues
from there. Join machinery: joinG global + joinOf[] per-body via
candidatesFor/joinable/coneToJoin postdominator reasoning ~line 1900-2050.

## M3 corpus-gap analysis (post-validation, the NEXT session's starting point)

splitJoinArmEntries + duplicateThreadedTails PROVEN on fixture 9 but
NEUTRAL on real corpus shapes (algo_static label-gotos 13046→13047).
Evidence from handle_amd (x64 corpus): the dominant real shape differs
from the fixture in THREE compounding ways:
1. The default arm does REAL WORK (rdi = rcx>>14 etc.) then joins — it is
   not a bare jump to the continuation, so join-arm trampoline splitting
   never applies (the continuation isn't an arm entry at all).
2. Arms contain NESTED SWITCHES (case 3 embeds a full inner jump-table
   switch with its own labels) — the nested arms' exits must cone-prove
   through the inner switch emission for the outer joinG to establish.
3. The threading shape: cases enter continuation chains at different
   depths (duplication fires — synthetic labels up 814→982) but the join
   STILL doesn't establish — so the remaining veto is inside the
   structurer's joinG/viableAll/coneToJoin reasoning (~emit_emit.cpp
   1900-2050), not the CFG shape. Debug path: instrument joinG rejection
   for a corpus switch (which viableAll exit fails coneToJoin and why),
   possibly the consumed_/loopBlocks exclusions in coneToJoin's reachJ.
Also unknown: whether L_<join> postdominates the corpus dispatch at all —
if not (some arms return early), joinG is architecturally impossible and
the answer is strengthening per-arm joinOf fallback emission instead.
Fixture for next session: outer switch + nested inner switch in one arm +
working default — reproduce the exact veto chain in miniature.

CORRECTION to hypothesis 1: fixture 10 (working default — default arm does
real work then joins) STRUCTURES PERFECTLY: `default: t4 = 5; break;` with
the join after the switch. The working default is NOT the corpus blocker.
Remaining suspects, in order: (a) nested switches inside arms — cone proofs
must thread the inner switch's emission, exits of the inner arms become
the outer body's exits; (b) the corpus switch is inside a LOOP (handle_amd
is a cpu-features dispatch loop?) — loopBlocks exclusion in coneToJoin
reachJ vetoes everything; (c) join doesn't postdominate (early-returning
arms) making joinG architecturally impossible — answer would be per-arm
joinOf strengthening. Next experiment: fixture 11 = fixture 10 + inner
switch inside one arm; then fixture 12 = whole switch inside a while loop.

## x87 m80/fxam + pcmpistri equal-any + xmm16 batch (validation in flight — shell x87valid)

Post-cascade lifter batch, all in ONE build/validate cycle:
1. x87 fldt/fstpt m80 byte-exact modeling: Concat(load16 at +8, load64 at +0)
   on load; split stores (8B at mem, 2B at mem+8) on store. Dominant corpus
   use is long-double copies which round-trip exactly. Arithmetic on
   m80-sourced slots is outside the double model (honest limitation).
2. fxam: classifies st(0) bit pattern into exact FSW C0-C3 + C1=sign per
   Intel SDM table 8-5. GOTCHA: the main dispatch whitelist at ~line 10326
   must route the mnemonic into liftX87 — adding the case inside liftX87's
   own switch is NOT sufficient (first build failed exactly this way).
3. pcmpistri equal-any mode (agg 00): bit i = OR_j(eq(a[i],b[j]) AND
   validB[j]) AND validA[i]; validity chains precomputed once outside the
   16x16 product. Covers imm 0x2/0x12 strchr/strpbrk corpus forms.
4. xmmId extended to xmm16-31 -> kXmmExtBase+N-16 per the documented layout
   in x64_common.hpp (the xmmChunkId EVEX machinery already used these ids;
   only the name resolution lagged). xmmId consumers treat it as a pseudo
   id directly — no lane-index arithmetic — safe.
x64_backend_tests: fxam/fldt/fstpt moved from unsupported-list to positive
assertions. dc_x86_tests/dc_tests/dc_x64_interp/dc_badedge green.

## Item 5 triage — residual indirect gotos (analysis only, pre-validation data)

x64 corpus outputs classify as: plain-reg 111 (tail-jumps — PLT/vtable/
retpoline class, genuinely opaque), table-shaped 177, other 171.
KEY finding: many table shapes are BYTE-indexed — `(uint8_t)(rax) << 2` —
a uint8 index into a 256-entry PIC table is inherently bounded and needs
NO guard: these are recoverable as full switches if tableextent proof
covers 256 entries. This is a different (easier) shape than the guarded
runtime-bound tables — the movslq PIC-table unblock already handles the
guarded class. Next experiment: count how many of the 177 table-shaped
residuals are byte-indexed vs runtime-indexed; byte-indexed ones are a
well-scoped recognition win.

## arm64_exec_difftest failure — RESOLVED in f3b1e99

Was: deterministic 4-divergence failures, aarch64 vector lane masks.
Fixed — see "arm64 vector compare lane masks — FIXED" below.

## pcmpistri equal-any — ROOT CAUSE: exponential text expansion in emission

The 16x16 match matrix (bit i = OR_j eq(a[i],b[j]) AND validB[j], AND validA[i])
lifts into a deeply-shared expression DAG. Emission prints expression trees
textually — shared subexpressions duplicate as TEXT, so the print output grows
exponentially in the DAG's path count. Evidence: all 3 realbench x64-static
crashes (0xC00000FD stack overflow) in __strcspn_sse42 body-emission; bisect
confirmed clean with agg00 disabled, crash with it enabled. Note hello_static
objdump shows zero pcmpistri COUNT because the sse42 variants are ifunc-
resolved — do not trust objdump absence as evidence of absence in static
glibc binaries. FIX direction for next session: multi-statement lowering —
assign validity chains / per-row results to scratch pseudos (extend beyond
kScratchReg/2) so SSA temps carry the sharing, OR make emission DAG-aware
(memoize printed subtrees into temps). The dead agg==0x0 branch in
liftPcmpistri is the reference implementation — semantics verified correct
per Intel forcing table (invalid pairs force false).

## EVEX vmovd/vmovq extraction implemented (validation in flight — shell movdqvalid)

The xmm16+ vmovq/vmovd corpus residuals (16 ebreaks) were NOT the xmmId
extraction machinery — the EVEX whitelist simply never routed plain
VMOVD/VMOVQ (EVEX-encoded 7e/6e forms, e.g. `vmovq %xmm16,%rcx`). Added
liftEvexMovdq: extraction reads low 32/64 bits via xmmId (which resolves
xmm16+ after the previous fix); insertion zeroes [ebits,128) plus all
upper container chunks per EVEX MAXVL zeroing. Corpus: 30->24 ebreaks in
algo_static_x64_O2 — residuals are correct traps (hlt x12/ud2 x6),
equal-any pcmpistri x12 (documented emission-blowup gap), stmxcsr x4,
xrstor x4. TRUE remaining lifter gaps are tiny: x87 workhorse cluster is
fully closed.

## pcmpistri equal-any SOLVED — multi-statement lowering (validation in flight — shell eqvalid)

The exponential-emission fix: carved kLiftTmpBase=0x6a0 (48 scratch
pseudos in x64_common.hpp, clear of all vector lanes — the interpreter
treats unknown pseudos as 64-bit containers, verified in x64_interp.cpp
regWidth). liftPcmpistriEqualAny threads validity chains (validB at
+0..15, validA at +16..31) and the res2 accumulator (+32) through
SSA-versioned scratch assigns — every emitted statement is small, and
emission prints temp names instead of re-expanding shared subtrees.
VERIFIED: hello_static decompiles clean (was 0xC00000FD crash), output
size 150.47MB->150.78MB baseline-vs-fixed (the giant baseline text is
the PRE-EXISTING vector lane-extraction verbosity — byte-select ternary
cascades — NOT pcmpistri). strcspn fn text 1.76MB->1.92MB, linear and
proportionate. Corpus ebreaks 24->18 in algo_static_x64_O2 — residuals
are correct traps (hlt x12, ud2 x6) + stmxcsr/xrstor/rstorssp
stragglers. IMPORTANT measurement lesson: always compare output-size
deltas against baseline before attributing text volume to a change.
Semantics hand-verified against Intel forcing-rule edge cases (empty
src1/src2, null positions); no difftest coverage exists for pcmpistri.

## Byte-indexed jump tables — IMPLEMENTED (width-bound recognition + idempotent rebase)

The `(uint8_t)idx` unguarded jump-table class now recovers end-to-end.
Probe-verified: a 256-case no-libc byte switch (movzbl + notrack jmp,
no guard) emits `switch ((uint8_t)(rdi))` with 255/255 case arithmetics
bit-exact vs source constants (slot 0 becomes the autoDefault arm).
Three mechanisms were required, each subtle:

1. Width-bounded index proof (Attempt C extension in switch.cpp):
   Extract(x, 0, w) and ZeroExt(Extract(x, 0, w)) indexes are bounded in
   [0, 2^w - 1] for ANY x — the movzbl byte-index idiom never
   materializes an And mask. widthBoundOf caps w at 10 bits (1024-slot
   validation bound). Soundness is self-limiting: commitSwitch validates
   every slot in the proven range, so over-approximation on smaller
   guarded tables is rejected by slot validation (verified: the 41-entry
   guarded probe correctly does NOT recover — it needs the guard proof,
   not width widening).
2. Idempotent-rebase freshness exception: the movzbl idiom REBASES the
   index register inside the dispatch block (`edi = zext8(dil)`), so no
   index form referencing the original register can pass naive
   leaf-clobber freshness. The exception composes the raw index through
   the block's end-of-block env and accepts only when the composed form
   canonicalizes back to the raw form via canonIdxCmpOp (exported from
   detail_recovery.cpp through passes_internal.hpp) — proving the
   extraction invariant under the rebase. A narrowing rebase (3-bit
   index through 2-bit rebase) correctly fails the check.
3. rawFallbackOk=true for width proofs: the proof is value-agnostic —
   any w-bit extraction is in range by construction — so the raw
   pre-resolution index may be used when resolution clobbered the
   leaves (this is what exposes requirement 2).

UNRESOLVED residual — terminator-targeted table entries: gcc jumps
directly to a shared `ret` for cases whose body is empty after shared
pre-computation (probe case with constant 0). The CFG-side split is
understood (duplicate the terminator into the head — implemented,
probe-tested), but EMISSION-time case-arm resolution still prints the
head's computation for the tail-entering arm — a genuine miscompile,
root cause in the structurer/emitter's handling of split-target arms
(likely pre-existing for mid-block splits too, never exercised before).
splitBlockAtLeader therefore vetoes terminator splits: tables with even
one empty-case ret-target entry remain unrecovered rather than wrong.
NEXT DEBUG STEP for full coverage: trace how emit assigns arm bodies to
case targets — why the tail block's ret resolves eax to the head's lea
result despite the head ending in its own ret copy.

Regression tests: testSwitchWidthRecovery (positive: 3-bit extraction
plus movzbl rebase recovers 7 cases + default) and
testSwitchWidthNonIdempotentAborts (negative: narrowing rebase must not
recover) in tests/switch_tests.cpp.

Guarded byte tables are a SEPARATE remaining gap: the guard now
normalizes correctly (sameGuardOperands canonicalization, committed in
4af6178) but the guard-proof recovery still fails downstream for byte
shapes — uninvestigated, distinct mechanism from width proofs.

## arm64 vector compare lane masks — FIXED in f3b1e99

The deterministic arm64_exec_difftest failures (4/300, all cmgt-family
destinations) are fixed. Root cause chain, two independent defects:
(1) vOnes(eb) built ZeroExt(Imm(-1), eb) — value-wrong for 64-bit lanes
since the zext-fold strips the lane-width metadata node entirely; and
(2) the lane joins in vecThreeSameLane passed no explicit widths, so
widthless Concat assembly fell back to 32-bit natural width in the
evaluator (traced: results truncated to exactly 32 bits while arithmetic
vector ops passed in the same harness). Fix: exact-value lane constants
plus explicit lane widths at the join sites. arm64_exec_difftest green;
direct cmgt repro (v22.2d = all-ones lanes) passes in isolation.

## Vector lane-extraction verbosity (item 4 — NOT STARTED, emission-side)

Byte-select ternary mux cascades dominate real output volume: glibc
strcspn-family functions emit ~1.7MB each, mostly `(x == 0 ? b0 : x == 1
? b1 : ...)` mux trees for CONSTANT-INDEX byte extraction. The fix is
emission-side: recognize constant-index extraction chains and print
shifts/masks (`(v >> (idx*8)) & 0xff`) instead of mux trees. This is the
largest single readability win available in the corpus. Independent of
the lifter; validate via output-size deltas on algo_static_x64_O2
strcspn-family functions vs baseline.

## Byte-select chain compaction (item 4) — IMPLEMENTED (validation in flight)

pshufb-style variable byte extraction lifts as 16-deep right-nested
Select mux chains (no dynamic Extract exists in the IR — see liftPshufb).
ExprPrinter::tryByteSelectChain (emit_internal.hpp) now recognizes the
shape at print time and emits a semantics-exact compact form:
- chain must be right-nested Select(Eq(X,K), Extract-byte-arm, rest)
  with the same X throughout and case values covering exactly [0,N)
- X must be provably bounded (And power-of-2 mask or extraction width —
  ANY extraction width bounds regardless of bit position, the initial
  loBit==0 requirement was the first false-negative)
- arms are per-byte Extracts whose sources may differ (SSA fragmentation
  splits vectors into lo/hi pseudos): each source must own a contiguous
  ascending run; the compact value reassembles runs as an explicit
  unsigned-__int128 concatenation shifted by idx*8
- EXACT coverage (bound == N-1): bare shift. WIDER bound (byte-wide idx
  feeding a 16-case chain): `(idx < N) ? shift : finalElse` — exact
  because in-range values match precisely their case and everything else
  falls through to the same final else. Probe-verified: pb_probe (raw
  pshufb asm) emits the guarded shift with correct lo/hi u128 reassembly.

## SUSPECTED PASSES MISCOMPILE — pshufb index mask dropped (investigate next)

The lifter correct encodes pshufb index as maskTo(And(mb, 0xF), 8) —
hardware uses ONLY low 4 bits + bit7 zeroing. But emission-time IR shows
the chain comparing BARE byte extractions Extract(vm, pos, 8) with no
And anywhere (traced: idxk=Extract bits=8 lo=80..120, inner kind=Reg).
For mask bytes in [16,127] (bit7 clear, bits6-4 nonzero) hardware
selects byte (v & 0xF) but the emitted chain yields the final-else 0.
Difftests cannot catch this: they exercise lifter+evaluator only, and
the mask survives there — the drop must happen in an emit-pipeline pass
(candidates: possible-ones narrowing in arith.cpp, And-of-extraction
rewrites, comparison-operand canonicalization). No correct rewrite rule
drops (x & 0xF) from == comparisons against K < 16 — values K+16
distinguish them. NEXT DEBUG STEP: bisect the emit pipeline stages on
the pb_probe shape (probe source pb_probe_src.c regeneration recipe:
inline-asm pshufb, -O2 -static -fno-pie -nostdlib in WSL) watching when
And(Extract(vm,pos,8),0xF) loses the mask.

## pshufb mask-drop miscompile -- ROOT CAUSE AND FIX (validation in flight)

The mask-drop was NOT a chain-rewrite bug: bisect (testPshufbMaskBisect in
tests/tests.cpp, modeled on testXmmNarrowBisect) proved the And(byte,0xF)
index mask survives every pipeline stage except `foldRedundantMasks`, where
it vanished. Root cause: `possOnes` Extract case in src/passes/arith.cpp --
the domain model tracks bits [0,64) only, and extraction windows touching
the boundary returned zero (loBit >= dbits) or truncated partials. Vector
pseudo-registers are 128-bit containers, so those bits genuinely exist:
possOnes(Extract(xmm,120,8)) = 0 made the mask look redundant. Fix:
extraction windows crossing the domain boundary now over-approximate to
`domain` -- but ONLY for leaf-container sources (Reg/Ssa/Opaque); computed
sources are domain-width values whose out-of-domain bits are definitionally
zero, so scalar bitfield idioms like (x >> 60) & 0xFF keep exact precision.
possOnes has exactly two consumers (ruleMaskRange, ruleSliceRange), both
using it for safe-to-fold proofs, so the conservative direction is sound
everywhere. Regression: testPshufbMaskBisect asserts masked==16 after the
full emit-prep pipeline (scan MUST include term.retVal -- passes forward-
substitute the single-use chain into the return). KNOWN LATENT LIMITATION:
the same domain-invisibility affects wide loads and concat-sourced extracts
(the fix covers leaf registers only), and ZeroExt-wrapped vector containers
fall through to the exact path. If vector extraction miscompiles resurface,
extend the boundary conservatism to those shapes. Item-4 compaction now sees
the masked idx (provably bounded [0,15]), so chains print in exact unguarded
form.

## Session follow-up queue (post-pshufb-fix)

1. Emission-side case-arm resolution: terminator-targeted switch entries
   (gcc empty-case shared-ret) stay vetoed in splitBlockAtLeader; the CFG-
   side duplicate-terminator split is understood and was probe-tested, but
   emission resolves tail-entering arms through head-block statements.
   Trace how the structurer picks arm statement ranges.
2. DAG-sharing repetition: dominant remaining output-volume problem --
   shared subexpressions print as duplicated text (u128 reassembly per
   byte in strcspn-family). Directions: scratch-pseudo multi-statement
   lowering (proven in pcmpistri fix) or print-time memoization.
3. Guarded byte-table recovery: guard normalizes (since 4af6178) but the
   guard-proof path fails downstream for byte shapes -- uninvestigated.

## Guarded byte-table recovery -- VERIFIED CLOSED (probe) + corpus residual classification

The documented downstream gap is closed: guarded byte tables recover
end-to-end. Probe recipe: 41-case switch on (uint8_t)x over nostdlib
freestanding x64, `cmp $0x28,%dil; ja` guard + movzbl + notrack jmp --
recovers as structured switch with all 41/41 case constants bit-exact and
default arm correct. Decompiler invocation for probes:
`build-rel/riscv-decomp.exe <elf> --image --all --output out.c` with
libz3.dll copied to cwd (re-headless is a batch driver needing a manifest;
use riscv-decomp.exe directly).

Corpus residual indirect-goto classification (x64 O2 outputs, 456 total):
  pic-dword-offset-table 153  (int32_t)(*(u32*)(r9+(r8<<2))) + base  -- movslq
    PIC shape; machinery exists but does not fire on these
  bare-reg 111  (rax) -- needs per-site classification; mix of genuine
    indirect tailcalls and SSA-fragmented table jumps
  load-indexed-abs-table 75  *(u64*)((rax<<3)+sym) -- absolute tables not
    recovered (mostly in big static binaries, e.g. step4_jumps in algo_static)
  reg-plus-base 69  rax + 0x48cd20 -- SSA-fragmented PIC shape (load folded
    into the register)
  other 48  rax + r10 etc
These residuals are switch-recovery completeness items overlapping the
item-2 arc, NOT correctness bugs (output stays conservative gotos).

## DAG-sharing volume fix -- memoization + dc_d64u (validation in flight)

Dominant output-volume problem root-caused and fixed. The pathology: IR
expression nodes are interned (hash-consed), so deeply-shared DAGs print
inline at EVERY use. glibc sse42 string functions were catastrophic: ONE
statement in __strcasecmp_l_sse42 printed 523KB of text with the same
comparison nodes thousands of times (8000 dc_d64u occurrences in one line).

Two-part fix, both in emission:
1. Within-statement DAG memoization (src/emit/emit_print.cpp, stmtText
   Assign path): count node edges with a memoized walk, hoist shared pure
   subtrees into braced statement-local temps (dcm0..dcmN) bottom-up
   (SMALLEST first -- biggest-first captures shared inner nodes inside
   composite temps and duplicates them across temps). Substitution is a
   print-entry hook (dagSubst_ member on ExprPrinter, emit_internal.hpp)
   keyed by interned node pointer -- sound because interning guarantees
   pointer identity. Semantics: substituting a pure shared subtree with a
   single-assignment temp is exact within an atomic statement. CRITICAL
   exclusion: nodes under Select arms are conditionally evaluated --
   hoisting is only sound for TOTAL operations (compares/arithmetic/
   extracts); nodes whose subtree contains Load/Div/Rem (partial: fault/
   trap) are excluded when conditional (containsPartial memoized check).
   Candidate kinds: integer Bin, Extract/ZeroExt/SignExt bits<=64, Load
   width<=16 non-signext non-fp, Select with structurally-integer arms AND
   !exprIsFpValued (nested-FP hole: shallow structural checks pass FP-armed
   nested selects). Temp types: uint64_t except width-16 loads (u128).
   Floor: printed candidate text < 24 chars stays inline (readability).
   Cap 24 temps/statement.
2. dc_d64u helper (emit_emit.cpp next to dc_u64d): memcpy-pun inverse
   double->u64. fpBitsText now prints dc_d64u(x) instead of the 65-char
   inline union construction -- vector code bit-accesses FP registers
   hundreds of times per function; 5x compression of all pun text. No test
   contracts referenced the union form.

KEY LIMITATIONS (follow-ups):
- The declaration-fold path (first-assignments folded into declarations,
  emit_emit.cpp ~4190) bypasses stmtText ENTIRELY -- folded first-assignments
  get no memoization. Regression test testDagMemoization uses a second
  assignment deliberately. Extending memoization there is a follow-up.
- Store statements not covered (Assign only).
- dag3 experiment note: biggest-first ordering once measured smaller total
  volume (40MB vs 47-49MB bottom-up) on algo_static_x64_O2 -- but bottom-up
  produces correct chaining temps and compresses the exponential lines
  (523KB -> 99KB). Ordering interaction not fully understood; volume is
  noise-sensitive to temp overhead either way.
- Volume progression on algo_static_x64_O2: 150MB baseline -> ~47-49MB
  with memoization + helper. Remaining giant lines (~99KB) are pcmpistri
  matrix structure -- irreducible without deeper shape recognition.

## DAG memoization soundness audit (post-a7b0f1b) — division-intrinsic hole fixed

Full audit of the memoization soundness invariants. Findings:
1. REAL HOLE (fixed, uncommitted with regression test): containsPartial
   flagged binop Div/Rem and Load, but NOT division intrinsics
   (kIntrinsicDivU128Q/R 3-6, DivNQ/DivNR 19-20) — and never walked the
   n-ary args vector at all. A hoistable candidate (integer Bin) with a
   division intrinsic buried inside, shared inside a select arm, would
   hoist to an unconditional temp = zero-divisor trap the guard excluded.
   Fix: ALL intrinsics conservatively partial (future-proof against new
   partial intrinsics; compression cost negligible since intrinsics almost
   never sit in conditional shared candidates) + args walked.
   Regression: dagdiv case in testDagMemoization — without the fix the
   shared Add(divq,7) candidate hoists; correct output has zero dcm temps.
2. Verified sound — condNodes visited-marking subtlety: children of a
   node first reached non-conditionally stay unmarked even if the node is
   later found inside an arm — BENIGN because a genuinely non-conditional
   use evaluates the whole tree unconditionally anyway.
3. Verified sound — dagSubst_ lifecycle: stmtText constructs a fresh
   ExprPrinter per statement, so substitutions cannot leak across
   statements (interned nodes ARE shared across statements, so a leak
   would print dangling dcm references — confirmed impossible by
   construction and by gcc syntax census showing zero dcm errors).
4. Verified sound — braced assembly `{ decls; x = rhs; }` is a compound
   statement valid in every statement position; temp ordering bottom-up
   means definitions only reference earlier temps; floor-banned nodes
   substitute empty and fall through to normal printing.
5. Verified benign — contextual printing (precedence/pointer/fp-pun/
   frame-slot): temps are bit-exact width-correct containers, FP-valued
   nodes are excluded from candidacy, substitution references are bare
   names immune to precedence context.

## Volume/readability state after a7b0f1b — the matrix wall

Corpus algo_static_x64_O2: 49.5MB. 68% of ALL remaining volume is 10
string-comparison functions (strncmp_sse42 10.5MB, strcmp_sse42 10.5MB,
strcasecmp family ~13MB). 50% of volume is in lines >10KB; top lines are
228KB EVEN AFTER memoization. Root cause: pcmpistri/pcmpistm lift into a
16x16 byte-comparison MATRIX — 256 genuinely DISTINCT comparisons
(different shift positions, not shared structure). Memoization cannot
compress distinct computations; the matrix is irreducible at the
arithmetic representation level. THE correct fix is shape re-raising:
recognize the lifter's pcmpistri decomposition template post-lift and
rewrite to a compact intrinsic/helper form. Constraint: difftests
evaluate lifter IR directly, so either the evaluator must implement the
intrinsic's semantics or re-raising must happen in a post-emu pass.
Multi-session arc. Secondary residual arc: block-level (cross-statement)
memoization for straight-line matrix blocks. MEASURED AND ELIMINATED:
declaration-fold path coverage — census of all 300 lines >8KB in the
corpus shows 99.4% of big-line bytes are ALREADY inside braced memoized
blocks, zero bytes in folded declarations; the fold-coverage gap is
irrelevant to volume and should not be pursued. Similarly byte-test
idiom compression (dc_byte-style helpers) was considered and rejected as
cosmetic compression of matrix noise — the matrix re-raising arc is the
only honest fix.

## pcmpistri matrix re-raising + equal-any TRANSPOSITION BUG (validation in flight)

kIntrinsicPcmpistri = 21 implemented end-to-end:
- x64_interp.cpp evalIntrinsic case 21: full byte-mode matrix semantics
  over the 128-bit Bits words. Packed return: bits [15:0] IntRes2 after
  polarity, bit 16/17 any-null in src1/src2 (SF/ZF evidence), bits
  [22:18] the index scan (0..16). One evaluation yields every output.
- x64_lift.cpp liftPcmpistri: emits the intrinsic into scratch pseudo
  kLiftTmpBase+33, derives SF/ZF/CF/OF/rcx with small extracts. The old
  decomposition (256-comparison matrix + validity chains) is REMOVED.
- emit_emit.cpp: __dc_intrinsic_21 emitted as a static inline C function
  (loops — not macro-able), demand-driven by usedIntrinsics.
- emit_internal.hpp Intrinsic print: intrinsic-21 args 0/1 route through
  vectorWideText — naive print() scalarizes wide shapes to 64 bits and
  would silently zero the high lanes of memory-operand vectors.

CRITICAL CORRECTNESS FINDING (hardware-verified): equal-any result bits
index positions of the SECOND operand (src2), not the first. Probe on
real hardware: needle in src1, haystack in src2 — rcx is the haystack
position of the match. The pre-intrinsic lifter decomposition had the
matrix TRANSPOSED (bits indexed src1 positions) — a latent miscompile in
every strpbrk/strspn/strcspn-family output, invisible to realbench (which
gates crashes/syntax, not semantics) and outside the ir-difftest fragment
(128-bit vectors exceed the single-word evaluator domain). Probe harness:
hand-encoded pcmpistri (66 0f 3a 63 c1 ib) in WSL gcc inline asm with
operand-order-reversal and msb/lsb scan cross-checks — bits index src2
beyond doubt; validity forcing verified (invalid zero-zero pairs never
match). The old lifter was never hardware-validated for equal-any;
transposition bug fix rides with the re-raising commit. x64_interp_tests
testPcmpistri now carries the hardware-verified expectations including
the reversed-orientation and msb-forcing pins.

Volume result on algo_static_x64_O2: 49.5MB -> 24MB (strncmp_sse42
10.5MB -> 239KB = 44x; strcmp/strncmp drop out of the top-10 entirely).
153 intrinsic sites corpus-wide. Remaining large functions are the
sse2/avx2/evex strcasecmp variants (~1.3-1.6MB each) — DIFFERENT
decomposition class (vpcmpeqb+vpmovmskb lanes + lowercase arithmetic),
not pcmpistri-matrix.


## Item 2 RESOLVED — terminator-targeted switch entries (uncommitted, validation in flight)

The splitBlockAtLeader terminator-entry veto is LIFTED: when a case target
lands exactly on the host block's terminator instruction (gcc/asm probes
target a shared `ret` for empty/identity cases), the split now DUPLICATES
the terminator: the head keeps its own copy (head stmts + terminator), the
tail is a statementless block holding only the terminator copy. Terminators
are pure control flow + value reads, so duplication is semantically exact;
SSA renaming gives the two copies correct per-path reaching versions. The
historically-observed miscompile (empty-case arm prints the skipped lea)
does NOT reproduce — emission resolves each case arm through its own target
block, proven by testTerminatorSplitEmission in tests/tests.cpp (harness
pins: case 141 prints `return rax` of the unmodified input, never the
head's arithmetic).

VALIDATION on a hand-written asm probe (WSL ~/swtest/swprobe — gas probe,
16-entry jump table, cases 2/5/9 target the shared ret terminator of case
0's lea fragment directly; gcc -O2 constant-folding does NOT produce this
shape from C source, so asm is the reliable probe path): full end-to-end
correct output — identity cases emit `return rax`, arithmetic cases emit
their lea arithmetic, all 16 cases + default recovered. Cosmetic noise:
the fragment blocks print AGAIN as dead unreachable labels after the
structured switch (their content duplicates the inlined arms) — harmless
dead code, standard unconsumed-block behavior.

PROBE RECIPE hard-won: gcc -O2 constant-folds per-case arithmetic on the
switch index (n==i known in case i), so C probes never produce the
terminator-entry shape — jump table entries always target fragment STARTS.
The shape requires dispatch-exit register state to already be correct for
the empty cases; write it in asm: index in rax, `jmp *swtab(,%rax,8)`,
identity entries `.quad .Lshared_ret` pointing at another fragment's ret.

x64 decompile invocation: `riscv-decomp.exe --image <binary> --all --stats
--progress --output out.c` — x64 REQUIRES --image (the plain path is the
legacy ELF32-riscv loader, fails with "only 32-bit ELF files are supported").
--func NAME does not restrict decompilation scope (decompiles everything).


## Lane-vector volume arc — precise post-memoization shape analysis (measured)

After DAG memoization, the strcasecmp-family volume (x64 corpus: evex 1.64MB,
sse2 1.48MB, avx2 x2 ~1.38MB, sse42 1.28MB of the 24MB total) decomposes as:
dc_d64u concat reassembly 40%, per-lane ternary selects 30%, shift/extract
chains 27%. Typical giant statement: nested ternaries keyed on mask bits
`((tmp >> 7) & 1) ? (uint8_t)(FULL-CONCAT-REASSEMBLY-A) : ...` where each
arm reprints the entire u128 vector concat tree. These are EVEX vpcmpb-class
compare-to-mask and masked-move lane decompositions.

MEASURED DEAD END: vpmovmskb re-raising is NOT worth it — post-memoization
the corpus output contains only ~12 bit-7-mod-8 extract patterns total;
pmovmskb chains already compress adequately (or were never the driver).
Do not implement it.

The real arc (multi-session): re-raise the vpcmpb/vpcmpub compare-to-mask
family as intrinsics (same template as kIntrinsicPcmpistri = 21 — evaluator
+ lifter + demand-driven emission helper + wide-arg printing). The EVEX
compare family is finite: vpcmpb/w/d/q + unsigned variants x 6 predicates.
Adjacent needed piece: why concat navigation does not collapse the per-arm
reassembly — the arms print the whole concat tree then extract a byte;
printWideSlice navigation exists but fails when concat operand widths are
unproven (the SSA-fragmentation documented gap — temps/regs have dynamic
width). Both pieces are required for the big win; either alone leaves the
ternary-arm trees intact.


## pcmpgt lane-compare print-time compression (committed 45bfbcd)

## min/max lane-select print-time compression

Third matcher in the pcmpeq/pcmpgt family: `matchPackedMinMax128`
(src/emit/emit_internal.hpp) recognizes the liftSimdMinMax shape --
per-lane `Select(cmp, x, y)` where both arms are the SAME raw lane
extracts the compare reads. kind 0/2 unsigned: raw LtU/GtU compares;
kind 1/3 signed: compares on SignExt(x,64)/SignExt(y,64) but arms are
still the RAW extracts (the matcher strips the SignExt for the compare
operands only). 12 helpers in emit_emit.cpp: dc_pminu/pmins/pmaxu/pmaxs
{8,16,32}x128 -- NO 64-bit forms (SSE has no 64-bit lane min/max). All 12
hardware-verified against real instructions in a WSL harness (200k
trials each). CRITICAL signed-lane emission hazard: signed lane values
must be cast through the UNSIGNED lane type before shifting into the
u128 accumulator -- `(uint8_t)x` not `(unsigned __int128)x` directly --
or negative lanes sign-extend through the promotion and smear ones
across all upper lanes.
Corpus effect: xmm forms only -- 93 refs, 23.2 -> 22.8MB. ymm 256-bit
min/max trees do NOT match (the matcher requires w*lanes == 128);
extending is blocked on M4 wide-vector emission.
REGRESSION-TEST CONSTRUCTION NOTE: hand-built concat trees must pass
EXPLICIT width metadata to Expr::makeConcat(hi, lo, hiBits, laneBits)
like simdJoin does -- Select nodes carry bits=0 and concatStructuralWidth
returns 0 for them, so inferred-width concats never reach the matcher
gate. The real lifter path is unaffected because simdJoin records
metadata explicitly.

## packed add/sub lane print-time compression

Fourth matcher in the family: `matchPackedAddSub128` recognizes the
padd*/psub* lifter shape -- per-lane `Extract(Bin(Add|Sub, laneA, laneB),
0, w)` where both operands are the raw lane extracts. Lane-wise wrapping
arithmetic is sign-agnostic so no extension stripping is needed (unlike
min/max). 8 helpers dc_padd/psub{8,16,32,64}x128 in emit_emit.cpp, all
hardware-verified against real instructions (100k trials x 8). For
w == 64 maskTo emits no Extract wrapper at all -- unmaskLane already
tolerates that since it only strips the wrapper when present.
Corpus effect: 22.8 -> 20.4MB, ~850 invocations, AND the 50KB evex
blend monsters collapsed entirely (biggest code line now <15KB) because
the blend arms were themselves packed-add trees -- compressing the
inner shape cascades through nested compositions. LESSON: when a giant
line resists matching, look at what its ARMS are made of; compressing
the innermost shape first is often the correct order of operations.

## minmax matcher COVERAGE GAP — investigation state (next high-value target)

After the addsub arc, 316 uncompressed lt-select lines remain = 1.7MB,
of which 292 have NO memory operand (pure xmm-register shapes that look
like they should match matchPackedMinMax128 but do not). Print-level
evidence from corpus lines: compare operands and select arms show DOUBLE
uint8 casts, e.g. `(uint64_t)((uint8_t)((uint8_t)(((uint64_t)(xmm6_hi)
>> 56))))` — consistent with NESTED extraction `Extract(Extract(xmm6,
64, 64), 56, 8)` rather than the flat `Extract(xmm6, 120, 8)` that
laneExtractOf requires (loBit 56 != 120 => lane mismatch => no match).
Alternative hypothesis: ZeroExt wrappers on compare operands. The
compressed-case evidence proves bases CAN unify (xmm-wide register
reconstruction works — dc_padd8x128 invocations reconstruct from
xmm/xmm_hi correctly), so the deviation is in the extraction STRUCTURE
of the compare/select operands, not the base identity. NOT yet root
caused — needs real IR inspection: either a debug IR dump for a failing
function or a harness reproducing the nested-extract shape. If nested
extraction is confirmed, the fix is EITHER normalizing nested lane
extracts in a pass OR teaching laneExtractOf to compose nested extracts
(Extract(Extract(base,64,64),56,8) == Extract(base,120,8) — sound
composition, pure width arithmetic). The composition fix is small and
sound; verify against the real shapes before committing. Same gap very
likely applies to the pcmpeq/pcmpgt/padd matchers — fixing laneExtractOf
lifts all four families at once.

## NEXT VOLUME ARC — EVEX mask-compare chain (fully characterized, not started)

The dominant residual (50KB lines in __strcasecmp_l_evex, ~1.6MB total)
is a TWO-LEVEL decomposition chain, both levels print-time compressible
in the pcmpeq-family template:

1. MASK ASSEMBLY (vpcmpb decomposition): a uint64 temp is built as
   `(uint8)xmmA_lane0 < (uint8)xmmB_lane0 | (lane1 cmp) << 1 | ...` --
   an OR-tree of shifted per-lane unsigned compares producing the EVEX
   mask. Matchable as a Bin/Or-tree pattern (NOT a concat tree) ->
   helper like `dc_vpcmpub8x128_mask(a, b)` returning the mask bits.
2. MASK-BIT BLEND: per-lane selects keyed on individual mask bits,
   `((mask >> i) & 1) ? laneA_i : laneB_i`, reassembled through concat
   trees -> helper like `dc_maskblend8x128(va, vb, mask)`.

Empirical signature from corpus_mm.c line-level analysis: 15 distinct
`(tmp1670 >> k) & 0x1` bit-tests per giant line, each arm a deep concat
tree; tmp1670 itself is the byte-compare OR-chain described above.
Both matchers are emission-only (zero semantics risk). ymm/zmm widths
remain blocked on M4 wide-vector emission as with min/max.

## Corpus volume census (post-52bf714, algo_static_x64_O2 = 22.8MB)

Code-line volume distribution: 2-5KB lines are 61% (9.5MB), 5KB+ lines
21% (3.2MB), sub-800B lines only 13%. The uncompressed compare-heavy
residual concentrates in the avx2 string family (__strchr_avx2_rtm alone
~1.9MB of it). THREE distinct remaining shape classes, in difficulty
order:

1. pcmpeq/pcmpgt/minmax lane trees in ymm 256-bit form — same shapes the
   128-bit matchers already catch, blocked purely on width (matcher gate
   requires w*lanes == 128). NOTE: verified the 128-bit matcher coverage
   is NOT broken — uncompressed == lines that look like pcmpeq trees are
   actually class-2/3 shapes below; maskTo() already emits the Extract
   form unmaskLane strips.
2. EVEX mask assembly + mask-bit blend (see prior section) — ~1.6MB in
   __strcasecmp_l_evex, no width blocker (xmm forms exist).
3. pshufb-style DYNAMIC byte permutes — the hardest class. Lane leaf
   shape: Select(top-bit-of-control-byte == 0, byte-extract of a wide
   table vector at a DATA-DEPENDENT index computed from the control
   byte's low nibble, 0). Each lane's extraction index is a dynamic
   shift expression; the wide-table reconstruction ((xmm0_hi) << 64 |
   dc_d64u(xmm0)) repeats inline per lane. Matcher needs to recognize
   the dynamic-extract shape family, not fixed lane positions —
   multi-hour arc, biggest single payoff (~4-5MB corpus-wide across
   strchr/stpcpy/strrchr/strcpy avx2 variants).


The remaining strcasecmp-family volume is NOT intrinsic-re-raising terrain —
it is print-time matcher terrain. pcmpeq already compresses at print time
(matchPackedEq128 in emit_internal.hpp — recognizes the lifter's per-lane
Select(Eq(lane,lane),-1,0) concat trees, prints dc_pcmpeq8x128 helpers).
pcmpgt had no equivalent: its per-lane signed-gt select trees printed raw
(~250 chars x 16 lanes). IMPLEMENTED (emission-only — IR untouched, zero
semantics risk): matchPackedGt128 mirrors the eq matcher for the lifter's
kind-3 shape Select(Gt(SignExt(laneA,64), SignExt(laneB,64)), -1, 0) —
64-bit lanes match bare (no extension wrapper). dc_pcmpgt{8,16,32,64}x128
preamble helpers beside the pcmpeq ones. Matcher deviates-fail-safe: any
shape variation falls back to current verbose printing.

HARDWARE-VERIFIED: all four helpers validated against the real
instructions (_mm_cmpgt_epi8/16/32/64 intrinsics at -msse4.2, WSL
~/gtverify.c) — 200k random trials per width including sign-boundary
edges, all exact. KEY SEMANTICS: BinOp::Gt is SIGNED in the IR (GtU is
the unsigned variant) — helper lane comparisons use intN_t types.
uint8_t etc require stdint.h — the emitted preamble already includes it.

Results on x64 corpus: matcher fires 228x, strcasecmp_l_sse2 1478KB ->
1063KB (-28%), corpus total 24.02 -> 23.16 MB. REMAINING VOLUME IS NOT
COMPARES: evex (1.6MB) untouched — EVEX vpcmpb produces MASK registers
not lane vectors, a different decomposition shape (per-lane ternaries
keyed on mask bits, the 50KB-line concat reassembly scaffolding).
avx2 ymm forms produce 256-bit trees the 128-bit matcher cannot cover.
Both need the lane-vector intrinsic re-raising arc (M4 256-bit-width
completion is a prerequisite for ymm) — NOT print-time matching.

Regression pin: vecgt emission test beside the veceq one in tests.cpp.

## pshufb byte-permute compression (committed as print-time matcher)

`matchPackedPshufb128` (emit_internal.hpp) + `dc_pshufb8x128` helper compress
the lifter's pshufb decomposition: per-lane nested 16-way Eq-select chains
(low-nibble table mux) inside an outer high-bit-zeroing wrapper. Helper
hardware-verified (100k trials vs real pshufb in WSL harness).

CRITICAL PIPELINE-TRANSFORM LESSON: matchers must accept the
pipeline-normalized shapes, not the lifter construction shape.
ruleExtractCompose flattens nested Extracts (idx extraction of the control
byte flattens to a single wider-window Extract of the concatenated control
vector); possOnes-mask folding strips the `maskTo`/`And` wrappers when the
extraction window already bounds the value. First matcher iteration failed
the regression test for exactly this reason; the accepted forms are the
flat ones.

COVERAGE REALITY (measured, do not re-investigate): the matcher is correct
and fires on real xmm pshufb code (7 invocations in a 2-function probe
binary) but the corpus gain is small (~4 invocations, no measurable volume
change) because the strcasecmp-family pshufb uses are ymm/EVEX-width. The
residual ">6KB eq-chain lines" class is NOT pshufb: zero bit-test/idx
signatures (`>> N) & 1` / `>> N) & 15` absent). That class is the EVEX
vpcmp masked-compare decomposition and is the correct next target, not
pshufb matcher broadening.

## Residual byte-select line class - ROOT CAUSE diagnosis (post-pshufb)

The dominant remaining volume (2595 lines >2KB, 9.8MB - half the corpus) is
byte-select lane trees, and the biggest lines are 16-lane unsigned-less-than
min/max shapes that matchPackedMinMax128 CANNOT cover. IR-level evidence
(corpus_ir.txt line 62985 et al): the lane operands extract bits of
Concat(tmpA, tmpB) - SSA-fragmented vector operands whose concat widths are
unproven (temps are dynamically-sized by design), so the concat printing
degrades through the lossy __dc_concat macro and no lane matcher can unify
the operands. Additionally the lanes are wrapped in EVEX mask-bit merge
selects (masktmp >> lanenum) & 1 ? ...

CONCLUSION: this residual class is blocked on the documented
SSA-fragmentation problem (print-time forward substitution of single-use
temps to prove concat operand widths), NOT on matcher broadening. Do not
iterate the min/max matchers for these lines. The correct arc order:
(1) print-time forward substitution / width inference through SSA temps -
unblocks both the lane matchers AND the __dc_concat degradation at once;
(2) EVEX mask-merge re-raising for the outer wrapper. Both are deep
multi-session items.

## Pure-reg minmax non-compression - ROOT CAUSE (session 4 closeout)

The 292 pure-register uncompressed minmax lines (1.5MB) are NOT a matcher
coverage gap: every lane is wrapped in the EVEX zero-mask merge select
`Select(maskbit, Select(lt, laneA, laneB), 0)` and the lane operands are
DAG-memoized temps in the output. The outer mask wrapper is what defeats
the matcher family - it expects bare lane-select chains. Same root cause
as the dominant "other" class (2333 lines / 8.2MB: EVEX vpcmp byte-blend
merges keyed on `(masktmp >> bit) & 1`, xmm16+ EVEX registers present).

THE EVEX MASK-MERGE COMPRESSION ARC - precise spec for next session:
- Print-time compression is the right frame (like the whole matcher family)
  - NO evaluator intrinsics needed: the IR semantics are already correct,
    this is purely cosmetic volume compression.
- Wrapper shape: per-lane Select(maskbit-test, lanevalue, imm0) with a
  uniform mask register; lanebit position evidence: lane15 tested bit 31
  in one sample - the bit POSITION MAPPING needs IR-level analysis per
  shape class (byte masks vs word masks, possible lane*2+1 or lane+16
  mappings). corpus_ir.txt has the shapes.
- Sub-shapes inside the wrapper: (a) min/max lane selects (vpminub etc),
  (b) vpcmp equality byte-blends, (c) others uncharacterized.
- Design sketch: extend the lane-matcher family with an optional uniform
  mask-wrapper layer; print zmasked helper variants
  (dc_pminubx128_zmask(vecA, vecB, mask)) with the mask reconstruction.
- Prize: ~9.9MB of the 20.4MB corpus is in >1.5KB lines dominated by these
  masked shapes - the largest remaining target by far.
- CAUTION: DAG memoization interacts - the matcher walks raw IR so memod
  operands are visible structurally, but verify helper-call operand
  printing doesn't double-print hoisted temps.

## vpcmp mask-computation shape - EXACT decoded structure (session 4 closeout)

The dominant EVEX residual is the vpcmpb-family masked compare. IR shape
(corpus_ir.txt line 67892, mask computation assigning tmp1665):

  OR-chain of 16 lane terms, lane i:
    (uint8_t)((kmask >> i) & 1) ? (uint8_t)(laneByteA(i) == laneByteB(i)) : 0) << i
  - kmask (tmp1666) = input writemask k2 - bits gate whether lane compare
    contributes (vpcmpb k1{k2} zeroing behavior)
  - laneByteA: clean shift-extracts of the vector reg for bytes 0-3, then
    DEGRADES to __dc_concat fragmentation for byte 4+ - the operand width
    inference only proves 32 bits of tmp1672. WIDTH FRAGMENTATION IS THE
    FIRST BLOCKER: fixing operand width proof through SSA temps is a
    prerequisite for clean compression.
  - laneByteB: per-lane dc_load128 at uniform memBase + i, masked & 0xff -
    reconstructible as a single dc_load128(memBase) operand.
  - result bits OR-assembled into the output mask pseudo (tmp1665).

Compression design for next session (print-time, no intrinsics):
  dc_vpcmpb8x128_mask(vecA, memvec, kmask) helper returning the lane-compare
  mask as a uint64. Matcher recognizes: top-level Or chain of exactly 16
  terms, each term = Shift(Select(Extract(kmask,i,1), Eq(byteA(i),byteB(i)),
  imm0), i) with uniform kmask/vecA/memBase. Print-time only - IR already
  correct. 1160 candidate or-chain lines in the IR dump.
PREREQUISITE INVESTIGATION: why operand width proof stops at 32 bits for
the vector operand temps - bytes 0-3 extract cleanly, byte 4+ degrades.
Likely the temp declaration types or inferRegTypes coverage. Solve this
first - it also unblocks the min/max lane operand fragmentation.

## minmax residual non-compression - investigation state (session 4 end)

The 290 clean pure-register lt-lines (1.5MB) are 16-lane unsigned minmax
trees on xmm16+ EVEX extended registers (xmm18/xmm19 observed). Lif shape
matches the matcher exactly; regression test passes; yet corpus lines do
not compress. Diagnostic run (DC_MMDEBUG instrumentation, since reverted)
showed failure histogram dominated by noise (non-minmax concat trees):
coreshape/Bin 10101 (addsub lanes etc - correct rejections),
laneextract/Extract 7511 at pos 0, coreshape/Select 3531. KEY DEDUCTION:
pos-0 laneextract failures with Extract-kind cx can only be extraction
position/width mismatches (base is null at pos 0 so unification cannot
fail there). Print evidence shows correct positions (xmmN_hi >> 56 =
bits[120,128) lane 15). UNRESOLVED PARADOX - next investigation steps:
(1) re-instrument printing cx->loBit/cx->bits/base reg id in the
laneextract failure, but filter noise by only logging trees where 4+
lanes match (pos >= 3 signal: 168 occurrences - real minmax trees
progressing then failing at lane <= 12);
(2) check whether xmm16+ EVEX registers extract through a different IR
base form than xmm0-15 (extended chunk pseudos 0x688-0x698);
(3) the 24-vs-32 select-arm count discrepancy suggests partial lane
sharing or different arm shapes in real trees.
The sound zext-strip on unsigned compare operands is retained in the
matcher (compare-widening defense) even though it was not the blocker.

## vpcmpb mask-computation compression - IMPLEMENTED (xmm forms)

matchVpcmpbMask128 (emit_internal.hpp) + dc_vpcmpb8x128_msk helper compress
the EVEX vpcmpb k-mask assembly or-chain (16 input-mask-gated per-lane
equality compares). Wired in print() BinOr case. Fires 51x on corpus.
IMPORTANT MEASUREMENT CORRECTION: the "mask-assembly" line class measured
by textual regex actually MIXES two shapes: (a) the true k-mask or-chains
(now compressed), and (b) pcmpeq-FAMILY VECTOR compare trees
(eq ? -1 : 0 per lane, concat-assembled) which dominate the remainder
(1002 sixteen-compare lines). Class (b) is matchPackedEq128 territory but
fails there for the SAME unified reason as the minmax residual:

THE UNIFIED REMAINING BLOCKER - memory-lane operands + companion splits:
lane B in real corpus code is a per-lane memory byte
(dc_load128(membase + lane) & 0xff in print; IR form needs verification,
probably Extract(Load16/Load32(membase), lane*8, 8) rebased at print).
laneExtractOf/laneByteOf require uniform register-extract bases and never
match memory lanes. Extending the lane-matcher family to unify memory
lanes (same load base expression, lane-indexed extraction offsets,
printing the reconstructed dc_load128 operand in the helper call) is the
highest-value single extension: it unlocks eq + minmax + gt + vpcmp
residuals simultaneously. xmm_hi companion extraction is print-time only
(IR positions ARE uniform) - NOT a blocker, confirmed.

## vpcmpb compression VALIDATED (post-5c61763)

Realbench 93/93, 0 failures, syntax baseline unchanged, 93 truth
executions. Matcher fires 51x corpus-wide including correct partial
compression of ymm-tree low-16 subchains.

## Memory-lane load-splitting RULED OUT

No pass rewrites wide memory lanes into per-lane narrow loads
(emit_prep Load refs are constant-folding only).
Memory lane IR stays Extract(LoadW(uniformbase), lane*8, 8) — structurally
unifiable by the existing matchers. Therefore the pcmpeq-residual blocker
is NOT the memory side: it is the vector-register side (concat-fragmented
bases like Concat(tmp, dc_d64u(ft)) surviving to emission in some trees)
or leaf-width metadata loss. Next session: unit-harness test of the exact
mixed shape (xmm reg lanes vs wide-load lanes) — if it compresses, the
residual blocker is confirmed as the concat-fragmented vector operands,
which routes back to the SSA-fragmentation master item.

## ymm high-half offset — THE residual blocker, FOUND AND FIXED

The dominant lane-matcher residual blocker was NOT memory lanes, extract
wrapping, or concat fragmentation — it was ymm HIGH-HALF extraction
positions. avx2 256-bit operations decompose into 128-bit concat chunks
whose lanes extract at positions lane*w+128 (the high half of the ymm
operand). laneExtractOf demanded positions exactly lane*w, rejecting every
high-half tree. Diagnostic evidence: 7130 eqfail laneA pos0 lo=248 (=120+128)
— direct and unambiguous.

Fix: laneExtractAt is offset-tolerant — first lane establishes off =
loBit - lane*w, subsequent lanes and both operands must agree; the helper
operand prints as the slice [off, off+128) via laneVectorText
(printWideSlice) instead of the low container. Applied to eq, gt, and
minmax matchers. Corpus: 20.25 -> 17.78MB; pcmpeq8 invocations 114 ->
1164 (10x coverage); pcmpgt8 293. Regression test: vechh in tests.cpp.
Empty-slice failure refuses compression — verbose fallback preserved.

Companion fix — condition unwrapping (unmaskCond): compare-results pass
through normalization as Extract(cmp, 0, w) truncations, so lane Select
conditions are not the bare compare Bin node. Compares yield 0/1, so any
low extraction width is value-preserving; stripping is sound and can
never false-match (the inner node must still pass the strict Bin+opcode
check). eq/gt/minmax all read compare operands from the unwrapped cond.

IMPORTANT vechh test-construction lesson: synthetic high-half extraction
positions [128,256) only survive the pipeline when the base width is
PROVABLE — Concat halves must be vector-class (xmm) regs or wide loads.
Scalar pseudo-regs are dynamic-width, possOnes treats the concat as
64-bit, and positions >= 64 constant-fold to zero before emission (the
matcher then correctly sees nothing). Bare-xmm bases fail too: positions
128+ are out of range for a 128-bit container.

Follow-up DONE: matchPackedAddSub128 replicated to laneExtractAt in the
same arc (committed separately); laneExtractOf is fully subsumed and
removed. Regression test: vechha (high-half add lanes).

## Residual-select census — the blend/merge classes precisely (instrumented)

Corpus instrumentation of matchPackedMinMax128 failure reasons (single
decompile of algo_static_x64_O2) — the uncompressed Select-leaf lane trees
are NOT compare trees at all. Two classes dominate:

1. BYTE-MASK BLENDS (~10k failures): leaf = Select(Extract(vec, lane*8+off,
   8), x, y) — the condition is a nonzero byte-test of a MASK VECTOR lane
   (typically a pcmpeq-style -1/0 byte vector). Evidence: cond Extract
   lo=248/120 bits=8 inner=Concat/Reg — positions lane*8+off uniform.
   This is the vpblendvb/pshufb-family blend decomposition. Compression
   target: a byte-blend helper (lane = maskbyte!=0 ? xlane : ylane) with
   the mask lanes sliced exactly like the operand lanes.
2. EVEX K-MASK BIT-TESTS (~3.4k): leaf = Select(Extract(kreg, lanebit, 1),
   x, y) — the documented mask-merge shape simplified to a bare bit
   extraction (the (mask>>bit)&1 form folds). pos-0 failure bits are
   31/15/7 = the highest lane of 32/16/8-lane trees, confirming bitpos
   correlates with lane index. Compression target: a merge helper keyed
   on the mask register value; ymm trees need bitpos offset tolerance
   (chunk lane L <-> bit L+16 for high chunks) exactly like the operand
   extraction offsets.

Both classes need NEW matchers — compare-matcher extensions cannot help
them. Cross-matcher noise note: mmf[coreshape] k3 (bare-binop leaves)
and mmf[opkind] x16 (Eq) are addsub/eq trees correctly failing the
minmax shape — histogram interpretation must exclude them.

Independent-offset generalization (this arc): the operand offsets no
longer need agree — each side slices [off,off+128) independently and
lane correspondence is positional in the tree. Corpus-neutral on the
compare matchers (the residual was never offset-mismatched — hi lanes
extract within xmm container coordinates), but a prerequisite for the
merge/blend arms. Regression test: vecmx.

## EVEX k-merge + byte-blend compression arc (validation in flight)

Two new print-time matcher families implemented for the residual-select
classes identified by the census:

1. matchKmerge128 — the EVEX writemask shape Select(Extract(kv,
   lane+bitoff, 1), newlane, keep|0). kv unifies across lanes; bit
   positions uniform lane+bitoff (hi chunks of ymm/zmm trees shift the
   mask print by bitoff); keep arm either imm/extract-zero (maskz ->
   dc_kzero{w}x128) or uniform lane extracts (merge -> dc_kmerge{w}x128).
   Lifters: evexApplyMask in x64_lift.cpp is the exact shape source.
2. matchByteBlend128 — the byte-mask blend shape Select(Extract(mv,
   lane*w+offM, w), xlane, ylane); compressed as dc_bblend{w}x128 with
   the mask slice printed like the operands.

Soundness: both reproduce the exact per-lane tree semantics for any
uniform positions — no provenance assumptions. Cross-matcher leaf
poisoning analysis: uniform failing trees always reject at lane pos 0
before any laneExtractAt base assignment (shape checks precede lane
checks), so the shared va/vb in-out parameters cannot cross-contaminate
matchers; mixed trees are uncompressible anyway.

Helpers: dc_kmerge/dc_kzero/dc_bblend x 4 widths each = 12 helpers,
verified against independent reference implementations with the exact
emitted C text (100k random trials x 12 combinations, WSL gcc).

Regression tests: veckm (merge form), vecbb (byte blend) in tests.cpp.

## Width-fragmentation — the residual root cause confirmed at IR level

IR-dump evidence (corpus_ir.txt, __strcasecmp_l_avx2): the uncompressed
16-lane compare trees extract lanes from concat-fragmented bases whose
width composition is incoherent, e.g. lanes extracting positions 128-248
of __dc_concat(tmp1569, dc_d64u(ft0)) where tmp1569 is a u128-typed temp
and dc_d64u(ft0) is a 64-bit FP-bits piece. The ymm operand
reconstruction is Concat pieces whose widths cannot be proven coherent
(128+64), so flattenConcatLeaves width attribution fails or the concat
prints through the degraded placeholder — the lane matchers never see
uniform bases+positions even though the lane logic itself is correct.
This is the SSA-fragmentation/width-inference master blocker with the
mechanism now pinned: width proof must flow through SSA temp
definitions (u128-typed) AND reconcile mixed FP-bits/vector pieces of
the xmm container reconstruction.

Also confirmed corpus-neutral (sound, retained): recursive unmaskCond
stripping and recursive redundant-truncation stripping in laneExtractAt
— the residual was never multiply-wrapped lanes; the wrapping hypothesis
is refuted by measurement (17.0436 vs 17.0431 MB — noise).

bbdbg census note: bblend failures are dominated by cross-matcher noise
(Bin-leaf trees of other matcher families); the signal class (cond =
direct Bin compare, ~2.5k) is compare-driven select lanes — either
minmax trees (noise) or DAG-substituted compare-in-blend shapes where
the pcmpeq mask vector got forward-substituted into blend conditions —
a 4-operand shape needing its own helper family if pursued.

## Width-fragmentation investigation — vecwf probe findings (REVISED)

vecwf probe verdict: VERBOSE — but the mechanism is NOT passes stripping
metadata. Audit result: all pass concat-rebuild paths are already
metadata-preserving (remakeConcat in ir.hpp used by resolveRegExprsImpl,
replaceRegReads; detail_eval.cpp:344 passes concatHiBits explicitly).
The probe's metadata-less construction therefore does NOT reproduce a
pass-produced shape — it demonstrates the degradation mechanism but not
the corpus provenance.

What the probe output DOES pin down (vecwf_emit.txt, committed-state
reproducible): a metadata-less Concat(xmmA, xmmB) degrades to the
legacy hardcoded Reg width of 32 bits per operand — print shows
operands as `(dc_d64u(xmm4) & 0xffffffff) << 32 | ...` — a 64-bit total,
making extraction positions 128-248 semantically incoherent garbage.
concatStructuralWidth (ir.cpp:1678) deliberately returns 0 for Reg
operands ("legacy/heuristic, hard-coded 32"); with no metadata the
legacy fallback hi->bits=32 wins. THIS legacy-32 default is the core
width-fragmentation primitive: whenever ANY concat operand width proof
fails, 32-bit assumptions poison the total.

Corpus-provenance — lifter audit result (x64_lift.cpp:2639/2663):
readVec/readVec256 build the ymm reconstruction as
Concat(ymmHi_pseudo, xmm_reg, 128, 128) — explicit coherent metadata.
The `dc_d64u(ft1)` piece in corpus prints is NOT an IR-level FP-bits
concat operand — it is how a bare xmm Reg prints in scalar context.
And `__dc_concat` printing does NOT mean unproven widths:
concatUsesPlaceholder (emit_internal.hpp:3666) degrades ALL concats
wider than 64 bits to the placeholder macro regardless of metadata.

REVISED BLOCKER HYPOTHESIS (highest-confidence chain): the extraction
print routes proven-wide sources through printWideSlice, which recurses
into the concat hi operand — an SSA temp (input-lane modeling
substitutes ymmHi reads with temp definitions). If the temp is not
u128-typed at emission (types_ lookup fails or yields 64), the recursion
dies at `loBit + bits > w` for high lanes and the whole slice falls back
to the degraded unnavigated form. Type-inference caveat: these temps are
multiply-reassigned across loop iterations (see corpus_ir.txt line 51:
tmp1569 reassigned inside the loop) — the u128 post-pass types "temps
assigned only provably-128-bit values", and reassignment through
non-load values (Extract of a masked and-result) may defeat the proof.
NEXT CONCRETE STEP: check whether the type-inference post-pass handles
temps whose assignments are Extract(...,128)-shaped or u128-cast values
(the corpus assignments carry explicit (unsigned __int128) casts — if
those are ZeroExt/Cast IR nodes the width is provable; if they are only
type-annotations the proof depends on the underlying value). Then either
extend the proof or make printWideSlice treat temps with any-provable-
128-bit-assignment as sliceable. The vecwf probe remains a degradation
demonstration but is not the corpus reproducer.

## Residual blocker DECISIVELY LOCALIZED via emission-time sexpr dump

Method: env-gated structural s-expression printer (sexprDump in
emit_internal.hpp, retained — inert without DC_SEXPR_DUMP) plus a
temporary diagnostic wired AFTER all lane matchers in the concat print
path, dumping any 16-leaf select tree no matcher compressed.
Verdict on algo_static_x64_O2 (which has 564 verbose cmp-result big
lines): ZERO failures captured — the residual trees NEVER REACH the
matcher wiring. Two possible mechanisms, in order of likelihood:
1. The width gate fails: whi+wlo != 128 at the tree root, so the entire
   matcher block is skipped — the result-tree width attribution problem
   (passes preserve metadata for REBUILT concats but trees ASSEMBLED
   from mixed sources may carry none).
2. The trees are not Concat IR at all: passes may canonicalize concat
   chains into arithmetic Shl/Or nodes, which print identically
   (<< 8 | ...) but route through the Bin print path where no lane
   matcher exists.
Side discovery from the first capture round: unsigned min/max trees
(LtU compare, extraction arms as shared refs) DO compress fine — the
211 dc_pminu8x128 invocations cover them; xmm/ymm reconstruction
concats reach emission with metadata intact (cb256 hi128/lo128 in the
dump) — the lifter-to-emission metadata chain is healthy for those.
NEXT CONCRETE STEP: re-wire the diagnostic to fire at Concat print
entry (before the width gate) AND in the Bin-or print path for large
shift/or chains — one capture round distinguishes mechanisms 1 vs 2
definitively. If mechanism 2 (arithmetic rewriting), the fix is either
a print-path lane matcher for Bin shift/or trees or preserving concat
form through the canonicalizing pass — the former is print-local and
lower-risk.

## Lane-matcher residual — ROOT CAUSE SOLVED (supersedes prior localization notes)

The verbose cmp-result lines never reached the lane-matcher wiring because
of a SLICE-WINDOW ALIGNMENT mechanism, not IR shape deviations:

1. Vector-register assignments print through vectorWideText (emit_print.cpp
   ~772: the `{ unsigned __int128 vtmp = ...` split-lane path). Values wider
   than 128 bits route through printWideSlice(e, 0, 128), NOT print().
2. printWideSlice navigates concat trees structurally. Lane-wise concat
   chains accumulate in lane-width steps (8 bits), so the root Concat has
   wlo=8 — a 128-bit window neither fits inside one operand nor aligns
   with any subtree boundary. The seam-splitting recursion decomposes
   leaf-by-leaf; no aligned 128-bit concat unit ever materializes.
3. The lane-matcher wiring lives in print()'s Concat case, gated on
   whi+wlo==128 — it only runs when print() sees a whole 128-bit concat
   unit. The slice path never produces one, so the matchers never ran for
   slice-printed trees no matter how perfect their lane structure.

FIX (printConcatWindowUnit in emit_internal.hpp): when a printWideSlice
window is exactly 128 bits and the tree is wider, collect the concat
leaves fully inside the window (collectConcatWindowLeaves — absolute bit
geometry via concat width metadata), verify uniform lane widths summing
to 128, rebuild them into a synthetic 128-bit concat chain, and print()
it — the wiring compresses or falls back to the same exact shift/or text.
Sound because the rebuilt unit IS exactly the window's bits; fallback is
the identical scalarized text.

Companion arcs in the same commit series: splat-constant eq operands
(per-lane compare immediates verify as uniform splat constants, emitted
as replicated byte constants — string-terminator scan shape) and
recursive unmaskLane stripping (corpus leaves nest redundant loBit-0
truncations 3-4 deep).

Diagnostic lessons (cost of print-level inference): node-level sexpr
captures, census probes, and harness reproductions all misleadingly
pointed at lane-structure deviations because the harness tests print
whole trees through print() — the slice-window path only exists in real
vector-assignment emission. The decisive evidence was textual: verbose
lines begin `{ unsigned __int128 vtmp = ` — the split-lane assignment
path — which a grep of emit_print.cpp matched in minutes. Check WHERE
verbose output is generated before analyzing WHAT it contains.

## Post-window-fix residual census (after a930b91, 13.12MB baseline)

Remaining verbosity classes in algo_static_x64_O2 (617 lines >800 chars,
1.44MB of 13.12MB):

1. **Multi-source byte-gather chains** (174 lines, 343KB) — the next
   compression target. Shape: ~24 DAG-hoisted byte-extraction temps per
   line (`dcm0 = (uint8_t)((xmm7_hi) >> 24)` etc., positions 8..120 across
   MULTIPLE xmm/ymm_hi source registers), then reassembly into a
   destination lane container. These are two-source byte interleaves /
   permutes (vpunpck*/vpermt2b class) or multi-vector byte gathers. Needs
   a multi-source byte-permute lane matcher generalizing matchPshufb128
   (which is single-source and only fired 5x corpus-wide). The DAG
   memoization hoists each lane extraction, so the matcher must run
   pre-hoisting or recognize the hoisted assembly.

2. xmm-split-read lines (79) — sub-1KB, moderate.

3. 11 residual shift-or assemblies with NO selects — lane-broadcast or
   permute shapes the splat/pshufb matchers don't cover through the
   window path (splat matching may require identical leaf expr objects
   that window-rebuilt leaves don't preserve — investigate
   sameExpr-structural equality vs pointer equality there first).

4. compare-in-blend 4-operand helper family (~2.5k DAG-substituted
   candidates, documented earlier) — still open, now likely small in
   absolute volume terms.

Volume campaign totals: 150MB -> 13.12MB (-91%) on the canonical large
static x64 binary; cmp-result verbose class eliminated (541 -> 0 lines).

## Dispatch-entry switch-index snapshots — IMPLEMENTED (validation complete)

The dominant x64 PIC jump-table blocker in the glibc mode-string cascade
(`_IO_new_file_fopen`, movzbl/movslq/add/`notrack jmp` over signed rel32
entries) was NOT table classification. The table shape classified after
substituting the terminator register through the dispatch block's composed
end-of-block environment, but that environment expresses values in terms of
block-ENTRY registers. x64 then reuses the same GPR as index scratch, table
load destination, and final jump target, so no terminator expression naming
that GPR still denotes the index. Example: `(uint8_t)rax` is correct at
dispatch entry, while at the terminator `rax` is the loaded target. The
idempotent-rebase exception correctly rejects this shape — composing the
index through the env produces the table-load expression, not the original
index — so the dispatch stayed an indirect goto.

Fix in recoverSwitches (src/passes/switch.cpp): when the normal resolved
index, the raw fallback, and the idempotent-rebase exception all fail, a
narrow entry-temp rescue may materialize the index as a fresh tmp_N inserted
at the START of the dispatch block, then switch on tmp_N. The assignment is
inserted only after every table slot, target, default, and case validates;
failed commits do not consume tmp numbers. Temps come from nextFreeTmpReg in
the shared CSE_REG_BASE range, so later CSE scans skip them.

SOUNDNESS GATE — do not broaden casually. Entry-temp rescue requires ALL:
1. the target classified specifically through the block-entry-composed env
   (targetEnvComposed) — otherwise td.idx is not known to be entry-valued;
2. resolveSwitchIndex did not rewrite the index into another program point's
   terms (`sameExpr(ri.expr, td.idx)`);
3. the expression is pure (no load/intrinsic/opaque — hoisting must not
   change memory ordering or trap behavior);
4. the calling attempt proved its bound about THIS td.idx value. Attempt A
   passes entryTempOk only when parsedComposed established the guard parse
   against the env-composed index. Width proofs pass it only when
   `widthBoundOf(td.idx) == m` — a defs-hop-expanded idxE can prove a width
   about a different value and must not authorize snapshotting td.idx.
The raw-fallback proof-print invariant from the earlier gate remains intact:
the printed switch index must denote exactly the value for which the range
proof holds.

Regression coverage: testSwitchWidthTargetScratchRecovery in
tests/switch_tests.cpp (movzbl-style extraction, table base/load/add target
scratch reusing the index reg, snapshot inserted at block head, sparse slots
recover). Build/test gates after the final clean tree: dc_tests,
dc_switch_ranges_tests, dc_ir_path_switch_tests, dc_badedge_tests,
dc_x86_tests all pass; legacy decompile_* 134/134; realbench 93/93 binaries,
0 failures, 93/93 syntax-clean, 93 truth rows, wall 423995 ms (within the
documented noise band). Difftests intentionally not run — no lifter/evaluator
change.

Measured corpus effect (realbench outputs, x64 aggregate over 27 files):
switches 33 -> 78, indirect `goto *` 456 -> 435, ordinary label gotos
39243 -> 39546, bytes 31,677,745 -> 31,813,939. Canonical
algo_static_x64_O2: switches 11 -> 26, indirect gotos 152 -> 145, ordinary
gotos 13016 -> 13117, bytes 10,377,837 -> 10,423,235. `_IO_new_file_fopen`
now has ZERO indirect gotos and its six-dispatch cascade prints structured
switches on tmp_0..tmp_5 (14 switch instances after threaded-tail
duplication), but its ordinary gotos rise 110 -> 190 and its body grows
because recovery exposes the pre-existing join/threading artifact. This is
an intentional intermediate state: exact dispatch structure is now visible,
while join establishment/tail merging remains the readability frontier.

Cosmetic noise: the dead table-target chain often remains immediately before
a structured switch (`r10 = base; rax = load; flags; rax += base; switch
(tmp_N)`) because flag/dataflow cleanup does not yet prove the whole chain
dead. Do not "fix" this by hiding the chain textually; use sound dead-code
elimination.

NEXT STRUCTURER HYPOTHESIS (strong, from `_IO_new_file_fopen` output):
the dominant residual in-switch gotos are merges into a NON-postdominating
arm-entry tail. Example first cascade switch: cases 1/11 end `goto
L_4270a0`, where L_4270a0 is also the default arm entry and performs
`rdi = r13`; case 0 bypasses it, so L_4270a0 correctly does NOT postdominate
the dispatch and splitJoinArmEntries must not trampoline it. The needed fix
is selective tail duplication: copy the small default-entry tail into the
merging case arms (or otherwise duplicate enough of the tail for them to
break), while the original default arm keeps its entry. Current
duplicateThreadedTails cannot see this shape because forwardReach stops
BEFORE every other arm entry; the merge target is therefore absent from the
per-arm reach/partial-sharing sets. Fixture to add: switch with case0
bypassing the join, cases 1/2 merging into default entry D, D doing one or
two statements then joining; assert no `goto L_D` remains and D's work is
duplicated exactly in the merging arms. Preserve fixture-12 behavior: if D
participates in a cross-arm cycle, duplication must still veto.

## Non-postdominating arm-entry tail duplication — IMPLEMENTED (validation complete)

Supersedes the "NEXT STRUCTURER HYPOTHESIS" immediately above. The x64
mode-string cascade shape is now handled in duplicateThreadedTails
(src/passes/emit_prep.cpp):

1. forwardReach has an includeTerminalStops mode. Other switch-arm entries
   are still never expanded (crossing one would conflate arm bodies), but
   they are recorded as terminal members of the per-arm reach set. This is
   what makes "case arm merges into the default/arm entry" visible at all.
2. A partially shared arm entry forces its owning arm to be the keeper:
   the dispatch terminator still names that original entry, so copying the
   owner itself would merely rename the sharing. Multiple partially shared
   arm entries are a chain-of-arms shape and are conservatively skipped.
3. The dispatch is added to the copy entry-source set only when the arm's
   own entry is in the copied region; otherwise the retarget scan could
   move the keeper/default dispatch edge onto a synthetic copy and recreate
   the same sharing.
4. Cross-arm cycles still veto duplication. Because terminal inclusion can
   now place the owner entry inside the region, the pass also requires
   bidirectional reachability before treating that shape as cyclic;
   merely reaching downstream tail blocks is not a veto. Fixture 12
   (emitSwitchEscapeCycle) remains green and its shared cycle bodies stay
   single-instance.
5. CRITICAL continuation filter: terminal inclusion truncates each arm
   slice at the arm entries, so everything downstream initially looks
   partially shared. Without correction the first `_IO_new_file_fopen`
   dispatch produced 95-block copy regions containing entire downstream
   dispatch cascades and monopolized every duplication round. When an arm
   entry is a candidate, non-entry partial blocks are reclassified with an
   unclipped dispatch-local walk; blocks reachable from every arm are
   treated as post-switch continuation and are not copied. This is a
   conservative quality heuristic (overapproximated reachability can only
   decline duplication), not a correctness proof. Arm entries themselves
   are exempt because reachability is not postdominance — copying the
   small non-postdominating entry tail is the point of the pass.

Regression coverage: fixture 13 in tests/badedge_tests.cpp
(emitDefaultEntryMergeSwitch) has case0 bypass the join while cases 1/2
merge into default entry D. Emission must contain no `goto L_`, exactly
three copies of `t4 = 5;` (private copies for cases 1/2 plus the original
default), and the common continuation after the switch must remain shared.
The CFG-level assertions directly pin that duplication produces three
copies of D's assignment but leaves the downstream continuation
assignment single-instance.

Validation after the clean implementation: dc_tests,
dc_switch_ranges_tests, dc_ir_path_switch_tests, dc_x86_tests and
dc_badedge_tests pass; sequential legacy decompile_* is 134/134; full
real_binary_benchmark passes in 474 s with 93/93 binaries, 9792 functions,
0 decompiler-reported failures, 0 hard failures, 93/93 pseudo-C
syntax-clean, 93 truth rows, total decompile wall 404272 ms. Difftests
intentionally not run — no lifter/evaluator change. One parallel legacy
ctest attempt produced two transient 0xc0000374 exits in
decompile_loopbreak/decompile_swmidn, but both tests and the full parallel
and sequential suites passed on retry; treat that as fixture/parallel-test
flakiness unless it reproduces sequentially.

Measured corpus effect (realbench outputs, x64 aggregate over 27 files):
bytes 31,813,939 -> 31,562,134 (-251,805), ordinary label gotos
39,546 -> 38,970 (-576), indirect `goto *` unchanged at 435, switches
78 -> 54. The switch-count decrease is NOT lost recovery: the continuation
filter stops duplication of entire downstream dispatch cascades, so each
recovered dispatch prints once instead of being copied into threaded tails.
aarch64/rv64/rv32 outputs are byte-identical. Canonical
algo_static_x64_O2: bytes 10,423,235 -> 10,339,300, ordinary gotos
13,117 -> 12,925, indirect gotos unchanged at 145, switches 26 -> 18.
`_IO_new_file_fopen` body: lines 1892 -> 874, bytes 73,745 -> 32,035,
switch instances 14 -> 6 (the canonical six dispatches), ordinary gotos
190 -> 93, synthetic efff labels 150 -> 16; it still has zero indirect
gotos. Example final cascade: cases 1/11 now inline `r13 = rdi` and break
instead of jumping into the default arm.

Residual `_IO_new_file_fopen` frontier: the remaining 93 gotos are mostly
NOT in-switch arm-entry merges. The largest class is out-of-switch x/a
special-case control flow merging into the mode-cascade tail (ten gotos to
L_427230, five to L_427233) plus scan-loop establishment/back-edge noise.
Next structurer hypothesis: either generalize small shared-tail duplication
beyond switch-arm threading (much riskier — needs dominance/loop-aware
region selection) or attack loop establishment/irreducible entries in the
x/a scanning chain. Do not simply trampoline L_427230: it is not a
postdominating switch join for those external paths.

## tools/samplegen-rs - Rust sample-corpus workbench (VALIDATED)

`tools/samplegen-rs` is a native Rust/egui port of `samples/generate_samples.py`.
It installs two user binaries: `samplegen` (hybrid CLI; no arguments opens the
GUI) and `samplegen-gui` (always GUI). Python-compatible shorthand remains
available as `samplegen --outdir <dir> [--verify] [--skip-compilers]`; explicit
subcommands are `generate`, `verify`, `inventory`, and `guide`.

The complex hand-assembled ELF/PE/Mach-O fixture payloads are embedded under
`assets/fixtures/` as frozen binary templates captured from the deterministic
Python reference generators. The Rust implementation natively performs ELF
executable-section extraction and ELF32 symtab stripping, Intel HEX and
standards-compliant Motorola S-Record writers (Windows CRLF text output matching
Python's `write_text` behavior on this machine), SysV ar archives, thin/fat
Mach-O construction, MIPS32/PPC32 SLEIGH blobs, compiler orchestration for
MSVC/GCC/rustc/Go, and the full verification matrix. Compiler source files must
be written with normalized CRLF line endings on Windows to mirror the Python
generator. Compiler discovery is portable: `DC_CL`/`DC_GCC`/`DC_RUSTC`/`DC_GO`
overrides first, then PATH, with MSVC additionally resolved through
`VCToolsInstallDir` or the standard `vswhere` installation query. Do not
reintroduce checkout-local absolute compiler paths. The embedded fallback COFF
fixture (`probe-coff.bin`) had its local absolute object path sanitized; verify
replacement fixtures do not embed machine/user paths.

Version 0.2.0 adds the output-protection and process-hardening layer. Generated
files are plain validated file names written through same-directory atomic
replacement. `.crucible-samplegen.json` is schema 1 and records size, SHA-256,
source, and description for managed outputs. Modified managed files and
unmanaged/foreign collisions are refused by default; `--force` first copies the
previous bytes into `.samplegen-backup/<unixtime>-<pid>/`. Symlink outputs and
non-file collisions are never replaced, even with force. High-risk output roots
(Windows/system/Program Files/ProgramData roots, filesystem roots, home,
Desktop, Documents) are rejected. Existing legacy corpora are recognized by the
default samples path, `generate_samples.py`, or multiple fixture markers and are
adopted non-destructively with backups for differing managed outputs. Optional
`--read-only` marks generated files and the manifest read-only; protected
rewrites temporarily clear only the files being replaced.

Inventory now reports full/short SHA-256 plus `protected`, `modified`,
`unmanaged`, `unknown`, and `missing` integrity states and can emit table, JSON,
or CSV. `samplegen inventory --output` refuses to replace an existing export
unless `--force` is passed. Verification rows include exit status, duration,
timeout state, and stdout/stderr tails; `samplegen verify --report <path>`
writes a structured JSON report atomically. Compiler and analyzer execution uses
stdin null, per-process `--timeout-secs`, bounded stdout/stderr capture,
capture-truncation metadata, and Windows process-tree termination on timeout.
The GUI exposes the force/read-only/timeout controls, integrity column,
inventory CSV/JSON export, verification duration column, and JSON report export.

Release hardening is enabled in `.cargo/config.toml` with
`-C control-flow-guard=yes`; release binaries are thin-LTO, codegen-units=1,
and symbol-stripped. `samplegen.exe` is a console-subsystem executable while
`samplegen-gui.exe` remains GUI-subsystem. On 2026-12-15 the installed release
PE files had high-entropy ASLR, dynamic base, NX, and CFG; dumpbin showed
nonzero Guard CF function tables (0x532 entries for samplegen.exe, 0x4c3 for
samplegen-gui.exe).

Validation on 2026-12-15: `cargo fmt --all -- --check`,
`cargo test --locked --all-targets` (18 tests), and
`cargo clippy --locked --all-targets -- -D warnings` pass on Windows; a Linux
`cargo check --locked --all-targets` also passes in WSL. Functional tests in
temporary corpora passed clean generation, unchanged rerun, JSON/CSV inventory
exports, export-overwrite refusal, modified-file blocking, force backup and
restoration, read-only reruns, symlink protection, and legacy-corpus migration.
A release-mode full compiler corpus generated 45 files and passed
`samplegen verify --report` 46/46. The release GUI also started successfully.
CI runs the same fmt/test/clippy gates on Windows and Linux. Install/update
globally with:

```powershell
cargo install --path tools/samplegen-rs --locked --force
```

## emission CFG: resolved-switch pruning and external arm-entry tails (VALIDATED)

`deobfuscateControlFlow` now has a fourth sub-pass,
`pruneResolvedUnreachableBlocks` in `src/passes/deobf_cfg.cpp`. Once every
`IndirectJump` in a function is a resolved `isSwitch` dispatch with a proven
`switchIndex`, the terminator-carried target set is exact: jump-table and
compare-chain recovery prove no in-range index escapes `switchCases` plus
`switchDefault`. In that case unreachable decoded padding/dead trampoline
fragments can never execute and are compacted away before structuring. The
reachability walk must use terminator fields, not `succ` alone, because
compare-chain switches deliberately clear `succ`; conditional indirect
fallthrough is a real edge. Direct target address zero is valid and must not
be filtered, while `switchDefault == 0` remains the established "no default"
sentinel. Direct-only functions are deliberately excluded: hand-built unit
fixtures use unreachable blocks as negative controls, and real direct-only
lifting does not need the indirect keep-everything approximation. Unresolved
computed gotos veto the pass. A terminator-field audit immediately before
compaction is load-bearing fail-safe coverage; do not remove it as redundant
with the `succ` audit.

`duplicateExternalArmEntryTails` in `src/passes/emit_prep.cpp` handles the
next `_IO_new_file_fopen` jump-threading shape: predecessors outside a switch
dispatch's forward arm region enter a small non-postdominating arm-entry tail
(for example the final default tail that executes `r13 = rdi` and falls into
the post-switch continuation). The pass keeps the original entry as the
dispatch target and gives each qualifying outside predecessor a private
verbatim one-block copy whose exits still target the original continuation.
Candidates are straight-line `Jump`/`Fall` blocks with at most four IR
statements and exactly one successor; copies are capped at 32 per function.
The pass uses terminator-complete analysis adjacency for classification but
the existing `duplicateRegionForEntries` machinery for transformation.
Predecessors inside the dispatch reach, predecessors downstream of the entry
(cycle/back-edge shapes), and other switch sources are declined. Unresolved
computed gotos veto because predecessorhood is incomplete. Pipeline order in
both emission paths is load-bearing: `splitJoinArmEntries` ->
`duplicateThreadedTails` -> `duplicateExternalArmEntryTails` ->
`splitIrreducibleEntries`. A resolved-switch pre-scan avoids even building
the analysis graph for the common no-switch function; this is a compile-time
guard only, not a semantic requirement.

Regression coverage: `tests/tests.cpp` `prsw` prunes unreachable padding for
a resolved compare-chain-style switch with empty `succ`, while `prcg` keeps
exactly the same block under an unresolved computed goto.
`tests/badedge_tests.cpp` fixture 14 (`externentrymerge`) pins clean outer
if/else output with no `goto L_`, three total copies of the shared tail after
threaded+external duplication, exactly one copy when the external pass runs
alone (the intra-switch predecessor is not external), and the unresolved
computed-goto veto.

Measured `_IO_new_file_fopen` effect in `algo_static_x64_O2`: compared with
the pre-prune baseline (882 body lines / 30.0 KiB / 87 ordinary gotos / 6
switches / zero indirect gotos), final output is 835 body lines / about
28.8 KiB / 58 ordinary gotos / 6 switches / zero indirect gotos. The ten
`goto L_427230` references are gone; `goto L_427233` rose from five to ten
because copied tails now name the true continuation directly rather than the
default-entry trampoline. Against the much older pre-threaded-tail frontier
(1,892 lines, 190 ordinary gotos), the same function is now less than half
the line count with 132 fewer ordinary gotos.

Broad real-binary quality measurement over all 93 realbench outputs (before
vs after these two passes): bytes 55,701,714 -> 55,660,653 (-41,061), lines
1,390,636 -> 1,389,038 (-1,598), ordinary label gotos 78,175 -> 77,672
(-503), label variety 47,783 -> 47,664 (-119), indirect `goto *` unchanged
at 1,503, switches unchanged at 108. x64 accounts for -23,994 bytes, -978
lines, and -381 ordinary gotos; rv64 accounts for -17,067 bytes, -620 lines,
and -122 ordinary gotos. aarch64 and rv32 outputs are byte-identical. Each
static x64 binary dropped 127 ordinary gotos, 326 lines, and 7,998 bytes;
`algo_static_rv64_O2` dropped 84 ordinary gotos and `hello/math` rv64
dropped 19 each. No measured per-file output regression.

Validation on 2026-12-15: full MSVC Release build; targeted 15/15 suite
including `dc_tests`, badedge/switch tests, and the 237 s `ir_difftest_x64`;
final fast CTest suite 278/278 in 314 s; targeted post-pre-scan suite
13/13; `_IO_new_file_fopen` output byte-identical across the no-op
compile-time pre-scan; and real_binary_benchmark passed twice, in 377 s
before the pre-scan and in 463 s on the final tree while overlapping the
fast suite. Both benchmark runs had 93/93 binaries, 9,792 functions,
zero decompiler-reported failures, zero hard failures, 93/93
syntax-clean outputs, and 93 truth rows. The final overlapped run's
reported total decompile wall was 440,591 ms versus 351,362 ms for the
first post-change run and 315,733 ms for the older artifact. Do not
treat those wall times as controlled performance measurements: outputs
show no adverse effect, `external-arm-tails` measured only 11 ms across
all 962 aarch64 functions and 0.607 ms for `_IO_new_file_fopen`, and
the runs shared the machine with different concurrent test loads.

Residual frontier correction: the remaining `_IO_new_file_fopen` gotos are
NOT primarily irreducible-loop entries. SCC analysis of the raw 145-block
CFG finds only cyclic SCCs of sizes 9 (the `,ccs=` scan loop around
0x4272e0), 5 (the 0x42703e/0x427041 epilogue loop), and 1 (a self-loop).
The mode-cascade subgraph is acyclic; its backward-in-layout edges are
jump-threaded DAG joins. `L_427233` is a true forward continuation that is
consumed before several scan-tail regions, so those later regions print
backward `goto L_427233` edges. Hot cascade entries (`L_4270f0`,
`L_427140`, `L_427190`, `L_4271e0`) are conditional/dispatch heads, not
small straight-line tails; copying only the head would trade one goto for
one or more gotos to already-consumed successors. The next useful work is
therefore join/region-ordering or a carefully bounded multi-block DAG
duplication strategy, not more one-block trampoline removal and not the
existing whole-loop irreducible splitter. Fully eliminating these shared
suffix gotos may require controlled duplication or introducing structured
guard state; naive unconditional duplication can explode the jump-threaded
cascade exponentially.


---

## Session arc: real-corpus switch recovery + output-volume compression (x64 static corpus)

### What landed (all committed, full validation)

1. **x86-64 PIC jump-table recovery** (`9dfe208`): two coupled root causes —
   guard normalization needed linear-decomposition equality proofs for rebased
   `sub $N; cmp $M` indices, and the movslq writeback-of-indexed-load idiom
   needed entry-block bare-register capture admission. `_dl_tunable_set_hwcaps`
   in `algo_static_x64_O2` now emits a structured 24-case switch. Details in
   BUG_FIXES.md #288.
2. **Dead lazy-flag-write sweep** (`f0e0667`): write-exact backward liveness
   over the 0x600..0x605 flag pseudo class, wired post-frame-recovery in both
   CLI pipelines. Corpus output -21.9%; details #289.
3. **Split-vector lane compression** (`e53996b`): `dc_v128`/`dc_vsplit128`
   demand helpers replace the shift/or reconstruction and braced vtmp block.
   Additional -14.1%; details #290.

Combined corpus measurement on `algo_static_x64_O2` (`--image --all`):
chars 9,806,400 → 6,716,448 (-31.5%), lines 202,405 → 159,889, flag writes
46k → 7.1k, zero old-shape vector ceremony. gcc -fsyntax-only clean on x64
and aarch64 corpora. Full ctest 285/285 for the first two commits;
emit/x64 subset 142/142 (incl. both x64 difftests) for the third.

### Falsified hypothesis — read before planning goto-reduction work

The strong form of "unresolved jump tables cause residual backward gotos"
is FALSE. Census before/after switch recovery on identical output: backward
gotos 7,876 → 7,878 (unchanged), and `_dl_tunable_set_hwcaps` specifically
went 133 → 135 backward gotos DESPITE its dispatch recovering. Backward
gotos are an independent loop-structuring failure.

Precise diagnosis of the dominant residual shape (the specimen's parse loop):
`L_41d9a0` is the loop head of a string-parse loop whose body contains the
recovered 24-case switch; 93 backward gotos target it — every case arm ends
`goto L_41d9a0` (continue-equivalent). The structurer cannot fold this because
`coneToJoin` in `emit_emit.cpp` blanket-vetoes inside a loop context
(`if (!ctx_.empty()) return false;` — documented as "advance()'s
break/continue/goto choice there is ambiguous under a switch arm"). The
`loopExact` mechanism already handles loop-ENTRY exits in loop context
(`continue` passes through switches in C, so those bind exactly), but loop
EXIT edges keep the veto because `break` inside a switch binds the switch,
not the loop. A correct fix likely needs either (a) cone admission in loop
context when all cone paths avoid loop-exit edges, or (b) labeled
break/continue emission — C has neither, so (a) plus goto-to-continuation
for the irreducible exits is the realistic path. This is the documented
hardest arc in the structurer; mis-structuring here silently corrupts
semantics. Treat with the same care as the multi-session switch arc.

### Remaining known unknowns

- A second unresolved dispatch shape remains in the specimen at 0x41d965:
  `movsxd rax,DWORD PTR [r10+rax*4]; add rax,r10; notrack jmp rax` where the
  table base `r10` is set UPSTREAM of the guard block — cross-block
  register-held table-base resolution, deeper than the movslq fix.
- Corpus backward-goto census post-all-fixes: 7,755-7,878 — the loop-context
  coneToJoin veto above is the dominant documented cause.
- vtmp compression is done; remaining volume is now dominated by genuine
  lane-tree decomposition (documented root cause: exactness rewrite of
  sub-128-bit lane writes), not print ceremony.

### Validation-environment note

`cmake --build` in build-rel requires vcvars first:
`cmd //c "call F:\VSBuildTools\VC\Auxiliary\Build\vcvars64.bat >nul 2>&1 && cmake --build . --config Release ..."`
— without it cl.exe runs but cannot find cstdint. Test binaries land in
`build-rel/*.exe` (NOT `Release/`); the decompiler binary is
`build-rel/riscv-decomp.exe`.


### Backward-goto corpus census (measured, post cone-admission arc)

Per-function census on `algo_static_x64_O2` after all structuring fixes
(7,608-7,611 residual backward gotos — the count is stable because these
are NOT loop-structuring failures in the classical sense):

- 81% of backward gotos sit in functions WITH recognized (and mostly
  structured) loops. They are **jump-threaded DAG joins**: acyclic shared
  tails laid out backward in memory by -O2 block reordering, plus
  mid-loop-entry edges (17 gotos into one loop latch in
  `_dl_relocate_object_no_relro`). They are not representable without
  either duplication or guard state — confirming the earlier
  `_IO_new_file_fopen` SCC analysis. The only real fix is bounded
  multi-block DAG duplication (documented explosion hazard) or
  region-ordering work.
- Irreducible multi-entry loops are a MINORITY class (e.g.
  `_dl_tunable_set_hwcaps`: 0 loops recognized, 35 Tarjan-filtered edges —
  the arm-end back edges themselves get filtered once mid-loop entries
  like `41d8ed -> 41d900` poison the reachunder walk).
- `__printf_fp_buffer_1_isra_0` shape: 141 backward gotos with ZERO bad
  edges and ZERO recognized loops — i.e. provably acyclic backward-in-layout
  jumps, pure jump-threading artifacts.
- The coneToJoin loop-context admission (`ac7bb6c`) fires correctly but is
  numerically marginal on -O2 corpus code (~114 changed lines) — its class
  is real but rare in optimized output. Do NOT expect further large wins
  from switch-arm structuring; the frontier is duplication/region-ordering.

Volume side, final arc totals on the same binary: 9,806,400 -> 6,716,448
chars (-31.5%): dead lazy-flag sweep -21.9% (`f0e0667`), lane-ceremony
compression additional -14.1% (`e53996b`). Residual composition is now
semantic content: 46% ordinary assignments, 14% vector lane decomposition
(real lane trees, not ceremony), 6.5% goto lines. Big-line pathology is
dead: 95.8%+ of bytes live in sub-800-char lines.

## probeRet single-line early accounting (VALIDATED)

`Structurer::probeRet` (src/emit/emit_emit.cpp) re-emits a candidate arm
region transactionally just to test whether it collapses to one
`return <expr>;` line — and ~91% of emitSeq entries on large static
binaries happen inside such doomed probes (rolled back). gprof showed
`stmtText` at ~36% of runtime almost entirely from this re-emission.

The `specLineProbe_`/`specLineCount_`/`specLineBad_` fields now track
line shape inside `line()`: once a probe emits a second line or a
non-`return ...;` first line it can never succeed, so `specLineBad_`
suppresses further `line()` output and `emitStmts` skips `stmtText`
(the dominant cost) for the rest of that probe.

**Invariants — do not "optimize" these away:**

- emitSeq/advance/emitCond/emitLoop/emitGuardedWhile/emitElseIf/
  tryGuardedCont must NOT early-return on `specLineBad_`. They keep
  walking so every emitSeq entry still decrements `specBudget_` and
  every control-flow decision is made on real IR state exactly as the
  unaborted probe would. Early-abort variants were tried and rejected:
  they conserve budget, which flips budget-bound structuring decisions
  downstream (observed: nested-ternary vs nested-if divergence on the
  600-block `check_branch_chain` fixture, ~220-line diffs on
  hello_static_x64_O2).
- `probeRet` saves/restores all three specLine fields around its
  `emitSeq`, and the three other transactional emitters (switch-arm
  duplication, `emitElseIf`, `tryGuardedCont`) restore
  `specLineCount_`/`specLineBad_` inside their `rollback()` lambdas —
  rolled-back speculative lines must not poison an enclosing probe's
  line count.
- Nested `probeRet` calls reset the window (`specLineProbe_=true,
  count=0, bad=false`) and see real appended output, so inner probes
  make identical accept/reject decisions.
- Verified: hello_static_x64_O2 output byte-identical, ~27-35% faster
  (44.7s -> 32.6s MSVC, 90.4s -> 59.0s WSL -pg build); rv64 identical;
  aarch64 identical modulo a pre-existing run-to-run nondeterminism in
  one condition expression (reproduces on the unpatched binary).


## ExprPtrSet visited-mark table in ir.cpp walkers (VALIDATED)

src/ir.cpp expr walkers (exprReadsRegImpl, collectReadsImpl,
collectExprImmsImpl) share an ExprPtrSet for cycle/de-dup marks instead of
std::unordered_set<const Expr*>: a 128-slot open-addressed linear-probe table
on the stack (golden-ratio hash of the pointer, 75% load factor) whose
occupancy is a 128-bit bitmap (only 16B initialized per call; slots stay
uninitialized). Past ~75% load entries migrate into a growable flat heap
table (power-of-two cap, linear probe) - NOT an unordered_set: large expr
DAGs are common enough on static binaries that unordered_set spill cost
~28M node inserts per hsx64_O2 run. Do NOT revert to per-call
unordered_set and do NOT shrink kCap below ~96 without re-measuring.
insert() returns true when newly inserted (replaces
!set.insert(p).second). Verified byte-identical output on
hello_static_x64_O2; 153/153 decompile/difftest/ir tests pass.

Expr also has explicit move ctor/assignment (moveFrom in ir.cpp): intern()
takes Expr by value and every factory passes std::move(node); without move
ops each intern paid a full copyFrom plus shared_ptr refcount churn on
lhs/rhs/selElse/args (~15M copies per hsx64_O2 run). moveFrom poisons the
source to Kind::Opaque so a reused husk cannot alias moved children.

std::function must not wrap hot recursive expr walkers: annotateSyscallArgCounts'
evalNr64 and ssaPropagateSweep's forwardLoads each paid a type-erased
dispatch per node visit (~30M calls each on hsx64_O2; their _M_manager
symbols were top-5 profile entries). evalNr64 is now the file-local
evalSyscallNr64(); forwardLoads is a plain auto lambda over
forwardLoadsWithFacts. When converting a recursive std::function lambda,
hoist it to a named function - auto lambdas cannot self-recurse by name.
