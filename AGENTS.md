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
