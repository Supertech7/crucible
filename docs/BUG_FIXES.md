# Notable bugs fixed

Defects caught and fixed across the development of `riscv-decomp` (features excluded). The latest session's bugs are grouped by subsystem first, followed by earlier sessions of the same project. See [README.md](README.md) for the project overview, architecture, and usage.

## Summary

| Session | High | Medium | Low | Total |
|---|---:|---:|---:|---:|
| [This session](#this-session) (`#1`–`#290`) | 62 | 126 | 102 | 290 |
| [Previous session](#previous-session) (`#5`–`#14`) | 2 | 5 | 3 | 10 |
| [Earlier sessions](#earlier-sessions) (`#15`–`#23`, bug groups) | 4 | 4 | 1 | 9 |
| **Combined total** | **68** | **135** | **106** | **309** |

> **Recurring defect class — implicit ABI-register reads:** Read-counting and scanning helpers repeatedly missed non-obvious register reads (`#4`, `#10`, `#11`, `#14`, `#29`, `#34`, `#63`, `#69`, `#70`, `#71`, Previous `#7`, Earlier `#15`, Earlier `#17`):
> - Bare `return` implicitly reads `a0`.
> - Tail calls and function-leaving `argCount`-marked `CondJump`s implicitly read `a0..a7` (and `Call` statements with `argCount > args.size()` implicitly read the uncovered tail argument slots).
> - `switchIndex` is a terminator expression.
>
> Any new pass that enumerates register reads must account for all of these read sites. Since `#69` the canonical implementations live in `collectStmtReadsAll`/`collectStmtDefs`/`collectTermReadsAll` (`ir.cpp`) — use them instead of hand-rolled scans.

## Table of Contents

- [This session](#this-session) (290 bugs)
  - [SSA, dataflow, and interprocedural analysis](#ssa-dataflow-and-interprocedural-analysis) (57)
  - [Type and pointer recovery](#type-and-pointer-recovery) (15)
  - [Control-flow structuring](#control-flow-structuring) (10)
  - [C emitter and formatting](#c-emitter-and-formatting) (35)
  - [Function discovery, ELF, and robustness](#function-discovery-elf-and-robustness) (150)
  - [DWARF debug info](#dwarf-debug-info) (15)
  - [Tests and harness](#tests-and-harness) (5)
  - [Stale test expectations](#stale-test-expectations)
- [Previous session](#previous-session) (10 bugs)
- [Earlier sessions](#earlier-sessions) (9 bug groups)

---

## This session

**287 bugs fixed** — the severity breakdown immediately below covers the
original `#1`–`#125` arc exactly; later arcs extended the same numbering
through `#287` (that extension is 31 High / 68 Medium / 63 Low):

**`#1`–`#125` arc: 125 bugs fixed**:
- **31 High** (`#3`, `#5`, `#6`, `#7`, `#8`, `#10`, `#11`, `#12`, `#13`, `#16`, `#55`, `#60`, `#61`, `#66`, `#67`, `#68`, `#70`, `#72`, `#82`, `#83`, `#95`, `#96`, `#98`, `#99`, `#100`, `#101`, `#106`, `#107`, `#108`, `#111`, `#112`)
- **57 Medium** — 19 latent/near-miss (`#4`, `#17`, `#18`, `#29`, `#65`, `#69`, `#71`, `#97`, `#102`, `#109`, `#114`, `#115`, `#116`, `#117`, `#119`, `#120`, `#121`, `#122`, `#123`), 8 feature-blocking/DWARF (`#14`, `#19`, `#20`, `#21`, `#22`, `#27`, `#75`, `#76`), 8 broken/invalid output (`#26`, `#30`, `#33`, `#51`, `#57`, `#90`, `#110`, `#113`), 13 missed optimization/recovery (`#31`, `#34`, `#35`, `#36`, `#39`, `#52`, `#58`, `#59`, `#62`, `#63`, `#73`, `#74`, `#104`), 1 test integrity (`#9`), 5 robustness (`#78`, `#79`, `#80`, `#103`, `#105`), 3 emitter soundness (`#84`, `#85`, `#86`)
- **37 Low** (`#1`, `#2`, `#15`, `#23`, `#24`, `#25`, `#28`, `#32`, `#37`, `#38`, `#40`, `#41`, `#42`, `#43`, `#44`, `#45`, `#46`, `#47`, `#48`, `#49`, `#50`, `#53`, `#54`, `#56`, `#64`, `#77`, `#81`, `#87`, `#88`, `#89`, `#91`, `#92`, `#93`, `#94`, `#118`, `#124`, `#125`)

<details>
<summary>Quick numerical index (#1–#125)</summary>

| # | Summary | Subsystem | Severity | Difficulty |
|---:|---|---|---|---|
| 1 | Void trailing-`return;` strip measured pointer size instead of string length | [C emitter](#c-emitter-and-formatting) | Low | Easy |
| 2 | `propagateEntryConsts` forward declarations caused ambiguous-overload build break | [SSA & analysis](#ssa-dataflow-and-interprocedural-analysis) | Low | Easy |
| 3 | `propagateEntryConsts` env chaining ignored `Call`/`Syscall` clobbers | [SSA & analysis](#ssa-dataflow-and-interprocedural-analysis) | **High** | Medium |
| 4 | Dead pure-call elimination missed implicit `TailCall`/`CondJump` ABI reads | [SSA & analysis](#ssa-dataflow-and-interprocedural-analysis) | Medium | Medium |
| 5 | Dropping `= 0` local initializer left live-in `s0` uninitialized (`keepslot`) | [C emitter](#c-emitter-and-formatting) | **High** | Easy |
| 6 | `exprIsI32`/`exprIsU32` cast elision dropped operator-precedence parentheses | [C emitter](#c-emitter-and-formatting) | **High** | Medium |
| 7 | Aggregate struct recovery emitted `(struct S_a0 *)(a0)->f_0` without outer parens | [C emitter](#c-emitter-and-formatting) | **High** | Easy |
| 8 | `emitSeq` consumed `for` pre-header even when `emitLoop` fell back to `while` | [Structuring](#control-flow-structuring) | **High** | Medium |
| 9 | Unnumbered CMake `PASS`/`FAIL_REGULAR_EXPRESSION` properties overwrote each other | [Tests](#tests-and-harness) | Medium | Medium |
| 10 | `foldReturnValues` folded self-ref `a0 = f(a0)` into `retVal` when assign survived | [SSA & analysis](#ssa-dataflow-and-interprocedural-analysis) | **High** | Medium |
| 11 | `countTermRegReads`/`liveOutSets` missed implicit terminator ABI reads | [SSA & analysis](#ssa-dataflow-and-interprocedural-analysis) | **High** | Medium |
| 12 | `knownArity` returned 0 for pass-through callees that never write arg regs | [SSA & analysis](#ssa-dataflow-and-interprocedural-analysis) | **High** | Medium |
| 13 | `constructSsa` placed no entry-block phi when entry was also a loop header | [SSA & analysis](#ssa-dataflow-and-interprocedural-analysis) | **High** | Medium |
| 14 | `inferRegTypes`/`liveOutSets` marked all `CondJump`s as reading `a0..aN` | [Type & pointer](#type-and-pointer-recovery) | Medium | Medium |
| 15 | Differential harness `sp` patch missed `uint8_t * sp = 0;` (`byteframe`) | [Tests](#tests-and-harness) | Low | Easy |
| 16 | `a0` pointer candidacy leaked into complex `retVal` return types | [Type & pointer](#type-and-pointer-recovery) | **High** | Medium |
| 17 | `returnTypeName` dropped `uint32_t` returns for complex `retVal` exprs | [Type & pointer](#type-and-pointer-recovery) | Medium | Easy |
| 18 | Indexed-address `*(p + i)` recognition misapplied to multi-byte accesses | [Type & pointer](#type-and-pointer-recovery) | Medium | Medium |
| 19 | DWARF5 CU-type check compared against `0` instead of `DW_UT_compile` (`1`) | [DWARF](#dwarf-debug-info) | Medium | Easy |
| 20 | DIE offsets recorded relative to CU content instead of CU header start | [DWARF](#dwarf-debug-info) | Medium | Medium |
| 21 | `typedef`/`const`/`volatile`/`restrict` resolution ignored `DW_AT_type` attr | [DWARF](#dwarf-debug-info) | Medium | Easy |
| 22 | Out-of-line inlined function copies skipped due to `DW_AT_abstract_origin` | [DWARF](#dwarf-debug-info) | Medium | Medium |
| 23 | `Structurer`-internal `ExprPrinter`s omitted `names_`/`slots_` arguments | [Structuring](#control-flow-structuring) | Low | Easy |
| 24 | `elemIndexOf` emitted redundant `i << 0` shift index | [C emitter](#c-emitter-and-formatting) | Low | Easy |
| 25 | Inferred `types_` disagreed with DWARF/`--type` pointer param overrides | [Type & pointer](#type-and-pointer-recovery) | Low | Easy |
| 26 | `stringLiteralText` fired in address position and on 1-char false positives | [C emitter](#c-emitter-and-formatting) | Medium | Easy |
| 27 | Unspecified argument eval order in `emplace_back(r.uleb(), r.uleb())` broke `.debug_line` | [DWARF](#dwarf-debug-info) | Medium | Easy |
| 28 | Synthetic `.debug_line` test section passed as `lineStrSec` instead of `lineSec` | [Tests](#tests-and-harness) | Low | Easy |
| 29 | `constructSsa` `stmtReads` missed implicit `Call` tail argument reads | [SSA & analysis](#ssa-dataflow-and-interprocedural-analysis) | Medium | Medium |
| 30 | Pointer+pointer arithmetic emitted invalid C (`a1 += a0`) | [C emitter](#c-emitter-and-formatting) | Medium | Medium |
| 31 | `recoverFrame` never fired on GCC `-O0` (`s0 = sp + k` frame-pointer aliases) | [SSA & analysis](#ssa-dataflow-and-interprocedural-analysis) | Medium | Hard |
| 32 | `splitRegVersions` left dead phi-merge edge copies and phantom params post-DCE | [SSA & analysis](#ssa-dataflow-and-interprocedural-analysis) | Low | Medium |
| 33 | Folded string-literal `retVal` (`return "hi"`) typed as `int32_t` | [Type & pointer](#type-and-pointer-recovery) | Medium | Medium |
| 34 | Bare `return` pinning prevented `splitRegVersions` on `a0 = *a0; ...; return` | [Type & pointer](#type-and-pointer-recovery) | Medium | Medium |
| 35 | Pointer-difference inference (`end - start`) and `operator[]` default-insertion demotion | [Type & pointer](#type-and-pointer-recovery) | Medium | Hard |
| 36 | Copy-source and derived-operand split eligibility (`collect` byte-walk idiom) | [Type & pointer](#type-and-pointer-recovery) | Medium | Hard |
| 37 | Element-width `effMask` lacked backward edge through `derivedTargets` | [Type & pointer](#type-and-pointer-recovery) | Low | Easy |
| 38 | Element-width `effMask` lacked forward-copy and `diffDeps`-partner edges | [Type & pointer](#type-and-pointer-recovery) | Low | Easy |
| 39 | Counter-vs-pointer register reuse (`str_len` typed as returning `uint8_t *`) | [Type & pointer](#type-and-pointer-recovery) | Medium | Medium |
| 40 | Pointer-typed destinations printed `(intptr_t)(name)` integer casts | [C emitter](#c-emitter-and-formatting) | Low | Easy |
| 41 | Loop-internal odd block laid out after exit fell back to `goto` (Collatz) | [Structuring](#control-flow-structuring) | Low | Medium |
| 42 | Redundant `else` wrappers around non-falling-through function remainders | [Structuring](#control-flow-structuring) | Low | Easy |
| 43 | Redundant same-address loads not deduplicated (`eliminateRedundantLoads`) | [SSA & analysis](#ssa-dataflow-and-interprocedural-analysis) | Low | Medium |
| 44 | Duplicate statement-free tail `return` blocks survived structuring | [SSA & analysis](#ssa-dataflow-and-interprocedural-analysis) | Low | Easy |
| 45 | Discovered string address returns (`str_XXXX`) typed as `int32_t` | [Type & pointer](#type-and-pointer-recovery) | Low | Easy |
| 46 | Single-block self-loops missed `do-while` recovery (`sum_idx`) | [Structuring](#control-flow-structuring) | Low | Easy |
| 47 | `splitRegVersions` left SSA-version noise (`coalescePseudoRegs` phase 1) | [SSA & analysis](#ssa-dataflow-and-interprocedural-analysis) | Low | Medium-hard |
| 48 | Split-condition `while` loops fell back to `while (1)` + nested `if`s (`zpend`) | [Structuring](#control-flow-structuring) | Low | Medium |
| 49 | `coalescePseudoRegs` left loop-carried phi-copy shadows (phase 2 dataflow) | [SSA & analysis](#ssa-dataflow-and-interprocedural-analysis) | Low | Hard |
| 50 | Byte-pointer differences printed with redundant `intptr_t` casts | [C emitter](#c-emitter-and-formatting) | Low | Easy |
| 51 | Indirect calls lost arguments on re-annotation and emitted `()` fn-ptr types | [SSA & analysis](#ssa-dataflow-and-interprocedural-analysis) | Medium | Medium |
| 52 | Signed-divide and multiply-by-constant idioms left as shift chains | [SSA & analysis](#ssa-dataflow-and-interprocedural-analysis) | Medium | Medium |
| 53 | Post-fixpoint SSA inlining re-materialized loads in branch conditions | [SSA & analysis](#ssa-dataflow-and-interprocedural-analysis) | Low | Easy |
| 54 | Uniform-width `STT_OBJECT` data emitted as `uint8_t` byte arrays | [C emitter](#c-emitter-and-formatting) | Low | Medium |
| 55 | Rotated `do-while` moved exit test after real body stmts (miscompile) | [Structuring](#control-flow-structuring) | **High** | Medium |
| 56 | Uniform-width objects always emitted signed `intN_t` | [C emitter](#c-emitter-and-formatting) | Low | Medium |
| 57 | Body call-site casts ignored `--type`/DWARF overrides | [Type & pointer](#type-and-pointer-recovery) | Medium | Easy |
| 58 | `CalleeTypes::info` analyzed a weaker pipeline than emission | [SSA & analysis](#ssa-dataflow-and-interprocedural-analysis) | Medium | Medium |
| 59 | Provably-constant indirect-call targets never resolved to direct calls | [SSA & analysis](#ssa-dataflow-and-interprocedural-analysis) | Medium | Medium |
| 60 | `foldTailCallArgs` substituted argument defs out of program order (miscompile) | [SSA & analysis](#ssa-dataflow-and-interprocedural-analysis) | **High** | Medium |
| 61 | `emitGuardedWhile` rotated exit test across header/body-path register defs (miscompile) | [Structuring](#control-flow-structuring) | **High** | Medium |
| 62 | `foldConstCalls` symbolic inlining ignored intervening read-register redefinitions | [SSA & analysis](#ssa-dataflow-and-interprocedural-analysis) | Medium | Medium |
| 63 | `foldConstCalls` observability scans missed implicit syscall/call ABI reads | [SSA & analysis](#ssa-dataflow-and-interprocedural-analysis) | Medium | Easy |
| 64 | Pointer compound-assign cast missed composite RHS (and needed parens) | [C emitter](#c-emitter-and-formatting) | Low | Easy |
| 65 | `--jobs` parallel build raced on the shared `dataRefs` map | [SSA & analysis](#ssa-dataflow-and-interprocedural-analysis) | Medium | Easy |
| 66 | Store-to-load forwarding kept facts a may-alias store should have killed | [SSA & analysis](#ssa-dataflow-and-interprocedural-analysis) | **High** | Medium |
| 67 | Wide-pointer `+`/`-` printed C element-scaled arithmetic (RV32 is byte offsets) | [C emitter](#c-emitter-and-formatting) | **High** | Medium |
| 68 | `evalLeafExprMB` path conditions skipped arg substitution — inlined callee read wrong register | [SSA & analysis](#ssa-dataflow-and-interprocedural-analysis) | **High** | Medium |
| 69 | SSA/emitter register scans missed implicit ABI reads/clobbers — centralized shared models | [SSA & analysis](#ssa-dataflow-and-interprocedural-analysis) | Medium | Medium |
| 70 | Versioned DCE treated syscall as producing `a0..a7`/`t0..t6` — deleted live assigns read after `ecall` | [SSA & analysis](#ssa-dataflow-and-interprocedural-analysis) | **High** | Medium |
| 71 | Four register scans missed implicit *statement* reads (syscall args, uncovered call slots) | [SSA & analysis](#ssa-dataflow-and-interprocedural-analysis) | Medium | Medium |
| 72 | `claimArms` computed-goto sweep overwrote other functions' claims mid-arm | [Discovery & ELF](#function-discovery-elf-and-robustness) | **High** | Medium |
| 73 | `resolveTarget` folded defs textually *after* the indirect jump | [Discovery & ELF](#function-discovery-elf-and-robustness) | Medium | Easy |
| 74 | PIC/PIE offset jump tables (`anchor + load(table+idx*4)`) unrecognized | [Discovery & ELF](#function-discovery-elf-and-robustness) | Medium | Medium |
| 75 | DWARF reader: overflow-prone `left()`, signed-shift UB, unbounded unit reads, indirect-form recursion, huge reserve | [DWARF](#dwarf-debug-info) | Medium | Medium |
| 76 | `DW_TAG_array_type` resolved element type from children instead of `DW_AT_type` | [DWARF](#dwarf-debug-info) | Medium | Easy |
| 77 | ELF/ELF-adjacent 32-bit range wraps, synthetic `?indirect?` id collisions, emulator/decoder robustness caps | [Discovery & ELF](#function-discovery-elf-and-robustness) | Low | Easy |
| 78 | Emulator per-region 64 MiB cap had no aggregate limit — many alloc sections could still OOM | [Discovery & ELF](#function-discovery-elf-and-robustness) | Medium | Easy |
| 79 | Synthetic `?indirect?` ids allocated before later real (unsymbolled) callees were known | [Discovery & ELF](#function-discovery-elf-and-robustness) | Medium | Medium |
| 80 | Function decode could read a 4-byte insn past the function extent / executable-section end | [Discovery & ELF](#function-discovery-elf-and-robustness) | Medium | Easy |
| 81 | CLI/output/interp/ELF robustness bundle (`--type` interior addrs, `--emulate` 8-arg path, DOT/JSON escaping, odd-PC/fence/mem-size, interior strings, raw >4 GiB, empty flag args) | [Discovery & ELF](#function-discovery-elf-and-robustness) | Low | Easy |
| 82 | `foldReturnValues` ignored intervening `Store` memory clobbers — `t=*p; *p=k; return t` returned new `*p` | [SSA & analysis](#ssa-dataflow-and-interprocedural-analysis) | **High** | Easy |
| 83 | Ternary `probeRet` consumed return regions without predecessor validation — dangling `goto` / wrong conditional return | [C emitter](#c-emitter-and-formatting) | **High** | Medium |
| 84 | Compound-assign `x += p` emitted for scalar dst / pointer rhs — invalid C | [C emitter](#c-emitter-and-formatting) | Medium | Easy |
| 85 | `for` structuring accepted non-canonical header/latch predecessors — `continue` skipped the step, `goto` re-ran init | [C emitter](#c-emitter-and-formatting) | Medium | Medium |
| 86 | `emitGuardedWhile` rotation ignored memory effects when the condition contains a `Load` | [C emitter](#c-emitter-and-formatting) | Medium | Easy |
| 87 | `frameSlotAddrName` fired inside scaled-index/index sub-expressions — `p + (&slot) * 4` invalid C | [C emitter](#c-emitter-and-formatting) | Low | Easy |
| 88 | Decoder/lifter robustness: reserved fence funct3, `auipc` 32-bit wrap, `jal`/`jalr` link & call-target sign-extension canonicalization | [Discovery & ELF](#function-discovery-elf-and-robustness) | Low | Easy |
| 89 | SSA phi args for unreachable predecessors aliased version 0 — an unrelated register's live-in | [SSA & analysis](#ssa-dataflow-and-interprocedural-analysis) | Low | Easy |
| 90 | `return f()` / `a0 = f()` emitted for proven-void callees across Call/TailCall/Jump/CondJump edges in both emitters | [C emitter](#c-emitter-and-formatting) | Medium | Medium |
| 91 | `emitProgram` externals scan checked only CondJump `target`, missing a `fallthrough` edge leaving the function — no prototype | [C emitter](#c-emitter-and-formatting) | Low | Easy |
| 92 | String-like `STT_OBJECT` without trailing NUL emitted `char name[size]` — literal's implicit NUL overflowed the array | [C emitter](#c-emitter-and-formatting) | Low | Easy |
| 93 | `markCallResults` treated `Syscall` as defs-only — missed `a0..a7` argument reads | [SSA & analysis](#ssa-dataflow-and-interprocedural-analysis) | Low | Easy |
| 94 | `eliminateCrossBlockCse` rewrote with a possibly-unconverged availability fixpoint | [SSA & analysis](#ssa-dataflow-and-interprocedural-analysis) | Low | Easy |
| 95 | Entry-block SSA phi dropped the virtual entry-edge copy — pseudo read `= 0` init on first iteration | [SSA & analysis](#ssa-dataflow-and-interprocedural-analysis) | **High** | Medium |
| 96 | SSA `allRegs` ignored `tailArgs`/implicit terminator reads — stale arch-reg reads after split | [SSA & analysis](#ssa-dataflow-and-interprocedural-analysis) | **High** | Easy |
| 97 | Null `Call` arg exprs not pinned as implicit `a0+j` reads during version splitting | [SSA & analysis](#ssa-dataflow-and-interprocedural-analysis) | Medium | Easy |
| 98 | `int - pointer` subtraction printed `i - p` — invalid C | [C emitter](#c-emitter-and-formatting) | **High** | Easy |
| 99 | Signed/equality comparisons mixing pointer and scalar operands printed `p < 5` — invalid C | [C emitter](#c-emitter-and-formatting) | **High** | Medium |
| 100 | Pointer-typed call arg into scalar callee param printed without a cast | [C emitter](#c-emitter-and-formatting) | **High** | Easy |
| 101 | Bare integer `Imm` could initialize a pointer-typed local (`T * p = 0x2000`) | [C emitter](#c-emitter-and-formatting) | **High** | Easy |
| 102 | `pseudoFor` 6-bit base packing collided for frame-slot/CSE pseudo-regs ≥ 64 | [SSA & analysis](#ssa-dataflow-and-interprocedural-analysis) | Medium | Medium |
| 103 | DWARF struct-member offsets/names corrupted packed-struct decls (`_pad_-N`, giant arrays, dup names) | [DWARF](#dwarf-debug-info) | Medium | Medium |
| 104 | `recoverSwitches` printed stale switch-index exprs — no freshness check def→dispatch | [SSA & analysis](#ssa-dataflow-and-interprocedural-analysis) | Medium | Medium |
| 105 | `.debug_line` `line_range=0` → integer division by zero in line state machine | [DWARF](#dwarf-debug-info) | Medium | Easy |
| 106 | `transferFacts` killed only `a0` on `Call` — caller-saved facts survived, branches folded stale | [SSA & analysis](#ssa-dataflow-and-interprocedural-analysis) | **High** | Easy |
| 107 | `edgeFacts` emitted contradictory `Eq`/`Ne` facts for switch successors shared by multiple cases | [SSA & analysis](#ssa-dataflow-and-interprocedural-analysis) | **High** | Medium |
| 108 | Duplicate switch-case targets: inline body consumed block without `blockPos_`, later `goto` dangled | [Structuring](#control-flow-structuring) | **High** | Medium |
| 109 | `recoverFrame` closed-pair sweep missed implicit reads (`tailArgs`, `Syscall`, uncovered `Call` slots, leaving `CondJump`s) | [SSA & analysis](#ssa-dataflow-and-interprocedural-analysis) | Medium | Medium |
| 110 | Indirect-call synthesized prototype typed params `int32_t` for composite pointer args | [C emitter](#c-emitter-and-formatting) | Medium | Easy |
| 111 | `splitRegVersions` never pinned `Syscall` implicit reads; `Call` pin skipped `argCount < 0` | [SSA & analysis](#ssa-dataflow-and-interprocedural-analysis) | **High** | Medium |
| 112 | `inferRegTypes` `storeReads` let bare-reg store values count as pointer-compatible (`*p = p`) | [Type recovery](#type-and-pointer-recovery) | **High** | Easy |
| 113 | Byte-index operand of `*(p + i)` could infer pointer-typed (`p[i]` with `i: T *`) | [Type recovery](#type-and-pointer-recovery) | Medium | Easy |
| 114 | Fall-off-function `Fall` lacked implicit `a0` read in all analysis models — normalized to bare `Return` at lift | [Discovery](#function-discovery-elf-and-robustness) | Medium | Medium |
| 115 | `foldConstCalls` dead-call elim dropped possibly-`Load` arg exprs (no `pureArgs` guard) | [SSA & analysis](#ssa-dataflow-and-interprocedural-analysis) | Medium | Easy |
| 116 | `recoverArithIdioms` backward sweep missed implicit stmt reads; over-erased `ra` on `Syscall` | [SSA & analysis](#ssa-dataflow-and-interprocedural-analysis) | Medium | Easy |
| 117 | `forwardStoresAcrossBlocks` fixpoint: no convergence bail before rewrite | [SSA & analysis](#ssa-dataflow-and-interprocedural-analysis) | Medium | Easy |
| 118 | Store-to-load forwarding skipped `term.tailArgs` in both phases | [SSA & analysis](#ssa-dataflow-and-interprocedural-analysis) | Low | Easy |
| 119 | `annotateCallArgs` reset `cur=-1` after `Syscall` (a0 holds ecall result) — under-annotated args | [SSA & analysis](#ssa-dataflow-and-interprocedural-analysis) | Medium | Easy |
| 120 | `immText` printed `INT32_MIN` as `-0x80000000` (unsigned C literal) | [C emitter](#c-emitter-and-formatting) | Medium | Easy |
| 121 | `exprPrintsPtr(Sub)` said `int - ptr` prints pointer-typed; printer emits integer | [C emitter](#c-emitter-and-formatting) | Medium | Easy |
| 122 | `Select` printing: `cond ? ptr : int` arms had no cast reconciliation | [C emitter](#c-emitter-and-formatting) | Medium | Easy |
| 123 | Index/scale subexprs could print pointer-typed → `p[q]` invalid C | [C emitter](#c-emitter-and-formatting) | Medium | Easy |
| 124 | DWARF names could collide with generated `tmp_`/`local_`/`<reg>_<seq>` pseudo-names | [DWARF](#dwarf-debug-info) | Low | Easy |
| 125 | `isParam` FrameSlots sharing `paramIndex` emitted duplicate `type name;` | [DWARF](#dwarf-debug-info) | Low | Easy |

</details>

---

### SSA, dataflow, and interprocedural analysis

#### #2: `propagateEntryConsts` forward-declaration namespace ambiguity
**Severity:** Low (build) · **Difficulty:** Easy

- **Problem:** Forward declarations for `propagateEntryConsts` were placed at `dc::` scope while `evalConst`, `replaceStmtRegRead`, and `replaceTermRegRead` live in `dc::{anonymous}`, turning every call site into an ambiguous-overload build error.
- **Fix:** Declared the pass inside `namespace {}` and defined it after `evalConst` in the same anonymous block.

#### #3: `propagateEntryConsts` ignored `Call`/`Syscall` clobbers
**Severity:** High (latent miscompile) · **Difficulty:** Medium

- **Problem:** Environment chaining in `propagateEntryConsts` ignored clobbers: `t1 = 1; call f(); t2 = t1 + 1` would have evaluated `t2` as `1 + 1` using a stale constant. Caught in pre-commit review.
- **Fix:** Erased caller-saved environment entries at every `Call` and `Syscall` statement during the entry scan.

#### #4: Dead pure-call elimination missed implicit ABI reads
**Severity:** Medium (latent miscompile) · **Difficulty:** Medium

- **Problem:** A `TailCall` with empty `tailArgs` and a function-leaving `CondJump` consume `a0..a7` without explicit expressions visible to `countTermRegReads`, so dead pure-call elimination could have erased a call while its callee-written argument register was still needed.
- **Fix:** Flagged `implicitArgs` and rejected `a0..a7` destinations when present.

#### #10: `foldReturnValues` double-evaluated self-referential `a0 = f(a0)`
**Severity:** High (miscompile) · **Difficulty:** Medium *(reasoning about which `a0` version `retVal`'s expression binds to)*

- **Problem:** `foldReturnValues` folded a self-referential `a0 = f(a0)` definition into `retVal` even when later `a0` reads forced the assignment to survive. The folded expression then read the *post-assign* local, double-evaluating `f` (`ustash` emitted `return (a0 >> 1)` where the machine returns the already-shifted `a0`). Caught by the `ustash` fixture.
- **Fix:** Refused the fold whenever the folded value reads `a0` and the assignment must survive.

#### #11: `countTermRegReads`/`liveOutSets` blind to implicit terminator reads
**Severity:** High (miscompile) · **Difficulty:** Medium *(same blind-spot class as Previous `#7` and Earlier `#15`, in the read-counting helpers)*

- **Problem:** `countTermRegReads` and `liveOutSets` ignored implicit terminator reads — bare `return` reads `a0`, and tail calls / `argCount`-marked `CondJump`s read `a0..a7`. As a result, `inlineSelfRefAssigns` inlined `a0 = a0 >> 1` into a store use and erased the assignment while the implicit `return a0` still needed it (`ustash` returned the unshifted param).
- **Fix:** Taught the read-counting helpers themselves to count implicit terminator reads (previously guarded only locally inside `foldConstCalls`).

#### #12: `knownArity` returned 0 for pass-through callees
**Severity:** High (miscompile) · **Difficulty:** Medium *(recognizing that arity itself is interprocedural for pass-through callees)*

- **Problem:** `knownArity` computed a callee's arity via `annotateCallArgs` + `analyzeSignature` on a fresh function while skipping the `knownArity` refinement loop. Because `annotateCallArgs` derives `argCount` from the highest argument register *written*, a pass-through callee that never writes its argument registers (params flow straight into its own call) reported arity 0, causing callers to emit `f()` with dropped arguments (`deepustash` → `return midustash();`). Caught by the two-hop fixture.
- **Fix:** Extracted `refineCallArgCounts` (recursive, with an in-progress sentinel for cyclic call graphs) and ran it inside `knownArity` before `analyzeSignature`.

#### #13: `constructSsa` missed entry-block phis when entry is a loop header
**Severity:** High (miscompile — silently wrong loop) · **Difficulty:** Medium *(recognizing that the entry edge is not a CFG predecessor and dominance-frontier placement cannot see it)*

- **Problem:** `constructSsa` never placed a phi at the entry block because the entry edge is not a CFG predecessor. When the entry block was also a loop header (a function whose first instruction is inside the loop), the back-edge definition had no phi merging it with the live-in value; reads resolved to the stale live-in version and version-precise DCE erased the back-edge def entirely (`zmem`'s `a1 += 1` vanished, emitting an infinite/wrong `while (*a1) { *a1 = 0; }`).
- **Fix:** Placed an entry phi for every register defined in a block that can reach entry, allocating `pred.size() + 1` argument slots pre-filled with the live-in version (real predecessors overwrite their slots during renaming; the unmatched virtual-entry slot preserves the live-in value).

#### #29: `constructSsa` `stmtReads` missed implicit `Call` tail argument reads
**Severity:** Medium (latent miscompile) · **Difficulty:** Medium *(same implicit-ABI-read blind-spot class; aligning statement-level and terminator-level read models)*

- **Problem:** `constructSsa`'s `stmtReads` modeled `Call` argument reads using only the explicit `args` expressions. When `argCount` marks more ABI slots than `args` covers, the missing tail slots still read `a0..aN` implicitly (matching `callText` and `analyzeSignature`), leaving those reads with no `readVersion` entry. A version split or propagation keyed on `readVersion` could rename the defining register while the call still observed the stale ABI register.
- **Fix:** Inserted `A0 + j` reads for slots `[args.size(), min(argCount, 8))`, matching terminator-side handling.

#### #31: `recoverFrame` never fired on GCC `-O0` frame-pointer code
**Severity:** Medium (missed optimization on all `-O0` code) · **Difficulty:** Hard *(alias reasoning across five phases plus a subtle value-vs-address distinction)*

- **Problem:** On GCC `-O0` binaries (`f0.elf`), the frame-pointer setup `s0 = sp + 32` counted as a non-slot `sp` read, locals used `s0 - N` addresses that `spOffsetOf` could not match, and narrow (`uint8_t`) slot accesses tripped the `width != 4` bail — leaving raw `s0 - N` derefs plus `ra`/`sp`/`s0` noise.
- **Fix:**
  1. Added a discovery pre-pass proving `fp = entry_sp + k` aliases (single entry-block setup, restore loads allowed, other defs reject).
  2. Added `fpOffsetOf` address matching and width-aware slot bookkeeping (narrow fp accesses stay raw so access width survives in the deref).
  3. Exempted the fp-setup assignment during validation and added a rewrite substituting every fp read with `sp + fpOff` so the alias register disappears.
- **Self-caught during implementation:** The use-before-setup scan initially flagged the prologue's `*(sp + 24) = s0` callee-save (a bare register *value* read, not an fp-relative access) and erased every candidate; narrowed the check to flag only fp-shaped expressions in address position.

#### #32: `splitRegVersions` left dead phi-merge edge copies post-DCE
**Severity:** Low (dead code + phantom params) · **Difficulty:** Medium *(recognizing the pass-ordering gap where a producer runs after the last DCE)*

- **Problem:** `splitRegVersions` materializes phi-merge edge copies (`p = q`) *after* the last DCE pass ran, so merges whose pseudo result is never read survived as dead assignments. `real.elf`'s `main` kept a phantom `int32_t a5` param (fed only by a dead `a5_5 = a5` copy) plus unread `a5_5`/`a5_3` assignments, and `f0.elf`'s `collect` kept `a5_3 = (int32_t)(intptr_t)(a5_1)` in the loop.
- **Fix:** Added a fixpoint sweep inside `splitRegVersions` that removes assignments to `0x2000+` pseudo-registers with no reads (keeping impure values, since loads may observe stores), cascading through chained dead versions. `main` emits `main(void)` again.
- **Test:** Pinned by `testSplitRegVersionsDeadMerge`.

#### #43: Redundant same-address loads were never deduplicated
**Severity:** Low (missed optimization — output was correct, just re-read memory) · **Difficulty:** Medium *(pass ordering vs SSA substitution and positional register semantics)*

- **Problem:** Only store→load forwarding existed, so `d = *A; ...; e = *A` emitted two memory reads (`f0.elf`'s `fill` loop read `sp[-21]` twice per iteration).
- **Fix:** Added `eliminateRedundantLoads`, an intra-block pass that records whole-value loads (`d = *A` only; `x = *p + 1` never claims `x` holds `*p`) keyed on `(address expr, width, sign extension)`, rewrites later matching loads to the earlier destination, and kills facts on any store/call/syscall, on redefinition of the fact's destination, or on redefinition of any register read by the address expression.
- **Pass ordering note:** Must run *before* `constructSsa` in `simplifyFunctionOnce` — placing it after `substituteSsa` re-materialized `Reg(t0)` over the `*a1` the inliner had just substituted (caught by the `return *a1 + 1` inlining unit test). Single-use first loads still fold back through the inliner (a wash), while multi-use destinations now keep a single load.
- **Test:** Pinned by `testRedundantLoadElim` (dedup to one `Load`; store barrier keeps two).

#### #44: Duplicate tail-return blocks survived structuring
**Severity:** Low (output cosmetics — duplicated tail) · **Difficulty:** Easy *(classic tail merging over already-explicit CFG edges)*

- **Problem:** `collatz_steps` and `str_len` (`rt`/`real` `.elf`) emitted `if (a4 != 1) { while (1) { ... } return a0; } return a0;` because the guarded body's exit and the unguarded path each had their own statement-free `return a0` block.
- **Fix:** Added `mergeIdenticalReturns` in `simplifyFunctionOnce`: statement-free `Return` blocks with identical `retVal` expressions (or both bare) are tail-merged by retargeting later blocks' `Jump`/`CondJump` predecessors to the earliest match (`term.target`/`fallthrough` addresses plus `succ` IDs; `Fall` successors are positional and `IndirectJump` arms are skipped, so merges are partial but always sound). The loop break now exits to the same return block as the guard's else path, collapsing to `if (a4 != 1) { while (1) { ... } } return a0;`.
- **Test:** Pinned by `testMergeIdenticalReturns` (synthetic 4-block CFG; asserts exactly one `return a0;`).

#### #47: `splitRegVersions` left SSA-version noise (`coalescePseudoRegs` phase 1)
**Severity:** Low (output cosmetics — SSA version noise; semantics were already correct) · **Difficulty:** Medium-hard *(statement-granular liveness and interference reasoning; deliberately conservative — non-interference only, no optimistic coalescing)*

- **Problem:** Every split version of a dual-use register got its own `0x2000+` pseudo, materializing loop phis as copy chains (`collect` emitted `a0_0`/`a0_1`/`a0_2` + `a5_0`/`a5_1`/`a5_2` with `a0_2 = a0_1; a5_2 = a5_1` latch copies feeding `a0_1 = a0_2 + x`).
- **Fix:** Added `coalescePseudoRegs`, a conservative SSA-destruction coalescer run only when the split is kept (both `emitFunction` and `emitProgram` sites):
  1. Computes pseudo-only liveness at statement granularity and builds an interference graph (two versions interfere iff simultaneously live at some program point).
  2. Groups versions by `(architectural base, recovered type name)` — missing type-map entries are never merged so pointer and scalar versions cannot fuse.
  3. Greedily colors each group, renames non-interfering members to the lowest canonical ID, and drops collapsed `r = r` self-assigns.
  4. Only attempts pseudo↔pseudo merges — architectural registers keep their names for implicit ABI reads and `a0..a7` call clobbers.
- **Result & test:** `fs.elf`'s `collect` dropped from 6 pseudo-regs to 2 (`for (a1 += (intptr_t)a0, a5_0 = a0; a5_0 != a1; a0_0 = a0_0 + a4 & 255) { a4 = *a5_0; a5_0 += 1; }`); `f1`/`q2`/`str_len` partially coalesced (co-live copy shadows addressed in `#49`). Pinned by `testCoalescePseudoRegs` (disjoint-life merge + interfering-pair control).

#### #49: `coalescePseudoRegs` left loop-carried phi-copy shadows (phase 2)
**Severity:** Low (output cosmetics — SSA copy noise; semantics were already correct) · **Difficulty:** Hard *(inventing a merged-cell value-tracking analysis proving read equivalence under a single shared storage)*

- **Problem:** Versions that interfere *only through their own copies* (`f1`/`q2`/`str_len`'s `a0_2 = a0_0` / `a0_0 = a0_2 + x` pattern) could never merge under phase 1's non-interference rule because each copy keeps both versions simultaneously live.
- **Fix:** Added a phase-2 copy-pair coalescer inside `coalescePseudoRegs`:
  1. For each same-`(base, type)` pair, runs `pseudoPairMergeSafe` — a four-state greatest-fixpoint forward dataflow (`PairState` tracking what the merged cell provably holds: `Eq`, `A`, `B`, or `Unk`, joined by keeping only states every predecessor agrees on, with `Eq` absorbing into the concrete state).
  2. Verifies every read of either member observes the value the merged cell holds (reading `A` requires `A|Eq`, reading `B` requires `B|Eq`; cross copies `A = B`/`B = A` re-establish `Eq`, other single-member defs pin to that member, `X = X` self-assigns are exempt).
  3. Renames safe pairs onto one member and drops collapsed self-assigns, merging one pair per round (up to 32 rounds), re-analyzing the mutated IR each round.
- **Result & test:** `f1.collect` collapsed from 4 pseudo-regs with latch copies to a single clean `do { a5_0 += 1; a0_0 = a0_0 + a5_0[-1] & 255; } while` loop; `q2.collect` and `str_len` similarly collapsed to one version per value. Pinned by two new `testCoalescePseudoRegs` cases (f1-shaped loop merges to one pseudo; unsafe `P1 = 1; P2 = 2` pair stays split).

#### #51: Indirect calls lost arguments on re-annotation and emitted `()` function-pointer types
**Severity:** Medium (invalid output — a call argument and parameter silently dropped) · **Difficulty:** Medium *(tracing the annotate/DCE/resize interaction across repeated `prepareCalls` runs)*

- **Problem:** `sample`/`stripped` `.elf`'s `icall` (`int icall(int (*fn)(int), int x) { return fn(x); }`) emitted `int32_t icall(int32_t a0) { return ((int32_t (*)())(intptr_t)(a0))(); }` — both the `a1` parameter and call argument vanished.
- **Root cause:** `annotateCallArgs` was not idempotent. Pass 1 recorded `argCount = 1` and materialized `args[0]`; once the explicit arg expression covered the implicit ABI read, DCE removed the `a0 = x` setup assign. Pass 2 re-annotated, saw no argument-register writes, and reset `argCount = 0`, causing `refineCallArgCounts` to resize `args` to 0. Direct calls survived because `knownArity` restores the callee's arity, whereas indirect calls (`jalr` through a register) have no callee to query.
- **Fix:**
  1. Made `argCount` monotone in `annotateCallArgs` (`max(prev, cur + 1)`) for `Call` statements and `TailCall`/`CondJump`/`Jump` terminators so materialized counts lock in.
  2. Fixed a second latent defect exposed by differential recompilation: indirect function-pointer types spelled `()`, which GCC reads as `(void)` so `fn(a1)` failed to compile. Indirect-call types now spell `argCount` parameters (`int32_t` default, preserving pointer type for bare pointer-register arguments).
- **Result & test:** `icall` now emits `int32_t icall(int32_t a0, int32_t a1) { return ((int32_t (*)(int32_t))(intptr_t)(a0))(a1); }`. Pinned by `testAnnotateCallArgsIdempotent` (annotate → simulated post-materialization DCE → re-annotate preserves `argCount = 1` and `args.size() = 1`).

#### #52: Signed-divide and multiply-by-constant idioms left as shift chains
**Severity:** Medium (missed recovery — correct but unreadable output) · **Difficulty:** Medium *(ordering after canonicalizing expression builders and SSA-destruction rebuilds)*

- **Problem:** `real.elf`'s `collatz_steps` emitted `(a4 + ((a4 >> 31) & 1)) >> 1` and `(a4 << 1) + a4 + 1` — GCC's signed `x / 2` and `x * 3 + 1` sequences that no pass folded back into division/multiplication.
- **Root cause:** `Expr::makeBin` *canonicalizes* `Div`/`Rem` by powers of two into shift+bias sequences at construction time (`foldPow2DivRem` re-folds only the exact canonical shape), and every later pass (`splitRegVersions`, `coalescePseudoRegs`, CSE) rebuilds expressions through `makeBin`, so any early fold was silently undone. The split-temp form (bias computed in the unique predecessor block, `>> 1` in the use block) was additionally invisible to a same-block matcher.
- **Fix:** Added `recoverArithIdioms` (`passes.cpp`, declared in `passes.hpp`), invoked from `emitFunction` after split/coalesce — the last point before emission — so nothing rebuilds expressions afterward:
  1. `(x << k) + x` → raw `x * (2^k + 1)` (Collatz's `* 3`).
  2. Signed divide-by-`2^k` recovered from both the masked `((x >> 31) & (2^k-1))` and unmasked `srli` bias forms, plus split-temp variants where the bias `Add` is defined in the same block or the use block's unique predecessor — guarded by a per-statement redefinition scan (`safeDefUse`) so a clobbered operand blocks the fold.
  3. Recovered `Div`/`Mul` nodes are built with shallow `Expr` copies rather than `makeBin`, preserving the raw node against re-canonicalization (recursive rewrites must not route through `makeBin`).
  4. A backward dead-definition sweep (seeded by `liveOutSets` plus the same implicit ABI reads it models — bare `return` → `a0`, function-leaving tail/cond branches → `a0..a{argCount-1}`) removes orphaned temps. Candidates are pseudo-registers plus the specific architectural temps `splitDivX` consumed (tracked in an `orphans` set) — a general arch-reg DCE was tried and rejected because earlier passes deliberately keep dead arch assigns that tests pin; call statements undo caller-saved defs before adding argument reads so call-fed values stay live.
- **Result & test:** `collatz_steps` now emits `a5_0 = a4 * 3 + 1; ... a4 = a5_0 / 2;` / `a4 = a4 / 2;`, and `sdiv` still emits `return a0 / 8 + a0 % 8;` (the raw-node rebuild fix caught a regression where rewrites re-canonicalized existing `/8`/`%8` back to shifts). Pinned by `testRecoverArithIdioms` (direct masked form, `*3` form, unique-predecessor architectural temp + orphan sweep, and an unsafe-redefinition control).

#### #53: Post-fixpoint SSA inlining re-materialized loads in branch conditions
**Severity:** Low (output cosmetics — the load was correct, just duplicated) · **Difficulty:** Easy *(one extra pass invocation)*

- **Problem:** `str_len` (`t`/`real`/`rt` `.elf`) emitted `a5 = a4[a0_0]; } while (a4[a0_0]);` — the do-while condition re-loaded the address the preceding assign had just loaded into `a5`, even though the machine code has a single `lbu`.
- **Root cause:** `eliminateRedundantLoads` runs inside `simplifyFunctionOnce` *before* `constructSsa`/`substituteSsa` on purpose (so the inliner sees deduplicated loads). But `substituteSsa` then inlines the single-use impure load into the terminator condition — an expression-only rewrite that does not shrink the statement count, so the simplify fixpoint (`while stmt count shrinks`, max 4 rounds) never runs another dedup pass. The dead `a5 =` assign survived because impure `Load` defs are exempt from the version-precise dead-def sweep and register-level DCE keeps every def of a register that is read anywhere.
- **Fix:** One final `eliminateRedundantLoads(fn)` call at the end of `simplifyFunction`, after `inlineSelfRefAssigns` — folds the re-materialized condition load back to its defining register (`while (a5)`). Semantics-preserving: same address/width/sign-extension with no intervening store/call.
- **Test:** `testRedundantLoadElim` gained the faithful str_len shape (entry guard + self-loop whose latch condition re-loads the just-assigned address); asserts the condition contains no `Load` and exactly two loads remain program-wide.

#### #57: Body call-site casts ignored `--type`/DWARF overrides
**Severity:** Medium (invalid output under explicit overrides — call args cast to inferred types that disagree with the emitted prototypes) · **Difficulty:** Easy *(one missing field assignment)*

- **Problem:** `emitProgram` configured its `callTypes` cache with `typeOverrides` (so prototypes, `callReturns`/`callParams` feedback, and interprocedural analysis honored `--type`), but `Emitter`'s own `calleeTypes_` — used by `callText`/`indirectCallText` when printing arguments inside function bodies — was a fresh `CalleeTypes` whose `overrides` pointer was never set. A callee whose signature was pinned by `--type ustash=uint32_t(uint32_t,uint8_t *)` emitted the prototype with `uint8_t *` yet callers still cast arguments using the *inferred* `int32_t *` type.
- **Fix:** `Emitter`'s constructor now assigns `calleeTypes_.overrides = typeOverrides` (`emit.cpp`), so body call-site casts use the same override table as prototypes and `CalleeTypes::info`.
- **Result & test:** `--type ustash=uint32_t(uint32_t,uint8_t*)` on `sample.elf` now emits `ustash(a0, (uint8_t *)(a1));` matching the `uint32_t ustash(uint32_t a0, uint8_t * a1)` prototype (previously `(int32_t *)(a1)`).

#### #58: `CalleeTypes::info` analyzed a weaker pipeline than emission
**Severity:** Medium (latent signature inconsistency — callee analysis could infer different param/return types than the emitted body/prototype whenever the split/coalesce/idiom stages change type evidence) · **Difficulty:** Medium *(aligning two divergent pass pipelines behind one shared helper)*

- **Problem:** `emitProgram`/`emitFunction` run `prepareCalls` → `simplifyFunction` → `foldConstDataLoads` → `recoverFrame` → `eliminateCommonSubexprs` → `eliminateCrossBlockCse` → `foldTailCallArgs` → interprocedural feedback → the speculative `splitRegVersions` gate → final `inferRegTypes`. `CalleeTypes::info` stopped after `prepareCalls`/`simplifyFunction`/`foldConstDataLoads`/`recoverFrame`, then ran its own unsplit `inferRegTypes` — so a callee whose signature only becomes pointer-correct after SSA-version splitting (dual-use registers, loop-carried copies) reported weaker types to callers, and `callReturns`/`callParams` feedback propagated the disagreement.
- **Fix:** Extracted the duplicated split gate into `speculativeSplitRegVersions` (`emit.cpp`) — probe `inferRegTypes` for pointer-blocked regs, split only when the pointer-type count improves (with the bogus-pointer-return tiebreak), then `coalescePseudoRegs` — and call it from all three sites. `CalleeTypes::info` now also runs `eliminateCommonSubexprs`, `eliminateCrossBlockCse`, and `foldTailCallArgs` before the recursive feedback and the shared split gate, matching the emission pipeline up to signature analysis. Recursion safety is unchanged (`active` set returns the static unknown `Info` on cycles).
- **Result & test:** No fixture currently has an in-binary caller of a split-dependent callee, so the fix is latent-hardening; verified empirically that all 135 ctest cases (including differential and stripped parity) are unchanged, and `--type` override propagation (#57) now reaches both paths.

#### #59: Provably-constant indirect-call targets never resolved to direct calls
**Severity:** Medium (missed recovery — `jalr` through a register holding a known function address kept the guessed indirect signature and `?indirect?` call-graph edge instead of the callee's real one) · **Difficulty:** Medium *(interprocedural must-constant analysis over the register IR)*

- **Problem:** `icall`-style functions (`int icall(int (*fn)(int), int x) { return fn(x); }`) legitimately stay indirect, but many binaries also contain `lui`/`auipc`+`jalr` sequences whose target register is provably one executable address on every path (function-pointer constants, switch-like dispatch through a fixed target). Those emitted `(*(int32_t (*)(...))(intptr_t)(t0))(...)` with guessed `int32_t` signature and no call-graph edge, losing arity, argument typing, and callee feedback.
- **Fix:** New `resolveIndirectCallTargets(Function&, const ElfFile&)` pass (`passes.cpp`) — a forward must-available-constants analysis: predecessor environments are met by keeping only identical register constants, assignments evaluate through `evalConst`, calls clear caller-saved registers, syscalls clear the modeled clobbers, `x0` stays 0. A `Call` whose callee is a `Reg` holding a constant that `ElfFile::isExecutableAddress` accepts is rewritten to `Expr::makeImm(addr)` — data constants are rejected so pointer values never become calls. Wired before `prepareCalls`/`simplifyFunction` in the main call-graph path, both parallel and serial function preparation, and `CalleeTypes::info`, so resolved targets get direct-call arity, signatures, and graph edges everywhere.
- **Result & test:** New `ipcall` fixture (`t0 = &max; jalr ra, t0`) now emits `return max(a0, 7)` and the call graph shows `ipcall -> max`; unresolved `icall` stays indirect. `decompile_ipcall` ctest pins the resolved form.

#### #60: `foldTailCallArgs` substituted argument-register defs out of program order (miscompile)
**Severity:** **High** (silent wrong result — argument expressions read later-folded registers' *new* values instead of the machine's old ones) · **Difficulty:** Medium *(position-aware resolution through the fold window)*

- **Problem:** The pass collected the trailing `a0..aN` assign run into a flat `def` map, then `resolveRegExprs` substituted recursively by register name with no notion of statement position. For `a0 = a1 + 1; a1 = 5; tailcall g` the machine computes `a0` from the *old* `a1`, but resolution spliced in `5` and emitted `g(6, 5)` instead of `g(old_a1 + 1, 5)`. Compilers emit exactly this shape when an argument depends on a later argument register.
- **Fix:** Arguments now resolve only against defs positioned *before* their own assign in the run (ordered walk); a candidate whose resolved expression still reads a register defined inside the fold window is poisoned and the fold bails conservatively. Cyclic defs (`a0 = a1; a1 = a0`) bail via the same mechanism.
- **Result & test:** `testFoldTailCallArgs` gained the out-of-order case (`a0 = a1 + 1` before `a1 = 5` must not fold to `g(6, 5)`) and the safe-order control (`a1 = 5` first may fold).

#### #62: `foldConstCalls` symbolic inlining ignored intervening read-register redefinitions
**Severity:** Medium (miscompile, narrow window — same-block call→use with a redefinition of a register inside the inlined argument expression) · **Difficulty:** Medium *(read-stability scan between call and use)*

- **Problem:** Symbolic inlining (`evalLeafExpr`/`evalLeafExprMB`) embeds the caller's *argument expressions* — which may read live registers — at each `a0` use site, but those expressions observed their values at the *call* site. The intervening-statement scan only rejected `a0` redefinitions, calls, and syscalls; an assign redefining e.g. `t0` between `call leaf(t0)` and `return a0` let `return (t0 + 1)` observe the new `t0` for both reads.
- **Fix:** After `folded` is computed, `collectReads` gathers its register reads and any `Assign` to one of them between the call and the use blocks the fold (`passes.cpp`).
- **Result & test:** `testFoldConstCalls` gained the redef case (`call leaf(t0,t1); t0 = 99; return a0` keeps the call) and an unrelated-redef control (still folds to `return t0 + t1`).

#### #63: `foldConstCalls` observability scans missed implicit syscall/call ABI reads
**Severity:** Medium (narrow miscompile — dead pure leaf writing an `a`-register later consumed implicitly) · **Difficulty:** Easy *(one shared helper)*

- **Problem:** Both `dstsOk` scans used `countStmtRegReads`, which returns 0 for `Syscall` and counts only explicit `args` for `Call` — missing (a) a syscall's implicit `a0..a7` argument reads and (b) a `Call` with `argCount > args.size()` implicitly reading uncovered argument slots (the same gap class as #4/#11/#29). A dead pure leaf whose destinations included such a register could be erased while a following `ecall` or under-filled call still consumed the stale value.
- **Fix:** New `stmtImplicitRegRead` (`passes.cpp`) models syscall `a0..a7` reads and uncovered call argument slots; both observability scans consult it alongside `countStmtRegReads`.
- **Result & test:** Covered by the existing `testFoldConstCalls` matrix; no fixture regressed.

#### #65: `--jobs` parallel build raced on the shared `dataRefs` map
**Severity:** Medium (latent crash/corruption under `--jobs`; output was already proven identical) · **Difficulty:** Easy *(same per-result merge pattern `objAccesses` already used)*

- **Problem:** The worker lambda wrote `dc::collectFunctionImms(*fn, dataRefs[fn->address])` directly into the shared `std::unordered_map` — concurrent `operator[]` insertions from multiple threads are a data race (rehash invalidates buckets; distinct keys do not make it safe). `objAccesses` had already been moved to per-`BuiltFunction` storage merged after `join()`; `dataRefs` was missed.
- **Fix:** `BuiltFunction` gained an `imms` set filled by each worker via `collectFunctionImms`; the post-join merge loop unions it into `dataRefs[fn.address]` serially (union rather than overwrite, matching the serial path's accumulate-into-same-key semantics for duplicate addresses).
- **Test:** `parallel_all` (`check_parallel.py`) exercises `--jobs 4`/`--jobs 0` end-to-end; audited the worker body for other shared mutable state — `results` is per-index, `progress` is mutex-guarded, `elf` accessors are const, `dataRefs` was the only unsynchronized map write.

#### #66: Store-to-load forwarding kept facts a may-alias store should have killed
**Severity:** High (miscompile — forwards a stale stored value when two address expressions alias at runtime) · **Difficulty:** Medium *(alias reasoning over syntactic address roots)*

- **Problem:** `applyStoreFact` (`passes.cpp`) only invalidated existing `MemFact`s whose address root was `sameExpr`-equal to the new store's root (with same-root byte-range splitting). A store through a *different* root — `*a0 = 7; *a1 = 9; return *a0` — left the `a0` fact alive, so the final load forwarded `7` even though `a1` may equal `a0` at runtime and the machine would observe `9`.
- **Fix:** Non-matching roots now go through `storeFactDisjoint`: a fact survives only when both roots are absolute `Imm` addresses whose byte ranges provably do not overlap; every other pairing may alias and is killed before the new fact is recorded. Same-root split/prefix-suffix logic is unchanged, and calls/syscalls still clear all facts.
- **Test:** `testStoreLoadForwarding` gained three cases — the may-alias kill (`*a0`/`*a1` stays a `Load`), disjoint absolute addresses still forwarding (`0x2000` fact survives a `0x3000` store), and overlapping absolute addresses killing (`0x2002` halfword store invalidates the `0x2000` word fact). Fixture `aliasst` (`make_fixture.py`: `*a0 = 7; gvar = 9; return *a0`) pins `return *a0` via `decompile_aliasst` — before the fix the load folded to `7`.

#### #68: `evalLeafExprMB` path conditions skipped argument substitution (miscompile)
**Severity:** High (miscompile — inlined callee's branch condition read the caller's register instead of the call argument) · **Difficulty:** Medium *(one missed `substRegEnv` site in a path-exploration evaluator)*

- **Problem:** `evalLeafExprMB` (`passes.cpp`) substitutes callee registers with caller argument expressions via `substRegEnv` for statement values and `retVal`, but pushed `b.term.cond` **raw** into the path condition (`withCond`/`negatePathCond`). For a multi-block callee like `max` (`a0 < a1 ? a1 : a0`), inlining `max(a0, 7)` produced `a0 >= a1 ? a0 : 7` — the Select's condition kept callee register `a1` while the branches were substituted. The stray `a1` read then surfaced as a phantom second parameter in the caller's signature and compared against the caller's `a1` instead of the constant `7`.
- **Fix:** The `CondJump` arm now runs `cond = substRegEnv(b.term.cond, env)` first (with the same `exprCost` bound as statement values) and uses the substituted condition for the constant-prune check, both `emit` path conditions, and `negatePathCond`. Constant-folded conditions now also prune more often (a reg→`Imm` env entry makes the substituted cond an `Imm`).
- **Test:** `testFoldConstCalls` gained a symbolic-argument diamond case — `max(a0, 7)` inlined into a caller passing its own `a0` asserts the folded `Select` contains no `a1` register read anywhere, contains `Imm 7` in the condition, and emits `a0 >= 7 ? a0 : 7`. Caught by scanning `--all` output on `sample.elf`: `ipcall` emitted `a0 >= a1 ? a0 : 7` with a phantom `a1` param before the fix.

#### #69: SSA and emitter register scans missed implicit ABI reads/clobbers
**Severity:** Medium (latent soundness gaps — no observed miscompile, but three independent hand-rolled models each omitted a subset of ABI semantics) · **Difficulty:** Medium *(centralizing three subtly different models behind shared helpers)*

- **Problem:** A read-only audit found three sites still using incomplete register models after `#58`/`#63` had fixed the others:
  1. `ssa.cpp`'s local `stmtReads`/`stmtDefs` counted only explicit expression operands — `Syscall` statements (which read `a0..a7` and clobber `a0..a7` + `t0..t6`) and `Call` statements with `argCount > args.size()` or null arg slots (which implicitly read uncovered `aN` slots) were invisible to SSA construction's use/def chains.
  2. `emit.cpp::planForInits` used expression-only `collectStmtReads` and treated `Call`/`Syscall` as writing only `a0..a7`, so its declaration-init planning could move an initializer across an implicit read or miss a clobber.
  3. `emit.cpp::foldEntryConstInits` likewise marked only `a0..a7` clobbered by calls/syscalls, missing `t0..t6` (and `ra`/`t0..t2` for calls via `isCallerSaved`), so an entry-constant fold could propagate a value across a register the machine had clobbered.
- **Fix:** Added shared ABI-complete helpers in `ir.cpp`/`ir.hpp` — `collectStmtReadsAll` (explicit reads + syscall `a0..a7` + implicit/null call arg slots), `collectStmtDefs` (`Assign` dst; `Call` → all `isCallerSaved` regs; `Syscall` → `a0..a7` + `t0..t6`), and `collectTermReadsAll` (explicit terminator reads + bare-return `a0`, tail-call and function-leaving-`CondJump` `a0..aN`, gated by a `condJumpLeavesFunction` flag computed from internal block starts). Rewired `ssa.cpp`'s local wrappers and terminator scan, `emit.cpp::planForInits` (with a block-start set for the leaving-branch check), and `emit.cpp::foldEntryConstInits` to use them. `collectStmtReads` remains for intentionally expression-only/pseudo-register-scoped sites.
- **Test:** New `testAbiReadWriteModels` unit test pins all helper semantics — syscall `a0..a7` reads, `argCount=3`/1-arg call reading `a1`/`a2`, null-slot reads, full call/syscall clobber sets (incl. `t0..t6`, excl. `s`-regs/`ra` for syscalls), bare-return `a0`, known-arity tail-call reads, and the internal-vs-leaving `CondJump` distinction. Full suite: 138/138 including differential; zero output drift.

#### #70: Versioned DCE treated `ecall` as producing `a0..a7`/`t0..t6` — deleted assigns read after the syscall (miscompile)
**Severity:** High (miscompile — a live register definition is erased while a later read still observes it) · **Difficulty:** Medium *(the clobber-read resolution fast-path over-approximated which registers a syscall "produces")*

- **Problem:** In the version-precise dead-definition sweep, reads resolving to a call/syscall *clobber version* are resolved to the latest earlier `Assign` (emitted-C locals survive calls). A fast-path short-circuited this for every register the clobber "produces": `Call`→`a0`, `Syscall`→`a0..a7` **and** `t0..t6`. Only `a0` actually receives a result (call return / ecall result); `a1..a7`/`t0..t6` keep their earlier values on real hardware and in the emitted C. So `a1 = a0 * 2; ecall; return a1` deleted `a1 = a0 * 2` — `return a1` then read the stale parameter.
- **Fix:** Narrowed the fast-path to `reg == rv::A0` for both `Call` and `Syscall`; all other clobbered registers fall through to the earlier-`Assign` scan, which counts the reaching def's version and keeps it alive.
- **Test:** `testSelfRefInline` gained a syscall case (`a0 = a0 + 1; a1 = a0 * 2; ecall; return a1`) asserting both assigns survive `simplifyFunction`. Before the fix the versioned sweep erased both.

#### #71: Four register scans missed implicit *statement* reads
**Severity:** Medium (latent miscompile — defs feeding syscall arguments or uncovered call slots could be deleted or folded away) · **Difficulty:** Medium *(same implicit-ABI class as `#69`, one level down: per-version use counting)*

- **Problem:** `#69` centralized ABI-complete *set* models, but four sites still under-counted reads:
  1. **Register-level DCE `used` set** used expression-only `collectStmtReads` — a def read *only* by a syscall (`a0..a7`) or an uncovered/null call arg slot looked dead and was erased while `callText`/the ABI still consumed the register.
  2. **`liveOutSets`** modeled Call/Syscall defs but not their implicit reads — post-clobber liveness under-approximated, letting `inlineSelfRefAssigns` treat a register as not-live-out when a syscall arg read observed it.
  3. **`countStmtUses`** (SSA version use counts, feeding `substituteSsa` gating and the versioned DCE) counted zero reads for `Syscall` and only explicit `args` exprs for `Call` — uncovered slots and null entries were invisible, so a version feeding only implicit reads got `vcounts == 0` and was swept.
  4. **`inlineSelfRefAssigns`** counted uses with `countStmtRegReads`/`countTermRegReads` but never `stmtImplicitRegRead`, and its use-location scan cannot substitute into implicit slots anyway — a self-ref def with one explicit use plus an implicit reader would be folded and erased, leaving the implicit reader stale. Terminator implicit reads (bare `return` `a0`, unfolded tail-call args) had the same hole: `replaceTermRegRead` cannot rewrite them.
- **Fix:** (1) `used` now collects via `collectStmtReadsAll`; (2) `liveOutSets` collects statement reads via `collectStmtReadsAll` before applying defs; (3) `countStmtUses` resolves implicit reads through `readVersion` with the same clobber/unresolved accounting as `bumpImplicit`; (4) `inlineSelfRefAssigns` forces `uses = 2` (skip) on any `stmtImplicitRegRead` encountered before version death, and skips terminator folds whose only read is implicit (`explicitReads == 0`).
- **Test:** `testSelfRefInline` gained three cases — syscall implicit read, uncovered call arg slot (`argCount=2`, one explicit arg), and implicit tail-call args — each asserting the self-ref def survives. `testAbiReadWriteModels` continues to pin the shared helpers.

#### #82: `foldReturnValues` ignored intervening `Store` memory clobbers (miscompile)
**Severity:** High (miscompile — returned the post-store value) · **Difficulty:** Easy *(one purity gate)*

- **Problem:** `foldReturnValues` moves `a0 = <expr>` into `Terminator::retVal`, re-evaluating the expression at the `return`. Its forward hazard scan rejected register redefinitions and later `a0` reads but never checked `Store` statements — `a0 = *p; *p = k; return` folded to `return *p`, which observes the NEW `*p`. `forwardStoresAcrossBlocks` could then forward the store, printing `return k`.
- **Fix:** Track `storeBetween` in the forward scan; when set and `!isPure(value)` (any `Load` inside), bail out — the assign stays and the return keeps implicit `return a0`. Pure values are unaffected by stores.
- **Test:** `testReturnValueFolding` gained the load-then-store case (asserts `retVal == nullptr` and the `a0 = Load` assign survives) plus a pure-value control that still folds.

#### #89: SSA phi args for unreachable predecessors aliased version 0
**Severity:** Low (latent wrong-version read) · **Difficulty:** Easy

- **Problem:** `constructSsa` sized `phiArgs` with `0` fill — version id 0 is the live-in version of whichever register iterated `allRegs` first, not necessarily this phi's register. A predecessor unreachable from the entry is never visited during dominator-tree renaming, so its slot stayed `0` — an unrelated register's live-in version.
- **Fix:** Pre-fill `phiArgs` with `liveIn[r]` (this register's own live-in), matching the entry-phi convention.
- **Test:** Suite green; unreachable-pred phis are rare (requires an edge from dead code into a merge), but the fill is now correct by construction.

#### #93: `markCallResults` modeled `Syscall` as defs-only — missed the `a0..a7` argument reads
**Severity:** Low (latent — syscalls emit as opaque `/* ecall */` comments so no observable miscompile today) · **Difficulty:** Easy

- **Problem:** The canonical models (`collectStmtReadsAll`/`collectStmtDefs`) treat `Syscall` as reading `a0..a7` and defining `a0..a7`+`t0..t6`, but `markCallResults`' forward use/def pass contributed defs only, and its backward walk erased `a0..a7` with no read revival. A value live only into an ecall argument was marked dead — `resultUsed`/liveness disagreed with the ABI model. No emitted-C defect results today because syscall emission is an opaque comment, but the asymmetry would silently drop argument producers if syscall args are ever modeled.
- **Fix:** Forward pass adds `addArgReads(8, use[i])` for `Syscall`; backward walk re-inserts `a0..a7` into `live` after erasing the clobber set (defs kill, reads revive), matching the canonical read/def split.
- **Test:** Suite green with zero drift — confirms no existing fixture depended on the dead-read behavior.

#### #94: `eliminateCrossBlockCse` rewrote with a possibly-unconverged availability fixpoint
**Severity:** Low (latent miscompile on pathological CFGs) · **Difficulty:** Easy

- **Problem:** The cross-block CSE availability analysis iterates a must-fixpoint capped at 32 rounds, then unconditionally ran the rewrite pass over `in[]`/`out[]`. Per-slot bindings can cycle (`-1 → r1 → r2 → -1`) on irreducible/deep CFGs, so a non-converged state can leave a block's `in` set holding a binding that no longer reflects all-paths agreement — `xcseRewrite` would then substitute a register that does not provably hold the candidate value on every incoming path.
- **Fix:** After the iteration loop, `if (changed) return;` — a still-changing fixpoint means the cap was hit; skip the rewrite entirely (conservative: no CSE rather than unsound CSE).
- **Test:** Suite green with zero drift — all fixture CFGs converge well under the cap.

#### #95: Entry-block SSA phi lost the virtual entry-edge copy (miscompile)
**Severity:** High · **Difficulty:** Medium

- **Problem:** `constructSsa` gives an entry-block phi `pred.size() + 1` `phiArgs` slots — real predecessors plus a virtual function-entry edge pre-filled with the live-in version. `splitRegVersions` emitted copies only for `min(phiArgs.size(), realPreds)` slots, so the entry-edge argument was never materialized: a blocked dual-use register whose entry phi mixes the live-in arch version with a latch pseudo read the pseudo uninitialized (`= 0` local init) on the first iteration.
- **Fix:** When `pb == fn.entry` and `phiArgs.size() == realPreds + 1`, the extra slot's resolved source is collected into `entryCopies` and inserted as `target = src` at the head of the entry block — deferred until after the stmt-index-based rewrite passes so no lookup shifts.
- **Test:** Suite green; requires entry-is-loop-header + blocked dual-use register.

#### #96: SSA `allRegs` ignored `Terminator::tailArgs` and other implicit terminator reads
**Severity:** High (narrow) · **Difficulty:** Easy

- **Problem:** The `allRegs` scan read only `cond`/`targetExpr`/`switchIndex`/`retVal` plus bare-return `a0` — missing `tailArgs` exprs, implicit tail-call arg slots, function-leaving `CondJump` arg reads, and fall-off-end `a0`. A register read *only* through those sites got no version stack, so `splitRegVersions` rewrote its defs to pseudo-registers while the implicit read still observed the stale architectural register.
- **Fix:** Replaced the hand-rolled scan with `collectTermReadsAll(term, reads, condLeaves)` (the canonical ABI-complete model), hoisting `termBlockStarts` earlier; removed the now-dead `readsOf` helper.
- **Test:** Suite green; latent unless a dual-use reg appears solely in folded tail args.

#### #97: Implicit null `Call` arg slots not pinned during version splitting
**Severity:** Medium (latent — needs `args[j] == nullptr` entries) · **Difficulty:** Easy

- **Problem:** The canonical model treats `args[j] == nullptr` inside `args.size()` as an implicit `a0+j` read, but `splitRegVersions`' pin computation used `have = min(args.size(), argCount)` — only slots *beyond* the vector were pinned, so a null entry's version could become a pseudo while the call still implicitly read physical `a1`.
- **Fix:** Both pin loops now use the canonical condition `j >= args.size() || !args[j]` for `j < min(argCount, 8)`.
- **Test:** Suite green.

#### #104: `recoverSwitches` printed stale switch-index expressions — no freshness check between def and dispatch
**Severity:** Medium (latent miscompile) · **Difficulty:** Medium *(audit finding; both recovery paths)*

- **Problem:** Both switch-recovery paths substitute a def-expression into `term.switchIndex`, which the emitter prints at the *terminator* — but nothing verified the expression still holds that value there. `tryAffineSwitch` resolved `idx` through same-block assigns (`t0 = *p & 3` → `switch ((*p) & 3)` re-reads `*p` after an intervening `*p = 9` store, or after a leaf reg is redefined); the table path substituted a guard-block assign (`t0 = a0 - 5` → `switch (a0 - 5)`) with the whole guard-tail + dispatch-block window unchecked. A `Load` inside the index or any redefined leaf produced a switch dispatching on the wrong value.
- **Fix:** New `switchIndexFresh` helper requires the index expr to be `isPure` (no `Load`/`Opaque`), scans the window for `Assign` stmts defining any leaf reg (window *includes* the def stmt so self-referential `t = t & 3` is caught), and rejects `Call`/`Syscall` clobbering caller-saved leaves. `defs` now records each reg's last assign statement index; `tryAffineSwitch` tracks `idxDefIdx`/`targetDefIdx` (idx-chain preferred, target-chain for already-inlined subexprs); the table path tracks `indexGuardIdx` for guard substitutions and applies the two-window check (guard tail + entire dispatch block). Bare-reg indices evaluated at the terminator are trivially fresh and skip the check.
- **Test:** Suite green with zero drift — all existing switch fixtures' indices were already fresh; the hazard needs an intervening redef/store in the dispatch window.

#### #106: `foldPathConditions`' `transferFacts` killed only `a0` on `Call` — stale register facts folded branches
**Severity:** High (miscompile) · **Difficulty:** Easy *(audit finding)*

- **Problem:** The path-sensitive fact transfer treated `StmtKind::Call` as defining only `a0` (`kill(rv::A0)`), while every other consumer (`collectStmtDefs`, SSA, liveness, `propagateEntryConsts`) models a call as clobbering all `isCallerSaved` registers. Facts like `Eq(a1,5)` survived across a `Call`, so `evalRegCmp` returned a definite verdict and `foldPathConditions` rewrote the `CondJump` to an unconditional `Jump` — wrong whenever the callee clobbered `a1`.
- **Fix:** The `Call` arm now kills every `isCallerSaved(r)` for `r < 32`, matching the canonical def model. (`Syscall` already killed `a0..a7`+`t0..t6`.) `evalLocalBoolDef`'s intervening-`Call` check — which only tested `reads.count(a0)` — was widened the same way: any caller-saved read between the boolean def and the terminator now vetoes the fold (previously masked by the fact-kill, now defense-in-depth).
- **Test:** Suite green with zero drift.

#### #107: `edgeFacts` emitted contradictory switch-edge facts for shared successors
**Severity:** High (miscompile) · **Difficulty:** Medium *(audit finding)*

- **Problem:** For a recovered `switch`, `edgeFacts` emitted one `Eq(r, v)` fact per case value targeting the successor and `Ne(r, v)` for *all* cases when the default also targeted it. Two unsound shapes: (a) several cases sharing one target block produced multiple `Eq` facts and `evalRegCmp` returns on the first — `if (r == 1)` folded false on a path where `r == 1` reaches the block; (b) a case target equal to `switchDefault` produced self-contradictory `Eq`+`Ne` facts.
- **Fix:** Case values are partitioned by successor. Default→succ emits `Ne` only for case values leading *elsewhere* (edge = matching cases ∪ non-case values); cases-only→succ emits a single `Eq` only when exactly one case value targets it — a multi-value disjunction is inexpressible in `RegFacts` and now emits no facts; duplicate case values bail entirely.
- **Test:** Suite green with zero drift.

#### #102: `pseudoFor` base packing collided for non-architectural registers ≥ 64
**Severity:** Medium (latent miscompile) · **Difficulty:** Medium

- **Problem:** `pseudoFor` encodes `0x2000 + (seq << 6) + orig` assuming `orig < 64`, but `ptrBlocked` admitted any reg `< 0x2000` — frame-slot pseudos (`local_N` = 0x100+) and CSE temps (`tmp_N` = 0x1000+) could be split-worthy. `pseudoFor(0x110)` = `0x2110` collides with `pseudoFor(16)` seq 4 — two unrelated SSA values sharing one emitted local.
- **Fix:** `ptrBlocked` admission restricted to architectural registers (`r < 32`) in both loops — pseudo/frame/CSE temporaries never need version splitting.
- **Test:** Suite green.

#### #109: `recoverFrame` phase-4 closed-pair sweep missed implicit register reads
**Severity:** Medium (latent miscompile) · **Difficulty:** Medium *(audit finding)*

- **Problem:** The closed save/restore-pair elimination verified only *explicit* expression reads of slot `S` and partner register `R`. It never checked `term.tailArgs`, `StmtKind::Syscall`'s implicit `a0..a7` reads, uncovered `Call` argument slots (`argCount` tail / null arg exprs), bare-`return` `a0`, or function-leaving `CondJump` implicit arg reads. With `R ∈ {a0..a7}` and any of those present, the "closed" verdict could hold while a real implicit read observed `R`/`S` — and the sweep then dropped every `dst==S || dst==R` assign, losing the value those reads needed.
- **Fix:** `Call` now checks uncovered arg slots against `R`/`S` (mirroring `collectStmtReadsAll`), `Syscall` vetoes when `R`/`S ∈ a0..a7`, and the terminator check was replaced by `collectTermReadsAll` with a per-block `condJumpLeavesFunction` test (block-start set), covering `tailArgs`, bare-return `a0`, and tail/leaving-branch arg slots.
- **Test:** Suite green with zero drift.

#### #111: `splitRegVersions` never pinned `Syscall` implicit reads; `Call` pinning skipped `argCount < 0`
**Severity:** High (miscompile) · **Difficulty:** Medium *(audit finding)*

- **Problem:** `constructSsa` records `a0..a7` reads for `StmtKind::Syscall` via `collectStmtReadsAll`, but `splitRegVersions`' pin computation had no `Syscall` case — a blocked architectural reg whose reaching version was consumed by `ecall` could be renamed to a `0x2000+` pseudo while the syscall kept reading the physical register. The `Call` pin also skipped `argCount < 0` entirely and resolved implicit slots at `termIdx` (where `constructSsa` never records stmt reads — dead lookups).
- **Fix:** Per-statement pin resolution (`pinStmtImplicit`) now covers `Syscall` `a0..a7` and `Call` uncovered/null slots at the stmt's own SSA index, using the canonical count (`argCount >= 0 ? min(argCount,8) : args.size()`). The dead termIdx `Call` collection was removed.
- **Test:** Suite green with zero drift.

#### #115: `foldConstCalls` dead-call elimination dropped possibly-`Load` argument exprs
**Severity:** Medium (latent) · **Difficulty:** Easy *(audit finding)*

- **Problem:** The `!call.resultUsed` path called `evalLeafExpr` and erased the call without the `pureArgs` check the symbolic path requires. Erasing the call discards `call.args` wholesale — an argument containing `Load` loses its memory read. The codebase's load model is inconsistent (DCE deletes dead loads but `evalLeafCall` rejects trapping callees), so this is only a defect if load reads are observable.
- **Fix:** The dead path now requires every `call.args[i]` to be `isPure` before erasure, matching the symbolic path — conservative regardless of the trapping model.
- **Test:** Suite green with zero drift.

#### #116: `recoverArithIdioms` backward dead-def sweep missed implicit statement reads
**Severity:** Medium (latent miscompile) · **Difficulty:** Easy *(audit finding)*

- **Problem:** The backward liveness sweep added only explicit `callee`/`args` reads for `Call` and *no* reads for `Syscall`, while erasing all caller-saved defs for both. An orphan arch temp (`a0..a7`) whose only later use was an implicit call-arg slot or syscall arg could have its pure def erased. It also over-erased `ra` on `Syscall` (syscalls don't define `ra`).
- **Fix:** The `Call`/`Syscall` arms now use `collectStmtDefs` + `collectStmtReadsAll` — canonical clobber sets and ABI-complete reads in the correct defs-then-reads order.
- **Test:** Suite green with zero drift.

#### #117: `forwardStoresAcrossBlocks` fixpoint had no convergence bail
**Severity:** Medium (latent miscompile) · **Difficulty:** Easy *(audit finding; same class as `#94`)*

- **Problem:** The cross-block store-to-load forwarding must-analysis capped at 256 iterations but ran the rewrite unconditionally afterward. On a non-converged fixpoint, `inFacts`/`outFacts` are not valid must-analysis results — a fact could be forwarded on a path where the store never executed.
- **Fix:** Track the loop's `changed` flag; if the cap was hit without convergence, return before rewriting.
- **Test:** Suite green with zero drift.

#### #118: Store-to-load forwarding skipped `term.tailArgs` in both phases
**Severity:** Low (missed optimization only — output stayed correct) · **Difficulty:** Easy *(audit finding)*

- **Problem:** Both the intra-block pass (`simplifyFunctionOnce`) and the cross-block pass (`forwardStoresAcrossBlocks`) forwarded `cond`/`targetExpr`/`switchIndex`/`retVal` but not `tailArgs`, so `Load`s inside folded tail-call argument exprs were never replaced by their stored values.
- **Fix:** Both phases now run `forwardLoads`/`forwardLoadsWithFacts` + `substituteSsa` over `block.term.tailArgs`.
- **Test:** Suite green with zero drift.

#### #119: `annotateCallArgs` reset `cur = -1` after `Syscall` but `cur = 0` after `Call`
**Severity:** Medium (latent — could under-annotate arg materialization) · **Difficulty:** Easy *(audit finding)*

- **Problem:** `ecall` produces a result in `a0` (per the canonical def model), yet `Syscall` reset the arg-write state to `-1` ("nothing written") while `Call` used `0` ("a0 holds the return value"). `-1` is the unsafe direction for this monotone analysis — a call or function-leaving terminator following a syscall could get `argCount` one too small and drop argument setup.
- **Fix:** `Syscall` now sets `cur = 0`, matching `Call` (`ebreak` clobbers `a0` too, so `0` is conservative-correct for both).
- **Test:** Suite green with zero drift.

#### #126: `detectSretReturn` `same`/`derived` sets were path-insensitive
**Severity:** High (wrong signature on conditional pointer copies) · **Difficulty:** Medium *(audit finding; required entry-block dominance reasoning)*

- **Problem:** `same`/`derived` membership was computed over *all* definitions of a register with no path sensitivity. `if (c) a1 = a0; ...; return a1` qualified `a1` as "same as a0" even though on the `!c` path `a1` holds its incoming (non-`a0`) value — the function was misclassified as an sret wrapper and emitted `void f(T *sret, ...)` returning through the wrong pointer.
- **Fix:** `entryOk[d]` now requires *every* definition of `d` to sit in the entry block (which dominates all returns), and `derived` additionally requires *all* defs to be address-shaped. Conditional copies live in non-entry blocks and are rejected.
- **Test:** Suite green with zero drift; `testSretDetection` negatives extended by the fixture audit.

#### #127: `detectVarArgs` fired on ordinary `sp + i` stack indexing
**Severity:** Medium (false `...` prototypes) · **Difficulty:** Medium *(audit finding; needed a memory-derived-operand signal)*

- **Problem:** Once ≥4 argument registers spilled consecutively, any two-register frame address (`sp + i`, `fp + j`) or self-stepping frame pointer counted as a "va_list walk" — ordinary stack arrays in variadic-looking prologues produced `...` signatures.
- **Fix:** Added a `loadRegs` fixpoint (registers whose defs transitively contain a `Load`) and `readsLoadDerived`; all three walk triggers (`computedFrame`, two-register `checkAddr`, self-step) now require a memory-derived operand — matching real `va_arg`, which loads `gp_offset`/`overflow_arg_area` from the va_list struct. `testVarArgsDetection`'s fixture was updated to model the field load.
- **Test:** Suite green with zero drift.

#### #128: `hasArgSaveRun` let conflicting-offset saves pick a run member by iteration order
**Severity:** Low · **Difficulty:** Easy *(audit finding)*

- **Problem:** `byReg[idx]` kept the *first* offset seen for each argument register; a register spilled at two different offsets (reused/aliased slots) contributed whichever offset happened to be stored first, which could join or break a consecutive run non-deterministically relative to evidence quality.
- **Fix:** Registers with conflicting offsets are dropped from `byReg` entirely — ambiguous evidence cannot manufacture a save-area run.
- **Test:** Suite green with zero drift.

#### #129: `inlineTrivialCallees` call-site counter used `argCount >= 0` and missed `fallthrough` exits
**Severity:** Medium (over/under-counted call sites → unsafe inlining) · **Difficulty:** Medium *(audit finding)*

- **Problem:** The whole-program call-site count treated `argCount >= 0` as "leaves function" — always true after annotation — and inspected only terminator `target`s, never `fallthrough`. Tail calls via fallthrough and non-leaving edges were miscounted, so a callee with two real call sites could be inlined into both.
- **Fix:** Each terminator edge is now classified by whether `target`/`fallthrough` actually leaves the caller, matching the emitter's call-edge semantics.
- **Test:** Suite green with zero drift.

#### #130: Store-to-load forwarding confused integer and FP values
**Severity:** High (type confusion miscompile) · **Difficulty:** Medium *(audit finding; required threading `fpSize` through the fact lattice)*

- **Problem:** `applyStoreFact` created forwarding facts for *any* store and `forwardLoadsWithFacts` forwarded any matching `Load` — `sw` followed by `flw` reinterpreted integer bits as a float, and `fsw` followed by `lw` vice versa.
- **Fix:** `applyStoreFact` takes `fpSize` and only creates facts for integer stores (`fpSize == 0`); it still *kills* overlapping facts for FP stores. `forwardLoadsWithFacts` never forwards `fpSize != 0` loads, and both substitution paths pass `stmt.fpSize`.
- **Test:** Suite green with zero drift.

#### #131: CSE hoisted FP-valued expressions into `int32_t` temporaries
**Severity:** High (miscompile — FP precision silently truncated) · **Difficulty:** Easy *(audit finding)*

- **Problem:** `cseCollect` admitted any pure expr above the cost threshold, including `FAdd`/`FMul`/`Fma`/`FImm` results. The bound temp is declared `int32_t`, so a twice-used `fadd.s` printed as integer arithmetic on truncated bits.
- **Fix:** Candidates now require `!exprFpResult(e)` — FP-*valued* ops are excluded while int-producing FP ops (`fcvt`, `fclass`, compares, `fmv.x.*`) remain eligible.
- **Test:** Suite green with zero drift.

#### #132: Four register-clobber analyses iterated `r < 32` and missed all FP registers
**Severity:** Medium (stale facts across calls — `fa0`–`fa7`/`ft0`–`ft11` treated as surviving) · **Difficulty:** Easy *(audit finding; `isCallerSaved` already covered FP — the loops didn't reach it)*

- **Problem:** `xcseKillClobbered`, `exprEnvFromStmts`, `switchIndexFresh`, and the closed-expression environment propagation all looped `for (r = 0; r < 32; ++r)` — integer registers only. Caller-saved FP registers were never invalidated by `Call`/`Syscall`, so path facts and closed-expr environments could treat `fa0`/`ft0` as live across calls.
- **Fix:** Each site now iterates `rv::F0..rv::F31` in addition to integer registers, using the existing `isCallerSaved` predicate.
- **Test:** Suite green with zero drift.

#### #133: `dedupLoads` did not recurse into `Fma` operands
**Severity:** Low (missed load dedup inside fused ops) · **Difficulty:** Easy *(audit finding — same walker-coverage class as `exprHasLoad`)*

- **Problem:** `dedupLoads` handled `Bin`/`Un`/`Select` but had no `Fma` case, so `Load`s inside `fmadd`/`fmsub`/`fnmsub`/`fnmadd` operands were never replaced by earlier same-address facts.
- **Fix:** Added the `Fma` case recursing `lhs`/`rhs`/`selElse` (the three FP operands) and rebuilding via `Expr::makeFma(e->fmaOp, e->width, ...)`.
- **Test:** Suite green with zero drift.

#### #140: `detectSretReturn` `same` set ignored definition order inside the entry block
**Severity:** High (wrong sret signature on register-swap idiom) · **Difficulty:** Medium *(audit finding; required ordered simulation)*

- **Problem:** The `same` fixpoint admitted a register when *every* definition read an already-`same` register, with no regard to statement order. Entry-block `a0 = a1; a1 = a0;` (common arg-shuffle shape) let `a1` join `same` (its def "reads a0") and then let `a0`'s own def pass because `a1 ∈ same` — but at runtime `a1 = a0` executes *after* `a0` already holds arg1, so the function returns its second argument, not the sret pointer. Emitted `void f(T *sret, ...)` dropped a real return value at every call site.
- **Fix:** `same` is now computed by a forward simulation of the entry block's Assign statements, tracking which registers *currently* hold the incoming `a0` — a def keeps membership only when it copies a currently-`same` register, and any other def evicts. Membership is then intersected with `entryOk` (all defs in entry) since the simulation cannot see other blocks; `a0` is exempt because its out-of-entry defs are vetted by the all-defs-`Reg`-same check.
- **Test:** Suite green with zero drift.

#### #153: `collectExprImms` leaked CSR indices into `--xrefs` immediates
**Severity:** Low (bogus cross-reference noise) · **Difficulty:** Easy *(Zicsr audit finding)*

- **Problem:** `collectExprImms` descended `Un` operands unconditionally, so the `Imm(csr number)` inside `CsrRead`/`CsrAddr` was collected as a data-reference immediate — `--xrefs` could report e.g. `0x300`/`0xc00` as referenced addresses when they coincided with section ranges.
- **Fix:** `collectExprImms` now returns early for `CsrRead`/`CsrAddr` operands — a CSR index is not a data address.
- **Test:** Suite green with zero drift.

#### #289: Lazy-flag writes survived every dead-assignment pass
**Severity:** Low (output volume/obfuscation, no miscompile) · **Difficulty:** Medium *(required write-exact rather than register-exact liveness)*

- **Problem:** x64/AArch64 lifters write the lazy-flag pseudos (`0x600..0x605`) on every ALU op. After lazy-flag condition recovery rewrites branch conditions into direct comparisons, most of those writes die — but register-level elimination cannot see it because a flag read *anywhere* in the function keeps *every* write alive. On the corpus binary 78% of flag writes died by overwrite before any read; they were ~27% of total output volume.
- **Fix:** New `sweepDeadFlagWrites` pass: write-exact backward liveness per block seeded from precise `liveOutSets` cross-block results. Memory-reading values are eligible only inside the flag register class — a cmp/test-class instruction's whole effect is the flags, so when they are dead the embedded load is unobservable (do not generalize this to arbitrary assignments). Iterated per block (rounds capped at 8) so chains of overwritten shift flag-preservation selects cascade away.
- **Validation:** corpus output 9.81M→7.66M chars (-21.9%), flag writes -84.7%; survivor audit showed 96% genuinely read nearby. Full suite 285/285 incl. all execution difftests; generated output passes `gcc -fsyntax-only`.

---

### Type and pointer recovery

#### #14: `inferRegTypes`/`liveOutSets` marked all `CondJump`s as reading `a0..aN`
**Severity:** Medium (feature-blocking, latent over-approximation) · **Difficulty:** Medium *(tracing `argCount`'s true meaning through `prepareCalls`)*

- **Problem:** `inferRegTypes`'s implicit-ABI-read scan marked `a0..a{argCount-1}` as read by *every* `CondJump`. However, `argCount` is an argument-liveness watermark set on all jumps by `prepareCalls`, not a tail-call marker — internal branches read no argument registers. The phantom reads broke `reads == covered` pointer-candidacy accounting for `a0..a7` params in any function with a conditional branch (`zmem`'s `a1` stayed `int32_t`). `liveOutSets` had the same conservative over-approximation (blocking self-assign inlining).
- **Fix:** Gated both `inferRegTypes` and `liveOutSets` on the same condition DCE and signature analysis already use: only count implicit args when a target leaves the function (`!blockStarts.count(target) || !blockStarts.count(fallthrough)`). `countTermRegReads` retains the conservative form because it has no CFG context.

#### #16: `a0` pointer candidacy leaked into complex `retVal` return types
**Severity:** High (latent miscompile) · **Difficulty:** Medium *(distinguishing "`a0` is pointer-typed" from "the returned value is `a0`")*

- **Problem (near-miss, caught by differential before commit):** Removing `scalarType`'s pointer→`int32_t` downgrade for return types allowed `a0`'s pointer candidacy to leak into the *return type* even when the returned value was a complex `retVal` expression unrelated to `a0`'s pointer uses — `xblock` and `fldx` emitted `int32_t * f(...)` returning `a1 <= 0 ? 0 : a1 + 1` (an int), causing a gcc `-Wint-conversion` break.
- **Fix:** Updated `returnsRegValue`/`returnTypeName` so pointer return types survive only when every `Return` yields a register (bare `return` or `return <reg>`); complex `retVal` expressions keep the scalar type.

#### #17: `returnTypeName` dropped `uint32_t` returns on complex `retVal` expressions
**Severity:** Medium (wrong signature, semantics preserved) · **Difficulty:** Easy *(the return pseudo-def already carries expression types into `a0`)*

- **Problem (follow-on to `#16`, caught by CTest):** The first `returnTypeName` revision keyed the return type on the `retVal` register's type, dropping `uint32_t` returns for `udiv` (`return (a0 / a1)`) and `callu32` (`return retu32(a0)`), whose unsignedness lives in `a0`'s type via the return pseudo-def rather than in any register.
- **Fix:** Keyed `returnTypeName` on the actually-returned value: `return <reg>` uses that register's type; bare `return` uses `a0`; complex `retVal` uses `a0`'s scalar type with pointers collapsed.

#### #18: Indexed-address `*(p + i)` recognition misapplied to multi-byte accesses
**Severity:** Medium (latent miscompile, feature gap) · **Difficulty:** Medium *(auditing emitter renderability per access width)*

- **Problem (near-miss, caught by the `p + q` unit test before commit):** The first cut of indexed-address recognition (`*(p + i)` marking the left register `addrExact`) applied at *every* access width. For a width-4 access through an `int32_t *` base, the emitter cannot render a bare register index as element arithmetic, so `*(p + q)` would have degraded into element-scaled pointer arithmetic on a byte offset.
- **Fix:**
  1. Gated the `Reg + Reg` base/index split to width-1 (byte) accesses only, where element size equals byte offset and `p[i]` is always faithful; wider `p + q` addresses stay unclean as before.
  2. Admitted `Imm` definitions (`p = 0x2000`, `p = &obj`) as pointer-compatible producers (absolute addresses still require address-use evidence via `hasUse`).
  3. Taught `elemIndexOf` that a second bare register is a valid `p[i]` index at element size 1, so `char *p; p[i]` prints as `a4[a0]` instead of `*(uint8_t *)(intptr_t)(a4 + a0)`.
- **Result:** Real GCC `-O2` `str_len`, `sum_idx`, and `idx_at` now recover `uint8_t *` params.

#### #25: Inferred `types_` disagreed with DWARF/`--type` pointer param overrides
**Severity:** Low (cosmetic inconsistency) · **Difficulty:** Easy

- **Problem:** A DWARF or `--type` `int32_t *` parameter whose register was dual-use stayed `int32_t` in the inferred `types_` (`TypeMap`), so `a[i]` printed raw `*(int32_t *)(intptr_t)(...)` in the body while the signature declared a pointer.
- **Fix:** Seeded `types_[a0..a7]` from `SigOverride::params` so body rendering agrees with the authoritative signature.

#### #33: Folded string-literal `retVal` (`return "hi"`) typed as `int32_t`
**Severity:** Medium (broken output — differential compile error on first attempt) · **Difficulty:** Medium *(matching signature type to the printer's actual value-position rendering)*

- **Problem:** `return "lit"` folded to an `Imm` `retVal` bypassed `a0`'s register typing entirely, so `str_head` emitted `int32_t str_head(void) { return "hi"; }`.
- **Fix:** Threaded `const ElfFile*` into `returnTypeName`/`signatureText` (prototype and body paths), factored literal scanning into shared `stringLiteralTextImpl`, and upgraded `Imm` `retVal`s that print as string literals to `uint8_t *`.
- **First-attempt catch:** Initially upgraded *any* printable run — including discovered strings/objects whose value-position print is `(intptr_t)(str_X)` or `(intptr_t)(&name)` — breaking differential compilation (`returning 'long long int' from 'uint8_t *'`). Restricted the upgrade to addresses with no named object/string, mirroring the printer's `valueObjectText`-before-`stringLiteralText` precedence.
- **Test:** Pinned by `testStringLiteralReturnType` (synthetic ELF with `.rodata` `"hi"`).

#### #34: Bare `return` pinning prevented `splitRegVersions` on `a0 = *a0; ...; return`
**Severity:** Medium (missed pointer recovery on a common param-redefine idiom) · **Difficulty:** Medium *(tracing the pin → materialize → pseudo-def interaction across two passes)*

- **Problem:** `splitRegVersions` produced zero pseudos for `a0 = *a0; ...; return` (`q.elf` `g`/`h`, `q2.elf` `k`): a bare `return`'s implicit `a0` read pinned the loaded-byte SSA version to architectural `a0`, gluing scalar uses to the pointer param so the keep-if-better gate always reverted.
- **Fix (two coordinated changes):**
  1. Stopped pinning bare `Return` blocks; after version resolution, materialized the implicit read as an explicit `retVal = Reg(<pseudo>)` (`return a0_0` observes the same value physical `a0` held).
  2. Added the `retValDefs` exemption (which `defsOk` already had) to the `ptrCand` fixpoint's copy-source check — without it, materialized `return <pseudo>` landed in `assignDefs[a0]` as a `Reg` copy-def and its scalar pseudo source still demoted the param version (`after=0`).
- **Result & test:** `g`/`h`/`k` now emit `uint8_t * a0` params with `*a0`/`a0_0[1]`-style derefs. Pinned by `testSplitRegVersionsBareReturn`.

#### #35: Pointer-difference inference (`end - start`) and `operator[]` default-insertion demotion
**Severity:** Medium (missed optimization + latent inference demotion) · **Difficulty:** Hard *(tracing a fixpoint cascade through split-version pseudos and an `operator[]` insertion side effect)*

- **Feature & fix (`diffDeps`):**
  1. Reg-reg `Sub` nodes inside pure `Add`/`Sub` value trees (`p - q + k + i`) now seed mutual `diffDeps`, mirroring `cmpDeps`. Operands recover pointer types only when anchored (address use/width, address-sized `Imm` def `>= 0x1000`, copy reads, or a copy chain to an anchored candidate), so `x - y` on ints cannot bootstrap pointers and `end - i` (pointer-minus-int) does not promote the index.
  2. Leaf reads are covered only when the tree contains a reg-reg `Sub` — a pure `p + k` value tree keeps the conservative uncovered-read veto (the first attempt covered all `Add`/`Sub` leaves and broke `deadstore`/`livestore`/`callstore`, whose `p + 222` results feed integer contexts).
  3. `ptrBlocked` now includes `diffDeps` participants that lost candidacy, allowing dual-use registers like `real.elf` `main`'s `a2`/`a3` (Collatz temps vs string base/end) to split and recover (`g_acc = ((intptr_t)a3_1 - (intptr_t)a2_1) + 1 + a1`; `rt.elf` recovers the same shape).
- **Latent bug exposed:** `hasUse` read `cmpDeps[r]`/`diffDeps[r]` via `operator[]`, default-inserting *empty* dep sets for every register. The fixpoint's `find()` then succeeded and the empty-partner anchor check demoted any candidate with `copyReads == 0 && arithReads == 0` (previously rare, routine once diff-only candidates existed). Fixed with `find()`-based lookups in `hasUse`, debug paths, and `ptrBlocked`.
- **Self-caught near-misses:** Double-counted leaf reads when `arithDefShape`/`derivedShape`/`retVal` coverage already applied (broke `readsOk`, reverting `real.elf`'s split with `after=0`); `x = x - y` self-arith recorded a bogus mutual `diffDep` (suppressed for `arithDefShape` matches).
- **Test:** Pinned by `testPtrDifference` (anchored pair recovers pointers; unanchored `a0 - a1` stays `int32_t`).

#### #36: Copy-source and derived-operand split eligibility (`f`/`f1`/`fs` `collect`)
**Severity:** Medium (missed pointer recovery on a common walk idiom) · **Difficulty:** Hard *(dumping post-split SSA versions to isolate an init-candidacy gap inside the fixpoint)*

- **Problem:** A pointer param copied into a byte-walking register (`a5 = a0`) while reused as an integer checksum accumulator never entered `ptrBlocked` because `a0` had no direct address use of its own, so the SSA split never ran and the walk stayed `int32_t` with `(intptr_t)` noise.
- **Fix (three coordinated changes):**
  1. `ptrBlocked` now collects non-candidates that copy-feed an address-used register (`copyReads[r] > 0` with a `copyTargets` entry having `addrExact`/`addrWidthMask`).
  2. Registers read as the *sole required-pointer operand* of a derived-pointer def (`need.size() == 1`: `p` in `end = p + n`, `p + k`, `p - k`, and the `p - q` minuend; ambiguous `p + i` Adds and `p - i` subtrahends excluded) count as pointer-use evidence via `derivedNeed`/`derivedTargets`. This handles merged phis in increment-then-deref walks (`*(a5 - 1)` after `a5 += 1`) whose only pointer evidence is feeding `a5 + 1`; a matching fixpoint rule requires every derived consumer to stay a candidate (mirroring `copyTargets`).
  3. The `cmpDeps` anchor check now accepts self-anchoring via the recursive `anchored()` helper (address-sized `Imm` def or copy chain to an anchored candidate). Previously, the merged walk version was compared (`a1 != a5`) while the dereference sat on the incremented version, making it look comparison-only and cascading demotion through `a5`'s def chain and `a0` (`after=0` on every attempt).
- **Result & test:** `collect` now emits `uint8_t * a0`/`a1` params with `a5_N` walker versions and `*a5_2`/`a5_1[-1]` derefs (residual `int32_t *` width on `f1` resolved in `#37`). Pinned by `testSplitRegVersionsCopySource`.

#### #37: Element-width `effMask` lacked backward edge through `derivedTargets`
**Severity:** Low (wrong element width on recovered pointers — signature/type fidelity, not a miscompile) · **Difficulty:** Easy *(one missing propagation edge once the operand→consumer map existed)*

- **Problem:** `effMask` propagated consumer→source through `copyTargets` and operand→dst through `derivedDefs`, but a derived-def operand (`p` in `end = p + n`) never inherited its *consumer's* access width. In `f1.elf`'s increment-then-deref walk (`a5 += 1; *(a5 - 1)`), the `uint8_t` evidence sat on the incremented version while the merged phi — and through copy chains `a0`/`a1` — stayed `int32_t *`/`int32_t` (`collect(int32_t * a0, int32_t a1)` vs `f`/`fs`'s `uint8_t *`). `a1` also failed the self-arith width check (`effMask != (1 << 1)` demotion) while `a0` stayed word-width.
- **Fix:** Unioned `effMask` backward through `derivedTargets` (the `need.size() == 1` operand→consumer edges added in `#36`) inside the same fixpoint.
- **Result & test:** `f1` now emits `uint8_t * a0, uint8_t * a1` identical to `f`/`fs`. `testSplitRegVersionsCopySource` assertions tightened to pin `uint8_t *` on both params.

#### #38: Element-width `effMask` lacked forward-copy and `diffDeps`-partner edges
**Severity:** Low (element-width fidelity on recovered pointers) · **Difficulty:** Easy *(two union edges in an existing fixpoint)*

- **Problem:** Two missing `effMask` edges left pointer-difference operands at the `int32_t *` default:
  1. Plain `Reg` copies had no *forward* width edge — `effMask` flowed consumer→source through `copyTargets`, so a copy destination (`end = p`) without its own address use never inherited the source's width (`real.elf`/`rt.elf`'s walked-end registers `a3_1 = a5_4`, `a0_0 = a5_6` stayed `int32_t *` while their sources were `uint8_t *`).
  2. `diffDeps` partners shared no width at all, so an `Imm`-defined base (`start = &lit`, no accesses of its own) could not inherit the walked end's element type even though both operands of `end - start` point into the same array.
- **Fix:** Added `copySrcs` (dst→sources) plus forward-copy and `diffDeps`-partner union edges in the `effMask` fixpoint.
- **Result & test:** `real.elf`/`rt.elf` difference pairs now emit `uint8_t *` matching the walked `char`/`uint8_t` data. Updated `testPtrDifference` expectations from `int32_t *` to `uint8_t *`.

#### #39: Counter-vs-pointer register reuse (`str_len` returning `uint8_t *`)
**Severity:** Medium (wrong return type on a common libc idiom) · **Difficulty:** Medium *(per-version use-class accounting to see why candidacy alone could not separate the roles)*

- **Problem:** In `str_len` (`t`/`real`/`rt` `.elf`), the pointer param `a0` is copied into a walker (`a4 = a0`), dereferenced once (`*a0` NUL check), then reset and incremented as an integer counter (`a0 = 0; a0 += 1`) feeding `a4[a0]` index reads and the return value. Because `a0` stayed `uint8_t *` end-to-end, `str_len` emitted `uint8_t * str_len(uint8_t * a0)`.
- **Fix (two coordinated changes):**
  1. Added a weak-candidate rule admitting pointer-typed registers to `ptrBlocked` when they have copy reads, self-arith reads, a small `Imm` def (`< 0x1000`, the counter-reset signature), and no `cmpDeps`/`diffDeps`/`derivedNeed` evidence — direct address uses do *not* disqualify, since `*a0` is the param's legitimate pointer version.
  2. Added a return-type tiebreak to both split gates (`emitProgram` and `emitFunction`): when the split keeps the pointer count equal (`after == before`, here `2 == 2`), still keep the split if `returnTypeName` improves from pointer-typed to scalar (`uint8_t *` → `int32_t`).
- **Result & test:** `str_len` now emits `int32_t str_len(uint8_t * a0)` with `int32_t a0_N` counter versions and `uint8_t * a4` walker. Pinned by `testSplitRegVersionsCounterPointer`.

#### #45: Discovered string address returns (`str_XXXX`) typed as `int32_t`
**Severity:** Low (type recovery completeness — output was faithful but less useful) · **Difficulty:** Easy *(scoped extension of two existing helpers)*

- **Problem:** Functions returning a discovered string's address (`strref` in `sample`/`stripped` fixtures) were typed `int32_t` and emitted `return (intptr_t)(str_2040);` because `returnTypeName`'s `Imm` branch treated every named object/string as integer-valued and `returnStmt` lacked pointer-destination recasting.
- **Fix:** Because `elf->stringAt` hits only *discovered* strings (excluding named `STT_OBJECT`s by construction), extended `returnTypeName` to yield `uint8_t *` for `named && stringAt` immediates (matching `return "lit"`) and recast `(intptr_t)(str_X)` in `returnStmt` via `ptrObjRhs`. Named `STT_OBJECT` returns (`return &int_array`) remain `intptr_t` since their element type is unknown.
- **Result & test:** `strref` now emits `uint8_t * strref(void) { return (uint8_t *)(str_2040); }`, and interprocedural `callReturns` feedback propagates the pointer type to callers automatically. Updated `decompile_strref` CTest regexes and corrected the `make_fixture.py` comment (machine code cannot distinguish `return str` from `return (int)str`).

#### #112: `inferRegTypes` `storeReads` treated a bare-register store value as pointer-compatible
**Severity:** High (invalid output when triggered) · **Difficulty:** Easy *(audit finding)*

- **Problem:** A `Store` whose value was a bare `Reg` incremented `storeReads`, which `readsOk` accepted as pointer-compatible coverage — under the assumption that "handing a pointer to memory prints identically either way." It does not: `*p = p` with `p: uint8_t *` assigns a pointer to a `uint8_t` lvalue, and `*(int32_t *)(...) = p` assigns a pointer to an `int32_t` lvalue — the store emitter has no pointer→scalar cast (unlike `Assign` copies). The destination pointee type is exactly what inference is deciding, so it cannot be assumed pointer-typed.
- **Fix:** Removed `storeReads` from `readsOk` coverage (and the now-dead counter) — a bare-register store value is an uncovered scalar use that vetoes pointer candidacy, matching how composite store-value exprs were already treated.
- **Test:** Suite green with zero drift.

#### #113: Byte-index operand of `*(p + i)` could itself become pointer-typed
**Severity:** Medium (invalid output, uncommon trigger) · **Difficulty:** Easy *(audit finding)*

- **Problem:** For width-1 `Reg + Reg` addresses, `scanAddrExpr` counted the RHS via `idxReads`, which `readsOk` accepted as coverage. A register used as the byte index in `*(*p + i)`/`p[i]` that *also* had independent pointer evidence (`addrExact` elsewhere) could infer pointer-typed — `indexedDeref` then prints `p[i]` with `i` declared `uint8_t *`, i.e. pointer+pointer.
- **Fix:** Removed `u.idxReads` from `readsOk` coverage — an index-operand read is now an uncovered scalar use that vetoes pointer candidacy for the index register (the base register's `addrExact` accounting is unchanged).
- **Test:** Suite green with zero drift.

---

### Control-flow structuring

#### #8: `emitSeq`/`emitLoop` disagreement dropped `for`-loop pre-header statements
**Severity:** High (latent miscompile) · **Difficulty:** Medium *(auditing the two consumption checkpoints for agreement)*

- **Problem:** `emitSeq` consumed a `for`-shape pre-header whenever `forShape` succeeded, but `emitLoop` could still reject the `for` (on non-`Assign` init/step statements) and fall back to `while`/`do-while`, silently dropping the consumed pre-header's statements. No existing fixture triggered it (all pre-headers held only assigns).
- **Fix:** Factored out a shared `forEmittable` predicate (`forShape` + assignment-only clauses) used at both consumption checkpoints.

#### #23: `Structurer`-internal `ExprPrinter`s omitted `names_`/`slots_`
**Severity:** Low (cosmetic, latent) · **Difficulty:** Easy *(same "every construction site must learn the new channel" pattern)*

- **Problem:** Several `Structurer`-internal `ExprPrinter` instances (for `for`-init/cond/step text and continue expressions) were constructed with only four arguments, omitting `names_`, so DWARF parameter names printed in function bodies while ABI names printed inside `for` clauses. Caught while threading `slots_` through the same sites.
- **Fix:** Passed `names_, slots_` to all `Structurer`-internal `ExprPrinter` construction sites.

#### #41: Loop-internal block laid out after exit fell back to `goto` (Collatz continue-arm)
**Severity:** Low (missed structuring on a common loop idiom — output was correct but noisy) · **Difficulty:** Medium *(reasoning about region exits vs postdominator joins inside `emitCond`)*

- **Problem:** In `rt`/`real` `.elf`'s `collatz_steps` and `main`, the odd-path block (`if (a4 & 1) goto L_100da; ... L_100da: ...; goto L_100e0`) is loop-internal (its only exit is the header back-edge) but laid out *after* the `return` in block order. Consequently, the immediate-postdominator join `reach(T, J)` collected the entire loop for both arms, `disjoint` failed, and `emitCond` fell back to conditional `goto`.
- **Fix:** Added a continue-arm case before the postdominator `if`/`else`: when one branch is a self-contained single-entry region (only the branch edge enters it, verified via `rpreds_`) whose every exit targets the loop header or latch, emit `if (c) { ...; continue; }` and let the other side fall through. Mixed exits (e.g., an arm containing a `break` path) still fall back to `goto`.
- **Result & test:** Both Collatz loops in `rt`/`real` emit clean `while (1) { ... if (a4 & 1) { ...; continue; } ... }` with zero `goto`/`L_` labels. Pinned by `testStructurerContinueArm` (synthetic CFG replicating the odd-block-after-exit layout).

#### #42: Redundant `else` wrappers around non-falling-through remainders
**Severity:** Low (output cosmetics — nesting depth and readability) · **Difficulty:** Easy *(reachability reasoning over already-computed regions)*

- **Problem:** `if (!a1) { return 0; } else { <entire rest of function> }` appeared across `f`/`f1`/`idx`/`q2`/`real`/`rt`/`t`/`zap8` because `emitCond` always emitted `} else {` whenever both arms structured.
- **Fix:** Dropped the `else` wrapper in two cases:
  1. The `J == virtualExit_` sealed-region branch — `sealed()` already guarantees every path terminates explicitly (returns/tail calls; jumps outside break sealing), so the `else` is always redundant.
  2. The postdominator-join branch — a `reachesJoin` edge scan over each arm's `reach()` region drops `else` when an arm has no edge to the join (cannot fall through), emitting the exiting arm under `if (c)`/`if (!c)` and the remainder inline.
- **Result & test:** All unnecessary `else` blocks in fixture output are gone (`decompile_ifelse` still passes because its `else` genuinely reaches the join). Pinned by `testStructurerRedundantElse` (statement-bearing else arm defeats the ternary probe, exercising the sealed path).

#### #46: Single-block self-loops missed `do-while` recovery
**Severity:** Low (missed structuring idiom — output was correct but noisy) · **Difficulty:** Easy *(one-condition relaxation in `emitCond`)*

- **Problem:** `sum_idx` (`idx.elf`) emitted `while (1) { ...; if (a5 != a1) continue; break; }` for the textbook `h: stmts; if (cont) goto h; goto exit` self-loop because `emitCond`'s rotated `do-while` check required `bodyNext != h && L.body.count(bodyNext)`, rejecting the self-edge.
- **Fix:** Accepted `bodyNext == h` (skipping `emitSeq` for that case only, since the header's own statements are already emitted). Multi-block rotated loops are unchanged.
- **Result & test:** `sum_idx` now emits `do { a4 = *a5; a5 += 1; a0 += a4; } while (a5 != a1);`. Pinned by `testStructurerSelfLoopDoWhile` (synthetic 3-block self-loop; asserts `do {`, `} while (a0 != a1);`, no `while (1)`).

#### #48: Split-condition `while` loops fell back to `while (1)` + nested `if`s
**Severity:** Low (missed structuring idiom — output was correct but noisy) · **Difficulty:** Medium *(reasoning about distributed loop conditions and safe commutativity matching)*

- **Problem:** `zpend` (`sample`/`stripped` `.elf`) emitted `while (1) { if (a0 != a2) { ... } if (a2 != a0) continue; break; }` where an empty loop header performs the zero-trip entry check (`if (a0 == a2) goto latch`) and a dedicated latch block performs the back-edge check (`if (a2 != a0) goto h; goto exit`). Neither the clean-`while` case nor the rotated `do-while` case matched (the header's edges do not reach `L.exit`), so `emitLoop` fell back to `while (1)`.
- **Fix:** Added a split-condition `while` case in `emitLoop` requiring: empty header and latch, latch edges exactly `{h, L.exit}`, latch's only in-body predecessors being the header plus a single unconditional tail block (no mid-body skip to the latch), and matching proceed/continue conditions up to commutativity (`sameCond` adds one-level operand swapping for `Add`/`Mul`/`MulH`/`MulHU`/`And`/`Or`/`Xor`/`Eq`/`Ne`, since `sameExpr` is order-sensitive). Double evaluation is harmless because the latch→header edge carries no statements.
- **Result & test:** `zpend` now emits `while (a0 != a2) { t2 += *a0; a0 += 1; }`. Pinned by `testStructurerSplitConditionWhile` (synthetic 5-block CFG; asserts `while`, no `while (1)`, no `continue;`).

#### #55: Rotated `do-while` recovery moved the exit test after real body statements (miscompile)
**Severity:** High (miscompile — wrong iteration count and wrong condition value; `f0.elf`'s `fill`/`collect`/`zap` never terminated correctly) · **Difficulty:** Medium *(proving which latch shapes keep statements+check in machine order)*

- **Problem:** `emitLoop`'s rotated `do-while` case accepted any header `CondJump` with one exit edge and emitted `do { header.stmts; body } while (contCond)`. That moves the exit test *after* the body, but the machine evaluates it *before* the body each iteration — the check then gates the wrong iteration (off by one body) and reads post-body register values. `f0.elf`'s `fill` (`while (n-- != 0) { *p++ = b }`, a memset) emitted `do { a5 = local_28; local_28 -= 1; a5 = local_20; ...; *a5 = a4; } while (a5);` — `while (a5)` bound the *pointer* version, producing an infinite loop; `collect`/`zap` had the same shape.
- **Fix:** Restricted the case to shapes where statements+check provably keep machine order: the single-block self-loop (`bodyNext == h`, accepted by `#46`), or a multi-block header whose entire path back to `h` is statement-free unconditional jumps (`emptyLatchPath` BFS — `testEmitDoWhile`'s empty `goto` latch stays a `do-while`). Anything else falls back to the faithful `while (1) { ... if (!c) break; ... }`.
- **Result & test:** `fill` now emits `while (1) { a5 = local_28; local_28 -= 1; if (!a5) break; a5 = local_20; ... }` — the counter check correctly precedes the pointer overwrite and the loop is zero-trip guarded. Pinned by `testEmitDoWhileBodyGuard` (synthetic header-with-stmts + real-body CFG; asserts no `do {`, and the `if (!a5) break` precedes the body assign).

#### #61: `emitGuardedWhile` rotated the exit test across header/body-path register defs (miscompile)
**Severity:** **High** (miscompile — wrong trip count and extra body side effects on the failing iteration) · **Difficulty:** Medium *(two-sided interference analysis; first attempt at a blanket header ban regressed `loopexit`)*

- **Problem:** `emitGuardedWhile` absorbs `if (c) { h: S; if (c) body else exit }` into `while (c) { S; body }`. The machine evaluates the header test *after* `S` but *before* the body path; the emitted `while` re-tests *after* the whole body. With no interference check, two divergences were possible: (a) a body-path statement redefining a register the condition reads makes the rotated test observe a different value than the machine's (`while` runs one test "late"); (b) header statements redefining a condition register let the machine skip the body on the failing iteration while C already executed it — an extra observable effect whenever the body path has statements.
- **Fix:** After the existing `sameExpr(cont, enterCond)` check, collect the condition's register reads (`collectReads`) and require: (1) no `Assign`/`Call`/`Syscall` in any non-header loop-body block defines them (calls/syscalls count as clobbering all caller-saved regs); (2) if header statements *do* clobber a condition read, every non-header body block must be statement-free — the loopexit empty-latch shape stays a `while` because the extra run is unobservable. Anything else returns `-2` and falls back to `emitLoop`'s faithful form.
- **Result & test:** `testEmitGuardedWhileCondReads` pins all four quadrants: body-path redef → no `while`; body writes unrelated reg → `while`; header clobber + effectful body → no `while`; header clobber + empty latch → `while` (the `loopexit` shape). All 136 ctest cases unchanged.

#### #108: Duplicate switch-case targets emitted `goto` to a label that was never materialized
**Severity:** **High** (invalid C — dangling `goto`) · **Difficulty:** Medium *(audit finding; required tracing `needLabel_`/`blockPos_`/`consumed_` interactions)*

- **Problem:** Jump tables may legally map several case values to the same target block. The switch structurer armed only the *second and later* occurrences of a duplicated body id (`idToIdx.count(id)`), leaving the first eligible for inline emission — which sets `consumed_[id]` **without** recording `blockPos_[id]`. The armed duplicate then emitted `case V: goto L_<addr>;` via `armGoto`, and the label retrofit at `emit()` only materializes labels for ids present in `blockPos_` — so the `goto` dangled. The `multi` path had the mirror hazard: expanding the same block id under two case labels would `emitSeq` it twice and corrupt `blockPos_`.
- **Fix:** Pre-count body ids; every occurrence of a duplicated id is forced onto the armed `goto` path and excluded from `multi` expansion. The shared block is emitted once later via normal CFG traversal, where `blockPos_` records a real label both `case` gotos can land on.
- **Test:** Suite green with zero drift.

#### #141: Loop-rotation clobber guard omitted FP registers
**Severity:** Medium (wrong loop semantics when a call clobbers an FP-fed condition) · **Difficulty:** Easy *(audit finding — same `r < 32` class as #132)*

- **Problem:** `clobbersCondRead` in the loop-rotation guard looped `r < 32` only. A `while` condition reading an FP register (e.g. `(int)fa0 < n` via `FMvXW`/`FCvtWS`) inside a rotated loop whose body contains a `Call`/`Syscall` was deemed safe — but calls clobber caller-saved `fa0`–`fa7`/`ft0`–`ft11`, so the rotated `while (cond)` re-tests a different value than the machine code did.
- **Fix:** Added the `rv::F0..rv::F31` caller-saved sweep alongside the integer one.
- **Test:** Suite green with zero drift.

#### #288: x86-64 PIC jump tables lost to guard-operand mismatch and movslq writeback
**Severity:** Medium (unstructured output, no miscompile) · **Difficulty:** Hard *(cross-pass interaction; needed IR-shape tracing on a real glibc binary)*

- **Problem:** Real x86-64 PIC dispatchers (`sub $N; cmp $M` rebased guard + `movslq rax,[rcx+rax*4]; add rax,rcx; notrack jmp rax`) never recovered. Two coupled causes: (1) after env composition the ZF equality atom folded to a difference of the original index register (`Sub(rax, N+M)`), while the ordering/CF atom kept operands shaped `(Sub(rax, N), M)` — exact-operand agreement failed even though both zero tests were the same equality; (2) the movslq table load reads the index register and clobbers it in the same dispatch block, so `switchIndexFresh` saw a clobber and the entry-temp fallback could not preserve exact `entryTerms`.
- **Fix:** (1) Equality/ZF atoms now also accept a linear-decomposition proof that both subtractions are the same nonconstant base modulo a constant offset (`a-b==0` iff `X-Y==0` when the differences are linearly identical); ordering atoms still require exact operands because borrow/carry is not determined by the difference alone. (2) The entry-temp fallback admits a bare-register capture at block entry when the first clobber of that register is the writeback-of-indexed-load itself.
- **Validation:** `_dl_tunable_set_hwcaps` in `algo_static_x64_O2` now emits a structured 24-case `switch`; corpus switches 18→19, indirect gotos 145→144. Full suite 285/285. Negative result worth remembering: backward gotos did **not** collapse — they are dominated by an independent loop-structuring failure (switch-inside-loop arms keep `goto` because `coneToJoin` blanket-vetoes in loop contexts), so jump-table recovery alone does not fix residual backward goto volume.

---

### C emitter and formatting

#### #1: Void trailing-`return;` strip measured pointer size instead of string length
**Severity:** Low (dead code) · **Difficulty:** Easy

- **Problem:** `constexpr size_t kTailLen = sizeof(kTail) - 1` measured the *pointer* size (8) instead of the string length (9), so the suffix comparison always failed and trailing `return;` stripping never fired. Caught by unchanged `poke` output.
- **Fix:** Switched to `std::string_view` line comparison, which also handles the flat emitter's unindented fall-off-end `return;`.

#### #5: Dropping `= 0` local initializer left live-in `s0` uninitialized
**Severity:** High (latent miscompile) · **Difficulty:** Easy *(differential caught it immediately)*

- **Problem (near-miss, caught by differential before commit):** Dropping the `= 0` initializer on locals without a foldable entry-init (`int32_t s0;`) caused `keepslot` to read an uninitialized `s0` (`interpreter=1 native=-272679789`). The `= 0` default is load-bearing because it models the interpreter's zero-initialized register file for live-in values (restored `s0`, `sp` deltas).
- **Fix:** Reverted the removal and added a comment documenting why the `= 0` initializer must stay.

#### #6: `exprIsI32`/`exprIsU32` cast elision dropped operator-precedence parentheses
**Severity:** High (latent miscompile) · **Difficulty:** Medium *(auditing every call site's precedence context)*

- **Problem (near-miss, caught in self-review before commit):** The initial `exprIsI32`/`exprIsU32` cast-elision printed elided operands at precedence 0, silently dropping the parentheses that `(int32_t)(...)` had previously provided — e.g., `a & b >> 3` parses as `a & (b >> 3)`, miscompiling any `And`/`Or`/comparison operand.
- **Fix:** Threaded operator-context precedence through `castI32`/`castU32` (71 for shift lhs, 50 for unsigned-compare operands, 80/81 for `divu`/`remu` operands) so composite operands still parenthesize properly.

#### #7: Aggregate struct recovery emitted `(struct S_a0 *)(a0)->f_0`
**Severity:** High (broken output) · **Difficulty:** Easy *(differential compile step caught it)*

- **Problem:** In C, `->` binds tighter than casts, so `(struct S_a0 *)(a0)->f_0` parsed as `(struct S_a0 *)((a0)->f_0)` — invalid C caught by the differential harness's gcc compile of `structfn` (`request for member 'f_0' in something not a structure or union`).
- **Fix:** Parenthesized the casted pointer: `((struct S_a0 *)(a0))->f_0`.

#### #24: `elemIndexOf` emitted redundant `i << 0` shift
**Severity:** Low · **Difficulty:** Easy

- **Problem:** `elemIndexOf` emitted `i << 0` as the index term for `i << elemShift` addresses when the shift amount equaled `elemShift`.
- **Fix:** Emitted the unshifted lhs `i` directly when the shift amounts match.

#### #26: `stringLiteralText` fired in address position and on 1-char false positives
**Severity:** Medium (broken output, caught by pinned-output test) · **Difficulty:** Easy

- **Problem:** `stringLiteralText` triggered in *address* position and on length-1 printable runs, causing `*(int32_t *)0x2050` (a 4-byte scalar global starting with `'*'`) to print as `*(int32_t *)(intptr_t)("*") = a0` and breaking `stripped_all_matches_symbolized`.
- **Fix:** Floored string literals at 2 characters and bypassed literal printing for direct `Imm` load/store address operands (`immText` instead of `print`).

#### #30: Pointer+pointer arithmetic emitted invalid C (`a1 += a0`)
**Severity:** Medium (invalid output) · **Difficulty:** Medium *(rejecting global demotion after observing the cascade)*

- **Problem:** `zap6`/`zap7`'s `end = p + n` compiled to `a1 += a0` where both registers inferred `uint8_t *`, emitting invalid C (`ptr + ptr`). A first fix globally demoted one candidate, which cascaded through `cmpDeps` and wiped out genuinely pointer-typed registers — reverted.
- **Fix:** Handled at emission instead: `ExprPrinter`'s `Bin` case renders both-pointer `Add` as `(T *)((intptr_t)L + (intptr_t)R)` and `Sub` as an `intptr_t` difference, and the `x += y` compound-assign path casts a pointer-typed rhs to `(intptr_t)` (`ptr += int` is valid C).
- **Test:** Pinned by `testPtrPtrArith`.

#### #40: Pointer-typed destinations printed `(intptr_t)(name)` integer casts
**Severity:** Low (type-consistency cosmetics in pseudocode) · **Difficulty:** Easy *(string-level recast at sites that know the destination type)*

- **Problem:** `valueObjectText` renders data-object and string addresses as `(intptr_t)(name)` in value position, causing pointer destinations to emit integer assignments and double-wrapped call args (`uint8_t * a5_0 = (intptr_t)(msg)`, `str_len((uint8_t *)((intptr_t)(str_10134)))`).
- **Fix:** Because array names already decay to pointers, added `ptrObjRhs` to recast `(intptr_t)(...)` to the destination's pointer type at `stmtText` assignments, entry/`for` decl-inits, and `callText`'s pointer-parameter argument wrap. Scalar destinations keep `(intptr_t)(name)` unchanged.
- **Result & test:** `real.elf`/`rt.elf`/`t.elf` now emit `(uint8_t *)(str_10190)`, `(uint8_t *)(msg)`, and `str_len((uint8_t *)(str_10134))`. Pinned by `testPtrObjAssignCast` (synthetic ELF with a discovered `str_2000` rodata string).

#### #50: Byte-pointer differences printed with redundant `intptr_t` casts
**Severity:** Low (output cosmetics — casts were correct but noisy) · **Difficulty:** Easy *(scoped emission special-case)*

- **Problem:** `real`/`rt`'s strlen tail emitted `((intptr_t)a3_1 - (intptr_t)a2_1) + 1` when both operands were already `uint8_t *`. `emit.cpp`'s pointer-pointer `Sub` path always cast through `intptr_t` — necessary for `int32_t *`/`uint16_t *` (C pointer subtraction scales by element size, whereas machine `sub` does not) but noisy for 1-byte pointers where `a - b` yields the identical byte count.
- **Fix:** Checked both operand types in `Sub`: `uint8_t * - uint8_t *` now prints plain `a - b` at additive precedence; wider element types keep the `intptr_t` casts.
- **Test:** Updated `testPtrDifference` to pin the cleaner text and assert the old cast form is gone.

#### #54: Uniform-width `STT_OBJECT` data emitted as `uint8_t` byte arrays
**Severity:** Low (output cosmetics — declarations were correct but unreadable) · **Difficulty:** Medium *(folded loads erase the accesses object typing scans for)*

- **Problem:** A named data object accessed only through aligned 16/32-bit elements (e.g. `int32_t iarr[3]`) emitted as `uint8_t iarr[12] = {...}`, because `scalarObjectTypes` only handled scalar objects of size 1/2/4 — every wider object fell back to a byte array.
- **Fix:** `scalarObjectTypes` gained a typed-array form: when every absolute access to an object uses one element width (2 or 4), at offsets that are multiples of it and inside the object, and the size divides evenly into ≥2 elements, the object declares as `int16_t`/`int32_t name[count]` with little-endian element initializers. `objectAddrText` scales aligned offsets by the element width (`iarr + 1` for byte offset 4); `ExprPrinter::scalarObject` and `valueObjectText` exclude arrays so they never print as scalar lvalues. Mixed widths, unaligned offsets, and out-of-object accesses keep the byte-array form.
- **Complication:** `foldConstDataLoads` folds constant-address loads in read-only sections to file bytes *before* `scalarObjectTypes` scans the IR, erasing exactly the accesses that prove the element type (a read-only `int32_t[3]` summed by `arrsum` left zero traces). `foldConstDataLoads` now takes an optional widths out-param recording each folded load's `(addr, width)`; `main.cpp` collects them per built function (thread-local in the parallel path) and `emitProgram` merges them into the scan via a new trailing `preFoldAccesses` parameter.
- **Test:** `make_fixture.py` gained `iarr` (12-byte `STT_OBJECT` at `0x2060`), `arrsum` (three absolute word loads — folds to `return 60`), and `arrset` (a word store — survives folding). `decompile_typed_array`/`decompile_typed_array_loads` pin the `int32_t iarr[3] = {10, 20, 30}` decl and the `*(int32_t *)(iarr + 1) = a0` scaled access; `stripped_all_matches_symbolized` normalization learned the typed-array decl/access forms.

#### #56: Uniform-width objects always emitted signed (`intN_t`) regardless of load sign-extension
**Severity:** Low (output cosmetics — types were plausible but less faithful) · **Difficulty:** Medium *(sign evidence must survive the const-fold that erases accesses)*

- **Problem:** `scalarObjectTypes` picked `int16_t`/`int32_t` (and `int8_t`/`int16_t`/`int32_t` scalars) unconditionally. An object accessed only through zero-extending loads (`lbu`/`lhu`) — e.g. a `uint16_t` array — emitted signed types.
- **Fix:** `ObjectAccessWidths` values became `ObjectAccessInfo { widths, loadSignExt }` — `scanAccessExpr` records each `Load`'s `signExt` flag alongside its width (stores contribute width only; they carry no sign information). `foldConstDataLoads`' pre-fold capture records both fields so folded read-only loads keep their evidence; `main.cpp`'s parallel merge and `emitProgram`'s `preFoldAccesses` merge both sets. `scalarObjectTypes` emits `uintN_t` only when at least one load survives and *no* load is sign-extending (`unsignedOnly`); mixed or load-free objects stay signed. Applies to both the scalar and typed-array branches. Absolute stores into typed-array objects now cast with the declared element type (`objectAccessType`) instead of the signed width-derived `intN_t`, so `uint16_t uarr[8]` accesses print `*(uint16_t *)(uarr + 1)` consistently; array initializers likewise print the zero-extended element value (`0x8001`) for `uintN_t` types instead of the sign-extended literal.
- **Test:** `make_fixture.py` gained `uarr` (16-byte `STT_OBJECT` at `0x2070`, first element `0x8001`), `uarrsum` (three `lhu` loads — fold to `return 0x8006`), and `uarrset` (`sh` store). `decompile_unsigned_array` pins `uint16_t uarr[8]`; `decompile_unsigned_array_store` pins the scaled `uarr + 1` access (store-only `--func` view stays conservatively `int16_t`). `stripped_all_matches_symbolized` normalization learned `uintN_t` decl/access forms and canonicalizes element-address deref cast types on both sides (symbolized stores print the decl type; stripped has no decl and prints the signed width type).

#### #64: Pointer compound-assign cast missed composite RHS (and needed parens)
**Severity:** Low (latent invalid output — currently unreachable through type inference, kept as defensive hardening) · **Difficulty:** Easy *(one predicate + parenthesization)*

- **Problem:** The `x = x + y` → `x += y` path only cast the step to `intptr_t` when the RHS was a *bare* pointer-typed `Reg`. A composite pointer-typed step (`p += (q + 4)`, a `Select` of pointers) would print `ptr += ptr-expr` — invalid C. The first generalization also exposed a precedence hole: `"(intptr_t)" + rhsText` binds tighter than the RHS's top-level operator, so `p += (q * r)` would have printed `(intptr_t)q * r` (`int * ptr`, still invalid).
- **Fix:** New `ExprPrinter::exprPrintsInt` (`exprIsI32 || exprIsU32`) decides provably-integer steps; anything else on a pointer destination casts. Bare `Reg` steps keep the unprefixed `(intptr_t)a0` form; composite steps are parenthesized `(intptr_t)(...)`.
- **Result & test:** Verified empirically that current inference never produces the trigger shape — nested pointer operands inside composite arithmetic lose pointer candidacy (downgrade to `int32_t`, making `ptr += intExpr` valid), and pointer-difference steps version-split the destination (plain assign, valid). The generalized cast is retained as hardening; `testPtrPtrArith` still pins the bare-register form.

#### #67: Wide-pointer `+`/`-` printed C element-scaled arithmetic (RV32 is byte offsets)
**Severity:** High (miscompile — `p + 4` on an `int32_t *` printed plain C `p + 4` = +16 bytes where the machine adds 4) · **Difficulty:** Medium *(byte-vs-element semantics differ per pointee size; must not churn byte-pointer output)*

- **Problem:** `ExprPrinter`'s generic `BinOp::Add`/`Sub` case had no pointer-arithmetic awareness: a derived `t1 = a0 + 4` with `a0: int32_t *` printed `a0 + 4`, which C scales by the 4-byte element — the emitted address was 4× the machine offset. (`uint8_t *` was accidentally correct because element size is 1.)
- **Fix:** New `ExprPrinter::exprPrintsPtr` (recursive — a `Bin` prints pointer-typed when its result type is a pointer) drives a dedicated `Add`/`Sub` case: exactly one pointer operand with element size > 1 emits `(T *)((intptr_t)p ± k)` — byte-faithful and still pointer-typed. `Imm` steps print bare (`+ 4`, `- 4` via the existing negative-imm rewrite); `uint8_t *` keeps ordinary `p + k` output (element size 1 is already byte-faithful). `ptr - ptr` keeps its existing byte-difference form; `int - ptr` stays integer. New `ptrArithIntDstRhs` wraps the result in `(scalar)(intptr_t)(...)` at every Assign/decl-init emission site (`stmtText`, function-local decl inits, and both `for`-init paths) when the destination is non-pointer — `int32_t t1 = (int32_t)(intptr_t)((int32_t *)((intptr_t)a0 + 4))` is valid C. Also fixed a latent double-star cast (`(int32_t * *)`) in both the new path and the pre-existing ptr+ptr `Add` printer — `typeName` already ends in `*`.
- **Test:** Fixture `wstep` (`make_fixture.py`: `t1 = a0 + 4` on `int32_t *`, then word loads through `t1`) pins `intptr_t)a0 + 4` and rejects `* *)`/`(intptr_t)4` forms via `decompile_wstep`. Full suite + differential green with zero drift on `parr`/`parrb`/`zpend`/`zap` byte-pointer fixtures.

#### #83: Ternary `probeRet` path never validated return-region predecessors (miscompile / invalid C)
**Severity:** High (miscompile — outside `goto` lands on the shared conditional return; or `goto` with no emitted label) · **Difficulty:** Medium *(region predecessor-closure reasoning)*

- **Problem:** When both `CondJump` arms return, `emitCond` probes each arm with `emitSeq` and emits `return c ? x : y;`. `retExpr` (single-block case) checked predecessors, but `probeRet` performed **no** predecessor validation for the region entry or internal blocks, and rolled back `blockPos_`/`needLabel_` while keeping `consumed_`. An outside predecessor `P` emitted later would `goto` a probed block: `T`/`F` positions point at the ternary line (wrong condition/registers), internal blocks have no position at all (dangling `goto L_x`).
- **Fix:** After both probes succeed, compute the consumed region (`consumed_` diff vs. the saved snapshot) and require every region block's `rpreds_` ⊆ `{cur} ∪ guardMerged_ ∪ region`, plus no `needLabel_` entry inside the region. Failure rolls back through the existing path to normal if/else structuring.
- **Test:** Suite green with zero drift; the shape needs a shared return tail with an out-of-region predecessor.

#### #84: Compound-assign emitted `x += p` for scalar dst / pointer rhs
**Severity:** Medium (invalid C) · **Difficulty:** Easy

- **Problem:** The `x = x + y` → `x += y` rewrite cast non-integer steps to `intptr_t` only when the *destination* was pointer-typed. A scalar destination with a pointer-typed step (`x = x + p` where `x` is an integer counter) printed `x += p` — invalid C and element-scaled semantics the machine doesn't have.
- **Fix:** Symmetric guard: when the dst is NOT pointer-typed and `!exprPrintsInt(rhs)`, wrap the step as `(intptr_t)rhs` / `(intptr_t)(rhs)` — same spelling as the pointer-dst case.
- **Test:** Suite green; inference rarely produces the shape but the printer is now total.

#### #85: `for` structuring accepted non-canonical header/latch predecessors
**Severity:** Medium (miscompile — `continue` ran the step the machine skipped; `goto` re-ran init) · **Difficulty:** Medium

- **Problem:** `forEmittable`/`forShape` verified the clause shapes but not the predecessor graph. (a) `findLoops` records only the FIRST body→header edge as `L.latch`; a second direct body→header backedge reaches `advance(h)` → `continue;`, which in C runs the step — the machine skipped it. (b) Any extra header predecessor (multi-entry) or latch predecessor outside the body emits `goto` to a position recorded before the whole `for (` statement — re-executing the init clause.
- **Fix:** `forEmittable` now requires `rpreds_[h]` to be exactly `{preHeader, latch}` and every `rpreds_[latch]` member to be inside `L.body`. Non-canonical loops fall back to `while`/goto structuring.
- **Test:** Suite green with zero drift — no existing fixture relied on the unsafe shapes.

#### #86: `emitGuardedWhile` rotation ignored memory effects for `Load` conditions
**Severity:** Medium (miscompile — rotated test observes pre-store memory) · **Difficulty:** Easy

- **Problem:** The guarded do-while → `while` absorption verified register clobbers but not memory: when `enterCond` contains a `Load`, a `Store`/`Call`/`Syscall` in the header block changes what the machine's post-header exit test observes vs. C's pre-header `while` test. (Also reachable with zero register reads — an absolute-address load.)
- **Fix:** New `exprHasLoad` helper; when the condition loads memory, any header `Store`/`Call`/`Syscall` rejects the rotation (`return -2`).
- **Test:** Suite green; trigger needs a guarded loop whose header stores and whose condition dereferences.

#### #87: `frameSlotAddrName` fired inside index/scale sub-expressions
**Severity:** Low (invalid C — `p + (&slot) * 4`, `p[&slot]`) · **Difficulty:** Easy

- **Problem:** `print(x, 0)` doubles as "top-level value position" and as the spelling for array-index and scale-term sub-expressions. A `s0 - k` matching a DWARF slot printed `&slot`/`&s.m` there — pointer arithmetic on an address-of inside an index or multiplier, which is invalid C and not the machine's integer arithmetic.
- **Fix:** `ExprPrinter::print` gained a `valuePos` parameter (default true); the four sub-expression sites (`indexedDeref` index ×2, `collectByteAddr` `scaleText`) pass `false`. Dereference-address and cast positions keep the substitution — `*(T*)(intptr_t)(&slot)` is valid and faithful.
- **Test:** Suite green; needs DWARF slots plus a frame-address used as scaled index (rare).

#### #90: `return f()` / `a0 = f()` emitted for proven-void callees (invalid C)
**Severity:** Medium (invalid C — `return <void expression>` is a constraint violation) · **Difficulty:** Medium *(every tail-position emission site needed the same guard)*

- **Problem:** `foldReturnValues` marks `call; return` as `retResult` and `markCallResults`/`argCount` modeling treats out-of-function `Jump`/`CondJump` edges as tail calls — but nothing checked the callee's recovered `returnsValue`. A call to a callee proven `void` (inferred or `--type` override) printed `return g();`, `a0 = g();`, or `if (c) return g();` — all invalid C, and semantically the post-call `a0` is what the machine actually returns.
- **Fix:** New `callReturnsValue` consults `CalleeTypes::info` (unknown/indirect callees stay optimistic). `returnsViaCall` gained elf/calleeTypes params and returns false for void callees so the `Return` terminator emits normally; `stmtText`'s Call case prints a plain `g();` for void callees regardless of `retResult`/`resultUsed`. New `retCallText`/`condCallText` helpers emit `f(args); return a0;` (or `{ f(args); return a0; }` under `if`) for void callees — applied at every site: both `TermKind::TailCall` emissions, out-of-function `Jump`, all `emitCond` conditional-tail-call edges, and all four FlatEmitter (`--no-structure`) equivalents.
- **Follow-up:** `analyzeSignature`'s a0-local backfill gained `TailCall` and function-leaving `CondJump` terminators (matching the `returnsViaCall` edge test), and `voidTailCallNeedsA0` in emit.cpp declares `a0` whenever a proven-void callee sits in tail position but nothing else touches `a0` — `analyzeSignature` cannot see callee voidness, so the emit side injects the local.
- **Test:** Suite green with zero drift — no existing fixture tail-calls a known-void function; the path is latent but now total.

#### #91: `emitProgram` externals scan missed CondJump `fallthrough` edges leaving the function
**Severity:** Low (latent missing prototype → undeclared `sub_X` call) · **Difficulty:** Easy

- **Problem:** The external-declaration scan checked only `term.target` for out-of-range `CondJump` edges. A conditional branch at the function extent's end has `fallthrough == pc + len == fn.address + fn.size` — outside the range — so the flat/structured emitters' `return sub_<addr>(...)` call had no prototype. Also `fn.address + fn.size` was computed in `uint32_t` and could wrap.
- **Fix:** Both `target` and `fallthrough` are range-checked against a `uint64_t` `[lo, hi)` interval; either external edge inserts into `externals`.
- **Test:** Suite green; trigger needs a conditional branch as a function's last instruction (stripped/odd extents).

#### #92: String-like `STT_OBJECT` without trailing NUL overflowed its own array declaration
**Severity:** Low (invalid C — initializer longer than the array) · **Difficulty:** Easy

- **Problem:** `emitProgram` emitted `char name[obj.size] = "..."` for string-like objects, stripping a trailing NUL from the literal on the assumption the implicit terminator fills the last slot. For an object whose bytes do NOT end in NUL, the literal needs `size` chars + implicit NUL = `size + 1` initializers — one more than the declared `size`.
- **Fix:** The declaration uses `size` when the bytes end in NUL and `size + 1` otherwise, so the implicit terminator always fits.
- **Test:** Suite green; needs a printable `STT_OBJECT` lacking a trailing NUL.

#### #98: `int - pointer` subtraction printed invalid C
**Severity:** High (invalid output) · **Difficulty:** Easy

- **Problem:** Mixed pointer/scalar `Add`/`Sub` printing handled `p + i`, `i + p`, and `p - i`, but `i - p` (scalar minus pointer) fell through to the generic path and printed `x = i - p;` — pointer minus/plus integer ordering C forbids. A stale comment in `ptrArithIntDstRhs` even claimed it "already prints as an integer."
- **Fix:** `Bin` printing now detects `Sub` with `exprPrintsPtr(rhs) && !exprPrintsPtr(lhs)` and emits `((intptr_t)i - (intptr_t)p)` — integer subtraction matching the ptr-ptr form; the comment was corrected.
- **Test:** Suite green; latent unless a scalar-minus-pointer def survives typing.

#### #99: Signed/equality comparisons mixing pointer and scalar operands printed invalid C
**Severity:** High (invalid output) · **Difficulty:** Medium

- **Problem:** `ExprPrinter` special-cased only unsigned comparisons (`castU32` both sides). A pointer-typed register in a signed `Lt/Le/Gt/Ge` or `Eq/Ne` against a scalar/immediate printed `p < 5` / `p == q` — invalid C. Pointer candidacy legitimately admits comparison operands (`p != end` loops), so the shape is reachable.
- **Fix:** For signed/equality comparisons with exactly one `exprPrintsPtr` operand, the pointer side is reinterpreted as `(int32_t)(p)` and the scalar side via `castI32` — faithful to RV32's signed 32-bit compare on raw bits. `p == 0`/`p != 0` null checks keep the plain pointer form.
- **Test:** Suite green.

#### #100: Pointer-typed call argument into a scalar callee parameter printed without a cast
**Severity:** High (invalid output / prototype-body mismatch) · **Difficulty:** Easy

- **Problem:** `callText` cast arguments only when the callee *parameter* was pointer-typed. A caller propagating a pointer-typed register into a callee whose recovered param is `int32_t` emitted `f(p)` — passing a pointer where the prototype declares an integer.
- **Fix:** When `paramTypes[i]` is a non-empty scalar and the argument prints pointer-typed (via `exprPrintsPtr` on the arg expr, or the caller-side `typeName` for ABI-register fallbacks), the arg is wrapped `(paramType)(intptr_t)(arg)`.
- **Test:** Suite green.

#### #101: Bare integer `Imm` could initialize a pointer-typed local/assign
**Severity:** High (invalid output, uncommon trigger) · **Difficulty:** Easy

- **Problem:** `inferRegTypes` accepts absolute-address `Imm` defs (`p = 0x2000`) as pointer-compatible, so `p` can be pointer-typed. `ptrObjAssignRhs`/`ptrObjRhs` only recast immediates naming ELF objects — an ordinary integer address printed `int32_t * p = 0x2000;`, a constraint violation.
- **Fix:** `ptrObjAssignRhs` now wraps any remaining bare-numeric `Imm` rhs for a pointer destination as `(T *)(intptr_t)(imm)`; string literals and `0` (null pointer constant) are already valid and skipped.
- **Test:** Suite green.

#### #110: Indirect-call synthesized prototype typed params `int32_t` for composite pointer arguments
**Severity:** Medium (invalid output, uncommon trigger) · **Difficulty:** Easy

- **Problem:** `callText`'s indirect-call branch synthesized `((int32_t (*)(params...))(intptr_t)(callee))(args...)` with each param `int32_t` unless the argument was a *bare* pointer-typed `Reg`. A composite pointer argument (`p + 4`, pointer `Add`/`Sub`) printed pointer-typed into an `int32_t` parameter — the same pointer→scalar mismatch class as `#100`, but on the synthesized-prototype side where no callee signature exists to consult.
- **Fix:** When the argument expr isn't a bare `Reg` but `exprPrintsPtr` proves the printed form is pointer-typed, the synthesized parameter becomes `void *` — valid C for any object-pointer argument without inventing a pointee type.
- **Test:** Suite green with zero drift.

#### #120: `immText` printed `INT32_MIN` as `-0x80000000` — an unsigned C literal
**Severity:** Medium (latent miscompile in signed compare/div/rem) · **Difficulty:** Easy *(audit finding)*

- **Problem:** `immText(-2147483648)` produced `-0x80000000`. In C, `0x80000000` has type `unsigned int`, so the negation is unsigned — `x > -0x80000000` becomes `x > 2147483648u`, an unsigned comparison true only for `x_u > 0x80000000` instead of the machine `sgt` semantics. Same hazard for `<=`, `/`, `%` by `INT32_MIN` (which `ir.cpp` deliberately does not fold).
- **Fix:** Negative magnitudes above `INT32_MAX` now print decimal (`-2147483648`), whose literals are always signed.
- **Test:** Suite green with zero drift.

#### #121: `exprPrintsPtr(Sub)` disagreed with the printer for `int - ptr`
**Severity:** Medium (latent — parents could mis-cast an integer-typed expr as pointer) · **Difficulty:** Easy *(audit finding)*

- **Problem:** `exprPrintsPtr` returned `lp != rp` for `Sub`, but the printer spells `int - ptr` as `((intptr_t)L - (intptr_t)R)` — an *integer* — and `ptr - ptr` likewise. Only `ptr - int` prints pointer-typed. Consequences: `(i - p) + q` could fall into the generic print path and let C scale an integer by a pointer's element size; `callText` could classify an `i - p` argument as `void *` for a synthesized prototype while printing an integer.
- **Fix:** `exprPrintsPtr(Sub)` now returns `lp && !rp`.
- **Test:** Suite green with zero drift.

#### #122: `Select` printing had no pointer/int arm reconciliation
**Severity:** Medium (latent invalid C — `cond ? p : i`) · **Difficulty:** Easy *(audit finding)*

- **Problem:** `print(Select)` emitted `c ? then : else` with no casts. Path-merge (`passes.cpp` `makeSelect` producer) builds `Select`s from arbitrary return expressions, so a pointer arm against a nonzero integer arm printed `c ? p : i` — a C constraint violation (only a null-pointer-constant integer arm is allowed).
- **Fix:** When exactly one arm prints pointer-typed, the integer arm is routed through `(void *)(intptr_t)(...)` unless it is a literal `0` (already a valid null-pointer constant).
- **Test:** Suite green with zero drift.

#### #123: Index/scale subexpressions could print pointer-typed → `p[q]` / `q * k` invalid C
**Severity:** Medium (latent invalid C) · **Difficulty:** Easy *(audit finding)*

- **Problem:** `elemIndexOf` accepted a second bare `Reg` as a byte-element index and arbitrary `x`/`e->lhs` subexpressions in `Mul`/`Shl` scale terms without checking pointer-typedness; `indexedDeref` verified only the *base*. `collectByteAddr`'s `scaleText` terms had the same exposure. A genuinely pointer-typed index (dual-use register, crafted types) printed `p[q]` or `(q) * 4` — both constraint violations.
- **Fix:** `elemIndexOf` rejects pointer-typed bare-register indices and `exprPrintsPtr` scale operands; `collectByteAddr` rejects `exprPrintsPtr` `Mul`/`Shl` operands — both fall back to the plain dereference form, which spells pointer arithmetic correctly.
- **Test:** Suite green with zero drift.

#### #134: `exprHasLoad` did not recurse into `Fma` operands
**Severity:** Medium (loop-rotation guard bypass) · **Difficulty:** Easy *(audit finding — same walker-coverage class as `dedupLoads`)*

- **Problem:** `exprHasLoad` handled `Select` but had no `Fma` case, so a `Load` inside a fused-multiply-add operand was invisible to the loop-rotation/idiom guards that refuse to move memory reads — an `fmadd` containing a load could be rotated or folded across a store.
- **Fix:** `Expr::Kind::Fma` added alongside `Select`, checking all three operand slots (`lhs`/`rhs`/`selElse`).
- **Test:** Suite green with zero drift.

#### #135: `externCalleeSym` discarded the relocation addend
**Severity:** Medium (wrong callee name for `name + A` references) · **Difficulty:** Easy *(audit finding)*

- **Problem:** A call through an extern slot with a nonzero relocation addend (`&name + 8`, e.g. a function-descriptor or aliased entry) printed as a plain `name(args)` call — silently dropping `A`.
- **Fix:** `externCalleeSym` now rejects nonzero addends, falling back to the generic slot/PLT rendering instead of a wrong direct call.
- **Test:** Suite green with zero drift.

#### #142: `anyFp` helper-emission scan missed `Call` statement arguments
**Severity:** Low (undefined `dc_*` helper identifier in output) · **Difficulty:** Easy *(audit finding)*

- **Problem:** The scan deciding whether to emit the `dc_f2u32`/`dc_u32f`/`dc_fclass_*` helpers inspected `st.value` (null for calls), stores, and terminator expressions — but `StmtKind::Call` carries its folded arguments in `stmt.args`/`stmt.callee`, which were never scanned. A function whose only FP usage was an FP→int op inside a call argument printed `dc_f2u32(...)` with no helper definition.
- **Fix:** `StmtKind::Call` now also runs `exprUsesFp` over `callee` and every `args` entry.
- **Test:** Suite green with zero drift.

#### #143: `collectExprAccesses` skipped `Fma`; `exprIsI32`/`exprIsU32` misclassified FP-typed expressions
**Severity:** Low (under-counted accesses; latent cast-elision unsoundness) · **Difficulty:** Easy *(audit finding)*

- **Problem:** Two walker gaps: (a) `collectExprAccesses` had no `Fma` case, so loads inside fused ops were invisible to the access table driving object/array type recovery; (b) `exprIsI32`/`exprIsU32` had no FP awareness — `exprIsI32(Reg fa0)` returned true (`"double"` is neither `uint32_t` nor a pointer), and FP-result `Un`/`Bin` ops could classify as int through integer-typed children, feeding `exprPrintsInt` cast elision.
- **Fix:** `collectExprAccesses` recurses `Fma` operands; a new `exprFpValued` predicate (mirroring the TU-private `exprFpResult` classification) gates both `exprIsI32`/`exprIsU32` — FP-valued expressions now return false while int-producing FP ops (fcvt-to-int, fmv.x, fclass, compares) keep their correct classification.
- **Test:** Suite green with zero drift.

#### #151: `exprHasLoad` ignored `CsrRead` — loop-rotation guard had a CSR-state hole
**Severity:** Medium (latent miscompile) · **Difficulty:** Easy *(Zicsr audit finding; same defect class as #141)*

- **Problem:** `exprHasLoad` returned true only for `Kind::Load`; `UnOp::CsrRead` is `Kind::Un`, so a loop condition like `while (csr.mstatus & 1)` was treated as memory-free. The `emitGuardedWhile` rotation guard bails only when `exprHasLoad(enterCond)` and the header contains stores/calls — but a CSR write (or call, since a callee can write CSRs) in the header changes what the rotated condition observes: the exit test reads post-header CSR state while the rotated `while` reads pre-store state.
- **Fix:** `exprHasLoad` now returns true for `unOp == UnOp::CsrRead`. `CsrAddr` cannot appear in conditions, so no other change was needed.
- **Test:** Suite green with zero drift.

#### #290: Split-vector lane reconstruction and vtmp ceremony dominated vector output volume
**Severity:** Low (output volume, no miscompile) · **Difficulty:** Easy *(once the demand-helper infrastructure was understood; ordering bug self-caught)*

- **Problem:** Every wide read of a split 128-bit vector register printed the shift/or lane reconstruction inline (~76 chars: `(((unsigned __int128)(xmm0_hi)) << 64 | (unsigned __int128)(dc_d64u(xmm0)))`), and every vector assignment printed a braced `{ unsigned __int128 vtmp = ...; ... }` block (~95 chars fixed ceremony). Together ~18% of corpus output post-flag-sweep.
- **Fix:** Demand-selected helpers `dc_v128(lo, hi)` (lane reconstruction) and `dc_vsplit128(w, &lo, &hi)` (lane distribution), both memcpy-based bit-exact transfers that evaluate the wide argument exactly once — same established compression philosophy as `fpBitsText`. **Ordering pitfall:** helpers referencing `dc_d64u`/`dc_u64d` fail because those are defined later in the prelude (the demand closure preserves candidate definition order) — depending only on `dc_memcpy` (defined first) avoids the forward reference; `gcc -fsyntax-only` on real corpus output catches this immediately.
- **Validation:** corpus 7.66M→6.72M chars (additional -14.1% over the flag sweep; -31.5% combined); 8,881 reconstruction sites + 6,993 split stores compressed, zero residual old-shape ceremony; x64+aarch64 outputs `gcc -fsyntax-only` clean; ctest emit/x64 subset 142/142 incl. `ir_difftest_x64`.

---

### Function discovery, ELF, and robustness

#### #72: `claimArms` computed-goto sweep overwrote other functions' claims mid-arm
**Severity:** High (stripped-binary function-discovery corruption) · **Difficulty:** Medium *(ownership model only checked at arm boundaries)*

- **Problem:** `Discovery::claimArms` validated ownership (`starts_`/`claimed_`) only at each arm's *first* instruction, then wrote `claimed_[pc]` unconditionally inside the arm loop. A computed-goto arm running into another function's claimed code — or a `starts_` boundary discovered mid-arm — overwrote that owner's claims, and a decode failure mid-arm left a *partial* arm committed under the wrong owner. The result: functions discovered from the corrupted map could contain foreign instructions or lose their own.
- **Fix:** Each arm is now decoded into a staging list and committed to `claimed_` only after the whole arm validates as ret-terminated; every instruction inside the arm re-checks `starts_`, foreign `claimed_` entries, and mid-instruction containment. `claimed_` became a `std::map` so `claimedInsnEnd` can range-check whether an address lands strictly inside a claimed instruction (any owner), and `internal()`/`addStart()`/the linear sweep all reject mid-instruction targets — previously a jump landing inside a 4-byte instruction was treated as a valid boundary and decoded garbage.
- **Test:** Existing `stripped_*`/`switchfn` suites exercise computed-goto and jump-table paths; 138/138 ctest green with zero output drift.

#### #73: `resolveTarget` folded register defs located *after* the indirect jump
**Severity:** Medium (wrong jump-table base/target on unusual layouts) · **Difficulty:** Easy

- **Problem:** `Discovery::resolveTarget` collected *all* instructions claimed for the function, sorted by address, and folded register definitions without regard to position relative to the `jalr`. A definition textually after the jump (reachable only through another traversal path) could supply the table base or index, producing a target the machine could never compute at the jump.
- **Fix:** `resolveTarget` now takes the jump's `pc` and only folds definitions with `pc < jumpPc` — instructions after the jump cannot reach it.
- **Test:** Covered by stripped/switch fixture suite (no drift); the bound is conservative — it may miss defs on paths that loop back before the jump, which only loses recovery, never correctness.

#### #74: PIC/PIE offset jump tables unrecognized
**Severity:** Medium (missed case-body recovery on `-fPIC`/PIE binaries) · **Difficulty:** Medium

- **Problem:** `jumpTableBase` only matched `Load(Imm(base) + (idx << 2))` — absolute-address tables. GCC PIC/PIE code instead emits `anchor + load(tableBase + idx*4)` where table entries are *offsets* from an anchor (often the table or a nearby label), so discovery fell through to `claimArms` and typically recovered nothing.
- **Fix:** New `jumpTableOffset` matcher recognizes `Add(Imm(anchor), <jumpTableBase load>)` (either operand order); discovery then reads entries as `anchor + entry` and claims each `internal()` target, mirroring the absolute-table loop.
- **Test:** No fixture exercises PIC offset tables yet; logic mirrors the proven absolute path. Flagged for a future `-fPIC` fixture.

#### #77: ELF range wraps, synthetic call-graph ids, and emulator/decoder robustness
**Severity:** Low (latent edge cases) · **Difficulty:** Easy

- **Problem:** A bundle of small robustness gaps found by audit:
  1. `elf.cpp` range checks (`functionAt`/`objectAt`/`isExecutableAddress`/`sectionEnd`/`overlapsObject`) computed `addr + size`/`value + size` in 32 bits — a section or symbol ending at `0xffffffff` wrapped and misclassified containment.
  2. `main.cpp`'s synthetic `?indirect?` call-graph node ids started at `0x80000000` and incremented — a real function at or above that address (kernel/high-half code) collided with a synthetic node, corrupting `--callgraph`/`--dot` output.
  3. `Emulator::create` allocated `s.size` zeroed bytes per `SHF_ALLOC` section before validating anything — a crafted ELF claiming a GiB section could OOM the emulator.
  4. `Emulator::run` reported `faulted` for *any* negative `stepInsn` result, including `-2` step-budget exhaustion — budget exhaustion is not a memory fault.
  5. `buildFunction`'s `decoded.reserve((end-start)/2)` trusted the symbol extent — a huge `st_size` could reserve >1 GiB for `LiftedInsn` records.
- **Fix:** 64-bit range arithmetic at all six elf.cpp sites; synthetic ids now skip any value present in `byAddr`/`labels`; emulator regions capped at 64 MiB each; `faulted = (rc == -1)`; reserve capped at 1M entries.
- **Test:** No dedicated fixtures (edge cases); full suite green.

**Verified non-issue:** `interp.cpp`'s `expandCompressed` was audited instruction-by-instruction against `riscv.cpp`'s `expandRvc` — every quadrant/funct3 immediate formula, reserved-encoding rejection (`imm == 0` addi4spn/addi16sp, rd=x0 lwsp/jr, RV64-only shift bits), and accept set is identical. No divergence remains; the earlier suspicion is withdrawn. This is now pinned exhaustively by `testRvcEmuParity`, which compares accept/reject and output words for **all 65,536 halfword encodings**.

#### #78: Emulator per-region cap had no aggregate limit
**Severity:** Medium (crafted-input resource exhaustion) · **Difficulty:** Easy

- **Problem:** `Emulator::create` capped each `SHF_ALLOC` section at 64 MiB but summed nothing across sections — an ELF with thousands of alloc sections (shnum is attacker-controlled) could still demand hundreds of MiB–GiB of zeroed `Region` bytes before validation ran.
- **Fix:** Added a 512 MiB aggregate `totalBytes` budget checked alongside the per-region cap; sections beyond either limit are skipped rather than aborting creation.
- **Test:** Suite green; adversarial-ELF fixture deferred (no ELF-mutation harness exists yet).

#### #79: Synthetic `?indirect?` call-graph ids allocated before all real targets were known
**Severity:** Medium (corrupt `--callgraph`/`--dot` output) · **Difficulty:** Medium

- **Problem:** `buildCallGraph` allocated a synthetic site id per indirect `Call` *during* the per-function loop, skipping only addresses already in `byAddr`/`labels`. A later function could introduce a real direct-call target (including unsymbolled discovered functions, which never enter `byAddr`) at the same address — the synthetic node then shadowed or merged with the real callee.
- **Fix:** Indirect sites are now collected into `pendingIndirect` during the loop; after all functions are processed, every real edge endpoint (`callees`, `callers`, `byAddr`) is gathered into `realTargets` and synthetic ids are allocated skipping that set as well as `labels`.
- **Test:** `callgraph_queries`/`dot_callgraph` green; multiplicity preserved (one site id per indirect call stmt, as before).

#### #80: Function decode could read a 4-byte instruction past the extent/section end
**Severity:** Medium (wrong decode at function boundaries) · **Difficulty:** Easy

- **Problem:** Both `Discovery::decodeAt` (cfg.cpp) and the function builder's decode path checked only that the *start* pc was inside the function extent/section. A 32-bit instruction beginning at `end-2` (two bytes remaining) read two bytes belonging to the next function or padding, producing a garbage insn that could extend the CFG into foreign code.
- **Fix:** Noncompressed decodes now require all 4 bytes to remain inside the symbol extent and inside an executable `SHF_ALLOC` section; compressed (2-byte) decodes keep the halfword requirement.
- **Test:** Suite green with zero output drift; boundary shape only arises on stripped/malformed extents.

#### #81: CLI/output/interpreter/ELF robustness bundle
**Severity:** Low (edge cases) · **Difficulty:** Easy

- **Problem:** Audit bundle of small gaps:
  1. `--type 0xADDR=SIG` with an *interior* function address bypassed `resolveFunction` normalization, so the override was keyed to a non-start address and never matched `emit.cpp`'s `fn_.address` lookup — silently ignored.
  2. `--emulate` with exactly 8 numeric args followed by the path errored "at most 8 arguments" because `collectEmuArgs` stayed true and the path was parsed as a ninth arg.
  3. `--dot` interpolated symbol/label text unescaped — a name containing `"` or `\` produced invalid DOT.
  4. `jsonEscape` emitted bytes ≥ 0x80 raw — invalid UTF-8 symbol names produced invalid JSON.
  5. `stepInsn` fetched at odd PCs (RV32C requires halfword alignment) instead of faulting cleanly.
  6. `SYSTEM` opcode accepted `f3 > 1` funct3 values (only `fence`/`fence.i` exist) and `Emulator::read`/`write` accepted `size > 4`, where the `8*i` shift math would overflow the byte loop bounds.
  7. `ElfFile::stringAt` required an exact address match — interior references into a string literal resolved to nothing for `--refs`/`describeDataRef`.
  8. `loadRaw` truncated `text.size` for inputs > 4 GiB.
  9. `--jobs ""`, `--depth ""`, `--func ""` (empty *separate* argument) were indistinguishable from the flag being absent — `--func ""` silently decompiled everything.
- **Fix:** `functionAt` normalization for numeric `--type`; emu-arg parser treats a non-numeric token (or the 9th token) as the path once 8 args are collected; new `dotEscape` applied to all DOT labels; `jsonEscape` escapes ≥ 0x80 as `\u00XX`; `pc & 1` check before fetch; `f3 > 1` rejected; `size` bounded to 1–4; `stringAt` falls back to containing-string lookup; `loadRaw` rejects > 4 GiB; `jobsSet`/`depthSet`/`funcSet` flags distinguish present-but-empty and error out.
- **Test:** Manual CLI checks (`--jobs ""`, `--func ""` → error; 8-arg `--emulate` parses); suite green.

#### #88: Decoder/lifter robustness bundle — reserved fence, `auipc` wrap, link/target sign extension
**Severity:** Low (canonicalization/consistency; no observed miscompile) · **Difficulty:** Easy

- **Problem:** Audit of `decodeInsn` vs the emulator's parallel decode found three consistency gaps: (1) `SYSTEM` opcode `0x0f` accepted any `funct3`, but only `f3 == 0` (`fence`) is defined — `riscv.cpp` now rejects other funct3 values to match `stepInsn`; (2) `auipc` stored `pc + immU` unwrapped, so a high-address `pc` produced an `Imm` outside the 32-bit range the rest of the lifter assumes; (3) `jal`/`jalr` link values and indirect-call targets used inconsistent zero/sign-extension for the stored return address — now all canonicalized to wrapped 32-bit `Imm` values (`wrap32`/`int64_t` sign-extension per ISA).
- **Fix:** `case 0x0f` requires `funct3 == 0` for `Fence` (other values rejected); `auipc` result wrapped to 32 bits; `jal`/`jalr` link and resolved call targets use consistent sign-extended-then-wrapped `Imm` encoding.
- **Test:** Suite green including differential; real binaries unaffected (addresses stay in-range).

#### #114: Fall-off-function `Fall` terminators lacked the implicit `a0` read in every analysis model
**Severity:** Medium (latent miscompile) · **Difficulty:** Medium *(audit finding; required unifying six hand-rolled terminator-read sites)*

- **Problem:** A block ending in `TermKind::Fall` whose `end` is not a block start falls off the function extent — the emitter and `markCallResults` treat it as `return a0`, but `collectTermReadsAll` has no `Fall` case (it cannot see `block.end`), and neither did `liveOutSets`, `recoverArithIdioms`' backward seed, the global-DCE `used` scan, `countTermRegReads`, or `splitRegVersions` pinning/bare-return materialization. A sole `a0` def before a fall-off block could be erased or version-renamed while the emitted `return a0` still read the physical register.
- **Fix:** Normalized at lift time in `buildFunction` (`cfg.cpp`): a `Fall` whose `end` has no block start becomes `TermKind::Return` with null `retVal` — a bare return, for which every existing canonical model already counts the implicit `a0` read. This single change covers SSA construction, liveness, DCE, version splitting (`bareReturns` materialization), and emission uniformly; the now-dead `Fall`-off special cases in passes remain as harmless belt-and-suspenders.
- **Test:** Suite green with zero drift.

#### #136: RELA `r_addend` read as 32 bits — real ELF32 `SHT_RELA` entries carry a signed 64-bit addend
**Severity:** Medium (truncated addends on `R_RISCV_64`/large-offset relocs) · **Difficulty:** Medium *(audit finding; required ELF32 ABI knowledge)*

- **Problem:** `applyRelocations` read `r_addend` as a fixed 4-byte field, but `Elf32_Rela` is `{r_offset:4, r_info:4, r_addend:8}` = 16 bytes with a *signed 64-bit* addend. High addend bits were silently dropped for wide relocations.
- **Fix:** When `entsize >= 16` the addend is read as `int64_t` (sign-extended); the 12-byte synthetic-test layout keeps the 32-bit path.
- **Test:** Suite green with zero drift.

#### #137: REL `R_RISCV_64` in-place addend read at the wrong width
**Severity:** Medium (corrupt 64-bit values under REL relocations) · **Difficulty:** Easy *(audit finding)*

- **Problem:** For `SHT_REL` entries the implicit addend lives *in* the relocated storage; `R_RISCV_64` was read as 4 bytes instead of the natural 8, truncating the addend and miscomputing `S + A`.
- **Fix:** The in-place addend is now read at the relocation type's natural width (8 bytes for `R_RISCV_64`).
- **Test:** Suite green with zero drift.

#### #138: PLT stub scan accepted `x0`-based `auipc`/`lw` chains
**Severity:** Low (false PLT matches on degenerate encodings) · **Difficulty:** Easy *(audit finding)*

- **Problem:** The canonical-PLT recognizer (`auipc` + `lw` + `jalr x0, reg, 0`) did not reject `x0` as the `auipc` destination or `lw` base — degenerate encodings could compute a spurious GOT address and match an extern slot.
- **Fix:** Chains using `x0` in either position are rejected before the GOT-address comparison.
- **Test:** Suite green with zero drift.

#### #139: FP compare funct3 decoding swapped `feq` and `fle` — **entry superseded by #158**
**Severity:** High *(audit finding; consistent wrongness across lifter, disassembler, and emulator defeated differential testing)* · **Resolution:** The original tables were CORRECT. This "fix" inverted them; #158 reverted to the spec order.

- **Problem:** Per the F/D spec, compare funct3 encodes `000=FEQ, 001=FLT, 010=FLE`, but both the disassembler table (`{"fle","flt","feq"}`) and the lifter table (`{FLe*, FLt*, FEq*}`) mapped `0→FLe, 2→FEq`. `src/interp.cpp`'s independent `f3` dispatch had the same transposition (`f3==2 → ==`), so machine `feq.s` emulated and decompiled as `<=` — wrong on real hardware, invisible to the differential harness which compares the two consistently-wrong implementations.
- **Fix:** All three tables inverted to `0=FEQ, 1=FLT, 2=FLE` — **this was itself the bug**; #158 reverted them to the spec order `0=FLE, 1=FLT, 2=FEQ` (`src/riscv.cpp` disasm + lifter, `src/interp.cpp` case 7).
- **Test:** Suite green with zero drift.

#### #144: `buildFunction` dropped empty-statement `Fall` blocks, corrupting the CFG
**Severity:** Medium (spurious `return`, lost edges, dropped blocks) · **Difficulty:** Medium *(audit finding; required tracing leader/terminator interaction)*

- **Problem:** `liftInsn` produces zero statements + `TermKind::Fall` for `fence` and any insn whose only destination is `x0` (`nop`, `c.nop`, `mv x0,…`). When such an insn landed alone on a leader boundary, `buildFunction` skipped the block entirely: a predecessor's `Fall` found no `blockAt` entry and was rewritten to `Return` (fallthrough miscompiled as early return), `Jump`/`CondJump` edges to it vanished silently, and blocks reachable only through it were pruned as unreachable.
- **Fix:** The skip was removed — an empty-statement `Fall` block is harmless and preserves all edges. (`block.end == 0` still skips blocks that decoded nothing.)
- **Test:** Suite green with zero drift.

#### #152: DWARF names `csr`/`csr_*` collided with emitted CSR lvalues
**Severity:** Low (invalid emitted C / silent wrong assignment) · **Difficulty:** Easy *(Zicsr audit finding)*

- **Problem:** `csrLvalue` prints `csr.mstatus` / `csr_0xNNN` pseudo-identifiers, but `isGeneratedName` blocked only `tmp_*`/`local_*`/`<reg>_<seq>`/`tmpN`. A DWARF local or parameter named `csr` produced `int32_t csr;` followed by `csr.mstatus` accesses (invalid C and wrong meaning); a local named `csr_0x300` was silently assigned to by the unknown-CSR lvalue.
- **Fix:** `isGeneratedName` now also rejects `nm == "csr"` and the `csr_` prefix, so such DWARF names are not admitted as user identifiers.
- **Test:** Suite green with zero drift.

#### #154: `fcvt.s.d`/`fcvt.d.s` did not canonicalize NaN results in the emulator
**Severity:** Medium (emulator/decompiler divergence on NaN inputs) · **Difficulty:** Easy *(FP-semantics audit finding)*

- **Problem:** The interp `case 10` converted via `doubleToBits(bitsToDouble(fa, srcW), dstW)` with no NaN check, propagating the source NaN payload (quieted/shifted by the host conversion). The IR folder returns `canonicalNan(dstW)` and the spec mandates canonical NaN — so `fcvt.d.s` of `0x7fa00001` produced `≈0x7ff4000020000000` in the emulator vs `0x7ff8000000000000` in folded IR.
- **Fix:** `std::isnan(d)` now selects `fp::canonicalNan(dstW)` before `doubleToBits`, matching the folder.
- **Test:** Suite green with zero drift.

#### #155: Emulator never NaN-boxed 32-bit values written to FP registers
**Severity:** Medium (spec violation; `.d` ops on `.s`-written regs diverged from hardware) · **Difficulty:** Medium *(required auditing every `fregs` write site)*

- **Problem:** With FLEN=64, every write of a 32-bit value to an `f` register must set the upper 32 bits to all 1s (spec D-ext "NaN Boxing of Narrower Values"). The emulator zero/sign-extended instead: `flw` zero-extended, `fmv.w.x` zero-extended, and `.s` arithmetic results were sign-extended by `doubleToBits`. Observable: `flw f0, 1.0f` then `fclass.d f0` yielded `1<<5` (denormal) instead of the hardware-correct `1<<9` (negative quiet NaN, boxed `0xFFFFFFFF3F800000`); `fsd`/`fadd.d` on `.s`-written regs likewise diverged.
- **Fix:** New `boxF(bits, w)` helper ORs `0xFFFFFFFF00000000` for `w == 4`, applied at every `fregs` write site: `flw`/`fld`, FMA, arith, `fsqrt`, `fsgnj*`, `fmin`/`fmax`, `fcvt` int→float and `fcvt.s.d`/`fcvt.d.s`, and `fmv.w.x`. `.s` readers already mask to the low 32 bits, so boxing is invisible to them.
- **Test:** `dc_tests` FP expectation updated to the boxed `0xFFFFFFFF40400000`; suite green with zero drift.

#### #156: Emitted `fsgnjx` used `copysign(a, a*b)` — wrong sign whenever the product is NaN
**Severity:** Medium (emitted-C miscompile; emulator/folder were already correct) · **Difficulty:** Easy *(audit finding)*

- **Problem:** `sign(a*b)` equals `sign(a) XOR sign(b)` only for finite nonzero products. `fsgnjx(+inf, +0.0)`: `inf*0 = NaN` whose sign is not the XOR, so emitted `copysign(inf, -NaN)` produced `-inf` where spec requires `+inf`; NaN operands likewise propagated the wrong sign.
- **Fix:** The sign source is now `copysign(±1.0, a) * copysign(±1.0, b)` — `copysign` extracts exactly the sign bit (correct for NaN/inf) and the product is always ±1, never NaN. Single-precision uses `copysignf`/`1.0f`.
- **Test:** Suite green with zero drift.

#### #157: FMA `funct3` rounding-mode field ignored; reserved `rm` encodings accepted
**Severity:** Low (reserved-encoding acceptance; non-RNE modes silently treated as RNE) · **Difficulty:** Easy *(audit finding)*

- **Problem:** For R4-FP, `funct3` is the static rounding mode (`rm`): 0-4 valid (RNE/RTZ/RDN/RUP/RMM), 5-7 reserved. Neither `fpFmaOk` nor the interp FMA case inspected it — `fmadd.s` with `rm=111` executed as RNE instead of being rejected, and `rm=001..100` silently ran RNE.
- **Fix:** `fpFmaOk` takes `funct3` and rejects reserved modes; the interp FMA case rejects likewise. **Superseded by #160:** the valid set is `rm ∈ {0–4, 7}` (7 = dynamic `frm`), only 5–6 are reserved — this entry's `rm > 4` rejection wrongly dropped `rm=7`. Non-default-but-valid modes (1-4) still decode and execute with RNE semantics — same documented RNE-only limitation as the rest of the FP pipeline.
- **Test:** Suite green with zero drift.

#### ISA decode-table audit batch (spec-verified against the RISC-V ISA manual)

A dedicated audit of every decode/lift/interp table against the spec encodings found that two earlier "fixes" were themselves defects, plus five genuine decode bugs. All verified against `riscv-opcodes`/isadoc encodings before patching.

#### #158: FP compare funct3 order — #139's "fix" was the actual bug
**Severity:** High (silent miscompile — `<=` decompiled as `==` and vice versa on real hardware) · **Difficulty:** Easy *(spec re-verification overturned an earlier audit-driven change)*

- **Problem:** The ISA spec encodes FP compares as `funct3 000=FLE, 001=FLT, 010=FEQ` (`feq.s` = funct3 `010`). #139 inverted all three tables to `0=FEQ, 1=FLT, 2=FLE` on a bad audit claim — after which `fle.s`/`flt.s`/`feq.s` decoded, lifted, and emulated swapped relative to hardware.
- **Fix:** Reverted disassembler, lifter, and interp tables to `0=FLE, 1=FLT, 2=FEQ`. Verified against `isadoc`/`riscv-opcodes` (`feq.s` funct3=`010`).
- **Test:** Suite green with zero drift.

#### #159: `fcvt.s.d` / `fcvt.d.s` conversion direction swapped in lifter and emulator
**Severity:** High (wrong-width FP conversion — double treated as single and vice versa) · **Difficulty:** Easy *(spec encoding check)*

- **Problem:** Per spec, `fmt=0, rs2=1` is `FCVT.S.D` (double→single) and `fmt=1, rs2=0` is `FCVT.D.S` (single→double). The disassembler printed the right mnemonic, but the lifter (`fmt==1 ? FCvtSD : FCvtDS`) and the interp (`srcW/dstW` selection) were backwards — an earlier agent's "self-caught correction" had inverted them, so `fcvt.d.s` widened what should narrow and vice versa.
- **Fix:** Lifter now maps `fmt==0 → FCvtSD` (D→S), `fmt==1 → FCvtDS` (S→D); interp selects `srcW=8/dstW=4` for fmt=0 and `srcW=4/dstW=8` for fmt=1. Verified against encodings `0x40100053` (FCVT.S.D) and `0x42000053` (FCVT.D.S).
- **Test:** Suite green with zero drift.

#### #160: OP-FP rounding-mode field rejected valid encodings; FMA `rm=7` dropped
**Severity:** Medium (valid-instruction coverage loss) · **Difficulty:** Medium *(required distinguishing rm-field vs selector-field funct3 uses)*

- **Problem:** Two related rounding-mode validation bugs. (a) `fpArithOp`/interp `fpArithSel` required `funct3==0` for fadd/fsub/fmul/fdiv/fsqrt and all fcvt groups — but there `funct3` **is** the `rm` field, so legal `rm=1–4,7` encodings were rejected. (b) #157's FMA fix rejected `rm>4`, dropping `rm=7` (dynamic `frm`) which is legal; only `rm=5,6` are reserved.
- **Fix:** Added `fpRmOk` accepting `rm ∈ {0–4, 7}`; applied it to OP-FP arith/fsqrt/fcvt validation in decoder and the mirrored interp selector; `fpFmaOk` + interp FMA now reject only `rm=5,6`. Non-RNE modes still execute as RNE (documented limitation).
- **Test:** `dc_tests` updated — the old "bad f3" case used `rm=3` (legal round-up); now tests `rm=5` rejection.

#### #161: Compressed `c.lui` with zero immediate accepted as `lui rd,0`
**Severity:** Low (reserved-encoding acceptance) · **Difficulty:** Easy

- **Problem:** `c.lui` with `imm=0` is a reserved/hint encoding per spec; both the decoder and the RVC expander accepted it and lifted `lui rd, 0`.
- **Fix:** Both expander paths reject `imm == 0`.
- **Test:** Suite green with zero drift.

#### #162: `ecall`/`ebreak` accepted nonzero `rs1`/`rd` fields
**Severity:** Low (reserved-encoding acceptance) · **Difficulty:** Easy

- **Problem:** SYSTEM decode accepted `ecall`/`ebreak` with arbitrary `rs1`/`rd` field values; spec requires both fields zero (`0x00000073`/`0x00100073` exact).
- **Fix:** Decode now requires `rs1==0`, `rd==0` and the correct immediate for both instructions.
- **Test:** Suite green with zero drift.

#### #163: `add.uw` decoded under wrong funct7 (`0x10` instead of `0x04`)
**Severity:** Medium (real `add.uw` instructions missed; wrong funct7 collided with `shNadd.uw` space) · **Difficulty:** Easy *(spec table check)*

- **Problem:** OP-32 `add.uw` is `funct7=0x04, funct3=0`; the decoder used `0x10` (which is the `shNadd.uw` funct7 — only funct3 `2/4/6` are valid there). Real `add.uw` encodings fell through to reserved, and the wrong funct7 could misdecode.
- **Fix:** `add.uw` now requires `funct7==0x04 && funct3==0`; `sh1/2/3add.uw` remain `funct7==0x10`. Test vector updated to the correct encoding.
- **Test:** Suite green with zero drift.

#### Control-flow structuring fixes (emit.cpp)

#### #164: `emitLoop` for-branch fired on `forShape` alone, skipping `forEmittable` predecessor invariants
**Severity:** High (misstructured loops — init emitted twice / `continue` skipping the step) · **Difficulty:** Medium

- **Problem:** `emitSeq`'s pre-header skip requires `forEmittable` (which adds header-preds == {preHeader,latch} and latch-preds-inside-body checks on top of `forShape`), but `emitLoop`'s for-branch tested only `forShape`. On shapes where `forEmittable` fails, the pre-header statements were consumed by neither path correctly — the two sites disagreed.
- **Fix:** The for-branch now requires `forEmittable(h, L) && forShape(...)`, restoring the invariant that both sites agree.
- **Test:** Suite green with zero drift.

#### #165: Do-while rotation lacked an in-body predecessor check on the header
**Severity:** High (extra back-edge emits `continue` that runs the exit test before header statements — wrong iteration order) · **Difficulty:** Medium

- **Problem:** `doWhileOk` validated only that the path from the exit test to the back-edge was statement-free, but never checked that the header's *in-body* predecessors were exactly the canonical latch tail (or the header itself). A second back-edge would emit `continue`, whose C semantics run the rotated exit test before `h.stmts` — the machine runs the statements first.
- **Fix:** Added `headerPredsOk`: exactly one in-body predecessor of `h`, which must be `h` itself (self-loop with `bodyNext==h`) or a statement-free `Jump→h` block outside any nested loop (`inNestedLoop` helper). Otherwise the loop falls back to `while`/goto forms.
- **Test:** Suite green with zero drift.

#### #166: `preDecls_` for-init emitted the type on every declarator
**Severity:** Medium (invalid C — `for (int32_t a = 1, int32_t b = 2; …)`) · **Difficulty:** Easy

- **Problem:** Promoted zero-drop pre-header assigns share one decl-specifier, but the emitter printed `typeName` before every declarator.
- **Fix:** `typeName` is emitted only for `i == 0`; subsequent declarators print bare `name = rhs`.
- **Test:** Suite green with zero drift.

#### #167: `recoverSwitches` could set a null `switchIndex` → `switch (0)`
**Severity:** Low (always-default switch on malformed recovery) · **Difficulty:** Easy

- **Problem:** If index resolution produced a null `ExprPtr`, the switch still recovered with `switchIndex = nullptr`, emitting `switch (0)`.
- **Fix:** Guard `if (!switchIndex) continue;` before marking `isSwitch`.
- **Test:** Suite green with zero drift.

#### #168: DWARF4/pre-v5 `.debug_line`/`.debug_info` header support
**Severity:** Medium (feature gap — DWARF ≤ v4 binaries got no line/type info) · **Difficulty:** Medium *(agent-implemented, verified)*

- **Problem:** The parser gated DWARF5-only fields (`max_ops`, directory/file format tables) on `version >= 5` incorrectly in places and rejected CU versions outside 2–5; pre-v5 line-program headers (pre-`header_len` formats) were unhandled.
- **Fix:** Version-gated fields correctly, CU version validated 2–5, `progPos = headerStart + header_len` per spec for v4+, `defAddrSize` plumbed through. New `dc_dwarf_tests` binary registered in CMake.
- **Test:** `dc_dwarf_tests` passes; full suite green.

#### RV32A atomics audit batch

#### #169: `amoor.w` used funct5 `0x0a`; spec encoding is `0x08`
**Severity:** High (real `amoor.w` rejected as reserved; reserved `0x0a` accepted and emitted as OR) · **Difficulty:** Easy *(spec table check; consistent wrongness across all four sites defeated differential testing)*

- **Problem:** The AMO funct5 table had `amoor = 0x0a`, but per the spec `amoor = 01000 (0x08)` and `01010 (0x0a)` is reserved. Decoder, disassembler, lifter, and the independent interp dispatch all agreed on the wrong value — real `amoor.w` (funct7 `0x20`–`0x23`) failed to decode and garbage `0x0a` encodings silently executed as OR.
- **Fix:** `0x0a` → `0x08` in `riscv.cpp` decode/disasm/lift and `interp.cpp`. Test vectors updated; `0x0a` added as a rejected-hole check.
- **Test:** Suite green with zero drift.

#### #170: `recoverFrame` promoted atomic stores to plain slot assigns, destroying atomic semantics
**Severity:** High (silent miscompile — `amoadd.w (sp),a0` became `local_N = a0`; `lr.w` became `local_N = 0`) · **Difficulty:** Medium *(required tracing the all-or-nothing promotion invariant)*

- **Problem:** Phase-3 store promotion handled every `StmtKind::Store` without checking `stmt.atomic`. An AMO/sc on a promotable `sp+off` slot became `Assign(slotReg, rs2)` — losing the read-modify-write and sc conditionality; `lr.w` (null value) became `slotReg = 0`. The sibling result assign's `Load(sp+off)` was likewise rewritten to a slot-register read.
- **Fix:** Pre-scan before phase 3: if any atomic store's address matches a promotable slot (via `spOffsetOf`/`fpOffsetOf` with the block's sp delta), bail `recoverFrame` for the whole function — promotion is all-or-nothing across blocks, so partial application would corrupt semantics. Atomic ops on globals/non-slot addresses still recover normally.
- **Test:** Suite green with zero drift.

#### #171: `sc.w` cleared the reservation only on success
**Severity:** Medium (emulator let a second `sc.w` succeed where hardware guarantees failure) · **Difficulty:** Easy *(spec text: SC invalidates the reservation regardless of outcome)*

- **Problem:** The reservation was cleared only inside the `reservationAddr == addr2` success branch. `lr.w (p)` … `sc.w (q)` (fails) … `sc.w (p)` succeeded in the emulator but must fail on hardware — the first `sc.w` invalidates *any* held reservation.
- **Fix:** `sc.w` now clears `reservationAddr` unconditionally before evaluating success.
- **Test:** Suite green with zero drift.

#### #172: LR/SC reservation invalidation missed overlapping and FP stores
**Severity:** Medium (reservation survived writes to part of the reserved word) · **Difficulty:** Easy

- **Problem:** Plain `sb/sh/sw` invalidated the reservation only on exact address equality — a `sh` inside the reserved word or an overlapping unaligned `sw` left it valid. `fsw/fsd` never checked `reservationAddr` at all.
- **Fix:** Store cases now invalidate when the written byte range overlaps the reserved word (`addr <= res && addr+size > res`), applied to integer stores, AMOs, and FP stores.
- **Test:** Suite green with zero drift.

#### SYSTEM-instruction integration audit batch

#### #173: Privileged pseudo-syscalls inherited the ecall ABI model — phantom register reads/defs
**Severity:** High (latent miscompile — `wfi`/`fence.i` clobbered `a0–a7`/`t0–t6` in SSA, letting DCE delete live definitions) · **Difficulty:** Medium *(required gating ~10 register-model sites on `syscallNum`)*

- **Problem:** `mret`/`sret`/`uret`/`wfi`/`sfence.vma`/`fence.i` lift as `StmtKind::Syscall` with `syscallNum` 2–7, but every register-model site treated all syscalls as ecall/ebreak: `collectStmtReadsAll`/`collectStmtDefs` (ir.cpp) and ~10 passes.cpp replicas (`bumpImplicit`, `stmtImplicitRegRead`, liveness use/def, backward walk, `transferFacts` kill, `syscallClobbers` sites, arg-state tracking, reaching-def resolution, closed-pair scan) all added a0–a7 reads and a0–a7+t0–t6 defs. A `wfi` in an idle loop created clobber versions that stole post-wfi reads; `a0 = expr; wfi; return a0` could drop the assign.
- **Fix:** All register-model sites now gate on `syscallNum <= 1` (only ecall=0/ebreak=1 read/clobber the integer ABI). Side-effect/barrier classification (memory-fact kills, DCE protection) intentionally unchanged — conservative. `ssa.cpp` needed no change (uses canonical helpers). Tests updated: `makeSyscall(64)`→`makeSyscall(0)` where ecall was intended, plus new pseudo-syscall empty-reads/defs assertions.
- **Test:** Suite green; new coverage asserts pseudo-syscalls produce no reads/defs.

#### #174: Reservation-overlap check wrapped at 2^32
**Severity:** Low (missed invalidation only for reservations/stores near the top of the 4 GiB space) · **Difficulty:** Easy

- **Problem:** `addr2 + size > reservationAddr` computed in `uint32_t` — `addr2` near `0xFFFFFFFF` wrapped the sum, so `lr.w` at `0xFFFFFFFC` followed by an overlapping `fsd`/`sw` failed to invalidate and a later `sc.w` wrongly succeeded.
- **Fix:** All three overlap checks (integer store, AMO, FP store) now compute the end address in `uint64_t`.
- **Test:** Suite green with zero drift.

#### DWARF/project/CLI/harness audit batch

#### #175: DWARF5 `DW_LLE_offset_pair` loclists used the function's `low_pc` as the CU base
**Severity:** Medium (locals silently lose DWARF names/types on multi-function CUs) · **Difficulty:** Medium *(required distinguishing CU base from function range)*

- **Problem:** `collectLocSlots` passed `fnBegin` (the function's `low_pc`) as `cuBase` to `parseLocEntries`, but `DW_LLE_offset_pair` offsets are relative to the *compilation unit's* base address (the CU DIE's `DW_AT_low_pc`). GCC emits one CU per `.c` file with many functions — for any function whose `lowPc` differs from the CU base, every loclist range shifted by the delta and the `fnBegin`/`fnEnd` filters dropped them all.
- **Fix:** The CU base is now read from `cu.dies.front()`'s `DW_AT_low_pc` (falling back to `fnBegin` when absent); passed to both the v5 `parseLocEntries` and v4 `parseLocEntries4` paths.
- **Test:** Suite green with zero drift.

#### #176: `isGeneratedName`/`regSpellings` missed FP-register ABI names
**Severity:** Medium (DWARF identifier colliding with live FP-register spelling → invalid C / wrong binding) · **Difficulty:** Easy *(same defect class as #152 `csr`/`csr_*`)*

- **Problem:** The generated-name filter covered `tmp_*`/`local_*`/`csr*`/`<x-reg>_<seq>` but not the FP ABI spellings `ft0–ft11`/`fs0–fs11`/`fa0–fa7` (live in RV32FD bodies) nor FP SSA-split bases (`ft0_3`). A DWARF parameter or local literally named `ft0` passed all filters and collided with the FP register spelling in the emitted body.
- **Fix:** `regSpellings` now includes all 32 `regName(fpRegAt(i))` spellings; `isGeneratedName` rejects exact FP names and `fp*_<digits>` SSA-split forms via the shared spelling set.
- **Test:** Suite green with zero drift.

#### #177: difftest `callNative` arg-shuffle could read out of bounds
**Severity:** Low (latent UB — any future target with `argBase ≥ 13` indexed past `regs[3]`) · **Difficulty:** Easy

- **Problem:** `regs[base]`/`regs[base+1]`/`regs[base+2]` were guarded only on the upper side (`< 3`); `base = argBase - 10` could also go negative or exceed 2.
- **Fix:** All three reads now bounds-check `0 <= idx < 3`, defaulting to 0.
- **Test:** Differential suite green.

#### #178: difftest `expandC` accepted reserved `c.lui` imm==0 that the decompiler rejects
**Severity:** Low (decoder asymmetry — the harness exists to catch exactly this) · **Difficulty:** Easy

- **Problem:** The harness's independent RVC expander accepted `c.lui` with zero immediate (a reserved/hint encoding rejected by `riscv.cpp` since #161).
- **Fix:** The non-`sp` `c.lui` path now returns false on `imm == 0`, matching the decompiler.
- **Test:** Differential suite green.

#### #179: Synthesized `entry` fallback name persisted as authoritative in `--save`
**Severity:** Low (a later `--load` renames whatever real symbol sits at the entry address to `entry`) · **Difficulty:** Easy

- **Problem:** When function discovery finds nothing, `fallback.name = "entry"` is pushed into `functions`; `--save` then wrote `(entry_addr, "entry")` into `symbolNames`, and `--load`'s `renameSymbolAt` unconditionally applied it — clobbering a genuine symbol name at that address.
- **Fix:** The save loop skips `sym == &fallback`.
- **Test:** `project_save_load` green.

#### Type/pointer-recovery audit batch

#### #180: `recoverFrame` promoted overlapping stack slots at different offsets
**Severity:** Medium (stale-memory miscompile) · **Difficulty:** Medium *(required byte-range reasoning, not offset equality)*

- **Problem:** `slotWidth` was keyed by exact offset only. `sw -20(sp)` (bytes `[-20,-16)`) and `sw -18(sp)` (`[-18,-14)`) each recorded separate entries and both promoted to independent slot registers — but on the machine the second store clobbers the upper half of the first. Recovered output `local_20 = a0; local_18 = a1; x = local_20` returned `a0` where hardware returns a mix. Same hole let a promoted word coexist with an overlapping narrow raw access whose memory the slot register never sees.
- **Fix:** `slotCheck` now rejects (returns 0 → whole-function bail) any new access whose `[off, off+w)` byte range intersects a recorded range that isn't identical in offset *and* width.
- **Test:** `testFrameRecoveryOverlapAbort` — overlapping w4/w4 at -20/-18 leaves IR intact.

#### #181: `pseudoFor` SSA-split pseudos could collide with the FP register file
**Severity:** Low (requires ~128 versions of one blocked register; then pseudo prints/behaves as `ftN`) · **Difficulty:** Easy

- **Problem:** `0x2000 + (seq << 6) + orig` with `seq` capped at `0x3FF` produces IDs up to ~`0x11FBF`; at `seq == 0x80` the encoding lands on `0x4000–0x401F` = `F0–F31`, and `isFpReg` is checked *before* the `>= 0x2000` split decode in `regName` and every walker.
- **Fix:** `seq` cap lowered to `0x80`, keeping all split pseudos below `0x4000`.

#### #182: `inferRegTypes` treated pseudo-syscalls as full ABI clobbers
**Severity:** Low (missed pointer recovery only — never wrong types) · **Difficulty:** Easy *(same defect class as #173 — one more ungated site)*

- **Problem:** The `StmtKind::Syscall` case inserted `a0–a7`/`t0–t6` into `clobbered` for every syscall number while `collectStmtDefs`/`collectStmtReadsAll` correctly restrict the ABI model to `syscallNum <= 1`. A pointer candidate living in those registers across `mret`/`wfi`/`fence.i` lost candidacy.
- **Fix:** The clobber loop is gated on `stmt.syscallNum <= 1`.

#### #183: `recoverFrame::checkExpr` lacked `Expr::Kind::FImm`
**Severity:** Low (any FP constant aborted frame recovery for the whole function) · **Difficulty:** Easy

- **Fix:** `FImm` returns true (no register reads), matching `Imm`/`Ssa`/`Opaque`.

#### #184: `classifyDef` missed `MulHU`/`MulHSU` → `U32`
**Severity:** Low (unsigned-high products typed `I32`; cosmetic + weakens `callArgDefs` feedback) · **Difficulty:** Easy

- **Fix:** Both ops added to the `U32` root condition.

#### #185: Switch jump-table read wrapped at 2^32
**Severity:** Low (practically unreachable — tables aren't mapped at the top of the 4 GiB space) · **Difficulty:** Easy

- **Fix:** `base + i*4` computed in `uint64_t` with an explicit `> 0xFFFFFFFF` reject before `readU32`.

- **Skipped (precision-only, conservative direction):** `argTypeFeedback` CondJump guard asymmetry (#4 — missed feedback only), `return p + i` pointer evidence incompleteness (#5 — signature precision, body still correct).
- **Also cleaned:** `evalConst` FP/`Fma`/`FImm` `-Wswitch` warnings (all correctly returned false via fallthrough; now explicit `default:` cases). Build is warning-free.

#### Latest-batch audit (Zicond / pseudo-syscalls / DWARF / difftest)

#### #186: Reservation invalidation tested base-byte coverage, not interval overlap
**Severity:** High (emulator `sc.w` could wrongly succeed after partial/interior writes — difftest fidelity) · **Difficulty:** Medium *(the #172 fix kept the same predicate shape)*

- **Problem:** All three invalidation sites used `addr2 <= reservationAddr && addr2 + size > reservationAddr` — true only when the store range *contains* the reserved word's first byte. A `sw`/`sh`/`sb`/`fsw`/`fsd`/AMO beginning *inside* `[res, res+4)` (e.g. `sw` at `res+1`) or overlapping only its tail wrote reserved bytes yet left the reservation set, so a later `sc.w` wrongly succeeded. Near `0xFFFFFFFF`, a store at `res+2` also slipped through.
- **Fix:** Proper half-open interval intersection in `uint64_t` at all three sites (integer store, AMO, FP store): `addr2 < res + 4 && addr2 + size > res`. Verified no false positives under the emulator's wrapping `addr + i` byte writes — any intersecting unwrapped range provably writes a reserved byte.
- **Test:** 7 new cases in the atomic interp suite — `sw`/`sh`/`sb` interior overlaps, `fsw`/`fsd` tail/interior, adjacent non-overlapping stores (must *not* invalidate), AMO at `res+1`. Near-top wrap remains untested (FlatMem is flat) — verified by inspection.

#### #187: `analyzeSignature` modeled every syscall as an ABI-clobbering call
**Severity:** Medium (pseudo-syscalls suppressed post-`wfi`/`mret` register reads and invented a return value → dropped params/locals, mis-signed functions) · **Difficulty:** Easy *(same defect class as #173/#182)*

- **Problem:** The `StmtKind::Syscall` case unconditionally `noteWrite` `a0–a7`/`t0–t6` and set `sig.returnsValue = true` for all syscall numbers, contradicting the gated `collectStmtDefs`/`collectStmtReadsAll` model (`syscallNum <= 1` only).
- **Fix:** The whole block is gated on `stmt.syscallNum <= 1`.

#### #188: DWARF loclist CU-base fallback assumes single-function CUs
**Severity:** Low (documented limitation, not a code change) · **Difficulty:** n/a

- **Problem:** When the CU DIE lacks `DW_AT_low_pc`, `collectLocSlots` falls back to `fnBegin` — exact for single-function CUs but wrong for a multi-function CU omitting the attribute (reintroduces the #175 shift).
- **Resolution:** Documented the assumption in `dwarf.cpp`. The v4 parser's `cuBase` parameter is dead anyway (absolute entries ignore it; `(0,X)` selection sets its own base). Multi-function CUs without CU `low_pc` are not produced by GCC in practice.

- **Skipped (conservative, not correctness):** ~10 `passes.cpp` sites still treat pseudo-syscalls as full caller-saved clobbers/barriers (CSE kills, tail-call env clears, const-env erasure, exit classification) — missed optimizations only, matching the audit's assessment.
- **Audit verified correct:** Zicond encodings + operand order + Select emission, all gated syscall helpers, privileged decode/lift, difftest guards, `&fallback` pointer stability (independently confirmed), generated-name filtering, DWARF loclist parsers.

#### ELF/interp/cfg audit batch

#### #189: `ecall`/`ebreak` faulted in the emulator but fall through in the IR
**Severity:** Medium (`--emulate` died with "faulted" on any function reaching a syscall — disagreed with the decompiler's own model) · **Difficulty:** Medium *(required choosing honest semantics over silent wrongness)*

- **Problem:** `liftInsn` models `ecall`/`ebreak` as fall-through `StmtKind::Syscall` markers, but `stepInsn` returned -1 (fault). The two consumers of the ISA disagreed on control flow for the same encoding.
- **Fix:** `stepInsn` returns a new distinct code `-3` for `ecall`/`ebreak` (execution cannot cross a syscall boundary — not a fault, not budget); `Emulator::Result` gains `syscall`; `--emulate` prints "stopped at ecall/ebreak at pc=…". NOP-continue was rejected: silently executing past a syscall produces garbage results.
- **Test:** `stepInsn` returns -3 for both encodings; reserved funct12 still -1.

#### #190: `fingerprint()` collided for binaries differing outside the sample
**Severity:** Low-Medium (`--load` sanity check silently accepted wrong project files) · **Difficulty:** Easy

- **Problem:** The hash covered section headers + 256 bytes of the first exec section only — `.rodata`/`.data`/`.text` past the head, program headers, and symbols were invisible.
- **Fix:** Now mixes all program-header fields and samples up to 256 bytes of *every* `SHF_ALLOC` section under an 8 KiB total budget.

#### #191: RELA `entsize` 13–15 mis-strided relocation entries
**Severity:** Low (crafted ELF only; bounds-checked so garbage-in not memory-unsafe) · **Difficulty:** Easy

- **Fix:** RELA sections with `entsize` other than the well-formed 12/16 are skipped.

#### #192: `isExecutableAddress`/`sectionEnd` first-match on overlapping sections
**Severity:** Low (crafted ELF; feeds function-discovery bounds) · **Difficulty:** Easy

- **Fix:** Both now prefer `SHF_EXECINSTR` sections containing the address over non-exec sections listed first.

#### #193: Partial stores committed before a fault
**Severity:** Low (emulator fidelity — `write64`/byte-wise `MemAccess::write` could leave half a store on region-edge faults) · **Difficulty:** Easy

- **Fix:** `Emulator::write` validates the whole byte range before committing any byte; `write64` probes both 4-byte halves via `mem.read` before writing (MemAccess has no atomic wide write).

- **Documented, not changed:** privileged-insn emulator/decompiler divergence (comment added — emulator executes `mret`/`sret`/`uretd`, decompiler treats as opaque); all emulator regions writable incl. `.text` (documented `--emulate` limitation); `SHT_SYMTAB_SHNDX` unresolved (>64K symbols, acceptable); PLT `view()` overlap (crafted ELF); `sub_` decimal-vs-hex naming inconsistency; `functionAt` O(n) (fine at real symbol counts); misaligned accesses byte-compose (legal "may not trap" choice).

#### #194: FP operands printed at top precedence — `Select` swallowed by surrounding operator
**Severity:** High (miscompile — `(a + c ? x : y)` parses as `(a + c) ? x : y`) · **Difficulty:** Easy

- **Problem:** FP `BinOp` emission printed both operands with `print(expr, 0)`. Single-precision operands were incidentally protected by the `(float)(...)` cast, but double-precision operands went in bare — a nested `Select` (precedence ~20) bound looser than the FP operator, so `FAddD(c ? x : y, z)` emitted `(c ? x : y + z)`-shaped text that reparsed as `c ? x : (y + z)`. Same hazard for `FEqD`/`FLtD` comparisons.
- **Fix:** FP operands now print at atomic precedence (`print(..., 100)`) for both single and double paths.

#### #195: `fpImmText` emitted invalid C literals and lossy NaN
**Severity:** High · **Difficulty:** Medium

- **Problem:** `%.*g` formatting produced `5`/`-0` for integral values, which became `5f`/`-0f` after the `f` suffix — not valid C literals. NaN used `__builtin_nan*("")`, collapsing every payload to the canonical quiet NaN and losing the sign bit, so `fmv.x` observations and NaN-payload comparisons would change.
- **Fix:** Integral results get `.0` (or `.0f`) appended; NaN emits bit-exact constructors `dc_u32f(0x…)`/`dc_u64d(0x…)` (new `dc_u64d` helper alongside the existing `dc_u32f`).

#### #196: Composite pointer arithmetic rescaled by C element size
**Severity:** High (miscompile — `(p + i) + 8` on `int32_t *` printed `… + 8`, i.e. +32 bytes) · **Difficulty:** Medium

- **Problem:** The `intptr_t` byte-arithmetic spelling for pointer±integer only fired when the pointer operand was a bare `Reg`. A composite pointer expression (`Add(p, i) + 8`) fell through to plain C pointer arithmetic, silently scaling the integer operand by the pointee size.
- **Fix:** New `exprPtrType` helper recovers the pointer type through `Add`/`Sub`/`Select` chains; the `intptr_t` path now applies to any composite pointer operand whose element size exceeds 1.

#### #197: `ptr + ptr` emitted a pointer-typed result for integer machine arithmetic
**Severity:** High · **Difficulty:** Medium

- **Problem:** `p + q` on two pointer-typed registers emitted `(T*)((intptr_t)p + (intptr_t)q)` — pointer-typed — so scalar destinations got no cast (`x = p + q` stayed pointer-valued downstream) and `exprPrintsPtr` reported the sum as a pointer.
- **Fix:** ptr+ptr `Add` now prints `((intptr_t)p + (intptr_t)q)` — an integer result. `exprPrintsPtr`/`exprPtrType` updated to match (Add is pointer-typed iff exactly one operand is). Pointer-typed destinations still get a `(T*)(intptr_t)(…)` cast in `Assign`.

#### #198: Pointer↔scalar `Assign` casts only handled bare `Reg` values
**Severity:** Medium · **Difficulty:** Easy

- **Problem:** `x = p` needed an explicit cast to stay valid C, but the check required `value->kind == Reg` — a `Select` of pointers or composite pointer arithmetic assigned to a scalar (or vice versa) emitted a type-mismatched assignment.
- **Fix:** The cast now keys on `exprPrintsPtr(value)` for any non-`Imm`/non-scalar-`Bin` expression; `Bin` values are covered by `ptrArithIntDstRhs` (scalar dst) plus a new reverse cast for integer-printing `Bin`s into pointer destinations.

#### #199: `ecall`/`ebreak` emitted `/* ecall */;` — the modeled `a0` result was silently dropped
**Severity:** Medium · **Difficulty:** Medium

- **Problem:** The IR models ecall/ebreak as reading `a0..a7` and defining `a0` (plus caller-saved clobbers), but emission produced a bare comment — `a0` kept its stale pre-syscall value, diverging from the SSA/liveness model.
- **Fix:** Emits `a0 = dc_ecall(a0, …, a7);` / `dc_ebreak(…)` helper calls (helpers emitted only when a real syscall exists; they pass `a0` through since kernel semantics are unknowable). `prepare()` backfills `a0..a7` into `sig_.locals` so every named ABI register is declared. `dc_sc_w` also now clears the reservation unconditionally per spec (was success-only).

#### #200: `pseudoFor` overflow aliased distinct SSA versions onto the architectural register
**Severity:** Medium (latent miscompile at >128 versions/reg) · **Difficulty:** Medium

- **Problem:** At `seq >= 0x80` the pseudo encoding would collide with FP register IDs (`0x4000+`), so the safety valve returned the bare architectural register — every overflow version silently merged into one name.
- **Fix:** A capacity pre-check counts worst-case pseudo demand per register (statement defs + phi versions) before any mutation; exceeding `0x80` skips the split entirely rather than aliasing. The safety valve remains as a last resort.

- **Documented, not changed:** ordinary emitted stores and AMO helpers don't invalidate `dc_resv` (only `lr.w`/`sc.w` manage it — noted in the helper comment); function-discovery table-byte filtering landed as a feature (trial-validated sweep in `cfg.cpp`, not a bug fix).

#### #201: `exprPtrType`/`exprPrintsPtr` disagreed on `Select` — `cond ? p : 0` pointer arithmetic mis-scaled
**Severity:** High (miscompile — `(c ? p : 0) + k` on `int32_t *` let C scale `k` by 4) · **Difficulty:** Medium

- **Problem:** `exprPrintsPtr(Select)` returned true when *either* arm printed pointer, but `exprPtrType(Select)` required *both* arms to share one pointer type — `cond ? p : 0` and mixed-type selects yielded `""`, so the wide-element `intptr_t` spelling was skipped and the generic path emitted plain C pointer arithmetic on a select operand.
- **Fix:** `exprPtrType(Select)` now returns the pointer arm's type when exactly one arm is pointer-typed (matching C's `?:` composite-type rules); two different pointer types stay ambiguous. `returnTypeName` also consults it for `Select` retVals so `return c ? p : 0` gets a pointer return type instead of a constraint-violating `int32_t`.

#### #202: Rejected sweep trials rolled back *other* functions' claims — real functions behind the cursor lost
**Severity:** Medium · **Difficulty:** Medium-hard *(journal scope vs. call-edge trust)*

- **Problem:** `trial()` drained *all* pending starts, so a rejected data candidate also traversed and journaled functions reached through its (bogus) call/jump edges; `rollbackTrial()` erased every journaled claim/start — including legitimate functions at addresses behind the forward-only sweep cursor, which were then never retried.
- **Fix:** Trials now traverse only the root (`traverse(root)` instead of `drain()`); foreign call/jump targets queue in `pending_` unjournaled-traversed and commit on the next pre-trial drain — restoring pre-trial call-edge trust. `rollbackTrial()` erases only the root's start/pending entry and keeps foreign discoveries.

#### #203: `dc_ecall`/`dc_ebreak` args could be pointer-typed — invalid helper call
**Severity:** Medium · **Difficulty:** Easy

- **Problem:** The emitted `a0 = dc_ecall(a0, …, a7)` passed ABI registers verbatim to an `int32_t` helper — a pointer-typed `aN` (syscall arg also dereferenced elsewhere) produced a pointer→int constraint violation, and a pointer-typed `a0` result assigned `int32_t` back without a cast.
- **Fix:** Every argument prints `(int32_t)(intptr_t)(name)` and a pointer-typed `a0` wraps the result `(T*)(intptr_t)(dc_ecall(…))`.

- **Documented, not changed:** `validateTrial` heuristic edges — data with an early `ret` within the 64-insn entry bound can still false-accept (inherent to shape checks); >64-insn entry blocks / >25% nops false-reject (retry cost bounded); `claimArms` duplicate `TrialInsn` journal entries (cosmetic — counts slightly inflate, rollback verified correct); non-Add/Sub BinOps on pointer regs unreachable (type inference vetoes); `lr.w` alignment not enforced (single-hart model); `MemAccess` lacks writability (all impls symmetric); post-syscall bare-return `classifyExit` edge (pre-existing).

#### #204: DWARF variadic functions lost `...` — `DW_TAG_unspecified_parameters` skipped but params still marked complete
**Severity:** Medium · **Difficulty:** Medium

- **Problem:** `dwarf.cpp` skipped the `DW_TAG_unspecified_parameters` DIE yet left `paramsComplete = true`; the authoritative `hasParams` override then suppressed `sig.variadic`, emitting `int32_t f(int32_t a0)` for `int f(int, ...)` and letting call-site arity trim varargs.
- **Fix:** `DwarfFunc::variadic` records the tag; `SigOverride::variadic` carries it to the emitter (appends `, ...` in both the override and inferred-param paths, including when DWARF params are incomplete); project format bumped to **v3** with a trailing `u8 variadic` per sigOverride — v1/v2 files still load (flag defaults false).

#### #205: `.debug_loclists` preferred over `.debug_loc` regardless of CU DWARF version
**Severity:** Medium · **Difficulty:** Medium

- **Problem:** Location lists were parsed from `.debug_loclists` (DWARF5 `DW_LLE_*` format) whenever the section was nonempty — a DWARF≤4 CU in a mixed-version or crafted ELF had its `sec_offset` misparsed under the wrong entry format.
- **Fix:** `CuContext::version` stored per CU; v5 CUs read `.debug_loclists` (empty section → no entries, never `.debug_loc`), v≤4 CUs read `.debug_loc` `{begin,end,len,expr}` format.

#### #206: `addrTableAt()` index multiplication could wrap `size_t`
**Severity:** Medium (malformed-input bounds bug) · **Difficulty:** Easy

- **Problem:** `index * addrSize` could wrap to a small in-bounds offset for huge `DW_FORM_addrx`-style indices, returning a wrong `.debug_addr` entry instead of rejecting it.
- **Fix:** Division-based pre-check (`index > sec.size()/addrSize`) before multiplying.

#### #207: Project type-override minimum record size rejected valid files
**Severity:** Medium · **Difficulty:** Easy

- **Problem:** `kSecTypes` count pre-check required 15 bytes/record but a minimal `SigOverride` serializes to 12 — sparse projects (or many no-op DWARF overrides) could fail to load their own output.
- **Fix:** Minimum corrected to 12 (13 with the v3 variadic byte; 12 remains a safe lower bound for the pre-check).

#### #208: `--rename` could collide with emitter-synthesized `str_<addr>`/`sub_<addr>`/`dc_*` names
**Severity:** Low · **Difficulty:** Easy

- **Problem:** `isGeneratedSymbolName` didn't cover the `str_`+hex string globals, `sub_`+hex external prototypes, or `dc_` helper namespace — a rename could produce duplicate C identifiers.
- **Fix:** `isGeneratedSymbolName` now rejects `dc_*` and `str_<hex>`/`sub_<hex>` (lowercase hexDigits alphabet) outright.

#### #209: DWARF5 line-header format counts read as ULEB128 instead of ubyte
**Severity:** Low · **Difficulty:** Easy

- **Problem:** `directory_entry_format_count`/`file_name_entry_format_count` are ubyte fields per DWARF5; ULEB decode is identical below 0x80 but misaligns the header on larger counts.
- **Fix:** Both counts now read via `r.u8()`.

#### #210: `.debug_line` program reader not bounded to the unit end
**Severity:** Low · **Difficulty:** Easy

- **Problem:** `parseLineRows` left `Reader::limit` at the whole section, so a malformed final opcode could consume bytes of the next line unit.
- **Fix:** `r.limit = h.progEnd` before the opcode loop.

- **Documented, not changed:** `--load` project files are a trusted input — type strings/member names reach emission unvalidated (canonical-type restriction applies only to `--type`); `--save` is silently ignored by early-exit modes (`--list`, `--json`, `--emulate`, call-graph queries) — documented CLI behavior; DWARF5 line file-entry `DW_FORM_data16`/flag forms still rejected (rare; table abandoned, signatures still recover); v1 project files accept v2-only sections (lenient, harmless); `DW_LLE_offset_pair` `fnBegin` fallback for multi-function CUs without `DW_AT_low_pc` remains the documented #188 assumption.

#### #211: `foldConstCalls` could embed callee-scratch registers in folded expressions
**Severity:** High (miscompile) · **Difficulty:** Medium-hard

- **Problem:** Symbolic leaf inlining substitutes the folded result expression at post-call `a0` reads, but only checked for intervening `Assign` redefinitions of `folded`'s reads. An unresolved `Reg(t0)` inside `folded` — a callee scratch destination `evalLeafExpr` failed to constant-fold — would read the *caller's* `t0` at the use site while the true result depended on the callee's `t0`.
- **Fix:** Reject the fold when `foldedReads ∩ (leafDsts \ {a0}) ≠ ∅`. `a0` is exempt: the call is erased, so its reads always denote the caller's argument register (verified — rejecting `a0` broke legitimate `dbl`-style folds). Audit note: the report's broader `a0`/post-call-value framing was imprecise — with the call erased there is no post-call register state; the real hazard is only unresolved callee-local defs.

#### #212: `recoverArithIdioms` signed-divide pattern used the wrong rounding bias for k ≥ 2
**Severity:** Medium (wrong rewrite when the coincidental shape appears) · **Difficulty:** Medium

- **Problem:** `sdivBiasMatch` accepted `(x >> (32-k)) [& mask]` as the `x /s 2^k` bias. For k ≥ 2 that extracts the *top k bits* of x — nonzero for large positive x (e.g. `x=0x60000007, k=3` yields `0x0C000001` vs true `0x0C000000`) — and even the masked arithmetic-shift form shares the flaw. Only `(x >>s 31) & (2^k-1)` is the correct sign-replicated bias; unmasked `>>u 31` is valid only for k = 1.
- **Fix:** Matcher now requires `>>s 31` inside the `& (2^k-1)` mask for all k, and unmasked `>>u 31` only when k == 1 — matching `Expr::makeBin`'s own expansion and `matchSarDivPow2`'s fingerprint.

#### #213: `splitRegVersions` ran on `hasIndirectJump` functions — SSA never visits predecessor-less blocks
**Severity:** Medium (stale arch-register reads in unrecovered jump-table arms) · **Difficulty:** Medium

- **Problem:** `buildFunction` keeps all blocks when `hasIndirectJump` is set, but `constructSsa`'s RPO only reaches entry-connected blocks. Splitting left indirect-reachable blocks on architectural registers while the rest moved to `0x2000+` pseudos → their reads observe stale values.
- **Fix:** `splitRegVersions` returns early on `fn.hasIndirectJump`. (The SSA-DCE/use-count consumers were verified safe without a guard: reads in unversioned blocks miss `readVersion` → land in `unresolved` → every version of that register stays alive; their defs aren't in `defVersion` → never deleted.)

#### #214: `pseudoPairMergeSafe` fixpoint could verify against unconverged states
**Severity:** Low · **Difficulty:** Easy

- **Problem:** The 4-state `PairState` transfer is non-monotone (`Unk → A/B`); the 64-iteration cap could stop mid-sweep with `in[]`/`out[]` from different snapshots, letting the read-verification approve an unsound pseudo merge on large CFGs.
- **Fix:** Track convergence; return `false` (no merge) when the cap is hit without `!ch`.

#### #215: `liveOutSets` modeled ecall/ebreak as defining `ra` (and all caller-saved regs)
**Severity:** Low · **Difficulty:** Easy

- **Problem:** The syscall def loop inserted every `isCallerSaved(r)` for `r < 32` — including `ra` — while `collectStmtDefs` defs only `a0–a7`/`t0–t6`. A `ra` def used only after an `ecall` could be treated as dead.
- **Fix:** Defs now mirror `collectStmtDefs` exactly (`A0–A7`, `T0–T2`, `T3–T6` — the t-registers are non-contiguous).

#### #216: `inferRegTypes` missed `tailArgs` scans and implicit FP arg reads on tail calls
**Severity:** Low · **Difficulty:** Easy

- **Problem:** vs `collectTermReadsAll`: leaving `CondJump`s never scanned `term.tailArgs` and neither tail-call shape counted `fpArgCount` implicit `fa0–fa7` reads; the `argTypeFeedback` CondJump condition also tested only the target, not fallthrough.
- **Fix:** Both terminator shapes now scan `tailArgs` when present and count implicit FP arg reads; the feedback condition matches the uses-scan (either side leaving the function).

- **Documented, not changed:** `substituteSsa`/inlining on unversioned blocks degrades safely (no `readVersion` → no substitution, reads stay architectural); `useCounts` undercount in unreachable blocks affects only inlining-temp heuristics, not correctness.

#### #217: Signed comparisons/division printed unsigned-typed operands without `int32_t` casts
**Severity:** High (miscompile in recompiled output) · **Difficulty:** Medium

- **Problem:** The generic `Bin` printer self-casts `DivU`/`RemU`/`Shr`/unsigned-compares, but signed `Lt/Le/Gt/Ge/Div/Rem` printed operands verbatim. An unsigned-valued *expression* inlined by `substituteSsa` (e.g. `Lt(DivU(a0,b0), c)`) emitted `(uint32_t)a0 / (uint32_t)b0 < c` — an unsigned compare where the machine did `slt` (`0xFFFFFFFF < 5` flips).
- **Fix:** Signed compare/div/rem operands now go through `castI32` (elides itself when `exprIsI32` is provable). `Eq/Ne` unaffected (sign-agnostic); pointer-mixed compares keep their earlier path.

#### #218: `x / 0x80000000` pow2 fold used the positive-divisor bias on a negative divisor
**Severity:** High (wrong fold — `INT32_MIN / INT32_MIN` yielded `-1` not `1`) · **Difficulty:** Easy

- **Problem:** `makeBin(Div)`'s power-of-two fold tested `d >= 2 && (d & (d-1)) == 0` on the uint32 pattern — `0x80000000` passes (k=31) but is a *negative* signed divisor where the `(x>>31)&mask` bias formula doesn't apply.
- **Fix:** Require `rhs->imm > 0` for both the `Div` and `Rem` pow2 folds (Rem happened to stay correct via quotient-error cancellation, but the same guard removes the fragile reliance).

#### #219: Register-variable shifts emitted unmasked `<<`/`>>` — C UB off x86
**Severity:** Medium · **Difficulty:** Easy

- **Problem:** `sll`/`srl`/`sra` lifted to `Shl(x, Reg(rs2))` with no `& 31`; RV32 semantics mask the amount but C shift-by->=32/negative is UB (ARM LSL-register diverges from x86's coincidental `count & 31`).
- **Fix:** New `aluShift` lifter path wraps the register amount in `And(rs2, 31)` for all three opcodes; constant amounts already masked via `imm & 0x1f`.

#### #220: CSR accesses emitted invalid `csr.<name>` syntax with no declarations
**Severity:** Medium · **Difficulty:** Medium

- **Problem:** `csrLvalue` printed `csr.mstatus` — not a C identifier — and nothing declared it; any function touching a CSR produced uncompilable output.
- **Fix:** `csrLvalue` now yields `csr_<name>` (sanitized; `csr_0xNNN` fallback unchanged); `emitProgram` collects every `CsrRead`/`CsrAddr` index via `collectFnCsr` and emits `static volatile uint32_t csr_<name>;` at program scope — global state stays shared across functions.

#### #221: `makeSelect` dropped the condition without a purity check on identical arms
**Severity:** Low · **Difficulty:** Easy

- **Problem:** `sameExpr(then, else) → then` discarded `cond` unconditionally — a `CsrRead`/`Opaque` condition's side effect vanished.
- **Fix:** The collapse now requires `isPure(cond)` (constant-condition and `cmp ? 1 : 0` folds keep the condition by construction).

- **Documented, not changed:** FP single-vs-double width is not tracked per SSA version — `fmv.x.w`/`.s` ops on a double-valued f-reg mis-model the raw low word (inherent IR gap, needs width-tagged regs); signed `x / -1`/`x % -1` at runtime can hit C UB (`INT32_MIN / -1` traps on x86) — pseudocode disclaimer covers it; `FImm` NaN payload canonicalization, sNaN `fmin/fmax` edge, `INT64_MIN` imm negation (unreachable for int32-sourced imms), `return &slot` type-name gap, `case` labels > INT32_MAX, symtab names colliding with generated namespaces, `evalConst` div-by-zero under-folding, `sameExpr` commutativity misses — all precision/robustness notes, not miscompiles.

#### #222: `sstatus` CSR was not aliased to `mstatus` in the emulator
**Severity:** Low · **Difficulty:** Medium *(CSR view semantics)*

- **Problem:** `csrw sstatus` wrote flat slot `csr[0x100]` while `sret` reads privilege bits from `csr[0x300]` (`mstatus`) — a privileged stub setting `sstatus.SPIE/SIE/SPP` then executing `sret` restored wrong interrupt-enable bits.
- **Fix:** `csrRead`/`csrWrite` route CSR `0x100` through `csr[0x300]` masked to the sstatus-visible fields (`kSstatusMask`: SIE/SPIE/SPP, FS, XS, SUM, MXR; SD stays read-only).

#### #223: `Emulator::read`/`write` address arithmetic wrapped at 2³²
**Severity:** Low · **Difficulty:** Easy

- **Problem:** `const uint32_t a = addr + i` wrapped: a 4-byte access at `0xFFFFFFFE` reached bytes near address 0 — a partially-mapped access could succeed across the wrap instead of faulting.
- **Fix:** Both entry points reject `addr + size > 2³²` up front (size ≤ 4), so `addr + i` cannot wrap.

#### #224: Machine-mode counter CSRs (`mcycle`/`minstret`) read as constant 0
**Severity:** Low · **Difficulty:** Easy

- **Problem:** Only user-mode `cycle`/`time`/`instret` (`0xc00`–`0xc02`) and their high halves were synthesized from `s.steps`; `mcycle`/`minstret` (`0xb00`/`0xb02`, highs `0xb80`/`0xb82`) read the flat CSR file → always 0 (and writes were stored, inconsistent with the user counters which ignore writes).
- **Fix:** `csrRead`/`csrWrite` now map `0xb00`/`0xb02` to `s.steps`, `0xb80`/`0xb82` to 0, and ignore writes — matching the user-counter treatment.

#### #225: `fence` rejected nonzero `rs1`/`rd` fields the spec says are ignored
**Severity:** Medium · **Difficulty:** Easy

- **Problem:** Decode required `rs1 == rd == 0` for `funct3 == 0`, but the spec reserves those fields for finer-grain fences that base implementations *shall ignore* — valid fence encodings were rejected.
- **Fix:** Both `decodeInsn` (`riscv.cpp`) and the emulator's independent decoder (`interp.cpp`) now accept any `rs1`/`rd` for `funct3 == 0`; `fence.i` keeps its strict all-zero-fields check.

#### #226: `c.lui` with `nzimm == 0` — reserved-vs-HINT spec dispute resolved
**Severity:** Low · **Difficulty:** Easy

- **Problem:** An earlier audit claimed `c.lui` with a zero immediate is a spec HINT; the expanders were changed to decode it as `lui x0, 0`. A follow-up audit disputed this; the ratified C spec (and LLVM's own disassembler fix) settles it: **imm=0 code points are reserved** — only `rd = x0` with a *nonzero* immediate is a HINT.
- **Fix:** All three expanders (`riscv.cpp`, `interp.cpp`, `difftest.cpp`) reject `nzimm == 0` again with accurate comments; the unit test now pins rejection of `0x6081` and asserts `0x6005` (`rd=x0`, nonzero imm → `lui x0, imm` nop) still decodes.

#### #227: `c.mv`/`c.add` with `rd = x0` accepted though spec-reserved
**Severity:** Low · **Difficulty:** Easy

- **Problem:** Quadrant-2 `c.mv`/`c.add` require `rd ≠ x0`; both expanders silently produced `add x0, x0, rs2` nops for the reserved encodings.
- **Fix:** Both expanders now reject `rd = x0` on those paths (matching the existing `c.jr`/`c.lwsp` reserved checks).

#### #228: Interior references to string globals printed a bogus `str_<access-addr>` name
**Severity:** Low · **Difficulty:** Medium *(address→string resolution)*

- **Problem:** An access landing inside a discovered string resolved to `str_<access-address>` — a name matching no declared global — instead of the owning string's base plus offset.
- **Fix:** Use sites now resolve through `elf.stringAt()` to `str_<base> /* "content" */` on exact base matches (new string-xref annotation feature) and `str_<base> + <offset>` for interior accesses.

- **Documented, not changed:** fetch `pc & 3` alignment fault was implemented then *reverted* — the emulator is deliberately permissive (it also byte-composes unaligned data accesses) and the test fixture packs functions at 2-mod-4 addresses (`zpend` @ `0x1692`); `lr.w`/`sc.w` aq/rl bits are **valid** `.aq`/`.rl`/`.aqrl` variants per spec (audit false positive); `write64` probes readability not writability (`MemAccess` contract gap, already noted); `.uw` forms accepted in RV64-only opcode space (documented, semantically identical on RV32); `fence` disassembly drops pred/succ/fm operands (cosmetic); `insn.word` retains the unexpanded fetch for RVC (latent — all consumers unreachable via compressed encodings); `difftest.cpp`'s narrower ISA coverage is intentional (flagged rejected classes now documented in-code); `slli.uw` shamt≥32 rejected consistently with the lifter.

#### #229: `difftest` third decoder drifted from `riscv.cpp`/`interp.cpp` on three compressed encodings + fence
**Severity:** Medium (differential-suite integrity — loud false-FAILs, never silent false-PASSes) · **Difficulty:** Easy

- **Problem:** `tests/difftest.cpp`'s independent decoder predated #225–#227: it still accepted `c.mv`/`c.add` with rd=x0 (now reserved) and treated *all* opcode-`0x0f` funct3 values as fence-nops (now funct3==0-any-fields + strict fence.i only). Any fixture adopting those encodings would diverge loudly between decompiler and interpreter.
- **Fix:** Mirrored all behaviors exactly (`rdFull == 0` rejections, field-checked fence/fence.i); the `c.lui` imm=0 rejection was re-verified against the ratified spec after #226's correction (see #226).

#### #230: `difftest --cases 0` (or negative) passed vacuously
**Severity:** Low · **Difficulty:** Easy

- **Problem:** `cases <= 0` ran zero comparisons and returned success — a silent no-op test.
- **Fix:** Argument validation rejects non-positive `--cases` with exit code 2.

#### #231: No-init local declarations dropped the sp/ra/s0 ABI marker comments
**Severity:** Low · **Difficulty:** Easy

- **Problem:** The `forInitRegs`/`zeroDropRegs` declaration path in `emit.cpp` printed bare `type name;` without the `/* stack pointer */`/`/* return address */`/`/* frame pointer */` markers appended on the init path — `patch_reg_inits` and reviewers lose the annotation if an ABI register ever lands there.
- **Fix:** The no-init path now appends the same markers.

#### #232: Differential harness robustness gaps
**Severity:** Low · **Difficulty:** Easy

- **Problem:** `run_differential.py` compiled the emitted C without `-fno-strict-aliasing` (emitted pseudocode uses type-punned accesses — technically UB under strict aliasing), and the `differential` CTest had no `TIMEOUT` (a hung tool would hang the suite until the global limit).
- **Fix:** Added `-fno-strict-aliasing` to the native compile and `TIMEOUT 600` to the test properties.

- **Documented, not changed:** difftest covers only the RV32IMC subset (FP/CSR/atomics/bitmanip/Zicond intentionally rejected — now commented); ~16 fixture functions lack differential targets (`zpend` needs bounded args, store-functions fault on the read-only image by design); `checkMem=false` on store-bearing wrappers is a documented trade-off; difftest `edges[]` has two duplicate values (cosmetic); `poke` extern decl signature mismatch is benign under the all-`intptr_t` calling convention; zpend's branch offsets land one insn early but are semantically correct (extra branch per iteration); native-side `-O0 -fwrapv` residual UB noted; difftest `step()` lacks the `pc & 1` fault (unreachable — JALR masks `& ~1`).

#### #233: README and decode comments claimed stale ISA coverage / wrong spec status
**Severity:** Low (docs) · **Difficulty:** Easy

- **Problem:** README still listed atomics and Zbkx xperm as unsupported, used the superseded `csr.<name>` syntax (now `csr_<name>` + volatile decls), claimed `mret`/`sret`/`wfi`/`fence.i` "remain rejected" (they lift to opaque markers), and the `xperm.h` decode comment didn't note that funct3=6 is from the *unratified* Zbp draft (ratified Zbkx has only xperm4/xperm8).
- **Fix:** README ISA/"not a full implementation" sections updated to the current supported set (RV32I+M+A+C+Zba/Zbb/Zbs/Zbkb/Zbkx/Zbc+F/D+Zicsr+Zicond, `dc_clmul*`/`dc_amo_*` helpers, `csr_<name>` volatile decls); decode comment documents the draft status of `xperm.h` while keeping the encoding accepted (semantics identical, useful coverage).

- **Documented, not changed (fresh-code audit):** xperm.n/b/h disassembly keeps draft mnemonics rather than ratified xperm4/xperm8 naming (consistent with LLVM's Zbp-draft naming; disasm is informational only); the `xperm.h` funct3=6 acceptance is retained deliberately per above.

#### #234: Non-switch indirect-jump arm blocks silently never emitted (structured mode)
**Severity:** High · **Difficulty:** Medium

- **Problem:** `buildFunction` keeps every block when `hasIndirectJump` (reachability unknowable), but `Structurer::emit()` only iterates the RPO over `succ` edges — and an `IndirectJump` terminator contributes none unless switch recovery rewrites it. Computed-goto / unresolved-table arm bodies with no static predecessor stayed in `fn.blocks` but were never visited: their statements vanished from output entirely (flat mode emitted them, so the modes disagreed).
- **Fix:** `Structurer::emit()` now sweeps `fn_.blocks` for unconsumed blocks when `fn_.hasIndirectJump`, emitting them labeled (`L_<addr>`). Gated on `hasIndirectJump` so hand-built/synthetic Functions without the flag keep prior behavior (caught by `testMergeIdenticalReturns`). Verified live: `swjoin`/`swif` now show previously-dropped labeled arm blocks.

#### #235: `discoverFunctions` dropped functions queued by the last sweep trial
**Severity:** Medium · **Difficulty:** Easy

- **Problem:** `pending_` is drained only at a trial's *start*; entries queued during the final sweep trial were never traversed, and `results()` dropped them (`claimed_[s].owner != s`).
- **Fix:** `discoverFunctions` calls `drain()` after `sweep()`.

#### #236: Sweep validation rejected legitimate non-returning functions
**Severity:** Medium · **Difficulty:** Medium

- **Problem:** `validateTrial` required a `Return`/`IndirectJump`/external `Jump`; a function that is only an internal cycle (`while(1){}`, `L: j L`) has none → trial rejected → stripped-binary idle/panic functions silently undiscovered.
- **Fix:** An internal `Jump`/`CondJump` edge (target claimed by same owner) plus a highest-address insn that cannot fall through now satisfies the terminator requirement.

#### #237: Undecodable bytes mid-function silently truncated the decode
**Severity:** Medium · **Difficulty:** Medium

- **Problem:** `buildFunction` broke on the first `decodeInsn` failure with no diagnostic; branches into the undecoded tail degraded to constant computed gotos or dropped edges — plausible-looking wrong output.
- **Fix:** `Function::decodeHaltPc` records the first undecoded address (decode failure, unreadable halfword/word, or extent-truncated insn); the emitter prints `/* WARNING: decode halted at 0x… */` in the function header.

#### #238: Flat emitter emitted goto to a suppressed label for convergent `CondJump` edges
**Severity:** Medium · **Difficulty:** Easy

- **Problem:** `--flat` output: `CondJump` whose taken and fallthrough targets are the same block (e.g. `beq a0, a0, +4`) sitting at `nextBlock` produced `if (!(cond)) goto L_x;` where `mark` had suppressed `L_x` — an undefined label in the emitted C.
- **Fix:** `termText` treats equal-target `CondJump` as unconditional (`gotoIfNotNext`).

#### #239: Sweep skipped a valid RVC function start after a rejected 4-byte decode
**Severity:** Low · **Difficulty:** Easy

- **Problem:** On trial rejection the sweep advanced `pc += insn.length`; bytes that decoded as a 4-byte insn but were data could hide a real 2-byte function at `pc+2`, skipped permanently.
- **Fix:** Rejection now advances at 2-byte (RVC) granularity.

#### #240: `armGoto` could emit `goto L_<addr>` with no backing block (latent)
**Severity:** Low · **Difficulty:** Easy

- **Problem:** `needLabel_` was only populated for `body.id >= 0` while the goto printed unconditionally — a dangling label if a future pass ever removes switch-arm blocks (currently unreachable: recovery verifies every target).
- **Fix:** `body.id < 0` now emits `/* unresolved switch arm -> 0x… */` instead of a goto.

#### #241: `foldConstCalls` erased FP-result calls, leaking the pre-call `fa0` value
**Severity:** High · **Difficulty:** Medium

- **Problem:** Both the dead-call elimination and symbolic-inline paths are `a0`-centric: `evalLeafExpr`'s destination tracking sees explicit callee assigns plus `a0`, so an FP leaf callee's implicit `fa0` result write was invisible. Verified end-to-end: `caller2` (`fa0 = dadd(1.0, 2.0); return fmv.x.w fa0`) decompiled to `return dc_f2u32((float)(1.0))` — the call erased and `fa0`'s pre-call constant leaked into the result.
- **Fix:** Both paths now skip folding when `exprFpResult(...)` is true — FP-valued results belong to `fa0`, which these paths cannot model. Regression coverage: `testFpCallSignatures` (IR-level live-fa0 case + hand-built RV32D ELF end-to-end: `double dadd(double fa0, double fa1)`, mixed `int32_t mix(int32_t a0, double fa0)` independent arg sequences, `fa0 = dadd(fa0, fa1)` call-site result).

- **Documented, not changed:** `resolveTarget` def-replay ignores dominance (bounded to discovery quality — wrong claims get filtered by trial validation); DWARF/`--type` param overrides still bind positionally to `a0..a7` (FP params from DWARF would need location info — dwarf.cpp follow-up); `fmv.x.w`/`.s` on double-valued f-regs mis-models the raw low word (pre-existing width-tagged-reg gap); `--emulate` can't pass FP args; FP results to symbol-less callees degrade like unknown int callees; difftest bitmanip coverage is self-check-only until a host C toolchain exists (no gcc/clang on this machine — `differential` ctest isn't even registered under MSVC).

#### #242: `PASS_REGULAR_EXPRESSION_N` properties are dead — CTest only reads the base property
**Severity:** Medium (test integrity — #9's fix was itself broken) · **Difficulty:** Medium *(~35 test blocks across three files; required live-output ordering)*

- **Problem:** #9 "fixed" overwritten regex properties by numbering them (`PASS_REGULAR_EXPRESSION_1`, `_2`, …), but CTest has no such property — only `PASS_REGULAR_EXPRESSION`/`FAIL_REGULAR_EXPRESSION` (semicolon-separated lists) are consumed. Every `_N` assertion was silently dead, so ~30 tests enforced only their first pattern; two patterns (`decompile_byteframe`, `decompile_strref`) had also gone stale against evolved output and would have failed had they ever run.
- **Fix:** Rewrote every multi-pattern block as a single ordered `PASS_REGULAR_EXPRESSION`/`FAIL_REGULAR_EXPRESSION` list, merging `_N` alternatives into `pat1.*pat2.*pat3` spans verified against live output (order recorded per test). Updated the two stale patterns (`sp[8] = 65` pointer-typed store; `str_2040 /* "…" */` annotation). While doing so discovered `(.|\n)*` — the idiom used throughout — is exponentially backtracking under cmsys regex (`.` already matches `\n`, making the alternation ambiguous): `raw_list`/`dot_callgraph` hung >20 s. Replaced all 48 occurrences with `.*` (equivalent, since `.` matches newline); full suite now runs in ~13–26 s. 140/140 green.

#### #243: Unbounded `cstring` copies enabled OOM on malformed string tables
**Severity:** High (crash/OOM on hostile input) · **Difficulty:** Easy

- **Problem:** `cstring()` scanned to the next NUL with no length cap; a string table lacking terminators turned every section/symbol/reloc name into a copy of the entire remaining table — e.g. `e_shnum=65535` × ~1 MiB suffix ≈ tens of GB of allocations.
- **Fix:** Name scan is now capped at 4 KiB; unterminated strings yield an empty name.

#### #244: `--load` dropped the project `variadic` signature flag
**Severity:** High (silent wrong signature) · **Difficulty:** Easy

- **Problem:** `project->typeOverrides` merged field-wise into `typeOverrides` but never copied `ov.variadic`, so a saved variadic function lost its `...` on reload while params returned — `emit.cpp` could not print the marker.
- **Fix:** `if (ov.variadic) dst.variadic = true;` in the `--load` merge, mirroring the DWARF path (`--type` cannot express variadic, so no CLI conflict).

#### #245: Image fingerprint under-sampled section contents
**Severity:** Medium (silent stale-project application) · **Difficulty:** Medium

- **Problem:** The fingerprint hashed only 256 bytes of each allocated section within an 8 KiB total budget — a rebuilt binary with identical headers and section heads but different later `.text`/`.rodata` produced the same fingerprint, so `--load` applied stale names/types with no warning. Header comments also described the sample incorrectly.
- **Fix:** Raised the sample to 2 KiB per section / 64 KiB total and corrected the comments in `elf.cpp`/`elf.hpp` to describe the actual (still heuristic, warning-only) semantics.

#### #246: `loadRaw` accepted base+size past 4 GiB and read oversized files before rejecting
**Severity:** Medium · **Difficulty:** Easy

- **Problem:** `loadRaw` sized/read the entire input before the 4 GiB check, and never verified `base + size <= 2^32` — `sectionEnd()` and the discovery sweep compute `addr + size` in `uint32_t` and wrap, making the section tail unreachable.
- **Fix:** Both checks now run before any allocation: `end > 0xffffffff` rejected up front, and `base + size > 0xffffffff` rejected with a dedicated error.

#### #247: Overlapping/malformed sections could shadow bytes or fold mutable data as constants
**Severity:** Medium · **Difficulty:** Medium

- **Problem:** `view()`/`fileOffsetOf()` returned failure on the FIRST vaddr-matching section whose file range was bad instead of trying later sections or `PT_LOAD`; `isReadOnlyData()` returned true when ANY read-only section covered the range even if a writable twin also did — letting `foldConstDataLoads` fold mutable bytes.
- **Fix:** `view()`/`fileOffsetOf()` now continue past file-range failures; `isReadOnlyData()` requires every covering allocated section to be non-writable/non-executable, file-backed, and adds an end-overflow guard (same guard added to `view()`).

#### #248: Malformed project files could append duplicate keyed records
**Severity:** Medium · **Difficulty:** Easy

- **Problem:** `kSecFrameSlots`/`kSecLineMarks` records did `map[addr].push_back(...)` per record — a crafted file with two records for one address accumulated duplicates (impossible from `saveProject`, whose keys are unique).
- **Fix:** Duplicate addresses are now rejected as malformed.

#### #249: Project version gating ignored tags 8/9 on v1 files
**Severity:** Low · **Difficulty:** Easy

- **Problem:** `kSecElfFingerprint`/`kSecExternalRenames` (introduced in v2) were accepted regardless of the file's declared version.
- **Fix:** `readSection` rejects them when `version < 2`.

#### #250: Relocation extern-slot edge cases
**Severity:** Low · **Difficulty:** Easy

- **Problem:** `externSlots_.emplace` was first-wins while `data_` received the later write; `JUMP_SLOT` stored its RELA addend even though the ABI defines it as `S` with no addend; extern dedup by name never upgraded an object extern to `function`.
- **Fix:** Slots now assign last-wins; `JUMP_SLOT` records addend 0; a later function-typed reloc upgrades the existing extern's `function` flag.

- **Documented, not changed:** ELF32 RELA `entsize==16` remains accepted deliberately (comment documents the 12/16 dual-width rationale); extended section/program numbering (`e_shnum==0`, `SHN_XINDEX`) stays unsupported but now fails with an explicit message; `e_shstrndx == SHN_XINDEX` and `PN_XNUM` likewise unsupported.

#### #251: `foldConstCalls` `resultUsed` path folded FP-returning callees and skipped destination observability
**Severity:** Medium · **Difficulty:** Medium *(same a0-centric blind spot as #241, on a different path)*

- **Problem:** The symbolic-inline/`evalLeafCall` path rewrote reads of `a0` after a call without checking whether the callee returns FP (result lives in `fa0`; `a0` holds unrelated scratch — `return f(5)` could fold to `return <int const>`). The `evalLeafCall` branch additionally skipped the `dstsOk` observability loop entirely, so a multi-block leaf writing `fa0`/scratch could fold to `Imm` and erase the call while those registers stayed live.
- **Fix:** Bail on `analyzeSignature(callee).fpReturn` before either evaluator runs; `evalLeafCall` now populates `leafDsts` from the callee's architectural-register writes and shares the single `dstsOk` scan.

#### #252: `foldConstCalls` tail-call inlining had no FP-return guard
**Severity:** Medium · **Difficulty:** Easy

- **Problem:** `TermKind::TailCall` folding (`evalLeafCall` → `return imm`, `evalLeafExpr` → `return <expr>`) lacked the `exprFpResult`/fp-return guard the regular-call path has, so `return f(5)` for an FP callee could fold to `return <int const>`.
- **Fix:** `calleeFp` (signature `fpReturn`) gates both folds; the symbolic path also rejects `exprFpResult(folded)`.

#### #253: `splitRegVersions` emitted clobbering copies on duplicated CFG successor edges
**Severity:** Medium · **Difficulty:** Medium *(phi-slot/pred-index reasoning)*

- **Problem:** `mergeIdenticalReturns` can retarget both edges of a `CondJump` onto the same block, leaving `succ = [w, w]`. `constructSsa` fills only the first matching phi slot; `splitRegVersions` then emitted a copy for *both* slots on the same predecessor — the second copy (live-in, not the real arg) executed last and clobbered the correct value.
- **Fix:** `splitRegVersions` now dedups predecessor blocks when emitting copies — the first slot (the one `constructSsa` filled) wins. Fix is generic to any dup-succ source, not just `mergeIdenticalReturns`.

#### #254: `splitRegVersions` `res()` truncated deep phi chains into the architectural register
**Severity:** Low · **Difficulty:** Easy

- **Problem:** Phi-chain resolution treated `depth > 16` the same as "not a blocked phi" — falling back to `vname`/`v.reg` merged distinct SSA values into one architectural register, producing wrong merged values on deep chains.
- **Fix:** Depth-overflow now returns `pseudoFor(v.reg)` (the "mixed" verdict) instead of the arch reg.

#### #255: `xcseStep` bound `x0` writes into the availability table
**Severity:** Low · **Difficulty:** Easy

- **Problem:** The intra-statement CSE match bound any `Assign` dst — including `x0`, whose writes are discarded — so `x0 = expr` could alias a later `dst = sameExpr` and produce a false reuse.
- **Fix:** `stmt.dst != rv::X0` required for binding (kill path already had the guard).

#### #256: `--save`/`--load`/`--output` with empty separate argument silently no-oped
**Severity:** Low · **Difficulty:** Easy *(main.cpp audit)*

- **Problem:** The `--save=`/`--load=`/`--output=` forms rejected empty values, but the separate-argument forms (`--save ""`) stored the empty string and the downstream `if (!savePath.empty())` guards silently skipped the operation — `--output ""` silently printed to stdout instead of the requested file.
- **Fix:** Empty-value checks added to all three separate-argument forms, matching the `=` forms.

#### #257: `read64`/`write64` 4 GiB boundary wraparound in the emulator
**Severity:** Medium · **Difficulty:** Easy *(interp.cpp audit)*

- **Problem:** `read64`/`write64` computed `addr + 4` in `uint32_t`; an `fld`/`fsd` at effective address `0xFFFFFFFC`–`0xFFFFFFFE` wrapped the second half to a small address, so the access read/wrote near 0 instead of faulting — silent wrong data or corruption of the wrong address.
- **Fix:** Both helpers now reject `addr > 0xFFFFFFF8` up front (an 8-byte access needs `addr+7 ≤ 0xFFFFFFFF`).

#### #258: `foldGuardedElseReturn` redirected the else edge into a postdominator block with unchecked statements
**Severity:** High · **Difficulty:** Medium *(ir.cpp read-scan audit)*

- **Problem:** The fold required the *else* block F to be statement-free but never checked the postdominator J it redirects to. J could contain Stores/Calls/assigns — the else path previously returned immediately, so the redirect made those side effects execute on a new path, and `eJ` was computed by substituting the *guard's* exit env into J's `retVal`, ignoring J's own redefinitions (wrong return value too).
- **Fix:** Require `jb.stmts.empty()` — J's return value must then be evaluable purely from the guard's exit env.

#### #259: `analyzeSignature` ignored Syscall implicit `a0..a7` argument reads
**Severity:** Medium · **Difficulty:** Easy *(ir.cpp read-scan audit)*

- **Problem:** `collectStmtReadsAll` models ecall/ebreak as reading `a0..a7`, but `analyzeSignature`'s Syscall case only `noteWrite` them. A syscall-wrapper function whose args feed only the trap got `liveIn` empty → `sig.params` empty → `f()` prototype; `knownArity` then made `refineCallArgCounts` truncate real call arguments — a miscompile chain.
- **Fix:** `noteRead(a0..a7)` added alongside the existing writes (syscallNum ≤ 1 only, matching the canonical model).

#### #260: `exprIsU32` claimed `Div`/`Rem`/`Sar` print unsigned — they print signed `int`
**Severity:** High · **Difficulty:** Easy *(ExprPrinter precedence audit)*

- **Problem:** `exprIsU32`'s `Bin` default recursed on operands but omitted `Div`/`Rem`/`Sar`, which the printer spells with forced `(int32_t)` casts — C `int`, not `uint32_t`. `castU32` then elided load-bearing `(uint32_t)` casts in unsigned contexts: `Shr(Div(lwu,lwu),3)` printed a signed `>>` (arithmetic shift where machine ran `srl`), `LtU(Sar,Rem)` printed signed `<`, `DivU(Div,Div)` printed signed `/`. Plausible-looking, silently wrong C.
- **Fix:** `Div`/`Rem`/`Sar` now return false in `exprIsU32` (they genuinely print signed); the recursive default propagates correctly through `Select`/`Un`/`Bin` parents. Mirror `exprIsI32` was already correct.

#### #261: Signed DWARF bitfield member types contradicted zero-extending access idioms
**Severity:** Medium · **Difficulty:** Easy *(ExprPrinter precedence audit)*

- **Problem:** `matchBitExtract`/frame-slot bitfield naming only recognize *logical* (zero-extending) extract idioms, but DWARF member types were adopted verbatim — a signed `int x:3` member prints `s.x`, which sign-extends on read, changing values for bit patterns at/above the sign bit the machine zero-extends.
- **Fix:** Signed stdint ctypes (`int8_t`/`int16_t`/`int32_t`) coerce to the unsigned spelling at both adoption points (S_<reg> `recoverBitfields` matched members and the frame/param struct decl path). Unaccessed decl-only DWARF members keep their declared type.

#### #262: `x = s0 - k` printed `x = &slot` — pointer into scalar destination
**Severity:** Low · **Difficulty:** Medium *(ExprPrinter precedence audit)*

- **Problem:** `frameSlotAddrName` substitutes `s0 ± k` → `&slot`/`&s.member` at value-position top level, but `exprPrintsPtr` can't see it (the IR shape isn't pointer-candidacy typed), so the Assign reconciliation emitted `x = &s` — a pointer→int assignment (constraint violation; bits preserved on gcc/clang but invalid strict C).
- **Fix:** New `printsFrameSlotAddr` predicate; scalar destinations now get `(int32_t)(intptr_t)(&slot)`. Pointer destinations keep the existing cast path. Store/return/call-arg positions have the same latent gap — documented, not yet patched.

#### #263: POSIX `popen` path allowed shell command injection via tool arguments
**Severity:** High · **Difficulty:** Medium *(mcp.cpp audit)*

- **Problem:** `runCli`'s non-Windows branch built `sh -c` commands with double-quote wrapping that only rejected embedded `"`. `$()`, backticks, `${…}`, and trailing `\` inside double quotes are still expanded by `sh`, so any tool arg (`path`, `function`, `signature`, emulate `args`, …) could execute arbitrary commands on Linux/macOS builds.
- **Fix:** New `shellQuoteSh` wraps every argument in single quotes with the `'\''` idiom — fully inert under POSIX `sh`. Windows `CreateProcess` path was already safe and is unchanged.

#### #264: Unbounded JSON parser/dumper recursion → stack-overflow crash
**Severity:** High · **Difficulty:** Easy *(mcp.cpp audit)*

- **Problem:** `JsonParser::value→array/object→value` recursed with no depth limit, and the `Json` destructor/`jsonDumpInto` recurse proportionally. A single ~50–100k-`[` line crashed the server — a realistic malformed-tool-call trigger for an LLM-driven MCP client.
- **Fix:** `kMaxDepth = 512` enforced in `value()` for `[`/`{` descent; over-limit input gets `-32700`. Parser cap also bounds destructor/dump recursion (only parser- or internally-built `Json`s are ever dumped).

#### #265: Non-object and batch JSON-RPC messages silently dropped
**Severity:** Medium · **Difficulty:** Easy *(mcp.cpp audit)*

- **Problem:** The read loop skipped any line not starting with `{`, so batch requests (`[…]`) and valid-JSON scalars got no response — spec violation that hangs awaiting clients.
- **Fix:** Every non-blank line is parsed; parse failure → `-32700`, valid non-object (incl. batch arrays) → `-32600`.

#### #266: JSON numbers accepted non-JSON forms and lost integer-id precision
**Severity:** Medium · **Difficulty:** Medium *(mcp.cpp audit)*

- **Problem:** `strtod` accepted `NaN`/`Infinity`/hex floats/`1.`/`01`/`1e999`; non-finite values reaching a response field printed `nan`/`inf` — invalid JSON corrupting the stdout stream. Separately, all numbers became `double`, so `id: 9007199254740993` echoed back `…992` — strict clients drop mismatched ids.
- **Fix:** Strict JSON number grammar scan before `strtod` + `isfinite` check (rejects all non-JSON forms); `Json::numRaw` preserves the literal text so parsed numbers round-trip verbatim.

#### #267: `-`-leading tool args allowed option injection into the child CLI
**Severity:** Medium · **Difficulty:** Easy *(mcp.cpp audit)*

- **Problem:** `path` and emulate trailing args became bare positional argv tokens; the child parser treats `-`-leading tokens as options, so `{"path":"--save"}` consumed subsequent argv as option values — wrong results/confusing errors.
- **Fix:** `resolvePath` rejects `-`-leading paths; emulate `args` elements starting with `-` are rejected with `-32602` (they were never parseable addresses anyway). Option-*value* positions (`--func`, `--rename`, `--save` file, etc.) were verified safe — consumed literally.

#### #268: Session override args grew unboundedly
**Severity:** Low · **Difficulty:** Easy *(mcp.cpp audit)*

- **Problem:** `sessionArgs` accumulated 2 entries per rename/type/load forever; ~hundreds of calls could exceed the 32k-char Windows command-line limit → spawn failure (error 206) on every subsequent call.
- **Fix:** 512-entry cap with a `clear_overrides` hint. Lazy validation of recorded overrides (bad `--load` file bricks later calls) documented, not changed — needs a pipeline probe to fix properly.

#### #269: MCP child process inherited the server's stdin
**Severity:** Low · **Difficulty:** Easy *(mcp.cpp audit)*

- **Problem:** `si.hStdInput = GetStdHandle(STD_INPUT_HANDLE)` let the child read MCP protocol frames if the CLI ever reads stdin.
- **Fix:** Child stdin is now a `NUL` device handle.

#### #270: `goto` to a `for`-loop clause block re-ran the init expression
**Severity:** High · **Difficulty:** Medium *(structurer audit)*

- **Problem:** When a `for` loop is recognized, its pre-header init, latch step, and header condition blocks are folded into the `for (...)` clause and marked `consumed_`. Any edge reaching one of those blocks — e.g. a nested unstructurable loop whose body jumps to the *enclosing* loop's latch — emitted `goto L_<addr>` where the label was retrofitted at `blockPos_`, which sits **before** the `for (` line. The goto therefore re-executed the init (resetting the induction variable) instead of continuing at the latch — a miscompile on real nested-loop shapes (reproduced by the `forcont` fixture: inner loop with two exits to the outer latch).
- **Fix:** Two mechanisms. (1) `clauseOwner_` maps each folded clause block to its loop header; `gotoTargetText()` — now used by `gotoLabel`, `actionText`, and the `emitCond` conditional-goto fallback — redirects such targets to a synthetic `L_cont_<addr>` label. (2) `L_cont_` labels can't be emitted inline at loop pop because `needLoopLabel_` may be set later (top-level goto emission after the loop closes), so `emitContLabel` now records `contLabelPos_` (the out_ offset before the closing brace) and `emit()` retrofits the label alongside `needLabel_` positions, only for headers actually referenced. While/do-while headers keep plain `L_` labels (a goto there correctly re-tests the condition). Verified: `forcont` emits `goto L_cont_1a2e` landing on step+cond; `decompile_forcont` regression test pins both the positive and the old broken form.

#### #271: Impure decl-init expressions folded into `for` init clauses across stores
**Severity:** Medium · **Difficulty:** Easy *(structurer audit)*

- **Problem:** `planForInits` moved a declaration's init expression into the `for` clause whenever register liveness allowed it, but the analysis only tracked register reads/writes — it could not see intervening memory stores or calls. A decl init containing a `Load`/`Opaque`/CSR read (e.g. `int32_t t1 = *p;` folded to `for (t1 = *p; ...)`) would be re-evaluated at the loop header on every iteration and could observe different memory than the original entry-block evaluation.
- **Fix:** Veto folding when `!isPure(declInits.at(r))` — impure exprs stay at the declaration where they were originally evaluated.

#### #272: Flat-mode `TermKind::Fall` off the function extent fell through into the next block
**Severity:** Medium · **Difficulty:** Easy *(structurer audit)*

- **Problem:** In the flat emitter's `termText`, a `Fall` terminator whose `end` is not a block start (falls off the function extent, i.e. implicit `return a0`) emitted nothing when the block was not last in `computeOrder` — control silently fell through into whatever unrelated block was emitted next, instead of returning.
- **Fix:** Emit the `return a0`/`return;` inline for out-of-extent `Fall` terminators regardless of emission position.

#### #273: DWARF4 `DW_AT_bit_offset` + `DW_AT_bit_size` sum could wrap u64 → phantom bitfield members
**Severity:** Medium · **Difficulty:** Easy *(dwarf.cpp audit)*

- **Problem:** `memberBitOffset`'s DWARF4 path checked `boff + bitSize > typeBits` in `uint64_t`; a crafted `DW_AT_bit_offset = 0xFFFFFFFFFFFFFFFF` wrapped the sum and passed, producing a `DwarfMember` bitfield at a bogus bit position — silently wrong struct layout in emitted C.
- **Fix:** Subtract form — reject `boff >= typeBits` first, then `bitSize > typeBits - boff`.

#### #274: `.debug_line` `advance_line` SLEB deltas could overflow `int64_t` (UB)
**Severity:** Medium · **Difficulty:** Easy *(dwarf.cpp audit)*

- **Problem:** `line += r.sleb()` accepted ±2⁶³ deltas per op; a crafted line program overflowed signed `int64_t` (UB) and `emitRow` truncated to `int32_t`, emitting arbitrary `(file:line)` comments.
- **Fix:** Saturating add on `line` after each `advance_line`, plus an `INT32_MAX` clamp before the `int32_t` cast.

#### #275: No compile-unit root-tag validation — first DIE assumed to be the CU DIE
**Severity:** Medium · **Difficulty:** Easy *(dwarf.cpp audit)*

- **Problem:** `cu.dies.front()` was read unconditionally for `stmt_list`, `str_offsets_base`, `addr_base`, `loclists_base`, and loclist/rnglist `cuBase`. A crafted CU whose first DIE was e.g. `DW_TAG_subprogram` with attacker-chosen base attributes misdirected every downstream resolution (memory-safe but silently wrong signatures/lines).
- **Fix:** After `walkDies`, require `cu.dies.front().tag == kTagCompileUnit` (previously defined but never referenced) or skip the unit.

#### #276: Unbounded DIE count per compile unit — memory-exhaustion DoS
**Severity:** Medium · **Difficulty:** Easy *(dwarf.cpp audit)*

- **Problem:** A ~1-byte DIE (single-byte abbrev code, empty attr list) still allocates a `Die` + `byOffset`/`children` entries (~100+ B). A hostile ~10 MB `.debug_info` could allocate millions of DIEs → hundreds of MB resident, each triggering type resolution.
- **Fix:** `kMaxDiesPerUnit = 1<<20` cap inside `walkDies`; exceeding it abandons only that CU.

#### #277: O(functions × lineRows) scan per CU — CPU DoS
**Severity:** Medium · **Difficulty:** Easy *(dwarf.cpp audit)*

- **Problem:** Every `DW_TAG_subprogram` linearly scanned all `cu.lineRows` then sorted the subset — ~50k funcs × ~50k rows ≈ 2.5 G comparisons on a crafted ELF.
- **Fix:** `cu.lineRows` is sorted once per CU after parsing; per-function windows are now `std::lower_bound` range lookups (the post-copy `std::sort` was dropped — the window inherits the sort).

#### #278: `DW_AT_high_pc`/`rngEnd` truncation and wrap silently dropped loclists and line rows
**Severity:** Low · **Difficulty:** Easy *(dwarf.cpp audit)*

- **Problem:** Offset-form `high_pc` was computed in 32 bits (`f.lowPc + (uint32_t)offset`) — wrap produced `highPc < lowPc`, failing every loclist range filter and yielding zero line rows. `rngEnd` and absolute-form `high_pc` were truncated to u32 the same way.
- **Fix:** Compute the end in `uint64_t` and only set `hasHighPc` when `lowPc < end <= 0xFFFFFFFF` (same bound applied to `rngEnd`).

#### #279: Register-coverage `cov * 10 >= fnLen * 9` could overflow u64
**Severity:** Low · **Difficulty:** Easy *(dwarf.cpp audit)*

- **Problem:** With `fnEnd ≈ 2⁶⁴` (no `high_pc`) or a wrapped end, both products wrapped mod 2⁶⁴, letting crafted loclists pass the ≥90% coverage test and force bogus register renames.
- **Fix:** Multiply-free equivalent `cov >= fnLen - fnLen / 10` (cov ≤ fnLen by construction, so no overflow).

#### #280: `.debug_loclists` `startx_length`/`start_length` end addresses wrapped silently
**Severity:** Low · **Difficulty:** Easy *(dwarf.cpp audit)*

- **Problem:** `e.end = e.begin + len` wrapped mod 2⁶⁴ for crafted lengths; the rnglists parser already had an `addLen` saturator the loclists parser lacked.
- **Fix:** Saturating add (`len > ~0ull - begin ? ~0ull : begin + len`) at both sites.

#### #281: DF-placed entry-block phi lacked the virtual entry-edge slot — live-in copy never materialized
**Severity:** High · **Difficulty:** Medium *(ssa.cpp audit)*

- **Problem:** `constructSsa` has two paths that can place a phi at the entry block. The special case allocates `pred.size() + 1` `phiArgs` (real preds + virtual function-entry edge pre-filled with `liveIn`), but ordinary dominance-frontier placement allocated only `pred.size()` slots. With ≥2 static back-edges to the entry (irreducible CFGs, `goto`-heavy code), DF placement *can* put a phi at entry — and `splitRegVersions` only materializes the entry-edge copy when `phiArgs.size() == realPreds + 1` (passes.cpp:6649). The DF-placed phi failed that test: copies were emitted for every real back-edge but nothing initialized the phi on the function-entry edge → reads at the entry head observed an uninitialized pseudo (the #95 miscompile class, re-opened through the DF path).
- **Fix:** DF placement now allocates `pred.size() + 1` slots when `d == cfg.entry`, matching the special-case convention; the leftover slot keeps `liveIn[r]`.

#### #282: Entry-phi `need` test ignored defs inside the entry block itself
**Severity:** Medium · **Difficulty:** Easy *(ssa.cpp audit)*

- **Problem:** The entry special case placed a phi only when a *non-entry* block that can reach entry defined the register. A register defined **only** in the entry block — which is itself a loop header via a back-edge — had its back-edge version and `liveIn` never merged: reads earlier in the entry block resolved to `liveIn` while the machine observed the previous iteration's def → stale value after `splitRegVersions` (same failure mode as #13, narrower trigger: loop-carried dependence wholly inside the header block).
- **Fix:** Additional `need` condition — `defRegs[cfg.entry].count(r)` when the entry has real predecessors (back-edges).

#### #283: `constructSsa`/`buildCfg` trusted `fn.entry` and `block.id` without bounds checks
**Severity:** Low · **Difficulty:** Easy *(ssa.cpp audit)*

- **Problem:** `buildCfg` indexed `succ[b.id]`/`pred[s]` with `b.id` unchecked, and the rename seed `steps.push_back({cfg.entry,...})` was unguarded (every other `cfg.entry` use was range-checked). A hand-built/mutated `Function` with `entry == -1`, `entry >= n`, or `id != index` caused OOB vector access. Unreachable via `buildFunction` (guarantees `entry = 0`, sequential ids) but `constructSsa` is a public API.
- **Fix:** `buildCfg` skips blocks with out-of-range ids; `constructSsa` early-returns an empty `SsaForm` unless `id == index` for every block and `entry ∈ [0, n)`.

#### #284: `ElfFile::sectionEnd` wrapped u32 on crafted section headers
**Severity:** Low · **Difficulty:** Easy *(elf.cpp audit)*

- **Problem:** `s.addr + s.size` was computed in `uint32_t`; a section with `addr + size > 4 GiB` wrapped to a small end, truncating the function-decode bound in cfg.cpp or triggering spurious "invalid extent" rejection.
- **Fix:** u64 math with saturation to `UINT32_MAX`.

#### #285: `SHT_REL` `sh_entsize` unvalidated — oversized values mis-strided relocations
**Severity:** Low · **Difficulty:** Easy *(elf.cpp audit)*

- **Problem:** REL sections accepted any `entsize >= 8`; e.g. 12/16 would stride mid-entry and silently mis-parse every subsequent relocation (RELA already had the 12/16 well-formedness check).
- **Fix:** REL now requires `entsize == 8`, mirroring the RELA check.

#### #286: PLT stub scan assumed 4-byte instruction alignment
**Severity:** Low · **Difficulty:** Easy *(elf.cpp audit)*

- **Problem:** The `auipc; lw; jalr` stub scan stepped by 4 bytes; compressed `c.*` instructions inside `.plt`/`.plt.sec` shifted stubs off the grid → silent false negatives (`pltExternAt` misses, no miscompile).
- **Fix:** Stride by 2 bytes (all RISC-V instructions are ≥2-byte aligned); `pc` and `pltSlots_` keys updated.

#### #287: `ElfFile::load` had no input-size cap (inconsistent with `loadRaw`)
**Severity:** Low · **Difficulty:** Easy *(elf.cpp audit)*

- **Problem:** `load` resized `data_` to the full file unbounded while `loadRaw` rejected `> 4 GiB`; a multi-GB ELF exhausted RAM before parsing.
- **Fix:** Same `> 4 GiB` rejection as `loadRaw`.

---

### DWARF debug info

#### #19: DWARF5 CU-type check compared against `0` instead of `1`
**Severity:** Medium (feature-blocking) · **Difficulty:** Easy

- **Problem:** Caught on the first real `gcc -g` binary: the DWARF5 compile-unit type check rejected every CU because `DW_UT_compile` is `1`, not `0`, causing `parseDwarf` to return `ok = 0` with zero functions.
- **Fix:** Checked against `DW_UT_compile` (`1`).

#### #20: DIE offsets recorded relative to CU content instead of CU header start
**Severity:** Medium (feature-blocking) · **Difficulty:** Medium *(cross-checking offsets against `readelf --debug-dump=info`)*

- **Problem:** DIE offsets were recorded relative to the CU *content* start, whereas DWARF `ref4` targets are relative to the CU start *including the header*. Every type/name reference resolved ~12 bytes off, leaving only 2 of 5 subprograms with signatures.
- **Fix:** Keyed `dieOff`/`dieAt` to `unitStart_dbg`.

#### #21: `typedef`/`const`/`volatile`/`restrict` resolution ignored `DW_AT_type`
**Severity:** Medium · **Difficulty:** Easy *(verified against real abbrev tables)*

- **Problem:** Resolution for `DW_TAG_typedef`, `const_type`, `volatile_type`, and `restrict_type` looked only for a *child* DIE, but GCC emits these abbrevs with `[no children]` and stores the referent in the `DW_AT_type` *attribute* — causing `greet`'s `const char *` return to resolve to nothing.
- **Fix:** Preferred `DW_AT_type` and fell back to the first child DIE.

#### #22: Out-of-line inlined function copies skipped due to `DW_AT_abstract_origin`
**Severity:** Medium · **Difficulty:** Medium

- **Problem:** Concrete out-of-line copies of inlined functions are `DW_TAG_subprogram` DIEs with `DW_AT_abstract_origin` + `low_pc`. Skipping all `abstract_origin` DIEs lost `first`/`addpt`/`big` signatures entirely, while true inlined call-site instances (which also carry `low_pc`-like ranges) still needed exclusion via `DW_AT_call_file`/`DW_AT_call_line`.
- **Fix:** Skipped call-site DIEs (`DW_AT_call_file`/`call_line`) and resolved signatures (type + params) along the `abstract_origin` DIE chain while keeping the concrete instance's `low_pc`.

#### #27: Unspecified argument evaluation order broke DWARF5 `.debug_line` parsing
**Severity:** Medium (feature-blocking, latent) · **Difficulty:** Easy *(C++ sequencing rule; caught by end-to-end verification on real DWARF)*

- **Problem:** `dirFmts.emplace_back(r.uleb(), r.uleb())` relied on unspecified argument evaluation order, allowing the `(content_type, form)` pair to be read swapped (form became `0x01` addr and `readLineField` bailed), silently producing zero files. Latent until a real `gcc -g` binary emitted no `(file:line)` comments.
- **Fix:** Read both ULEBs into local variables sequentially before calling `emplace_back`.

#### #75: DWARF reader bounds/overflow hardening bundle
**Severity:** Medium (malformed-input safety — crafted `.debug_*` sections could overflow, UB, or over-read) · **Difficulty:** Medium *(five related reader defects found by audit)*

- **Problem:** Five robustness defects in `src/dwarf.cpp`'s `Reader`/`parseDwarf`:
  1. `Reader::left(n)` validated `pos + n <= size` — `pos + n` could wrap `size_t` for huge ULEB128 lengths (`DW_FORM_block`/`exprloc`), passing the check and then over-reading in `take()`/`d.subspan()`.
  2. `sleb()` accumulated into signed `int64_t` with `<<`/`>>` on values that could exceed the type — undefined behavior on crafted SLEB128 data.
  3. Compile-unit parsing was bounded only by the *section* size, not `unitEnd` — a DIE near the unit boundary could read attribute bytes belonging to the next CU.
  4. `DW_FORM_indirect` could chain to another indirect form recursively without bound.
  5. DWARF5 `fileCount` (ULEB128) fed directly into `vector::reserve` — a malicious value could attempt a massive allocation.
- **Fix:** `left()` now validates by subtraction (`n <= bound() - pos` after `pos <= bound()`); `Reader` gained a `limit` field clamped to `unitEnd` per compile unit (restored on every continue/exit path); `sleb()` accumulates unsigned and sign-extends via bit ops; indirect forms are capped at 8 chained levels; `files.reserve` capped at 65536.
- **Test:** `testDwarfMalformed` crafts huge exprloc lengths, deep indirect chains, and a `unit_length` cutting mid-DIE — all abandon cleanly without over-read.

#### #76: `DW_TAG_array_type` resolved element type from child DIEs instead of `DW_AT_type`
**Severity:** Medium (wrong/missing parameter and member types) · **Difficulty:** Easy

- **Problem:** Array-type resolution iterated the array DIE's *children* looking for a type reference — but array children are only `DW_TAG_subrange_type` bound DIEs. The element type lives in the array DIE's own `DW_AT_type` attribute, so every array-typed parameter/member resolved to nothing.
- **Fix:** `kTagArrayType` now reads `typeAttrRef(*d)`, resolves that type, and maps supported element types to pointer types (arrays decay to pointers in the ABI) — mirroring the `kTagPointerType` normalization.
- **Test:** `testDwarfMalformed` includes an array-typed parameter asserting `int32_t *`.

#### #103: DWARF struct-member offsets/names could corrupt the emitted packed-struct declaration
**Severity:** Medium (crafted-DWARF invalid C / member-name aliasing) · **Difficulty:** Medium *(three related sanitization gaps found by audit)*

- **Problem:** `collectAggregateMembers` cast `DW_AT_data_member_location` U64 to `int64_t` unchecked — a value ≥ 2^63 wrapped negative, and absurd offsets flowed into the emitter's packed-struct declaration where `uint8_t _pad_<cursor>[m.offset - cursor]` could emit `_pad_-N` (invalid identifier) or `[1099511627764]`-scale arrays; the `cursor` could also move backward on overlapping members, inflating a later pad. Duplicate member names produced redeclarations, and on the `p->x` path two same-named members at different offsets made `p.x` resolve to the wrong field.
- **Fix:** `collectAggregateMembers` skips members with `offset < 0 || offset > 1 MiB`; the emitter's declaration loop applies the same bound, keeps `cursor` monotonic via `max`, and clamps member `width` at 0; `frameSlotMemberName`/`frameSlotAddrName` matching skips out-of-range offsets so a skipped member can't still be referenced; both `main.cpp` member-collection paths (`fs.structMembers` and param `StructOverride`s) sanitize and dedup member names (`x`, `x_2`, …) so declarations and `s.m`/`p.m` references stay consistent.
- **Test:** `testFrameSlots` bogus-offset case asserts no `_pad_-`, no giant pad array, skipped members absent, valid members still declared.

#### #105: `.debug_line` `line_range == 0` caused integer division by zero in the line state machine
**Severity:** Medium (crafted-input crash — SIGFPE) · **Difficulty:** Easy

- **Problem:** `parseLineHeader` validated `opcode_base >= 1` but left `line_range` unchecked; both special-opcode paths (`const_add_pc` and the general special-opcode advance) compute `adjusted / h.lineRange`. A crafted `.debug_line` header with `line_range = 0` faulted the process.
- **Fix:** Header validation now rejects `line_range < 1` alongside the existing `opcode_base` check, before the state machine runs.
- **Test:** `testDwarfMalformed` crafts a DWARF5 line unit with `line_range=0` and a special opcode — funcs still parse, only line info is dropped.

#### #124: DWARF identifiers could collide with generated pseudo-register names
**Severity:** Low (adversarial-DWARF robustness) · **Difficulty:** Easy *(audit finding)*

- **Problem:** `regNames`/`frameSlots` names were sanitized and deduplicated against ABI spellings and each other, but not against names the emitter generates: CSE temps (`tmp_N`, `tmpN`), frame-slot pseudo-regs (`local_N`), and SSA-split names (`<arch>_<seq>` like `a0_1`). A crafted DWARF local literally named `tmp_3` would bind to the CSE temporary's declaration — wrong variable or duplicate declaration.
- **Fix:** `main.cpp` gained an `isGeneratedName` predicate (prefixes `tmp_`/`local_`/`tmp<digits>`, `<regname>_<digits>` and `tmp*_<digits>` suffix forms) applied at all three DWARF name-admission sites. `S_`/`L_` prefixes are struct-tag/label namespaces and cannot collide with variables.
- **Test:** Suite green with zero drift.

#### #125: Duplicate `FrameSlot` declarations possible for `isParam` slots sharing a `paramIndex`
**Severity:** Low (malformed-DWARF invalid output) · **Difficulty:** Easy *(audit finding)*

- **Problem:** The `lv.isParam` branch set `fs.name` to the param's printed name (or `regName(areg)`) and pushed it without any dedup check — two DWARF locals claiming the same `paramIndex` emitted `type name;` twice. The non-param branch already deduplicated via `slotUsed`, but that set cannot be reused here: it is seeded with the param names this branch legitimately reuses.
- **Fix:** A separate `emittedSlots` set tracks names actually pushed to `frameSlots[addr]`; the `isParam` branch skips names already emitted.
- **Test:** Suite green with zero drift.

#### #145: DWARF5 line header with zero entry formats → infinite loop / OOM
**Severity:** Medium (hang/OOM on malformed `.debug_line`) · **Difficulty:** Easy *(audit finding)*

- **Problem:** `parseLineHeader` accepted `directory_entry_format`/`file_name_entry_format` counts of 0. With an empty format list each entry consumes zero bytes, so a huge ULEB `dir_count`/`file_count` looped forever — and the file loop additionally pushed an empty name per iteration (unbounded memory growth).
- **Fix:** `dirFmtCount == 0 && dirCount != 0` (and the file-table equivalent) now fails the header parse. All accepted `readLineField` forms consume ≥1 byte, so nonzero format lists always make progress.
- **Test:** Suite green with zero drift.

#### #146: `parseDwarfSections` sticky `Reader::ok` skipped all CUs after one malformed unit
**Severity:** Medium (valid later CUs silently dropped) · **Difficulty:** Easy *(audit finding; contradicted the documented per-CU abandon contract)*

- **Problem:** `r.ok` was never reset between compile units. A `walkDies` failure inside one CU set `ok=false`; the recovery path reset `pos`/`limit` but the `while (r.ok && …)` condition then exited — every subsequent CU in `.debug_info` was skipped, losing signatures/locals/lines for the rest of the file.
- **Fix:** `r.ok = true` is restored alongside the `pos`/`limit` reset after each unit.
- **Test:** Suite green with zero drift.

#### #147: `parseLineRows` extended-opcode length overflow → infinite loop
**Severity:** Medium (hang on crafted `.debug_line` program) · **Difficulty:** Easy *(audit finding)*

- **Problem:** `r.pos + len > end` was computed in 64-bit and wrapped for `len` near 2⁶⁴, bypassing the bound; `extEnd` then wrapped small and `r.pos = extEnd` moved *backwards*, letting two crafted extended opcodes ping-pong forever.
- **Fix:** The check uses the subtraction form `len > end - r.pos` (safe since the loop guarantees `r.pos < end`).
- **Test:** Suite green with zero drift.

#### #148: `DW_LNE_set_address` shift ≥ 64 was UB for `addr_size > 8`
**Severity:** Low (UB on malformed header) · **Difficulty:** Easy *(audit finding)*

- **Problem:** `h.addrSize` came straight from the DWARF5 header byte (0–255, unvalidated); `set_address` shifted `u8 << (8*i)` up to `8*254`, which is undefined behavior for shift counts ≥ 64.
- **Fix:** `addr_size` is validated to `1..8` at header parse (matching `readRawAddr`'s accepted widths).
- **Test:** Suite green with zero drift.

---

### Tests and harness

#### #9: Unnumbered CMake `PASS`/`FAIL_REGULAR_EXPRESSION` properties overwrote each other
**Severity:** Medium (test integrity — same class as Previous `#11`) · **Difficulty:** Medium *(CMake property semantics; auditing every test block)*

- **Problem:** Repeated *unnumbered* `PASS_REGULAR_EXPRESSION`/`FAIL_REGULAR_EXPRESSION` properties in one `set_tests_properties` block overwrite each other, so only the last of each kind was enforced. `decompile_structfn` ran 1 of 8 patterns, `decompile_nestloop` 2 of 6, `decompile_swif` lost a `FAIL` check, `decompile_catb`'s `uint32_t a1` pin was vacuous, and two `switch_tests.cmake` blocks were affected. Verified via generated `CTestTestfile.cmake`.
- **Fix:** Numbered repeated properties (`_1`, `_2`, …); all newly-enforced pins passed against current output.

#### #15: Differential harness `sp` patch missed `uint8_t * sp = 0;`
**Severity:** Low (test infra) · **Difficulty:** Easy

- **Problem:** When `byteframe`'s `sp` legitimately recovered as `uint8_t *` (stack pointer = address use + self-arith), `run_differential.py`'s literal patch of `int32_t sp = 0;` → `dc_sp_init` no longer matched `uint8_t * sp = 0;`, leaving `sp` null so `sp[8] = 65` segfaulted natively.
- **Fix:** Added a `uint8_t * sp` patch variant emitting `(uint8_t *)(uintptr_t)dc_sp_init`.

#### #28: Synthetic `.debug_line` test section passed in wrong parameter slot
**Severity:** Low (test bug) · **Difficulty:** Easy

- **Problem:** A new synthetic `.debug_line` test section was passed as the 4th argument to `parseDwarfSections` (`lineStrSec`) instead of the 5th (`lineSec`), causing `srcFile`/`srcLine` assertions to fail despite the parser being correct.
- **Fix:** Explicitly passed `{}` for `lineStrSec`.

#### #149: Differential `stackHash` covered only the top 64 bytes of the 64 KiB stack window
**Severity:** Low (test-fidelity gap — deep-frame store divergence invisible) · **Difficulty:** Easy *(audit finding)*

- **Problem:** `checkMem` hashed `g_stack_top - 64 .. g_stack_top` only; any store below that (frames > 64 bytes, deep locals, large negative offsets) was invisible to the harness — a miscompile corrupting only low stack memory passed silently.
- **Fix:** The hash now covers the whole committed window `g_stack_base .. g_stack_top`.
- **Test:** Differential suite green.

#### #150: `difftest` symbol-name scan was unbounded — heap over-read on non-terminated strtab
**Severity:** Low (test-harness robustness) · **Difficulty:** Easy *(audit finding)*

- **Problem:** `std::string name(ptr)` scanned for NUL without a bound; a malformed fixture whose last strtab entry lacked a terminator read past the image buffer.
- **Fix:** The name is now bounded by `memchr` within `[nameOff, str.size)`; unterminated entries are skipped.
- **Test:** Differential suite green.

---

### Stale test expectations

Three test/harness issues encountered during this session were stale expectations or harness assumptions rather than product defects:
- `t0 = a1` folded away by `simplifyFunction`, leaving 0 statements instead of 1.
- The `int32_t sp` differential patch string (tracked in `#15`).
- The frame-slot width-mismatch test expecting raw `s0 - 20` text where `indexedDeref` legitimately prints `s0[-20]`.

---

## Previous session

**10 bugs fixed**: 2 High (`#5` miscompile, `#8` broken output), 5 Medium (`#6`, `#7`, `#9`, `#11` test integrity, `#14`), 3 Low (`#10`, `#12`, `#13`). *(Original numbering ran `#5`–`#14`, continuing into `#15`–`#23` in Earlier sessions.)*

#### Previous #5: `for`-loop recovery inverted the loop condition
**Severity:** High (miscompile) · **Difficulty:** Medium *(tracing condition polarity through `forShape`/`while` paths)*

- **Problem:** `for`-loop recovery printed the *exit-edge* condition instead of the body-entry condition — an inverted, potentially non-terminating loop (`sum_to` emitted `a0 < t1` where the body needs `a0 >= t1`). Latent until fused-loop splitting made `forShape` fire.
- **Fix:** Corrected condition polarity in `forShape`/emission.

#### Previous #6: Prototype/body signature divergence on tail-call argument folding
**Severity:** Medium · **Difficulty:** Medium *(ordering bug across the emit pipeline)*

- **Problem:** Tail-call argument folding ran only inside `emitFunction`, after prototypes had already been analyzed, causing prototype/body signature divergence with phantom `(int32_t a0, int32_t a1)` params on `tail`.
- **Fix:** Aligned tail-call argument folding with prototype analysis ordering.

#### Previous #7: Implicit ABI reads at call/tail-call sites ignored `args`/`tailArgs`
**Severity:** Medium · **Difficulty:** Medium *(the `switchIndex`/`retVal` "every scanner must learn the new slot" pattern, applied up front)*

- **Problem:** Implicit ABI-register reads (`a0..a7`) at call and tail-call sites were not `args`/`tailArgs`-aware, so propagated argument expressions left phantom params and phantom liveness uses across six scanner sites (signature, liveness, version-DCE, type inference, SSA).
- **Fix:** Made all six scanners `args`/`tailArgs`-aware.

#### Previous #8: Version-precise DCE stranded dead arg-setup assigns and undeclared `a0`
**Severity:** High (broken output) · **Difficulty:** Medium-hard *(understanding clobber-version resolution)*

- **Problem:** Call-argument expression emission stranded dead argument-setup assignments and produced an undeclared `a0` local (differential compile break): version-precise DCE resolved a post-call `a0` read past the `Call` defining `a0`, and declaration logic counted only explicit touches.
- **Fix:** Fixed clobber-version resolution and declaration accounting.

#### Previous #9: `retVal` folding dropped def-side type candidate on `a0`
**Severity:** Medium · **Difficulty:** Medium

- **Problem:** `retVal` folding dropped the erased `a0 = expr` assignment's def-side type candidate, degrading `udiv` and `callu32` returns to `int32_t`.
- **Fix:** Fed `retVal` into `assignDefs[A0]`, since `return expr` is semantically `a0 = expr; return a0`.

#### Previous #10: `forShape` rejected empty pre-headers
**Severity:** Low · **Difficulty:** Easy

- **Problem:** `forShape` required a non-empty pre-header, so dropping redundant `x = 0` initializers would have silently demoted `for` loops back to `while`.
- **Fix:** Relaxed `forShape` to allow `for (; cond; step)`.

#### Previous #11: CMake `;`-list splitting made `PASS_REGULAR_EXPRESSION` patterns vacuous
**Severity:** Medium (test integrity) · **Difficulty:** Medium-hard *(subtle CMake property semantics)*

- **Problem:** CMake `;`-list splitting split `PASS_REGULAR_EXPRESSION` patterns containing `;` (all `for (a; b; c)` shapes and trailing `return x;`) into separate fragments where *any* matching fragment passed the test, rendering several output-regex checks vacuous. Diagnosed via `ctest --show-only=json-v1` after a `ZZZ_NOMATCH` probe still passed.
- **Fix:** Properly escaped/handled `;` in CMake test regexes.

#### Previous #12: Stripped-binary `FAIL_REGULAR_EXPRESSION` escaped `;` unintentionally
**Severity:** Low · **Difficulty:** Easy

- **Problem:** `FAIL_REGULAR_EXPRESSION "intptr_t\;error"` used `\;` where an unescaped `;` fail-list was intended, making the check vacuous. Once enforced, it also revealed `intptr_t` legitimately appears in `--all` output.
- **Fix:** Changed to an unescaped fail-list and narrowed the pattern to `error;entry`.

#### Previous #13: Stale SSA use-counts after store-to-load forwarding left dead temps
**Severity:** Low (missed optimization) · **Difficulty:** Medium *(tracing version-use accounting through the forwarding pass)*

- **Problem:** SSA use-counts were snapshotted *before* store-to-load forwarding ran, so a forwarded reload's eliminated register read left definitions looking multi-use forever (`rvc2` kept a dead `a0 = sp + 4` temp).
- **Fix:** Iterated `simplifyFunction` to a fixpoint on fresh SSA snapshots. The resulting cascade also exposed that `rvc2`'s frame writes are dead-by-construction, so its differential `checkMem` flag was updated per the documented convention.

#### Previous #14: `recoverFrame` aborted on unreachable orphaned blocks
**Severity:** Medium (missed optimization, latent invariant violation) · **Difficulty:** Medium *(tracing the orphan through pass ordering)*

- **Problem:** `recoverFrame` bailed on *any* block unreachable from entry (`deltaIn[i]` unset triggered a whole-function abort). Once jump/fall-to-shared-return folding could orphan a shared epilogue (`rvc`), frame recovery silently disabled and `ra`/`sp` prologue noise survived.
- **Fix:** Skipped unreachable blocks in the delta phases instead of aborting.

> **Investigated non-bug:** `keepslot`'s `return s0 + 1` with unassigned `s0` was investigated and determined to be correct-by-design — the `= 0` decl-init is the deliberate approximation for live-in callee-saved registers.

---

## Earlier sessions

**9 bug groups fixed**: 4 High (`#15`, `#16`, `#18` miscompiles; `#19` crash), 4 Medium (`#17`, `#20`, `#21`, `#22`), 1 Low (`#23`).

#### Earlier #15: `switchIndex` omitted from every terminator-expression scan
**Severity:** High (miscompile) · **Difficulty:** Hard *(eleven scanner sites across two files)*

- **Problem:** `switchIndex` was never included in *any* terminator-expression scan — a pre-existing blind spot exposed when removing the redundant jump-table bounds guard. `switchfn` degraded to `switchfn(void)` with `a0 = 0`, always hitting case 0 (285/300 differential mismatches).
- **Fix:** Added `switchIndex` handling comprehensively across SSA reads/versioning, liveness, DCE, forwarding, frame recovery, type inference, and const-data folding.

#### Earlier #16: SSA clobber-version attribution caused `deadcall` miscompile
**Severity:** High (miscompile) · **Difficulty:** Hard *(modeling the divergence between SSA clobber semantics and register-IR/emitted-C semantics)*

- **Problem:** `deadcall` miscompiled (`interpreter=2 native=1`): SSA models calls as clobbering caller-saved registers, so a post-call read resolving to a *clobber version* made the real reaching `Assign` look dead and DCE removed it — even though emitted-C locals survive calls.
- **Fix:** Attributed clobber-version reads back to the actual reaching definition; cross-block cases taint conservatively.

#### Earlier #17: Implicit ABI-register reads omitted from `stmtReads`
**Severity:** Medium (latent) · **Difficulty:** Medium

- **Problem:** Implicit ABI-register reads (call argument registers `a0..a(n-1)` and `CondJump`-exit arguments) were not recorded in `stmtReads`, causing `readVersion` to resolve them imprecisely — a latent miscompile of the same blind-spot class as `switchIndex` (Earlier `#15`).
- **Fix:** Recorded implicit ABI reads in `stmtReads`.

#### Earlier #18: Dead `sp`-relative frame-store elimination was unsound
**Severity:** High (miscompile) · **Difficulty:** Hard *(subtle memory-model interaction; correct outcome was conservative bail)*

- **Problem:** `byteframe` mismatched on *memory* (`mem DIFFERS`): the interpreter's `sb` leaves a byte observable to later frames, so assuming "frame dies at return ⇒ store is dead" violated the project's correctness bar.
- **Fix:** Reverted the pass; the surviving store is now a pinned test invariant.

#### Earlier #19: Idiom-fold infinite recursion on `INT32_MIN` → segfault
**Severity:** High (crash) · **Difficulty:** Medium *(self-inverse constant edge case)*

- **Problem:** `x + INT32_MIN ⇄ x - INT32_MIN` ping-ponged infinitely between the new `Add` fold and the pre-existing `Sub` fold until the stack overflowed (caught via per-test progress markers when the suite silently died at exit code 127).
- **Fix:** Skipped `INT32_MIN` in both folds.

#### Earlier #20: Frame-recovery regression on canonicalized `Sub(sp, c)`
**Severity:** Medium · **Difficulty:** Easy *(extending the matcher to `sp - c`)*

- **Problem:** `spAdjustOf`/`spOffsetOf` matched only `Add(sp, imm)`, but `addi sp, sp, -16` canonicalizes to `Sub(sp, 16)`, causing prologue/epilogue detection to silently abort on every framed function.
- **Fix:** Extended both matchers to handle `Sub(sp, c)`.

#### Earlier #21: Address-scan marked `p` clean inside unrenderable `Add(p, Load(...))`
**Severity:** Medium · **Difficulty:** Medium

- **Problem (self-caught):** `Add(p, Load(...))` marked `p` as a clean pointer base even though the emitter cannot render a `Load` inside an indexed address, which would have printed `p + *q` as scaled pointer arithmetic instead of byte arithmetic.
- **Fix:** Made the address scan fail the entire address on any unaccepted node.

#### Earlier #22: Multi-block switch-body structuring mixed exit sets
**Severity:** Medium · **Difficulty:** Medium-hard *(control-flow exit-set reasoning)*

- **Problem:** The `ok` check wrongly allowed a single exit when `expJoin == -1` (no join to break to), and `emitSeq`'s discarded branch stop-returns could let bodies with mixed exits (`joinBlock` vs `nextId`) fall through incorrectly.
- **Fix:** Restricted multi-block switch bodies to exits ⊆ `{join}`.

#### Earlier #23: Minor / dev-time fixes
**Severity:** Low · **Difficulty:** Easy

- Regex off-by-one (`..` consuming two characters).
- A `castU32` mis-edit.
- Two unit-test bugs (`x + x` folds to `x << 1` at construction; a muddled last-statement check).
- Mask-immediate sign-extension canonicalization (`wrap32`/`int32_t` vs `uint32_t`).
