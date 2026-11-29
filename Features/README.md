# riscv-decomp

A from-scratch native decompiler. The primary front end targets 32-bit RISC-V ELF binaries (RV32IMC); a generic `--image` loader plus per-arch `IArchBackend` plugins extend coverage to ELF64 (RV64, x86-64, AArch64), PE, Mach-O, Intel HEX/S-Record, and raw images, with matching lifted-IR emulators for RV32, AArch64, and x86-64 and a multi-engine GDB Remote Serial Protocol stub. The goal is to exercise the full decompiler pipeline — loader, decoder, lifter, CFG, analyses, structuring, and a C-like emitter — without hiding the interesting parts behind an existing framework.

This is deliberately a **minimal v0**, not a Hex-Rays replacement. It currently decompiles straight-line code, `if`/`else`, `while` loops with `break`/`continue`, direct and tail calls, and promotes simple stack frames to locals; anything it cannot structure falls back to labels/gotos. Calls whose result is never read are emitted bare, functions that never produce a return value are typed `void`, and common algebraic idioms (`x + x`, `0 - x`, `x ^ -1`, ...) are folded. Jump-table `switch` statements (including affine/offset case ranges) are recovered (simple case bodies inline; shared or unsafe bodies stay `goto` arms), narrow (`int8_t`/`uint8_t`/`int16_t`/`uint16_t`) and `uint32_t` types are inferred for locals/params/returns, and stripped binaries (no function symbols) are handled by recursive traversal from the entry plus a linear sweep. The output is pseudocode: readable, but not guaranteed to recompile or preserve every ABI detail.

## Table of Contents

- [Overview](#overview)
- [Project status](#project-status)
- [Architecture](#architecture)
- [Build](#build)
- [Usage](#usage)
- [Tests](#tests)
- [Current limitations](#current-limitations)
- [Notable bugs fixed](BUG_FIXES.md)
- [Contributing](#contributing)
- [Troubleshooting](#troubleshooting)
- [Roadmap](#roadmap)

## Overview

### What it is

`riscv-decomp` is a native (host-compiled) decompiler that reads a 32-bit little-endian RISC-V ELF and emits pseudo-C. Every stage — the ELF loader, the RV32IMC decoder (with RVC compressed-instruction expansion), the lifter to a typed three-address IR, CFG construction, SSA and data-flow analyses, stack-frame recovery, control-flow structuring, and the C-like emitter — is implemented in this repository rather than delegated to an external framework.

### Key features

- **RV32IMC front end**: ELF32 little-endian loader; RVC (16-bit compressed) instructions expanded to 32-bit equivalents at decode time; mixed 16/32-bit code supported.
- **Typed three-address IR**: immutable shared expression trees (`Imm`, `Reg`, `Bin`, `Un`, `Load`, `Opaque`); statements (`Assign`, `Store`, `Call`, `Syscall`) and terminators (`Fall`, `Jump`, `CondJump`, `Return`, `IndirectJump`, `TailCall`).
- **Function discovery**: `STT_FUNC` symbols for symbolized binaries; recursive traversal from the entry plus a linear sweep for stripped binaries, synthesizing `sub_<hex>` names.
- **Recursive export**: `--with-callees` expands a `--func` selection to transitive direct callees (including tail calls); `--depth N` bounds that expansion (`0` keeps only the selected function). Indirect calls remain external. `--output FILE` writes the pseudo-C to a file, and `--func` exports keep recovered calls visible rather than applying whole-program call folding.
- **Call-graph queries**: `--list-callees`, `--list-callers`, `--path FROM TO`, and `--transitive` build a call graph over every discovered function (normal calls plus tail-call edges; indirect call sites become `?indirect?` nodes unless `resolveIndirectCallTargets` proves the callee register holds executable address(es) on every path — a singleton folds to a direct edge and a bounded multi-target set (e.g. a mask-indexed function-pointer table) becomes edges to every candidate) and answer caller/callee/path/reachability questions without emitting pseudo-C. Unresolved direct call targets appear as `sub_<hex>` nodes; genuinely dynamic indirect call targets are not resolved statically.
- **Decompilation stats**: `--stats` prints final IR counters — functions, blocks, statements, calls, indirect calls, tail calls, switches, indirect jumps, syscalls, bytes, failures, and elapsed milliseconds — to stderr so stdout stays clean for pseudo-C or `--output`.
- **Progress reporting**: `--progress` prints each function as it enters the build loop, so long `--all`/`--with-callees` runs show current work on stderr without polluting pseudo-C stdout.
- **Parallel builds**: `--jobs N` builds non-recursive selections on up to N worker threads while preserving deterministic output order; recursive `--with-callees` export stays sequential because the callee queue grows during the build.
- **Read-only data constant folding**: after simplification, loads (`lb`/`lh`/`lw` and unsigned variants) at constant addresses inside allocated, non-writable, non-executable, file-backed sections fold to the file bytes with correct sign/zero extension — e.g. `absld`'s `*(int32_t *)0x2000 + *(uint8_t *)0x2001` collapses to `return 0x1278` and `msgld`'s `*(uint8_t *)(&msg)` to `return 68`. Works on stripped binaries too (keyed on section flags, not symbols).
- **Named data symbols**: `STT_OBJECT` symbols in allocated, non-executable sections are collected; absolute load/store addresses that land inside one print as `name` (or `(char *)name + off` for interior offsets — objects are arrays, so the bare name decays to a pointer) instead of raw hex — including value-position uses, which print `(intptr_t)name` (or `(intptr_t)&name` for scalar-collapsed objects; pointer-typed destinations — assigns, decl-inits, and pointer-parameter call arguments — recast it as `(T *)(name)` since the decayed array name is already pointer-valued) — and each object gets a definition — `char name[] = "..."` for printable contents, a scalar `int32_t`/`int16_t`/`int8_t name = v;` when every absolute access hits the base with one uniform width equal to the object size, a typed array `int32_t`/`uint32_t`/`int16_t`/`uint16_t` `name[count]` when every absolute access uses one aligned element width (2 or 4 bytes) that divides the object evenly — `uintN_t` only when every surviving load is zero-extending (`lbu`/`lhu`, with folded loads keeping their sign evidence via the pre-fold capture) — (aligned offsets print scaled element arithmetic like `name + 1`; access widths folded away by constant-data load folding are recovered via a pre-fold capture), otherwise `uint8_t name[size]` initialized with the real file bytes when available (≤4 KiB), zero-initialized for NOBITS/bss — so the output can link and data reads verify correctly.
- **Defined strings**: printable NUL-terminated runs (≥4 chars) in allocated read-only sections that no named object covers are recovered Ghidra-style — each gets a `char str_<hexaddr>[] = "..."` global, absolute load/store addresses at a string's start print the `str_<hexaddr>` name instead of hex, and `--list-strings` inventories them (`0xADDR  "text"`). Shorter strings below the discovery floor still print as literals at their use sites: an immediate that begins a printable NUL-terminated run (2+ chars) in read-only data emits `"hi"` instead of `0x100cc`, and a function whose folded `retVal` is such a literal address gets a `uint8_t *` return type (`return "hi"`) — as does a `retVal` naming a discovered `str_XXXX` object, which prints `return (uint8_t *)(str_2040)` (named `STT_OBJECT` returns keep `(intptr_t)(name)` since their element type is unknown). Works on stripped binaries since discovery is section-based, not symbol-based.
- **Constant-store-sequence recovery**: runs of adjacent stores/assigns writing constant values to contiguous addresses (≥2 elements, 1/2/4-byte widths, ≤4 KiB) collapse into their natural aggregate form — frame-slot assigns become struct/decl initializers (`struct S s = { .f_0 = 0x11223344, ... }`, gated on a single-def + dominance proof so no read can observe the pre-init value), and memory stores emit as `memcpy(base + off, "\ooo…", span)` at the first covered statement. Detection lives in `passes.cpp` (`recoverConstInitRegions`); consumption is wired through `Emitter::emitStmts`, the single funnel for statement emission across structured, switch-case, guarded-while, rotated do-while, and flat paths.
- **`--emulate` execution**: `--emulate FUNC [ARG ...]` runs a function (or any bare address, e.g. the ELF entry point) in a built-in RV32IMC interpreter (`src/interp.cpp`) and prints `a0`. ELF alloc sections become writable memory regions plus a private 64 KiB stack; up to 8 numeric args map to `a0..a7`, `ra` halts at a sentinel, and a 10M-step budget bounds runaway loops. The interpreter core mirrors `tests/difftest.cpp`'s independent reference implementation — difftest itself still shares no code with libdc.
- **Data cross-references**: `--xrefs` reports which named objects and discovered strings each function references — collected post-simplification so addresses consumed by constant-load folding still appear.
- **Raw-binary loading**: `--raw ADDR` decompiles flat firmware/embedded blobs — the file becomes one executable ALLOC section at `ADDR` with entry defaulting to `ADDR`; stripped-style function discovery supplies `sub_<hex>` names and every downstream mode (`--func`, `--all`, `--emulate`, `--dot`, `--json`, `--fid`) works unchanged.
- **CFG & SSA**: leaders → basic blocks → CFG → reachability; per-function SSA with φ nodes and use-def chains driving constant/copy propagation, with multi-use non-trivial values keeping their named temporary instead of being inlined at every read site. A final intra-statement CSE pass extracts pure subexpressions (cost ≥ 3) that occur at least twice inside one statement's value positions into `tmp_N` temporaries defined immediately before it — load/store addresses, call callees, and jump targets keep their shape so address printing is unaffected — followed by a cross-block CSE pass that replaces pure subexpressions (cost ≥ 3, occurring ≥2 times function-wide) with the register that defined them when a must-availability analysis proves every path agrees on the same bound register (redefinition of the bound register or any register the expression reads, and call/syscall clobbers, kill bindings).
- **Analyses & optimizations**: liveness, SSA reaching-def propagation, dead-assignment elimination (including `x = x` self-assignments, whose self-read cannot keep them or earlier dead defs alive, plus a version-precise sweep that removes defs overwritten before any use — call/syscall clobbers are resolved back to the register-IR reaching def since locals survive calls in the emitted code), memory-store DCE, store-to-load forwarding (loads fold to the value of a preceding store to the same address — all widths, with sign/zero extension modeled — propagated across CFG edges when every predecessor agrees), per-register type recovery (`int8_t`/`uint8_t`/`int16_t`/`uint16_t`/`int32_t`/`uint32_t`/`int32_t *` for params, locals, returns, and call arguments), interprocedural return-type feedback (a direct call's `a0` result takes the callee's recovered return type, resolved once per program through a shared callee cache — works on stripped binaries too since discovered functions register with `functionAt`), interprocedural argument-type feedback (`callArgTypesFor` feeds each direct callee's recovered parameter types — keyed by ABI register — into `inferRegTypes` as `callParams`: a call argument — ordinary `Call` stmt args, explicit `tailArgs`, or the implicit `a0..a7` reads of `TailCall` and function-leaving `CondJump` terminators — that is a bare `Reg` read contributes the callee param's `uint32_t` type as a candidate for that register, so pass-through wrappers like `wrapustash`/`tailustash` recover `uint32_t` params; the callee cache feeds each callee its own `callReturns`/`callParams` recursively (cycle-guarded), so types propagate through multi-hop chains — `deepustash` → `midustash` → `ustash` recovers `uint32_t` at every level; `knownArity` likewise refines callee arities recursively so pass-through callees that never write their argument registers still report their true parameter count; signed-sensitive uses still demote, and pointer/narrow param types are not propagated), program-level constant-call folding (`foldConstCalls`: a `call f(consts)` whose a0 result is read only later in the same block has every post-call `Reg(a0)` read — statements and terminator exprs, plus the implicit `return a0` — replaced by the computed constant when f is a pure leaf — every block made of assigns feeding Jump/Fall/CondJump/Return terminators only (no memory/calls/loads; loops are fine since each back-edge carries an updated constant env and the 512-step exploration cap bounds non-converging CFGs), evaluated by bounded path exploration that prunes constant conditions, explores both edges of unknown ones, and requires every reachable return to agree on the same constant — evaluated with full RV32 wraparound and divide semantics; blocked by a0 redefinition, intervening call/syscall clobbers, live-out a0, implicit tail-call/branch arg reads, and non-constant args; iterates to a fixpoint so `f(1); g(a0)` chains resolve, re-simplifies touched functions, constant-argument `TailCall` terminators fold the same way — argument registers are evaluated through the block's assign environment (call/syscall clobbers erase it) and the terminator becomes `return <value>` (`tail` emits `return 12`) — and symbolic `TailCall` inlining applies `evalLeafExpr` to expression-valued arguments built by `exprEnvFromStmts` (caller-saved clobbers and store/call-invalidated impure values mark registers unknown via `substRegEnvTainted`; no dst observability check is needed since a tail call has no continuation) — and only callees in the selected set qualify so `--func` runs keep the call; when constant evaluation fails, `evalLeafExpr` attempts symbolic inlining — a single-block callee of pure assigns ending in `Return` maps argument registers to the call's argument expressions via simultaneous substitution (`substRegEnv` never rescans inserted exprs, so caller/callee register-number collisions stay correct) and the return expression replaces the same-block post-call `a0` reads — `callu32` emits `return (a0 >> 1)` instead of `return retu32(a0)`. Multi-block pure callees inline symbolically via `evalLeafExprMB`: the same constant-evaluator CFG walk carries `ExprPtr` register environments instead of `uint32_t`s, tracks path conditions through `CondJump` edges, and merges divergent returns into `Expr::Kind::Select` nodes (emitted as C ternaries) — `callmaxv` emits `return a0 >= a1 ? a0 : a1` for a call to the branchy leaf `max(a0, a1)`. Identical results on every path collapse to a plain expression, constant conditions prune edges, the path/step cap and purity checks (no stores, syscalls, calls, or loads) bound exploration, and unseeded argument registers pass through as caller reads; the callee may write scratch registers beyond `a0` only when each extra destination is provably unobservable after the call (no post-call reads, not live-out, not an implicit tail-call argument register — frame `sp` adjustments and observed scratch values reject naturally), and non-pure callees or callees rejected by bounded path exploration keep the call; calls whose result is provably unused (`resultUsed == false`) to a single-block pure leaf are erased outright when every register the callee may write — `a0` always, since `return` lands there — is unobservable after the call: not live-out, not read by a later statement or the terminator, and not an implicit `a0..a7` argument of a tail call or function-leaving `CondJump` — `deadcall` emits `return a0 + 1` under `--all`; call-argument finalization, call-result liveness (bare dead calls), entry-block constant propagation (`propagateEntryConsts`: a register with a single constant-valued assign in the entry block — which dominates every other block — has all later reads replaced by the constant, so `t1 = 1` feeding a loop header in a successor folds away and DCE removes the assign; caller-saved regs are skipped when the function contains a call/syscall clobber, a0..a7 are skipped since tail calls and function-leaving branches read them implicitly, entry-block `Call`/`Syscall` stmts invalidate caller-saved env entries for later chained constants, and reads before the definition keep the incoming value), void-return inference, stack-frame recovery (`sp`-relative slots → named locals, save/restore pair elimination), jump-table `switch` recovery with per-body inline/`goto`-arm classification, bounded computed-goto arm claiming, path-sensitive condition folding (per-register `reg <op> imm` facts propagated along CFG edges — branch polarity, recovered switch case/default edges — intersected at joins, killed by redefinition and call/syscall clobbers; decided `CondJump`s become unconditional jumps, and boolean temporaries like `t = a < b; if (t != 0)` resolve through their same-block pure defs), folded return values (`a0 = expr; return` becomes `return expr` — the terminator carries an explicit optional value expression that every use/def/type analysis scans like `switchIndex`, with the `A0` fallback preserved when absent; the fold is rejected when a register the value reads is redefined before the return or a call/syscall intervenes), pow2 div/rem presentation fold (`foldPow2DivRem`: recognizes makeBin's signed division-by-power-of-two bias expansion `(x + ((x >>s 31) & (d-1))) >>s k` — a fingerprint unique to that fold — and re-materializes it as a `Div` node printing `x / d`; the matching remainder shape `x - ((x / d) << k)` becomes `x % d` when the quotient resolves to a same-block def and no store/call/redefinition intervenes — `sdiv` emits `return a0 / 8 + a0 % 8`; runs after all substitution passes since makeBin would re-expand the nodes), arithmetic-idiom recovery (`recoverArithIdioms`, run last in `emitFunction` after split/coalesce so no later `makeBin` rebuild can undo it: `(x << k) + x` folds to `x * (2^k + 1)` and the signed divide-by-`2^k` bias sequences — masked `(x >> 31) & (2^k-1)` and unmasked `srli` forms, in-expression or through a temp defined in the use block or its unique predecessor — re-materialize as raw `Div` nodes printing `x / 2^k`, with a redefinition-safety scan and a dead-temp sweep over pseudo-registers plus the architectural temps the rewrite consumed; collatz emits `a4 * 3 + 1` and `a5 / 2`), algebraic idiom folding (`x + x → x * 2`, `0 - x → -x`, `x ^ -1 → ~x`, `--x → x`, `~~x → x`, `~(-x) → x - 1`, `-(~x) → x + 1`, ...), `mulh*` 64-bit product emission. The simplifier iterates to a fixpoint (bounded at four rounds, continuing only while the statement count shrinks): store-to-load forwarding can eliminate the last read of a register — e.g. `p = sp + 4; *p = v; x = *p` forwards the reload to `v`, leaving `p` single-use — and only a fresh SSA/use-count snapshot lets the multi-use inlining guard fold `p` into its remaining use and DCE the temp. Adjacent same-dst assigns also compose positionally (`r = E1; r = E2` → `r = E2[E1/r]`, chaining to a fixpoint within the round): SSA substitution cannot inline a value that reads its own destination register — the unversioned `Reg` would resolve to the wrong version — but stmt adjacency makes the merge exact, since leftover `Reg(r)` reads inside `E1` still resolve to the pre-chain definition. `sp` is excluded so frame recovery keeps its explicit `sp = sp +/- const` adjusts. Impure values (containing loads) inline only when read exactly once and no store/call/syscall — a per-block memory-barrier vector indexed by original statement position — sits between definition and use, so a single-use load still observes pre-store memory; `tailArgs` participate in use counting. A store whose value is impure can no longer cover earlier stores (its load may observe them) but is itself removable when a later store fully covers its range. After the propagation fixpoint, `inlineSelfRefAssigns` folds a post-fixpoint self-referential assign `r = E(r)` into a single same-block use (`idioms` emits `return ~-(a0 << 1) + 5` instead of keeping the assign): it runs once after all SSA rounds so the leftover unversioned `Reg(r)` reads inside E can never re-resolve to the removed def (that re-resolution caused layered miscompiles in an earlier attempt), and block-level liveness computed over use/def sets including terminators rejects any candidate whose destination is live-out — a def whose value flows into successor blocks must keep its statement (as in `rvc`'s `a0 = a0 + a1` feeding both branch arms). Operand registers redefined between the assign and the use, multiple reads, and impure expressions crossing a memory barrier all keep the assign. A final conservative statement-level inlining pass (`inlineTrivialCallees`) splices lifter-produced single-block callees (≤8 plain `Assign` stmts, no stores/calls/syscalls/frame or FP regs, exactly one whole-program call site) into their call site — `a0..a7` args bind to the call arguments honoring `argCount`, impure args are hoisted into fresh `tmp_N` temporaries, and dead `a0` results become temporaries; callee definitions are always retained since emitted functions are a stable linkable interface.
- **Control-flow structuring**: `if`/`else` (nested, both-branches-return; `return`-only diamonds collapse to `cond ? x : y` ternaries — including implicit `return a0` arms, return blocks reached through merged `&&`/`||` guards, and arms that are themselves single-return regions, yielding nested ternaries), natural loops as `while` (top-tested, including split-condition forms where the header performs the zero-trip entry check and a dedicated latch block performs the matching back-edge check — `while (a0 != a2) { ... }` rather than `while (1)` + nested ifs) or `do { } while` (rotated bottom-tested headers fusing body statements with the exit condition, including single-block self-loops whose body is the header's own statements) with `break`/`continue`, and `for` induction-variable recovery (init/step folded into the header; fused body+latch blocks are fissioned at emission so the step lands in its own latch block); jump-table `switch` with simple case bodies inlined as `break`/`return` arms (shared, multi-block, or otherwise unsafe bodies remain `goto` arms); guarded do-whiles rotate to `while` (`foldGuardedElseReturn` retargets an else edge from a bare `return K` block to the then-side's postdominating return when both returns provably agree under a closed constant register environment, and `emitGuardedWhile` absorbs an if-guard whose condition matches the loop's continue condition — `loopexit` emits `while (a0 > 0) { ... } return t0;`); a loop-internal branch whose region exits only back to the header/latch (the collatz odd-block shape, often laid out after the exit) emits as `if (c) { ...; continue; }` rather than a conditional `goto`; `else` wrappers are dropped whenever an arm provably cannot reach the join — sealed return-diamonds and no-edge-to-join regions emit `if (c) { ...; return/break; }` followed by the remainder inline; irreducible or multi-exit loops fall back to labels/gotos (`--no-structure` forces flat form). Local declarations carry recovered initializers: a leading `dst = <expr>` in the entry block whose register has no earlier read or definition folds into the declaration (`int32_t t1 = 1;` or `int32_t t0 = a0 + 1;` rather than `int32_t t1 = 0;` followed by an assign) when the expr evaluates identically at function entry — it cannot read dst, no earlier entry stmt may redefine a register it reads, every local it reads must be declared before dst, and an impure expr (containing a load) requires no intervening store/call/syscall; re-assigns and unsafe first defs keep their statements.
- **Signature inference**: params/returns recover from ABI register liveness; sret struct-returns are detected when `a0` arrives as a pointer-typed argument, is only ever used through address shapes (`Reg`/`Add`/`Sub` bases feeding loads/stores), and the function returns `a0` unmodified — the prototype gains a leading `T *sret` parameter and `void` return; variadic functions are flagged when at least four argument registers spill to consecutive 4-byte frame slots (the ABI save area) *and* memory is later walked through a computed frame address (`va_list`-style `reg_save_area + gp_offset`), appending `...` to the prototype.
- **Heuristic naming**: stripped-binary `sub_<hex>`/`sub_<dec>` fallbacks are upgraded to `sys_<name>` when the function body is an exact Linux syscall wrapper — only pure register-computation instructions before a single `ecall` immediately followed by `ret`, exactly one `a7` write as `addi a7, zero, N`, and no `ra`/`sp` writes or memory/control-flow insns (the full asm-generic syscall table 0–472 is covered; errno-check tails and `lui`+`addi` number loads stay unnamed). The entry function is also scanned for the RV32 `_start` pattern — a `lui`/`auipc`+`addi` materialization of a discovered function's address moved into `a0` before a call (`__libc_start_main(main, argc, argv, ...)`) — and a single unambiguous candidate is named `main` (strict: stops at any branch/jump/return, ignores non-`a0`/untracked/GOT-based materialization, and only fires when no `main` name already exists). Both runs happen after `--load`/`--rename` so explicit names always win; symbol/DWARF/`--rename`/project names take precedence over heuristics.
- **Enum recovery**: recovered jump-table switches with 5–16 distinct case values spanning a near-dense range in `[0, 255]` (span ≤ 32) emit a block-scope `enum E_<fn>_<n>` with `E_<fn>_<n>_<value>` enumerators — gaps get explicit `= value` initializers, and `default:` still covers out-of-range values. Smaller switches keep integer labels.
- **Heuristic frame-struct recovery**: on functions without DWARF frame slots, runs of ≥2 frame-slot pseudo-registers at consecutive 4-byte depths merge into a packed `struct S_frame_<depth> { T f_0; T f_4; ... }` with a `struct S_frame_N s = {0};` object — members keep their inferred types (pointer slots stay pointers) and print as `s.f_N` reads/writes through the same name channel DWARF names use. DWARF frame slots and individually named registers always win; singletons and gapped runs stay scalar `local_N`.
- **C-like emitter**: readable pseudo-C output with optional IR and CFG dumps.
- **Differential testing**: the fixture is recompiled with gcc and executed natively, then compared against an independent RV32IM interpreter over edge-biased random inputs.
- **Project files**: `--save`/`--load` round-trips all recovered metadata (names, signatures, struct/frame-slot layouts, source locations) through a versioned deterministic binary format — `--load` reproduces identical output on stripped or `-g`-less ELFs and enables iterative rename/type refinement across runs.

### What it is not

- Not a Hex-Rays, Ghidra, or Binary Ninja replacement — it is a small, educational v0.
- Not guaranteed to recompile: output is pseudocode. The fixture is differentially tested, but arbitrary real-world output may not recompile.
- Not a full RISC-V implementation: no RV32 vector or compressed-FP instructions; RV32I + M + A + C + Zba/Zbb/Zbs/Zbkb/Zbkx/Zbc + F/D + Zicsr + Zicond only (the x86-64/AArch64 backends in `libs/dc_x86`/`libs/dc_arm` have their own coverage limits — see USER_MANUAL §9). FP argument/return registers (`fa0`–`fa7`) are modeled as independent C call parameter/return sequences alongside `a0`–`a7` (DWARF/`--type` overrides still bind positionally to integer registers only).

### Supported inputs

- **Format**: ELF32, little-endian, executable (`ET_EXEC`/`ET_DYN`) with section headers (the default path). The `--image` flag routes through `BinaryImage::load` instead: ELF64 LE (`EM_RISCV`→RV64, `EM_X86_64`, `EM_AARCH64`), PE32/PE32+, Mach-O thin/fat, Intel HEX, S-Record, and `--raw` flat binaries (`--arch` picks the backend for headerless input). Relocatable objects (`ET_REL`) and headerless ELFs (no section headers) are rejected on the ELF32 path. Dynamic relocations (`.rela.dyn`/`.rel.dyn`) are applied at load — `R_RISCV_32`/`64`, `RELATIVE`, `JUMP_SLOT`, and `32_PCREL` patch the loaded image in the ELF's link-time vaddr space (zero load bias), so PIE/shared-object data pointers, GOT slots, and PC-relative references resolve correctly; `COPY`/TLS/instruction-field relocs are skipped. Relocations that reference **undefined** symbols (`SHN_UNDEF`, e.g. libc calls in PIE/shared objects) keep `S = 0` in the patched image but are tracked per applied relocation: the emitter renders a file-scope `extern int32_t name();` (call targets — `STT_FUNC` or any `JUMP_SLOT`) or `extern int32_t name;` (data objects), resolves direct `jal`/`jalr` targets landing on recognized PLT stubs (`auipc`+`lw`+`jr` sequences computing the symbol's GOT slot) to the symbol name, names indirect calls whose callee is a word load from such a GOT/data slot, and prints `&name`/`(intptr_t)name` (plus the reloc addend) for word loads of the slot itself. Undefined syms never referenced by an applied relocation are ignored, and single-function `--func` output does not emit the extern declarations.
- **ISA**: RV32I + M + C + Zba/Zbb/Zbs bitmanipulation (andn/orn/xnor, clz/ctz/cpop, sext.b/h, zext.h, min/max family, rol/ror/rori, orc.b, rev8, shNadd(+ .uw), add.uw, slli.uw, bclr/bext/binv/bset + immediate forms, pack/packh, brev8, zip/unzip, Zbkb `orc.b`/`rev8`, Zbkx/Zbp `xperm.n`/`xperm.b`/`xperm.h` crossbar permutations, Zbc `clmul`/`clmulr`/`clmulh` carry-less multiply (emitted as `dc_clmul*` helpers), Zicond `czero.eqz`/`czero.nez` (emitted as `?:` selects)) — emitted as `__builtin_*`, shift/mask C idioms, or `dc_*` helpers — plus **RV32F/RV32D** floating point: `flw`/`fsw`/`fld`/`fsd`, `fadd`/`fsub`/`fmul`/`fdiv`/`fsqrt`, `fmin`/`fmax`/`fsgnj*`, `feq`/`flt`/`fle`, `fmv.x.w`/`fmv.w.x`/`fclass`, `fcvt` int↔float↔double, and fused `fmadd`/`fmsub`/`fnmsub`/`fnmadd` (emitted as `fmaf`/`fma`; NaN results canonicalize, `fcvt` uses RISC-V saturation). FP literals fold from rodata; `float`/`double` locals, params-via-fa0-fa7 registers, and `dc_f2u32`/`dc_u32f`/`dc_fclass_*` helpers are emitted only when FP is used. **Zicsr** CSR access is supported: `csrrw`/`csrrs`/`csrrc` and the `csrrwi`/`csrrsi`/`csrrci` immediate forms decode, lift, and emit as `csr_<name> = v` writes plus `csr_<name>` read expressions backed by program-scope `static volatile uint32_t` declarations (a static table covers user/supervisor/machine/FP/counter CSRs; unknown numbers print `csr_0xNNN`). CSR reads and writes are modeled as impure state — never folded, forwarded, or eliminated — and the interpreter keeps a flat CSR file (`cycle`/`time`/`instret` and high halves synthesize from the step counter). `funct3=0` system forms other than `ecall`/`ebreak` (`mret`, `sret`, `wfi`, `fence.i`) are lifted to opaque markers rather than rejected. RV64-only forms, vector, compressed-FP, and the remaining unimplemented bitmanip encodings are rejected with a diagnostic.
- **Symbolized or stripped**: works with `STT_FUNC` symbols and recovers `sub_<hex>` functions in stripped binaries.

## Project status

| Milestone | Component | Status |
|---|---|---|
| M0 | Project skeleton, IR, CLI, test harness | done |
| M1 | ELF32 little-endian RISC-V loader, symbols/sections | done |
| M2 | RV32IMC decoder (RVC expansion) + lifter to a typed three-address IR | done |
| M3 | Function discovery (symbolized + stripped traversal/sweep), basic blocks, CFG, reachability | done |
| M4 | SSA construction, liveness, dead-store elimination | SSA form + reaching-def propagation (single-use and trivial values inline; non-trivial values read more than once keep their temporary), liveness, dead assignments (register- and SSA-version-precise), memory store DCE, store-to-load forwarding (all widths, cross-block), path-sensitive redundant-condition folding done |
| M5 | Stack-frame recovery, locals, argument/return recovery | done for word frames + `-O0` frame-pointer aliases (narrow slots stay raw) |
| M6 | Control-flow structuring (`if`/`else`, `while`, `for`, `switch`) | partial (if/else, while, break/continue, for induction recovery; jump-table switch with per-body inline/goto classification; goto fallback) |
| M7 | Type inference, struct recovery, expression cleanup | partial (scalar + pointer type recovery, aggregate field recovery as packed structs; named/real struct types next) |
| M8 | Readable C emitter, recompilation/differential tests | partial (fixture differential harness done) |

The front end is intentionally separated from the rest by the IR. Swapping in x86-64 or ARM later means adding a decoder/lifter, not rewriting the analyses.

## Architecture

### Pipeline

```
ELF32 file
   │  elf.cpp        sections, segments, symbols, vaddr→file mapping
   ▼
RV32IMC words
   │  riscv.cpp      RVC expansion + decode + lift each instruction
   ▼
Function IR
   │  cfg.cpp        leaders → basic blocks → CFG → reachability;
   │                 stripped discovery (traversal + sweep) when no symbols
   ▼
CFG
   │  ssa.cpp        SSA form: versioned defs + φ nodes + use-def chains
   │  passes.cpp     liveness signatures, CFG call-arg analysis,
   │                 SSA reaching-def propagation, folding, dead assignments,
   │                 call-result liveness, void-return inference,
   │                 stack-frame recovery (sp-relative slots → locals),
   │                 jump-table switch recovery
   ▼
Simplified IR
   │  emit.cpp       dominators/postdominators, natural loops,
   │                 if/else + while structuring, C-like expressions
   ▼
Pseudo-C
```

### IR in one paragraph

Expressions are immutable shared trees (`Imm`, `Reg`, `Bin`, `Un`, `Load`, `Opaque`). Statements are `Assign`, `Store`, `Call`, or `Syscall`. Terminators are `Fall`, `Jump`, `CondJump`, `Return`, `IndirectJump`, or `TailCall`. Registers are the 32 RV32I registers; `x0` reads as the constant zero. Memory is a flat address space accessed through typed loads/stores. Constant folding honors RV32 semantics: results wrap at 32 bits, and division/remainder follow the RV32M-defined edge cases (`x/0 = -1`, `x%0 = x`, `INT32_MIN/-1` wraps). SSA form (versioned definitions plus φ nodes at control-flow joins) is constructed per function (`ssa.cpp`) and drives constant/copy propagation via reaching definitions; the register IR remains the emission format, so output is unchanged by the SSA substrate.

### Directory layout

```
decompiler/
├── build.ps1              # PowerShell build script (CMake/Ninja/g++; CLion toolchain fallback)
├── BUG_FIXES.md           # Notable bugs fixed across development
├── CMakeLists.txt         # C++20; builds dc library, riscv-decomp CLI, dc_tests
├── README.md
├── build/                 # generated by build.ps1 / CMake (gitignored)
├── include/dc/            # public headers: ir.hpp, elf.hpp, riscv.hpp, cfg.hpp,
│                          # passes.hpp, emit.hpp, ssa.hpp
├── src/
│   ├── main.cpp           # CLI: --list/--func/--all/--dump-*/--no-structure/--with-callees/--depth/--output/--stats/--progress/--jobs/--list-callees/--list-callers/--path/--transitive
│   ├── ir.cpp             # IR nodes, expression folding, statement/expr formatting
│   ├── elf.cpp            # ELF32 loader: sections, segments, symbols, vaddr→file mapping
│   ├── riscv.cpp          # RVC expansion + decode + lift to typed three-address IR
│   ├── cfg.cpp            # leaders → basic blocks → CFG → reachability; stripped discovery
│   ├── ssa.cpp            # SSA form: versioned defs + φ nodes + use-def chains
│   ├── passes.cpp         # analyses & transforms: liveness, reaching defs, DCE,
│   │                        store/load forwarding + redundant-load elim,
│   │                        identical-return tail merging, call-arg finalization,
│   │                        frame recovery, jump tables, void inference
│   └── emit.cpp           # dominators, natural loops, if/else + while structuring, C emitter
└── tests/
    ├── tests.cpp          # decoder/lifter/expression unit tests (dc_tests)
    ├── stripped_tests.cpp # stripped-binary discovery end-to-end tests
    ├── switch_tests.cpp   # jump-table switch recovery end-to-end tests
    ├── difftest.cpp       # differential test: recompiled fixture vs independent interpreter
    ├── make_fixture.py    # hand-assembles the 56-function sample.elf fixture
    ├── make_stripped.py   # strips symtab/strtab for stripped-binary tests
    ├── run_differential.py# orchestrates the differential test
    ├── check_recursive.py  # verifies --with-callees --output FILE end to end
    ├── check_callgraph.py  # verifies call-graph queries and ?indirect? nodes end to end
    ├── check_stats.py      # verifies --stats stderr report and clean stdout
    ├── check_progress.py   # verifies --progress stderr lines and clean stdout
    ├── check_parallel.py   # verifies --jobs preserves deterministic --all output
    ├── check_depth.py      # verifies --depth bounds --with-callees export
    ├── stripped_tests.cmake
    └── switch_tests.cmake
```

## Build

### Prerequisites

- **CMake** 3.25+
- **Ninja** generator
- **C++20 compiler**: `g++` (MinGW on Windows) or MSVC
- **Python 3** (required to generate the test fixture and run the differential test)
- **gcc/g++** (optional; required only for the `differential` test, skipped otherwise with CTest return code 77)

On Windows, if the tools are not on `PATH`, `build.ps1` falls back to CLion's bundled toolchain under `C:\Program Files\JetBrains\CLion *\bin`.

### Quick start (PowerShell)

From the `decompiler` directory:

```powershell
.\build.ps1
```

The script configures with CMake/Ninja (`-DCMAKE_BUILD_TYPE=Debug`), builds `riscv-decomp` and `dc_tests`, and runs the test suite with ctest.

### Manual build

```powershell
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Debug
cmake --build build
ctest --test-dir build --output-on-failure
```

### Build variants & notes

- **MinGW**: `libgcc`/`libstdc++` are statically linked and `libwinpthread-1.dll` is copied next to the executables so the tools remain self-contained.
- **MSVC**: compiles with `/W4`; otherwise `-Wall -Wextra -Wpedantic` is used.
- Language standard: C++20, extensions off.

### Running the test suite

```powershell
ctest --test-dir build --output-on-failure
```

Tests include `dc_tests` (unit tests), per-function end-to-end decompilation checks, recursive-export, call-graph-query, `--stats`, `--progress`, `--jobs`, and `--depth` checks, `list_functions`, stripped-binary discovery tests, jump-table switch tests, and the `differential` test (when gcc/g++ is available). A test binary `sample.elf` is generated by `tests/make_fixture.py`.

## Usage

### Command-line reference

```text
usage: riscv-decomp <elf32-riscv> [options]
  --list            list function symbols and exit
  --list-objects    list STT_OBJECT data symbols and exit
  --list-strings    list discovered string literals and exit
  --search PAT      scan for a pattern: bare/bytes: hex (masked),
                    str:TEXT, imm:N, mn:NAME[*], re:REGEX
  --search-in SEC   restrict --search to one section
  --reproj-search FILE PAT [--search-range START END]
                    same patterns over a .reproj database
  --json            emit a JSON function inventory and exit
  --fid             print a per-function FNV-1a hash and exit
  --raw ADDR        treat input as a flat binary loaded at ADDR
  --xrefs           list data references (objects/strings) per function
  --refs TARGET     list functions referencing TARGET (name or address)
  --list-callees    list callee edges (--func/--all)
  --list-callers    list direct callers of the --func target
  --path FROM TO    print a call path between two functions
  --dot             export the call graph as Graphviz DOT
  --emulate FUNC [ARG ...]
                    run FUNC in the RV32IMC interpreter;
                    up to 8 numeric args go to a0..a7
  --rename OLD=NEW   rename a symbol (repeatable)
  --type FUNC=SIG    override a function signature (repeatable);
                    SIG is [ret][(p0,p1,...)] e.g. uint32_t(uint32_t,int32_t *)
  --transitive      list reachable callees/callers instead of direct edges
  --func NAME|ADDR  decompile one function (name, 0xADDR, or decimal)
  --all             decompile every function symbol
  --dump-ir         print the lifted IR before the C output
  --dump-cfg        print the control-flow graph before the C output
  --dump-disasm     print the disassembly before the C output
  --no-structure    emit labels/gotos instead of if/else and loops
  --with-callees    include direct callees recursively (--func)
  --depth N         limit --with-callees/--transitive depth (0 = roots only)
  --output FILE     write pseudo-C to FILE instead of stdout
  --stats           print decompilation statistics to stderr
  --progress        print per-function progress to stderr
  --jobs N          use up to N worker threads for non-recursive builds
  -h, --help        show this help
```

| Flag | Behavior |
|---|---|
| `<elf32-riscv>` | Positional: path to the ELF32 RISC-V binary to decompile. |
| `--list` | Print function symbols (address, size, name) and exit without decompiling. |
| `--list-objects` | Print `STT_OBJECT` data symbols (address, size, name) and exit without decompiling. |
| `--list-strings` | Print discovered string literals (`0xADDR  "text"`) and exit without decompiling. |
| `--json` | Print a JSON function inventory and exit: `{"entry": "0x...", "functions": [{"name", "addr", "size"}, ...]}` covering every discovered function (symbolized or `sub_<hex>` on stripped binaries, with `--rename` applied). |
| `--fid` | Print `name @ 0xADDR (N bytes) fid=0x...` per function — an FNV-1a-64 hash over the raw `.text` bytes, a coarse identifier for spotting known library code across builds (Ghidra Function ID analog; identical bytes hash identically on symbolized and stripped binaries). |
| `--raw ADDR` | Treat the input as a flat binary (firmware/embedded blob) loaded at `ADDR` (`0x`-hex or decimal) instead of an ELF. The whole file becomes one executable ALLOC section; the entry point defaults to `ADDR`. No symbols exist, so function discovery runs exactly as for stripped ELFs (`sub_<hex>` names) — `--func`, `--all`, `--emulate`, `--dot`, etc. all work. Absolute references outside the image have no data behind them, so data folding and string recovery simply don't fire. |
| `--xrefs` | Print each selected function's data references (Ghidra XREF analog): immediate addresses that resolve to a named `STT_OBJECT` (`name`, `name+off` for interiors) or a discovered string (`str_<hex>`). Collected right after simplification — before `foldConstDataLoads` erases the load addresses it consumes — so folded loads still report their object. Respects `--func`/`--all`/`--with-callees` selection; functions with none print `(no data refs)`. Code references are covered by `--list-callees`/`--dot`. |
| `--search PAT` | Scan for a pattern and exit. `PAT` is a prefixed spec: bare hex or `bytes:` = masked byte pattern (`??`/`?x`/`x?` wildcards); `str:` = substring over section bytes; `imm:N` = decoded immediate (`Insn::imm == N` or `N` as a standalone token in disassembly text); `mn:NAME` = exact mnemonic (`mn:NAME*` = prefix); `re:` = `std::regex` over disassembly text. `imm:`/`mn:`/`re:` linearly decode executable sections with RV32C halfword stepping. Cap 1000 hits + `... N more`. |
| `--search-in SEC` | Restrict `--search` to one section name. |
| `--reproj-search FILE PAT` | Standalone `.reproj` search (no ELF input): the same `--search` pattern syntax over the database's stored segment bytes (`readBytes`, patches applied). Byte/string patterns scan all Ram segments; `imm:`/`mn:`/`re:` decode `Perm::Exec` segments as RV32. Hits are tagged `[db]` (segments carry no section names). |
| `--search-range START END` | Restrict `--reproj-search` hits to `[START, END)`; requires `--reproj-search`. |
| `--refs TARGET` | Inverse of `--xrefs`: list every function whose immediates resolve into `TARGET` — an object name (`msg`), a discovered string (`str_2040`), or an address inside either. Without `--func`/`--all` it scans the whole program (like `--list` modes); `--func` scopes it. Unknown targets are an error. `--xrefs` and `--refs` both imply whole-program selection when no `--func` is given. |
| `--list-callees` | Print callee edges. Direct calls print `caller -> callee`; unresolvable indirect call sites print `caller -> ?indirect?` (provably constant targets resolve to real edges). With `--func NAME|ADDR` prints that function's callees; with `--all` prints every function's callees; with a single discovered function prints that function's callees. |
| `--list-callers` | Print direct caller edges for the `--func NAME|ADDR` target. |
| `--path FROM TO` | Print a direct-call path between two functions (`FROM`/`TO` accept the same name/address forms as `--func`). Prints `no path ...` and exits nonzero when unreachable. |
| `--dot` | Export the call graph as Graphviz DOT (`digraph calls`, `rankdir=LR`): nodes are functions (plus `?indirect?` boxes for indirect call sites), edges are direct calls labeled with the callee name. Pipe to `dot`/`xdot` for visualization. |
| `--emulate FUNC [ARG ...]` | Execute `FUNC` (name, `0x`-hex, or decimal address — a bare non-function address such as the ELF entry point also works) in a built-in RV32IMC interpreter and print `a0 = 0x........`. Up to 8 trailing numeric args map to `a0..a7`; `ra` is preset to a halt sentinel and `sp` to a private 64 KiB stack. ELF alloc sections provide memory (writable `.data`/`.bss` included); unmapped accesses fault with `error: emulation faulted at pc=0x...`. Step budget is 10M instructions. Useful for sanity-checking decompiled logic against the original machine code. |
| `--transitive` | With `--list-callees`/`--list-callers`, print reachable nodes (`name @ 0xADDR`, `?indirect? @ 0xADDR` for indirect sites) instead of direct edges. For `--list-callees` it applies to `--func` selections; `--all` keeps direct edges. |
| `--rename OLD=NEW` | Rename a symbol before decompiling (repeatable). `OLD` is an exact symbol name or a numeric address (`0x`-hex or decimal); `NEW` is the replacement name. Applies to function, object, and undefined-external symbols, including synthesized `sub_<hex>` names on stripped binaries — emitted prototypes, call sites, `--list`, and call-graph/DOT labels all use the new name. Unknown `OLD` is an error, as are duplicate `NEW` targets, a `NEW` already used by a different symbol, and `NEW` names in the generated `tmp_*`/`local_*`/register namespace. |
| `--type FUNC=SIG` | Override a function's signature (repeatable). `FUNC` resolves like `--func` (name or address; a bare address also works for external call targets). `SIG` is `[ret][(p0,p1,...)]` — a bare type overrides only the return type, `TYPE()` forces zero params, and `void` (alone or with params) forces a `void` signature. Types come from the emitter's vocabulary: `int8_t`/`uint8_t`/`int16_t`/`uint16_t`/`int32_t`/`uint32_t` and `int32_t *`/`uint8_t *`/`uint16_t *` (whitespace-insensitive). Overrides flow through `CalleeTypes`, so callers' prototypes and interprocedural type feedback see them too — e.g. `--type sum_to=uint32_t` makes a caller of `sum_to` recover `uint32_t` as its own return type. Override params print as `a0`, `a1`, ...; giving fewer params than the body reads leaves later `aN` undeclared (user's responsibility, like Ghidra). |
| `--save FILE` | Serialize all recovered metadata — symbol/function names (including `--rename` results on functions, objects, *and* externals), `--type`/DWARF signature overrides, struct overrides, DWARF reg/frame-slot names, source locations, and line marks — plus a cheap fingerprint of the source ELF (file size, entry point, section headers, and a head sample of `.text`) to a versioned binary project file. Deterministic; written after the DWARF merge so it captures the final names. |
| `--load FILE` | Apply a `--save` project file instead of re-deriving DWARF metadata — works on stripped or `-g`-less ELFs. Applied after function discovery and before `--rename`/`--type`, so explicit CLI overrides still win. If the file records an ELF fingerprint that does not match the loaded image, a warning is printed but the project is still applied (the binary may have been intentionally renamed/rebuilt). Older project files without a fingerprint load silently. Malformed files fail cleanly with a diagnostic. |
| `--func NAME\|ADDR` | Decompile a single function. `NAME` is a symbol name; `ADDR` may be `0x`-prefixed hex or a decimal value. Ambiguous names are rejected with an error. |
| `--all` | Decompile every discovered function symbol. |
| `--dump-ir` | Print the lifted three-address IR before the C output (useful for debugging the decoder/lifter). |
| `--dump-cfg` | Print the control-flow graph before the C output. |
| `--dump-disasm` | Print the disassembly (RV32IMC assembly text) before the C output. |
| `--no-structure` | Disable if/else/loop structuring; emit labels/gotos everywhere. |
| `--with-callees` | Expand a `--func` selection to transitive direct callees, including tail calls. Indirect calls stay external; `--func` exports skip whole-program call folding so the call graph remains visible. |
| `--depth N` | Bound `--with-callees` expansion and `--transitive` reachability listings to depth `N` (`0` = roots only, `1` = direct callees/callers, etc.; default is unlimited). Also accepts `--depth=N`. |
| `--output FILE` | Write the pseudo-C output to `FILE` instead of stdout. Also accepts `--output=FILE`. |
| `--stats` | Print final IR counters and elapsed time to stderr: `functions`, `blocks`, `statements`, `calls`, `indirect_calls`, `tail_calls`, `switches`, `indirect`, `syscalls`, `bytes`, `failures`, and `elapsed_ms`. Does not affect stdout or `--output`. |
| `--progress` | Print `progress: [N] name @ 0xADDR` to stderr as each function enters the build loop. Does not affect stdout or `--output`. |
| `--jobs N` | Use up to `N` worker threads (`0` = auto, capped at 64; `1`–`64` explicit) for non-recursive builds such as `--all` or a multi-function selection. Recursive `--with-callees` export remains sequential; output order is unchanged. Also accepts `--jobs=N`. |
| `--mcp` | Run as an MCP (Model Context Protocol) server: newline-delimited JSON-RPC 2.0 on stdin/stdout. Exposes 73 tools — analysis (`decompile`, inventories, `xrefs`/`refs`/call-graph queries, `get_cfg`, `disasm`, `search`, `entropy`, `unpack`, `diff`, `bsim_query`, `sig_match`/`sig_build`), project/db (`reproj*`, `undo`/`redo`, `add_comment`, rename/type overrides, project save/load), live `debug_*` sessions (step/continue/read/write regs+mem, breakpoints, watchpoints, rewind — each session owns a persistent `--rpc` child), and `gui_*` tools driving a live `re-gui --gui-bridge` session. Calls run **in-process** against a cached pipeline context (ELF parse + function discovery + DWARF/project merge reused; per-function IR rebuild + emit stays fresh) keyed on path/raw-base/project-file/override specs + file stamps — ~50× faster than the old spawn-per-call path, which remains as automatic fallback. Session tools (`rename`/`type_override`/`load_project`) accumulate overrides applied to later calls. The positional path/`--raw` become the default tool target. Verified by the `mcp_server` ctest (`tests/check_mcp.py`). |
| `-h, --help` | Show the usage message and exit. |

Without `--func`/`--all`, a single-function binary is decompiled and a multi-function binary is listed.

### Example invocations

```powershell
.\build\riscv-decomp.exe --list .\build\sample.elf
.\build\riscv-decomp.exe --func add .\build\sample.elf
.\build\riscv-decomp.exe --func max .\build\sample.elf
.\build\riscv-decomp.exe --func 0x1000 .\build\sample.elf     # hex address
.\build\riscv-decomp.exe --func 4096 .\build\sample.elf       # decimal address
.\build\riscv-decomp.exe --all .\build\sample.elf
.\build\riscv-decomp.exe --dump-ir --func sum_to .\build\sample.elf
.\build\riscv-decomp.exe --dump-cfg --func sum_to .\build\sample.elf
.\\build\\riscv-decomp.exe --dump-disasm --func sum_to .\\build\\sample.elf
.\build\riscv-decomp.exe --no-structure --func sum_to .\build\sample.elf
.\build\riscv-decomp.exe --func main --with-callees .\build\sample.elf
.\build\riscv-decomp.exe --func main --with-callees --depth 1 .\build\sample.elf
.\build\riscv-decomp.exe --func main --with-callees --output .\build\main.c .\build\sample.elf
.\build\riscv-decomp.exe --stats --func main --with-callees .\build\sample.elf
.\build\riscv-decomp.exe --progress --func main --with-callees .\build\sample.elf
.\build\riscv-decomp.exe --jobs 4 --all .\build\sample.elf
.\build\riscv-decomp.exe --list-callees --func main .\build\sample.elf
.\build\riscv-decomp.exe --list-callees --func main --transitive .\build\sample.elf
.\build\riscv-decomp.exe --list-callers --func add .\build\sample.elf
.\build\riscv-decomp.exe --path main add .\build\sample.elf
```

### Output examples

`add`:

```c
int32_t add(int32_t a0, int32_t a1) {
  a0 = a0 + a1;
  return a0;
}
```

`max`:

```c
int32_t max(int32_t a0, int32_t a1) {
  if (a0 < a1) {
    a0 = a1;
    return a0;
  } else {
    return a0;
  }
}
```

`sum_to`:

```c
int32_t sum_to(int32_t a0) {
  int32_t t0 = 0;
  int32_t t1 = 1;

  for (; a0 >= t1; t1 = t1 + 1) {
    t0 = t0 + t1;
  }
  return t0;
}
```

`main`, after frame recovery:

```c
int32_t main(void) {
  return add(2, 3);
}
```

`main` with `--with-callees` keeps the call and also emits `add`'s body:

```c
int32_t main(void) {
  return add(2, 3);
}

int32_t add(int32_t a0, int32_t a1) {
  return a0 + a1;
}
```

Call-graph queries print edges or paths instead of pseudo-C:

```text
> .\build\riscv-decomp.exe --list-callees --func main .\build\sample.elf
main -> add  # 0x00001038 -> 0x00001000

> .\build\riscv-decomp.exe --path main add .\build\sample.elf
main -> add
```

`deadcall`, dead call result emitted bare:

```c
int32_t deadcall(int32_t a0) {
  int32_t t0 = 0;

  t0 = a0;
  add(a0, 5);
  return t0 + 1;
}
```

`poke`, void return (`a0` is never produced):

```c
void poke(int32_t a1, int32_t a2) {
  *(int32_t *)(intptr_t)(a1) = a2;
  return;
}
```

## Tests

`tests/make_fixture.py` hand-assembles a sixty-two-function ELF32 RISC-V binary so the tests do not need a cross toolchain: `add`, `max`, `sum_to`, `main`, `wrap`, `divzero`, `mulhigh`, `tail`, the control-flow patterns `ifelse`, `loopbreak`, `loopcont`, `nested`, `loopexit`, the frame patterns `locals`, `keepslot`, `byteframe`, the compressed-code patterns `rvc`, `rvc2`, `rvbranch` (mixed 16/32-bit instructions), the cleanup patterns `idioms`, `deadcall`, `poke`, the memory-store patterns `deadstore`, `livestore`, `callstore`, the forwarding/type patterns `xblock` (cross-block store→load), `narrow` (byte loads + pointer param), `udiv` (`uint32_t` recovery), `parr` (pointer-offset/indexed store), `parrb` (all-byte accesses recover `uint8_t *` and print `a1[1]`), `fldx` (offset narrow loads fed by a word store), `catb` (adjacent byte stores concatenated into a halfword load), the indirect-jump patterns `switchfn` (a jump-table switch with a `.rodata` table), `swjoin` (case bodies joining a shared continuation), `swif` (a multi-block if/else case body), `swoff` (an offset jump-table switch whose index is `a0 - 5`), `icall` (an indirect `jalr ra` call through a pointer argument), `sdiv` (signed div/rem by a power of two), `guard` (`&&`/`||` condition merging), `absld` (absolute loads into named `STT_OBJECT` data), the interprocedural-type patterns `retu32` (`uint32_t` return via `srl`) and `callu32` (returns the call result directly so the caller's `a0` inherits `uint32_t`), the data-object patterns `msg`/`msgld` (a printable `STT_OBJECT` string emitted as a C string literal), `callmax` (a constant call to the branchy pure leaf `max`, folded to `return 9` by the multi-block const-call evaluator), `callsum` (a constant call to the loop-containing pure leaf `sum_to`, folded to `return 10` — constant-trip-count loops explore cleanly since each back-edge carries an updated env), `callmaxv` (a symbolic call to the same branchy leaf `max` with parameter arguments — inlined to `return a0 >= a1 ? a0 : a1` by the multi-block symbolic evaluator), the interprocedural-argument patterns `ustash` (an impure leaf whose `srl` recovers a `uint32_t` param and whose store through `a1` is memory-checked) and `wrapustash` (a pass-through caller whose own `a0` inherits `uint32_t` from the callee's param type) plus `tailustash` (a `jal x0` tail call to `ustash` whose implicit ABI argument reads get the same feedback) and the two-hop chain `midustash`/`deepustash` (a non-tail and a tail pass-through whose `uint32_t` param types only recover when the callee cache feeds each level its own interprocedural feedback — and whose existence pinned the `knownArity` fix for pass-through callees that never write their argument registers), the multiply-sign patterns `mulhu`/`mulhsu` (unsigned and mixed-sign high-word multiplies exercising both `mulOperand` signedness branches), the nested-loop pattern `nestloop` (an inner `for` inside an outer one, exercising nested `LoopRegion` recovery), the aggregate pattern `structfn` (mixed-width constant-offset fields recovered as a packed struct), and `computed` (a tableless computed jump), plus `strref` (returns the address of an unnamed `.rodata` string, exercising defined-string recovery — emitted as `char str_2040[] = "Hidden string!"`), plus `gload`/`gstore`/`gvar` (absolute word accesses into a 4-byte `STT_OBJECT` that collapse it to a scalar `int32_t gvar = 42;` global), plus `cpbyte`/`cpadd` (cross-block register copies: `cpbyte` recovers `uint8_t *` through the surviving `q = p` copy while `cpadd` proves arithmetic uses veto pointer candidacy), plus `zmem` (a NUL-terminated byte-clearing loop whose induction pointer self-increments in a1 — exercises self-arithmetic pointer recovery and the entry-block loop-header SSA phi that keeps `a1 += 1` alive) and `retp` (the same loop with the pointer in `a0` and returned — exercises return-value reads as pointer-compatible uses and pointer return-type recovery), plus `zpend` (a `end = p + n` pointer whose only uses are comparisons — exercises derived-pointer-def recovery, anchored-comparison candidacy, width inheritance, and scalar return preservation), plus `arrsum`/`arrset`/`iarr` (uniform aligned word accesses into a 12-byte `STT_OBJECT` recovering `int32_t iarr[3]`, including loads that constant-fold before object typing sees them). The extra functions pin down RV32 wraparound folding, division-by-zero semantics, high-word multiplies, tail-call argument preservation, if/else/loop structuring, stack-frame recovery (including its conservative abort paths), RVC expansion, algebraic idiom folds, dead call-result elimination, void-return inference, jump-table switch recovery, and tableless computed-goto recovery.

### Test targets

| Target | What it checks |
|---|---|
| `dc_tests` | Decoder/lifter/expression unit tests |
| `make_fixture` | Generates `sample.elf` |
| `decompile_add`, `decompile_max`, `decompile_sum_to`, ... | Per-function end-to-end decompilation against regex expectations |
| `decompile_sum_to_flat` | `--no-structure` emits gotos |
| `decompile_main` | Call emission; no `intptr_t` leak after frame recovery |
| `decompile_locals` | Frame promotion to named locals |
| `decompile_deadcall` / `decompile_poke` / `decompile_poke_ret` | Dead bare calls; void-return inference |
| `decompile_deadstore` / `decompile_livestore` / `decompile_callstore` | Memory-store DCE and its guard cases |
| `list_functions` | Symbol listing |
| `callgraph_queries` | `--list-callees`, `--list-callers`, `--path`, `--transitive`, and no-path exit behavior |
| `stats_report` | `--stats` stderr counters and clean pseudo-C stdout |
| `progress_report` | `--progress` stderr build lines and clean pseudo-C stdout |
| `parallel_all` | `--jobs 4` and `--jobs 0` produce identical output to sequential `--all` |
| `depth_export` | `--depth 0/1` bounds `--with-callees` recursive export |
| `decompile_switchfn` / `decompile_indirect` / `decompile_swoff` | Jump-table switch recovery (offset case labels; sparse slots pointing at default stay in `default`), tableless affine computed-goto recovery, and two-target switch → ternary folding (`return a0 & 1 ? 222 : 111`) |
| `make_stripped`, `stripped_*` | Stripped-binary discovery (`sub_<hex>` names, extent matching) |
| `differential` | Fixture recompiled with gcc + native execution vs independent interpreter (skipped without gcc/g++) |

The fixture's C encoders, the decompiler's expander, and the differential interpreter's expander are three independent implementations cross-checked against each other. The differential test recompiles the `--all` output with gcc, executes it natively, and compares against an independent RV32IM interpreter over edge-biased random inputs, checking return values and a hash of stack memory (with `dc_sp_init`/`dc_ra_init` patched in). `-fwrapv` matches RV32 wraparound; `main` is compiled as `dc_main`.

Regex expectations use `PASS_REGULAR_EXPRESSION`/`FAIL_REGULAR_EXPRESSION`. CMake test properties are `;`-separated lists, so a literal semicolon inside a pattern must be escaped as `\;` (a trailing unescaped `;` silently splits the pattern and makes the check vacuous); unescaped `;` is only correct when intentionally listing alternative fail patterns. Literal parentheses in patterns are also treacherous — CMake's regex engine treats `()` as groups, so prefer `.*` wildcards over escaped parens when pinning call/expression shapes.

## Current limitations

- RV32I + M + C extensions. Compressed instructions are expanded to their 32-bit equivalents at decode time; functions may be 2-byte aligned and mix 16/32-bit instructions. No atomics; FP/RV64-only/reserved compressed encodings are rejected with a diagnostic.
- Requires an ELF with section headers; relocatable objects (ET_REL) are rejected. Symbolized binaries use `STT_FUNC` symbols. Stripped binaries (no function symbols) are handled by `discoverFunctions`: recursive traversal from the entry claims reachable code and records call/tail-jump targets, then a linear sweep starts functions at unclaimed executable bytes. Jump-table case bodies and computed-goto arms are claimed into their owning function (arm claiming is bounded by the index range when the target is `base + index` with a statically bounded index, so a following function is not swallowed). Extents are synthesized as `sub_<hex>` symbols. Headerless ELFs (no section headers) are still rejected.
- Jump-table `switch` recovery: an indirect jump whose target is a load from `base + index*4`, guarded by a bounds check, is recovered into a `switch` (every table entry must be an in-function block leader). Affine table indices (`idx = value ± k`, including a temp assigned in the bounds-check guard) recover the original value as the switch index and map table slots back to their source-domain labels (`case 5:` … `case 8:`). The bounds-check guard is subsumed by the switch's `default` arm — the guard block becomes an unconditional jump into the dispatch, so no redundant `if (index >=u N) goto` is emitted. Case bodies that are a single safe block ending in a return or a shared join, or a private multi-block region (if/else diamonds, private loops) whose exits all reach the shared join, are inlined as `case`/`break` arms; bodies with outside predecessors, multiple entry points, incompatible exits, or fallthrough to another case stay `goto` arms. The dead table load is eliminated. Tableless affine dispatches — `jr base + idx * stride` with no table load, where `idx` is a bitmask-bounded value (`x & m`, `m <= 15`) and every `base + i*stride` target is a block leader — recover as a `switch` on the index expression with the top index folded into `default`. A recovered switch with exactly one case label and a distinct default target is then downgraded to a `CondJump` (`foldTwoArmSwitches`): `case 0` uses the bare truthy test (`if (idx) default else case`) and other values use `idx == case`, so bare-return arms collapse through the normal if/else and ternary paths — `computed` emits `return a0 & 1 ? 222 : 111`, matching its source. Indirect jumps that match neither shape remain GNU computed gotos. Before structuring, simplification folds edges into shared return blocks: a block unconditionally transferring to J (`goto J` or fallthrough) where J is a statement-free `return` block copies J's terminator and returns directly (J's register state is identical since J does nothing), so `case N: a0 = K; goto join` / `join: return a0` collapses to a per-arm `return K` — arms that all return need no `break`/join scaffolding at all. Orphaned predecessor-less blocks are tolerated by frame recovery, which skips unreachable blocks rather than aborting.
- Stack-frame recovery promotes constant-offset word-sized `sp`-relative accesses to named locals (`local_N`), eliminates closed register save/restore pairs (e.g. the `ra` prologue/epilogue), and strips frame adjustments. GCC `-O0` frame pointers are handled too: a proven `fp = sp [+/- k]` alias (single entry-block setup, epilogue restore loads allowed) lets `fp - N` accesses resolve to entry-`sp`-relative slots, every remaining fp read is rewritten to `sp + fpOff` so the alias register disappears, and narrow (byte/half) fp-relative accesses stay as raw dereferences since their width must survive. Byte/half accesses, dynamic offsets, or any `sp` use the analysis cannot model leave the function in explicit memory form.
- Calls use the RISC-V ABI registers. Argument counts are finalized before simplification (`prepareCalls`): a CFG fixpoint pass tracks argument-register writes, direct calls to known functions use the callee's inferred signature, and dead-assignment elimination keeps exactly the argument setup each call site reads. Propagated argument expressions print directly in the call (`add(2, 3)` rather than `add(a0, a1)`), and every liveness/use-def/SSA site treats `stmt.args` as the authoritative read set — only argument slots the vector does not cover still read their ABI register implicitly, so dead arg-setup assignments are eliminated. Indirect calls whose callee register is provably a single executable address on every path are folded to direct calls first (`resolveIndirectCallTargets`, a must-constant dataflow over the lifted IR gated on `isExecutableAddress`, run right after `buildFunction` on every pipeline including call-graph queries and `CalleeTypes::info`); the same dataflow also resolves jump-table-mediated calls — a `*(base + idx*4)` or `anchor + *(base + idx*4)` load whose index is provably bounded (a mask `x & m` covering `[0, m]`, or an env-proven value set) enumerates every table slot into the callee's target set, so singleton tables fold to direct calls and multi-target tables feed real call-graph edges; remaining external and dynamic indirect calls fall back to the heuristic count — and the heuristic count is monotone (`max(prev, cur+1)`), so re-annotation after argument materialization let DCE remove the ABI setup assigns cannot collapse an indirect call's `argCount` to zero and drop its arguments (`icall` recovers `fn(x)`); indirect call sites spell their function-pointer type with `argCount` parameters (`int32_t` default, pointer type kept for bare pointer-reg args) so the output still recompiles — a bare `()` reads as `(void)` to a C compiler. A backward-liveness pass (`markCallResults`) then drops the `a0 =` from calls whose result is never read, emitting them as bare statements. When a call is the last statement before a `return`, its result prints as `return f(...)` directly — the `a0 =` assignment and the separate `return a0` fold together at emission (`Stmt::retResult`), and the `Return` terminator emits nothing for that block. Tail calls get the same treatment for arguments: trailing `a0..a7` setup assigns fold into `Terminator::tailArgs` (`return add(5, 7)` rather than `a0 = 5; a1 = 7; return add(a0, a1)`), with folded-register reads resolved to their own values and a bail-out on cyclic substitutions; every liveness/use-def/SSA/type-analysis site scans `tailArgs` like other terminator expressions.
- Return types: a function is `void` when `a0` is never meaningfully defined (no write, call, syscall, or tail call) and its only read is the return itself; the phantom `a0` parameter is dropped. Any other use of `a0` keeps the conservative `int32_t` type.
- Algebraic idioms fold at expression construction: ordered comparisons canonicalize immediates to the right-hand side (`0 >= x` prints as `x <= 0`) and compare-against-±1 boundaries move to zero (`x >= 1 → x > 0`, `x <= -1 → x < 0`, `x < 1 → x <= 0`, `x > -1 → x >= 0`, `x >=u 1 → x >u 0`), `x + x → x * 2` (pure operands only; `(x + y) + x` regroups first so the fold still fires across an intervening term), `0 - x → -x`, `x - (-c) → x + c`, `x + (-c) → x - c`, `x * -1 → -x`, `x ^ -1 → ~x`, `x | -1 → -1`, `x % 1 → 0`, `x / -1 → -x`, `x % -1 → 0`, `x /u 0xFFFFFFFF → (x == -1)`, alongside the existing identity/annihilator folds. Power-of-two strength reduction applies on top: `x * 2^k → x << k` (any operand order, including the `0x80000000` edge which is congruent to `2^31` mod 2^32), unsigned `x /u 2^k → x >>u k`, and unsigned `x %u 2^k → x & (2^k - 1)`. Signed division and remainder by powers of two fold through the rounding-toward-zero fixup — `x / 2^k → (x + ((x >> 31) & (2^k - 1))) >> k` and `x % 2^k → x - (x / 2^k) << k` — for pure dividends only, since the dividend is emitted more than once. Shift-mask idioms collapse to `And`: `(x >>u k) << k → x & ~((1<<k)-1)` and `(x << k) >>u k → x & ((1<<(32-k))-1)` for matching nonzero amounts (arithmetic `>>` is excluded — it is sign extension, not a mask). Adjacent self-inverse assignment pairs (`r = -r` / `r = ~r` applied twice) cancel during simplification. Mask algebra folds further: `((x >>u k) & M) << k → x & (M << k)` (a masked field re-seated at its original bit positions), `(x & a) | (x & b) → x & (a | b)`, and `(x & M) >> k → x >> k` (logical or arithmetic) when `M` keeps every bit at position ≥ k, and redundant post-shift masks drop when the mask covers every bit the shift can produce (`(x >>u k) & M → x >>u k` when `M` covers the low `32-k` bits; `(x << k) & M → x << k` when `M` covers the high `32-k` bits — extra mask bits are harmless since the shift cannot set them). Comparison boundaries fold too: unsigned `x <u 0 → 0`, `x >=u 0 → 1`, `x <=u max → 1`, `x >u max → 0`, the zero/max idioms `x <u 1 → x == 0`, `x >u 0 → x != 0`, `x <=u 0 → x == 0`, `x >=u max → x == max` (the `seqz`/`snez` expansions), signed `x < INT32_MIN → 0`, `x > INT32_MAX → 0`, `x <= INT32_MAX → 1`, `x >= INT32_MIN → 1`, and value-position comparison negation `(a < b) == 0 → a >= b`, `(a < b) != 0 → a < b` (either operand order, unsigned pairs inverting to unsigned). Negated-operand arithmetic also normalizes: `x + (-y) → x - y`, `x - (-y) → x + y`, `(-x) - y → -(x + y)`, `(-x) - (-y) → y - x`, `(-x) + (-y) → -(x + y)`, and `-(a - b) → b - a` — recovering plain subtraction when `neg` pseudo-instructions feed arithmetic. Select arms fold similarly: `cmp ? 1 : 0` collapses to the comparison itself and `cmp ? 0 : 1` to its inverse, since comparisons already yield 0/1. Bitwise absorption folds too: `x | (x & y) → x` and `x & (x | y) → x` in either operand order — the duplicated `x` and the dropped `y` each evaluate once fewer, so the fold requires both to be pure (an impure `y` keeps its evaluation).
- `mulh`/`mulhsu`/`mulhu` are emitted as explicit 64-bit product expressions with the operand signedness spelled out.
- Structuring handles `if`/`else` (including nested and both-branches-return forms), `&&`/`||` guard merging (statement-free conditional arms that reconverge on the same outcome fold into the parent condition — short-circuit semantics match the machine exactly), natural loops as `while` with `break`/`continue`, and clean init/cond/step shapes as `for` — including decl-init folding, where a local whose only entry def was folded into its declaration moves into the `for` init clause (`for (t1 = 1; ...)`) when every read and write of the register stays inside a single-entry loop body (`planForInits`; init exprs may read other regs only when those regs' writes also stay inside the body and they are not themselves for-init candidates — outermost eligible loop wins). When the whole init clause shares one type name — statement-free pre-headers with planned decl-inits, or pre-headers whose assigns are all zero-drop locals — the declarations move into the clause as typed decl-inits (`for (int32_t t1 = 1; ...)`, `for (int32_t t2 = 0; ...)`); mixed-type or non-uniform clauses keep the untyped form plus an uninitialized top-level declaration. A local with no entry init also drops its `= 0` fallback when every read is dominated by a write in a single-entry loop's pre-header and all writes stay inside that body or pre-header (`zeroDrops` in `planForInits`). Recovered jump-table switches inline safe case bodies — single-block arms as `break`/`return`, and multi-block bodies (if/else diamonds, private loops) whose region exits solely to the shared join, emitted via the same structurer — and keep `goto` arms for shared or unsafe bodies. Loops with multiple exits and irreducible control flow fall back to labels/gotos (`--no-structure` forces the flat form everywhere). Inline-case switch structuring is partial.
- Store-to-load forwarding tracks byte ranges, not just whole accesses: addresses decompose to (root, constant byte offset), so a word store covers narrow loads at `p+1`/`p+2`/`p+3` (folding to shift/mask/sign-extend extracts of the stored value), and an overlapping narrower store splits the surviving prefix/suffix byte ranges rather than discarding the fact. A load never forwards from a range it isn't fully covered by — though adjacent facts at the same base tile wider loads (e.g. two byte stores feed a halfword load as `(v & 0xff) | ((v >> 8) & 0xff) << 8`), and non-constant-offset addresses degrade to exact-expression matching. Facts propagate across CFG edges via a must-analysis — a load in a dominated block folds when every predecessor path agrees on the same fact, and calls, syscalls, overlapping stores, and register redefinitions kill facts conservatively.
- Redundant load elimination deduplicates same-address loads within a block: `d = *A; ...; e = *A` (identical address expression, width, and sign extension, no intervening store/call/syscall, and neither the address registers nor `d` redefined) rewrites the second load to `d`. Only whole-value loads are recorded, so `x = *p + 1` never claims `x` holds `*p`; the pass runs before SSA construction so the inliner sees the deduplicated form, and once more after the simplify fixpoint so loads that `substituteSsa`/`inlineSelfRefAssigns` re-materialize into terminator conditions fold back to their defining register (`while (a5)` rather than `while (*p)`).
- Type recovery (`inferRegTypes`) classifies each register as `int8_t`/`uint8_t`/`int16_t`/`uint16_t`/`int32_t`/`uint32_t`/`int32_t *`/`uint8_t *`/`uint16_t *`: narrow loads recover narrow types, unsigned-only definitions (`divu`/`remu`/`srl`) recover `uint32_t` (demoted to `int32_t` when used in signed-sensitive operations), and definition-less live-ins (parameters with no in-function def) also recover `uint32_t` when every use is unsigned-sensitive (`divu`/`remu` operands, `>>u` shift inputs, unsigned comparisons, byte-width stores) and none is signed-sensitive (`>>` arithmetic shift, `mulh*` products, signed comparisons/div/rem) — this is what types `udiv`'s divisor and `catb`'s length as `uint32_t` and drops their `(uint32_t)` operand casts, and registers whose every value-position read is a bare copy (`dst = src`) feeding another pointer candidate — or which are themselves used exclusively as load/store address bases — recover a pointer type (pointer candidacy flows backward through surviving register copies, so a parameter copied into an address-only register still recovers `uint8_t *`; the copy's access widths union into the source's element type, and absolute-address constants count as pointer-compatible definitions (`p = 0x2000`, `p = &obj` — candidacy still requires address-use evidence). Self-arithmetic induction (`p += k`, `p = p + s`, `p != end`) and comparison operands are pointer-compatible reads — every value-position read must be a copy source, a self-update operand, an arith step operand, a comparison operand, a return value (bare `return` / `return <reg>` — returning a pointer is pointer-compatible), a derived-pointer-def operand (`end = p + n`, `x = p + 4` — at least one operand of every such def must itself be a candidate), a `p + i`/`p - i` return-expression operand (`return end + n` yields the byte-pointer type when exactly one side is a `uint8_t *`), a pointer-difference operand (`end - start` inside a pure Add/Sub value tree seeds mutual dependencies like comparisons do — operands recover pointer types only when anchored by address use, an address-sized immediate definition, or a copy chain to an anchored pointer, so `x - y` on ints and `end - i` pointer-minus-int stay scalar), a store-value operand (`g_end = p` prints identically either way), or an address use — including the byte-indexed `p + i` form, where the left operand is the address base and the right a covered index read (width-1 accesses only; wider `p + q` addresses stay unclean since the emitter cannot render a bare register index as element arithmetic) — and a register with self-arithmetic or derived-pointer arithmetic must access only one-byte elements for `p += k` / `end = p + n` to print correctly (element width propagates backward through copy targets and sole-required derived-def operands, forward through copies and derived defs and across pointer-difference partners, and through register self-arith steps like `end += q`; a comparison-only candidate additionally needs at least one comparison partner anchored by direct address evidence, so `a < b` on two ints cannot bootstrap pointer types); any other arithmetic/call use vetoes it). The *return type* follows the value actually returned: `return <reg>` takes that register's type (a scalar temp keeps the return scalar even when `a0` is pointer-typed), a bare `return` takes `a0`'s, and a complex `retVal` expression takes `a0`'s scalar type with pointers collapsed — `uint8_t * f(...)` appears only when the returned value genuinely is a pointer — `int32_t *`, `uint8_t *` when every address access is width-1, or `uint16_t *` when every access is width-2 (the return-value pseudo-def `a0 = retVal` feeds scalar inference but no longer disqualifies pointer candidacy, since it happens at exit; this is what lets `xblock`/`fldx`/`catb` type their address-only `a0` params as pointers and emit `*a0 = ...` instead of `*(int32_t *)(intptr_t)(a0)`). Element size drives rendering: element-aligned accesses print as indexing (`a1[1]`, `a1[i]`, `a0[1]`; a byte pointer also takes a bare register index, `a4[a0]` for `p[i]` on `char *`), other aligned dereference widths as element arithmetic (`a1 + 1`, `a1 + (i)`), `uint8_t *` bases print byte arithmetic directly (`a0 + 1`), and non-element-aligned offsets fall back to byte arithmetic on a `char *` base — signed narrow loads keep their `*(intN_t *)` cast for correct sign extension. Types drive parameter, local, return, dereference, and direct-call-argument emission; anything uncertain stays `int32_t`. Sign/width casts on shift, unsigned-compare, and `divu`/`remu` operands are spelled only when the operand is not provably already the required C type: bare registers use their recovered type, and composite expressions are classified by a conservative printed-type predicate (`exprIsI32`/`exprIsU32` — narrow loads and `int8`/`uint8`/`int16`/`uint16` promote to `int`, `uint32` loads and `divu`/`remu`/`>>u` results stay unsigned, comparisons and `MulH*` print `int32_t`, anything uncertain keeps the cast). Elided operands still parenthesize at the operator context precedence, so `(a0 + b) >> 3` never degrades to `a0 + b >> 3`. Aggregate recovery (`recoverStructs`) groups constant-offset loads/stores through one base register: when at least two consistent, non-overlapping fields remain and the pattern is not already uniform element indexing, a block-scope `struct __attribute__((packed)) S_<reg>` with explicit byte padding is emitted and accesses print as `((struct S_a0 *)(a0))->f_4`; conflicting widths/signs at one offset, overlapping field intervals, and scalar-array-uniform patterns all stay on the raw dereference form. A register whose address uses lose pointer candidacy to conflicting scalar uses — or which only *feeds* address-used registers through copies or sole-required derived-pointer operands (`ptrBlocked` also collects copy sources of address-used registers and `need.size()==1` derived-def operands, so a param copied into a byte walker while reused as an integer accumulator still splits; the merged phi of an increment-then-deref walk seeds candidacy through its `p + 1` operand read even with no address use of its own, and comparison-only candidates may self-anchor through a copy chain to an anchored pointer) — is dual-use across SSA versions: `splitRegVersions` destroys SSA for just those registers into `0x2000+` pseudo-registers (`a0_0`, `t1_3`, ...) so each version range types independently, with phi merges materialized as edge copies; versions read implicitly through the ABI (tail-call / function-leaving-branch arg slots, `Call` argCount slots without expressions) stay pinned to their architectural register, while a bare `return`'s implicit a0 read is materialized as an explicit `return <pseudo>` retVal so the loaded-value version can still split away from a pointer param (`q.elf`'s `g`/`h` recover `uint8_t * a0` + `*a0`/`a5_0[1]` derefs); types are re-inferred on the split IR and the split is kept when it recovers strictly more pointer types — or, at equal pointer count, when the function's return type improves from pointer to scalar (the `str_len` counter-vs-pointer shape: a param copied into a walker, dereferenced once, then reset and incremented as the integer index/return value — weakly-candidate registers with copy reads + self-arith + a small Imm def enter `blocked` even with direct address evidence, since `*a0` is the param's legitimate pointer version) — splits that change nothing are discarded so output stays clean; when the split is kept, `coalescePseudoRegs` then merges pseudo-versions of the same base register and type whose statement-granular live ranges never overlap (an interference graph over pseudo-only liveness, greedily colored), collapsing phi-copy chains like `a0_2 = a0_1; a0_1 = a0_2 + x` into `a0_N = a0_N + x` — only pseudo<->pseudo merges are attempted so architectural registers keep their names for implicit ABI reads; a second phase then merges same-(base,type) pairs that interfere *only through their own copies* (the loop-carried `a0_2 = a0_0` / `a0_0 = a0_2 + x` shadow) when a four-state merged-cell value analysis (`Eq`/`A`/`B`/`Unk` over the CFG) proves every read observes the value the shared cell holds — `str_len`/`collect` collapse to a single version per value while genuinely divergent pairs stay split; because the split runs after the last DCE, a fixpoint sweep then removes merge copies and version assigns whose pseudo result is never read (impure values stay), which also drops the phantom live-in parameters those copies kept alive (`real.elf`'s `main` returns to `main(void)`).
- Debug info: binaries built with `-g` carry DWARF `.debug_*` sections, which `riscv-decomp` parses automatically (`parseDwarf` in `src/dwarf.cpp`) for authoritative function signatures — `DW_TAG_subprogram` DIEs yield the return type and ordered formal-parameter types, resolved through base/pointer/array/typedef/qualifier DIE chains into the emitter's canonical vocabulary (aggregate pointees keep `int32_t`-element pointer signatures, with member names recovered separately — see below). Results merge into the same `TypeOverrides` map as `--type FUNC=SIG`, field-by-field, so explicit CLI overrides always win; inference still fills anything DWARF doesn't cover and remains the only source for stripped binaries. Supported: DWARF4 and DWARF5 compile units, `strp`/`line_strp`/`string`/`strx*`/`line_strx`/`ref*`/`addr`/`addrx*`/`data*`/`implicit_const`/`flag_present`/`sec_offset`/`exprloc`/`loclistx`/`rnglistx` forms — the DWARF5 indexed forms resolve through `.debug_str_offsets`/`.debug_addr`/`.debug_loclists`/`.debug_rnglists` contribution tables via the CU's `str_offsets_base`/`addr_base`/`loclists_base`/`rnglists_base` attributes (a `loclistx` variable location yields one local per covered range entry; `rnglistx`/`sec_offset` `DW_AT_ranges` recovers a function's bounds when it lacks `low_pc`, provided the range list is a single contiguous window) — `abstract_origin` signature inheritance for out-of-line copies of inlined functions. Not supported: split-dwarf (.dwp) — the offending compile unit is skipped, never fatal. Params typed as pointers to *named* aggregates additionally recover the member layout (`DW_TAG_member` name/offset/type): accesses at member offsets print `((struct point *)(a0))->x` with the real struct and member names instead of the synthesized `S_<reg>`/`f_<off>` forms — the uniform-indexing suppression is waived for DWARF-backed structs since `p->x` beats `p[0]`, and same-name structs on two parameter registers get a per-register suffix to stay compilable. `DW_AT_name` on formal parameters additionally renames the ABI registers throughout the signature and body (`uint8_t * greet(int32_t who)` with `who` used in place of `a0`), skipping names that collide with register spellings or sibling parameters. `DW_TAG_variable` and parameter home slots with simple `DW_OP_fbreg` locations (the `-O0` frame layout, where the CFI frame base is `s0`) name stack accesses: `*(int32_t *)(s0 - 20)` prints as the variable `s`, pointer-typed slots support `a[i]` indexing through the loaded pointer, parameter spill self-assigns are suppressed, and access width must match the declared type exactly. Locals typed as by-value aggregates additionally recover the member layout: accesses at `fbreg + member offset` print `p.x`/`p.y`, the base address in value position prints `&p`/`&p.y`, and the packed struct is declared before the variable. Function headers additionally carry declaration source locations — `/* main @ 0x10094 (dbg.c:7) */` — resolved from `DW_AT_decl_file`/`DW_AT_decl_line` through the CU's `.debug_line` file table (DWARF5 directory/file format tables and DWARF2–4 legacy tables both supported; the line *program* is also consumed: its state machine produces address→(file,line) rows clipped to each function's `[low_pc, high_pc)` range, and goto-target labels print the covering row as `L_100c6: ; /* spill.c:10 */` (most visible with `--no-structure`, or whenever structuring leaves goto labels). `DW_AT_location` values in `DW_FORM_sec_offset` loclists (`.debug_loclists` DWARF5 LLE entries — all eight entry kinds including `offset_pair`/`base_address` — and the DWARF2–4 `.debug_loc` absolute-address format) are also consumed: every `DW_OP_fbreg`/`call_frame_cfa` offset appearing in entries overlapping the function's PC range becomes a named frame slot, and `DW_OP_reg*` register locations rename the register throughout the body when their ranges cover ~the whole function (exprloc register locations additionally require whole-function DIE scope). Computed-value expressions (`DW_OP_breg*` arithmetic, `DW_OP_entry_value`, constants, `DW_OP_piece` composites) remain unsupported and the variable is skipped. Inlined-instance bodies are not consumed yet, and line marks appear only on emitted labels — structured `if`/`while`/`for` regions carry no per-statement mapping.
- 32-bit wrap semantics are not fully modeled in emitted pointer/integer arithmetic: `Imm` constants and register values ≥ `0x80000000` (sign-extended `lui`/`addi` materializations, common for memory-mapped addresses) print as negative literals, and pointer-arith paths spell byte offsets through 64-bit `intptr_t` without re-wrapping to 32 bits. On targets placing data above the 2 GiB boundary the emitted C can compute a different address than the machine; sub-2 GiB targets (the common RV32 case) are unaffected.
- Output is pseudocode. The fixture is recompiled and differentally tested against an independent interpreter, but arbitrary real-world output is not yet guaranteed to recompile. Computed gotos that survive recovery jump to raw machine addresses and cannot recompile, so they are covered by end-to-end regex tests only, not the native differential harness. Absolute load/store addresses are remapped to `name` / `(char *)name + off` when they land inside a named `STT_OBJECT` (scalar-collapsed objects print the bare `name` as an lvalue, typed-array objects scale aligned offsets to `name + k` element arithmetic); unnamed or computed addresses still print as raw `(intptr_t)` casts.

## Notable bugs fixed

See [BUG_FIXES.md](BUG_FIXES.md) for the full list of defects caught and fixed across development.

## Contributing

`riscv-decomp` is a small, intentionally-from-scratch project. The front end is separated from the analyses by the IR, so new architectures (x86-64, ARM, …) only need a decoder/lifter.

- Language: C++20 (`-Wall -Wextra -Wpedantic` on GCC/Clang, `/W4` on MSVC).
- Build: CMake 3.25+, Ninja; see [Build](#build).
- Tests: add unit cases to `tests/tests.cpp` and end-to-end expectations in `CMakeLists.txt`/`tests/*.cmake`; keep the differential fixture green.
- Please run `.\build.ps1` (or `ctest`) before opening a pull request.

## Troubleshooting

| Problem | Likely cause / fix |
|---|---|
| `build.ps1` can't find cmake/ninja/g++ | Install them and add to `PATH`, or ensure CLion is installed so the bundled toolchain under `C:\Program Files\JetBrains\CLion *\bin` is discovered. |
| `ctest` reports code 77 | A test was skipped (typically `differential` because gcc/g++ is unavailable). This is expected, not a failure. |
| `--func NAME` says "ambiguous" | Multiple symbols match; use a more specific name, a `0x` address, or a decimal address. |
| `--func NAME` says "no function matches" | The symbol is not in the symbol table; for stripped binaries use the synthesized `sub_<hex>` name or an address. |
| Output contains `intptr_t` casts | Stack-frame recovery could not model the access (byte/half, dynamic offset); the function is left in explicit memory form. |
| Indirect jump emitted as `goto *` | Tableless/irrecoverable indirect jump; only bounded `base + index*4` jump tables become `switch`. |

## Roadmap

Landed since the v0 milestones (see git log for detail):

- ~~Multi-architecture front end~~ — `IArchBackend` plugins (`libs/dc_arch`) with RV32/RV64 (`dc_arch`), x86-64 (`libs/dc_x86`, Zydis decode, EVEX/AVX-512 lift), and AArch64 (`libs/dc_arm`) backends; generic `--image` loader covers ELF64 (EM_RISCV/EM_X86_64/EM_AARCH64), PE32/+, Mach-O thin/fat, Intel HEX, S-Record, and `--raw --arch` flat input. PE `.pdata`/`.xdata`/load-config and Mach-O `LC_FUNCTION_STARTS` feed stripped-binary function discovery; PE TLS/bound-imports/forwarding and Mach-O dyld-info/chained-fixups recover imports.
- ~~Cross-architecture emulation~~ — `Arm64Emu` and `X64Emu` lifted-IR engines join the RV32 interpreter; `--emulate` dispatches per arch (RV32 ELF/raw, AArch64, x86-64). Remaining gaps: RV64 has no engine, x86-64 x87 is unmodeled, MVEX rejected, and part of the AArch64 FP16/vector lane space reports unsupported; the AArch64 exclusive/CAS path has no reservation monitor (single-hart semantics).
- ~~GDB Remote Serial Protocol stub~~ — `--gdb PORT` serves RV32 (ELF32 path), AArch64, and x86-64 through `GdbEmu` adapters with per-arch `qXfer:features` register descriptions. Single client; RV64 unsupported.
- ~~Headless RPC daemon~~ — `--rpc` newline-JSON server (the VS Code extension's transport) with inventory/decompile/disasm/xrefs/call-graph/rename/type methods, `lookup`/`locate` navigation, and live `emuOpen`/`emuStep`/`emuRun`/`emuRegs`/`emuMemRead`/`emuMemWrite`/`emuReset`/`emuClose` sessions.
- ~~DWARF5 depth~~ — `.debug_loclists`/`.debug_loc`/`.debug_rnglists` contribution tables, a semantic `DW_OP_*` location evaluator (fbreg/breg/CFA/register locations, loclist-form frame bases, whole-object piece composites), and `DW_TAG_enumeration_type` recovery into emitted `enum` declarations and case labels. Split-DWARF is now covered: `DW_OP_entry_value`/`GNU_entry_value` decode+eval, skeleton/`DW_UT_split_compile` tolerance, in-image `.debug_*.dwo` second-stream parsing, and `.debug_cu_index`/`.debug_tu_index` package resolution (`DwarfPackageIndex`, `dwoLinks`); cross-file `.dwo` lookup remains deferred.
- ~~Execution differential testing~~ — per-arch `*_exec_difftest` suites (rv32/rv64/arm64/x64) run each emulator against an independent Unicorn oracle.
- ~~Interactive shells~~ — `re-gui` Qt 6 desktop app (function list, decompile/disasm/CFG/hex/strings/xrefs docks, rename, compare/diff view, export-all, goto-definition) and the `vscode/` extension (decompile/disasm/xrefs panels, rename/type overrides, emulate panel, goto-definition over `lookup`/`locate`); `apps/re-collab` + `.reproj` `.reops` op-log sync for collaboration.
- ~~Project database~~ — `.reproj` SQLite database (`--reproj`, `--db-*` edit ops, `--db-decompile`, `--reproj-export`) with undo/redo transactions; `.retypes` type archives (`--retypes`/`--retypes-out`); `--sig`/`--sig-build` FLIRT-style signature corpora; `--diff` BSim binary-similarity reports.
- ~~Signature engine (.resig)~~ — masked byte-pattern signatures (decode-driven branch/call/pointer wildcarding, CRC-16, dual-key index, `DCRS` codec v2 with tail references) in `src/resig.cpp`; `re-siggen` builds bundles from ELF/archives (`.a`/`.o` ET_REL) and COFF `.obj`/`.lib` members (`src/coff.cpp`); `--sig` accepts `.resig` on all paths with `refs=N/M` tail confirmation; re-gui SigDock matches corpora.
- ~~Bounded-emulation unpacking~~ — `unpackEmulate` (`src/unpack.cpp`, `dc_unpack` lib) runs RV64/x86-64/AArch64/RV32 stubs under the real emu engines with step caps and write-capture; `--unpack`/`--unpack-dump`/`--unpack-out`/`--unpack-max-steps` CLI.
- ~~Entropy analysis~~ — `scanEntropy` region scanner (`--entropy`, re-gui EntropyDock).
- ~~Deobfuscation suite~~ — opaque-predicate proofs, MBA simplifier, OLLVM-style control-flow unflattening (Z3/SMT verification deferred — no solver vendored).
- ~~BSim similarity + diffing~~ — normalized IR feature vectors, MinHash/LSH index (`--diff-lsh`), `scoreFunctionPair`, re-gui DiffDock pair compare.
- ~~SLEIGH-to-IR bridge~~ — `libs/dc_sleigh`: `.slaspec` parser (spaces/registers/context/bitranges/attach/macros/`.sinc`/`@`-preprocessor/constructors→p-code AST), `.cspec` XML calling conventions, indexed `reg` operands, ~60 p-code ops→IR incl. FP; `--sleigh`/`--sleigh-cspec`/`--arch-id` CLI on `--image`.
- ~~Plugin SDK~~ — C-ABI v1 DLLs (`include/dc/plugin.hpp`, `PluginManager`): host queries, IR observer passes + v2 mutation callbacks (comment/rename/type via real db ops), hook events, v3 arch-backend registration; `--plugin` + `--arch-id` reach from the CLI.
- ~~Python bindings + batch runner~~ — nanobind `dc` module over `ScriptContext` (`DC_BUILD_PYTHON`, opt-in); `re-headless.exe` manifest-driven parallel batch decompiler.
- ~~SARIF~~ — `--sarif` 2.1.0 export (decompile-failures + entropy findings), `--sarif-in` import into a structured `findings` table (+ comment fallback), re-gui FindingsDock.
- ~~Live debugging over MCP~~ — `debug_*` tools over per-session `--rpc` children: step/continue, reg/mem read+write, pc-breakpoints, watchpoints (RV32), rewind/rewind-to on all four emu engines; `--rpc` gained `emuRegWrite`/`emuSetPc`/`emuWatch`/`emuBreak`/`emuRewind*`/`emuStepOver`/`emuStepOut` methods. All emu sessions route through `dc::IDebuggerBackend` (`include/dc/debugger.hpp`) — capability-gated unified interface (EmuDebuggerBackend owning engines, non-owning GdbEmuBackend inside the `--gdb` RSP server for breakpoints+continue).
- ~~MCP→GUI bridge~~ — `re-gui --gui-bridge PORT` (127.0.0.1-only newline-JSON, 8 clients) exposes 18 live `WorkspaceController` ops; `--mcp` gains 18 `gui_*` tools (connect/status/functions/strings/objects/entropy/decompile/disasm/cfg/xrefs/read_bytes/rename/type_override/signature/add_comment/comments/findings/search) so agents drive the analyst's actual GUI session.
- ~~Collaboration server~~ — `apps/re-server/re-server.exe`: standalone `.reproj` op-log daemon over `dc::CollabServer` (loopback default, `.reops` sidecar persistence, deterministic LWW merge, wire-compatible with `re-collab serve`/`sync`); opt-in TLS via Windows Schannel (`--tls --tls-cert x.pfx`, re-collab `sync --tls` relay — zero new deps).

Remaining / partial:

- Call-graph depth controls: direct callees/callers, `--path`, `--transitive`, unresolved direct targets, indirect `?indirect?` call-site nodes, and bounded recursive export (`--depth`) are implemented; partially done: `resolveIndirectCallTargets` folds indirect calls whose callee register is provably one executable address on every path into direct calls, and now also proves multi-target sets (phi/select merges, capped at 64 candidates, all-executable veto) which `buildCallGraph` turns into real edges to every candidate — jump-table-mediated calls are now resolved too (mask-bounded `x & m` and env-proven index sets enumerate every slot of `*(base + idx*4)`/`anchor + *(base + idx*4)` loads; unproven indices stay indirect) — remaining work is guard-chain bounds proofs for call tables.
- Larger-binary scalability: `--jobs`, `--stats`, and `--progress` are implemented; remaining work is tuning worker defaults and reducing repeated analysis across export modes.
- Stronger `switch` recovery: mostly done — jump-table switches cover 5–24 cases with arbitrary int64 bases (span ≤1024, negative-safe enum names), multi-block bodies inline through single-continuation chains, and fallthrough/shared-tail/nested shapes are covered; compare-chain switches (no jump table, ≥4 same-key `==/!=` imm compares with statement-free single-pred links — the key may be any pure expr chained by `sameExpr`, and links may wrap compares in `!` / `(cmp) == 0` / `(cmp) != 0`) now rewrite to `switch` via the same IndirectJump path. Guard-chain bounds proofs recover switches whose index range is proven by dominating `CondJump` guards (signed and unsigned, through `!`/`&&`/`||`/`==0` wrappers, with proven guards collapsed into unconditional jumps); PIC/auipc-anchored offset tables resolve to absolute targets; mask-bounded indices (`x & m`) recover without any range proof (default from the guarding branch's far edge or the modal table target). Non-contiguous proven range sets are covered: guard DNF bound unions (`collectBoundsDnf`) fold through `boundsToIndexRange` and normalize into disjoint intervals that `commitSwitch` reads slot-by-slot — unproven gaps are never claimed. Remaining: non-leader table targets, >24-block cones, >4-link guard chains.
- ~~Bitfield recovery for mask/shift idioms~~ — implemented for register-based `S_<reg>` struct fields and synthesized frame-slot (stack object) aggregates: contiguous mask/shift extracts and insert RMW idioms emit as `:N`-style bitfield members when every access at the container is an idiom access; multi-use load temps (a register defined once by a container load whose idiom-exposed uses are barrier-free), sign-extended `(x<<s)>>s s` extracts (signed member declarators), and `+`/`^` insert combiners plus provably-fitting or top-anchored unmasked inserts are covered. Frame containers are `reg + const` accesses (s0-relative pre-recovery shapes and sp-relative post-`recoverFrame` survivors alike): each surviving `(reg, delta, width)` container becomes a bitfield group inside a packed `struct S_frame_<reg>_<anchor>` based at `reg + anchor`, printed through an `intptr_t` cast; plain/bad/width-conflicted accesses veto per container and DWARF aggregate slots keep their member names. Register-chained multi-store insert sequences are covered (`emit_bitfield.cpp` pending-range simulation with conservative vetoes). Value-temp splitting, temp chains, load temps, sign-extended extracts, and chain-update temps (pending-state threading) are all covered. Remaining: named/cross-function aggregate and DWARF-derived name/type recovery.
- ~~Optional agentic interface~~ — implemented as `--mcp`: a stdio JSON-RPC 2.0 MCP server exposing the CLI as tools (decompile, inventories, xrefs, rename/type overrides, project save/load) with persistent in-process sessions (`PipelineContext` caches ELF/discovery/DWARF plus per-function built IR and the whole-program call graph; spawn-per-call remains as fallback).
- ~~AI Assist panel~~ — re-gui `AiAssist`/`AiAssistDock`: provider-agnostic LLM chat (OpenAI-compatible `/chat/completions` + Anthropic `/v1/messages`, async `QNetworkAccessManager`), per-message decompiled-C/disassembly context injection, API key in `QSettings` only, disabled by default, replies never auto-applied.
- Recompilation guarantees for a growing subset of the fixture.
- Explicit non-goals for now: IDA-specific platform loaders, desktop UI features, and commercial add-ons.

---

*This document describes the current v0 state of `riscv-decomp`. Keep it in sync with `CMakeLists.txt`, `build.ps1`, and `src/main.cpp` when flags or targets change.*
