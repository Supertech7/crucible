---
name: riscv-decomp-type-and-pointer-recovery
description: >-
  Invariants for register type inference, pointer candidacy, effMask element-width
  propagation, SSA version splitting for dual-use registers, and return-type
  recovery in riscv-decomp. Use when editing inferRegTypes, splitRegVersions,
  returnTypeName, or pointer/type logic in src/passes.cpp and src/emit.cpp.
---

# Type and Pointer Recovery Guardrails

Distilled from historical type/pointer defects in [BUG_FIXES.md](../../../docs/BUG_FIXES.md) (`#14`, `#16`–`#18`, `#25`, `#33`–`#39`, `#45`, Previous `#9`, Earlier `#21`).

## 1. Pointer Candidacy & Address-Scan Invariants (`inferRegTypes`)

- **Never use `operator[]` on dependency maps in read paths (`#35`):** Reading `cmpDeps[r]` or `diffDeps[r]` via `operator[]` default-inserts an empty set, causing later `find()` checks in the fixpoint to see an empty partner set and falsely demote candidates with `copyReads == 0 && arithReads == 0`. Always use `.find()` in `hasUse`, `ptrBlocked`, and debug paths.
- **Fail the whole address on unrenderable nodes (Earlier `#21`):** If an address tree contains an unaccepted node (such as `Add(p, Load(...))`), fail the entire address scan — otherwise `p` becomes a typed pointer base and emits scaled pointer arithmetic on a byte offset.
- **Gate `Reg + Reg` indexed addresses to width-1 only (`#18`):** Marking the base of `*(p + i)` as `addrExact` (and letting `elemIndexOf` render a bare second register as `p[i]`) is only sound at element width 1 (byte), where element offset equals byte offset. Wider `p + q` addresses must stay unclean. `Imm` defs (`0x2000`, `&obj`) are pointer-compatible producers only when backed by address-use evidence (`hasUse`).
- **Pointer-difference (`diffDeps`) leaf coverage (`#35`):**
  - Only seed `diffDeps` and cover pure `Add`/`Sub` value-tree leaves when the tree actually contains a reg-reg `Sub` (`p - q + k + i`). Never cover leaves of a pure `p + k` value tree (breaks `deadstore`/`livestore`/`callstore`).
  - Require anchoring (address use/width, address-sized `Imm >= 0x1000`, copy reads, or copy chain to an anchored candidate) so integer `x - y` cannot bootstrap pointers and `end - i` does not promote `i`.
  - Do not double-count leaves already covered by `arithDefShape`, `derivedShape`, or `retVal` (breaks `readsOk` and reverts valid splits).
  - Suppress `diffDeps` for `arithDefShape` matches (`x = x - y` self-arith).
- **Do not over-count `CondJump` implicit ABI reads (`#14`):** Only treat `CondJump` as reading `a0..a{argCount-1}` when `!blockStarts.count(target) || !blockStarts.count(fallthrough)`. Marking internal branches breaks `reads == covered` for `a0..a7` params.
- **`readsOk` coverage is pointer-compatible positions ONLY (`#112`, `#113`):** `storeReads` and `idxReads` must NOT satisfy the `u.reads == covered` equality. A bare-register `Store` value lands in an unknown pointee slot (`*p = p` with scalar pointee is invalid C — the store emitter has no pointer→scalar cast), and a `p + i` byte-index operand must stay scalar (`p[i]` with pointer-typed `i` is pointer+pointer). Both are uncovered scalar uses that veto candidacy — same as composite store-value exprs already were.

## 2. Complete `effMask` Element-Width Fixpoint Edges (`#37`, `#38`)

When propagating element-width bitmasks (`effMask`) across pointer registers, keep **all four** edges active inside the fixpoint:

1. **Backward copy (`copyTargets`):** consumer → source (`p` inherits width from `q = p`).
2. **Forward copy (`copySrcs`):** source → destination (`end = p` inherits `p`'s width even with no direct deref, `#38`).
3. **Derived pointer (`derivedDefs` + `derivedTargets`):** forward operand → dst **and** backward consumer → sole required-pointer operand (`need.size() == 1`, `#37`). Without the backward edge, increment-then-deref walks (`a5 += 1; *(a5 - 1)`) leave the phi and params at `int32_t *`.
4. **Difference partners (`diffDeps`):** union widths bidirectionally between `end` and `start` in `end - start` (`#38`).

## 3. Dual-Use SSA Version Splitting (`splitRegVersions`)

- **`ptrBlocked` eligibility criteria (`#35`, `#36`, `#39`):** Collect:
  1. Non-candidates with direct address-use conflicts.
  2. `diffDeps` participants that lost candidacy (`#35`).
  3. Non-candidates that copy-feed an address-used register (`copyReads[r] > 0` with a `copyTargets` entry having `addrExact`/`addrWidthMask`, `#36`).
  4. Weak counter-vs-pointer candidates: pointer-typed registers with copy reads + self-arith reads + a small `Imm` reset (`< 0x1000`) and no `cmpDeps`/`diffDeps`/`derivedNeed` evidence — direct address uses (e.g., `*a0` NUL check in `str_len`) do *not* disqualify (`#39`).
- **Derived-use evidence & self-anchoring (`#36`):**
  - Count a register read as the sole required-pointer operand (`need.size() == 1`: `p` in `p + n`, `p + k`, `p - k`, `p - q` minuend; exclude ambiguous `p + i` Adds and `p - i` subtrahends) via `derivedNeed`/`derivedTargets`, with a fixpoint rule requiring every derived consumer to stay a candidate.
  - Allow self-anchoring in `cmpDeps` via recursive `anchored()` (address-sized `Imm` def or copy chain to an anchored candidate) so comparison-only loop phis don't cascade-demote.
- **Bare `Return` materialization (`#34`):** Do not pin bare `Return` blocks to architectural `a0`. Materialize `retVal = Reg(<pseudo>)` after version resolution, and preserve the `retValDefs` exemption in **both** `defsOk` and the `ptrCand` fixpoint's copy-source check.
- **Split-gate return-type tiebreak (`#39`):** In both `emitFunction` and `emitProgram`, when a split preserves the pointer count (`after == before`), still keep it if `returnTypeName` improves from pointer-typed to scalar (e.g., `str_len`: `uint8_t *` → `int32_t`).

## 4. Return-Type and Override Agreement (`returnTypeName`, `SigOverride`)

- **Feed `retVal` into `assignDefs[A0]` (Previous `#9`):** `return expr` is semantically `a0 = expr; return a0`; without the pseudo-def, `uint32_t` returns (`udiv`, `callu32`) degrade to `int32_t`.
- **Key `returnTypeName` on the actually returned value (`#16`, `#17`):**
  - `return <reg>` → that register's type (pointer allowed).
  - Bare `return` → `a0`'s type (pointer allowed).
  - Complex `retVal` expr → `a0`'s scalar type with pointers collapsed (prevents `a0`'s pointer candidacy from leaking into integer return expressions and preserves `uint32_t`).
- **String `Imm` return types (`#33`, `#45`):**
  - Upgrade `Imm` `retVal` to `uint8_t *` when it prints as an unnamed `.rodata` string literal (`stringLiteralTextImpl`, matching `valueObjectText`-before-`stringLiteralText` precedence, `#33`) **or** when `named && elf->stringAt` matches a discovered `str_XXXX` string (recasting via `ptrObjRhs`, `#45`).
  - Keep named `STT_OBJECT` returns (`return &int_array`) as `intptr_t` because their element type is unknown.
- **Seed `types_[a0..a7]` from `SigOverride::params` (`#25`):** DWARF and `--type` parameter overrides are authoritative; seed `types_` from them so body rendering (`a[i]`) matches the declared pointer signature.

## Verification

1. Run `.\build.ps1` and ensure `differential` compiles cleanly with gcc (watch for `-Wint-conversion` and pointer-return warnings, which catch `#16`/`#33`-class bugs immediately).
2. Verify pinned unit tests: `testPtrDifference`, `testSplitRegVersionsBareReturn`, `testSplitRegVersionsCopySource`, `testSplitRegVersionsCounterPointer`, `testStringLiteralReturnType`, and CTest `decompile_strref`, `decompile_udiv`, `decompile_callu32`, `decompile_xblock`, `decompile_fldx`.
