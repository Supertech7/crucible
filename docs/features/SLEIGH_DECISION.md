# SLEIGH / Tier-2 spec-driven lifter — spike decision

## Recommendation (TL;DR)

**Do not integrate a SLEIGH runtime. Do option (d): keep hand-written lifters as the
production path, and adopt execution-level differential testing (QEMU/Unicorn or a
Ghidra-headless oracle) as the correctness oracle.** Revisit only if lifter
maintenance becomes the dominant cost or a fifth ISA lands.

- SLEIGH solves *spec coverage*, not *decompilation quality*. Its p-code is an RTL
  over raw machine state (flags, temporaries, memory varnodes) — strictly
  lower-level than our typed three-address `Expr` IR — and requires a cleanup layer
  that is the real decompiler work anyway.
- Integration cost is dominated not by decoding (which SLEIGH gives you) but by
  re-expressing p-code into our `Expr`/`Stmt`/`Terminator` model *and* teaching
  every analysis that flags/condition-codes, partial-register writes, and
  multi-output instructions exist. That is 2–3× the work of writing one lifter.
- Our IR has since grown past the original RV32 shape — `Expr::Kind` now includes
  `Extract`, `Concat`, `ZeroExt`, `SignExt`, `Intrinsic`, `Flag`, and the backends
  are per-arch via `IArchBackend` (`include/dc/arch_backend.hpp`) — but p-code
  varnodes still don't map 1:1, and flags-as-registers would need folding into
  `BinOp` comparisons at lift time.

## Options evaluated

### (a) Embed SLEIGH runtime, compile specs → native at build time
- Ghidra's real pipeline: `.slaspec` → `sla` compiler → `.sla` → SLEIGH engine
  interprets it into p-code at analysis time. There is no "compile p-code to C++"
  path in Ghidra; a custom sla→C++ codegen for *our* Expr would be a novel project.
- Effort: **8–16 eng-weeks**. Runtime perf: p-code is ~3–10× more ops/instruction
  than hand IR — negates the lifter's speed advantage.
- Maintenance: tracks Ghidra spec updates but we own a fragile p-code→Expr
  translator forever.

### (b) Interpret .slaspec at runtime
- Worst of both: no upstream interpreter for .slaspec directly (always via .sla),
  slow decode, same p-code→Expr gap. **Reject outright.**

### (c) Transpile SLEIGH → our Expr IR (offline, at build time)
- Most tractable SLEIGH-integration shape: run sla compiler + a p-code walker
  offline, emit C++ constructing `Expr` nodes directly. p-code varnodes
  (unique temp IDs, `unique`, `address-of`, `ptradd`, size-override ops) don't map
  1:1; flags-as-registers must be folded into `BinOp` comparisons at lift time.
  Effectively writing a second lifter *generator*. Effort: **6–10 eng-weeks** per
  broad ISA, plus ongoing spec-fork maintenance. Runtime perf: good (native).
- Only worth it if we commit to 3+ ISAs *and* accept ISA-generic IR first.

### (d) SLEIGH as oracle / reference for differential testing  ★ recommended
- Use Ghidra headless (or `ghidra-sleigh` Python / QEMU) to produce per-instruction
  expected semantics or end-to-end outputs; diff against our lifter/emulator.
- Effort: **1–3 eng-weeks** to wire an oracle job into CI for supported ISAs.
  Catches semantic bugs (wrong flag handling, sign-extension, division edges)
  that encoding-vs-capstone checks cannot — capstone only verifies *decode*, never
  *semantics*.
- Caveat: shipped .slaspec files contain real bugs (InSPECtor audit: ~39k
  discrepancies, 125 real bugs); treat disagreements as "investigate," not
  auto-fail.

### (e) Skip entirely
- Defensible fallback; loses the cheap oracle win in (d).

### Alternative the plan underweights: QEMU/Unicorn execution differential
- We already run fixtures natively vs `interp.cpp` (`tests/difftest.cpp` shares no
  code with libdc), but that only covers the fixture's instruction mix. Pointing
  **Unicorn/QEMU** at randomly generated instruction sequences per arch and
  comparing final register state against our lifter-eval harness catches semantic
  bugs across the *whole* ISA. Effort: **2–4 eng-weeks** for one arch; scales
  per-ISA at similar cost. Strictly cheaper and higher-signal than any SLEIGH
  option.

## Effort summary

| Option | Eng-weeks | Runtime perf | Maintenance | Verdict |
|---|---|---|---|---|
| (a) SLEIGH runtime embed | 8–16 | slow (p-code interp) | high | reject |
| (b) runtime slaspec interp | n/a | slowest | high | reject |
| (c) slaspec→Expr transpile | 6–10/ISA | good | high (spec forks) | defer |
| (d) SLEIGH oracle/difftest | 1–3 | n/a (offline) | low | **do this** |
| (e) skip | 0 | — | — | acceptable fallback |
| QEMU/Unicorn exec difftest | 2–4 | offline | low | **do this first** |

## License notes
Ghidra (incl. .slaspec/.sla) is Apache-2.0 — compatible; keep NOTICE/attribution.
Standalone C++ SLEIGH: lifting-bits/sleigh, Apache-2.0. Python `ghidra-sleigh`
package: check its license before vendoring precompiled .sla blobs.

## Trigger to revisit (c)
Re-open the Tier-2 SLEIGH bridge only when: (1) a fifth ISA backend lands and its
lifter exceeds ~2 eng-weeks, AND (2) `Expr`/`passes` are generalized enough that
flags/condition-codes and multi-output instructions have a first-class model.
