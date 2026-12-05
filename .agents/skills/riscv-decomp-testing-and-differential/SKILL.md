---
name: riscv-decomp-testing-and-differential
description: >-
  Testing, CTest regex, unit-test, and differential-harness invariants for
  riscv-decomp. Use when editing CMakeLists.txt, tests/*.cmake, tests/tests.cpp,
  tests/make_fixture.py, tests/run_differential.py, or tests/difftest.cpp.
---

# Testing, CTest, and Differential Harness Guardrails

Distilled from test-integrity and harness bugs in [BUG_FIXES.md](../../../docs/BUG_FIXES.md) (`#5`, `#9`, `#15`, `#18`, `#28`, `#52`, Previous `#11`–`#13`, Earlier `#19`, `#23`).

## 1. CMake / CTest Regular Expression Pitfalls (`CMakeLists.txt`, `tests/*.cmake`)

CTest regex properties have two sharp traps that silently make tests vacuous:

1. **Unescaped `;` splits a regex into an OR-list (Previous `#11`, `#12`):**
   - CMake treats `;` as a list separator. In `PASS_REGULAR_EXPRESSION`, a list means **any single element matching passes the test** — so `"for (a; b; c)"` or `"return x;"` splits into fragments (even an empty trailing element!) and passes vacuously.
   - Always escape literal semicolons inside `PASS_REGULAR_EXPRESSION` (`for \\(int32_t t1 = 1\\; a0 >= t1\\; t1 \\+= 1\\)`).
   - Conversely, in `FAIL_REGULAR_EXPRESSION`, leave `;` *unescaped* (`"error;entry"`) when you want a multi-pattern fail-list (`\;` matches a literal semicolon instead of separating patterns, Previous `#12`).
2. **Repeated properties & `_1`/`_2` caveat (`#9`):**
   - Repeating `PASS_REGULAR_EXPRESSION` or `FAIL_REGULAR_EXPRESSION` twice in one `set_tests_properties(...)` block overwrites the earlier value.
   - **Important CTest reality check:** CTest's built-in regex properties are strictly `PASS_REGULAR_EXPRESSION` and `FAIL_REGULAR_EXPRESSION` (verified via `cmake --help-property-list`). Custom suffixed names like `PASS_REGULAR_EXPRESSION_1` appear in `ctest --show-only=json-v1` as plain string properties rather than parsed regex arrays and are **not** evaluated by CTest. For multiple independent AND assertions on one command, either combine them into an ordered single regex, split into separate `add_test(...)` entries, or use a Python check script (`tests/check_*.py`).
3. **Never trust a new CTest regex without verifying how CTest parsed it:**
   ```powershell
   ctest --test-dir build -R "^<test_name>$" --show-only=json-v1
   ```
   Confirm every expected pattern appears inside a `"PASS_REGULAR_EXPRESSION"` / `"FAIL_REGULAR_EXPRESSION"` array value, and temporarily probe with an impossible pattern (`ZZZ_NOMATCH`) to prove the check actually fails when broken.

## 2. Differential Test Harness (`tests/run_differential.py`, `tests/difftest.cpp`)

- **Register-initializer patching (`#15`):** `run_differential.py` patches emitted `sp`/`ra` initializers (`int32_t sp = 0;`, `uint8_t * sp = 0;`, `int32_t ra = 0;`) to bind `dc_sp_init`/`dc_ra_init`. If type inference starts recovering a new pointer type for `sp` or `ra` (e.g., `int32_t * sp = 0;`), add a matching replacement in `run_differential.py` immediately or native execution will dereference NULL.
- **Load-bearing `= 0` local initializers (`#5`):** `keepslot`'s `int32_t s0 = 0;` is intentional (models the interpreter's zero-initialized register file for live-in callee-saved registers). Do not treat `return s0 + 1` as a bug or strip `= 0`.
- **Memory checks (`checkMem` in `tests/difftest.cpp`, Previous `#13`, Earlier `#18`):**
  - Only disable `checkMem` when a function's frame writes are provably dead-by-construction (`rvc2`, Previous `#13`).
  - Never silence a `mem DIFFERS` failure on observable stack stores (`byteframe`, Earlier `#18`) — fix or revert the unsound optimization instead.

## 3. Unit-Test Authoring (`tests/tests.cpp`)

- **`Expr::makeBin` folds at construction (`#52`, Earlier `#23`):** Building `x + x` folds to `x << 1`, and `Div`/`Rem` by powers of two expands into shift+bias sequences immediately. Construct raw `Expr` nodes directly when testing passes that consume uncanonicalized forms, and don't assert pre-fold expressions after `makeBin`.
- **Account for `simplifyFunction` folding:** Before asserting statement counts, remember trivial copies like `t0 = a1` fold away completely (stale expectation note).
- **Check optional section arguments (`#28`):** When calling multi-section APIs like `parseDwarfSections`, explicitly pass `{}` for unused middle arguments rather than shifting later arguments left.
- **Always include negative controls:** Every optimization/recovery pin should test both the positive transformation and an unsafe case that must *not* fire (e.g., store barrier in `testRedundantLoadElim`, interfering/distinct pair in `testCoalescePseudoRegs`, clobbered operand in `testRecoverArithIdioms`, unanchored `a0 - a1` in `testPtrDifference`).
- **Diagnosing silent test crashes (Earlier `#19`):** If `dc_tests` dies silently with exit code 127 (e.g., stack overflow from infinite fold recursion), run `.\build\dc_tests.exe` directly or insert per-test progress markers to isolate the failing test.

## Verification

1. Full configure, build, unit tests, CTest regexes, and differential comparison:
   ```powershell
   .\build.ps1
   ```
2. Fast end-to-end smoke check mirroring core regexes:
   ```powershell
   .\run_e2e_checks.ps1
   ```
3. Inspect CTest property parsing whenever modifying `CMakeLists.txt` or `tests/*.cmake`:
   ```powershell
   ctest --test-dir build --show-only=json-v1
   ```
