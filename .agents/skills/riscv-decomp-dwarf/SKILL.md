---
name: riscv-decomp-dwarf
description: >-
  Invariants and pitfalls for DWARF4/DWARF5 debug-info parsing (.debug_info,
  .debug_abbrev, .debug_line, .debug_line_str) and signature extraction in
  riscv-decomp. Use when editing src/dwarf.cpp, include/dc/dwarf.hpp, DWARF
  seeding in src/emit.cpp/src/main.cpp, or DWARF unit tests in tests/tests.cpp.
---

# DWARF Debug-Info Parsing Guardrails

Distilled from DWARF bring-up defects in [BUG_FIXES.md](../../../docs/BUG_FIXES.md) (`#19`–`#22`, `#25`, `#27`, `#28`).

## 1. DWARF5 Header and Offset Rules (`src/dwarf.cpp`)

- **`DW_UT_compile` is `1`, not `0` (`#19`):** Verify DWARF5 unit-type constants against the DWARF5 spec (`DW_UT_compile = 0x01`); checking `0` rejects every compile unit and returns `ok = 0`.
- **Key DIE offsets to CU header start, not CU content start (`#20`):** DWARF `DW_FORM_ref4` targets are relative to the start of the compile unit *including its header* (`unitStart_dbg`), typically ~12 bytes before the first DIE. Always key `dieOff` and `dieAt` to `unitStart_dbg`.

## 2. Type and Subprogram DIE Resolution (`src/dwarf.cpp`)

- **Qualifier and `typedef` referents live in `DW_AT_type` (`#21`):** GCC emits `DW_TAG_typedef`, `DW_TAG_const_type`, `DW_TAG_volatile_type`, and `DW_TAG_restrict_type` with `[no children]` and puts the underlying type in the `DW_AT_type` attribute. Prefer `DW_AT_type`, falling back to the first child DIE only if absent.
- **Handle out-of-line copies of inlined functions via `DW_AT_abstract_origin` (`#22`):**
  - Do **not** blindly skip every `DW_TAG_subprogram` carrying `DW_AT_abstract_origin` — concrete out-of-line copies carry `DW_AT_abstract_origin` + `DW_AT_low_pc`.
  - Exclude true inlined call-site instances by checking `DW_AT_call_file` / `DW_AT_call_line`.
  - For concrete out-of-line copies, follow the `DW_AT_abstract_origin` chain to recover the signature (return type + parameters) while preserving the concrete instance's `low_pc`.

## 3. C++ Sequencing on Stateful Stream Readers (`#27`)

- **Never invoke multiple stateful reader calls in one argument list:**
  - Bad: `dirFmts.emplace_back(r.uleb(), r.uleb());` — C++ leaves function-argument evaluation order unspecified, so compilers may read `(content_type, form)` swapped (causing `readLineField` to see `form = 0x01` and silently bail with zero files).
  - Good: Always read sequential binary fields into local variables on separate statements before constructing or emplacing:
    ```cpp
    uint64_t contentType = r.uleb();
    uint64_t form = r.uleb();
    dirFmts.emplace_back(contentType, form);
    ```

## 4. Integration & Test-Authoring Checks

- **Verify `parseDwarfSections` section-argument order (`#28`):** Check the declaration in [include/dc/dwarf.hpp](../../../include/dc/dwarf.hpp) whenever passing synthetic sections — `lineStrSec` is the 4th argument and `lineSec` is the 5th. Pass `{}` explicitly for omitted sections.
- **Keep `types_` aligned with DWARF parameter overrides (`#25`):** Seed `types_[a0..a7]` from `SigOverride::params` so body expressions render pointer accesses consistent with the DWARF signature, and ensure every `Structurer`-internal `ExprPrinter` receives `names_` (`#23`).

## Verification

1. Run `.\build.ps1` to execute all DWARF synthetic unit tests in `dc_tests`.
2. **Always test end-to-end against a real `gcc -g` RV32 ELF** (unit tests missed `#19`, `#20`, `#21`, `#22`, and `#27` until real GCC debug sections were parsed):
   - Cross-check DIE offsets and abbrev `[no children]` / `DW_AT_type` layouts with `readelf --debug-dump=info <elf>`.
   - Verify recovered parameter names, qualified pointer types (`const char *`), out-of-line inlined copies, and `(file:line)` comments from `.debug_line` appear in `riscv-decomp --all <elf>` output.

## 5. Reader Bounds and Malformed-Input Hardening (`#75`, `#76`)

- **`Reader::left(n)` must subtract, never add:** validate `pos <= bound() && n <= bound() - pos`. `pos + n <= size` wraps for huge ULEB128 `DW_FORM_block`/`exprloc` lengths.
- **Per-unit bound via `Reader::limit`:** `parseDwarf` sets `r.limit = unitEnd` while walking a compile unit and restores `r.limit = r.d.size()` on *every* exit path (unsupported unit type, failed abbrev parse, post-walk). `bound()`/`cstr()`/`take()`/`u*()`/`uleb()`/`sleb()` all respect it — a DIE near `unitEnd` must never read the next CU's bytes.
- **`sleb()` accumulates unsigned:** shift-accumulate into `uint64_t`, sign-extend with bit ops, cast to `int64_t` — signed `<<`/`>>` overflow is UB.
- **Cap `DW_FORM_indirect` chains at 8** resolved forms; deeper chains abandon the unit.
- **Cap `files.reserve`** for DWARF5 `fileCount` (≤ 65536) — ULEB128 lengths are attacker-controlled.
- **`DW_TAG_array_type` element type is the DIE's own `DW_AT_type` (`#76`):** children are only `DW_TAG_subrange_type` bounds; resolve `typeAttrRef(*d)` and map element types to pointer types like `kTagPointerType`.
- **Regression coverage:** `testDwarfMalformed` in `tests/tests.cpp` crafts huge exprloc lengths, deep indirect chains, mid-DIE `unit_length` truncation, and array-typed params — extend it for new malformed-input fixes.
- **Aggregate member offsets are bounded (`#103`):** `collectAggregateMembers` skips `DW_AT_data_member_location` values that cast to `offset < 0` or `> 1 MiB` — U64 ≥ 2^63 wraps negative and absurd offsets overflow the emitter's `_pad_N[size]` arithmetic. The emitter (`emit.cpp` struct-decl loop, `frameSlotMemberName`, `frameSlotAddrName`) re-applies the same `[0, 1 MiB]` bound and keeps the pad cursor monotonic. Member names are sanitized AND deduplicated (`x`, `x_2`, …) in `main.cpp` for both `fs.structMembers` and param `StructOverride`s — duplicate names make `p.x`/`s.x` resolve to the wrong field.
- **`.debug_line` `line_range` is a divisor (`#105`):** `parseLineHeader` must reject `line_range < 1` — both special-opcode paths compute `adjusted / line_range`. `opcode_base`, `addrSize` operand bounds, and `extEnd` clipping are already validated; keep header-field validation ahead of the state machine.
- **DWARF names must not collide with generated pseudo-names (`#124`):** `main.cpp`'s `isGeneratedName` rejects `tmp_`/`local_`/`tmp<digits>` prefixes and `<regname>_<digits>`/`tmp*_<digits>` suffix forms at all three name-admission sites (params, register locals, frame slots). `S_`/`L_` are tag/label namespaces — no variable collision.
- **`isParam` FrameSlots dedup against emitted names, not `slotUsed` (`#125`):** `slotUsed` is seeded with param names the isParam branch legitimately reuses; a separate `emittedSlots` set tracks names actually pushed to `frameSlots[addr]` so two locals sharing a `paramIndex` can't emit `type name;` twice.
