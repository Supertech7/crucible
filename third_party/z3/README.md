# Vendored Z3 (SMT solver)

Prebuilt Z3 **5.4.1** (stable release `z3-5.4.1`, commit `145c0c5`,
2026-11-11), MIT license — see `LICENSE.txt`.

Vendored as binary artifacts only (no Z3 source). Used by
`include/dc/smt.hpp` / `src/smt.cpp` for solver-backed path-sensitive
analysis (jump-table bounds proofs, opaque predicates, deobfuscation).

## Layout

- `include/` — upstream C API headers (`z3.h` umbrella + `z3_api.h`, …)
- `lib/libz3.dll`, `lib/libz3.lib` — Windows x64 import library + runtime
- `lib/libz3.so` — Linux x86-64 (glibc >= 2.39) shared library
- `VERSION` — pinned version string

The `lib/` binaries are **not stored in git** (they are in `.gitignore`);
CMake downloads them from the pinned upstream release at configure time
when missing and SHA256-verifies the extracted bits. Offline reconfigures
work once the files are present.

## Provenance

Fetched from GitHub release assets:

- Windows: `z3-5.4.1-x64-win.zip` (release tag `z3-5.4.1`), extracted
  `include/`, `bin/libz3.dll`, `bin/libz3.lib`, `LICENSE.txt`.
  `z3.exe`, the PDB, CRT redistributables and language bindings were
  intentionally not vendored.
- Linux: `z3-5.4.1-x64-glibc-2.39.zip`, extracted `libz3.so`
  (headers are shared with the Windows set — the C API is identical).

Note: upstream Windows binaries ship MSVC-runtime redistributables;
they were dropped because the decompiler already requires the VC++
runtime. If a runtime DLL is ever missing on a target machine, copy
`msvcp140*.dll`/`vcruntime140*.dll` from the same release zip.

## Re-fetching / upgrading

Download the matching `*-win.zip` / `*-glibc-2.39.zip` assets from
https://github.com/Z3Prover/z3/releases/tag/z3-5.4.1 (or a newer stable
tag), re-extract the same paths, bump `VERSION`, and update the asset
names + SHA256 pins in the fetch block in `CMakeLists.txt`.
