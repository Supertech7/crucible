# dc_fuzz — mutation fuzz harness for untrusted-input parsers

Coverage is broad but deliberately not exhaustive; the exclusion list at the
end of the coverage section is part of the contract. Implements BUILD_PLAN
§411 ("parser crashes are P0 defects"). Dependency-free:
plain MSVC build, seeded RNG, no libFuzzer/clang required. Any parser crash
(SEGV, abort, OOM-kill) is a P0 defect — the mutant that triggered it is left
in `fuzz-current.bin` in the working directory, and the last `iter=` stderr
line plus `--seed` reproduces the run.

## Build

```
cmake --build build-msvc --target dc_fuzz      # or ninja -C build-msvc dc_fuzz
```

## Run

```
dc_fuzz [--iterations N] [--max-len BYTES] [--seed S]
        [--corpus-dir DIR]... [file-or-dir ...]
```

- No corpus args → built-in synthetic seeds (minimal ELF32/ELF64, PE,
  Mach-O thin/fat, ar archive, PDB MSF 7.00, Go pclntab magics, SQLite header,
  Intel HEX/S-record, C-header text, .retrace TLV trace files, .retypes
  "RTYP" archives, .reproj "DCPJ" project files, .reops JSON-lines op logs,
  --rpc JSON-lines request frames).
- `tests/fuzz/corpus/` ships small real ELF seeds (including two DWARF ELF
  fixtures), PE/Mach-O seeds, plus `seed.reproj`, a real .reproj SQLite
  database built by `riscv-decomp --reproj` (VACUUMed to
  1024-byte pages so it fits `--max-len`); add PE/Mach-O/PDB samples
  there or pass extra paths. Files larger than `--max-len` are skipped as
  seeds (mutants stay bounded).
- Every mutant is fed through: `BinaryImage::load` (ELF/PE/Mach-O/raw/IHex/
  SRec sniffing), `ElfFile::load` + `parseDwarf` (successful parses are
  swept through line lookup, aranges/CU attribution, `.debug_names`,
  loc/range-list selection/expression evaluation, and TypeFactory sizing/
  alignment/member queries), `PdbFile::load`,
  `ArchiveFile::parse`, `GoPclnTab::parse` (raw span and via ProgramView),
  `parseDwarfSections`, `parseCHeader`, `fingerprintRust` /
  `recoverStringSlices`, `ReprojDb::open` + (on a valid db) the read
  surface — tableCounts, meta, segments/items/functions/symbols/xrefs/
  comments/bookmarks/patches scans, point queries, readBytes — plus a
  bounded write surface (addComment/addBookmark/addXref/upsertSymbol/
  setComment + undo/redo) that exercises transactions, undo logging and
  delta replay, and a sampled deep surface (every fourth mutant: canonical
  image import, image reconstruction/hash/fingerprint/section reads,
  patched-binary export, project import, and function-extras reads),
  `loadTrace` (.retrace),
  `parseRetypes` (.retypes), `loadProject` (.reproj project file),
  `SyncEngine::loadLog` (.reops sidecar), `rpcHandleLine` (the --rpc
  JSON-lines wire format from dc/rpcproto: JsonParser, param accessors,
  result/error frame building, jsonDump round-trip — each mutant is split
  on '\n' and every line dispatched through a stub method handler), and —
  when a mutant still loads
  as ELF — `Emulator` + `GdbRspServer::dispatch`.
- Structure-aware mutators: mutants that keep the `DCRTRACE` magic get
  their trailing FNV-1a checksum re-fixed so TLV mutations reach the
  section parser; additional ops poke TLV section id/length fields,
  splice JSON/C-header text tokens, and apply multi-byte field deltas.
- Post-lift decompile pipeline (round 4): every mutant's bytes are also
  run through `buildFunction` -> `resolveIndirectCallTargets` ->
  `prepareCalls` -> `simplifyFunction` -> `foldConstDataLoads` ->
  `recoverFrame` -> `foldPow2DivRem` -> `foldGuardedElseReturn` ->
  `emitProgram` (structurer + C emit) twice over: (a) `decompile-smoke`
  maps a <=1 KiB slice behind a synthetic `ProgramView` (one STT_FUNC +
  one STT_OBJECT, arch rotated RV32/RV64/X64/AARCH64), and (b) mutated
  images that still load via `BinaryImage`/`ElfFile` decompile up to 2
  in-bounds symbol-table functions each (sampled ~1/4 of mutants; no
  `discoverFunctions` sweep — that path is unbounded on stripped
  mutants). Insn-blob mutators splice real x86-64 EVEX and A64/RV
  encodings into mutants for this path.
- Bisection env vars: `FUZZ_NO_DECOMPILE` skips the decompile targets,
  `FUZZ_DECOMP_TIMEOUT_MS` bounds each decompile (default 5000 ms; a
  hang exits 3 like a crash — the pass chain has unbounded fixpoint/
  structurer loops), `FUZZ_DECOMP_TRACE` prints per-stage progress
  (useful for locating which pass spins).
- Remaining boundary: the in-process harness still uses a stub --rpc method
  handler. Real CLI-side method implementations are covered by the
  process-level integration harness below rather than by `dc_fuzz` itself.
  Both harnesses are bounded mutation smokes/campaigns, not proof of
  semantic correctness on valid inputs.

Each parse is wrapped in try/catch; parse *errors* are expected and ignored.
Only hard crashes matter.

## Process-level integration fuzzing

`tests/fuzz/fuzz_integration.py` complements the in-process driver by
launching the real `riscv-decomp` executable against structure-aware mutants:

```
python tests/fuzz/fuzz_integration.py --decompiler build-rel/riscv-decomp.exe --elf build-rel/sample.elf --iterations 12 --seed 1 --timeout 10
```

Iterations round-robin through three lanes:

- newline-delimited `--rpc` batches against a mutated ELF plus a
  fingerprint-compatible `.reproj`, including query, emulation-session,
  project load/save, rename, and type-override methods; every stdout line
  must be valid UTF-8 JSON with exactly one response per request;
- row-level `.reproj` mutation followed by `--db-decompile` or
  `--reproj-export`;
- DWARF-section-weighted ELF mutation followed by normal CLI inventory,
  decompile, and type-export paths.

Malformed inputs may fail cleanly. A harness failure is a crash, timeout,
abnormal process status, missing RPC response, or invalid JSON transport
frame; the mutant, payload/argv, stdout, and stderr are preserved under the
artifact directory (`fuzz-integration-artifacts/` by default). The
registered deterministic smoke is `ctest -R dc_fuzz_integration_smoke` (12
iterations, seed 1), and CI uploads that artifact directory on failure.

## Reproducing a crash

1. The crashing mutant is `fuzz-current.bin` (written before each iteration,
   deleted on clean exit).
2. Rerun with the same `--seed`/`--iterations`; progress lines print
   `iter=N/M` so the failing iteration is bracketed.
3. To shrink: re-run `--iterations K --seed S` for increasing K, or feed
   `fuzz-current.bin` back as a corpus file.

For batch isolation in CI, use `ctest -R dc_fuzz_batches`. The wrapper runs
several short invocations under separate working directories so a crash
cannot take down the whole campaign, and preserves the crashing
`fuzz-current.bin` plus child logs under `fuzz-batch-artifacts/`.

## Smoke test

`ctest -R dc_fuzz_smoke` runs `--iterations 200 --seed 1` (synthetic corpus
only) — a regression tripwire, not a campaign. `dc_fuzz_smoke_corpus` and
`dc_fuzz_smoke_corpus_deep` are longer in-process corpus campaigns and are
intentionally outside the fast CI selection.
