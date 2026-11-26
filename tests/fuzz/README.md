# dc_fuzz — mutation fuzz harness for untrusted-input parsers

Implements BUILD_PLAN §411 ("parser crashes are P0 defects"). Dependency-free:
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
  "RTYP" archives, .reproj "DCPJ" project files, .reops JSON-lines op logs).
- `tests/fuzz/corpus/` ships small real ELF seeds; add PE/Mach-O/PDB samples
  there or pass extra paths. Files larger than `--max-len` are skipped as
  seeds (mutants stay bounded).
- Every mutant is fed through: `BinaryImage::load` (ELF/PE/Mach-O/raw/IHex/
  SRec sniffing), `ElfFile::load` + `parseDwarf`, `PdbFile::load`,
  `ArchiveFile::parse`, `GoPclnTab::parse` (raw span and via ProgramView),
  `parseDwarfSections`, `parseCHeader`, `fingerprintRust` /
  `recoverStringSlices`, `ReprojDb::open`, `loadTrace` (.retrace),
  `parseRetypes` (.retypes), `loadProject` (.reproj project file),
  `SyncEngine::loadLog` (.reops sidecar), and — when a mutant still loads
  as ELF — `Emulator` + `GdbRspServer::dispatch`.
- Structure-aware mutators: mutants that keep the `DCRTRACE` magic get
  their trailing FNV-1a checksum re-fixed so TLV mutations reach the
  section parser; additional ops poke TLV section id/length fields,
  splice JSON/C-header text tokens, and apply multi-byte field deltas.
- Not yet covered: the RPC JSON-lines front-end (`src/cli/rpc.cpp` — its
  JSON parser lives in the CLI executable, not libdc), DWARF consumed via
  `ElfFile` beyond `parseDwarf`, and the `.reproj` SQLite *content*
  (only `ReprojDb::open` is exercised, not queries against a valid db).

Each parse is wrapped in try/catch; parse *errors* are expected and ignored.
Only hard crashes matter.

## Reproducing a crash

1. The crashing mutant is `fuzz-current.bin` (written before each iteration,
   deleted on clean exit).
2. Rerun with the same `--seed`/`--iterations`; progress lines print
   `iter=N/M` so the failing iteration is bracketed.
3. To shrink: re-run `--iterations K --seed S` for increasing K, or feed
   `fuzz-current.bin` back as a corpus file.

For batch isolation in CI, run many short invocations
(`--iterations 5000 --seed $RANDOM`) under separate working directories so a
crash cannot take down the whole campaign.

## Smoke test

`ctest -R dc_fuzz_smoke` runs `--iterations 200 --seed 1` (synthetic corpus
only) — a regression tripwire, not a campaign.
