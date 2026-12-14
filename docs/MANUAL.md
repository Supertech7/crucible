# riscv-decomp — User Manual

`riscv-decomp` (the `libdc` decompiler engine plus its `riscv-decomp.exe` CLI) lifts machine code to an internal IR, runs SSA construction and optimization passes, recovers control flow, and emits readable pseudo-C — with no external third-party dependencies. It is C++20 and self-contained.

The repository at `F:\AiMlBrain\decompiler` contains:

| Component | Purpose |
|---|---|
| `riscv-decomp.exe` | Command-line decompiler (the primary user-facing tool) |
| `re-gui.exe` | Qt 6 desktop front-end (optional, `-DDC_GUI=ON`) |
| `re-server` | Standalone `.reproj` collaboration sync daemon |
| `re-collab` | CLI collab client |
| `re-headless.exe` | CI/CD batch decompilation runner (Windows) |
| `tools/re-siggen` | Signature corpus generator |
| `src/` | The decompiler engine (C++) |
| `apps/` | GUI, server, collab applications |
| `libs/` | Vendored/support libraries (e.g. SLEIGH `.sla` parser) |

This manual covers every user-facing function and feature: building, the CLI, the GUI, the collaboration server, the MCP agent interface, emulation/debugging, project databases, signatures, binary diff, SARIF reporting, and known limitations.

---

## 1. Requirements and Building

### Prerequisites

- **Windows:** Visual Studio 2022+ build tools (MSVC), CMake ≥ 3.20, Ninja.
- **Linux:** GCC or Clang with C++20 support (verified on g++ 15 / WSL2), CMake ≥ 3.20, Make or Ninja.
- **Python 3:** needed only to generate test fixtures and run some `ctest` checks, not to run the tool.
- **Qt 6.5+** (6.8 LTS recommended) with the Widgets module: required **only** for `re-gui`. Without it, the GUI subdirectory is simply skipped and the CLI build is unaffected.

The codebase has no third-party runtime dependencies.

### Build (CLI only)

```powershell
# Windows (PowerShell)
cmake -S . -B build-msvc -G Ninja
cmake --build build-msvc
ctest --test-dir build-msvc          # 265 tests
```

```bash
# Linux / WSL2
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build               # 267 tests (dc_ptrace_smoke is Linux-only)
```

The resulting binary is `build-msvc/riscv-decomp.exe` (Windows) or `build/riscv-decomp` (Linux).

A test fixture is built by `tests/make_fixture.py` and placed at `build-msvc/sample.elf`.

### Build with GUI

```powershell
cmake -S . -B build-msvc -G Ninja -DCMAKE_BUILD_TYPE=Release -DDC_GUI=ON
ninja -C build-msvc re-gui
build-msvc\re-gui.exe path\to\binary.elf
```

The repo's `tools/build_gui.bat` wraps the same flow against `build-gui/`. Without `-DDC_GUI=ON` (the default) or without Qt installed, the top-level build is completely unaffected — the GUI subdirectory is skipped and `ctest` results are unchanged.

### Quick build script

`build.ps1` performs a Debug CMake + Ninja build and runs ctest, resolving CMake/Ninja/g++ from PATH first, then falling back to CLion's bundled toolchain under `C:\Program Files\JetBrains\CLion*`.

```powershell
.\build.ps1
```

---

## 2. Quick Start

All examples assume `riscv-decomp.exe` is on your PATH or you invoke it via its build path (e.g. `.\build-msvc\riscv-decomp.exe`).

```powershell
# 1. List functions in an ELF32 RISC-V binary (default path)
.\riscv-decomp.exe --list sample.elf

# 2. Decompile one function (by name, 0x-hex address, or decimal address)
.\riscv-decomp.exe --func add sample.elf
.\riscv-decomp.exe --func 0x1000 sample.elf

# 3. Decompile every function symbol
.\riscv-decomp.exe --all sample.elf

# 4. Write pseudo-C to a file instead of stdout
.\riscv-decomp.exe --func main --output main.c sample.elf

# 5. Non-RISC-V / 64-bit input via the generic image loader
.\riscv-decomp.exe --image --list prog.exe        # PE x86-64
.\riscv-decomp.exe --image --func main a64.elf    # ELF64 AArch64
.\riscv-decomp.exe --image --raw 0x1000 --arch rv32 firmware.bin  # flat raw blob
```

Without `--func`/`--all`, a single-function binary decompiles directly and a multi-function binary prints the function list.

Output streams are separated: pseudo-C goes to **stdout** (or `--output FILE`), while `--stats`, `--progress`, report lines (`sig:`/`meta:`/`retypes:`), warnings, and errors go to **stderr**. So `riscv-decomp --all binary.elf > out.c` captures clean pseudo-C.

Exit codes: `0` success, `1` resolution/emulation failure, `2` usage or input error.


---

## 3. Command-Line Interface (riscv-decomp.exe)

This section is the complete reference for `riscv-decomp.exe` flags. Flags may use either `--flag value` or `--flag=value` form where shown.

### 3.1 Input modes

| Flag | Description |
|---|---|
| `<elf>` | Positional path to the input binary. Without `--image` this must be an ELF32 little-endian RISC-V binary (the only required argument). With `--image`, any supported container/raw format loads (see the format matrix below). |
| `--image` | Treat the input as a generic binary image via the format-agnostic loader instead of the ELF32-only path. Accepts ELF64 (RV64/x86-64/AArch64), PE32/PE32+, Mach-O (thin and fat), Intel HEX, S-Record, and flat raw images. Combines with `--raw ADDR`. `--image` also accepts ELF32 input (a reduced-feature path through `ImageProgramView`). A number of ELF32-only features are rejected with `--image`: `--load`/`--save`, `--search`/`--search-in`, `--xrefs`/`--refs`, `--list-callees`/`--list-callers`/`--path`/`--dot`/`--transitive`, `--db-decompile`. `--trace`/`--replay`/`--rewind` work with `--image --emulate` on AArch64, x86-64 and RV64 images, but are rejected on RV32 `--image` inputs (use the non-`--image` ELF32 `--emulate` path for those). |
| `--arch NAME` | With `--image --raw`: declare the architecture of a flat binary — `rv32` (default), `rv64`, `x86`, `x64`/`x86-64`, `arm`, `arm64`/`aarch64`, `sleigh`. Container formats carry their own arch; this hint only applies to headerless raw input. `sleigh` selects the SLEIGH spec path (requires `--sleigh`). |
| `--raw ADDR` | Load a headerless binary at base address `ADDR` (used with `--image`). Accepts `0x`-hex or decimal. |
| `--sleigh SPEC` | Path to a SLEIGH `.slaspec` file (with `.sinc` includes) describing an arbitrary ISA. Used with `--image --arch sleigh`. See §3.11 for SLEIGH coverage. |
| `--sleigh-cspec FILE` | SLEIGH calling-convention spec file (`.cspec`). |
| `--sleigh-variant NAME` | SLEIGH variant name. |
| `--arch-id NAME` / `--plugin DLL` | Plugin backend: decodes/lifts ISAs provided by plugin DLLs (C ABI v1; bounded lift ops). `--arch-id` names the plugin architecture. Container formats cannot select plugin archs. |

Raw-architecture pitfall: `--arch` is consumed only by the generic image loader. `riscv-decomp --raw 0x1000 --arch rv64 blob.bin` therefore still uses the legacy RV32IMC/RVC path. The RV64 flat-input form is `riscv-decomp --image --raw 0x1000 --arch rv64 blob.bin`.

### 3.2 Decompile selection

| Flag | Description |
|---|---|
| `--func NAME\|ADDR` | Decompile one function. `NAME` matches exactly or as a unique substring; ambiguous names print candidates. `ADDR` may be `0x`-hex or decimal. Repeatable. |
| `--all` | Decompile every function symbol. |
| `--list` | List functions in the binary and exit. |
| `--list-objects` | List data objects and exit. |
| `--list-strings` | List strings and exit. |
| `--json` | Emit machine-readable JSON for inventory/query output. |
| `--fid` | Print function IDs alongside listing output. |
| `--dump-ir` | Print the lifted IR before the C output. |
| `--dump-cfg` | Print the control-flow graph before the C output. |
| `--dump-disasm` | Print the disassembly before the C output. |
| `--no-structure` | Emit labels/`goto` instead of structured `if`/`else`/loops/`switch`. |
| `--with-callees` | Include direct callees recursively (bounded export). |
| `--depth N` | Bound `--with-callees`/`--transitive` depth (`0` = roots only; default unlimited; max 1024). Also `--depth=N`. |
| `--jobs N` | Worker threads for non-recursive function builds and per-function emission (`0` = auto up to 64, `1`–`64` explicit; default auto = hardware concurrency capped at 64). Output order is unchanged. Recursive export stays sequential. |
| `--output FILE` | Write pseudo-C to `FILE` instead of stdout. Also `--output=FILE`. |

### 3.3 Call graph

| Flag | Description |
|---|---|
| `--list-callees` | List callee edges for `--func`/`--all` selections. |
| `--list-callers` | List direct callers of the `--func` target. |
| `--transitive` | List reachable callees/callers instead of direct edges. |
| `--path FROM TO` | Print a call path between two functions (BFS). |
| `--dot` | Export the call graph as Graphviz DOT. |

Indirect calls whose callee register resolves to a **provable target set** (phi/select merges, all candidates executable) appear as real edges to every candidate; unresolvable sites appear as `?indirect?` nodes.


### 3.4 Signatures, similarity & findings

| Flag | Description |
|---|---|
| `--sig-build [--sig-build-binary]` | Build a signature corpus from the input ELF and write `sig.dcsg` (DCSG format; `--sig-build-binary` emits the compact binary variant). |
| `--sig CORPUS` | Match the input against a signature corpus — DCSG (`.dcsg`) or `.resig` bundles built by `tools/re-siggen` (masked byte patterns + CRC-16 + tail references; `refs=N/M` columns show tail-reference confirmations). Matches print `sig: name @ 0xADDR score=X.XX` and unmatched-fallback functions get corpus names where the score clears the threshold. Works on all `--sig` call paths (ELF, `--image`, `--reproj`). |
| `--diff A B` | Structural binary diff: BSim feature extraction + matching between two images (ELF or `--image`-loadable). Options: `--min-score F`, `--diff-limit N`, `--diff-json`, `--diff-lsh` (MinHash/LSH index for large corpora). |
| `--min-score F` | Match floor for `--diff` (0..1, default 0.5). |
| `--diff-limit N` | Cap features per side (largest by size; default 256). |
| `--diff-json` | Emit a machine-readable report (matches + coverage stats) on stdout instead of the text table. |
| `--diff-lsh` | Retrieve candidates via the MinHash/LSH index (same pair scoring, faster on large images, slightly lower recall for dissimilar pairs). |
| `--sarif FILE` | Run the normal decompile pipeline, then write a SARIF 2.1.0 report. v1 findings: `decompile-failed` (error — functions `buildFunction` rejected) and `high-entropy-region` (warning — same `scanEntropy` data as `--entropy`). Function stats go to `run.properties`. Implies whole-program selection; conflicts with standalone modes and `--gdb`. |
| `--sarif-in REPORT.sarif DB.reproj` | Import a SARIF 2.1.0 report into an existing `.reproj` (repeatable, standalone — no ELF needed). Address-based results (`properties.address`, `physicalLocation.address`) become structured `findings` rows **and** `[sarif:<ruleId>] level: message` eol comments (display fallback for the GUI Findings dock); line-only source results are skipped with a count. Idempotent — prior `sarif`-sourced findings/comments are cleared first; the whole import is one undoable `"sarif import"` transaction. |
| `--sarif-out DB.reproj OUT.sarif` | Export a `.reproj` database's `findings` table as a SARIF 2.1.0 report (repeatable, standalone — no ELF needed; works on databases built by either the ELF or `--image` pipeline). One result per findings row: `ruleId`, `level` (remapped onto the SARIF `none`/`note`/`warning`/`error` enum, original kept in `properties.dcLevel` when remapped), `message.text`, `artifactLocation.uri`, and the address as both `properties.address` and `physicalLocation.address.address` — so `--sarif-in` → `--sarif-out` round-trips every addressed finding. `properties` carries the stored props bag verbatim (`fingerprints`/`partialFingerprints` return to their SARIF top-level homes) plus `function`/`functionAddress` of the containing function and `findingId`/`src` provenance. Unanchored rows (no address, no uri) still export — with no `locations` and a `properties.note` rather than being dropped. Composes with `--sarif-in` in one invocation (imports run first). |
| `--meta-export DB.reproj OUT.db` | Export learned function names+signatures to a `dc-funcmeta` v1 JSON-lines file (standalone — works on `.reproj` databases incl. analyst renames). One record per function: `{name, addr, size, arch, crc, pat, mask}` where `pat`/`mask` are the resig masked byte-pattern (build-dependent immediates wildcarded), so signatures survive recompilation. Records may also carry an optional `types` field: hex-encoded `functions.proto` extras (signature override, per-register struct layouts, register names, frame slots — ≤48 KiB) so recovered types transfer across binaries; functions with no type info omit it. Only non-fallback names are exported; functions too small for a stable pattern are skipped. |
| `--meta-import DB.reproj IN.db` | Import a `dc-funcmeta` JSON-lines file into a `.reproj` database (applies names/signatures). |
| `--rtti` | Print an RTTI type-name inventory and exit: recovered Itanium typeinfo-name strings and MSVC `.?AV`/`.?AU`/`.?AT` TypeDescriptor names (demangled), each with address, encoding, and origin (`scan`/`symbol`/`ptr`/`derived`), plus `typeinfo:`/`vtables:` pointer-graph correlation sections (`[heuristic]` marks pointer-scan hits). Works on ELF32 and `--image` inputs. Also decodes vtable method slots to function symbols where provable (`vtable methods:` section — `heuristic` marks pointer-scan vtables and unnamed code-pointer targets) and recovers base-class edges (`class hierarchy:` section — Itanium `__si`/`__vmi_class_type_info` and MSVC x64 COL chains; `proven` only when the base pointer resolves to a discovered typeinfo) and per-function `this`-type attribution (`this-type attribution:` — a function provably storing a vtable address point through its entry `this` register, no calls/syscall clobbers; call-free ctor bodies only). A name in rodata proves the type exists in the image, not that any function uses it. |
| `--xrefs` | List data references (objects/strings) per function. |
| `--refs TARGET` | List functions referencing `TARGET` (name or address). |


### 3.5 Pattern search

`--search PAT` scans for a pattern and exits. `PAT` is a prefixed spec; a bare hex string is the legacy masked byte pattern.

| Kind | Syntax | Meaning |
|---|---|---|
| `bytes:` | `bytes:DE AD ?? EF` | Masked bytes; `??`/`?x`/`x?` wildcards (same as bare hex). |
| `str:` | `str:"text"` / `str:text` | ASCII/UTF-8 substring over allocated section bytes; hits print quoted printable context. |
| `imm:` | `imm:N` | Matches a decoded instruction whose `Insn::imm` equals `N` (`[+-]decimal` or `0x`-hex) or whose disassembly text contains `N` as a standalone decimal/hex token. |
| `mn:` | `mn:NAME` | Exact decoded mnemonic; `mn:NAME*` = prefix match (e.g. `mn:add*` hits `add`/`addi`/`add.uw`). |
| `re:` | `re:REGEX` | `std::regex` ECMAScript over each decoded instruction's disassembly text. |

Byte/str hits print `0xADDR: bytes  [section] symbol[+off]`; insn hits print `0xADDR: <disasm>  [section] symbol[+off]`. Cap 1000 hits + `... N more`. Works with `--raw`.

| Flag | Description |
|---|---|
| `--search-in SEC` | Restrict `--search` to one section name (unknown name is an error). For `imm:`/`mn:`/`re:` the named section is decoded even when it lacks the exec flag. |
| `--search-range START END` | Restrict `--reproj-search` hits to `[START, END)` (hit must fit inside; `START`/`END` are `0x`-hex or decimal). Requires `--reproj-search`. |

### 3.6 Entropy

| Flag | Description |
|---|---|
| `--entropy` | Scan entropy: packed/encrypted-region table (mean/peak bits-per-byte, size, exec flag). |

### 3.7 Type & signature overrides

| Flag | Description |
|---|---|
| `--type FUNC=SIG` | Override a function signature (repeatable). `SIG` is `[ret][(p0,p1,...)]`, e.g. `uint32_t(uint32_t,int32_t *)`. Every call site and interprocedural type feedback see the overridden signature, not just the callee's own body. |
| `--retypes FILE` | Load a `.retypes` type archive: its typedef and struct/union/enum tag names become valid `--type` SIG types (with optional `*` suffixes), and aggregate-typed parameters gain member names in emitted struct accesses. |
| `--retypes-out FILE` | Export the type vocabulary in effect (the `--retypes` archive plus DWARF-recovered types on ELF inputs) as a canonical `.retypes` archive; re-importable via `--retypes`. Runs with any decompile or inventory invocation. |
| `--rename OLD=NEW` | Rename a symbol (repeatable; chained in order). |

Examples:
```powershell
.\riscv-decomp.exe --type helper=uint32_t(uint32_t) --all sample.elf
.\riscv-decomp.exe --rename sub_1000=helper --type helper=uint32_t(uint32_t) sample.elf
```


### 3.8 Project files (.dcp) — iterative analysis

The intended workflow for stripped or partially-known binaries:

```powershell
# 1. analyze + save
.\riscv-decomp.exe --all --save work.dcp sample.elf
# 2. refine
.\riscv-decomp.exe --load work.dcp --func foo sample.elf
# 3. apply overrides and re-save
.\riscv-decomp.exe --load work.dcp --rename sub_1000=helper --type helper=uint32_t(uint32_t) sample.elf
.\riscv-decomp.exe --load work.dcp --all --save work.dcp sample.elf
```

| Flag | Description |
|---|---|
| `--save FILE` | Write a project file with all recovered metadata (names, signatures, struct layouts, frame slots, source marks) for every analyzed function. |
| `--load FILE` | Apply a `--save` project file instead of re-deriving DWARF metadata (works without `-g`). Explicit `--rename`/`--type` on the command line win over project values. A fingerprint check warns when the ELF changed. |
| Project format is versioned; files from older versions still load. |


### 3.9 .reproj project database — interactive analysis

A `.reproj` SQLite database stores segments, symbols, functions, items, xrefs, and analyst edits.

| Flag | Description |
|---|---|
| `--reproj FILE` | Build/refresh a `.reproj` database for the input image: imports segments/symbols, runs auto-analysis (functions, items, xrefs), and prints per-table row counts. Idempotent — an existing database whose image `sha256` matches is left untouched; a fingerprint mismatch is a hard error (it will not overwrite analyst work). Works with `--raw`. `--jobs` does not apply (analysis is single-threaded); `--progress` reports analyzer progress. |
| `--reproj-info FILE` | Print a `.reproj` database's metadata (`image_sha256`, `schema_version`, …) and per-table row counts, then exit. Standalone — no ELF input needed. |
| `--reproj-search FILE PAT` | Run the `--search` pattern syntax over the `.reproj` database's stored segment bytes (patches applied via `readBytes`); standalone — no ELF input needed. `bytes:`/bare-hex/`str:` scan every Ram segment with file bytes; `imm:`/`mn:`/`re:` decode only `Perm::Exec` segments as RV32 (non-RV32 databases are rejected). Hits print `0xADDR: <payload>  [db] <symbol|function[+off]>` — db segments carry no section names, so the section tag is the literal `db`. |
| `--search-range START END` | Restrict `--reproj-search` hits to `[START, END)`. Requires `--reproj-search`. |
| `--reproj-export DB OUT` | Write the `.reproj`'s patched binary to `OUT` and exit (no ELF input needed): retained source file bytes are copied verbatim and recorded byte patches are overlaid at their file offsets; raw/Intel-HEX/S-Record images export as a flat blob instead. |
| `--db-decompile FILE` | Decompile the ELF input using analyst edits stored in the `.reproj` database. Requires the ELF positional; composes with `--func`/`--all`/`--output`/etc. Applies: User-priority symbol renames (like `--rename`), `--db-type` retypes (parsed with the `--type` signature grammar), saved per-function emission metadata (struct layouts, register names, frame slots, source locations, line marks — the `functions.proto` extras written by `.dcproj` import and future edit ops), and comments (emitted as `//` lines above each function; comment kind is not distinguished). **Precedence: db edits win** over DWARF/`--load`/`--type`/`--rename` for the functions they cover — they are explicit analyst actions applied last. The database's image fingerprint is verified against the loaded ELF (mismatch is a hard error). Decompilation still lifts from the ELF bytes: db `byte_patches` and pending re-analysis (`dirty_functions`) are not applied — functions marked dirty still decompile from current bytes. Cannot be combined with `--reproj` or `--db-*` edit flags. |

`--reproj` is a build mode: decompile-selection flags (`--func`, `--all`, dumps, `--output`, `--save`) are ignored; inventory/query flags (`--list`, `--json`, `--search`, `--emulate`, call-graph queries) still take precedence. Decompiling *from* the database is not yet fully wired — `--db-decompile FILE` applies the analyst edits on top of the normal ELF pipeline, but the lifter still needs the ELF/`--raw` input (db `byte_patches` and pending re-analysis are not applied). Delete the `.reproj` file to force a full rebuild.


#### Interactive `.reproj` edits (`--db-<op>`)

Standalone — no ELF input needed. Each op carries its own `FILE`; ops may be mixed freely in one invocation. Consecutive edits are committed as a single "interactive edits" transaction (one undo step); any failure rolls the whole batch back.

| Flag | Description |
|---|---|
| `--db-rename FILE ADDR NAME` | Rename the symbol/function at `ADDR` (User-priority name; also updates `functions.name` when a function row exists). |
| `--db-comment FILE ADDR [KIND] TEXT` | Set a comment at `ADDR`. `KIND`: `pre`, `post`, `eol` (default), `repeatable`, `function`. Re-setting the same `(addr, kind)` updates the text in place. |
| `--db-comment-del FILE ADDR [KIND]` | Delete comment(s) at `ADDR`; `KIND` restricts to one kind, omitted deletes all. |
| `--db-make-code FILE ADDR LEN` | Claim `[ADDR, ADDR+LEN)` as a `Code` item, splitting/overwriting overlapping items (an analyst claim wins over analyzer claims). |
| `--db-make-data FILE ADDR LEN [TYPEID]` | Same, claiming a `Data` item range (optional type id, element count 1). |
| `--db-undefine FILE ADDR LEN` | Restore `[ADDR, ADDR+LEN)` to `Unexplored` items. |
| `--db-new-function FILE ADDR` | Create a function row (and User symbol) at `ADDR`. |
| `--db-function-end FILE ADDR END` | Set the end address of the function at `ADDR`. |
| `--db-xref FILE FROM TO [KIND]` | Add a manual xref. `KIND`: `call`, `jump`, `condjump`, `dataread`, `datawrite`, `dataoffset`, `tailcall`, or `0`–`6` (default `call`). Duplicates are ignored. |
| `--db-type FILE FUNC SIG` | Store a type signature for `FUNC` (address or symbol name) and dirty-mark the function plus its callers/callees so the next `analyze()` rebuilds them. `SIG` uses the same syntax as `--type` (e.g. `uint32_t(uint32_t)`). |
| `--db-asm FILE ADDR TEXT` | Assemble RV32 asm text (one insn or `;`-separated block) and patch the bytes at `ADDR`; covering functions are dirty-marked for the next `analyze()`. |
| `--db-patch-hex FILE ADDR HEX` | Write raw hex bytes at `ADDR`. |
| `--db-undo FILE [N]` / `--db-redo FILE [N]` | Undo/redo the last `N` (default 1) committed transactions on `FILE`. |

Item edits (`--db-make-*`, `--db-undefine`) are metadata-only: they do not disassemble. Re-run the build (`decomp ELF --reproj FILE`) to let the analyzer refresh code items and xrefs over the edited layout.


### 3.10 Emulation & debugging

| Flag | Description |
|---|---|
| `--emulate FUNC` | Emulate a function by name or address. Emulation runs the lifted code through the architecture interpreter (RV32/RV64/x86-64/AArch64 engines). |
| `--trace FILE` | Record an execution trace to `FILE`. Works with `--image --emulate` on AArch64, x86-64 and RV64; rejected on RV32 `--image` inputs (use the non-`--image` ELF32 `--emulate` path for those). |
| `--replay FILE` | Replay a previously recorded trace. |
| `--rewind N` | Step back `N` trace records, printing pc/steps. |
| `--rewind-to ADDR` | Rewind to the most recent trace record at `ADDR`. |
| `--unpack ADDR` | Unpack/emulate from entry address `ADDR` (used with `--image`). |
| `--unpack-dump ADDR:SIZE` | Dump a memory range during unpack. |
| `--unpack-out FILE` | Write unpacked output to `FILE`. |
| `--unpack-max-steps N` | Maximum emulation steps for unpack. |
| `--gdb` | Start a GDB stub server (RV32 ELF, or `--image` AArch64/x86-64). Single client; no multi-thread awareness; no watchpoints beyond the implemented packet subset. Reverse execution works over the emulator's undo trace (4096-record ring). RV64 and non-RV32/64-bit `--image` arches have no stub. |
| `--rpc` | Run as an RPC daemon (used by `debug_*` MCP tools, which spawn persistent `--rpc` children). |

Emulation notes:
- `--emulate` faults: unmapped access, bad args, or runaway past the private stack — check `pc=` in the error.
- `--emulate` "exceeded step budget": infinite loop or very long computation; budget is 10M steps.
- Watchpoints in emu sessions are RV32-only (image emus have no memory-access hooks); pc-breakpoints and reverse execution work on all four engines.

### 3.11 MCP server & GUI bridge

| Flag | Description |
|---|---|
| `--mcp` | Run as an MCP (Model Context Protocol) server: newline-delimited JSON-RPC 2.0 on stdin/stdout. Diagnostics go to stderr; stdout carries only JSON. |
| `--gui-bridge PORT` / `--mcp-bridge PORT` | `re-gui.exe --gui-bridge PORT [image]` opens a localhost-only (127.0.0.1) newline-JSON TCP server (`GuiBridge`) exposing live `WorkspaceController` ops: `status`, `functions`, `strings`, `objects`, `entropy`, `decompile`, `disasm`, `cfg`, `xrefs`, `read_bytes`, `rename`, `type_override`, `signature`, `add_comment`, `comments`, `findings`, `search`. Max line 1 MiB, 8 clients; every frame gets `{id, ok, result|error}`. The companion consumer is `riscv-decomp --mcp`: its `gui_connect`/`gui_*` tools (18 of them) drive a running GUI session. Without a bridge the `gui_*` tools fail cleanly. |

`--mcp` starts with the positional path (or `--raw`) as the default target. Exposed tools (78), grouped:

- **Analysis**: `decompile`, `list_functions`, `list_objects`, `list_strings`, `fid`, `xrefs`, `refs`, `callees`, `callers`, `call_path`, `get_cfg`, `disasm`, `search`, `entropy`, `unpack`, `call_graph`, `diff`, `bsim_query`, `sig_match`, `sig_build`, `meta_export`, `meta_import`.
- **Project/db**: `reproj`, `db_decompile`, `reproj_info`, `reproj_export`, `reproj_search`, `undo`, `redo`, `add_comment`, `collab_conflicts`, `rename`, `type_override`, `load_project`, `save_project`, `clear_overrides`.
- **Debug sessions**: `debug_start` (emulation by default; `pid`/`exe`/`target` opens a native win32/ptrace process), `debug_step`, `debug_step_over` (rv32 only — real call-step-over), `debug_step_out` (rv32/rv64/aarch64 link-register heuristic; x86-64 reports unsupported), `debug_continue` (`until_address`/`max_steps`), `debug_read_mem`, `debug_write_mem`, `debug_read_reg`, `debug_write_reg`, `debug_set_pc`, `debug_break`, `debug_unbreak`, `debug_breaks`, `debug_threads`, `debug_stack` (native sessions only), `debug_watch`, `debug_unwatch`, `debug_rewind`, `debug_rewind_to`, `debug_reset`, `debug_list`, `debug_stop`.
- **Live GUI bridge** (`gui_*` — require a running `re-gui --gui-bridge PORT`): `gui_connect`, `gui_disconnect`, `gui_status`, `gui_functions`, `gui_strings`, `gui_objects`, `gui_entropy`, `gui_decompile`, `gui_disasm`, `gui_cfg`, `gui_xrefs`, `gui_read_bytes`, `gui_rename`, `gui_type_override`, `gui_signature`, `gui_add_comment`, `gui_comments`, `gui_findings`, `gui_search`.

Session tools accumulate overrides applied to later calls; `clear_overrides` resets. Each `tools/call` reuses the CLI pipeline, normally in-process with a spawn fallback (the `debug_*` tools are the exception — they hold live `--rpc` children). Image-mode calls using SLEIGH/plugin backends are deliberately process-isolated because those backend registrations are call-lifetime state.

Multi-architecture MCP targets:

- Analysis/image tools (`decompile`, `list_functions`, `emulate`, `disasm`, `get_cfg`, `entropy`, `unpack`, `call_graph`, `reproj`, signatures, and metadata import/export) accept optional `"image": true` and `"arch": "rv64"` arguments. `image:true` selects the generic `--image` loader for ELF64, PE, Mach-O, firmware, and raw input; `arch` is meaningful for raw input and is rejected when the effective call is not image-mode so it cannot silently no-op.
- Starting the server as `riscv-decomp --mcp --image [--arch rv64 | --arch-id N] [binary]` makes those target modes the default for image-capable tools. Startup `--sleigh`/`--sleigh-cspec`/`--sleigh-variant` and `--plugin` backend-selection flags are propagated with image-mode calls that use the startup architecture, so a server launched for a SLEIGH or plugin-backend target keeps that backend; an explicit per-call `arch` is an override and does not inherit those startup backend flags. A per-call `"image": false` overrides the server default and forces the legacy ELF32 pipeline.
- `xrefs`, `refs`, `search`, `db_decompile`, and project load/save remain ELF32-bound. They deliberately do not advertise `image`/`arch` and stay on the legacy pipeline even for an image-mode server.
- `debug_start` accepts `arch` directly because its persistent `--rpc` engine already uses the image-like multi-architecture loader (rv32/rv64/aarch64/x86-64 emulation).

Example image-mode call:
```json
{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"decompile","arguments":{"path":"firmware-or-elf64.bin","image":true,"arch":"rv64","function":"0x10000"}}}
```

Example session:
```json
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"decompile","arguments":{"function":"add"}}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"rename","arguments":{"old":"add","new":"myadd"}}}
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"decompile","arguments":{"function":"myadd"}}}
```

### 3.12 Other

| Flag | Description |
|---|---|
| `-h, --help` | Show usage and exit. |


---

## 4. Reading the Output

Emitted pseudo-C uses `stdint.h` types and a small set of `dc_*` helper functions for operations the target ISA expresses differently (e.g. `dc_f2u32`/`dc_u2f32` for float bit casts, `dc_clmul*` for carry-less multiply, `dc_ecall`/`dc_ebreak` markers). Helpers are emitted only when referenced.

### 4.1 Common annotations

- `/* name @ 0xADDR (file.c:line) */` — DWARF declaration source location.
- `L_xxxx: ; /* file.c:line */` — line-table marks on goto labels.
- `/* WARNING: decode halted at 0x... */` — undecodable bytes truncated the function; the function may be incomplete.
- `str_xxxx /* "..." */`, `sub_xxxx`, `sys_*` — synthesized names for strings, discovered functions, and Linux syscall wrappers.
- `sret` — hidden struct-return pointer parameter.
- `...` — variadic signature (detected from ABI register save area + `va_list`-style frame walk).

### 4.2 Recovered constructs

- **Structs**: register-based aggregates print as packed `struct S_<reg>` types with `f_<off>` fields; DWARF-backed structs use real member names (`p->x`). Uniform-indexing arrays stay pointer arithmetic.
- **Bitfields**: contiguous mask/shift extract/insert idioms on struct fields emit as `name : N` bitfield members when *every* access at that field is an idiom access; DWARF `DW_AT_bit_size` members are authoritative.
- **Enums**: dense jump-table switches (5–24 cases, span ≤ 1024, arbitrary bases) emit `enum E_<fn>_<n>` with named cases.
- **Switches**: jump-table recovery covers sparse labels, ranged values, fallthrough, shared tails, and nested switches; multi-block bodies inline through single-continuation chains.
- **Signatures**: params/returns recover from ABI liveness; `--type` and DWARF overrides are authoritative; FP params/results use `float`/`double` with independent `fa0..fa7` argument sequences.
- **Strings/objects**: `.rodata`/`.data` references resolve to named literals and symbols.

Output remains pseudocode — see §11 for recompilation caveats.

---

## 5. DWARF Debug Info

Binaries built with `-g` are parsed automatically — no flags needed.

- **DWARF4 and DWARF5** compile units.
- Function signatures (`DW_TAG_subprogram`), parameter names, return types.
- Named aggregate members → `struct`/`p->member` output; **bitfield members** (`DW_AT_bit_size`, `data_bit_offset`/`bit_offset`) emit as `:N` fields.
- By-value aggregate locals and `fbreg` frame slots → named variables.
- `.debug_line` → `file:line` marks on labels and declarations.
- Indexed forms (`strx*`, `addrx*`, `loclistx`, `rnglistx`) resolve through the DWARF5 contribution tables.
- **Location lists**: `.debug_loc`/`.debug_loclists` entries select the location covering each PC range; a semantic `DW_OP_*` evaluator resolves `fbreg`/`breg`/`call_frame_cfa`/register locations (including `DW_AT_frame_base` in both exprloc and loclist form), and provably whole-object `DW_OP_piece`/`DW_OP_bit_piece` composites collapse to a single slot. Register locations are only trusted when they cover ~the whole function.
- **Enums**: named `DW_TAG_enumeration_type` DIEs recover their enumerator names/values; matching case labels print enumerator names and used enums get `enum Tag { ... };` declarations.

Not supported: split-DWARF (`.dwp`); the offending compile unit is skipped, never fatal. `DW_OP_entry_value` locations (function-entry values, unsafe as whole-function slots), split/composite locations that don't provably tile one object, dereferences, and other computed-value expressions are skipped.

`--load` project files carry the same metadata forward for binaries without `-g`.


---

## 6. Graphical User Interface (re-gui)

`re-gui` is a native Qt 6 Widgets front-end for the decompiler engine (`libdc`). It consumes the engine in-process through `dc::ProgramView` / `dc::buildFunction` / `dc::emitFunction` — it never shells out to the CLI.

### 6.1 Build & launch

```powershell
cmake -S . -B build-msvc -G Ninja -DCMAKE_BUILD_TYPE=Release -DDC_GUI=ON
ninja -C build-msvc re-gui
build-msvc\re-gui.exe path\to\binary.elf
```

Requires Qt 6.5+ (6.8 LTS recommended) with the Widgets module (e.g. `C:\Qt\6.8.3\msvc2022_64`). Without `-DDC_GUI=ON` (the default) or without Qt installed, the GUI subdirectory is skipped and the CLI build is unaffected.

The repo's `tools/build_gui.bat` wraps the same flow against `build-gui/`.

`--selftest-gui` drives the prompt-less hooks (`renameFunctionAt`, `compareFunctions`, `setSignatureAt`, `setDecompileOptions`, `matchSignatureCorpus`, `diffOpenCompareImage`/`diffExtractFeatures`/`diffRunMatch`, `exportAllDecompilation`, `loadFindingsDatabase`) headlessly.

### 6.2 Dock reference

| Dock | What it does |
|---|---|
| **Decompile view** | Real rendering of `dc::EmitDocument::text` with a hand-rolled `QSyntaxHighlighter` (`CHeaderHighlighter`), find bar (Ctrl+F), goto-definition (Ctrl+click), and "Find References". |
| **Linear disassembly view** | Address/bytes/mnemonic table via `IArchBackend::decode`/`formatDecoded`; block-extent windows from the CFG dock. |
| **Hex dump** | Paged byte reads through `WorkspaceController::requestBytes`. |
| **CFG view** | `cfgForFunction()` graph render + Graphviz PNG/DOT export. |
| **Xrefs dock** | Caller/callee rows from the auto-analysis database. |
| **Function list dock** | Real data (symbols + discovered functions); click → decompile + disasm; rename (F2) and signature-override context actions. |
| **Strings dock** | `ProgramView::strings()` data, filter + jump. |
| **Compare dock** | Paired decompile of two functions in the same image, side-by-side or unified line diff. |
| **Entropy dock** | `dc::scanEntropy` packed/encrypted-region table (mean/peak bits-per-byte, section, exec flag); row jump to hex/disasm. |
| **Signatures dock** | `.resig` bundle (`DCRS`) and DCSG corpus (binary/text) matching via `WorkspaceController::requestSigMatch`; score/function/signature/engine rows with jump-to-function. |
| **Diff dock** | Cross-image BSim matching: loads a second image in its own `WorkspaceController`, extracts `FuncFeature`s via `requestBsimFeatures`, runs `dc::matchFunctions`, and double-click decompiles the pair into the Compare dock. |
| **Findings dock** | Findings from a `.reproj` database: the structured `findings` table (rule/level/message/uri/src, written by the CLI's `--sarif-in` import) is canonical, with legacy `[sarif:<rule>] <level>: <msg>` comments as fallback. Auto-loads a sibling `.reproj`/`<base>.reproj` on image open; View → Load Findings Database… picks any other file. Columns: level (severity-tinted), rule, kind, src, function, address, URI, message (props JSON on tooltip). Double-click/Enter jumps to the finding's address. |
| **AI Assist dock** | Phase 7 LLM chat panel (see §6.4). |

Menus/layout: File → Open/Exit, Edit → Rename/Signature/Find, Decompile → option toggles + Export.

### 6.3 Architecture notes

- `WorkspaceController` is the pub/sub seam: views query it and subscribe to its signals. Keep engine calls on it, not in widgets.
- New query kinds follow the `request*()` pattern — snapshot inputs on the GUI thread, run under `queryLock_` read holds on `queryPool_`, deliver via queued `QMetaObject::invokeMethod` with generation + latest-request checks.
- Heavy queries run async on a `QThreadPool` (max 4) with generation-tagged supersede-on-new-request delivery; a background `dc::Analyzer` fills the xref database.
- Cross-image features: the Diff dock's compare image gets its own `WorkspaceController` — never share one controller across two images.


### 6.4 AI Assist (Phase 7)

The **AI Assist** dock (right column, tabbed with Findings) chats with an LLM about the currently displayed function. It is off until configured:

1. Expand **Provider settings** in the dock.
2. Pick a provider — **OpenAI-compatible** covers OpenAI, Azure-style gateways, LM Studio, Ollama (`http://localhost:11434/v1`), OpenRouter, etc.; **Anthropic** speaks the Messages API (`https://api.anthropic.com`).
3. Enter the base URL (the `/v1` prefix for OpenAI-style servers), model name, and API key. Local servers typically need no key — leave it empty.
4. Tick **Enable AI Assist** and **Save**. **Test connection** pings the provider's model-listing endpoint.

On send, the typed question goes to the provider together with any attached context: the active function's decompiled C and/or linear disassembly (each bounded — oversized functions are truncated with a `[… truncated …]` marker, and the dock shows what was attached). Nothing is transmitted without an explicit Send, and replies are labelled `Assistant (AI generated)` — they are never written back to the database or the image.

The API key persists in `QSettings` (`dc`/`re-gui`, group `aiAssist`) only — it is sent exclusively as the provider auth header (`Authorization: Bearer` / `x-api-key`) and never appears in request bodies, the transcript, or logs.

### 6.5 GUI bridge (`--gui-bridge PORT`)

`re-gui.exe --gui-bridge PORT [image]` opens a localhost-only (127.0.0.1) newline-JSON TCP server (`GuiBridge`, dedicated worker thread) exposing live `WorkspaceController` ops to external tools — `status`, `functions`, `strings`, `objects`, `entropy`, `decompile`, `disasm`, `cfg`, `xrefs`, `read_bytes`, `rename`, `type_override`, `signature`, `add_comment`, `comments`, `findings`, `search`. Max line 1 MiB, 8 clients; every frame gets `{id, ok, result|error}`.

The companion consumer is `riscv-decomp --mcp`: its `gui_connect`/`gui_*` tools (18 of them) drive a running GUI session — analyses and mutations hit the live controller, so dock state, rename overrides, and comments stay in sync with what the analyst sees. Without a bridge the `gui_*` tools fail cleanly. Aliases: `--mcp-bridge`, `--gui-bridge=PORT`.


---

## 7. Collaboration Server (re-server)

`re-server` is a standalone collaboration sync daemon for `.reproj` project files (Phase 7). It hosts one project database and serves the op-log sync protocol implemented by `dc::CollabServer` (`include/dc/collab_server.hpp`, `src/collab_server.cpp`) to any number of TCP clients.

### 7.1 Run

```
re-server PROJECT.reproj [--host H] [--port P] [--author ID]
        [--max-clients N] [--save-ms N]
        [--tls --tls-cert FILE.pfx [--tls-cert-password PW]]
```

| flag | default | meaning |
|---|---|---|
| `--host` | `127.0.0.1` | bind address (IPv4 dotted-quad only; `0.0.0.0` = all interfaces) |
| `--port` | `0` | TCP port; `0` picks an ephemeral port, printed on the `re-server listening on HOST:PORT` line |
| `--author` | `re-server` | server identity recorded in op logs / welcome frames |
| `--max-clients` | `32` | simultaneous client cap |
| `--save-ms` | `500` | `.reops` sidecar save poll interval (also saved once on shutdown) |
| `--tls` | off | serve TLS instead of plaintext TCP; requires `--tls-cert` |
| `--tls-cert` | — | server cert+key bundle: PKCS#12 (`.pfx`) on all backends; PEM bundle (cert [+chain] + private key) also accepted on OpenSSL builds |
| `--tls-cert-password` | none | password for the PFX / encrypted PEM key |

Stop with Ctrl+C / SIGINT / SIGTERM.

### 7.2 Protocol & wire compatibility

Line-delimited JSON, one object per `\n`-terminated line (max 1 MiB per line). Client frames: `hello` (author + since watermark), `pull`, `push`, `ops`, `ping`. Server replies: `welcome` (with `opsSince(since)` delta), `ops` (pull response + broadcasts to other clients), `ack`, `pong`, `error`.

`re-server` is wire-compatible with:

- `re-collab serve` / `re-collab sync` (`apps/re-collab`) — the CLI client used by `tests/check_collab.py` and `tests/check_re_server.py`.
- `dc::CollabClient` in libdc — the same class a future re-gui sync panel will use.

Ops are merged through `SyncEngine::merge/submit`, so conflict resolution is the same deterministic LWW used by `.reops` file sync — no divergent semantics between transports.

### 7.3 Persistence

- Project data: the hosted `PROJECT.reproj` SQLite db (client-pushed ops are applied to it).
- Op log: `PROJECT.reops` JSON-lines sidecar. The daemon loads it at startup (pre-server history is served to new clients) and rewrites it whenever the merged log grows, plus once on shutdown. Restarting the daemon on the same `.reproj` preserves the full log.

### 7.4 TLS

`--tls` enables TLS on the public listener via `apps/re-server/tls.cpp`: **Windows Schannel** (zero new dependencies — `secur32`+`crypt32` are OS libraries) or **OpenSSL** on other platforms when CMake's `find_package(OpenSSL)` succeeded at configure time. The public `--host`/`--port` socket terminates TLS and pipes plaintext to an inner `CollabServer` bound to `127.0.0.1` on an ephemeral port, so the op-log protocol inside TLS is byte-identical to plaintext mode.

- **Cert**: `--tls-cert FILE` — PKCS#12 bundle containing cert + private key works on every backend; on OpenSSL builds a PEM bundle (certificate, optional chain certs, private key — encrypted keys use `--tls-cert-password`) is also accepted. Generate a self-signed dev cert with openssl:
  ```
  openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem \
      -out cert.pem -days 365 -subj "/CN=localhost" \
      -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
      -addext "extendedKeyUsage=serverAuth"
  openssl pkcs12 -export -out server.pfx -inkey key.pem -in cert.pem -passout pass:
  ```
- **Clients**: `re-collab sync --tls` runs a loopback TLS relay (same backend as the server) so the plaintext-only `dc::CollabClient` can reach the TLS port. Server-cert validation uses the platform trust store (Windows trusted roots / OpenSSL default paths, honoring `SSL_CERT_FILE`/`SSL_CERT_DIR`) plus hostname check; `--tls-insecure` skips validation (still fully encrypted — for self-signed dev certs only).
- **Limitations**: Windows always has TLS (Schannel); other platforms have it only in OpenSSL-enabled builds — otherwise `--tls` fails loudly, never downgrades; TLS 1.2+; no client-cert auth; plaintext remains the default.

Without `--tls`, the transport is **plaintext TCP**: the default bind is loopback-only and a non-loopback bind prints a loud `WARNING: … PLAINTEXT TCP` banner. For remote plaintext use, keep `re-server` on `127.0.0.1` behind a TLS-terminating proxy or SSH tunnel.

### 7.5 Filesystem notes (slow / network / 9p mounts)

The hosted `.reproj` is a SQLite db in WAL mode and the op log is a `.reops` JSON-lines sidecar rewritten via tmp-file + rename. Both are synchronous filesystem operations on every client push and every `--save-ms` tick.

On filesystems where metadata or fsync round-trips are pathologically slow — observed on WSL2 `/mnt/<drive>` (DrvFs/9p), where a single `fsync`/`rename` can stall in uninterruptible kernel I/O for tens of seconds — sync clients can appear to "hang" even though no code is deadlocked. This is environmental, not a server bug:

- Prefer hosting the `.reproj` on a native filesystem (ext4 inside WSL, local NTFS paths accessed from Windows binaries).
- The sidecar write is snapshotted under the engine lock but performed after unlocking, so a slow `.reops` write cannot serialize client request handling; raise `--save-ms` to reduce write frequency if needed.
- Client-side `re-collab edit/sync/info` on the same slow mount has the same exposure (SQLite open/checkpoint + sidecar rewrite).

### 7.6 Not in this slice

- Conflict-resolution UI (ops carry `conflicted` flags; surfacing them in re-gui is a separate item).
- Private-Lumina-style function-metadata lookup server.
- Authentication / multi-project hosting (one `.reproj` per process).


---

## 8. Supported ISA

Decompilation backends (decode → lift → shared IR pipeline):

| Backend | Details |
|---|---|
| **RV32IMC/RVC** | The primary path (ELF32 input, no flags). Base RV32I + compressed (RV32C/RVC) + M extension. |
| **RV64** | `--image` ELF64 `EM_RISCV` images (LP64 descriptor; integer only — the F/D extension is rejected). |
| **x86-64** | `--image` ELF64 `EM_X86_64`, PE x64, Mach-O x86_64 slices, or `--raw --arch x64` (Zydis decode, EVEX/AVX-512 lift). |
| **AArch64** | `--image` ELF64 `EM_AARCH64`, PE ARM64, Mach-O arm64 slices, or `--raw --arch arm64` (ARMv8 decode/lift). |
| **SLEIGH specs** | `--image --sleigh spec.sl` decodes/lifts any ISA described by a `.slaspec` file (with `.sinc` includes, `.cspec` calling conventions, and ~60 p-code ops mapped to IR — see `libs/dc_sleigh/include/dc/sleigh.hpp` for exact coverage). |
| **Plugin backends** | `--image --raw --plugin x.dll --arch-id N` decodes/lifts ISAs provided by plugin DLLs (C ABI v1; bounded lift ops). Container formats can't select plugin archs. |

### RV32 detail

- **Bitmanip**: Zba/Zbb/Zbs/Zbc/Zbkb/Zbkx/Zbp (incl. `xperm.n/b/h` — funct3=6 is unratified Zbp draft, decoded with draft mnemonics), Zicond, `slli.uw`/`add.uw`/`shNadd.uw`.
- **Atomics**: RV32A (`lr.w`/`sc.w`/all AMOs).
- **FP**: RV32F + RV32D (params, returns, `fcvt`, FMA, loads/stores).
- **Privileged**: Zicsr CSR ops, `ecall`/`ebreak`/`mret`/`sret`/`uret`/`wfi`/`fence.i` markers.
- **Not supported**: RV32 vector, compressed-FP, RV64-only forms on the ELF32 path, non-RISC-V architectures on the default path (custom ISAs go through `--image --plugin`/`--sleigh` instead).

### SLEIGH / plugin coverage notes

P-code coverage is a bounded subset (~60 ops); `FLOAT_CEIL/FLOOR/ROUND`, `CPUI_*`, internal SSA ops (`MULTIEQUAL`/`CALLOTHER`/…), `with` dataflow, top-level `with` blocks, parameterized `macro name(args)` are unsupported. A compiled `.sla` file IS parsed (`libs/dc_sleigh/src/sla.cpp` — zlib inflate + packed element/symbol/space tables, verified against Ghidra's format) AND decoded end-to-end (`libs/dc_sleigh/src/sla_decode.cpp` — packed decision-tree instruction decode → mnemonic/operands → p-code → IR lift, all through `SlaBackend` on the `--sleigh` path). `.sla` p-code lift composes existing IR ops only — `CAST`/`SEGMENTOP`/`INSERT`/`ZPULL`/`SPULL` are handled; `CPOOLREF`/`NEW`/`CALLOTHER`/`FLOAT_CEIL`/`FLOOR`/`ROUND` and emission-directive ops remain honest diagnostics. Coverage is validated on a synthetic fixture — no real Ghidra-produced `.sla` is in the repo yet. ELF/NUL-containing spec files are still rejected with a named diagnostic. Plugin lift is bounded (no `dc::Expr` trees across the ABI — `OPAQUE` is the escape hatch).

---

## 9. Batch Processing (re-headless)

`re-headless.exe` is a separate CI/CD batch runner (no decompiler flags of its own):

```
re-headless [--jobs N] [--timeout SEC] [--decomp PATH] [--log-dir DIR]
           [--list] [--verbose] <manifest>
```

The manifest is TAB-separated lines `input<TAB>output[<TAB>extra args]` (`#` comments allowed); `input` may be a literal path, a glob, or a directory (recursive). `{name}`/`{stem}` placeholders expand per match; `-` captures stdout in manifest order; empty output defaults to `<input>.c`. Each job spawns `riscv-decomp.exe` (default: the sibling binary) for memory/crash isolation.

Exit codes: `0` all jobs ok, `1` any failure (per-job stderr tails printed), `2` usage/manifest error. Windows-only for now.


---

## 10. Known Limitations

What is still opaque or partial today:

- **x86-64 emulation**: x87/MMX state is not modeled (GDB stub reads return 0); `>64`-bit multiply/divide and high-byte register (`ah`…) forms are unsupported; **MVEX** (Xeon Phi) stays rejected — EVEX models all 32 vector lanes. Syscall/trap instructions stop the run.
- **AArch64 emulation**: 128-bit AdvSIMD/NEON is supported, but part of the vector/FP16 lane space is still opaque — several vector op groups, FP16 three-same forms, permute/indexed-insert variants, FP estimate ops, and wide (>128-bit) ops report "unsupported" and halt the run. Exclusive load/store pairs (`ldxr`/`stxr` family), CAS, and LSE atomics execute their memory access but there is **no reservation monitor** — single-hart semantics only, so `stxr` cannot genuinely fail and cross-hart exclusion is unmodeled. Watchpoints in emu sessions are RV32-only (image emus have no memory-access hooks); pc-breakpoints and reverse execution work on all four engines.
- **RV64**: decompiles through `--image` and emulates via `--unpack`, but has no `--emulate`/`--gdb` engine; ELF64 relocations are recorded, not applied.
- **ELF64 big-endian**, cross-file split-DWARF (`.dwo`/`.dwp` files on disk — in-image `.dwp`/`.dwo` sections and cu/tu indexes ARE resolved), PE Rich header / ARM64EC / reloc application, Mach-O `LC_UNIXTHREAD`/encryption/non-PTR_64 chained fixups: rejected or deferred.
- **`--image` reduced feature set**: `--load`/`--save`, `--search`, `--xrefs`/`--refs`, call-graph query flags, `--db-decompile` are ELF32-path only. `--trace`/`--replay`/`--rewind` work on `--image --emulate` for AArch64/x86-64/RV64 but are rejected on RV32 `--image` inputs.
- **PE/Mach-O metadata depth**: TLS callbacks, bound imports, and forwarded exports are recovered, but there is no reloc application and no PDB/CodeView *type* recovery beyond publics/procedures names and signatures (real-world PDB module streams are parsed for the function inventory).
- **GDB stub**: single client, no multi-thread awareness, no watchpoints beyond the implemented packet subset. Reverse execution (`bs`/`bc`/`qSupported` reverse packet) works over the emulator's undo trace (`Emulator::startTrace`/`rewind`); depth is bounded by the 4096-record ring. For native debug sessions use the emu-session `emuRewind`/`emuRewindTo` RPC methods (all four engines).


---

## 11. Troubleshooting

| Symptom | Likely cause / fix |
|---|---|
| `error: no function matches 'X'` | Symbol absent (stripped binary). Use `--list`, `sub_<hex>` names, or an address. |
| `error: ambiguous function name` | Substring matched several symbols — use the full name or address. |
| Output contains `intptr_t` casts | Frame recovery couldn't model the access (byte/half or dynamic offset); explicit memory form is emitted. |
| `goto *((void *)(intptr_t)(...))` | Irrecoverable indirect jump (no bounded jump table). |
| `/* WARNING: decode halted at 0x... */` | Undecodable bytes mid-function; output may be incomplete. |
| `?indirect?` in call graph | Indirect call with no provable target set. |
| `--load` fingerprint warning | The ELF changed since `--save`; metadata may not line up — re-`--save` or accept stale names. |
| `--emulate` faults | Unmapped access, bad args, or runaway past the private stack; check `pc=` in the error. |
| `--emulate` "exceeded step budget" | Infinite loop or very long computation; budget is 10M steps. |
| `--image` "unsupported architecture" / "no decompile backend" | The image arch has no registered backend (x86-32, ARM-32); only RV32/RV64/x86-64/AArch64 decompile. |
| `--image` rejects a flag | Listed ELF32-only features don't apply to the generic path; drop `--image` for ELF32 input or omit the flag. |
| `--gdb` "no GDB stub support" | RV64 and non-RV32/64-bit `--image` arches have no stub; use RV32 ELF, or `--image` AArch64/x86-64. |

Exit codes: `0` success, `1` resolution/emulation failure, `2` usage or input error.

---

## 12. Testing

`ctest --test-dir build-msvc` runs 265 tests: unit tests (`dc_tests`), DWARF parser tests (`dc_dwarf_tests`), per-function end-to-end decompilation checks, switch/jump-table fixtures, stripped-binary discovery, call-graph queries, `--jobs` determinism, `--emulate`, `--raw`, `--image` loader/emulator coverage, GDB-stub and RPC-daemon checks, project save/load round-trips, signature/unpack/entropy/SARIF CLI checks, SLEIGH spec/`.cspec`/p-code lift tests, plugin SDK load/mutate/backend tests, debugger-backend and `--rpc` emu-session checks, collab/`re-server` sync tests, the `mcp_server` session test (incl. `gui_*` FakeGuiBridge coverage), and per-architecture execution difftests (`rv32`/`rv64`/`arm64`/`x64` `*_exec_difftest` — each engine checked against an independent Unicorn-oracle run where available).

```powershell
ctest --test-dir build-msvc
```

---

## Appendix: Workflow Recipes

### A. Decompile a single function from an RISC-V ELF
```powershell
.\riscv-decomp.exe --func main --output main.c sample.elf
```

### B. Decompile everything with parallel workers
```powershell
.\riscv-decomp.exe --all --jobs 8 --output full.c sample.elf
```

### C. Analyze a stripped binary iteratively (.dcp project)
```powershell
.\riscv-decomp.exe --all --save work.dcp stripped.elf
.\riscv-decomp.exe --load work.dcp --func sub_0x401000 --output f.c stripped.elf
.\riscv-decomp.exe --load work.dcp --rename sub_0x401000=parse_input --type parse_input=int32_t(int8_t*) --all --save work.dcp stripped.elf
```

### D. Generic image (PE/ELF64/firmware)
```powershell
.\riscv-decomp.exe --image --list prog.exe
.\riscv-decomp.exe --image --func main a64.elf
.\riscv-decomp.exe --image --raw 0x1000 --arch rv32 firmware.bin
```

### E. Search for a pattern
```powershell
.\riscv-decomp.exe --search bytes:DE AD ?? EF sample.elf
.\riscv-decomp.exe --search str:"password" sample.elf
.\riscv-decomp.exe --search mn:addi --search-in .text sample.elf
```

### F. Build and query a .reproj database
```powershell
.\riscv-decomp.exe --reproj work.reproj sample.elf
.\riscv-decomp.exe --reproj-info work.reproj
.\riscv-decomp.exe --db-rename work.reproj 0x401000 helper
.\riscv-decomp.exe --db-comment work.reproj 0x401000 eol "validates input"
.\riscv-decomp.exe --db-decompile work.reproj --func helper --output helper.c sample.elf
```

### G. Run the MCP server
```powershell
.\riscv-decomp.exe --mcp sample.elf
```

### H. Run the GUI with bridge
```powershell
build-msvc\re-gui.exe --gui-bridge 9000 sample.elf
# then, in another session:
.\riscv-decomp.exe --mcp
# and call gui_connect / gui_decompile etc.
```

### I. Run the collaboration server
```
re-server project.reproj --port 5000 --author alice
```

---

*Keep this manual in sync with `src/main.cpp` usage text, `CMakeLists.txt` test targets, `apps/re-gui/README.md`, `apps/re-server/README.md`, and the Roadmap section of `Features/README.md`.*
