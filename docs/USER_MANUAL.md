# riscv-decomp User Manual

`riscv-decomp` is a command-line decompiler. Its primary path handles
**RV32IMC/RVC** 32-bit RISC-V ELF binaries (plus raw firmware blobs); a
generic `--image` loader additionally accepts ELF64 (RV64, x86-64,
AArch64), PE, Mach-O, Intel HEX, S-Record, and flat raw images — all four
architectures (RV32, RV64, x86-64, AArch64) have decode/lift backends.
It lifts machine code to an
internal IR, runs SSA construction and optimization passes, recovers control
flow, and emits readable pseudo-C — with no external dependencies.

The repository contains these user-facing components:

| Component | Purpose |
|---|---|
| `riscv-decomp.exe` | Command-line decompiler (the primary user-facing tool) |
| `re-gui.exe` | Qt 6 desktop front-end (optional, `-DDC_GUI=ON`; §8) |
| `re-server` | Standalone `.reproj` collaboration sync daemon (§9) |
| `re-collab` | CLI collab client / op-log tool |
| `re-headless.exe` | CI/CD batch decompilation runner (Windows) |
| `tools/re-siggen` | Signature corpus generator |


This manual describes the current build. For internals and the engineering
log see `Features/README.md` (architecture deep-dive) and `BUG_FIXES.md`
(defect history).

---

## 1. Requirements and building

- Windows: Visual Studio 2022+ build tools (MSVC), CMake ≥ 3.20, Ninja.
- Linux: GCC/Clang with C++20 support (verified on g++ 15 / WSL2),
  CMake ≥ 3.20, Make or Ninja. The CLI, engine, `re-collab`,
  `re-server` (plaintext; `--tls` is Windows Schannel only),
  `re-siggen`, and `re-headless` build — `re-headless` itself is
  Windows-only (`CreateProcessW`), as is `re-gui` (Qt, `DC_GUI` off
  by default on non-Windows). The ptrace debugger backend and the
  `dc_ptrace_smoke` test are Linux-only.
- The codebase is C++20 and self-contained — no third-party libraries.
- Python 3 is needed only to *generate* test fixtures and run some
  ctest checks, not to run the tool.
- **Qt 6.5+** (6.8 LTS recommended) with the Widgets module is required
  *only* for `re-gui` (§8). Without it, or without `-DDC_GUI=ON`,
  the GUI subdirectory is skipped and the CLI build is unaffected.

```powershell
cmake -S . -B build-msvc -G Ninja
cmake --build build-msvc
ctest --test-dir build-msvc          # 290 tests
```

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build                # plus the Linux-only dc_ptrace_smoke
```

The binary is `build-msvc/riscv-decomp.exe`. Test fixture:
`build-msvc/sample.elf` (built by `tests/make_fixture.py`).

`build.ps1` performs a Debug CMake + Ninja build and runs ctest,
resolving CMake/Ninja/g++ from PATH first, then falling back to CLion's
bundled toolchain. `tools/build_gui.bat` wraps the GUI build flow
against `build-gui/`.

Release packaging: `python tools/build_dist.py` assembles `dist/` with
the CLI executables, their runtime dependencies (`libz3.dll`, MSVC CRT),
the Qt-deployed GUI payload, and this manual (see §8.1).

---

## 2. Quick start

```powershell
# List functions in a binary
.\riscv-decomp.exe --list sample.elf

# Decompile one function (by name, 0x-hex, or decimal address)
.\riscv-decomp.exe --func add sample.elf
.\riscv-decomp.exe --func 0x1000 sample.elf

# Decompile everything
.\riscv-decomp.exe --all sample.elf

# Write output to a file
.\riscv-decomp.exe --func main --output main.c sample.elf

# Non-RISC-V / 64-bit input goes through the generic image loader
.\riscv-decomp.exe --image --list prog.exe        # PE x86-64
.\riscv-decomp.exe --image --func main a64.elf    # ELF64 AArch64
.\riscv-decomp.exe --image --raw 0x1000 --arch rv32 firmware.bin  # flat raw blob
```

Without `--func`/`--all`, a single-function binary decompiles directly and a
multi-function binary prints the function list.

---

## 3. Command reference

### Input modes

| Flag | Description |
|---|---|
| `<elf>` | Positional path to an input binary. Without `--image` this must be an ELF32 little-endian RISC-V binary (the only required argument). With `--image`, any supported container/raw format loads (see the format matrix below). |
| `--image` | Treat the input as a generic binary image via the format-agnostic loader instead of the ELF32-only path: ELF64 (RV64/x86-64/AArch64), PE32/PE32+, Mach-O (thin and fat), Intel HEX, S-Record. Combines with `--raw ADDR`. `--image` also accepts ELF32 input (a reduced-feature path through `ImageProgramView`). A number of ELF32-only features are rejected with `--image`: `--load`/`--save`, `--search`/`--search-in`, `--xrefs`/`--refs`, `--list-callees`/`--list-callers`/`--path`/`--dot`/`--transitive`, `--db-decompile`. `--trace`/`--replay`/`--rewind` work with `--image --emulate` on AArch64, x86-64 and RV64 images, but are rejected on RV32 `--image` inputs (use the non-`--image` ELF32 `--emulate` path for those). |
| `--arch NAME` | With `--image --raw`: declare the architecture of a flat binary — `rv32` (default), `rv64`, `x86`, `x64`/`x86-64`, `arm`, `arm64`/`aarch64`, `sleigh`. Container formats carry their own arch; this hint only applies to headerless raw input. `sleigh` additionally requires `--sleigh SPEC`. |
| `--sleigh FILE` | With `--image` only: decode/lift the input through a SLEIGH spec (`.slaspec`/`.sinc` source; `.include` resolves relative to the spec file; `define space`/`register`/`context`/`bitrange`, `attach`, constexpr macros, `@`-preprocessor directives, and `define constructor` p-code are supported — see `libs/dc_sleigh/include/dc/sleigh.hpp` for the exact grammar coverage). The spec supplies endianness (`define endian`) and address size (`define addrsize`); the image's arch is forced to `sleigh`. There is no symbol table, so function discovery uses image symbols or the stripped-binary path (`sub_<hex>` names seeded from the entry point) — use `--all`/`--func`. A sibling `<stem>.cspec` (Ghidra XML `compiler_spec`) is auto-loaded for calling conventions; `--sleigh-cspec` overrides the pairing. Typical use: `riscv-decomp --image --raw 0x8000 --sleigh cpu.sl blob.bin`. Parse errors are reported as `file:line:` diagnostics on stderr. |
| `--sleigh-cspec FILE` | With `--sleigh`: explicit `.cspec` calling-convention file for `.ldefs`-style pairings whose basename differs from the spec. Default: auto-discover `<stem>.cspec` next to the spec. |
| `--sleigh-variant VARIANT` | With `--sleigh` naming a `.ldefs` (or a `.pspec` with a sibling `.ldefs`): select the `<language>` variant exactly (e.g. a non-default endian variant). An unmatched variant is an error listing the available variants. Default: prefer variant `default`, else the first language. |
| `--plugin FILE` | (repeatable): load a plugin DLL (`DC_PLUGIN_ABI_VERSION` 1 C ABI — see `include/dc/plugin.hpp`). Plugins may register arch backends (api v3), IR observer/mutator passes, hook subscribers, host queries, recorded-signature queries (`get_function_signature`, api v4), batched mutations (`apply_mutations`, api v4 — same channels as the v2 `add_comment`/`rename_function`/`set_type` single-shot calls), per-function transform hooks (`register_transform`, api v5 — serialized post-pass callbacks that return annotation text rendered as `/* plugin: ... */` lines above each function; they annotate output only — IR mutation is still impossible — and never run inside `emitProgram`'s `--jobs` pool), and recorded-comment queries (`get_comment_count`/`get_comment`, api v5). On the CLI decompile paths (ELF32 and `--image`) plugins bind to a real `ScriptContext`: IR passes run once per emitted function after the built-in pass chain, `FunctionDecompiled`/`FunctionRenamed`/`TypeChanged` hooks fire, and v2+ mutations (`rename_function`/`set_type`, including batch-applied ones) fold into the same run's emission — with `--db-decompile FILE` they also persist to the `.reproj`, and a decompile-run `--meta-export FILE` records them in the funcmeta DB (record name + `types` payload). Without a db, `add_comment` returns `DC_PLUGIN_ERR_UNSUPPORTED`. `--plugin` is a usage error on standalone modes (`--reproj*`, `--db-*`, `--sarif*`, `--diff`, inventory flags). |
| `--arch-id N` | With `--image --raw`: select a plugin-registered arch id (`7`–`15`; mutually exclusive with `--arch`). Requires the backend to be loaded via `--plugin` — e.g. `riscv-decomp --image --raw 0x8000 --plugin cpu.dll --arch-id 7 blob.bin`. |
| `--raw ADDR` | Treat the input as a flat binary/firmware blob loaded at `ADDR` (`0x`-hex or decimal). The whole file becomes one executable section; entry defaults to `ADDR`. Stripped-style discovery supplies `sub_<hex>` names — all other modes work. With `--image`, `--arch` selects the decode/lift backend. |

Raw-architecture pitfall: `--arch` is consumed only by the generic image loader. `riscv-decomp --raw 0x1000 --arch rv64 blob.bin` therefore still uses the legacy RV32IMC/RVC path. The RV64 flat-input form is `riscv-decomp --image --raw 0x1000 --arch rv64 blob.bin`.

**Loader format matrix** (`BinaryImage::load`, i.e. `--image` and the
`--diff` fallback chain):

| Format | Loader | Architectures |
|---|---|---|
| ELF32 LE (`ET_EXEC`/`ET_DYN`) | `ElfFile` + `fromElf` | RV32 (primary path, no `--image` needed) |
| ELF64 LE (`ET_EXEC`/`ET_DYN`/`ET_REL`) | `loadElf64` | RV64, x86-64 (`EM_X86_64`), AArch64 (`EM_AARCH64`) |
| PE32 / PE32+ | `loadPe` | i386→x86, x64, ARM, ARM64 (per COFF machine) |
| Mach-O thin + fat/universal | `loadMachO` | arm64 > x86_64 > arm64e > i386 slice ranking |
| Intel HEX / S-Record | `loadIntelHex` / `loadSRecord` | RV32 (firmware formats; entry from IHEX 03/05, SREC S7–S9) |
| Flat binary | `loadRawImage` (`--raw`) | `--arch` hint, default RV32 |

Decompilation needs a registered `IArchBackend`: RV32, RV64, x86-64, and
AArch64 all decompile through `--image`. PE `.pdata` unwind entries
(with `.xdata` UNWIND_INFO flags and load-config Guard-CF/SafeSEH
function tables as extra candidates) and Mach-O `LC_FUNCTION_STARTS`
supply a function inventory on stripped binaries, alongside the usual
traversal discovery.
ELF64 relocations are recorded but not yet applied; big-endian ELF64 is
rejected.

### Inventory and inspection

| Flag | Description |
|---|---|
| `--list` | List function symbols (address, size, name) and exit. |
| `--list-objects` | List `STT_OBJECT` data symbols. |
| `--list-strings` | List discovered string literals with addresses. |
| `--json` | Emit a JSON function inventory and exit. |
| `--fid` | Print a per-function FNV-1a hash of raw bytes (library fingerprinting). |
| `--entropy` | Scan for high-entropy (packed/encrypted) regions: per-region range, section, mean/peak bits-per-byte, size, exec flag. |
| `--rtti` | Print an RTTI type-name inventory and exit: recovered Itanium typeinfo-name strings and MSVC `.?AV`/`.?AU`/`.?AT` TypeDescriptor names (demangled), each with address, encoding, and origin (`scan`/`symbol`/`ptr`/`derived`), plus `typeinfo:`/`vtables:` pointer-graph correlation sections (`[heuristic]` marks pointer-scan hits). Works on ELF32 and `--image` inputs. Also decodes vtable method slots to function symbols where provable (`vtable methods:` section — `heuristic` marks pointer-scan vtables and unnamed code-pointer targets) and recovers base-class edges (`class hierarchy:` section — Itanium `__si`/`__vmi_class_type_info` and MSVC x64 COL chains; `proven` only when the base pointer resolves to a discovered typeinfo) and per-function `this`-type attribution (`this-type attribution:` — a function provably storing a vtable address point through its entry `this` register, no calls/syscall clobbers; call-free ctor bodies only). A name in rodata proves the type exists in the image, not that any function uses it. |
| `--xrefs` | List data references (objects/strings) per function. |
| `--refs TARGET` | List functions referencing `TARGET` (name or address). |
| `--search PAT` | Scan for a pattern and exit. `PAT` is a prefixed spec; a bare hex string is the legacy masked byte pattern. Kinds: `bytes:DE AD ?? EF` (masked bytes, `??`/`?x`/`x?` wildcards — same as bare hex), `str:"text"`/`str:text` (ASCII/UTF-8 substring over allocated section bytes; hits print quoted printable context), `imm:N` (matches a decoded instruction whose `Insn::imm` equals `N` — `[+-]decimal` or `0x`-hex — or whose disassembly text contains `N` as a standalone decimal/hex token), `mn:NAME` (exact decoded mnemonic; `mn:NAME*` = prefix match, e.g. `mn:add*` hits `add`/`addi`/`add.uw`), `re:REGEX` (`std::regex` ECMAScript over each decoded instruction's disassembly text). `imm:`/`mn:`/`re:` linearly decode executable sections with RV32C halfword stepping (decode failure resyncs +2 bytes). Byte/str hits print `0xADDR: bytes  [section] symbol[+off]`; insn hits print `0xADDR: <disasm>  [section] symbol[+off]`. Cap 1000 hits + `... N more`. Works with `--raw`. |
| `--search-in SEC` | Restrict `--search` to one section name (unknown name is an error). For `imm:`/`mn:`/`re:` the named section is decoded even when it lacks the exec flag. |
| `--stats` | Print IR counters and elapsed time to stderr (`functions`, `blocks`, `statements`, `calls`, `indirect_calls`, `tail_calls`, `switches`, `indirect`, `syscalls`, `bytes`, `failures`, `elapsed_ms`). |
| `--progress` | Print `progress: [N] name @ 0xADDR` to stderr per function. |

### Decompilation control

| Flag | Description |
|---|---|
| `--func NAME\|ADDR` | Decompile one function. `NAME` matches exactly or as a unique substring; ambiguous names print candidates. |
| `--all` | Decompile every function symbol. |
| `--dump-ir` | Print the lifted IR before the C output. |
| `--dump-cfg` | Print the control-flow graph before the C output. |
| `--dump-cfg-dot` | Print each function's control-flow graph as Graphviz DOT (colored branch/switch edges, block ranges, statement counts). |
| `--vm ARCH\|auto` | Disassemble and lift a raw bytecode/VM blob (`ebpf`, `wasm`, `evm`, `jvm`, `dalvik`, `luavm`, `cil`, `pyc`, or `auto` container detection via `dc::vm::detectVmContainer`). Combine with `--dump-ir` for lifted IR. |
| `--dump-disasm` | Print the disassembly before the C output. |
| `--no-structure` | Emit labels/`goto` instead of structured `if`/`else`/loops/`switch`. |
| `--with-callees` | Include direct callees recursively (bounded export). |
| `--depth N` | Bound `--with-callees`/`--transitive` depth (`0` = roots only; default unlimited; max 1024). Also `--depth=N`. |
| `--jobs N` | Worker threads for non-recursive function builds and per-function emission (`0` = auto up to 64, `1`–`64` explicit; default auto = hardware concurrency capped at 64). Output order is unchanged. Recursive export stays sequential. |
| `--output FILE` | Write pseudo-C to `FILE` instead of stdout. Also `--output=FILE`. |

### Call graph

| Flag | Description |
|---|---|
| `--list-callees` | List callee edges for `--func`/`--all` selections. |
| `--list-callers` | List direct callers of the `--func` target. |
| `--path FROM TO` | Print a call path between two functions (BFS). |
| `--transitive` | List reachable callees/callers instead of direct edges. |
| `--dot` | Export the call graph as Graphviz DOT. |

Indirect calls whose callee register resolves to a **provable target set**
(phi/select merges, all candidates executable) appear as real edges to every
candidate; unresolvable sites appear as `?indirect?` nodes.

### Signatures, similarity & findings

| Flag | Description |
|---|---|
| `--sig-build [--sig-build-binary]` | Build a signature corpus from the input ELF and write `sig.dcsg` (DCSG format; `--sig-build-binary` emits the compact binary variant). |
| `--sig CORPUS` | Match the input against a signature corpus — DCSG (`.dcsg`) or `.resig` bundles built by `tools/re-siggen` (masked byte patterns + CRC-16 + tail references; `refs=N/M` columns show tail-reference confirmations). Matches print `sig: name @ 0xADDR score=X.XX` and unmatched-fallback functions get corpus names where the score clears the threshold. Works on all `--sig` call paths (ELF, `--image`, `--reproj`). |
| `--diff A B` | Structural binary diff: BSim feature extraction + matching between two images (ELF or `--image`-loadable). Options: `--min-score F`, `--diff-limit N`, `--diff-json`, `--diff-lsh` (MinHash/LSH index for large corpora). |
| `--sarif FILE` | Run the normal decompile pipeline, then write a SARIF 2.1.0 report. v1 findings: `decompile-failed` (error — functions `buildFunction` rejected) and `high-entropy-region` (warning — same `scanEntropy` data as `--entropy`). Function stats go to `run.properties`. Implies whole-program selection; conflicts with standalone modes and `--gdb`. |
| `--sarif-in REPORT.sarif DB.reproj` | Import a SARIF 2.1.0 report into an existing `.reproj` (repeatable, standalone — no ELF needed). Address-based results (`properties.address`, `physicalLocation.address`) become structured `findings` rows **and** `[sarif:<ruleId>] level: message` eol comments (display fallback for the GUI Findings dock); line-only source results are skipped with a count. Idempotent — prior `sarif`-sourced findings/comments are cleared first; the whole import is one undoable `"sarif import"` transaction. |
| `--sarif-out DB.reproj OUT.sarif` | Export a `.reproj` database's `findings` table as a SARIF 2.1.0 report (repeatable, standalone — no ELF needed; works on databases built by either the ELF or `--image` pipeline). One result per findings row: `ruleId`, `level` (remapped onto the SARIF `none`/`note`/`warning`/`error` enum, original kept in `properties.dcLevel` when remapped), `message.text`, `artifactLocation.uri`, and the address as both `properties.address` and `physicalLocation.address.address` — so `--sarif-in` → `--sarif-out` round-trips every addressed finding. `properties` carries the stored props bag verbatim (`fingerprints`/`partialFingerprints` return to their SARIF top-level homes) plus `function`/`functionAddress` of the containing function and `findingId`/`src` provenance. Unanchored rows (no address, no uri) still export — with no `locations` and a `properties.note` — rather than being dropped. Composes with `--sarif-in` in one invocation (imports run first). |
| `--meta-export DB.reproj OUT.db` | Export learned function names+signatures to a `dc-funcmeta` v1 JSON-lines file (standalone — works on `.reproj` databases incl. analyst renames). One record per function: `{name, addr, size, arch, crc, pat, mask}` where `pat`/`mask` are the resig masked byte-pattern (build-dependent immediates wildcarded), so signatures survive recompilation. Records may also carry an optional `types` field: hex-encoded `functions.proto` extras (signature override, per-register struct layouts, register names, frame slots — ≤48 KiB) so recovered types transfer across binaries; functions with no type info omit it. Only non-fallback names are exported; functions too small for a stable pattern are skipped and counted. |
| `--meta-import DB.db` | Import a `dc-funcmeta` database on any decompile path (`--image`, `.reproj` core): functions whose resig signature matches a DB entry get the DB name — but only as a **fallback rename** (synthesized `sub_*`/`entry` names upgrade; symbol/DWARF/`--rename`/`--sig` names always win). Runs after `--sig`. Equal-top-score matches with different names are dropped as ambiguous and counted; a strictly-higher-score match applies (same trust model as `--sig`). A record's `types` payload is applied as a **fallback-only type seed**: it fills signature/struct/register/frame-slot channels only where no explicit source (`--type`, DWARF, project, db edits) already set them; on `--reproj` it is merged into `functions.proto` extras the same way. Match report prints as `meta:` lines on stderr. |

### Emulation

| Flag | Description |
|---|---|
| `--emulate FUNC [ARG ...]` | Execute `FUNC` (name, `0x`-hex, or decimal — a bare entry-point address works) in the target architecture's built-in interpreter and print the ABI return register (`a0` on RV32, `x0` on AArch64, `rax` on x86-64). Up to 8 numeric args map to the ABI argument registers (`a0..a7` / `x0..x7` / SysV `rdi,rsi,rdx,rcx,r8,r9`); `ra`/`x30`/return address halts at a sentinel; `sp` gets a private stack. Step budget: 10M instructions. Faults print `error: emulation faulted at pc=0x...`. |
| `--trace FILE` | With `--emulate`: record the run's execution trace and write it as a `.retrace` file (full trace mode, 4096-record ring). Works on the ELF32 path and on `--image` inputs for AArch64/x86-64/RV64 (the RV32 `--image` path rejects it — use the ELF32 path). |
| `--replay FILE` | With `--emulate`: load a `.retrace`, re-run the target to its end state, install the trace ring, and print a summary (records/capacity/baseSteps/entryPc). Same arch coverage as `--trace`. |
| `--rewind N` / `--rewind-to ADDR` | With `--replay`: step back `N` records (printing pc/steps) or rewind to the most recent record at `ADDR`. |
| `--unpack ADDR` | Bounded-emulation unpacker (`dc_unpack`): run the stub/entry at `ADDR` in the target's emulator and report how it stopped (`returned`/`fault`/`budget`/…) plus step count. Composes with `--unpack-dump ADDR:SIZE` to dump a memory region afterward and `--unpack-out FILE` to write it. |
| `--unpack-dump ADDR:SIZE` | With `--unpack`: dump `SIZE` bytes at `ADDR` from the emulated address space after the run (hex to stdout, or `--unpack-out FILE` for binary). Repeatable. |
| `--unpack-max-steps N` | Step budget for `--unpack` (default 2,000,000). |

Engine coverage by input:

| Input | Engine |
|---|---|
| ELF32 RISC-V (incl. `--raw`) | RV32IMC interpreter (`src/interp.cpp`) |
| `--image` AArch64 (ELF64/Mach-O/PE/raw `--arch arm64`) | `Arm64Emu` lifted-IR engine — integer + 128-bit AdvSIMD/NEON vector |
| `--image` x86-64 (ELF64/Mach-O/PE/raw `--arch x64`) | `X64Emu` lifted-IR engine — integer, XMM, AVX/AVX2/AVX-512 (EVEX) |
| `--image` RV32 ELF/raw | same RV32 interpreter, reloaded through `ElfFile` |
| RV64, x86-32, ARM-32, IHex/S-Record `--image` | no `--emulate` engine — rejected cleanly (`--unpack` covers RV64/x86-64/AArch64/RV32) |

The RV32 interpreter covers the full integer/bitmanip/atomic/CSR/FP decode
space. `ecall`/`ebreak` stop execution (no OS syscall emulation); the
64-bit engines likewise stop on syscall/trap instructions. Remaining
coverage gaps are listed under *Known limitations* (§11).

### GDB stub

| Flag | Description |
|---|---|
| `--gdb PORT` | Start a GDB Remote Serial Protocol server on `127.0.0.1:PORT` (`0` = ephemeral port) instead of decompiling. The input loads exactly like `--emulate` and the engine is primed at the `--emulate`/`--func` target (or the entry point when neither is given; trailing `--emulate` args still fill the ABI argument registers). Single client; the server exits on detach/kill/EOF. Connect with `gdb -ex 'target remote :PORT'` — the input path is reported over `qXfer:exec-file:read`. Cannot be combined with `--mcp`/`--rpc`. |

Supported architectures: **RV32** (ELF32 path, or `--image` ELF32/raw),
**AArch64** and **x86-64** (require `--image`; PE/Mach-O/ELF64/raw all
work). Each engine is adapted through the `GdbEmu` interface
(`src/gdbemu_adapters.cpp`) with a per-architecture register layout
advertised via `qXfer:features` — AArch64 uses the
`org.gnu.gdb.aarch64` target description (x0–x30, sp, pc, pstate with
NZCV), x86-64 the standard amd64 layout (GPRs, rip, eflags, segment regs,
i387/fpu state stubbed to zero, xmm0–xmm15 + mxcsr). RV64 and other
`--image` arches have no stub support and fail cleanly.

### Headless RPC daemon

| Flag | Description |
|---|---|
| `--rpc` | Run as a headless daemon for the VS Code extension: newline-delimited JSON requests `{"id":N,"method":M,"params":{...}}` on stdin, `{"id":N,"result":...}` or `{"id":N,"error":{"message":...}}` on stdout. An optional positional path (and `--raw`) becomes the default binary for calls that omit `params.elf`. |

JSON transport strings are UTF-8. Binary symbol, comment, and type strings
are byte strings rather than guaranteed Unicode, so every JSON writer keeps
well-formed UTF-8 unchanged and replaces malformed byte sequences with
U+FFFD. This applies consistently to `--rpc`, `--mcp`, `--json`, SARIF,
metadata export, collaboration sync, and `.reproj` history output.

Methods: `inventory`, `decompile`, `disasm`, `xrefs`, `callers`,
`callees`, `emulate`, `rename`, `setType`, `ping`, plus the read-only
query surface `search`, `objects`, `strings`, `fid`, `refs`, `path`,
`dot`, `loadProject`, `saveProject`, the navigation pair `lookup`
(name/address → `{name,addr,size[,file,line]}`) and `locate`
(address → containing function), and the live-emulation session:

| Method | Params → result |
|---|---|
| `emuOpen` | `{elf, func?\|addr?\|entry?, args?, rawBase?, arch?}` → `{ok, arch, entry, pc, halted, regions[]}`; primes a live session (RV32 ELF/raw, AArch64, x86-64) |
| `emuOpenNative` | `{elf, pid?\|exe?\|target?\|path?, args?, backend?}` → debug a **real process** via a native backend: `pid` attaches, `exe`/`target`/`path` launches. `backend`: `"auto"` (default — win32 on Windows, ptrace on Linux), `"win32"`, or `"ptrace"`. **Win32** (Windows only): guest arch auto-detected — x86-64 native, x86-32 WOW64 (i386 register table), aarch64 on ARM64 hosts (compile-verified, untested on hardware); ARM64EC/x64-emulated guests refused. **Ptrace** (Linux only): same-arch ELF64 guests (x86-64/aarch64 host); ELF32/cross-arch refused at open; single traced thread (no clone following). `elf` is just the session key label. All `emu*` verbs operate on the live process — real `int3`/`brk #0` breakpoints (any thread), TF/`PSTATE.SS` single-step, `stepOver` (call-skip), `stepOut` (`[rsp]`/`[esp]`/x30-LR heuristics), DR0-3 watchpoints on x86 + ARM64 `WVR/WCR` slots (2 max, read-only kind allowed on ARM64 only), PE-export + dbghelp-PDB `symbols()` (all loaded modules, first-wins dedup; module set is the open()-time snapshot), memory regions. Honestly unsupported: rewind, `run` can't enforce `maxSteps`, x86 `WatchKind::Read`, ARM64 watchpoints beyond one 8-byte block. The debuggee is detached (never killed) on `emuClose`/daemon exit |
| `emuStep` | `{elf, n?}` → step up to `n` instructions (default 1) |
| `emuStepOver` / `emuStepOut` | `{elf}` → step over a call / run until the link-register return address (rv32/rv64/aarch64; x86-64 returns `rc -4` unsupported — `ret` pops the stack). `stepOut` is a link-register heuristic: non-ABI callees may run to the step budget |
| `emuRun` | `{elf, maxSteps?}` → run to halt/fault/syscall/unsupported |
| `emuRegs` | `{elf}` → architectural register dump |
| `emuMemRead` | `{elf, addr, len?}` → `{addr, len, data}` (hex bytes) |
| `emuMemWrite` | `{elf, addr, data}` or `{addr, value, size}` → write memory |
| `emuReset` | `{elf, entry?, args?}` → re-prime at entry (clears breakpoints and restarts the undo trace) |
| `emuClose` | `{elf}` → close the session |
| `emuRegWrite` | `{elf, reg, value?|data?}` → write a register (`value` scalar, or `data` even-length LE hex for >64-bit regs); `pc` routes through `setPc` |
| `emuSetPc` | `{elf, addr}` → set the program counter |
| `emuWatch` / `emuUnwatch` | `{elf, addr, size?, kind?}` → memory watchpoint (RV32 only — image emus have no access hooks; `kind`: `write`\|`read`\|`readwrite`). `emuUnwatch` clears all |
| `emuRewind` / `emuRewindTo` | `{elf, steps?}` / `{elf, pc}` → reverse execution over the per-step delta undo trace (all four arches; depth bounded by the 4096-record ring, restarted on open/reset) |
| `emuBreak` / `emuUnbreak` / `emuBreaks` | `{elf, addr}` → arm/clear/list pc-match breakpoints; honored by `emuStep`, `emuRun`, and every step-loop path |
| `emuThreads` | `{elf}` → `{threads:[{tid,pc,sp,stopped,...}]}` — real OS thread list on `emuOpenNative` sessions (Toolhelp32 + per-thread context on win32; traced-thread + `osThreads` count on ptrace); emu backends report the honest single-threaded count=1 |
| `emuStack` | `{elf, tid?, maxFrames?}` → call-stack frames: dbghelp `StackWalk64` + `.pdata` unwind (win32, x86-64 guests), x29/x30 frame-pointer walk (win32 on ARM64 hosts, ARM64 guests — caveated, leaf/FPO frames may be missing), or ELF-symbol FP walk (ptrace). `note` field carries unwind caveats |

Step/run results carry `{stop, rc, pc, steps[, ret, error]}`; `stop`
codes match the engines' `step()` convention (1 halt, −1 fault, −2
step budget, −3 syscall/exception, −4 unsupported instruction,
−5 watchpoint hit, −6 breakpoint hit). Watchpoint stops add a
`watch {addr, watch, pc, size, value, write}` object; breakpoint stops
add `bp {addr, pc, steps}`. One
emu session per ELF; `emuOpen` replaces any live session. See
`vscode/README.md` for the client.

### Interactive refinement

| Flag | Description |
|---|---|
| `--rename OLD=NEW` | Rename a symbol (repeatable). `OLD` is a name or address; generated names (`sub_*`, `str_*`, `dc_*`) are protected. |
| `--type FUNC=SIG` | Override a function signature (repeatable). `SIG` is `[ret][(p0,p1,...)]`, e.g. `--type add=uint32_t(uint32_t,int32_t)` or `--type f=void()`. Parameter types: `int8_t`/`uint8_t`/`int16_t`/`uint16_t`/`int32_t`/`uint32_t` and the pointer forms `int32_t *`/`uint8_t *`/`uint16_t *`. A bare type overrides only the return type. |
| `--save FILE` | Write a project file capturing all recovered metadata (names, signatures, struct layouts, frame slots, source marks). |
| `--load FILE` | Apply a `--save` project file instead of re-deriving DWARF metadata — works on stripped binaries and rebuilt ELFs with matching fingerprints. |

`--type` overrides are keyed by function address and applied through the
emitter's `CalleeTypes` cache, so they are **interprocedural**: whenever
callers are also emitted (`--all`, `--with-callees`, or `--func` on a
caller), call sites and interprocedural type feedback see the overridden
signature — not just the callee's own body. Example:

```powershell
.\riscv-decomp.exe --type helper=uint32_t(uint32_t) --all sample.elf
```

Every function calling `helper` prints the call with the overridden
parameter/return types.

Project files are versioned (currently v4); older versions load read-only
compatible. `--load` warns when the ELF fingerprint differs.

### .reproj project database

| Flag | Description |
|---|---|
| `--reproj FILE` | Build/refresh a `.reproj` SQLite project database for the input image: imports segments/symbols, runs auto-analysis (functions, items, xrefs), and prints per-table row counts. Idempotent — an existing database whose image `sha256` matches is left untouched; a fingerprint mismatch is a hard error (it will not overwrite analyst work). Works with `--raw`. `--jobs` does not apply (analysis is single-threaded); `--progress` reports analyzer progress. |
| `--reproj-info FILE` | Print a `.reproj` database's metadata (`image_sha256`, `schema_version`, …) and per-table row counts, then exit. Standalone — no ELF input needed. |
| `--reproj-search FILE PAT` | Run the `--search` pattern syntax over the `.reproj` database's stored segment bytes (patches applied via `readBytes`); standalone — no ELF input needed. `bytes:`/bare-hex/`str:` scan every Ram segment with file bytes; `imm:`/`mn:`/`re:` decode only `Perm::Exec` segments as RV32 (non-RV32 databases are rejected). Hits print `0xADDR: <payload>  [db] <symbol|function[+off]>` — db segments carry no section names, so the section tag is the literal `db`. |
| `--search-range START END` | Restrict `--reproj-search` hits to `[START, END)` (hit must fit inside; `START`/`END` are `0x`-hex or decimal). Requires `--reproj-search`. |
| `--db-decompile FILE` | Decompile the ELF input using analyst edits stored in the `.reproj` database. Requires the ELF positional; composes with `--func`/`--all`/`--output`/etc. Applies: User-priority symbol renames (like `--rename`), `--db-type` retypes (parsed with the `--type` signature grammar), saved per-function emission metadata (struct layouts, register names, frame slots, source locations, line marks — the `functions.proto` extras written by `.dcproj` import and future edit ops), and comments (emitted as `//` lines above each function; comment kind is not distinguished). **Precedence: db edits win** over DWARF/`--load`/`--type`/`--rename` for the functions they cover — they are explicit analyst actions applied last. The database's image fingerprint is verified against the loaded ELF (mismatch is a hard error). Decompilation still lifts from the ELF bytes: db `byte_patches` and pending re-analysis (`dirty_functions`) are not applied — functions marked dirty still decompile from current bytes. Cannot be combined with `--reproj` or `--db-*` edit flags. |
| `--db-<op> FILE …` | Interactive edits to an existing `.reproj` database (standalone — no ELF input). Each op carries its own `FILE`; ops may be mixed freely in one invocation. Consecutive edits are committed as a single "interactive edits" transaction (one undo step); any failure rolls the whole batch back. |

`--db-<op>` subcommands:

| Flag | Description |
|---|---|
| `--db-rename FILE ADDR NAME` | Rename the symbol/function at `ADDR` (User-priority name; also updates `functions.name` when a function row exists). |
| `--db-comment FILE ADDR [KIND] TEXT` | Set a comment at `ADDR`. `KIND`: `pre`, `post`, `eol` (default), `repeatable`, `function`. Re-setting the same `(addr, kind)` updates the text in place. |
| `--db-comment-del FILE ADDR [KIND]` | Delete comment(s) at `ADDR`; `KIND` restricts to one kind, omitted deletes all. |
| `--db-make-code FILE ADDR LEN` | Claim `[ADDR, ADDR+LEN)` as a `Code` item, splitting/overwriting overlapping items (an analyst claim wins over analyzer claims). |
| `--db-make-data FILE ADDR LEN [TYPEID]` | Same, claiming a `Data` item (optional type id, element count 1). |
| `--db-undefine FILE ADDR LEN` | Restore `[ADDR, ADDR+LEN)` to `Unexplored` items. |
| `--db-new-function FILE ADDR` | Create a function row (and User symbol) at `ADDR`. |
| `--db-function-end FILE ADDR END` | Set the end address of the function at `ADDR`. |
| `--db-xref FILE FROM TO [KIND]` | Add a manual xref. `KIND`: `call`, `jump`, `condjump`, `dataread`, `datawrite`, `dataoffset`, `tailcall`, or `0`–`6` (default `call`). Duplicates are ignored. |
| `--db-type FILE FUNC SIG` | Store a type signature for `FUNC` (address or symbol name) and dirty-mark the function plus its callers/callees so the next `analyze()` rebuilds them. `SIG` uses the same syntax as `--type` (e.g. `uint32_t(uint32_t)`). |
| `--db-undo FILE [N]` / `--db-redo FILE [N]` | Undo/redo the last `N` (default 1) committed transactions on `FILE`. |

Item edits (`--db-make-*`, `--db-undefine`) are metadata-only: they do
not disassemble. Re-run the build (`decomp ELF --reproj FILE`) to let
the analyzer refresh code items and xrefs over the edited layout.

`--reproj` is a build mode: decompile-selection flags (`--func`, `--all`,
dumps, `--output`, `--save`) are ignored; inventory/query flags
(`--list`, `--json`, `--search`, `--emulate`, call-graph queries) still
take precedence. Decompiling *from* the database is not yet fully wired —
`--db-decompile FILE` applies the analyst edits on top of the normal ELF
pipeline, but the lifter still needs the ELF/`--raw` input (db
`byte_patches` and pending re-analysis are not applied). Delete the
`.reproj` file to force a full rebuild.

### MCP server (agent interface)

| Flag | Description |
|---|---|
| `--mcp` | Run as an MCP (Model Context Protocol) server: newline-delimited JSON-RPC 2.0 on stdin/stdout. |

Exposed tools (78), grouped:

- **Analysis**: `decompile`, `list_functions`, `list_objects`,
  `list_strings`, `fid`, `xrefs`, `refs`, `callees`, `callers`,
  `call_path`, `get_cfg`, `disasm`, `search`, `entropy`, `unpack`,
  `call_graph`, `diff`, `bsim_query`, `sig_match`, `sig_build`,
  `meta_export`, `meta_import`.
- **Project/db**: `reproj`, `db_decompile`, `reproj_info`,
  `reproj_export`, `reproj_search`, `undo`, `redo`, `add_comment`,
  `collab_conflicts`, `rename`, `type_override`, `load_project`,
  `save_project`, `clear_overrides`.
- **Debug sessions** (each `debug_start` spawns a persistent
  `--rpc` child; ids `dbg1`…): `debug_start` (emulation by default;
  `pid`/`exe`/`target` opens a native win32/ptrace process),
  `debug_step`,
  `debug_step_over` (rv32 only — real call-step-over),
  `debug_step_out` (rv32/rv64/aarch64 link-register heuristic; x86-64
  reports unsupported), `debug_continue` (`until_address`/`max_steps`),
  `debug_read_mem`,
  `debug_write_mem`, `debug_read_reg`, `debug_write_reg`,
  `debug_set_pc`, `debug_break`, `debug_unbreak`, `debug_breaks`,
  `debug_threads`, `debug_stack` (native sessions only),
  `debug_watch`, `debug_unwatch`, `debug_rewind`, `debug_rewind_to`,
  `debug_reset`, `debug_list`, `debug_stop`.
- **Live GUI bridge** (`gui_*` — require a running `re-gui --gui-bridge
  PORT`; each `gui_connect` opens a Winsock session to the GUI's
  localhost `WorkspaceController` socket): `gui_connect`,
  `gui_disconnect`, `gui_status`, `gui_functions`, `gui_strings`,
  `gui_objects`, `gui_entropy`, `gui_decompile`, `gui_disasm`,
  `gui_cfg`, `gui_xrefs`, `gui_read_bytes`, `gui_rename`,
  `gui_type_override`, `gui_signature`, `gui_add_comment`,
  `gui_comments`, `gui_findings`, `gui_search`.

Session tools accumulate overrides applied to later calls. Each
`tools/call` re-invokes the CLI, so the full pipeline is reused (the
`debug_*` tools are the exception — they hold live `--rpc` children).
The positional path/`--raw` become the default tool target. See §7.

### Other

| Flag | Description |
|---|---|
| `-h, --help` | Show usage and exit. |

### Batch processing (`re-headless`)

`re-headless.exe` is a separate CI/CD batch runner (no decompiler
flags of its own):

```
re-headless [--jobs N] [--timeout SEC] [--decomp PATH] [--log-dir DIR]
           [--list] [--verbose] <manifest>
```

The manifest is TAB-separated lines `input<TAB>output[<TAB>extra args]`
(`#` comments allowed); `input` may be a literal path, a glob, or a
directory (recursive). `{name}`/`{stem}` placeholders expand per match;
`-` captures stdout in manifest order; empty output defaults to
`<input>.c`. Each job spawns `riscv-decomp.exe` (default: the sibling
binary) for memory/crash isolation. Exit codes: `0` all jobs ok, `1`
any failure (per-job stderr tails printed), `2` usage/manifest error.
Windows-only for now.

---

## 4. Reading the output

Emitted pseudo-C uses `stdint.h` types and a small set of `dc_*` helper
functions for operations the target ISA expresses differently (e.g.
`dc_f2u32`/`dc_u2f32` for float bit casts, `dc_clmul*` for carry-less
multiply, `dc_ecall`/`dc_ebreak` markers). Helpers are emitted only when
referenced.

Output streams are separated: pseudo-C goes to **stdout** (or
`--output FILE`), while `--stats`, `--progress`, report lines
(`sig:`/`meta:`/`retypes:`), warnings, and errors go to **stderr** — so
`riscv-decomp --all binary.elf > out.c` captures clean pseudo-C.

Common annotations:

- `/* name @ 0xADDR (file.c:line) */` — DWARF declaration source location.
- `L_xxxx: ; /* file.c:line */` — line-table marks on goto labels.
- `/* WARNING: decode halted at 0x... */` — undecodable bytes truncated the
  function; the function may be incomplete.
- `str_xxxx /* "..." */`, `sub_xxxx`, `sys_*` — synthesized names for
  strings, discovered functions, and Linux syscall wrappers.
- `sret` — hidden struct-return pointer parameter.
- `...` — variadic signature (detected from ABI register save area +
  `va_list`-style frame walk).

### Recovered constructs

- **Structs**: register-based aggregates print as packed `struct S_<reg>`
  types with `f_<off>` fields; DWARF-backed structs use real member names
  (`p->x`). Uniform-indexing arrays stay pointer arithmetic.
- **Bitfields**: contiguous mask/shift extract/insert idioms on struct
  fields emit as `name : N` bitfield members when *every* access at that
  field is an idiom access; DWARF `DW_AT_bit_size` members are authoritative.
- **Enums**: dense jump-table switches (5–24 cases, span ≤1024, arbitrary
  bases) emit `enum E_<fn>_<n>` with named cases.
- **Switches**: jump-table recovery covers sparse labels, ranged values,
  fallthrough, shared tails, and nested switches; multi-block bodies inline
  through single-continuation chains.
- **Signatures**: params/returns recover from ABI liveness; `--type` and
  DWARF overrides are authoritative; FP params/results use `float`/`double`
  with independent `fa0..fa7` argument sequences.
- **Strings/objects**: `.rodata`/`.data` references resolve to named
  literals and symbols.

---

## 5. DWARF debug info

Binaries built with `-g` are parsed automatically — no flags needed:

- **DWARF4 and DWARF5** compile units.
- Function signatures (`DW_TAG_subprogram`), parameter names, return types.
- Named aggregate members → `struct`/`p->member` output; **bitfield members**
  (`DW_AT_bit_size`, `data_bit_offset`/`bit_offset`) emit as `:N` fields.
- By-value aggregate locals and `fbreg` frame slots → named variables.
- `.debug_line` → `file:line` marks on labels and declarations.
- Indexed forms (`strx*`, `addrx*`, `loclistx`, `rnglistx`) resolve through
  the DWARF5 contribution tables.
- **Location lists**: `.debug_loc`/`.debug_loclists` entries select the
  location covering each PC range; a semantic `DW_OP_*` evaluator resolves
  `fbreg`/`breg`/`call_frame_cfa`/register locations (including
  `DW_AT_frame_base` in both exprloc and loclist form), and provably
  whole-object `DW_OP_piece`/`DW_OP_bit_piece` composites collapse to a
  single slot. Register locations are only trusted when they cover ~the
  whole function.
- **Enums**: named `DW_TAG_enumeration_type` DIEs recover their
  enumerator names/values; matching case labels print enumerator names
  and used enums get `enum Tag { ... };` declarations.

Not supported: split-DWARF (`.dwp`); the offending compile unit is
skipped, never fatal. `DW_OP_entry_value` locations (function-entry
values, unsafe as whole-function slots), split/composite locations that
don't provably tile one object, dereferences, and other computed-value
expressions are skipped.

`--load` project files carry the same metadata forward for binaries without
`-g`.

---

## 6. Project files (iterative analysis)

The intended workflow for stripped or partially-known binaries:

```powershell
.\riscv-decomp.exe --all --save work.dcp sample.elf     # 1. analyze + save
.\riscv-decomp.exe --load work.dcp --func foo sample.elf # 2. refine
.\riscv-decomp.exe --load work.dcp --rename sub_1000=helper --type helper=uint32_t(uint32_t) sample.elf
.\riscv-decomp.exe --load work.dcp --all --save work.dcp sample.elf  # 3. iterate
```

- `--save` captures names, signatures, struct layouts, frame slots, and
  source marks for every analyzed function.
- `--load` replays them; explicit `--rename`/`--type` on the command line
  win over project values. A fingerprint check warns when the ELF changed.
- Project format is versioned; files from older versions still load.

---

## 7. MCP server

`--mcp` starts a stdio JSON-RPC 2.0 server for agentic/tooling use:

```powershell
.\riscv-decomp.exe --mcp sample.elf    # sample.elf is the default target
```

Protocol: newline-delimited JSON-RPC 2.0 (`initialize`, `tools/list`,
`tools/call`, `ping`). Diagnostics go to stderr; stdout carries only JSON.

Tools accept a `path` argument to override the default target. Session
tools (`rename`, `type_override`, `load_project`) accumulate state applied
to subsequent calls; `clear_overrides` resets.

Example session:

```json
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"decompile","arguments":{"function":"add"}}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"rename","arguments":{"old":"add","new":"myadd"}}}
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"decompile","arguments":{"function":"myadd"}}}
```

Tool calls run in-process against a cached session: the ELF load,
function discovery, DWARF merge, per-function built IR, and the
whole-program call graph are computed once and reused across calls.
Session overrides (`rename`, `type_override`, `load_project`) change
the session key, so they transparently rebuild the cached state exactly
like fresh CLI flags. If in-process execution is unavailable the server
falls back to spawning the CLI as a child process.

The `mcp_server` ctest (`tests/check_mcp.py`) exercises a full session.

Multi-architecture MCP targets:

- Analysis/image tools (`decompile`, `list_functions`, `emulate`,
  `disasm`, `get_cfg`, `entropy`, `unpack`, `call_graph`, `reproj`,
  signatures, and metadata import/export) accept optional `"image": true`
  and `"arch": "rv64"` arguments. `image:true` selects the generic
  `--image` loader for ELF64, PE, Mach-O, firmware, and raw input; `arch`
  is meaningful for raw input and is rejected when the effective call is
  not image-mode so it cannot silently no-op.
- Starting the server as `riscv-decomp --mcp --image [--arch rv64 |
  --arch-id N] [binary]` makes those target modes the default for
  image-capable tools. Startup `--sleigh`/`--sleigh-cspec`/
  `--sleigh-variant` and `--plugin` backend-selection flags are propagated
  with image-mode calls that use the startup architecture; an explicit
  per-call `arch` is an override and does not inherit those startup
  backend flags. A per-call `"image": false` forces the legacy ELF32
  pipeline.
- `xrefs`, `refs`, `search`, `db_decompile`, and project load/save remain
  ELF32-bound. They deliberately do not advertise `image`/`arch` and stay
  on the legacy pipeline even for an image-mode server.
- `debug_start` accepts `arch` directly because its persistent `--rpc`
  engine already uses the image-like multi-architecture loader
  (rv32/rv64/aarch64/x86-64 emulation).

Example image-mode call:

```json
{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"decompile","arguments":{"path":"firmware-or-elf64.bin","image":true,"arch":"rv64","function":"0x10000"}}}
```

---

## 8. Graphical user interface (re-gui)

`re-gui` is a native Qt 6 Widgets front-end for the decompiler engine
(`libdc`). It consumes the engine in-process through `dc::ProgramView` /
`dc::buildFunction` / `dc::emitFunction` — it never shells out to the CLI.

### 8.1 Build and launch

```powershell
cmake -S . -B build-msvc -G Ninja -DCMAKE_BUILD_TYPE=Release -DDC_GUI=ON
ninja -C build-msvc re-gui
build-msvc\re-gui.exe path\to\binary.elf
```

Requires Qt 6.5+ (6.8 LTS recommended) with the Widgets module. Without
`-DDC_GUI=ON` (the default) or without Qt installed, the GUI subdirectory
is skipped and the CLI build is unaffected. On Windows the build runs
`windeployqt` as a post-build step, so the output directory is already a
redistributable Qt payload; `tools/build_dist.py` copies it into `dist/`
verbatim. The repo's `tools/build_gui.bat` wraps the same flow against
`build-gui/`.

`--selftest-gui` drives the prompt-less hooks (`renameFunctionAt`,
`compareFunctions`, `setSignatureAt`, `setDecompileOptions`,
`matchSignatureCorpus`, `diffOpenCompareImage`/`diffExtractFeatures`/
`diffRunMatch`, `exportAllDecompilation`, `loadFindingsDatabase`)
headlessly.

### 8.2 Dock reference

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
| **AI Assist dock** | LLM chat panel (see §8.4). |

Menus/layout: File → Open/Exit, Edit → Rename/Signature/Find,
Decompile → option toggles + Export.

**Font zoom** (View menu): two independent zoom levels, both remembered
across sessions. The text-view zoom scales every monospace view —
decompile, disassembly, hex, compare panes, and the fixed-pitch dock
tables — via Ctrl+= / Ctrl+- / Ctrl+0 or Ctrl+mouse-wheel over any
monospace widget; the UI-font zoom scales menus, dock chrome, and
non-monospace panels via Ctrl+Alt+= / Ctrl+Alt+- / Ctrl+Alt+0. Zoom
steps are 10%, clamped to 50–400%.

### 8.3 Architecture notes

- `WorkspaceController` is the pub/sub seam: views query it and subscribe
  to its signals. Keep engine calls on it, not in widgets.
- New query kinds follow the `request*()` pattern — snapshot inputs on
  the GUI thread, run under `queryLock_` read holds on `queryPool_`,
  deliver via queued `QMetaObject::invokeMethod` with generation +
  latest-request checks.
- Heavy queries run async on a `QThreadPool` (max 4) with
  generation-tagged supersede-on-new-request delivery; a background
  `dc::Analyzer` fills the xref database.
- Cross-image features: the Diff dock's compare image gets its own
  `WorkspaceController` — never share one controller across two images.

### 8.4 AI Assist

The **AI Assist** dock (right column, tabbed with Findings) chats with an
LLM about the currently displayed function. It is off until configured:

1. Expand **Provider settings** in the dock.
2. Pick a provider — **OpenAI-compatible** covers OpenAI, Azure-style
   gateways, LM Studio, Ollama (`http://localhost:11434/v1`), OpenRouter,
   etc.; **Anthropic** speaks the Messages API
   (`https://api.anthropic.com`).
3. Enter the base URL (the `/v1` prefix for OpenAI-style servers), model
   name, and API key. Local servers typically need no key — leave it
   empty.
4. Tick **Enable AI Assist** and **Save**. **Test connection** pings the
   provider's model-listing endpoint.

On send, the typed question goes to the provider together with any
attached context: the active function's decompiled C and/or linear
disassembly (each bounded — oversized functions are truncated with a
`[… truncated …]` marker, and the dock shows what was attached). Nothing
is transmitted without an explicit Send, and replies are labelled
`Assistant (AI generated)` — they are never written back to the database
or the image.

The API key persists in `QSettings` (`dc`/`re-gui`, group `aiAssist`)
only — it is sent exclusively as the provider auth header
(`Authorization: Bearer` / `x-api-key`) and never appears in request
bodies, the transcript, or logs.

### 8.5 GUI bridge (`--gui-bridge PORT`)

`re-gui.exe --gui-bridge PORT [image]` opens a localhost-only
(127.0.0.1) newline-JSON TCP server (`GuiBridge`, dedicated worker
thread) exposing live `WorkspaceController` ops to external tools —
`status`, `functions`, `strings`, `objects`, `entropy`, `decompile`,
`disasm`, `cfg`, `xrefs`, `read_bytes`, `rename`, `type_override`,
`signature`, `add_comment`, `comments`, `findings`, `search`. Max line
1 MiB, 8 clients; every frame gets `{id, ok, result|error}`.

The companion consumer is `riscv-decomp --mcp`: its `gui_connect`/`gui_*`
tools (18 of them) drive a running GUI session — analyses and mutations
hit the live controller, so dock state, rename overrides, and comments
stay in sync with what the analyst sees. Without a bridge the `gui_*`
tools fail cleanly. Aliases: `--mcp-bridge`, `--gui-bridge=PORT`.

---

## 9. Collaboration server (re-server)

`re-server` is a standalone collaboration sync daemon for `.reproj`
project files. It hosts one project database and serves the op-log sync
protocol implemented by `dc::CollabServer` (`include/dc/collab_server.hpp`,
`src/collab_server.cpp`) to any number of TCP clients.

### 9.1 Run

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

### 9.2 Protocol and wire compatibility

Line-delimited JSON, one object per `\n`-terminated line (max 1 MiB per
line). Client frames: `hello` (author + since watermark), `pull`, `push`,
`ops`, `ping`. Server replies: `welcome` (with `opsSince(since)` delta),
`ops` (pull response + broadcasts to other clients), `ack`, `pong`,
`error`.

`re-server` is wire-compatible with:

- `re-collab serve` / `re-collab sync` (`apps/re-collab`) — the CLI
  client used by `tests/check_collab.py` and `tests/check_re_server.py`.
- `dc::CollabClient` in libdc — the same class a future re-gui sync panel
  will use.

Ops are merged through `SyncEngine::merge/submit`, so conflict resolution
is the same deterministic LWW used by `.reops` file sync — no divergent
semantics between transports.

### 9.3 Persistence

- Project data: the hosted `PROJECT.reproj` SQLite db (client-pushed ops
  are applied to it).
- Op log: `PROJECT.reops` JSON-lines sidecar. The daemon loads it at
  startup (pre-server history is served to new clients) and rewrites it
  whenever the merged log grows, plus once on shutdown. Restarting the
  daemon on the same `.reproj` preserves the full log.

### 9.4 TLS

`--tls` enables TLS on the public listener via `apps/re-server/tls.cpp`:
**Windows Schannel** (zero new dependencies — `secur32`+`crypt32` are OS
libraries) or **OpenSSL** on other platforms when CMake's
`find_package(OpenSSL)` succeeded at configure time. The public
`--host`/`--port` socket terminates TLS and pipes plaintext to an inner
`CollabServer` bound to `127.0.0.1` on an ephemeral port, so the op-log
protocol inside TLS is byte-identical to plaintext mode.

- **Cert**: `--tls-cert FILE` — PKCS#12 bundle containing cert + private
  key works on every backend; on OpenSSL builds a PEM bundle
  (certificate, optional chain certs, private key — encrypted keys use
  `--tls-cert-password`) is also accepted. Generate a self-signed dev
  cert with openssl:
  ```
  openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem \
      -out cert.pem -days 365 -subj "/CN=localhost" \
      -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
      -addext "extendedKeyUsage=serverAuth"
  openssl pkcs12 -export -out server.pfx -inkey key.pem -in cert.pem -passout pass:
  ```
- **Clients**: `re-collab sync --tls` runs a loopback TLS relay (same
  backend as the server) so the plaintext-only `dc::CollabClient` can
  reach the TLS port. Server-cert validation uses the platform trust
  store (Windows trusted roots / OpenSSL default paths, honoring
  `SSL_CERT_FILE`/`SSL_CERT_DIR`) plus hostname check; `--tls-insecure`
  skips validation (still fully encrypted — for self-signed dev certs
  only).
- **Limitations**: Windows always has TLS (Schannel); other platforms
  have it only in OpenSSL-enabled builds — otherwise `--tls` fails
  loudly, never downgrades; TLS 1.2+; no client-cert auth; plaintext
  remains the default.

Without `--tls`, the transport is **plaintext TCP**: the default bind is
loopback-only and a non-loopback bind prints a loud `WARNING: …
PLAINTEXT TCP` banner. For remote plaintext use, keep `re-server` on
`127.0.0.1` behind a TLS-terminating proxy or SSH tunnel.

### 9.5 Filesystem notes (slow / network / 9p mounts)

The hosted `.reproj` is a SQLite db in WAL mode and the op log is a
`.reops` JSON-lines sidecar rewritten via tmp-file + rename. Both are
synchronous filesystem operations on every client push and every
`--save-ms` tick.

On filesystems where metadata or fsync round-trips are pathologically
slow — observed on WSL2 `/mnt/<drive>` (DrvFs/9p), where a single
`fsync`/`rename` can stall in uninterruptible kernel I/O for tens of
seconds — sync clients can appear to "hang" even though no code is
deadlocked. This is environmental, not a server bug:

- Prefer hosting the `.reproj` on a native filesystem (ext4 inside WSL,
  local NTFS paths accessed from Windows binaries).
- The sidecar write is snapshotted under the engine lock but performed
  after unlocking, so a slow `.reops` write cannot serialize client
  request handling; raise `--save-ms` to reduce write frequency if
  needed.
- Client-side `re-collab edit/sync/info` on the same slow mount has the
  same exposure (SQLite open/checkpoint + sidecar rewrite).

### 9.6 Not in this slice

- Conflict-resolution UI (ops carry `conflicted` flags; surfacing them in
  re-gui is a separate item).
- Private-Lumina-style function-metadata lookup server.
- Authentication / multi-project hosting (one `.reproj` per process).

---

## 10. Supported ISA

Decompilation backends (decode → lift → shared IR pipeline):

- **RV32IMC/RVC** — the primary path (ELF32 input, no flags). Base RV32I +
  compressed (RV32C/RVC) + M extension.
- **RV64** — `--image` ELF64 `EM_RISCV` images (LP64 descriptor; integer
  only — the F/D extension is rejected).
- **SLEIGH/plugin ISAs**: p-code coverage is a bounded subset (~60
  ops); `FLOAT_CEIL/FLOOR/ROUND`, `CPUI_*`, internal SSA ops
  (`MULTIEQUAL`/`CALLOTHER`/…), `with` dataflow, top-level `with`
  blocks, parameterized `macro name(args)` are unsupported. A
  compiled `.sla` file IS parsed (`libs/dc_sleigh/src/sla.cpp` —
  zlib inflate + packed element/symbol/space tables, verified
  against Ghidra's format) AND decoded end-to-end
  (`libs/dc_sleigh/src/sla_decode.cpp` — packed decision-tree
  instruction decode → mnemonic/operands → p-code → IR lift, all
  through `SlaBackend` on the `--sleigh` path). `.sla` p-code lift
  composes existing IR ops only — `CAST`/`SEGMENTOP`/`INSERT`/
  `ZPULL`/`SPULL` are handled; `CPOOLREF`/`NEW`/`CALLOTHER`/
  `FLOAT_CEIL`/`FLOOR`/`ROUND` and emission-directive ops remain
  honest diagnostics. Coverage is validated on a synthetic fixture —
  no real Ghidra-produced `.sla` is in the repo yet. ELF/NUL-
  containing spec files are still rejected with a named diagnostic.
  Plugin lift is bounded
  (no `dc::Expr`
  trees across the ABI — `OPAQUE` is the escape hatch).
- **x86-64** — `--image` ELF64 `EM_X86_64`, PE x64, Mach-O x86_64 slices,
  or `--raw --arch x64` (Zydis decode, EVEX/AVX-512 lift).
- **AArch64** — `--image` ELF64 `EM_AARCH64`, PE ARM64, Mach-O arm64

### Expanded profiles, VM bytecode slices & metrics

- **Firmware ISA profile catalog (`--profiles`, `--profile NAME`)**: 62 built-in
  profiles (4 native Tier-1: `rv32`, `rv64`, `x64`, `aarch64`; 58 Tier-2
  `--sleigh` profiles covering embedded/DSP, enterprise/legacy, retro/console,
  FPGA soft-cores, and niche targets). See [`FIRMWARE_PROFILES.md`](FIRMWARE_PROFILES.md).
- **VM / bytecode dispatch (`--vm <arch|auto>`)**: header-only decode, format,
  and IR lift slices for `ebpf`, `wasm`, `evm`, `jvm`, `dalvik`, `luavm`,
  `cil`, and `pyc` (CPython 3.11–3.13) via `include/dc/vm_dispatch.hpp`, with
  container auto-detection (`\x00asm`, `dex\n`, JVM `.class`, `.pyc` magic,
  ELF `EM_BPF`).
- **MCP VM tools**: `list_vm_targets` enumerates the 8 VM targets;
  `disassemble_vm` accepts `path` or `hex` (plus optional `arch`/`base`) and
  returns disassembly text plus lifted block/statement counts.
- **Per-function metrics (`include/dc/metrics.hpp`)**:
  `dc::computeFunctionMetrics(fn)` computes cyclomatic complexity (`E - N + 2`),
  block/edge/statement counts, direct/indirect/tail calls, switches, unresolved
  indirect jumps, syscalls, loads, stores, and returns;
  `dc::formatFunctionMetricsJson(...)` serializes results as JSON.
  slices, or `--raw --arch arm64` (ARMv8 decode/lift).
- **SLEIGH specs** — `--image --sleigh spec.sl` decodes/lifts any ISA
  described by a `.slaspec` file (with `.sinc` includes, `.cspec`
  calling conventions, and ~60 p-code ops mapped to IR — see
  `libs/dc_sleigh/include/dc/sleigh.hpp` for exact coverage).
- **Plugin backends** — `--image --raw --plugin x.dll --arch-id N`
  decodes/lifts ISAs provided by plugin DLLs (C ABI v1; bounded lift
  ops). Container formats can't select plugin archs.

RV32 detail:

- **Bitmanip**: Zba/Zbb/Zbs/Zbc/Zbkb/Zbkx/Zbp (incl. `xperm.n/b/h` —
  funct3=6 is unratified Zbp draft, decoded with draft mnemonics),
  Zicond, `slli.uw`/`add.uw`/`shNadd.uw`.
- **Atomics**: RV32A (`lr.w`/`sc.w`/all AMOs).
- **FP**: RV32F + RV32D (params, returns, `fcvt`, FMA, loads/stores).
- **Privileged**: Zicsr CSR ops, `ecall`/`ebreak`/`mret`/`sret`/`uret`/`wfi`/
  `fence.i` markers.
- **Not supported**: RV32 vector, compressed-FP, RV64-only forms on the
  ELF32 path, non-RISC-V architectures on the default path (custom ISAs
  go through `--image --plugin`/`--sleigh` instead).

## 11. Known limitations

What is still opaque or partial today:

- **x86-64 emulation**: x87/MMX state is not modeled (GDB stub reads
  return 0); `>64`-bit multiply/divide and high-byte register (`ah`…)
  forms are unsupported; **MVEX** (Xeon Phi) stays rejected — EVEX
  models all 32 vector lanes. Syscall/trap instructions stop the run.
- **AArch64 emulation**: 128-bit AdvSIMD/NEON is supported, but part of
  the vector/FP16 lane space is still opaque — several vector op groups,
  FP16 three-same forms, permute/indexed-insert variants, FP estimate
  ops, and wide (>128-bit) ops report "unsupported" and halt the run.
  Exclusive load/store pairs (`ldxr`/`stxr` family), CAS, and LSE
  atomics execute their memory access but there is **no reservation
  monitor** — single-hart semantics only, so `stxr` cannot genuinely
  fail and cross-hart exclusion is unmodeled. Watchpoints in emu
  sessions are RV32-only (image emus have no memory-access hooks);
  pc-breakpoints and reverse execution work on all four engines.
- **RV64**: decompiles through `--image` and emulates via `--unpack`,
  but has no `--emulate`/`--gdb` engine; ELF64 relocations are recorded,
  not applied.
- **ELF64 big-endian**, cross-file split-DWARF (`.dwo`/`.dwp` files on
  disk — in-image `.dwp`/`.dwo` sections and cu/tu indexes ARE
  resolved), PE Rich header /
  ARM64EC / reloc application, Mach-O `LC_UNIXTHREAD`/encryption/
  non-PTR_64 chained fixups: rejected or deferred.
- **`--image` reduced feature set**: `--load`/`--save`, `--search`,
  `--xrefs`/`--refs`, call-graph query flags, `--db-decompile` are
  ELF32-path only (see the `--image` flag row). `--trace`/`--replay`/
  `--rewind` work on `--image --emulate` for AArch64/x86-64/RV64 but
  are rejected on RV32 `--image` inputs.
- **PE/Mach-O metadata depth**: TLS callbacks, bound imports, and
  forwarded exports are recovered, but there is no reloc application
  and no PDB/CodeView *type* recovery beyond publics/procedures names
  and signatures (real-world PDB module streams are parsed for the
  function inventory).
- **GDB stub**: single client, no multi-thread awareness, no
  watchpoints beyond the implemented packet subset. Reverse
  execution (`bs`/`bc`/`qSupported` reverse packet) works over the
  emulator's undo trace (`Emulator::startTrace`/`rewind`); depth is
  bounded by the 4096-record ring. For native debug sessions use
  the emu-session `emuRewind`/`emuRewindTo` RPC methods (all four
  engines).
- Output remains pseudocode — see §4 for the recompilation caveats.

---

## 12. Troubleshooting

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

Exit codes: `0` success, `1` resolution/emulation failure, `2` usage or
input error.

---

## 13. Testing

`ctest --test-dir build-msvc` runs 290 tests: unit tests (`dc_tests`),
DWARF parser tests (`dc_dwarf_tests`), per-function end-to-end
decompilation checks, switch/jump-table fixtures, stripped-binary
discovery, call-graph queries, `--jobs` determinism, `--emulate`,
`--raw`, `--image` loader/emulator coverage, GDB-stub and RPC-daemon
checks, project save/load round-trips, signature/unpack/entropy/SARIF
CLI checks, SLEIGH spec/`.cspec`/p-code lift tests, plugin SDK
load/mutate/backend tests, debugger-backend and `--rpc` emu-session
checks, collab/`re-server` sync tests, the `mcp_server` session test
(incl. `gui_*` FakeGuiBridge coverage), and
per-architecture execution difftests (`rv32`/`rv64`/`arm64`/`x64`
`*_exec_difftest` — each engine checked against an independent
Unicorn-oracle run where available).

---

---

## Appendix: workflow recipes

### A. Decompile a single function from a RISC-V ELF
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

*This is the canonical user manual. Keep it in sync with `src/main.cpp`
usage text, `CMakeLists.txt` test targets, `apps/re-gui/README.md`,
`apps/re-server/README.md`, and the Roadmap section of
`docs/features/README.md`.*
