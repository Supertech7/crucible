# Build Plan: Interactive Disassembler, Decompiler, and Debugger

> [!IMPORTANT]
> **Incremental Evolution, Not a Rewrite.** This plan evolves the existing C++20 `riscv-decomp` engine at [F:\Projects\decompiler](file:///F:/Projects/decompiler) (~31.2k LOC core, 148 passing CTests, differential verification harness, DWARF4/5, RV32IMAFDC+Z* emulator, project persistence, MCP server, and VS Code client) into a full multi-architecture **Interactive Disassembler, Decompiler, and Debugger** benchmarked against [Ghidra_Features.md](file:///F:/Projects/decompiler/Features/Ghidra_Features.md), [IDA_Pro_Features.md](file:///F:/Projects/decompiler/Features/IDA_Pro_Features.md), [IDA9.5_README.md](file:///F:/Projects/decompiler/Features/IDA9.5_README.md), and [GHIDRA_GAP_ANALYSIS.md](file:///F:/Projects/decompiler/Features/GHIDRA_GAP_ANALYSIS.md). Every phase keeps the existing 148-test suite and differential verifier green.

---

## 1. Baseline Assessment & Structural Bottlenecks

### Current Asset Inventory (`F:\Projects\decompiler`)

| Component | Current File(s) | Current LOC | Status & Reusable Value |
| :--- | :--- | ---: | :--- |
| Optimization & Analysis | [passes.cpp](file:///F:/Projects/decompiler/src/passes.cpp) | 10,402 | Rich RV32 passes (SSA prop, forwarding, CSE, switch recovery, ParamID, const-seq, bitfields, symbolic call folding). **Needs decomposition.** |
| Structurer & C Emitter | [emit.cpp](file:///F:/Projects/decompiler/src/emit.cpp) | 8,159 | Dominators, loops, `if`/`else`/`while`/`for`/`switch`, typed C emission. **Needs token spans + iterative structuring.** |
| CLI & Pipeline Driver | [main.cpp](file:///F:/Projects/decompiler/src/main.cpp) | 2,988 | CLI, call graph, `--search`, heuristics, in-process MCP session cache. **Needs split into `libdc` API + thin CLI.** |
| Debug Info | [dwarf.cpp](file:///F:/Projects/decompiler/src/dwarf.cpp) | 2,133 | Solid DWARF2–5 info/line/loclists/rnglists parser. Reusable foundation alongside new PDB parser. |
| Decoder & Lifter | [riscv.cpp](file:///F:/Projects/decompiler/src/riscv.cpp) | 1,767 | Full RV32I+M+A+C+F+D+Zba/b/s/bc/bkb/bkx+Zicsr+Zicond. Blueprint for `IArchBackend`. |
| Typed IR Core | [ir.cpp](file:///F:/Projects/decompiler/src/ir.cpp), [ir.hpp](file:///F:/Projects/decompiler/include/dc/ir.hpp) | 1,981 | Immutable expression trees + algebraic folder + IEEE-754 helpers. **Needs 64-bit, hash-consing, bit-widths, flags.** |
| AI / Agentic Interface | [mcp.cpp](file:///F:/Projects/decompiler/src/mcp.cpp) | 1,206 | Working JSON-RPC 2.0 stdio MCP server (16+ tools). Ahead of schedule—needs wiring to live DB & debugger. |
| Emulator | [interp.cpp](file:///F:/Projects/decompiler/src/interp.cpp) | 1,044 | Independent RV32 concrete interpreter (`Sim`, `MemAccess`, `Emulator`). Seed for debug/trace emulator backend. |
| CFG & Discovery | [cfg.cpp](file:///F:/Projects/decompiler/src/cfg.cpp) | 914 | Recursive descent + stripped linear sweep. Seed for background auto-analysis queue. |
| Binary Loader | [elf.cpp](file:///F:/Projects/decompiler/src/elf.cpp) | 873 | ELF32 + raw blob loader, dynamic relocs, PLT/GOT, strings. **Needs abstraction to 64-bit `BinaryImage`.** |
| Project Persistence | [project.cpp](file:///F:/Projects/decompiler/src/project.cpp) | 531 | Versioned binary `.dcproj` snapshot. **Needs transactional DB with undo/redo.** |
| SSA Builder | [ssa.cpp](file:///F:/Projects/decompiler/src/ssa.cpp) | 338 | Clean φ-node & use-def builder. Needs incremental re-SSA support. |
| IDE Frontend | [extension.js](file:///F:/Projects/decompiler/vscode/extension.js) | 309 | Thin VS Code client shelling out per CLI call. Upgrade to persistent RPC client alongside native Qt 6 GUI. |

### Six Architectural Constraints to Resolve Upfront

1. **32-Bit & RISC-V Lock-In**: [ir.hpp](file:///F:/Projects/decompiler/include/dc/ir.hpp) and [elf.hpp](file:///F:/Projects/decompiler/include/dc/elf.hpp) hardcode `uint32_t` addresses, `wrap32()`, and `rv::A0`/`rv::SP`/`rv::RA` register IDs directly across passes and emission.
2. **Monolithic Translation Units**: `passes.cpp` (10.4k LOC), `emit.cpp` (8.2k LOC), and `main.cpp` (3.0k LOC) create long compile times and tight coupling (flagged in [CODE_REVIEW_SUGGESTIONS.txt](file:///F:/Projects/decompiler/CODE_REVIEW_SUGGESTIONS.txt)).
3. **IR Expressiveness & Allocation Overhead**: `Expr` lacks hash-consing (making `sameExpr`/`isPure` O(n) tree walks), arbitrary bit-width types (`i1`–`i128`, `v128`/`v256`), sub-register `Extract`/`Concat`, CPU flag semantics (needed for x86/ARM), and instruction-address provenance on every IR node.
4. **No Interactive Program Database**: Disassembly exists only transiently inside `BasicBlock::disasm`, and `emitFunction` returns a plain `std::string`. Interactive RE requires a persistent byte/item map (`Code`/`Data`/`Struct`/`String`/`Unexplored`), global XREF graph, comments, byte patches, undo/redo transactions, and bidirectional **C-token ↔ instruction-address** maps.
5. **Batch Emulator vs. Interactive Debugger**: [interp.hpp](file:///F:/Projects/decompiler/include/dc/interp.hpp) executes a function to completion (`Emulator::run`) without breakpoints, watchpoints, stepping, external target connectors (GDB RSP / LLDB / DbgEng), or time-travel trace capture.
6. **Decompiler Depth Gaps**: Per [GHIDRA_GAP_ANALYSIS.md](file:///F:/Projects/decompiler/Features/GHIDRA_GAP_ANALYSIS.md), real-world C/C++ binaries require a full `TypeFactory` lattice, iterative rewrite-rule pools + re-SSA, IR path emulation for computed jump tables/indirect calls, iterative region-collapse structuring with `TraceDAG`, PDB/C++/Rust/Go/Swift analyzers, and deobfuscation.

---

## 2. Target System Architecture

```mermaid
flowchart TD
    subgraph Inputs["Binary Inputs & External Targets"]
        BIN["Executables & Firmware (ELF32/64, PE/PE+, Mach-O, Raw, Archives)"]
        DBGINFO["Debug Symbols & Headers (DWARF2-5, PDB, C Headers, Type Libs)"]
        LIVE["Live Targets (Local OS, gdbserver, QEMU, LLDB, DbgEng, JTAG)"]
    end

    subgraph Engine["Core Native C++20 Engine (libdc)"]
        LOAD["dc_loader (BinaryImage, Relocs, VFS, Patch Overlay)"]
        ARCH["dc_arch (IArchBackend: RV32/64, x86/64, ARM/AArch64, SLEIGH Adapter)"]
        DB["dc_db (Transactional SQLite/WAL Program DB, Undo/Redo, XREFs, Types)"]
        DISASM["dc_disasm (Auto-Analysis Queue, Recursive Descent, Assembler/Patcher)"]
        IR["dc_ir (Hash-Consed Multi-Width IR v2, SSA, Provenance)"]
        ANAL["dc_analysis (RulePool, Type Lattice, Path Emulation, FID/BSim, Deobf)"]
        DEC["dc_decompile (Iterative Structurer + TraceDAG, Token-Mapped Emitter)"]
        DBG["dc_debug (IDebuggerBackend, IR/ISA Emulator, GDB RSP, Trace Recorder)"]
    end

    subgraph Surfaces["Interactive UI, Automation & AI Surfaces"]
        QT["Native Qt 6 Desktop UI (Listing, CFG, Decompiler, Hex, Debugger, Graphs)"]
        VSC["VS Code Extension (Upgraded Persistent RPC Client)"]
        PY["Python 3 SDK & Headless CLI (pyre / libdc / SARIF / CI Pipelines)"]
        MCP["MCP & AI Assist Server (Live DB + Debugger Tooling)"]
    end

    BIN --> LOAD
    DBGINFO --> DB
    LOAD --> DB
    LOAD --> ARCH
    ARCH --> DISASM
    ARCH --> IR
    DISASM <--> DB
    IR --> ANAL
    ANAL <--> DB
    ANAL --> DEC
    DEC --> DB
    LIVE <--> DBG
    ARCH --> DBG
    DBG <--> DB

    DB <--> QT
    DBG <--> QT
    DB <--> VSC
    DB <--> PY
    DB <--> MCP
    DBG <--> MCP
```

### Target Repository & CMake Library Layout

> **Layout decision (confirmed): hybrid.** Existing Phase-0/1 code stays in
> `src/` + `include/dc/` (the de-facto `dc_core`/`dc_loader`/`dc_db`/
> `dc_disasm`/`dc_decompile`/`dc_rpc` equivalents — a full `libs/` rename
> was judged churn without functional payoff). **New** Phase-2+
> libraries (arch backends, sleigh bridge, debugger, GUI-adjacent libs)
> go under `libs/dc_*/` as shown below. `apps/` is adopted when the GUI
> lands (Phase 4); the CLI stays at repo root.

```text
F:\Projects\decompiler\
├── CMakeLists.txt
├── libs/
│   ├── dc_core/        # Addr (uint64_t), Result<T>, BitWidth, logging, thread pool
│   ├── dc_loader/      # BinaryImage, ELF32/64, PE/PE+, Mach-O, Raw/IHex/SRec, VFS
│   ├── dc_arch/        # IArchBackend, RegisterInfo, CallingConv, rv32/64, x86/64, arm/arm64, sleigh
│   ├── dc_ir/          # Hash-consed ExprArena, IR v2 ops/flags/SIMD, SSA, provenance
│   ├── dc_db/          # Persistent .reproj SQLite/WAL DB, UndoManager, XrefIndex, TypeFactory, Symbols
│   ├── dc_disasm/      # Byte/Item classifier, AutoAnalyzer worklist, Assembler, Search, Entropy
│   ├── dc_analysis/    # Modular passes (forwarding, CSE, switches, path emu, types, FID/BSim, deobf)
│   ├── dc_decompile/   # Iterative CollapseStructure + TraceDAG, EmitDocument + TokenSpan, C/HTML export
│   ├── dc_debug/       # IDebuggerBackend, IR/ISA Emulator, GDB RSP, LLDB, DbgEng, TraceStore
│   ├── dc_lang/        # DWARF2-5, PDB, C header parser, Demanglers (Itanium/MSVC/Rust/Swift), RTTI/Go
│   └── dc_rpc/         # In-process & socket JSON-RPC service, MCP server, DAP adapter
├── apps/
│   ├── re-cli/         # Thin CLI & headless batch runner (backward-compatible flags with riscv-decomp)
│   ├── re-gui/         # Native Qt 6 interactive workstation (CodeBrowser + Debugger UI)
│   └── re-server/      # Optional multi-user sync / private metadata server (Phase 7)
├── bindings/
│   └── python/         # pybind11/nanobind Domain API (pyre) + embedded REPL
├── vscode/             # Upgraded VS Code extension speaking persistent JSON-RPC
└── tests/              # Unit (per-lib), Golden IR, Differential (multi-arch), Fuzzers, UI/Debugger e2e
```

---

## 3. Phased Build Roadmap

```mermaid
flowchart LR
    P0["Phase 0\nCore Refactor & IR v2\n(Wks 1-4)"] --> P1["Phase 1\nProgram DB & Disassembler\n(Wks 5-9)"]
    P1 --> P2["Phase 2\nMulti-Arch Backends\n(Wks 10-16)"]
    P1 --> P4["Phase 4\nQt 6 & VS Code UI\n(Wks 25-32)"]
    P2 --> P3["Phase 3\nNext-Gen Decompiler\n(Wks 17-24)"]
    P2 --> P5["Phase 5\nDebugger & Traces\n(Wks 33-40)"]
    P3 --> P4
    P3 --> P6["Phase 6\nFID, BSim, Diff & Deobf\n(Wks 41-46)"]
    P5 --> P4
    P4 --> P7["Phase 7\nPython SDK, MCP & Collab\n(Wks 47-52)"]
    P6 --> P7
```

---

### Phase 0: Modularization, 64-Bit Core Refactor & IR v2 Foundation (Weeks 1–4)

**Goal:** Eliminate architectural debt before adding new loaders, architectures, or UI surfaces while keeping 100% of existing 148 tests green.

#### Workstreams & Deliverables
1. **Decompose Monoliths & Establish CMake Targets**
   - Split [passes.cpp](file:///F:/Projects/decompiler/src/passes.cpp) into focused units under `libs/dc_analysis/`: `liveness.cpp`, `ssa_prop.cpp`, `store_forward.cpp`, `cse.cpp`, `frame_recovery.cpp`, `switch_recovery.cpp`, `call_analysis.cpp`, `type_inference.cpp`, `struct_bitfield.cpp`, `const_fold.cpp`, `reg_split.cpp`.
   - Split [emit.cpp](file:///F:/Projects/decompiler/src/emit.cpp) into `dominators.cpp`, `loops.cpp`, `structurer.cpp`, `type_printer.cpp`, `c_emitter.cpp`.
   - Split [main.cpp](file:///F:/Projects/decompiler/src/main.cpp) into `cli.cpp`, `callgraph.cpp`, `heuristics.cpp`, `search.cpp`, `output.cpp` (resolving [CODE_REVIEW_SUGGESTIONS.txt](file:///F:/Projects/decompiler/CODE_REVIEW_SUGGESTIONS.txt) §1.1).
   - Introduce `dc::Result<T, Error>` across all public APIs and fix `std::from_chars` / CTest property hygiene (§1.3, §9.2, §10.1).
2. **64-Bit Address & Architecture-Agnostic Register Model**
   - Introduce `using Addr = uint64_t;` and `uint8_t addrBits` (`32` or `64`) throughout `BinaryImage`, `BasicBlock`, `Terminator`, `Function`, and `ProjectData`.
   - Replace hardcoded `rv::*` queries in `passes`/`emit` with an injected `const ArchInfo&` + `const CallingConv&` descriptor (stack pointer ID, frame pointer ID, return address ID, caller/callee-saved sets, integer/FP arg registers, return registers, register aliasing table e.g. `eax` ↔ `rax`).
3. **IR v2 + Hash-Consed `ExprArena`**
   - Replace ad-hoc `std::shared_ptr<const Expr>` allocations with a per-function hash-consed `ExprArena` storing cached `isPure`, `bitWidth`, and `readMask`. `sameExpr(a, b)` becomes O(1) pointer equality (§2.1–2.3).
   - Add explicit bit-width (`uint16_t bits`: `1, 8, 16, 32, 64, 128, 256`), `Extract(expr, loBit, width)`, `Concat(hi, lo)`, `ZeroExt`, `SignExt`, `Intrinsic(id, args...)` (for SIMD/barriers/atomics), and explicit condition-flag ops (`CarryAdd`, `OverflowSub`, etc.) so x86/ARM lifters do not need hacks.
   - Attach `Addr insnAddr` provenance to every `Stmt`, `Terminator`, and lifted `Expr`.
4. **Bidirectional Token Mapping (`EmitDocument`)**
   - Change emission output from bare `std::string` to `EmitDocument { std::string text; std::vector<TokenSpan> spans; }` where each `TokenSpan` records `(line, colStart, colEnd, kind, insnAddr, symbolId, varId, typeId)`. Plain CLI mode simply prints `doc.text`.

#### Exit Gate
- All 148 existing CTests + `differential` test pass with zero regression.
- New pass-level unit tests (`dc_ir_tests`, `dc_analysis_tests`) and golden IR snapshots added.
- AddressSanitizer / UBSan clean across the entire test suite; measurable ≥3× speedup on expression folding benchmarks.

---

### Phase 1: Persistent Interactive Program Database & Core Disassembler Engine (Weeks 5–9)

**Goal:** Build the persistent, transactional "single source of truth" (`dc_db`) and interactive disassembler (`dc_disasm`) comparable to IDA's IDB and Ghidra's Program Database.

#### Workstreams & Deliverables
1. **Binary Loader Abstraction (`dc_loader`)**
   - Replace `ElfFile` with `BinaryImage` supporting multiple address spaces (`RAM`, `Overlay`, `External`), segments/sections (`R`/`W`/`X`/NOBITS/file-backed), relocations, imports/exports, entry points, and full-image SHA-256 + per-section fingerprint.
   - Implement loaders:
     - **ELF32 & ELF64** (upgrading [elf.cpp](file:///F:/Projects/decompiler/src/elf.cpp); add `ET_REL` object relocation support, `.eh_frame`/`.ARM.exidx` unwind table extraction, headerless program-header-only ELF support).
     - **PE / PE+** (DOS/COFF/Optional headers, sections, Import/Export/Delay-Import tables, Base Relocations, `.pdata` exception function tables, Rich header, CodeView PDB GUID extraction).
     - **Mach-O** (32/64-bit, Fat/Universal slice picker, `LC_SEGMENT*`, `LC_SYMTAB`, `LC_DYLD_INFO`/`LC_DYLD_CHAINED_FIXUPS`, `LC_FUNCTION_STARTS`).
     - **Firmware & Raw Formats**: Raw binary with base/endianness/ISA, **Intel HEX**, **Motorola S-Record**.
2. **Transactional Program Database (`dc_db` — `.reproj`)**
   - Embed **SQLite3** (amalgamation, WAL mode, zero external runtime deps) with an in-memory indexed cache for hot lookups:
     - `segments`, `byte_patches` (copy-on-write patch layer preserving original bytes for instant revert and patched binary export).
     - `items` (interval tree / B-tree mapping every `Addr` to `Code(len)`, `Data(typeId, count)`, `String(encoding)`, or `Unexplored`).
     - `functions` (entry, non-contiguous chunks/tails, frame info, prototype, flags like `noreturn`/`thunk`/`library`).
     - `symbols` (functions, globals, local labels, namespaces/classes, demangled display names, source priority: `User > Debug > Sig > Auto`).
     - `xrefs` (indexed bidirectional table: `from_addr`, `to_addr`, `kind ∈ {Call, Jump, CondJump, DataRead, DataWrite, DataOffset, TailCall}`).
     - `comments` (`Pre`, `Post`, `EOL`, `Repeatable`, `FunctionHeader`), `bookmarks`, `types` (serialized `TypeFactory`).
     - `undo_log` (command-pattern forward/reverse deltas grouped into atomic user transactions — unlimited undo/redo across sessions).
   - Provide an importer for legacy `.dcproj` files from [project.cpp](file:///F:/Projects/decompiler/src/project.cpp).
3. **Interactive Disassembler & Auto-Analysis Engine (`dc_disasm`)**
   - **Priority Auto-Analysis Queue** (runs asynchronously on worker threads with progress & cancellation):
     1. Entry points, exports, unwind tables (`.eh_frame`, `.pdata`, `LC_FUNCTION_STARTS`), and symbol tables seed `Code`.
     2. Recursive descent disassembly builds basic blocks, populates `xrefs`, and discovers jump tables & indirect targets.
     3. Prologue-pattern & alignment-gap scanner discovers unreferenced functions in stripped binaries.
     4. String scanner (ASCII, UTF-8, UTF-16LE/BE, length-prefixed) & sliding-window Shannon entropy calculator (for packed/encrypted detection).
   - **Interactive Edits & Incremental Invalidation**:
     - `makeCode(addr)`, `makeData(addr, type)`, `undefine(addr, len)`, `createFunction(addr)`, `setFunctionEnd`, `rename`, `retype`, `setComment`, `addManualXref`.
     - **Dependency Invalidator**: editing a function signature or global type marks only its callers/callees/referencing functions dirty in the decompiler cache.
   - **In-Place Assembler & Binary Patching**:
     - Single-instruction and multi-line assembly patching (Ghidra 12.2 parity), NOP-padding helper, byte-level hex patching, and **Export Patched Binary** (ELF/PE/Mach-O/Raw).
   - **Search & Graph Queries**:
     - Upgrade `--search` to support byte/wildcard patterns, regex over strings/disasm, scalar immediates, instruction-mnemonic sequences, and **Pathfinder** (multi-waypoint BFS/DFS call-path & XREF-path finder from IDA 9.5).

#### Exit Gate
- Load real stripped & unstripped ELF32, ELF64, PE64, Mach-O, and Raw firmware fixtures into `.reproj`, reopen instantaneously (<100 ms), undo/redo 100 mixed edits cleanly, and verify patched-binary round-trip execution.
- Fuzz `dc_loader` parsers (ELF/PE/Mach-O) with libFuzzer + ASan for 10M+ inputs with zero crashes.

---

### Phase 2: Multi-Architecture Lifting Framework (Weeks 10–16)

**Goal:** Deliver production-quality disassembly and IR v2 lifting across the core mainstream architectures, plus an extensible path to embedded/exotic ISAs.

#### Workstreams & Deliverables
1. **`IArchBackend` Plugin Interface (`dc_arch`)**
   - Uniform contract: `decode(bytes, addr)`, `formatInsn(insn, symResolver)`, `lift(insn, irBuilder)`, `assemble(asmText, addr)` (optional per backend), `callingConventions()`, `prologuePatterns()`, `registerFile()`, `evalStep(...)` (optional native step hook or fallback to IR emulator).
2. **Tier-1 Native Backends (Fast, Hand-Tuned, Zero-Dependency or Clean Table-Driven)**
   - **RISC-V 32 & 64 (`rv32`, `rv64`)**: Port [riscv.cpp](file:///F:/Projects/decompiler/src/riscv.cpp) to `IArchBackend`, extend to RV64I/M/A/F/D/C (`ld`/`sd`/`addw`/`sllw`/etc.) and LP64D ABI.
   - **x86 & x86-64 (`x86`, `x86_64`)**:
     - Full legacy/REX/VEX/EVEX decoder (or integrate Zydis/table-driven decoder + Keystone/minimal encoder for patching) covering GPR, x87, SSE/AVX/AVX2 (and core AVX-512 paired ops per IDA 9.5), string ops (`rep movs`/`scas`), and RIP-relative addressing.
     - **Lazy Flag Lifting**: lift `cmp`/`test`/`add`/`sub` flags as explicit `i1` virtual registers (`CF`, `ZF`, `SF`, `OF`, `PF`) paired with a fast dead-flag + flag-fusion pass (`sub; jge` → `a >= b` before full SSA) so x86 IR stays compact.
     - Calling conventions: System V AMD64, Microsoft x64 (shadow space + XMM args), x86 `cdecl`, `stdcall`, `fastcall`, `thiscall`.
   - **ARM32 / Thumb-2 & AArch64 (`arm`, `thumb`, `aarch64`)**:
     - ARMv7/Thumb-2 (including `IT` predicated blocks, `ldm`/`stm` frame save/restore, PC-relative literal pools, interworking `bx`/`blx`) and ARMv8/v9 AArch64 (`stp`/`ldp`, `adrp`+`add`/`ldr` page-relative addressing, PAC/BTI strip/ignore, NEON core ops).
     - Calling conventions: AAPCS32 (soft/hard-float), AAPCS64 (Linux & Apple Darwin variadic stack rules).
3. **Tier-2 Extensible ISA Bridge (SLEIGH-to-IR v2 Adapter)**
   - Build a clean adapter (`libs/dc_arch/sleigh_bridge/`) wrapping Ghidra's Apache-2.0 **libsla** C++ library (compiled cleanly with CMake, zero JVM dependency) that translates SLEIGH P-code ops directly into IR v2!
   - *Strategic payoff:* instantly unlocks 30+ additional architectures (MIPS32/64/R6, PowerPC32/64, TriCore, Hexagon, Xtensa, AVR, 8051, MSP430, M68k, Z80, eBPF, Dalvik, WebAssembly) using community/Ghidra `.sla` specs while keeping native C++ speed and polish for RV32/64, x86/64, and ARM/AArch64.

#### Exit Gate
- Multi-arch differential test matrix: compile a shared C benchmark corpus (control flow, structs, switches, FP, bitfields, varargs, recursion) with `clang`/`gcc` for RV32, RV64, x86-64, and AArch64, decompile, recompile, and verify identical outputs via native execution / QEMU user-mode.
- SLEIGH adapter validated on MIPS32 & PowerPC32 ELF fixtures.

---

### Phase 3: Next-Generation Decompiler Core (Weeks 17–24)

**Goal:** Close every major technical gap identified in [GHIDRA_GAP_ANALYSIS.md](file:///F:/Projects/decompiler/Features/GHIDRA_GAP_ANALYSIS.md) and reach parity with modern Hex-Rays / Ghidra decompilation quality.

#### Workstreams & Deliverables
1. **Unified Type System & Data Type Manager (`TypeFactory`)**
   - Full algebraic type representation: primitives (`bool`, signed/unsigned 8–128, `float`/`double`/`long double`), pointers (with address space & pointee), arrays, `struct` (with alignment, padding, nested structs, and bitfields), `union`, `enum`, `typedef`, `function_proto` (calling conv, varargs, `noreturn`, hidden `sret`/`this` params).
   - **C11 Header Parser** (recursive-descent C declaration parser or optional libclang driver) to import `.h` files and ship prebuilt standard type archives (`.retypes` for POSIX, libc, Win32, Linux kernel/syscalls, macOS SDK).
   - **Constraint-Based Type Inference Lattice** (replacing scalar-only `ScalarTy`):
     - Per-opcode type propagation rules (`TypeOp` table, modeled on Ghidra `typeop.cc`), pointer-arithmetic (`PTRADD`/`PTRSUB`) field resolution, recursive struct/array member inference from access patterns across callers and callees, and interactive **Auto-Create Struct from Variable Offsets** + **Split/Merge Variable**.
2. **Modular Rewrite-Rule Pool & Iterative Re-SSA**
   - Refactor ad-hoc folds into a priority worklist **`RulePool`** (clean, composable rules: arithmetic/boolean algebra, sub-register narrowing, division/modulo by magic multiplicative inverse, 64-bit split-register pair recovery on 32-bit targets, string/memory intrinsic recovery `memcpy`/`memset`/`strlen`, dead-flag collapse, condition simplification).
   - Support **incremental Re-SSA (`heritage` passes)** for both registers and stack/memory slots so newly discovered pointers, narrowed variables, and folded constants trigger deeper simplifications in later rounds.
3. **IR Path Emulation for Jump Tables & Indirect Calls**
   - Implement `IrPathEmulator` (porting Ghidra's `EmulateFunction::emulatePath` onto IR v2): slice backward from an indirect jump/call (`BRANCHIND`/`CALLIND`) through dominating `CondJump` guard ranges (`GuardRecord`), handle non-contiguous proven sets and multi-path merges (`PathMeld`), evaluate each candidate index against read-only `BinaryImage` memory, and recover full switch tables, PIC offset tables, and vtable/function-pointer dispatch targets.
4. **Iterative Control-Flow Structuring & `TraceDAG`**
   - Replace the single-pass `Structurer` in [emit.cpp](file:///F:/Projects/decompiler/src/emit.cpp) with Ghidra-style iterative **`CollapseStructure`** (innermost-loop-first local region reductions: `BlockIf`, `BlockIfElse`, `BlockWhileDo`, `BlockDoWhile`, `BlockFor`, `BlockSwitch`, `BlockInfLoop`, `ConditionalJoin` split-condition merging).
   - Add **`TraceDAG` bad-edge selector** so irreducible CFGs and complex multi-exit loops emit the minimal, most readable set of `goto`s instead of bailing to flat form.
5. **Debug Info & Higher-Level Language Analyzers (`dc_lang`)**
   - **DWARF Upgrade**: inlined function instances (`DW_TAG_inlined_subroutine`), per-statement line-number mapping into `EmitDocument`, split-DWARF (`.dwo`/`.dwp`), bitfield and C++ class inheritance/method DIEs.
   - **Windows PDB Parser**: native MSF stream reader + TPI/IPI type streams + DBI symbols/lines + optional Microsoft/custom Symbol Server downloader.
   - **Demanglers & Language Analyzers**:
     - Native demanglers for **Itanium C++**, **MSVC**, **Rust (legacy + `v0`)**, and **Swift 6**.
     - **C++**: RTTI (`type_info` / MSVC `RTTICompleteObjectLocator`) and vtable/constructor/virtual-call devirtualization.
     - **Go**: `pclntab` function/file/line recovery, `moduledata` type recovery (resilient to stripped/obfuscated metadata per IDA 9.5), Go ABI register calling convention, slice/string (`{ptr, len}`) rendering.
     - **Rust**: toolchain fingerprinting, length-prefixed string slice recovery, `Option`/`Result` tagged-enum awareness.
     - **Firmware/Platform Helpers (modular plugins)**: UEFI protocol GUID database & caller typing; Mach-O Objective-C selector/classlist & Apple `kalloc_type` metadata hooks.

#### Exit Gate
- Decompile real open-source C/C++/Rust/Go binaries (e.g. `busybox`, `sqlite3`, `zlib`, `openssl` objects across x86-64/ARM64/RV32/RV64) with clean structured C, recovered structs/switches/vtables, and zero crashes or OOM on binaries up to 50 MB.
- Recompile-and-verify differential pass rate ≥95% on the expanded multi-arch test corpus.

---

### Phase 4: Interactive Desktop Workstation & IDE Frontend (Weeks 25–32)

**Goal:** Deliver a fast, ergonomic, IDA/Ghidra-caliber interactive reverse engineering UI with sub-50 ms interaction latency and full static-dynamic view synchronization.

#### Workstreams & Deliverables
1. **Engine Session & Event Bus (`WorkspaceController`)**
   - Reactive C++ controller wrapping `dc_db`, `dc_disasm`, `dc_decompile`, and `dc_debug` with pub/sub notifications (`CursorChanged`, `SymbolRenamed`, `TypeChanged`, `FunctionInvalidated`, `BytesPatched`, `DebugStateChanged`).
   - Background worker pool with cancellation tokens so moving the cursor immediately reprioritizes decompilation of the focused function without blocking the UI thread.
2. **Native Qt 6 Desktop Application (`apps/re-gui`, Qt 6.8+ LTS / Widgets + Custom QPainter)**
   - **Dockable Multi-View Workspace** (persisted layouts: *Static Analysis*, *Debugging*, *Diffing*):
     - **Linear Disassembly View**: virtualized 64-bit address viewport (handles 10M+ lines smoothly), opcode bytes, mnemonics, syntax-colored operands, XREF summaries, inline comments, collapsible data/struct/array blocks, and top **Navigation/Entropy Overview Bar**.
     - **Interactive Decompiler View**: renders `EmitDocument` with syntax highlighting, bidirectional highlight sync with Disassembly & CFG, and hotkey editing (`N` rename, `Y` set type, `;` comment, `X` view XREFs, `Tab`/`F5` toggle disasm ↔ pseudocode, right-click *Create Struct*, *Split Variable*, *Hide Casts*, *Export Function + Callees to C*).
     - **Interactive CFG (Function Graph) View**: custom hardware-accelerated `QGraphicsView` with Sugiyama hierarchical layout & orthogonal edge routing, true/false/unconditional/back-edge colors, block grouping/notes, and interactive minimap.
     - **Call Graph, Xrefs Graph & Pathfinder**: interactive caller/callee trees and visual multi-waypoint call-path explorer (IDA 9.5 Pathfinder).
     - **Hex / Byte Viewer**: synchronized cursor, inline byte editing with dirty-patch highlights, structure overlay inspector, and selection entropy/hash/decoder sidebar (mini-CyberChef transforms: XOR, Base64, AES/CRC, endian swap).
     - **Navigation & Inventory Panels**: Functions, Imports, Exports, Strings, Segments, Data Types / Struct Editor, Bookmarks, Problems/Warnings, Search Results, and fuzzy **Jump Anywhere (`Ctrl+G`)** + Quick Filter everywhere.
     - **Export Renderers**: Recursive C project export, **HTML annotated listing export**, Graphviz DOT, and SARIF.
3. **Upgraded VS Code Extension (`vscode/`)**
   - Migrate [extension.js](file:///F:/Projects/decompiler/vscode/extension.js) from per-command CLI spawning to a persistent `re-cli --rpc` stdio/socket daemon sharing the live `.reproj` session, adding synchronized Disassembly/Decompiler webviews, XREF navigation, inline rename/retype, and DAP debug integration.

#### Exit Gate
- Open a 20 MB stripped binary in `re-gui`: initial UI interactive in <2 s (background auto-analysis streaming), scroll Disassembly at 60 FPS, rename/retype a variable in Decompiler with synchronized re-render in <100 ms.
- Automated Qt UI smoke tests (`QTest`) covering open, navigate, rename, retype, patch, undo/redo, save/reopen, and CFG layout.

---

### Phase 5: Integrated Debugger, Multi-Arch Emulator & Time-Travel Traces (Weeks 33–40)

**Goal:** Unify static and dynamic analysis with live multi-target debugging, cross-architecture emulation, and Ghidra-style time-travel trace recording.

#### Workstreams & Deliverables
1. **`IDebuggerBackend` Unified Interface (`dc_debug`)**
   - Operations: `launch`, `attach`, `detach`, `kill`, `continueExec`, `pause`, `stepInto`, `stepOver`, `stepOut`, `reverseStep`, `reverseContinue` (when supported), `setBreakpoint(SW/HW/cond)`, `setWatchpoint(R/W/RW)`, `readRegs`/`writeReg`, `readMem`/`writeMem`, `threads`, `modules`, `unwindStack`, `evalExpr`.
2. **Backend 1: Built-In Interactive IR / Machine Emulator (Time-Travel Native)**
   - Evolve [interp.cpp](file:///F:/Projects/decompiler/src/interp.cpp) into a multi-architecture **IR v2 Emulator** (with fast native-step paths for RV32/64 and optional JIT hot-block compilation later, inspired by Ghidra's `JitPcodeEmulator`).
   - Features: copy-on-write 4 KiB memory pages for **instant state snapshots and O(1) reverse stepping**, software/memory breakpoints & watchpoints, pluggable OS syscall & libc stubs (e.g. `malloc`, `memcpy`, `strcmp`, Win32/POSIX stubs), and UI **"Emulate Function / Emulate Selection"** to unpack/decode strings or explore unreached branches safely without host execution.
3. **Backend 2: GDB Remote Serial Protocol (RSP) & LLDB Connector**
   - Clean C++20 async RSP client (`qSupported`, `vCont`, `g`/`G`, `m`/`M`, `Z0`–`Z4`, `qXfer:features:read`, `qXfer:libraries:read`, multi-thread `Hg`/`Hc`, non-stop/all-stop modes).
   - Connects seamlessly to `gdbserver`, QEMU system/user mode, OpenOCD/JTAG embedded probes, and `lldb-server` (Linux/macOS/Android/iOS/firmware).
   - Hardened framing & bounds checks on remote protocol parsing (per IDA 9.5 security hardening).
4. **Backend 3: Local Native OS Debuggers**
   - **Windows**: Win32 Debug API + `DbgEng` (`IDebugClient`/`IDebugControl`) connector (also enabling local kernel/VM dump & WinDbg workflows).
   - **Linux**: `ptrace` backend (or local `gdbserver`/`lldb-server` auto-spawned helper for clean isolation).
5. **Trace Recording & Static-Dynamic Synchronization (`.retrace`)**
   - **Module Rebase Mapper**: automatically maps live ASLR module base addresses to static `BinaryImage` segments so the live `PC` synchronizes the **Disassembly, CFG, and Decompiler** views simultaneously.
   - **Trace Store (`.retrace`)**: records delta snapshots (PC, changed registers, dirty memory slices, module loads, thread switches) during stepping or trace-recording runs, plus importers for **Tenet / Tenet++** and QEMU instruction logs.
   - **Debugger UI Panels**: Registers (with diff highlighting), Live Stack & Call Stack, Live Memory Hex, Threads, Modules, Breakpoints/Watchpoints, **Live Variables Viewer**, **Dynamic Call Tree**, and a **Time-Travel Timeline Scrubber** (scrub backward/forward across recorded execution and search memory bytes across time).

#### Exit Gate
- Live end-to-end debug sessions verified in CI for: (a) Built-in RV32/64 & x86-64 IR emulator with breakpoints + reverse-step, (b) `gdbserver`/QEMU remote debugging with ASLR rebase sync, and (c) native Windows Win32/DbgEng local debugging.
- Record a 100k-step trace, save to `.retrace`, reopen offline, scrub backward/forward, and inspect reconstructed dynamic call tree & variable values.

---

### Phase 6: Library Recognition, Binary Similarity, Diffing & Deobfuscation (Weeks 41–46)

**Goal:** Scale from single-function manual inspection to automated library identification, cross-build patch diffing, corpus-wide similarity search, and obfuscated binary analysis.

#### Workstreams & Deliverables
1. **Signature Engine (FLIRT 2.0 / FID Style — `.resig`)**
   - Upgrade `--fid` from raw FNV-1a bytes to a **masked byte-pattern + CRC16 + tail-reference prefix trie** that masks relocation/displacement bytes while matching statically linked CRT/libc/OpenSSL/SDK functions.
   - Ship `re-siggen` CLI tool to build `.resig` bundles directly from `.a`, `.lib`, and `.o` libraries.
2. **Structural Binary Similarity Engine (BSim Style)**
   - Extract normalized IR v2 feature vectors per function (CFG block-degree motifs + canonicalized DFG expression hashes + constant/call signatures, architecture-independent!).
   - Index into local SQLite (or optional PostgreSQL) using MinHash/LSH for sub-second top-K structural queries across different compilers, optimization levels (`-O0` vs `-O3`), and architectures (e.g. matching ARM64 firmware against x86-64 reference builds).
3. **Binary Diffing & Version Tracking**
   - Multi-pass function matcher: exact hash → symbol/string/call-graph neighborhood → structural BSim similarity → basic-block LCS/Hungarian alignment.
   - Side-by-side **Diff View** in `re-gui` (synchronized Disassembly, CFG, and Decompiler diff highlighting added/modified/deleted blocks) + **Version Tracking** workflow to migrate analyst names, types, and comments from an old `.reproj` to a new build with confidence scores.
4. **Automated Deobfuscation Pass Suite**
   - **Opaque Predicate & Dead-Branch Elimination**: value-set + path-condition folding + optional SMT check.
   - **Control-Flow Unflattening**: detect state-variable dispatcher loops (OLLVM-style), symbolically trace state transitions via `IrPathEmulator`, and reconstruct original CFG edges.
   - **MBA (Mixed Boolean-Arithmetic) Simplifier (gooMBA-inspired)**: linear/polynomial algebraic rewriter + pattern synthesizer for obfuscated arithmetic expressions, with optional **Z3 SMT** equivalence verification behind a compile-time/runtime toggle (`ENABLE_Z3`).
   - **Static/Emulated String & Unpacking Helpers**: detect high-entropy stubs and run bounded emulation scripts to dump decrypted strings/sections into a new overlay segment.

#### Exit Gate
- Signature engine achieves ≥90% precision / ≥80% recall on statically linked `musl`/`newlib`/MSVC CRT test binaries.
- BSim recovers matching functions across `-O0`/`-O2` and x86-64 ↔ ARM64 builds of `zlib` in top-5 candidates.
- Deobfuscation suite unflattens an OLLVM-style synthetic CFG fixture and simplifies 50+ MBA identities verified by differential execution.

---

### Phase 7: Scripting SDK, Headless Automation, Plugin Ecosystem, AI/MCP & Collaboration (Weeks 47–52)

**Goal:** Make the entire platform programmable, CI/CD-embeddable, AI-native, and team-ready.

#### Workstreams & Deliverables
1. **Python 3 Domain API (`pyre`) & C++ Plugin SDK**
   - Bind `libdc` via **nanobind** (or `pybind11`) into a clean, Pythonic domain API (inspired by `ida-domain` & `PyGhidra`): `Binary`, `Function`, `BasicBlock`, `Instruction`, `IrFunc`, `Type`, `Xref`, `Debugger`, `Trace`.
   - Embed a CPython 3 REPL + Script Manager inside `re-gui`, plus standalone `import pyre` for Jupyter notebooks and headless pipelines.
   - Versioned C++ ABI plugin interface (`DC_PLUGIN_API`) supporting hot-loadable custom loaders, architectures, analysis passes, decompiler rules, and UI dock panels.
2. **Headless Automation & Standard Interoperability**
   - `re-headless` / `re-cli` batch runner for CI/CD corpora (no GUI dependencies, deterministic exit codes, parallel `--jobs`, bounded memory budgets).
   - **SARIF 2.1.0 Exporter & Importer** (Ghidra `SarifPlugin` parity): export findings/metadata and ingest external static/dynamic scanner reports into an interactive Findings table in `re-gui`.
3. **AI & Agentic Ecosystem (Upgrading Existing [mcp.cpp](file:///F:/Projects/decompiler/src/mcp.cpp))**
   - Connect the existing MCP server directly to the live `WorkspaceController` (both headless stdio and live GUI-attached SSE/stdio bridge).
   - Expose full toolset: `disassemble`, `decompile`, `get_cfg`, `list_functions`, `list_strings`, `xrefs`, `find_paths`, `search_bytes`, `rename`, `retype`, `define_struct`, `add_comment`, `emulate`, `debug_step`/`debug_read_mem`, `bsim_query`, `undo_transaction`.
   - Every AI mutation runs inside a labeled Undo transaction (`"AI: rename 12 functions"`) so analysts can review and one-click revert.
   - Optional in-GUI **AI Assist Panel** (provider-agnostic OpenAI/Anthropic/Gemini/local Ollama adapter) for function explanation, rename suggestions, and struct drafting.
4. **Multi-User Collaboration & Private Metadata Server (Optional `apps/re-server`)**
   - Lightweight C++/Rust server over TLS (loopback-only by default, per Ghidra 12.x hardening) syncing `.reproj` transaction logs across analysts with optimistic concurrency, per-item conflict resolution UI, and self-hosted function-metadata lookup (Private Lumina / BSim server).

#### Exit Gate
- 20+ Python automation scripts & 3 sample C++ plugins (custom loader, custom IR pass, custom UI widget) tested in CI.
- Live MCP integration test driving a full rename/retype/emulate/undo workflow against an open database.
- End-to-end SARIF round-trip export & import verified.

---

## 4. Feature Traceability Matrix (Benchmarking Against Ghidra 12.2 & IDA Pro 9.5)

| Capability Area | Ghidra 12.2 / IDA 9.5 Benchmark | Current Status in `F:\Projects\decompiler` | Target Phase |
| :--- | :--- | :--- | :---: |
| **Core Binary Loaders** | ELF, PE, Mach-O, Raw, IHex, S-Rec, Archives | ELF32+ELF64 LE (RV64/x64/ARM64), PE32/+, Mach-O thin/fat, Raw, IHex, S-Rec via `--image`; ar/.a parser (`src/archive.cpp`) | **Phase 1** |
| **Mainstream ISAs** | x86/64, ARM/AArch64, RV32/64 | RV32, RV64, x86-64, AArch64 native `IArchBackend`s (Tier-1); SLEIGH bridge not started | **Phase 2** |
| **Long-Tail / MCU ISAs** | SLEIGH (30+ ISAs) / IDA 70+ families | None | **Phase 2 (SLEIGH)** |
| **Persistent Interactive DB** | Ghidra DB / IDA IDB + Undo/Redo | `.reproj` SQLite DB + `.reops` op-log + undo/redo (`--reproj`, `--db-*`) | **Phase 1** |
| **Disassembler + Patching** | Recursive descent, XREFs, multi-line assembler | re-gui linear/CFG disasm; `--db-asm`/`--db-patch-hex` patch ops; db `byte_patches` | **Phase 1** |
| **IR & SSA Optimization** | High P-Code / Microcode + RulePool + Re-SSA | IR v2 shared across arches; SSA + split `passes/` modules | **Phase 0 & 3** |
| **Type Lattice & Structs** | `TypeFactory`, C header parser, bitfields, PDB | TypeFactory lattice, DWARF4/5 structs/bitfields/locs/enums, PDB publics/procs, `.retypes` archives | **Phase 3** |
| **Switch & Indirect Calls** | `EmulateFunction::emulatePath` + `GuardRecord` | Guard intervals + mask bounds + PIC tables + compare-chain/guard-chain proofs | **Phase 3** |
| **Control-Flow Structuring** | Iterative `CollapseStructure` + `TraceDAG` | Single-pass structurer in `emit.cpp` (still partial on complex flow) | **Phase 3** |
| **HLL & Debug Info** | DWARF5, PDB, C++ RTTI, Rust, Go, Swift | DWARF4/5 (+loclists, enums), PDB names/sigs, Go pclntab, Rust fingerprints; no RTTI/Swift | **Phase 3** |
| **Interactive Multi-View UI** | Qt 6 (IDA) / CodeBrowser (Ghidra) + Sync | `re-gui` Qt6 workstation + VS Code extension (decompile/disasm/xrefs/emu/goto-def) | **Phase 4** |
| **Call/Xref Graphs & Pathfinder** | CFG, Call Graph, Xrefs Graph, Pathfinder | CLI `--dot`/`--path`/`--list-*`, RPC graph methods, re-gui CFG view | **Phase 1 & 4** |
| **Integrated Debugger** | GDB/LLDB/WinDbg + TraceRMI + Time-Travel | `--gdb` RSP stub (RV32/AArch64/x86-64) + `--trace`/`--replay`/`--rewind` | **Phase 5** |
| **Cross-Arch Emulation** | P-Code / JIT Emulator + `Emulate Function` | RV32 interpreter + `Arm64Emu`/`X64Emu` lifted-IR engines; exec difftests vs Unicorn | **Phase 5** |
| **Library Sig & Similarity** | FLIRT 2.0 / FID + BSim + Version Tracking | `--fid` FNV-1a + `--sig`/`--sig-build` DCSG corpus + `--diff` BSim | **Phase 6** |
| **Deobfuscation** | gooMBA (MBA + SMT), unflattening, string decode | Algebraic folds only | **Phase 6** |
| **Scripting & Headless** | PyGhidra / IDAPython / `idalib` / SARIF | CLI + `libdc` + `--rpc` JSON daemon + `--mcp` MCP server | **Phase 7** |
| **AI / Agentic MCP** | IDA MCP & Assist / GhidraMCP | Working stdio MCP server (`src/mcp.cpp`) with in-process sessions | **Phase 7 (Upgrade)** |
| **Team Collaboration** | Ghidra Server / IDA Teams + Private Lumina | `re-collab` + `.reops` op-log sync (LWW conflict resolution) | **Phase 7 (Optional)** |

---

## 5. Cross-Cutting Engineering Standards & Verification Strategy

1. **Zero-Regression Differential Testing**: Extend [tests/run_differential.py](file:///F:/Projects/decompiler/tests/run_differential.py) from RV32 to every Tier-1 architecture (RV32, RV64, x86-64, AArch64) so semantics bugs in lifting, folding, or structuring are caught automatically.
2. **Continuous Fuzzing & Sanitizer Hygiene**: Run `ASan`, `UBSan`, and `libFuzzer` harnesses over all untrusted binary inputs (`dc_loader` ELF/PE/Mach-O, `dc_lang` DWARF/PDB/demanglers, `dc_arch` decoders, `dc_debug` GDB RSP parser, `.reproj` loader). Reverse engineering tools routinely process malformed or hostile binaries—parser crashes are P0 defects.
3. **Performance Budgets**:
   - Expression fold & SSA pass on a 500-block function: **<50 ms**.
   - Interactive rename/retype incremental re-decompile: **<100 ms**.
   - Opening a 20 MB binary in GUI to first interactive frame: **<2 s** (auto-analysis streaming in background).
   - Memory ceiling: **<4× binary size + 250 MB** base footprint for static analysis.
4. **Dependency Discipline**: Keep the core engine (`dc_core` → `dc_decompile`) lean and C++20 portable across Windows (MSVC/MinGW), Linux (GCC/Clang), and macOS (Apple Clang). Limit third-party dependencies strictly to high-leverage, permissive libraries:
   - **SQLite3** (public domain) — `.reproj` & `.retrace` storage
   - **Qt 6 LTS** (LGPLv3) — `re-gui` desktop workstation (strictly isolated to `apps/re-gui`)
   - **nanobind** (BSD-3) — Python 3 SDK (isolated to `bindings/python`)
   - **libsla** (Apache-2.0, optional build flag) — Tier-2 SLEIGH architectures
   - **Z3** (MIT, optional build flag) — MBA/opaque-predicate verification

---

## 6. Key Architectural Decisions — CONFIRMED

Decisions confirmed before Phase 0 start:

1. **Primary Interactive UI Target**: **Option A — Native Qt 6 C++ Desktop App** (`re-gui`) + upgraded VS Code extension sharing one C++ engine.
2. **Multi-Architecture Order & Strategy**: Native hand-written backends for **RV32/RV64 → x86/x86-64 → ARM/AArch64**, plus optional **SLEIGH (`libsla`)** bridge for long-tail embedded/legacy ISAs. x86-64 is next after RV64.
3. **Debugger Priority**: **Interactive IR/ISA Emulator (with Time-Travel)** + **GDB RSP (`gdbserver`/QEMU/JTAG)** first, followed by native **Windows `DbgEng`/Win32** and **LLDB** connectors.
4. **Licensing & Optional Dependencies**: Permissive third-party libraries are acceptable (SQLite3, Qt 6 LGPL, nanobind, Zydis/libsla, optional Z3), isolated to their designated components per §5.4.
