# IDA Pro — Complete Feature Reference

**Hex-Rays IDA Pro** is the industry-leading interactive disassembler, decompiler, and debugger for binary analysis and reverse engineering. This document provides a comprehensive overview of all IDA Pro features as of version 9.5.

---

## Table of Contents

1. Core Disassembler
2. Hex-Rays Decompiler
3. Integrated Debugger
4. Scripting & Automation
5. FLIRT & Lumina
6. Deobfuscation
7. Higher-Level Language Support
8. AI & Agentic Features
9. UI & Workflow
10. IDA as a Library & CLI
11. Add-Ons
12. Processor Architecture Support
13. Editions & Licensing

---

## 1. Core Disassembler

IDA Pro's disassembler is the foundation of all binary analysis, supporting 70+ processor families.

### Key Capabilities
- **Multi-processor support**: Disassemble binaries across 70+ processor architectures, from x86 to embedded and legacy systems.
- **Cross-references**: Automatic detection and display of all code-to-code and code-to-data references.
- **Function analysis**: Automatic function boundary detection, stack frame reconstruction, and calling convention identification.
- **Data type reconstruction**: Automatic and manual type assignment for variables, structures, and operands.
- **Interactive editing**: Full interactivity — rename symbols, change data types, convert between code and data, add comments.
- **Code graphs**: Visual flow-graph display showing control flow between basic blocks.
- **Function graphs**: Call-graph views showing relationships between functions.
- **Xrefs Graph**: Visual graph of all cross-references for deep code exploration.
- **Multiple views**: Simultaneous disassembly, hex dump, and graph views.
- **Persistent databases**: All analysis results saved in IDB/IDGL database files for later review.
- **Import filters**: Support for dozens of file formats including PE, ELF, Mach-O, ROM images, firmware formats, and more.
- **FLIRT integration**: Automatic library function identification using signature files.
- **Lumina integration**: Cloud-based function name and metadata resolution.

### IDA 9.5 Disassembler Enhancements
- **AVX/SSE improvements**: Stronger support for SSE, AVX, AVX2, and AVX-512 with correct paired register handling.
- **Armv9**: Support for the newest Armv9 CPUs.
- **MIPS Release 6**: Fully supported in the disassembler.
- **Renesas RX**: Big-endian mode support.
- **Game consoles**: First-class support for PlayStation 3, Xbox 360, Wii U, and PSP binaries with ILP32 PowerPC and AltiVec intrinsics.
- **WebAssembly 3.0**: Support for GC, typed references, exceptions, and SIMD (including Kotlin/Wasm).

---

## 2. Hex-Rays Decompiler

The Hex-Rays Decompiler transforms machine code into clean, readable C-like pseudocode, dramatically accelerating reverse engineering.

### Supported Decompiler Architectures (15 Total)
| # | Architecture | Description |
|---|---|---|
| 1 | x86-32 | 32-bit Intel/AMD code |
| 2 | x86-64 | 64-bit Intel/AMD code |
| 3 | ARM-32 | 32-bit ARM code |
| 4 | ARM-64 | 64-bit ARM (AArch64) code |
| 5 | MIPS-32 | MIPS O32, O64, N32, EABI32, P32/nanoMIPS |
| 6 | MIPS-64 | MIPS64 N64 ABI |
| 7 | PowerPC-32 | 32-bit PowerPC code |
| 8 | PowerPC-64 | 64-bit PowerPC code |
| 9 | ARC | 32-bit ARC code |
| 10 | RISC-V-32 | 32-bit RISC-V code |
| 11 | RISC-V-64 | 64-bit RISC-V code |
| 12 | V850-32 | 32-bit Renesas V850 code |
| 13 | TriCore-32 | 32-bit Infineon TriCore code |
| 14 | Hexagon | Qualcomm Hexagon DSP (QDSP6) |
| 15 | Android DEX | Android Dalvik bytecode |

### Decompiler Features
- **C-like pseudocode**: Readable output with control flow, loops, and data structures.
- **Interactive renaming**: Rename variables and types interactively; output updates in real time.
- **Structure recognition**: Automatic detection and display of C structures.
- **Switch-case recovery**: Precise reconstruction of switch-case statements from jump tables.
- **Bitfield support** (new in 9.5): Understands and reconstructs C bitfield structures from binary.
- **Recursive C file export** (new in 9.5): Decompiles a function with all its callees into a single C file.
- **Microcode API**: Access to the internal intermediate representation for advanced plugin development.
- **Type-aware analysis**: Uses user-defined and auto-detected types for accurate decompilation.

### IDA 9.5 New Decompilers
- **Dalvik**: Decompiles Android DEX bytecode to readable Java.
- **TriCore**: First-generation decompiler for Infineon TriCore (automotive/industrial firmware).
- **Hexagon**: New decompiler for Qualcomm Hexagon DSP processors.

---

## 3. Integrated Debugger

IDA Pro includes a versatile multi-target debugger for dynamic analysis.

### Debugger Features
- **Local debugging**: Debug applications running on the same machine (x86/x64 Windows, Linux, macOS).
- **Remote debugging**: Debug targets on remote machines via Hex-Rays remote debug servers for Windows, Linux, and macOS.
- **GDB integration**: Connect to GDB/gdbserver for embedded and remote targets.
- **Breakpoints**: Hardware and software breakpoints with conditions.
- **Watchpoints**: Memory access monitoring.
- **Register inspection**: View and modify all CPU registers.
- **Memory inspection**: Browse and modify target memory in real time.
- **Stack traces**: Call stack display with frame information.
- **Expression evaluation**: Evaluate expressions in the target's context.
- **Trace replay**: Record and replay execution traces.
- **Bochs plugin**: Debug compacted/packed executables (UPX, mpress).
- **Intel PIN debugger**: PIN-based dynamic debugging.

### Supported Debug Targets
- Windows (local and remote)
- Linux (local and remote)
- macOS (local and remote)
- Embedded systems via GDB
- Mobile devices (Android, iOS via remote server)
- Firmware and bare-metal via JTAG/GDB

---

## 4. Scripting & Automation

IDA Pro is fully programmable, enabling deep customization and automation.

### Scripting Languages
- **IDAPython**: Full Python API (pre-installed since IDA 5.4). Access all IDA data structures, analysis functions, and UI elements.
- **IDC**: IDA's native scripting language for lightweight automation.
- **C++ SDK**: Complete C++ plugin SDK for high-performance native plugins.
- **Domain API**: Open-source Python package (`ida-domain`) providing a high-level, domain-specific API — functions, types, and xrefs as first-class objects.

### Plugin Architecture
- **Open plugin system**: Load external plugins to extend IDA's capabilities.
- **260+ community plugins**: Large ecosystem of community-created tools.
- **Hotplug support**: Load and unload plugins without restarting IDA.
- **Plugin repository**: Official Hex-Rays plugin repository for discovery and distribution.

### Automation Capabilities
- **Batch processing**: Process multiple files headlessly via `idalib`.
- **Headless mode**: Run IDA without GUI for CI/CD pipelines and server-side analysis.
- **hcli**: Hex-Rays command-line tool for managing IDA installations, licenses, and plugins.
- **Scheduled analysis**: Automate repetitive analysis tasks.

---

## 5. FLIRT & Lumina

### FLIRT (Fast Library Identification and Recognition Technology)
- **Library identification**: Automatically identify statically-linked library functions in binaries.
- **Signature files**: Apply `.sig` files to recognize known library code and restore function names.
- **MSVC runtime coverage**: Extensive signatures for Microsoft Visual C++ runtime libraries.
- **Custom signatures**: Create custom FLIRT signatures from `.obj`/`.lib` files.

### FLIRT 2.0 (new in 9.5)
- **Next-generation signatures**: Byte-range patterns for more accurate matching.
- **Auto-identification**: Identifies far more statically-linked library code automatically.
- **Refreshed coverage**: Updated MSVC runtime and other library signatures.

### Lumina Server
- **Public Lumina**: Cloud-based metadata server with 50M+ functions (expanded in 9.5).
- **Function metadata**: Retrieves function names, prototypes, comments, and operand types.
- **Privacy-preserving**: Sends only hash values, not byte patterns, to the server.
- **Automatic resolution**: Can be configured to auto-request metadata after analysis.
- **Private Lumina add-on**: Self-hosted Lumina server for organizational metadata that never leaves your network.

---

## 6. Deobfuscation

### gooMBA (Mixed Boolean-Arithmetic Deobfuscator)
- **MBA simplification**: Automatically simplifies obfuscated Mixed Boolean-Arithmetic expressions.
- **Algebraic techniques**: Combines algebraic and program synthesis approaches.
- **SMT solver integration**: Proves correctness of simplifications using SMT solvers.
- **Decompiler integration**: Works directly inside the Hex-Rays decompiler output.
- **Heuristic-based**: Smart heuristics for best-in-class deobfuscation performance.

### Additional Deobfuscation Features
- **Control flow flattening detection**: Identify and analyze control flow obfuscation patterns.
- **Junk code removal**: Identify and hide dead/junk code inserted by packers.
- **String decryption helpers**: Tools for identifying and decrypting obfuscated strings.

---

## 7. Higher-Level Language Support

IDA Pro provides specialized support for modern programming languages:

### C++
- **Demangler overhaul** (new in 9.5): More accurate and readable symbol names for modern C++.
- **RTTI parsing**: Recovery of C++ type information from runtime type information.
- **vtable detection**: Automatic identification of virtual function tables.
- **Parser improvements**: Reliable parsing of the latest compiler output and metadata.

### Rust
- **Type recovery**: Improved Rust type recovery and reconstruction.
- **Demangling**: Rust symbol name demangling.

### Swift
- **Swift string recovery**: Recovery and display of Swift strings.
- **Swift 6 demangling**: Support for the latest Swift symbol mangling format.

### Go
- **Corrupt metadata handling**: Load Go binaries even with corrupt/obfuscated metadata.
- **GC information**: Parsing of Go garbage collector metadata.

### Debug Information
- **DWARF**: Improved DWARF debug info parsing.
- **PDB**: Enhanced Program Database (PDB) handling.
- **Clang parser**: Default parser with version-matched XNU type libraries for Apple Silicon.

---

## 8. AI & Agentic Features

### IDA MCP Add-on (new in 9.5)
- **Model Context Protocol**: Connect IDA to AI agents like Claude, Cursor, or any MCP client.
- **Database access**: AI models can read pseudocode, cross-references, strings, and call graphs.
- **Interactive annotation**: AI can rename functions and add comments as it reasons.

### IDA Assist Add-on (new in 9.5)
- **Built-in AI harness**: Ask questions about the binary without leaving IDA.
- **AI-assisted renaming**: Suggest function and variable names.
- **AI comments**: Generate explanatory comments for code sections.
- **Code explanations**: Get natural-language explanations of binary behavior.

### Malware Analysis Add-on (new in 9.5)
- **Unpacking**: Detect and unpack packed samples in place.
- **Emulation**: Step through confusing routines by emulation with no VM required.
- **Sandbox integration**: Import runtime artifacts from sandboxes like VMRay and Speakeasy.
- **IOC extraction**: Extract indicators of compromise.
- **CyberChef integration**: Built-in CyberChef for data transformation.

---

## 9. UI & Workflow

### Interface
- **Qt 6.12 LTS**: Modern UI framework (updated in 9.5).
- **Multi-view layout**: Arrange disassembly, graph, hex dump, and decompiler views side by side.
- **HTML Export** (new in 9.5): New HTML listing renderer for sharing analysis results.
- **Reworked Quick Filter** (new in 9.5): Improved filtering and search experience.

### Navigation
- **Pathfinder** (new in 9.5): Discover call paths between any two functions, with multiple waypoints and cross-reference-aware navigation.
- **Jump Anywhere** (new in 9.5): Enhanced navigation to any location in the database.
- **Xrefs Graph**: Visual graph of all cross-references.
- **Function calls graph**: Visual call-graph between functions.
- **Open subviews**: Quick access to signatures, imports, exports, strings, and more.

### Apple Ecosystem (new in 9.5)
- **Kernel Cache Loader**: New Apple kernelcache loader for macOS kernel analysis.
- **Typed Allocations (kalloc_type)**: Recovery of typed memory allocations in Apple kernels.
- **DriverKit Drivers**: Support for DriverKit binaries.
- **KEXTs & IOKit**: Deeper analysis of Apple's low-level OS components.

### UEFI Support (new in 9.5)
- **UEFI plugin and loader**: Read whole firmware images with transparent zstd decompression.
- **Protocol calls**: Known protocol calls decompile to readable code.
- **UEFI protocols window**: Lists every install, locate, and notify call.

---

## 10. IDA as a Library & CLI

### idalib
- **Headless analysis engine**: The entire IDA analysis engine as a library with no GUI.
- **Batch processing**: Process thousands of samples in automated pipelines.
- **Embeddable**: Integrate IDA's analysis into your own products.
- **CI/CD integration**: Use in continuous integration and deployment pipelines.
- **Structured output**: Export functions, strings, call graphs, and decompiled code.

### hcli (Hex-Rays CLI)
- **Installation management**: Install IDA and manage components from the command line.
- **License management**: Activate and manage licenses non-interactively.
- **Plugin management**: Install and update plugins from the CLI.
- **Scriptable setup**: Automate entire IDA environment configuration.

### IDA Pro Headless
- **Server licensing**: License IDA for servers and CI environments.
- **Same engine**: Identical disassembler and decompiler as IDA Pro.
- **Scalable analysis**: Batch-triage large corpora of binaries.
- **Research pipelines**: Generate structured data from firmware archives, package registries, or malware collections.

---

## 11. Add-Ons

### Malware Analysis Add-on
- Unpacking, deobfuscation, IOC extraction, and threat triage.
- Integrated CyberChef for data transformation.
- Sandbox artifact import (VMRay, Speakeasy).
- Price: +$1,999/year.

### Private Lumina Add-on
- Self-hosted Lumina server for organizational metadata.
- Function names, prototypes, and comments stay inside your organization.
- Price: +$299/year.

### Teams Add-on
- Shared license management and seat pooling.
- Centralized administration for groups.
- Price: +$999/year.

### Assist Add-on
- Built-in AI harness for productivity.
- Ask questions, rename, comment, and get explanations.

---

## 12. Processor Architecture Support

IDA Pro supports **70+ processor families** for disassembly. Key architectures include:

### Desktop & Server
- **x86**: 8086, 80286, 80386, Pentium, Pentium Pro, Pentium III/IV, Atom
- **x86-64**: AMD64, Intel 64
- **ARM**: v3 through v9, including Thumb, Thumb-2, DSP, NEON, Advanced SIMD
- **AArch64**: ARMv8 and ARMv9 64-bit
- **MIPS**: Mark I–IV, MIPS32, MIPS64, nanoMIPS, MIPS Release 6
- **PowerPC**: 32-bit and 64-bit, including AltiVec/VMX

### Embedded & IoT
- **RISC-V**: 32-bit (RV32) and 64-bit (RV64)
- **ARC**: Synopsys ARC processors
- **TriCore**: Infineon TriCore (automotive/industrial)
- **Hexagon**: Qualcomm Hexagon DSP (QDSP6)
- **V850**: Renesas V850
- **Renesas RH850**: Renesas RH850 automotive
- **Renesas RX**: Including big-endian mode

### Legacy & Specialized
- **Motorola 68k**: 68000, 68010, 68020, 68030, 68040, 68060
- **Z80/8080**: Zilog Z80, Intel 8080, 8085
- **SPARC**: SPARC v7–v9
- **AMD K6-2**: 3DNow! extensions
- **Itanium**: Intel IA-64
- **WebAssembly**: WASM 3.0 with GC, typed references, exceptions, SIMD

### Game Consoles (new in 9.5)
- **PlayStation 3**: Cell BE / PPU
- **Xbox 360**: Xenon PowerPC
- **Wii U**: PowerPC
- **PSP**: MIPS-based

### Mobile
- **Android DEX**: Dalvik bytecode (with decompiler)
- **ARM/AArch64**: Full mobile ARM support

---

## 13. Editions & Licensing

### IDA Free
- **Cost**: Free
- **Disassembler**: x86 / x64 only
- **Decompiler**: x86 / x64 only
- **Debugger**: Local only
- **Use**: Non-commercial / educational

### IDA Home
- **Cost**: $365/year (non-commercial)
- **Disassembler**: 70+ processor families
- **Decompilers**: 11 cloud-based (x86, ARM, MIPS, PPC, RISC-V, Android DEX)
- **Scripting**: IDAPython, IDC, C++ SDK
- **Debugger**: Local + GDBServer
- **Use**: Individual non-commercial use

### IDA Pro Essential
- **Cost**: From $1,099/year
- **Disassembler**: 70+ processor families
- **Decompilers**: 2 cloud-based from the same family
- **Use**: Commercial

### IDA Pro Expert
- **Cost**: From $4,999/year
- **Disassembler**: 70+ processor families
- **Decompilers**: 2, 4, or 6 local decompilers of your choice
- **Use**: Commercial

### IDA Pro Ultimate
- **Cost**: From $8,599/year
- **Disassembler**: 70+ processor families
- **Decompilers**: All local decompilers included
- **Add-ons**: Private Lumina and Teams included
- **Use**: Commercial

### License Types
- **Named**: Bound to a user; usable on their machines.
- **Computer**: Bound to a specific machine.
- **Floating**: Network license pool (+$2,500).

---

## Summary

IDA Pro is the most comprehensive binary analysis tool available, combining:

- **70+ processor families** for disassembly
- **15 decompilers** covering all major architectures
- **Multi-platform debugger** with local and remote support
- **Full scripting** via Python, IDC, and C++ SDK
- **FLIRT 2.0** and **Lumina** for automatic function identification
- **gooMBA** for automated deobfuscation
- **AI integration** via MCP and Assist add-ons
- **Headless mode** for automated pipelines
- **Extensive plugin ecosystem** with 260+ community plugins
- **Specialized support** for Apple, UEFI, Android, Rust, Swift, Go, and C++

From CTF competitions to enterprise malware analysis, IDA Pro remains the de facto standard for reverse engineering and binary analysis.

---

*Document compiled November 2026. Based on Hex-Rays IDA Pro 9.5 documentation and public resources.*
