# IDA 9.5 — Feature Overview

IDA 9.5 is a purpose-built release for the agentic era, featuring vastly expanded platform coverage, new decompilers, and AI-assisted analysis capabilities.

---

## New Decompilers

| Decompiler | Description |
|---|---|
| **Dalvik** | Decompiles Android DEX bytecode to readable Java, enabling native Android app analysis and malware triage directly inside IDA. |
| **TriCore** | First-generation decompiler for Infineon TriCore, turning automotive and industrial firmware into high-level pseudocode. |
| **Hexagon** | New decompiler for Qualcomm Hexagon DSP processors. |

## Smarter Decompilation

- **Bitfields**: The decompiler now understands and reconstructs C bitfield structures from binary code.
- **AVX/SSE Improvements**: Stronger support for SSE, AVX, AVX2, and AVX-512 in both the disassembler and decompiler, with correct handling of paired registers.
- **Switch-Case Recovery**: More precise decompiler-based switch-case recovery for cleaner pseudocode.
- **Create C File (recursive)**: Decompiles a function together with all its callees into a single C file.

## Apple Ecosystem Support

- **Kernel Cache Loader**: New Apple kernelcache loader with expanded support for macOS kernel analysis.
- **Typed Allocations (kalloc_type)**: Recovery of typed memory allocations in Apple kernels.
- **DriverKit Drivers**: Support for DriverKit binaries that previously required heavy manual work.
- **KEXTs & IOKit**: Deeper analysis of Apple's low-level OS components.
- **Clang as default parser**: Version-matched XNU type libraries for Apple Silicon macOS kernels.

## Firmware & Platform Support

- **UEFI**: Native UEFI firmware analysis with a new plugin and loader that reads whole firmware images, makes known protocol calls decompile to readable code, and includes transparent zstd decompression. A new UEFI protocols window lists every install, locate, and notify.
- **WebAssembly 3.0**: Support for modules using garbage collection, typed references, exceptions, or SIMD (including Kotlin/Wasm). Large modules load several times faster (e.g., a 27.8 MB module now loads in ~1 min 17 s instead of ~40 minutes).
- **Game Consoles**: First-class support for PlayStation 3, Xbox 360, Wii U, and PSP binaries, including ILP32 PowerPC code and AltiVec intrinsics.
- **MIPS Release 6**: Fully supported in the disassembler and decompiler.
- **Renesas RX**: Big-endian mode support.
- **Armv9**: Support for the newest Armv9 CPUs in mobile, embedded, and server chips.

## Function Recognition & Naming

- **FLIRT 2.0**: Next-generation signature bundles that auto-identify far more statically-linked library code, with byte-range patterns and refreshed MSVC runtime coverage.
- **Verbatim Function and Type Names**: Preserves original names from binaries.
- **50M-function Lumina database**: Significantly expanded cloud-based function name database.

## Higher-Level Language Support

- **Swift**: Recovery and display of Swift strings, Swift 6 demangling.
- **Rust**: Improved Rust type recovery.
- **Go**: Loading of Go binaries even with corrupt/obfuscated metadata.
- **C++**: More accurate and readable symbol names for modern C++.
- **Better DWARF and PDB handling**: Improved debug info parsing.

## AI & Agentic Features

- **IDA MCP Add-on**: Model Context Protocol integration for agentic AI workflows.
- **IDA Assist Add-on**: AI-assisted analysis capabilities.
- **Malware Analysis Add-on**: Lets analysts unpack evasive binaries, step through suspicious code in isolated execution environments, and import runtime artifacts from sandboxes like VMRay and Speakeasy.

## UI & Workflow Improvements

- **Qt 6.12 LTS**: Updated UI framework.
- **Pathfinder**: Discover call paths between any two functions, with multiple waypoints and cross-reference-aware navigation, tightly linked with the Xref graph.
- **Jump Anywhere**: Enhanced navigation.
- **HTML Export**: New HTML listing renderer.
- **Reworked Quick Filter**: Improved filtering experience.

## IDA Home 9.5 Upgrades

- **11 cloud decompilers** (up from 2) included in the non-commercial license.
- **70+ disassemblers** at the same price point.

## Performance & Reliability

- Improved handling of large binaries.
- Remote debug server hardened against malformed client requests that could crash it.
- VDEX and DEX 040 support.

---

> IDA 9.5 represents a significant step forward, especially for analysts working with modern platforms (Apple Silicon, Android, automotive firmware, UEFI) and those leveraging AI-assisted workflows through the new MCP and Assist add-ons.
