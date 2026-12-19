#[derive(Clone, Debug)]
pub struct GuideSection {
    pub title: &'static str,
    pub summary: &'static str,
    pub body: &'static str,
    pub fixtures: &'static [(&'static str, &'static str)],
}

pub fn sections() -> Vec<GuideSection> {
    vec![
        GuideSection {
            title: "1. Go binaries — pclntab naming fixtures",
            summary: "Statically linked real-compiler heavyweights whose embedded pc-line table preserves names even in stripped binaries.",
            body: "Go executables use the host container format (PE32+ on Windows, ELF64 on Linux, Mach-O on macOS), but also embed the runtime pclntab metadata required for stack traces and reflection. The table carries a complete function inventory with names, extents, and source-line mappings. In Go 1.18+ the pcHeader textStart field is commonly zero in the file image, so consumers must derive the text base from the binary rather than trusting the field verbatim. The function-name table also has no leading NUL pad: offset zero is a valid name reference.\n\nThe stripped variants are the sharpest fixtures in the corpus because pclntab is their only name source. Cross-compilation with CGO_ENABLED=0 produces large static x86-64, AArch64, and RV64 inputs with roughly 1,700–1,900 recoverable functions each.",
            fixtures: &[
                ("go-hello.exe", "Native Windows PE. pclntab renames and extends the .pdata fallback inventory."),
                ("go-hello-linux-x64 / arm64 / riscv64", "Static ELF64 cross-builds; the riscv64 file is the heavyweight RV64 input."),
                ("go-hello-stripped-linux-x64", "Regression fixture for textStart=0 and nameOff=0 pclntab parsing."),
                ("go-hello-stripped.exe", "Stripped PE: pclntab must reach the inventory through pdata-minted fallback entries."),
                ("go-hello-stripped-darwin-x64", "Stripped Mach-O: pins __gopclntab, __text base recovery, and LC_FUNCTION_STARTS renames."),
                ("go-hello-darwin-x64", "Unstripped Mach-O contrast case with underscore-prefixed symtab names."),
            ],
        },
        GuideSection {
            title: "2. ELF32 / ELF64 fixtures",
            summary: "Unix executables and shared objects covering symbols, stripping, DWARF types/names, dynamic linking, and architecture breadth.",
            body: "ELF files consist of a fixed header, section headers, and program headers. Analysis content lives primarily in sections: .text contains code, .symtab supplies names and extents, and .debug_* sections carry DWARF. Stripped files remove those direct naming channels and force heuristic or traversal-based function discovery. ET_EXEC files are fixed-address executables; ET_DYN shared objects are position-independent and exercise PIC/extern recovery. Crucible reads ELF32 and ELF64 in both endiannesses, although the corpus fixtures are little-endian.",
            fixtures: &[
                ("rv32-firmware.elf", "RV32IMC baseline executable with a full symbol table."),
                ("rv32-stripped.elf", "No symtab; inventory must come from traversal discovery and sub_<hex> fallbacks."),
                ("rv32-names.elf", "DWARF5 .debug_names accelerator-table naming."),
                ("rv32-dwarf-types.elf", "DWARF4 structs, typedefs, and enums for type recovery."),
                ("rv32-extern-dynamic.elf", "ET_DYN shared object with undefined externals and PIC relocation behavior."),
                ("rv64-add.elf", "Minimal two-function RV64 fixture."),
                ("x64-add-dwarf.elf / aarch64-add-dwarf.elf", "x86-64 and AArch64 DWARF4 line-info fixtures."),
            ],
        },
        GuideSection {
            title: "3. PE/PE+ executables, DLLs and PDB pairs",
            summary: "Windows containers driven by imports, exports, .pdata unwind inventory, load-config data, and optional PDB enrichment.",
            body: "PE analysis is driven by the import table, export table, and on x64 the .pdata/.xdata unwind tables. Every non-leaf x64 function needs unwind information, so .pdata is a partial function inventory even in stripped binaries; leaf functions are invisible to it. Load-config data can additionally carry Control-Flow-Guard tables. PDB sidecars are found through the PE's RSDS record and provide publics, module procedure records, signatures, and C13 line mappings.\n\nThe hello-debug.exe/hello-debug.pdb pair is the canonical enrichment input. hello-msvc-x86.exe is intentionally a negative control because the image pipeline has no x86-32 decompile backend and must reject it cleanly.",
            fixtures: &[
                ("pe-imports.exe", "Synthetic PE32+ import/export parser fixture."),
                ("pe-stripped.exe", ".pdata-only inventory and canonical fn_<hex> fallback input."),
                ("pe-loadcfg.exe", "Load-config and CF Guard tables on top of unwind metadata."),
                ("hello-msvc.exe / hello-msvc-x86.exe", "Real cl.exe /O2 x64 output plus the x86 negative control."),
                ("hello-debug.exe + hello-debug.pdb", "PDB names, signatures, and source-line annotations."),
                ("gcc-mingw.exe", "MinGW GCC PE with DWARF; control case without PDB or pclntab enrichment."),
                ("rust-fib.exe", "Real rustc output with Rust mangling and panic-runtime inventory."),
                ("mathlib.dll", "Export-heavy DLL variant."),
                ("diffme-O0.exe / diffme-O2.exe", "Optimization-level pair for --diff binary-similarity analysis."),
            ],
        },
        GuideSection {
            title: "4. Mach-O binaries",
            summary: "macOS thin and fat containers with symbol-table and LC_FUNCTION_STARTS inventory channels.",
            body: "Mach-O files consist of a header, load commands, and section bytes. Stripped x86-64 Mach-O binaries do not use a .pdata-like unwind inventory; instead LC_FUNCTION_STARTS stores compressed function-entry offsets. Symbols, when present, arrive through LC_SYMTAB and are conventionally underscore-prefixed. Fat/universal binaries wrap multiple thin slices behind the big-endian 0xcafebabe magic. The loader must select the correct architecture slice and must not confuse this magic with Java class files.",
            fixtures: &[
                ("macho-x64-imports", "Thin x86-64 Mach-O with imported symbols."),
                ("macho-x64-stripped", "Inventory recovered only from LC_FUNCTION_STARTS."),
                ("macho-universal", "Fat arm64 + x86_64 binary exercising slice selection."),
            ],
        },
        GuideSection {
            title: "5. COFF objects and static archives",
            summary: "Relocatable compiler objects and SysV ar containers used by the signature-extraction pipeline rather than direct decompilation.",
            body: ".obj files are relocatable COFF: machine code, relocations, and symbols without fixed load addresses. .lib/.a files are System V ar archives containing object members. Because neither format has a loadable image layout, Crucible does not decompile them directly. They feed re-siggen, which extracts byte-pattern function signatures into .resig corpora for library-code recognition.",
            fixtures: &[
                ("math-msvc.obj / fib-msvc.obj", "Real cl.exe /c /O2 objects for signature extraction."),
                ("libmath.lib", "SysV ar archive wrapping those objects or the fallback probe."),
                ("probe.obj", "Fallback COFF object embedded for machines without MSVC."),
            ],
        },
        GuideSection {
            title: "6. Firmware text formats — Intel HEX and S-Record",
            summary: "ASCII memory-image formats with different address records and incompatible checksum rules.",
            body: "Intel HEX records use :llaaaatt[dd…]cc: length, address, type, data, and a two's-complement checksum. Type 04 supplies extended-linear upper addresses and type 05 the entry point. Motorola S-Record uses S<type><len><addr><data><cksum>; S1/S2/S3 denote 16/24/32-bit addresses, while S7/S8/S9 terminate them. The Motorola checksum is the ones' complement: all bytes including the checksum sum to 0xff. This is deliberately different from Intel HEX. The generated firmware.srec is standards-compliant and guards the corrected parser behavior.",
            fixtures: &[
                ("firmware.hex", "Intel HEX image at embedded flash base 0x08000000."),
                ("firmware.srec", "S3/S7 standards-compliant checksum regression fixture."),
            ],
        },
        GuideSection {
            title: "7. Raw blobs and SLEIGH bridge inputs",
            summary: "Containerless machine code for explicit base/architecture loading, including MIPS32 and PPC32 decoder coverage.",
            body: "Flat binaries contain no container metadata, so the caller supplies the load base and architecture. raw-rv32.bin and raw-x64.bin are .text extractions used by the native backends. The SLEIGH bridge extends coverage to architectures without native lifters by loading Ghidra-derived .slaspec decoders. The MIPS32 and PPC32 files are endianness pairs containing the same hand-encoded integer-core prologue/epilogue function, including memory access, ALU operations, stack adjustment, and return sequences.",
            fixtures: &[
                ("raw-rv32.bin / raw-x64.bin", "Flat .text blobs for native RV32 and x64 backends."),
                ("mips32be/le.bin", "MIPS32 endianness pair for the SLEIGH bridge."),
                ("ppc32be/le.bin", "PPC32 endianness pair for the SLEIGH bridge."),
            ],
        },
        GuideSection {
            title: "8. RTTI / C++ recovery fixtures",
            summary: "Itanium and MSVC run-time type information layouts used for class hierarchy and vtable recovery.",
            body: "C++ run-time type information is compiler-ABI specific. Itanium ABI toolchains emit _ZTI/_ZTS typeinfo symbols and vtable/typeinfo pointer chains; MSVC uses COL/RTTI descriptor chains. Crucible scans for both layouts, recovers class hierarchies and vtables, and uses vtable slots as a naming seed channel because slots point at implementing functions.",
            fixtures: &[
                ("rtti-itanium.elf", "Itanium ABI typeinfo/vtable layout."),
                ("rtti-payload.bin", "MSVC-ABI RTTI payload embedded as a raw blob."),
                ("vtable-itanium.elf", "Stripped ELF32 Itanium vtable/typeinfo pointer chains."),
            ],
        },
        GuideSection {
            title: "9. Corpus reporting and detector artifacts",
            summary: "Machine-readable coverage, entropy, diversity, manifest integrity, and emitted YARA/Sigma/KQL fixtures.",
            body: "`samplegen report` scans the expected fixture inventory and emits a JSON corpus report with per-file SHA-256, entropy, byte-profile ratios, feature tags, manifest provenance, category/format/architecture coverage, and 4-gram Jaccard diversity. `--emit-detection` writes detector-regression artifacts for the corpus families: YARA file-shape rules plus Sigma and KQL file-inventory queries. `generate --dry-run` prints the resolved file plan without writing outputs.",
            fixtures: &[
                ("samplegen report --output corpus-report.json", "Machine-readable coverage and byte-metric report."),
                ("samplegen report --emit-detection detections", "YARA/Sigma/KQL artifacts for corpus detector regression."),
                ("samplegen generate --dry-run", "Resolved generation plan with no filesystem writes."),
            ],
        },
    ]
}

pub fn render_text(filter: Option<&str>) -> String {
    let needle = filter.map(|s| s.to_ascii_lowercase());
    let mut out = String::new();
    for section in sections() {
        let mut text = String::new();
        text.push_str(section.title);
        text.push('\n');
        text.push_str(section.summary);
        text.push('\n');
        text.push_str(section.body);
        text.push('\n');
        for (name, note) in section.fixtures {
            text.push_str(name);
            text.push_str(" — ");
            text.push_str(note);
            text.push('\n');
        }
        if needle
            .as_ref()
            .map(|n| text.to_ascii_lowercase().contains(n))
            .unwrap_or(true)
        {
            out.push_str(&text);
            out.push('\n');
        }
    }
    out
}
