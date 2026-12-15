use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::protect::{load_manifest, sha256_file};

#[derive(Clone, Debug, Serialize)]
pub struct FileSpec {
    pub name: &'static str,
    pub category: &'static str,
    pub format: &'static str,
    pub arch: &'static str,
    pub notes: &'static str,
    pub compiler_generated: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum IntegrityState {
    Protected,
    Modified,
    Unmanaged,
    Unknown,
    Missing,
}

#[derive(Clone, Debug, Serialize)]
pub struct InventoryRow {
    pub spec: FileSpec,
    pub path: PathBuf,
    pub exists: bool,
    pub size: u64,
    pub sha256: String,
    pub sha256_short: String,
    pub integrity: IntegrityState,
}

pub fn scan_inventory(outdir: &Path) -> Vec<InventoryRow> {
    let manifest = load_manifest(outdir).ok().flatten();
    file_specs()
        .into_iter()
        .map(|spec| {
            let path = outdir.join(spec.name);
            let metadata = fs::metadata(&path).ok();
            let exists = metadata.as_ref().map(|m| m.is_file()).unwrap_or(false);
            let size = metadata.map(|m| m.len()).unwrap_or(0);
            let sha256 = if exists {
                sha256_file(&path).unwrap_or_default()
            } else {
                String::new()
            };
            let sha256_short = sha256.chars().take(16).collect::<String>();
            let integrity = if !exists {
                IntegrityState::Missing
            } else if let Some(manifest) = &manifest {
                if let Some(entry) = manifest.files.get(spec.name) {
                    if entry.sha256 == sha256 {
                        IntegrityState::Protected
                    } else {
                        IntegrityState::Modified
                    }
                } else {
                    IntegrityState::Unmanaged
                }
            } else {
                IntegrityState::Unknown
            };
            InventoryRow {
                spec,
                path,
                exists,
                size,
                sha256,
                sha256_short,
                integrity,
            }
        })
        .collect()
}

#[derive(Serialize)]
pub struct InventoryExport<'a> {
    pub schema: u32,
    pub tool: &'static str,
    pub generated_unix: u64,
    pub rows: &'a [InventoryRow],
}

pub fn export_json(rows: &[InventoryRow]) -> Result<String, String> {
    let export = InventoryExport {
        schema: 1,
        tool: "crucible-samplegen",
        generated_unix: unix_time(),
        rows,
    };
    serde_json::to_string_pretty(&export).map_err(|e| format!("cannot serialize inventory: {e}"))
}

pub fn export_csv(rows: &[InventoryRow]) -> String {
    let mut out = String::from("state,integrity,file,category,format,arch,size,sha256,notes\n");
    for row in rows {
        let state = if row.exists { "present" } else { "missing" };
        for (index, value) in [
            state.to_string(),
            format!("{:?}", row.integrity).to_ascii_lowercase(),
            row.spec.name.to_string(),
            row.spec.category.to_string(),
            row.spec.format.to_string(),
            row.spec.arch.to_string(),
            if row.exists {
                row.size.to_string()
            } else {
                String::new()
            },
            row.sha256.clone(),
            row.spec.notes.to_string(),
        ]
        .into_iter()
        .enumerate()
        {
            if index > 0 {
                out.push(',');
            }
            out.push_str(&csv_field(&value));
        }
        out.push('\n');
    }
    out
}

fn csv_field(value: &str) -> String {
    if value
        .bytes()
        .any(|b| matches!(b, b',' | b'"' | b'\r' | b'\n'))
    {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

fn unix_time() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn file_specs() -> Vec<FileSpec> {
    vec![
        spec(
            "rv32-firmware.elf",
            "ELF",
            "ELF32 executable",
            "RV32IMC",
            "full symtab; legacy and --image load paths",
            false,
        ),
        spec(
            "rv64-add.elf",
            "ELF",
            "ELF64 executable",
            "RV64",
            "add/caller/g_val symbols",
            false,
        ),
        spec(
            "x64-add-dwarf.elf",
            "ELF",
            "ELF64 + DWARF4",
            "x86-64",
            "line info and typed signature recovery",
            false,
        ),
        spec(
            "aarch64-add-dwarf.elf",
            "ELF",
            "ELF64 + DWARF4",
            "AArch64",
            "DWARF fixture family for the image pipeline",
            false,
        ),
        spec(
            "rv32-stripped.elf",
            "ELF",
            "ELF32 stripped",
            "RV32",
            "symtab nulled; heuristic discovery fallback",
            false,
        ),
        spec(
            "rv32-dwarf-types.elf",
            "ELF",
            "ELF32 + DWARF4 types",
            "RV32",
            "struct/typedef/enumeration type recovery",
            false,
        ),
        spec(
            "rv32-names.elf",
            "ELF",
            "ELF32 + DWARF5 names",
            "RV32",
            ".debug_names accelerator-table naming",
            false,
        ),
        spec(
            "rv32-extern-dynamic.elf",
            "ELF",
            "ELF32 ET_DYN",
            "RV32",
            "undefined externals and PIC relocation recovery",
            false,
        ),
        spec(
            "rtti-itanium.elf",
            "RTTI",
            "ELF32 ET_REL",
            "RV32",
            "Itanium and MSVC RTTI payloads",
            false,
        ),
        spec(
            "vtable-itanium.elf",
            "RTTI",
            "ELF32 stripped",
            "RV32",
            "Itanium vtable/typeinfo pointer chains",
            false,
        ),
        spec(
            "pe-imports.exe",
            "PE",
            "PE32+",
            "x86-64",
            "import directory, IAT/ILT/hint-name, normal and forwarded exports",
            false,
        ),
        spec(
            "pe-stripped.exe",
            "PE",
            "PE32+",
            "x86-64",
            ".pdata-only function inventory",
            false,
        ),
        spec(
            "pe-loadcfg.exe",
            "PE",
            "PE32+",
            "x86-64",
            "load-config/CF Guard plus .xdata unwind metadata",
            false,
        ),
        spec(
            "hello-msvc.exe",
            "PE/compiler",
            "PE32+",
            "x86-64",
            "real cl.exe /O2 output without CRT",
            true,
        ),
        spec(
            "hello-msvc-x86.exe",
            "PE/compiler",
            "PE32",
            "x86",
            "negative control: unsupported 32-bit backend must reject cleanly",
            true,
        ),
        spec(
            "hello-debug.exe",
            "PE/PDB",
            "PE32+",
            "x86-64",
            "MSVC /Zi executable paired with PDB",
            true,
        ),
        spec(
            "hello-debug.pdb",
            "PE/PDB",
            "PDB",
            "x86-64",
            "procedure, signature, and C13 line-info enrichment",
            true,
        ),
        spec(
            "mathlib.dll",
            "PE/compiler",
            "PE32+ DLL",
            "x86-64",
            "export-driven .edata inventory",
            true,
        ),
        spec(
            "diffme-O0.exe",
            "PE/diff",
            "PE32+",
            "x86-64",
            "same source at /Od for BSim diffing",
            true,
        ),
        spec(
            "diffme-O2.exe",
            "PE/diff",
            "PE32+",
            "x86-64",
            "same source at /O2 for BSim diffing",
            true,
        ),
        spec(
            "gcc-mingw.exe",
            "PE/compiler",
            "PE32+ + DWARF",
            "x86-64",
            "MinGW CRT startup, switch jump table, loops",
            true,
        ),
        spec(
            "rust-fib.exe",
            "PE/compiler",
            "PE32+",
            "x86-64",
            "Rust mangling, monomorphization, panic runtime",
            true,
        ),
        spec(
            "macho-x64-imports",
            "Mach-O",
            "thin Mach-O",
            "x86-64",
            "symtab/dysymtab/dyld-info/unixthread",
            false,
        ),
        spec(
            "macho-x64-stripped",
            "Mach-O",
            "thin Mach-O",
            "x86-64",
            "inventory only from LC_FUNCTION_STARTS",
            false,
        ),
        spec(
            "macho-universal",
            "Mach-O",
            "fat universal",
            "arm64 + x86-64",
            "slice selection across two thin Mach-O images",
            false,
        ),
        spec(
            "firmware.hex",
            "Firmware",
            "Intel HEX",
            "RV32",
            "type-00/04/05 records at flash base 0x08000000",
            false,
        ),
        spec(
            "firmware.srec",
            "Firmware",
            "Motorola S-Record",
            "RV32",
            "standards-compliant S0/S3/S5/S7 checksums",
            false,
        ),
        spec(
            "raw-rv32.bin",
            "Raw",
            "flat binary",
            "RV32",
            "extracted .text for --raw 0x1000 --arch rv32",
            false,
        ),
        spec(
            "raw-x64.bin",
            "Raw",
            "flat binary",
            "x86-64",
            "extracted .text for --raw 0x10000 --arch x64",
            false,
        ),
        spec(
            "rtti-payload.bin",
            "Raw/RTTI",
            "flat binary",
            "data",
            "MSVC RTTI payload loaded with --rtti",
            false,
        ),
        spec(
            "mips32be.bin",
            "SLEIGH",
            "flat binary",
            "MIPS32 BE",
            "hand-encoded integer-core prologue/epilogue",
            false,
        ),
        spec(
            "mips32le.bin",
            "SLEIGH",
            "flat binary",
            "MIPS32 LE",
            "same function in little-endian instruction words",
            false,
        ),
        spec(
            "ppc32be.bin",
            "SLEIGH",
            "flat binary",
            "PPC32 BE",
            "hand-encoded integer-core prologue/epilogue",
            false,
        ),
        spec(
            "ppc32le.bin",
            "SLEIGH",
            "flat binary",
            "PPC32 LE",
            "same function in little-endian instruction words",
            false,
        ),
        spec(
            "math-msvc.obj",
            "COFF/archive",
            "COFF object",
            "AMD64",
            "cl.exe /c /O2 add/sub/mul/clamp",
            true,
        ),
        spec(
            "fib-msvc.obj",
            "COFF/archive",
            "COFF object",
            "AMD64",
            "cl.exe /c /O2 fib/fibi",
            true,
        ),
        spec(
            "probe.obj",
            "COFF/archive",
            "COFF object",
            "AMD64",
            "fallback object copied when MSVC is unavailable",
            true,
        ),
        spec(
            "libmath.lib",
            "COFF/archive",
            "System V ar",
            "AMD64",
            "archive of compiler objects or fallback probe",
            false,
        ),
        spec(
            "go-hello.exe",
            "Go",
            "PE32+",
            "x86-64",
            "native Windows Go binary with pclntab names",
            true,
        ),
        spec(
            "go-hello-linux-x64",
            "Go",
            "ELF64 static",
            "x86-64",
            "static Linux cross-build",
            true,
        ),
        spec(
            "go-hello-linux-arm64",
            "Go",
            "ELF64 static",
            "AArch64",
            "heavyweight AArch64 real-compiler input",
            true,
        ),
        spec(
            "go-hello-linux-riscv64",
            "Go",
            "ELF64 static",
            "RV64",
            "heavyweight RV64 real-compiler input",
            true,
        ),
        spec(
            "go-hello-darwin-x64",
            "Go",
            "Mach-O",
            "x86-64",
            "unstripped Darwin contrast case",
            true,
        ),
        spec(
            "go-hello-stripped.exe",
            "Go",
            "PE32+ stripped",
            "x86-64",
            "pclntab is the only name source",
            true,
        ),
        spec(
            "go-hello-stripped-linux-x64",
            "Go",
            "ELF64 stripped",
            "x86-64",
            "textStart/nameOff regression fixture",
            true,
        ),
        spec(
            "go-hello-stripped-darwin-x64",
            "Go",
            "Mach-O stripped",
            "x86-64",
            "LC_FUNCTION_STARTS renamed entirely through pclntab",
            true,
        ),
    ]
}

fn spec(
    name: &'static str,
    category: &'static str,
    format: &'static str,
    arch: &'static str,
    notes: &'static str,
    compiler_generated: bool,
) -> FileSpec {
    FileSpec {
        name,
        category,
        format,
        arch,
        notes,
        compiler_generated,
    }
}
