use std::collections::BTreeSet;
use std::path::PathBuf;

use crate::compiler;
use crate::protect::{
    FileSource, OutputProtector, ProtectionOptions, ProtectionSummary, WriteAction,
};

pub const FLASH_BASE: u32 = 0x0800_0000;

const RV32_FIRMWARE: &[u8] = include_bytes!("../assets/fixtures/rv32-firmware.elf");
const RV64_ADD: &[u8] = include_bytes!("../assets/fixtures/rv64-add.elf");
const X64_ADD_DWARF: &[u8] = include_bytes!("../assets/fixtures/x64-add-dwarf.elf");
const AARCH64_ADD_DWARF: &[u8] = include_bytes!("../assets/fixtures/aarch64-add-dwarf.elf");
const PE_IMPORTS: &[u8] = include_bytes!("../assets/fixtures/pe-imports.exe");
const PE_STRIPPED: &[u8] = include_bytes!("../assets/fixtures/pe-stripped.exe");
const MACHO_X64_IMPORTS: &[u8] = include_bytes!("../assets/fixtures/macho-x64-imports");
const PE_LOADCFG: &[u8] = include_bytes!("../assets/fixtures/pe-loadcfg.exe");
const MACHO_X64_STRIPPED: &[u8] = include_bytes!("../assets/fixtures/macho-x64-stripped");
const RV32_DWARF_TYPES: &[u8] = include_bytes!("../assets/fixtures/rv32-dwarf-types.elf");
const RV32_NAMES: &[u8] = include_bytes!("../assets/fixtures/rv32-names.elf");
const RTTI_PAYLOAD: &[u8] = include_bytes!("../assets/fixtures/rtti-payload.bin");
const RTTI_ITANIUM: &[u8] = include_bytes!("../assets/fixtures/rtti-itanium.elf");
const VTABLE_ITANIUM: &[u8] = include_bytes!("../assets/fixtures/vtable-itanium.elf");
const RV32_EXTERN_DYNAMIC: &[u8] = include_bytes!("../assets/fixtures/rv32-extern-dynamic.elf");
const PROBE_COFF: &[u8] = include_bytes!("../assets/fixtures/probe-coff.bin");

#[derive(Clone, Debug)]
pub struct GenerateOptions {
    pub outdir: PathBuf,
    pub compiler_samples: bool,
    pub force_overwrite: bool,
    pub read_only: bool,
    pub process_timeout_secs: u64,
}

impl Default for GenerateOptions {
    fn default() -> Self {
        Self {
            outdir: crate::default_outdir(),
            compiler_samples: true,
            force_overwrite: false,
            read_only: false,
            process_timeout_secs: 120,
        }
    }
}

#[derive(Clone, Debug)]
pub struct GeneratedFile {
    pub name: String,
    pub path: PathBuf,
    pub description: String,
    pub size: u64,
    pub source: FileSource,
}

#[derive(Clone, Debug, Default)]
pub struct GenerateReport {
    pub files: Vec<GeneratedFile>,
    pub protection: ProtectionSummary,
}

pub fn generate(
    options: &GenerateOptions,
    log: &mut dyn FnMut(String),
) -> Result<GenerateReport, String> {
    let mut protector = OutputProtector::prepare(
        &options.outdir,
        ProtectionOptions {
            force_overwrite: options.force_overwrite,
            read_only: options.read_only,
        },
    )?;
    let mut report = GenerateReport::default();

    log("generating container-format fixtures...".to_string());
    write_blob(
        &mut protector,
        "rv32-firmware.elf",
        RV32_FIRMWARE,
        "ELF32, RV32IMC",
        FileSource::EmbeddedFixture,
        &mut report,
        log,
    )?;
    write_blob(
        &mut protector,
        "rv64-add.elf",
        RV64_ADD,
        "ELF64, RV64",
        FileSource::EmbeddedFixture,
        &mut report,
        log,
    )?;
    write_blob(
        &mut protector,
        "x64-add-dwarf.elf",
        X64_ADD_DWARF,
        "ELF64 + DWARF4, x86-64",
        FileSource::EmbeddedFixture,
        &mut report,
        log,
    )?;
    write_blob(
        &mut protector,
        "aarch64-add-dwarf.elf",
        AARCH64_ADD_DWARF,
        "ELF64 + DWARF4, AArch64",
        FileSource::EmbeddedFixture,
        &mut report,
        log,
    )?;
    write_blob(
        &mut protector,
        "pe-imports.exe",
        PE_IMPORTS,
        "PE32+, imports/exports",
        FileSource::EmbeddedFixture,
        &mut report,
        log,
    )?;
    write_blob(
        &mut protector,
        "pe-stripped.exe",
        PE_STRIPPED,
        "PE32+, stripped, .pdata only",
        FileSource::EmbeddedFixture,
        &mut report,
        log,
    )?;
    write_blob(
        &mut protector,
        "macho-x64-imports",
        MACHO_X64_IMPORTS,
        "thin Mach-O x86-64",
        FileSource::EmbeddedFixture,
        &mut report,
        log,
    )?;
    write_blob(
        &mut protector,
        "pe-loadcfg.exe",
        PE_LOADCFG,
        "PE32+, load-config/CF-guard + .xdata",
        FileSource::EmbeddedFixture,
        &mut report,
        log,
    )?;
    write_blob(
        &mut protector,
        "macho-x64-stripped",
        MACHO_X64_STRIPPED,
        "thin Mach-O, LC_FUNCTION_STARTS only",
        FileSource::EmbeddedFixture,
        &mut report,
        log,
    )?;

    let stripped = strip_elf32_symbols(RV32_FIRMWARE)?;
    write_blob(
        &mut protector,
        "rv32-stripped.elf",
        &stripped,
        "ELF32 stripped — discovery without symtab",
        FileSource::Synthesized,
        &mut report,
        log,
    )?;
    write_blob(
        &mut protector,
        "rv32-dwarf-types.elf",
        RV32_DWARF_TYPES,
        "ELF32 + DWARF4 typed-signature CU",
        FileSource::EmbeddedFixture,
        &mut report,
        log,
    )?;
    write_blob(
        &mut protector,
        "rv32-names.elf",
        RV32_NAMES,
        "stripped ELF32 + DWARF5 .debug_names index",
        FileSource::EmbeddedFixture,
        &mut report,
        log,
    )?;
    write_blob(
        &mut protector,
        "rtti-payload.bin",
        RTTI_PAYLOAD,
        "MSVC RTTI payload",
        FileSource::EmbeddedFixture,
        &mut report,
        log,
    )?;
    write_blob(
        &mut protector,
        "rtti-itanium.elf",
        RTTI_ITANIUM,
        "Itanium RTTI ELF32 fixture",
        FileSource::EmbeddedFixture,
        &mut report,
        log,
    )?;
    write_blob(
        &mut protector,
        "vtable-itanium.elf",
        VTABLE_ITANIUM,
        "stripped ELF32, Itanium vtables/RTTI",
        FileSource::EmbeddedFixture,
        &mut report,
        log,
    )?;
    write_blob(
        &mut protector,
        "rv32-extern-dynamic.elf",
        RV32_EXTERN_DYNAMIC,
        "ET_DYN shared object, undefined externals",
        FileSource::EmbeddedFixture,
        &mut report,
        log,
    )?;

    write_blob(
        &mut protector,
        "mips32be.bin",
        &be32(&MIPS_FN_WORDS),
        "MIPS32 big-endian SLEIGH raw blob @0x10000",
        FileSource::Synthesized,
        &mut report,
        log,
    )?;
    write_blob(
        &mut protector,
        "mips32le.bin",
        &le32(&MIPS_FN_WORDS),
        "MIPS32 little-endian SLEIGH raw blob @0x10000",
        FileSource::Synthesized,
        &mut report,
        log,
    )?;
    write_blob(
        &mut protector,
        "ppc32be.bin",
        &be32(&ppc_fn_words()),
        "PPC32 big-endian SLEIGH raw blob @0x10000",
        FileSource::Synthesized,
        &mut report,
        log,
    )?;
    write_blob(
        &mut protector,
        "ppc32le.bin",
        &le32(&ppc_fn_words()),
        "PPC32 little-endian SLEIGH raw blob @0x10000",
        FileSource::Synthesized,
        &mut report,
        log,
    )?;

    let (_entry32, text32_addr, text32) = elf_text(RV32_FIRMWARE)?;
    write_blob(
        &mut protector,
        "raw-rv32.bin",
        &text32,
        "flat RV32 .text blob, load at 0x1000",
        FileSource::Synthesized,
        &mut report,
        log,
    )?;
    let (_entry64, text64_addr, text64) = elf_text(X64_ADD_DWARF)?;
    write_blob(
        &mut protector,
        "raw-x64.bin",
        &text64,
        &format!("flat x64 .text blob, load at 0x{text64_addr:x}"),
        FileSource::Synthesized,
        &mut report,
        log,
    )?;

    let entry32 = elf_text(RV32_FIRMWARE)?.0;
    let entry_delta = entry32.wrapping_sub(text32_addr) as u32;
    let ihex = write_ihex(&text32, FLASH_BASE, FLASH_BASE.wrapping_add(entry_delta));
    write_blob(
        &mut protector,
        "firmware.hex",
        ihex.as_bytes(),
        &format!("Intel HEX @0x{FLASH_BASE:x}, entry record"),
        FileSource::Synthesized,
        &mut report,
        log,
    )?;
    let srec = write_srec(&text32, FLASH_BASE, FLASH_BASE.wrapping_add(entry_delta));
    write_blob(
        &mut protector,
        "firmware.srec",
        srec.as_bytes(),
        &format!("Motorola S-Record S3/S7 @0x{FLASH_BASE:x}"),
        FileSource::Synthesized,
        &mut report,
        log,
    )?;

    let x64_slice = thin_macho64(CPU_X86_64, 3, &X64_FN1, &X64_FN2);
    if x64_slice != MACHO_X64_STRIPPED {
        return Err("thin_macho64 drifted from the reference fixture".to_string());
    }
    let a64_slice = thin_macho64(CPU_ARM64, 0, &A64_FN1, &A64_FN2);
    let universal = write_fat_macho(&[(CPU_ARM64, 0, a64_slice), (CPU_X86_64, 3, x64_slice)]);
    write_blob(
        &mut protector,
        "macho-universal",
        &universal,
        "fat Mach-O, arm64 + x86_64 slices",
        FileSource::Synthesized,
        &mut report,
        log,
    )?;

    if options.compiler_samples {
        let objs = compiler::msvc_compile(
            &mut protector,
            &mut report,
            log,
            options.process_timeout_secs,
        )?;
        if !objs.is_empty() {
            let archive = write_ar(&objs);
            write_blob(
                &mut protector,
                "libmath.lib",
                &archive,
                "SysV ar archive of the COFF objects",
                FileSource::Archive,
                &mut report,
                log,
            )?;
        } else {
            write_fallback_archive(&mut protector, &mut report, log)?;
        }
        compiler::gcc_rust_compile(
            &mut protector,
            &mut report,
            log,
            options.process_timeout_secs,
        )?;
        compiler::go_compile(
            &mut protector,
            &mut report,
            log,
            options.process_timeout_secs,
        )?;
    } else {
        write_fallback_archive(&mut protector, &mut report, log)?;
        log("  compiler samples disabled — wrote deterministic fixtures only".to_string());
    }

    let protection = protector.finalize()?;
    if protection.backups_created > 0 {
        log(format!(
            "  safety: backed up {} pre-existing/modified file(s) under {}",
            protection.backups_created,
            protection
                .backup_dir
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "backup directory".to_string())
        ));
    }
    log(format!(
        "  protection: {} written, {} already up to date; manifest updated",
        protection.files_written, protection.files_unchanged
    ));
    report.protection = protection;
    log(format!("samples written to {}", options.outdir.display()));
    Ok(report)
}

fn write_fallback_archive(
    protector: &mut OutputProtector,
    report: &mut GenerateReport,
    log: &mut dyn FnMut(String),
) -> Result<(), String> {
    let archive = write_ar(&[("probe.obj".to_string(), PROBE_COFF.to_vec())]);
    write_blob(
        protector,
        "libmath.lib",
        &archive,
        "ar archive wrapping the embedded COFF probe",
        FileSource::Archive,
        report,
        log,
    )?;
    write_blob(
        protector,
        "probe.obj",
        PROBE_COFF,
        "COFF object fallback probe",
        FileSource::Copy,
        report,
        log,
    )
}

pub(crate) fn write_blob(
    protector: &mut OutputProtector,
    name: &str,
    data: &[u8],
    description: &str,
    source: FileSource,
    report: &mut GenerateReport,
    log: &mut dyn FnMut(String),
) -> Result<(), String> {
    let outcome = protector
        .write_bytes(name, data, description, source.clone())
        .map_err(|e| e.to_string())?;
    let path = protector.outdir().join(name);
    report.files.push(GeneratedFile {
        name: name.to_string(),
        path,
        description: description.to_string(),
        size: data.len() as u64,
        source,
    });
    let action = match outcome.action {
        WriteAction::Created => "written",
        WriteAction::Unchanged => "unchanged",
        WriteAction::Replaced => "replaced",
    };
    log(format!(
        "  {name} ({} bytes, {description}, {action})",
        data.len()
    ));
    if let Some(backup) = outcome.backup_path {
        log(format!(
            "  safety: previous {name} backed up to {}",
            backup.display()
        ));
    }
    Ok(())
}

pub fn elf_text(data: &[u8]) -> Result<(u64, u64, Vec<u8>), String> {
    if data.len() < 52 || &data[..4] != b"\x7fELF" {
        return Err("not an ELF".to_string());
    }
    let is64 = data[4] == 2;
    if data[4] != 1 && !is64 {
        return Err(format!("unsupported ELF class {}", data[4]));
    }
    if data[5] != 1 {
        return Err("fixture ELF extraction expects little-endian input".to_string());
    }
    let (entry, shoff, shentsize, shnum) = if is64 {
        (
            read_u64_le(data, 24)?,
            read_u64_le(data, 0x28)?,
            read_u16_le(data, 0x3a)? as usize,
            read_u16_le(data, 0x3c)? as usize,
        )
    } else {
        (
            read_u32_le(data, 24)? as u64,
            read_u32_le(data, 32)? as u64,
            read_u16_le(data, 46)? as usize,
            read_u16_le(data, 48)? as usize,
        )
    };
    if shentsize == 0 || shnum == 0 {
        return Err("ELF has no section headers".to_string());
    }
    for i in 0..shnum {
        let element = u64::try_from(i)
            .ok()
            .and_then(|i| i.checked_mul(shentsize as u64))
            .ok_or_else(|| "section header index overflow".to_string())?;
        let off64 = shoff
            .checked_add(element)
            .ok_or_else(|| "section header offset overflow".to_string())?;
        let off = usize::try_from(off64).map_err(|_| "section offset too large".to_string())?;
        let (sh_type, sh_flags, sh_addr, sh_offset, sh_size) = if is64 {
            (
                read_u32_le(data, off + 4)? as u64,
                read_u64_le(data, off + 8)?,
                read_u64_le(data, off + 16)?,
                read_u64_le(data, off + 24)?,
                read_u64_le(data, off + 32)?,
            )
        } else {
            (
                read_u32_le(data, off + 4)? as u64,
                read_u32_le(data, off + 8)? as u64,
                read_u32_le(data, off + 12)? as u64,
                read_u32_le(data, off + 16)? as u64,
                read_u32_le(data, off + 20)? as u64,
            )
        };
        if sh_flags & 0x4 != 0 && sh_type != 8 {
            let start =
                usize::try_from(sh_offset).map_err(|_| "section offset too large".to_string())?;
            let size =
                usize::try_from(sh_size).map_err(|_| "section size too large".to_string())?;
            let end = start
                .checked_add(size)
                .ok_or_else(|| "section extent overflow".to_string())?;
            if end > data.len() {
                return Err("executable section extends past end of file".to_string());
            }
            return Ok((entry, sh_addr, data[start..end].to_vec()));
        }
    }
    Err("no executable section found".to_string())
}

pub fn strip_elf32_symbols(data: &[u8]) -> Result<Vec<u8>, String> {
    if data.len() < 52 || &data[..4] != b"\x7fELF" || data[4] != 1 || data[5] != 1 {
        return Err("input is not a little-endian ELF32 file".to_string());
    }
    let mut out = data.to_vec();
    let shoff = read_u32_le(data, 32)? as usize;
    let shentsize = read_u16_le(data, 46)? as usize;
    let shnum = read_u16_le(data, 48)? as usize;
    if shnum == 0 {
        return Err("input has no section headers".to_string());
    }
    let table_bytes = shnum
        .checked_mul(shentsize)
        .ok_or_else(|| "section header table size overflow".to_string())?;
    let table_end = shoff
        .checked_add(table_bytes)
        .ok_or_else(|| "section header table offset overflow".to_string())?;
    if shentsize < 40 || table_end > data.len() {
        return Err("malformed section header table".to_string());
    }

    let mut nullify = BTreeSet::new();
    for i in 0..shnum {
        let element = i
            .checked_mul(shentsize)
            .ok_or_else(|| "section header index overflow".to_string())?;
        let off = shoff
            .checked_add(element)
            .ok_or_else(|| "section header offset overflow".to_string())?;
        let sh_type = read_u32_le(data, off + 4)?;
        if sh_type == 2 || sh_type == 11 {
            nullify.insert(i);
            let link = read_u32_le(data, off + 24)? as usize;
            if link < shnum {
                nullify.insert(link);
            }
        }
    }
    if nullify.is_empty() {
        return Err("no symbol table sections found".to_string());
    }
    for i in nullify {
        let element = i
            .checked_mul(shentsize)
            .ok_or_else(|| "section header index overflow".to_string())?;
        let off = shoff
            .checked_add(element)
            .and_then(|off| off.checked_add(4))
            .ok_or_else(|| "section header offset overflow".to_string())?;
        write_u32_le(&mut out, off, 0)?;
    }
    Ok(out)
}

fn hex_upper(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(data.len() * 2);
    for &b in data {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn ihex_record(rectype: u8, addr: u16, payload: &[u8]) -> String {
    let mut body = vec![payload.len() as u8, (addr >> 8) as u8, addr as u8, rectype];
    body.extend_from_slice(payload);
    let sum = body.iter().fold(0u8, |a, b| a.wrapping_add(*b));
    let cks = 0u8.wrapping_sub(sum);
    format!(":{}{cks:02X}", hex_upper(&body))
}

pub fn write_ihex(data: &[u8], base: u32, entry: u32) -> String {
    let mut lines = Vec::new();
    let mut cur_upper: Option<u32> = None;
    for off in (0..data.len()).step_by(16) {
        let addr = base.wrapping_add(off as u32);
        let upper = addr >> 16;
        if Some(upper) != cur_upper {
            lines.push(ihex_record(4, 0, &(upper as u16).to_be_bytes()));
            cur_upper = Some(upper);
        }
        let end = (off + 16).min(data.len());
        lines.push(ihex_record(0, (addr & 0xffff) as u16, &data[off..end]));
    }
    lines.push(ihex_record(5, 0, &entry.to_be_bytes()));
    lines.push(ihex_record(1, 0, &[]));
    join_text_lines(&lines)
}

fn srec_line(rtype: u8, addr: u32, payload: &[u8]) -> String {
    let alen = match rtype {
        0 | 1 | 5 | 9 => 2,
        2 | 6 | 8 => 3,
        3 | 7 => 4,
        _ => panic!("unsupported S-record type {rtype}"),
    };
    let count = alen + payload.len() + 1;
    let mut body = vec![count as u8];
    body.extend_from_slice(&addr.to_be_bytes()[4 - alen..]);
    body.extend_from_slice(payload);
    let sum = body.iter().fold(0u8, |a, b| a.wrapping_add(*b));
    let cks = 0xffu8.wrapping_sub(sum);
    format!("S{rtype}{}{cks:02X}", hex_upper(&body))
}

pub fn write_srec(data: &[u8], base: u32, entry: u32) -> String {
    let mut lines = vec![srec_line(0, 0, b"CRUCIBLE\0\0")];
    let mut nrec = 0u32;
    for off in (0..data.len()).step_by(16) {
        let end = (off + 16).min(data.len());
        lines.push(srec_line(3, base.wrapping_add(off as u32), &data[off..end]));
        nrec += 1;
    }
    lines.push(srec_line(5, nrec, &[]));
    lines.push(srec_line(7, entry, &[]));
    join_text_lines(&lines)
}

fn join_text_lines(lines: &[String]) -> String {
    #[cfg(windows)]
    const EOL: &str = "\r\n";
    #[cfg(not(windows))]
    const EOL: &str = "\n";
    lines.join(EOL) + EOL
}

fn padded_ascii(text: &str, width: usize) -> Vec<u8> {
    let mut bytes = text.as_bytes().to_vec();
    bytes.resize(width, b' ');
    bytes.truncate(width);
    bytes
}

fn ar_member(name: &str, data: &[u8]) -> Vec<u8> {
    let mut header = Vec::with_capacity(60);
    header.extend_from_slice(&padded_ascii(name, 16));
    header.extend_from_slice(&padded_ascii("0", 12));
    header.extend_from_slice(&padded_ascii("0", 6));
    header.extend_from_slice(&padded_ascii("0", 6));
    header.extend_from_slice(&padded_ascii("100644", 8));
    header.extend_from_slice(&padded_ascii(&data.len().to_string(), 10));
    header.extend_from_slice(b"`\n");
    debug_assert_eq!(header.len(), 60);
    let mut out = header;
    out.extend_from_slice(data);
    if data.len() & 1 != 0 {
        out.push(b'\n');
    }
    out
}

pub fn write_ar(members: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut out = b"!<arch>\n".to_vec();
    for (name, data) in members {
        out.extend_from_slice(&ar_member(name, data));
    }
    out
}

pub const MACHO_VMADDR: u64 = 0x1_0000_0000;
pub const MACHO_TEXT_OFF: u64 = 0xf0;
pub const CPU_X86_64: u32 = 0x0100_0007;
pub const CPU_ARM64: u32 = 0x0100_000c;

pub const X64_FN1: [u8; 8] = [0x48, 0x89, 0xf8, 0x48, 0x01, 0xf0, 0xc3, 0x90];
pub const X64_FN2: [u8; 8] = [0x89, 0xf8, 0xc3, 0x90, 0x90, 0x90, 0x90, 0x90];
pub const A64_FN1: [u8; 8] = [0x00, 0x00, 0x01, 0x8b, 0xc0, 0x03, 0x5f, 0xd6];
pub const A64_FN2: [u8; 8] = [0xe0, 0x03, 0x01, 0xaa, 0xc0, 0x03, 0x5f, 0xd6];

pub fn thin_macho64(cputype: u32, cpusubtype: u32, fn1: &[u8; 8], fn2: &[u8; 8]) -> Vec<u8> {
    let mut code = Vec::with_capacity(16);
    code.extend_from_slice(fn1);
    code.extend_from_slice(fn2);
    let filesize = 0x108usize;
    let funcstarts_off = 0x100usize;
    let funcstarts = [0xf0, 0x01, 0x08];
    let text_addr = MACHO_VMADDR + MACHO_TEXT_OFF;
    let mut b = vec![0u8; filesize];

    b[0..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
    put32(&mut b, 4, cputype);
    put32(&mut b, 8, cpusubtype);
    put32(&mut b, 12, 2);
    put32(&mut b, 16, 3);
    put32(&mut b, 20, 192);
    put32(&mut b, 24, 0);
    put32(&mut b, 28, 0);

    let c = 0x20usize;
    put32(&mut b, c, 0x19);
    put32(&mut b, c + 4, 152);
    b[c + 8..c + 14].copy_from_slice(b"__TEXT");
    put64(&mut b, c + 24, MACHO_VMADDR);
    put64(&mut b, c + 32, 0x1000);
    put64(&mut b, c + 40, 0);
    put64(&mut b, c + 48, filesize as u64);
    put32(&mut b, c + 56, 5);
    put32(&mut b, c + 60, 5);
    put32(&mut b, c + 64, 1);
    put32(&mut b, c + 68, 0);

    let s = c + 72;
    b[s..s + 6].copy_from_slice(b"__text");
    b[s + 16..s + 22].copy_from_slice(b"__TEXT");
    put64(&mut b, s + 32, text_addr);
    put64(&mut b, s + 40, code.len() as u64);
    put32(&mut b, s + 48, MACHO_TEXT_OFF as u32);
    put32(&mut b, s + 52, 4);
    put32(&mut b, s + 56, 0);
    put32(&mut b, s + 60, 0);
    put32(&mut b, s + 64, 0x8000_0400);
    put32(&mut b, s + 68, 0);
    put32(&mut b, s + 72, 0);
    put32(&mut b, s + 76, 0);

    let c = 0xb8usize;
    put32(&mut b, c, 0x26);
    put32(&mut b, c + 4, 16);
    put32(&mut b, c + 8, funcstarts_off as u32);
    put32(&mut b, c + 12, funcstarts.len() as u32);

    let c = 0xc8usize;
    put32(&mut b, c, 0x8000_0028);
    put32(&mut b, c + 4, 24);
    put64(&mut b, c + 8, MACHO_TEXT_OFF + 8);
    put64(&mut b, c + 16, 0);

    let text_off = MACHO_TEXT_OFF as usize;
    b[text_off..text_off + code.len()].copy_from_slice(&code);
    b[funcstarts_off..funcstarts_off + funcstarts.len()].copy_from_slice(&funcstarts);
    b
}

pub fn write_fat_macho(slices: &[(u32, u32, Vec<u8>)]) -> Vec<u8> {
    let align = 4u32;
    let alignment = 1usize << align;
    let hdr = 8 + 20 * slices.len();
    let align_up = |x: usize| (x + alignment - 1) & !(alignment - 1);
    let mut offsets = Vec::with_capacity(slices.len());
    let mut cur = align_up(hdr);
    for (_, _, data) in slices {
        offsets.push(cur);
        cur = align_up(cur + data.len());
    }
    let mut out = vec![0u8; cur];
    put32be(&mut out, 0, 0xcafe_babe);
    put32be(&mut out, 4, slices.len() as u32);
    for (i, ((cputype, cpusubtype, data), off)) in slices.iter().zip(offsets.iter()).enumerate() {
        let at = 8 + 20 * i;
        put32be(&mut out, at, *cputype);
        put32be(&mut out, at + 4, *cpusubtype);
        put32be(&mut out, at + 8, *off as u32);
        put32be(&mut out, at + 12, data.len() as u32);
        put32be(&mut out, at + 16, align);
        out[*off..*off + data.len()].copy_from_slice(data);
    }
    out
}

pub const MIPS_FN_WORDS: [u32; 13] = [
    0x27bdffe0, 0xafbf001c, 0xafb00018, 0x00808021, 0x8c880000, 0x25090005, 0x01095021, 0xac8a0004,
    0x8e020000, 0x8fbf001c, 0x27bd0020, 0x03e00008, 0x00000000,
];

fn ppc_ityp(op: u32, rt: u32, ra: u32, simm: i32) -> u32 {
    (op << 26) | (rt << 21) | (ra << 16) | ((simm as u32) & 0xffff)
}

fn ppc_xform(op: u32, rt: u32, ra: u32, rb: u32, xo: u32) -> u32 {
    (op << 26) | (rt << 21) | (ra << 16) | (rb << 11) | (xo << 1)
}

fn ppc_spr(op: u32, rt: u32, sprv: u32, xo: u32) -> u32 {
    (op << 26) | (rt << 21) | ((sprv & 0x1f) << 16) | ((sprv >> 5) << 11) | (xo << 1)
}

pub fn ppc_fn_words() -> [u32; 14] {
    [
        ppc_ityp(37, 1, 1, -32),
        ppc_spr(31, 0, 8, 339),
        ppc_ityp(36, 0, 1, 36),
        ppc_ityp(36, 14, 1, 28),
        ppc_ityp(32, 11, 3, 0),
        ppc_ityp(14, 12, 11, 5),
        ppc_xform(31, 4, 11, 12, 266),
        ppc_ityp(36, 4, 3, 4),
        ppc_ityp(32, 3, 3, 0),
        ppc_ityp(32, 0, 1, 36),
        ppc_spr(31, 0, 8, 467),
        ppc_ityp(32, 14, 1, 28),
        ppc_ityp(14, 1, 1, 32),
        0x4e800020,
    ]
}

pub fn be32(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_be_bytes()).collect()
}

pub fn le32(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}

fn read_u16_le(data: &[u8], off: usize) -> Result<u16, String> {
    let end = off
        .checked_add(2)
        .ok_or_else(|| "u16 offset overflow".to_string())?;
    let bytes = data
        .get(off..end)
        .ok_or_else(|| format!("truncated u16 at 0x{off:x}"))?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_u32_le(data: &[u8], off: usize) -> Result<u32, String> {
    let end = off
        .checked_add(4)
        .ok_or_else(|| "u32 offset overflow".to_string())?;
    let bytes = data
        .get(off..end)
        .ok_or_else(|| format!("truncated u32 at 0x{off:x}"))?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_u64_le(data: &[u8], off: usize) -> Result<u64, String> {
    let end = off
        .checked_add(8)
        .ok_or_else(|| "u64 offset overflow".to_string())?;
    let bytes = data
        .get(off..end)
        .ok_or_else(|| format!("truncated u64 at 0x{off:x}"))?;
    Ok(u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

fn write_u32_le(data: &mut [u8], off: usize, value: u32) -> Result<(), String> {
    let end = off
        .checked_add(4)
        .ok_or_else(|| "u32 write offset overflow".to_string())?;
    let dst = data
        .get_mut(off..end)
        .ok_or_else(|| format!("truncated u32 write at 0x{off:x}"))?;
    dst.copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn put32(data: &mut [u8], off: usize, value: u32) {
    data[off..off + 4].copy_from_slice(&value.to_le_bytes());
}

fn put64(data: &mut [u8], off: usize, value: u64) {
    data[off..off + 8].copy_from_slice(&value.to_le_bytes());
}

fn put32be(data: &mut [u8], off: usize, value: u32) {
    data[off..off + 4].copy_from_slice(&value.to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thin_macho64_matches_reference_fixture() {
        assert_eq!(
            thin_macho64(CPU_X86_64, 3, &X64_FN1, &X64_FN2),
            MACHO_X64_STRIPPED
        );
    }

    #[test]
    fn elf_text_extracts_rv32_executable_section() {
        let (entry, addr, text) = elf_text(RV32_FIRMWARE).unwrap();
        assert_eq!(addr, 0x1000);
        assert_eq!(entry, 0x1038);
        assert!(!text.is_empty());
    }

    #[test]
    fn stripped_fixture_removes_symbol_sections() {
        let stripped = strip_elf32_symbols(RV32_FIRMWARE).unwrap();
        assert_eq!(stripped.len(), RV32_FIRMWARE.len());
        assert_ne!(stripped, RV32_FIRMWARE);
    }

    #[test]
    fn firmware_checksums_are_standards_compliant() {
        let line = srec_line(
            1,
            0,
            &[
                0x28, 0x5f, 0x24, 0x5f, 0x22, 0x12, 0x22, 0x6a, 0x00, 0x04, 0x24, 0x29, 0x00, 0x08,
                0x23, 0x7c,
            ],
        );
        assert_eq!(line, "S1130000285F245F2212226A000424290008237C2A");
    }

    #[test]
    fn ar_member_headers_are_sixty_bytes() {
        let archive = write_ar(&[("x.o".to_string(), vec![1, 2, 3])]);
        assert_eq!(&archive[..8], b"!<arch>\n");
        assert_eq!(&archive[8 + 58..8 + 60], b"`\n");
    }

    #[test]
    fn generation_blocks_foreign_collision_without_force() {
        let td = tempfile::tempdir().unwrap();
        let foreign = td.path().join("rv32-firmware.elf");
        std::fs::write(&foreign, b"user-owned data").unwrap();
        let options = GenerateOptions {
            outdir: td.path().to_path_buf(),
            compiler_samples: false,
            force_overwrite: false,
            read_only: false,
            process_timeout_secs: 120,
        };
        let error = generate(&options, &mut |_| {}).unwrap_err();
        assert!(error.contains("refusing to overwrite unmanaged file"));
        assert_eq!(std::fs::read(&foreign).unwrap(), b"user-owned data");
    }

    #[test]
    fn legacy_corpus_migration_backs_up_collision_without_force() {
        let td = tempfile::tempdir().unwrap();
        std::fs::write(td.path().join("generate_samples.py"), b"legacy").unwrap();
        let foreign = td.path().join("rv32-firmware.elf");
        std::fs::write(&foreign, b"legacy user data").unwrap();
        let options = GenerateOptions {
            outdir: td.path().to_path_buf(),
            compiler_samples: false,
            force_overwrite: false,
            read_only: false,
            process_timeout_secs: 120,
        };
        let report = generate(&options, &mut |_| {}).unwrap();
        assert!(report.protection.backups_created >= 1);
        assert_eq!(std::fs::read(&foreign).unwrap(), super::RV32_FIRMWARE);
    }

    #[test]
    fn generation_force_backs_up_foreign_collision() {
        let td = tempfile::tempdir().unwrap();
        let foreign = td.path().join("rv32-firmware.elf");
        std::fs::write(&foreign, b"user-owned data").unwrap();
        let options = GenerateOptions {
            outdir: td.path().to_path_buf(),
            compiler_samples: false,
            force_overwrite: true,
            read_only: false,
            process_timeout_secs: 120,
        };
        let report = generate(&options, &mut |_| {}).unwrap();
        assert!(report.protection.backups_created >= 1);
        assert_eq!(std::fs::read(&foreign).unwrap(), super::RV32_FIRMWARE);
        let backup_root = td.path().join(crate::protect::BACKUP_DIR_NAME);
        let backed_up = std::fs::read_dir(&backup_root)
            .unwrap()
            .filter_map(Result::ok)
            .any(|run_dir| {
                std::fs::read_dir(run_dir.path())
                    .unwrap()
                    .filter_map(Result::ok)
                    .any(|entry| {
                        entry.file_name() == "rv32-firmware.elf"
                            && std::fs::read(entry.path()).unwrap() == b"user-owned data"
                    })
            });
        assert!(backed_up);
    }

    #[test]
    fn deterministic_generated_outputs_match_reference_hashes() {
        use sha2::{Digest, Sha256};

        let td = tempfile::tempdir().unwrap();
        let options = GenerateOptions {
            outdir: td.path().to_path_buf(),
            compiler_samples: false,
            force_overwrite: false,
            read_only: false,
            process_timeout_secs: 120,
        };
        generate(&options, &mut |_| {}).unwrap();

        #[cfg(windows)]
        let (hex_hash, srec_hash) = (
            "b1b4950af5f78341646393b0a68163953ce04e751e2943e087d440f048a70289",
            "3f191df95e22921c5d509148e069fecb440cea408142e91fa27d74fe4a47edab",
        );
        #[cfg(not(windows))]
        let (hex_hash, srec_hash) = (
            "97ee6a04fadd7fc37093958dc2392472f1d3747fea9f8d7c02d45c6f8bdfc944",
            "d16988f5340967413eee2cfef903b2bd7b0991a3f4172622ffce497ead05d738",
        );
        let expected = [
            (
                "rv32-stripped.elf",
                "baeeb06e6498cb5e39e84dcd1f0e0e1a56e81b7f5739cf40a6e7c933323b510d",
            ),
            (
                "raw-rv32.bin",
                "5e80ee2cb49c17efdad8adc8eb0f681991e87d310ca90589a11cd3859d3ced41",
            ),
            (
                "raw-x64.bin",
                "8686792a11fa632d29c93feaad7cd19804a25455da3953773ccb95dca6f679f0",
            ),
            ("firmware.hex", hex_hash),
            ("firmware.srec", srec_hash),
            (
                "macho-universal",
                "9f1eb013325f4d16d897f94a2be700c508861550c0f55ee526f6709009cb029d",
            ),
            (
                "mips32be.bin",
                "02ffd7822f55ae0eb99c92d595be46268388775c8db0950fcc27b001a080b414",
            ),
            (
                "mips32le.bin",
                "2e3febd6579d5986b2e81db17f46f7f6672dd02271ef252ef46164e21a039b5a",
            ),
            (
                "ppc32be.bin",
                "a1c6813999b5e132d2e41f9590b92a0f3601bc0fb8d2fce861f15a1a64e16bd3",
            ),
            (
                "ppc32le.bin",
                "58e78b0a2df1c06147b04583f8b226ab647652ac9d28be97307b2ea64d426888",
            ),
        ];
        for (name, hash) in expected {
            let data = std::fs::read(td.path().join(name)).unwrap();
            let digest = Sha256::digest(&data);
            let actual = digest
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>();
            assert_eq!(actual, hash, "{name}");
        }
    }
}
