use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::process::{CapturedOutput, ProcessLimits};
use crate::protect::atomic_write;

#[derive(Clone, Debug)]
pub struct VerifyOptions {
    pub outdir: PathBuf,
    pub decomp: PathBuf,
    pub resiggen: PathBuf,
    pub timeout_secs: u64,
}

impl Default for VerifyOptions {
    fn default() -> Self {
        Self {
            outdir: crate::default_outdir(),
            decomp: crate::default_decomp(),
            resiggen: crate::default_resiggen(),
            timeout_secs: 120,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct VerifyRow {
    pub ok: bool,
    pub description: String,
    pub args: String,
    pub error: String,
    pub duration_ms: u128,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub stdout_tail: String,
    pub stderr_tail: String,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct VerifyReport {
    pub schema: u32,
    pub generated_unix: u64,
    pub timeout_secs: u64,
    pub rows: Vec<VerifyRow>,
    pub failed: usize,
}

pub fn verify(
    options: &VerifyOptions,
    log: &mut dyn FnMut(String),
) -> Result<VerifyReport, String> {
    if !options.decomp.is_file() {
        return Err(format!(
            "decompiler not found or not a file: {}",
            options.decomp.display()
        ));
    }
    log("verifying samples against the analyzers...".to_string());
    let outdir = &options.outdir;
    let d = &options.decomp;
    let mut rows = Vec::new();
    let checker = Checker {
        timeout_secs: options.timeout_secs,
    };

    checker.check(
        &mut rows,
        "ELF32 RV32 (legacy path)",
        argv(&[d], &["--list"], &[outdir.join("rv32-firmware.elf")]),
        Some("0x"),
        None,
    );
    checker.check(
        &mut rows,
        "ELF32 RV32 via --image",
        argv(
            &[d],
            &["--image", "--list"],
            &[outdir.join("rv32-firmware.elf")],
        ),
        Some("0x"),
        None,
    );
    checker.check(
        &mut rows,
        "ELF64 RV64",
        argv(
            &[d],
            &["--image", "--func", "add"],
            &[outdir.join("rv64-add.elf")],
        ),
        Some("int64_t add("),
        None,
    );
    checker.check(
        &mut rows,
        "ELF64 x86-64+DWARF",
        argv(
            &[d],
            &["--image", "--func", "add"],
            &[outdir.join("x64-add-dwarf.elf")],
        ),
        Some("add"),
        None,
    );
    checker.check(
        &mut rows,
        "ELF64 AArch64+DWARF",
        argv(
            &[d],
            &["--image", "--func", "add"],
            &[outdir.join("aarch64-add-dwarf.elf")],
        ),
        Some("add"),
        None,
    );
    checker.check(
        &mut rows,
        "PE32+ imports/exports",
        argv(
            &[d],
            &["--image", "--list"],
            &[outdir.join("pe-imports.exe")],
        ),
        Some("main"),
        None,
    );
    checker.check(
        &mut rows,
        "PE32+ stripped .pdata",
        argv(
            &[d],
            &["--image", "--list"],
            &[outdir.join("pe-stripped.exe")],
        ),
        Some("fn_"),
        None,
    );

    if outdir.join("hello-msvc.exe").exists() {
        checker.check(
            &mut rows,
            "PE32+ real MSVC exe",
            argv(
                &[d],
                &["--image", "--list"],
                &[outdir.join("hello-msvc.exe")],
            ),
            None,
            None,
        );
    }
    if outdir.join("hello-msvc-x86.exe").exists() {
        checker.check(
            &mut rows,
            "PE32 real MSVC exe (no x86-32 backend)",
            argv(
                &[d],
                &["--image", "--list"],
                &[outdir.join("hello-msvc-x86.exe")],
            ),
            None,
            Some("unsupported architecture"),
        );
    }

    checker.check(
        &mut rows,
        "thin Mach-O x86-64",
        argv(
            &[d],
            &["--image", "--func", "caller"],
            &[outdir.join("macho-x64-imports")],
        ),
        Some("caller"),
        None,
    );
    checker.check(
        &mut rows,
        "fat/universal Mach-O",
        argv(
            &[d],
            &["--image", "--list"],
            &[outdir.join("macho-universal")],
        ),
        Some("fn_"),
        None,
    );
    checker.check(
        &mut rows,
        "Intel HEX",
        argv(&[d], &["--image", "--json"], &[outdir.join("firmware.hex")]),
        None,
        None,
    );
    checker.check(
        &mut rows,
        "Motorola S-Record (standards-compliant checksums)",
        argv(
            &[d],
            &["--image", "--json"],
            &[outdir.join("firmware.srec")],
        ),
        None,
        None,
    );
    checker.check(
        &mut rows,
        "raw RV32 blob",
        argv(
            &[d],
            &["--image", "--raw", "0x1000", "--arch", "rv32", "--json"],
            &[outdir.join("raw-rv32.bin")],
        ),
        None,
        None,
    );
    checker.check(
        &mut rows,
        "raw x64 blob",
        argv(
            &[d],
            &["--image", "--raw", "0x10000", "--arch", "x64", "--json"],
            &[outdir.join("raw-x64.bin")],
        ),
        None,
        None,
    );

    checker.check(
        &mut rows,
        "PE32+ load-config/CF-guard",
        argv(
            &[d],
            &["--image", "--list"],
            &[outdir.join("pe-loadcfg.exe")],
        ),
        Some("fn_"),
        None,
    );
    checker.check(
        &mut rows,
        "stripped Mach-O (funcstarts)",
        argv(
            &[d],
            &["--image", "--list"],
            &[outdir.join("macho-x64-stripped")],
        ),
        Some("fn_"),
        None,
    );
    checker.check(
        &mut rows,
        "stripped ELF32 discovery",
        argv(&[d], &["--list"], &[outdir.join("rv32-stripped.elf")]),
        Some("sub_"),
        None,
    );
    checker.check(
        &mut rows,
        "ELF32+DWARF typed signature",
        argv(&[d], &["--list"], &[outdir.join("rv32-dwarf-types.elf")]),
        None,
        None,
    );
    checker.check(
        &mut rows,
        "DWARF5 .debug_names naming",
        argv(&[d], &["--list"], &[outdir.join("rv32-names.elf")]),
        Some("dwmain"),
        None,
    );
    checker.check(
        &mut rows,
        "RTTI inventory (ELF32)",
        argv(&[d], &["--rtti"], &[outdir.join("rtti-itanium.elf")]),
        Some("itanium"),
        None,
    );
    checker.check(
        &mut rows,
        "RTTI inventory (raw blob)",
        argv(
            &[d],
            &["--image", "--raw", "0x8000", "--rtti"],
            &[outdir.join("rtti-payload.bin")],
        ),
        None,
        None,
    );
    checker.check(
        &mut rows,
        "vtable/RTTI stripped ELF32",
        argv(&[d], &["--rtti"], &[outdir.join("vtable-itanium.elf")]),
        None,
        None,
    );
    checker.check(
        &mut rows,
        "ET_DYN externals ELF32",
        argv(&[d], &["--list"], &[outdir.join("rv32-extern-dynamic.elf")]),
        None,
        None,
    );

    let specs = crate::crucible_root()
        .join("libs")
        .join("dc_sleigh")
        .join("specs");
    for (arch, specfile) in [
        ("mips32be", "mips32/mips32be.slaspec"),
        ("mips32le", "mips32/mips32le.slaspec"),
        ("ppc32be", "ppc/ppc32be.slaspec"),
        ("ppc32le", "ppc/ppc32le.slaspec"),
    ] {
        let blob = outdir.join(format!("{arch}.bin"));
        let spec = specs.join(specfile);
        if blob.exists() && spec.exists() {
            let mut command = argv(&[d], &["--image", "--raw", "0x10000", "--sleigh"], &[spec]);
            command.push(OsString::from("--all"));
            command.push(blob.as_os_str().to_os_string());
            checker.check(
                &mut rows,
                &format!("SLEIGH {arch} blob"),
                command,
                Some("return"),
                None,
            );
        }
    }

    if outdir.join("hello-debug.exe").exists() {
        checker.check(
            &mut rows,
            "PE+PDB line-info enrichment",
            argv(
                &[d],
                &["--image", "--all"],
                &[outdir.join("hello-debug.exe")],
            ),
            Some("hello-debug.c:"),
            None,
        );
        checker.check(
            &mut rows,
            "PE+PDB procedure names",
            argv(
                &[d],
                &["--image", "--list"],
                &[outdir.join("hello-debug.exe")],
            ),
            Some("fib"),
            None,
        );
    }
    if outdir.join("mathlib.dll").exists() {
        checker.check(
            &mut rows,
            "MSVC DLL exports",
            argv(&[d], &["--image", "--list"], &[outdir.join("mathlib.dll")]),
            Some("add"),
            None,
        );
    }
    if outdir.join("gcc-mingw.exe").exists() {
        checker.check(
            &mut rows,
            "MinGW GCC PE32+",
            argv(
                &[d],
                &["--image", "--list"],
                &[outdir.join("gcc-mingw.exe")],
            ),
            None,
            None,
        );
    }
    if outdir.join("rust-fib.exe").exists() {
        checker.check(
            &mut rows,
            "rustc PE32+",
            argv(&[d], &["--image", "--list"], &[outdir.join("rust-fib.exe")]),
            None,
            None,
        );
    }
    if outdir.join("go-hello.exe").exists() {
        checker.check(
            &mut rows,
            "Go PE32+ (pclntab names on PE)",
            argv(&[d], &["--image", "--list"], &[outdir.join("go-hello.exe")]),
            Some("main.fib"),
            None,
        );
    }
    for (gobin, tag) in [
        ("go-hello-linux-x64", "x86-64"),
        ("go-hello-linux-arm64", "AArch64"),
        ("go-hello-linux-riscv64", "RV64"),
    ] {
        if outdir.join(gobin).exists() {
            checker.check(
                &mut rows,
                &format!("Go Linux ELF64 {tag} (pclntab names)"),
                argv(&[d], &["--image", "--list"], &[outdir.join(gobin)]),
                Some("main.fib"),
                None,
            );
        }
    }
    if outdir.join("go-hello-stripped-darwin-x64").exists() {
        let gomacho = outdir.join("go-hello-stripped-darwin-x64");
        checker.check(
            &mut rows,
            "Go stripped darwin Mach-O x64 (pclntab-only names)",
            argv(&[d], &["--image", "--list"], std::slice::from_ref(&gomacho)),
            Some("main.fib"),
            None,
        );
        checker.check(
            &mut rows,
            "Go stripped darwin Mach-O x64 decompile main.fib",
            argv(&[d], &["--image", "--func", "main.fib"], &[gomacho]),
            Some("main"),
            None,
        );
    }
    if outdir.join("go-hello-stripped.exe").exists() {
        let gope = outdir.join("go-hello-stripped.exe");
        checker.check(
            &mut rows,
            "Go PE32+ stripped (pclntab-only names on PE)",
            argv(&[d], &["--image", "--list"], std::slice::from_ref(&gope)),
            Some("main.fib"),
            None,
        );
        checker.check(
            &mut rows,
            "Go PE32+ stripped decompile main.fib",
            argv(&[d], &["--image", "--func", "main.fib"], &[gope]),
            Some("main"),
            None,
        );
    }
    if outdir.join("go-hello-stripped-linux-x64").exists() {
        let gostr = outdir.join("go-hello-stripped-linux-x64");
        checker.check(
            &mut rows,
            "Go stripped ELF64 x64 (pclntab-only names)",
            argv(&[d], &["--image", "--list"], std::slice::from_ref(&gostr)),
            Some("main.fib"),
            None,
        );
        checker.check(
            &mut rows,
            "Go stripped ELF64 x64 decompile main.fib (textStart fix)",
            argv(&[d], &["--image", "--func", "main.fib"], &[gostr]),
            Some("main"),
            None,
        );
    }
    if outdir.join("diffme-O0.exe").exists() && outdir.join("diffme-O2.exe").exists() {
        checker.check(
            &mut rows,
            "--diff BSim O0-vs-O2 pair",
            argv(
                &[d],
                &["--diff"],
                &[outdir.join("diffme-O0.exe"), outdir.join("diffme-O2.exe")],
            ),
            None,
            None,
        );
    }

    if options.resiggen.is_file() {
        match tempfile::tempdir() {
            Ok(td) => {
                for obj in ["math-msvc.obj", "probe.obj"] {
                    let obj_path = outdir.join(obj);
                    if obj_path.exists() {
                        checker.check(
                            &mut rows,
                            &format!("COFF object {obj} (re-siggen)"),
                            argv(
                                &[options.resiggen.as_path()],
                                &["--out"],
                                &[td.path().join("o.resig"), obj_path],
                            ),
                            None,
                            None,
                        );
                        break;
                    }
                }
                let lib = outdir.join("libmath.lib");
                if lib.exists() {
                    checker.check(
                        &mut rows,
                        "static archive libmath.lib (re-siggen)",
                        argv(
                            &[options.resiggen.as_path()],
                            &["--out"],
                            &[td.path().join("l.resig"), lib],
                        ),
                        None,
                        None,
                    );
                }
            }
            Err(e) => log(format!(
                "  note: cannot create re-siggen temp directory: {e}"
            )),
        }
    } else {
        log(format!(
            "  note: re-siggen not found at {}; skipping COFF/archive verification",
            options.resiggen.display()
        ));
    }

    let width = rows.iter().map(|r| r.description.len()).max().unwrap_or(0);
    let mut failed = 0;
    for row in &rows {
        let status = if row.ok { "PASS" } else { "FAIL" };
        let mut line = format!(
            "  {status}  {:width$}  | {}",
            row.description,
            row.args,
            width = width
        );
        if !row.ok && !row.error.is_empty() {
            line.push_str(&format!("  -- {}", row.error));
        }
        log(line);
        if !row.ok {
            failed += 1;
        }
    }
    log(format!(
        "{}/{} verification checks passed",
        rows.len() - failed,
        rows.len()
    ));
    Ok(VerifyReport {
        schema: 1,
        generated_unix: unix_time(),
        timeout_secs: options.timeout_secs,
        rows,
        failed,
    })
}

fn argv(programs: &[&Path], flags: &[&str], paths: &[PathBuf]) -> Vec<OsString> {
    let mut out: Vec<OsString> = programs
        .iter()
        .map(|p| p.as_os_str().to_os_string())
        .collect();
    out.extend(flags.iter().map(OsString::from));
    out.extend(paths.iter().map(|p| p.as_os_str().to_os_string()));
    out
}

struct Checker {
    timeout_secs: u64,
}

impl Checker {
    fn check(
        &self,
        rows: &mut Vec<VerifyRow>,
        description: &str,
        command: Vec<OsString>,
        needle: Option<&str>,
        xfail: Option<&str>,
    ) {
        let result = run_capture(&command, self.timeout_secs);
        let stdout = String::from_utf8_lossy(&result.stdout).to_string();
        let stderr = String::from_utf8_lossy(&result.stderr).to_string();
        let mut tail = stderr
            .trim()
            .lines()
            .last()
            .unwrap_or("")
            .chars()
            .take(110)
            .collect::<String>();
        if result.timed_out {
            tail = format!("timed out after {}s", self.timeout_secs);
        } else if result.capture_incomplete && tail.is_empty() {
            tail = "output capture incomplete".to_string();
        }

        let mut desc = description.to_string();
        let ok = if let Some(expected_error) = xfail {
            desc.push_str("  [expected failure]");
            !result.success && stderr.contains(expected_error)
        } else {
            result.success && needle.map(|n| stdout.contains(n)).unwrap_or(true)
        };
        rows.push(VerifyRow {
            ok,
            description: desc,
            args: command[1..]
                .iter()
                .map(|a| a.to_string_lossy().to_string())
                .collect::<Vec<_>>()
                .join(" "),
            error: if ok { String::new() } else { tail },
            duration_ms: result.duration_ms,
            exit_code: result.code,
            timed_out: result.timed_out,
            stdout_tail: tail_text(&stdout, 500),
            stderr_tail: tail_text(&stderr, 500),
        });
    }
}

fn run_capture(command: &[OsString], timeout_secs: u64) -> CapturedOutput {
    if command.is_empty() {
        return CapturedOutput {
            success: false,
            code: None,
            stdout: Vec::new(),
            stderr: b"empty command".to_vec(),
            timed_out: false,
            duration_ms: 0,
            stdout_truncated: false,
            stderr_truncated: false,
            capture_incomplete: false,
        };
    }
    let mut cmd = Command::new(&command[0]);
    cmd.args(&command[1..]);
    match crate::process::run_command(&mut cmd, ProcessLimits::new(timeout_secs)) {
        Ok(output) => output,
        Err(error) => CapturedOutput {
            success: false,
            code: None,
            stdout: Vec::new(),
            stderr: error.into_bytes(),
            timed_out: false,
            duration_ms: 0,
            stdout_truncated: false,
            stderr_truncated: false,
            capture_incomplete: false,
        },
    }
}

fn tail_text(text: &str, max_chars: usize) -> String {
    let trimmed = text.trim();
    if trimmed.chars().count() <= max_chars {
        trimmed.to_string()
    } else {
        trimmed.chars().take(max_chars).collect()
    }
}

pub fn write_json_report(report: &VerifyReport, path: &Path) -> Result<(), String> {
    let data = serde_json::to_vec_pretty(report)
        .map_err(|e| format!("cannot serialize verification report: {e}"))?;
    atomic_write(path, &data)
}

fn unix_time() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
