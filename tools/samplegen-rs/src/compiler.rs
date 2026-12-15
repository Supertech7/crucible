use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::generator::{GenerateReport, GeneratedFile};
use crate::process::{CapturedOutput, ProcessLimits};
use crate::protect::{FileSource, OutputProtector};

pub const MATH_C: &str = r#"
int add(int a, int b) { return a + b; }
int sub(int a, int b) { return a - b; }
int mul(int a, int b) { return a * b; }
int clamp(int v, int lo, int hi) { return v < lo ? lo : v > hi ? hi : v; }
"#;

pub const FIB_C: &str = r#"
int fib(int n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }
int fibi(int n) {
    int a = 0, b = 1;
    while (n-- > 0) { int t = a + b; a = b; b = t; }
    return a;
}
"#;

pub const HELLO_C: &str = r#"
int fib(int n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }
static int gval = 7;
int main(void) { return fib(10) + gval; }
"#;

pub const DLL_C: &str = r#"
__declspec(dllexport) int add(int a, int b) { return a + b; }
__declspec(dllexport) int mul(int a, int b) { return a * b; }
__declspec(dllexport) int clampi(int v, int lo, int hi) {
    return v < lo ? lo : v > hi ? hi : v;
}
"#;

pub const DIFFME_C: &str = r#"
int collatz(int n) {
    int steps = 0;
    while (n != 1) { n = (n & 1) ? 3 * n + 1 : n / 2; steps++; }
    return steps;
}
static int gsum(int n) {
    int acc = 0;
    for (int i = 1; i <= n; i++) acc += collatz(i);
    return acc;
}
int main(void) { return gsum(27); }
"#;

pub const RUST_RS: &str = r#"
fn fib(n: u64) -> u64 {
    if n < 2 { n } else { fib(n - 1) + fib(n - 2) }
}

fn collatz(mut n: u64) -> u64 {
    let mut steps = 0;
    while n != 1 {
        n = if n & 1 == 1 { 3 * n + 1 } else { n / 2 };
        steps += 1;
    }
    steps
}

fn main() {
    let mut acc: u64 = 0;
    for i in 1..100u64 {
        acc += fib(i % 20) + collatz(i);
    }
    println!("{acc}");
}
"#;

pub const GO_GO: &str = r#"
package main

import "fmt"

func fib(n int) int {
	if n < 2 {
		return n
	}
	return fib(n-1) + fib(n-2)
}

func collatz(n int) int {
	steps := 0
	for n != 1 {
		if n&1 == 1 {
			n = 3*n + 1
		} else {
			n = n / 2
		}
		steps++
	}
	return steps
}

func main() {
	acc := 0
	for i := 1; i < 30; i++ {
		acc += fib(i%15) + collatz(i)
	}
	fmt.Println(acc)
}
"#;

pub const GCC_C: &str = r#"
#include <stdio.h>

static int collatz(int n) {
    int steps = 0;
    while (n != 1) { n = (n & 1) ? 3 * n + 1 : n / 2; steps++;
    }
    return steps;
}

static int fibi(int n) {
    int a = 0, b = 1;
    while (n-- > 0) { int t = a + b; a = b; b = t; }
    return a;
}

static int classify(int v) {
    switch (v & 7) {
    case 0: return fibi(v);
    case 1: return collatz(v + 1);
    case 2: return v * v;
    case 3: return fibi(v) + collatz(v + 3);
    case 4: return -v;
    case 5: return v >> 2;
    case 6: return fibi(v + 1) - 1;
    default: return v + 7;
    }
}

int main(void) {
    int acc = 0;
    for (int i = 1; i < 50; i++) acc += classify(i);
    printf("%d\n", acc);
    return acc & 0xFF;
}
"#;

pub fn find_cl() -> Option<PathBuf> {
    if let Some(path) = env_override("DC_CL") {
        return Some(path);
    }
    which("cl.exe").or_else(find_msvc_cl)
}

pub fn find_gcc() -> Option<PathBuf> {
    env_override("DC_GCC").or_else(|| which("gcc"))
}

pub fn find_rustc() -> Option<PathBuf> {
    env_override("DC_RUSTC").or_else(|| which("rustc"))
}

pub fn find_go() -> Option<PathBuf> {
    if let Some(path) = env_override("DC_GO") {
        return Some(path);
    }
    which("go").or_else(|| {
        let default = PathBuf::from("C:/Program Files/Go/bin/go.exe");
        default.exists().then_some(default)
    })
}

pub fn msvc_compile(
    protector: &mut OutputProtector,
    report: &mut GenerateReport,
    log: &mut dyn FnMut(String),
    timeout_secs: u64,
) -> Result<Vec<(String, Vec<u8>)>, String> {
    let Some(cl) = find_cl() else {
        log("  warning: cl.exe not found — skipping MSVC PE/COFF samples (set DC_CL to the compiler path)".to_string());
        return Ok(Vec::new());
    };
    log("compiling MSVC samples with cl.exe...".to_string());
    let clbin = cl.parent().map(Path::to_path_buf).unwrap_or_default();
    let path_env = prepend_paths(std::slice::from_ref(&clbin));
    let mut objects = Vec::new();

    let td = match tempfile::tempdir() {
        Ok(td) => td,
        Err(e) => {
            log(format!("  warning: cannot create MSVC temp directory: {e}"));
            return Ok(objects);
        }
    };
    let tdp = td.path();

    for (source, object_name) in [(MATH_C, "math-msvc.obj"), (FIB_C, "fib-msvc.obj")] {
        let stem = object_name.trim_end_matches("-msvc.obj");
        let cfile_name = format!("{stem}.c");
        if let Err(e) = write_source_file(tdp.join(&cfile_name), source) {
            log(format!("  warning: cannot write {cfile_name}: {e}"));
            continue;
        }
        let result = run(
            &cl,
            &[os("-nologo"), os("-O2"), os("-c"), os(&cfile_name)],
            tdp,
            Some(path_env.clone()),
            timeout_secs,
        );
        match result {
            Ok(output) if output.success => {
                let produced = tdp.join(format!("{stem}.obj"));
                if copy_to_output(
                    &produced,
                    protector,
                    object_name,
                    "real MSVC cl.exe /O2 COFF object",
                    report,
                    log,
                )? {
                    if let Ok(data) = fs::read(protector.outdir().join(object_name)) {
                        objects.push((object_name.to_string(), data));
                    }
                }
            }
            Ok(output) => log(format!(
                "  warning: cl.exe failed for {cfile_name}: {}",
                stderr_tail(&output, 200)
            )),
            Err(e) => log(format!("  warning: cl.exe failed for {cfile_name}: {e}")),
        }
    }

    if write_source_file(tdp.join("hello.c"), HELLO_C).is_ok() {
        let args = [
            os("-nologo"),
            os("-O2"),
            os("hello.c"),
            os("-link"),
            os("-NODEFAULTLIB"),
            os("-ENTRY:main"),
            os("-SUBSYSTEM:CONSOLE"),
            os("-MACHINE:X64"),
        ];
        match run(&cl, &args, tdp, Some(path_env.clone()), timeout_secs) {
            Ok(output) if output.success && tdp.join("hello.exe").exists() => {
                copy_to_output(
                    &tdp.join("hello.exe"),
                    protector,
                    "hello-msvc.exe",
                    "real MSVC PE32+",
                    report,
                    log,
                )?;
            }
            Ok(output) => log(format!(
                "  warning: hello-msvc.exe build failed: {}",
                stderr_tail(&output, 150)
            )),
            Err(e) => log(format!("  warning: hello-msvc.exe build failed: {e}")),
        }

        if let Some(host_dir) = clbin.parent() {
            let x86cl = host_dir.join("x86").join("cl.exe");
            if x86cl.exists() {
                let x86bin = x86cl.parent().map(Path::to_path_buf).unwrap_or_default();
                let x86_path = prepend_paths(&[x86bin, clbin.clone()]);
                let args = [
                    os("-nologo"),
                    os("-O2"),
                    os("hello.c"),
                    os("-link"),
                    os("-NODEFAULTLIB"),
                    os("-ENTRY:main"),
                    os("-SUBSYSTEM:CONSOLE"),
                    os("-MACHINE:X86"),
                ];
                match run(&x86cl, &args, tdp, Some(x86_path), timeout_secs) {
                    Ok(output) if output.success && tdp.join("hello.exe").exists() => {
                        copy_to_output(
                            &tdp.join("hello.exe"),
                            protector,
                            "hello-msvc-x86.exe",
                            "real MSVC PE32 negative control",
                            report,
                            log,
                        )?;
                    }
                    Ok(output) => log(format!(
                        "  warning: hello-msvc-x86.exe build failed: {}",
                        stderr_tail(&output, 150)
                    )),
                    Err(e) => log(format!("  warning: hello-msvc-x86.exe build failed: {e}")),
                }
            }
        }
    }

    if write_source_file(tdp.join("hello-debug.c"), HELLO_C).is_ok() {
        let args = [
            os("-nologo"),
            os("-Zi"),
            os("-O2"),
            os("hello-debug.c"),
            os("-link"),
            os("-DEBUG"),
            os("-NODEFAULTLIB"),
            os("-ENTRY:main"),
            os("-SUBSYSTEM:CONSOLE"),
            os("-MACHINE:X64"),
        ];
        match run(&cl, &args, tdp, Some(path_env.clone()), timeout_secs) {
            Ok(output) if output.success && tdp.join("hello-debug.exe").exists() => {
                copy_to_output(
                    &tdp.join("hello-debug.exe"),
                    protector,
                    "hello-debug.exe",
                    "real MSVC PE32+ with embedded RSDS PDB reference",
                    report,
                    log,
                )?;
                if tdp.join("hello-debug.pdb").exists() {
                    copy_to_output(
                        &tdp.join("hello-debug.pdb"),
                        protector,
                        "hello-debug.pdb",
                        "PDB enrichment sidecar",
                        report,
                        log,
                    )?;
                } else {
                    log("  warning: linker wrote no hello-debug.pdb".to_string());
                }
            }
            Ok(output) => log(format!(
                "  warning: /Zi build failed: {}",
                stderr_tail(&output, 150)
            )),
            Err(e) => log(format!("  warning: /Zi build failed: {e}")),
        }
    }

    if write_source_file(tdp.join("mathlib.c"), DLL_C).is_ok() {
        let args = [
            os("-nologo"),
            os("-O2"),
            os("-LD"),
            os("mathlib.c"),
            os("-link"),
            os("-NODEFAULTLIB"),
            os("-NOENTRY"),
            os("-MACHINE:X64"),
        ];
        match run(&cl, &args, tdp, Some(path_env.clone()), timeout_secs) {
            Ok(output) if output.success && tdp.join("mathlib.dll").exists() => {
                copy_to_output(
                    &tdp.join("mathlib.dll"),
                    protector,
                    "mathlib.dll",
                    "real MSVC PE32+ DLL, dllexport driven",
                    report,
                    log,
                )?;
            }
            Ok(output) => log(format!(
                "  warning: DLL build failed: {}",
                stderr_tail(&output, 150)
            )),
            Err(e) => log(format!("  warning: DLL build failed: {e}")),
        }
    }

    if write_source_file(tdp.join("diffme.c"), DIFFME_C).is_ok() {
        let mut built = 0;
        for (optflag, tag) in [("-Od", "O0"), ("-O2", "O2")] {
            let args = [
                os("-nologo"),
                os(optflag),
                os("diffme.c"),
                os("-link"),
                os("-NODEFAULTLIB"),
                os("-ENTRY:main"),
                os("-SUBSYSTEM:CONSOLE"),
                os("-MACHINE:X64"),
            ];
            match run(&cl, &args, tdp, Some(path_env.clone()), timeout_secs) {
                Ok(output) => {
                    let produced = tdp.join("diffme.exe");
                    if output.success && produced.exists() {
                        let name = format!("diffme-{tag}.exe");
                        if copy_to_output(
                            &produced,
                            protector,
                            &name,
                            "same source at MSVC /Od vs /O2 for --diff BSim",
                            report,
                            log,
                        )? {
                            built += 1;
                        }
                        let _ = fs::remove_file(&produced);
                    } else {
                        log(format!(
                            "  warning: diffme-{tag}.exe build failed: {}",
                            stderr_tail(&output, 150)
                        ));
                    }
                }
                Err(e) => log(format!("  warning: diffme-{tag}.exe build failed: {e}")),
            }
        }
        if built == 2 {
            log("  diffme-O0.exe / diffme-O2.exe (--diff BSim pair)".to_string());
        }
    }

    Ok(objects)
}

pub fn gcc_rust_compile(
    protector: &mut OutputProtector,
    report: &mut GenerateReport,
    log: &mut dyn FnMut(String),
    timeout_secs: u64,
) -> Result<(), String> {
    if let Some(gcc) = find_gcc() {
        match tempfile::tempdir() {
            Ok(td) => {
                let tdp = td.path();
                if let Err(e) = write_source_file(tdp.join("gmain.c"), GCC_C) {
                    log(format!("  warning: cannot write gmain.c: {e}"));
                } else {
                    let args = [
                        os("-O2"),
                        os("-g"),
                        os("gmain.c"),
                        os("-o"),
                        os("gcc-mingw.exe"),
                    ];
                    match run(&gcc, &args, tdp, None, timeout_secs) {
                        Ok(output) if output.success && tdp.join("gcc-mingw.exe").exists() => {
                            copy_to_output(
                                &tdp.join("gcc-mingw.exe"),
                                protector,
                                "gcc-mingw.exe",
                                "real MinGW GCC PE32+ with DWARF",
                                report,
                                log,
                            )?;
                        }
                        Ok(output) => log(format!(
                            "  warning: gcc build failed: {}",
                            stderr_tail(&output, 200)
                        )),
                        Err(e) => log(format!("  warning: gcc build failed: {e}")),
                    }
                }
            }
            Err(e) => log(format!("  warning: cannot create gcc temp directory: {e}")),
        }
    } else {
        log(
            "  note: gcc not found — skipping gcc-mingw.exe (set DC_GCC to the compiler path)"
                .to_string(),
        );
    }

    if let Some(rustc) = find_rustc() {
        match tempfile::tempdir() {
            Ok(td) => {
                let tdp = td.path();
                if let Err(e) = write_source_file(tdp.join("rshello.rs"), RUST_RS) {
                    log(format!("  warning: cannot write rshello.rs: {e}"));
                } else {
                    let output_path = tdp.join("rust-fib.exe");
                    let args = [
                        os("-O"),
                        os("rshello.rs"),
                        os("-o"),
                        output_path.as_os_str().to_os_string(),
                    ];
                    match run(&rustc, &args, tdp, None, timeout_secs) {
                        Ok(output) if output.success && output_path.exists() => {
                            copy_to_output(
                                &output_path,
                                protector,
                                "rust-fib.exe",
                                "real rustc PE32+",
                                report,
                                log,
                            )?;
                        }
                        Ok(output) => log(format!(
                            "  warning: rustc build failed: {}",
                            stderr_tail(&output, 200)
                        )),
                        Err(e) => log(format!("  warning: rustc build failed: {e}")),
                    }
                }
            }
            Err(e) => log(format!(
                "  warning: cannot create rustc temp directory: {e}"
            )),
        }
    } else {
        log(
            "  note: rustc not found — skipping rust-fib.exe (set DC_RUSTC to the compiler path)"
                .to_string(),
        );
    }
    Ok(())
}

pub fn go_compile(
    protector: &mut OutputProtector,
    report: &mut GenerateReport,
    log: &mut dyn FnMut(String),
    timeout_secs: u64,
) -> Result<(), String> {
    let Some(go) = find_go() else {
        log(
            "  note: go not found — skipping Go samples (set DC_GO to the toolchain path)"
                .to_string(),
        );
        return Ok(());
    };
    let targets: [(&str, &str, &str, bool); 8] = [
        ("windows", "amd64", "go-hello.exe", false),
        ("linux", "amd64", "go-hello-linux-x64", false),
        ("linux", "arm64", "go-hello-linux-arm64", false),
        ("linux", "riscv64", "go-hello-linux-riscv64", false),
        ("darwin", "amd64", "go-hello-darwin-x64", false),
        ("windows", "amd64", "go-hello-stripped.exe", true),
        ("linux", "amd64", "go-hello-stripped-linux-x64", true),
        ("darwin", "amd64", "go-hello-stripped-darwin-x64", true),
    ];
    let td = match tempfile::tempdir() {
        Ok(td) => td,
        Err(e) => {
            log(format!("  warning: cannot create Go temp directory: {e}"));
            return Ok(());
        }
    };
    let tdp = td.path();
    if let Err(e) = write_source_file(tdp.join("hello.go"), GO_GO) {
        log(format!("  warning: cannot write hello.go: {e}"));
        return Ok(());
    }

    for (goos, goarch, outname, strip) in targets {
        let dst = tdp.join(outname);
        let mut args = vec![os("build"), os("-o"), dst.as_os_str().to_os_string()];
        if strip {
            args.push(os("-ldflags=-s -w"));
        }
        args.push(os("hello.go"));
        let mut command = Command::new(&go);
        command
            .args(&args)
            .current_dir(tdp)
            .env("GOOS", goos)
            .env("GOARCH", goarch)
            .env("CGO_ENABLED", "0");
        match crate::process::run_command(&mut command, ProcessLimits::new(timeout_secs)) {
            Ok(output) if output.success && dst.exists() => {
                let description = format!(
                    "Go {goos}/{goarch}{}",
                    if strip { ", stripped" } else { "" }
                );
                copy_to_output(&dst, protector, outname, &description, report, log)?;
            }
            Ok(output) => log(format!(
                "  warning: go build {goos}/{goarch} failed: {}",
                stderr_tail(&output, 150)
            )),
            Err(e) => log(format!("  warning: go build {goos}/{goarch} failed: {e}")),
        }
    }
    Ok(())
}

fn write_source_file(path: impl AsRef<Path>, text: &str) -> std::io::Result<()> {
    let normalized = text.replace("\r\n", "\n");
    #[cfg(windows)]
    {
        fs::write(path, normalized.replace('\n', "\r\n"))
    }
    #[cfg(not(windows))]
    {
        fs::write(path, normalized)
    }
}

fn copy_to_output(
    source: &Path,
    protector: &mut OutputProtector,
    name: &str,
    description: &str,
    report: &mut GenerateReport,
    log: &mut dyn FnMut(String),
) -> Result<bool, String> {
    match protector.copy_file(source, name, description, FileSource::Compiler) {
        Ok(outcome) => {
            let path = protector.outdir().join(name);
            let size = fs::metadata(&path)
                .map_err(|e| format!("cannot stat {}: {e}", path.display()))?
                .len();
            report.files.push(GeneratedFile {
                name: name.to_string(),
                path,
                description: description.to_string(),
                size,
                source: FileSource::Compiler,
            });
            let action = match outcome.action {
                crate::protect::WriteAction::Created => "written",
                crate::protect::WriteAction::Unchanged => "unchanged",
                crate::protect::WriteAction::Replaced => "replaced",
            };
            log(format!("  {name} ({size} bytes, {description}, {action})"));
            if let Some(backup) = outcome.backup_path {
                log(format!(
                    "  safety: previous {name} backed up to {}",
                    backup.display()
                ));
            }
            Ok(true)
        }
        Err(error) if error.is_blocked() => Err(error.to_string()),
        Err(error) => {
            log(format!(
                "  warning: cannot copy {} to {}: {error}",
                source.display(),
                protector.outdir().join(name).display()
            ));
            Ok(false)
        }
    }
}

fn run(
    program: &Path,
    args: &[OsString],
    cwd: &Path,
    path_env: Option<OsString>,
    timeout_secs: u64,
) -> Result<CapturedOutput, String> {
    let mut command = Command::new(program);
    command.args(args).current_dir(cwd);
    if let Some(path) = path_env {
        command.env("PATH", path);
    }
    crate::process::run_command(&mut command, ProcessLimits::new(timeout_secs))
}

fn stderr_tail(output: &CapturedOutput, max_chars: usize) -> String {
    let source = if output.stderr.is_empty() {
        &output.stdout
    } else {
        &output.stderr
    };
    let lossy = String::from_utf8_lossy(source);
    let trimmed = lossy.trim();
    let mut text = if trimmed.chars().count() <= max_chars {
        trimmed.to_string()
    } else {
        trimmed.chars().take(max_chars).collect()
    };
    let mut notes = Vec::new();
    if output.timed_out {
        notes.push("process timed out and was terminated");
    }
    if output.capture_incomplete {
        notes.push("output capture incomplete after process termination");
    } else if output.stdout_truncated || output.stderr_truncated {
        notes.push("output truncated at capture limit");
    }
    if !notes.is_empty() {
        if !text.is_empty() {
            text.push_str("; ");
        }
        text.push_str(&notes.join("; "));
    }
    text
}

#[cfg(windows)]
fn find_msvc_cl() -> Option<PathBuf> {
    if let Some(root) = env::var_os("VCToolsInstallDir") {
        let cl = PathBuf::from(root)
            .join("bin")
            .join("Hostx64")
            .join("x64")
            .join("cl.exe");
        if cl.is_file() {
            return Some(cl);
        }
    }

    let program_files = env::var_os("ProgramFiles(x86)")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files (x86)"));
    let vswhere = program_files
        .join("Microsoft Visual Studio")
        .join("Installer")
        .join("vswhere.exe");
    if !vswhere.is_file() {
        return None;
    }
    let output = Command::new(vswhere)
        .args([
            "-latest",
            "-products",
            "*",
            "-requires",
            "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
            "-property",
            "installationPath",
        ])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let install = String::from_utf8_lossy(&output.stdout)
        .lines()
        .next()?
        .trim()
        .to_string();
    if install.is_empty() {
        return None;
    }
    newest_msvc_cl(Path::new(&install))
}

#[cfg(not(windows))]
fn find_msvc_cl() -> Option<PathBuf> {
    None
}

#[cfg(windows)]
fn newest_msvc_cl(install: &Path) -> Option<PathBuf> {
    let msvc_root = install.join("VC").join("Tools").join("MSVC");
    let mut best: Option<(Vec<u64>, PathBuf)> = None;
    for entry in fs::read_dir(msvc_root).ok()?.flatten() {
        let version = version_key(&entry.file_name().to_string_lossy());
        let cl = entry
            .path()
            .join("bin")
            .join("Hostx64")
            .join("x64")
            .join("cl.exe");
        let is_newer = best
            .as_ref()
            .is_none_or(|(best_version, _)| version.as_slice() > best_version.as_slice());
        if cl.is_file() && is_newer {
            best = Some((version, cl));
        }
    }
    best.map(|(_, cl)| cl)
}

#[cfg(windows)]
fn version_key(text: &str) -> Vec<u64> {
    text.split('.')
        .map(|part| part.parse::<u64>().unwrap_or(0))
        .collect()
}

fn os(text: &str) -> OsString {
    OsString::from(text)
}

fn env_override(name: &str) -> Option<PathBuf> {
    let value = env::var_os(name)?;
    let path = PathBuf::from(value);
    path.is_file()
        .then(|| path.canonicalize().ok().unwrap_or(path))
}

fn which(exe: &str) -> Option<PathBuf> {
    let paths = env::var_os("PATH")?;
    for dir in env::split_paths(&paths) {
        let direct = dir.join(exe);
        if direct.is_file() {
            return direct.canonicalize().ok().or(Some(direct));
        }
        if !exe.to_ascii_lowercase().ends_with(".exe") {
            let with_exe = dir.join(format!("{exe}.exe"));
            if with_exe.is_file() {
                return Some(with_exe);
            }
        }
    }
    None
}

fn prepend_paths(prefix: &[PathBuf]) -> OsString {
    let mut paths: Vec<PathBuf> = prefix.to_vec();
    if let Some(existing) = env::var_os("PATH") {
        paths.extend(env::split_paths(&existing));
    }
    env::join_paths(paths).unwrap_or_else(|_| env::var_os("PATH").unwrap_or_default())
}
