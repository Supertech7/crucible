use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use samplegen_core::app;
use samplegen_core::generator::{self, GenerateOptions};
use samplegen_core::guide;
use samplegen_core::inventory::{self, scan_inventory, InventoryRow};
use samplegen_core::protect::atomic_write;
use samplegen_core::report;
use samplegen_core::verify::{self, VerifyOptions};

#[derive(Parser)]
#[command(
    name = "samplegen",
    version,
    about = "Crucible sample-corpus generator and verifier"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
    #[arg(long, help = "Python-compatible shorthand for 'generate --outdir'")]
    outdir: Option<PathBuf>,
    #[arg(long, help = "Python-compatible shorthand for generate-then-verify")]
    verify: bool,
    #[arg(
        long = "skip-compilers",
        help = "Do not invoke MSVC, GCC, rustc, or Go"
    )]
    skip_compilers: bool,
    #[arg(long)]
    decomp: Option<PathBuf>,
    #[arg(long)]
    resiggen: Option<PathBuf>,
    #[arg(
        long,
        help = "Back up and replace modified or foreign files that collide with generated outputs"
    )]
    force: bool,
    #[arg(long, help = "Mark generated sample files read-only after writing")]
    read_only: bool,
    #[arg(
        long,
        default_value_t = 120,
        help = "Per-process timeout for compiler and analyzer invocations"
    )]
    timeout_secs: u64,
}

#[derive(Subcommand)]
enum Commands {
    Generate {
        #[arg(long, help = "Sample output directory")]
        outdir: Option<PathBuf>,
        #[arg(long, help = "Run the verification matrix after generation")]
        verify: bool,
        #[arg(
            long = "skip-compilers",
            help = "Do not invoke MSVC, GCC, rustc, or Go"
        )]
        skip_compilers: bool,
        #[arg(long, help = "Path to the riscv-decomp executable for --verify")]
        decomp: Option<PathBuf>,
        #[arg(long, help = "Path to the re-siggen executable for --verify")]
        resiggen: Option<PathBuf>,
        #[arg(
            long,
            help = "Back up and replace modified or foreign files that collide with generated outputs"
        )]
        force: bool,
        #[arg(long, help = "Mark generated sample files read-only after writing")]
        read_only: bool,
        #[arg(
            long,
            default_value_t = 120,
            help = "Per-process timeout for compiler and analyzer invocations"
        )]
        timeout_secs: u64,
        #[arg(
            long,
            help = "Print the resolved generation plan without writing files"
        )]
        dry_run: bool,
    },
    Verify {
        #[arg(long, help = "Sample corpus directory")]
        outdir: Option<PathBuf>,
        #[arg(long, help = "Path to the riscv-decomp executable")]
        decomp: Option<PathBuf>,
        #[arg(long, help = "Path to the re-siggen executable")]
        resiggen: Option<PathBuf>,
        #[arg(long, default_value_t = 120, help = "Per-check analyzer timeout")]
        timeout_secs: u64,
        #[arg(long, help = "Write a machine-readable JSON verification report")]
        report: Option<PathBuf>,
    },
    Inventory {
        #[arg(long)]
        outdir: Option<PathBuf>,
        #[arg(long, value_enum, default_value = "table")]
        format: InventoryFormat,
        #[arg(long, help = "Write inventory export to this file instead of stdout")]
        output: Option<PathBuf>,
        #[arg(long, help = "Allow --output to replace an existing file")]
        force: bool,
    },
    Report {
        #[arg(long, help = "Sample corpus directory")]
        outdir: Option<PathBuf>,
        #[arg(
            long,
            help = "Write the corpus report to this JSON file instead of stdout"
        )]
        output: Option<PathBuf>,
        #[arg(
            long = "emit-detection",
            help = "Write YARA, Sigma, and KQL fixture-detection artifacts under this directory"
        )]
        emit_detection: Option<PathBuf>,
        #[arg(
            long,
            help = "Allow report and detection artifacts to replace existing files"
        )]
        force: bool,
    },
    Guide {
        filter: Option<String>,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum InventoryFormat {
    Table,
    Json,
    Csv,
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().collect();
    if args.len() <= 1 || args.iter().skip(1).any(|a| a == "--gui") {
        return run_gui();
    }
    match run_cli() {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("samplegen: {error}");
            ExitCode::from(2)
        }
    }
}

fn run_gui() -> ExitCode {
    match app::run_gui() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("samplegen GUI error: {error}");
            ExitCode::from(1)
        }
    }
}

fn run_cli() -> Result<u8, String> {
    let cli = Cli::parse();
    let Cli {
        command,
        outdir: legacy_outdir,
        verify: legacy_verify,
        skip_compilers: legacy_skip_compilers,
        decomp: legacy_decomp,
        resiggen: legacy_resiggen,
        force: legacy_force,
        read_only: legacy_read_only,
        timeout_secs: legacy_timeout,
    } = cli;
    match command {
        Some(Commands::Generate {
            outdir,
            verify: verify_after,
            skip_compilers,
            decomp,
            resiggen,
            force,
            read_only,
            timeout_secs,
            dry_run,
        }) => {
            let options = generate_options(outdir, !skip_compilers, force, read_only, timeout_secs);
            if dry_run {
                print!(
                    "{}",
                    report::render_generation_plan(&options.outdir, !skip_compilers)
                );
                return Ok(0);
            }
            let report = generator::generate(&options, &mut |line| println!("{line}"))?;
            println!("generated {} files", report.files.len());
            if verify_after {
                let verify_options =
                    verify_options(Some(options.outdir), decomp, resiggen, timeout_secs);
                let report = verify::verify(&verify_options, &mut |line| println!("{line}"))?;
                return Ok(if report.failed == 0 { 0 } else { 1 });
            }
            Ok(0)
        }
        Some(Commands::Verify {
            outdir,
            decomp,
            resiggen,
            timeout_secs,
            report: report_path,
        }) => {
            let options = verify_options(outdir, decomp, resiggen, timeout_secs);
            let report = verify::verify(&options, &mut |line| println!("{line}"))?;
            if let Some(path) = report_path {
                verify::write_json_report(&report, &path)?;
                println!("verification report written to {}", path.display());
            }
            Ok(if report.failed == 0 { 0 } else { 1 })
        }
        Some(Commands::Inventory {
            outdir,
            format,
            output,
            force,
        }) => {
            let outdir = outdir.unwrap_or_else(samplegen_core::default_outdir);
            let rows = scan_inventory(&outdir);
            let rendered = match format {
                InventoryFormat::Table => render_inventory_table(&rows),
                InventoryFormat::Json => inventory::export_json(&rows)?,
                InventoryFormat::Csv => inventory::export_csv(&rows),
            };
            write_or_print(output.as_deref(), rendered.as_bytes(), force).map(|_| 0)
        }
        Some(Commands::Report {
            outdir,
            output,
            emit_detection,
            force,
        }) => {
            let outdir = outdir.unwrap_or_else(samplegen_core::default_outdir);
            let corpus_report = report::build_report(&outdir)?;
            let rendered = serde_json::to_string_pretty(&corpus_report)
                .map_err(|e| format!("cannot serialize corpus report: {e}"))?;
            write_or_print(output.as_deref(), rendered.as_bytes(), force)?;
            if let Some(dir) = emit_detection {
                let paths = report::write_detection_artifacts(&dir, force)?;
                println!(
                    "detection artifacts written to {} ({} files)",
                    dir.display(),
                    paths.len()
                );
            }
            Ok(0)
        }
        Some(Commands::Guide { filter }) => {
            print!("{}", guide::render_text(filter.as_deref()));
            Ok(0)
        }
        None => {
            let options = generate_options(
                legacy_outdir,
                !legacy_skip_compilers,
                legacy_force,
                legacy_read_only,
                legacy_timeout,
            );
            let report = generator::generate(&options, &mut |line| println!("{line}"))?;
            println!("generated {} files", report.files.len());
            if legacy_verify {
                let verify_options = verify_options(
                    Some(options.outdir),
                    legacy_decomp,
                    legacy_resiggen,
                    legacy_timeout,
                );
                let report = verify::verify(&verify_options, &mut |line| println!("{line}"))?;
                return Ok(if report.failed == 0 { 0 } else { 1 });
            }
            Ok(0)
        }
    }
}

fn generate_options(
    outdir: Option<PathBuf>,
    compiler_samples: bool,
    force_overwrite: bool,
    read_only: bool,
    process_timeout_secs: u64,
) -> GenerateOptions {
    GenerateOptions {
        outdir: outdir.unwrap_or_else(samplegen_core::default_outdir),
        compiler_samples,
        force_overwrite,
        read_only,
        process_timeout_secs,
    }
}

fn verify_options(
    outdir: Option<PathBuf>,
    decomp: Option<PathBuf>,
    resiggen: Option<PathBuf>,
    timeout_secs: u64,
) -> VerifyOptions {
    let defaults = VerifyOptions::default();
    VerifyOptions {
        outdir: outdir.unwrap_or(defaults.outdir),
        decomp: decomp.unwrap_or(defaults.decomp),
        resiggen: resiggen.unwrap_or(defaults.resiggen),
        timeout_secs,
    }
}

fn render_inventory_table(rows: &[InventoryRow]) -> String {
    let mut out = String::from(
        "state    integrity       size category      arch          file                                        notes\n",
    );
    for row in rows {
        let state = if row.exists { "present" } else { "missing" };
        let integrity = format!("{:?}", row.integrity).to_ascii_lowercase();
        let size = if row.exists {
            row.size.to_string()
        } else {
            String::new()
        };
        out.push_str(&format!(
            "{state:8} {integrity:10} {size:>10} {:13} {:13} {:43} {}\n",
            row.spec.category, row.spec.arch, row.spec.name, row.spec.notes
        ));
    }
    out
}

fn write_or_print(output: Option<&Path>, data: &[u8], force: bool) -> Result<(), String> {
    if let Some(path) = output {
        if path.exists() && !force {
            return Err(format!(
                "output file {} already exists (use --force to replace it)",
                path.display()
            ));
        }
        atomic_write(path, data)?;
        println!("inventory export written to {}", path.display());
    } else {
        print!("{}", String::from_utf8_lossy(data));
    }
    Ok(())
}
