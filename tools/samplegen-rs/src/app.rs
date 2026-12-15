use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::Duration;

use eframe::egui::{self, Color32, RichText, ScrollArea};

use crate::generator::{self, GenerateOptions, GenerateReport};
use crate::guide;
use crate::inventory::{export_csv, export_json, scan_inventory, IntegrityState, InventoryRow};
use crate::protect::atomic_write;
use crate::verify::{self, VerifyOptions, VerifyReport};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tab {
    Generate,
    Inventory,
    Verify,
    Guide,
}

enum WorkerEvent {
    Log(String),
    GenerateDone(Result<GenerateReport, String>),
    VerifyDone(Result<VerifyReport, String>),
    Done,
}

pub struct SampleGenApp {
    tab: Tab,
    outdir: String,
    decomp: String,
    resiggen: String,
    include_compilers: bool,
    force_overwrite: bool,
    read_only: bool,
    process_timeout_secs: u64,
    log: String,
    inventory: Vec<InventoryRow>,
    verify_report: Option<VerifyReport>,
    inventory_filter: String,
    guide_filter: String,
    working: bool,
    status: String,
    rx: Option<Receiver<WorkerEvent>>,
}

impl SampleGenApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        cc.egui_ctx.set_visuals(egui::Visuals::dark());
        let outdir = crate::default_outdir();
        let inventory = scan_inventory(&outdir);
        Self {
            tab: Tab::Generate,
            outdir: outdir.display().to_string(),
            decomp: crate::default_decomp().display().to_string(),
            resiggen: crate::default_resiggen().display().to_string(),
            include_compilers: true,
            force_overwrite: false,
            read_only: false,
            process_timeout_secs: 120,
            log: String::new(),
            inventory,
            verify_report: None,
            inventory_filter: String::new(),
            guide_filter: String::new(),
            working: false,
            status: "ready".to_string(),
            rx: None,
        }
    }

    fn append_log(&mut self, message: &str) {
        if !self.log.is_empty() {
            self.log.push('\n');
        }
        self.log.push_str(message);
        const MAX_LOG: usize = 80_000;
        if self.log.len() > MAX_LOG {
            let cut = self.log.len() - MAX_LOG / 2;
            let newline = self.log[cut..]
                .find('\n')
                .map(|i| cut + i + 1)
                .unwrap_or(cut);
            self.log.drain(..newline);
        }
    }

    fn refresh_inventory(&mut self) {
        self.inventory = scan_inventory(&PathBuf::from(&self.outdir));
    }

    fn start_worker(&mut self, generate: bool, verify_too: bool) {
        if self.working {
            return;
        }
        let generate_options = GenerateOptions {
            outdir: PathBuf::from(&self.outdir),
            compiler_samples: self.include_compilers,
            force_overwrite: self.force_overwrite,
            read_only: self.read_only,
            process_timeout_secs: self.process_timeout_secs,
        };
        let verify_options = VerifyOptions {
            outdir: PathBuf::from(&self.outdir),
            decomp: PathBuf::from(&self.decomp),
            resiggen: PathBuf::from(&self.resiggen),
            timeout_secs: self.process_timeout_secs,
        };
        let (tx, rx) = mpsc::channel();
        self.rx = Some(rx);
        self.working = true;
        self.status = if generate {
            "generating samples".to_string()
        } else {
            "verifying samples".to_string()
        };
        self.append_log(if generate {
            "starting generation worker"
        } else {
            "starting verification worker"
        });

        thread::spawn(move || {
            let mut generation_ok = true;
            if generate {
                let tx_log = tx.clone();
                let result = {
                    let mut sink = move |message: String| {
                        let _ = tx_log.send(WorkerEvent::Log(message));
                    };
                    generator::generate(&generate_options, &mut sink)
                };
                generation_ok = result.is_ok();
                let _ = tx.send(WorkerEvent::GenerateDone(result));
            }
            if generation_ok && (verify_too || !generate) {
                let tx_log = tx.clone();
                let result = {
                    let mut sink = move |message: String| {
                        let _ = tx_log.send(WorkerEvent::Log(message));
                    };
                    verify::verify(&verify_options, &mut sink)
                };
                let _ = tx.send(WorkerEvent::VerifyDone(result));
            }
            let _ = tx.send(WorkerEvent::Done);
        });
    }

    fn save_export(&mut self, path: PathBuf, data: &[u8], label: &str) {
        match atomic_write(&path, data) {
            Ok(()) => {
                self.status = format!("{label} exported");
                self.append_log(&format!("{label} exported to {}", path.display()));
            }
            Err(error) => {
                self.status = format!("{label} export failed");
                self.append_log(&format!("{label} export error: {error}"));
            }
        }
    }

    fn poll_worker(&mut self, ctx: &egui::Context) {
        let mut events = Vec::new();
        let mut disconnected = false;
        if let Some(rx) = &self.rx {
            loop {
                match rx.try_recv() {
                    Ok(event) => events.push(event),
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => {
                        disconnected = true;
                        break;
                    }
                }
            }
        }
        for event in events {
            match event {
                WorkerEvent::Log(message) => self.append_log(&message),
                WorkerEvent::GenerateDone(Ok(report)) => {
                    self.status = format!(
                        "generated {} files ({} written, {} unchanged)",
                        report.files.len(),
                        report.protection.files_written,
                        report.protection.files_unchanged
                    );
                    self.append_log(&format!(
                        "generation complete: {} files; protection manifest updated",
                        report.files.len()
                    ));
                }
                WorkerEvent::GenerateDone(Err(error)) => {
                    self.status = "generation failed".to_string();
                    self.append_log(&format!("generation error: {error}"));
                }
                WorkerEvent::VerifyDone(Ok(report)) => {
                    self.status = format!(
                        "verification: {}/{} passed",
                        report.rows.len() - report.failed,
                        report.rows.len()
                    );
                    self.verify_report = Some(report);
                }
                WorkerEvent::VerifyDone(Err(error)) => {
                    self.status = "verification failed".to_string();
                    self.append_log(&format!("verification error: {error}"));
                }
                WorkerEvent::Done => {
                    self.working = false;
                    self.refresh_inventory();
                    self.append_log("worker finished");
                }
            }
        }
        if disconnected {
            self.working = false;
            self.rx = None;
        }
        if self.working {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
    }
}

impl eframe::App for SampleGenApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_worker(ctx);

        egui::TopBottomPanel::top("top").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.heading(
                    RichText::new("Crucible Sample Generator")
                        .color(Color32::from_rgb(127, 179, 232)),
                );
                ui.separator();
                ui.label(
                    RichText::new(if self.working {
                        "working"
                    } else {
                        &self.status
                    })
                    .color(if self.working {
                        Color32::from_rgb(227, 201, 138)
                    } else {
                        Color32::from_rgb(160, 174, 192)
                    }),
                );
            });
        });

        egui::SidePanel::left("navigation")
            .exact_width(150.0)
            .show(ctx, |ui| {
                ui.add_space(8.0);
                ui.selectable_value(&mut self.tab, Tab::Generate, "Generate");
                ui.selectable_value(&mut self.tab, Tab::Inventory, "Inventory");
                ui.selectable_value(&mut self.tab, Tab::Verify, "Verify");
                ui.selectable_value(&mut self.tab, Tab::Guide, "File-type guide");
                ui.separator();
                ui.small("Native Rust port of samples/generate_samples.py");
            });

        egui::TopBottomPanel::bottom("log")
            .resizable(true)
            .default_height(150.0)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.strong("Log");
                    if ui.button("Clear").clicked() {
                        self.log.clear();
                    }
                    if ui.button("Copy").clicked() {
                        ui.ctx().copy_text(self.log.clone());
                    }
                });
                ScrollArea::vertical().stick_to_bottom(true).show(ui, |ui| {
                    let mut text = self.log.as_str();
                    ui.add(
                        egui::TextEdit::multiline(&mut text)
                            .font(egui::TextStyle::Monospace)
                            .desired_width(f32::INFINITY)
                            .interactive(false),
                    );
                });
            });

        egui::CentralPanel::default().show(ctx, |ui| match self.tab {
            Tab::Generate => self.generate_tab(ui),
            Tab::Inventory => self.inventory_tab(ui),
            Tab::Verify => self.verify_tab(ui),
            Tab::Guide => self.guide_tab(ui),
        });
    }
}

impl SampleGenApp {
    fn generate_tab(&mut self, ui: &mut egui::Ui) {
        ui.heading("Corpus generation");
        ui.add_space(6.0);
        ui.label("Output directory");
        ui.horizontal(|ui| {
            ui.add(egui::TextEdit::singleline(&mut self.outdir).desired_width(f32::INFINITY));
            if ui.button("Browse").clicked() {
                if let Some(path) = rfd::FileDialog::new().pick_folder() {
                    self.outdir = path.display().to_string();
                    self.refresh_inventory();
                }
            }
            if ui.button("Open").clicked() {
                open_folder(&PathBuf::from(&self.outdir));
            }
        });
        ui.add_space(6.0);
        ui.checkbox(
            &mut self.include_compilers,
            "Build real compiler samples with MSVC, MinGW GCC, rustc, and Go when available",
        );
        ui.small("Deterministic container/firmware/raw fixtures are always written. Compiler outputs are skipped with a note when a toolchain is absent; DC_CL, DC_GCC, DC_RUSTC, and DC_GO override toolchain lookup.");
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.checkbox(
                &mut self.force_overwrite,
                "Force overwrite after backup when outputs were modified externally",
            );
            ui.checkbox(&mut self.read_only, "Mark generated files read-only");
        });
        ui.horizontal(|ui| {
            ui.label("Process timeout");
            ui.add(
                egui::DragValue::new(&mut self.process_timeout_secs)
                    .range(5..=3600)
                    .suffix(" s"),
            );
        });
        ui.small("Protected generation writes atomically, records SHA-256 provenance in .crucible-samplegen.json, refuses modified/foreign collisions unless force is enabled, and never deletes unmanaged files.");
        ui.add_space(10.0);
        ui.horizontal(|ui| {
            if ui
                .add_enabled(!self.working, egui::Button::new("Generate corpus"))
                .clicked()
            {
                self.start_worker(true, false);
            }
            if ui
                .add_enabled(!self.working, egui::Button::new("Generate + verify"))
                .clicked()
            {
                self.start_worker(true, true);
            }
            if ui
                .add_enabled(!self.working, egui::Button::new("Verify existing"))
                .clicked()
            {
                self.start_worker(false, true);
            }
        });
        ui.add_space(12.0);
        ui.group(|ui| {
            ui.strong("What is native in this port?");
            ui.label("ELF text extraction and symtab stripping, Intel HEX and Motorola S-Record writers, SysV ar archives, thin/fat Mach-O writers, MIPS32/PPC32 SLEIGH blobs, compiler orchestration, and the verification matrix are implemented in Rust without invoking Python.");
            ui.label("The complex hand-assembled ELF/PE/Mach-O fixture payloads are embedded as binary fixture templates captured from the deterministic reference generators; transformations and derived formats are regenerated natively.");
        });
    }

    fn inventory_tab(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading("Sample inventory");
            ui.separator();
            ui.label("Filter");
            ui.text_edit_singleline(&mut self.inventory_filter);
            if ui.button("Refresh").clicked() {
                self.refresh_inventory();
            }
            ui.separator();
            if ui.button("Copy CSV").clicked() {
                ui.ctx().copy_text(export_csv(&self.inventory));
                self.status = "inventory CSV copied".to_string();
            }
            if ui.button("Export CSV...").clicked() {
                if let Some(path) = rfd::FileDialog::new()
                    .add_filter("CSV", &["csv"])
                    .set_file_name("sample-inventory.csv")
                    .save_file()
                {
                    let data = export_csv(&self.inventory);
                    self.save_export(path, data.as_bytes(), "inventory CSV");
                }
            }
            if ui.button("Export JSON...").clicked() {
                if let Some(path) = rfd::FileDialog::new()
                    .add_filter("JSON", &["json"])
                    .set_file_name("sample-inventory.json")
                    .save_file()
                {
                    match export_json(&self.inventory) {
                        Ok(data) => self.save_export(path, data.as_bytes(), "inventory JSON"),
                        Err(error) => {
                            self.append_log(&format!("inventory JSON export error: {error}"))
                        }
                    }
                }
            }
        });
        ui.small(format!("Scanning {}", self.outdir));
        ui.add_space(6.0);
        let filter = self.inventory_filter.to_ascii_lowercase();
        let present = self.inventory.iter().filter(|row| row.exists).count();
        ui.label(format!(
            "{present}/{} expected files present",
            self.inventory.len()
        ));
        ui.add_space(6.0);
        ScrollArea::both()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                egui::Grid::new("inventory_grid")
                    .striped(true)
                    .num_columns(7)
                    .show(ui, |ui| {
                        for heading in [
                            "state",
                            "integrity",
                            "file",
                            "type",
                            "arch",
                            "size",
                            "notes / sha256",
                        ] {
                            ui.strong(heading);
                        }
                        ui.end_row();
                        for row in &self.inventory {
                            let searchable = format!(
                                "{} {} {} {} {}",
                                row.spec.name,
                                row.spec.category,
                                row.spec.format,
                                row.spec.arch,
                                row.spec.notes
                            )
                            .to_ascii_lowercase();
                            if !filter.is_empty() && !searchable.contains(&filter) {
                                continue;
                            }
                            let (state, color) = if row.exists {
                                ("present", Color32::from_rgb(116, 198, 157))
                            } else if row.spec.compiler_generated {
                                ("optional", Color32::from_rgb(227, 201, 138))
                            } else {
                                ("missing", Color32::from_rgb(231, 111, 111))
                            };
                            ui.label(RichText::new(state).color(color));
                            let (integrity, integrity_color) = match row.integrity {
                                IntegrityState::Protected => {
                                    ("protected", Color32::from_rgb(116, 198, 157))
                                }
                                IntegrityState::Modified => {
                                    ("modified", Color32::from_rgb(231, 111, 111))
                                }
                                IntegrityState::Unmanaged => {
                                    ("unmanaged", Color32::from_rgb(227, 201, 138))
                                }
                                IntegrityState::Unknown => {
                                    ("unknown", Color32::from_rgb(160, 174, 192))
                                }
                                IntegrityState::Missing => {
                                    ("missing", Color32::from_rgb(160, 174, 192))
                                }
                            };
                            ui.label(RichText::new(integrity).color(integrity_color));
                            ui.label(RichText::new(row.spec.name).monospace());
                            ui.label(format!("{} — {}", row.spec.category, row.spec.format));
                            ui.label(row.spec.arch);
                            ui.label(if row.exists {
                                row.size.to_string()
                            } else {
                                "—".to_string()
                            });
                            let note = if row.exists && !row.sha256_short.is_empty() {
                                format!("{}  [{}]", row.spec.notes, row.sha256_short)
                            } else {
                                row.spec.notes.to_string()
                            };
                            ui.label(note);
                            ui.end_row();
                        }
                    });
            });
    }

    fn verify_tab(&mut self, ui: &mut egui::Ui) {
        ui.heading("Verification matrix");
        ui.add_space(6.0);
        path_row(ui, "riscv-decomp", &mut self.decomp);
        path_row(ui, "re-siggen", &mut self.resiggen);
        ui.horizontal(|ui| {
            ui.label("Per-check timeout");
            ui.add(
                egui::DragValue::new(&mut self.process_timeout_secs)
                    .range(5..=3600)
                    .suffix(" s"),
            );
        });
        ui.horizontal(|ui| {
            if ui
                .add_enabled(!self.working, egui::Button::new("Run verification"))
                .clicked()
            {
                self.start_worker(false, true);
            }
            if ui
                .add_enabled(!self.working, egui::Button::new("Generate + verify"))
                .clicked()
            {
                self.start_worker(true, true);
            }
        });
        ui.add_space(8.0);
        if let Some(report) = self.verify_report.clone() {
            let passed = report.rows.len() - report.failed;
            ui.label(
                RichText::new(format!("{passed}/{} checks passed", report.rows.len())).color(
                    if report.failed == 0 {
                        Color32::from_rgb(116, 198, 157)
                    } else {
                        Color32::from_rgb(231, 111, 111)
                    },
                ),
            );
            if ui.button("Save JSON report...").clicked() {
                if let Some(path) = rfd::FileDialog::new()
                    .add_filter("JSON", &["json"])
                    .set_file_name("sample-verification.json")
                    .save_file()
                {
                    match verify::write_json_report(&report, &path) {
                        Ok(()) => {
                            self.status = "verification report exported".to_string();
                            self.append_log(&format!(
                                "verification report exported to {}",
                                path.display()
                            ));
                        }
                        Err(error) => {
                            self.status = "verification report export failed".to_string();
                            self.append_log(&format!("verification report export error: {error}"));
                        }
                    }
                }
            }
            ScrollArea::both()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    egui::Grid::new("verify_grid")
                        .striped(true)
                        .num_columns(5)
                        .show(ui, |ui| {
                            ui.strong("state");
                            ui.strong("check");
                            ui.strong("arguments");
                            ui.strong("time");
                            ui.strong("error");
                            ui.end_row();
                            for row in &report.rows {
                                ui.label(
                                    RichText::new(if row.ok { "PASS" } else { "FAIL" }).color(
                                        if row.ok {
                                            Color32::from_rgb(116, 198, 157)
                                        } else {
                                            Color32::from_rgb(231, 111, 111)
                                        },
                                    ),
                                );
                                ui.label(&row.description);
                                ui.label(RichText::new(&row.args).monospace().small());
                                ui.label(format!("{:.2}s", row.duration_ms as f64 / 1000.0));
                                ui.label(RichText::new(&row.error).small());
                                ui.end_row();
                            }
                        });
                });
        } else {
            ui.label("No verification run in this session yet.");
        }
    }

    fn guide_tab(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading("File-type guide");
            ui.separator();
            ui.label("Search");
            ui.text_edit_singleline(&mut self.guide_filter);
            let pdf = crate::crucible_root()
                .join("samples")
                .join("filetype-guide-dark.pdf");
            if pdf.exists() && ui.button("Open PDF").clicked() {
                open_folder(&pdf);
            }
        });
        ui.small("Dark-guide reference distilled from samples/filetype-guide-dark.pdf");
        ui.add_space(6.0);
        let needle = self.guide_filter.to_ascii_lowercase();
        ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for (index, section) in guide::sections().iter().enumerate() {
                    let searchable = format!(
                        "{} {} {} {}",
                        section.title,
                        section.summary,
                        section.body,
                        section
                            .fixtures
                            .iter()
                            .map(|(a, b)| format!("{a} {b}"))
                            .collect::<Vec<_>>()
                            .join(" ")
                    )
                    .to_ascii_lowercase();
                    if !needle.is_empty() && !searchable.contains(&needle) {
                        continue;
                    }
                    egui::CollapsingHeader::new(
                        RichText::new(section.title).color(Color32::from_rgb(127, 179, 232)),
                    )
                    .default_open(index == 0 || !needle.is_empty())
                    .show(ui, |ui| {
                        ui.label(RichText::new(section.summary).strong());
                        ui.add_space(4.0);
                        for paragraph in section.body.split("\n\n") {
                            ui.label(paragraph);
                            ui.add_space(3.0);
                        }
                        egui::Grid::new(format!("guide_fixtures_{index}"))
                            .striped(true)
                            .num_columns(2)
                            .show(ui, |ui| {
                                for (file, note) in section.fixtures {
                                    ui.label(
                                        RichText::new(*file)
                                            .monospace()
                                            .color(Color32::from_rgb(227, 201, 138)),
                                    );
                                    ui.label(*note);
                                    ui.end_row();
                                }
                            });
                    });
                    ui.separator();
                }
            });
    }
}

fn path_row(ui: &mut egui::Ui, label: &str, value: &mut String) {
    ui.horizontal(|ui| {
        ui.label(format!("{label}:"));
        ui.add(egui::TextEdit::singleline(value).desired_width(f32::INFINITY));
        if ui.button("Browse").clicked() {
            if let Some(path) = rfd::FileDialog::new().pick_file() {
                *value = path.display().to_string();
            }
        }
    });
}

fn open_folder(path: &PathBuf) {
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("explorer.exe").arg(path).spawn();
    }
    #[cfg(not(windows))]
    {
        let _ = std::process::Command::new("xdg-open").arg(path).spawn();
    }
}

pub fn run_gui() -> Result<(), eframe::Error> {
    let viewport = egui::ViewportBuilder::default()
        .with_app_id("crucible-samplegen")
        .with_inner_size([1240.0, 820.0])
        .with_min_inner_size([920.0, 620.0])
        .with_drag_and_drop(true)
        .with_icon(std::sync::Arc::new(app_icon()));
    eframe::run_native(
        "Crucible Sample Generator",
        eframe::NativeOptions {
            viewport,
            ..Default::default()
        },
        Box::new(|cc| Ok(Box::new(SampleGenApp::new(cc)))),
    )
}

fn app_icon() -> egui::IconData {
    let width = 32u32;
    let height = 32u32;
    let mut rgba = vec![0u8; (width * height * 4) as usize];
    for y in 0..height {
        for x in 0..width {
            let border = (3..=28).contains(&x)
                && (5..=26).contains(&y)
                && (x <= 4 || x >= 27 || y <= 6 || y >= 25);
            let pin = (x % 6 == 1 && (y == 2 || y == 29) && (8..=24).contains(&x))
                || (y % 6 == 1 && (x == 2 || x == 29) && (8..=24).contains(&y));
            let bit = (10..=21).contains(&x)
                && (11..=20).contains(&y)
                && ((x + y) % 5 == 0 || x == 15 || y == 15);
            if border || pin || bit {
                let index = ((y * width + x) * 4) as usize;
                let (r, g, b) = if bit {
                    (227, 201, 138)
                } else {
                    (127, 179, 232)
                };
                rgba[index] = r;
                rgba[index + 1] = g;
                rgba[index + 2] = b;
                rgba[index + 3] = 255;
            }
        }
    }
    egui::IconData {
        width,
        height,
        rgba,
    }
}
