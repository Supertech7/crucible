use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::inventory::{file_specs, scan_inventory, IntegrityState};
use crate::protect::{atomic_write, load_manifest, validate_output_dir, FileSource};

#[derive(Clone, Debug, Serialize)]
pub struct ManifestSummary {
    pub present: bool,
    pub schema: Option<u32>,
    pub tool_version: Option<String>,
    pub updated_unix: Option<u64>,
    pub tracked_files: usize,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct AxisCoverage {
    pub expected: usize,
    pub present: usize,
    pub missing: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct CoverageReport {
    pub expected_files: usize,
    pub present_files: usize,
    pub missing_files: usize,
    pub protected_files: usize,
    pub modified_files: usize,
    pub unmanaged_files: usize,
    pub unknown_files: usize,
    pub compiler_generated_expected: usize,
    pub compiler_generated_present: usize,
    pub categories: BTreeMap<String, AxisCoverage>,
    pub formats: BTreeMap<String, AxisCoverage>,
    pub architectures: BTreeMap<String, AxisCoverage>,
}

#[derive(Clone, Debug, Serialize)]
pub struct FileReport {
    pub name: String,
    pub path: PathBuf,
    pub category: String,
    pub format: String,
    pub arch: String,
    pub notes: String,
    pub compiler_generated: bool,
    pub exists: bool,
    pub integrity: IntegrityState,
    pub source: Option<FileSource>,
    pub size: u64,
    pub sha256: String,
    pub entropy_bits_per_byte: Option<f64>,
    pub distinct_bytes: Option<usize>,
    pub zero_byte_ratio: Option<f64>,
    pub printable_ratio: Option<f64>,
    pub features: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct PairDistance {
    pub a: String,
    pub b: String,
    pub distance: f64,
    pub shared_4grams: usize,
    pub union_4grams: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct DiversityReport {
    pub algorithm: &'static str,
    pub analyzed_files: usize,
    pub pair_count: usize,
    pub min_distance: Option<f64>,
    pub max_distance: Option<f64>,
    pub mean_distance: Option<f64>,
    pub closest_pair: Option<PairDistance>,
    pub exact_duplicate_pairs: Vec<PairDistance>,
}

#[derive(Clone, Debug, Serialize)]
pub struct CorpusReport {
    pub schema: u32,
    pub tool: &'static str,
    pub generated_unix: u64,
    pub outdir: PathBuf,
    pub manifest: ManifestSummary,
    pub coverage: CoverageReport,
    pub diversity: DiversityReport,
    pub files: Vec<FileReport>,
}

#[derive(Clone, Debug)]
pub struct DetectionArtifact {
    pub relative_path: PathBuf,
    pub contents: String,
}

pub fn build_report(outdir: &Path) -> Result<CorpusReport, String> {
    let manifest = load_manifest(outdir)?;
    let rows = scan_inventory(outdir);
    let mut files = Vec::with_capacity(rows.len());
    let mut fingerprints = Vec::new();

    for row in &rows {
        let source = manifest
            .as_ref()
            .and_then(|m| m.files.get(row.spec.name))
            .map(|entry| entry.source.clone());
        let data = if row.exists {
            Some(fs::read(&row.path).map_err(|e| {
                format!("cannot read {} for corpus metrics: {e}", row.path.display())
            })?)
        } else {
            None
        };
        if let Some(data) = &data {
            fingerprints.push((
                row.spec.name.to_string(),
                four_grams(data),
                if data.len() < 4 {
                    data.clone()
                } else {
                    Vec::new()
                },
            ));
        }
        files.push(file_report(row, source, data.as_deref()));
    }

    Ok(CorpusReport {
        schema: 1,
        tool: "crucible-samplegen",
        generated_unix: unix_time(),
        outdir: outdir.to_path_buf(),
        manifest: manifest_summary(manifest.as_ref()),
        coverage: coverage_report(&rows),
        diversity: diversity_report(&fingerprints),
        files,
    })
}

pub fn render_generation_plan(outdir: &Path, compiler_samples: bool) -> String {
    let specs = file_specs();
    let selected = specs
        .iter()
        .filter(|spec| compiler_samples || !spec.compiler_generated)
        .count();
    let skipped = specs.len() - selected;
    let mut out = format!(
        "samplegen generation plan\noutput directory: {}\ncompiler-generated samples: {}\nplanned files: {} ({} skipped by --skip-compilers)\n",
        outdir.display(),
        if compiler_samples { "enabled" } else { "disabled" },
        selected,
        skipped
    );
    for spec in specs {
        if !compiler_samples && spec.compiler_generated {
            continue;
        }
        out.push_str(&format!(
            "  {:43} {:13} {:13} {}\n",
            spec.name, spec.category, spec.arch, spec.notes
        ));
    }
    out.push_str("dry run: no files or manifest entries were written\n");
    out
}

pub fn detection_artifacts() -> Vec<DetectionArtifact> {
    let names = file_specs()
        .into_iter()
        .map(|spec| spec.name)
        .collect::<Vec<_>>();
    vec![
        DetectionArtifact {
            relative_path: PathBuf::from("yara").join("crucible-samplegen-fixtures.yar"),
            contents: yara_fixture_rules(),
        },
        DetectionArtifact {
            relative_path: PathBuf::from("sigma")
                .join("crucible-samplegen-fixture-file-events.yml"),
            contents: sigma_fixture_events(&names),
        },
        DetectionArtifact {
            relative_path: PathBuf::from("kql").join("crucible-samplegen-fixture-files.kql"),
            contents: kql_fixture_files(&names),
        },
    ]
}

pub fn write_detection_artifacts(dir: &Path, force: bool) -> Result<Vec<PathBuf>, String> {
    let dir = validate_output_dir(dir)?;
    let artifacts = detection_artifacts();
    let mut paths = Vec::with_capacity(artifacts.len());
    for artifact in &artifacts {
        let path = dir.join(&artifact.relative_path);
        if path.exists() && !force {
            return Err(format!(
                "detection artifact {} already exists (use --force to replace it)",
                path.display()
            ));
        }
        paths.push(path);
    }
    for (artifact, path) in artifacts.iter().zip(paths.iter()) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "cannot create detection directory {}: {e}",
                    parent.display()
                )
            })?;
        }
        atomic_write(path, artifact.contents.as_bytes())?;
    }
    Ok(paths)
}

fn file_report(
    row: &crate::inventory::InventoryRow,
    source: Option<FileSource>,
    data: Option<&[u8]>,
) -> FileReport {
    let metrics = data.map(|data| {
        let distinct = distinct_byte_count(data);
        (
            shannon_entropy(data),
            distinct,
            byte_ratio(data, |b| b == 0),
            byte_ratio(data, |b| {
                b == b'\n' || b == b'\r' || b == b'\t' || (0x20..=0x7e).contains(&b)
            }),
        )
    });
    let mut features = vec![
        format!("category:{}", row.spec.category),
        format!("format:{}", row.spec.format),
        format!("arch:{}", row.spec.arch),
        if row.spec.compiler_generated {
            "source:compiler-generated".to_string()
        } else {
            "source:deterministic-fixture".to_string()
        },
    ];
    if row.spec.notes.contains("negative control") {
        features.push("negative-control".to_string());
    }
    if row.spec.notes.contains("stripped") {
        features.push("stripped".to_string());
    }
    if row.spec.notes.contains("DWARF") {
        features.push("debug-info:dwarf".to_string());
    }
    if row.spec.notes.contains("PDB") {
        features.push("debug-info:pdb".to_string());
    }
    if row.spec.notes.contains("pclntab") {
        features.push("debug-info:go-pclntab".to_string());
    }
    if row.spec.notes.contains("RTTI") {
        features.push("cpp:rtti".to_string());
    }

    FileReport {
        name: row.spec.name.to_string(),
        path: row.path.clone(),
        category: row.spec.category.to_string(),
        format: row.spec.format.to_string(),
        arch: row.spec.arch.to_string(),
        notes: row.spec.notes.to_string(),
        compiler_generated: row.spec.compiler_generated,
        exists: row.exists,
        integrity: row.integrity,
        source,
        size: row.size,
        sha256: row.sha256.clone(),
        entropy_bits_per_byte: metrics.map(|m| m.0),
        distinct_bytes: metrics.map(|m| m.1),
        zero_byte_ratio: metrics.map(|m| m.2),
        printable_ratio: metrics.map(|m| m.3),
        features,
    }
}

fn manifest_summary(manifest: Option<&crate::protect::Manifest>) -> ManifestSummary {
    match manifest {
        Some(manifest) => ManifestSummary {
            present: true,
            schema: Some(manifest.schema),
            tool_version: Some(manifest.tool_version.clone()),
            updated_unix: Some(manifest.updated_unix),
            tracked_files: manifest.files.len(),
        },
        None => ManifestSummary {
            present: false,
            schema: None,
            tool_version: None,
            updated_unix: None,
            tracked_files: 0,
        },
    }
}

fn coverage_report(rows: &[crate::inventory::InventoryRow]) -> CoverageReport {
    let mut report = CoverageReport {
        expected_files: rows.len(),
        present_files: 0,
        missing_files: 0,
        protected_files: 0,
        modified_files: 0,
        unmanaged_files: 0,
        unknown_files: 0,
        compiler_generated_expected: 0,
        compiler_generated_present: 0,
        categories: BTreeMap::new(),
        formats: BTreeMap::new(),
        architectures: BTreeMap::new(),
    };

    for row in rows {
        if row.exists {
            report.present_files += 1;
        } else {
            report.missing_files += 1;
        }
        match row.integrity {
            IntegrityState::Protected => report.protected_files += 1,
            IntegrityState::Modified => report.modified_files += 1,
            IntegrityState::Unmanaged => report.unmanaged_files += 1,
            IntegrityState::Unknown => report.unknown_files += 1,
            IntegrityState::Missing => {}
        }
        if row.spec.compiler_generated {
            report.compiler_generated_expected += 1;
            if row.exists {
                report.compiler_generated_present += 1;
            }
        }
        add_axis(&mut report.categories, row.spec.category, row.exists);
        add_axis(&mut report.formats, row.spec.format, row.exists);
        add_axis(&mut report.architectures, row.spec.arch, row.exists);
    }
    report
}

fn add_axis(map: &mut BTreeMap<String, AxisCoverage>, key: &str, present: bool) {
    let entry = map.entry(key.to_string()).or_default();
    entry.expected += 1;
    if present {
        entry.present += 1;
    } else {
        entry.missing += 1;
    }
}

fn diversity_report(contents: &[(String, HashSet<u32>, Vec<u8>)]) -> DiversityReport {
    let sets = contents
        .iter()
        .map(|(_, grams, _)| grams)
        .collect::<Vec<_>>();
    let mut pair_count = 0usize;
    let mut distances = Vec::new();
    let mut closest_pair = None::<PairDistance>;
    let mut exact_duplicate_pairs = Vec::new();

    for i in 0..sets.len() {
        for j in i + 1..sets.len() {
            let shared = sets[i].intersection(sets[j]).count();
            let union = sets[i].union(sets[j]).count();
            let distance = if union == 0 {
                if contents[i].2 == contents[j].2 {
                    0.0
                } else {
                    1.0
                }
            } else {
                (union - shared) as f64 / union as f64
            };
            let pair = PairDistance {
                a: contents[i].0.clone(),
                b: contents[j].0.clone(),
                distance,
                shared_4grams: shared,
                union_4grams: union,
            };
            if distance == 0.0 {
                exact_duplicate_pairs.push(pair.clone());
            }
            if closest_pair
                .as_ref()
                .map(|current| distance < current.distance)
                .unwrap_or(true)
            {
                closest_pair = Some(pair);
            }
            distances.push(distance);
            pair_count += 1;
        }
    }

    let min_distance = distances.iter().copied().reduce(f64::min);
    let max_distance = distances.iter().copied().reduce(f64::max);
    let mean_distance = if distances.is_empty() {
        None
    } else {
        Some(distances.iter().sum::<f64>() / distances.len() as f64)
    };

    DiversityReport {
        algorithm: "jaccard-distance:byte-4gram",
        analyzed_files: contents.len(),
        pair_count,
        min_distance,
        max_distance,
        mean_distance,
        closest_pair,
        exact_duplicate_pairs,
    }
}

fn four_grams(data: &[u8]) -> HashSet<u32> {
    data.windows(4)
        .map(|gram| u32::from_be_bytes([gram[0], gram[1], gram[2], gram[3]]))
        .collect()
}

fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &byte in data {
        counts[byte as usize] += 1;
    }
    let len = data.len() as f64;
    counts
        .iter()
        .filter(|count| **count > 0)
        .map(|count| {
            let p = *count as f64 / len;
            -p * p.log2()
        })
        .sum()
}

fn distinct_byte_count(data: &[u8]) -> usize {
    let mut seen = [false; 256];
    for &byte in data {
        seen[byte as usize] = true;
    }
    seen.into_iter().filter(|present| *present).count()
}

fn byte_ratio(data: &[u8], predicate: impl Fn(u8) -> bool) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    data.iter().filter(|byte| predicate(**byte)).count() as f64 / data.len() as f64
}

fn yara_fixture_rules() -> String {
    String::from(
        r#"/*
 * Auto-generated by crucible-samplegen.
 * Fixture-family rules for detector regression; these identify corpus file
 * classes, not production malware.
 */
rule CrucibleSamplegen_ELF_Fixture {
    meta:
        description = "ELF fixture emitted by the Crucible sample corpus"
        fixture_family = "ELF"
        scope = "corpus regression"
    strings:
        $magic = { 7F 45 4C 46 }
    condition:
        $magic at 0 and (uint8(4) == 1 or uint8(4) == 2)
}

rule CrucibleSamplegen_PE_Fixture {
    meta:
        description = "PE/COFF executable fixture emitted by the Crucible sample corpus"
        fixture_family = "PE"
        scope = "corpus regression"
    strings:
        $mz = { 4D 5A }
    condition:
        $mz at 0 and uint32(uint32(0x3c)) == 0x00004550
}

rule CrucibleSamplegen_MachO_Fixture {
    meta:
        description = "Thin or universal Mach-O fixture emitted by the Crucible sample corpus"
        fixture_family = "Mach-O"
        scope = "corpus regression"
    condition:
        uint32(0) == 0xfeedface or
        uint32(0) == 0xfeedfacf or
        uint32be(0) == 0xfeedface or
        uint32be(0) == 0xfeedfacf or
        uint32be(0) == 0xcafebabe
}

rule CrucibleSamplegen_IntelHEX_Fixture {
    meta:
        description = "Intel HEX firmware fixture emitted by the Crucible sample corpus"
        fixture_family = "Intel HEX"
        scope = "corpus regression"
    strings:
        $record = /^:[0-9A-F]{10,}/
    condition:
        $record at 0
}

rule CrucibleSamplegen_SRecord_Fixture {
    meta:
        description = "Motorola S-Record firmware fixture emitted by the Crucible sample corpus"
        fixture_family = "S-Record"
        scope = "corpus regression"
    strings:
        $record = /^S[0-9][0-9A-F]{4,}/
    condition:
        $record at 0
}

rule CrucibleSamplegen_Archive_Fixture {
    meta:
        description = "System V archive fixture emitted by the Crucible sample corpus"
        fixture_family = "ar archive"
        scope = "corpus regression"
    strings:
        $magic = { 21 3C 61 72 63 68 3E 0A }
    condition:
        $magic at 0
}

rule CrucibleSamplegen_COFF_Object_Fixture {
    meta:
        description = "AMD64 COFF object fixture emitted by the Crucible sample corpus"
        fixture_family = "COFF"
        scope = "corpus regression"
    condition:
        uint16(0) == 0x8664 and uint16(2) > 0 and uint16(2) < 96
}
"#,
    )
}

fn sigma_fixture_events(names: &[&str]) -> String {
    let mut out = String::new();
    out.push_str("title: Crucible Samplegen Fixture File Events\n");
    out.push_str("id: 21f17f52-2f2b-4c77-b44a-cf9fd8ee9d01\n");
    out.push_str("status: experimental\n");
    out.push_str("description: Detects creation or modification of known Crucible samplegen fixture names. Useful for keeping generated detector corpora visible in telemetry.\n");
    out.push_str("author: Crucible samplegen\n");
    out.push_str("logsource:\n");
    out.push_str("  category: file_event\n");
    out.push_str("  product: windows\n");
    out.push_str("detection:\n");
    out.push_str("  selection:\n");
    out.push_str("    TargetFilename|endswith:\n");
    for name in names {
        out.push_str(&format!("      - '{}'\n", name.replace('\'', "''")));
    }
    out.push_str("  condition: selection\n");
    out.push_str("falsepositives:\n");
    out.push_str("  - Authorized corpus regeneration in the dedicated samples directory\n");
    out.push_str("level: informational\n");
    out
}

fn kql_fixture_files(names: &[&str]) -> String {
    let list = names
        .iter()
        .map(|name| format!("\"{}\"", name.replace('"', "\\\"")))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "// Crucible samplegen fixture file events\n\
         // Use as an inventory/audit query for generated corpus artifacts.\n\
         DeviceFileEvents\n\
         | where FileName in~ ({list})\n\
         | project Timestamp, DeviceName, ActionType, FolderPath, FileName, SHA256, InitiatingProcessFileName, InitiatingProcessCommandLine\n\
         | order by Timestamp desc\n"
    )
}

fn unix_time() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_reaches_eight_bits_for_uniform_bytes() {
        let data = (0u16..=255).map(|b| b as u8).collect::<Vec<_>>();
        assert_eq!(shannon_entropy(&data), 8.0);
        assert_eq!(distinct_byte_count(&data), 256);
        assert_eq!(shannon_entropy(&[]), 0.0);
    }

    #[test]
    fn report_computes_metrics_and_coverage() {
        let td = tempfile::tempdir().unwrap();
        fs::write(td.path().join("raw-rv32.bin"), [0, 0, 1, 255]).unwrap();
        let report = build_report(td.path()).unwrap();
        let file = report
            .files
            .iter()
            .find(|file| file.name == "raw-rv32.bin")
            .unwrap();
        assert!(file.exists);
        assert_eq!(file.integrity, IntegrityState::Unknown);
        assert_eq!(file.distinct_bytes, Some(3));
        assert_eq!(file.zero_byte_ratio, Some(0.5));
        assert_eq!(file.entropy_bits_per_byte, Some(1.5));
        assert!(report.coverage.expected_files > report.coverage.present_files);
        assert!(report.diversity.analyzed_files >= 1);
    }

    #[test]
    fn detection_artifacts_are_emitted_once_unless_forced() {
        let td = tempfile::tempdir().unwrap();
        let written = write_detection_artifacts(td.path(), false).unwrap();
        assert_eq!(written.len(), 3);
        assert!(td
            .path()
            .join("yara/crucible-samplegen-fixtures.yar")
            .is_file());
        let sigma = std::fs::read_to_string(
            td.path()
                .join("sigma/crucible-samplegen-fixture-file-events.yml"),
        )
        .unwrap();
        assert!(sigma.contains("  category: file_event\n"));
        assert!(sigma.contains("    TargetFilename|endswith:\n"));
        let error = write_detection_artifacts(td.path(), false).unwrap_err();
        assert!(error.contains("already exists"));
        write_detection_artifacts(td.path(), true).unwrap();
    }

    #[test]
    fn dry_run_plan_marks_compiler_outputs() {
        let plan = render_generation_plan(Path::new("samples"), false);
        assert!(plan.contains("planned files"));
        assert!(plan.contains("skipped by --skip-compilers"));
        assert!(!plan.contains("hello-msvc.exe"));
    }
}
