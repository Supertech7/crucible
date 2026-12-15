use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const MANIFEST_NAME: &str = ".crucible-samplegen.json";
pub const BACKUP_DIR_NAME: &str = ".samplegen-backup";
pub const MANIFEST_SCHEMA: u32 = 1;
const MAX_MANIFEST_BYTES: usize = 1024 * 1024;
const MAX_COPY_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FileSource {
    EmbeddedFixture,
    Synthesized,
    Compiler,
    Archive,
    Copy,
}

impl fmt::Display for FileSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            FileSource::EmbeddedFixture => "embedded-fixture",
            FileSource::Synthesized => "synthesized",
            FileSource::Compiler => "compiler",
            FileSource::Archive => "archive",
            FileSource::Copy => "copy",
        };
        f.write_str(text)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ManifestEntry {
    pub size: u64,
    pub sha256: String,
    pub source: FileSource,
    pub description: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Manifest {
    pub schema: u32,
    pub tool: String,
    pub tool_version: String,
    pub updated_unix: u64,
    #[serde(default)]
    pub files: BTreeMap<String, ManifestEntry>,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct ProtectionOptions {
    pub force_overwrite: bool,
    pub read_only: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteAction {
    Created,
    Unchanged,
    Replaced,
}

#[derive(Clone, Debug)]
pub struct WriteOutcome {
    pub action: WriteAction,
    pub backup_path: Option<PathBuf>,
}

#[derive(Clone, Debug, Default)]
pub struct ProtectionSummary {
    pub files_written: usize,
    pub files_unchanged: usize,
    pub backups_created: usize,
    pub backup_dir: Option<PathBuf>,
}

#[derive(Debug)]
pub enum ProtectError {
    Blocked(String),
    Invalid(String),
    Io(String),
}

impl ProtectError {
    pub fn is_blocked(&self) -> bool {
        matches!(self, ProtectError::Blocked(_))
    }
}

impl fmt::Display for ProtectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProtectError::Blocked(message)
            | ProtectError::Invalid(message)
            | ProtectError::Io(message) => f.write_str(message),
        }
    }
}

impl Error for ProtectError {}

pub struct OutputProtector {
    outdir: PathBuf,
    force_overwrite: bool,
    read_only: bool,
    legacy_corpus: bool,
    prior_files: BTreeMap<String, ManifestEntry>,
    entries: BTreeMap<String, ManifestEntry>,
    backup_dir: Option<PathBuf>,
    files_written: usize,
    files_unchanged: usize,
    backups_created: usize,
}

impl OutputProtector {
    pub fn prepare(outdir: &Path, options: ProtectionOptions) -> Result<Self, String> {
        let outdir = validate_output_dir(outdir)?;
        let manifest = load_manifest(&outdir)?;
        let prior_files = manifest
            .as_ref()
            .map(|m| m.files.clone())
            .unwrap_or_default();
        let legacy_corpus = manifest.is_none() && looks_like_legacy_corpus(&outdir);
        Ok(Self {
            outdir,
            force_overwrite: options.force_overwrite,
            read_only: options.read_only,
            legacy_corpus,
            prior_files,
            entries: BTreeMap::new(),
            backup_dir: None,
            files_written: 0,
            files_unchanged: 0,
            backups_created: 0,
        })
    }

    pub fn outdir(&self) -> &Path {
        &self.outdir
    }

    pub fn write_bytes(
        &mut self,
        name: &str,
        data: &[u8],
        description: &str,
        source: FileSource,
    ) -> Result<WriteOutcome, ProtectError> {
        validate_output_name(name).map_err(ProtectError::Invalid)?;
        let path = self.outdir.join(name);
        let new_hash = hex_lower(&Sha256::digest(data));
        let mut action = WriteAction::Created;
        let mut backup_path = None;
        let mut write_needed = true;

        let existing_metadata = fs::symlink_metadata(&path).ok();
        if let Some(metadata) = existing_metadata {
            if metadata.file_type().is_symlink() {
                return Err(ProtectError::Blocked(format!(
                    "refusing to replace symbolic-link output {}",
                    path.display()
                )));
            }
            if !metadata.file_type().is_file() {
                return Err(ProtectError::Blocked(format!(
                    "refusing to replace non-file output {}",
                    path.display()
                )));
            }
            let current_hash = sha256_file(&path).map_err(ProtectError::Io)?;
            if current_hash == new_hash {
                write_needed = false;
                action = WriteAction::Unchanged;
            } else {
                let overwrite_allowed = if let Some(previous) = self.prior_files.get(name) {
                    if previous.sha256 == current_hash {
                        true
                    } else if self.force_overwrite {
                        backup_path = Some(self.backup_file(name, &path)?);
                        true
                    } else {
                        return Err(ProtectError::Blocked(format!(
                            "refusing to overwrite modified managed file {} (use --force to back it up and replace it)",
                            path.display()
                        )));
                    }
                } else if self.legacy_corpus || self.force_overwrite {
                    backup_path = Some(self.backup_file(name, &path)?);
                    true
                } else {
                    return Err(ProtectError::Blocked(format!(
                        "refusing to overwrite unmanaged file {} (use --force to back it up and replace it)",
                        path.display()
                    )));
                };
                if overwrite_allowed {
                    action = WriteAction::Replaced;
                }
            }
        }

        if write_needed {
            if self.read_only && fs::symlink_metadata(&path).is_ok() {
                set_readonly(&path, false).map_err(ProtectError::Io)?;
            }
            atomic_write(&path, data).map_err(ProtectError::Io)?;
            if action == WriteAction::Unchanged {
                action = WriteAction::Replaced;
            }
            self.files_written += 1;
        } else {
            self.files_unchanged += 1;
        }
        if self.read_only {
            set_readonly(&path, true).map_err(ProtectError::Io)?;
        }

        self.entries.insert(
            name.to_string(),
            ManifestEntry {
                size: data.len() as u64,
                sha256: new_hash,
                source,
                description: description.to_string(),
            },
        );
        Ok(WriteOutcome {
            action,
            backup_path,
        })
    }

    pub fn copy_file(
        &mut self,
        source_path: &Path,
        name: &str,
        description: &str,
        source: FileSource,
    ) -> Result<WriteOutcome, ProtectError> {
        let metadata = fs::metadata(source_path)
            .map_err(|e| ProtectError::Io(format!("cannot stat {}: {e}", source_path.display())))?;
        if !metadata.is_file() {
            return Err(ProtectError::Invalid(format!(
                "compiler output is not a file: {}",
                source_path.display()
            )));
        }
        if metadata.len() > MAX_COPY_BYTES {
            return Err(ProtectError::Invalid(format!(
                "compiler output {} is too large ({} bytes)",
                source_path.display(),
                metadata.len()
            )));
        }
        let data = fs::read(source_path)
            .map_err(|e| ProtectError::Io(format!("cannot read {}: {e}", source_path.display())))?;
        self.write_bytes(name, &data, description, source)
    }

    pub fn finalize(mut self) -> Result<ProtectionSummary, String> {
        for (name, entry) in self.prior_files {
            if self.entries.contains_key(&name) {
                continue;
            }
            let path = self.outdir.join(&name);
            if path.is_file() && sha256_file(&path).ok().as_deref() == Some(entry.sha256.as_str()) {
                self.entries.insert(name, entry);
            }
        }
        let manifest = Manifest {
            schema: MANIFEST_SCHEMA,
            tool: "crucible-samplegen".to_string(),
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            updated_unix: unix_time(),
            files: self.entries,
        };
        let data = serde_json::to_vec_pretty(&manifest)
            .map_err(|e| format!("cannot serialize output manifest: {e}"))?;
        let manifest_path = manifest_path(&self.outdir);
        if self.read_only && manifest_path.exists() {
            set_readonly(&manifest_path, false)?;
        }
        atomic_write(&manifest_path, &data)?;
        if self.read_only {
            set_readonly(&manifest_path, true)?;
        }
        Ok(ProtectionSummary {
            files_written: self.files_written,
            files_unchanged: self.files_unchanged,
            backups_created: self.backups_created,
            backup_dir: self.backup_dir,
        })
    }

    fn backup_file(&mut self, name: &str, path: &Path) -> Result<PathBuf, ProtectError> {
        let dir = match &self.backup_dir {
            Some(dir) => dir.clone(),
            None => {
                let dir = self.outdir.join(BACKUP_DIR_NAME).join(format!(
                    "{}-{}",
                    unix_time(),
                    std::process::id()
                ));
                fs::create_dir_all(&dir).map_err(|e| {
                    ProtectError::Io(format!(
                        "cannot create backup directory {}: {e}",
                        dir.display()
                    ))
                })?;
                self.backup_dir = Some(dir.clone());
                dir
            }
        };
        let mut candidate = dir.join(name);
        for index in 1..1000 {
            if !candidate.exists() {
                break;
            }
            candidate = dir.join(format!("{name}.{index}.bak"));
        }
        if candidate.exists() {
            return Err(ProtectError::Io(format!(
                "cannot find a free backup name for {name}"
            )));
        }
        fs::copy(path, &candidate).map_err(|e| {
            ProtectError::Io(format!(
                "cannot back up {} to {}: {e}",
                path.display(),
                candidate.display()
            ))
        })?;
        self.backups_created += 1;
        Ok(candidate)
    }
}

pub fn manifest_path(outdir: &Path) -> PathBuf {
    outdir.join(MANIFEST_NAME)
}

pub fn load_manifest(outdir: &Path) -> Result<Option<Manifest>, String> {
    let path = manifest_path(outdir);
    if !path.exists() {
        return Ok(None);
    }
    let metadata =
        fs::metadata(&path).map_err(|e| format!("cannot stat manifest {}: {e}", path.display()))?;
    if metadata.len() as usize > MAX_MANIFEST_BYTES {
        return Err(format!(
            "manifest {} is too large ({} bytes)",
            path.display(),
            metadata.len()
        ));
    }
    let data =
        fs::read(&path).map_err(|e| format!("cannot read manifest {}: {e}", path.display()))?;
    let manifest: Manifest = serde_json::from_slice(&data)
        .map_err(|e| format!("invalid manifest {}: {e}", path.display()))?;
    if manifest.schema == 0 || manifest.schema > MANIFEST_SCHEMA {
        return Err(format!(
            "unsupported manifest schema {} in {}",
            manifest.schema,
            path.display()
        ));
    }
    for (name, entry) in &manifest.files {
        validate_output_name(name)
            .map_err(|e| format!("invalid manifest entry name {name:?}: {e}"))?;
        if entry.sha256.len() != 64 || !entry.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("invalid sha256 for manifest entry {name}"));
        }
    }
    Ok(Some(manifest))
}

pub fn sha256_file(path: &Path) -> Result<String, String> {
    let mut file =
        fs::File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex_lower(&hasher.finalize()))
}

pub fn hex_lower(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(data.len() * 2);
    for &byte in data {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

pub fn validate_output_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("output name is empty".to_string());
    }
    if name.len() > 160 {
        return Err("output name is too long".to_string());
    }
    if name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains(':')
    {
        return Err(format!("output name {name:?} must be a plain file name"));
    }
    if name.bytes().any(|b| b < 0x20) {
        return Err(format!("output name {name:?} contains a control character"));
    }
    if name.ends_with(' ') || name.ends_with('.') {
        return Err(format!("output name {name:?} is not portable on Windows"));
    }
    let stem = name.split('.').next().unwrap_or(name).to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    ) {
        return Err(format!(
            "output name {name:?} is a reserved Windows device name"
        ));
    }
    Ok(())
}

pub fn validate_output_dir(path: &Path) -> Result<PathBuf, String> {
    if path.as_os_str().is_empty() {
        return Err("output directory is empty".to_string());
    }
    let absolute = std::path::absolute(path)
        .map_err(|e| format!("cannot resolve output directory {}: {e}", path.display()))?;
    if forbidden_output_dir(&absolute) {
        return Err(format!(
            "refusing to use high-risk output directory {}; choose a dedicated sample directory",
            absolute.display()
        ));
    }
    fs::create_dir_all(&absolute)
        .map_err(|e| format!("cannot create {}: {e}", absolute.display()))?;
    let canonical = absolute
        .canonicalize()
        .map_err(|e| format!("cannot canonicalize {}: {e}", absolute.display()))?;
    if !canonical.is_dir() {
        return Err(format!(
            "output path is not a directory: {}",
            canonical.display()
        ));
    }
    if forbidden_output_dir(&canonical) {
        return Err(format!(
            "refusing to use high-risk output directory {}; choose a dedicated sample directory",
            canonical.display()
        ));
    }
    Ok(canonical)
}

fn forbidden_output_dir(path: &Path) -> bool {
    if path.parent().is_none() {
        return true;
    }
    let key = path_key(path);
    if let Some(home) = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")) {
        let home = path_key(&PathBuf::from(home));
        if key == home {
            return true;
        }
        if key == format!("{home}\\desktop") || key == format!("{home}\\documents") {
            return true;
        }
    }
    #[cfg(windows)]
    {
        let mut roots = Vec::new();
        for var in [
            "SystemRoot",
            "windir",
            "ProgramFiles",
            "ProgramFiles(x86)",
            "ProgramData",
        ] {
            if let Some(value) = std::env::var_os(var) {
                roots.push(path_key(&PathBuf::from(value)));
            }
        }
        if std::env::var_os("SystemRoot").is_none() && std::env::var_os("windir").is_none() {
            roots.push("c:\\windows".to_string());
        }
        roots
            .iter()
            .any(|root| key == *root || key.starts_with(&format!("{root}\\")))
    }
    #[cfg(not(windows))]
    {
        matches!(
            key.as_str(),
            "/" | "/etc" | "/bin" | "/sbin" | "/boot" | "/usr"
        )
    }
}

fn same_path(a: &Path, b: &Path) -> bool {
    let ca = a.canonicalize().unwrap_or_else(|_| a.to_path_buf());
    let cb = b.canonicalize().unwrap_or_else(|_| b.to_path_buf());
    path_key(&ca) == path_key(&cb)
}

fn path_key(path: &Path) -> String {
    let mut text = path
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    while let Some(stripped) = text.strip_prefix("\\?\\") {
        text = stripped.to_string();
    }
    while text.len() > 3 && text.ends_with('\\') {
        text.pop();
    }
    text
}

fn looks_like_legacy_corpus(outdir: &Path) -> bool {
    if same_path(outdir, &crate::default_outdir()) || outdir.join("generate_samples.py").is_file() {
        return true;
    }
    const MARKERS: &[&str] = &[
        "rv32-firmware.elf",
        "rv64-add.elf",
        "pe-imports.exe",
        "macho-x64-imports",
        "firmware.hex",
        "raw-rv32.bin",
        "libmath.lib",
        "macho-universal",
    ];
    MARKERS
        .iter()
        .filter(|name| outdir.join(name).is_file())
        .count()
        >= 4
}

pub fn atomic_write(path: &Path, data: &[u8]) -> Result<(), String> {
    if let Ok(metadata) = fs::symlink_metadata(path) {
        if metadata.file_type().is_symlink() {
            return Err(format!(
                "refusing to replace symbolic-link output {}",
                path.display()
            ));
        }
    }
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let mut temp = tempfile::NamedTempFile::new_in(&parent)
        .map_err(|e| format!("cannot create temporary file in {}: {e}", parent.display()))?;
    temp.write_all(data)
        .map_err(|e| format!("cannot write temporary output for {}: {e}", path.display()))?;
    temp.as_file()
        .sync_all()
        .map_err(|e| format!("cannot sync temporary output for {}: {e}", path.display()))?;
    temp.persist(path)
        .map_err(|e| format!("cannot atomically replace {}: {}", path.display(), e.error))?;
    Ok(())
}

pub fn set_readonly(path: &Path, readonly: bool) -> Result<(), String> {
    let mut permissions = fs::metadata(path)
        .map_err(|e| format!("cannot stat {}: {e}", path.display()))?
        .permissions();
    permissions.set_readonly(readonly);
    fs::set_permissions(path, permissions)
        .map_err(|e| format!("cannot update permissions on {}: {e}", path.display()))
}

fn unix_time() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_names_reject_paths_and_windows_devices() {
        assert!(validate_output_name("sample.exe").is_ok());
        assert!(validate_output_name("../sample.exe").is_err());
        assert!(validate_output_name("a/b").is_err());
        assert!(validate_output_name("a\\b").is_err());
        assert!(validate_output_name("NUL").is_err());
        assert!(validate_output_name("name ").is_err());
    }

    #[test]
    fn protector_writes_manifest_and_detects_modified_files() {
        let td = tempfile::tempdir().unwrap();
        let mut protector = OutputProtector::prepare(
            td.path(),
            ProtectionOptions {
                force_overwrite: false,
                read_only: false,
            },
        )
        .unwrap();
        protector
            .write_bytes("a.bin", b"one", "test", FileSource::Synthesized)
            .unwrap();
        protector.finalize().unwrap();

        std::fs::write(td.path().join("a.bin"), b"edited").unwrap();
        let mut protector = OutputProtector::prepare(
            td.path(),
            ProtectionOptions {
                force_overwrite: false,
                read_only: false,
            },
        )
        .unwrap();
        let error = protector
            .write_bytes("a.bin", b"one", "test", FileSource::Synthesized)
            .unwrap_err();
        assert!(error.is_blocked());
    }

    #[test]
    fn force_overwrite_creates_backup() {
        let td = tempfile::tempdir().unwrap();
        std::fs::write(td.path().join("foreign.bin"), b"foreign").unwrap();
        let mut protector = OutputProtector::prepare(
            td.path(),
            ProtectionOptions {
                force_overwrite: true,
                read_only: false,
            },
        )
        .unwrap();
        let outcome = protector
            .write_bytes("foreign.bin", b"sample", "test", FileSource::Synthesized)
            .unwrap();
        assert!(outcome.backup_path.is_some());
        let summary = protector.finalize().unwrap();
        assert_eq!(summary.backups_created, 1);
        assert_eq!(
            std::fs::read(td.path().join("foreign.bin")).unwrap(),
            b"sample"
        );
    }

    #[test]
    fn foreign_file_is_preserved_without_force() {
        let td = tempfile::tempdir().unwrap();
        let path = td.path().join("foreign.bin");
        std::fs::write(&path, b"foreign").unwrap();
        let mut protector = OutputProtector::prepare(
            td.path(),
            ProtectionOptions {
                force_overwrite: false,
                read_only: false,
            },
        )
        .unwrap();
        let error = protector
            .write_bytes("foreign.bin", b"sample", "test", FileSource::Synthesized)
            .unwrap_err();
        assert!(error.is_blocked());
        assert_eq!(std::fs::read(&path).unwrap(), b"foreign");
    }

    #[test]
    fn read_only_outputs_can_be_updated_by_protector() {
        let td = tempfile::tempdir().unwrap();
        let options = ProtectionOptions {
            force_overwrite: false,
            read_only: true,
        };
        let mut protector = OutputProtector::prepare(td.path(), options).unwrap();
        protector
            .write_bytes("locked.bin", b"one", "test", FileSource::Synthesized)
            .unwrap();
        protector.finalize().unwrap();
        assert!(std::fs::metadata(td.path().join("locked.bin"))
            .unwrap()
            .permissions()
            .readonly());
        assert!(std::fs::metadata(manifest_path(td.path()))
            .unwrap()
            .permissions()
            .readonly());

        let mut protector = OutputProtector::prepare(td.path(), options).unwrap();
        protector
            .write_bytes("locked.bin", b"two", "test", FileSource::Synthesized)
            .unwrap();
        protector.finalize().unwrap();
        assert_eq!(std::fs::read(td.path().join("locked.bin")).unwrap(), b"two");
    }

    #[test]
    fn symlink_output_is_not_replaced_even_with_force() {
        let td = tempfile::tempdir().unwrap();
        let real = td.path().join("real.bin");
        let link = td.path().join("link.bin");
        std::fs::write(&real, b"real target").unwrap();
        #[cfg(windows)]
        let symlink_result = std::os::windows::fs::symlink_file(&real, &link);
        #[cfg(not(windows))]
        let symlink_result = std::os::unix::fs::symlink(&real, &link);
        if symlink_result.is_err() {
            eprintln!("skipping symlink test: symlink creation is not permitted");
            return;
        }
        let mut protector = OutputProtector::prepare(
            td.path(),
            ProtectionOptions {
                force_overwrite: true,
                read_only: false,
            },
        )
        .unwrap();
        let error = protector
            .write_bytes("link.bin", b"sample", "test", FileSource::Synthesized)
            .unwrap_err();
        assert!(error.is_blocked());
        assert_eq!(std::fs::read(&real).unwrap(), b"real target");
    }

    #[test]
    fn atomic_write_replaces_existing_file() {
        let td = tempfile::tempdir().unwrap();
        let path = td.path().join("x.txt");
        atomic_write(&path, b"one").unwrap();
        atomic_write(&path, b"two").unwrap();
        assert_eq!(std::fs::read(path).unwrap(), b"two");
    }
}
