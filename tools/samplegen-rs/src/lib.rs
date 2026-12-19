pub mod app;
pub mod compiler;
pub mod generator;
pub mod guide;
pub mod inventory;
pub mod process;
pub mod protect;
pub mod report;
pub mod verify;

use std::path::PathBuf;

pub fn crucible_root() -> PathBuf {
    if let Some(root) = std::env::var_os("CRUCIBLE_ROOT") {
        let root = PathBuf::from(root);
        if root.join("samples").is_dir() {
            return root;
        }
    }

    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    if let Some(root) = manifest.parent().and_then(|p| p.parent()) {
        if root.join("samples").is_dir() {
            return root.to_path_buf();
        }
    }

    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

pub fn default_outdir() -> PathBuf {
    crucible_root().join("samples")
}

fn build_tool_path(name: &str) -> PathBuf {
    crucible_root()
        .join("build-rel")
        .join(format!("{}{}", name, std::env::consts::EXE_SUFFIX))
}

pub fn default_decomp() -> PathBuf {
    build_tool_path("riscv-decomp")
}

pub fn default_resiggen() -> PathBuf {
    build_tool_path("re-siggen")
}
