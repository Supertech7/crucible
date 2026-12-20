#!/usr/bin/env python3
"""Assemble the dist/ package: CLI tools + Qt GUI + docs.

Layout produced:

    dist/
      cli/crucible.exe       decompiler CLI
      cli/riscv-decomp.exe   decompiler CLI (legacy alias)
      cli/re-collab.exe      collaboration op-log tool
      cli/libz3.dll          solver runtime (hard dependency)
      cli/msvcp140*.dll etc  MSVC CRT, best-effort when found
      gui/re-gui.exe         Qt GUI with bundled Qt6 runtime
      USER_MANUAL.md

The GUI payload is copied from the CMake build tree, which already has
the Qt deployment step applied (Qt6*.dll + platforms/styles/imageformats/
networkinformation/generic/tls plugin dirs next to re-gui.exe). CMake
artifacts in that directory are excluded.

Usage:
    python tools/build_dist.py [--cli-build DIR] [--gui-build DIR]
                               [--out DIR] [--clean]

Defaults resolve relative to the repo root (parent of tools/):
    --cli-build  build-msvc
    --gui-build  build-gui
    --out        dist

--clean removes the output directory before copying. Exits nonzero if a
required binary is missing — build first (ninja -C build-msvc,
cmake --build build-gui --target re-gui).
"""

import argparse
import os
import shutil
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

CLI_EXES = ["crucible.exe", "riscv-decomp.exe", "re-collab.exe"]
GUI_EXE = "re-gui.exe"
GUI_BUILD_SUBDIR = Path("apps") / "re-gui"

# Entries inside the GUI build dir that are CMake artifacts, not runtime
# payload. Everything else (dlls, plugin dirs) is copied verbatim.
GUI_EXCLUDES = {
    "CMakeFiles",
    "re-gui_autogen",
    "cmake_install.cmake",
    "CTestTestfile.cmake",
}

DOCS = ["docs/USER_MANUAL.md", "docs/crucible-architectures.pdf"]

# Runtime dependencies the CLI executables need beside them on Windows.
# libz3.dll is a hard DLL dependency (the build tree stages it next to
# the exes via the dc_z3_runtime target, and the executables do not start
# without it). The MSVC CRT DLLs are staged best-effort so the dist also
# runs on machines without the Visual C++ redistributable installed.
Z3_DLL = "libz3.dll"
CRT_DLLS = [
    "msvcp140.dll",
    "msvcp140_1.dll",
    "msvcp140_2.dll",
    "msvcp140_atomic_wait.dll",
    "msvcp140_codecvt_ids.dll",
    "vcruntime140.dll",
    "vcruntime140_1.dll",
    "vcruntime140_threads.dll",
    "concrt140.dll",
]


def copy_file(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)


def stage_cli_runtime(cli_build: Path, gui_dir: Path, cli_out: Path) -> None:
    """Copy non-Qt runtime dependencies next to the CLI executables."""
    z3_src = cli_build / Z3_DLL
    if not z3_src.is_file():
        z3_src = REPO_ROOT / "third_party" / "z3" / "lib" / Z3_DLL
    if not z3_src.is_file():
        raise FileNotFoundError(
            f"{Z3_DLL} not found in {cli_build} or third_party/z3/lib; "
            "the CLI executables cannot run without it")
    copy_file(z3_src, cli_out / Z3_DLL)

    # CRT DLLs: prefer copies windeployqt --compiler-runtime staged in the
    # GUI payload; fall back to the installed system runtime. Missing DLLs
    # from the candidate list are skipped (not all exist in every toolset).
    system32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
    crt_copied = []
    for dll in CRT_DLLS:
        for candidate in (gui_dir / dll, system32 / dll):
            if candidate.is_file():
                copy_file(candidate, cli_out / dll)
                crt_copied.append(dll)
                break
    if "msvcp140.dll" not in crt_copied or \
            "vcruntime140.dll" not in crt_copied:
        print("warning: MSVC CRT DLLs were not fully staged beside the CLI; "
              "machines without the Visual C++ redistributable will need "
              "gui/vc_redist.x64.exe installed first", file=sys.stderr)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--cli-build", type=Path,
                    default=REPO_ROOT / "build-msvc")
    ap.add_argument("--gui-build", type=Path,
                    default=REPO_ROOT / "build-gui")
    ap.add_argument("--out", type=Path, default=REPO_ROOT / "dist")
    ap.add_argument("--clean", action="store_true",
                    help="delete the output dir before assembling")
    args = ap.parse_args()

    out = args.out if args.out.is_absolute() else REPO_ROOT / args.out
    cli_build = args.cli_build if args.cli_build.is_absolute() \
        else REPO_ROOT / args.cli_build
    gui_build = args.gui_build if args.gui_build.is_absolute() \
        else REPO_ROOT / args.gui_build
    gui_dir = gui_build / GUI_BUILD_SUBDIR

    missing = [e for e in CLI_EXES
               if not (cli_build / e).is_file()]
    if not (gui_dir / GUI_EXE).is_file():
        missing.append(str(gui_dir / GUI_EXE))
    if missing:
        print("error: required binaries not found:", file=sys.stderr)
        for m in missing:
            print(f"  {m}", file=sys.stderr)
        print("build first: ninja -C build-msvc && "
              "cmake --build build-gui --target re-gui", file=sys.stderr)
        return 1

    if args.clean and out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True, exist_ok=True)

    cli_out = out / "cli"
    for exe in CLI_EXES:
        copy_file(cli_build / exe, cli_out / exe)
    if sys.platform == "win32":
        stage_cli_runtime(cli_build, gui_dir, cli_out)

    gui_out = out / "gui"
    gui_out.mkdir(parents=True, exist_ok=True)
    for item in gui_dir.iterdir():
        if item.name in GUI_EXCLUDES:
            continue
        dst = gui_out / item.name
        if item.is_dir():
            if dst.exists():
                shutil.rmtree(dst)
            shutil.copytree(item, dst)
        else:
            copy_file(item, dst)
    # re-gui links libz3.dll directly (via dc); stage it beside re-gui.exe
    # so the GUI payload runs standalone from dist/gui/.
    if sys.platform == "win32" and (cli_out / Z3_DLL).is_file():
        copy_file(cli_out / Z3_DLL, gui_out / Z3_DLL)

    for doc in DOCS:
        src = REPO_ROOT / doc
        if src.is_file():
            copy_file(src, out / Path(doc).name)

    total = sum(f.stat().st_size for f in out.rglob("*") if f.is_file())
    print(f"dist assembled at {out} ({total / 1e6:.1f} MB)")
    print(f"  cli: {', '.join(CLI_EXES)}")
    print(f"  gui: {GUI_EXE} + Qt runtime")
    return 0


if __name__ == "__main__":
    sys.exit(main())
