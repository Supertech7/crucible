#!/usr/bin/env python3
"""Assemble the dist/ package: CLI tools + Qt GUI + docs.

Layout produced:

    dist/
      cli/riscv-decomp.exe   decompiler CLI
      cli/re-collab.exe      collaboration op-log tool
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
import shutil
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

CLI_EXES = ["riscv-decomp.exe", "re-collab.exe"]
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

DOCS = ["docs/USER_MANUAL.md"]


def copy_file(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)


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

    for exe in CLI_EXES:
        copy_file(cli_build / exe, out / "cli" / exe)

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
