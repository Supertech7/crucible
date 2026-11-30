#!/usr/bin/env python3
"""Differential test orchestrator.

1. Decompile the fixture with riscv-decomp --all.
2. Adapt the pseudocode for native execution: the `sp`/`ra` register
   initializers become reads of dc_sp_init/dc_ra_init, which the difftest
   driver sets to a real low-address stack region (the emitted pointer
   arithmetic then dereferences valid memory on both execution sides).
3. Compile the decompiled C (-Dmain=dc_main, -fwrapv to match RV32
   wraparound) and link it with tests/difftest.cpp, which contains an
   independent RV32IM interpreter.
4. Run the comparison; propagate its exit code (77 = skip).
"""

import argparse
import os
import pathlib
import re
import shutil
import subprocess
import sys


def find_tool(explicit, name):
    if explicit:
        return explicit
    found = shutil.which(name)
    if found:
        return found
    jetbrains = pathlib.Path(r"C:\Program Files\JetBrains")
    if jetbrains.is_dir():
        for clion in sorted(jetbrains.glob("CLion*"), reverse=True):
            cand = clion / "bin" / "mingw" / "bin" / (name + ".exe")
            if cand.exists():
                return str(cand)
    return None


def run(cmd):
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        print("command failed:", " ".join(str(c) for c in cmd), file=sys.stderr)
        print(proc.stdout, file=sys.stderr)
        print(proc.stderr, file=sys.stderr)
    return proc.returncode


# The emitter marks ABI register locals with trailing comments
# (/* stack pointer */, /* return address */). Patch the initializer of every
# such declaration to the harness-provided value, whatever expression the
# emitter chose — the differential contract requires sp/ra to start at
# dc_sp_init/dc_ra_init on the native side. Matching on the marker comment
# (not an exact declaration string) survives formatting and init-expression
# changes; the leftover-declaration scan fails loudly if a form is missed.
REG_MARKERS = ("stack pointer", "return address")
MARKER_RES = {m: re.compile(r"/\*\s*" + re.escape(m) + r"\s*\*/") for m in REG_MARKERS}

# A surviving `type sp|ra = 0;`-style declaration means the marker scan
# missed a form — fail rather than compile a native side whose sp is NULL.
LEFTOVER_INIT = re.compile(
    r"^\s*[A-Za-z_][\w\s\*]*\b(?:sp|ra)\b\s*=\s*(?:0|NULL)\s*;",
    re.MULTILINE,
)


def patch_reg_inits(src):
    """Rewrite sp/ra register-local initializers; None on failure."""
    counts = {"stack pointer": 0, "return address": 0}
    out = []
    for line in src.splitlines(keepends=True):
        body = line.rstrip("\r\n")
        eol = line[len(body):]
        marker = next((m for m in REG_MARKERS if MARKER_RES[m].search(body)), None)
        if marker is None:
            out.append(line)
            continue
        # Declaration shape:  <type> <name> = <init>;  /* <marker> */
        m = re.match(r"^(?P<head>.*?=\s*)(?P<init>[^;]*)(?P<tail>;.*)$", body)
        if not m:
            print(f"differential: unparseable {marker} declaration: {body!r}",
                  file=sys.stderr)
            return None
        head = m.group("head")
        if marker == "stack pointer":
            # Pointer-typed sp needs a pointer-typed initializer; the scalar
            # form assigns the int32_t dc_sp_init directly.
            init = ("(uint8_t *)(uintptr_t)dc_sp_init" if "*" in head
                    else "dc_sp_init")
        else:
            init = "dc_ra_init"
        out.append(head + init + m.group("tail") + eol)
        counts[marker] += 1
    patched = "".join(out)
    if LEFTOVER_INIT.search(patched):
        print("differential: unpatched sp/ra initializer remains", file=sys.stderr)
        return None
    for key, n in counts.items():
        if n:
            print(f"differential: patched {n} {key} initializer(s)", file=sys.stderr)
    return patched


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--decomp", required=True, help="riscv-decomp executable")
    ap.add_argument("--elf", required=True, help="fixture ELF")
    ap.add_argument("--cc", help="C compiler (gcc)")
    ap.add_argument("--cxx", help="C++ compiler (g++)")
    ap.add_argument("--workdir", required=True)
    ap.add_argument("--cases", type=int, default=300)
    ap.add_argument("--seed", default="0xC0FFEE")
    args = ap.parse_args()

    cc = find_tool(args.cc, "gcc")
    cxx = find_tool(args.cxx, "g++")
    if not cc or not cxx:
        print("differential: gcc/g++ not found; skipping", file=sys.stderr)
        return 77

    wd = pathlib.Path(args.workdir).resolve()
    wd.mkdir(parents=True, exist_ok=True)
    here = pathlib.Path(__file__).resolve().parent
    decomp = str(pathlib.Path(args.decomp).resolve())
    elf = str(pathlib.Path(args.elf).resolve())

    # 1. Decompile.
    proc = subprocess.run([decomp, "--all", elf], capture_output=True, text=True)
    if proc.returncode != 0:
        print(proc.stderr, file=sys.stderr)
        return 1
    src = proc.stdout

    # 2. Adapt register initializers to the harness environment.
    if "#include <stdint.h>" not in src:
        print("differential: unexpected decompiler output (no stdint include)", file=sys.stderr)
        return 1
    src = src.replace(
        "#include <stdint.h>",
        "#include <stdint.h>\nextern int32_t dc_sp_init;\nextern int32_t dc_ra_init;",
        1,
    )
    patched = patch_reg_inits(src)
    if patched is None:
        return 1
    src = patched
    decompiled_c = wd / "decompiled.c"
    decompiled_c.write_text(src, encoding="utf-8")

    # 3. Compile and link.
    decompiled_o = wd / "decompiled.o"
    exe = wd / ("difftest.exe" if os.name == "nt" else "difftest")
    # -fno-strict-aliasing: emitted pseudocode uses type-punned pointer
    # accesses; keep the native side aligned with the interpreter's model.
    # GCC 14+ promotes -Wincompatible-pointer-types to an error; the
    # emitted pseudocode relies on it staying a warning (MSVC already
    # treats it as one), so demote it back on POSIX hosts.
    cc_flags = ["-O0", "-fwrapv", "-fno-strict-aliasing", "-Dmain=dc_main"]
    if os.name != "nt":
        cc_flags.append("-Wno-error=incompatible-pointer-types")
    cc_flags += ["-c", str(decompiled_c), "-o", str(decompiled_o)]
    if run([cc] + cc_flags):
        return 1
    link = [cxx, "-O2", "-std=c++17", str(here / "difftest.cpp"), str(decompiled_o), "-o", str(exe)]
    if os.name == "nt":
        link += ["-static-libgcc", "-static-libstdc++"]
    if run(link):
        return 1
    # MinGW's static libstdc++ may still import libwinpthread; keep it beside
    # the exe so the test runs with a clean PATH.
    pthread = pathlib.Path(cc).parent / "libwinpthread-1.dll"
    if pthread.exists():
        shutil.copyfile(pthread, wd / pthread.name)

    # 4. Compare interpreter vs native execution.
    return subprocess.run([str(exe), elf, "--cases", str(args.cases), "--seed", str(args.seed)]).returncode


if __name__ == "__main__":
    sys.exit(main())
