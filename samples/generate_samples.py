#!/usr/bin/env python3
"""Generate a corpus of sample binaries in every input format Crucible
(the riscv-decomp CLI) accepts, plus verify each one loads/analyzes.
See README.md for the full inventory, analysis commands, and the known
issues the corpus surfaces.

Groups:
  * hand-assembled container fixtures reused from tests/ generators —
    ELF32/ELF64 (RV32/RV64/x86-64/AArch64, some DWARF-carrying), PE32+
    (imports/exports, stripped .pdata, load-config), thin Mach-O
    (symtab + LC_FUNCTION_STARTS variants), stripped/DWARF/RTTI/vtable/
    extern-targeted ELF32 fixtures;
  * self-contained writers below — Intel HEX, Motorola S-Record, SysV
    ar archives, fat/universal Mach-O (x86_64+arm64 slices), flat raw
    blobs, MIPS32/PPC32 SLEIGH blobs;
  * real-compiler samples — MSVC cl.exe (exes, DLL, COFF objects,
    /Od-vs-/O2 diff pair, PE+PDB pair), MinGW gcc (PE32+ with DWARF),
    rustc, and Go (native PE plus cross-compiled static Linux ELF64 for
    x86-64/AArch64/RV64 — the corpus's ~2 MB, ~1700-function
    heavyweights with pclntab-recoverable names — plus stripped
    "-s -w" variants where pclntab is the only name source).

Every compiler sample is skipped with a note when its toolchain is
absent (override probe paths with DC_CL / DC_GCC / DC_RUSTC / DC_GO).

Usage:
    python generate_samples.py                # generate everything
    python generate_samples.py --verify       # generate + verify with riscv-decomp
"""

import argparse
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
TESTS = HERE.parent / "tests"
# The canonical validation build tree per AGENTS.md ("cmake --build
# build-rel"). build-msvc/ exists on some machines but goes stale — a
# stale binary makes verification silently test last-session's code.
BUILD = HERE.parent / "build-rel"

FLASH_BASE = 0x08000000   # firmware.hex/.srec placement (type-04/S3 forced)


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def run(argv, **kw):
    return subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kw)


def py(script, *args):
    r = run([sys.executable, str(TESTS / script), *[str(a) for a in args]])
    if r.returncode != 0:
        raise SystemExit(f"{script} failed:\n{r.stderr.decode(errors='replace')}")
    return r


def note(msg):
    print(f"  {msg}")


# ---------------------------------------------------------------------------
# ELF .text extraction / entry discovery (both classes, little-endian)
# ---------------------------------------------------------------------------

def elf_text(path):
    """Return (entry, text_vaddr, text_bytes) of the first executable
    non-NOBITS section of an ELF32/ELF64 file."""
    data = Path(path).read_bytes()
    assert data[:4] == b"\x7fELF", "not an ELF"
    is64 = data[4] == 2
    if is64:
        entry = struct.unpack_from("<Q", data, 24)[0]
        shoff = struct.unpack_from("<Q", data, 0x28)[0]
        shentsize = struct.unpack_from("<H", data, 0x3A)[0]
        shnum = struct.unpack_from("<H", data, 0x3C)[0]
    else:
        entry = struct.unpack_from("<I", data, 24)[0]
        shoff = struct.unpack_from("<I", data, 32)[0]
        shentsize = struct.unpack_from("<H", data, 46)[0]
        shnum = struct.unpack_from("<H", data, 48)[0]
    for i in range(shnum):
        off = shoff + i * shentsize
        if is64:
            sh_type = struct.unpack_from("<I", data, off + 4)[0]
            sh_flags = struct.unpack_from("<Q", data, off + 8)[0]
            sh_addr, sh_offset, sh_size = struct.unpack_from("<QQQ", data, off + 16)
        else:
            sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(
                "<IIIII", data, off + 4)
        if sh_flags & 0x4 and sh_type != 8:  # SHF_EXECINSTR, not NOBITS
            return entry, sh_addr, data[sh_offset:sh_offset + sh_size]
    raise SystemExit(f"{path}: no executable section found")


# ---------------------------------------------------------------------------
# Intel HEX writer — type 00 data, 04 ext-linear, 05 start-linear, 01 EOF
# ---------------------------------------------------------------------------

def ihex_record(rectype, addr, payload):
    count = len(payload)
    body = bytes([count, (addr >> 8) & 0xFF, addr & 0xFF, rectype]) + payload
    cks = (-sum(body)) & 0xFF
    return ":" + body.hex().upper() + f"{cks:02X}"


def write_ihex(data, base, entry, out):
    lines = []
    cur_upper = None
    for off in range(0, len(data), 16):
        addr = base + off
        upper = addr >> 16
        if upper != cur_upper:
            lines.append(ihex_record(4, 0, upper.to_bytes(2, "big")))
            cur_upper = upper
        lines.append(ihex_record(0, addr & 0xFFFF, data[off:off + 16]))
    lines.append(ihex_record(5, 0, entry.to_bytes(4, "big")))
    lines.append(ihex_record(1, 0, b""))
    out.write_text("\n".join(lines) + "\n")


# ---------------------------------------------------------------------------
# Motorola S-Record writer — S0 header, S3 data (32-bit), S5 count, S7 entry
# ---------------------------------------------------------------------------

def srec_line(rtype, addr, payload):
    alen = {0: 2, 1: 2, 2: 3, 3: 4, 5: 2, 6: 3, 7: 4, 8: 3, 9: 2}[rtype]
    count = alen + len(payload) + 1
    body = bytes([count]) + addr.to_bytes(alen, "big") + payload
    cks = 0xFF - (sum(body) & 0xFF)
    return f"S{rtype}" + body.hex().upper() + f"{cks:02X}"


def write_srec(data, base, entry, out):
    lines = [srec_line(0, 0, b"CRUCIBLE\x00\x00")]
    nrec = 0
    for off in range(0, len(data), 16):
        lines.append(srec_line(3, base + off, data[off:off + 16]))
        nrec += 1
    lines.append(srec_line(5, nrec, b""))
    lines.append(srec_line(7, entry, b""))
    out.write_text("\n".join(lines) + "\n")


# ---------------------------------------------------------------------------
# System V ar (.a / .lib) writer
# ---------------------------------------------------------------------------

def ar_member(name, data):
    hdr = (
        name.encode().ljust(16, b" ")[:16]
        + b"0".ljust(12, b" ")
        + b"0".ljust(6, b" ")
        + b"0".ljust(6, b" ")
        + b"100644".ljust(8, b" ")
        + str(len(data)).encode().ljust(10, b" ")
        + b"`\n"
    )
    assert len(hdr) == 60
    pad = b"\n" if len(data) & 1 else b""
    return hdr + data + pad


def write_ar(members, out):
    out.write_bytes(b"!<arch>\n" + b"".join(ar_member(n, d) for n, d in members))


# ---------------------------------------------------------------------------
# Mach-O: thin-64 builder (make_macho_funcstarts layout, parameterized)
# plus the fat/universal wrapper.
# ---------------------------------------------------------------------------

MACHO_VMADDR = 0x100000000
MACHO_TEXT_OFF = 0xF0


def thin_macho64(cputype, cpusubtype, fn1, fn2):
    """Minimal thin Mach-O-64 LE executable: LC_SEGMENT_64(__TEXT/__text)
    + LC_FUNCTION_STARTS + LC_MAIN — same layout as
    tests/make_macho_funcstarts.py, parameterized over cpu type and the
    two 8-byte function bodies."""
    assert len(fn1) == 8 and len(fn2) == 8
    code = fn1 + fn2
    filesize = 0x108
    funcstarts_off = 0x100
    funcstarts = bytes([0xF0, 0x01, 0x08])   # ULEB128 deltas 0xF0, 0x08
    text_addr = MACHO_VMADDR + MACHO_TEXT_OFF

    b = bytearray(filesize)

    def put32(o, v): b[o:o + 4] = struct.pack("<I", v)
    def put64(o, v): b[o:o + 8] = struct.pack("<Q", v)

    b[0:4] = bytes([0xCF, 0xFA, 0xED, 0xFE])  # MH_MAGIC_64
    put32(4, cputype)
    put32(8, cpusubtype)
    put32(12, 2)           # MH_EXECUTE
    put32(16, 3)           # ncmds
    put32(20, 192)         # sizeofcmds
    put32(24, 0)           # flags
    put32(28, 0)           # reserved

    c = 0x20               # LC_SEGMENT_64 "__TEXT"
    put32(c + 0, 0x19)
    put32(c + 4, 152)
    b[c + 8:c + 14] = b"__TEXT"
    put64(c + 24, MACHO_VMADDR)
    put64(c + 32, 0x1000)
    put64(c + 40, 0)
    put64(c + 48, filesize)
    put32(c + 56, 5)
    put32(c + 60, 5)
    put32(c + 64, 1)
    put32(c + 68, 0)

    s = c + 72             # section_64 __text
    b[s:s + 6] = b"__text"
    b[s + 16:s + 22] = b"__TEXT"
    put64(s + 32, text_addr)
    put64(s + 40, len(code))
    put32(s + 48, MACHO_TEXT_OFF)
    put32(s + 52, 4)
    put32(s + 56, 0)
    put32(s + 60, 0)
    put32(s + 64, 0x80000400)
    put32(s + 68, 0)
    put32(s + 72, 0)
    put32(s + 76, 0)

    c = 0xB8               # LC_FUNCTION_STARTS
    put32(c + 0, 0x26)
    put32(c + 4, 16)
    put32(c + 8, funcstarts_off)
    put32(c + 12, len(funcstarts))

    c = 0xC8               # LC_MAIN: entryoff -> second function
    put32(c + 0, 0x80000028)
    put32(c + 4, 24)
    put64(c + 8, MACHO_TEXT_OFF + 8)
    put64(c + 16, 0)

    b[MACHO_TEXT_OFF:MACHO_TEXT_OFF + len(code)] = code
    b[funcstarts_off:funcstarts_off + len(funcstarts)] = funcstarts
    return bytes(b)


# x86-64: fn1 mov rax,rdi; add rax,rsi; ret; nop — fn2 mov eax,edi; ret; pads
X64_FN1 = bytes([0x48, 0x89, 0xF8, 0x48, 0x01, 0xF0, 0xC3, 0x90])
X64_FN2 = bytes([0x89, 0xF8, 0xC3, 0x90, 0x90, 0x90, 0x90, 0x90])

# AArch64: fn1 add x0,x0,x1; ret — fn2 mov x0,x1; ret  (both 8 bytes)
A64_FN1 = struct.pack("<II", 0x8B010000, 0xD65F03C0)
A64_FN2 = struct.pack("<II", 0xAA0103E0, 0xD65F03C0)

CPU_X86_64 = 0x01000007
CPU_ARM64 = 0x0100000C


def write_fat_macho(slices, out):
    """Fat/universal wrapper: FAT_MAGIC big-endian header + fat_arch
    table; slices 16-byte aligned (align exponent 4)."""
    align = 4
    hdr = 8 + 20 * len(slices)

    def align_up(x):
        return (x + (1 << align) - 1) & ~((1 << align) - 1)

    offs = []
    cur = align_up(hdr)
    for _, _, data in slices:
        offs.append(cur)
        cur = align_up(cur + len(data))
    b = bytearray(cur)
    struct.pack_into(">II", b, 0, 0xCAFEBABE, len(slices))
    for i, ((cputype, cpusub, data), off) in enumerate(zip(slices, offs)):
        struct.pack_into(">IIIII", b, 8 + 20 * i, cputype, cpusub, off,
                         len(data), align)
        b[off:off + len(data)] = data
    out.write_bytes(bytes(b))


# ---------------------------------------------------------------------------
# SLEIGH-bridge raw blobs: MIPS32 / PPC32 integer-core functions,
# instruction words reused from tests/check_mips_sleigh.py /
# tests/check_ppc_sleigh.py (verified there against the .slaspec decoders).
# ---------------------------------------------------------------------------

# MIPS32 prologue/epilogue function (integer core):
#   addiu sp,sp,-32 ; sw ra,28(sp) ; sw s0,24(sp) ; addu s0,a0,zero
#   lw t0,0(a0)     ; addiu t1,t0,5 ; addu t2,t0,t1 ; sw t2,4(a0)
#   lw v0,0(s0)     ; lw ra,28(sp) ; addiu sp,sp,32 ; jr ra ; nop
MIPS_FN_WORDS = [
    0x27BDFFE0, 0xAFBF001C, 0xAFB00018, 0x00808021,
    0x8C880000, 0x25090005, 0x01095021, 0xAC8A0004,
    0x8E020000, 0x8FBF001C, 0x27BD0020, 0x03E00008, 0x00000000,
]


def ppc_ityp(op, rt, ra, simm):
    return (op << 26) | (rt << 21) | (ra << 16) | (simm & 0xFFFF)


def ppc_xform(op, rt, ra, rb, xo, rc=0):
    return (op << 26) | (rt << 21) | (ra << 16) | (rb << 11) | (xo << 1) | rc


def ppc_spr(op, rt, sprv, xo):
    return ((op << 26) | (rt << 21) | ((sprv & 0x1F) << 16)
            | ((sprv >> 5) << 11) | (xo << 1))


# PPC32 prologue/epilogue function (integer core):
#   stwu sp,-32(sp) ; mflr r0 ; stw r0,36(sp) ; stw r14,28(sp)
#   lwz r11,0(r3) ; addi r12,r11,5 ; add r4,r11,r12 ; stw r4,4(r3)
#   lwz r3,0(r3) ; lwz r0,36(sp) ; mtlr r0 ; lwz r14,28(sp)
#   addi sp,sp,32 ; blr
PPC_FN_WORDS = [
    ppc_ityp(37, 1, 1, -32), ppc_spr(31, 0, 8, 339), ppc_ityp(36, 0, 1, 36),
    ppc_ityp(36, 14, 1, 28), ppc_ityp(32, 11, 3, 0), ppc_ityp(14, 12, 11, 5),
    ppc_xform(31, 4, 11, 12, 266), ppc_ityp(36, 4, 3, 4),
    ppc_ityp(32, 3, 3, 0), ppc_ityp(32, 0, 1, 36), ppc_spr(31, 0, 8, 467),
    ppc_ityp(32, 14, 1, 28), ppc_ityp(14, 1, 1, 32), 0x4E800020,
]


def be32(words):
    return b"".join(struct.pack(">I", w) for w in words)


def le32(words):
    return b"".join(struct.pack("<I", w) for w in words)


# ---------------------------------------------------------------------------
# MSVC-compiled samples (real compiler output: PE exes + COFF objects)
# ---------------------------------------------------------------------------

MATH_C = r"""
int add(int a, int b) { return a + b; }
int sub(int a, int b) { return a - b; }
int mul(int a, int b) { return a * b; }
int clamp(int v, int lo, int hi) { return v < lo ? lo : v > hi ? hi : v; }
"""

FIB_C = r"""
int fib(int n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }
int fibi(int n) {
    int a = 0, b = 1;
    while (n-- > 0) { int t = a + b; a = b; b = t; }
    return a;
}
"""

HELLO_C = r"""
int fib(int n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }
static int gval = 7;
int main(void) { return fib(10) + gval; }
"""

DLL_C = r"""
__declspec(dllexport) int add(int a, int b) { return a + b; }
__declspec(dllexport) int mul(int a, int b) { return a * b; }
__declspec(dllexport) int clampi(int v, int lo, int hi) {
    return v < lo ? lo : v > hi ? hi : v;
}
"""

DIFFME_C = r"""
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
"""

RUST_RS = r"""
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
"""

GO_GO = r"""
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
"""

GCC_C = r"""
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

/* A real switch jump table plus loops and calls — deliberately much
   richer than the hand-assembled fixtures. */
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
"""


def newest_msvc_cl(install):
    """Return the newest x64 cl.exe under a Visual Studio installation."""
    root = Path(install) / "VC" / "Tools" / "MSVC"
    if not root.is_dir():
        return None

    def version_key(path):
        try:
            return tuple(int(part) for part in path.name.split("."))
        except ValueError:
            return (0,)

    candidates = []
    for version in root.iterdir():
        cl = version / "bin" / "Hostx64" / "x64" / "cl.exe"
        if cl.is_file():
            candidates.append((version_key(version), cl))
    if not candidates:
        return None
    return max(candidates, key=lambda item: item[0])[1]


def find_msvc_cl():
    if os.name != "nt":
        return None
    tools = os.environ.get("VCToolsInstallDir")
    if tools:
        cl = Path(tools) / "bin" / "Hostx64" / "x64" / "cl.exe"
        if cl.is_file():
            return cl
    pf86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
    vswhere = Path(pf86) / "Microsoft Visual Studio" / "Installer" / "vswhere.exe"
    if not vswhere.is_file():
        return None
    try:
        r = subprocess.run(
            [str(vswhere), "-latest", "-products", "*", "-requires",
             "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
             "-property", "installationPath"],
            capture_output=True, text=True, timeout=10, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode != 0:
        return None
    install = r.stdout.splitlines()[0].strip() if r.stdout.splitlines() else ""
    return newest_msvc_cl(install) if install else None


def find_cl():
    env = os.environ.get("DC_CL")
    if env and Path(env).exists():
        return Path(env)
    found = shutil.which("cl.exe")
    if found:
        return Path(found)
    return find_msvc_cl()


def msvc_compile(outdir, cl):
    """Compile math-msvc.obj, fib-msvc.obj, hello-msvc.exe and (when the
    x86 toolset is present) hello-msvc-x86.exe. Returns the obj paths."""
    cl = Path(cl)
    clbin = cl.parent
    env = dict(os.environ)
    env["PATH"] = str(clbin) + os.pathsep + env.get("PATH", "")
    objs = []
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        for src, obj in ((MATH_C, "math-msvc.obj"), (FIB_C, "fib-msvc.obj")):
            stem = obj.replace("-msvc.obj", "")
            cfile = tdp / f"{stem}.c"
            cfile.write_text(src)
            r = run([str(cl), "-nologo", "-O2", "-c", cfile.name],
                    cwd=td, env=env)
            if r.returncode != 0:
                print(f"  warning: cl.exe failed for {cfile.name}: "
                      f"{r.stderr.decode(errors='replace')[:200]}")
                continue
            produced = tdp / f"{stem}.obj"
            shutil.copy(produced, outdir / obj)
            objs.append((obj, (outdir / obj).read_bytes()))
            note(f"{obj} ({produced.stat().st_size} bytes, MSVC cl.exe)")

        cfile = tdp / "hello.c"
        cfile.write_text(HELLO_C)
        r = run([str(cl), "-nologo", "-O2", "hello.c",
                 "-link", "-NODEFAULTLIB", "-ENTRY:main",
                 "-SUBSYSTEM:CONSOLE", "-MACHINE:X64"], cwd=td, env=env)
        if r.returncode == 0 and (tdp / "hello.exe").exists():
            shutil.copy(tdp / "hello.exe", outdir / "hello-msvc.exe")
            note(f"hello-msvc.exe ({(outdir / 'hello-msvc.exe').stat().st_size} "
                 "bytes, real MSVC PE32+)")

        # 32-bit x86 toolset ships alongside x64 in MSVC layouts.
        x86cl = clbin.parent / "x86" / "cl.exe"
        if x86cl.exists():
            env86 = dict(os.environ)
            x86bin = str(x86cl.parent)
            # x86 cl needs both its own bin and the x64 bin on PATH.
            env86["PATH"] = x86bin + os.pathsep + str(clbin) + os.pathsep + \
                env86.get("PATH", "")
            r = run([str(x86cl), "-nologo", "-O2", "hello.c",
                     "-link", "-NODEFAULTLIB", "-ENTRY:main",
                     "-SUBSYSTEM:CONSOLE", "-MACHINE:X86"], cwd=td, env=env86)
            if r.returncode == 0 and (tdp / "hello.exe").exists():
                shutil.copy(tdp / "hello.exe", outdir / "hello-msvc-x86.exe")
                note("hello-msvc-x86.exe (real MSVC PE32)")

        # PE + PDB pair: the decompiler enriches PE analysis from the PDB
        # found beside the exe (stem-matched), so compile as the final
        # name and copy both artifacts out together.
        (tdp / "hello-debug.c").write_text(HELLO_C)
        r = run([str(cl), "-nologo", "-Zi", "-O2", "hello-debug.c",
                 "-link", "-DEBUG", "-NODEFAULTLIB", "-ENTRY:main",
                 "-SUBSYSTEM:CONSOLE", "-MACHINE:X64"], cwd=td, env=env)
        if r.returncode == 0 and (tdp / "hello-debug.exe").exists():
            shutil.copy(tdp / "hello-debug.exe", outdir / "hello-debug.exe")
            if (tdp / "hello-debug.pdb").exists():
                shutil.copy(tdp / "hello-debug.pdb", outdir / "hello-debug.pdb")
                note(f"hello-debug.exe + hello-debug.pdb "
                     f"({(outdir / 'hello-debug.pdb').stat().st_size} bytes, "
                     "PDB enrichment pair)")
            else:
                note("hello-debug.exe (warning: linker wrote no PDB)")
        else:
            note(f"warning: /Zi build failed: "
                 f"{r.stderr.decode(errors='replace')[:150]}")

        # DLL: export-driven PE variant.
        (tdp / "mathlib.c").write_text(DLL_C)
        r = run([str(cl), "-nologo", "-O2", "-LD", "mathlib.c",
                 "-link", "-NODEFAULTLIB", "-NOENTRY", "-MACHINE:X64"],
                cwd=td, env=env)
        if r.returncode == 0 and (tdp / "mathlib.dll").exists():
            shutil.copy(tdp / "mathlib.dll", outdir / "mathlib.dll")
            note("mathlib.dll (real MSVC PE32+ DLL, dllexport driven)")
        else:
            note(f"warning: DLL build failed: "
                 f"{r.stderr.decode(errors='replace')[:150]}")

        # Diff pair: same source at /Od and /O2 for --diff BSim analysis.
        (tdp / "diffme.c").write_text(DIFFME_C)
        built = {}
        for optflag, tag in (("-Od", "O0"), ("-O2", "O2")):
            r = run([str(cl), "-nologo", optflag, "diffme.c",
                     "-link", "-NODEFAULTLIB", "-ENTRY:main",
                     "-SUBSYSTEM:CONSOLE", "-MACHINE:X64"], cwd=td, env=env)
            if r.returncode == 0 and (tdp / "diffme.exe").exists():
                dst = outdir / f"diffme-{tag}.exe"
                shutil.copy(tdp / "diffme.exe", dst)
                built[tag] = True
                (tdp / "diffme.exe").unlink()
        if len(built) == 2:
            note("diffme-O0.exe / diffme-O2.exe (--diff BSim pair)")
    return objs


def find_gcc():
    env = os.environ.get("DC_GCC")
    if env and Path(env).exists():
        return Path(env)
    found = shutil.which("gcc")
    return Path(found) if found else None


def find_rustc():
    env = os.environ.get("DC_RUSTC")
    if env and Path(env).exists():
        return Path(env)
    found = shutil.which("rustc")
    return Path(found) if found else None


def gcc_rust_compile(outdir):
    """Real MinGW-GCC and rustc PE executables — much richer analysis
    input than the hand-assembled fixtures (CRT startup, jump tables,
    hundreds of functions, demangling)."""
    gcc = find_gcc()
    if gcc:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            (tdp / "gmain.c").write_text(GCC_C)
            r = run([str(gcc), "-O2", "-g", "gmain.c", "-o", "gcc-mingw.exe"],
                    cwd=td)
            if r.returncode == 0 and (tdp / "gcc-mingw.exe").exists():
                shutil.copy(tdp / "gcc-mingw.exe", outdir / "gcc-mingw.exe")
                note(f"gcc-mingw.exe ({(outdir / 'gcc-mingw.exe').stat().st_size} "
                     "bytes, real MinGW GCC PE32+ with DWARF)")
            else:
                note(f"warning: gcc build failed: "
                     f"{r.stderr.decode(errors='replace')[:200]}")
    else:
        print("  note: gcc not found — skipping gcc-mingw.exe "
              "(set DC_GCC to the compiler path)")

    rustc = find_rustc()
    if rustc:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            (tdp / "rshello.rs").write_text(RUST_RS)
            r = run([str(rustc), "-O", "rshello.rs", "-o",
                     str(tdp / "rust-fib.exe")], cwd=td)
            if r.returncode == 0 and (tdp / "rust-fib.exe").exists():
                shutil.copy(tdp / "rust-fib.exe", outdir / "rust-fib.exe")
                note(f"rust-fib.exe ({(outdir / 'rust-fib.exe').stat().st_size} "
                     "bytes, real rustc PE32+)")
            else:
                note(f"warning: rustc build failed: "
                     f"{r.stderr.decode(errors='replace')[:200]}")
    else:
        print("  note: rustc not found — skipping rust-fib.exe "
              "(set DC_RUSTC to the compiler path)")


def find_go():
    env = os.environ.get("DC_GO")
    if env and Path(env).exists():
        return Path(env)
    found = shutil.which("go")
    if found:
        return Path(found)
    default = Path("C:/Program Files/Go/bin/go.exe")
    return default if default.exists() else None


def go_compile(outdir):
    """Real Go binaries: native Windows PE plus cross-compiled static
    Linux ELF64 images for x86-64, AArch64, and RV64 — Go's toolchain
    needs nothing extra for cross-compilation (CGO off), and the pclntab
    these carry is what gopcln.cpp's function/table recovery parses."""
    go = find_go()
    if not go:
        print("  note: go not found — skipping Go samples "
              "(set DC_GO to the toolchain path)")
        return
    targets = [
        ("windows", "amd64", "go-hello.exe", False),
        ("linux", "amd64", "go-hello-linux-x64", False),
        ("linux", "arm64", "go-hello-linux-arm64", False),
        ("linux", "riscv64", "go-hello-linux-riscv64", False),
        # Mach-O via darwin cross-compile: exercises the Mach-O slice of
        # the enrichment path (__gopclntab location, __text base
        # derivation, LC_FUNCTION_STARTS fn_* renames).
        ("darwin", "amd64", "go-hello-darwin-x64", False),
        # Stripped variants (-ldflags="-s -w" drops .symtab): pclntab is
        # the ONLY name source, so they pin gopcln.cpp recovery end-to-end.
        # go-hello-stripped-linux-x64 is the regression fixture for the
        # pcHeader textStart==0 bug (real Go binaries store textStart=0 in
        # the file image; entries are text-relative offsets needing the
        # image's text base): pre-fix, `main.fib` was listed at a raw
        # text-relative offset not even inside the image and failed to
        # decompile; post-fix its VA must match the .text base + offset.
        ("windows", "amd64", "go-hello-stripped.exe", True),
        ("linux", "amd64", "go-hello-stripped-linux-x64", True),
        ("darwin", "amd64", "go-hello-stripped-darwin-x64", True),
    ]
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        (tdp / "hello.go").write_text(GO_GO)
        for goos, goarch, outname, strip in targets:
            env = dict(os.environ)
            env["GOOS"] = goos
            env["GOARCH"] = goarch
            env["CGO_ENABLED"] = "0"
            dst = tdp / outname
            args = [str(go), "build", "-o", str(dst)]
            if strip:
                args += ["-ldflags=-s -w"]
            args.append("hello.go")
            r = run(args, cwd=td, env=env)
            if r.returncode == 0 and dst.exists():
                shutil.copy(dst, outdir / outname)
                note(f"{outname} ({(outdir / outname).stat().st_size} bytes, "
                     f"Go {goos}/{goarch}{', stripped' if strip else ''})")
            else:
                note(f"warning: go build {goos}/{goarch} failed: "
                     f"{r.stderr.decode(errors='replace')[:150]}")


# ---------------------------------------------------------------------------
# generation
# ---------------------------------------------------------------------------

def generate(outdir):
    outdir.mkdir(parents=True, exist_ok=True)
    print("generating container-format fixtures via tests/ generators...")

    py("make_fixture.py", outdir / "rv32-firmware.elf")
    note("rv32-firmware.elf (ELF32, RV32IMC)")
    py("make_rv64_elf.py", outdir / "rv64-add.elf")
    note("rv64-add.elf (ELF64, RV64)")
    py("make_x64_elf.py", outdir / "x64-add-dwarf.elf", "--debug")
    note("x64-add-dwarf.elf (ELF64 + DWARF4, x86-64)")
    py("make_aarch64_elf.py", outdir / "aarch64-add-dwarf.elf", "--debug")
    note("aarch64-add-dwarf.elf (ELF64 + DWARF4, AArch64)")
    py("make_pe_imports.py", outdir / "pe-imports.exe")
    note("pe-imports.exe (PE32+, imports/exports)")
    py("make_pe_pdata.py", outdir / "pe-stripped.exe")
    note("pe-stripped.exe (PE32+, stripped, .pdata only)")
    py("make_macho_imports.py", outdir / "macho-x64-imports")
    note("macho-x64-imports (thin Mach-O x86-64)")

    # ---- wave 2: feature-targeted fixtures from the tests/ generators ----
    py("make_pe_loadcfg.py", outdir / "pe-loadcfg.exe")
    note("pe-loadcfg.exe (PE32+, load-config/CF-guard + .xdata)")
    py("make_macho_funcstarts.py", outdir / "macho-x64-stripped")
    note("macho-x64-stripped (thin Mach-O, LC_FUNCTION_STARTS only)")
    py("make_stripped.py", outdir / "rv32-firmware.elf",
       outdir / "rv32-stripped.elf")
    note("rv32-stripped.elf (ELF32 stripped — discovery without symtab)")
    py("make_dwarf_types_elf.py", outdir / "rv32-firmware.elf",
       outdir / "rv32-dwarf-types.elf", "0x1018", "sum_to", "0x20")
    note("rv32-dwarf-types.elf (ELF32 + DWARF4 typed-signature CU)")
    py("make_names_elf.py", outdir / "rv32-stripped.elf",
       outdir / "rv32-names.elf", "0x1038", "dwmain", "0x20")
    note("rv32-names.elf (stripped ELF32 + DWARF5 .debug_names index)")
    py("make_rtti_fixture.py", outdir / "rtti-payload.bin",
       outdir / "rtti-itanium.elf")
    note("rtti-payload.bin / rtti-itanium.elf (Itanium+MSVC RTTI)")
    py("make_vtable_elf.py", outdir / "vtable-itanium.elf")
    note("vtable-itanium.elf (stripped ELF32, Itanium vtables/RTTI)")
    py("make_extern.py", outdir / "rv32-extern-dynamic.elf")
    note("rv32-extern-dynamic.elf (ET_DYN shared object, undefined externals)")

    # SLEIGH-bridge blobs: same integer-core function in four
    # endianness/arch combinations, decoded through .slaspec specs.
    (outdir / "mips32be.bin").write_bytes(be32(MIPS_FN_WORDS))
    (outdir / "mips32le.bin").write_bytes(le32(MIPS_FN_WORDS))
    (outdir / "ppc32be.bin").write_bytes(be32(PPC_FN_WORDS))
    (outdir / "ppc32le.bin").write_bytes(le32(PPC_FN_WORDS))
    note("mips32be/le.bin + ppc32be/le.bin (SLEIGH raw blobs @0x10000)")

    # raw blobs: flat .text extraction.
    py("make_raw.py", outdir / "rv32-firmware.elf", outdir / "raw-rv32.bin")
    note("raw-rv32.bin (flat blob, load at 0x1000)")
    entry64, text64_addr, text64 = elf_text(outdir / "x64-add-dwarf.elf")
    (outdir / "raw-x64.bin").write_bytes(text64)
    note(f"raw-x64.bin (flat blob, load at 0x{text64_addr:x})")

    # firmware text formats: RV32 .text bytes relocated to flash base.
    entry32, text32_addr, text32 = elf_text(outdir / "rv32-firmware.elf")
    entry_delta = entry32 - text32_addr
    write_ihex(text32, FLASH_BASE, FLASH_BASE + entry_delta,
               outdir / "firmware.hex")
    note(f"firmware.hex (Intel HEX @0x{FLASH_BASE:x}, entry record)")
    write_srec(text32, FLASH_BASE, FLASH_BASE + entry_delta,
               outdir / "firmware.srec")
    note(f"firmware.srec (Motorola S-Record S3/S7 @0x{FLASH_BASE:x})")

    # universal Mach-O: x86_64 + arm64 slices. Cross-check the
    # parameterized thin builder against the reference generator first.
    sys.path.insert(0, str(TESTS))
    import make_macho_funcstarts  # noqa: E402
    assert thin_macho64(CPU_X86_64, 3, X64_FN1, X64_FN2) == \
        make_macho_funcstarts.build(), "thin_macho64 drifted from reference"
    x64_slice = thin_macho64(CPU_X86_64, 3, X64_FN1, X64_FN2)
    a64_slice = thin_macho64(CPU_ARM64, 0, A64_FN1, A64_FN2)
    write_fat_macho([(CPU_ARM64, 0, a64_slice), (CPU_X86_64, 3, x64_slice)],
                    outdir / "macho-universal")
    note("macho-universal (fat Mach-O, arm64 + x86_64 slices)")

    # MSVC real-compiler samples + static archive.
    objs = []
    cl = find_cl()
    if cl:
        print("compiling MSVC samples with cl.exe...")
        objs = msvc_compile(outdir, cl)
    else:
        print("  warning: cl.exe not found — skipping MSVC PE/COFF samples "
              "(set DC_CL to the compiler path)")
    if objs:
        write_ar([(name, data) for name, data in objs], outdir / "libmath.lib")
        note("libmath.lib (SysV ar archive of the COFF objects)")
    else:
        # Fall back to the hand-built COFF fixture approach so the archive
        # sample still exists on machines without MSVC: reuse probe.obj
        # from the repo root when present.
        probe = HERE.parent / "probe.obj"
        if probe.exists():
            data = probe.read_bytes()
            write_ar([("probe.obj", data)], outdir / "libmath.lib")
            shutil.copy(probe, outdir / "probe.obj")
            note("libmath.lib (ar archive wrapping repo probe.obj)")
            note("probe.obj (COFF object, copied from repo root)")

    # MinGW GCC + rustc real-compiler samples.
    gcc_rust_compile(outdir)

    # Go real-compiler samples (native PE + cross-compiled Linux ELFs).
    go_compile(outdir)


# ---------------------------------------------------------------------------
# verification
# ---------------------------------------------------------------------------

def verify(outdir, decomp, resiggen):
    print("verifying samples against the analyzers...")
    if not Path(decomp).exists():
        raise SystemExit(f"decompiler not found: {decomp}")
    rows = []

    def check(desc, argv, needle=None, xfail=None):
        """xfail: when given, the check is EXPECTED to fail; the row passes
        when the stderr tail contains the xfail substring (documenting a
        known limitation/bug rather than a regression)."""
        r = run([str(a) for a in argv])
        out = r.stdout.decode(errors="replace")
        err = r.stderr.decode(errors="replace")
        tail = (err.strip().splitlines() or [""])[-1][:110]
        if xfail is not None:
            ok = r.returncode != 0 and xfail in err
            desc = desc + "  [expected failure]"
        else:
            ok = r.returncode == 0
            if ok and needle:
                ok = needle in out
        rows.append((ok, desc, " ".join(str(a) for a in argv[1:]),
                     "" if ok else tail))

    d = decomp
    e32 = outdir / "rv32-firmware.elf"
    check("ELF32 RV32 (legacy path)", [d, "--list", e32], "0x")
    check("ELF32 RV32 via --image", [d, "--image", "--list", e32], "0x")
    check("ELF64 RV64", [d, "--image", "--func", "add",
                         outdir / "rv64-add.elf"], "int64_t add(")
    check("ELF64 x86-64+DWARF", [d, "--image", "--func", "add",
                                 outdir / "x64-add-dwarf.elf"], "add")
    check("ELF64 AArch64+DWARF", [d, "--image", "--func", "add",
                                  outdir / "aarch64-add-dwarf.elf"], "add")
    check("PE32+ imports/exports", [d, "--image", "--list",
                                    outdir / "pe-imports.exe"], "main")
    check("PE32+ stripped .pdata", [d, "--image", "--list",
                                    outdir / "pe-stripped.exe"], "fn_")
    if (outdir / "hello-msvc.exe").exists():
        check("PE32+ real MSVC exe", [d, "--image", "--list",
                                      outdir / "hello-msvc.exe"])
    if (outdir / "hello-msvc-x86.exe").exists():
        # x86-32 has no decompile backend (arch id X86 unsupported on the
        # --image path); the correct behavior is a clean rejection.
        check("PE32 real MSVC exe (no x86-32 backend)",
              [d, "--image", "--list", outdir / "hello-msvc-x86.exe"],
              xfail="unsupported architecture")
    check("thin Mach-O x86-64", [d, "--image", "--func", "caller",
                                 outdir / "macho-x64-imports"], "caller")
    check("fat/universal Mach-O", [d, "--image", "--list",
                                   outdir / "macho-universal"], "fn_")
    check("Intel HEX", [d, "--image", "--json", outdir / "firmware.hex"])
    check("Motorola S-Record (standards-compliant checksums)",
          [d, "--image", "--json", outdir / "firmware.srec"])
    check("raw RV32 blob", [d, "--image", "--raw", "0x1000", "--arch", "rv32",
                            "--json", outdir / "raw-rv32.bin"])
    check("raw x64 blob", [d, "--image", "--raw", "0x10000", "--arch", "x64",
                           "--json", outdir / "raw-x64.bin"])

    # ---- wave 2: feature-targeted fixtures ----
    check("PE32+ load-config/CF-guard", [d, "--image", "--list",
                                         outdir / "pe-loadcfg.exe"], "fn_")
    check("stripped Mach-O (funcstarts)", [d, "--image", "--list",
                                           outdir / "macho-x64-stripped"], "fn_")
    check("stripped ELF32 discovery", [d, "--list",
                                       outdir / "rv32-stripped.elf"], "sub_")
    check("ELF32+DWARF typed signature", [d, "--list",
                                          outdir / "rv32-dwarf-types.elf"])
    check("DWARF5 .debug_names naming", [d, "--list",
                                         outdir / "rv32-names.elf"], "dwmain")
    check("RTTI inventory (ELF32)", [d, "--rtti", outdir / "rtti-itanium.elf"],
          "itanium")
    check("RTTI inventory (raw blob)", [d, "--image", "--raw", "0x8000",
                                        "--rtti", outdir / "rtti-payload.bin"])
    check("vtable/RTTI stripped ELF32", [d, "--rtti",
                                         outdir / "vtable-itanium.elf"])
    check("ET_DYN externals ELF32", [d, "--list",
                                     outdir / "rv32-extern-dynamic.elf"])

    # ---- SLEIGH-bridge blobs ----
    specs = HERE.parent / "libs" / "dc_sleigh" / "specs"
    for arch, specfile in (("mips32be", "mips32/mips32be.slaspec"),
                           ("mips32le", "mips32/mips32le.slaspec"),
                           ("ppc32be", "ppc/ppc32be.slaspec"),
                           ("ppc32le", "ppc/ppc32le.slaspec")):
        blob = outdir / f"{arch}.bin"
        spec = specs / specfile
        if blob.exists() and spec.exists():
            check(f"SLEIGH {arch} blob", [d, "--image", "--raw", "0x10000",
                                          "--sleigh", spec, "--all", blob],
                  "return")

    # ---- real-compiler samples ----
    if (outdir / "hello-debug.exe").exists():
        # PDB enrichment: source file:line comments in decompiled output,
        # and since the enrichment-gate fix the procedure names reach the
        # inventory as well (fib/main instead of fn_* spellings).
        check("PE+PDB line-info enrichment", [d, "--image", "--all",
                                              outdir / "hello-debug.exe"],
              "hello-debug.c:")
        check("PE+PDB procedure names", [d, "--image", "--list",
                                         outdir / "hello-debug.exe"], "fib")
    if (outdir / "mathlib.dll").exists():
        check("MSVC DLL exports", [d, "--image", "--list",
                                   outdir / "mathlib.dll"], "add")
    if (outdir / "gcc-mingw.exe").exists():
        check("MinGW GCC PE32+", [d, "--image", "--list",
                                  outdir / "gcc-mingw.exe"])
    if (outdir / "rust-fib.exe").exists():
        check("rustc PE32+", [d, "--image", "--list",
                              outdir / "rust-fib.exe"])
    # Go: pclntab names (main.fib etc.) surface on every format since the
    # enrichment-gate fix — PE included, where the inventory additionally
    # grows beyond .pdata coverage (pclntab leaf functions have no unwind
    # entries).
    if (outdir / "go-hello.exe").exists():
        check("Go PE32+ (pclntab names on PE)", [d, "--image", "--list",
                                                 outdir / "go-hello.exe"], "main.fib")
    for gobin, tag in (("go-hello-linux-x64", "x86-64"),
                       ("go-hello-linux-arm64", "AArch64"),
                       ("go-hello-linux-riscv64", "RV64")):
        if (outdir / gobin).exists():
            check(f"Go Linux ELF64 {tag} (pclntab names)",
                  [d, "--image", "--list", outdir / gobin], "main.fib")
    if (outdir / "go-hello-stripped-darwin-x64").exists():
        # Stripped darwin is the meaningful Mach-O enrichment pin: no
        # symtab, so pclntab is the only name source and must rename the
        # LC_FUNCTION_STARTS-minted fn_* inventory end-to-end (unstripped
        # darwin binaries carry underscore-prefixed symtab names that
        # mask the channel).
        gomacho = outdir / "go-hello-stripped-darwin-x64"
        check("Go stripped darwin Mach-O x64 (pclntab-only names)",
              [d, "--image", "--list", gomacho], "main.fib")
        check("Go stripped darwin Mach-O x64 decompile main.fib",
              [d, "--image", "--func", "main.fib", gomacho], "main")
    # Stripped variants: pclntab is the ONLY name source.
    if (outdir / "go-hello-stripped.exe").exists():
        # Sharpest case: stripped PE — no symtab, no exports; pclntab is
        # the ONLY name source and must reach the inventory through the
        # pdata-minted fn_* fallbacks.
        check("Go PE32+ stripped (pclntab-only names on PE)",
              [d, "--image", "--list", outdir / "go-hello-stripped.exe"], "main.fib")
        check("Go PE32+ stripped decompile main.fib",
              [d, "--image", "--func", "main.fib", outdir / "go-hello-stripped.exe"], "main")
    if (outdir / "go-hello-stripped-linux-x64").exists():
        gostr = outdir / "go-hello-stripped-linux-x64"
        check("Go stripped ELF64 x64 (pclntab-only names)",
              [d, "--image", "--list", gostr], "main.fib")
        # Regression pin for the pcHeader textStart==0 fix: pre-fix the
        # pclntab-derived entry was a raw text-relative offset outside the
        # image, so decompiling main.fib failed with "no decodable
        # instructions". Post-fix the VA is textbase+offset, inside .text.
        check("Go stripped ELF64 x64 decompile main.fib (textStart fix)",
              [d, "--image", "--func", "main.fib", gostr], "main")
    if (outdir / "diffme-O0.exe").exists() and (outdir / "diffme-O2.exe").exists():
        check("--diff BSim O0-vs-O2 pair", [d, "--diff", outdir / "diffme-O0.exe",
                                            outdir / "diffme-O2.exe"])

    if Path(resiggen).exists():
        with tempfile.TemporaryDirectory() as td:
            for obj in ("math-msvc.obj", "probe.obj"):
                if (outdir / obj).exists():
                    check(f"COFF object {obj} (re-siggen)",
                          [resiggen, "--out", str(Path(td) / "o.resig"),
                           outdir / obj])
                    break
            if (outdir / "libmath.lib").exists():
                check("static archive libmath.lib (re-siggen)",
                      [resiggen, "--out", str(Path(td) / "l.resig"),
                       outdir / "libmath.lib"])
    else:
        print(f"  note: re-siggen not found at {resiggen}; skipping "
              "COFF/archive verification")

    width = max(len(r[1]) for r in rows)
    nfail = 0
    for ok, desc, args, err in rows:
        print(f"  {'PASS' if ok else 'FAIL'}  {desc.ljust(width)}  "
              f"| {args}" + (f"  -- {err}" if not ok and err else ""))
        nfail += 0 if ok else 1
    print(f"{len(rows) - nfail}/{len(rows)} verification checks passed")
    return 1 if nfail else 0


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--outdir", default=str(HERE),
                    help="output directory (default: the samples/ dir itself)")
    ap.add_argument("--verify", action="store_true",
                    help="verify each sample with riscv-decomp/re-siggen")
    ap.add_argument("--decomp", default=str(BUILD / "riscv-decomp.exe"))
    ap.add_argument("--resiggen", default=str(BUILD / "re-siggen.exe"))
    args = ap.parse_args()

    outdir = Path(args.outdir)
    generate(outdir)
    print(f"samples written to {outdir}")
    if args.verify:
        return verify(outdir, args.decomp, args.resiggen)
    return 0


if __name__ == "__main__":
    sys.exit(main())
