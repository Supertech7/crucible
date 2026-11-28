#!/usr/bin/env python3
"""End-to-end check for tools/re-siggen.cpp.

Builds a tiny GNU ar archive containing one hand-crafted ELF32 ET_REL
EM_RISCV object (one STT_FUNC symbol `foo`, 8 bytes of `addi; ret`),
runs `re-siggen --out out.resig lib.a`, and asserts the .resig bundle
is produced. A text file must be rejected cleanly.

NOTE: requires ET_REL support in ElfFile::load (lands with the parallel
ELF work); until then this check fails at the member-load step.
"""

import argparse
import re
import struct
import subprocess
import sys
from pathlib import Path


def rv32_elf_func() -> bytes:
    """Minimal ELF32 LE ET_REL EM_RISCV with .text/.symtab/.strtab/.shstrtab."""
    # .text: addi a0, zero, 1 ; ret  (8 bytes, little-endian)
    text = struct.pack("<II", 0x00100513, 0x00008067)
    strtab = b"\x00foo\x00"                       # "foo" at offset 1
    shstr = (b"\x00.text\x00.symtab\x00.strtab\x00.shstrtab\x00")
    # sh_name offsets into shstrtab
    n_text, n_symtab, n_strtab, n_shstr = 1, 7, 15, 23

    ehsize = 52
    shentsize = 40
    shnum = 5
    # layout: ehdr | .text | .symtab | .strtab | .shstrtab | shdrs
    off = ehsize
    text_off = off
    off += len(text)
    if off & 1:
        off += 1
    symtab_off = off
    off += 2 * 16  # null sym + foo
    if off & 1:
        off += 1
    strtab_off = off
    off += len(strtab)
    if off & 1:
        off += 1
    shstr_off = off
    off += len(shstr)
    if off & 1:
        off += 1
    shoff = off

    ehdr = struct.pack(
        "<16sHHIIIIIHHHHHH",
        b"\x7fELF" + bytes([1, 1, 1, 0]) + bytes(8),  # ident: 32-bit, LE
        1,        # e_type = ET_REL
        243,      # e_machine = EM_RISCV
        1,        # e_version
        0,        # e_entry
        0,        # e_phoff
        shoff,    # e_shoff
        0,        # e_flags
        ehsize, 32, 0,   # ehsize, phentsize, phnum
        shentsize, shnum, 4,  # shentsize, shnum, shstrndx
    )
    assert len(ehdr) == ehsize

    # Elf32_Sym: st_name, st_value, st_size, st_info, st_other, st_shndx
    sym_null = bytes(16)
    sym_foo = struct.pack("<IIIBBH", 1, 0, len(text), 0x12, 0, 1)
    symtab = sym_null + sym_foo  # st_info 0x12 = GLOBAL|FUNC, shndx=1 (.text)

    def shdr(name, typ, flags, addr, offset, size, link, info, align, entsize):
        return struct.pack("<IIIIIIIIII", name, typ, flags, addr, offset,
                           size, link, info, align, entsize)

    shdrs = b"".join([
        bytes(shentsize),  # null section
        shdr(n_text, 1, 0x6, 0, text_off, len(text), 0, 0, 4, 0),
        shdr(n_symtab, 2, 0, 0, symtab_off, len(symtab), 3, 1, 4, 16),
        shdr(n_strtab, 3, 0, 0, strtab_off, len(strtab), 0, 0, 1, 0),
        shdr(n_shstr, 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0),
    ])

    blob = bytearray(ehdr)
    blob += bytes(text_off - len(blob)) + text
    blob += bytes(symtab_off - len(blob)) + symtab
    blob += bytes(strtab_off - len(blob)) + strtab
    blob += bytes(shstr_off - len(blob)) + shstr
    blob += bytes(shoff - len(blob)) + shdrs
    return bytes(blob)


def ar_member(name: str, data: bytes) -> bytes:
    """One System V ar member: 60-byte header + even-padded payload."""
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


def make_archive(obj: bytes) -> bytes:
    return b"!<arch>\n" + ar_member("foo.o", obj)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--siggen", required=True)
    parser.add_argument("--workdir", required=True)
    args = parser.parse_args()

    work = Path(args.workdir)
    work.mkdir(parents=True, exist_ok=True)

    lib = work / "libfoo.a"
    lib.write_bytes(make_archive(rv32_elf_func()))
    out = work / "out.resig"

    proc = subprocess.run(
        [args.siggen, "--out", str(out), str(lib)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr)
        print(f"re-siggen failed rc={proc.returncode}", file=sys.stderr)
        return proc.returncode
    if not out.exists():
        print(f"missing output {out}", file=sys.stderr)
        return 1
    magic = out.read_bytes()[:4]
    if magic != b"DCRS":
        print(f"bad .resig magic {magic!r}", file=sys.stderr)
        return 1
    m = re.search(r"(\d+) entries", proc.stderr)
    if not m or int(m.group(1)) < 1:
        print("stderr does not report >=1 entry", file=sys.stderr)
        sys.stderr.write(proc.stderr)
        return 1

    # Negative: a text file must fail cleanly.
    bad = work / "not-an-object.txt"
    bad.write_text("this is not a binary\n")
    neg = subprocess.run(
        [args.siggen, "--out", str(work / "neg.resig"), str(bad)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if neg.returncode == 0:
        print("text input unexpectedly succeeded", file=sys.stderr)
        return 1
    if not neg.stderr.strip():
        print("text input failed without an error message", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
