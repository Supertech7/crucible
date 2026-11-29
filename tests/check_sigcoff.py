#!/usr/bin/env python3
"""End-to-end check for COFF (.obj / MSVC .lib member) support in
tools/re-siggen.cpp + src/coff.cpp.

Builds a hand-crafted COFF AMD64 relocatable object (one .text section,
three function symbols `foo`/`bar`/`baz` plus a section symbol with an
aux record and an undefined external), wraps it in a SysV ar archive
(the .lib container format), runs `re-siggen --out out.resig libfoo.lib`,
and asserts a DCRS bundle with >= 1 entry comes out. Also exercises the
bare-.obj single-input path and a clean rejection of a bad machine type.
"""

import argparse
import re
import struct
import subprocess
import sys
from pathlib import Path


# x86-64 encodings (little-endian):
#   foo: push rbp; mov rbp,rsp; mov eax,42; pop rbp; ret
FOO = bytes.fromhex("55 48 89 e5 b8 2a 00 00 00 5d c3")
#   bar: sub rsp,0x28; mov eax,1; add eax,2; mov ecx,eax;
#        add rsp,0x28; ret
BAR = bytes.fromhex(
    "48 83 ec 28 b8 01 00 00 00 83 c0 02 89 c1 48 83 c4 28 c3"
)
#   baz: xor eax,eax; mov ecx,7; imul ecx,eax,3; lea eax,[rcx+1];
#        add rsp,0x10; pop rbx; ret  — deliberately distinct bytes.
BAZ = bytes.fromhex(
    "31 c0 b9 07 00 00 00 0f af c8 8d 41 01 48 83 c4 10 5b c3"
)
TEXT = FOO + BAR + BAZ
OFF_BAR = len(FOO)
OFF_BAZ = len(FOO) + len(BAR)

# IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ
SCN_CODE = 0x20000020 | 0x40000000


def coff_name(name: bytes) -> bytes:
    """8-byte COFF name field (short names only in this fixture)."""
    assert len(name) <= 8
    return name.ljust(8, b"\x00")


BAZ_NAME = b"baz_long_function_name"   # >8 chars -> string-table name
STR_TAB = struct.pack("<I", 4 + len(BAZ_NAME) + 1) + BAZ_NAME + b"\x00"


def sym_record(name: bytes, value: int, section: int, typ: int,
               klass: int, aux: int = 0) -> bytes:
    return (
        coff_name(name)
        + struct.pack("<IhHBB", value, section, typ, klass, aux)
    )


def sym_record_strtab(offset: int, value: int, section: int, typ: int,
                      klass: int) -> bytes:
    """Symbol whose 8-byte name field is a string-table reference:
    four zero bytes + u32 offset into the string table."""
    return (
        b"\x00\x00\x00\x00" + struct.pack("<I", offset)
        + struct.pack("<IhHBB", value, section, typ, klass, 0)
    )


def coff_amd64_obj() -> bytes:
    """Minimal COFF AMD64 ET_REL-style .obj: header + 1 section header +
    .text raw data + symbol table + (empty) string table."""
    # Symbol records (18 bytes each):
    #   [0] null
    #   [1] ".text" section symbol, class STATIC(3), aux=1
    #   [2] its aux record (section number)
    #   [3] foo  EXTERNAL, type 0x20, section 1, value 0
    #   [4] bar  EXTERNAL, type 0x20, section 1, value OFF_BAR
    #   [5] baz_long_function_name EXTERNAL type 0x20 via string table
    #   [6] undef_x EXTERNAL undefined (section 0) — must be ignored
    syms = b"".join([
        bytes(18),
        sym_record(b".text", 0, 1, 0, 3, aux=1),
        bytes(18),                      # section-symbol aux record
        sym_record(b"foo", 0, 1, 0x20, 2),
        sym_record(b"bar", OFF_BAR, 1, 0x20, 2),
        sym_record_strtab(4, OFF_BAZ, 1, 0x20, 2),
        sym_record(b"undef_x", 0, 0, 0x20, 2),
    ])
    num_syms = 7

    ehsize = 20
    shentsize = 40
    text_off = ehsize + shentsize
    symtab_off = text_off + len(TEXT)
    strtab_off = symtab_off + len(syms)

    # IMAGE_FILE_HEADER
    ehdr = struct.pack(
        "<HHIIIHH",
        0x8664,          # Machine = IMAGE_FILE_MACHINE_AMD64
        1,               # NumberOfSections
        0,               # TimeDateStamp
        symtab_off,      # PointerToSymbolTable
        num_syms,        # NumberOfSymbols
        0,               # SizeOfOptionalHeader (object file)
        0,               # Characteristics
    )
    assert len(ehdr) == ehsize

    # IMAGE_SECTION_HEADER for ".text" — IMAGE_SECTION_HEADER has NO
    # alignment field (that is ELF); layout ends at Characteristics.
    shdr = (
        coff_name(b".text")
        + struct.pack(
            "<IIIIIIHHI",
            len(TEXT),     # VirtualSize
            0,             # VirtualAddress (relocatable: ignored)
            len(TEXT),     # SizeOfRawData
            text_off,      # PointerToRawData
            0,             # PointerToRelocations
            0,             # PointerToLinenumbers
            0,             # NumberOfRelocations
            0,             # NumberOfLinenumbers
            SCN_CODE,      # Characteristics
        )
    )
    assert len(shdr) == shentsize

    blob = bytearray(ehdr)
    blob += shdr
    blob += bytes(text_off - len(blob)) + TEXT
    blob += bytes(symtab_off - len(blob)) + syms
    blob += bytes(strtab_off - len(blob)) + STR_TAB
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


def make_lib(obj: bytes) -> bytes:
    return b"!<arch>\n" + ar_member("foo.obj", obj)


def run_siggen(siggen: str, out: Path, target: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [siggen, "--out", str(out), str(target)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def expect_bundle(proc: subprocess.CompletedProcess, out: Path,
                  label: str, min_entries: int = 1) -> int:
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr)
        print(f"re-siggen ({label}) failed rc={proc.returncode}",
              file=sys.stderr)
        return proc.returncode
    if not out.exists():
        print(f"missing output {out} ({label})", file=sys.stderr)
        return 1
    if out.read_bytes()[:4] != b"DCRS":
        print(f"bad .resig magic ({label})", file=sys.stderr)
        return 1
    m = re.search(r"(\d+) entries", proc.stderr)
    if not m or int(m.group(1)) < min_entries:
        print(f"stderr does not report >={min_entries} entries ({label})",
              file=sys.stderr)
        sys.stderr.write(proc.stderr)
        return 1
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--siggen", required=True)
    parser.add_argument("--workdir", required=True)
    args = parser.parse_args()

    work = Path(args.workdir)
    work.mkdir(parents=True, exist_ok=True)

    obj = coff_amd64_obj()

    # 1) .lib-style ar archive containing the COFF member.
    lib = work / "libfoo.lib"
    lib.write_bytes(make_lib(obj))
    out = work / "lib.resig"
    proc = run_siggen(args.siggen, out, lib)
    rc = expect_bundle(proc, out, "lib", min_entries=2)
    if rc:
        return rc

    # 2) Bare .obj as a single input (non-archive path).
    bare = work / "foo.obj"
    bare.write_bytes(obj)
    out2 = work / "obj.resig"
    proc2 = run_siggen(args.siggen, out2, bare)
    rc = expect_bundle(proc2, out2, "bare .obj", min_entries=2)
    if rc:
        return rc

    # 3) Negative: unknown COFF machine must fail cleanly on the
    #    single-input path.
    bad = bytearray(obj)
    bad[0] = 0x4d  # Machine = 0x???? -> not a supported COFF machine
    bad[1] = 0x5a
    badf = work / "bad.obj"
    badf.write_bytes(bytes(bad))
    neg = run_siggen(args.siggen, work / "neg.resig", badf)
    if neg.returncode == 0:
        print("bad-machine .obj unexpectedly succeeded", file=sys.stderr)
        return 1
    if not neg.stderr.strip():
        print("bad-machine .obj failed without an error message",
              file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
