#!/usr/bin/env python3
"""Synthesize RTTI fixtures for the --rtti CLI check.

Writes two files:

  rtti_raw.bin   flat blob for `--image --raw 0x8000`: NUL-terminated
                 Itanium typeinfo-name encodings and MSVC
                 TypeDescriptor strings, plus a fake Itanium
                 typeinfo/vtable pointer chain so pointer-graph
                 correlation has something to find.

  rtti.elf32     minimal ELF32 ET_REL (EM_RISCV) with a .text exec
                 section and a .rodata alloc section carrying the same
                 payload. Exercises the ELF32 pipeline's
                 BinaryImage::fromElf bridge. ET_REL gives the sections
                 synthetic addresses starting at 0x1000 in section
                 order, 4-byte aligned, packed consecutively: .text is
                 32 bytes -> 0x1000, .rodata -> 0x1020.

The pointer-table layout (relative to the payload base) is identical in
both files; only the absolute pointer VALUES differ (raw base 0x8000 vs
ELF .text/.rodata addrs). In the ELF variant .text is 32 bytes (16
bytes of rets + the 16-byte ctorA), so .rodata lands at 0x1020 — the
ctor stores A's vtable address point at RODATA + OFF_VT_A + 4 =
0x1020 + 0xB4 = 0x10D4.
"""

import struct
import sys
from pathlib import Path

# Payload layout, offsets relative to payload base. 32-bit pointers.
OFF_NAME_A = 0x00          # "1A"          -> class A (plain, no bases)
OFF_NAME_NS = 0x04         # "N1a1b1BE"    -> a::b::B
OFF_NAME_PI = 0x10         # "Pi"          -> int *
OFF_NAME_FOO = 0x14        # ".?AVFoo@@"   -> class Foo
OFF_NAME_BAR = 0x20        # ".?AUBar@@"   -> struct Bar
OFF_DECOY = 0x2C           # "not a type !!" (space/! -> rejected; ends 0x3A)
OFF_NAME_B = 0x3A          # "1B"          -> class B (si: B : A)
OFF_NAME_C = 0x3D          # "1C"          -> class C (vmi: C : A, B)
OFF_NAME_SI = 0x40         # Itanium name of __si_class_type_info itself
OFF_NAME_VMI = 0x66        # Itanium name of __vmi_class_type_info itself
# Typeinfo/vtable structures (all 4-byte words):
OFF_TI_A = 0xA0            # __class_type_info for "1A": [vtptr][nameptr]
OFF_VT_A = 0xB0            # A's vtable (also the only decoded-method vtable)
OFF_TI_B = 0xC0            # __si_class_type_info for "1B": [vt][name][base->A]
OFF_TI_C = 0xD0            # __vmi_class_type_info for "1C": [vt][name]
                           #   [flags][count=2][{base,off} x2]
OFF_TI_SI = 0xF0           # typeinfo object for __si_class_type_info
OFF_TI_VMI = 0xF8          # typeinfo object for __vmi_class_type_info
OFF_VT_SI = 0x100          # fake vtable: [TI_SI][0]; addr point 0x104
OFF_VT_VMI = 0x108         # fake vtable: [TI_VMI][0]; addr point 0x10C
# Vtable layout (address point = slot after the typeinfo-pointer word):
#   OFF_VT_A+0  -> typeinfo object (vtable[-1] slot)
#   OFF_VT_A-4  -> offset-to-top = 0 (padding, stays zero)
#   OFF_VT_A+4  -> slot 0: first virtual (exec ptr)
#   OFF_VT_A+8  -> slot 1: second virtual (exec ptr)
#   OFF_VT_A+12 -> 0 terminator (walk stops)
# The fake kind-vtables OFF_VT_SI/OFF_VT_VMI exist ONLY so the si/vmi
# typeinfo objects' vptr chain resolves: TI_B.vptr = &OFF_VT_SI+4, and the
# word at vptr-4 (OFF_VT_SI+0) holds the __si_class_type_info typeinfo
# object address. Their address-point words stay 0 so the generic vtable
# correlation rejects them (first entry must be executable).
# The ELF variant names both A-vtable targets via .symtab STT_FUNC symbols
# (methodA @ .text+0, methodB @ .text+4) so vtable->function decoding
# produces proven attributions; the raw variant has no symbols, so its
# slots must come out heuristic/unnamed.
#
# ctorA @ .text+16 is a constructor-shaped function for the per-function
# this-type attribution: it materializes A's vtable address point
# (RODATA + OFF_VT_A + 4 = 0x10C4) in t0 and stores it through a0 at
# offset 0 — the proven `*(this) = &vtable_A` pattern. The raw variant
# embeds no code, so attribution only ever fires on the ELF path.

SI_NAME = b"N10__cxxabiv120__si_class_type_infoE\x00"
VMI_NAME = b"N10__cxxabiv121__vmi_class_type_infoE\x00"

STRINGS = [
    (OFF_NAME_A, b"1A\x00"),
    (OFF_NAME_NS, b"N1a1b1BE\x00"),
    (OFF_NAME_PI, b"Pi\x00"),
    (OFF_NAME_FOO, b".?AVFoo@@\x00"),
    (OFF_NAME_BAR, b".?AUBar@@\x00"),
    (OFF_DECOY, b"not a type !!\x00"),
    (OFF_NAME_B, b"1B\x00"),
    (OFF_NAME_C, b"1C\x00"),
    (OFF_NAME_SI, SI_NAME),
    (OFF_NAME_VMI, VMI_NAME),
]

PAYLOAD_SIZE = 0x110


def _base_fields(buf: bytearray, base: int) -> None:
    """Write the typeinfo/vtable pointer fields shared by both variants.

    `base` is the payload's absolute address; structure offsets are fixed.
    Every word NOT written here stays zero (offset-to-top fields, vmi
    flags/offset_flags, terminators).
    """
    def w32(off: int, val: int) -> None:
        struct.pack_into("<I", buf, off, val & 0xFFFFFFFF)

    # TI_A: plain __class_type_info for "1A". vptr just needs to be a
    # mapped pointer; it deliberately does NOT resolve to a known
    # typeinfo-kind vtable, so A classifies as unknown/plain -> no edges.
    w32(OFF_TI_A + 0, base)               # -> payload head (mapped)
    w32(OFF_TI_A + 4, base + OFF_NAME_A)  # -> "1A" string

    # A's vtable: [typeinfo ptr][0 ott][exec][exec][0 terminator].
    w32(OFF_VT_A + 0, base + OFF_TI_A)    # vtable[-1] -> typeinfo obj
    w32(OFF_VT_A + 4, base)               # slot 0 -> exec addr
    w32(OFF_VT_A + 8, base + 4)           # slot 1 -> exec addr
    # OFF_VT_A+12 stays zero: the slot walk terminates there.

    # TI_B: __si_class_type_info for "1B" (B : A). vptr -> address point
    # of the fake __si_class_type_info vtable; base ptr -> TI_A.
    w32(OFF_TI_B + 0, base + OFF_VT_SI + 4)
    w32(OFF_TI_B + 4, base + OFF_NAME_B)
    w32(OFF_TI_B + 8, base + OFF_TI_A)    # __base_type -> A's typeinfo

    # TI_C: __vmi_class_type_info for "1C" (C : A, B).
    # [vptr][name][flags][count=2][{base,off_flags} x2]
    w32(OFF_TI_C + 0, base + OFF_VT_VMI + 4)
    w32(OFF_TI_C + 4, base + OFF_NAME_C)
    w32(OFF_TI_C + 8, 0)                  # __flags
    w32(OFF_TI_C + 12, 2)                 # __base_count
    w32(OFF_TI_C + 16, base + OFF_TI_A)   # base[0].__base_type -> A
    w32(OFF_TI_C + 20, 0)                 # base[0].__offset_flags
    w32(OFF_TI_C + 24, base + OFF_TI_B)   # base[1].__base_type -> B
    w32(OFF_TI_C + 28, 8)                 # base[1].__offset_flags

    # TI_SI / TI_VMI: the typeinfo objects OF __si/__vmi_class_type_info
    # themselves — their names let the scanner prove TI_B/TI_C's kind via
    # the vptr -> vtable[-1] -> typeinfo chain.
    w32(OFF_TI_SI + 0, base)              # mapped "vtable" pointer
    w32(OFF_TI_SI + 4, base + OFF_NAME_SI)
    w32(OFF_TI_VMI + 0, base)
    w32(OFF_TI_VMI + 4, base + OFF_NAME_VMI)

    # Fake kind vtables: [typeinfo ptr][0]. The 0 at the address point
    # keeps the generic vtable pass from accepting them.
    w32(OFF_VT_SI + 0, base + OFF_TI_SI)
    w32(OFF_VT_SI + 4, 0)
    w32(OFF_VT_VMI + 0, base + OFF_TI_VMI)
    w32(OFF_VT_VMI + 4, 0)


def build_payload(base: int) -> bytes:
    """Payload bytes with pointers resolved against `base`."""
    buf = bytearray(PAYLOAD_SIZE)
    for off, s in STRINGS:
        buf[off:off + len(s)] = s
    _base_fields(buf, base)
    return bytes(buf)


def elf_payload() -> bytes:
    """ELF variant: same layout but pointers use ELF addresses
    (.text @ 0x1000 exec 32 bytes, .rodata @ 0x1020)."""
    TEXT = 0x1000
    RODATA = 0x1020
    buf = bytearray(PAYLOAD_SIZE)
    for off, s in STRINGS:
        buf[off:off + len(s)] = s

    # All data pointers are RODATA-relative (identical shape to the raw
    # variant); only A's two vtable slots must point into the exec .text
    # (methodA/methodB symbols) instead of the payload head.
    _base_fields(buf, RODATA)

    def w32(off: int, val: int) -> None:
        struct.pack_into("<I", buf, off, val & 0xFFFFFFFF)

    w32(OFF_VT_A + 4, TEXT)                # slot 0 -> methodA (.text+0)
    w32(OFF_VT_A + 8, TEXT + 4)            # slot 1 -> methodB (.text+4)
    return bytes(buf)


def write_raw(path: Path) -> None:
    path.write_bytes(build_payload(0x8000))


def write_elf32(path: Path) -> None:
    # .text: 16 bytes of `ret` (methodA @ +0, methodB @ +4) then a
    # 16-byte ctorA @ +16 (0x1010):
    #   lui  t0, 0x1        ; t0 = 0x1000
    #   addi t0, t0, 0xD4   ; t0 = 0x10D4 = RODATA + OFF_VT_A + 4
    #   sw   t0, 0(a0)      ; *(this) = &vtable_A  (vptr store)
    #   ret
    text = (b"\x67\x80\x00\x00" * 4 +
            bytes.fromhex("b7120000") +   # lui  t0, 0x1
            bytes.fromhex("9382420d") +   # addi t0, t0, 0xD4
            bytes.fromhex("23205500") +   # sw   t0, 0(a0)
            bytes.fromhex("67800000"))    # ret
    rodata = elf_payload()
    # String table for .symtab: "\0methodA\0methodB\0ctorA\0".
    # methodA -> offset 1, methodB -> offset 9, ctorA -> offset 17.
    strtab = b"\x00methodA\x00methodB\x00ctorA\x00"
    # ELF32 symbol entries (16 bytes each): st_name, st_value, st_size,
    # st_info, st_other, st_shndx. st_value is a .text SECTION OFFSET
    # (ET_REL); elf.cpp rebases it onto the section's synthetic addr.
    # shndx=1 (.text), info=0x12 (STB_GLOBAL|STT_FUNC) -> the image's
    # Function-symbol set that vtable->function decoding matches.
    def sym(name_off: int, value: int, size: int) -> bytes:
        return struct.pack("<IIIBBH", name_off, value, size, 0x12, 0, 1)

    symtab = (b"\x00" * 16 +
              sym(1, 0, 16) +      # methodA -> .text+0  -> 0x1000
              sym(9, 4, 4) +       # methodB -> .text+4  -> 0x1004
              sym(17, 16, 16))     # ctorA    -> .text+16 -> 0x1010
    shstr = (b"\x00.text\x00.rodata\x00.symtab\x00.strtab\x00.shstrtab\x00")
    name_text = shstr.index(b".text")
    name_rodata = shstr.index(b".rodata")
    name_symtab = shstr.index(b".symtab")
    name_strtab = shstr.index(b".strtab")
    name_shstr = shstr.index(b".shstrtab")

    ehsize = 52
    off_text = ehsize
    off_rodata = off_text + len(text)
    off_symtab = off_rodata + len(rodata)
    off_strtab = off_symtab + len(symtab)
    off_shstr = off_strtab + len(strtab)
    shoff = (off_shstr + len(shstr) + 3) & ~3

    # ELF32 header, little-endian, EM_RISCV (243), ET_REL (1).
    eh = bytearray(ehsize)
    eh[0:4] = b"\x7fELF"
    eh[4] = 1   # ELFCLASS32
    eh[5] = 1   # ELFDATA2LSB
    eh[6] = 1   # EV_CURRENT
    struct.pack_into("<H", eh, 16, 1)    # e_type = ET_REL
    struct.pack_into("<H", eh, 18, 243)  # e_machine = EM_RISCV
    struct.pack_into("<I", eh, 20, 1)    # e_version
    struct.pack_into("<I", eh, 24, 0)    # e_entry
    struct.pack_into("<I", eh, 28, 0)    # e_phoff (none)
    struct.pack_into("<I", eh, 32, shoff)
    struct.pack_into("<I", eh, 36, 0)    # e_flags
    struct.pack_into("<H", eh, 40, ehsize)
    struct.pack_into("<H", eh, 42, 32)   # e_phentsize
    struct.pack_into("<H", eh, 44, 0)    # e_phnum
    struct.pack_into("<H", eh, 46, 40)   # e_shentsize
    struct.pack_into("<H", eh, 48, 6)    # e_shnum
    struct.pack_into("<H", eh, 50, 5)    # e_shstrndx

    # Section headers: null, .text, .rodata, .symtab, .strtab, .shstrtab.
    # .symtab/.strtab are non-alloc so they keep sh_addr=0 and do not
    # shift the .text@0x1000/.rodata@0x1020 synthetic layout.
    SHF_WRITE, SHF_ALLOC, SHF_EXECINSTR = 0x1, 0x2, 0x4
    SHT_NULL, SHT_PROGBITS, SHT_SYMTAB, SHT_STRTAB = 0, 1, 2, 3

    def sh(name: int, typ: int, flags: int, addr: int, off: int,
           size: int, link: int = 0, info: int = 0, addralign: int = 1,
           entsize: int = 0) -> bytes:
        return struct.pack("<IIIIIIIIII", name, typ, flags, addr, off,
                           size, link, info, addralign, entsize)

    shdrs = b"".join([
        sh(0, SHT_NULL, 0, 0, 0, 0),
        sh(name_text, SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, 0,
           off_text, len(text), addralign=4),
        sh(name_rodata, SHT_PROGBITS, SHF_ALLOC, 0, off_rodata,
           len(rodata), addralign=4),
        # .symtab: link -> .strtab (4), info -> first non-local sym (1),
        # entsize 16.
        sh(name_symtab, SHT_SYMTAB, 0, 0, off_symtab, len(symtab),
           link=4, info=1, addralign=4, entsize=16),
        sh(name_strtab, SHT_STRTAB, 0, 0, off_strtab, len(strtab)),
        sh(name_shstr, SHT_STRTAB, 0, 0, off_shstr, len(shstr)),
    ])

    blob = (bytes(eh) + text + rodata + symtab + strtab + shstr)
    blob += b"\x00" * (shoff - len(blob)) + shdrs
    path.write_bytes(blob)


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: make_rtti_fixture.py OUT_RAW OUT_ELF32", file=sys.stderr)
        return 2
    out_raw = Path(sys.argv[1])
    out_elf = Path(sys.argv[2])
    write_raw(out_raw)
    write_elf32(out_elf)
    print(f"wrote {out_raw} ({out_raw.stat().st_size} bytes) "
          f"and {out_elf} ({out_elf.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
