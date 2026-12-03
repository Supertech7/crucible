#!/usr/bin/env python3
"""Synthesize a stripped ELF32 RISC-V fixture carrying Itanium RTTI.

Writes one file:

  vtable.elf32   ET_EXEC (EM_RISCV, no program headers, NO symtab —
                 naturally stripped) with:
                   .text   @ 0x1000 (SHF_ALLOC|SHF_EXECINSTR): three
                            tiny functions — vfunc0 @ 0x1000,
                            vfunc1 @ 0x1008, entry @ 0x1010 (jal ra to
                            vfunc0; ret).
                   .rodata @ 0x2000 (SHF_ALLOC): Itanium RTTI payload —
                            typeinfo-name string "1A" (class A), a
                            __class_type_info-shaped object, and A's
                            vtable whose two slots point at vfunc0 /
                            vfunc1.

The vtable layout (4-byte words, .rodata-relative):
    0x201C  offset-to-top = 0
    0x2020  typeinfo-object pointer        (vtable[-1] slot)
    0x2024  slot 0 -> 0x1000  (vfunc0)
    0x2028  slot 1 -> 0x1008  (vfunc1)
    0x202C  0 terminator
    0x2010  typeinfo object: [vptr=0x2038][name ptr=0x2000 -> "1A"]

With no symbol table the pipeline discovers sub_<hex> functions; the
RTTI vtable->slot edges must rename the two slot targets to the
positional "A::vfunc<N>" fallback names (see dc/vtable.cpp).
"""

import struct
import sys
from pathlib import Path

# Virtual addresses.
TEXT_VA = 0x1000
RODATA_VA = 0x2000
FUNC0 = 0x1000   # vtable slot 0 target
FUNC1 = 0x1008   # vtable slot 1 target
ENTRY = 0x1010

TI_OBJ = 0x2010          # typeinfo object
TI_VPTR = 0x2038         # mapped "vtable" pointer for the typeinfo object
VT_OT = 0x201C           # offset-to-top word
VT_TI_SLOT = 0x2020      # vtable[-1]: pointer to TI_OBJ
VT_AP = 0x2024           # address point = slot 0
NAME_STR = 0x2000        # "1A\0"

# RV32I encodings (same helpers as tests/make_fixture.py).
def i_type(opcode, rd, funct3, rs1, imm):
    return ((imm & 0xFFF) << 20) | (rs1 << 15) | (funct3 << 12) | (rd << 7) | opcode

def jal_imm(imm):
    u = imm & 0x1FFFFF
    return (((u >> 20) & 1) << 31) | (((u >> 1) & 0x3FF) << 21) | \
           (((u >> 11) & 1) << 20) | (((u >> 12) & 0xFF) << 12) | (1 << 7) | 0x6F

RET = 0x00008067  # jalr x0, 0(ra)


def build_text() -> bytes:
    words = [
        i_type(0x13, 10, 0, 0, 1),      # 0x1000 addi a0, zero, 1  (vfunc0)
        RET,                            # 0x1004 ret
        i_type(0x13, 10, 0, 0, 2),      # 0x1008 addi a0, zero, 2  (vfunc1)
        RET,                            # 0x100C ret
        jal_imm(FUNC0 - ENTRY),         # 0x1010 jal ra, vfunc0   (entry)
        RET,                            # 0x1014 ret
    ]
    return b"".join(struct.pack("<I", w) for w in words)


def build_rodata() -> bytes:
    buf = bytearray(0x40)
    buf[0x00:0x03] = b"1A\x00"                     # NAME_STR
    struct.pack_into("<I", buf, TI_OBJ - RODATA_VA + 0, TI_VPTR)
    struct.pack_into("<I", buf, TI_OBJ - RODATA_VA + 4, NAME_STR)
    struct.pack_into("<I", buf, VT_TI_SLOT - RODATA_VA, TI_OBJ)
    struct.pack_into("<I", buf, VT_AP - RODATA_VA, FUNC0)
    struct.pack_into("<I", buf, VT_AP - RODATA_VA + 4, FUNC1)
    # VT_OT (0x201C) and the 0x202C terminator stay zero.
    return bytes(buf)


def write_elf(path: Path) -> None:
    text = build_text()
    rodata = build_rodata()
    text_off = 0x100
    rodata_off = text_off + len(text)
    shstr = b"\x00.text\x00.rodata\x00.shstrtab\x00"
    shstr_off = rodata_off + len(rodata)
    shoff = (shstr_off + len(shstr) + 3) & ~3

    ehsize = 52
    eh = bytearray(ehsize)
    eh[0:4] = b"\x7fELF"
    eh[4] = 1   # ELFCLASS32
    eh[5] = 1   # ELFDATA2LSB
    eh[6] = 1   # EV_CURRENT
    struct.pack_into("<H", eh, 16, 2)     # e_type = ET_EXEC
    struct.pack_into("<H", eh, 18, 243)   # e_machine = EM_RISCV
    struct.pack_into("<I", eh, 20, 1)     # e_version
    struct.pack_into("<I", eh, 24, ENTRY) # e_entry
    struct.pack_into("<I", eh, 28, 0)     # e_phoff (none)
    struct.pack_into("<I", eh, 32, shoff)
    struct.pack_into("<H", eh, 40, ehsize)
    struct.pack_into("<H", eh, 46, 40)    # e_shentsize
    struct.pack_into("<H", eh, 48, 4)     # e_shnum
    struct.pack_into("<H", eh, 50, 3)     # e_shstrndx

    SHF_WRITE, SHF_ALLOC, SHF_EXECINSTR = 0x1, 0x2, 0x4
    SHT_NULL, SHT_PROGBITS, SHT_STRTAB = 0, 1, 3

    def sh(name: int, typ: int, flags: int, addr: int, off: int,
           size: int, addralign: int = 1) -> bytes:
        return struct.pack("<IIIIIIIIII", name, typ, flags, addr, off,
                           size, 0, 0, addralign, 0)

    name_text = shstr.index(b".text")
    name_rodata = shstr.index(b".rodata")
    name_shstr = shstr.index(b".shstrtab")
    shdrs = b"".join([
        sh(0, SHT_NULL, 0, 0, 0, 0),
        sh(name_text, SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR,
           TEXT_VA, text_off, len(text), addralign=4),
        sh(name_rodata, SHT_PROGBITS, SHF_ALLOC,
           RODATA_VA, rodata_off, len(rodata), addralign=4),
        sh(name_shstr, SHT_STRTAB, 0, 0, shstr_off, len(shstr)),
    ])

    blob = (bytes(eh) + b"\x00" * (text_off - ehsize) + text + rodata +
            shstr)
    blob += b"\x00" * (shoff - len(blob)) + shdrs
    path.write_bytes(blob)


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: make_vtable_elf.py OUT.elf", file=sys.stderr)
        return 2
    out = Path(sys.argv[1])
    write_elf(out)
    print(f"wrote {out} ({out.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
