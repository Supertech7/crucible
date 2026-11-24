#!/usr/bin/env python3
"""Build a tiny ET_DYN ELF32 RISC-V fixture with undefined externals.

Mirrors the synthetic image in tests/tests.cpp (testExternRelocations):
one defined FUNC `caller` plus two SHN_UNDEF dynsyms (`ext_fn`,
`ext_obj`) referenced by applied relocations — a JUMP_SLOT GOT entry
(ext_fn, also targeted by a PLT stub) and an R_RISCV_32 data slot
(ext_obj). Used by the --save/--load project tests to verify that
--rename results on externals persist through project files.
"""

import struct
import sys


def p16(buf, off, v):
    struct.pack_into("<H", buf, off, v & 0xFFFF)


def p32(buf, off, v):
    struct.pack_into("<I", buf, off, v & 0xFFFFFFFF)


def build_elf(path: str) -> None:
    # .text @ 0x1000 (44 bytes): GOT-slot indirect call to ext_fn, a
    # data-slot load of ext_obj, and a tail call into the ext_fn PLT stub.
    text = [
        0x000022B7,  # 0x1000 lui t0,0x2        ; t0 = 0x2000 (.got)
        0x0082A303,  # 0x1004 lw  t1,8(t0)      ; t1 = *(0x2008) -> ext_fn
        0x02A00513,  # 0x1008 addi a0,x0,42
        0x000300E7,  # 0x100C jalr ra,t1,0      ; call *t1
        0x000022B7,  # 0x1010 lui t0,0x2
        0x0102A583,  # 0x1014 lw  a1,16(t0)     ; a1 = *(0x2010) -> &ext_obj
        0x00B50533,  # 0x1018 add a0,a0,a1
        0x004000EF,  # 0x101C jal ra,+4         ; tail call -> PLT stub 0x1020
        0x00001317,  # 0x1020 auipc t1,1        ; PLT stub
        0xFE832303,  # 0x1024 lw   t1,-24(t1)   ; GOT slot 0x2008
        0x00030067,  # 0x1028 jr   t1
    ]

    off = 52
    text_off = off
    off += 44
    got_off = off
    off += 32
    dynstr_off = off
    off += 24
    dynsym_off = off
    off += 64
    rela_off = off
    off += 24
    shstr_off = off
    off += 48
    shoff = (off + 3) & ~3
    data = bytearray(shoff + 7 * 40)

    data[0:4] = b"\x7fELF"
    data[4] = 1  # ELFCLASS32
    data[5] = 1  # ELFDATA2LSB
    data[6] = 1  # EV_CURRENT
    p16(data, 16, 3)        # ET_DYN
    p16(data, 18, 243)      # EM_RISCV
    p32(data, 20, 1)
    p32(data, 24, 0x1000)   # entry
    p32(data, 32, shoff)
    p16(data, 40, 52)       # e_ehsize
    p16(data, 46, 40)       # e_shentsize
    p16(data, 48, 7)        # e_shnum
    p16(data, 50, 6)        # e_shstrndx

    for i, w in enumerate(text):
        p32(data, text_off + i * 4, w)

    # .dynstr: "\0caller\0ext_fn\0ext_obj\0" — name offsets 1, 8, 15.
    dynstr = b"\x00caller\x00ext_fn\x00ext_obj\x00"
    data[dynstr_off:dynstr_off + len(dynstr)] = dynstr

    # .dynsym (4 x 16-byte Elf32_Sym): null, caller, ext_fn, ext_obj.
    def put_sym(idx, name, value, size, info, shndx):
        o = dynsym_off + idx * 16
        p32(data, o + 0, name)
        p32(data, o + 4, value)
        p32(data, o + 8, size)
        data[o + 12] = info
        data[o + 13] = 0
        p16(data, o + 14, shndx)

    put_sym(1, 1, 0x1000, 0x20, 0x12, 1)   # caller: GLOBAL|FUNC in .text
    put_sym(2, 8, 0, 0, 0x12, 0)           # ext_fn: GLOBAL|FUNC, SHN_UNDEF
    put_sym(3, 15, 0, 4, 0x11, 0)          # ext_obj: GLOBAL|OBJECT, SHN_UNDEF

    # .rela.dyn (2 x 12-byte Elf32_Rela).
    def put_rela(i, r_offset, sym, rtype, addend):
        o = rela_off + i * 12
        p32(data, o + 0, r_offset)
        p32(data, o + 4, (sym << 8) | rtype)
        p32(data, o + 8, addend & 0xFFFFFFFF)

    put_rela(0, 0x2008, 2, 5, 0)   # R_RISCV_JUMP_SLOT -> ext_fn GOT slot
    put_rela(1, 0x2010, 3, 1, 0)   # R_RISCV_32       -> ext_obj data slot

    # .shstrtab: "\0.text\0.got\0.dynstr\0.dynsym\0.rela.dyn\0.shstrtab\0"
    shstr = b"\x00.text\x00.got\x00.dynstr\x00.dynsym\x00.rela.dyn\x00.shstrtab\x00"
    data[shstr_off:shstr_off + len(shstr)] = shstr

    # sh_name offsets into .shstrtab.
    def put_shdr(idx, name, shtype, flags, addr, offset, size, link,
                 info, align, entsize):
        o = shoff + idx * 40
        p32(data, o + 0, name)
        p32(data, o + 4, shtype)
        p32(data, o + 8, flags)
        p32(data, o + 12, addr)
        p32(data, o + 16, offset)
        p32(data, o + 20, size)
        p32(data, o + 24, link)
        p32(data, o + 28, info)
        p32(data, o + 32, align)
        p32(data, o + 36, entsize)

    put_shdr(1, 1, 1, 0x6, 0x1000, text_off, 44, 0, 0, 4, 0)      # .text
    put_shdr(2, 7, 1, 0x3, 0x2000, got_off, 32, 0, 0, 4, 0)       # .got
    put_shdr(3, 12, 3, 0, 0, dynstr_off, len(dynstr), 0, 0, 1, 0)  # .dynstr
    put_shdr(4, 20, 11, 0, 0, dynsym_off, 64, 3, 1, 4, 16)        # .dynsym
    put_shdr(5, 28, 4, 0, 0, rela_off, 24, 4, 0, 4, 12)           # .rela.dyn
    put_shdr(6, 38, 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0)    # .shstrtab

    with open(path, "wb") as handle:
        handle.write(data)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: make_extern.py <output.elf>", file=sys.stderr)
        sys.exit(2)
    build_elf(sys.argv[1])
