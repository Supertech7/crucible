#!/usr/bin/env python3
"""Synthesize a minimal little-endian x86-64 ELF64 executable for --image tests.

No x86 toolchain is required: the ELF64 container and the handful of
instructions are hand-assembled here (same approach as make_rv64_elf.py;
encodings cross-checked against check_emulate_image.py / x64_backend_tests.cpp).

Layout (all addresses/vaddrs are absolute):
    .text @ 0x10000:
        add    @0x10000: mov rax, rdi ; add rax, rsi ; ret   (7 bytes)
        caller @0x10007: jmp add      ; ret                  (6 bytes, tail jmp)
    .data @ 0x20000: one u64 (8 bytes) — object symbol g_val
    entry point (e_entry) = 0x10007 (caller)

Sections: null, .text, .data, .symtab, .strtab, .shstrtab.
Program headers: PT_LOAD RX over .text, PT_LOAD RW over .data.
e_machine = EM_X86_64 (62).

With `--debug` (argv[2]) three non-alloc PROGBITS sections are appended —
.debug_info/.debug_abbrev/.debug_line — carrying a hand-rolled DWARF4
compile unit (built by make_aarch64_elf.dwarf_debug_sections, shared with
the AArch64 fixture): `add`/`caller` get real signatures (long return,
named `lhs`/`rhs` params on add) plus .debug_line rows for add.c.
"""

import struct
import sys
from pathlib import Path

from make_aarch64_elf import dwarf_debug_sections

TEXT_ADDR = 0x10000
DATA_ADDR = 0x20000
ADD_ADDR = TEXT_ADDR
CALLER_ADDR = TEXT_ADDR + 7
ENTRY = CALLER_ADDR

# ---- instruction encodings ----
# mov rax, rdi   : 48 89 F8
# add rax, rsi   : 48 01 F0
# ret            : C3
ADD_BYTES = bytes([0x48, 0x89, 0xF8, 0x48, 0x01, 0xF0, 0xC3])
# jmp rel32 (E9 <rel32>) at CALLER_ADDR -> ADD_ADDR, then a C3 pad so the
# symbol extent stays 6 bytes.
JMP_REL32 = 0xE9
CALLER_JMP = bytes([JMP_REL32]) + struct.pack(
    "<i", ADD_ADDR - (CALLER_ADDR + 5)) + bytes([0xC3])

TEXT = ADD_BYTES + CALLER_JMP
assert len(TEXT) == 13
DATA = struct.pack("<Q", 0x1122334455667788)

# ---- string tables ----
STRTAB = b"\x00add\x00caller\x00g_val\x00"
NAME_ADD = 1
NAME_CALLER = STRTAB.index(b"caller")
NAME_GVAL = STRTAB.index(b"g_val")

SHSTRTAB = b"\x00.text\x00.data\x00.symtab\x00.strtab\x00.shstrtab\x00"
SH_TEXT = SHSTRTAB.index(b".text")
SH_DATA = SHSTRTAB.index(b".data")
SH_SYMTAB = SHSTRTAB.index(b".symtab")
SH_STRTAB = SHSTRTAB.index(b".strtab")
SH_SHSTRTAB = SHSTRTAB.index(b".shstrtab")

# ---- file layout ----
EHDR_SIZE = 64
PHENT = 56
PHNUM = 2
PHDRS_OFF = EHDR_SIZE
TEXT_OFF = PHDRS_OFF + PHENT * PHNUM          # 176
DATA_OFF = TEXT_OFF + len(TEXT)               # 189 -> pad to 8 for .data
DATA_OFF = (DATA_OFF + 7) & ~7
# pad between .text and .data with zeros
TEXT_PAD = DATA_OFF - (TEXT_OFF + len(TEXT))
STRTAB_OFF = DATA_OFF + len(DATA)
SHSTRTAB_OFF = STRTAB_OFF + len(STRTAB)
# .symtab/.shstrtab offsets and e_shoff/e_shnum depend on whether the
# --debug sections are appended, so they are computed inside build().
DEBUG_NAMES = (b".debug_info", b".debug_abbrev", b".debug_line")
SYM_ENT = 24
SYMS = [
    # st_name, st_info, st_other, st_shndx, st_value, st_size
    (0, 0x00, 0, 0, 0, 0),                                  # null
    (NAME_ADD, 0x12, 0, 1, ADD_ADDR, len(ADD_BYTES)),       # add: GLOBAL FUNC .text
    (NAME_CALLER, 0x12, 0, 1, CALLER_ADDR, len(CALLER_JMP)),  # caller: GLOBAL FUNC
    (NAME_GVAL, 0x11, 0, 2, DATA_ADDR, 8),                  # g_val: GLOBAL OBJECT .data
]


def p16(v): return struct.pack("<H", v)
def p32(v): return struct.pack("<I", v)
def p64(v): return struct.pack("<Q", v)


def build(debug: bool = False) -> bytes:
    # Section-name string table: base names plus the .debug_* names when
    # --debug is given (their sh_name offsets are computed here).
    shstrtab = SHSTRTAB
    dbg_name_off = {}
    if debug:
        for nm in DEBUG_NAMES:
            dbg_name_off[nm.decode()] = len(shstrtab)
            shstrtab += nm + b"\x00"

    # Debug payloads land between .shstrtab and .symtab; all downstream
    # offsets are recomputed from there. add is 7 bytes (second insn at
    # +3), caller is 6, min instruction length is 1 on x86-64.
    dbg_datas = (dwarf_debug_sections(TEXT_ADDR, ADD_ADDR, CALLER_ADDR, 1,
                                      add_size=len(ADD_BYTES),
                                      caller_size=len(CALLER_JMP),
                                      row2_off=3)
                 if debug else [])
    cur = SHSTRTAB_OFF + len(shstrtab)
    dbg_off = {}
    for nm, data in dbg_datas:
        dbg_off[nm] = cur
        cur += len(data)
    sym_off = (cur + 7) & ~7
    shoff = (sym_off + len(SYMS) * SYM_ENT + 7) & ~7
    shnum = 6 + len(dbg_datas)

    # ELF64 header
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)  # 64-bit, LE, SYSV
    ehdr = ident
    ehdr += p16(2)          # ET_EXEC
    ehdr += p16(62)         # EM_X86_64
    ehdr += p32(1)          # EV_CURRENT
    ehdr += p64(ENTRY)      # e_entry
    ehdr += p64(PHDRS_OFF)  # e_phoff
    ehdr += p64(shoff)      # e_shoff
    ehdr += p32(0)          # e_flags
    ehdr += p16(EHDR_SIZE)  # e_ehsize
    ehdr += p16(PHENT)      # e_phentsize
    ehdr += p16(PHNUM)      # e_phnum
    ehdr += p16(64)         # e_shentsize
    ehdr += p16(shnum)      # e_shnum
    ehdr += p16(5)          # e_shstrndx
    assert len(ehdr) == EHDR_SIZE

    # program headers: PT_LOAD RX (.text), PT_LOAD RW (.data)
    ph = b""
    ph += p32(1) + p32(5) + p64(TEXT_OFF) + p64(TEXT_ADDR) + p64(TEXT_ADDR)
    ph += p64(len(TEXT)) + p64(len(TEXT)) + p64(0x1000)
    ph += p32(1) + p32(6) + p64(DATA_OFF) + p64(DATA_ADDR) + p64(DATA_ADDR)
    ph += p64(len(DATA)) + p64(len(DATA)) + p64(0x1000)
    assert len(ph) == PHENT * PHNUM

    # section headers (Elf64_Shdr = 64 bytes)
    def shdr(name, typ, flags, addr, off, size, link=0, info=0,
             align=1, entsize=0):
        return (p32(name) + p32(typ) + p64(flags) + p64(addr) + p64(off) +
                p64(size) + p32(link) + p32(info) + p64(align) +
                p64(entsize))

    sh = b""
    sh += bytes(64)  # section 0
    sh += shdr(SH_TEXT, 1, 0x6, TEXT_ADDR, TEXT_OFF, len(TEXT),
               align=16)                                # PROGBITS ALLOC|EXEC
    sh += shdr(SH_DATA, 1, 0x3, DATA_ADDR, DATA_OFF, len(DATA),
               align=8)                                 # PROGBITS ALLOC|WRITE
    sh += shdr(SH_SYMTAB, 2, 0, 0, sym_off, len(SYMS) * SYM_ENT,
               link=4, info=1, align=8, entsize=SYM_ENT)  # SYMTAB -> .strtab
    sh += shdr(SH_STRTAB, 3, 0, 0, STRTAB_OFF, len(STRTAB))
    sh += shdr(SH_SHSTRTAB, 3, 0, 0, SHSTRTAB_OFF, len(shstrtab))
    for nm, data in dbg_datas:
        # .debug_* sections: non-alloc PROGBITS — file-only DWARF data.
        sh += shdr(dbg_name_off[nm], 1, 0, 0, dbg_off[nm],
                   len(data), align=1)
    assert len(sh) == shnum * 64

    # .symtab entries (Elf64_Sym = 24 bytes)
    sym = b""
    for name, info, other, shndx, value, size in SYMS:
        sym += p32(name) + bytes([info, other]) + p16(shndx) + p64(value) + p64(size)
    assert len(sym) == len(SYMS) * SYM_ENT

    blob = bytearray(shoff + len(sh))
    blob[0:len(ehdr)] = ehdr
    blob[PHDRS_OFF:PHDRS_OFF + len(ph)] = ph
    blob[TEXT_OFF:TEXT_OFF + len(TEXT)] = TEXT
    blob[TEXT_OFF + len(TEXT):DATA_OFF] = bytes(TEXT_PAD)
    blob[DATA_OFF:DATA_OFF + len(DATA)] = DATA
    blob[STRTAB_OFF:STRTAB_OFF + len(STRTAB)] = STRTAB
    blob[SHSTRTAB_OFF:SHSTRTAB_OFF + len(shstrtab)] = shstrtab
    for nm, data in dbg_datas:
        blob[dbg_off[nm]:dbg_off[nm] + len(data)] = data
    blob[sym_off:sym_off + len(sym)] = sym
    blob[shoff:shoff + len(sh)] = sh
    return bytes(blob)


def main() -> int:
    out = Path(sys.argv[1])
    debug = len(sys.argv) > 2 and sys.argv[2] == "--debug"
    out.write_bytes(build(debug))
    print(f"wrote {out} ({out.stat().st_size} bytes): "
          f"add@0x{ADD_ADDR:x} caller@0x{CALLER_ADDR:x} entry=0x{ENTRY:x} "
          f"g_val@0x{DATA_ADDR:x}" + (" (with DWARF)" if debug else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
