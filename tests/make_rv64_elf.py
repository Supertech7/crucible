#!/usr/bin/env python3
"""Synthesize a minimal little-endian RV64 ELF64 executable for --image tests.

No RISC-V toolchain is required: the ELF64 container and the handful of
instructions are hand-assembled here (same approach as the in-code
BinaryImage fixtures in tests/rv64_cfg_tests.cpp).

Layout (all addresses/vaddrs are absolute):
    .text @ 0x10000:
        add    @0x10000: add a0, a1, a2 ; ret        (8 bytes)
        caller @0x10008: jal x0, add   ; ret        (8 bytes, tail call)
    .data @ 0x20000: one u64 (8 bytes) — object symbol g_val
    entry point (e_entry) = 0x10008 (caller)

Sections: null, .text, .data, .symtab, .strtab, .shstrtab.
Program headers: PT_LOAD RX over .text, PT_LOAD RW over .data.
"""

import struct
import sys
from pathlib import Path

TEXT_ADDR = 0x10000
DATA_ADDR = 0x20000
ADD_ADDR = TEXT_ADDR
CALLER_ADDR = TEXT_ADDR + 8
ENTRY = CALLER_ADDR

# ---- instruction encodings (verified against tests/rv64_cfg_tests.cpp) ----
# add a0, a1, a2  (OP, funct7=0, funct3=0, rd=10, rs1=11, rs2=12)
ADD_A0_A1_A2 = 0x00C58533
# jalr x0, 0(ra) == ret
RET = 0x00008067


def jal(rd: int, offset: int) -> int:
    """Encode JAL (opcode 0x6f) for a pc-relative `offset` (multiple of 2)."""
    assert offset % 2 == 0
    imm = offset & 0x1FFFFF  # 21-bit signed immediate
    inst = 0x6F
    inst |= rd << 7
    inst |= ((imm >> 12) & 0xFF) << 12      # imm[19:12]
    inst |= ((imm >> 11) & 0x1) << 20       # imm[11]
    inst |= ((imm >> 1) & 0x3FF) << 21      # imm[10:1]
    inst |= ((imm >> 20) & 0x1) << 31       # imm[20]
    return inst


# caller: jal x0, add (tail call, offset = ADD_ADDR - CALLER_ADDR = -8)
#         ; ret (unreachable padding keeps the symbol size at 8)
CALLER_JAL = jal(0, ADD_ADDR - CALLER_ADDR)

TEXT = struct.pack("<IIII", ADD_A0_A1_A2, RET, CALLER_JAL, RET)
assert len(TEXT) == 16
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
DATA_OFF = TEXT_OFF + len(TEXT)               # 192, 8-aligned
STRTAB_OFF = DATA_OFF + len(DATA)             # 200
SHSTRTAB_OFF = STRTAB_OFF + len(STRTAB)
# .symtab: 4 entries x 24 bytes; align to 8
SYM_OFF = (SHSTRTAB_OFF + len(SHSTRTAB) + 7) & ~7
SYM_ENT = 24
SYMS = [
    # st_name, st_info, st_other, st_shndx, st_value, st_size
    (0, 0x00, 0, 0, 0, 0),                                  # null
    (NAME_ADD, 0x12, 0, 1, ADD_ADDR, 8),                    # add: GLOBAL FUNC .text
    (NAME_CALLER, 0x12, 0, 1, CALLER_ADDR, 8),              # caller: GLOBAL FUNC
    (NAME_GVAL, 0x11, 0, 2, DATA_ADDR, 8),                  # g_val: GLOBAL OBJECT .data
]
SHOFF = (SYM_OFF + len(SYMS) * SYM_ENT + 7) & ~7
SHNUM = 6


def p16(v): return struct.pack("<H", v)
def p32(v): return struct.pack("<I", v)
def p64(v): return struct.pack("<Q", v)


def build() -> bytes:
    # ELF64 header
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)  # 64-bit, LE, SYSV
    ehdr = ident
    ehdr += p16(2)          # ET_EXEC
    ehdr += p16(243)        # EM_RISCV
    ehdr += p32(1)          # EV_CURRENT
    ehdr += p64(ENTRY)      # e_entry
    ehdr += p64(PHDRS_OFF)  # e_phoff
    ehdr += p64(SHOFF)      # e_shoff
    ehdr += p32(0)          # e_flags
    ehdr += p16(EHDR_SIZE)  # e_ehsize
    ehdr += p16(PHENT)      # e_phentsize
    ehdr += p16(PHNUM)      # e_phnum
    ehdr += p16(64)         # e_shentsize
    ehdr += p16(SHNUM)      # e_shnum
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
    sh += shdr(SH_SYMTAB, 2, 0, 0, SYM_OFF, len(SYMS) * SYM_ENT,
               link=4, info=1, align=8, entsize=SYM_ENT)  # SYMTAB -> .strtab
    sh += shdr(SH_STRTAB, 3, 0, 0, STRTAB_OFF, len(STRTAB))
    sh += shdr(SH_SHSTRTAB, 3, 0, 0, SHSTRTAB_OFF, len(SHSTRTAB))
    assert len(sh) == SHNUM * 64

    # .symtab entries (Elf64_Sym = 24 bytes)
    sym = b""
    for name, info, other, shndx, value, size in SYMS:
        sym += p32(name) + bytes([info, other]) + p16(shndx) + p64(value) + p64(size)
    assert len(sym) == len(SYMS) * SYM_ENT

    blob = bytearray(SHOFF + len(sh))
    blob[0:len(ehdr)] = ehdr
    blob[PHDRS_OFF:PHDRS_OFF + len(ph)] = ph
    blob[TEXT_OFF:TEXT_OFF + len(TEXT)] = TEXT
    blob[DATA_OFF:DATA_OFF + len(DATA)] = DATA
    blob[STRTAB_OFF:STRTAB_OFF + len(STRTAB)] = STRTAB
    blob[SHSTRTAB_OFF:SHSTRTAB_OFF + len(SHSTRTAB)] = SHSTRTAB
    blob[SYM_OFF:SYM_OFF + len(sym)] = sym
    blob[SHOFF:SHOFF + len(sh)] = sh
    return bytes(blob)


def main() -> int:
    out = Path(sys.argv[1])
    out.write_bytes(build())
    print(f"wrote {out} ({out.stat().st_size} bytes): "
          f"add@0x{ADD_ADDR:x} caller@0x{CALLER_ADDR:x} entry=0x{ENTRY:x} "
          f"g_val@0x{DATA_ADDR:x}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
