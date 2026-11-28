#!/usr/bin/env python3
"""Synthesize a minimal little-endian AArch64 ELF64 executable for --image tests.

No AArch64 toolchain is required: the ELF64 container and the handful of
A64 instructions are hand-assembled here (same approach as
make_rv64_elf.py; encodings cross-checked against check_emulate_image.py).

Layout (all addresses/vaddrs are absolute):
    .text @ 0x10000:
        add    @0x10000: add x0, x0, x1 ; ret        (8 bytes)
        caller @0x10008: b add          ; ret        (8 bytes, tail branch)
    .data @ 0x20000: one u64 (8 bytes) — object symbol g_val
    entry point (e_entry) = 0x10008 (caller)

Sections: null, .text, .data, .symtab, .strtab, .shstrtab.
Program headers: PT_LOAD RX over .text, PT_LOAD RW over .data.
e_machine = EM_AARCH64 (183).

With `--debug` (argv[2]) three non-alloc PROGBITS sections are appended —
.debug_info/.debug_abbrev/.debug_line — carrying a hand-rolled DWARF4
compile unit that gives `add`/`caller` real signatures (long return,
named `lhs`/`rhs` params on add) plus a .debug_line program mapping their
addresses to add.c lines. Used by check_image.py's ELF64-DWARF legs;
dwarf_debug_sections() is shared with make_x64_elf.py.
"""

import struct
import sys
from pathlib import Path

TEXT_ADDR = 0x10000
DATA_ADDR = 0x20000
ADD_ADDR = TEXT_ADDR
CALLER_ADDR = TEXT_ADDR + 8
ENTRY = CALLER_ADDR

# ---- instruction encodings ----
# add x0, x0, x1 — ADD (shifted register), 64-bit: sf=1 op=0 S=0 01011
# shift=00 imm6=0 Rn=0 Rd=0 Rm=1 -> 0x8B010000 (see check_emulate_image.py)
ADD_X0_X0_X1 = 0x8B010000
# ret == ret x30
RET = 0xD65F03C0


def b_imm26(offset: int) -> int:
    """Encode B (unconditional branch, opcode 0x14) for pc-relative `offset`."""
    assert offset % 4 == 0
    imm26 = (offset // 4) & 0x3FFFFFF
    return 0x14000000 | imm26


# caller: b add (tail call, offset = ADD_ADDR - CALLER_ADDR = -8)
#         ; ret (unreachable padding keeps the symbol size at 8)
CALLER_B = b_imm26(ADD_ADDR - CALLER_ADDR)

TEXT = struct.pack("<IIII", ADD_X0_X0_X1, RET, CALLER_B, RET)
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
SYM_ENT = 24
SYMS = [
    # st_name, st_info, st_other, st_shndx, st_value, st_size
    (0, 0x00, 0, 0, 0, 0),                                  # null
    (NAME_ADD, 0x12, 0, 1, ADD_ADDR, 8),                    # add: GLOBAL FUNC .text
    (NAME_CALLER, 0x12, 0, 1, CALLER_ADDR, 8),              # caller: GLOBAL FUNC
    (NAME_GVAL, 0x11, 0, 2, DATA_ADDR, 8),                  # g_val: GLOBAL OBJECT .data
]
# .symtab/.shstrtab offsets and e_shoff/e_shnum depend on whether the
# --debug sections are appended, so they are computed inside build().
DEBUG_NAMES = (b".debug_info", b".debug_abbrev", b".debug_line")


# ---- hand-rolled DWARF4 debug sections (shared with make_x64_elf.py) ----
#
# One compile unit, DWARF32 (unit_length u32), version 4, address_size 8:
#   CU DIE         : DW_AT_name="add.c", DW_AT_stmt_list=0, DW_AT_low_pc
#   base_type "int"   : byte_size=4, encoding=DW_ATE_signed(5)
#   base_type "long"  : byte_size=8, encoding=DW_ATE_signed(5)
#   subprogram "add"  : low_pc/high_pc(offset form)/type->long/
#                       decl_file=1/decl_line=10, children lhs+rhs params
#                       typed by typedef "coord" -> long
#   typedef "coord"   : DW_TAG_typedef, type->long (param/return alias)
#   subprogram "caller": low_pc/high_pc/type->coord, no children
# .debug_line is a DWARF4 line unit whose program emits one row per
# function address (add.c:12/13 for add, add.c:20 for caller).


def _uleb(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _sleb(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        done = (n == 0 and not (b & 0x40)) or (n == -1 and (b & 0x40))
        out.append(b if done else b | 0x80)
        if done:
            return bytes(out)


# Abbrev attribute/form constants used below.
_A_NAME, _A_BYTE_SIZE, _A_ENCODING, _A_TYPE, _A_LOW_PC, _A_HIGH_PC = (
    0x03, 0x0B, 0x3E, 0x49, 0x11, 0x12)
_A_DECL_FILE, _A_DECL_LINE, _A_STMT_LIST = 0x3A, 0x3B, 0x10
_F_ADDR, _F_DATA1, _F_DATA4, _F_STRING, _F_REF4, _F_SECOFF = (
    0x01, 0x0B, 0x06, 0x08, 0x13, 0x17)
_T_BASE_TYPE, _T_COMPILE_UNIT, _T_SUBPROGRAM, _T_FORMAL_PARAM, _T_TYPEDEF = (
    0x24, 0x11, 0x2E, 0x05, 0x16)


def dwarf_debug_sections(text_addr: int, add_addr: int, caller_addr: int,
                         min_inst_len: int, add_size: int = 8,
                         caller_size: int = 8, row2_off: int = 4):
    """Returns [(name, bytes)] for .debug_info/.debug_abbrev/.debug_line.

    Offsets inside .debug_info are CU-relative (from the unit_length
    field), matching DW_FORM_ref4's base. `min_inst_len` is the target's
    minimum instruction length for the line header (4 AArch64, 1 x86-64);
    `add_size`/`caller_size` are the DW_AT_high_pc offsets and `row2_off`
    the address of add's second line-table row (second instruction).
    """
    # ---- .debug_abbrev ----
    def abbrev(code, tag, children, attrs):
        out = _uleb(code) + _uleb(tag) + bytes([1 if children else 0])
        for a, f in attrs:
            out += _uleb(a) + _uleb(f)
        return out + b"\x00\x00"

    abbrev_sec = b"".join([
        abbrev(1, _T_COMPILE_UNIT, True,
               [(_A_NAME, _F_STRING), (_A_STMT_LIST, _F_SECOFF),
                (_A_LOW_PC, _F_ADDR)]),
        abbrev(2, _T_BASE_TYPE, False,
               [(_A_NAME, _F_STRING), (_A_BYTE_SIZE, _F_DATA1),
                (_A_ENCODING, _F_DATA1)]),
        abbrev(3, _T_BASE_TYPE, False,
               [(_A_NAME, _F_STRING), (_A_BYTE_SIZE, _F_DATA1),
                (_A_ENCODING, _F_DATA1)]),
        abbrev(4, _T_SUBPROGRAM, True,
               [(_A_NAME, _F_STRING), (_A_LOW_PC, _F_ADDR),
                (_A_HIGH_PC, _F_DATA4), (_A_TYPE, _F_REF4),
                (_A_DECL_FILE, _F_DATA1), (_A_DECL_LINE, _F_DATA1)]),
        abbrev(5, _T_FORMAL_PARAM, False,
               [(_A_NAME, _F_STRING), (_A_TYPE, _F_REF4)]),
        abbrev(6, _T_SUBPROGRAM, False,
               [(_A_NAME, _F_STRING), (_A_LOW_PC, _F_ADDR),
                (_A_HIGH_PC, _F_DATA4), (_A_TYPE, _F_REF4)]),
        abbrev(7, _T_TYPEDEF, False,
               [(_A_NAME, _F_STRING), (_A_TYPE, _F_REF4)]),
        b"\x00",  # abbrev table terminator
    ])

    # ---- .debug_info ----
    # CU header is 11 bytes (dwarf32 v4): u32 length, u16 version,
    # u32 abbrev_offset, u8 address_size. DIE offsets below are relative
    # to the unit_length field (offset 0 of the unit).
    HDR = 11
    body = bytearray()
    body += _uleb(1) + b"add.c\x00" + p32(0) + p64(text_addr)  # CU DIE @11
    body += _uleb(2) + b"int\x00" + bytes([4, 5])              # base_type
    long_off = HDR + len(body)
    body += _uleb(3) + b"long\x00" + bytes([8, 5])             # base_type
    coord_off = HDR + len(body)
    body += _uleb(7) + b"coord\x00" + p32(long_off)            # typedef coord
    body += (_uleb(4) + b"add\x00" + p64(add_addr) + p32(add_size) +
             p32(long_off) + bytes([1, 10]))                   # subprogram
    body += _uleb(5) + b"lhs\x00" + p32(coord_off)             # param (coord)
    body += _uleb(5) + b"rhs\x00" + p32(coord_off)             # param (coord)
    body += b"\x00"                                            # end children
    body += (_uleb(6) + b"caller\x00" + p64(caller_addr) +
             p32(caller_size) + p32(coord_off))                # subprogram
    body += b"\x00"                                            # end CU children
    # unit_length counts everything after itself: version(2)+abbrev_off(4)+
    # addr_size(1)+body.
    info_sec = p32(2 + 4 + 1 + len(body)) + p16(4) + p32(0) + bytes([8]) + bytes(body)
    assert len(info_sec) == 4 + int.from_bytes(info_sec[:4], "little")

    # ---- .debug_line (DWARF4) ----
    std_lens = bytes([0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1])  # opcode_base-1
    line_hdr_body = bytes([
        min_inst_len,  # minimum_instruction_length
        1,             # maximum_operations_per_instruction (v4+)
        1,             # default_is_stmt
        0xFB,          # line_base (-5 as i8)
        14,            # line_range
        13,            # opcode_base
    ]) + std_lens
    line_hdr_body += b"\x00"                 # include_directories: none
    line_hdr_body += b"add.c\x00" + _uleb(0) + _uleb(0) + _uleb(0) + b"\x00"

    def set_addr(addr: int) -> bytes:
        return b"\x00" + _uleb(1 + 8) + b"\x02" + p64(addr)

    prog = b""
    prog += set_addr(add_addr)
    prog += b"\x03" + _sleb(11)   # advance_line: 1 -> 12
    prog += b"\x01"               # copy -> row(add_addr, add.c, 12)
    prog += set_addr(add_addr + row2_off)
    prog += b"\x03" + _sleb(1)    # advance_line: 12 -> 13
    prog += b"\x01"               # copy -> row(add_addr+4, add.c, 13)
    prog += set_addr(caller_addr)
    prog += b"\x03" + _sleb(7)    # advance_line: 13 -> 20
    prog += b"\x01"               # copy -> row(caller_addr, add.c, 20)
    prog += b"\x00\x01\x01"       # end_sequence

    line_unit_body = (p16(4) + p32(len(line_hdr_body)) + line_hdr_body +
                      prog)
    line_sec = p32(len(line_unit_body)) + line_unit_body

    return [(".debug_info", info_sec), (".debug_abbrev", abbrev_sec),
            (".debug_line", line_sec)]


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

    # Debug section payloads land between .shstrtab and .symtab; every
    # downstream offset is recomputed from there.
    dbg_datas = (dwarf_debug_sections(TEXT_ADDR, ADD_ADDR, CALLER_ADDR, 4)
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
    ehdr += p16(183)        # EM_AARCH64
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
        # .debug_* sections: non-alloc PROGBITS — present in the file for
        # DWARF consumers but not loaded by any PT_LOAD.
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
