#!/usr/bin/env python3
"""Synthesize a minimal thin Mach-O-64 little-endian x86-64 image that
exercises the classic (pre-chained-fixups) import machinery:

  * LC_SYMTAB: "_printf" N_UNDF|N_EXT (import) + "_caller"
    N_SECT|N_EXT (defined function).
  * LC_DYSYMTAB indirect symbol table + S_SYMBOL_STUBS (__stubs) and
    S_LAZY_SYMBOL_POINTERS (__la_symbol_ptr) sections -> the stub code
    address and the lazy-pointer slot both get named "_printf"
    (Function/Object ImageSymbols — the ELF PLT/GOT analogue).
  * LC_DYLD_INFO_ONLY bind opcodes: SET_SYMBOL "_printf" +
    SET_SEGMENT_AND_OFFSET(__DATA, 0) + DO_BIND -> External import +
    JumpSlot RelocEntry at the __la_symbol_ptr slot, so externAt()
    resolves the `call [la_ptr]` callee to "_printf".
  * LC_UNIXTHREAD (x86_THREAD_STATE64, flavor 4, count 42): rip ->
    "_caller" — the pre-LC_MAIN entry path.

No Mach-O toolchain is required: container, code, and metadata are
hand-assembled here (same approach as make_macho_funcstarts.py;
encodings cross-checked against tests/check_emulate_image.py).

Layout (file offsets; __TEXT vmaddr 0x100000000 == file offset 0,
__DATA vmaddr 0x100002000 == file offset 0x600):
    mach_header_64 @0x00 (32 bytes), ncmds=6
    LC_SEGMENT_64 "__TEXT" @0x20 (cmdsize 232, nsects=2:
        __text  @0x300 size 14  flags S_ATTR_PURE_INSTRUCTIONS|
                 S_ATTR_SOME_INSTRUCTIONS
        __stubs @0x30E size 6   flags S_SYMBOL_STUBS|attrs,
                 reserved1=0 reserved2=6 (stub stride))
    LC_SEGMENT_64 "__DATA" (cmdsize 152, nsects=1:
        __la_symbol_ptr @0x100002000 size 8 flags
        S_LAZY_SYMBOL_POINTERS, reserved1=1 reserved2=8)
    LC_SYMTAB @.. symoff=0x400 nsyms=3 stroff=0x440 strsize=15
    LC_DYSYMTAB indirectsymoff=0x460 nindirectsyms=2
    LC_DYLD_INFO_ONLY bind_off=0x470 bind_size=12
    LC_UNIXTHREAD flavor=4 count=42 (rip @ state u32 idx 32)
    __text code @0x300:
        _caller: mov edi,1 ; call rel32 -> __stubs[0] ;
                 xor eax,eax ; ret
    __stubs @0x30D: jmp qword [rip+disp] -> 0x100002000  (6 bytes)
    nlist_64 @0x400: [0]=null, [1]="_printf" UNDF|EXT,
                     [2]="_caller" SECT|EXT value=0x100000300
    strtab @0x440: "\0_printf\0_caller\0" (16 bytes)
    indirect @0x460: u32 {1, 1}   (stub slot 0, la_ptr slot 1 -> nlist 1)
    bind @0x470: 40 "_printf" 00 | 71 00 | 90 | 00
        (SET_SYMBOL_TRAILING_FLAGS_IMM, SET_SEGMENT_AND_OFFSET_ULEB
         seg=1 off=0, DO_BIND, DONE)
    __la_symbol_ptr content @0x600: 8 zero bytes (dyld would fill it)
"""

import struct
import sys
from pathlib import Path

VMADDR = 0x100000000          # __TEXT vmaddr (file offset 0)
DATA_VMADDR = 0x100002000     # __DATA vmaddr
DATA_OFF = 0x600              # __la_symbol_ptr file offset
TEXT_FILESIZE = 0x500         # __TEXT covers header..bind blob
FILESIZE = 0x700

CODE_OFF = 0x300
CODE_LEN = 13                 # mov edi,1 (5) + call rel32 (5) + xor (2) + ret (1)
STUB_OFF = CODE_OFF + CODE_LEN   # 0x30E
CALLER_VA = VMADDR + CODE_OFF    # 0x100000300
STUB_VA = VMADDR + STUB_OFF      # 0x10000030E
LAPTR_VA = DATA_VMADDR           # 0x100002000 (first __DATA slot)

SYMOFF = 0x400
STROFF = 0x440
STRSIZE = 17
INDOFF = 0x460
BINDOFF = 0x470
BIND = bytes([0x40]) + b"_printf\0" + bytes([0x71, 0x00, 0x90, 0x00])

# ncmds / sizeofcmds
NCMDS = 6
SEG_TEXT_CMD = 72 + 2 * 80     # 232
SEG_DATA_CMD = 72 + 80         # 152
SYMTAB_CMD = 24
DYSYMTAB_CMD = 80
DYLDINFO_CMD = 48
UNIXTHREAD_CMD = 16 + 42 * 4   # 184 (x86_THREAD_STATE64, count 42)
SIZEOF_CMDS = (SEG_TEXT_CMD + SEG_DATA_CMD + SYMTAB_CMD + DYSYMTAB_CMD +
               DYLDINFO_CMD + UNIXTHREAD_CMD)   # 720 = 0x2D0


def p32(v): return struct.pack("<I", v)
def p64(v): return struct.pack("<Q", v)


def build() -> bytes:
    b = bytearray(FILESIZE)

    def put32(o, v): b[o:o + 4] = p32(v)
    def put64(o, v): b[o:o + 8] = p64(v)

    # ---- mach_header_64: MH_MAGIC_64 LE, CPU_TYPE_X86_64, MH_EXECUTE --
    b[0:4] = bytes([0xCF, 0xFA, 0xED, 0xFE])
    put32(4, 0x01000007)   # CPU_TYPE_X86_64
    put32(8, 3)            # CPU_SUBTYPE_X86_64_ALL
    put32(12, 2)           # MH_EXECUTE
    put32(16, NCMDS)
    put32(20, SIZEOF_CMDS)
    put32(24, 0)           # flags
    put32(28, 0)           # reserved

    c = 0x20
    # ---- LC_SEGMENT_64 "__TEXT" (nsects=2) ----
    put32(c + 0, 0x19)     # LC_SEGMENT_64
    put32(c + 4, SEG_TEXT_CMD)
    b[c + 8:c + 14] = b"__TEXT"
    put64(c + 24, VMADDR)          # vmaddr
    put64(c + 32, 0x2000)          # vmsize
    put64(c + 40, 0)               # fileoff
    put64(c + 48, TEXT_FILESIZE)   # filesize
    put32(c + 56, 5)               # maxprot R+X
    put32(c + 60, 5)               # initprot R+X
    put32(c + 64, 2)               # nsects
    put32(c + 68, 0)               # flags

    # section_64[0] __text @ c+72
    s = c + 72
    b[s:s + 6] = b"__text"
    b[s + 16:s + 22] = b"__TEXT"
    put64(s + 32, VMADDR + CODE_OFF)   # addr = _caller
    put64(s + 40, CODE_LEN)            # size
    put32(s + 48, CODE_OFF)            # offset
    put32(s + 52, 4)                   # align
    put32(s + 56, 0)                   # reloff
    put32(s + 60, 0)                   # nreloc
    put32(s + 64, 0x80000400)          # PURE|SOME_INSTRUCTIONS
    put32(s + 68, 0)                   # reserved1
    put32(s + 72, 0)                   # reserved2
    put32(s + 76, 0)                   # reserved3

    # section_64[1] __stubs @ c+152
    s = c + 72 + 80
    b[s:s + 7] = b"__stubs"
    b[s + 16:s + 22] = b"__TEXT"
    put64(s + 32, STUB_VA)             # addr
    put64(s + 40, 6)                   # size (one 6-byte stub)
    put32(s + 48, STUB_OFF)            # offset
    put32(s + 52, 2)                   # align (2^2? value is log2-1; 2 ok)
    put32(s + 56, 0)                   # reloff
    put32(s + 60, 0)                   # nreloc
    put32(s + 64, 0x80000408)          # S_SYMBOL_STUBS|PURE|SOME_INSTR
    put32(s + 68, 0)                   # reserved1 = first indirect idx
    put32(s + 72, 6)                   # reserved2 = stub stride (6)
    put32(s + 76, 0)                   # reserved3

    c += SEG_TEXT_CMD
    # ---- LC_SEGMENT_64 "__DATA" (nsects=1) ----
    put32(c + 0, 0x19)
    put32(c + 4, SEG_DATA_CMD)
    b[c + 8:c + 14] = b"__DATA"
    put64(c + 24, DATA_VMADDR)         # vmaddr
    put64(c + 32, 0x1000)              # vmsize
    put64(c + 40, DATA_OFF)            # fileoff
    put64(c + 48, 0x100)               # filesize
    put32(c + 56, 3)                   # maxprot R+W
    put32(c + 60, 3)                   # initprot R+W
    put32(c + 64, 1)                   # nsects
    put32(c + 68, 0)

    s = c + 72
    b[s:s + 15] = b"__la_symbol_ptr"
    b[s + 16:s + 22] = b"__DATA"
    put64(s + 32, LAPTR_VA)            # addr
    put64(s + 40, 8)                   # size (one pointer)
    put32(s + 48, DATA_OFF)            # offset
    put32(s + 52, 3)                   # align
    put32(s + 56, 0)                   # reloff
    put32(s + 60, 0)                   # nreloc
    put32(s + 64, 0x7)                 # S_LAZY_SYMBOL_POINTERS
    put32(s + 68, 1)                   # reserved1 = indirect idx 1
    put32(s + 72, 8)                   # reserved2 = pointer stride
    put32(s + 76, 0)                   # reserved3

    c += SEG_DATA_CMD
    # ---- LC_SYMTAB ----
    put32(c + 0, 0x2)
    put32(c + 4, SYMTAB_CMD)
    put32(c + 8, SYMOFF)
    put32(c + 12, 3)                   # nsyms
    put32(c + 16, STROFF)
    put32(c + 20, STRSIZE)

    c += SYMTAB_CMD
    # ---- LC_DYSYMTAB (80 bytes; only indirectsymoff/nindirectsyms) ----
    put32(c + 0, 0xb)
    put32(c + 4, DYSYMTAB_CMD)
    put32(c + 56, INDOFF)              # indirectsymoff
    put32(c + 60, 2)                   # nindirectsyms

    c += DYSYMTAB_CMD
    # ---- LC_DYLD_INFO_ONLY (cmd | LC_REQ_DYLD = 0x80000022) ----
    put32(c + 0, 0x80000022)
    put32(c + 4, DYLDINFO_CMD)
    put32(c + 16, BINDOFF)             # bind_off
    put32(c + 20, len(BIND))           # bind_size

    c += DYLDINFO_CMD
    # ---- LC_UNIXTHREAD: x86_THREAD_STATE64, count 42 ----
    put32(c + 0, 0x5)                  # LC_UNIXTHREAD
    put32(c + 4, UNIXTHREAD_CMD)
    put32(c + 8, 4)                    # flavor = x86_THREAD_STATE64
    put32(c + 12, 42)                  # count (u32 words)
    # state u32[42] @c+16; rip is u64 index 16 -> u32 idx 32 -> byte 128
    put64(c + 16 + 128, CALLER_VA)

    # ---- __text code @0x300 ----
    # mov edi,1 = BF 01 00 00 00
    # call rel32 = E8 <rel32> @file 0x305, len 5
    #   next RIP VA = VMADDR + 0x30A ; target = STUB_VA (0x10000030D)
    #   disp = 0x10000030D - 0x10000030A = 3
    # xor eax,eax = 31 C0 ; ret = C3
    code = bytes([0xBF, 0x01, 0x00, 0x00, 0x00,
                  0xE8]) + struct.pack("<i", STUB_VA - (VMADDR + CODE_OFF + 10)) + bytes(
                      [0x31, 0xC0, 0xC3])
    assert len(code) == CODE_LEN, len(code)
    b[CODE_OFF:CODE_OFF + CODE_LEN] = code

    # ---- __stubs @0x30E: jmp qword [rip+disp32] = FF 25 <rel32> ----
    # insn @STUB_OFF len 6; next RIP VA = VMADDR + STUB_OFF + 6
    stub = bytes([0xFF, 0x25]) + struct.pack(
        "<i", LAPTR_VA - (VMADDR + STUB_OFF + 6))
    assert len(stub) == 6
    b[STUB_OFF:STUB_OFF + 6] = stub

    # ---- nlist_64 symtab @0x400 (16 bytes each) ----
    # [0] null entry stays zeroed.
    # [1] "_printf": strx=1, N_UNDF|N_EXT (0x01), sect 0, value 0.
    so = SYMOFF + 16
    put32(so + 0, 1)              # n_strx
    b[so + 4] = 0x01              # n_type = N_UNDF | N_EXT
    b[so + 5] = 0                 # n_sect
    put32(so + 8, 0)              # n_value (u64 low; high bytes zero)
    # [2] "_caller": strx=9, N_SECT|N_EXT (0x0f), sect 1, value=CALLER_VA.
    so = SYMOFF + 32
    put32(so + 0, 9)              # n_strx
    b[so + 4] = 0x0f              # n_type = N_SECT | N_EXT
    b[so + 5] = 1                 # n_sect = __text
    put64(so + 8, CALLER_VA)      # n_value

    # ---- strtab @0x440 ----
    b[STROFF:STROFF + STRSIZE] = b"\0_printf\0_caller\0"
    assert len(b"\0_printf\0_caller\0") == STRSIZE

    # ---- indirect symbol table @0x460: u32 {1, 1} ----
    put32(INDOFF, 1)              # __stubs slot 0 -> nlist[1] "_printf"
    put32(INDOFF + 4, 1)          # __la_symbol_ptr slot 0 -> nlist[1]

    # ---- bind opcodes @0x470 ----
    b[BINDOFF:BINDOFF + len(BIND)] = BIND

    # __la_symbol_ptr content @0x600 stays zero (dyld fills it at load).
    return bytes(b)


def main() -> int:
    out = Path(sys.argv[1])
    out.write_bytes(build())
    print(f"wrote {out} ({out.stat().st_size} bytes): "
          f"_caller@0x{CALLER_VA:x} stub@0x{STUB_VA:x} "
          f"import=_printf entry=0x{CALLER_VA:x}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
