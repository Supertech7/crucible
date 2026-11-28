#!/usr/bin/env python3
"""Synthesize a minimal thin Mach-O-64 little-endian x86-64 image whose
only function inventory is LC_FUNCTION_STARTS (stripped-binary path).

No Mach-O toolchain is required: the container and the two tiny
functions are hand-assembled here (same approach as
make_x64_elf.py; encodings cross-checked against
tests/check_emulate_image.py).

Layout:
    mach_header_64 @0x00 (32 bytes)
    LC_SEGMENT_64 "__TEXT" @0x20 (cmdsize 152, one __text section)
    LC_FUNCTION_STARTS @0xB8 (linkedit_data_command, dataoff=0x100)
    LC_MAIN @0xC8 (entryoff -> second function)
    pad to 0xF0
    __text code @ file 0xF0 == vmaddr 0x100000000 + 0xF0:
        fn1 @0x1000000F0: mov rax, rdi ; add rax, rsi ; ret ; nop (8B)
        fn2 @0x1000000F8: mov eax, edi ; ret ; pads              (8B)
    function-starts blob @0x100: ULEB128 deltas 0xF0, 0x08
        (offsets from the __TEXT vmaddr -> fn_1000000f0/f8)

The loader surfaces each start as an "fn_<hex>" Function symbol
(size 0; the section end derives the extent downstream).
"""

import struct
import sys
from pathlib import Path

VMADDR = 0x100000000
FILESIZE = 0x108
TEXT_OFF = 0xF0                       # __text file offset
TEXT_ADDR = VMADDR + TEXT_OFF         # 0x1000000F0
FN2_ADDR = TEXT_ADDR + 8               # 0x1000000F8
FUNCSTARTS_OFF = 0x100

# ---- code bytes ----
# mov rax, rdi = 48 89 F8 ; add rax, rsi = 48 01 F0 ; ret = C3 ; nop = 90
FN1 = bytes([0x48, 0x89, 0xF8, 0x48, 0x01, 0xF0, 0xC3, 0x90])
# mov eax, edi = 89 F8 ; ret = C3 ; nop pads
FN2 = bytes([0x89, 0xF8, 0xC3, 0x90, 0x90, 0x90, 0x90, 0x90])
CODE = FN1 + FN2
assert len(CODE) == 0x10

# ULEB128 deltas from __TEXT vmaddr: 0xF0 (240) then 0x08.
# 240 = 0xF0 -> bytes 0xF0 0x01 ; 8 -> 0x08.
FUNCSTARTS = bytes([0xF0, 0x01, 0x08])


def p32(v): return struct.pack("<I", v)
def p64(v): return struct.pack("<Q", v)


def build() -> bytes:
    b = bytearray(FILESIZE)

    def put32(o, v): b[o:o + 4] = p32(v)
    def put64(o, v): b[o:o + 8] = p64(v)

    # mach_header_64: MH_MAGIC_64 LE, CPU_TYPE_X86_64, MH_EXECUTE.
    b[0:4] = bytes([0xCF, 0xFA, 0xED, 0xFE])
    put32(4, 0x01000007)   # CPU_TYPE_X86_64
    put32(8, 3)            # CPU_SUBTYPE_X86_64_ALL
    put32(12, 2)           # MH_EXECUTE
    put32(16, 3)           # ncmds
    put32(20, 192)         # sizeofcmds = 152 + 16 + 24
    put32(24, 0)           # flags
    put32(28, 0)           # reserved

    # LC_SEGMENT_64 "__TEXT" @0x20 (cmdsize 152 = 72 + 80, nsects=1).
    c = 0x20
    put32(c + 0, 0x19)     # LC_SEGMENT_64
    put32(c + 4, 152)
    b[c + 8:c + 14] = b"__TEXT"
    put64(c + 24, VMADDR)          # vmaddr
    put64(c + 32, 0x1000)          # vmsize
    put64(c + 40, 0)               # fileoff (whole file is __TEXT)
    put64(c + 48, FILESIZE)        # filesize
    put32(c + 56, 5)               # maxprot R+X
    put32(c + 60, 5)               # initprot R+X
    put32(c + 64, 1)               # nsects
    put32(c + 68, 0)               # flags

    # section_64 @0x68: __text, addr TEXT_ADDR, offset TEXT_OFF.
    s = c + 72
    b[s:s + 6] = b"__text"
    b[s + 16:s + 22] = b"__TEXT"
    put64(s + 32, TEXT_ADDR)       # addr
    put64(s + 40, len(CODE))       # size
    put32(s + 48, TEXT_OFF)        # offset
    put32(s + 52, 4)               # align (2^4)
    put32(s + 56, 0)               # reloff
    put32(s + 60, 0)               # nreloc
    put32(s + 64, 0x80000400)      # S_ATTR_PURE_INSTRUCTIONS|
                                  # S_ATTR_SOME_INSTRUCTIONS
    put32(s + 68, 0)               # reserved1
    put32(s + 72, 0)               # reserved2
    put32(s + 76, 0)               # reserved3

    # LC_FUNCTION_STARTS @0xB8 (linkedit_data_command).
    c = 0xB8
    put32(c + 0, 0x26)
    put32(c + 4, 16)
    put32(c + 8, FUNCSTARTS_OFF)
    put32(c + 12, len(FUNCSTARTS))

    # LC_MAIN @0xC8: entryoff -> second function (file offset basis).
    c = 0xC8
    put32(c + 0, 0x80000028)       # LC_MAIN | LC_REQ_DYLD
    put32(c + 4, 24)
    put64(c + 8, TEXT_OFF + 8)     # entryoff = 0xF8
    put64(c + 16, 0)               # stacksize

    b[TEXT_OFF:TEXT_OFF + len(CODE)] = CODE
    b[FUNCSTARTS_OFF:FUNCSTARTS_OFF + len(FUNCSTARTS)] = FUNCSTARTS
    return bytes(b)


def main() -> int:
    out = Path(sys.argv[1])
    out.write_bytes(build())
    print(f"wrote {out} ({out.stat().st_size} bytes): "
          f"fn_{TEXT_ADDR:x}@0x{TEXT_ADDR:x} "
          f"fn_{FN2_ADDR:x}@0x{FN2_ADDR:x} entry=0x{FN2_ADDR:x}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
