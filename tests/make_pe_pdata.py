#!/usr/bin/env python3
"""Synthesize a minimal PE32+ (x86-64) image carrying only an exception
directory (.pdata) — the stripped-binary function-boundary table.

No PE toolchain is required: headers and the two tiny functions are
hand-assembled here (same approach as tests/make_x64_elf.py; encodings
cross-checked against tests/check_emulate_image.py).

Layout (RVAs relative to ImageBase 0x140000000):
    .text @ RVA 0x1000 (raw 0x200 @ file 0x200):
        fn1 @0x1000: mov eax, 1 ; ret ; nop ; nop        (8 bytes)
        fn2 @0x1008: xor eax, eax ; ret ; pads           (8 bytes)
        pdata @0x1010: two IMAGE_RUNTIME_FUNCTION_ENTRY records
                       {Begin, End, UnwindInfo=0} + one all-zero pad
    entry point (AddressOfEntryPoint) = RVA 0x1000

Data directory 3 (IMAGE_DIRECTORY_ENTRY_EXCEPTION) -> RVA 0x1010,
size 36 (3 entries). No imports/exports/symbols: the loader's only
function inventory comes from .pdata -> "fn_<hex>" Function symbols.
"""

import struct
import sys
from pathlib import Path

IMAGE_BASE = 0x140000000
TEXT_RVA = 0x1000
TEXT_RAW = 0x200
FILE_ALIGN = 0x200
PDATA_RVA = 0x1010
PDATA_FILE = TEXT_RAW + (PDATA_RVA - TEXT_RVA)   # 0x210

FN1_RVA = 0x1000
FN2_RVA = 0x1008

# ---- code bytes ----
# mov eax, 1 = B8 01 00 00 00 ; ret = C3 ; nop = 90
FN1 = bytes([0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3, 0x90, 0x90])
# xor eax, eax = 31 C0 ; ret = C3 ; nop pads
FN2 = bytes([0x31, 0xC0, 0xC3, 0x90, 0x90, 0x90, 0x90, 0x90])

TEXT = FN1 + FN2 + bytes(0x200 - 0x10)  # fill the 0x200 raw extent;
assert len(TEXT) == 0x200               # pdata overwrites @offset 0x10


def p16(v): return struct.pack("<H", v)
def p32(v): return struct.pack("<I", v)
def p64(v): return struct.pack("<Q", v)


def build() -> bytes:
    b = bytearray(0x400)

    def put16(o, v): b[o:o + 2] = p16(v)
    def put32(o, v): b[o:o + 4] = p32(v)
    def put64(o, v): b[o:o + 8] = p64(v)

    # DOS header: 'MZ' + e_lfanew -> 0x80.
    b[0] = ord('M'); b[1] = ord('Z')
    put32(0x3c, 0x80)

    # PE signature + COFF header @0x84.
    b[0x80] = ord('P'); b[0x81] = ord('E'); b[0x82] = 0; b[0x83] = 0
    put16(0x84, 0x8664)   # Machine = AMD64
    put16(0x86, 1)        # NumberOfSections
    put16(0x94, 0xF0)     # SizeOfOptionalHeader (PE32+ = 240)
    put16(0x96, 0x0002)   # Characteristics: EXECUTABLE_IMAGE

    # Optional header @0x98 (PE32+).
    oh = 0x98
    put16(oh + 0, 0x20B)              # Magic PE32+
    put32(oh + 16, FN1_RVA)           # AddressOfEntryPoint (RVA)
    put64(oh + 24, IMAGE_BASE)        # ImageBase
    put32(oh + 32, 0x1000)            # SectionAlignment
    put32(oh + 36, FILE_ALIGN)        # FileAlignment
    put32(oh + 56, 0x2000)            # SizeOfImage
    put32(oh + 60, 0x200)             # SizeOfHeaders
    put32(oh + 108, 16)               # NumberOfRvaAndSizes
    dd = oh + 112                     # DataDirectory[0]
    put32(dd + 3 * 8, PDATA_RVA)      # [3] exception directory
    put32(dd + 3 * 8 + 4, 36)         # 3 RUNTIME_FUNCTION entries

    # Section table @0x188: .text RX, raw 0x200 @0x200.
    st = 0x188
    b[st:st + 5] = b".text"
    put32(st + 8, 0x100)              # VirtualSize
    put32(st + 12, TEXT_RVA)          # VirtualAddress (RVA)
    put32(st + 16, 0x200)             # SizeOfRawData
    put32(st + 20, TEXT_RAW)          # PointerToRawData
    put32(st + 36, 0x60000020)        # CNT_CODE|MEM_EXECUTE|MEM_READ

    # .text raw @0x200 == RVA 0x1000.
    b[TEXT_RAW:TEXT_RAW + len(TEXT)] = TEXT

    # pdata @RVA 0x1010 -> file 0x210: IMAGE_RUNTIME_FUNCTION_ENTRY
    # {BeginAddress, EndAddress, UnwindInfoAddress} (all RVAs, 12B each).
    # Entry 2 is an all-zero terminator-style pad (skipped by the loader).
    pdata = [
        (FN1_RVA, FN2_RVA, 0),
        (FN2_RVA, PDATA_RVA, 0),
        (0, 0, 0),
    ]
    for i, (begin, end, unwind) in enumerate(pdata):
        o = PDATA_FILE + i * 12
        put32(o, begin)
        put32(o + 4, end)
        put32(o + 8, unwind)

    return bytes(b)


def main() -> int:
    out = Path(sys.argv[1])
    out.write_bytes(build())
    print(f"wrote {out} ({out.stat().st_size} bytes): "
          f"fn_140001000@0x{IMAGE_BASE + FN1_RVA:x} "
          f"fn_140001008@0x{IMAGE_BASE + FN2_RVA:x} "
          f"entry=0x{IMAGE_BASE + FN1_RVA:x}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
