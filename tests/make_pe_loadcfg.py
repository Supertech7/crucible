#!/usr/bin/env python3
"""Synthesize a minimal PE32+ (x86-64) image exercising the exception
directory's .xdata unwind info AND the load-config directory (dir 10).

No PE toolchain is required: headers and the tiny functions are
hand-assembled here (same approach as tests/make_pe_pdata.py).

Layout (RVAs relative to ImageBase 0x140000000, one RX .text section
@RVA 0x1000, raw 0x200 @ file 0x200):

    code:
        fn1      @0x1000: mov eax,1 ; ret ; pads        (pdata entry)
        fn2      @0x1008: xor eax,eax ; ret ; pads      (pdata entry)
        chained  @0x1010: mov eax,3 ; ret ; pads        (CHAININFO range)
        sehfn    @0x1160: mov eax,4 ; ret               (SafeSEH table)
        cfcheck  @0x1170: mov eax,5 ; ret               (GuardCFCheckFnPtr)
        cfdisp   @0x1180: mov eax,6 ; ret               (GuardCFDispatchFnPtr)
        gcfnew   @0x11B0: mov eax,7 ; ret               (GuardCFFunctionTable)
    pdata    @0x1020: two RUNTIME_FUNCTION entries with UnwindInfoAddress
                      -> .xdata, plus an all-zero pad.
    .xdata   @0x1060:
        unwind1 @0x1060: UNWIND_INFO v1|UHANDLER + handler RVA
        unwind2 @0x1068: UNWIND_INFO v1|CHAININFO + chained
                         RUNTIME_FUNCTION {0x1010,0x1018,0x1078}
        unwind3 @0x1078: UNWIND_INFO v1, no flags (chained range)
    loadcfg  @0x1080: IMAGE_LOAD_CONFIG_DIRECTORY64, Size=0xA0:
        SEHandlerTable -> VA 0x140001120 (u32 RVA 0x1160)
        GuardCFCheckFunctionPointer  -> VA 0x140001170
        GuardCFDispatchFunctionPointer -> VA 0x140001180
        GuardCFFunctionTable -> VA 0x1400011A0 (u32 RVAs 0x1000 dup,
                            0x11B0 new)
    seh table @0x1120: u32 0x1160
    cf table  @0x11A0: u32 0x1000, u32 0x11B0

Expected loader surface:
    fn_140001000, fn_140001008            (pdata)
    fn_140001010                          (xdata CHAININFO secondary range)
    fn_140001160, fn_140001170, fn_140001180, fn_1400011b0  (load-config)
    unwindFlags: 0x140001000 -> UHANDLER(2), 0x140001008 ->
                 CHAININFO(4), 0x140001010 -> 0
    fn_140001000 appears exactly once (Guard CF dup is deduped).
"""

import struct
import sys
from pathlib import Path

IMAGE_BASE = 0x140000000
TEXT_RVA = 0x1000
TEXT_RAW = 0x200
FILE_ALIGN = 0x200


def rva2off(rva: int) -> int:
    return TEXT_RAW + (rva - TEXT_RVA)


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
    put32(oh + 16, 0x1000)            # AddressOfEntryPoint (RVA)
    put64(oh + 24, IMAGE_BASE)        # ImageBase
    put32(oh + 32, 0x1000)            # SectionAlignment
    put32(oh + 36, FILE_ALIGN)        # FileAlignment
    put32(oh + 56, 0x2000)            # SizeOfImage
    put32(oh + 60, 0x200)             # SizeOfHeaders
    put32(oh + 108, 16)               # NumberOfRvaAndSizes
    dd = oh + 112                     # DataDirectory[0]
    put32(dd + 3 * 8, 0x1020)         # [3] exception directory
    put32(dd + 3 * 8 + 4, 36)         # 3 RUNTIME_FUNCTION entries
    put32(dd + 10 * 8, 0x1080)        # [10] load-config directory
    put32(dd + 10 * 8 + 4, 0xA0)      # IMAGE_LOAD_CONFIG_DIRECTORY64

    # Section table @0x188: .text RX, raw 0x200 @0x200.
    st = 0x188
    b[st:st + 5] = b".text"
    put32(st + 8, 0x200)              # VirtualSize
    put32(st + 12, TEXT_RVA)          # VirtualAddress (RVA)
    put32(st + 16, 0x200)             # SizeOfRawData
    put32(st + 20, TEXT_RAW)          # PointerToRawData
    put32(st + 36, 0x60000020)        # CNT_CODE|MEM_EXECUTE|MEM_READ

    # ---- code bytes ----
    # mov eax, imm32 = B8 <imm32> ; ret = C3 ; nop = 90
    def code(imm: int) -> bytes:
        return bytes([0xB8]) + p32(imm) + bytes([0xC3, 0x90, 0x90])

    b[rva2off(0x1000):rva2off(0x1000) + 8] = code(1)   # fn1
    b[rva2off(0x1008):rva2off(0x1008) + 8] = code(0)   # fn2 (xor->0)
    b[rva2off(0x1010):rva2off(0x1010) + 8] = code(3)   # chained range
    for rva, imm in ((0x1160, 4), (0x1170, 5), (0x1180, 6), (0x11B0, 7)):
        b[rva2off(rva):rva2off(rva) + 8] = code(imm)

    # ---- pdata @RVA 0x1020 -> file 0x220 ----
    # {BeginAddress, EndAddress, UnwindInfoAddress} x2 + zero pad.
    pdata = [
        (0x1000, 0x1008, 0x1060),
        (0x1008, 0x1010, 0x1068),
        (0, 0, 0),
    ]
    for i, (begin, end, unwind) in enumerate(pdata):
        o = rva2off(0x1020) + i * 12
        put32(o, begin)
        put32(o + 4, end)
        put32(o + 8, unwind)

    # ---- .xdata @RVA 0x1060 ----
    # UNWIND_INFO: VersionFlags, SizeOfProlog, CountOfCodes,
    # FrameRegister/Offset, then unwind codes; a handler RVA follows
    # EHANDLER/UHANDLER records and a chained RUNTIME_FUNCTION follows
    # CHAININFO records (4-byte aligned after the code array).
    # unwind1 @0x1060: v1 | UHANDLER (0x11), prolog 0, codes 0,
    #                   handler RVA 0x1000.
    o = rva2off(0x1060)
    b[o:o + 8] = bytes([0x11, 0x00, 0x00, 0x00]) + p32(0x1000)
    # unwind2 @0x1068: v1 | CHAININFO (0x21), prolog 0, codes 0 ->
    #                   chained RF @+4: {0x1010, 0x1018, 0x1078}.
    o = rva2off(0x1068)
    b[o:o + 16] = (bytes([0x21, 0x00, 0x00, 0x00]) +
                   p32(0x1010) + p32(0x1018) + p32(0x1078))
    # unwind3 @0x1078: v1, no flags, prolog 0, codes 0.
    o = rva2off(0x1078)
    b[o:o + 4] = bytes([0x01, 0x00, 0x00, 0x00])

    # ---- load-config @RVA 0x1080 (IMAGE_LOAD_CONFIG_DIRECTORY64) ----
    lc = rva2off(0x1080)
    put32(lc + 0, 0xA0)                    # Size (covers GuardFlags@144)
    put64(lc + 96, IMAGE_BASE + 0x1120)    # SEHandlerTable (VA)
    put64(lc + 104, 1)                     # SEHandlerCount
    put64(lc + 112, IMAGE_BASE + 0x1170)   # GuardCFCheckFunctionPointer
    put64(lc + 120, IMAGE_BASE + 0x1180)   # GuardCFDispatchFunctionPointer
    put64(lc + 128, IMAGE_BASE + 0x11A0)   # GuardCFFunctionTable (VA)
    put64(lc + 136, 2)                     # GuardCFFunctionCount
    put64(lc + 144, 0x100)                 # GuardFlags: CF_INSTRUMENTED

    # ---- SafeSEH table @RVA 0x1120: one u32 RVA ----
    put32(rva2off(0x1120), 0x1160)
    # ---- Guard CF table @RVA 0x11A0: two u32 RVAs (0x1000 is a dup) --
    put32(rva2off(0x11A0), 0x1000)
    put32(rva2off(0x11A4), 0x11B0)

    return bytes(b)


def main() -> int:
    out = Path(sys.argv[1])
    out.write_bytes(build())
    print(f"wrote {out} ({out.stat().st_size} bytes): pdata+xdata+"
          f"loadconfig fixture, entry=0x{IMAGE_BASE + 0x1000:x}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
