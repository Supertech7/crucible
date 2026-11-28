#!/usr/bin/env python3
"""Synthesize a minimal PE32+ (x86-64) image exercising the import and
export directories end-to-end.

No PE toolchain is required: headers, the import/export tables, and the
one tiny function are hand-assembled here (same approach as
tests/make_pe_pdata.py; encodings cross-checked against
tests/check_emulate_image.py).

Layout (RVAs relative to ImageBase 0x140000000):
    .text @ RVA 0x1000 (raw 0x200 @ file 0x200):
        main @0x1000: sub rsp,0x28 ; mov ecx,1 ;
                      call qword [rip+disp] -> IAT slot @RVA 0x2040 ;
                      add rsp,0x28 ; ret
    .idata @ RVA 0x2000 (raw 0x400 @ file 0x400, RW):
        0x2000: IMAGE_IMPORT_DESCRIPTOR[2]  (KERNEL32.dll, OFT 0x2030,
               FT/IAT 0x2040, name 0x2050)
        0x2030: ILT  u64 {hint/name RVA 0x2060, 0}
        0x2040: IAT  u64 {hint/name RVA 0x2060, 0}
        0x2050: "KERNEL32.dll\0"
        0x2060: IMAGE_IMPORT_BY_NAME {hint u16=0, "ExitProcess\0"}
        0x2080: IMAGE_EXPORT_DIRECTORY (dir 0, size 0x100):
                "main" -> RVA 0x1000 (normal export, Function);
                "fwdExit" -> RVA 0x2160 which points INSIDE the export
                directory at "KERNEL32.ExitProcess" (forwarded export ->
                External export + External "dll.func" import).
        0x20A8: AddressOfFunctions u32[2] = {0x1000, 0x2160}
        0x20B0: AddressOfNameOrdinals u16[2] = {0, 1}
        0x20B4: AddressOfNames u32[2] = {0x20C0, 0x20C8}
        0x20C0: "main\0"  0x20C8: "fwdExit\0"  0x20D0: "fixture.dll\0"
        0x2160: "KERNEL32.ExitProcess\0"  (forwarder string)
        0x20E0: ImgDelayDescr[2] (dir 13): desc0 -> USER32.dll
                "MessageBoxA" via INT 0x2180 / delay-IAT 0x2190
                (dlattrRva=1: all fields are RVAs); desc1 all-zero
        0x2180: delay INT u64 {0x21A0, 0}
        0x2190: delay IAT u64 {0x21A0, 0}
        0x21A0: IMAGE_IMPORT_BY_NAME {hint u16=0, "MessageBoxA\0"}
        0x21B0: "USER32.dll\0"

The loader surfaces "KERNEL32.ExitProcess" as an External import plus a
JumpSlot RelocEntry at the IAT slot, "USER32.MessageBoxA" via the
delay-import directory, and the forwarded export as an External
"fwdExit" + "KERNEL32.ExitProcess" import — all visible as extern decls
in decompiled output.
"""

import struct
import sys
from pathlib import Path

IMAGE_BASE = 0x140000000
TEXT_RVA = 0x1000
TEXT_RAW = 0x200
IDATA_RVA = 0x2000
IDATA_RAW = 0x400
FILE_ALIGN = 0x200

FN_RVA = 0x1000
IAT_RVA = 0x2040
ILT_RVA = 0x2030
DLLNAME_RVA = 0x2050
IBN_RVA = 0x2060
EXP_RVA = 0x2080
EXP_SIZE = 0x100
FUNCS_RVA = 0x20A8
ORDS_RVA = 0x20B0
NAMES_RVA = 0x20B4
NAME0_RVA = 0x20C0   # "main"
NAME1_RVA = 0x20C8   # "fwdExit"
EXP_DLLNAME_RVA = 0x20D0  # "fixture.dll"
FWD_RVA = 0x2160     # "KERNEL32.ExitProcess" (inside export dir range)
DLY_RVA = 0x20E0     # ImgDelayDescr[0]
DLY_INT_RVA = 0x2180
DLY_IAT_RVA = 0x2190
DLY_IBN_RVA = 0x21A0
DLY_DLLNAME_RVA = 0x21B0


def p16(v): return struct.pack("<H", v)
def p32(v): return struct.pack("<I", v)
def p64(v): return struct.pack("<Q", v)


def build() -> bytes:
    b = bytearray(0x600)

    def put16(o, v): b[o:o + 2] = p16(v)
    def put32(o, v): b[o:o + 4] = p32(v)
    def put64(o, v): b[o:o + 8] = p64(v)
    def put(off, data): b[off:off + len(data)] = data
    def rva2off(rva):  # .idata RVAs only
        return IDATA_RAW + (rva - IDATA_RVA)

    # ---- DOS header: 'MZ' + e_lfanew -> 0x80 ----
    b[0] = ord('M'); b[1] = ord('Z')
    put32(0x3c, 0x80)

    # ---- PE signature + COFF header @0x84 ----
    b[0x80] = ord('P'); b[0x81] = ord('E'); b[0x82] = 0; b[0x83] = 0
    put16(0x84, 0x8664)   # Machine = AMD64
    put16(0x86, 2)        # NumberOfSections
    put16(0x94, 0xF0)     # SizeOfOptionalHeader (PE32+ = 240)
    put16(0x96, 0x0002)   # Characteristics: EXECUTABLE_IMAGE

    # ---- Optional header @0x98 (PE32+) ----
    oh = 0x98
    put16(oh + 0, 0x20B)              # Magic PE32+
    put32(oh + 16, FN_RVA)            # AddressOfEntryPoint (RVA)
    put64(oh + 24, IMAGE_BASE)        # ImageBase
    put32(oh + 32, 0x1000)            # SectionAlignment
    put32(oh + 36, FILE_ALIGN)        # FileAlignment
    put32(oh + 56, 0x3000)            # SizeOfImage
    put32(oh + 60, 0x200)             # SizeOfHeaders
    put32(oh + 108, 16)               # NumberOfRvaAndSizes
    dd = oh + 112                     # DataDirectory[0]
    put32(dd + 0 * 8, EXP_RVA)        # [0] export directory
    put32(dd + 0 * 8 + 4, EXP_SIZE)
    put32(dd + 1 * 8, IDATA_RVA)      # [1] import directory
    put32(dd + 1 * 8 + 4, 40)         # 2 IMAGE_IMPORT_DESCRIPTORs
    put32(dd + 13 * 8, DLY_RVA)       # [13] delay-import directory
    put32(dd + 13 * 8 + 4, 64)        # 2 ImgDelayDescr (2nd is terminator)

    # ---- Section table @0x188: .text RX, .idata RW ----
    st = 0x188
    b[st:st + 5] = b".text"
    put32(st + 8, 0x200)              # VirtualSize
    put32(st + 12, TEXT_RVA)          # VirtualAddress (RVA)
    put32(st + 16, 0x200)             # SizeOfRawData
    put32(st + 20, TEXT_RAW)          # PointerToRawData
    put32(st + 36, 0x60000020)        # CNT_CODE|MEM_EXECUTE|MEM_READ

    st2 = st + 40
    b[st2:st2 + 6] = b".idata"
    put32(st2 + 8, 0x200)             # VirtualSize
    put32(st2 + 12, IDATA_RVA)        # VirtualAddress (RVA)
    put32(st2 + 16, 0x200)            # SizeOfRawData
    put32(st2 + 20, IDATA_RAW)        # PointerToRawData
    put32(st2 + 36, 0xC0000040)       # CNT_INITIALIZED|MEM_READ|MEM_WRITE

    # ---- .text code @RVA 0x1000 ----
    # sub rsp,0x28 = 48 83 EC 28 ; mov ecx,1 = B9 01 00 00 00
    # call qword [rip+disp32] = FF 15 <rel32> ; insn @RVA 0x1009, len 6
    # -> next RIP RVA 0x100F ; target = IAT slot RVA 0x2040
    # disp = 0x2040 - 0x100F = 0x1031
    # add rsp,0x28 = 48 83 C4 28 ; ret = C3
    code = bytes([0x48, 0x83, 0xEC, 0x28,
                  0xB9, 0x01, 0x00, 0x00, 0x00,
                  0xFF, 0x15]) + p32(0x2040 - 0x100F) + bytes(
                      [0x48, 0x83, 0xC4, 0x28, 0xC3])
    put(TEXT_RAW, code)

    # ---- .idata @file 0x400 == RVA 0x2000 ----
    # IMAGE_IMPORT_DESCRIPTOR[0]: OFT=0x2030, Name=0x2050, FT=0x2040
    d0 = rva2off(IDATA_RVA)
    put32(d0 + 0, ILT_RVA)           # OriginalFirstThunk
    put32(d0 + 12, DLLNAME_RVA)      # Name
    put32(d0 + 16, IAT_RVA)          # FirstThunk
    # descriptor[1] stays all-zero (terminator)

    put64(rva2off(ILT_RVA), IBN_RVA)  # ILT[0] -> hint/name
    put64(rva2off(IAT_RVA), IBN_RVA)  # IAT[0] -> hint/name
    put(rva2off(DLLNAME_RVA), b"KERNEL32.dll\0")
    put(rva2off(IBN_RVA), p16(0) + b"ExitProcess\0")

    # IMAGE_EXPORT_DIRECTORY @RVA 0x2080 (40 bytes).
    e = rva2off(EXP_RVA)
    put32(e + 12, EXP_DLLNAME_RVA)   # Name
    put32(e + 16, 1)                 # Base
    put32(e + 20, 2)                 # NumberOfFunctions
    put32(e + 24, 2)                 # NumberOfNames
    put32(e + 28, FUNCS_RVA)         # AddressOfFunctions
    put32(e + 32, NAMES_RVA)         # AddressOfNames
    put32(e + 36, ORDS_RVA)          # AddressOfNameOrdinals

    put32(rva2off(FUNCS_RVA), FN_RVA)     # funcs[0] = main
    put32(rva2off(FUNCS_RVA) + 4, FWD_RVA)  # funcs[1] = forwarder
    put16(rva2off(ORDS_RVA), 0)           # ordinals[0] -> funcs[0]
    put16(rva2off(ORDS_RVA) + 2, 1)       # ordinals[1] -> funcs[1]
    put32(rva2off(NAMES_RVA), NAME0_RVA)
    put32(rva2off(NAMES_RVA) + 4, NAME1_RVA)
    put(rva2off(NAME0_RVA), b"main\0")
    put(rva2off(NAME1_RVA), b"fwdExit\0")
    put(rva2off(EXP_DLLNAME_RVA), b"fixture.dll\0")
    # Forwarder string lives inside the export directory's RVA range
    # [0x2080, 0x2080+0x100): funcs[1] = 0x2160 -> "KERNEL32.ExitProcess".
    put(rva2off(FWD_RVA), b"KERNEL32.ExitProcess\0")

    # ---- delay-load imports (dir 13) @RVA 0x20E0 ----
    # ImgDelayDescr (32 bytes): grAttrs@0 (bit0 = dlattrRva -> all
    # address fields are RVAs), szName@4, phmod@8, pIAT@12, pINT@16,
    # pBoundIAT@20, pUnloadIAT@24, dwTimeStamp@28.
    dy = rva2off(DLY_RVA)
    put32(dy + 0, 1)                  # grAttrs: dlattrRva
    put32(dy + 4, DLY_DLLNAME_RVA)    # szName -> DLL name RVA
    put32(dy + 12, DLY_IAT_RVA)       # pIAT
    put32(dy + 16, DLY_INT_RVA)       # pINT
    # descriptor[1] stays all-zero (terminator)
    put64(rva2off(DLY_INT_RVA), DLY_IBN_RVA)
    put64(rva2off(DLY_IAT_RVA), DLY_IBN_RVA)
    put(rva2off(DLY_IBN_RVA), p16(0) + b"MessageBoxA\0")
    put(rva2off(DLY_DLLNAME_RVA), b"USER32.dll\0")

    return bytes(b)


def main() -> int:
    out = Path(sys.argv[1])
    out.write_bytes(build())
    print(f"wrote {out} ({out.stat().st_size} bytes): "
          f"main@0x{IMAGE_BASE + FN_RVA:x} "
          f"iat=KERNEL32.ExitProcess entry=0x{IMAGE_BASE + FN_RVA:x}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
