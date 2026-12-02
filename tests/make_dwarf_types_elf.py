#!/usr/bin/env python3
"""Append a minimal DWARF4 .debug_info (+ .debug_abbrev/.debug_str) to an
ELF32, describing ONE subprogram with a typed signature: an int32_t return
and two named int32_t formal parameters. Used by the dc-funcmeta e2e test
to prove DWARF-derived type channels reach the --meta-export "types"
payload (previously only --type/--load channels did).

Layout (CU-relative DIE offsets, DWARF32):
  0x0b  CU DIE            {name strp, low_pc addr}
  0x14  base_type "int"   {name strp, byte_size data1=4, encoding data1=5}
  0x1b  subprogram        {low_pc addr, high_pc data4, name strp,
                           type ref4 -> 0x14}
  0x2c  formal_parameter  {name "alpha", type ref4 -> 0x14}
  0x35  formal_parameter  {name "beta",  type ref4 -> 0x14}
  0x3e  null (end subprogram children)
  0x3f  null (end CU children)

usage: make_dwarf_types_elf.py INPUT.elf OUTPUT.elf FUNC_VA FUNC_NAME
           [SIZE]
"""
import struct
import sys


def uleb(b, v):
    while True:
        x = v & 0x7F
        v >>= 7
        if v:
            b.append(x | 0x80)
        else:
            b.append(x)
            return


def main():
    src, dst = sys.argv[1], sys.argv[2]
    va = int(sys.argv[3], 0)
    fname = sys.argv[4].encode()
    size = int(sys.argv[5], 0) if len(sys.argv) > 5 else 0x20

    data = bytearray(open(src, "rb").read())
    if data[:4] != b"\x7fELF" or data[4] != 1 or data[5] != 1:
        sys.exit("not ELF32 LE")
    shoff = struct.unpack_from("<I", data, 32)[0]
    shentsize = struct.unpack_from("<H", data, 46)[0]
    shnum = struct.unpack_from("<H", data, 48)[0]
    shstrndx = struct.unpack_from("<H", data, 50)[0]

    def sh(i):
        return struct.unpack_from("<IIIIIIIIII", data, shoff + i * shentsize)

    old_shstr = sh(shstrndx)
    old_names = data[old_shstr[4]:old_shstr[4] + old_shstr[5]]

    # ---- .debug_abbrev
    # code 1: DW_TAG_compile_unit(0x11), children=1
    #   DW_AT_name(0x03) strp(0x0e), DW_AT_low_pc(0x11) addr(0x01)
    # code 2: DW_TAG_subprogram(0x2e), children=1
    #   low_pc addr, high_pc data4(0x06), name strp, type(0x49) ref4(0x13)
    # code 3: DW_TAG_formal_parameter(0x05), children=0
    #   name strp, type ref4
    # code 4: DW_TAG_base_type(0x24), children=0
    #   name strp, byte_size(0x0b) data1(0x0b), encoding(0x3e) data1
    ab = bytearray()
    uleb(ab, 1); uleb(ab, 0x11); ab.append(1)
    uleb(ab, 0x03); uleb(ab, 0x0e)
    uleb(ab, 0x11); uleb(ab, 0x01)
    uleb(ab, 0); uleb(ab, 0)
    uleb(ab, 2); uleb(ab, 0x2e); ab.append(1)
    uleb(ab, 0x11); uleb(ab, 0x01)
    uleb(ab, 0x12); uleb(ab, 0x06)
    uleb(ab, 0x03); uleb(ab, 0x0e)
    uleb(ab, 0x49); uleb(ab, 0x13)
    uleb(ab, 0); uleb(ab, 0)
    uleb(ab, 3); uleb(ab, 0x05); ab.append(0)
    uleb(ab, 0x03); uleb(ab, 0x0e)
    uleb(ab, 0x49); uleb(ab, 0x13)
    uleb(ab, 0); uleb(ab, 0)
    uleb(ab, 4); uleb(ab, 0x24); ab.append(0)
    uleb(ab, 0x03); uleb(ab, 0x0e)
    uleb(ab, 0x0b); uleb(ab, 0x0b)
    uleb(ab, 0x3e); uleb(ab, 0x0b)
    uleb(ab, 0); uleb(ab, 0)
    uleb(ab, 0)
    abbrev = bytes(ab)

    # ---- .debug_str
    dstr = b"cu\0int\0" + fname + b"\0alpha\0beta\0"
    OFF_CU = 0
    OFF_INT = 3
    OFF_FN = 7
    OFF_ALPHA = OFF_FN + len(fname) + 1
    OFF_BETA = OFF_ALPHA + 6

    # ---- .debug_info (DWARF4, one CU at offset 0)
    info = bytearray()
    info += b"\0\0\0\0"          # unit_length (patch)
    info += struct.pack("<H", 4)  # version
    info += struct.pack("<I", 0)  # abbrev offset
    info.append(4)                # addr size
    BASE = 0x14                   # base_type DIE offset (CU-relative)
    assert len(info) == 11
    uleb(info, 1)                 # CU DIE @ 0x0b
    info += struct.pack("<I", OFF_CU)
    info += struct.pack("<I", va)  # CU low_pc
    assert len(info) == BASE, hex(len(info))
    uleb(info, 4)                 # base_type @ 0x14
    info += struct.pack("<I", OFF_INT)
    info.append(4)                # byte_size = 4
    info.append(5)                # encoding = DW_ATE_signed
    assert len(info) == 0x1b, hex(len(info))
    uleb(info, 2)                 # subprogram @ 0x1b
    info += struct.pack("<I", va)  # low_pc
    info += struct.pack("<I", size)  # high_pc (offset form)
    info += struct.pack("<I", OFF_FN)
    info += struct.pack("<I", BASE)  # DW_AT_type -> int
    assert len(info) == 0x2c, hex(len(info))
    for nm in (OFF_ALPHA, OFF_BETA):
        uleb(info, 3)             # formal_parameter
        info += struct.pack("<I", nm)
        info += struct.pack("<I", BASE)
    info.append(0)                # end subprogram children
    info.append(0)                # end CU children
    struct.pack_into("<I", info, 0, len(info) - 4)
    info = bytes(info)

    sections = [
        (".debug_info", info),
        (".debug_abbrev", abbrev),
        (".debug_str", dstr),
    ]

    # ---- append section data, build new shstrtab, new shdr table
    # (same machinery as make_names_elf.py)
    out = bytearray(data)
    new_secs = []
    for name, blob in sections:
        off = (len(out) + 3) & ~3
        out += b"\0" * (off - len(out))
        new_secs.append((name.encode(), off, len(blob)))
        out += blob

    str_off = len(out)
    new_str = bytearray(old_names)
    name_offs = {}
    for nm, _, _ in new_secs:
        name_offs[nm.decode()] = len(new_str)
        new_str += nm + b"\0"
    out += new_str

    new_shoff = (len(out) + 3) & ~3
    out += b"\0" * (new_shoff - len(out))
    new_shnum = shnum + len(new_secs)

    shdrs = bytearray()
    for i in range(shnum):
        s = list(sh(i))
        if i == shstrndx:
            s[4] = str_off
            s[5] = len(new_str)
        shdrs += struct.pack("<IIIIIIIIII", *s)
    for nm, off, size in new_secs:
        shdrs += struct.pack("<IIIIIIIIII",
                             name_offs[nm.decode()], 1, 0, 0, off, size,
                             0, 0, 1, 0)
    out += shdrs
    struct.pack_into("<I", out, 32, new_shoff)
    struct.pack_into("<H", out, 48, new_shnum)

    open(dst, "wb").write(out)
    print(f"wrote {dst}: +{len(new_secs)} debug sections, "
          f"subprogram DIE off=0x1b va={va:#x} name={fname.decode()}")


if __name__ == "__main__":
    main()
