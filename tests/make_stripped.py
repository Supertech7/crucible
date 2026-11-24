#!/usr/bin/env python3
"""Create a stripped variant of a generated RV32 fixture ELF.

Operates on the BINARY only (no make_fixture import -- the generator may
evolve independently): sets sh_type of every SHT_SYMTAB/SHT_DYNSYM section
header and of the string table it links to SHT_NULL (0). The file layout is
otherwise preserved, so the loader still sees section headers but finds no
symbols -- exercising the stripped-binary function-discovery path.

usage: make_stripped.py INPUT.elf OUTPUT.elf
"""
import struct
import sys


def main():
    if len(sys.argv) != 3:
        sys.exit("usage: make_stripped.py INPUT.elf OUTPUT.elf")
    src, dst = sys.argv[1], sys.argv[2]
    with open(src, "rb") as f:
        orig = f.read()
    data = bytearray(orig)
    if data[:4] != b"\x7fELF" or data[4] != 1 or data[5] != 1:
        sys.exit("error: input is not a little-endian ELF32 file")
    shoff = struct.unpack_from("<I", data, 32)[0]
    shentsize = struct.unpack_from("<H", data, 46)[0]
    shnum = struct.unpack_from("<H", data, 48)[0]
    if shnum == 0:
        sys.exit("error: input has no section headers (nothing to strip)")
    if shentsize < 40 or shoff + shnum * shentsize > len(data):
        sys.exit("error: malformed section header table")

    nullify = set()
    for i in range(shnum):
        off = shoff + i * shentsize
        sh_type = struct.unpack_from("<I", data, off + 4)[0]
        if sh_type in (2, 11):  # SHT_SYMTAB, SHT_DYNSYM
            nullify.add(i)
            link = struct.unpack_from("<I", data, off + 24)[0]
            if link < shnum:
                nullify.add(link)  # the linked string table
    if not nullify:
        sys.exit("error: no symbol table sections found")

    for i in sorted(nullify):
        struct.pack_into("<I", data, shoff + i * shentsize + 4, 0)  # SHT_NULL

    # Layout guard: only the targeted sh_type fields may differ.
    allowed = set()
    for i in nullify:
        allowed.update(range(shoff + i * shentsize + 4, shoff + i * shentsize + 8))
    changed = {i for i in range(len(data)) if data[i] != orig[i]}
    if not changed <= allowed:
        sys.exit("error: unexpected byte changes outside sh_type fields")

    with open(dst, "wb") as f:
        f.write(data)
    print(f"stripped {len(nullify)} section header(s): {src} -> {dst}")


if __name__ == "__main__":
    main()
