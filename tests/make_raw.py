#!/usr/bin/env python3
"""Extract the executable section of sample.elf into a flat raw binary.

Used by the --raw tests: the resulting blob is the .text bytes only,
loaded at base 0x1000 (the fixture's .text vaddr) by the decompiler.
"""
import struct
import sys
from pathlib import Path


def main() -> int:
    src = Path(sys.argv[1])
    dst = Path(sys.argv[2])
    data = src.read_bytes()
    if data[:4] != b"\x7fELF":
        print("not an ELF", file=sys.stderr)
        return 1
    shoff = struct.unpack_from("<I", data, 32)[0]
    shentsize = struct.unpack_from("<H", data, 46)[0]
    shnum = struct.unpack_from("<H", data, 48)[0]
    for i in range(shnum):
        off = shoff + i * shentsize
        sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(
            "<IIIII", data, off + 4)
        if sh_flags & 0x4 and sh_type != 8:  # SHF_EXECINSTR, not NOBITS
            dst.write_bytes(data[sh_offset:sh_offset + sh_size])
            print(f"wrote {sh_size} bytes from section @0x{sh_addr:x}")
            return 0
    print("no executable section found", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
