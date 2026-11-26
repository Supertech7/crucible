#!/usr/bin/env python3
"""Append DWARF5 .debug_names (+ minimal .debug_info/.debug_abbrev/.debug_str)
to an ELF32, for manual e2e verification of the .debug_names naming path.
usage: make_names_elf.py INPUT.elf OUTPUT.elf FUNC_VA FUNC_NAME [SIZE]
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

    # old shstrtab bytes
    old_shstr = sh(shstrndx)
    old_names = data[old_shstr[4]:old_shstr[4] + old_shstr[5]]

    # ---- .debug_abbrev: CU(1, children) {name strp, low_pc addr};
    #      subprogram(2, no children) {low_pc addr, high_pc data4, name strp}
    ab = bytearray()
    uleb(ab, 1); uleb(ab, 0x11); ab.append(1)
    uleb(ab, 0x03); uleb(ab, 0x0e)
    uleb(ab, 0x11); uleb(ab, 0x01)
    uleb(ab, 0); uleb(ab, 0)
    uleb(ab, 2); uleb(ab, 0x2e); ab.append(0)
    uleb(ab, 0x11); uleb(ab, 0x01)
    uleb(ab, 0x12); uleb(ab, 0x06)
    uleb(ab, 0x03); uleb(ab, 0x0e)
    uleb(ab, 0); uleb(ab, 0)
    uleb(ab, 0)
    abbrev = bytes(ab)

    # ---- .debug_str
    dstr = b"cu\0" + fname + b"\0"
    fname_off = 3

    # ---- .debug_info (DWARF4, one CU at offset 0)
    info = bytearray()
    info += b"\0\0\0\0"          # unit_length (patch)
    info += struct.pack("<H", 4)  # version
    info += struct.pack("<I", 0)  # abbrev offset
    info.append(4)                # addr size
    sub_die_off = len(info) + 1 + 4 + 4  # CU DIE: code + name strp + low_pc
    uleb(info, 1)                 # CU DIE
    info += struct.pack("<I", 0)  # DW_AT_name -> "cu"
    info += struct.pack("<I", va) # CU low_pc (harmless)
    uleb(info, 2)                 # subprogram DIE
    info += struct.pack("<I", va) # low_pc
    info += struct.pack("<I", size)  # high_pc (offset form)
    info += struct.pack("<I", fname_off)  # name -> fname
    info.append(0)                # end CU children
    struct.pack_into("<I", info, 0, len(info) - 4)
    info = bytes(info)
    assert sub_die_off == 0x14, hex(sub_die_off)

    # ---- .debug_names (DWARF5 final layout, dwarf32)
    # abbrev table: code1 = CU(data4) + die(data4)
    nab = bytearray()
    uleb(nab, 1); uleb(nab, 0x2e)
    uleb(nab, 0x01); uleb(nab, 0x06)
    uleb(nab, 0x03); uleb(nab, 0x06)
    uleb(nab, 0); uleb(nab, 0)
    uleb(nab, 0)
    nab = bytes(nab)

    # entry pool: code1, cuIdx=0 (data4), dieOff=sub_die_off (data4), 0
    pool = bytearray()
    uleb(pool, 1)
    pool += struct.pack("<II", 0, sub_die_off)
    pool.append(0)
    pool = bytes(pool)

    abbrev_size = len(nab)
    body = struct.pack("<IIIIIII", 1, 0, 0, 0, 1, abbrev_size, 0)
    body += struct.pack("<I", 0)          # CU offset table: CU at .debug_info 0
    body += struct.pack("<I", fname_off)  # string offset -> fname in .debug_str
    body += struct.pack("<I", 0)          # entry offset -> pool start
    body += nab
    body += pool
    # unit_length counts everything after the length field: version(2) +
    # padding(2) + body.
    names = struct.pack("<I", 4 + len(body)) + struct.pack("<HH", 5, 0) + body

    sections = [
        (".debug_info", info),
        (".debug_abbrev", abbrev),
        (".debug_str", dstr),
        (".debug_names", names),
    ]

    # ---- append section data, build new shstrtab, new shdr table
    out = bytearray(data)
    new_secs = []  # (name, offset, size)
    for name, blob in sections:
        off = (len(out) + 3) & ~3
        out += b"\0" * (off - len(out))
        new_secs.append((name.encode(), off, len(blob)))
        out += blob

    # new shstrtab = old content + new names
    str_off = len(out)
    new_str = bytearray(old_names)
    name_offs = {}
    for nm, _, _ in new_secs:
        name_offs[nm.decode()] = len(new_str)
        new_str += nm + b"\0"
    out += new_str

    # new section header table at EOF
    new_shoff = (len(out) + 3) & ~3
    out += b"\0" * (new_shoff - len(out))
    new_shnum = shnum + len(new_secs)

    # patch e_shoff/e_shnum in header copy later; first write all shdrs
    shdrs = bytearray()
    for i in range(shnum):
        s = list(sh(i))
        if i == shstrndx:
            s[4] = str_off      # offset
            s[5] = len(new_str) # size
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
          f"subprogram DIE off={sub_die_off:#x} va={va:#x} name={fname.decode()}")


if __name__ == "__main__":
    main()
