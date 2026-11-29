#!/usr/bin/env python3
"""End-to-end check for --rtti (dc::scanRtti CLI inventory).

Runs --rtti on both input paths:

  * ELF32: the synthetic ET_REL fixture from make_rtti_fixture.py
    (.text + .rodata, no program headers) exercises the ELF32 pipeline's
    BinaryImage::fromElf bridge.
  * --image --raw: the flat blob exercises BinaryImage::loadRawImage and
    the native scanRtti path.

Both fixtures embed the same Itanium typeinfo-name encodings
("1A", "N1a1b1BE", "Pi"), MSVC TypeDescriptor strings
(".?AVFoo@@", ".?AUBar@@"), a decoy string that must NOT be recovered,
and a fake typeinfo/vtable pointer chain for correlation rows.
"""

import argparse
import re
import subprocess
import sys


def run(decomp: str, *args: str):
    return subprocess.run(
        [decomp, *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def check(cond: bool, msg: str) -> None:
    if not cond:
        sys.stderr.write(msg + "\n")
        raise SystemExit(1)


def check_inventory(out: str, *, expect_vtable: bool,
                    addr_re: str, label: str) -> None:
    """Shared assertions for one --rtti stdout dump."""
    # Header carries the three inventory counts.
    m = re.search(r"rtti: (\d+) type name\(s\), (\d+) typeinfo object\(s\), "
                  r"(\d+) vtable\(s\)", out)
    check(m is not None, f"{label}: missing rtti header\n{out}")
    n_names = int(m.group(1))
    n_ti = int(m.group(2))
    n_vt = int(m.group(3))

    # Every expected demangled spelling must appear as the trailing
    # column of an address row (followed by the optional ("encoded")
    # suffix or end of line).
    for dem in ("A", "a::b::B", "int*", "class Foo", "struct Bar"):
        pat = re.compile(
            rf"^{addr_re}.*\s{re.escape(dem)}(?:\s+\(|\s*$)", re.M)
        check(pat.search(out) is not None,
              f"{label}: missing demangled name {dem!r}\n{out}")

    # The decoy must not be recovered as a type name.
    check("not a type" not in out,
          f"{label}: decoy string leaked into inventory\n{out}")

    # Encoded spellings ride along in parens when they differ.
    check('("N1a1b1BE")' in out, f"{label}: missing encoded spelling\n{out}")
    check('(".?AVFoo@@")' in out, f"{label}: missing MSVC encoded\n{out}")

    # Fake pointer chain: one typeinfo object and (when an executable
    # segment backs the first-entry check) one vtable.
    check(n_ti >= 1, f"{label}: no typeinfo object correlated\n{out}")
    check("typeinfo:" in out, f"{label}: missing typeinfo section\n{out}")
    check(n_names >= 5, f"{label}: expected >=5 names, got {n_names}\n{out}")
    if expect_vtable:
        check(n_vt >= 1, f"{label}: no vtable correlated\n{out}")
        check("vtables:" in out, f"{label}: missing vtables section\n{out}")

    # --rtti is an inventory mode: no pseudo-C on stdout.
    check(not re.search(r"\b(?:int32_t|void|uint32_t)\s+\w+\s*\(", out),
          f"{label}: pseudo-C leaked into rtti report\n{out}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--decomp", required=True)
    parser.add_argument("--raw", required=True,
                        help="flat RTTI blob (rtti_raw.bin)")
    parser.add_argument("--elf", required=True,
                        help="ELF32 RTTI fixture (rtti.elf32)")
    args = parser.parse_args()

    # ---- ELF32 path (BinaryImage::fromElf bridge) ----
    proc = run(args.decomp, "--rtti", args.elf)
    check(proc.returncode == 0,
          f"elf --rtti failed rc={proc.returncode}\n{proc.stderr}")
    # ET_REL synthetic layout: .text @ 0x1000, .rodata @ 0x1010.
    check_inventory(proc.stdout, expect_vtable=True,
                    addr_re=r"0x[0-9a-fA-F]+", label="elf")
    # Spot-check absolute addresses: name "1A" sits at .rodata+0 = 0x1010.
    # (The row continues with the encoded spelling in parens.)
    check(re.search(r"^0x00001010\s+itanium\s+scan\s+A\b",
                    proc.stdout, re.M) is not None,
          f"elf: '1A' not at 0x1010\n{proc.stdout}")

    # ---- --image --raw path (native BinaryImage) ----
    proc = run(args.decomp, "--image", "--raw", "0x8000", "--rtti", args.raw)
    check(proc.returncode == 0,
          f"raw --rtti failed rc={proc.returncode}\n{proc.stderr}")
    check_inventory(proc.stdout, expect_vtable=True,
                    addr_re=r"0x[0-9a-fA-F]+", label="raw")
    # Raw base 0x8000: "1A" at file offset 0 -> 0x8000.
    check(re.search(r"^0x00008000\s+itanium\s+scan\s+A\b",
                    proc.stdout, re.M) is not None,
          f"raw: '1A' not at 0x8000\n{proc.stdout}")

    # ---- negative: unknown option still rejected / missing file errors ----
    proc = run(args.decomp, "--rtti", "/nonexistent/path.bin")
    check(proc.returncode != 0, "missing input file must fail")

    return 0


if __name__ == "__main__":
    sys.exit(main())
