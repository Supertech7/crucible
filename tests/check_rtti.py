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
                    addr_re: str, label: str,
                    expect_methods: bool = False,
                    method_syms: tuple = ()) -> None:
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

    # Vtable->function decoding: the fake vtable carries two exec-pointing
    # slots then a zero terminator, so exactly two method rows must print.
    if expect_methods:
        m = re.search(r"vtable methods: (\d+) slot\(s\) across (\d+) "
                      r"vtable\(s\)", out)
        check(m is not None, f"{label}: missing vtable methods header\n{out}")
        check(int(m.group(1)) >= 2,
              f"{label}: expected >=2 decoded slots, got {m.group(1)}\n{out}")
        # Both slot targets must appear as "-> 0xADDR" rows.
        check(len(re.findall(r"-> 0x[0-9a-fA-F]+", out)) >= 2,
              f"{label}: missing decoded slot targets\n{out}")
        for sym in method_syms:
            check(re.search(rf"-> 0x[0-9a-fA-F]+\s+{re.escape(sym)}\s*$",
                            out, re.M) is not None,
                  f"{label}: missing function attribution {sym!r}\n{out}")

    # --rtti is an inventory mode: no pseudo-C on stdout.
    check(not re.search(r"\b(?:int32_t|void|uint32_t)\s+\w+\s*\(", out),
          f"{label}: pseudo-C leaked into rtti report\n{out}")


def check_hierarchy(out: str, label: str) -> None:
    """Base-class edges: the fixture carries an si edge (B : A) and a vmi
    pair (C : A, C : B); every base pointer resolves to a discovered
    typeinfo object, so all three edges must be proven (no heuristic
    tag)."""
    m = re.search(r"class hierarchy: (\d+) edge\(s\)", out)
    check(m is not None, f"{label}: missing class hierarchy section\n{out}")
    check(int(m.group(1)) == 3,
          f"{label}: expected 3 hierarchy edges, got {m.group(1)}\n{out}")
    for edge in ("B -> A", "C -> A", "C -> B"):
        # Proven edges print as "  <derived> -> <base>" with no suffix;
        # a heuristic edge would carry "  [heuristic]" (and unresolved
        # ones a "(base target 0x..)" note) before end of line.
        pat = re.compile(rf"^  {re.escape(edge)}\s*$", re.M)
        check(pat.search(out) is not None,
              f"{label}: missing proven edge {edge!r}\n{out}")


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
    # ET_REL synthetic layout: .text @ 0x1000 (32 bytes), .rodata @ 0x1020.
    check_inventory(proc.stdout, expect_vtable=True,
                    addr_re=r"0x[0-9a-fA-F]+", label="elf",
                    expect_methods=True, method_syms=("methodA", "methodB"))
    # Proven attribution: .symtab STT_FUNC symbols at the slot targets.
    check(re.search(r"-> 0x00001000\s+methodA\s*$", proc.stdout, re.M)
          is not None,
          f"elf: slot0 not attributed to methodA\n{proc.stdout}")
    check(re.search(r"-> 0x00001004\s+methodB\s*$", proc.stdout, re.M)
          is not None,
          f"elf: slot1 not attributed to methodB\n{proc.stdout}")
    # Spot-check absolute addresses: name "1A" sits at .rodata+0 = 0x1020
    # (.text is 32 bytes: 16B of rets + the 16B ctorA, so .rodata moved
    # from 0x1010 to 0x1020). (The row continues with the encoded
    # spelling in parens.)
    check(re.search(r"^0x00001020\s+itanium\s+scan\s+A\b",
                    proc.stdout, re.M) is not None,
          f"elf: '1A' not at 0x1020\n{proc.stdout}")
    check_hierarchy(proc.stdout, "elf")

    # Per-function this-type attribution: ctorA @ .text+16 = 0x1010
    # stores A's vtable address point (RODATA+OFF_VT_A+4 = 0x10D4)
    # through a0 at offset 0 — the proven vptr-store pattern. Exactly
    # one function may be attributed; methodA/methodB are bare rets.
    m = re.search(r"this-type attribution: (\d+) function\(s\)",
                  proc.stdout)
    check(m is not None,
          f"elf: missing this-type attribution section\n{proc.stdout}")
    check(int(m.group(1)) == 1,
          f"elf: expected 1 this-type attribution, got {m.group(1)}\n"
          f"{proc.stdout}")
    check(re.search(
        r"0x00001010\s+ctorA\s+->\s+A\s+\[vtable 0x000010d4\]",
        proc.stdout) is not None,
        f"elf: ctorA -> A attribution missing/misformed\n{proc.stdout}")
    # Only ctorA may be attributed: the section is the last block of
    # output, so methodA/methodB must not appear after its header.
    tail = proc.stdout.split("this-type attribution", 1)[1]
    check("methodA" not in tail and "methodB" not in tail,
          f"elf: ret-only functions must not be this-type attributed\n"
          f"{proc.stdout}")

    # ---- --image --raw path (native BinaryImage) ----
    proc = run(args.decomp, "--image", "--raw", "0x8000", "--rtti", args.raw)
    check(proc.returncode == 0,
          f"raw --rtti failed rc={proc.returncode}\n{proc.stderr}")
    check_inventory(proc.stdout, expect_vtable=True,
                    addr_re=r"0x[0-9a-fA-F]+", label="raw",
                    expect_methods=True)
    # Raw base 0x8000: "1A" at file offset 0 -> 0x8000.
    check(re.search(r"^0x00008000\s+itanium\s+scan\s+A\b",
                    proc.stdout, re.M) is not None,
          f"raw: '1A' not at 0x8000\n{proc.stdout}")
    # No symbol table on the raw path: both slots decode but stay
    # heuristic/unnamed.
    check("(no function symbol)" in proc.stdout,
          f"raw: unnamed slots not flagged\n{proc.stdout}")
    check(re.search(r"-> 0x00008004", proc.stdout) is not None,
          f"raw: slot1 target 0x8004 missing\n{proc.stdout}")
    check_hierarchy(proc.stdout, "raw")
    # The raw blob carries no code/symbols, so no function can prove a
    # vptr store: the this-type section must be absent entirely.
    check("this-type attribution" not in proc.stdout,
          f"raw: unexpected this-type attribution\n{proc.stdout}")

    # ---- negative: unknown option still rejected / missing file errors ----
    proc = run(args.decomp, "--rtti", "/nonexistent/path.bin")
    check(proc.returncode != 0, "missing input file must fail")

    return 0


if __name__ == "__main__":
    sys.exit(main())
