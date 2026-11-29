#!/usr/bin/env python3
"""Check --reproj-search FILE PAT / --search-range START END.

Builds a throwaway .reproj from the fixture ELF, then verifies that the
--search pattern kinds (bytes/str/imm/mn/re) work over the database's
stored segment bytes, that --search-range restricts hits, and that the
error paths (missing db, bad pattern, ELF positional, orphan
--search-range) are rejected.
"""

import argparse
import os
import subprocess
import sys
import tempfile


def run(decomp, *args):
    return subprocess.run(
        [decomp, *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def check(cond, msg):
    if not cond:
        sys.stderr.write(msg + "\n")
        sys.exit(1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--decomp", required=True)
    ap.add_argument("--elf", required=True)
    args = ap.parse_args()

    with tempfile.TemporaryDirectory() as td:
        reproj = os.path.join(td, "sample.reproj")
        b = run(args.decomp, args.elf, "--reproj", reproj)
        check(b.returncode == 0,
              "--reproj build failed: " + b.stderr.decode())

        # bytes: bare hex and bytes: prefix forms hit the add insn.
        for pat in ("33 05 b5 00", "bytes:33 05 ?? 00"):
            r = run(args.decomp, "--reproj-search", reproj, pat)
            check(r.returncode == 0 and b"0x00001000: 33 05 b5 00" in r.stdout,
                  f"--reproj-search {pat!r} missed the .text hit:\n"
                  + r.stdout.decode())

        # str: finds the .rodata string.
        r = run(args.decomp, "--reproj-search", reproj, "str:Decompile")
        check(r.returncode == 0 and b"0x00003020" in r.stdout,
              "--reproj-search str: missed the string:\n"
              + r.stdout.decode())

        # mn: exact vs prefix.
        r = run(args.decomp, "--reproj-search", reproj, "mn:add")
        check(r.returncode == 0 and b"0x00001000: add a0, a0, a1" in r.stdout,
              "--reproj-search mn:add missed add:\n" + r.stdout.decode())
        check(b"addi" not in r.stdout,
              "mn:add (exact) matched addi in db mode")
        r = run(args.decomp, "--reproj-search", reproj, "mn:add*")
        check(r.returncode == 0 and b"0x00001018: addi" in r.stdout,
              "--reproj-search mn:add* missed addi")

        # imm: decimal + RVC coverage (c_addi16sp at 0x11b4).
        r = run(args.decomp, "--reproj-search", reproj, "imm:2")
        check(r.returncode == 0 and b"0x00001040: addi a0, zero, 2" in r.stdout,
              "--reproj-search imm:2 missed addi:\n" + r.stdout.decode())
        r = run(args.decomp, "--reproj-search", reproj, "imm:-16")
        check(r.returncode == 0 and b"0x000011b4" in r.stdout,
              "--reproj-search imm:-16 missed the RVC insn")

        # re: over disassembly text.
        r = run(args.decomp, "--reproj-search", reproj,
                r"re:lw \w+, \d+\(sp\)")
        check(r.returncode == 0 and b"0x0000104c: lw ra, 12(sp)" in r.stdout,
              "--reproj-search re: missed lw(sp)")

        # --search-range: [0x1000,0x1010) keeps only the add hit;
        # a range over .rodata yields nothing for insn kinds.
        r = run(args.decomp, "--reproj-search", reproj, "mn:add",
                "--search-range", "0x1000", "0x1010")
        check(r.returncode == 0 and b"0x00001000" in r.stdout
              and b"0x00001024" not in r.stdout,
              "--search-range did not restrict hits:\n" + r.stdout.decode())
        r = run(args.decomp, "--reproj-search", reproj, "mn:add",
                "--search-range", "0x3000", "0x3100")
        check(r.returncode == 0 and not r.stdout.strip(),
              "--search-range over non-exec produced insn hits")
        r = run(args.decomp, "--reproj-search", reproj,
                "str:Decompile", "--search-range", "0x3000", "0x3021")
        check(r.returncode == 0 and not r.stdout.strip(),
              "--search-range clipped a str: hit that should fit")
        r = run(args.decomp, "--reproj-search", reproj,
                "str:Decompile", "--search-range", "0x3010", "0x3030")
        check(r.returncode == 0 and b"0x00003020" in r.stdout,
              "--search-range rejected a str: hit inside the range")

        # Error paths.
        r = run(args.decomp, "--reproj-search",
                os.path.join(td, "nope.reproj"), "mn:add")
        check(r.returncode != 0, "missing db accepted")
        for bad in ("re:[", "foo:bar", "imm:xyz", "str:"):
            r = run(args.decomp, "--reproj-search", reproj, bad)
            check(r.returncode == 2,
                  f"--reproj-search accepted bad pattern {bad!r}")
        r = run(args.decomp, args.elf, "--reproj-search", reproj, "mn:add")
        check(r.returncode != 0, "ELF positional accepted")
        r = run(args.decomp, "--search-range", "0x1000", "0x2000")
        check(r.returncode != 0, "orphan --search-range accepted")
        r = run(args.decomp, "--reproj-search", reproj, "mn:add",
                "--search-range", "0x2000", "0x1000")
        check(r.returncode != 0, "inverted --search-range accepted")

    print("check_search_db: ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
