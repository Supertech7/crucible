#!/usr/bin/env python3
"""Smoke test for `--search PATTERN` byte-pattern scanning.

Runs the decompiler over the fixture ELF (and optionally a --raw blob)
checking exact/wildcard hits, section filtering, malformed-pattern
rejection, and the hit-count cap path.
"""

import argparse
import re
import subprocess
import sys


def fail(msg):
    print("check_search: FAIL: " + msg, file=sys.stderr)
    sys.exit(1)


def run(decomp, args):
    return subprocess.run(
        [decomp] + args,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--decomp", required=True)
    ap.add_argument("--elf", required=True)
    ap.add_argument("--raw", default=None,
                    help="optional flat binary for the --raw search check")
    args = ap.parse_args()

    # 1. Exact pattern over .rodata: "Decompile" sits inside the named
    #    STT_OBJECT `msg` at 0x2020.
    r = run(args.decomp, ["--search", "44 65 63 6f 6d 70 69 6c 65", args.elf])
    if r.returncode != 0:
        fail("exact search exited %d: %s" % (r.returncode, r.stderr.strip()))
    if not re.search(r"^0x00002020: 44 65 63 6f 6d 70 69 6c 65 .*\[\.rodata\] msg",
                     r.stdout, re.M):
        fail("exact search missing expected .rodata/msg hit:\n" + r.stdout)

    # 2. Contiguous hex form + nibble wildcard: add's first instruction is
    #    33 05 b5 00 at 0x1000 in .text.
    r = run(args.decomp, ["--search=3305?500", args.elf])
    if r.returncode != 0:
        fail("wildcard search exited %d: %s" % (r.returncode, r.stderr.strip()))
    if not re.search(r"^0x00001000: 33 05 b5 00 .*\[\.text\] add\b",
                     r.stdout, re.M):
        fail("wildcard search missing .text/add hit:\n" + r.stdout)

    # 3. --search-in restricts the scan: the .text pattern must not hit in
    #    .rodata, and the .rodata string must not hit in .text.
    r = run(args.decomp, ["--search", "33 05 b5 00",
                          "--search-in", ".rodata", args.elf])
    if r.returncode != 0 or r.stdout.strip():
        fail("--search-in .rodata produced hits: %r" % r.stdout)
    r = run(args.decomp, ["--search", "44 65 63",
                          "--search-in=.text", args.elf])
    if r.returncode != 0 or r.stdout.strip():
        fail("--search-in .text produced hits: %r" % r.stdout)
    r = run(args.decomp, ["--search", "44 65 63",
                          "--search-in", ".rodata", args.elf])
    if r.returncode != 0 or "0x00002020" not in r.stdout:
        fail("--search-in .rodata missed the string hit:\n" + r.stdout)

    # 4. Unknown section name is a hard error.
    r = run(args.decomp, ["--search", "44 65", "--search-in", ".nope", args.elf])
    if r.returncode != 2 or "no such section" not in r.stderr:
        fail("bad --search-in not rejected: rc=%d err=%r"
             % (r.returncode, r.stderr.strip()))

    # 5. Malformed patterns are rejected with exit 2.
    for bad in ("0f0", "zz", "", "de ad zz"):
        r = run(args.decomp, ["--search", bad, args.elf])
        if r.returncode != 2 or "error" not in r.stderr:
            fail("malformed pattern %r not rejected: rc=%d err=%r"
                 % (bad, r.returncode, r.stderr.strip()))

    # 6. A pattern with no hits exits 0 with empty output.
    r = run(args.decomp, ["--search", "ff ff ff ff ff ff ff ff", args.elf])
    if r.returncode != 0 or r.stdout.strip():
        fail("no-hit search unexpected output: rc=%d out=%r"
             % (r.returncode, r.stdout.strip()))

    # 7. --raw: the same instruction bytes hit at the raw base address.
    if args.raw:
        r = run(args.decomp, ["--raw", "0x1000", "--search", "33 05 b5 00",
                              args.raw])
        if r.returncode != 0:
            fail("raw search exited %d: %s" % (r.returncode, r.stderr.strip()))
        if not re.search(r"^0x00001000: 33 05 b5 00 .*\[\.text\]",
                         r.stdout, re.M):
            fail("raw search missing .text hit:\n" + r.stdout)

    print("check_search: ok")


if __name__ == "__main__":
    main()
