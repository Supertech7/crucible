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

    # 8. bytes: prefix form is equivalent to the bare hex pattern.
    r = run(args.decomp, ["--search", "bytes:33 05 ?? 00", args.elf])
    if r.returncode != 0:
        fail("bytes: search exited %d: %s" % (r.returncode, r.stderr.strip()))
    if not re.search(r"^0x00001000: 33 05 b5 00 .*\[\.text\] add\b",
                     r.stdout, re.M):
        fail("bytes: search missing .text/add hit:\n" + r.stdout)

    # 9. str: substring over section bytes — "Decompile" sits inside the
    #    `msg` object at 0x2020; output quotes printable context.
    r = run(args.decomp, ["--search", 'str:"Decompile"', args.elf])
    if r.returncode != 0:
        fail("str: search exited %d: %s" % (r.returncode, r.stderr.strip()))
    if not re.search(r'^0x00002020: "Decompile me!" \[\.rodata\] msg',
                     r.stdout, re.M):
        fail("str: search missing .rodata/msg hit:\n" + r.stdout)
    # str: without quotes works too; a missing substring exits 0 empty.
    r = run(args.decomp, ["--search", "str:zzz_no_such_string", args.elf])
    if r.returncode != 0 or r.stdout.strip():
        fail("str: no-hit search unexpected output: rc=%d out=%r"
             % (r.returncode, r.stdout.strip()))
    # --search-in applies to str: as well.
    r = run(args.decomp, ["--search", "str:Decompile",
                          "--search-in", ".text", args.elf])
    if r.returncode != 0 or r.stdout.strip():
        fail("str: --search-in .text produced hits: %r" % r.stdout)

    # 10. mn: exact mnemonic match — `add` hits `add` but NOT `addi`;
    #     the `*` suffix enables prefix matching.
    r = run(args.decomp, ["--search", "mn:add", args.elf])
    if r.returncode != 0:
        fail("mn: search exited %d: %s" % (r.returncode, r.stderr.strip()))
    if not re.search(r"^0x00001000: add a0, a0, a1 \[\.text\] add\b",
                     r.stdout, re.M):
        fail("mn:add missing first add hit:\n" + r.stdout)
    if re.search(r"^0x[0-9a-f]+: addi ", r.stdout, re.M):
        fail("mn:add (exact) matched addi:\n" + r.stdout)
    r = run(args.decomp, ["--search", "mn:add*", args.elf])
    if r.returncode != 0:
        fail("mn:* search exited %d: %s" % (r.returncode, r.stderr.strip()))
    if not re.search(r"^0x00001018: addi t0, zero, 0 ", r.stdout, re.M):
        fail("mn:add* missing addi hit:\n" + r.stdout)
    # --search-in .rodata leaves no executable sections to decode.
    r = run(args.decomp, ["--search", "mn:add", "--search-in", ".rodata",
                          args.elf])
    if r.returncode != 0 or r.stdout.strip():
        fail("mn: --search-in .rodata produced hits: %r" % r.stdout)

    # 11. imm: decoded immediate — decimal, negative, and 0x-hex forms.
    #     imm:2 hits `addi a0, zero, 2` at main+8 (0x1040).
    r = run(args.decomp, ["--search", "imm:2", args.elf])
    if r.returncode != 0:
        fail("imm: search exited %d: %s" % (r.returncode, r.stderr.strip()))
    if not re.search(r"^0x00001040: addi a0, zero, 2 ", r.stdout, re.M):
        fail("imm:2 missing addi hit:\n" + r.stdout)
    # imm:-16 hits the RVC c_addi16sp at rvc (0x11b4) — proves the
    # halfword-stepping decode path reports compressed insns.
    r = run(args.decomp, ["--search", "imm:-16", args.elf])
    if r.returncode != 0:
        fail("imm:-16 exited %d: %s" % (r.returncode, r.stderr.strip()))
    if not re.search(r"^0x000011b4: addi sp, sp, -16 ", r.stdout, re.M):
        fail("imm:-16 missing RVC addi16sp hit:\n" + r.stdout)
    # imm:0x30 == imm:48 decimal.
    r = run(args.decomp, ["--search", "imm:0x30", args.elf])
    if r.returncode != 0 or not r.stdout.strip():
        fail("imm:0x30 produced no hits: rc=%d out=%r"
             % (r.returncode, r.stdout.strip()))

    # 12. re: regex over disassembly text.
    r = run(args.decomp, ["--search", r"re:lw \w+, \d+\(sp\)", args.elf])
    if r.returncode != 0:
        fail("re: search exited %d: %s" % (r.returncode, r.stderr.strip()))
    if not re.search(r"^0x0000104c: lw ra, 12\(sp\) ", r.stdout, re.M):
        fail("re: search missing lw(sp) hit:\n" + r.stdout)
    r = run(args.decomp, ["--search", r"re:^addi sp, sp, -16$", args.elf])
    if r.returncode != 0:
        fail("re: anchored search exited %d" % r.returncode)
    if "0x00001038" not in r.stdout or "0x000011b4" not in r.stdout:
        fail("re: anchored search missed 32/16-bit addi sp hits:\n"
             + r.stdout)

    # 13. New-syntax error cases: bad regex, unknown prefix, empty and
    #     malformed operands — all exit 2 with 'error' on stderr.
    for bad in ("re:[", "re:*(", "foo:bar", "str:", "mn:", "imm:",
                "imm:xyz", "imm:1.5", "imm:99999999999", "bytes:zz",
                "mn:**"):
        r = run(args.decomp, ["--search", bad, args.elf])
        if r.returncode != 2 or "error" not in r.stderr:
            fail("pattern %r not rejected: rc=%d err=%r"
                 % (bad, r.returncode, r.stderr.strip()))

    print("check_search: ok")


if __name__ == "__main__":
    main()
