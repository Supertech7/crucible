#!/usr/bin/env python3
"""CLI checks for --sig-build FILE / --sig-build-binary.

Builds a signature corpus from sample.elf in both formats (text "DCSG 1"
and binary "DCSG"), verifies the headers and entries, then feeds each
corpus back via --sig against stripped.elf: identical code at identical
addresses means self-matches score 1.0 and the corpus's real symbol
names land on the sub_<hex> fallbacks (sum_to @ 0x1018 — 'add' itself
is under the 4-token signature floor and is skipped by the builder).
"""

import subprocess
import sys
import tempfile
from pathlib import Path


def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def run(decomp, args, expect_rc=0):
    proc = subprocess.run(
        [str(decomp), *args], capture_output=True, text=True)
    if proc.returncode != expect_rc:
        fail(f"rc={proc.returncode} (want {expect_rc}) for {args}\n"
             f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
    return proc


def check_text_corpus(corpus):
    lines = corpus.read_text().splitlines()
    if not lines or lines[0] != "DCSG 1":
        fail(f"text corpus missing 'DCSG 1' header: {lines[:1]}")
    sig_lines = [l for l in lines[1:] if l.startswith("sig ")]
    if not sig_lines:
        fail("text corpus has no 'sig ' entries")
    if not any(" sum_to " in l for l in sig_lines):
        fail("text corpus has no signature for 'sum_to'")


def check_self_match(decomp, stripped, corpus):
    # Corpus built from sample.elf; stripped.elf is the same code with
    # synthesized sub_<hex> names, so every function self-matches at
    # score 1.0 and the corpus names (sum_to, ...) replace the fallbacks.
    proc = run(decomp, ["--sig", str(corpus), "--func", "0x1018",
                        str(stripped)])
    if "sig: sum_to @ 0x00001018 score=1.00" not in proc.stderr:
        fail("self-match did not report sum_to @ 0x1018 score=1.00\n"
             f"stderr:\n{proc.stderr}")
    if "sum_to(" not in proc.stdout:
        fail("matched name 'sum_to' did not reach the emitted C\n"
             f"stdout:\n{proc.stdout[:2000]}")


def main():
    if len(sys.argv) != 5:
        fail("usage: check_sigbuild.py --decomp PATH --elf PATH")
    decomp = Path(sys.argv[sys.argv.index("--decomp") + 1])
    elf = Path(sys.argv[sys.argv.index("--elf") + 1])
    stripped = elf.with_name("stripped.elf")
    if not stripped.exists():
        fail(f"stripped fixture missing: {stripped}")

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)

        # --sig-build with --list: corpus export runs before the
        # inventory early-return, so no decompile is needed.
        corpus = tmp / "corpus.dcs"
        proc = run(decomp, ["--sig-build", str(corpus), "--list",
                            str(elf)])
        if "sig-build:" not in proc.stderr:
            fail("--sig-build printed no summary on stderr\n"
                 f"stderr:\n{proc.stderr}")
        if not corpus.exists():
            fail("--sig-build did not write the corpus file")
        check_text_corpus(corpus)

        # --func must NOT narrow the corpus: rebuilding while selecting
        # one function must produce the identical file.
        one = tmp / "one.dcs"
        run(decomp, ["--sig-build", str(one), "--func", "add",
                     str(elf)])
        if one.read_text() != corpus.read_text():
            fail("--func narrowed the --sig-build corpus")

        # Self-match: feed the text corpus back through --sig on the
        # stripped twin; identical code scores 1.0 and names apply.
        check_self_match(decomp, stripped, corpus)

        # Binary format: same corpus, DCSG magic, same self-match.
        bin_corpus = tmp / "corpus.dcsb"
        proc = run(decomp, ["--sig-build", str(bin_corpus),
                            "--sig-build-binary", "--list", str(elf)])
        if "sig-build:" not in proc.stderr:
            fail("--sig-build-binary printed no summary on stderr")
        if bin_corpus.read_bytes()[:4] != b"DCSG":
            fail("binary corpus missing 'DCSG' magic")
        check_self_match(decomp, stripped, bin_corpus)

        # Unwritable path is a hard error, not a warning.
        bad = tmp / "no-such-dir" / "x.dcs"
        proc = subprocess.run(
            [str(decomp), "--sig-build", str(bad), "--list", str(elf)],
            capture_output=True, text=True)
        if proc.returncode == 0:
            fail("--sig-build to an unwritable path should fail")
        if "error:" not in proc.stderr:
            fail("unwritable --sig-build path printed no error")

    print("check_sigbuild: OK")


if __name__ == "__main__":
    main()
