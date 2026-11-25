#!/usr/bin/env python3
"""End-to-end check for --reproj/--reproj-info (.reproj project database).

Verifies that --reproj builds a project database (import + auto-analysis)
with nonzero function/item/xref counts, that --reproj-info dumps its
metadata and per-table row counts without needing an ELF, that a second
--reproj run is an idempotent fingerprint-gated no-op, and that pointing
--reproj at a database built from a DIFFERENT image fails cleanly instead
of overwriting analyst work.
"""

import argparse
import os
import subprocess
import sys
import tempfile


def run(decomp: str, *args: str):
    return subprocess.run(
        [decomp, *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def check(cond: bool, msg: str) -> None:
    if not cond:
        sys.stderr.write(msg + "\n")
        raise SystemExit(1)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--decomp", required=True)
    parser.add_argument("--elf", required=True)
    parser.add_argument("--raw", required=True,
                        help="raw.bin fixture (different image for the "
                             "fingerprint-mismatch case)")
    args = parser.parse_args()

    with tempfile.TemporaryDirectory() as td:
        reproj = os.path.join(td, "sample.reproj")

        # 1. Fresh build: import + analysis, summary on stdout.
        b1 = run(args.decomp, args.elf, "--reproj", reproj)
        check(b1.returncode == 0,
              f"--reproj build failed: {b1.stderr.decode()}")
        out1 = b1.stdout.decode()
        check("reproj:" in out1, "build summary missing 'reproj:' header")
        check("functions_written=" in out1,
              "build summary missing analysis counters")
        check("xrefs=" in out1, "build summary missing xref count")
        check("tables:" in out1, "build summary missing table counts")
        check(b"functions: 0" not in b1.stdout,
              "no functions were analyzed")

        # 2. --reproj-info: standalone (no ELF positional), metadata +
        #    per-table counts.
        i1 = run(args.decomp, "--reproj-info", reproj)
        check(i1.returncode == 0,
              f"--reproj-info failed: {i1.stderr.decode()}")
        info1 = i1.stdout.decode()
        for needle in ("image_sha256", "schema_version", "tables:",
                       "functions:", "items:", "symbols:", "xrefs:"):
            check(needle in info1,
                  f"--reproj-info output missing '{needle}'")

        # 3. Idempotent reopen: matching fingerprint -> skip re-import and
        #    analysis, exit 0, database contents unchanged.
        b2 = run(args.decomp, args.elf, "--reproj", reproj)
        check(b2.returncode == 0,
              f"second --reproj failed: {b2.stderr.decode()}")
        check(b"skipping re-import" in b2.stderr + b2.stdout,
              "second --reproj did not report the fingerprint skip")
        check(b"nothing to do" in b2.stderr + b2.stdout,
              "second --reproj did not skip analysis")
        i2 = run(args.decomp, "--reproj-info", reproj)
        check(i2.returncode == 0, "--reproj-info after rebuild failed")
        check(i2.stdout == i1.stdout,
              "--reproj-info output changed across an idempotent rebuild")

        # 4. Fingerprint mismatch: the same .reproj pointed at a different
        #    image (the flat raw.bin) must fail cleanly, not overwrite.
        m = run(args.decomp, "--raw", "0x1000", "--reproj", reproj,
                args.raw)
        check(m.returncode != 0,
              "fingerprint-mismatched --reproj was accepted")
        check(b"different image" in m.stderr,
              "mismatch error does not mention the image difference")

        # 5. --reproj-info on a missing file fails cleanly.
        missing = run(args.decomp, "--reproj-info",
                      os.path.join(td, "nope.reproj"))
        check(missing.returncode != 0,
              "--reproj-info on a missing file was accepted")

    print("reproj: build/info/idempotent/mismatch checks OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
