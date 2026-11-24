#!/usr/bin/env python3
"""End-to-end check for --depth with --with-callees."""

import argparse
import subprocess
import sys


def run(decomp: str, elf: str, depth: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [decomp, "--func", "main", "--with-callees", "--depth", depth, elf],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--decomp", required=True)
    parser.add_argument("--elf", required=True)
    args = parser.parse_args()

    shallow = run(args.decomp, args.elf, "0")
    direct = run(args.decomp, args.elf, "1")
    for label, proc in (("depth0", shallow), ("depth1", direct)):
        if proc.returncode != 0:
            sys.stderr.write(proc.stderr)
            return proc.returncode

    if "int32_t main(void) {" not in shallow.stdout:
        print("depth0 missing main body", file=sys.stderr)
        return 1
    if "return add(2, 3);" not in shallow.stdout:
        print("depth0 missing main call", file=sys.stderr)
        return 1
    if "int32_t add(int32_t a0, int32_t a1) {" in shallow.stdout:
        print("depth0 unexpectedly emitted add body", file=sys.stderr)
        return 1
    if "return a0 + a1;" in shallow.stdout:
        print("depth0 unexpectedly emitted add body", file=sys.stderr)
        return 1

    if "int32_t add(int32_t a0, int32_t a1) {" not in direct.stdout:
        print("depth1 missing add body", file=sys.stderr)
        return 1
    if "return a0 + a1;" not in direct.stdout:
        print("depth1 missing add body", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
