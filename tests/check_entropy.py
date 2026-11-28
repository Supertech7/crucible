#!/usr/bin/env python3
"""End-to-end check for --entropy."""

import argparse
import re
import subprocess
import sys


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--decomp", required=True)
    parser.add_argument("--elf", required=True)
    args = parser.parse_args()

    proc = subprocess.run(
        [args.decomp, "--entropy", args.elf],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr)
        return proc.returncode

    out = proc.stdout
    # Report header carries the effective scan parameters.
    if not re.search(r"entropy: \(window=\d+, step=\d+, threshold=\d+\.\d\d\)", out):
        print("missing entropy report header", file=sys.stderr)
        print(out, file=sys.stderr)
        return 1
    # Either the clean line or at least one region row must follow.
    if "no packed regions" not in out and "packed region(s)" not in out:
        print("missing entropy verdict", file=sys.stderr)
        print(out, file=sys.stderr)
        return 1
    # --entropy is a report mode: no pseudo-C may leak to stdout.
    if re.search(r"\b(?:int32_t|void|uint32_t)\s+\w+\s*\(", out):
        print("pseudo-C leaked into entropy report", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
