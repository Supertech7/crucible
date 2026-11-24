#!/usr/bin/env python3
"""End-to-end check for --stats."""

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
        [
            args.decomp,
            "--stats",
            "--func",
            "main",
            "--with-callees",
            args.elf,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr)
        return proc.returncode

    if "int32_t main(void) {" not in proc.stdout:
        print("missing pseudo-C on stdout", file=sys.stderr)
        print(proc.stdout, file=sys.stderr)
        return 1
    if "stats:" in proc.stdout:
        print("stats leaked into pseudo-C stdout", file=sys.stderr)
        return 1

    checks = {
        "functions=2": r"stats: functions=2\b",
        "blocks": r"stats: functions=2 blocks=\d+",
        "calls": r"calls=\d+",
        "indirect_calls": r"indirect_calls=\d+",
        "elapsed_ms": r"elapsed_ms=\d+\.\d",
    }
    for name, pattern in checks.items():
        if not re.search(pattern, proc.stderr):
            print(f"missing stats field: {name}", file=sys.stderr)
            print(proc.stderr, file=sys.stderr)
            return 1
    if not re.search(r"calls=[1-9]\d*", proc.stderr):
        print("expected at least one call in recursive main+add stats", file=sys.stderr)
        print(proc.stderr, file=sys.stderr)
        return 1

    icall = subprocess.run(
        [args.decomp, "--stats", "--func", "icall", args.elf],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if icall.returncode != 0:
        sys.stderr.write(icall.stderr)
        return icall.returncode
    if not re.search(r"functions=1\b", icall.stderr) or not re.search(
        r"\bcalls=1\b", icall.stderr
    ) or not re.search(r"\bindirect_calls=1\b", icall.stderr):
        print("expected icall stats functions=1 calls=1 indirect_calls=1", file=sys.stderr)
        print(icall.stderr, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
