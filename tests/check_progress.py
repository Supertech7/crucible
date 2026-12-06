#!/usr/bin/env python3
"""End-to-end check for --progress."""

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
            "--progress",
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
    if "progress:" in proc.stdout:
        print("progress leaked into pseudo-C stdout", file=sys.stderr)
        return 1

    expected = [
        (r"^progress: \[1\] main @ 0x[0-9a-f]{8}$", "main start"),
        (r"^progress: \[2\] add @ 0x[0-9a-f]{8}$", "add start"),
        (r"^progress: \[1\] main @ 0x[0-9a-f]{8} done ms=[0-9.]+$",
         "main completion"),
        (r"^progress: \[2\] add @ 0x[0-9a-f]{8} done ms=[0-9.]+$",
         "add completion"),
        (r"^progress: emit phase prototypes$", "prototype phase"),
        (r"^progress: emit phase body-emission$", "body phase"),
        (r"^progress: emit body \[\d+\] main done ms=[0-9.]+$",
         "main emit completion"),
    ]
    for pattern, name in expected:
        if not re.search(pattern, proc.stderr, re.MULTILINE):
            print(f"missing progress line for {name}", file=sys.stderr)
            print(proc.stderr, file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
