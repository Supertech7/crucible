#!/usr/bin/env python3
"""End-to-end check for --with-callees --output FILE."""

import argparse
import pathlib
import subprocess
import sys
import tempfile


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--decomp", required=True)
    parser.add_argument("--elf", required=True)
    parser.add_argument("--func", default="main")
    args = parser.parse_args()

    with tempfile.TemporaryDirectory() as tmp:
        out_path = pathlib.Path(tmp) / "recursive.c"
        proc = subprocess.run(
            [
                args.decomp,
                "--func",
                args.func,
                "--with-callees",
                "--output",
                str(out_path),
                args.elf,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        if proc.returncode != 0:
            sys.stderr.write(proc.stderr)
            return proc.returncode
        text = out_path.read_text()

    required = [
        "int32_t main(void) {",
        "return add(2, 3);",
        "int32_t add(int32_t a0, int32_t a1) {",
        "return a0 + a1;",
    ]
    missing = [item for item in required if item not in text]
    if missing:
        print("missing expected output:", file=sys.stderr)
        for item in missing:
            print(f"  {item}", file=sys.stderr)
        print(text, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
