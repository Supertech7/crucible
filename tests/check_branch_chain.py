#!/usr/bin/env python3
"""Regression check for long chains of conditional return blocks."""

import argparse
import os
import struct
import subprocess
import sys
import tempfile


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--decomp", required=True)
    parser.add_argument("--count", type=int, default=600)
    args = parser.parse_args()

    # cmp rdi, i+1 ; jne +6 ; mov eax, 1000+7*i ; ret   (x count)
    # xor eax, eax ; ret
    blob = b""
    for i in range(args.count):
        blob += bytes.fromhex("4881ff") + struct.pack("<I", i + 1)
        blob += bytes.fromhex("7506b8") + struct.pack("<I", 1000 + 7 * i)
        blob += bytes.fromhex("c3")
    blob += bytes.fromhex("31c0c3")

    with tempfile.TemporaryDirectory() as td:
        raw = os.path.join(td, "branch-chain.bin")
        with open(raw, "wb") as f:
            f.write(blob)
        r = subprocess.run(
            [args.decomp, "--image", "--raw", "0x1000", "--arch", "x64",
             raw, "--func", "0x1000"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    out = r.stdout.decode(errors="replace")
    if r.returncode != 0:
        sys.stderr.write(
            f"branch-chain decompile failed: rc={r.returncode} "
            f"err={r.stderr.decode(errors='replace')}\n")
        return 1
    # The printer switches to hex for larger constants.
    missing = [i for i in range(args.count)
               if f"return {1000 + 7 * i};" not in out
               and f"return {hex(1000 + 7 * i)};" not in out]
    if missing:
        sys.stderr.write(
            f"branch-chain lost {len(missing)} returns, first index "
            f"{missing[0]}\n")
        return 1

    print("branch-chain regression checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
