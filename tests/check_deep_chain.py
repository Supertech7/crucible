#!/usr/bin/env python3
"""Regression check for deeply nested self-referential load chains."""

import argparse
import os
import struct
import subprocess
import sys
import tempfile


def run(decomp: str, *args: str) -> subprocess.CompletedProcess:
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
    parser.add_argument("--count", type=int, default=23)
    args = parser.parse_args()

    # lb t1, 48(t1): imm=48, rs1=t1, funct3=LB, rd=t1, opcode=LOAD.
    lb_t1_48_t1 = (48 << 20) | (6 << 15) | (0 << 12) | (6 << 7) | 0x03
    blob = struct.pack("<I", lb_t1_48_t1) * args.count

    with tempfile.TemporaryDirectory() as td:
        raw = os.path.join(td, "deep-lb-chain.bin")
        with open(raw, "wb") as f:
            f.write(blob)

        legacy = run(args.decomp, "--raw", "0x1000", "--dump-ir", raw)
        check(
            legacy.returncode == 0,
            "legacy raw deep-chain decompile failed: "
            f"rc={legacy.returncode} err={legacy.stderr.decode(errors='replace')}",
        )
        legacy_out = legacy.stdout.decode(errors="replace")
        check(
            "function sub_1000" in legacy_out and "term: return" in legacy_out,
            "legacy raw deep-chain IR output missing:\n" + legacy_out,
        )

        image = run(args.decomp, "--image", "--raw", "0x1000", "--arch", "rv64", raw)
        check(
            image.returncode == 0,
            "image rv64 deep-chain decompile failed: "
            f"rc={image.returncode} err={image.stderr.decode(errors='replace')}",
        )
        image_out = image.stdout.decode(errors="replace")
        check(
            "void sub_1000(void)" in image_out,
            "image rv64 deep-chain output missing:\n" + image_out,
        )
        load_count = image_out.count("*(int8_t")
        check(
            load_count == args.count,
            "image rv64 deep-chain lost load steps: "
            f"expected {args.count}, got {load_count}\n" + image_out,
        )

    print("deep-chain regression checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
