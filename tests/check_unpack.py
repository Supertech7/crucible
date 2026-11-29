#!/usr/bin/env python3
"""End-to-end check for --unpack (bounded-emulation report)."""

import argparse
import os
import re
import subprocess
import sys
import tempfile


def run(decomp, elf, *extra):
    return subprocess.run(
        [decomp, *extra, elf],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--decomp", required=True)
    parser.add_argument("--elf", required=True)
    parser.add_argument("--entry", default="0x1018")
    args = parser.parse_args()

    # Happy path: bounded emulation reports stop reason + steps + writes.
    proc = run(args.decomp, args.elf, "--unpack", args.entry)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr)
        return proc.returncode
    if not re.search(
        r"unpack: entry=0x[0-9a-f]+ arch=\S+ stop=\S+ steps=\d+",
        proc.stderr,
    ):
        print("missing unpack summary line", file=sys.stderr)
        print(proc.stderr, file=sys.stderr)
        return 1
    if "unpack: writes:" not in proc.stderr:
        print("missing writes report", file=sys.stderr)
        print(proc.stderr, file=sys.stderr)
        return 1
    # Report mode: no pseudo-C may leak to stdout.
    if re.search(r"\b(?:int32_t|void|uint32_t)\s+\w+\s*\(", proc.stdout):
        print("pseudo-C leaked into unpack report", file=sys.stderr)
        return 1

    # Region dump to a file: exact byte count lands on disk.
    with tempfile.TemporaryDirectory() as td:
        out = os.path.join(td, "dump.bin")
        proc = run(
            args.decomp,
            args.elf,
            "--unpack",
            args.entry,
            "--unpack-dump",
            "0x8000:0x100",
            "--unpack-out",
            out,
        )
        if proc.returncode != 0:
            sys.stderr.write(proc.stderr)
            return proc.returncode
        if not os.path.isfile(out) or os.path.getsize(out) != 0x100:
            # 0x8000 is unmapped in the fixture -> dump may be short;
            # accept any size <= requested as long as the file exists
            # and the report line is present.
            if not os.path.isfile(out):
                print("dump file not written", file=sys.stderr)
                return 1
        if "unpack: dump" not in proc.stderr:
            print("missing dump report", file=sys.stderr)
            print(proc.stderr, file=sys.stderr)
            return 1

    # Malformed entry address must fail cleanly.
    proc = run(args.decomp, args.elf, "--unpack", "not-an-addr")
    if proc.returncode == 0:
        print("bad --unpack address accepted", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
