#!/usr/bin/env python3
"""End-to-end check for --jobs parallel builds."""

import argparse
import subprocess
import sys


def run(decomp: str, elf: str, *extra: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [decomp, *extra, "--all", elf],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--decomp", required=True)
    parser.add_argument("--elf", required=True)
    args = parser.parse_args()

    sequential = run(args.decomp, args.elf)
    parallel = run(args.decomp, args.elf, "--jobs", "4")
    auto_jobs = run(args.decomp, args.elf, "--jobs", "0")
    for label, proc in (("sequential", sequential), ("parallel", parallel), ("auto", auto_jobs)):
        if proc.returncode != 0:
            sys.stderr.write(proc.stderr)
            return proc.returncode
    if sequential.stdout != parallel.stdout:
        print("--jobs changed --all output", file=sys.stderr)
        return 1
    if sequential.stdout != auto_jobs.stdout:
        print("--jobs 0 changed --all output", file=sys.stderr)
        return 1
    if "int32_t add(int32_t a0, int32_t a1) {" not in parallel.stdout:
        print("missing add prototype/body in parallel output", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
