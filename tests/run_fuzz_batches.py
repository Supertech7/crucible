#!/usr/bin/env python3
"""Run dc_fuzz as several isolated short child-process batches.

Each batch gets its own working directory and seed. A crash in one child cannot
terminate the whole campaign; the wrapper preserves fuzz-current.bin plus the
child logs before reporting the failed batch.
"""

import argparse
import os
import shutil
import subprocess
import sys
import tempfile


def positive_int(text: str) -> int:
    value = int(text, 10)
    if value <= 0:
        raise argparse.ArgumentTypeError("must be positive")
    return value


def tail(text: str, limit: int = 5000) -> str:
    if len(text) <= limit:
        return text
    return "...<truncated>...\n" + text[-limit:]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fuzz", required=True, help="path to dc_fuzz")
    parser.add_argument("--batches", type=positive_int, default=4)
    parser.add_argument("--iterations", type=positive_int, default=100,
                        help="iterations per batch")
    parser.add_argument("--seed", type=int, default=7,
                        help="first seed; batch i uses seed+i")
    parser.add_argument("--max-len", type=positive_int, default=65536)
    parser.add_argument("--corpus-dir", action="append", default=[],
                        help="corpus directory passed through to dc_fuzz")
    parser.add_argument("--artifact-dir", default="fuzz-batch-artifacts",
                        help="where failing mutants/logs are copied")
    args = parser.parse_args()

    failures = []
    artifact_root = os.path.abspath(args.artifact_dir)

    with tempfile.TemporaryDirectory(prefix="dc-fuzz-batches-") as root:
        for batch in range(args.batches):
            seed = args.seed + batch
            workdir = os.path.join(root, f"batch-{batch}")
            os.mkdir(workdir)
            cmd = [
                args.fuzz,
                "--iterations", str(args.iterations),
                "--seed", str(seed),
                "--max-len", str(args.max_len),
            ]
            for corpus in args.corpus_dir:
                cmd.extend(["--corpus-dir", corpus])

            proc = subprocess.run(
                cmd,
                cwd=workdir,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                errors="replace",
            )
            label = f"batch {batch + 1}/{args.batches} seed={seed}"
            if proc.returncode == 0:
                print(f"{label}: ok")
                continue

            os.makedirs(artifact_root, exist_ok=True)
            prefix = os.path.join(artifact_root, f"batch{batch}-seed{seed}")
            mutant = os.path.join(workdir, "fuzz-current.bin")
            preserved = None
            if os.path.exists(mutant):
                preserved = prefix + "-fuzz-current.bin"
                shutil.copy2(mutant, preserved)
            with open(prefix + "-stdout.txt", "w", encoding="utf-8") as f:
                f.write(proc.stdout)
            with open(prefix + "-stderr.txt", "w", encoding="utf-8") as f:
                f.write(proc.stderr)
            failures.append((label, proc.returncode, preserved))
            print(f"{label}: FAILED rc={proc.returncode}")
            if preserved:
                print(f"  mutant: {preserved}")
            print(tail(proc.stderr))

    if failures:
        print("fuzz batch failures:")
        for label, rc, preserved in failures:
            suffix = f" mutant={preserved}" if preserved else ""
            print(f"  {label} rc={rc}{suffix}")
        return 1

    total = args.batches * args.iterations
    print(f"fuzz batch isolation checks passed: {args.batches} batches, "
          f"{total} mutants")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
