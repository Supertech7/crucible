#!/usr/bin/env python3
"""End-to-end check for call-graph query modes."""

import argparse
import subprocess
import sys


def run(decomp: str, elf: str, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [decomp, *args, elf],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def check(proc: subprocess.CompletedProcess[str], rc: int, needles: list[str]) -> bool:
    if proc.returncode != rc:
        sys.stderr.write(proc.stdout)
        sys.stderr.write(proc.stderr)
        print(f"expected exit {rc}, got {proc.returncode}", file=sys.stderr)
        return False
    for needle in needles:
        if needle not in proc.stdout:
            sys.stderr.write(proc.stdout)
            print(f"missing expected output: {needle}", file=sys.stderr)
            return False
    return True


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--decomp", required=True)
    parser.add_argument("--elf", required=True)
    args = parser.parse_args()

    callees = run(args.decomp, args.elf, "--list-callees", "--func", "main")
    if not check(
        callees,
        0,
        ["main -> add  # 0x00001038 -> 0x00001000"],
    ):
        return 1

    callers = run(args.decomp, args.elf, "--list-callers", "--func", "add")
    if not check(
        callers,
        0,
        [
            "main -> add  # 0x00001038 -> 0x00001000",
            "tail -> add",
            "keepslot -> add",
        ],
    ):
        return 1

    icall = run(args.decomp, args.elf, "--list-callees", "--func", "icall")
    if not check(
        icall,
        0,
        ["icall -> ?indirect?  # 0x000015d2 -> 0x80000000"],
    ):
        return 1

    # ipcall's callee register holds a provably constant &max, so the
    # indirect jalr resolves to a direct edge.
    ipcall = run(args.decomp, args.elf, "--list-callees", "--func", "ipcall")
    if not check(
        ipcall,
        0,
        ["ipcall -> max  # 0x00001706 -> 0x00001008"],
    ):
        return 1

    # tabcall loads its callee through a mask-bounded (`a & 3`) function
    # pointer table: all four .rodata slots are provable targets, so the
    # call reports real edges to every entry — no ?indirect? node.
    tabcall = run(args.decomp, args.elf, "--list-callees", "--func", "tabcall")
    if not check(
        tabcall,
        0,
        [
            "tabcall -> add  # 0x00001bc6 -> 0x00001000",
            "tabcall -> max  # 0x00001bc6 -> 0x00001008",
            "tabcall -> sum_to  # 0x00001bc6 -> 0x00001018",
            "tabcall -> main  # 0x00001bc6 -> 0x00001038",
        ],
    ):
        return 1
    if "?indirect?" in tabcall.stdout:
        print("tabcall still reports an indirect call", file=sys.stderr)
        return 1

    # tabguard's table index is proven only by two dominating unsigned
    # guards (a0 in [2,3]), so the call reports real edges to just slots
    # 2 and 3 (sum_to, main) — slots 0/1 stay unclaimed.
    tabguard = run(args.decomp, args.elf, "--list-callees", "--func", "tabguard")
    if not check(
        tabguard,
        0,
        [
            "tabguard -> sum_to  # 0x00001c26 -> 0x00001018",
            "tabguard -> main  # 0x00001c26 -> 0x00001038",
        ],
    ):
        return 1
    for banned in ("tabguard -> add ", "tabguard -> max ", "?indirect?"):
        if banned in tabguard.stdout:
            print(f"tabguard reports unexpected edge: {banned!r}", file=sys.stderr)
            return 1

    path = run(args.decomp, args.elf, "--path", "main", "add")
    if not check(path, 0, []):
        return 1
    if path.stdout.strip() != "main -> add":
        print(f"unexpected path output: {path.stdout!r}", file=sys.stderr)
        return 1

    tcallees = run(args.decomp, args.elf, "--list-callees", "--func", "main", "--transitive")
    if not check(tcallees, 0, ["add @ 0x00001000"]):
        return 1
    if "main ->" in tcallees.stdout:
        print("transitive callees printed direct edges", file=sys.stderr)
        return 1

    tcallers = run(args.decomp, args.elf, "--list-callers", "--func", "add", "--transitive")
    if not check(tcallers, 0, ["main @", "tail @", "keepslot @"]):
        return 1
    if "-> add" in tcallers.stdout:
        print("transitive callers printed direct edges", file=sys.stderr)
        return 1

    tc0 = run(args.decomp, args.elf, "--list-callees", "--func", "main", "--transitive", "--depth", "0")
    if not check(tc0, 0, []) or tc0.stdout.strip():
        print("--depth 0 transitive callees should be empty", file=sys.stderr)
        return 1
    tc1 = run(args.decomp, args.elf, "--list-callees", "--func", "main", "--transitive", "--depth", "1")
    if not check(tc1, 0, ["add @ 0x00001000"]):
        return 1
    cr0 = run(args.decomp, args.elf, "--list-callers", "--func", "add", "--transitive", "--depth", "0")
    if not check(cr0, 0, []) or cr0.stdout.strip():
        print("--depth 0 transitive callers should be empty", file=sys.stderr)
        return 1
    cr1 = run(args.decomp, args.elf, "--list-callers", "--func", "add", "--transitive", "--depth", "1")
    if not check(cr1, 0, ["main @"]):
        return 1

    no_path = run(args.decomp, args.elf, "--path", "add", "main")
    if not check(no_path, 1, ["no path from add to main"]):
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
