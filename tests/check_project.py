#!/usr/bin/env python3
"""End-to-end check for --save/--load project files.

Verifies that a project file captures renames and --type overrides, that
--load reproduces the exact pseudo-C of the run that produced it, that
saving is deterministic, and that malformed project files fail cleanly.
"""

import argparse
import os
import subprocess
import sys
import tempfile


def run(decomp: str, elf: str, *extra: str):
    return subprocess.run(
        [decomp, *extra, elf],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def check(cond: bool, msg: str) -> None:
    if not cond:
        sys.stderr.write(msg + "\n")
        raise SystemExit(1)


def roundtrip(decomp: str, elf: str, label: str, rename_old: str,
              type_func: str, other: str = None) -> None:
    with tempfile.TemporaryDirectory() as td:
        proj = os.path.join(td, "proj.dcp")
        proj2 = os.path.join(td, "proj2.dcp")

        # Baseline: rename + signature override must survive the round trip.
        base_args = [
            "--all",
            "--rename", f"{rename_old}=mysum",
            "--type", f"{type_func}=uint32_t(int32_t,int32_t)",
        ]
        base = run(decomp, elf, *base_args, "--save", proj)
        check(base.returncode == 0, f"{label}: --save failed: {base.stderr.decode()}")
        check(os.path.getsize(proj) > 0, f"{label}: empty project file")

        # Deterministic: saving the same state twice gives identical bytes.
        again = run(decomp, elf, *base_args, "--save", proj2)
        check(again.returncode == 0, f"{label}: second --save failed")
        with open(proj, "rb") as f:
            b1 = f.read()
        with open(proj2, "rb") as f:
            b2 = f.read()
        check(b1 == b2, f"{label}: --save output is not deterministic")

        # --load alone (no --rename/--type/DWARF re-derivation needed for
        # the saved state) must emit byte-identical pseudo-C.
        loaded = run(decomp, elf, "--all", "--load", proj)
        check(loaded.returncode == 0,
              f"{label}: --load failed: {loaded.stderr.decode()}")
        check(loaded.stdout == base.stdout,
              f"{label}: --load output differs from the producing run")

        # Saved names resolve for --func selection too.
        fn = run(decomp, elf, "--func", "mysum", "--load", proj)
        check(fn.returncode == 0 and b"mysum" in fn.stdout,
              f"{label}: --func mysum --load failed")

        # ELF fingerprint: loading the SAME elf must not warn; loading a
        # DIFFERENT elf must warn on stderr but still succeed.
        same = run(decomp, elf, "--list", "--load", proj)
        check(same.returncode == 0, f"{label}: --list --load failed")
        check(b"fingerprint" not in same.stderr,
              f"{label}: unexpected fingerprint warning on matching ELF")
        if other:
            mism = run(decomp, other, "--list", "--load", proj)
            check(mism.returncode == 0,
                  f"{label}: fingerprint-mismatched --load failed: "
                  f"{mism.stderr.decode()}")
            check(b"fingerprint" in mism.stderr,
                  f"{label}: fingerprint mismatch produced no warning")

        # load -> save is a fixed point: the re-serialized project is
        # byte-identical to the original.
        re_save = run(decomp, elf, "--all", "--load", proj, "--save", proj2)
        check(re_save.returncode == 0, f"{label}: load+save failed")
        with open(proj2, "rb") as f:
            check(f.read() == b1, f"{label}: load->save is not a fixed point")

        # Malformed inputs must fail cleanly (nonzero exit).
        missing = run(decomp, elf, "--load", os.path.join(td, "nope.dcp"))
        check(missing.returncode != 0,
              f"{label}: missing project file did not fail")

        garbage = os.path.join(td, "garbage.dcp")
        with open(garbage, "wb") as f:
            f.write(b"NOTAPROJ")
        bad = run(decomp, elf, "--load", garbage)
        check(bad.returncode != 0, f"{label}: garbage project file accepted")

        truncated = os.path.join(td, "trunc.dcp")
        with open(truncated, "wb") as f:
            f.write(b1[: len(b1) // 2])
        trunc = run(decomp, elf, "--load", truncated)
        check(trunc.returncode != 0, f"{label}: truncated project file accepted")

        trailing = os.path.join(td, "trail.dcp")
        with open(trailing, "wb") as f:
            f.write(b1 + b"\x00")
        trail = run(decomp, elf, "--load", trailing)
        check(trail.returncode != 0, f"{label}: trailing-garbage project accepted")

    print(f"{label}: save/load round-trip OK")


def extern_roundtrip(decomp: str, elf: str) -> None:
    """--rename on undefined externals (no address, so symbolNames cannot
    capture them) must persist through --save/--load."""
    with tempfile.TemporaryDirectory() as td:
        proj = os.path.join(td, "proj.dcp")
        proj2 = os.path.join(td, "proj2.dcp")

        base_args = [
            "--all",
            "--rename", "ext_fn=my_ext_fn",
            "--rename", "ext_obj=my_ext_obj",
        ]
        base = run(decomp, elf, *base_args, "--save", proj)
        check(base.returncode == 0,
              f"extern: --save failed: {base.stderr.decode()}")
        check(b"extern int32_t my_ext_fn();" in base.stdout,
              "extern: renamed ext_fn missing from producing run")
        check(b"extern int32_t my_ext_obj;" in base.stdout,
              "extern: renamed ext_obj missing from producing run")

        # --load alone must reproduce the renamed extern declarations.
        loaded = run(decomp, elf, "--all", "--load", proj)
        check(loaded.returncode == 0,
              f"extern: --load failed: {loaded.stderr.decode()}")
        check(loaded.stdout == base.stdout,
              "extern: --load output differs from the producing run")
        check(b"extern int32_t ext_fn" not in loaded.stdout,
              "extern: original ext_fn name survived --load")
        check(b"extern int32_t ext_obj" not in loaded.stdout,
              "extern: original ext_obj name survived --load")
        check(b"fingerprint" not in loaded.stderr,
              "extern: unexpected fingerprint warning on matching ELF")

        # load -> save is a fixed point for the external rename chain too.
        re_save = run(decomp, elf, "--all", "--load", proj, "--save", proj2)
        check(re_save.returncode == 0, f"extern: load+save failed")
        with open(proj, "rb") as f:
            b1 = f.read()
        with open(proj2, "rb") as f:
            check(f.read() == b1, "extern: load->save is not a fixed point")

    print("extern: save/load round-trip OK")


def rename_validation(decomp: str, elf: str) -> None:
    """--rename target validation: duplicate targets, collisions with an
    existing different symbol's name, and generated-namespace names are
    all rejected with a nonzero exit."""
    dup = run(decomp, elf, "--rename", "sum_to=x", "--rename", "add=x")
    check(dup.returncode != 0, "duplicate rename target was accepted")

    collide = run(decomp, elf, "--rename", "sum_to=add")
    check(collide.returncode != 0,
          "rename onto an existing symbol's name was accepted")

    generated = run(decomp, elf, "--rename", "add=tmp_1")
    check(generated.returncode != 0,
          "rename to a generated tmp_* name was accepted")

    # Sanity: a normal rename still works.
    ok = run(decomp, elf, "--rename", "sum_to=mysum", "--func", "mysum")
    check(ok.returncode == 0 and b"mysum" in ok.stdout,
          "valid --rename was rejected")

    print("rename validation: OK")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--decomp", required=True)
    parser.add_argument("--elf", required=True)
    parser.add_argument("--stripped", default=None)
    parser.add_argument("--extern", default=None)
    args = parser.parse_args()

    # sum_to @ 0x1018, add @ 0x1000 in the generated fixture.
    roundtrip(args.decomp, args.elf, "symbolized", "sum_to", "add",
              other=args.stripped)
    if args.stripped:
        # Stripped binaries only have synthesized sub_<hex> names; address
        # selectors work for both --rename and --type. Loading the
        # symbolized project here exercises the fingerprint warning.
        roundtrip(args.decomp, args.stripped, "stripped", "0x1018", "0x1000",
                  other=args.elf)
    rename_validation(args.decomp, args.elf)
    if args.extern:
        extern_roundtrip(args.decomp, args.extern)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
