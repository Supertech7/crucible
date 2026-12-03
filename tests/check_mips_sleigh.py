#!/usr/bin/env python3
"""End-to-end check for the hand-written MIPS32 .slaspec specs.

Builds tiny MIPS32 binaries BY HAND (struct.pack — no assembler needed),
loads them via `riscv-decomp --image --raw ADDR --sleigh SPEC`, and
verifies disassembly/decompile output.  Covers:

  * big-endian spec (mips32be.slaspec) — integer core: addiu/sw/lw/addu/
    jr ra prologue-epilogue shape -> `sub_` function + `return`.
  * little-endian spec (mips32le.slaspec) — same image, LE byte order.
  * --dump-disasm shows the spec mnemonics (addiu, lw, jr_ra, nop).
  * div/mult/mflo/mfhi/mflo path -> folded `return t0 * t1`.
  * conditional branches (beq/bne) -> real CondJump edges via the `pc`
    pseudo-varnode: a forward beq folds to a ternary return, a backward
    bne produces a do-while loop.
  * uncovered encoding (add.s / COP1 space) -> decode halts loudly.
  * mips.ldefs language selection (default=BE, littleendian=LE).
"""

import argparse
import os
import struct
import subprocess
import sys
import tempfile


def run(decomp: str, *args: str):
    return subprocess.run(
        [decomp, *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def check(cond: bool, msg: str) -> None:
    if not cond:
        sys.stderr.write(msg + "\n")
        raise SystemExit(1)


def be32(words):
    return b"".join(struct.pack(">I", w) for w in words)


def le32(words):
    return b"".join(struct.pack("<I", w) for w in words)


# fn.bin: a prologue/epilogue-style function exercising the integer core.
#   addiu sp,sp,-32 ; sw ra,28(sp) ; sw s0,24(sp) ; addu s0,a0,zero
#   lw t0,0(a0)     ; addiu t1,t0,5 ; addu t2,t0,t1 ; sw t2,4(a0)
#   lw v0,0(s0)     ; lw ra,28(sp) ; addiu sp,sp,32 ; jr ra ; nop
FN_WORDS = [
    0x27BDFFE0, 0xAFBF001C, 0xAFB00018, 0x00808021,
    0x8C880000, 0x25090005, 0x01095021, 0xAC8A0004,
    0x8E020000, 0x8FBF001C, 0x27BD0020, 0x03E00008, 0x00000000,
]

# fn2.bin: beq (must fail loudly) + div/mult/mflo/mfhi block.
#   beq a0,a1,+8 ; nop ; nop ; addiu v0,zero,42 ; jr ra
#   @0x10014: div t0,t1 ; mflo v0 ; mfhi v1 ; mult t0,t1 ; mflo v0
#             ; jr ra ; nop
FN2_WORDS = [
    0x10850002, 0x00000000, 0x00000000, 0x2402002A, 0x03E00008,
    0x0109001A, 0x00001012, 0x00001810, 0x01090018, 0x00001012,
    0x03E00008, 0x00000000,
]

# fnj.bin: j -> direct Jump edge; jal -> indirect CALL; add.s is an
# uncovered encoding that must halt decode loudly.
FNJ_WORDS = [
    0x08004004, 0x00000000,          # j 0x10010
    0x0C004006, 0x00000000,          # jal 0x10018
    0x24020007, 0x03E00008, 0x00000000,   # @0x10010: addiu v0,7; jr ra; nop
    0x46000000,                            # @0x1001c: add.s (unsupported)
    0x24020009, 0x03E00008, 0x00000000,   # @0x10020: addiu v0,9; jr ra; nop
]

# fnb.bin: forward beq -> constant-folded CondJump -> ternary return.
#   beq a0,a1,+3 -> 0x10010 ; addiu v0,1 ; jr ra ; nop
#   @0x10010: addiu v0,2 ; jr ra ; nop
FNBR_WORDS = [
    0x10850003, 0x24020001, 0x03E00008, 0x00000000,
    0x24020002, 0x03E00008, 0x00000000,
]

# fnl.bin: backward bne -> real loop edge (loop header is NOT the
# entry block, so the structurer emits a do-while).
#   addiu v0,0 ; nop ; addiu v0,v0,1 ; bne v0,a0,-2 -> 0x10008
#   jr ra ; nop
FNL_WORDS = [
    0x24020000, 0x00000000, 0x24420001, 0x1444FFFE,
    0x03E00008, 0x00000000,
]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--decomp", required=True)
    ap.add_argument("--specdir", required=True,
                    help="directory containing the mips32 spec files")
    args = ap.parse_args()

    specdir = args.specdir
    be = os.path.join(specdir, "mips32be.slaspec")
    le = os.path.join(specdir, "mips32le.slaspec")
    ldefs = os.path.join(specdir, "mips.ldefs")
    for p in (be, le, ldefs):
        check(os.path.isfile(p), f"missing spec file {p}")

    with tempfile.TemporaryDirectory() as td:
        fn_be = os.path.join(td, "fn_be.bin")
        fn_le = os.path.join(td, "fn_le.bin")
        fn2 = os.path.join(td, "fn2.bin")
        fnj = os.path.join(td, "fnj.bin")
        fnb = os.path.join(td, "fnb.bin")
        fnl = os.path.join(td, "fnl.bin")
        open(fn_be, "wb").write(be32(FN_WORDS))
        open(fn_le, "wb").write(le32(FN_WORDS))
        open(fn2, "wb").write(be32(FN2_WORDS))
        open(fnj, "wb").write(be32(FNJ_WORDS))
        open(fnb, "wb").write(be32(FNBR_WORDS))
        open(fnl, "wb").write(be32(FNL_WORDS))

        # 1. Big-endian core function: discovery + decompile.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fn_be)
        check(d.returncode == 0,
              f"BE --all failed rc={d.returncode}: "
              f"{d.stderr.decode()}")
        out = d.stdout.decode()
        check("sub_10000" in out, "BE: function name missing:\n" + out)
        check("int32_t sub_10000(int32_t a0)" in out,
              "BE: a0-arg signature missing (cspec not applied?):\n" + out)
        check("return" in out, "BE: no return in output:\n" + out)
        check("big-endian" in d.stderr.decode(),
              "BE: spec banner missing endian info")

        # 2. Little-endian variant of the same image.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", le, "--all", fn_le)
        check(d.returncode == 0,
              f"LE --all failed rc={d.returncode}: "
              f"{d.stderr.decode()}")
        out = d.stdout.decode()
        check("sub_10000" in out and "return" in out,
              "LE: decompile output wrong:\n" + out)
        check("little-endian" in d.stderr.decode(),
              "LE: spec banner missing endian info")

        # 3. --dump-disasm: mnemonics + raw field operands.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--dump-disasm", "--func", "sub_10000",
                fn_be)
        check(d.returncode == 0,
              f"BE --dump-disasm failed: {d.stderr.decode()}")
        dis = d.stdout.decode()
        for mnem in ("addiu", "sw", "lw", "addu", "jr_ra"):
            check(mnem in dis, f"BE disasm missing '{mnem}':\n" + dis)

        # 4. beq -> real conditional edge (if/goto on a0 != a1); the
        #    div/mult block -> folded multiply return.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fn2)
        check(d.returncode == 0,
              f"fn2 --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("a0 != a1" in out,
              "fn2: beq did not produce a conditional edge:\n" + out)
        check("ebreak" not in out and "unsupported" not in out.lower(),
              "fn2: unexpected unsupported marker:\n" + out)
        check("sub_10014" in out, "fn2: div/mult function missing:\n" + out)
        check("t0 * t1" in out,
              "fn2: mult->mflo->return not folded:\n" + out)

        # 5. j -> direct jump edge (sub_10010 tail call); add.s ->
        #    decode halts loudly.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fnj)
        check(d.returncode == 0,
              f"fnj --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("return sub_10010()" in out,
              "fnj: j did not become a direct tail call:\n" + out)
        check("decode halted" in out,
              "fnj: unsupported add.s did not halt decode:\n" + out)

        # 6. Forward beq -> constant-folded ternary; backward bne ->
        #    do-while loop (real backward CFG edge).
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fnb)
        check(d.returncode == 0,
              f"fnb --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("a0 == a1 ? zero + 2 : zero + 1" in out,
              "fnb: forward beq did not fold to a ternary:\n" + out)
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fnl)
        check(d.returncode == 0,
              f"fnl --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("while (v0 != a0)" in out,
              "fnl: backward bne did not produce a loop:\n" + out)

        # 7. .ldefs path: default variant is BE, littleendian is LE.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", ldefs, "--all", fn_be)
        check(d.returncode == 0 and b"sub_10000" in d.stdout,
              f"ldefs default (BE) failed: rc={d.returncode} "
              f"err={d.stderr.decode()}")
        check(b"big-endian" in d.stderr,
              "ldefs default did not select the BE variant")
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", ldefs, "--sleigh-variant", "littleendian",
                "--all", fn_le)
        check(d.returncode == 0 and b"sub_10000" in d.stdout,
              f"ldefs littleendian failed: rc={d.returncode} "
              f"err={d.stderr.decode()}")
        check(b"little-endian" in d.stderr,
              "ldefs littleendian did not select the LE variant")

    print("check_mips_sleigh: all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
