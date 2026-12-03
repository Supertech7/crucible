#!/usr/bin/env python3
"""End-to-end check for the hand-written PowerPC32 .slaspec specs.

Builds tiny PPC32 binaries BY HAND (struct.pack — no assembler needed),
loads them via `riscv-decomp --image --raw ADDR --sleigh SPEC`, and
verifies disassembly/decompile output.  Covers:

  * big-endian spec (ppc32be.slaspec) — integer core: stwu/mflr/stw/
    lwz/addi/add/mr prologue-epilogue shape -> `sub_` function +
    `return`.
  * little-endian spec (ppc32le.slaspec) — same image, LE byte order.
  * --dump-disasm shows the spec mnemonics (stwu, mflr, lwz, add,
    blr, nop).
  * bc (pc-relative conditional branch) -> loud unsupported marker,
    never a wrong edge; divw/mullw/or block -> decompiles.
  * ba (absolute branch) -> direct Jump edge; sc -> decode-only
    ebreak marker.
  * ppc.ldefs language selection (default=BE, littleendian=LE).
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


# Field helpers mirroring the .sinc token layouts (all verified against
# a real PPC disassembler during development).
def ityp(op, rt, ra, simm):
    return (op << 26) | (rt << 21) | (ra << 16) | (simm & 0xFFFF)


def iform(op, rs, ra, ui):
    return (op << 26) | (rs << 21) | (ra << 16) | (ui & 0xFFFF)


def xform(op, rt, ra, rb, xo, rc=0):
    return (op << 26) | (rt << 21) | (ra << 16) | (rb << 11) | (xo << 1) | rc


def spr(op, rt, sprv, xo):
    return ((op << 26) | (rt << 21) | ((sprv & 0x1F) << 16)
            | ((sprv >> 5) << 11) | (xo << 1))


def bcform(bo, bi, bd, aa, lk):
    return (16 << 26) | (bo << 21) | (bi << 16) | (bd << 2) | (aa << 1) | lk


def liform(li, aa, lk):
    return (18 << 26) | ((li & 0xFFFFFF) << 2) | (aa << 1) | lk


# fn.bin: a prologue/epilogue-style function exercising the integer
# core.  r1=sp r2=rtoc r3=a0 r11/r12 scratch r14 callee-saved.
#   stwu sp,sp,-32 ; mflr r0 ; stw r0,36(sp) ; stw r14,28(sp)
#   lwz r11,0(a0)  ; addi r12,r11,5 ; add r4,r11,r12 ; stw r4,4(a0)
#   lwz r3,0(a0)   ; lwz r0,36(sp) ; mtlr r0 ; lwz r14,28(sp)
#   addi sp,sp,32  ; blr
FN_WORDS = [
    ityp(37, 1, 1, -32),          # stwu r1,-32(r1)
    spr(31, 0, 8, 339),           # mflr r0
    ityp(36, 0, 1, 36),           # stw r0,36(r1)
    ityp(36, 14, 1, 28),          # stw r14,28(r1)
    ityp(32, 11, 3, 0),           # lwz r11,0(r3)
    ityp(14, 12, 11, 5),          # addi r12,r11,5
    xform(31, 4, 11, 12, 266),    # add r4,r11,r12
    ityp(36, 4, 3, 4),            # stw r4,4(r3)
    ityp(32, 3, 3, 0),            # lwz r3,0(r3)
    ityp(32, 0, 1, 36),           # lwz r0,36(r1)
    spr(31, 0, 8, 467),           # mtlr r0
    ityp(32, 14, 1, 28),          # lwz r14,28(r1)
    ityp(14, 1, 1, 32),           # addi r1,r1,32
    0x4E800020,                   # blr
]

# fn2.bin: bc (must fail loudly) + divw/mullw/mr block.
#   @0x10000: bc 12,0,+2 (decode-only) ; li r3,42 ; blr
#   @0x1000c: divw r11,r12,r3 ; mullw r12,r11,r3 ; mr r3,r12 ; blr
FN2_WORDS = [
    bcform(12, 0, 2, 0, 0),       # bc -> unsupported marker
    ityp(14, 3, 0, 42),           # li r3,42
    0x4E800020,                   # blr
    xform(31, 11, 12, 3, 491),    # divw r11,r12,r3
    xform(31, 12, 11, 3, 235),    # mullw r12,r11,r3
    xform(31, 12, 3, 0, 444),     # mr r3,r12  (or r3,r12,r0)
    0x4E800020,                   # blr
]

# fnj.bin: ba -> direct Jump edge; sc -> decode-only ebreak marker.
#   @0x10000: ba 0x10010 ; blr ; nop ; nop
#   @0x10010: li r3,7 ; blr          -> sub_10010 (ba's target)
#   @0x10018: sc ; li r3,9 ; blr
FNJ_WORDS = [
    liform(0x4004, 1, 0),         # ba 0x10010
    0x4E800020,                   # blr
    iform(24, 0, 0, 0),           # nop (ori r0,r0,0)
    iform(24, 0, 0, 0),           # nop
    ityp(14, 3, 0, 7),            # li r3,7
    0x4E800020,                   # blr
    (17 << 26) | 2,               # sc
    ityp(14, 3, 0, 9),            # li r3,9
    0x4E800020,                   # blr
]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--decomp", required=True)
    ap.add_argument("--specdir", required=True,
                    help="directory containing the ppc spec files")
    args = ap.parse_args()

    specdir = args.specdir
    be = os.path.join(specdir, "ppc32be.slaspec")
    le = os.path.join(specdir, "ppc32le.slaspec")
    ldefs = os.path.join(specdir, "ppc.ldefs")
    for p in (be, le, ldefs):
        check(os.path.isfile(p), f"missing spec file {p}")

    with tempfile.TemporaryDirectory() as td:
        fn_be = os.path.join(td, "fn_be.bin")
        fn_le = os.path.join(td, "fn_le.bin")
        fn2 = os.path.join(td, "fn2.bin")
        fnj = os.path.join(td, "fnj.bin")
        open(fn_be, "wb").write(be32(FN_WORDS))
        open(fn_le, "wb").write(le32(FN_WORDS))
        open(fn2, "wb").write(be32(FN2_WORDS))
        open(fnj, "wb").write(be32(FNJ_WORDS))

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
        for mnem in ("stwu", "mflr", "lwz", "add", "blr"):
            check(mnem in dis, f"BE disasm missing '{mnem}':\n" + dis)

        # 4. bc -> loud unsupported marker; divw/mullw block ->
        #    discovered function.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fn2)
        check(d.returncode == 0,
              f"fn2 --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("ebreak" in out or "unsupported" in out.lower(),
              "fn2: bc did not surface the unsupported marker:\n" + out)
        check("sub_1000C" in out or "sub_1000c" in out,
              "fn2: divw/mullw function missing:\n" + out)

        # 5. ba -> direct jump edge (sub_10008 tail call); sc ->
        #    decode halts loudly.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fnj)
        check(d.returncode == 0,
              f"fnj --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("return sub_10010()" in out,
              "fnj: ba did not become a direct tail call:\n" + out)
        check("ebreak" in out or "unsupported" in out.lower(),
              "fnj: unsupported sc did not surface the marker:\n" + out)

        # 6. .ldefs path: default variant is BE, littleendian is LE.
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

    print("check_ppc_sleigh: all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
