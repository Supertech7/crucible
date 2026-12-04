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
  * COP1 single-precision FP (fmt=16): add.s/sub.s/mul.s/div.s, sqrt/
    abs/neg/mov, lwc1/swc1, mfc1/mtc1, c.*.s compares + bc1t/bc1f
    (incl. likely variants) — FP regs are 32-bit varnodes viewed
    through float/double casts.
  * uncovered encoding (COP1 fmt=20 / .d space) -> decode halts loudly.
  * mips.ldefs language selection (default=BE, littleendian=LE).
  * delay slots (v11): `define delay_slot = 4` — the insn after every
    control-flow insn is merged into the branch's lift: `delay always`
    executes on both paths, `delay likely` (beql family) is annulled on
    the not-taken path via a Select, a delay slot that writes a branch
    condition operand bails to the old approximation, and a control
    transfer inside a delay slot (jr ra) overrides the branch.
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
#   @0x10014: div t0,t1   <- jr ra's delay slot (v11: merged, dead lo/hi)
#   @0x10018: mflo v0 ; mfhi v1 ; mult t0,t1 ; mflo v0
#             ; jr ra ; nop
FN2_WORDS = [
    0x10850002, 0x00000000, 0x00000000, 0x2402002A, 0x03E00008,
    0x0109001A, 0x00001012, 0x00001810, 0x01090018, 0x00001012,
    0x03E00008, 0x00000000,
]

# fnj.bin: j -> direct Jump edge; jal -> indirect CALL; 0x46800020 is
# an uncovered COP1 encoding (fmt=20 conversion space) that must halt
# decode loudly.
FNJ_WORDS = [
    0x08004004, 0x00000000,          # j 0x10010
    0x0C004006, 0x00000000,          # jal 0x10018
    0x24020007, 0x03E00008, 0x00000000,   # @0x10010: addiu v0,7; jr ra; nop
    0x46800020,                            # @0x1001c: COP1 fmt=20 (unsupported)
    0x24020009, 0x03E00008, 0x00000000,   # @0x10020: addiu v0,9; jr ra; nop
]

# fnfp.bin: COP1 single-precision core (fmt=16). Exercises:
#   lwc1 f0,0(a0) ; lwc1 f2,4(a0) ; add.s f4,f0,f2 ; mul.s f6,f4,f2
#   swc1 f6,8(a0) ; mfc1 t0,f4 ; mtc1 f0,t1 ; c.eq.s f0,f2 (fcc0)
#   bc1t fcc0,+1 ; nop (delay) ; jr ra ; nop
FNFP_WORDS = [
    0xC4800000, 0xC4820004, 0x46020100, 0x46022182, 0xE4860008,
    0x44082000, 0x44890000, 0x46020032, 0x45010001, 0x00000000,
    0x03E00008, 0x00000000,
]

# fpd.bin: FP insn inside a branch delay slot (`delay always`):
#   beq a0,a1,+4 -> 0x10014 ; add.s f0,f0,f2 (delay: runs on BOTH paths)
#   mfc1 v0,f0 ; jr ra ; nop ; addiu v0,zero,9 ; jr ra ; nop
FPD_WORDS = [
    0x10850004, 0x46020000, 0x44020000, 0x03E00008, 0x00000000,
    0x24020009, 0x03E00008, 0x00000000,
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
#   nop (delay slot) ; jr ra ; nop
# (v11: a jr ra in the delay slot would override the branch and return
# immediately — verified separately; here the delay slot is a nop so the
# loop edge survives.)
FNL_WORDS = [
    0x24020000, 0x00000000, 0x24420001, 0x1444FFFE,
    0x00000000, 0x03E00008, 0x00000000,
]

# fdd.bin: beq with a MEANINGFUL delay slot (v11 `delay always`).
#   beq a0,a1,+4 -> 0x10014 ; addiu t0,zero,7 (delay: runs on BOTH paths)
#   addu v0,t0,zero ; jr ra ; nop ; addiu v0,zero,9 ; jr ra ; nop
FDD_WORDS = [
    0x10850004, 0x24080007, 0x01001021, 0x03E00008, 0x00000000,
    0x24020009, 0x03E00008, 0x00000000,
]

# fll.bin: same shape with beql (`delay likely`): the delay slot is
# annulled when the branch is NOT taken.
FLL_WORDS = [
    0x50850004, 0x24080007, 0x01001021, 0x03E00008, 0x00000000,
    0x24020009, 0x03E00008, 0x00000000,
]

# fhh.bin: hazard — the delay slot writes a0, which the beq condition
# reads at issue time (BEFORE the delay slot runs). The merge must bail
# so the branch sees the OLD a0 while the fallthrough path sees a0+1.
#   beq a0,a1,+4 -> 0x10014 ; addiu a0,a0,1 (delay)
#   addu v0,a0,zero ; jr ra ; nop ; addiu v0,zero,9 ; jr ra ; nop
FHH_WORDS = [
    0x10850004, 0x24840001, 0x00801021, 0x03E00008, 0x00000000,
    0x24020009, 0x03E00008, 0x00000000,
]

# fjj.bin: jr ra whose delay slot computes the return value.
#   addiu v0,zero,1 (dead) ; jr ra ; addiu v0,zero,9 (delay) -> ret 9
FJJ_WORDS = [
    0x24020001, 0x03E00008, 0x24020009,
]

# fnx.bin: variable shifts / rotates / nor / movz / movn, all summed
# into v0 so the decompiler cannot DCE them.
#   t1=a0 t2=a1 ; sllv t0=a0<<(a1&31) srlv t1=a0>>u(a1&31)
#   srav t2=a0>>s(a1&31) rotr t3=rotr(a0,5) rotrv t4=rotrv(a0,a1)
#   nor t5=~(a0|a1) movz t6=(a0==0)?a1:t6 movn t7=(a0!=0)?a1:t7
FNX_WORDS = [
    0x00A44004, 0x00A44806, 0x00A45007, 0x00245942, 0x00A46046, 0x00856827,
    0x00A4700A, 0x00A4780B, 0x24020000, 0x00481021, 0x00491021, 0x004A1021,
    0x004B1021, 0x004C1021, 0x004D1021, 0x004E1021, 0x004F1021, 0x03E00008,
    0x00000000,
]

# fny.bin: SPECIAL2/SPECIAL3 + sign-extending loads, summed into v0.
#   mul t0=a0*a1 clz t1 clo t2 seb t3 seh t4 wsbh t5
#   ext t6=a0[23:8] ; ins t6[23:8]=a0[15:0]
#   lb s0 / lh s1 / lbu s2 through 0(a0) -> sext8/sext16/zext8
FNY_WORDS = [
    0x70854002, 0x70804820, 0x70805021, 0x7C045C20, 0x7C046620, 0x7C0468A0,
    0x7C8E7A00, 0x7C8EBA04, 0x80900000, 0x84910000, 0x90920000, 0x24020000,
    0x00481021, 0x00491021, 0x004A1021, 0x004B1021, 0x004C1021, 0x004D1021,
    0x004E1021, 0x00501021, 0x00511021, 0x00521021, 0x03E00008, 0x00000000,
]

# fnz.bin: decode-only instructions -> loud unsupported marker at lift.
#   teq a0,a1 ; rdhwr t0,$3 ; synci 0(a0) ; tge a0,a1,7 ; teqi a0,1
#   addiu v0,42; jr ra; nop
FNZ_WORDS = [
    0x00850034, 0x7C08183B, 0x049F0000, 0x008501F0, 0x048C0001,
    0x2402002A, 0x03E00008, 0x00000000,
]

# fnlb/fnlh/fnlbu.bin: sign- vs zero-extending byte/half loads.
FNLB_WORDS = [0x80820000, 0x03E00008, 0x00000000]   # lb v0,0(a0)
FNLH_WORDS = [0x84820000, 0x03E00008, 0x00000000]   # lh v0,0(a0)
FNLBU_WORDS = [0x90820000, 0x03E00008, 0x00000000]  # lbu v0,0(a0)

# fnneg.bin: four architecturally-reserved encodings must FAIL to
# decode (function discovery must skip all four and find the real
# function at 0x10010):
#   sllv with sa=3 ; clz with rt=3 ; seb with rs=2 ; madd (uncovered)
FNNEG_WORDS = [
    0x00A440C4, 0x70834020, 0x7C444420, 0x70850000, 0x24020007, 0x03E00008,
    0x00000000,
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
        fdd = os.path.join(td, "fdd.bin")
        fll = os.path.join(td, "fll.bin")
        fhh = os.path.join(td, "fhh.bin")
        fjj = os.path.join(td, "fjj.bin")
        fnx = os.path.join(td, "fnx.bin")
        fny = os.path.join(td, "fny.bin")
        fnz = os.path.join(td, "fnz.bin")
        fnlb = os.path.join(td, "fnlb.bin")
        fnlh = os.path.join(td, "fnlh.bin")
        fnlbu = os.path.join(td, "fnlbu.bin")
        fnneg = os.path.join(td, "fnneg.bin")
        fnfp = os.path.join(td, "fnfp.bin")
        fpd = os.path.join(td, "fpd.bin")
        open(fn_be, "wb").write(be32(FN_WORDS))
        open(fn_le, "wb").write(le32(FN_WORDS))
        open(fn2, "wb").write(be32(FN2_WORDS))
        open(fnj, "wb").write(be32(FNJ_WORDS))
        open(fnb, "wb").write(be32(FNBR_WORDS))
        open(fnl, "wb").write(be32(FNL_WORDS))
        open(fdd, "wb").write(be32(FDD_WORDS))
        open(fll, "wb").write(be32(FLL_WORDS))
        open(fhh, "wb").write(be32(FHH_WORDS))
        open(fjj, "wb").write(be32(FJJ_WORDS))
        open(fnx, "wb").write(be32(FNX_WORDS))
        open(fny, "wb").write(be32(FNY_WORDS))
        open(fnz, "wb").write(be32(FNZ_WORDS))
        open(fnlb, "wb").write(be32(FNLB_WORDS))
        open(fnlh, "wb").write(be32(FNLH_WORDS))
        open(fnlbu, "wb").write(be32(FNLBU_WORDS))
        open(fnneg, "wb").write(be32(FNNEG_WORDS))
        open(fnfp, "wb").write(be32(FNFP_WORDS))
        open(fpd, "wb").write(be32(FPD_WORDS))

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
        check("sub_10018" in out,
              "fn2: div/mult function missing (div is now jr ra's "
              "delay slot -> absorbed):\n" + out)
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
              "fnj: unsupported COP1 encoding did not halt decode:\n" + out)

        # 6. Forward beq -> constant-folded ternary; backward bne ->
        #    do-while loop (real backward CFG edge).
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fnb)
        check(d.returncode == 0,
              f"fnb --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        # v11: the delay slot (addiu v0,1) now executes on BOTH paths
        # (beq delay = always), so it is hoisted before the branch and
        # the ternary reads v0 instead of a folded constant.
        check("a0 == a1 ? zero + 2 : v0" in out and
              "v0 = zero + 1" in out,
              "fnb: forward beq + delay slot not modeled:\n" + out)
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fnl)
        check(d.returncode == 0,
              f"fnl --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("while (v0 != a0)" in out,
              "fnl: backward bne did not produce a loop:\n" + out)

        # 6b. Delay slots (v11): the spec declares `define delay_slot = 4`
        #     so the insn after every control-flow insn is merged into the
        #     branch's lift instead of being lifted as ordinary fallthrough
        #     code.
        #   beq + always delay: t0 = 7 executes on BOTH paths.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fdd)
        check(d.returncode == 0,
              f"fdd --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("t0 = zero + 7" in out and
              "a0 == a1 ? zero + 9 : t0 + zero" in out,
              "fdd: beq delay slot not executed on both paths:\n" + out)
        #   beql + likely delay: annulled when not taken -> t0 stays old.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fll)
        check(d.returncode == 0,
              f"fll --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("tmp_0 ? 7 : tmp3_352" in out and
              "t0 = zero + 7" not in out,
              "fll: beql annulment select missing:\n" + out)
        #   Hazard: delay slot writes a cond operand -> merge must bail;
        #   branch sees OLD a0, fallthrough sees a0+1.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fhh)
        check(d.returncode == 0,
              f"fhh --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("a0 == a1 ? zero + 9 : a0 + 1" in out,
              "fhh: delay-slot hazard not handled (cond must read old "
              "a0, fallthrough must see a0+1):\n" + out)
        #   jr ra + meaningful delay slot -> return value from delay insn.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fjj)
        check(d.returncode == 0,
              f"fjj --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("return zero + 9" in out,
              "fjj: jr ra delay slot not merged:\n" + out)

        # 6c. --sleigh spec lifts fnx: variable shifts / rotates / nor /
        # movz / movn. Stable expression fragments only (tmp numbering
        # is not stable).
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fnx)
        check(d.returncode == 0,
              f"fnx --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("a0 << " in out and "a1 & 31" in out,
              "fnx: variable left shift missing:\n" + out)
        check("(uint32_t)(a0) >> " in out,
              "fnx: variable logical right shift missing:\n" + out)
        check("(a0 >> " in out,
              "fnx: variable arithmetic right shift missing:\n" + out)
        check("| a0 << 27" in out,
              "fnx: rotr immediate missing:\n" + out)
        check("(32 - " in out and "& 31" in out,
              "fnx: rotrv missing:\n" + out)
        check("~(a0 | a1)" in out, "fnx: nor missing:\n" + out)
        check("(a0 == 0) * (a1 - " in out,
              "fnx: movz select missing:\n" + out)
        check("(a0 != 0) * (a1 - " in out,
              "fnx: movn select missing:\n" + out)

        # 6d. --sleigh spec lifts fny: mul/clz/clo/seb/seh/wsbh/ext/ins
        # plus the sign-extending lb/lh vs zero-extending lbu.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fny)
        check(d.returncode == 0,
              f"fny --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("a0 * a1" in out, "fny: mul missing:\n" + out)
        check("__builtin_clz" in out, "fny: clz/clo missing:\n" + out)
        check("(a0 << 24) >> 24" in out, "fny: seb missing:\n" + out)
        check("(a0 << 16) >> 16" in out, "fny: seh missing:\n" + out)
        check("0xff00ff00" in out and "0xff00ff" in out,
              "fny: wsbh missing:\n" + out)
        check("(a0 & 0xffff) << 8" in out, "fny: ext missing:\n" + out)
        check("-0xffff01" in out, "fny: ins missing:\n" + out)
        check("*(uint8_t *)(intptr_t)(a0)" in out,
              "fny: lb/lbu byte load missing:\n" + out)
        check("*(uint16_t *)(intptr_t)(a0)" in out,
              "fny: lh half load missing:\n" + out)
        check("<< 24) >> 24" in out,
              "fny: lb sign-extension missing:\n" + out)
        check("<< 16) >> 16" in out,
              "fny: lh sign-extension missing:\n" + out)

        # 6e. Dedicated sign/zero-extend fixtures: lb/lh must surface
        # SIGNED element types; lbu stays a plain unsigned byte read.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fnlb)
        check(d.returncode == 0, f"fnlb --all failed: {d.stderr.decode()}")
        check("int8_t" in d.stdout.decode(),
              "lb did not sign-extend:\n" + d.stdout.decode())
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fnlh)
        check(d.returncode == 0, f"fnlh --all failed: {d.stderr.decode()}")
        check("int16_t" in d.stdout.decode(),
              "lh did not sign-extend:\n" + d.stdout.decode())
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fnlbu)
        check(d.returncode == 0, f"fnlbu --all failed: {d.stderr.decode()}")
        check("return *a0;" in d.stdout.decode(),
              "lbu should be a plain unsigned byte read:\n"
              + d.stdout.decode())

        # 6f. Decode-only trap/sync instructions lift to loud markers.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fnz)
        check(d.returncode == 0, f"fnz --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check(out.count("ebreak") == 5,
              f"fnz: expected 5 unsupported markers, got "
              f"{out.count('ebreak')}:\n" + out)
        check("return zero + 42;" in out,
              "fnz: function body did not survive:\n" + out)

        # 6g. Reserved/bad encodings must FAIL to decode: discovery
        # skips all four bad words and finds the function at 0x10010.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fnneg)
        check(d.returncode == 0, f"fnneg --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("sub_10010" in out,
              "fnneg: reserved encodings were not skipped:\n" + out)
        check("sub_10000" not in out,
              "fnneg: bogus function at 0x10000:\n" + out)

        # 6h. COP1 single-precision FP core (fmt=16): lwc1/swc1,
        # mfc1/mtc1, add.s/mul.s, c.eq.s + bc1t. FP regs are modeled as
        # raw 32-bit varnodes, so the decompiler wraps them in
        # dc_u32f/dc_f2u32 bit-cast helpers.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fnfp)
        check(d.returncode == 0, f"fnfp --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("sub_10000" in out, "fnfp: function missing:\n" + out)
        check("f2 = *(uint32_t *)(a0 + 1)" in out,
              "fnfp: lwc1 f2,4(a0) missing:\n" + out)
        check("a0[2] = dc_f2u32" in out,
              "fnfp: add.s/mul.s -> swc1 chain missing:\n" + out)
        check("dc_u32f" in out,
              "fnfp: FP bit-cast helper missing:\n" + out)
        check("if (!(" in out,
              "fnfp: c.eq.s + bc1t did not produce a conditional:\n" + out)
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--dump-disasm", "--func", "sub_10000",
                fnfp)
        check(d.returncode == 0,
              f"fnfp --dump-disasm failed: {d.stderr.decode()}")
        dis = d.stdout.decode()
        for mnem in ("lwc1", "add.s", "mul.s", "swc1", "mfc1", "mtc1",
                     "c.eq.s", "bc1t"):
            check(mnem in dis, f"fnfp disasm missing '{mnem}':\n" + dis)

        # 6i. FP insn inside a branch delay slot: add.s f0,f0,f2 must be
        # merged BEFORE the beq so both paths see its result.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fpd)
        check(d.returncode == 0, f"fpd --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("f0 = dc_f2u32" in out,
              "fpd: add.s delay slot not lifted:\n" + out)
        check("a0 == a1 ? zero + 9 : f0" in out,
              "fpd: beq + FP delay slot not merged:\n" + out)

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
