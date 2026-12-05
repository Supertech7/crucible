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

# fnj.bin: j -> direct Jump edge; jal -> indirect CALL; 0x40000000 is
# an uncovered COP0 encoding (op=16, deliberately not implemented) that
# must halt decode loudly.  (COP1/COP1X leftovers now decode to
# unsupported markers via the spec's catch-all patterns, so the halt
# test uses a non-COP1 opcode.)
FNJ_WORDS = [
    0x08004004, 0x00000000,          # j 0x10010
    0x0C004006, 0x00000000,          # jal 0x10018
    0x24020007, 0x03E00008, 0x00000000,   # @0x10010: addiu v0,7; jr ra; nop
    0x40000000,                            # @0x1001c: COP0 mfc0 (unsupported)
    0x24020009, 0x03E00008, 0x00000000,   # @0x10020: addiu v0,9; jr ra; nop
]

# fnfp.bin: COP1 single-precision core (fmt=16). Exercises:
#   lwc1 f0,0(a0) ; lwc1 f2,4(a0) ; add.s f4,f0,f2 ; mul.s f6,f4,f2
#   swc1 f6,8(a0) ; mfc1 t0,f4 ; mtc1 f0,t1 ; c.eq.s f0,f2 (fcc0)
#   bc1t fcc0,+1 ; nop (delay) ; jr ra ; nop
# FP regs live in the "fp" register space (8-byte double-valued
# varnodes): .s ops narrow operands via FLOAT2FLOAT and store the
# single-rounded result widened to double.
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

# fpx.bin: COP1 .d core + COP1X FMA + conversions + bc1any2t.
#   ldc1 f0,0(a0) ; ldc1 f2,8(a0)
#   add.d f4,f0,f2 ; mul.d f6,f4,f2 ; sdc1 f6,16(a0)
#   madd.d f4,f0,f0,f2 ; msub.s f6,f0,f0,f2 ; nmadd.d f8,f0,f0,f2
#   nmsub.s f10,f0,f0,f2                      (FMA results dead -> DCE)
#   cvt.d.s f10,f0 ; cvt.s.d f12,f10          (dead -> DCE)
#   c.eq.d f0,f2 (fcc0) ; bc1any2t fcc0/fcc1,+2 ; nop ; jr ra ; nop
FPX_WORDS = [
    0xD4800000, 0xD4820008, 0x46220100, 0x46222182, 0xF4860010,
    0x4C020121, 0x4C0201A8, 0x4C020231, 0x4C0202B8,
    0x460002A1, 0x46205320, 0x46220032, 0x45210002,
    0x00000000, 0x03E00008, 0x00000000,
]

# fpx3.bin: FMA + cvt results made live via sdc1/swc1 stores.
#   ldc1 f0,0(a0) ; ldc1 f2,8(a0)
#   madd.d f4,f0,f0,f2 ; sdc1 f4,24(a0)
#   msub.s f6,f2,f0,f2 ; swc1 f6,28(a0)
#   nmadd.d f8,f0,f2,f0 ; sdc1 f8,32(a0)
#   nmsub.s f10,f2,f0,f2 ; swc1 f10,36(a0)
#   cvt.d.s f10,f0 ; sdc1 f10,40(a0)
#   cvt.s.d f12,f10 ; swc1 f12,44(a0)
#   nop ; jr ra ; nop
FPX3_WORDS = [
    0xD4800000, 0xD4820008,
    0x4C020121, 0xF4840018, 0x4C4201A8, 0xE486001C,
    0x4C001231, 0xF4880020, 0x4C4202B8, 0xE48A0024,
    0x460002A1, 0xF48A0028, 0x46205320, 0xE48C002C,
    0x00000000, 0x03E00008, 0x00000000,
]

# fnw.bin: FP rounding/conversion + r6 min/max + indexed load/store.
#   ldc1 f0,0(a0) ; ldc1 f2,8(a0)
#   round.w.s f4,f0 ; round.w.d f6,f2 ; trunc.w.s f8,f0
#   trunc.w.d f16,f2 ; cvt.w.d f10,f2
#   fmin.s f12,f0,f2 ; fmax.d f14,f0,f2           (r6, funct 0x1C/0x1E)
#   sdc1 f4/f6/f8/f16/f10/f12/f14 -> 16..64(a0)   (results observable)
#   lwxc1 f16,t0(a0) ; ldxc1 f18,t1(a0)
#   swxc1 f16,t0(a0) ; sdxc1 f18,t1(a0)           (indexed EA = rs+rt)
#   nop ; jr ra ; nop
FNW_WORDS = [
    0xD4800000, 0xD4820008,
    0x4600010C, 0x4620118C, 0x4600020D,
    0x4620140D, 0x462012A4,
    0x4602031C, 0x4622039E,
    0x4600051B, 0x4620159B,   # class.s f20,f0 ; class.d f22,f2
    0xF4840010, 0xF4860018, 0xF4880020,
    0xF4900028, 0xF48A0030, 0xF48C0038, 0xF48E0040,
    0xF4940048, 0xF4960050,
    0x4C880400, 0x4C890481, 0x4C888008, 0x4C899009,
    0x00000000, 0x03E00008, 0x00000000,
]

# fnc.bin: r6 class.s/.d + fused maddf/msubf .s/.d (funct 0x1B/0x18/0x19).
#   ldc1 f0,0(a0) ; ldc1 f2,8(a0)
#   class.s f4,f0 ; class.d f6,f2
#   maddf.s f8,f0,f2 ; maddf.d f10,f0,f2
#   msubf.s f12,f0,f2 ; msubf.d f14,f0,f2
#   sdc1 -> 16..56(a0) ; nop ; jr ra ; nop
FNC_WORDS = [
    0xD4800000, 0xD4820008,
    0x4600011B, 0x4620119B,
    0x46020218, 0x46220298,
    0x46020319, 0x46220399,
    0xF4840010, 0xF4860018, 0xF4880020,
    0xF48A0028, 0xF48C0030, 0xF48E0038,
    0x00000000, 0x03E00008, 0x00000000,
]

# fpx2.bin: fpx.bin tail + rint.d (funct=0x1A on fmt=17), now LIFTED
# via FLOAT_RINT -> FRoundD (nearbyint), with the result stored via
# sdc1 so it is observable.  (funct=0x1A on fmt=16 is rint.s —
# implemented; 0x0D trunc.w.s, 0x0E/0x0F
# ceil.w/floor.w and 0x20/0x21 cvt.*.w are implemented too — see
# FNW_WORDS/FNM_WORDS.)
FPX2_WORDS = FPX_WORDS[:-3] + [
    0x4620001A, 0xF4800010, 0x03E00008, 0x00000000,
]

# fnp2.bin: 64-bit GPR<->FPR moves (COP1 movc1 rs=1/3/5/7) via the
# FMV_XD/FM V_DX raw bit-reinterpret pair + SUBPIECE/PIECE halves.
#   ldc1 f0,0(a0) ; ldc1 f2,8(a0)
#   dmfc1 t0,f0   -> t0=lo32(f0), t1=hi32(f0)   (GPR pair rt,rt+1)
#   dmtc1 s0,f2   -> f2 = concat(s1:s0)         (GPR pair -> FPR)
#   mfhc1 t2,f0   -> t2=hi32(f0)
#   mthc1 t3,f0   -> f0.hi32 = t3 (low word kept)
#   sw t0,16(a0) ; sw t1,20(a0) ; sw t2,24(a0)
#   sdc1 f0,32(a0) ; sdc1 f2,40(a0)
#   nop ; jr ra ; nop
FNP2_WORDS = [
    0xD4800000, 0xD4820008,
    0x44280000, 0x44B01000, 0x446A0000, 0x44EB0000,
    0xAC880010, 0xAC890014, 0xAC8A0018,
    0xF4800020, 0xF4820028,
    0x00000000, 0x03E00008, 0x00000000,
]

# fnm.bin: FP conditional-move/selects + rounding-to-int + int->FP .w
# converts + indexed-unpaired load/store + COP1X prefx (decode-only hint).
# Every result is stored so nothing is dead-code eliminated.
#   ldc1 f0,0(a0) ; ldc1 f2,8(a0) ; ldc1 f16,16(a0)
#   movf.s f4,f0,fcc2 ; movt.s f6,f2,fcc1 ; movf.d f8,f0,fcc0
#   movt.d f10,f2,fcc3 ; movz.s f12,f0,t0 ; movn.s f14,f2,a0
#   movz.d f18,f0,s0 ; movn.d f20,f2,t1 ; sel.s f22,f4,f6 ; sel.d f24,f8,f10
#   seleqz.s f26,f2,f0 ; selnez.d f28,f10,f8
#   cvt.s.w f1,f6 ; cvt.d.w f3,f10 ; ceil.w.s f5,f2 ; floor.w.d f7,f10
#   luxc1 f0,t0(a0) ; suxc1 f2,t1(a0) ; prefx t2,a0(0)
#   swc1/sdc1 -> 64..152(a0) ; nop ; jr ra ; nop
FNM_WORDS = [
    0xD4800000, 0xD4820008, 0xD4900010,
    0x46080111, 0x46051191, 0x46200211, 0x462D1291,
    0x46080312, 0x46041393, 0x46300492, 0x46291513,
    0x46062590, 0x462A4610, 0x46001694, 0x46285717,
    0x46803060, 0x468050E1, 0x4600114E, 0x462051CF,
    0x4C880005, 0x4C89100D, 0x4C8A000F,
    0xE4840040, 0xE4860044, 0xF4880048, 0xF48A0050,
    0xE48C0058, 0xE48E005C, 0xF4920060, 0xF4940068,
    0xE4960070, 0xF4980074, 0xE49A007C, 0xF49C0080,
    0xE4810088, 0xF483008C, 0xE4850094, 0xF4870098,
    0x00000000, 0x03E00008, 0x00000000,
]

# fpu.bin: FP unary + precision converts observable via stores.
#   ldc1 f0,0(a0) ; ldc1 f2,8(a0)
#   sqrt.d f4,f0 ; sdc1 f4,16(a0)   abs.d f6,f0 ; sdc1 f6,24(a0)
#   neg.d f8,f0 ; sdc1 f8,32(a0)
#   sqrt.s f10,f0 ; swc1 f10,40(a0) abs.s f12,f0 ; swc1 f12,44(a0)
#   neg.s f14,f0 ; swc1 f14,48(a0)  mov.s f16,f0 ; swc1 f16,52(a0)
#   mov.d f18,f0 ; sdc1 f18,56(a0)
#   c.olt.s f0,f2 (fcc1) ; bc1tl fcc1,+4 ; nop ; jr ra ; nop
FPU_WORDS = [
    0xD4800000, 0xD4820008,
    0x46200104, 0xF4840010, 0x46200185, 0xF4860018,
    0x46200207, 0xF4880020,
    0x46000284, 0xE48A0028, 0x46000305, 0xE48C002C,
    0x46000387, 0xE48E0030, 0x46000406, 0xE4900034,
    0x46200486, 0xF4920038,
    0x46020134, 0x45070004, 0x00000000, 0x03E00008, 0x00000000,
]

# fnq.bin: r6 rint.s + the cmp.*.s condition family (fmt=20).
#   ldc1 f0,0(a0) ; ldc1 f2,8(a0)
#   rint.s f4,f0                       (funct=0x1A on fmt=16)
#   cmp.eq.s f8,f0,f2    cmp.un.s f10,f0,f2   cmp.or.s f12,f0,f2
#   cmp.ne.s f14,f0,f2   cmp.ult.s f16,f0,f2  cmp.sle.s f18,f0,f2
#   cmp.saf.s f20,f0,f2  cmp.sune.s f22,f0,f2
#   sdc1 -> 16..80(a0) ; nop ; jr ra ; nop
# cmp masks are all-ones/all-zeros bit patterns stored through the
# FMV_WX int->float-bits view (dc_u32f recovers the low word).
FNQ_WORDS = [
    0xD4800000, 0xD4820008,
    0x4600011A,
    0x46820202, 0x46820281, 0x46820311, 0x46820393,
    0x46820405, 0x4682048E, 0x46820508, 0x4682059A,
    0xF4840010, 0xF4880018, 0xF48A0020, 0xF48C0028, 0xF48E0030,
    0xF4900038, 0xF4920040, 0xF4940048, 0xF4960050,
    0x00000000, 0x03E00008, 0x00000000,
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
        fpx = os.path.join(td, "fpx.bin")
        fpx3 = os.path.join(td, "fpx3.bin")
        fpx2 = os.path.join(td, "fpx2.bin")
        fnq = os.path.join(td, "fnq.bin")
        fpu = os.path.join(td, "fpu.bin")
        fnw = os.path.join(td, "fnw.bin")
        fnc = os.path.join(td, "fnc.bin")
        fnm = os.path.join(td, "fnm.bin")
        fnp2 = os.path.join(td, "fnp2.bin")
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
        open(fpx, "wb").write(be32(FPX_WORDS))
        open(fpx3, "wb").write(be32(FPX3_WORDS))
        open(fpx2, "wb").write(be32(FPX2_WORDS))
        open(fnq, "wb").write(be32(FNQ_WORDS))
        open(fpu, "wb").write(be32(FPU_WORDS))
        open(fnw, "wb").write(be32(FNW_WORDS))
        open(fnc, "wb").write(be32(FNC_WORDS))
        open(fnm, "wb").write(be32(FNM_WORDS))
        open(fnp2, "wb").write(be32(FNP2_WORDS))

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
        # mfc1/mtc1, add.s/mul.s, c.eq.s + bc1t. FP regs live in the
        # "fp" register space (8-byte double-valued varnodes): lwc1
        # narrows the loaded single and widens to double, .s arith
        # narrows operands to single and stores the result widened,
        # swc1 narrows back to a 4-byte store, and mfc1/mtc1 go through
        # the FP<->int bit views (dc_f2u32/dc_u32f helpers).
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fnfp)
        check(d.returncode == 0, f"fnfp --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("sub_10000" in out, "fnfp: function missing:\n" + out)
        check("double f2 = (*(float *)" in out and "a0 + 4" in out,
              "fnfp: lwc1 f2,4(a0) missing:\n" + out)
        check("*(float *)(intptr_t)((int32_t *)((intptr_t)a0 + 8))"
              in out,
              "fnfp: add.s/mul.s -> swc1 chain missing:\n" + out)
        check("dc_u32f" in out,
              "fnfp: mtc1 bit-view helper missing:\n" + out)
        check("dc_f2u32" in out or "if (!(" in out,
              "fnfp: c.eq.s + bc1t did not produce a conditional:\n" + out)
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
        check("f0 = " in out and "a0 == a1" in out,
              "fpd: add.s delay slot not lifted:\n" + out)
        check("a0 == a1 ? zero + 9" in out,
              "fpd: beq + FP delay slot not merged:\n" + out)

        # 6j. COP1 .d core + COP1X FMA + conversions + bc1any2t (fpx):
        # ldc1/sdc1 are plain 64-bit double accesses; add.d/mul.d are
        # double-precision; c.eq.d + bc1any2t test FCC pairs.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fpx)
        check(d.returncode == 0, f"fpx --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        # struct inference may fold the accesses into "->f_N" members;
        # either spelling is a 64-bit double memory access.
        check("*(double *)" in out or ")->f_" in out,
              "fpx: ldc1/sdc1 double access missing:\n" + out)
        check("(f0 + f2) * f2" in out,
              "fpx: add.d/mul.d chain missing:\n" + out)
        check("f0 == f2" in out,
              "fpx: c.eq.d compare missing:\n" + out)
        check("fcc" in out,
              "fpx: bc1any2t FCC-pair test missing:\n" + out)
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--dump-disasm", "--func", "sub_10000",
                fpx)
        check(d.returncode == 0,
              f"fpx --dump-disasm failed: {d.stderr.decode()}")
        dis = d.stdout.decode()
        for mnem in ("ldc1", "add.d", "mul.d", "sdc1", "madd.d",
                     "msub.s", "nmadd.d", "nmsub.s", "cvt.d.s",
                     "cvt.s.d", "c.eq.d", "bc1any2t"):
            check(mnem in dis, f"fpx disasm missing '{mnem}':\n" + dis)

        # 6k. FMA + conversions made live via stores (fpx3): MIPS32r2
        # madd.* are UNFUSED — the product is rounded to the operand
        # precision, then added with a second rounding (MIPS32 Vol. II;
        # unlike PPC fmadd / MIPS32r6 maddf.*).  So there is NO IR Fma
        # node: madd/msub print as mul-then-add/sub, nmsub as
        # addend-minus-product, and nmadd negates the product via
        # copysign (SGNJN) before subtracting.  cvt.d.s is the identity
        # on widened-single data, cvt.s.d narrows to float.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fpx3)
        check(d.returncode == 0, f"fpx3 --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("(f0 * f2) + f0" in out,
              "fpx3: madd.d unfused mul+add missing:\n" + out)
        check("* (float)(((float)(f2))))) - (float)(((float)(f2)))" in out,
              "fpx3: msub.s product-minus-addend missing:\n" + out)
        check("copysign(((f2 * f0))" in out,
              "fpx3: nmadd.d product negation missing:\n" + out)
        check("(float)(f2))) - (float)(((float)(((float)(f0)))" in out,
              "fpx3: nmsub.s addend-minus-product missing:\n" + out)
        check("fma(" not in out and "fmaf(" not in out,
              "fpx3: fused Fma node leaked — r2 madd.* must be unfused:\n"
              + out)

        # 6l. rint.d (funct=0x1A on fmt=17, fpx2) lifts via
        # FLOAT_RINT -> FRoundD: the stored result must show
        # nearbyint() and no unsupported marker may appear.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fpx2)
        check(d.returncode == 0, f"fpx2 --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("nearbyint(" in out,
              "fpx2: rint.d did not produce nearbyint:\n" + out)
        check("ebreak" not in out and "unsupported" not in out.lower(),
              "fpx2: unexpected unsupported marker:\n" + out)

        # 6m. FP unary ops + bc1tl (fpu): sqrt/abs/neg/mov in both
        # precisions, observable through sdc1/swc1 stores.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fpu)
        check(d.returncode == 0, f"fpu --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("sqrt(f0)" in out, "fpu: sqrt.d missing:\n" + out)
        check("sqrtf(" in out, "fpu: sqrt.s missing:\n" + out)
        check("copysign" in out, "fpu: abs/neg copysign missing:\n" + out)
        check("f0 < f2" in out,
              "fpu: c.olt.s + bc1tl conditional missing:\n" + out)

        # 6n. FP rounding/conversion + r6 min/max + indexed load/store
        # (fnw): round.w/cvt.w use TRUNC -> FCvtW* (nearbyint =
        # round-half-even, the FCSR RM=nearest default); trunc.w adds
        # the toward-zero overshoot correction; results are stored as
        # int bit-patterns via the FMV_WX widen chain (dc_u32f).
        # fmin/fmax are r6 minNum/maxNum -> fminf/fmax.  The indexed
        # forms compute EA = rs + rt (a0 + t0 / a0 + t1).
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fnw)
        check(d.returncode == 0, f"fnw --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("nearbyint" in out,
              "fnw: round.w/cvt.w -> FCvtW* nearbyint missing:\n" + out)
        check("dc_u32f" in out,
              "fnw: int-pattern FPR store (FMV_WX widen) missing:\n" + out)
        check("fminf(" in out, "fnw: fmin.s missing:\n" + out)
        check("fmax(" in out, "fnw: fmax.d missing:\n" + out)
        check("dc_fclass_s" in out and "dc_fclass_d" in out,
              "fnw: class.s/class.d -> FClass bitmask missing:\n" + out)
        check("a0 + t0" in out and "a0 + t1" in out,
              "fnw: indexed EA = rs+rt missing:\n" + out)
        check("ebreak" not in out and "unsupported" not in out.lower(),
              "fnw: unexpected unsupported marker:\n" + out)
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--dump-disasm", "--func", "sub_10000",
                fnw)
        check(d.returncode == 0,
              f"fnw --dump-disasm failed: {d.stderr.decode()}")
        dis = d.stdout.decode()
        for mnem in ("round.w.s", "round.w.d", "trunc.w.s", "trunc.w.d",
                     "cvt.w.d", "fmin.s", "fmax.d", "class.s", "class.d",
                     "lwxc1", "ldxc1", "swxc1", "sdxc1"):
            check(mnem in dis, f"fnw disasm missing '{mnem}':\n" + dis)

        # 6o. r6 class.s/.d + fused maddf/msubf .s/.d (fnc): class maps
        # the IR FClass bitmask onto the MIPS mask and stores it as an
        # int bit-pattern (dc_fclass_* helper + dc_u32f widen);
        # maddf/msubf are SINGLE-rounding fused ops -> IR Fma
        # (fmaf/fma), unlike the r2 unfused madd.* checked in 6k.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fnc)
        check(d.returncode == 0, f"fnc --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("dc_fclass_s" in out and "dc_fclass_d" in out,
              "fnc: class.s/class.d mask missing:\n" + out)
        check("fmaf(" in out and "fma(" in out,
              "fnc: fused maddf/msubf Fma node missing:\n" + out)
        check("ebreak" not in out and "unsupported" not in out.lower(),
              "fnc: unexpected unsupported marker:\n" + out)
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--dump-disasm", "--func", "sub_10000",
                fnc)
        check(d.returncode == 0,
              f"fnc --dump-disasm failed: {d.stderr.decode()}")
        dis = d.stdout.decode()
        for mnem in ("class.s", "class.d", "maddf.s", "maddf.d",
                     "msubf.s", "msubf.d"):
            check(mnem in dis, f"fnc disasm missing '{mnem}':\n" + dis)

        # 6p. FP conditional moves/selects + ceil.w/floor.w + cvt.*.w +
        # luxc1/suxc1 + prefx (fnm): SELECT cond/then/else -> IR Select
        # (C ternary); movf/movt test the FCC, movz/movn the GPR;
        # sel.*/seleqz/selnez test BIT 0 of the raw FPR pattern
        # (MIPS32r6 SEL.fmt/SELEQZ.fmt/SELNEZ.fmt — NOT the sign bit)
        # via FMV_XW(...) & 1; ceil/floor.w synthesize round-to-int
        # from TRUNC + compares; cvt.*.w are int32-bit-pattern ->
        # float/double converts; luxc1/suxc1 are aligned-equivalent
        # word load/store; prefx is a decode-only nop.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fnm)
        check(d.returncode == 0, f"fnm --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("ebreak" not in out and "unsupported" not in out.lower(),
              "fnm: unexpected unsupported marker:\n" + out)
        # FCC-conditional moves and GPR-conditional moves are ternaries.
        check("fcc2 ?" in out and "fcc1 ?" in out and "fcc3 ?" in out,
              "fnm: movf/movt FCC ternaries missing:\n" + out)
        check("t0 == 0 ?" in out and "a0 != 0 ?" in out,
              "fnm: movz/movn GPR ternaries missing:\n" + out)
        # sel.*/seleqz/selnez: bit-0-of-FPR-pattern tests (r6 semantics).
        check("& 1" in out and "== 0 ?" in out and "!= 0 ?" in out,
              "fnm: sel.* bit0 FPR selects missing:\n" + out)
        # cvt.*.w: int32 bit pattern -> numeric float/double convert.
        check("dc_f2u32" in out,
              "fnm: cvt.*.w/sel FMV_XW view missing:\n" + out)
        # ceil.w/floor.w synthesize an integral float via TRUNC path.
        check("nearbyint" in out,
              "fnm: ceil.w/floor.w TRUNC synthesis missing:\n" + out)
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--dump-disasm", "--func", "sub_10000",
                fnm)
        check(d.returncode == 0,
              f"fnm --dump-disasm failed: {d.stderr.decode()}")
        dis = d.stdout.decode()
        for mnem in ("movf.s", "movt.s", "movf.d", "movt.d",
                     "movz.s", "movn.s", "movz.d", "movn.d",
                     "sel.s", "sel.d", "seleqz.s", "selnez.d",
                     "cvt.s.w", "cvt.d.w", "ceil.w.s", "floor.w.d",
                     "luxc1", "suxc1", "prefx"):
            check(mnem in dis, f"fnm disasm missing '{mnem}':\n" + dis)

        # 6q. r6 rint.s + cmp.*.s family (fnq): rint.s is round-to-
        # nearest-integral FP->FP — modeled as a guarded TRUNC +
        # copysign restore for |x| < 2^23 (8388608), exact for the
        # single-precision range; cmp.*.s writes an all-ones/all-zeros
        # mask into the FPR via the FMV_WX int-bits view (dc_u32f
        # recovers it).  cmp.or/ne/sune exercise the cond4 XOR
        # (less/equal/unordered) predicate formula including the
        # unordered (dc_fclass_s NaN) terms; cmp.saf is the constant
        # all-zero mask.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fnq)
        check(d.returncode == 0, f"fnq --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("ebreak" not in out and "unsupported" not in out.lower(),
              "fnq: unexpected unsupported marker:\n" + out)
        check("nearbyint" in out and "8388608" in out,
              "fnq: rint.s guarded TRUNC synthesis missing:\n" + out)
        check("dc_u32f" in out and "dc_fclass_s" in out,
              "fnq: cmp.*.s mask/FCLASS terms missing:\n" + out)
        check("(float)(((float)(f2)))" in out,
              "fnq: cmp.*.s f2 operand missing:\n" + out)
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--dump-disasm", "--func", "sub_10000",
                fnq)
        check(d.returncode == 0,
              f"fnq --dump-disasm failed: {d.stderr.decode()}")
        dis = d.stdout.decode()
        for mnem in ("rint.s", "cmp.eq.s", "cmp.un.s", "cmp.or.s",
                     "cmp.ne.s", "cmp.ult.s", "cmp.sle.s", "cmp.saf.s",
                     "cmp.sune.s"):
            check(mnem in dis, f"fnq disasm missing '{mnem}':\n" + dis)

        # 6r. 64-bit GPR<->FPR moves (fnp2): dmfc1/dmtc1 move the full
        # 64-bit FPR pattern to/from a GPR PAIR (rt low word, rt+1 high
        # word via the 'regpair' pattern item); mfhc1/mthc1 move only
        # the high word.  All go through FMV_XD (double bits -> int64,
        # union-pun print) / FMV_DX (int64 -> double, dc_u64d) plus
        # SUBPIECE/PIECE word extracts — exact bit moves, no numeric
        # conversion.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fnp2)
        check(d.returncode == 0, f"fnp2 --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("ebreak" not in out and "unsupported" not in out.lower(),
              "fnp2: unexpected unsupported marker:\n" + out)
        check("dc_u64d" in out,
              "fnp2: dmtc1/mthc1 FMV_DX->dc_u64d widen missing:\n" + out)
        check("uint64_t u;" in out,
              "fnp2: FMV_XD union-pun print missing:\n" + out)
        check(">> 32" in out,
              "fnp2: high-word SUBPIECE extract missing:\n" + out)
        check("<< 32" in out,
              "fnp2: GPR-pair PIECE reassembly missing:\n" + out)
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--dump-disasm", "--func", "sub_10000",
                fnp2)
        check(d.returncode == 0,
              f"fnp2 --dump-disasm failed: {d.stderr.decode()}")
        dis = d.stdout.decode()
        for mnem in ("dmfc1", "dmtc1", "mfhc1", "mthc1"):
            check(mnem in dis, f"fnp2 disasm missing '{mnem}':\n" + dis)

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
