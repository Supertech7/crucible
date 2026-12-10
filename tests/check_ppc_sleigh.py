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
  * bc (pc-relative conditional branch) -> real CondJump edge via the
    `pc` pseudo-varnode: the BO/BI condition folds to a ternary on the
    `cr` register; divw/mullw/or block -> decompiles.
  * cmpw/cmpwi/cmplw/cmplwi write CR fields and the record (".")
    forms write CR0, so bc conditions on produced fields are real
    data-dependent expressions (signed vs unsigned compares,
    sign-extended immediates, per-field crfd, opaque `xer` SO bit).
  * mcrf (CR field copy) and mcrxr (XER[0:3] -> CR field + clear,
    positional SO->LT/OV->GT/CA->EQ) lift for real; addic produces
    XER[OV] so mcrxr observes a real overflow_add flag.
  * FP single (.s, primary 59) and double (.d, primary 63) coverage:
    lfs/lfsu/stfs/stfsu lift as `*(float *)`, lfd/lfdu/stfd/stfdu as
    `*(double *)`; fr0..31 are 8-byte double-valued registers so .s ops
    round through single and .d ops are native double arithmetic;
    fcmpu/fcmpo write real CR fields feeding bc conditions; fmadd
    family lifts to IR Fma (fma/fmaf), indexed lfsx/lfdx/stfsx/stfdx
    forms lift as rA+rB accesses, fcfid/fctiw-family conversions lift
    as FPR<->double/int casts (fcfid is the exact int64-bits->double
    reassembly), stfiwx stores the FPR low word as an integer, the
    FPSCR moves (mtfsfi/mtfsf/mtfsb0/mtfsb1/mcrfs + "." record
    variants) lift against the opaque `fpscr` register, fsel lifts to
    a SELECT ternary, and the frin/friz/frip/frim + fres/frsqrte
    estimate ops and mffs/mffs. stay decode-only (loud ebreak marker).
  * b (pc-relative unconditional branch) -> direct Jump/tail-call edge;
    bl -> call statement + lr link write; bc CTR-loop (bdnz-style) ->
    do-while; ba (absolute branch) -> direct Jump edge; sc ->
    decode-only ebreak marker; bcctr (BO!=20 conditional CTR branch) ->
    conditional indirect `if (cond) goto *ctr` with a real fall-through.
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
    # bd is a signed 14-bit field; mask so negative offsets (backward
    # branches) encode correctly.
    return (16 << 26) | (bo << 21) | (bi << 16) | ((bd & 0x3FFF) << 2) | (aa << 1) | lk


def liform(li, aa, lk):
    return (18 << 26) | ((li & 0xFFFFFF) << 2) | (aa << 1) | lk


def x19form(bo, bi, xo, lk=0):
    # x19 token: op[31:26] bo[25:21] bi[20:16] pad[15:11] xo[10:1] lk[0]
    # (pad is fixed 0 in the spec).
    return ((19 << 26) | (bo << 21) | (bi << 16)
            | (xo << 1) | lk)


def cwtype(op, crfd, ra, simm):
    # cwtype token: op[31:26] crfd[25:23] l[22] z[21] ra[20:16]
    #               simm/ui[15:0]  (l=z=0 fixed in the spec)
    return ((op << 26) | (crfd << 23) | (ra << 16) | (simm & 0xFFFF))


def cptype(crfd, ra, rb, xo):
    # cptype token: op=31, crfd[25:23] l[22] z[21] ra[20:16] rb[15:11]
    #               xo[10:1] rc[0]  (l=z=rc=0 fixed; xo 0=cmpw 32=cmplw)
    return ((31 << 26) | (crfd << 23) | (ra << 16) | (rb << 11)
            | (xo << 1))


def crform(xo, bd, ba, bb):
    # crtype token (op 19 cr-logical): crbd[25:21] crba[20:16]
    # crbb[15:11] xo[10:1] lk[0]=0.  crb* are 5-bit CR *bit* indices
    # (4*field + bitpos; bitpos 0=LT 1=GT 2=EQ 3=SO).
    # xo: 257 crand 129 crandc 289 creqv 225 crnand 33 crnor
    #     449 cror 417 crorc 193 crxor
    return ((19 << 26) | (bd << 21) | (ba << 16) | (bb << 11)
            | (xo << 1))


def mtcrf(rs, fxm):
    # mttype token (op 31 XO 144): rs[25:21] z1[20]=0 fxm[19:12]
    # z2[11]=0 xo[10:1]=144 rc[0]=0.  fxm bit (7-i) gates CR field i.
    return ((31 << 26) | (rs << 21) | (fxm << 12) | (144 << 1))


def mcrf(crfd, crfs):
    # mcrftype token (op 19, XO=0): crfd[25:23] rsv[22:21]=0
    # crfs[20:18] pad[17:0]=0.  CR field crfD <- CR field crfS.
    return (19 << 26) | (crfd << 23) | (crfs << 18)


def mcrxr(crfd):
    # mcrxrtype token (op 31 XO 512): crfd[25:23] pad[22:11]=0
    # xo[10:1]=512 lk[0]=0.  CR field crfD <- XER[0:3]; XER[0:3] <- 0.
    return (31 << 26) | (crfd << 23) | (512 << 1)


def rlm(rs, ra, sh, mb, me, rc=0, op=21):
    # rmtype token (op 21 rlwinm / op 20 rlwimi): rs[25:21] ra[20:16]
    # sh[15:11] mb[10:6] me[5:1] rc[0]
    return ((op << 26) | (rs << 21) | (ra << 16) | (sh << 11)
            | (mb << 6) | (me << 1) | rc)


def rwnm(rs, ra, rb, mb, me, rc=0):
    # rwnmtype token (op 23 rlwnm): rs[25:21] ra[20:16] rb[15:11]
    # mb[10:6] me[5:1] rc[0] — same layout as rlm but the rotate
    # count is the RB register (&31), not an immediate.
    return ((23 << 26) | (rs << 21) | (ra << 16) | (rb << 11)
            | (mb << 6) | (me << 1) | rc)


def iseltype(rt, ra, rb, crb):
    # iseltype token (op 31 XO[5:1]=15): rt[25:21] ra[20:16]
    # rb[15:11] crb[10:6] xo[5:1] z[0]=0.  crb is a 5-bit CR bit
    # index (4*field+bitpos; bitpos 0=LT 1=GT 2=EQ 3=SO).
    return ((31 << 26) | (rt << 21) | (ra << 16) | (rb << 11)
            | (crb << 6) | (15 << 1))


def fatype(op, frt, fra, frb, frc, xo, rc=0):
    # fatype token (FP A-form): op[31:26] frt[25:21] fra[20:16]
    # frb[15:11] frc[10:6] xo[5:1] rc[0].  Single-precision ops use
    # op=59 (fadds XO=21 fsubs=20 fdivs=18 fsqrts=22 fmuls=25);
    # fmuls takes its third operand in frc (frb=0), fsqrts is unary on
    # frb (fra=frc=0).
    return ((op << 26) | (frt << 21) | (fra << 16) | (frb << 11)
            | (frc << 6) | (xo << 1) | rc)


def fxtype(op, frt, frb, xo, rc=0):
    # fxtype token (FP X-form unary, op 63): frt[25:21] pad[20:16]=0
    # frb[15:11] xo[10:1] rc[0].  fmr XO=72 fneg=40 fabs=264 frsp=12.
    return ((op << 26) | (frt << 21) | (frb << 11) | (xo << 1) | rc)


def fcmpf(crfd, fra, frb, xo=0):
    # fcmpform token (fcmpu/fcmpo, op 63): crfd[25:23] pad[22:21]=0
    # fra[20:16] frb[15:11] xo[10:1] (0=fcmpu 32=fcmpo) rc[0]=0.
    return ((63 << 26) | (crfd << 23) | (fra << 16) | (frb << 11)
            | (xo << 1))


def fdtype(op, frt, ra, simm):
    # fdtype token (FP D-form): op[31:26] frt[25:21] ra[20:16]
    # simm[15:0].  lfs=48 lfsu=49 lfd=50 lfdu=51
    # stfs=52 stfsu=53 stfd=54 stfdu=55.
    return ((op << 26) | (frt << 21) | (ra << 16) | (simm & 0xFFFF))


def fidxform(frt, ra, rb, xo):
    # fidxform token (FP indexed X-form, op 31): frt[25:21]
    # ra[20:16] rb[15:11] xo[10:1] rc[0]=0.
    # lfsx=535 lfsux=567 lfdx=599 lfdux=631
    # stfsx=663 stfsux=695 stfdx=727 stfdux=759.
    return ((31 << 26) | (frt << 21) | (ra << 16) | (rb << 11)
            | (xo << 1))


def fcvttype(d, s, xo):
    # fcfitype/fctitype share one layout (primary 63 X-form):
    # d[25:21] (FP dest) pad[20:16]=0 s[15:11] (FPR src — fcfid reads
    # the raw int64 bits, fcti* read a double) xo[10:1] rc[0]=0.
    # fcfid=846 fctiw=14 fctiwz=15 fctid=814 fctidz=815.
    return ((63 << 26) | (d << 21) | (s << 11) | (xo << 1))


def fpscmove(x, xo, rc=0):
    # fpsbtype token (mtfsb0/mtfsb1, op 63): bt[25:21] pad[20:11]=0
    # xo[10:1] rc[0].  mtfsb1=38 (set), mtfsb0=70 (clear); bt is the
    # FPSCR bit index IBM-numbered (v=0 is the MSB).
    return (63 << 26) | (x << 21) | (xo << 1) | rc


def mtfsf(flm, frb, l=0, w=0, rc=0):
    # mtfsftype token (op 63 XO 711, XFL): l[25] flm[24:17] w[16]
    # frb[15:11] xo[10:1] rc[0].  flm bit (7-i) gates FPSCR field i.
    return ((63 << 26) | (l << 25) | ((flm & 0xFF) << 17) | (w << 16)
            | (frb << 11) | (711 << 1) | rc)


def mtfsfi(bf, u, rc=0):
    # mtfsiitype token (op 63 XO 134): bf[25:23] z[22:21]=0
    # pad[20:16]=0 u[15:12] z[11]=0 xo[10:1] rc[0].
    return (63 << 26) | (bf << 23) | ((u & 0xF) << 12) | (134 << 1) | rc


def mcrfs(bf, bfa):
    # mcrfstype token (op 63 XO 64): bf[25:23] z[22:21]=0 bfa[20:18]
    # z[17:16]=0 pad[15:11]=0 xo[10:1] z[0]=0.
    # CR field bf <- FPSCR field bfa.
    return (63 << 26) | (bf << 23) | (bfa << 18) | (64 << 1)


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

# fn2.bin: bc (conditional edge on `cr`) + divw/mullw/mr block.
#   @0x10000: bc 12,0,+2 -> 0x10008 (blr) ; li r3,42 ; blr
#   @0x1000c: divw r11,r12,r3 ; mullw r12,r11,r3 ; mr r3,r12 ; blr
# (No cmp/record insn precedes the bc, so `cr` is still an opaque
# input here — the condition stays symbolic rather than vacuous.)
FN2_WORDS = [
    bcform(12, 0, 2, 0, 0),       # bc -> conditional edge on `cr`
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

# fnb.bin: b (AA=0 pc-relative) -> direct Jump edge -> tail call.
#   @0x10000: b +0x10 -> 0x10010 ; blr ; nop ; nop
#   @0x10010: li r3,7 ; blr
FNBR_WORDS = [
    liform(4, 0, 0),              # b 0x10010
    0x4E800020,                   # blr
    iform(24, 0, 0, 0),           # nop
    iform(24, 0, 0, 0),           # nop
    ityp(14, 3, 0, 7),            # li r3,7
    0x4E800020,                   # blr
]

# fnc.bin: bl (AA=0 pc-relative, LK=1) -> CALL stmt + lr=pc+4 link
# write; callee stores through sp so the call is not dead-code-eliminated.
#   @0x10000: bl +0x10 -> 0x10010 ; li r3,1 ; blr ; nop
#   @0x10010: stw r3,0(r1) ; blr
FNC_WORDS = [
    liform(4, 0, 1),              # bl 0x10010
    ityp(14, 3, 0, 1),            # li r3,1
    0x4E800020,                   # blr
    iform(24, 0, 0, 0),           # nop
    ityp(36, 3, 1, 0),            # stw r3,0(r1)
    0x4E800020,                   # blr
]

# fnl.bin: bc CTR-loop (BO=16 -> decrement CTR, branch while CTR!=0,
# bd=-1 -> self-loop on the bc's own block predecessor) -> do-while.
#   li r3,3 ; mtctr r3 ; li r4,r4+1 ; bc 16,0,-1 ; blr
FNL_WORDS = [
    ityp(14, 3, 0, 3),            # li r3,3
    spr(31, 3, 9, 467),           # mtctr r3
    ityp(14, 4, 4, 1),            # addi r4,r4,1
    bcform(16, 0, -1, 0, 0),      # bc -> loop back to 0x10008
    0x4E800020,                   # blr
]

# fnbc.bin: conditional bcctr (BO=4 BI=0 -> CR-bit condition, CTR
# decrement by 0) -> conditional indirect branch `if (cond) goto *ctr`
# with a real fall-through edge.
#   @0x10000: bcctr ; li r3,7 ; blr
FNBC_WORDS = [
    x19form(4, 0, 528),           # bcctr: if (cond) goto *ctr
    ityp(14, 3, 0, 7),            # li r3,7
    0x4E800020,                   # blr
]

# fnbcl.bin: conditional bclrl (BO=4 BI=0 -> CR-bit condition, no CTR
# decrement, LK=1) -> UNCONDITIONAL lr=pc+4 link write plus a
# conditional indirect call through the OLD lr value (CCALLIND ->
# Stmt::cond on a Call; control always falls through).
#   @0x10000: bclrl ; li r3,7 ; blr
FNBBCL_WORDS = [
    x19form(4, 0, 16, 1),          # bclrl: lr=pc+4; if (cond) call *lr_old
    ityp(14, 3, 0, 7),             # li r3,7
    0x4E800020,                    # blr
]

# fnbcc.bin: conditional bcctrl (XO=528, LK=1) -> lr=pc+4 plus a
# conditional indirect call through ctr (post-decrement value, same
# as bcctr — BO=4 does not decrement).
#   @0x10000: bcctrl ; li r3,7 ; blr
FNBBCC_WORDS = [
    x19form(4, 0, 528, 1),         # bcctrl: lr=pc+4; if (cond) call *ctr
    ityp(14, 3, 0, 7),             # li r3,7
    0x4E800020,                    # blr
]

# fncmp.bin: cmpwi cr0,r3,0 + bc on cr0.EQ (BI=2) -> data-dependent
# CondJump: the condition is the signed compare of a0 against 0.
#   @0x10000: cmpwi cr0,r3,0 ; bc BO=4 BI=2 -> 0x10010 (bne)
#   @0x10008: li r3,1 ; b -> 0x10014 ; @0x10010: li r3,0 ; @0x10014: blr
FNCMP_WORDS = [
    cwtype(11, 0, 3, 0),          # cmpwi cr0,r3,0
    bcform(4, 2, 3, 0, 0),        # bc -> 0x10010 when cr0.EQ == 0
    ityp(14, 3, 0, 1),            # li r3,1
    liform(2, 0, 0),              # b -> 0x10014
    ityp(14, 3, 0, 0),            # li r3,0
    0x4E800020,                   # blr
]

# fncmp2.bin: cmpw cr1,r3,r4 + bc on cr1.GT (BI=4*1+1=5) -> per-field
# CR modeling: field 1 sits at cr bits [24..27], condition reads
# (cr >> 26) & 1.
#   @0x10000: cmpw cr1,r3,r4 ; bc BO=12 BI=5 -> 0x1000c
#   @0x10008: li r3,11 ; blr ; @0x10010: li r3,22 ; blr
FNCMP2_WORDS = [
    cptype(1, 3, 4, 0),           # cmpw cr1,r3,r4
    bcform(12, 5, 2, 0, 0),       # bc -> 0x1000c when cr1.GT == 1
    ityp(14, 3, 0, 11),           # li r3,11
    0x4E800020,                   # blr
    ityp(14, 3, 0, 22),           # li r3,22
    0x4E800020,                   # blr
]

# fnsxt.bin: cmpwi cr0,r3,-1 -> the 16-bit SIMM is sign-extended, so
# the compares are against -1, not 65535.
#   @0x10000: cmpwi cr0,r3,-1 ; bc BO=12 BI=2 -> 0x1000c (beq)
#   @0x10008: li r3,7 ; blr ; @0x10010: li r3,8 ; blr
FNSXT_WORDS = [
    cwtype(11, 0, 3, 0xFFFF),     # cmpwi cr0,r3,-1
    bcform(12, 2, 2, 0, 0),       # bc -> 0x1000c when cr0.EQ == 1
    ityp(14, 3, 0, 7),            # li r3,7
    0x4E800020,                   # blr
    ityp(14, 3, 0, 8),            # li r3,8
    0x4E800020,                   # blr
]

# fnupc.bin: cmplwi cr0,r3,0xffff -> UNSIGNED compares (UI is
# zero-extended; LT/GT must not sign-extend).
#   @0x10000: cmplwi cr0,r3,0xffff ; bc BO=4 BI=2 -> 0x1000c (bne)
#   @0x10008: li r3,7 ; blr ; @0x10010: li r3,8 ; blr
FNUPC_WORDS = [
    cwtype(10, 0, 3, 0xFFFF),     # cmplwi cr0,r3,0xffff
    bcform(4, 2, 2, 0, 0),        # bc -> 0x1000c when cr0.EQ == 0
    ityp(14, 3, 0, 7),            # li r3,7
    0x4E800020,                   # blr
    ityp(14, 3, 0, 8),            # li r3,8
    0x4E800020,                   # blr
]

# fnrec.bin: andi. r3,r3,1 (always-record I-form) writes CR0, then bc
# on cr0.EQ -> condition is a signed compare of (a0 & 1) against 0.
#   @0x10000: andi. r3,r3,1 ; bc BO=12 BI=2 -> 0x1000c (beq)
#   @0x10008: li r3,7 ; blr ; @0x10010: li r3,8 ; blr
FNREC_WORDS = [
    iform(28, 3, 3, 1),           # andi. r3,r3,1
    bcform(12, 2, 2, 0, 0),       # bc -> 0x1000c when cr0.EQ == 1
    ityp(14, 3, 0, 7),            # li r3,7
    0x4E800020,                   # blr
    ityp(14, 3, 0, 8),            # li r3,8
    0x4E800020,                   # blr
]

# fnxrec.bin: add. r3,r3,r4 (Rc=1 X-form record variant) writes CR0,
# then bc on cr0.EQ -> condition is a signed compare of (a0+a1) vs 0.
#   @0x10000: add. r3,r3,r4 ; bc BO=12 BI=2 -> 0x1000c (beq)
#   @0x10008: li r3,7 ; blr ; @0x10010: li r3,8 ; blr
FNXREC_WORDS = [
    xform(31, 3, 3, 4, 266, 1),   # add. r3,r3,r4
    bcform(12, 2, 2, 0, 0),       # bc -> 0x1000c when cr0.EQ == 1
    ityp(14, 3, 0, 7),            # li r3,7
    0x4E800020,                   # blr
    ityp(14, 3, 0, 8),            # li r3,8
    0x4E800020,                   # blr
]

# fnso.bin: cmpwi + bc on cr0.SO (BI=3) -> the SO bit is XER[SO] in
# hardware; XER is unmodeled so the condition must reference the
# opaque `xer` input, never a folded constant.
#   @0x10000: cmpwi cr0,r3,0 ; bc BO=12 BI=3 -> 0x1000c (bso)
#   @0x10008: li r3,7 ; blr ; @0x10010: li r3,8 ; blr
FNSO_WORDS = [
    cwtype(11, 0, 3, 0),          # cmpwi cr0,r3,0
    bcform(12, 3, 2, 0, 0),       # bc -> 0x1000c when cr0.SO == 1
    ityp(14, 3, 0, 7),            # li r3,7
    0x4E800020,                   # blr
    ityp(14, 3, 0, 8),            # li r3,8
    0x4E800020,                   # blr
]

# fncro.bin: cror (cr-logical, single-bit op) combines CR GT bits:
#   cmpwi cr0,r3,0 ; cmpwi cr1,r4,0 ; cror cr0.EQ(2) = cr0.GT(1)|cr1.GT(5)
#   ; bc BO=12 BI=2 (beq on cr0.EQ) -> condition = (a0>0)|(a1>0).
#   cr-logical ops have no SO/XER side effects.
FNCRO_WORDS = [
    cwtype(11, 0, 3, 0),          # cmpwi cr0,r3,0
    cwtype(11, 1, 4, 0),          # cmpwi cr1,r4,0
    crform(449, 2, 1, 5),         # cror 2,1,5
    bcform(12, 2, 3, 0, 0),       # bc -> 0x10018 when cr0.EQ == 1
    ityp(14, 3, 0, 1),            # li r3,1
    liform(2, 0, 0),              # b -> join
    ityp(14, 3, 0, 0),            # li r3,0
    0x4E800020,                   # blr
]

# fncrx.bin: crxor crb,crb,crb = crclr — clears cr0.EQ after cmpwi,
# so the beq condition is constant-false and the whole compare chain
# is dead-code-eliminated (single return path, void signature).
FNCRX_WORDS = [
    cwtype(11, 0, 3, 0),          # cmpwi cr0,r3,0
    crform(193, 2, 2, 2),         # crxor 2,2,2 (crclr cr0.EQ)
    bcform(12, 2, 3, 0, 0),       # bc -> 0x10010 when cr0.EQ == 1
    ityp(14, 3, 0, 1),            # li r3,1
    liform(2, 0, 0),              # b -> join
    ityp(14, 3, 0, 0),            # li r3,0
    0x4E800020,                   # blr
]

# fnmfcr.bin: mfcr/mtcrf roundtrip — cmpwi writes CR0, mfcr r4 copies
# all of `cr`, mtcrf 0xff,r4 writes every field back unchanged, then
# bc on cr0.EQ still sees (a0 == 0).
FNMFCR_WORDS = [
    cwtype(11, 0, 3, 0),          # cmpwi cr0,r3,0
    spr(31, 4, 0, 19),            # mfcr r4
    mtcrf(4, 0xFF),               # mtcrf 0xff,r4
    bcform(12, 2, 3, 0, 0),       # bc -> 0x10018 when cr0.EQ == 1
    ityp(14, 3, 0, 1),            # li r3,1
    liform(2, 0, 0),              # b -> join
    ityp(14, 3, 0, 0),            # li r3,0
    0x4E800020,                   # blr
]

# fnmtcrf.bin: mtcrf with FXM=0x80 writes ONLY CR0 — the cr1 field
# produced by cmpw must be preserved (unselected fields untouched).
#   cmpw cr1,r3,r4 ; cmpwi cr0,r3,0 ; mfcr r5 ; mtcrf 0x80,r5
#   ; bc BO=12 BI=5 (cr1.GT) -> condition = (a1 < a0).
FNMTCRF_WORDS = [
    cptype(1, 3, 4, 0),           # cmpw cr1,r3,r4
    cwtype(11, 0, 3, 0),          # cmpwi cr0,r3,0
    spr(31, 5, 0, 19),            # mfcr r5
    mtcrf(5, 0x80),               # mtcrf 0x80,r5 (CR0 only)
    bcform(12, 5, 3, 0, 0),       # bc -> 0x1001c when cr1.GT == 1
    ityp(14, 3, 0, 1),            # li r3,1
    liform(2, 0, 0),              # b -> join
    ityp(14, 3, 0, 0),            # li r3,0
    0x4E800020,                   # blr
]

# fnxer.bin: mtxer r5 -> xer = a2 (SO = a2 bit0); cmpwi cr0,r3,0 ;
# bc on cr0.SO (BI=3) -> condition reads the mtxer-produced SO bit.
FNXER_WORDS = [
    spr(31, 5, 1, 467),           # mtxer r5
    cwtype(11, 0, 3, 0),          # cmpwi cr0,r3,0
    bcform(12, 3, 3, 0, 0),       # bc -> 0x10014 when cr0.SO == 1
    ityp(14, 3, 0, 1),            # li r3,1
    liform(2, 0, 0),              # b -> join
    ityp(14, 3, 0, 0),            # li r3,0
    0x4E800020,                   # blr
]

# fnaddic.bin: addic r3,r3,1 sets XER[SO] = old-SO | overflow(a0,1);
# cmpwi cr0,r3,0 ; bc on cr0.SO -> condition contains the real
# overflow_add flag (sticky OR with the opaque incoming xer bit).
FNADDIC_WORDS = [
    ityp(12, 3, 3, 1),            # addic r3,r3,1
    cwtype(11, 0, 3, 0),          # cmpwi cr0,r3,0
    bcform(12, 3, 3, 0, 0),       # bc -> 0x10014 when cr0.SO == 1
    ityp(14, 3, 0, 1),            # li r3,1
    liform(2, 0, 0),              # b -> join
    ityp(14, 3, 0, 0),            # li r3,0
    0x4E800020,                   # blr
]

# fnrlm.bin: rlwinm r3,r3,8,0,23 -> r3 = rotl(a0,8) & 0xffffff00
# (= a0<<8 after masking); cmpwi cr0,r3,0 ; bc beq -> real compare of
# the rotate-masked value.
FNRLM_WORDS = [
    rlm(3, 3, 8, 0, 23, 0),       # rlwinm r3,r3,8,0,23
    cwtype(11, 0, 3, 0),          # cmpwi cr0,r3,0
    bcform(12, 2, 3, 0, 0),       # bc -> 0x10014 when cr0.EQ == 1
    ityp(14, 3, 0, 1),            # li r3,1
    liform(2, 0, 0),              # b -> join
    ityp(14, 3, 0, 0),            # li r3,0
    0x4E800020,                   # blr
]

# fnrlmr.bin: rlwinm. r4,r4,4,8,27 (record form) writes CR0 =
# signed-compare(rotl(a1,4)&mask, 0) directly; bc beq on cr0.EQ.
# The wrap-around MB>ME mask must produce 0xfffff0.
FNRLMR_WORDS = [
    rlm(4, 4, 4, 8, 27, 1),       # rlwinm. r4,r4,4,8,27
    bcform(12, 2, 3, 0, 0),       # bc -> 0x10010 when cr0.EQ == 1
    ityp(14, 3, 0, 1),            # li r3,1
    liform(2, 0, 0),              # b -> join
    ityp(14, 3, 0, 0),            # li r3,0
    0x4E800020,                   # blr
]

# fnmcrf.bin: mcrf cr2,cr1 copies the whole 4-bit CR field — clobbering
# cr0 afterwards does not affect cr2, so bc on cr2.EQ still sees
# (a0 == 0).
#   @0x10000: cmpwi cr1,r3,0 ; cmpwi cr0,r4,0 ; mcrf cr2,cr1
#   @0x1000c: bc BO=12 BI=10 -> 0x10018 (cr2.EQ) ; li/b/li/blr
FNMCF_WORDS = [
    cwtype(11, 1, 3, 0),          # cmpwi cr1,r3,0
    cwtype(11, 0, 4, 0),          # cmpwi cr0,r4,0
    mcrf(2, 1),                   # mcrf cr2,cr1
    bcform(12, 10, 3, 0, 0),      # bc -> 0x10018 when cr2.EQ == 1
    ityp(14, 3, 0, 1),            # li r3,1
    liform(2, 0, 0),              # b -> join
    ityp(14, 3, 0, 0),            # li r3,0
    0x4E800020,                   # blr
]

# fnmxr.bin: mcrxr cr3 copies XER[0:3] into CR3 positionally —
# GT <- XER[1]=OV <- xer bit1 — then clears XER[0:3].  mtxer r5 makes
# xer = a2, so the bc-on-cr3.GT condition is the OV bit = a2 bit 1.
#   @0x10000: mtxer r5 ; mcrxr cr3 ; bc BO=12 BI=13 -> 0x10014 ; ...
FNMXR_WORDS = [
    spr(31, 5, 1, 467),           # mtxer r5  (xer = a2)
    mcrxr(3),                     # mcrxr cr3
    bcform(12, 13, 3, 0, 0),      # bc -> 0x10010 when cr3.GT == 1
    ityp(14, 3, 0, 1),            # li r3,1
    liform(2, 0, 0),              # b -> join
    ityp(14, 3, 0, 0),            # li r3,0
    0x4E800020,                   # blr
]

# fnmxrc.bin: mcrxr clears XER[0:3] — after mtxer+mcrxr the SO bit is
# constant 0, so cmpwi+bc-on-SO folds the branch away entirely.
#   @0x10000: mtxer r5 ; mcrxr cr0 ; cmpwi cr0,r3,0
#   @0x1000c: bc BO=12 BI=3 -> 0x10018 (never) ; li/b/li/blr
FNMXRC_WORDS = [
    spr(31, 5, 1, 467),           # mtxer r5  (xer = a2)
    mcrxr(0),                     # mcrxr cr0 (clears xer[0:3])
    cwtype(11, 0, 3, 0),          # cmpwi cr0,r3,0  (SO = xer bit0 = 0)
    bcform(12, 3, 3, 0, 0),       # bc -> 0x10018 when cr0.SO == 1
    ityp(14, 3, 0, 1),            # li r3,1
    liform(2, 0, 0),              # b -> join
    ityp(14, 3, 0, 0),            # li r3,0
    0x4E800020,                   # blr
]

# fnaddov.bin: addic r3,r3,1 produces XER[OV] (xer bit1) =
# overflow_add(a0,1); mcrxr cr1 lands OV in cr1.GT, so the bc
# condition carries the real overflow flag.
#   @0x10000: addic r3,r3,1 ; mcrxr cr1 ; bc BO=12 BI=5 -> 0x10010 ; ...
FNADDOV_WORDS = [
    ityp(12, 3, 3, 1),            # addic r3,r3,1
    mcrxr(1),                     # mcrxr cr1 (GT <- XER[OV])
    bcform(12, 5, 3, 0, 0),       # bc -> 0x10010 when cr1.GT == 1
    ityp(14, 3, 0, 1),            # li r3,1
    liform(2, 0, 0),              # b -> join
    ityp(14, 3, 0, 0),            # li r3,0
    0x4E800020,                   # blr
]

# fnfp.bin: single-precision FP core — lfs loads, the full A-form
# arithmetic set (fadds/fsubs/fdivs/fmuls/fsqrts), X-form moves
# (fabs/fneg/fmr/frsp), stfs store.  fr regs are 8-byte double-valued
# varnodes: .s ops round through single (FLOAT2FLOAT) so the output is
# real `float` arithmetic widened back to `double`, and lfs/stfs lift
# as `*(float *)` accesses — no dc_u32f/dc_f2u32 bit helpers.
#   lfs f1,0(a0) ; lfs f2,4(a0) ; fadds f3,f1,f2 ; fmuls f4,f3,f1
#   fsubs f5,f4,f2 ; fdivs f6,f5,f1 ; fsqrts f7,f6
#   fabs f8,f7 ; fneg f9,f8 ; fmr f10,f9 ; frsp f11,f10
#   stfs f11,8(a0) ; blr
FNFPS_WORDS = [
    fdtype(48, 1, 3, 0),          # lfs f1,0(a0)
    fdtype(48, 2, 3, 4),          # lfs f2,4(a0)
    fatype(59, 3, 1, 2, 0, 21),   # fadds f3,f1,f2
    fatype(59, 4, 3, 0, 1, 25),   # fmuls f4,f3,f1   (frc operand)
    fatype(59, 5, 4, 2, 0, 20),   # fsubs f5,f4,f2
    fatype(59, 6, 5, 1, 0, 18),   # fdivs f6,f5,f1
    fatype(59, 7, 0, 6, 0, 22),   # fsqrts f7,f6     (unary on frb)
    fxtype(63, 8, 7, 264),        # fabs f8,f7
    fxtype(63, 9, 8, 40),         # fneg f9,f8
    fxtype(63, 10, 9, 72),        # fmr f10,f9
    fxtype(63, 11, 10, 12),       # frsp f11,f10
    fdtype(52, 11, 3, 8),         # stfs f11,8(a0)
    0x4E800020,                   # blr
]

# fnfcmp.bin: fcmpu cr0,f1,f2 + bc on cr0.EQ (BI=2) -> the FP compare
# writes a real CR field so the CondJump condition is a data-dependent
# float compare (unordered|lt|gt for the not-equal edge).
#   @0x10000: fcmpu cr0,f1,f2 ; bc BO=4 BI=2 -> 0x10010 (bne)
#   @0x10008: li r3,1 ; b -> 0x10014 ; @0x10010: li r3,0 ; @0x10014: blr
FNFCMP_WORDS = [
    fcmpf(0, 1, 2, 0),            # fcmpu cr0,f1,f2
    bcform(4, 2, 3, 0, 0),        # bc -> 0x10010 when cr0.EQ == 0
    ityp(14, 3, 0, 1),            # li r3,1
    liform(2, 0, 0),              # b -> join
    ityp(14, 3, 0, 0),            # li r3,0
    0x4E800020,                   # blr
]

# fnfpd.bin: double-precision FP core — lfd/lfdu/stfd/stfdu D-form
# loads/stores (update forms write back rA) plus the primary-63 A-form
# set (fadd/fsub/fdiv/fmul/fsqrt) and the width-generic X-form moves
# (fneg/fabs/fmr/frsp).  The FPR holds a true double, so the chain
# lifts as `double` arithmetic with `*(double *)` accesses.
#   lfd f1,0(a0) ; lfdu f2,8(a0)   (a0 += 8)
#   fadd f3,f1,f2 ; fmul f4,f3,f1 ; fsub f5,f4,f2 ; fdiv f6,f5,f1
#   fsqrt f7,f6 ; fneg f8,f7 ; fabs f9,f8 ; fmr f10,f9 ; frsp f11,f10
#   stfd f11,0(a0) ; stfdu f10,8(a0) (a0 += 8) ; blr
FNFPD_WORDS = [
    fdtype(50, 1, 3, 0),          # lfd f1,0(a0)
    fdtype(51, 2, 3, 8),          # lfdu f2,8(a0)  (a0 += 8)
    fatype(63, 3, 1, 2, 0, 21),   # fadd f3,f1,f2
    fatype(63, 4, 3, 0, 1, 25),   # fmul f4,f3,f1   (frc operand)
    fatype(63, 5, 4, 2, 0, 20),   # fsub f5,f4,f2
    fatype(63, 6, 5, 1, 0, 18),   # fdiv f6,f5,f1
    fatype(63, 7, 0, 6, 0, 22),   # fsqrt f7,f6     (unary on frb)
    fxtype(63, 8, 7, 40),         # fneg f8,f7
    fxtype(63, 9, 8, 264),        # fabs f9,f8
    fxtype(63, 10, 9, 72),        # fmr f10,f9
    fxtype(63, 11, 10, 12),       # frsp f11,f10
    fdtype(54, 11, 3, 0),         # stfd f11,0(a0)
    fdtype(55, 10, 3, 8),         # stfdu f10,8(a0) (a0 += 8)
    0x4E800020,                   # blr
]

# fnfsel.bin: fsel — floating-point select (primary 63 A-form XO 23).
#   lfd f1,0(a0)   (selector)
#   lfd f3,8(a0)   (the >=0 value — FRC field)
#   lfd f4,16(a0)  (the <0/NaN value — FRB field)
#   fsel f5,f1,f3,f4  (syntax order frt,fra,frc,frb; encoding puts
#                      the FRB field before FRC)
#   stfd f5,24(a0) ; blr
FNFSEL_WORDS = [
    fdtype(50, 1, 3, 0),          # lfd f1,0(a0)
    fdtype(50, 3, 3, 8),          # lfd f3,8(a0)
    fdtype(50, 4, 3, 16),         # lfd f4,16(a0)
    fatype(63, 5, 1, 4, 3, 23),   # fsel f5,f1,f3,f4
    fdtype(54, 5, 3, 24),         # stfd f5,24(a0)
    0x4E800020,                   # blr
]

# fnfma.bin: fused multiply-add — all four variants plus the .s form.
#   lfd f1..f4,0/8/16/24(a0)
#   fmadd  f5,f1,f2,f3   (f5 = f1*f2 + f3)
#   fmsub  f6,f5,f1,f4   (f6 = f5*f1 - f4)
#   fnmsub f7,f6,f2,f3   (f7 = f3 - f6*f2)
#   fnmadd f8,f7,f1,f2   (f8 = -(f7*f1 + f2))
#   fmadds f9,f8,f1,f2   (single: f9 = f8*f1 + f2, single-rounded)
#   stfd f9,32(a0) ; blr
FNFMA_WORDS = [
    fdtype(50, 1, 3, 0),          # lfd f1,0(a0)
    fdtype(50, 2, 3, 8),          # lfd f2,8(a0)
    fdtype(50, 3, 3, 16),         # lfd f3,16(a0)
    fdtype(50, 4, 3, 24),         # lfd f4,24(a0)
    fatype(63, 5, 1, 3, 2, 29),   # fmadd f5,f1,f2,f3
    fatype(63, 6, 5, 4, 1, 28),   # fmsub f6,f5,f1,f4
    fatype(63, 7, 6, 3, 2, 30),   # fnmsub f7,f6,f2,f3
    fatype(63, 8, 7, 2, 1, 31),   # fnmadd f8,f7,f1,f2
    fatype(59, 9, 8, 2, 1, 29),   # fmadds f9,f8,f1,f2
    fdtype(54, 9, 3, 32),         # stfd f9,32(a0)
    0x4E800020,                   # blr
]

# fnfpx.bin: indexed FP loads/stores — EA = rA + rB (r3=a0 base,
# r4=a1 index).  Covers all eight X-form opcodes including the
# update forms (rA writeback).
#   lfdx f1,r3,r4 ; lfsx f2,r3,r4 ; lfdux f3,r3,r4 (r3 += r4)
#   lfsux f4,r3,r4 (r3 += r4) ; stfsx f2,r3,r4 ; stfsux f2,r3,r4
#   stfdx f1,r3,r4 ; stfdux f1,r3,r4 ; blr
FNFPX_WORDS = [
    fidxform(1, 3, 4, 599),       # lfdx f1,r3,r4
    fidxform(2, 3, 4, 535),       # lfsx f2,r3,r4
    fidxform(3, 3, 4, 631),       # lfdux f3,r3,r4  (r3 += r4)
    fidxform(4, 3, 4, 567),       # lfsux f4,r3,r4  (r3 += r4)
    fidxform(2, 3, 4, 663),       # stfsx f2,r3,r4
    fidxform(2, 3, 4, 695),       # stfsux f2,r3,r4 (r3 += r4)
    fidxform(1, 3, 4, 727),       # stfdx f1,r3,r4
    fidxform(1, 3, 4, 759),       # stfdux f1,r3,r4 (r3 += r4)
    0x4E800020,                   # blr
]

# fnfpcv.bin: FP<->FPR conversions (both operands are FPRs).
#   fcfid f1,f3        (f1 = (double)(int64)rawbits(f3))
#   fctiw f2,f1        (f2 = int value of f1)
#   fctiwz f3,f2       (f3 = int value of f2)
#   fctid f4,f3        (f4 = int value of f3)
#   fctidz f5,f4       (f5 = int value of f4)
#   stfd f5,0(a0) ; blr
FNFPCV_WORDS = [
    fcvttype(1, 3, 846),          # fcfid f1,r3
    fcvttype(2, 1, 14),           # fctiw f2,f1
    fcvttype(3, 2, 15),           # fctiwz f3,f2
    fcvttype(4, 3, 814),          # fctid f4,f3
    fcvttype(5, 4, 815),          # fctidz f5,f4
    fdtype(54, 5, 3, 0),          # stfd f5,0(a0)
    0x4E800020,                   # blr
]

# fnfpscr.bin: FPSCR moves against the opaque `fpscr` register, plus
# their "." record variants (CR1 <- FPSCR[0:3]).
#   lfd f1,0(a0) ; lfd f2,8(a0)
#   mtfsfi 2,5         (fpscr field2 <- 5)
#   mtfsfi. 0,9        (fpscr field0 <- 9; CR1 <- fpscr[0:3])
#   mtfsb1 7           (fpscr IBM bit7 set = our bit24)
#   mtfsb0. 3          (fpscr IBM bit3 cleared = our bit28)
#   mtfsf 0xF0,f1      (fpscr fields 0-3 <- f1 low word)
#   mtfsf. 0x0F,f2     (fpscr fields 4-7 <- f2 low word; CR1 <- [0:3])
#   mcrfs 1,2          (CR1 <- fpscr field2 — reads the whole chain)
#   mfcr r4            (r4 = cr — keeps the CR chain observable)
#   stw r3,0(r1) ; stw r4,4(r1) ; blr
FNFPSCR_WORDS = [
    fdtype(50, 1, 3, 0),          # lfd f1,0(a0)
    fdtype(50, 2, 3, 8),          # lfd f2,8(a0)
    mtfsfi(2, 5),                 # mtfsfi 2,5
    mtfsfi(0, 9, rc=1),           # mtfsfi. 0,9
    fpscmove(7, 38),              # mtfsb1 7
    fpscmove(3, 70, rc=1),        # mtfsb0. 3
    mtfsf(0xF0, 1),               # mtfsf 0xF0,f1
    mtfsf(0x0F, 2, rc=1),         # mtfsf. 0x0F,f2
    mcrfs(1, 2),                  # mcrfs 1,2
    xform(31, 4, 0, 0, 19),       # mfcr r4
    ityp(36, 3, 1, 0),            # stw r3,0(r1)
    ityp(36, 4, 1, 4),            # stw r4,4(r1)
    0x4E800020,                   # blr
]

# fnstf.bin: stfiwx — store the low 32 bits of the FPR as an integer
# word at EA = rA + rB.
#   lfd f1,0(a0) ; stfiwx f1,r5,r6 ; blr
FNSTF_WORDS = [
    fdtype(50, 1, 3, 0),          # lfd f1,0(a0)
    fidxform(1, 5, 6, 983),       # stfiwx f1,r5,r6
    0x4E800020,                   # blr
]

# fnfr.bin: mixed FP round/estimate/move ops.  frin/friz/frip/frim and
# mffs/mffs. now lift (FP-domain round-to-integral + the FMV_DX raw
# FPSCR->FPR bit move); only the hardware-defined fres/frsqrtes/fre/
# frsqrte estimates stay decode-only and must surface the loud
# `ebreak` unsupported marker.  Stores after the ops keep the FPR/CR
# results observable (dead FPR writes would be DCE'd).
#   frin f1,f2 ; friz f3,f4 ; frip f5,f6 ; frim f7,f8
#   fres f9,f10 ; frsqrtes f11,f12 ; fre f13,f14 ; frsqrte f15,f16
#   mffs f17 ; mffs. f18 ; stfd x6 ; mfcr/stw (CR1 of mffs.)
#   blr
FNFR_WORDS = [
    fxtype(63, 1, 2, 392),        # frin f1,f2
    fxtype(63, 3, 4, 424),        # friz f3,f4
    fxtype(63, 5, 6, 456),        # frip f5,f6
    fxtype(63, 7, 8, 488),        # frim f7,f8
    fatype(59, 9, 0, 10, 0, 24),  # fres f9,f10
    fatype(59, 11, 0, 12, 0, 26), # frsqrtes f11,f12
    fatype(63, 13, 0, 14, 0, 24), # fre f13,f14
    fatype(63, 15, 0, 16, 0, 26), # frsqrte f15,f16
    fxtype(63, 17, 0, 583),       # mffs f17
    fxtype(63, 18, 0, 583, rc=1), # mffs. f18
    fdtype(54, 1, 3, 0),          # stfd f1,0(r3)   — frin result
    fdtype(54, 3, 3, 8),          # stfd f3,8(r3)   — friz result
    fdtype(54, 5, 3, 16),         # stfd f5,16(r3)  — frip result
    fdtype(54, 7, 3, 24),         # stfd f7,24(r3)  — frim result
    fdtype(54, 17, 3, 32),        # stfd f17,32(r3) — mffs  (fpscr->FPR)
    fdtype(54, 18, 3, 40),        # stfd f18,40(r3) — mffs.
    spr(31, 4, 0, 19),            # mfcr r4         — captures mffs. CR1
    ityp(36, 4, 3, 48),           # stw r4,48(r3)
    0x4E800020,                   # blr
]


# fnnew.bin: newly-lifted ops — isel, rlwimi/rlwnm(+.), lfiwax/lfiwzx,
# mftb, the mulhw./lwbrx. record forms, and a dcbf nop.  Stores keep
# every result observable; mfcr captures the record-form CR0 writes.
#   isel r3,r4,r5,cr0.LT (crb=0) -> r3 = (cr>>31)&1 ? r4 : r5
#   rlwimi r6,r7,4,8,27          -> insert masked rotl into r6
#   rlwnm. r8,r9,r10,4,27        -> rotl(r9,r10&31)&mask + CR0
#   lfiwax f11,r12,r13 ; lfiwzx f14,r15,r16 ; stfd both
#   mftb r17,TBL ; stw r17
#   mulhw. r18,r19,r20 ; mfcr r21 ; stw r21  (CR0 = mulhw. result cmp)
#   dcbf r0,r0 (nop) ; blr
FNNEW_WORDS = [
    iseltype(3, 4, 5, 0),        # isel r3,r4,r5,cr0
    rlm(6, 6, 4, 8, 27, op=20),   # rlwimi r6,r6,4,8,27
    rwnm(9, 8, 10, 4, 27, rc=1),  # rlwnm. r8,r9,r10,4,27
    fidxform(11, 12, 13, 855),   # lfiwax f11,r12,r13
    fidxform(14, 15, 16, 887),   # lfiwzx f14,r15,r16
    fdtype(54, 11, 3, 0),        # stfd f11,0(r3)
    fdtype(54, 14, 3, 8),        # stfd f14,8(r3)
    spr(31, 17, 268, 371),       # mftb r17,TBL
    xform(31, 18, 19, 20, 75, 1),  # mulhw. r18,r19,r20
    spr(31, 21, 0, 19),          # mfcr r21
    xform(31, 0, 0, 0, 86),      # dcbf r0,r0 (nop)
    ityp(36, 3, 1, 0),           # stw r3,0(r1)
    ityp(36, 6, 1, 4),           # stw r6,4(r1)
    ityp(36, 8, 1, 8),           # stw r8,8(r1)
    ityp(36, 17, 1, 12),         # stw r17,12(r1)
    ityp(36, 18, 1, 16),         # stw r18,16(r1)
    ityp(36, 21, 1, 20),         # stw r21,20(r1)
    0x4E800020,                   # blr
]

# fndec.bin: decode-only markers — lwarx/stwcx. (IR-blocked atomics),
# lmw/stmw (spec-blocked block moves), dcbz (impl-defined line size),
# tw + opcode-3 trap-immediate, isync/tlbsync/mbar barriers.  Each must
# surface exactly one loud ebreak and nothing may mis-decode.
#   lwarx r3,0(r4) ; stwcx. r5,0(r6) ; lmw r7,0(r8) ; stmw r9,0(r10)
#   dcbz r0,r11 ; tw r0,r0,0(eq) ; twi r0,0,1 ; isync ; tlbsync ; mbar 1
#   blr
FNDEC_WORDS = [
    xform(31, 3, 4, 0, 20),      # lwarx r3,0(r4)
    xform(31, 5, 6, 0, 150, 1),  # stwcx. r5,0(r6)
    ityp(46, 7, 8, 0),           # lmw r7,0(r8)
    ityp(47, 9, 10, 0),          # stmw r9,0(r10)
    xform(31, 0, 11, 0, 1014),   # dcbz r0,0(r11)
    xform(31, 12, 13, 0, 4),     # tw r12,r13,TO=0
    ityp(3, 0, 0, 1),            # twi r0,0,1 (opcode-3 trap family)
    x19form(0, 0, 150),          # isync
    xform(31, 0, 0, 0, 566),     # tlbsync
    xform(31, 1, 0, 0, 854),     # mbar (rt!=0 -> not eieio)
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
        fnb = os.path.join(td, "fnb.bin")
        fnc = os.path.join(td, "fnc.bin")
        fnl = os.path.join(td, "fnl.bin")
        fnbc = os.path.join(td, "fnbc.bin")
        fnbcl = os.path.join(td, "fnbcl.bin")
        fnbcc = os.path.join(td, "fnbcc.bin")
        fncmp = os.path.join(td, "fncmp.bin")
        fncmp2 = os.path.join(td, "fncmp2.bin")
        fnsxt = os.path.join(td, "fnsxt.bin")
        fnupc = os.path.join(td, "fnupc.bin")
        fnrec = os.path.join(td, "fnrec.bin")
        fnxrec = os.path.join(td, "fnxrec.bin")
        fnso = os.path.join(td, "fnso.bin")
        fncro = os.path.join(td, "fncro.bin")
        fncrx = os.path.join(td, "fncrx.bin")
        fnmfcr = os.path.join(td, "fnmfcr.bin")
        fnmtcrf = os.path.join(td, "fnmtcrf.bin")
        fnxer = os.path.join(td, "fnxer.bin")
        fnaddic = os.path.join(td, "fnaddic.bin")
        fnrlm = os.path.join(td, "fnrlm.bin")
        fnrlmr = os.path.join(td, "fnrlmr.bin")
        fnmcrf = os.path.join(td, "fnmcrf.bin")
        fnmxr = os.path.join(td, "fnmxr.bin")
        fnmxrc = os.path.join(td, "fnmxrc.bin")
        fnaddov = os.path.join(td, "fnaddov.bin")
        fnfp = os.path.join(td, "fnfp.bin")
        fnfcmp = os.path.join(td, "fnfcmp.bin")
        fnfpd = os.path.join(td, "fnfpd.bin")
        fnfsel = os.path.join(td, "fnfsel.bin")
        fnfma = os.path.join(td, "fnfma.bin")
        fnfpx = os.path.join(td, "fnfpx.bin")
        fnfpcv = os.path.join(td, "fnfpcv.bin")
        fnfpscr = os.path.join(td, "fnfpscr.bin")
        fnstf = os.path.join(td, "fnstf.bin")
        fnfr = os.path.join(td, "fnfr.bin")
        fnnew = os.path.join(td, "fnnew.bin")
        fndec = os.path.join(td, "fndec.bin")
        open(fn_be, "wb").write(be32(FN_WORDS))
        open(fn_le, "wb").write(le32(FN_WORDS))
        open(fn2, "wb").write(be32(FN2_WORDS))
        open(fnj, "wb").write(be32(FNJ_WORDS))
        open(fnb, "wb").write(be32(FNBR_WORDS))
        open(fnc, "wb").write(be32(FNC_WORDS))
        open(fnl, "wb").write(be32(FNL_WORDS))
        open(fnbc, "wb").write(be32(FNBC_WORDS))
        open(fnbcl, "wb").write(be32(FNBBCL_WORDS))
        open(fnbcc, "wb").write(be32(FNBBCC_WORDS))
        open(fncmp, "wb").write(be32(FNCMP_WORDS))
        open(fncmp2, "wb").write(be32(FNCMP2_WORDS))
        open(fnsxt, "wb").write(be32(FNSXT_WORDS))
        open(fnupc, "wb").write(be32(FNUPC_WORDS))
        open(fnrec, "wb").write(be32(FNREC_WORDS))
        open(fnxrec, "wb").write(be32(FNXREC_WORDS))
        open(fnso, "wb").write(be32(FNSO_WORDS))
        open(fncro, "wb").write(be32(FNCRO_WORDS))
        open(fncrx, "wb").write(be32(FNCRX_WORDS))
        open(fnmfcr, "wb").write(be32(FNMFCR_WORDS))
        open(fnmtcrf, "wb").write(be32(FNMTCRF_WORDS))
        open(fnxer, "wb").write(be32(FNXER_WORDS))
        open(fnaddic, "wb").write(be32(FNADDIC_WORDS))
        open(fnrlm, "wb").write(be32(FNRLM_WORDS))
        open(fnrlmr, "wb").write(be32(FNRLMR_WORDS))
        open(fnmcrf, "wb").write(be32(FNMCF_WORDS))
        open(fnmxr, "wb").write(be32(FNMXR_WORDS))
        open(fnmxrc, "wb").write(be32(FNMXRC_WORDS))
        open(fnaddov, "wb").write(be32(FNADDOV_WORDS))
        open(fnfp, "wb").write(be32(FNFPS_WORDS))
        open(fnfcmp, "wb").write(be32(FNFCMP_WORDS))
        open(fnfpd, "wb").write(be32(FNFPD_WORDS))
        open(fnfsel, "wb").write(be32(FNFSEL_WORDS))
        open(fnfma, "wb").write(be32(FNFMA_WORDS))
        open(fnfpx, "wb").write(be32(FNFPX_WORDS))
        open(fnfpcv, "wb").write(be32(FNFPCV_WORDS))
        open(fnfpscr, "wb").write(be32(FNFPSCR_WORDS))
        open(fnstf, "wb").write(be32(FNSTF_WORDS))
        open(fnfr, "wb").write(be32(FNFR_WORDS))
        open(fnnew, "wb").write(be32(FNNEW_WORDS))
        open(fndec, "wb").write(be32(FNDEC_WORDS))

        # 1. Big-endian core function: discovery + decompile.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fn_be)
        check(d.returncode == 0,
              f"BE --all failed rc={d.returncode}: "
              f"{d.stderr.decode()}")
        out = d.stdout.decode()
        check("sub_10000" in out, "BE: function name missing:\n" + out)
        # (a0 is int32_t* once real load/store offsets lift — the
        # function genuinely dereferences it.)
        check("int32_t sub_10000(int32_t" in out,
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

        # 4. bc -> real conditional edge (ternary on the `cr`
        #    pseudo-register — cmpw is decode-only so `cr` stays 0);
        #    divw/mullw block -> discovered function.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fn2)
        check(d.returncode == 0,
              f"fn2 --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("(cr >> 31)" in out,
              "fn2: bc did not produce a conditional edge:\n" + out)
        check("ebreak" not in out and "unsupported" not in out.lower(),
              "fn2: unexpected unsupported marker:\n" + out)
        check("sub_1000C" in out or "sub_1000c" in out,
              "fn2: divw/mullw function missing:\n" + out)

        # 5. ba -> direct jump edge (sub_10010 tail call); sc ->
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

        # 6. b -> tail call; bl -> call statement; bc CTR-loop ->
        #    do-while (real backward CFG edge).
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fnb)
        check(d.returncode == 0,
              f"fnb --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("return sub_10010()" in out,
              "fnb: b did not become a direct tail call:\n" + out)
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fnc)
        check(d.returncode == 0,
              f"fnc --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("int32_t sub_10000(int32_t a0);" in out,
              "fnc: callee arity did not propagate to the caller prototype:\n" + out)
        check("sub_10010(a0);" in out,
              "fnc: bl did not produce a correctly typed call statement:\n" + out)
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fnl)
        check(d.returncode == 0,
              f"fnl --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("ctr -= 1" in out and "while (ctr)" in out,
              "fnl: bc CTR-loop did not produce a do-while:\n" + out)

        # 6b. Conditional bcctr -> conditional indirect branch: a real
        #     `if (cond) goto *ctr` plus a reachable fall-through block
        #     (previously this decoded but lifted as an ebreak marker).
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fnbc)
        check(d.returncode == 0,
              f"fnbc --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("goto *((void *)(intptr_t)(" in out,
              "fnbc: bcctr did not produce a conditional indirect "
              "branch:\n" + out)
        check("ctr" in out,
              "fnbc: bcctr target is not the ctr register:\n" + out)
        check("ebreak" not in out,
              "fnbc: bcctr still lifted as a decode-only marker:\n" + out)
        check("return" in out,
              "fnbc: fall-through block not emitted:\n" + out)

        # 6b2. Conditional bclrl/bcctrl -> conditional CALL: the LK=1
        #      link write (lr=pc+4) is unconditional, the call itself is
        #      guarded by the BO/BI condition on Stmt::cond, and control
        #      always falls through (no CFG edge, no goto).
        for name, path, tgtreg in (
                ("fnbcl", fnbcl, "lr"), ("fnbcc", fnbcc, "ctr")):
            d = run(args.decomp, "--image", "--raw", "0x10000",
                    "--sleigh", be, "--all", path)
            check(d.returncode == 0,
                  f"{name} --all failed: {d.stderr.decode()}")
            out = d.stdout.decode()
            check("if (" in out,
                  f"{name}: conditional call guard missing:\n" + out)
            check(tgtreg in out,
                  f"{name}: call target is not {tgtreg}:\n" + out)
            check("goto" not in out,
                  f"{name}: conditional call must not add a CFG edge:\n"
                  + out)
            check("ebreak" not in out and "unsupported" not in out.lower(),
                  f"{name}: still lifted as a decode-only marker:\n" + out)
            check("return" in out,
                  f"{name}: fall-through block not emitted:\n" + out)

        # 6c. cmpwi + bc -> the CR field has a real producer, so the
        #     CondJump condition is a data-dependent signed compare of
        #     a0 against 0 (previously `cr` had no writer and the
        #     predicate was a vacuous register read).
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fncmp)
        check(d.returncode == 0,
              f"fncmp --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("(a0 == 0)" in out,
              "fncmp: bc condition is not the cmpwi result:\n" + out)
        check("xer" in out,
              "fncmp: SO bit should read the opaque xer input:\n" + out)
        check("ebreak" not in out and "unsupported" not in out.lower(),
              "fncmp: unexpected unsupported marker:\n" + out)
        # Same fixture through the little-endian spec.
        open(os.path.join(td, "fncmp_le.bin"), "wb").write(
            le32(FNCMP_WORDS))
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", le, "--all",
                os.path.join(td, "fncmp_le.bin"))
        check(d.returncode == 0 and b"(a0 == 0)" in d.stdout,
              f"fncmp LE failed: rc={d.returncode} "
              f"out={d.stdout.decode()} err={d.stderr.decode()}")

        # 6d. cmpw cr1 + bc on cr1.GT (BI=5) -> per-field modeling: the
        #     condition must be the signed register-register compare
        #     a0 vs a1 placed at field 1's bit slice.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fncmp2)
        check(d.returncode == 0,
              f"fncmp2 --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("(a0 < a1)" in out and "(a1 < a0)" in out,
              "fncmp2: cr1 condition is not the cmpw result:\n" + out)

        # 6e. cmpwi with SIMM=-1 -> sign-extended immediate (compares
        #     against -1, NOT 65535).
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fnsxt)
        check(d.returncode == 0,
              f"fnsxt --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("(a0 == -1)" in out,
              "fnsxt: cmpwi did not sign-extend the immediate:\n" + out)

        # 6f. cmplwi -> UNSIGNED compares (zero-extended UI).
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fnupc)
        check(d.returncode == 0,
              f"fnupc --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("(uint32_t)(0xffff)" in out,
              "fnupc: cmplwi did not produce unsigned compares:\n" + out)

        # 6g. Record forms write CR0: andi. (I-form) and add. (Rc=1
        #     X-form variant) both feed a real bc condition.
        for name, path in (("fnrec", fnrec), ("fnxrec", fnxrec)):
            d = run(args.decomp, "--image", "--raw", "0x10000",
                    "--sleigh", be, "--all", path)
            check(d.returncode == 0,
                  f"{name} --all failed: {d.stderr.decode()}")
            out = d.stdout.decode()
            check("xer" in out and "ebreak" not in out,
                  f"{name}: record-form CR0 write missing/unsupported:\n"
                  + out)
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fnrec)
        check("a0 & 1" in d.stdout.decode(),
              "fnrec: andi. result not feeding the CR0 compare:\n"
              + d.stdout.decode())
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fnxrec)
        check("a0 + a1" in d.stdout.decode(),
              "fnxrec: add. result not feeding the CR0 compare:\n"
              + d.stdout.decode())

        # 6h. bc on cr0.SO -> the SO bit is XER[SO] in hardware; XER is
        #     unmodeled so the condition must stay an opaque `xer`
        #     input (both CFG edges kept), never a folded constant.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fnso)
        check(d.returncode == 0,
              f"fnso --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("xer" in out,
              "fnso: SO-tested bc did not reference the xer input:\n"
              + out)

        # 6i. cr-logical ops (single-bit CR ops, no SO/XER side
        #     effects): cror combines two GT bits into cr0.EQ, and
        #     crxor crb,crb,crb (crclr) forces the beq condition
        #     constant-false so the producers die.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fncro)
        check(d.returncode == 0,
              f"fncro --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("(a0 > 0)" in out and "(a1 > 0)" in out,
              "fncro: cror did not combine the GT bits:\n" + out)
        check("ebreak" not in out and "unsupported" not in out.lower(),
              "fncro: unexpected unsupported marker:\n" + out)
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fncrx)
        check(d.returncode == 0,
              f"fncrx --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("sub_10000(void)" in out,
              "fncrx: crclr did not fold the beq condition false:\n" + out)

        # 6j. mfcr/mtcrf field moves: full-mask roundtrip preserves the
        #     cmpwi result; FXM=0x80 writes only CR0 and must preserve
        #     the cmpw-produced cr1 field.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fnmfcr)
        check(d.returncode == 0,
              f"fnmfcr --all failed: {d.stderr.decode()}")
        check("(a0 == 0)" in d.stdout.decode(),
              "fnmfcr: mfcr/mtcrf roundtrip lost the CR0 field:\n"
              + d.stdout.decode())
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fnmtcrf)
        check(d.returncode == 0,
              f"fnmtcrf --all failed: {d.stderr.decode()}")
        check("(a1 < a0)" in d.stdout.decode(),
              "fnmtcrf: mtcrf 0x80 did not preserve the cr1 field:\n"
              + d.stdout.decode())

        # 6k. XER producers: mtxer makes SO = a2 bit0; addic sets
        #     XER[SO] = old-SO | overflow_add(a0,1) — the bc-on-SO
        #     conditions must reference the real producers.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fnxer)
        check(d.returncode == 0,
              f"fnxer --all failed: {d.stderr.decode()}")
        check("a2 & 1" in d.stdout.decode(),
              "fnxer: mtxer did not feed the SO bit:\n"
              + d.stdout.decode())
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fnaddic)
        check(d.returncode == 0,
              f"fnaddic --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("__dc_flag_overflow_add" in out,
              "fnaddic: addic did not produce the overflow flag:\n"
              + out)

        # 6l. rlwinm/rlwinm.: rotate+mask lifts for real (wrap-around
        #     MB>ME mask -> 0xfffff0) and the record form writes CR0.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fnrlm)
        check(d.returncode == 0,
              f"fnrlm --all failed: {d.stderr.decode()}")
        check("a0 << 8" in d.stdout.decode(),
              "fnrlm: rlwinm rotate+mask not in output:\n"
              + d.stdout.decode())
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fnrlmr)
        check(d.returncode == 0,
              f"fnrlmr --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("0xfffff0" in out,
              "fnrlmr: rlwinm. wrap-around mask wrong/missing:\n" + out)
        check("ebreak" not in out and "unsupported" not in out.lower(),
              "fnrlmr: unexpected unsupported marker:\n" + out)

        # 6m. mcrf: 4-bit CR field move — cmpwi cr1 result survives a
        #     cr0 clobber and lands in cr2 for the bc condition.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fnmcrf)
        check(d.returncode == 0,
              f"fnmcrf --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("(a0 == 0)" in out,
              "fnmcrf: mcrf did not copy the cr1 field to cr2:\n" + out)
        check("ebreak" not in out and "unsupported" not in out.lower(),
              "fnmcrf: unexpected unsupported marker:\n" + out)

        # 6n. mcrxr: XER[0:3] -> CR field, positional (GT <- XER[OV] <-
        #     xer bit1); mtxer supplies xer = a2 so the bc-on-GT
        #     condition is a2's bit 1.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fnmxr)
        check(d.returncode == 0,
              f"fnmxr --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("(a2 >> 1) & 1" in out,
              "fnmxr: mcrxr did not map XER[OV] (xer bit1) into the "
              "cr3.GT condition:\n" + out)
        check("ebreak" not in out and "unsupported" not in out.lower(),
              "fnmxr: unexpected unsupported marker:\n" + out)

        # 6o. mcrxr clears XER[0:3]: after mtxer+mcrxr the SO bit is
        #     constant 0, so cmpwi+bc-on-SO folds — a2/xer die and the
        #     function returns the constant-not-taken path.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fnmxrc)
        check(d.returncode == 0,
              f"fnmxrc --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("sub_10000(void)" in out and "xer" not in out,
              "fnmxrc: mcrxr clear did not fold the SO-tested branch:\n"
              + out)

        # 6p. addic XER[OV] producer: mcrxr moves OV into cr1.GT so the
        #     bc condition carries the real overflow_add flag.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fnaddov)
        check(d.returncode == 0,
              f"fnaddov --all failed: {d.stderr.decode()}")
        check("__dc_flag_overflow_add" in d.stdout.decode(),
              "fnaddov: addic OV did not reach the bc condition:\n"
              + d.stdout.decode())

        # 6q. Single-precision FP: lfs/stfs lift as `*(float *)`, the
        #     .s A-form ops produce real single-precision arithmetic
        #     (sqrtf, (float) casts), fabs/fneg/frsp lift as copysign /
        #     float casts — and NO dc_u32f/dc_f2u32 bit-reinterpret
        #     helpers appear (the FPR holds a true double value).
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fnfp)
        check(d.returncode == 0,
              f"fnfp --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("*(float *)" in out,
              "fnfp: lfs/stfs did not lift as float accesses:\n" + out)
        check("sqrtf(" in out,
              "fnfp: fsqrts did not produce single-precision sqrt:\n"
              + out)
        check("copysign(" in out,
              "fnfp: fabs/fneg did not produce copysign ops:\n" + out)
        # The dc_u32f/dc_f2u32 helpers are always #defined in the
        # boilerplate preamble; what matters is that the function body
        # never CALLS them (the value model needs no bit reinterpret).
        body = out.split("/* sub_10000", 1)[-1]
        check("dc_u32f(" not in body and "dc_f2u32(" not in body,
              "fnfp: bit-pattern helpers leaked into the value model:\n"
              + out)
        check("ebreak" not in out and "unsupported" not in out.lower(),
              "fnfp: unexpected unsupported marker:\n" + out)

        # 6r. fcmpu + bc on cr0.EQ -> the FP compare writes a real CR
        #     field, so the CondJump condition is a data-dependent
        #     double compare (plus the unordered NaN check).
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fnfcmp)
        check(d.returncode == 0,
              f"fnfcmp --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("fr1 < fr2" in out and "fr2 < fr1" in out,
              "fnfcmp: fcmpu did not produce double compares:\n" + out)
        check("dc_fclass_d" in out,
              "fnfcmp: unordered (NaN) check missing:\n" + out)
        check("ebreak" not in out and "unsupported" not in out.lower(),
              "fnfcmp: unexpected unsupported marker:\n" + out)

        # 6s. Double-precision FP: lfd/lfdu/stfd/stfdu lift as
        #     `*(double *)` accesses, the primary-63 A-form ops produce
        #     real double arithmetic (sqrt, + - * /), and the
        #     width-generic X-form moves lift as copysign/float casts.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fnfpd)
        check(d.returncode == 0,
              f"fnfpd --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("*(double *)" in out,
              "fnfpd: lfd/stfd did not lift as double accesses:\n" + out)
        check("double fr" in out,
              "fnfpd: FP registers are not double-valued:\n" + out)
        check("sqrt(" in out,
              "fnfpd: fsqrt did not produce double-precision sqrt:\n"
              + out)
        check("copysign(" in out,
              "fnfpd: fneg/fabs did not produce copysign ops:\n" + out)
        check("ebreak" not in out and "unsupported" not in out.lower(),
              "fnfpd: unexpected unsupported marker:\n" + out)

        # 6s2. fsel: floating-point select lifts to the IR Select node
        #      — a C ternary choosing between the two value registers
        #      on the ordered `0 <= selector` predicate (NaN selector
        #      takes the else arm, -0 counts as >= 0).  The FP regs
        #      may print under inferred member names, so assert on the
        #      ternary shape + ordered-compare predicate.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fnfsel)
        check(d.returncode == 0,
              f"fnfsel --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("0.0 <= " in out and " ? " in out and " : " in out,
              "fnfsel: fsel did not produce a select ternary:\n" + out)
        check("ebreak" not in out and "unsupported" not in out.lower(),
              "fnfsel: unexpected unsupported marker:\n" + out)

        # 6t. Fused multiply-add: fmadd/fmsub/fnmsub/fnmadd (double)
        #     plus fmadds (single) lift to the IR Fma node — the C
        #     output must show fma()/fmaf() calls, NOT separate * and +
        #     (a fused op has one rounding; mul+add would miscompile).
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fnfma)
        check(d.returncode == 0,
              f"fnfma --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("fma(" in out,
              "fnfma: double fmadd family did not produce fma():\n" + out)
        check("fmaf(" in out,
              "fnfma: fmadds did not produce fmaf():\n" + out)
        check("ebreak" not in out and "unsupported" not in out.lower(),
              "fnfma: unexpected unsupported marker:\n" + out)

        # 6u. Indexed FP forms: all eight X-form opcodes decode and lift
        #     as rA+rB effective addresses; the u-forms write rA back.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fnfpx)
        check(d.returncode == 0,
              f"fnfpx --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("*(double *)" in out and "*(float *)" in out,
              "fnfpx: indexed loads/stores did not lift as FP "
              "accesses:\n" + out)
        check("ebreak" not in out and "unsupported" not in out.lower(),
              "fnfpx: unexpected unsupported marker:\n" + out)

        # 6v. FP<->FPR conversions: fcfid is the exact int64-bits ->
        #     double conversion (hi/lo reassembly with the 2^32 scale
        #     and +2^31 lo-word bias); the fcti* family goes through
        #     the saturating round-toward-zero int32 conversion
        #     widened back to double.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fnfpcv)
        check(d.returncode == 0,
              f"fnfpcv --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("(double)(int32_t)" in out,
              "fnfpcv: fcfid/fcti* conversions missing:\n" + out)
        check("0x100000000" in out and "0x80000000" in out,
              "fnfpcv: fcfid did not produce the exact int64 "
              "hi/lo reassembly:\n" + out)
        check("nearbyint(" in out,
              "fnfpcv: fctiw-family did not produce the "
              "int conversion:\n" + out)
        check("ebreak" not in out and "unsupported" not in out.lower(),
              "fnfpcv: unexpected unsupported marker:\n" + out)

        # 6w. FPSCR moves: mtfsfi/mtfsf/mtfsb0/mtfsb1/mcrfs and
        #     their "." record variants lift against the opaque
        #     `fpscr` register — the fixture ends with mcrfs/mfcr so
        #     the whole write chain stays observable (field/nibble
        #     mask-insert constants must appear) and no unsupported
        #     marker may.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fnfpscr)
        check(d.returncode == 0,
              f"fnfpscr --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("fpscr" in out,
              "fnfpscr: FPSCR moves did not lift against `fpscr`:\n"
              + out)
        # mtfsfi field2<-5 emits ~(0xF<<20)=0xFF0FFFFF (-0xF00001) with
        # data 5<<20=0x500000; mtfsfi. field0<-9 emits keep-mask
        # ~(0xF<<28)=0x0FFFFFFF (0xfffffff) with data 9<<28=0x90000000
        # which prints as the int32 -0x70000000.
        check("0x500000" in out and "-0x70000000" in out
              and "0xfffffff" in out,
              "fnfpscr: mtfsfi field mask/immediate missing:\n" + out)
        # mtfsf's FRB low-word nibbles feed the field inserts — the
        # fp-space SUBPIECE view prints as masked terms on the double
        # registers (same raw-bits approximation as fcfid/stfiwx).
        check((("fr1 &" in out and "fr2 &" in out) or
               ("dc_d64u(fr1) &" in out and "dc_d64u(fr2) &" in out) or
               ("(double)(fr1)" in out and "(double)(fr2)" in out and
                ").u &" in out)),
              "fnfpscr: mtfsf did not read FRB's low word:\n" + out)
        check("ebreak" not in out and "unsupported" not in out.lower(),
              "fnfpscr: unexpected unsupported marker:\n" + out)

        # 6x. stfiwx: FPR low word -> integer store at EA = rA + rB.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fnstf)
        check(d.returncode == 0,
              f"fnstf --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        # stfiwx stores the FPR's low word as an int32 at EA=rA+rB; the
        # fp-space SUBPIECE view is the same approximation fcfid uses
        # (the store prints as an int32_t store of the FPR value).
        check("*(int32_t *)" in out and "*(double *)" in out,
              "fnstf: stfiwx did not lift as an indexed FP store:\n" + out)
        check("ebreak" not in out and "unsupported" not in out.lower(),
              "fnstf: unexpected unsupported marker:\n" + out)

        # 6y. FP round/estimate/move mix: frin/friz/frip/frim and
        #     mffs/mffs. lift (FP-domain round ops + the FMV_DX raw
        #     FPSCR->FPR bit move); only fres/frsqrtes/fre/frsqrte
        #     remain decode-only and must each surface the loud
        #     ebreak marker (4 of them), never a mis-decode.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fnfr)
        check(d.returncode == 0,
              f"fnfr --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check(out.count("ebreak") == 4,
              "fnfr: only the four estimate ops may mark unsupported:\n"
              + out)
        check("unsupported" not in out.lower(),
              "fnfr: unexpected unsupported marker:\n" + out)
        check("nearbyint(" in out and "trunc(" in out and
              "ceil(" in out and "floor(" in out,
              "fnfr: round-to-integral ops did not lift:\n" + out)
        check("dc_u64d" in out and "fpscr" in out,
              "fnfr: mffs/mffs. did not lift as the raw FPSCR->FPR "
              "bit move:\n" + out)

        # 6z. Newly-lifted ops: isel (CR-bit select), rlwimi/rlwnm.
        #     (rotate+mask insert/select + CR0), lfiwax/lfiwzx (raw
        #     sign/zero-extended word -> FPR bits via FMV_DX), mftb
        #     (opaque tbl), mulhw. record form (CR0 write observed via
        #     mfcr), and a dcbf nop — none may mark unsupported.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fnnew)
        check(d.returncode == 0,
              f"fnnew --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check("ebreak" not in out and "unsupported" not in out.lower(),
              "fnnew: unexpected unsupported marker:\n" + out)
        check("? " in out and ": " in out,
              "fnnew: isel did not produce a select ternary:\n" + out)
        check("cr" in out,
              "fnnew: isel condition does not read the cr register:\n"
              + out)
        check("& 31" in out,
              "fnnew: rlwnm register rotate count missing:\n" + out)
        check("*(double *)" in out or "->f_" in out,
              "fnnew: lfiwax/lfiwzx + stfd did not lift as double "
              "stores:\n" + out)
        check("dc_u64d" in out,
              "fnnew: lfiwax/lfiwzx did not lift as the raw FMV_DX "
              "bit move:\n" + out)
        check("tbl" in out,
              "fnnew: mftb did not read the opaque tbl register:\n"
              + out)
        check("(int64_t)" in out or "int64_t)" in out,
              "fnnew: mulhw. product-high missing:\n" + out)

        # 6z2. Decode-only markers: lwarx/stwcx. (atomics), lmw/stmw
        #      (block moves), dcbz, tw + opcode-3 trap-immediates, and
        #      the barrier family (isync/tlbsync/mbar) must each surface
        #      exactly one loud ebreak — 10 total.
        d = run(args.decomp, "--image", "--raw", "0x10000",
                "--sleigh", be, "--all", fndec)
        check(d.returncode == 0,
              f"fndec --all failed: {d.stderr.decode()}")
        out = d.stdout.decode()
        check(out.count("ebreak") == 10,
              "fndec: expected 10 decode-only markers "
              "(lwarx/stwcx./lmw/stmw/dcbz/tw/twi/isync/tlbsync/mbar):\n"
              + out)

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

    print("check_ppc_sleigh: all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
