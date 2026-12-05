#!/usr/bin/env python3
"""Synthesize an AArch64 ELF64 difftest fixture for tests/ir_difftest_arm64.cpp.

No AArch64 toolchain is required: the ELF64 container and the A64
instructions are hand-assembled here (same approach as
make_aarch64_elf.py / make_rv64_elf.py; encoders copied from
tests/arm64_exec_difftest.py, which verified them against Unicorn
2.1.4 and libs/dc_arm/src/arm64_decode.cpp).

Layout (all addresses/vaddrs are absolute):
    .text @ 0x10000:
        add    @0x10000: add x0, x0, x1 ; ret        (8 bytes)
        caller @0x10008: b add          ; ret        (8 bytes, tail branch)
        <difftest functions>            appended from 0x10010 — see FUNCS
    .data @ 0x20000: 256 bytes (g_val object symbol + zero tail)
    entry point (e_entry) = 0x10008 (caller)

Sections: null, .text, .data, .symtab, .strtab, .shstrtab.
Program headers: PT_LOAD RX over .text, PT_LOAD RW over .data.
e_machine = EM_AARCH64 (183).
"""

import struct
import sys
from pathlib import Path

TEXT_ADDR = 0x10000
DATA_ADDR = 0x20000
DATA_SIZE = 256
ADD_ADDR = TEXT_ADDR
CALLER_ADDR = TEXT_ADDR + 8
FUNCS_BASE = TEXT_ADDR + 16
ENTRY = CALLER_ADDR

# ---- instruction encoders (verified against tests/arm64_exec_difftest.py /
# libs/dc_arm/src/arm64_decode.cpp) ----
def addsub_imm(sf, op, S, sh, imm12, rn, rd):
    # sf op S 100010 sh imm12 Rn Rd ; field31 = SP when S==0, ZR when S==1
    return ((sf & 1) << 31) | ((op & 1) << 30) | ((S & 1) << 29) | \
        (0b100010 << 23) | ((sh & 1) << 22) | ((imm12 & 0xFFF) << 10) | \
        ((rn & 31) << 5) | (rd & 31)


def logical_imm(sf, opc, N, immr, imms, rn, rd):
    # sf opc 100100 N immr imms Rn Rd
    return (sf << 31) | (opc << 29) | (0b100100 << 23) | (N << 22) | \
        ((immr & 0x3F) << 16) | ((imms & 0x3F) << 10) | \
        ((rn & 31) << 5) | (rd & 31)


def movewide(sf, opc, hw, imm16, rd):
    # sf opc 100101 hw imm16 Rd ; opc 0=movn 2=movz 3=movk
    return (sf << 31) | (opc << 29) | (0b100101 << 23) | \
        ((hw & 3) << 21) | ((imm16 & 0xFFFF) << 5) | (rd & 31)


def bitfield(sf, opc, N, immr, imms, rn, rd):
    # sf opc 100110 N immr imms Rn Rd ; opc 0=sbfm 1=bfm 2=ubfm
    return (sf << 31) | (opc << 29) | (0b100110 << 23) | (N << 22) | \
        ((immr & 0x3F) << 16) | ((imms & 0x3F) << 10) | \
        ((rn & 31) << 5) | (rd & 31)


def extr(sf, lsb, rm, rn, rd):
    # sf 0 0 100111 N(=sf) 0 Rm imms Rn Rd
    return (sf << 31) | (0b100111 << 23) | (sf << 22) | \
        ((rm & 31) << 16) | ((lsb & 0x3F) << 10) | \
        ((rn & 31) << 5) | (rd & 31)


def dp2src(sf, f1510, rm, rn, rd):
    # sf 0 0 11010110 Rm f1510 Rn Rd ; f1510: 2=udiv 3=sdiv 8=lslv
    # 9=lsrv 10=asrv 11=rorv (16..23 = crc32 family, excluded — the IR
    # lifter lowers crc32 to kIntrinsicA64 which the difftest scan
    # rejects anyway)
    return (sf << 31) | (0b11010110 << 21) | ((rm & 31) << 16) | \
        (f1510 << 10) | ((rn & 31) << 5) | (rd & 31)


def muldiv(sf, sub, ra, rm, rn, rd):
    # sf 0 0 11011 000 Rm o0 Ra Rn Rd ; ra==31 -> mul/mneg
    return (sf << 31) | (0b11011 << 24) | (sub << 15) | \
        ((ra & 31) << 10) | ((rm & 31) << 16) | \
        ((rn & 31) << 5) | (rd & 31)


def mulwide(U, sub, ra, rm, rn, rd):
    # 1 0 0 11011 U 0 1 Rm o0 Ra Rn Rd  (sf=1; W sources -> X dest)
    return (1 << 31) | (0b11011 << 24) | (U << 23) | (1 << 21) | \
        (sub << 15) | ((ra & 31) << 10) | ((rm & 31) << 16) | \
        ((rn & 31) << 5) | (rd & 31)


def mulh(U, rm, rn, rd):
    # 1 0 0 11011 U 10 Rm 11111 Rn Rd  (sf=1; X sources -> hi64)
    # U=0 -> smulh, U=1 -> umulh (decoder: invert = b[23:21]==110).
    return (1 << 31) | (0b11011 << 24) | (U << 23) | (0b10 << 21) | \
        ((rm & 31) << 16) | (0x1F << 10) | ((rn & 31) << 5) | (rd & 31)


def addsub_carry(sf, op, S, rm, rn, rd):
    # sf op S 11010000 Rm 000000 Rn Rd  (adc/sbc family)
    return (sf << 31) | (op << 30) | (S << 29) | (0b11010 << 24) | \
        ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31)


def csel(sf, op, o2, cond, rm, rn, rd):
    # sf op 0 11010100 Rm cond 0 o2 Rn Rd
    # op 0=csel/0 1=csinc/2=csinv(o2=1)/3=csneg(o2=1)
    return (sf << 31) | (op << 30) | (0b11010100 << 21) | \
        ((rm & 31) << 16) | ((cond & 15) << 12) | (o2 << 10) | \
        ((rn & 31) << 5) | (rd & 31)


def ccmp(sf, op, rm5, cond, nzcv, rn, isImm):
    # sf op S=1 11010 010 rm5/imm5 cond 1 0 Rn 0 nzcv
    # Integer conditional compare: op 0 = ccmn, 1 = ccmp.
    return (sf << 31) | (op << 30) | (1 << 29) | (0b11010 << 24) | \
        (0b010 << 21) | ((rm5 & 31) << 16) | ((cond & 15) << 12) | \
        ((1 if isImm else 0) << 11) | ((rn & 31) << 5) | (nzcv & 15)


def addsub_shift(sf, op, S, shift, imm6, rm, rn, rd):
    # sf op S 01011 shift 0 Rm imm6 Rn Rd ; shift 0=lsl 1=lsr 2=asr
    # field31 = ZR in every position (no SP operand here).
    return (sf << 31) | (op << 30) | (S << 29) | (0b01011 << 24) | \
        ((shift & 3) << 22) | ((rm & 31) << 16) | ((imm6 & 0x3F) << 10) | \
        ((rn & 31) << 5) | (rd & 31)


def logical_shift(sf, opc, N, shift, imm6, rm, rn, rd):
    # sf opc 01010 shift N Rm imm6 Rn Rd ; N=1 -> bic/orn/eon/bics
    return (sf << 31) | (opc << 29) | (0b01010 << 24) | \
        ((shift & 3) << 22) | (N << 21) | ((rm & 31) << 16) | \
        ((imm6 & 0x3F) << 10) | ((rn & 31) << 5) | (rd & 31)


def ls_uimm(size, opc, imm12, rn, rt):
    # size 111001 imm12 Rn Rt ; opc at [23:22]
    # size 0=B 1=H 2=W 3=X ; opc 0=store 1=load 2=sign-ext load 3=prfm
    # imm12 is scaled by the access size (decoder applies << size).
    return (size << 30) | (opc << 22) | (0b111001 << 24) | \
        ((imm12 & 0xFFF) << 10) | ((rn & 31) << 5) | (rt & 31)


def ls_unscaled(size, opc, imm9, m, rn, rt):
    # size opc 111000 0 imm9 m(2) Rn Rt ; m: 0=unscaled 1=post-index
    # 2=unpriv 3=pre-index. imm9 signed (-256..255), NOT scaled.
    return (size << 30) | (opc << 22) | (0b111000 << 24) | \
        ((imm9 & 0x1FF) << 12) | ((m & 3) << 10) | \
        ((rn & 31) << 5) | (rt & 31)


def ls_regoff(size, opc, rm, option, S, rn, rt):
    # size opc 111000 1 Rm option S 10 Rn Rt
    # option: 2=uxtw 3=uxtx 6=sxtw 7=sxtx ; S = extra shift amount.
    return (size << 30) | (opc << 22) | (0b111000 << 24) | (1 << 21) | \
        ((rm & 31) << 16) | ((option & 7) << 13) | (S << 12) | \
        (0b10 << 10) | ((rn & 31) << 5) | (rt & 31)


def ls_literal(loc, imm19, rt):
    # loc 011000 imm19 Rt ; loc 0=ldr w 1=ldr x 2=ldrsw (3=prfm)
    # imm19 = signed byte offset >> 2.
    return (loc << 30) | (0b011000 << 24) | ((imm19 & 0x7FFFF) << 5) | \
        (rt & 31)


def lspair(opc, mode, L, imm7, rt2, rn, rt):
    # opc 10100 0 mode L imm7 Rt2 Rn Rt
    # opc 2 = x pair, 0 = w pair, 1 = ldpsw (load only)
    # mode 0=noalloc(stnp/ldnp) 1=post-index 2=offset 3=pre-index
    # imm7 scaled by the pair element size (8 for opc==2).
    return (opc << 30) | (0b10100 << 25) | ((mode & 3) << 23) | (L << 22) | \
        ((imm7 & 0x7F) << 15) | ((rt2 & 31) << 10) | \
        ((rn & 31) << 5) | (rt & 31)


def b_imm(off):
    # B: imm26 = signed byte offset >> 2
    return 0b000101 << 26 | (((off >> 2) & 0x3FFFFFF))


def bl_imm(off):
    return 0b100101 << 26 | (((off >> 2) & 0x3FFFFFF))


def bcond(cond, off):
    return 0x54000000 | (((off >> 2) & 0x7FFFF) << 5) | (cond & 15)


def cbz(sf, nz, rt, off):
    return (sf << 31) | (0b011010 << 25) | (nz << 24) | \
        (((off >> 2) & 0x7FFFF) << 5) | (rt & 31)


def tbz(b5, bit, nz, rt, off):
    # bit index = b5:b40 (0..63 selects W/X form)
    return (b5 << 31) | (0b011011 << 25) | (nz << 24) | \
        (((off >> 2) & 0x3FFF) << 5) | ((bit & 31) << 19) | (rt & 31)


NOP = 0xD503201F
RET = 0xD65F03C0          # ret x30
BR_BASE = 0xD61F0000      # br xN  = base | rn<<5
BLR_BASE = 0xD63F0000     # blr xN
RETX_BASE = 0xD65F0000    # ret xN = base | rn<<5 (rn==30 -> RET above)


# ---- load/store exclusive + CAS + LSE atomics (IR difftest coverage) ----
# All share the `size 001000` / `size 111000` spaces decoded by
# arm64_decode.cpp; the IR difftest (tests/ir_difftest_arm64.cpp)
# compares against Arm64Emu which lowers them to plain load/store
# stmts + an opaque Syscall marker.
def excl_ldst(size, opc3, o0, rs, rt2, rn, rt):
    # Exclusive space: size 001000 opc3 Rs(bit20:16) o0(bit15)
    # Rt2(bit14:10) Rn Rt. opc3: 0=stxr/stlxr 1=stxp/stlxp 2=ldxr/ldaxr
    # 3=ldxp/ldaxp 4=stlr/stllr 5=cas 6=ldar/ldlar 7=casa/casal;
    # o0 selects the acquire/release (1) form.
    return (size << 30) | (0b001000 << 24) | (opc3 << 21) | \
        ((rs & 31) << 16) | ((o0 & 1) << 15) | ((rt2 & 31) << 10) | \
        ((rn & 31) << 5) | (rt & 31)


def ldxr(size, rt, rn, o0=0):
    # ldxr/ldaxr wt, [xn] — Rs/Rt2 fields are 11111.
    return excl_ldst(size, 2, o0, 0x1F, 0x1F, rn, rt)


def stxr(size, ws, wt, rn, o0=0):
    # stxr/stlxr ws, wt, [xn] — Rs is the status register.
    return excl_ldst(size, 0, o0, ws, 0x1F, rn, wt)


def ldxp(size, rt, rt2, rn, o0=0):
    # ldxp/ldaxp wt, wt2, [xn]
    return excl_ldst(size, 3, o0, 0x1F, rt2, rn, rt)


def stxp(size, ws, wt, wt2, rn, o0=0):
    # stxp/stlxp ws, wt, wt2, [xn]
    return excl_ldst(size, 1, o0, ws, wt2, rn, wt)


def ldar(size, rt, rn, o0=0):
    # ldar/ldlar — plain acquire loads (aux 6/7), exempt from the
    # exclusive-pair alignment rule.
    return excl_ldst(size, 6, o0, 0x1F, 0x1F, rn, rt)


def stlr(size, rt, rn, o0=0):
    # stlr/stllr — plain release stores.
    return excl_ldst(size, 4, o0, 0x1F, 0x1F, rn, rt)


def cas(size, ws, wt, rn, o0=0, opc3=5):
    # cas/casl (opc3=5) and casa/casal (opc3=7) ws, wt, [xn]:
    # Ws is compare operand + old-value dest, Wt the new value.
    return excl_ldst(size, opc3, o0, ws, 0x1F, rn, wt)


def lse(size, opc, rs, rt, rn, a=0, r=0):
    # LSE atomic RMW: size 111000 a r 1 Rs opc 00 Rn Rt.
    # opc: 0=ldadd 1=ldclr 2=ldeor 3=ldset 4=ldsmax 5=ldsmin
    # 6=ldumax 7=ldumin 8=swp; Rs receives the old value, Rt the operand.
    return (size << 30) | (0b111000 << 24) | ((a & 1) << 23) | \
        ((r & 1) << 22) | (1 << 21) | ((rs & 31) << 16) | \
        ((opc & 15) << 12) | ((rn & 31) << 5) | (rt & 31)

# ---- Scalar FP encoders (ported from tests/arm64_exec_difftest.py —
# verified vs Unicorn 2.1.4 and libs/dc_arm/src/arm64_decode.cpp) ----
# Data-processing layout: sf|0|0|11110|ftype|1| mid[20:16] | op2[15:12]
#   | low2[11:10] | Rn[9:5] | Rd[4:0].  ftype: 0=S 1=D.
def fp_dp(sf, ftype, mid, op2, low2, rn, rd):
    return ((sf & 1) << 31) | (0b11110 << 24) | ((ftype & 3) << 22) | \
        (1 << 21) | ((mid & 31) << 16) | ((op2 & 15) << 12) | \
        ((low2 & 3) << 10) | ((rn & 31) << 5) | (rd & 31)


def fp_fma(ftype, o1, rm, ra, o0, rn, rd):
    # FMADD/FMSUB/FNMADD/FNMSUB scalar: (Rn*Rm) +/- Ra.
    #   bits[28:24]=11111, ftype=bits[23:22], o1=bit21 (neg product),
    #   o0=bit15 (subtract addend), Rm=bits[20:16], Ra=bits[14:10].
    return (0b11111 << 24) | ((ftype & 3) << 22) | ((o1 & 1) << 21) | \
        ((rm & 31) << 16) | ((o0 & 1) << 15) | ((ra & 31) << 10) | \
        ((rn & 31) << 5) | (rd & 31)


def fp_mov_imm(ftype, imm8, rd):
    # fmov s/d, #imm8 — imm8 spans bits[20:13]; Rn field must be 0.
    return (0b11110 << 24) | ((ftype & 3) << 22) | (1 << 21) | \
        ((imm8 & 0xFF) << 13) | (1 << 12) | (rd & 31)


def fp_arith(ftype, opc, rm, rn, rd):
    # low2=2 scalar arith: opc 0=fmul 1=fdiv 2=fadd 3=fsub 4=fmax 5=fmin.
    return fp_dp(0, ftype, rm, opc, 2, rn, rd)


def fp_cvt(sf, ftype, opc, rmode, rn, rd):
    # low2=0/op2=0 conversions: opc=bits[18:16], rmode=bits[20:19].
    # opc 0/1 = fcvt{n,p,m,z}{s,u} (FP->int, rmode = rounding 0..3),
    # 2=scvtf 3=ucvtf (int->FP, rmode must be 0), 4/5=fcvtas/fcvtau,
    # 6/7=fmov FP<->GPR (only sf==0,ftype==0 or sf==1,ftype==1;
    #   opc6=rmode3+ftype1+sf0 is fjcvtzs instead).
    return fp_dp(sf, ftype, ((rmode & 3) << 3) | (opc & 7), 0, 0,
                 rn, rd)


def fp_misc(ftype, grp, o, rn, rd):
    # grp 4 = misc-A (o: 0=fmov 1=fneg 2=fcvt d->s(ftype1)
    #   4..9=frint n/m/a/x/32z/64z), grp 12 = misc-B
    #   (o: 0=fabs 1=fsqrt 2=fcvt s->d(ftype0) 4=frintp 5=frintz
    #    7=frinti 8/9=frint32x/64x).
    return fp_dp(0, ftype, o, grp, 0, rn, rd)


def fp_cmp(ftype, rm, rn, is_imm, e):
    # fcmp/fcmpe: op2=2 low2=0; bit3 = vs-+0.0, bit4 = fcmpe.
    return fp_dp(0, ftype, rm, 2, 0, rn,
                 ((e & 1) << 4) | ((is_imm & 1) << 3))


def fp_ccmp(ftype, cond, rm, rn, nzcv, e):
    # fccmp/fccmpe: low2=1, cond=op2, bits[4:0]=E|nzcv, Rm=mid.
    return fp_dp(0, ftype, rm, cond, 1, rn,
                 ((e & 1) << 4) | (nzcv & 0xF))


def fp_csel(ftype, cond, rm, rn, rd):
    # fcsel: low2=3, cond=op2, Rm=mid.
    return fp_dp(0, ftype, rm, cond, 3, rn, rd)


def fp_ldst(sz, is_load, imm12, rn, rt):
    # Scalar FP ldr/str unsigned scaled immediate: sz=log2bytes
    # (2=S, 3=D), opc 0=str 1=ldr, imm12 scaled by access size.
    return (sz << 30) | (0b111101 << 24) | \
        ((1 if is_load else 0) << 22) | ((imm12 & 0xFFF) << 10) | \
        ((rn & 31) << 5) | (rt & 31)


def fp_pair(opc, mode, is_load, imm7, rt2, rn, rt):
    # FP load/store pair: opc 0=S 1=D (2=Q rejected); mode 2 = signed
    # offset (no writeback); imm7 scaled by element width.
    return (opc << 30) | (0b10110 << 25) | ((mode & 3) << 23) | \
        ((1 if is_load else 0) << 22) | ((imm7 & 0x7F) << 15) | \
        ((rt2 & 31) << 10) | ((rn & 31) << 5) | (rt & 31)


def fp_lit(ftype, rt, off):
    # FP literal load: PC-relative, imm19 = off>>2 (signed, *4 bytes).
    return (ftype << 30) | (0b011100 << 24) | \
        (((off >> 2) & 0x7FFFF) << 5) | (rt & 31)


def fp_cvt_fix(sf, ftype, opc, rmode, scale, rn, rd):
    # Fixed-point scalar FP<->int cvt: `sf 0 0 11110 ftype 0
    #   opcode rmode scale(6) Rn Rd` (bit21=0, bit29=0).
    # opc 0/1 = fcvtzs/fcvtzu (rmode must be 3), 2/3 = scvtf/ucvtf
    # (rmode must be 0); fbits = 64 - scale (sf==0 needs scale >= 32).
    return (sf << 31) | (0b11110 << 24) | ((ftype & 3) << 22) | \
        (((rmode & 3) << 3) | (opc & 7)) << 16 | \
        ((scale & 0x3F) << 10) | ((rn & 31) << 5) | (rd & 31)


def adr(rd, imm):
    # ADR: op=0, imm21 = immlo(2b @30:29) | immhi(19b @23:5); `imm` is a
    # signed byte offset from pc.
    u = imm & 0x1FFFFF
    return ((u & 3) << 29) | (0b10000 << 24) | (((u >> 2) & 0x7FFFF) << 5) | \
        (rd & 31)


def adrp(rd, imm_bytes):
    # ADRP: op=1, imm21 = immlo|immhi scaled by 4096; `imm_bytes` is the
    # signed byte offset between the pc and target pages.
    u = (imm_bytes >> 12) & 0x1FFFFF
    return (1 << 31) | ((u & 3) << 29) | (0b10000 << 24) | \
        (((u >> 2) & 0x7FFFF) << 5) | (rd & 31)


# ---- AdvSIMD/NEON encoders (ported from tests/arm64_exec_difftest.py —
# verified against libs/dc_arm/src/arm64_decode.cpp; only encodings the
# decoder accepts are emitted below) ----
def neon_ts(Q, U, sz, Rm, opc, Rn, Rd):
    # 0 Q U 001110 size 1 Rm opcode 1 Rn Rd  (three same)
    return (Q << 30) | (U << 29) | (0b01110 << 24) | (sz << 22) | \
        (1 << 21) | ((Rm & 31) << 16) | ((opc & 31) << 11) | \
        (1 << 10) | ((Rn & 31) << 5) | (Rd & 31)


def neon_misc(Q, U, sz, opc, b16, Rn, Rd):
    # 0 Q U 001110 size 1 b16 opcode 0 Rn Rd  (two-reg misc)
    return (Q << 30) | (U << 29) | (0b01110 << 24) | (sz << 22) | \
        (1 << 21) | ((b16 & 31) << 16) | ((opc & 31) << 11) | \
        ((Rn & 31) << 5) | (Rd & 31)


def neon_perm(Q, U, sz, rm, op6, Rn, Rd):
    # 0 Q U 001110 size 0 rm op6 Rn Rd  (permute/copy; bit21=0)
    return (Q << 30) | (U << 29) | (0b01110 << 24) | (sz << 22) | \
        ((rm & 31) << 16) | ((op6 & 63) << 10) | ((Rn & 31) << 5) | (Rd & 31)


def neon_idx(Q, U, sz, L, M, rm4, op5, Rn, Rd):
    # 0 Q U 01111 size L M rm4 opcode 0 Rn Rd  (indexed element)
    return (Q << 30) | (U << 29) | (0b01111 << 24) | (sz << 22) | \
        (L << 21) | (M << 20) | ((rm4 & 15) << 16) | ((op5 & 31) << 11) | \
        ((Rn & 31) << 5) | (Rd & 31)


def neon_modimm(Q, U, imm8, cmode, b11, abc, Rd):
    # 0 Q U 01111 0 imm8(3b:18:16) cmode b11 1 abc Rn? Rd
    # bit10=1; abc is the low 5 immediate bits (bits[9:5]); Rd=bits[4:0].
    return (Q << 30) | (U << 29) | (0b01111 << 24) | ((imm8 & 7) << 16) | \
        ((cmode & 15) << 12) | (b11 << 11) | (1 << 10) | \
        ((abc & 31) << 5) | (Rd & 31)


def neon_shiftimm(Q, U, v, op5, Rn, Rd):
    # 0 Q U 01111 0 v(7b:22:16) opcode 1 Rn Rd ; v in 8..127
    return (Q << 30) | (U << 29) | (0b01111 << 24) | ((v & 0x7F) << 16) | \
        ((op5 & 31) << 11) | (1 << 10) | ((Rn & 31) << 5) | (Rd & 31)


def neon_ldst(Q, L, wb, R, rm, single, opc4, sz2, rn, rt):
    # 0 Q 001100/001101 wb L R rm opc4 sz2 rn rt  (SIMD structure ld/st)
    top = 0b001101 if single else 0b001100
    return (Q << 30) | (top << 24) | (wb << 23) | (L << 22) | \
        (R << 21) | ((rm & 31) << 16) | ((opc4 & 15) << 12) | \
        ((sz2 & 3) << 10) | ((rn & 31) << 5) | (rt & 31)


def _neon_elem_imm5(esz, idx):
    """imm5 for copy-group element ops: esize = 8 << ctz(imm5)."""
    return ((idx & 0x1F) << (esz + 1)) | (1 << esz)


# ---- base encodings (kept from make_aarch64_elf.py) ----
# add x0, x0, x1 — ADD (shifted register), 64-bit: sf=1 op=0 S=0 01011
# shift=00 imm6=0 Rn=0 Rd=0 Rm=1 -> 0x8B010000
ADD_X0_X0_X1 = 0x8B010000
# caller: b add (tail call, offset = ADD_ADDR - CALLER_ADDR = -8)
#         ; ret (unreachable padding keeps the symbol size at 8)
CALLER_B = b_imm(ADD_ADDR - CALLER_ADDR)

TEXT_BASE = struct.pack("<IIII", ADD_X0_X0_X1, RET, CALLER_B, RET)
DATA = struct.pack("<Q", 0x1122334455667788) + bytes(DATA_SIZE - 8)

# ---------------------------------------------------------------------------
# Logical-immediate validity (same algorithm as arm64_exec_difftest.py's
# decode_bitmasks — kept local so this script stays self-contained).
# ---------------------------------------------------------------------------
MASK64 = (1 << 64) - 1


def decode_bitmasks(N, imms, immr, is64):
    if not is64 and N != 0:
        return None
    field = (N << 6) | ((~imms) & 0x3F)
    len_ = field.bit_length() - 1
    if len_ < 1:
        return None
    levels = (1 << len_) - 1
    S = imms & levels
    R = immr & levels
    esize = 1 << len_
    if S + 1 == esize:
        return None
    rot = R % esize
    emask = MASK64 if esize == 64 else (1 << esize) - 1
    welem = ((1 << (S + 1)) - 1) & emask
    if rot == 0:
        telem = welem
    else:
        telem = ((welem >> rot) | (welem << (esize - rot))) & emask
    mask = 0
    width = 64 if is64 else 32
    for pos in range(0, width, esize):
        mask |= telem << pos
    return mask & ((1 << width) - 1)


def valid_logimms(sf):
    """Deterministic list of valid (N, immr, imms) for sf in {0,1}."""
    imax = 64 if sf else 32
    out = []
    for N in range(2 if sf else 1):
        for imms in range(64):
            for immr in range(64):
                if imms >= imax or immr >= imax:
                    continue
                if decode_bitmasks(N, imms, immr, bool(sf)) is not None:
                    out.append((N, immr, imms))
    return out


_LOG1 = valid_logimms(1)   # sf=1 combos
_LOG0 = valid_logimms(0)   # sf=0 combos

# Pick a few spread-out valid combos for the logicimm function.
_LOGPICK1 = [_LOG1[0], _LOG1[len(_LOG1) // 3], _LOG1[2 * len(_LOG1) // 3],
             _LOG1[-1]]
_LOGPICK0 = [_LOG0[0], _LOG0[len(_LOG0) // 2], _LOG0[-1]]

# Condition codes (A64): eq ne cs/hs cc/lo mi pl vs vc hi ls ge lt gt le
# al nv(=al). Used by b.cond/csel/ccmp.
COND_EQ, COND_NE, COND_VS, COND_GT, COND_LE, COND_LT, COND_GE, COND_HI = \
    0, 1, 6, 12, 13, 11, 10, 8

# ---------------------------------------------------------------------------
# Difftest function table.
#
# Each entry: (name, items). Items (all instructions are 4 bytes):
#   ('w', word)                 raw encoding
#   ('label', name)             position marker (no bytes)
#   ('BC', label, cond)         b.cond -> label (intra-function)
#   ('B', label)                b -> label (intra-function unconditional)
#   ('BLF', funcname)           bl -> another FUNCS entry or base symbol
#   ('CBZ', rt, label, nz)      cbz/cbnz x<rt> -> label
#   ('TBZ', rt, bit, label, nz) tbz/tbnz x<rt>, #bit -> label
#   ('BR', rt)                  br x<rt>   (IndirectJump)
#   ('BLR', rt)                 blr x<rt>  (Call when rt==30 else IndirectJump)
#   ('RET',)                    ret x30
#   ('RETX', rt)                ret x<rt>  (IndirectJump when rt!=30)
#   ('MOVADDR', funcname, rd)   movz+movk materializing a function/data
#                               absolute address into x<rd> (8 bytes)
#   ('LIT', loc, rt, off)       literal load: loc 0=w 1=x 2=ldrsw,
#                               pc-relative byte offset `off` (mult of 4)
#   ('FLIT', ftype, rt, name)   FP literal load: ftype 0=s 1=d, target
#                               resolved through addr_of (e.g. 'g_val')
# asm_func() resolves labels/fixups; function addresses are precomputed
# in a first pass (sizes are fixup-independent).
# ---------------------------------------------------------------------------

def _item_size(it):
    t = it[0]
    if t == 'label':
        return 0
    if t == 'MOVADDR':
        return 8
    return 4


def asm_func(base, items, addr_of):
    # Pass 1: label offsets (bytes from function base).
    pc = 0
    labels = {}
    for it in items:
        t = it[0]
        if t == 'label':
            labels[it[1]] = pc
        else:
            pc += _item_size(it)
    # Pass 2: emit.
    out = bytearray()
    pc = 0

    def here():
        return base + pc

    for it in items:
        t = it[0]
        if t == 'label':
            continue
        if t == 'w':
            out += struct.pack('<I', it[1] & 0xFFFFFFFF)
            pc += 4
        elif t == 'BC':
            off = labels[it[1]] - pc
            assert off % 4 == 0 and -1048576 <= off < 1048576, \
                f"BC out of range {off}"
            out += struct.pack('<I', bcond(it[2], off))
            pc += 4
        elif t == 'B':
            off = labels[it[1]] - pc
            assert off % 4 == 0 and -134217728 <= off < 134217728, \
                f"B out of range {off}"
            out += struct.pack('<I', b_imm(off))
            pc += 4
        elif t == 'BLF':
            tgt = addr_of(it[1])
            off = tgt - here()
            assert off % 4 == 0 and -134217728 <= off < 134217728, \
                f"BLF out of range {off} to {it[1]}"
            out += struct.pack('<I', bl_imm(off))
            pc += 4
        elif t == 'CBZ':
            off = labels[it[2]] - pc
            assert off % 4 == 0 and -1048576 <= off < 1048576, \
                f"CBZ out of range {off}"
            out += struct.pack('<I', cbz(1, it[3], it[1], off))
            pc += 4
        elif t == 'TBZ':
            bit = it[2]
            off = labels[it[3]] - pc
            assert off % 4 == 0 and -32768 <= off < 32768, \
                f"TBZ out of range {off}"
            out += struct.pack('<I',
                               tbz(bit >> 5, bit & 31, it[4], it[1], off))
            pc += 4
        elif t == 'BR':
            out += struct.pack('<I', BR_BASE | ((it[1] & 31) << 5))
            pc += 4
        elif t == 'BLR':
            out += struct.pack('<I', BLR_BASE | ((it[1] & 31) << 5))
            pc += 4
        elif t == 'RET':
            out += struct.pack('<I', RET)
            pc += 4
        elif t == 'RETX':
            out += struct.pack('<I', RETX_BASE | ((it[1] & 31) << 5))
            pc += 4
        elif t == 'MOVADDR':
            tgt = addr_of(it[1])
            rd = it[2] & 31
            out += struct.pack('<I', movewide(1, 2, 0, tgt & 0xFFFF, rd))
            out += struct.pack('<I',
                               movewide(1, 3, 1, (tgt >> 16) & 0xFFFF, rd))
            pc += 8
        elif t == 'LIT':
            off = it[3]
            assert off % 4 == 0
            out += struct.pack('<I',
                               ls_literal(it[1], off >> 2, it[2] & 31))
            pc += 4
        elif t == 'FLIT':
            tgt = addr_of(it[3])
            off = tgt - here()
            assert off % 4 == 0, f"FLIT offset {off} not mult of 4"
            out += struct.pack('<I',
                               fp_lit(it[1], it[2] & 31, off))
            pc += 4
        else:
            raise AssertionError(it)
    return bytes(out)


# x19/x20 callee-saved temporaries for x30 save/restore across calls.
X19, X20 = 19, 20

FUNCS = [
    # Tiny call target: add x0, x0, #7 ; add x0, x0, x1 ; ret
    ("helper", [
        ('w', addsub_imm(1, 0, 0, 0, 7, 0, 0)),      # add x0,x0,#7
        ('w', addsub_shift(1, 0, 0, 0, 0, 1, 0, 0)),# add x0,x0,x1
        ('w', RET),
    ]),
    # Integer ALU: shifted add/sub + logic register + movn/movz/movk.
    ("alu64", [
        ('w', addsub_shift(1, 0, 0, 0, 0, 2, 1, 0)),  # add x0,x1,x2
        ('w', addsub_shift(1, 1, 0, 1, 7, 3, 1, 1)),  # sub x1,x1,x3,lsr#7
        ('w', addsub_shift(1, 0, 0, 2, 5, 4, 5, 2)),  # add x2,x5,x4,asr#5
        ('w', logical_shift(1, 0, 0, 0, 0, 4, 1, 3)), # and x3,x1,x4
        ('w', logical_shift(1, 1, 0, 1, 3, 5, 3, 4)), # orr x4,x3,x5,lsr#3
        ('w', logical_shift(1, 2, 0, 0, 0, 6, 4, 5)), # eor x5,x4,x6
        ('w', logical_shift(1, 0, 1, 0, 0, 2, 1, 6)), # bic x6,x1,x2
        ('w', movewide(1, 2, 0, 0x1234, 7)),          # movz x7,#0x1234
        ('w', movewide(1, 3, 1, 0xABCD, 7)),          # movk x7,#0xabcd,lsl16
        ('w', movewide(1, 0, 0, 0, 8)),               # movn x8,#0 -> ~0
        ('w', RET),
    ]),
    # W-form ops: every result wraps through zext32 (Extract/ZeroExt).
    ("wops32", [
        ('w', addsub_shift(0, 0, 0, 0, 0, 2, 1, 0)),  # add w0,w1,w2
        ('w', addsub_shift(0, 1, 0, 0, 0, 3, 1, 1)),  # sub w1,w1,w3
        ('w', addsub_imm(0, 0, 0, 0, 7, 1, 2)),        # add w2,w1,#7
        ('w', addsub_shift(0, 1, 1, 0, 0, 4, 1, 3)),  # subs w3,w1,w4 (flags)
        ('w', addsub_imm(0, 1, 1, 0, 9, 5, 31)),       # cmp w5,#9 (subs wzr)
        ('w', logical_shift(0, 0, 0, 0, 0, 5, 1, 4)), # and w4,w1,w5
        ('w', logical_shift(0, 3, 0, 0, 0, 6, 4, 5)), # ands w5,w4,w6 (flags)
        ('w', RET),
    ]),
    # Shifts: register (lslv/lsrv/asrv) + immediate bitfield forms
    # (lsl/lsr aliases, sbfm sign-extend, ubfx extract).
    ("shift64", [
        ('w', dp2src(1, 8, 2, 1, 0)),    # lsl x0,x1,x2
        ('w', dp2src(1, 9, 3, 1, 1)),    # lsr x1,x1,x3
        ('w', dp2src(1, 10, 4, 2, 2)),   # asr x2,x2,x4
        ('w', bitfield(1, 2, 1, 51, 50, 1, 3)),  # lsl x3,x1,#13
        ('w', bitfield(1, 2, 1, 7, 63, 1, 4)),   # lsr x4,x1,#7
        ('w', bitfield(1, 0, 1, 0, 30, 1, 5)),   # sbfm x5,x1,#0,#30
        ('w', bitfield(1, 2, 1, 9, 29, 1, 6)),   # ubfx x6,x1,#9,#21
        ('w', bitfield(0, 2, 0, 5, 20, 2, 7)),   # ubfx w7,w2,#5,#16
        ('w', RET),
    ]),
    # Multiply/divide/high-half + long multiply.
    ("muldiv", [
        ('w', muldiv(1, 0, 31, 2, 1, 0)),   # mul x0,x1,x2
        ('w', muldiv(1, 0, 4, 3, 2, 1)),    # madd x1,x2,x3,x4
        ('w', muldiv(1, 1, 5, 4, 3, 2)),    # msub x2,x3,x4,x5
        ('w', muldiv(1, 1, 31, 5, 4, 3)),   # mneg x3,x4,x5
        ('w', dp2src(1, 2, 6, 5, 4)),       # udiv x4,x5,x6
        ('w', dp2src(1, 3, 7, 6, 5)),       # sdiv x5,x6,x7
        ('w', mulh(0, 1, 0, 6)),            # smulh x6,x0,x1
        ('w', mulh(1, 2, 1, 7)),            # umulh x7,x1,x2
        ('w', mulwide(0, 0, 31, 1, 0, 8)),  # smull x8,w0,w1
        ('w', mulwide(1, 0, 31, 2, 1, 9)),  # umull x9,w1,w2
        ('w', RET),
    ]),
    # Flag-setting ALU + conditional select/compare + b.cond chains.
    # NZCV regs are pure dataflow (Assign to 0x600..0x603).
    ("flags", [
        ('w', addsub_shift(1, 0, 1, 0, 0, 2, 1, 0)),  # adds x0,x1,x2
        ('BC', 'L1', COND_EQ),                        # b.eq L1
        ('w', addsub_shift(1, 0, 1, 0, 0, 3, 1, 1)),  # adds x1,x1,x3
        ('label', 'L1'),
        ('w', csel(1, 0, 0, COND_GT, 5, 4, 2)),       # csel x2,x4,x5,gt
        ('w', csel(1, 1, 1, COND_LE, 7, 6, 3)),       # csinv x3,x6,x7,le
        ('w', csel(1, 0, 1, COND_LT, 8, 7, 4)),       # csneg x4,x7,x8,lt
        ('w', addsub_shift(1, 1, 1, 0, 0, 1, 0, 5)),  # subs x5,x0,x1
        ('w', ccmp(1, 1, 7, COND_NE, 5, 2, 1)),       # ccmp x2,#7,#5,ne
        ('BC', 'L2', COND_VS),                        # b.vs L2
        ('w', movewide(1, 2, 0, 0x1234, 8)),          # movz x8,#0x1234
        ('label', 'L2'),
        ('w', ccmp(1, 0, 3, COND_EQ, 3, 9, 1)),       # ccmn x9,#3,#3,eq
        ('w', logical_shift(1, 3, 0, 0, 0, 2, 1, 10)),# ands x10,x1,x2
        ('BC', 'L3', COND_NE),                        # b.ne L3
        ('w', addsub_imm(1, 0, 0, 0, 1, 0, 0)),        # add x0,x0,#1
        ('label', 'L3'),
        ('w', RET),
    ]),
    # All four test-and-branch forms + b.cond.
    ("branches", [
        ('CBZ', 0, 'L1', 0),      # cbz x0 -> L1
        ('CBZ', 1, 'L2', 1),      # cbnz x1 -> L2
        ('TBZ', 2, 5, 'L3', 0),   # tbz x2,#5 -> L3
        ('TBZ', 3, 40, 'L4', 1),  # tbnz x3,#40 -> L4
        ('BC', 'L5', COND_EQ),   # b.eq -> L5
        ('w', addsub_imm(1, 0, 0, 0, 1, 0, 0)),   # add x0,x0,#1
        ('label', 'L1'),
        ('w', addsub_imm(1, 0, 0, 0, 2, 1, 1)),   # add x1,x1,#2
        ('label', 'L2'),
        ('w', addsub_imm(1, 0, 0, 0, 4, 2, 2)),   # add x2,x2,#4
        ('label', 'L3'),
        ('w', addsub_imm(1, 0, 0, 0, 8, 3, 3)),   # add x3,x3,#8
        ('label', 'L4'),
        ('w', addsub_shift(1, 0, 0, 0, 0, 1, 0, 0)),  # add x0,x0,x1
        ('label', 'L5'),
        ('w', RET),
    ]),
    # Direct call (bl -> Call stmt): x30 saved in x19 across the call —
    # the callee clobbers x30 with its own link, and the final ret must
    # return to the harness halt pc.
    ("callf", [
        ('w', addsub_imm(1, 0, 0, 0, 0, 30, X19)),  # mov x19,x30
        ('BLF', 'helper'),                          # bl helper
        ('w', addsub_imm(1, 0, 0, 0, 3, 0, 0)),      # add x0,x0,#3
        ('w', addsub_imm(1, 0, 0, 0, 0, X19, 30)),  # mov x30,x19
        ('w', RET),
    ]),
    # Nested call chain: callchain -> callf -> helper (Call depth 2).
    # x30 saved in x20 (callf uses x19).
    ("callchain", [
        ('w', addsub_imm(1, 0, 0, 0, 0, 30, X20)),  # mov x20,x30
        ('BLF', 'callf'),                           # bl callf
        ('w', addsub_imm(1, 0, 0, 0, 2, 0, 0)),      # add x0,x0,#2
        ('w', addsub_imm(1, 0, 0, 0, 0, X20, 30)),  # mov x30,x20
        ('w', RET),
    ]),
    # Indirect call: only `blr x30` lifts to a Call stmt (callee =
    # Reg(31)); `blr xN` for N != 30 is link-assign + IndirectJump,
    # which has no continuation. Load x30 with &helper, then
    # `blr x30` — the machine reads the target before overwriting
    # the link, and the IR Call writes x30 = pc + 4 the same way.
    ("callblr", [
        ('w', addsub_imm(1, 0, 0, 0, 0, 30, X19)),  # mov x19,x30
        ('MOVADDR', 'helper', 9),                   # x9 = &helper
        ('w', addsub_imm(1, 0, 0, 0, 0, 9, 30)),    # mov x30,x9
        ('BLR', 30),                                # blr x30 -> Call(Reg31)
        ('w', addsub_imm(1, 0, 0, 0, 5, 0, 0)),      # add x0,x0,#5
        ('w', addsub_imm(1, 0, 0, 0, 0, X19, 30)),  # mov x30,x19
        ('w', RET),
    ]),
    # Indirect jump to a supported function entry (br x9 ->
    # IndirectJump terminator followed into `add`).
    ("idirect", [
        ('MOVADDR', 'add', 9),   # x9 = &add (base symbol)
        ('BR', 9),               # br x9
        ('w', RET),              # unreachable padding
    ]),
    # ret xN (N != 30): IndirectJump terminator carrying the real
    # target register — jumps to `add` which returns via x30.
    ("retx", [
        ('MOVADDR', 'add', 9),
        ('RETX', 9),             # ret x9
        ('w', RET),              # unreachable padding
    ]),
    # Loads of every width/sign through an absolute address (g_val).
    ("memrd", [
        ('w', movewide(1, 2, 1, 2, 8)),              # movz x8,#2,lsl#16
        ('w', ls_uimm(3, 1, 0, 8, 0)),               # ldr x0,[x8]
        ('w', ls_uimm(0, 1, 1, 8, 1)),               # ldrb w1,[x8,#1]
        ('w', ls_uimm(1, 1, 1, 8, 2)),               # ldrh w2,[x8,#2]
        ('w', ls_uimm(2, 1, 1, 8, 3)),               # ldr w3,[x8,#4]
        ('w', ls_uimm(2, 2, 1, 8, 4)),               # ldrsw x4,[x8,#4]
        ('w', ls_uimm(0, 2, 5, 8, 5)),               # ldrsb x5,[x8,#5]
        ('w', ls_uimm(1, 2, 3, 8, 6)),               # ldrsh x6,[x8,#6]
        ('w', ls_uimm(0, 3, 7, 8, 7)),               # ldrsb w7,[x8,#7]
        ('w', ls_uimm(1, 3, 3, 8, 8)),               # ldrsh w8,[x8,#6]
        ('w', RET),
    ]),
    # Stores of every width + writeback (pre/post index) + register
    # offset + load/store pair through absolute and sp-relative bases.
    ("memwr", [
        ('w', movewide(1, 2, 1, 2, 8)),              # movz x8,#2,lsl#16
        ('w', ls_uimm(3, 0, 1, 8, 0)),               # str x0,[x8,#8]
        ('w', ls_uimm(0, 0, 0, 8, 1)),               # strb w1,[x8]
        ('w', ls_uimm(1, 0, 1, 8, 2)),               # strh w2,[x8,#2]
        ('w', ls_uimm(2, 0, 1, 8, 3)),               # str w3,[x8,#4]
        ('w', ls_unscaled(3, 0, 16, 3, 8, 10)),      # str x10,[x8,#16]!
        ('w', ls_unscaled(3, 1, 8, 1, 8, 11)),       # ldr x11,[x8],#8
        ('w', ls_regoff(3, 1, 1, 3, 0, 8, 12)),      # ldr x12,[x8,x1]
        ('w', ls_regoff(3, 0, 2, 3, 3, 8, 13)),      # str x13,[x8,x2,lsl#3]
        ('w', ls_regoff(3, 1, 3, 7, 2, 8, 14)),      # ldr x14,[x8,x3,sxtw#2]
        ('w', lspair(2, 2, 1, 8, 15, 8, 14)),        # ldp x14,x15,[x8,#64]
        ('w', lspair(2, 3, 0, -4 & 0x7F, 15, 8, 14)),# stp x14,x15,[x8,#-32]!
        ('w', lspair(0, 2, 1, 4, 15, 8, 14)),        # ldp w14,w15,[x8,#32]
        ('w', lspair(2, 1, 0, -2 & 0x7F, 15, 8, 14)),# stp x14,x15,[x8],#-16
        ('w', addsub_imm(1, 1, 0, 0, 8, 31, 0)),      # sub x0,sp,#8
        ('w', ls_unscaled(3, 1, -8, 0, 31, 0)),      # ldur x0,[sp,#-8]
        ('w', ls_unscaled(3, 0, -16, 3, 31, 9)),     # stur x9,[sp,#-16]!
        ('w', RET),
    ]),
    # Literal (PC-relative) loads — negative offsets into earlier
    # instruction words, deterministic on both engines.
    ("memlit", [
        ('w', movewide(1, 2, 0, 0x1234, 8)),        # movz x8,#0x1234
        ('LIT', 1, 0, -4),                            # ldr x0,[pc-4]
        ('LIT', 0, 1, -8),                            # ldr w1,[pc-8]
        ('LIT', 2, 2, -4),                            # ldrsw x2,[pc-4]
        ('w', RET),
    ]),
    # extr / ror (register-concatenate extract).
    ("extr", [
        ('w', extr(1, 13, 2, 1, 0)),   # extr x0,x1,x2,#13
        ('w', extr(1, 17, 1, 1, 1)),   # ror x1,x1,#17
        ('w', extr(0, 9, 3, 2, 3)),    # extr w3,w2,w3,#9
        ('w', RET),
    ]),
    # Logical (bitmask) immediates — valid (N,immr,imms) combos picked
    # by the same decode_bitmasks rules the exec difftest uses.
    ("logicimm", [
        ('w', logical_imm(1, 0, *_LOGPICK1[0], 1, 0)),  # and x0,x1,#m0
        ('w', logical_imm(1, 1, *_LOGPICK1[1], 2, 1)),  # orr x1,x2,#m1
        ('w', logical_imm(1, 2, *_LOGPICK1[2], 3, 2)),  # eor x2,x3,#m2
        ('w', logical_imm(1, 3, *_LOGPICK1[3], 4, 3)),  # ands x3,x4,#m3
        ('w', logical_imm(0, 0, *_LOGPICK0[0], 5, 4)),  # and w4,w5,#m4
        ('w', logical_imm(0, 1, *_LOGPICK0[1], 6, 5)),  # orr w5,w6,#m5
        ('w', RET),
    ]),
    # adc/sbc + flag-setting variants (carry flag dataflow).
    ("adc", [
        ('w', addsub_carry(1, 0, 0, 2, 1, 0)),  # adc x0,x1,x2
        ('w', addsub_carry(1, 1, 0, 3, 1, 1)),  # sbc x1,x1,x3
        ('w', addsub_carry(1, 0, 1, 4, 2, 2)),  # adcs x2,x2,x4 (flags)
        ('w', addsub_carry(1, 1, 1, 5, 3, 3)),  # sbcs x3,x3,x5 (flags)
        ('w', RET),
    ]),
    # add/sub extended register + SP operands.
    ("addext", [
        ('w', addsub_imm(1, 0, 0, 0, 16, 31, 8)),   # add x8,sp,#16
        ('w', addsub_imm(1, 1, 0, 0, 8, 8, 9)),     # sub x9,x8,#8
        ('w', addsub_imm(0, 0, 0, 0, 4, 31, 10)),   # add w10,wsp,#4
        ('w', logical_shift(1, 0, 0, 0, 0, 9, 8, 11)),  # and x11,x8,x9
        ('w', addsub_shift(1, 0, 1, 0, 0, 10, 11, 12)), # adds x12,x11,x10
        ('w', addsub_imm(1, 0, 0, 1, 3, 12, 31)),   # add sp,sp,#0xc00? sh=1
        ('w', RET),
    ]),
    # ------------------------------------------------------------------
    # Load/store exclusive + CAS + LSE atomics + system markers for the
    # IR difftest. Arm64Emu lowers these to plain load/store stmts plus
    # an opaque Syscall marker (single-hart NOP); the IR walker mirrors
    # the machine's alignment precheck per instruction group.
    # ------------------------------------------------------------------
    # int excl64(void): the exclusive load/store family on sp —
    # ldxr/ldaxr/ldxp/ldaxp loads, stxr/stlxr/stxp/stlxp stores with
    # status regs, and the plain ldar/stlr acquire/release forms.
    ("excl64", [
        ('w', ldxr(3, 0, 31)),                 # ldxr  x0, [sp]
        ('w', stxr(3, 9, 0, 31)),              # stxr  w9, x0, [sp]
        ('w', ldxr(3, 1, 31, 1)),              # ldaxr x1, [sp]
        ('w', stxr(3, 9, 1, 31, 1)),           # stlxr w9, x1, [sp]
        ('w', ldxp(3, 2, 3, 31)),              # ldxp  x2, x3, [sp]
        ('w', stxp(3, 9, 2, 3, 31)),           # stxp  w9, x2, x3, [sp]
        ('w', ldxr(2, 4, 31)),                 # ldxr  w4, [sp]
        ('w', stxr(2, 9, 4, 31)),              # stxr  w9, w4, [sp]
        ('w', ldar(3, 5, 31)),                 # ldar  x5, [sp]
        ('w', stlr(3, 5, 31)),                 # stlr  x5, [sp]
        ('w', RET),
    ]),
    # int cas64(int a0..a7): cas/casl/casa/casal + 64-bit cas on g_val
    # (0x20000). Ws receives the old value; the store happens only on a
    # compare match — both sides run the same lifted select-store.
    ("cas64", [
        ('w', movewide(1, 2, 1, 2, 8)),              # movz x8,#2,lsl#16
        ('w', cas(2, 0, 1, 8)),                      # cas  w0,w1,[x8]
        ('w', cas(2, 2, 3, 8, 1)),                   # casl w2,w3,[x8]
        ('w', cas(2, 4, 5, 8, 0, 7)),                # casa w4,w5,[x8]
        ('w', cas(2, 6, 7, 8, 1, 7)),                # casal w6,w7,[x8]
        ('w', cas(3, 0, 1, 8)),                      # cas  x0,x1,[x8]
        ('w', RET),
    ]),
    # int lse64(void): LSE read-modify-write ops on g_val — ldadd,
    # ldclr, ldeor, ldset, swp, ldsmax/ldsmin/ldumax/ldumin, a W-form
    # (sub-word masking), and an acquire/release ordered variant.
    ("lse64", [
        ('w', movewide(1, 2, 1, 2, 8)),              # movz x8,#2,lsl#16
        ('w', lse(3, 0, 0, 1, 8)),                   # ldadd x0,x1,[x8]
        ('w', lse(3, 1, 2, 3, 8)),                   # ldclr x2,x3,[x8]
        ('w', lse(3, 2, 4, 5, 8)),                   # ldeor x4,x5,[x8]
        ('w', lse(3, 3, 6, 7, 8)),                   # ldset x6,x7,[x8]
        ('w', lse(3, 8, 0, 1, 8)),                   # swp   x0,x1,[x8]
        ('w', lse(3, 4, 2, 3, 8)),                   # ldsmax x2,x3,[x8]
        ('w', lse(3, 5, 4, 5, 8)),                   # ldsmin x4,x5,[x8]
        ('w', lse(3, 6, 6, 7, 8)),                   # ldumax x6,x7,[x8]
        ('w', lse(3, 7, 0, 1, 8)),                   # ldumin x0,x1,[x8]
        ('w', lse(2, 0, 2, 3, 8)),                   # ldadd w2,w3,[x8]
        ('w', lse(3, 0, 4, 5, 8, 1, 1)),             # ldaddal x4,x5,[x8]
        ('w', RET),
    ]),
    # int exmis(void): misaligned exclusive/CAS/LSE accesses — every
    # case faults at the SAME instruction on both engines (the machine
    # pre-checks alignment before any stmt runs; the IR replicates it
    # via stmtAlignMode). sp+4 is mapped but not 8/16-aligned.
    ("exmis", [
        ('w', addsub_imm(1, 0, 0, 0, 4, 31, 8)),    # add x8,sp,#4
        ('w', ldxr(3, 0, 8)),                       # ldxr x0,[x8] -> fault
        ('w', RET),                                 # unreachable
    ]),
    # int casmis(int): misaligned CAS -> data fault before any stmt.
    ("casmis", [
        ('w', movewide(1, 2, 1, 2, 8)),             # movz x8,#2,lsl#16
        ('w', addsub_imm(1, 0, 0, 0, 4, 8, 8)),     # add x8,x8,#4
        ('w', cas(3, 0, 1, 8)),                     # cas x0,x1,[x8]
        ('w', RET),                                 # unreachable
    ]),
    # int lsemis(void): misaligned LSE atomic -> data fault.
    ("lsemis", [
        ('w', movewide(1, 2, 1, 2, 8)),             # movz x8,#2,lsl#16
        ('w', addsub_imm(1, 0, 0, 0, 4, 8, 8)),     # add x8,x8,#4
        ('w', lse(3, 0, 0, 1, 8)),                  # ldadd x0,x1,[x8]
        ('w', RET),                                 # unreachable
    ]),
    # int hints(void): architectural NOP-space hints execute as nops
    # (Op::Hint — no Syscall marker), unlike the barrier/syscall
    # insns below which all halt the run.
    ("hints", [
        ('w', NOP),                                 # nop
        ('w', 0xD503203F),                          # yield
        ('w', 0xD503205F),                          # wfe
        ('w', 0xD503207F),                          # wfi
        ('w', 0xD503209F),                          # sev
        ('w', 0xD50320BF),                          # sevl
        ('w', RET),
    ]),
    # int svcfn(void): svc #0 is an exception marker — the machine
    # halts (-3) and the IR reports IrOutcome::Syscall; regs at the
    # stop are compared.
    ("svcfn", [
        ('w', 0xD4000001),                          # svc #0
        ('w', RET),                                 # unreachable
    ]),
    # int brkfn(void): brk #0 — same exception boundary.
    ("brkfn", [
        ('w', 0xD4200000),                          # brk #0
        ('w', RET),                                 # unreachable
    ]),
    # int hltfn(void): hlt #0 — same exception boundary.
    ("hltfn", [
        ('w', 0xD4400000),                          # hlt #0
        ('w', RET),                                 # unreachable
    ]),
    # int dsbfn(void): dsb sy is a system/barrier marker — the machine
    # halts (-3); regs at the stop are compared. (dmb/isb/clrex/mrs/
    # msr take the same marker path.)
    ("dsbfn", [
        ('w', 0xD5033F9F),                          # dsb sy
        ('w', RET),                                 # unreachable
    ]),
    # ------------------------------------------------------------------
    # Scalar FP coverage for the IR difftest: FpMoveImm, FpUnary (all
    # opc classes incl. intrinsic fabs/frint*/fjcvtzs), FpArith,
    # FpFma, FpCmp/FpCondCmp/FpCondSel, FpCvt int<->FP (UnOp and
    # kIntrinsicA64 detail forms), and FP ldr/str/ldp/stp/literal.
    # ------------------------------------------------------------------
    # fmov s/d immediates, GPR<->FP bit moves, and every FP->int /
    # int->FP convert form (UnOp-covered and intrinsic-covered).
    ("fpimm", [
        ('w', fp_mov_imm(0, 0x55, 0)),          # fmov s0,#imm8
        ('w', fp_mov_imm(0, 0x81, 1)),          # fmov s1,#neg imm8
        ('w', fp_mov_imm(1, 0x33, 2)),          # fmov d2,#imm8
        ('w', fp_mov_imm(1, 0xC7, 3)),          # fmov d3,#neg imm8
        ('w', fp_cvt(0, 0, 6, 0, 0, 4)),        # fmov w4,s0
        ('w', fp_cvt(0, 0, 7, 0, 1, 5)),        # fmov s5,w1
        ('w', fp_cvt(1, 1, 6, 0, 2, 6)),        # fmov x6,d2
        ('w', fp_cvt(1, 1, 7, 0, 3, 7)),        # fmov d7,x3
        ('w', fp_cvt(0, 0, 0, 3, 0, 8)),        # fcvtzs w8,s0
        ('w', fp_cvt(0, 0, 1, 3, 0, 9)),        # fcvtzu w9,s0
        ('w', fp_cvt(1, 1, 0, 3, 2, 10)),       # fcvtzs x10,d2
        ('w', fp_cvt(1, 1, 1, 3, 2, 11)),       # fcvtzu x11,d2
        ('w', fp_cvt(0, 0, 4, 0, 0, 12)),       # fcvtas w12,s0
        ('w', fp_cvt(0, 0, 5, 0, 0, 13)),       # fcvtau w13,s0
        ('w', fp_cvt(0, 0, 2, 0, 1, 14)),       # scvtf s14,w1
        ('w', fp_cvt(1, 1, 3, 0, 2, 15)),       # ucvtf d15,x2
        ('w', RET),
    ]),
    # Single-precision scalar arith: all six FpArith ops chained.
    ("fparith32", [
        ('w', fp_mov_imm(0, 0x51, 0)),          # fmov s0
        ('w', fp_mov_imm(0, 0x62, 1)),          # fmov s1
        ('w', fp_cvt(0, 0, 2, 0, 0, 2)),        # scvtf s2,w0
        ('w', fp_cvt(0, 0, 3, 0, 1, 3)),        # ucvtf s3,w1
        ('w', fp_arith(0, 2, 1, 0, 4)),         # fadd s4,s0,s1
        ('w', fp_arith(0, 3, 2, 4, 5)),         # fsub s5,s4,s2
        ('w', fp_arith(0, 0, 3, 5, 6)),         # fmul s6,s5,s3
        ('w', fp_arith(0, 1, 0, 6, 7)),         # fdiv s7,s6,s0
        ('w', fp_arith(0, 4, 1, 7, 8)),         # fmax s8,s7,s1
        ('w', fp_arith(0, 5, 2, 8, 9)),         # fmin s9,s8,s2
        ('w', fp_cvt(0, 0, 0, 3, 9, 0)),        # fcvtzs w0,s9 -> retval
        ('w', RET),
    ]),
    # Double-precision scalar arith + the intrinsic int<->D convert
    # paths (scvtf/ucvtf/fcvtzs/fcvtzu with sf=1).
    ("fparith64", [
        ('w', fp_mov_imm(1, 0x51, 10)),         # fmov d10
        ('w', fp_mov_imm(1, 0x62, 11)),         # fmov d11
        ('w', fp_cvt(1, 1, 2, 0, 0, 12)),       # scvtf d12,x0
        ('w', fp_cvt(1, 1, 3, 0, 1, 13)),       # ucvtf d13,x1
        ('w', fp_arith(1, 2, 11, 10, 14)),      # fadd d14,d10,d11
        ('w', fp_arith(1, 3, 12, 14, 15)),      # fsub d15,d14,d12
        ('w', fp_arith(1, 0, 13, 15, 16)),      # fmul d16,d15,d13
        ('w', fp_arith(1, 1, 10, 16, 17)),      # fdiv d17,d16,d10
        ('w', fp_arith(1, 4, 11, 17, 18)),      # fmax d18,d17,d11
        ('w', fp_arith(1, 5, 12, 18, 19)),      # fmin d19,d18,d12
        ('w', fp_cvt(1, 1, 0, 3, 19, 2)),       # fcvtzs x2,d19
        ('w', RET),
    ]),
    # Fused multiply-add family: fmadd/fmsub/fnmadd/fnmsub in .s and .d.
    ("fpfma", [
        ('w', fp_mov_imm(0, 0x51, 0)),
        ('w', fp_mov_imm(0, 0x62, 1)),
        ('w', fp_mov_imm(0, 0x73, 2)),
        ('w', fp_fma(0, 0, 1, 2, 0, 0, 3)),     # fmadd s3,s0,s1,s2
        ('w', fp_fma(0, 0, 2, 3, 1, 3, 4)),     # fmsub s4,s3,s2,s3
        ('w', fp_fma(0, 1, 0, 4, 1, 4, 5)),     # fnmadd s5,s4,s0,s4
        ('w', fp_fma(0, 1, 1, 5, 0, 5, 6)),     # fnmsub s6,s5,s1,s5
        ('w', fp_mov_imm(1, 0x44, 7)),
        ('w', fp_mov_imm(1, 0x55, 8)),
        ('w', fp_mov_imm(1, 0x66, 9)),
        ('w', fp_fma(1, 0, 8, 9, 0, 7, 10)),    # fmadd d10,d7,d8,d9
        ('w', fp_fma(1, 0, 9, 10, 1, 10, 11)),  # fmsub d11
        ('w', fp_fma(1, 1, 7, 11, 1, 11, 12)),  # fnmadd d12
        ('w', fp_fma(1, 1, 8, 12, 0, 12, 13)),  # fnmsub d13
        ('w', fp_cvt(0, 1, 0, 3, 13, 0)),       # fcvtzs w0,d13
        ('w', RET),
    ]),
    # Unary ops: fsqrt/fneg/fabs/fmov-reg/fcvt s<->d, the full frint*
    # family (incl. the frint32/64 approximations), and fjcvtzs.
    ("fpun", [
        ('w', fp_mov_imm(0, 0x71, 0)),
        ('w', fp_mov_imm(1, 0x72, 1)),
        ('w', fp_cvt(0, 0, 2, 0, 0, 2)),        # scvtf s2,w0
        ('w', fp_cvt(1, 1, 2, 0, 1, 3)),        # scvtf d3,x1
        ('w', fp_misc(0, 12, 1, 0, 4)),         # fsqrt s4,s0
        ('w', fp_misc(1, 12, 1, 1, 5)),         # fsqrt d5,d1
        ('w', fp_misc(0, 4, 1, 0, 6)),          # fneg s6,s0
        ('w', fp_misc(1, 4, 1, 1, 7)),          # fneg d7,d1
        ('w', fp_misc(0, 12, 0, 0, 8)),         # fabs s8,s0
        ('w', fp_misc(1, 12, 0, 1, 9)),         # fabs d9,d1
        ('w', fp_misc(0, 4, 0, 4, 10)),         # fmov s10,s4
        ('w', fp_misc(1, 4, 0, 5, 11)),         # fmov d11,d5
        ('w', fp_misc(1, 4, 2, 0, 12)),         # fcvt s12,d0
        ('w', fp_misc(0, 12, 2, 1, 13)),        # fcvt d13,s1
        ('w', fp_misc(0, 4, 4, 10, 14)),        # frintn s14,s10
        ('w', fp_misc(0, 4, 5, 10, 15)),        # frintm s15
        ('w', fp_misc(0, 4, 6, 10, 16)),        # frinta s16
        ('w', fp_misc(0, 4, 7, 10, 17)),        # frintx s17
        ('w', fp_misc(0, 12, 4, 14, 18)),       # frintp s18,s14
        ('w', fp_misc(0, 12, 5, 14, 19)),       # frintz s19
        ('w', fp_misc(0, 12, 7, 14, 20)),       # frinti s20
        ('w', fp_misc(1, 4, 8, 11, 21)),        # frint32z d21,d11
        ('w', fp_misc(1, 4, 9, 11, 22)),        # frint64z d22,d11
        ('w', fp_misc(1, 12, 8, 11, 23)),       # frint32x d23,d11
        ('w', fp_misc(1, 12, 9, 11, 24)),       # frint64x d24,d11
        ('w', fp_cvt(0, 1, 6, 3, 3, 0)),        # fjcvtzs w0,d3 -> retval
        ('w', RET),
    ]),
    # FP compares + conditional compare + conditional select; the
    # NZCV flag assigns and the fcsel Select are all dataflow.
    ("fpcmp", [
        ('w', fp_mov_imm(0, 0x51, 0)),
        ('w', fp_mov_imm(0, 0x62, 1)),
        ('w', fp_cvt(0, 0, 2, 0, 0, 2)),        # scvtf s2,w0
        ('w', fp_cmp(0, 1, 0, 0, 0)),          # fcmp s0,s1
        ('BC', 'L1', COND_EQ),                 # b.eq -> NZCV path
        ('w', fp_cmp(0, 2, 0, 1, 1)),          # fcmpe s0,#+0.0
        ('label', 'L1'),
        ('w', fp_cmp(0, 0, 0, 1, 0)),          # fcmp s0,#+0.0
        ('BC', 'L2', COND_NE),
        ('w', fp_ccmp(0, COND_GT, 1, 0, 0x5, 0)),  # fccmp s0,s1,#5,gt
        ('label', 'L2'),
        ('w', fp_ccmp(1, COND_LE, 0, 1, 0x9, 1)),  # fccmpe d1,d0,#9,le
        ('w', fp_csel(0, COND_LT, 0, 2, 3)),    # fcsel s3,s2,s0,lt
        ('w', fp_csel(1, COND_GE, 1, 2, 4)),    # fcsel d4,d2,d1,ge
        ('w', fp_cvt(0, 0, 0, 3, 3, 0)),        # fcvtzs w0,s3 -> retval
        ('w', RET),
    ]),
    # FP memory: str/ldr s+d, stp/ldp d, and PC-relative literal loads
    # from g_val — exercises fpSize stores, FP Load exprs, and pairs.
    ("fpmem", [
        ('w', fp_mov_imm(0, 0x55, 0)),          # fmov s0
        ('w', fp_mov_imm(1, 0x66, 1)),          # fmov d1
        ('w', movewide(1, 2, 1, 2, 8)),         # movz x8,#2,lsl#16 -> 0x20000
        ('w', fp_ldst(2, 0, 2, 8, 0)),          # str s0,[x8,#8]
        ('w', fp_ldst(3, 0, 1, 8, 1)),          # str d1,[x8,#8]
        ('w', fp_ldst(2, 1, 2, 8, 2)),          # ldr s2,[x8,#8]
        ('w', fp_ldst(3, 1, 1, 8, 3)),          # ldr d3,[x8,#8]
        ('w', fp_pair(0, 2, 0, 4, 4, 8, 0)),    # stp s0,s4,[x8,#16]
        ('w', fp_pair(0, 2, 1, 4, 4, 8, 5)),    # ldp s5,s4,[x8,#16]
        ('w', fp_pair(1, 2, 0, 2, 6, 8, 1)),    # stp d1,d6,[x8,#16]
        ('w', fp_pair(1, 2, 1, 2, 6, 8, 7)),    # ldp d7,d6,[x8,#16]
        ('FLIT', 0, 8, 'g_val'),                # ldr s8,[pc->g_val]
        ('FLIT', 1, 9, 'g_val'),                # ldr d9,[pc->g_val]
        ('w', fp_cvt(0, 0, 0, 3, 8, 0)),        # fcvtzs w0,s8 -> retval
        ('w', RET),
    ]),
]

# Two-pass layout: sizes are fixup-independent, so addresses are known
# before any fixup resolves.
_func_addrs = {}
_pc = FUNCS_BASE
for _name, _items in FUNCS:
    _func_addrs[_name] = _pc
    _pc += sum(_item_size(it) for it in _items)
TEXT_END = _pc

# Base symbols usable as MOVADDR/BLF targets.
_EXTRA_ADDRS = {"add": ADD_ADDR, "caller": CALLER_ADDR, "g_val": DATA_ADDR}


def addr_of(name):
    if name in _func_addrs:
        return _func_addrs[name]
    return _EXTRA_ADDRS[name]


TEXT_FULL = TEXT_BASE + b"".join(
    asm_func(_func_addrs[_name], _items, addr_of)
    for _name, _items in FUNCS)
assert len(TEXT_FULL) == TEXT_END - TEXT_ADDR, \
    (len(TEXT_FULL), TEXT_END - TEXT_ADDR)

# ---- string/symbol tables ----
STRTAB = b"\x00add\x00caller\x00g_val\x00"
NAME_ADD = 1
NAME_CALLER = STRTAB.index(b"caller")
NAME_GVAL = STRTAB.index(b"g_val")

SHSTRTAB = b"\x00.text\x00.data\x00.symtab\x00.strtab\x00.shstrtab\x00"
SH_TEXT = SHSTRTAB.index(b".text")
SH_DATA = SHSTRTAB.index(b".data")
SH_SYMTAB = SHSTRTAB.index(b".symtab")
SH_STRTAB = SHSTRTAB.index(b".strtab")
SH_SHSTRTAB = SHSTRTAB.index(b".shstrtab")

# Symbol table: base syms + one FUNC symbol per difftest function.
# (Built BEFORE the file-layout offsets below: the appended names grow
# .strtab, and SHSTRTAB_OFF depends on the final .strtab size.)
SYMS = [
    # st_name, st_info, st_other, st_shndx, st_value, st_size
    (0, 0x00, 0, 0, 0, 0),                                  # null
    (NAME_ADD, 0x12, 0, 1, ADD_ADDR, 8),                    # add: GLOBAL FUNC
    (NAME_CALLER, 0x12, 0, 1, CALLER_ADDR, 8),              # caller: FUNC
    (NAME_GVAL, 0x11, 0, 2, DATA_ADDR, 8),                  # g_val: OBJECT
]
# Appended function names start right after the base string table.
_strtab = bytearray(STRTAB)
_base_len = len(STRTAB)
for _i, (_name, _items) in enumerate(FUNCS):
    _name_off = _base_len + sum(
        len(n.encode()) + 1 for n, _ in FUNCS[:_i])
    _size = sum(_item_size(it) for it in _items)
    SYMS.append((_name_off, 0x12, 0, 1, _func_addrs[_name], _size))
    _strtab += _name.encode() + b"\x00"
STRTAB = bytes(_strtab)

# ---- file layout ----
EHDR_SIZE = 64
PHENT = 56
PHNUM = 2
PHDRS_OFF = EHDR_SIZE
TEXT_OFF = PHDRS_OFF + PHENT * PHNUM          # 176
DATA_OFF = TEXT_OFF + len(TEXT_FULL)
DATA_OFF = (DATA_OFF + 7) & ~7                # keep .data 8-aligned
STRTAB_OFF = DATA_OFF + len(DATA)
SHSTRTAB_OFF = STRTAB_OFF + len(STRTAB)
SYM_ENT = 24


def p16(v): return struct.pack("<H", v)
def p32(v): return struct.pack("<I", v)
def p64(v): return struct.pack("<Q", v)


def build() -> bytes:
    sym_off = (SHSTRTAB_OFF + len(SHSTRTAB) + 7) & ~7  # .symtab: align 8
    shoff = (sym_off + len(SYMS) * SYM_ENT + 7) & ~7
    shnum = 6

    # ELF64 header
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)  # 64-bit, LE, SYSV
    ehdr = ident
    ehdr += p16(2)          # ET_EXEC
    ehdr += p16(183)        # EM_AARCH64
    ehdr += p32(1)          # EV_CURRENT
    ehdr += p64(ENTRY)      # e_entry
    ehdr += p64(PHDRS_OFF)  # e_phoff
    ehdr += p64(shoff)      # e_shoff
    ehdr += p32(0)          # e_flags
    ehdr += p16(EHDR_SIZE)  # e_ehsize
    ehdr += p16(PHENT)      # e_phentsize
    ehdr += p16(PHNUM)      # e_phnum
    ehdr += p16(64)         # e_shentsize
    ehdr += p16(shnum)      # e_shnum
    ehdr += p16(5)          # e_shstrndx
    assert len(ehdr) == EHDR_SIZE

    # program headers: PT_LOAD RX (.text), PT_LOAD RW (.data)
    ph = b""
    ph += p32(1) + p32(5) + p64(TEXT_OFF) + p64(TEXT_ADDR) + p64(TEXT_ADDR)
    ph += p64(len(TEXT_FULL)) + p64(len(TEXT_FULL)) + p64(0x1000)
    ph += p32(1) + p32(6) + p64(DATA_OFF) + p64(DATA_ADDR) + p64(DATA_ADDR)
    ph += p64(len(DATA)) + p64(len(DATA)) + p64(0x1000)
    assert len(ph) == PHENT * PHNUM

    # section headers (Elf64_Shdr = 64 bytes)
    def shdr(name, typ, flags, addr, off, size, link=0, info=0,
             align=1, entsize=0):
        return (p32(name) + p32(typ) + p64(flags) + p64(addr) + p64(off) +
                p64(size) + p32(link) + p32(info) + p64(align) +
                p64(entsize))

    sh = b""
    sh += bytes(64)  # section 0
    sh += shdr(SH_TEXT, 1, 0x6, TEXT_ADDR, TEXT_OFF, len(TEXT_FULL),
               align=16)                                # PROGBITS ALLOC|EXEC
    sh += shdr(SH_DATA, 1, 0x3, DATA_ADDR, DATA_OFF, len(DATA),
               align=8)                                 # PROGBITS ALLOC|WRITE
    sh += shdr(SH_SYMTAB, 2, 0, 0, sym_off, len(SYMS) * SYM_ENT,
               link=4, info=1, align=8, entsize=SYM_ENT)  # SYMTAB -> .strtab
    sh += shdr(SH_STRTAB, 3, 0, 0, STRTAB_OFF, len(STRTAB))
    sh += shdr(SH_SHSTRTAB, 3, 0, 0, SHSTRTAB_OFF, len(SHSTRTAB))
    assert len(sh) == shnum * 64

    # .symtab entries (Elf64_Sym = 24 bytes)
    sym = b""
    for name, info, other, shndx, value, size in SYMS:
        sym += p32(name) + bytes([info, other]) + p16(shndx) + p64(value) + p64(size)
    assert len(sym) == len(SYMS) * SYM_ENT

    blob = bytearray(shoff + len(sh))
    blob[0:len(ehdr)] = ehdr
    blob[PHDRS_OFF:PHDRS_OFF + len(ph)] = ph
    blob[TEXT_OFF:TEXT_OFF + len(TEXT_FULL)] = TEXT_FULL
    blob[DATA_OFF:DATA_OFF + len(DATA)] = DATA
    blob[STRTAB_OFF:STRTAB_OFF + len(STRTAB)] = STRTAB
    blob[SHSTRTAB_OFF:SHSTRTAB_OFF + len(SHSTRTAB)] = SHSTRTAB
    blob[sym_off:sym_off + len(sym)] = sym
    blob[shoff:shoff + len(sh)] = sh
    return bytes(blob)


def main() -> int:
    out = Path(sys.argv[1])
    out.write_bytes(build())
    print(f"wrote {out} ({out.stat().st_size} bytes): "
          f"add@0x{ADD_ADDR:x} caller@0x{CALLER_ADDR:x} entry=0x{ENTRY:x} "
          f"g_val@0x{DATA_ADDR:x} funcs@0x{FUNCS_BASE:x}..0x{TEXT_END:x} "
          f"({len(FUNCS)} difftest functions)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
