#!/usr/bin/env python3
"""AArch64 execution differential test: Arm64Emu vs Unicorn Engine.

Generates random A64 instruction sequences restricted to the subset both
engines implement identically (integer data-processing immediate/register,
logical immediate, movz/movn/movk, adr/adrp, bitfield, branches,
cbz/cbnz/tbz/tbnz, br/blr/ret, GPR load/store in all scalar addressing
modes, load/store pair, mul/div, conditional select, adc/sbc, integer
AdvSIMD, and scalar FP), lays them out as a flat memory image, and
compares the final machine state produced by:

  (a) Unicorn Engine (UC_ARCH_ARM64 / UC_MODE_ARM) — the external
      semantic oracle (QEMU-derived), and
  (b) the libdc Arm64Emu interpreter (src/arm64_interp.cpp: decode ->
      arm64::liftInsn -> interpret), driven by the tests/arm64_emu_run
      helper binary.

Compared state: coarse outcome class (HALT / BUDGET / TRAP / UNSUP /
FAULT), pc, x0..x30 + sp, packed NZCV flags, and an FNV-1a hash of the
whole memory region (so store behavior is covered too), plus the full
128-bit v0..v31 file (so NEON and scalar-FP results are compared).
Fixed seeds keep runs reproducible; the work directory with all case
files is preserved for repro.

Deliberately excluded (documented Arm64Emu gaps or oracle mismatches):
  * FP NaN payloads — Arm64Emu canonicalizes NaN results of the
    arithmetic ops (fadd/fsub/fmul/fdiv/fmadd family via
    fp::canonicalNan, fsqrt/frint*/fcvt-between-formats likewise)
    while Unicorn propagates operand payloads (sNaN quieted,
    payload-preserving). FP ops that PRODUCE FP values are therefore
    only emitted on freshly-produced finite operands (fmov #imm8,
    scvtf/ucvtf of a GPR); bit/flag FP ops (moves, fabs/fneg, fcmp/
    fccmp/fcsel, int<->FP cvts) run on the random v-reg state.
  * Exception/system insns (svc/hvc/smc/brk/hlt/dcps/msr/mrs/barriers/
    daif/eret/drps) -> Arm64Emu -3, Unicorn exception.
  * Non-nop HINTs -> Arm64Emu -3, Unicorn executes them as NOPs.
  * CAS (cas*) — Unicorn 2.1.4 does not implement CAS at all
    (UC_ERR_EXCEPTION on every cas*/casa* encoding, re-probed); the
    Arm64Emu lift now models the conditional store via a select value
    but there is no oracle to diff against.
  * LSE atomics (ldadd/ldclr/.../swp) — Unicorn 2.1.4 does not implement
    them either (UC_ERR_EXCEPTION on all aopc 0..8, all sizes).
  * Exclusive STORES (stxr/stlxr/stxp/stlxp/stlr/stllr) — Unicorn
    enforces the reservation monitor: stxr with no prior matching ldxr
    returns status 1 and performs NO access, while Arm64Emu models every
    exclusive store as an unconditional store + status 0. Exclusive
    LOADS (ldxr/ldaxr/ldxp/ldaxp) ARE generated: they are plain reads on
    both engines.
  * 64-bit bitfield with N=0 — Unicorn's decoder rejects ALL sf=1,N=0
    encodings (re-probed on unicorn 2.1.4: every immr/imms/opc ->
    UC_ERR_EXCEPTION, 300/300 sampled) even though they are
    architecturally valid 32-bit-element forms; only N=1 is generated
    for sf=1.
  * register-offset load/store with UXTB/UXTH/SXTB/SXTH index extends —
    re-probed on unicorn 2.1.4: UC_ERR_EXCEPTION for ALL access sizes
    (options 0/1/4/5 fail, 2/3/6/7 pass), matching the decoder which
    only accepts the W/X extends for size==3; only UXTW/UXTX/SXTW/SXTX
    are generated.
  * Self-modifying code: a store into the exec window leaves Unicorn's
    cached translations stale (it does not invalidate TBs on data
    writes), so post-store fetches run old bytes. Such cases are
    detected via a mem-write hook and skipped.
  * FP/SIMD encodings Unicorn 2.1.4 lacks: fjcvtzs (FEAT_JSCVT) and
    frint32z/64z/32x/64x (FEAT_FRINTTS) fault on the oracle while
    Arm64Emu executes them; vector FP is not generated yet.
  * ldlar/stllr (exclusive-space o0=0 acquire/release, LOR variants) —
    Unicorn 2.1.4 raises UC_ERR_EXCEPTION on every size/direction
    (re-probed); Arm64Emu executes them as plain ld/st.

Round-2 re-enables (all verified vs Unicorn 2.1.4):
  * W-form csel/csinc/csinv/csneg — lifter now wraps the select result.
  * cond == 15 (nv) — A64 treats it as AL; lifter's condExpr fixed.
  * smulh/umulh — decoded as Op::MulHi -> BinOp::MulH/MulHU.
  * cls — lifter patched the all-zero operand (hw gives w-1, not w).
  * ldpsw — Unicorn 2.1.4 executes it (earlier probe was wrong/stale).
  * add/sub (immediate|extended) rn==31 (SP read) and rd==31 (SP write
    when S==0, ZR/cmp when S==1) — lifter now models SP correctly.
  * ldnpsw (pair opc==1, mode==0) — no such instruction; the decoder
    previously accepted it as ldpsw and diverged (Unicorn faults).
    mode==0 with opc==1 is now unallocated on both engines.

Round-3 additions (verified vs Unicorn 2.1.4):
  * Exclusive loads ldxr/ldaxr/ldxp/ldaxp — generated incl. rt/rt2==31
    (xzr) which still performs the access; Arm64Emu now scratch-stages
    it, and misaligned addresses fault like hardware (interp
    pre-check).
  * CAS lift now emits the conditional store (select old==Ws ? Wt : old)
    — untestable here (Unicorn lacks CAS) but strictly more faithful.

Round-6 additions — scalar FP coverage (all verified vs Unicorn 2.1.4):
  * fmov s/d,#imm8 decode fix (every imm8 encodable; op2 must be odd),
    scalar-FP result-width fix (upper vreg bits zeroed per ftype),
    fmov w<->s / x<->d GPR<->FP moves, all fcvt*/scvtf/ucvtf forms,
    fcvtas/fcvtau ties-away rounding, fccmp/fccmpe flag-select fix
    (cond snapshot into kArmTmp — the four NZCV assigns used to read
    already-overwritten flags), fneg as a bitwise sign flip (was
    (-0.0)-x, which canonicalized NaN payloads).
  * FP->int cvt intrinsic selector collision fixed: FpCvt detail now
    carries bit11 so packed details can't alias scalar selectors.
Round-7 additions (verified vs Unicorn 2.1.4):
  * Integer ccmp/ccmn (register + immediate operand forms) — flags-only;
    S is always 1 and field-31 operands are XZR (no SP).
  * crc32{b,h,w,x}{,c} family — sf must match the operand width
    (sf=1 only for crc32x/crc32cx). Exposed and fixed a real Arm64Emu
    bug: the 'C' (Castagnoli) variants used the wrong polynomial —
    they complemented the CRC-32 result instead of using poly
    0x82F63B78.
  * Acquire/release single forms ldar/stlr (o0=1) — plain load/store
    on both engines (ordering is a no-op single-threaded). The o0=0
    siblings ldlar/stllr are NOT generated: Unicorn 2.1.4 raises
    UC_ERR_EXCEPTION on all of them (re-probed) — oracle gap.
    stxr/stxp remain excluded (Unicorn reservation monitor).
  * Alignment semantics of the exclusive space (re-probed): Unicorn
    faults on misaligned ldxr/ldaxr/ldxp/ldaxp (reservation loads)
    but NOT on ldar/stlr — acquire/release single forms are plain
    accesses with no natural-alignment requirement. Arm64Emu's
    alignment pre-check was narrowed to the reservation loads only
    (aux kinds 4/5/10/11); ldar/stlr now match at any alignment.

Known remaining gap: NaN payload propagation in FP arithmetic
    (see exclusions above).

Exit codes: 0 = pass, 1 = divergence found, 77 = skipped (no unicorn /
no runner binary — ctest SKIP_RETURN_CODE).

Usage:
  arm64_exec_difftest.py --emu <path-to-arm64_emu_run> [--cases N]
                         [--seed S] [--steps N] [--workdir DIR]
"""

import argparse
import os
import random
import struct
import subprocess
import sys
import tempfile

# ---------------------------------------------------------------------------
# Optional oracle import — missing unicorn means SKIP (77), not failure.
# ---------------------------------------------------------------------------
try:
    import unicorn as _uc
    from unicorn import Uc, UcError, UC_ARCH_ARM64, UC_MODE_ARM
    from unicorn.arm64_const import (
        UC_ARM64_REG_PC, UC_ARM64_REG_NZCV, UC_ARM64_REG_SP,
        UC_ARM64_REG_X30,
    )

    def qreg(i):
        """UC_ARM64_REG_Q<i> constant (128-bit vector register)."""
        import unicorn.arm64_const as _m
        return getattr(_m, 'UC_ARM64_REG_Q%d' % i)
    UC_ERR_FETCH_UNMAPPED = _uc.UC_ERR_FETCH_UNMAPPED
    UC_ERR_FETCH_UNALIGNED = _uc.UC_ERR_FETCH_UNALIGNED
    UC_ERR_READ_UNMAPPED = _uc.UC_ERR_READ_UNMAPPED
    UC_ERR_WRITE_UNMAPPED = _uc.UC_ERR_WRITE_UNMAPPED
    UC_ERR_READ_UNALIGNED = _uc.UC_ERR_READ_UNALIGNED
    UC_ERR_WRITE_UNALIGNED = _uc.UC_ERR_WRITE_UNALIGNED
    UC_ERR_READ_PROT = _uc.UC_ERR_READ_PROT
    UC_ERR_WRITE_PROT = _uc.UC_ERR_WRITE_PROT
    UC_ERR_FETCH_PROT = _uc.UC_ERR_FETCH_PROT
    UC_ERR_INSN_INVALID = _uc.UC_ERR_INSN_INVALID
    UC_ERR_EXCEPTION = _uc.UC_ERR_EXCEPTION
    UC_PROT_READ = _uc.UC_PROT_READ
    UC_PROT_WRITE = _uc.UC_PROT_WRITE
    UC_HOOK_MEM_WRITE = _uc.UC_HOOK_MEM_WRITE
    HAVE_UNICORN = True
except Exception:  # noqa: BLE001 - any import problem => skip
    HAVE_UNICORN = False
    # Module-level constants below reference these names; main() exits
    # 77 before any are used, but they must exist for import to succeed.
    (UC_ERR_FETCH_UNMAPPED, UC_ERR_FETCH_UNALIGNED,
     UC_ERR_READ_UNMAPPED, UC_ERR_WRITE_UNMAPPED,
     UC_ERR_READ_UNALIGNED, UC_ERR_WRITE_UNALIGNED,
     UC_ERR_READ_PROT, UC_ERR_WRITE_PROT,
     UC_ERR_FETCH_PROT, UC_ERR_INSN_INVALID, UC_ERR_EXCEPTION,
     UC_PROT_READ, UC_PROT_WRITE) = (-1,) * 13


def xreg(i):
    """UC_ARM64_REG_X<i> constant (X29/X30 alias FP/LR in unicorn)."""
    import unicorn.arm64_const as _m
    return getattr(_m, 'UC_ARM64_REG_X%d' % i)


# ---------------------------------------------------------------------------
# Shared machine description (must match arm64_emu_run.cpp).
# ---------------------------------------------------------------------------
MEM_BASE = 0x40000000
MEM_SIZE = 0x40000           # 256 KiB flat region (code + data)
EXEC_SIZE = 0x10000          # first 64 KiB executable; tail is data-only
CODE_OFF = 0x1000            # code placed at MEM_BASE + CODE_OFF
HALT_ADDR = 0x7FFF0000       # dc::kArm64HaltPc — x30 init; both sides halt
MAGIC = 0x41363446           # "A64F"

GOLDEN = 0x9E3779B97F4A7C15


def fmix(h):
    h &= 0xFFFFFFFFFFFFFFFF
    h ^= h >> 33
    h = (h * 0xFF51AFD7ED558CCD) & 0xFFFFFFFFFFFFFFFF
    h ^= h >> 33
    h = (h * 0xC4CEB9FE1A85EC53) & 0xFFFFFFFFFFFFFFFF
    h ^= h >> 33
    return h


def fill_word(seed, i):
    return fmix((seed + i * GOLDEN) & 0xFFFFFFFFFFFFFFFF)


def mem_pattern(seed):
    """MEM_SIZE bytes of deterministic fill (must match the C++ runner)."""
    n = MEM_SIZE // 8
    return b"".join(struct.pack("<Q", fill_word(seed, i)) for i in range(n))


def fnv1a(data):
    h = 14695981039346656037
    for b in data:
        h ^= b
        h = (h * 1099511628211) & 0xFFFFFFFFFFFFFFFF
    return h


# ---------------------------------------------------------------------------
# A64 encoders — field layouts verified against libs/dc_arm/src/
# arm64_decode.cpp.
# ---------------------------------------------------------------------------
def addsub_imm(sf, op, S, sh, imm12, rn, rd):
    # sf op S 100010 sh imm12 Rn Rd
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


def adr(rd, imm):
    # op=0: pc + sext(imm21)  (imm already a byte offset)
    u = imm & 0x1FFFFF
    return ((u & 3) << 29) | (0b10000 << 24) | (((u >> 2) & 0x7FFFF) << 5) | \
        (rd & 31)


def adrp(rd, imm_bytes):
    # op=1: pc[63:12] + sext(imm21)<<12  (imm_bytes is the byte offset)
    u = (imm_bytes >> 12) & 0x1FFFFF
    return (1 << 31) | ((u & 3) << 29) | (0b10000 << 24) | \
        (((u >> 2) & 0x7FFFF) << 5) | (rd & 31)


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
    # 9=lsrv 10=asrv 11=rorv (16..23 = crc32 family, excluded)
    return (sf << 31) | (0b11010110 << 21) | ((rm & 31) << 16) | \
        (f1510 << 10) | ((rn & 31) << 5) | (rd & 31)


def dp1src(sf, opc, rn, rd):
    # sf 1 0 11010110 000000 opc Rn Rd ; opc 0=rbit 1=rev16 2=rev32
    # 3=rev 4=clz 5=cls
    return (sf << 31) | (0b1011010110 << 21) | (opc << 10) | \
        ((rn & 31) << 5) | (rd & 31)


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
    # bits[14:10] are the ignored Ra field; canonical = 11111 (LLVM).
    return (1 << 31) | (0b11011 << 24) | (U << 23) | (0b10 << 21) | \
        ((rm & 31) << 16) | (0x1F << 10) | ((rn & 31) << 5) | (rd & 31)


def addsub_carry(sf, op, S, rm, rn, rd):
    # sf op S 11010000 Rm 000000 Rn Rd  (adc/sbc family)
    return (sf << 31) | (op << 30) | (S << 29) | (0b11010 << 24) | \
        ((rm & 31) << 16) | ((rn & 31) << 5) | (rd & 31)


def csel(sf, op, o2, cond, rm, rn, rd):
    # sf op 0 11010100 Rm cond 0 o2 Rn Rd
    return (sf << 31) | (op << 30) | (0b11010100 << 21) | \
        ((rm & 31) << 16) | ((cond & 15) << 12) | (o2 << 10) | \
        ((rn & 31) << 5) | (rd & 31)


def addsub_shift(sf, op, S, shift, imm6, rm, rn, rd):
    # sf op S 01011 shift 0 Rm imm6 Rn Rd ; shift 0=lsl 1=lsr 2=asr
    return (sf << 31) | (op << 30) | (S << 29) | (0b01011 << 24) | \
        ((shift & 3) << 22) | ((rm & 31) << 16) | ((imm6 & 0x3F) << 10) | \
        ((rn & 31) << 5) | (rd & 31)


def logical_shift(sf, opc, N, shift, imm6, rm, rn, rd):
    # sf opc 01010 shift N Rm imm6 Rn Rd ; N=1 -> bic/orn/eon/bics
    return (sf << 31) | (opc << 29) | (0b01010 << 24) | \
        ((shift & 3) << 22) | (N << 21) | ((rm & 31) << 16) | \
        ((imm6 & 0x3F) << 10) | ((rn & 31) << 5) | (rd & 31)


def addsub_ext(sf, op, S, rm, option, imm3, rn, rd):
    # sf op S 01011 00 1 Rm option imm3 Rn Rd
    # rn/rd field 31 = SP in hardware but ZR in the lifter -> excluded
    # by the caller (rn,rd drawn from 0..30).
    return (sf << 31) | (op << 30) | (S << 29) | (0b01011 << 24) | \
        (1 << 21) | ((rm & 31) << 16) | ((option & 7) << 13) | \
        ((imm3 & 7) << 10) | ((rn & 31) << 5) | (rd & 31)


def ls_uimm(size, opc, imm12, rn, rt):
    # size 111001 imm12 Rn Rt ; opc at [23:22]
    return (size << 30) | (opc << 22) | (0b111001 << 24) | \
        ((imm12 & 0xFFF) << 10) | ((rn & 31) << 5) | (rt & 31)


def ls_unscaled(size, opc, imm9, m, rn, rt):
    # size opc 111000 0 imm9 m(2) Rn Rt ; m: 0=ldur/stur 1=post-index
    # 2=unpriv(ldtr/sttr) 3=pre-index
    return (size << 30) | (opc << 22) | (0b111000 << 24) | \
        ((imm9 & 0x1FF) << 12) | ((m & 3) << 10) | \
        ((rn & 31) << 5) | (rt & 31)


def ls_regoff(size, opc, rm, option, S, rn, rt):
    # size opc 111000 1 Rm option S 10 Rn Rt
    return (size << 30) | (opc << 22) | (0b111000 << 24) | (1 << 21) | \
        ((rm & 31) << 16) | ((option & 7) << 13) | (S << 12) | \
        (0b10 << 10) | ((rn & 31) << 5) | (rt & 31)


def ls_literal(loc, imm19, rt):
    # loc 011000 imm19 Rt ; loc 0=ldr w 1=ldr x 2=ldrsw (3=prfm excluded)
    return (loc << 30) | (0b011000 << 24) | ((imm19 & 0x7FFFF) << 5) | \
        (rt & 31)


def excl_load(size, opc3, o0, rt2, rn, rt):
    # Exclusive LOAD: size 001000 opc3 Rs=11111 o0 Rt2 Rn Rt
    # opc3 2 = ldxr/ldaxr (o0: 0=ldxr 1=ldaxr), 3 = ldxp/ldaxp.
    # Rs field (20:16) must be 11111 for loads; rt2 must be 11111 for the
    # single-register forms. Stores/status semantics are NOT generated:
    # Unicorn models the exclusive monitor (stxr without a prior ldxr
    # returns status 1 and performs no access) which Arm64Emu does not.
    return (size << 30) | (0b001000 << 24) | (opc3 << 21) | (0x1F << 16) | \
        ((o0 & 1) << 15) | ((rt2 & 31) << 10) | ((rn & 31) << 5) | \
        (rt & 31)


def excl_acqrel(size, opc3, o0, rn, rt):
    # Acquire/release single-register forms in the exclusive space:
    # opc3 6 = ldar/ldlar (loads), opc3 4 = stlr/stllr (stores). These
    # are NOT exclusive accesses — Unicorn performs them as plain
    # load/store (ordering is a no-op single-threaded), so they diff
    # cleanly unlike stxr/stxp which the reservation monitor gates.
    # Rs (status) and Rt2 fields are architecturally 11111.
    return (size << 30) | (0b001000 << 24) | (opc3 << 21) | (0x1F << 16) | \
        ((o0 & 1) << 15) | (0x1F << 10) | ((rn & 31) << 5) | (rt & 31)


def ccmp(sf, op, rm5, cond, nzcv, rn, isImm):
    # sf op S=1 11010 010 rm5/imm5 cond 1(b11) 0(b10) Rn 0(b4) nzcv
    # Integer conditional compare: op 0 = ccmn, 1 = ccmp; sets NZCV to
    # the computed flags when cond holds, else to the nzcv immediate.
    # rn/rm5 field 31 = XZR (verified vs Unicorn: no SP operand here).
    return (sf << 31) | (op << 30) | (1 << 29) | (0b11010 << 24) | \
        (0b010 << 21) | ((rm5 & 31) << 16) | ((cond & 15) << 12) | \
        ((1 if isImm else 0) << 11) | ((rn & 31) << 5) | (nzcv & 15)


def lspair(opc, mode, L, imm7, rt2, rn, rt):
    # opc 10100 0 mode L imm7 Rt2 Rn Rt
    return (opc << 30) | (0b10100 << 25) | ((mode & 3) << 23) | (L << 22) | \
        ((imm7 & 0x7F) << 15) | ((rt2 & 31) << 10) | \
        ((rn & 31) << 5) | (rt & 31)


def b_imm(off):
    return 0b000101 << 26 | ((off >> 2) & 0x3FFFFFF)


def bl_imm(off):
    return 0b100101 << 26 | ((off >> 2) & 0x3FFFFFF)


def bcond(cond, off):
    return 0x54000000 | (((off >> 2) & 0x7FFFF) << 5) | (cond & 15)


def cbz(sf, nz, rt, off):
    return (sf << 31) | (0b011010 << 25) | (nz << 24) | \
        (((off >> 2) & 0x7FFFF) << 5) | (rt & 31)


def tbz(b5, bit, nz, rt, off):
    # b5 011011 op b40 imm14 Rt ; bit index = b5:b40 (0..63 selects W/X)
    return (b5 << 31) | (0b011011 << 25) | (nz << 24) | \
        (((off >> 2) & 0x3FFF) << 5) | ((bit & 31) << 19) | (rt & 31)


# ---------------------------------------------------------------------------
# AdvSIMD/NEON encoders (integer subset; verified against
# libs/dc_arm/src/arm64_decode.cpp + disasmText).
# ---------------------------------------------------------------------------
def neon_ts(Q, U, sz, Rm, opc, Rn, Rd):
    # 0 Q U 001110 size 1 Rm opcode 1 Rn Rd  (three same)
    return (Q << 30) | (U << 29) | (0b01110 << 24) | (sz << 22) | \
        (1 << 21) | ((Rm & 31) << 16) | ((opc & 31) << 11) | \
        (1 << 10) | ((Rn & 31) << 5) | (Rd & 31)


def neon_misc(Q, U, sz, opc, b16, Rn, Rd):
    # 0 Q U 001110 size 1 b16 opcode 0 Rn Rd  (two-reg misc)
    # b16 = bits[20:16]: fixed-op pattern for unary/reduction forms,
    # the Rm operand for long/narrow two-register ops.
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
    # single=0 -> bits[29:24]=001100 (multiple structures; opc4 =
    #   bits[15:12] count/interleave code), single=1 -> 001101 (single
    #   structure/broadcast; opc4 = {opc3[2:0],S} packed bits[15:12]).
    # sz2 = bits[11:10]. rm: 0 without writeback; 31 = post-index imm,
    # other = post-index register.
    top = 0b001101 if single else 0b001100
    return (Q << 30) | (top << 24) | (wb << 23) | (L << 22) | \
        (R << 21) | ((rm & 31) << 16) | ((opc4 & 15) << 12) | \
        ((sz2 & 3) << 10) | ((rn & 31) << 5) | (rt & 31)


NOP = 0xD503201F
RET = 0xD65F03C0          # ret x30
BR_BASE = 0xD61F0000      # br xN  = base | rn<<5
BLR_BASE = 0xD63F0000     # blr xN

MASK64 = (1 << 64) - 1


# ---- Scalar FP encoders (all verified vs Unicorn 2.1.4) ----
# Layout: sf|0|0|11110|ftype|1| mid[20:16] | op2[15:12] | low2[11:10]
#         | Rn[9:5] | Rd[4:0].  ftype: 0=S 1=D.

def fp_dp(sf, ftype, mid, op2, low2, rn, rd):
    return ((sf & 1) << 31) | (0b11110 << 24) | ((ftype & 3) << 22) | \
        (1 << 21) | ((mid & 31) << 16) | ((op2 & 15) << 12) | \
        ((low2 & 3) << 10) | ((rn & 31) << 5) | (rd & 31)


def fp_fma(ftype, o1, rm, ra, o0, rn, rd):
    # FMADD/FMSUB/FNMADD/FNMSUB scalar: (Rn*Rm) +/- Ra.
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
    # opc 0/1 = fcvtn/p/m/z{,u} (FP->int, rmode=rounding 0..3),
    # 2=scvtf 3=ucvtf (rmode must be 0), 4/5=fcvtas/fcvtau (rmode 0),
    # 6/7=fmov FP<->GPR (only sf==0,ftype==0 or sf==1,ftype==1).
    return fp_dp(sf, ftype, ((rmode & 3) << 3) | (opc & 7), 0, 0,
                 rn, rd)


def fp_misc(ftype, grp, o, rn, rd):
    # grp 4 = misc-A (o: 0=fmov 1=fneg 2=fcvt d->s(ftype1) 4..7=frint
    #   n/m/a/x 8/9=frint32z/64z [UNSUPPORTED by Unicorn — never emit]),
    # grp 12 = misc-B (o: 0=fabs 1=fsqrt 2=fcvt s->d(ftype0)
    #   4=frintp 5=frintz 7=frinti 8/9=frint32x/64x [UNSUPPORTED]).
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


# ---------------------------------------------------------------------------
# ARM logical-immediate decoder (mirrors libs/dc_arm/src/arm64_decode.cpp
# decodeBitMasks exactly) — enumerates VALID (N,immr,imms) triples so every
# emitted logical-immediate encoding decodes on both engines.
# ---------------------------------------------------------------------------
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


_LOGIMMS = {}
for _sf in (0, 1):
    _lst = []
    _imax = 64 if _sf else 32
    for _N in range(2 if _sf else 1):
        for _imms in range(64):
            for _immr in range(64):
                if _imms >= _imax or _immr >= _imax:
                    continue
                if decode_bitmasks(_N, _imms, _immr, bool(_sf)) is not None:
                    _lst.append((_N, _immr, _imms))
    _LOGIMMS[_sf] = _lst


# ---------------------------------------------------------------------------
# Random program generator. Every A64 insn is 4 bytes: instruction i sits
# at code offset 4*i (and pc = MEM_BASE + CODE_OFF + 4*i). Control
# transfers are patched in a second pass from instruction indices.
# Entry kinds:
#   ('w', word)                      — fixed encoding
#   ('ctl', kind, params)            — patched pc-relative / indirect
# ---------------------------------------------------------------------------
def rr(rng):
    return rng.randrange(31)   # x0..x30


def gen_bitfield(rng, sf):
    """All immr/imms combos lift correctly now: BFM is a dst-preserving
    rotate-insert and SBFM/UBFM rotate the wrapped field — both verified
    vs Unicorn. sf=1 emits N=1 (N=0 sf=1 forms are the 32->64 alias
    space Unicorn rejects); sf=0 requires N=0 and imms,immr<32."""
    opc = rng.choice([0, 1, 1, 2, 2])   # sbfm/bfm/ubfm
    if sf:
        return ('w', bitfield(1, opc, 1, rng.randrange(0, 64),
                              rng.randrange(0, 64), rr(rng), rr(rng)))
    return ('w', bitfield(0, opc, 0, rng.randrange(0, 32),
                          rng.randrange(0, 32), rr(rng), rr(rng)))


def gen_ls(rng):
    """Scalar integer load/store across all addressing modes."""
    size = rng.choices([0, 1, 2, 3], weights=[2, 2, 3, 3])[0]
    kind = rng.random()
    if kind < 0.25:
        opc = 0                        # str*
    elif kind < 0.60:
        opc = 1                        # ldr* (unsigned)
    elif kind < 0.80 and size != 3:
        opc = 2                        # ldrsb/ldrsh/ldrsw -> Xt
    elif size <= 1:
        opc = 3                        # ldrsb/ldrsh -> Wt
    else:
        opc = 1
    rn = 31 if rng.random() < 0.15 else rr(rng)   # field31 = SP (correct)
    rt = rr(rng)
    # rt=31 (ZR) is fine for both stores (writes zero) and loads: the
    # lifter stages the access into a scratch reg so faults still happen.
    if rng.random() < 0.08:
        rt = 31
    mode = rng.random()
    if mode < 0.50:
        imm12 = rng.choice([rng.randrange(0, 64), rng.randrange(0, 4096)])
        return ('w', ls_uimm(size, opc, imm12, rn, rt))
    if mode < 0.68:
        # All four unscaled modes: m=0 unscaled, 1 post-index (accesses
        # the OLD base), 2 unpriv, 3 pre-index. Writeback runs after the
        # access so a fault leaves the base unchanged (hw rollback), and
        # rt==rn writeback uses a base snapshot — all verified vs Unicorn.
        m = rng.choice([0, 0, 1, 2, 3])
        return ('w', ls_unscaled(size, opc, rng.randrange(-256, 256),
                                 m, rn, rt))
    if mode < 0.84:
        # Unicorn only implements the W/X index extends for register
        # offset loads (UXTW/UXTX/SXTW/SXTX = option 2/3/6/7); UXTB,
        # UXTH, SXTB, SXTH raise UC_ERR_EXCEPTION (re-probed on unicorn
        # 2.1.4) while the lifter executes them — documented oracle gap.
        option = rng.choice([2, 3, 6, 7])
        return ('w', ls_regoff(size, opc, rr(rng), option,
                               rng.randrange(2), rn, rt))
    # Literal load: loc 0=w 1=x 2=ldrsw (always a load -> rt!=31)
    loc = {0: 0, 1: 0, 2: 2, 3: 1}[size]
    if rt == 31 and rng.random() < 0.5:
        rt = rr(rng)   # half the time keep ZR (lifter stages the access)
    return ('lit', loc, rt)


def gen_pair(rng):
    kind = rng.random()
    if kind < 0.50:
        opc = 2                        # ldp/stp x
    elif kind < 0.75:
        opc = 0                        # ldp/stp w
    else:
        opc = 1                        # ldpsw (load only; stp opc==1
                                       # is unallocated -> force L=1)
    # All four modes: 0/2 are offset (no writeback), 1 post-index and
    # 3 pre-index — writeback runs after the access (fault rolls back the
    # base like hw) and rt/rt2==rn uses a base snapshot.
    mode = rng.choice([0, 0, 1, 2, 2, 3])
    imm7 = rng.randrange(-64, 64)
    L = 1 if opc == 1 else rng.randrange(2)
    rn = 31 if rng.random() < 0.15 else rr(rng)
    rt = rr(rng)
    rt2 = rr(rng)
    # rt/rt2 may be 31 (ZR): the lifter stages the load into a scratch
    # reg so the access (and its faults) still happen. rt==rt2 keeps the
    # FIRST loaded value and rt/rt2==rn uses a base snapshot — all
    # verified vs Unicorn.
    return ('w', lspair(opc, mode, L, imm7, rt2, rn, rt))


def pick_target(rng, n, i, maximm, ok=None):
    """-> ('idx', j) in-program target or ('off', byte_offset) wild.
    `ok` (optional) marks indices that are legal landing pads — interior
    words of multi-insn FP groups ('wi' entries) are excluded so a
    branch can never skip an FP producer and leave its consumer reading
    a dirty (possibly NaN) v register."""
    if rng.random() < 0.78 and n > 1:
        for _ in range(8):
            j = rng.randrange(n)
            if j != i and abs((j - i) * 4) <= maximm and \
                    (ok is None or ok[j]):
                return ('idx', j)
        if ok is not None:
            cand = [j for j in range(n)
                    if ok[j] and j != i and abs((j - i) * 4) <= maximm]
            if cand:
                return ('idx', rng.choice(cand))
        return ('idx', i)
    lo = min(4096, maximm)
    delta = rng.randrange(lo, maximm + 1, 4)
    return ('off', rng.choice([-1, 1]) * delta)


def gen_exclusive(rng):
    """Exclusive LOADS (ldxr/ldaxr/ldxp/ldaxp) plus the acquire/release
    single forms (ldar/ldlar/stlr/stllr). Unicorn executes exclusive
    loads as plain aligned reads and acquire/release as plain
    load/store (ordering is unobservable single-threaded); Arm64Emu
    models them identically now that rt/rt2==31 stages the access into
    a scratch reg and misaligned addresses fault like hardware.
    Exclusive STORES are not generated: Unicorn enforces the
    reservation monitor (stxr with no prior ldxr -> status 1, no
    access) which Arm64Emu does not model."""
    rn = 31 if rng.random() < 0.15 else rr(rng)   # field31 = SP
    rt = rr(rng)
    if rng.random() < 0.1:
        rt = 31        # load to xzr still performs the access
    if rng.random() < 0.35:
        # Acquire/release: opc3 6 = ldar, 4 = stlr — o0 is pinned to 1.
        # o0=0 selects the ldlar/stllr (LOR/RCpc "LO") variants which
        # Unicorn 2.1.4 does NOT implement (re-probed: UC_ERR_EXCEPTION
        # on all sizes, both directions) — oracle gap, not generated.
        # For the store forms rt==31 is dropped to a real register:
        # field 31 there is the zero register, covered by gen_ls str
        # paths anyway.
        if rng.random() < 0.5:
            return ('w', excl_acqrel(rng.randrange(4), 6, 1, rn, rt))
        rt = rr(rng)
        return ('w', excl_acqrel(rng.randrange(4), 4, 1, rn, rt))
    if rng.random() < 0.6:
        # Single: ldxr (o0=0) / ldaxr (o0=1); any element size.
        return ('w', excl_load(rng.randrange(4), 2, rng.randrange(2),
                               31, rn, rt))
    # Pair: ldxp/ldaxp; size>=2 only (pair of B/H is unallocated).
    rt2 = rr(rng)
    if rng.random() < 0.1:
        rt2 = 31
    return ('w', excl_load(rng.choice([2, 3]), 3, rng.randrange(2),
                           rt2, rn, rt))


# ---- NEON generation tables (integer AdvSIMD only; entries verified
# against the decoder's mnemonic tables and disasmText) ----

# Three-same (U, sz, opc) -> integer mnemonic space. sz==3 (.2d) needs
# Q==1 (enforced by the caller). opc 8..11 (sshl/sqshl/srshl/sqrshl and
# the uq* forms) are the register-specified variable shifts - excluded:
# Unicorn 2.1.4 produces garbage whenever a lane shift amount has |sh|
# beyond the element size (re-probed: outputs echo raw shift fields).
_NEON_TS = {
    0: {
        0: [0, 1, 2, 3, 4, 5, 6, 7, 12, 13, 14, 15,
            16, 17, 18, 19, 20, 21, 23],
        1: [0, 1, 2, 3, 4, 5, 6, 7, 12, 13, 14, 15,
            16, 17, 18, 19, 20, 21, 22, 23],
        2: [0, 1, 2, 3, 4, 5, 6, 7, 12, 13, 14, 15,
            16, 17, 18, 19, 20, 21, 22, 23],
        3: [1, 3, 5, 6, 7, 16, 17, 23],
    },
    1: {
        0: [0, 1, 2, 3, 4, 5, 6, 7, 12, 13, 14, 15,
            16, 17, 18, 19, 20, 21],
        1: [0, 1, 2, 3, 4, 5, 6, 7, 12, 13, 14, 15,
            16, 17, 18, 20, 21, 22],
        2: [0, 1, 2, 3, 4, 5, 6, 7, 12, 13, 14, 15,
            16, 17, 18, 20, 21, 22],
        3: [1, 3, 5, 6, 7, 16, 17],
    },
}

# Two-reg misc fixed-op forms (U, sz, opc, b16): unary/reduction ops.
# b16==0 for the plain unary ops, 16/17 for across-lane reductions.
_NEON_MISC_FIXED = [
    (0, 0, 1, 0), (0, 1, 1, 0), (0, 2, 1, 0),          # rev64
    (0, 0, 3, 0),                                      # rev16 (.b only)
    (1, 0, 1, 0), (1, 1, 1, 0),                        # rev32
    (0, 0, 9, 0), (0, 1, 9, 0), (0, 2, 9, 0),           # cls
    (1, 0, 9, 0), (1, 1, 9, 0), (1, 2, 9, 0),           # clz
    (1, 1, 11, 0),                                     # rbit
    (1, 0, 11, 0),                                     # mvn (.b)
    (0, 0, 11, 0),                                     # cnt (.b)
    (0, 0, 15, 0), (0, 1, 15, 0), (0, 2, 15, 0),
    (0, 3, 15, 0),                                     # sqabs
    (1, 0, 15, 0), (1, 1, 15, 0), (1, 2, 15, 0),
    (1, 3, 15, 0),                                     # sqneg
    (0, 0, 7, 0), (0, 1, 7, 0), (0, 2, 7, 0),
    (0, 3, 7, 0),                                      # suqadd
    (1, 0, 7, 0), (1, 1, 7, 0), (1, 2, 7, 0),
    (1, 3, 7, 0),                                      # usqadd
    (0, 0, 5, 0), (0, 1, 5, 0), (0, 2, 5, 0),           # saddlp
    (1, 0, 5, 0), (1, 1, 5, 0), (1, 2, 5, 0),           # uaddlp
    (0, 0, 23, 0), (0, 1, 23, 0), (0, 2, 23, 0),
    (0, 3, 23, 0),                                     # abs
    (1, 0, 23, 0), (1, 1, 23, 0), (1, 2, 23, 0),
    (1, 3, 23, 0),                                     # neg
    (0, 0, 23, 17), (0, 1, 23, 17), (0, 2, 23, 17),     # addv
    (0, 0, 21, 16), (0, 1, 21, 16), (0, 2, 21, 16),     # smaxv
    (0, 0, 21, 17), (0, 1, 21, 17), (0, 2, 21, 17),     # sminv
    (1, 0, 7, 16), (1, 1, 7, 16), (1, 2, 7, 16),        # uaddlv
    (1, 0, 21, 16), (1, 1, 21, 16), (1, 2, 21, 16),     # umaxv
    (1, 0, 21, 17), (1, 1, 21, 17), (1, 2, 21, 17),     # uminv
]
# Across-lane reductions need >= 2 source elements: sz==2 requires Q==1
# (checked in gen_neon_misc). sz==3 has no reduction forms.

# Two-reg misc long/narrow (U, sz, opc) — b16 is the Rm operand.
_NEON_MISC_LONG = [
    (0, 0, 0), (0, 0, 2), (0, 0, 4), (0, 0, 6),      # saddl2 saddw2
    (0, 0, 8), (0, 0, 10), (0, 0, 12), (0, 0, 14),    # addhn2 sabal2
    (0, 1, 0), (0, 1, 2), (0, 1, 4), (0, 1, 6),
    (0, 1, 8), (0, 1, 10), (0, 1, 12), (0, 1, 14),
    (0, 2, 0), (0, 2, 2), (0, 2, 4), (0, 2, 6),
    (0, 2, 8), (0, 2, 10), (0, 2, 12), (0, 2, 14),
    (0, 0, 16), (0, 0, 20), (0, 0, 24),               # smlal2 smlsl2 smull2
    (0, 1, 16), (0, 1, 20), (0, 1, 24),
    (0, 2, 16), (0, 2, 20), (0, 2, 24),
    (1, 0, 0), (1, 0, 2), (1, 0, 4), (1, 0, 6),      # uaddl2 uaddw2
    (1, 0, 8), (1, 0, 10), (1, 0, 12), (1, 0, 14),    # raddhn2 uabal2
    (1, 1, 0), (1, 1, 2), (1, 1, 4), (1, 1, 6),
    (1, 1, 8), (1, 1, 10), (1, 1, 12), (1, 1, 14),
    (1, 2, 0), (1, 2, 2), (1, 2, 4), (1, 2, 6),
    (1, 2, 8), (1, 2, 10), (1, 2, 12), (1, 2, 14),
    (1, 0, 16), (1, 0, 20), (1, 0, 24),               # umlal2 umlsl2 umull2
    (1, 1, 16), (1, 1, 20), (1, 1, 24),
    (1, 2, 16), (1, 2, 20), (1, 2, 24),
]

# Shift-by-immediate (U, op5) -> shift group; element size comes from
# v = immh:immb (bits[22:16]): esize = 8 << (msb(v)-3), v in [8<<e,16<<e).
# ec printed = e. Narrow ops (op5 16..19, U1 16..19) and long
# (op5 20) have no .d form (e<3); accumulating/rounding/inserts and
# plain shifts allow e 0..3 (.d needs Q==1).
_NEON_SHIFT = [
    (0, 0), (0, 2), (0, 4), (0, 6), (0, 10), (0, 14),   # sshr ssra srshr
    (0, 16), (0, 17), (0, 18), (0, 19), (0, 20),        # shrn rshrn sq*
    (1, 0), (1, 2), (1, 4), (1, 6), (1, 8), (1, 10),
    (1, 12), (1, 14),
    (1, 16), (1, 17), (1, 18), (1, 19), (1, 20),        # sqshrun sqrshrun
]
_NEON_SHIFT_NARROW = {16, 17, 18, 19, 20}

# Indexed element (U, op5) integer ops; sz in {1,2} (.h/.s elements).
_NEON_IDX = [
    (0, 4), (0, 5), (0, 6), (0, 7),      # smlal sqdmlal
    (0, 12), (0, 13), (0, 14), (0, 15),   # smlsl sqdmlsl
    (0, 16), (0, 17),                     # mul
    (0, 20), (0, 21),                     # smull
    (0, 22), (0, 23),                     # sqdmull
    (0, 24), (0, 25),                     # sqdmulh
    (0, 26), (0, 27),                     # sqrdmulh
    (1, 0), (1, 1), (1, 8), (1, 9),        # mla mls
    (1, 4), (1, 5),                       # umlal
    (1, 12), (1, 13),                     # umlsl
    (1, 20), (1, 21),                     # umull
    # sqrdmlah/sqrdmlsh (op5 26,27,30,31) excluded: Unicorn 2.1.4 raises
    # UC_ERR_INSN_INVALID on all of them (re-probed) — oracle gap.
]

# Permute op6 values (U=0): uzp1/trn1/zip1 and *2 forms.
_NEON_PERM_OP6 = [6, 10, 14, 22, 26, 30]

# Copy-group op6 (U=0, sz=0): 1=dup elem, 3=dup GPR, 7=mov GPR->elem,
# 11=smov, 15=umov (imm5 = element code, see vecImm5Elem).


def _neon_elem_imm5(esz, idx):
    """imm5 for copy-group element ops: esize = 8 << ctz(imm5)."""
    return ((idx & 0x1F) << (esz + 1)) | (1 << esz)


def gen_neon_ts(rng):
    U = rng.randrange(2)
    sz = rng.randrange(4)
    Q = 1 if (sz == 3 or rng.random() < 0.7) else 0
    if sz == 3:
        Q = 1
    elif sz != 3 and Q == 0 and sz == 3:
        Q = 1
    opc = rng.choice(_NEON_TS[U][sz])
    return ('w', neon_ts(Q, U, sz, rr(rng), opc, rr(rng), rr(rng)))


def gen_neon_misc(rng):
    Rn, Rd = rr(rng), rr(rng)
    if rng.random() < 0.45:
        U, sz, opc, b16 = rng.choice(_NEON_MISC_FIXED)
        # reductions (b16 16/17) need >= 2 elements of the wide kind:
        # sz==2 requires Q==1; sz==3 has no reduction forms (not listed).
        Q = 1 if (sz == 2 and b16 >= 16) or rng.random() < 0.7 else 0
        if sz == 3:
            Q = 1
        return ('w', neon_misc(Q, U, sz, opc, b16, Rn, Rd))
    U, sz, opc = rng.choice(_NEON_MISC_LONG)
    Q = rng.randrange(2)
    if sz == 3:
        Q = 1
    return ('w', neon_misc(Q, U, sz, opc, rr(rng), Rn, Rd))


def gen_neon_shiftimm(rng):
    U, op5 = rng.choice(_NEON_SHIFT)
    narrow = op5 in _NEON_SHIFT_NARROW
    emax = 2 if narrow else 3
    e = rng.randrange(emax + 1)
    Q = 1 if (e == 3 or rng.random() < 0.7) else 0
    lo, hi = 8 << e, 16 << e
    v = rng.randrange(lo, hi)
    return ('w', neon_shiftimm(Q, U, v, op5, rr(rng), rr(rng)))


def gen_neon_idx(rng):
    U, op5 = rng.choice(_NEON_IDX)
    sz = rng.choice([1, 2])
    Q = rng.randrange(2)
    L = rng.randrange(2)
    M = rng.randrange(2)
    rm4 = rng.randrange(16)
    return ('w', neon_idx(Q, U, sz, L, M, rm4, op5, rr(rng), rr(rng)))


def gen_neon_modimm(rng):
    # movi/mvni (U 0/1) and orr/bic (cmode 0xC/0xD, U selects logic op);
    # cmode 15 is fmov — excluded (FP).
    Q = rng.randrange(2)
    U = rng.randrange(2)
    cmode = rng.choice([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11,
                        12, 13, 14])
    b11 = 0 if cmode != 15 else 0
    imm8 = rng.randrange(8)
    abc = rng.randrange(32)
    return ('w', neon_modimm(Q, U, imm8, cmode, b11, abc, rr(rng)))


def gen_neon_perm(rng):
    kind = rng.random()
    Q = rng.randrange(2)
    Rn, Rd = rr(rng), rr(rng)
    if kind < 0.45:
        # uzp/trn/zip (U=0); sz==3 (.2d) needs Q==1.
        sz = rng.randrange(4)
        if sz == 3:
            Q = 1
        return ('w', neon_perm(Q, 0, sz, rr(rng),
                               rng.choice(_NEON_PERM_OP6), Rn, Rd))
    if kind < 0.60:
        # ext (U=1, sz=0): op6 = index<<1, index 0..15.
        return ('w', neon_perm(1, 1, 0, rr(rng),
                               rng.randrange(16) << 1, Rn, Rd))
    if kind < 0.80:
        # Copy group U=0 sz=0: dup elem / dup GPR / ins / smov / umov.
        op6 = rng.choice([1, 3, 7, 11, 15])
        # imm5 element code: .b idx0..15, .h 0..7, .s 0..3, .d 0..1 —
        # the index must fit the arrangement's lane count.
        esz = rng.choice([0, 1, 2])
        lanes = (16 if Q else 8) >> esz
        idx = rng.randrange(min(lanes, {0: 16, 1: 8, 2: 4, 3: 2}[esz]))
        imm5 = _neon_elem_imm5(esz, idx)
        # umov (op6=15): Q==0 -> esz<3, Q==1 -> esz==3 only.
        if op6 == 15:
            if Q == 0:
                esz = rng.choice([0, 1, 2])
                lanes = 8 >> esz
                idx = rng.randrange(lanes)
            else:
                esz, idx = 3, rng.randrange(2)
            imm5 = _neon_elem_imm5(esz, idx)
        # smov (op6=11): no .d form; Unicorn 2.1.4 also rejects the
        # .s-element form at Q==0 (.2s source) — oracle gap, keep esz<2.
        if op6 == 11 and (esz == 3 or (esz == 2 and Q == 0)):
            esz = rng.choice([0, 1])
            idx = rng.randrange(8 >> esz)
            imm5 = _neon_elem_imm5(esz, idx)
        return ('w', neon_perm(Q, 0, 0, imm5, op6, Rn, Rd))
    # tbl/tbx: U=0 sz=0; op6 in {0,8,16,24} tbl / {4,12,20,28} tbx
    # selects 1..4 table registers; bits[20:16] = index length-1? The
    # decoder derives nreg from op6>>3 and treats bits[20:16] as the
    # table-length field — keep it small (0..3) for sanity.
    nreg = rng.randrange(1, 5)
    op6 = (nreg - 1) * 8 + (4 if rng.random() < 0.5 else 0)
    return ('w', neon_perm(Q, 0, 0, rng.randrange(4), op6, Rn, Rd))


def gen_neon_ldst(rng):
    """AdvSIMD structure load/store (single + multiple + broadcast)."""
    Q = rng.randrange(2)
    L = rng.randrange(2)                      # 1 = load, 0 = store
    rn = 31 if rng.random() < 0.35 else rr(rng)   # field31 = SP
    rt = rr(rng)
    # writeback mode: none / post-index imm (rm=31) / post-index reg
    wb = rng.random()
    if wb < 0.45:
        wbf, rm = 0, 0
    elif wb < 0.75:
        wbf, rm = 1, 31
    else:
        wbf, rm = 1, rr(rng)
    if rng.random() < 0.55:
        # Multiple structures: opc4 in {0,2,4,6,7,8,0xA}; sz2 = elemsize.
        opc4 = rng.choice([0, 2, 4, 6, 7, 8, 0xA])
        return ('w', neon_ldst(Q, L, wbf, 0, rm, 0, opc4,
                               rng.randrange(4), rn, rt))
    # Single structure / broadcast.
    if rng.random() < 0.18:
        # Broadcast ld1r-ld4r: loads only; opc4 0xC -> 1/2 regs,
        # 0xE -> 3/4 regs (R bit selects the +1).
        if not L:
            L = 1
        R = rng.randrange(2)
        opc4 = rng.choice([0xC, 0xE])
        return ('w', neon_ldst(Q, L, wbf, R, rm, 1, opc4,
                               rng.randrange(4), rn, rt))
    # Lane structure: pick element group then valid lane fields.
    grp = rng.randrange(3)                    # 0=.b 1=.h 2=.s/.d
    R = rng.randrange(2) if rng.random() < 0.4 else 0
    if grp == 0:
        # opc3 in {0,1} (.b); opc4 = opc3 | S<<2 ... opc4 bits =
        # {opc3[2:0],S}: opc3 = opc4>>1, S = opc4&1.
        opc3 = rng.randrange(2)
        S = rng.randrange(2)
        opc4 = (opc3 << 1) | S
        sz2 = rng.randrange(4)                # lane low bits
    elif grp == 1:
        # .h: opc3 in {2,3}; bit10 (sz2&1) must be 0.
        opc3 = rng.choice([2, 3])
        S = rng.randrange(2)
        opc4 = (opc3 << 1) | S
        sz2 = rng.choice([0, 2])
    else:
        # .s/.d: opc3 in {4,5}; bit11 (sz2&2) must be 0.
        opc3 = rng.choice([4, 5])
        S = rng.randrange(2)
        opc4 = (opc3 << 1) | S
        if rng.random() < 0.5:
            sz2 = 0                          # .s: lane = 2Q+S
        else:
            sz2 = 1                          # .d: requires S==0
            S = 0
            opc4 = (opc3 << 1) | S
    return ('w', neon_ldst(Q, L, wbf, R, rm, 1, opc4, sz2, rn, rt))


def gen_neon(rng):
    r = rng.random()
    if r < 0.28:
        return gen_neon_ts(rng)
    if r < 0.44:
        return gen_neon_misc(rng)
    if r < 0.56:
        return gen_neon_shiftimm(rng)
    if r < 0.68:
        return gen_neon_idx(rng)
    if r < 0.76:
        return gen_neon_modimm(rng)
    if r < 0.86:
        return gen_neon_perm(rng)
    return gen_neon_ldst(rng)


# ---- Scalar FP generation ----
# Two operand classes:
#  * "any" — bit/flag ops exact on ANY v-reg bit pattern, so the random
#    vinit state is fine: fmov imm/reg, GPR<->FP moves, fabs/fneg (bit
#    ops), fcmp/fcmpe/fccmp/fccmpe/fcsel, int->FP cvts (scvtf/ucvtf),
#    and FP->int cvts (fcvt* — NaN converts to 0 on both engines).
#  * "clean" — ops that ARITHMETICALLY produce FP values (fadd..fmin,
#    fmadd family, fsqrt, frint*, fcvt-between-formats). Their FP
#    sources must be freshly-produced finite non-NaN values: Arm64Emu
#    canonicalizes NaN results (fp::canonicalNan) while Unicorn
#    propagates payloads, so NaN inputs diverge (documented gap).
#    Producers: fmov #imm8 (always finite, never zero/NaN/inf) and
#    scvtf/ucvtf of a GPR (always finite). Producer ftype MUST equal
#    the width the consumer reads (an S-write leaves a D-read seeing
#    a denormal — still finite, but we keep widths matched anyway).
#  Excluded (oracle gaps, verified on unicorn 2.1.4):
#    fjcvtzs (FEAT_JSCVT unimplemented -> UC_ERR_EXCEPTION),
#    frint32z/64z/32x/64x (FEAT_FRINTTS unimplemented), half-precision.


def _fp_v(rng):
    return rng.randrange(32)          # v0..v31 (no ZR for FP regs)


def _fp_clean(rng, ftype, imm_only=False):
    """(vreg, ('wi', word)) writing a guaranteed finite non-NaN value of
    FP width ftype (0=S, 1=D) into a fresh v register. The 'wi' kind
    marks the word as interior to an FP group: legal to execute but
    NOT a legal branch target (a jump landing here would skip sibling
    producers and leave the consumer reading a possibly-NaN v reg)."""
    v = _fp_v(rng)
    if imm_only or rng.random() < 0.5:
        # fmov #imm8: VFPExpandImm can never encode zero/NaN/inf.
        return v, ('wi', fp_mov_imm(ftype, rng.randrange(1, 256), v))
    # scvtf/ucvtf: every (sf, ftype) combo is valid at rmode 0 and the
    # result is always finite (|v| <= ~1.8e19 << FLT/DBL max).
    return v, ('wi', fp_cvt(rng.randrange(2), ftype,
                            rng.choice([2, 3]), 0, rr(rng), v))


def gen_fp(rng):
    r = rng.random()
    if r < 0.34:
        # ---- clean-producing ops ----
        ftype = rng.randrange(2)
        if r < 0.10:
            # fmadd/fmsub/fnmadd/fnmsub: three clean sources.
            ra, wa = _fp_clean(rng, ftype)
            rn, wn = _fp_clean(rng, ftype)
            rm, wm = _fp_clean(rng, ftype)
            return [wa, wn, wm,
                    ('wi', fp_fma(ftype, rng.randrange(2), rm, ra,
                                 rng.randrange(2), rn, _fp_v(rng)))]
        if r < 0.22:
            # scalar arith: fmul/fdiv/fadd/fsub/fmax/fmin.
            opc = rng.randrange(6)
            rn, wn = _fp_clean(rng, ftype)
            if opc == 1:
                # fdiv: divisor from fmov-imm only (imm8 is never 0),
                # so 0/0 -> NaN is impossible even if rn == +0.0.
                rm, wm = _fp_clean(rng, ftype, imm_only=True)
            else:
                rm, wm = _fp_clean(rng, ftype)
            return [wn, wm,
                    ('wi', fp_arith(ftype, opc, rm, rn, _fp_v(rng)))]
        # unary clean op: fsqrt / frint* / fcvt-between-formats.
        rn, wn = _fp_clean(rng, ftype)
        rd = _fp_v(rng)
        k = rng.random()
        if k < 0.30:
            return [wn, ('wi', fp_misc(ftype, 12, 1, rn, rd))]      # fsqrt
        if k < 0.72:
            # frint: misc-A o in {4,5,6,7} = n/m/a/x, misc-B
            # o in {4,5,7} = p/z/i. (o 8/9 are FRINTTS — no oracle.)
            if rng.random() < 0.5:
                return [wn, ('wi', fp_misc(ftype, 4,
                                          rng.choice([4, 5, 6, 7]),
                                          rn, rd))]
            return [wn, ('wi', fp_misc(ftype, 12,
                                      rng.choice([4, 5, 7]), rn, rd))]
        # fcvt between precisions (misc-A o=2 needs ftype==1 -> s<-d;
        # misc-B o=2 needs ftype==0 -> d<-s).
        if ftype == 1:
            return [wn, ('wi', fp_misc(1, 4, 2, rn, rd))]
        return [wn, ('wi', fp_misc(0, 12, 2, rn, rd))]
    # ---- any-input ops ----
    k = rng.random()
    if k < 0.14:
        # fcmp/fcmpe: bit3 = compare vs +0.0, bit4 = fcmpe.
        return [('w', fp_cmp(rng.randrange(2), _fp_v(rng), _fp_v(rng),
                             rng.random() < 0.3, rng.randrange(2)))]
    if k < 0.22:
        # fccmp/fccmpe: cond ? fcmp-flags : nzcv imm.
        return [('w', fp_ccmp(rng.randrange(2), rng.randrange(16),
                              _fp_v(rng), _fp_v(rng), rng.randrange(16),
                              rng.randrange(2)))]
    if k < 0.28:
        return [('w', fp_csel(rng.randrange(2), rng.randrange(16),
                              _fp_v(rng), _fp_v(rng), _fp_v(rng)))]
    if k < 0.36:
        return [('w', fp_mov_imm(rng.randrange(2), rng.randrange(256),
                                 _fp_v(rng)))]
    if k < 0.42:
        # fmov s/d, s/d (register move).
        return [('w', fp_misc(rng.randrange(2), 4, 0, _fp_v(rng),
                              _fp_v(rng)))]
    if k < 0.48:
        # fabs (misc-B o=0) / fneg (misc-A o=1): bit ops, NaN-safe.
        ftype = rng.randrange(2)
        if rng.random() < 0.5:
            return [('w', fp_misc(ftype, 12, 0, _fp_v(rng), _fp_v(rng)))]
        return [('w', fp_misc(ftype, 4, 1, _fp_v(rng), _fp_v(rng)))]
    if k < 0.60:
        # fmov between GPR and FP: only matched pairs exist —
        # sf==0,ftype==0 (W<->S) and sf==1,ftype==1 (X<->D).
        sf = rng.randrange(2)
        opc = rng.choice([6, 7])     # 6 = FP->GPR, 7 = GPR->FP
        if opc == 6:
            return [('w', fp_cvt(sf, sf, opc, 0, _fp_v(rng), rr(rng)))]
        return [('w', fp_cvt(sf, sf, opc, 0, rr(rng), _fp_v(rng)))]
    if k < 0.74:
        # int -> FP: scvtf/ucvtf, any (sf, ftype) at rmode 0.
        return [('w', fp_cvt(rng.randrange(2), rng.randrange(2),
                             rng.choice([2, 3]), 0, rr(rng), _fp_v(rng)))]
    if k < 0.92:
        # FP -> int: opc 0/1 = fcvtn/p/m/z{,u} (rmode = rounding),
        # opc 4/5 = fcvtas/fcvtau (rmode 0). NaN -> 0 on both engines.
        ft, sf = rng.randrange(2), rng.randrange(2)
        if rng.random() < 0.6:
            opc, rmode = rng.choice([0, 1]), rng.randrange(4)
        else:
            opc, rmode = rng.choice([4, 5]), 0
        return [('w', fp_cvt(sf, ft, opc, rmode, _fp_v(rng), rr(rng)))]
    return [('w', fp_mov_imm(rng.randrange(2), rng.randrange(256),
                             _fp_v(rng)))]


def gen_ctl(rng):
    kind = rng.random()
    if kind < 0.30:
        # cond 15 (nv) = AL in A64 — both engines agree (verified).
        return ('ctl', 'b', {'cond': rng.randrange(16)})
    if kind < 0.50:
        return ('ctl', 'bl', {})
    if kind < 0.68:
        return ('ctl', 'cb', {'nz': rng.randrange(2), 'sf': rng.randrange(2),
                              'rt': rr(rng)})
    if kind < 0.84:
        bit = rng.randrange(64)         # b5:b40 -> W (<32) or X (>=32)
        return ('ctl', 'tb', {'bit': bit, 'nz': rng.randrange(2),
                              'rt': rr(rng)})
    if kind < 0.93:
        # rn may be 31 (xzr -> branch target 0 on both engines).
        return ('ctl', 'br', {'blr': rng.random() < 0.4,
                              'rn': rng.randrange(32)})
    # ret xN for any N: rn==30/31 -> x30 (TermKind::Return), other
    # registers lift as IndirectJump carrying the real target.
    return ('ctl', 'ret', {'rn': rng.randrange(32)})


def gen_insn(rng):
    r = rng.random()
    if r < 0.12:
        # add/sub immediate; rn==31 reads SP, rd==31 writes SP when
        # S==0 and is ZR (cmp/cmn) when S==1 — all modeled now.
        sf, op, S = rng.randrange(2), rng.randrange(2), rng.randrange(2)
        sh = rng.randrange(2)
        imm12 = rng.choice([rng.randrange(0, 64), rng.randrange(0, 4096)])
        rn = 31 if rng.random() < 0.15 else rr(rng)
        rd = 31 if rng.random() < 0.15 else rr(rng)
        return ('w', addsub_imm(sf, op, S, sh, imm12, rn, rd))
    if r < 0.22:
        sf = rng.randrange(2)
        op = rng.randrange(2)
        # W-form SUB with S=1 works now: emitFlags normalizes operands
        # to the w-bit container before GeU/LtU compares. Field 31 is
        # ZR in the shifted-register form (no SP operand).
        S = rng.randrange(2)
        rm = rr(rng)
        rn = 31 if rng.random() < 0.10 else rr(rng)
        rd = 31 if rng.random() < 0.15 else rr(rng)
        return ('w', addsub_shift(sf, op, S,
                                  rng.choice([0, 0, 1, 2]),
                                  rng.randrange(0, 64 if sf else 32),
                                  rm, rn, rd))
    if r < 0.27:
        # Same for the extended operand; rn==31 reads SP and rd==31
        # writes SP when S==0 / ZR when S==1 — modeled now.
        sf = rng.randrange(2)
        op = rng.randrange(2)
        S = rng.randrange(2)
        rm = rr(rng)
        rn = 31 if rng.random() < 0.15 else rr(rng)
        rd = 31 if rng.random() < 0.15 else rr(rng)
        return ('w', addsub_ext(sf, op, S, rm,
                                rng.randrange(8), rng.randrange(5),
                                rn, rd))
    if r < 0.33:
        sf = rng.randrange(2)
        opc = rng.randrange(4)
        rm, rn = rr(rng), rr(rng)
        rd = (31 if rng.random() < 0.15 else rr(rng)) if opc == 3 \
            else rr(rng)
        return ('w', logical_shift(sf, opc, rng.randrange(2),
                                   rng.choice([0, 0, 1, 2]),
                                   rng.randrange(0, 64 if sf else 32),
                                   rm, rn, rd))
    if r < 0.38:
        sf = rng.randrange(2)
        opc = rng.randrange(4)
        rn = rr(rng)
        rd = (31 if rng.random() < 0.15 else rr(rng)) if opc == 3 \
            else rr(rng)
        N, immr, imms = rng.choice(_LOGIMMS[sf])
        return ('w', logical_imm(sf, opc, N, immr, imms, rn, rd))
    if r < 0.43:
        sf = rng.randrange(2)
        return ('w', movewide(sf, rng.choice([0, 2, 2, 3]),
                              rng.randrange(4 if sf else 2),
                              rng.randrange(65536), rr(rng)))
    if r < 0.48:
        return gen_bitfield(rng, rng.randrange(2))
    if r < 0.55:
        # adr/adrp as ctl: imm is pc-relative, patched in pass 2.
        if rng.random() < 0.65:
            return ('ctl', 'adr', {'rd': rng.randrange(31),
                                   'page': False})
        return ('ctl', 'adrp', {'rd': rng.randrange(31), 'page': True})
    if r < 0.61:
        if rng.random() < 0.6:
            if rng.random() < 0.72:
                return ('w', dp2src(rng.randrange(2),
                                    rng.choice([2, 3, 8, 9, 10, 11]),
                                    rr(rng), rr(rng), rr(rng)))
            # crc32 family: f1510 16..23 = b,h,w,x,cb,ch,cw,cx. The
            # X-source forms (crc32x idx 3 / crc32cx idx 7 -> f1510
            # 19/23) require sf==1, the W-source forms sf==0 (decoder
            # rejects mismatches as unallocated).
            f = rng.randrange(16, 24)
            sf = 1 if f in (19, 23) else 0
            return ('w', dp2src(sf, f, rr(rng), rr(rng), rr(rng)))
        sf = rng.randrange(2)
        # rev (opc 3) is X-only, rev32 (opc 2) is W-only; the other
        # sf/opc combos are unallocated -> Unicorn UC_ERR_EXCEPTION
        # while the lifter executes them (verified on 5 cases).
        # cls (opc 5) re-enabled: the lifter now patches the all-zero
        # operand — hw gives w-1 (31/63), not w (verified vs Unicorn).
        opc = rng.choice([0, 1, 4, 5] + ([2] if sf == 0 else [3]))
        return ('w', dp1src(sf, opc, rr(rng), rr(rng)))
    if r < 0.63:
        # extr — the lifter now uses {Rn:Rm} concat order (Rn high half),
        # verified vs Unicorn.
        sf = rng.randrange(2)
        return ('w', extr(sf, rng.randrange(64 if sf else 32),
                          rr(rng), rr(rng), rr(rng)))
    if r < 0.65:
        if rng.random() < 0.8:
            if rng.random() < 0.75:
                return ('w', muldiv(rng.randrange(2), rng.randrange(2),
                                    rng.choice([31, 31] + list(range(31))),
                                    rr(rng), rr(rng), rr(rng)))
            return ('w', mulwide(rng.randrange(2), rng.randrange(2),
                                 rng.choice([31, rng.randrange(31)]),
                                 rr(rng), rr(rng), rr(rng)))
        # smulh/umulh: X operands (field 31 = xzr -> 0), hi64 result.
        return ('w', mulh(rng.randrange(2), rng.randrange(32),
                          rng.randrange(32), rng.randrange(32)))
    if r < 0.70:
        # adcs/sbcs with S=1 work now: flag stmts precede assign(rd),
        # carry-in is snapshotted, and emitFlags' formulas were verified
        # exact vs Unicorn (~16k cases, W and X).
        return ('w', addsub_carry(rng.randrange(2), rng.randrange(2),
                                  rng.randrange(2), rr(rng), rr(rng),
                                  (31 if rng.random() < 0.15
                                   else rr(rng))))
    if r < 0.74:
        # Both widths now: the lifter wraps the CondSelect result for
        # W-form (csneg w10 garbage bug fixed and verified vs Unicorn).
        variant = rng.randrange(4)   # 0=csel 1=csinc 2=csinv 3=csneg
        # cond 15 (nv) = AL in A64 — engines agree (verified).
        return ('w', csel(rng.randrange(2), variant >> 1, variant & 1,
                          rng.randrange(16), rr(rng), rr(rng), rr(rng)))
    if r < 0.765:
        # Integer conditional compare ccmp/ccmn (register and immediate
        # operand forms): flags-only, no destination register. S is
        # architecturally always 1 (S=0 is unallocated); rn/rm5 field 31
        # is XZR — verified vs Unicorn.
        sf, op = rng.randrange(2), rng.randrange(2)
        cond, nzcv = rng.randrange(16), rng.randrange(16)
        rn = rr(rng) if rng.random() < 0.9 else 31
        if rng.random() < 0.5:
            return ('w', ccmp(sf, op, rng.randrange(32), cond, nzcv,
                              rn, True))
        rm = rr(rng) if rng.random() < 0.9 else 31
        return ('w', ccmp(sf, op, rm, cond, nzcv, rn, False))
    if r < 0.825:
        return gen_ls(rng)
    if r < 0.865:
        return gen_pair(rng)
    if r < 0.895:
        return gen_exclusive(rng)
    if r < 0.925:
        return gen_ctl(rng)
    if r < 0.955:
        return gen_neon(rng)
    if r < 0.990:
        # Scalar FP: returns a LIST of ('w', word) entries (clean-operand
        # ops emit producer insns before the consumer).
        return gen_fp(rng)
    if rng.random() < 0.5:
        return ('w', movewide(rng.randrange(2), rng.choice([0, 2]), 0,
                              rng.randrange(4096), rr(rng)))
    return ('w', NOP)


def encode_program(rng, seq):
    """Second pass: patch ctl entries now that every insn is 4 bytes.
    Returns code bytes."""
    n = len(seq)
    # 'wi' entries are interior words of multi-insn FP groups: emitted
    # normally but NOT legal branch targets (see pick_target).
    ok = [e[0] != 'wi' for e in seq]
    wi_pcs = {MEM_BASE + CODE_OFF + 4 * i
              for i, e in enumerate(seq) if e[0] == 'wi'}
    out = bytearray()
    for i, e in enumerate(seq):
        pc = MEM_BASE + CODE_OFF + 4 * i
        if e[0] in ('w', 'wi'):
            out += struct.pack('<I', e[1] & 0xFFFFFFFF)
            continue
        if e[0] == 'lit':
            _, loc, rt = e
            # LDR (literal): imm19 signed word offset. 70% aim inside the
            # data tail (mapped, non-exec), 30% wild.
            if rng.random() < 0.7:
                target = MEM_BASE + EXEC_SIZE + \
                    rng.randrange(0, MEM_SIZE - EXEC_SIZE - 8, 4)
                imm19 = (target - pc) >> 2
            else:
                imm19 = rng.randrange(-(1 << 18), (1 << 18))
            out += struct.pack('<I', ls_literal(loc, imm19, rt))
            continue
        # ctl entries
        _, kind, p = e

        def tgt_off(maximm):
            t = pick_target(rng, n, i, maximm, ok)
            return 4 * (t[1] - i) if t[0] == 'idx' else t[1]

        if kind == 'b':
            if rng.random() < 0.5:
                w = b_imm(tgt_off((1 << 27) - 4))       # B: imm26
            else:
                w = bcond(p['cond'], tgt_off((1 << 20) - 4))  # B.cond: imm19
        elif kind == 'bl':
            w = bl_imm(tgt_off((1 << 27) - 4))
        elif kind == 'cb':
            t = pick_target(rng, n, i, (1 << 20) - 4, ok)
            off = 4 * (t[1] - i) if t[0] == 'idx' else t[1]
            w = cbz(p['sf'], p['nz'], p['rt'], off)
        elif kind == 'tb':
            t = pick_target(rng, n, i, (1 << 15) - 4, ok)
            off = 4 * (t[1] - i) if t[0] == 'idx' else t[1]
            bit = p['bit']
            w = tbz(bit >> 5, bit, p['nz'], p['rt'], off)
        elif kind == 'br':
            w = (BLR_BASE if p['blr'] else BR_BASE) | ((p['rn'] & 31) << 5)
        elif kind == 'ret':
            w = 0xD65F0000 | ((p['rn'] & 31) << 5)
        elif kind in ('adr', 'adrp'):
            if kind == 'adr':
                if rng.random() < 0.6:
                    # aim inside the flat region (loads/stores see data)
                    target = MEM_BASE + rng.randrange(
                        0, MEM_SIZE - 8, 8)
                elif rng.random() < 0.5:
                    target = pc + rng.randrange(-0x80000, 0x80000, 4)
                else:
                    target = pc + rng.randrange(-(1 << 20), (1 << 20), 4)
                # Don't hand out a 'wi' FP-group address: a later
                # indirect branch on rd would land mid-group.
                while target in wi_pcs:
                    target += 4
                imm = target - pc
                w = adr(p['rd'], imm)
            else:
                if rng.random() < 0.5:
                    target = (MEM_BASE & ~0xFFF) + \
                        rng.randrange(-0x400000, 0x800000, 0x1000)
                else:
                    target = (pc & ~0xFFF) + \
                        rng.randrange(-(1 << 32), (1 << 32), 0x1000)
                # adrp: result = (pc & ~0xfff) + imm21<<12, so the byte
                # offset must be taken from the pc page base.
                w = adrp(p['rd'], target - (pc & ~0xFFF))
        else:
            raise AssertionError('bad ctl kind %r' % kind)
        out += struct.pack('<I', w & 0xFFFFFFFF)
    return bytes(out)


def gen_program(rng, n_insns):
    seq = []
    for _ in range(n_insns):
        e = gen_insn(rng)
        # gen_fp returns a list of entries (producer + consumer insns);
        # everything else returns a single entry.
        if isinstance(e, list):
            seq.extend(e)
        else:
            seq.append(e)
    # Terminator: ret x30. With x30 == HALT_ADDR this ends a clean run;
    # a clobbered x30 lands on mapped memory (fault/budget), never on
    # undefined "fill pattern" code — the exec head outside the program
    # is poisoned with 0xFF on both engines.
    seq.append(('w', RET))
    code = encode_program(rng, seq)
    # Absolute PCs of every 'wi' word: indirect branches (br/blr/ret via
    # register values, or adr-produced code addresses) are not covered
    # by pick_target, so gen_regs repairs any initial xreg that would
    # land on one of these.
    wi_pcs = {MEM_BASE + CODE_OFF + 4 * i
              for i, e in enumerate(seq) if e[0] == 'wi'}
    return code, len(seq), wi_pcs


# ---------------------------------------------------------------------------
# Initial register state.
# ---------------------------------------------------------------------------
def gen_regs(rng):
    """Returns (xregs[31] for x0..x30, sp, vinit[32] of (lo,hi)).
    x30 slot = HALT_ADDR."""
    xregs = [0] * 31
    for i in range(30):
        r = rng.random()
        if r < 0.50:
            v = MEM_BASE + rng.randrange(0, MEM_SIZE - 8)
            if rng.random() < 0.7:
                v &= ~7
        elif r < 0.68:
            # near the code window: br/blr/ret land on real insns more
            # often -> deeper runs and more BUDGET outcomes.
            v = MEM_BASE + CODE_OFF + rng.randrange(0, 2048, 4)
        elif r < 0.86:
            v = rng.getrandbits(64)
        else:
            v = rng.randrange(0, 8192)
        xregs[i] = v & MASK64
    xregs[30] = HALT_ADDR
    # sp: inside the data tail, 16-byte aligned, deterministic-ish.
    sp = MEM_BASE + MEM_SIZE - 0x100 - 16 * rng.randrange(0, 8)
    # v0..v31 initial state: random 128-bit patterns so NEON results are
    # observable in the compared register file (both engines start from
    # the same values; scalar-only programs never touch them).
    vinit = []
    for _ in range(32):
        r = rng.random()
        if r < 0.55:
            vinit.append((rng.getrandbits(64), rng.getrandbits(64)))
        elif r < 0.80:
            # small lane values: exercises saturating/compare edge cases
            vinit.append((rng.getrandbits(32), rng.getrandbits(32)))
        else:
            # all-ones/all-zero lanes: shift/extend extremes
            vinit.append((rng.choice([0, MASK64]),
                          rng.choice([0, MASK64])))
    return xregs, sp, vinit


# ---------------------------------------------------------------------------
# Case file writer (format documented in arm64_emu_run.cpp).
# ---------------------------------------------------------------------------
def write_case(path, xregs, sp, vinit, code, step_limit, seed):
    # magic+reserved, mem_base, mem_size, code_off, code_len (4 u64)
    # xregs[31], sp, step_limit, mem_seed, exec_size = 312-byte header
    # vinit[32][2] (lo,hi per v reg) = 512 more bytes -> 824-byte header
    hdr = struct.pack('<2I', MAGIC, 0)
    hdr += struct.pack('<4Q', MEM_BASE, MEM_SIZE, CODE_OFF, len(code))
    hdr += struct.pack('<31Q', *xregs)
    hdr += struct.pack('<Q', sp)
    hdr += struct.pack('<2I', step_limit, seed)
    hdr += struct.pack('<Q', EXEC_SIZE)
    flat_v = []
    for lo, hi in vinit:
        flat_v += [lo, hi]
    hdr += struct.pack('<64Q', *flat_v)
    assert len(hdr) == 824
    with open(path, 'wb') as f:
        f.write(hdr)
        f.write(code)


# ---------------------------------------------------------------------------
# Unicorn execution.
# ---------------------------------------------------------------------------
FAULT_ERRNOS = {
    UC_ERR_FETCH_UNMAPPED, UC_ERR_FETCH_UNALIGNED, UC_ERR_FETCH_PROT,
    UC_ERR_READ_UNMAPPED, UC_ERR_WRITE_UNMAPPED,
    UC_ERR_READ_UNALIGNED, UC_ERR_WRITE_UNALIGNED,
    UC_ERR_READ_PROT, UC_ERR_WRITE_PROT,
    UC_ERR_INSN_INVALID, UC_ERR_EXCEPTION,
}


def coarse(outcome):
    return {'HALT': 'HALT', 'BUDGET': 'BUDGET', 'TRAP': 'TRAP',
            'UNSUP': 'UNSUP'}.get(outcome, 'FAULT')


# ---------------------------------------------------------------------------
# Runner (Arm64Emu) driver.
# ---------------------------------------------------------------------------
def run_libdc(workdir, emu_path):
    proc = subprocess.run([emu_path, workdir], capture_output=True,
                          text=True, timeout=300)
    if proc.returncode != 0:
        sys.stderr.write(proc.stdout)
        sys.stderr.write(proc.stderr)
        print('arm64_emu_run failed with exit code %d' % proc.returncode)
        return None
    results = {}
    name = None
    cur = {}
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line.startswith('=== '):
            name = line[4:]
            cur = {}
        elif line == 'END':
            if name:
                results[name] = cur
            name = None
        elif name:
            parts = line.split()
            if not parts:
                continue
            key = parts[0]
            if key == 'OUTCOME':
                cur['outcome'] = parts[1]
            elif key == 'PC':
                cur['pc'] = int(parts[1], 16)
            elif key == 'REGS':
                cur['regs'] = [int(x, 16) for x in parts[1:]]
            elif key == 'MEMHASH':
                cur['memhash'] = int(parts[1], 16)
            elif key == 'VREGS':
                # 64 hex words: v0.lo v0.hi v1.lo v1.hi ... v31.hi
                cur['vregs'] = [int(x, 16) for x in parts[1:]]
            elif key == 'ERROR':
                cur['outcome'] = 'RUNNER_ERROR'
    return results


# ---------------------------------------------------------------------------
# Comparison.
# ---------------------------------------------------------------------------
def compare(tag, ours, uni):
    """ours = libdc result, uni = unicorn result. Returns list of diffs."""
    diffs = []
    oc, uc_ = coarse(ours['outcome']), coarse(uni['outcome'])
    if oc != uc_:
        diffs.append('outcome libdc=%s unicorn=%s'
                     % (ours['outcome'], uni['outcome']))
    # On faults the engines report pc differently (libdc leaves pc on the
    # faulting insn; Unicorn may report the next pc or the exception
    # vector), so pc is only compared for non-fault outcomes.
    if oc != 'FAULT' and ours['pc'] != uni['pc']:
        diffs.append('pc libdc=%016x unicorn=%016x'
                     % (ours['pc'], uni['pc']))
    bad = [i for i in range(33) if ours['regs'][i] != uni['regs'][i]]
    if bad:
        i = bad[0]
        diffs.append('regs differ at idx %d..%d (%d regs); idx %d '
                     'libdc=%016x unicorn=%016x'
                     % (bad[0], bad[-1], len(bad), i,
                        ours['regs'][i], uni['regs'][i]))
    if ours['memhash'] != uni['memhash']:
        diffs.append('memhash libdc=%016x unicorn=%016x'
                     % (ours['memhash'], uni['memhash']))
    # 128-bit vector file: ours['vregs'] is [lo,hi]*32, uni['vregs'] the
    # same layout built from Unicorn's Q0..Q31 reads.
    if ours.get('vregs') and uni.get('vregs'):
        bad = [i for i in range(64)
               if ours['vregs'][i] != uni['vregs'][i]]
        if bad:
            i = bad[0]
            diffs.append('vregs differ at word %d (v%d.%s) '
                         'libdc=%016x unicorn=%016x'
                         % (i, i // 2, 'lo' if i % 2 == 0 else 'hi',
                            ours['vregs'][i], uni['vregs'][i]))
    return diffs


def default_workdir(emu_path, prefix):
    """mkdtemp under <emu dir>/difftest_work so case files live next to
    the helper binary in the build tree rather than %TEMP%, where AV
    scans / temp cleaners can delete or lock them mid-run under a
    parallel `ctest -j` invocation. Falls back to the system temp dir
    if the build-tree root cannot be created."""
    root = os.path.join(os.path.dirname(os.path.abspath(emu_path)),
                        'difftest_work')
    try:
        os.makedirs(root, exist_ok=True)
        return tempfile.mkdtemp(prefix=prefix, dir=root)
    except OSError:
        return tempfile.mkdtemp(prefix=prefix)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--emu', required=True,
                    help='path to arm64_emu_run helper binary')
    ap.add_argument('--cases', type=int, default=300)
    ap.add_argument('--seed', type=int, default=0xC0FFEE)
    ap.add_argument('--min-insns', type=int, default=8)
    ap.add_argument('--max-insns', type=int, default=48)
    ap.add_argument('--steps', type=int, default=512,
                    help='per-case step budget')
    ap.add_argument('--workdir', default=None)
    ap.add_argument('--keep', action='store_true')
    args = ap.parse_args()

    if not HAVE_UNICORN:
        print('SKIP: unicorn python module not available '
              '(pip install unicorn)')
        return 77
    if not os.path.isfile(args.emu):
        print('SKIP: helper binary not found: %s' % args.emu)
        return 77

    workdir = args.workdir or default_workdir(args.emu,
                                              'arm64_difftest_')
    os.makedirs(workdir, exist_ok=True)

    # Pre-generate all cases, run Unicorn on each.
    uni_results = {}
    hist = {}
    total_insns = 0
    seeds = [args.seed + 0x9E37 * j for j in range(8)]
    patterns = {s: mem_pattern(s) for s in seeds}
    for i in range(args.cases):
        rng = random.Random((args.seed ^ (i * 0x9E3779B1)) & 0xFFFFFFFF)
        n = rng.randrange(args.min_insns, args.max_insns + 1)
        code, meta, wi_pcs = gen_program(rng, n)
        xregs, sp, vinit = gen_regs(rng)
        # Indirect branches (br/blr/ret) take register values that
        # gen_regs seeds with in-window code addresses; nudge any that
        # would land on a 'wi' FP-group word (which would skip sibling
        # producers and feed possibly-NaN v regs to the consumer).
        for ri in range(30):
            v = xregs[ri]
            for _ in range(8):
                if v in wi_pcs:
                    v = (v - 4) & MASK64
                else:
                    break
            xregs[ri] = v
        seed = seeds[i % len(seeds)]
        name = 'case_%05d.bin' % i
        path = os.path.join(workdir, name)
        write_case(path, xregs, sp, vinit, code, args.steps, seed)
        total_insns += meta
        uni_results[name] = run_unicorn(xregs, sp, vinit, code,
                                        args.steps, patterns[seed])
        hist[uni_results[name]['outcome']] = \
            hist.get(uni_results[name]['outcome'], 0) + 1

    # Run the libdc interpreter over all cases in one process.
    dc_results = run_libdc(workdir, args.emu)
    if dc_results is None:
        return 1

    failures = 0
    checked = 0
    smc_seen = 0
    for name, uni in sorted(uni_results.items()):
        ours = dc_results.get(name)
        if ours is None:
            print('MISSING libdc result for %s' % name)
            failures += 1
            continue
        # Self-modifying code is NOT skipped: the per-insn flush below
        # makes Unicorn re-fetch modified bytes exactly like libdc, so
        # smc cases are fully comparable. The flag is kept for the
        # summary line only.
        smc_seen += uni.get('smc', False)
        checked += 1
        diffs = compare(name, ours, uni)
        if diffs:
            failures += 1
            if failures <= 10:
                print('DIVERGENCE %s (workdir=%s)' % (name, workdir))
                for d in diffs:
                    print('  ' + d)
    print('arm64_exec_difftest: %d cases, %d insns generated, '
          '%d checked, %d divergences, %d smc-ran'
          % (args.cases, total_insns, checked, failures, smc_seen))
    print('unicorn outcome histogram: %s' %
          ', '.join('%s=%d' % kv for kv in sorted(hist.items())))
    print('case files: %s' % workdir)
    return 1 if failures else 0


def run_unicorn(xregs, sp, vinit, code, step_limit, pattern):
    """Execute one case under Unicorn (UC_ARCH_ARM64)."""
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    # Executable head (all perms), then a READ|WRITE-only tail: control
    # flow into the tail faults on fetch (UC_ERR_FETCH_PROT), matching
    # the C++ runner's exec-window pre-check. The exec head outside the
    # program is poisoned with 0xFF (unallocated on both engines).
    uc.mem_map(MEM_BASE, EXEC_SIZE)
    uc.mem_map(MEM_BASE + EXEC_SIZE, MEM_SIZE - EXEC_SIZE,
               UC_PROT_READ | UC_PROT_WRITE)
    img = bytearray(pattern)
    img[CODE_OFF:CODE_OFF + len(code)] = code
    img[:CODE_OFF] = b'\xff' * CODE_OFF
    img[CODE_OFF + len(code):EXEC_SIZE] = \
        b'\xff' * (EXEC_SIZE - CODE_OFF - len(code))
    uc.mem_write(MEM_BASE, bytes(img[:EXEC_SIZE]))
    uc.mem_write(MEM_BASE + EXEC_SIZE, bytes(img[EXEC_SIZE:]))
    # Self-modifying-code taint: recorded for the summary only. The run
    # loop below executes ONE instruction per emu_start(count=1) and
    # flushes the TB cache after every step, so a store into the exec
    # window is re-fetched on the next step — matching real hardware
    # and libdc's fresh per-insn decode (a bulk emu_start would keep
    # stale translations; ctl_remove_cache cannot help when the store
    # and the overwritten fetch share a tb).
    smc = {'hit': False}

    def _wr_hook(uc_, access, address, size, value, user):
        if MEM_BASE <= address < MEM_BASE + EXEC_SIZE:
            smc['hit'] = True

    uc.hook_add(UC_HOOK_MEM_WRITE, _wr_hook)
    for i in range(30):
        uc.reg_write(xreg(i), xregs[i])
    uc.reg_write(UC_ARM64_REG_X30, HALT_ADDR)
    uc.reg_write(UC_ARM64_REG_SP, sp)
    for i in range(32):
        lo, hi = vinit[i]
        uc.reg_write(qreg(i), (hi << 64) | lo)
    uc.reg_write(UC_ARM64_REG_NZCV, 0)   # emu starts all flags at 0
    # Per-insn stepping + TB flush (see the smc note above). until=
    # HALT_ADDR still applies per step; the explicit pc check mirrors
    # the C++ runner's budget-before-halt ordering.
    outcome = 'BUDGET'
    pc = MEM_BASE + CODE_OFF
    for _ in range(step_limit):
        if pc == HALT_ADDR:
            outcome = 'HALT'
            break
        try:
            uc.emu_start(pc, HALT_ADDR, count=1)
        except UcError as e:
            pc = uc.reg_read(UC_ARM64_REG_PC)
            if e.errno == UC_ERR_FETCH_UNMAPPED and pc == HALT_ADDR:
                outcome = 'HALT'
            elif e.errno in FAULT_ERRNOS:
                outcome = 'FAULT'
            else:
                outcome = 'OTHER:%d' % e.errno
            break
        pc = uc.reg_read(UC_ARM64_REG_PC)
        uc.ctl_flush_tb()
    x = [uc.reg_read(xreg(i)) & MASK64 for i in range(30)]
    x.append(uc.reg_read(UC_ARM64_REG_X30) & MASK64)
    nzcv = uc.reg_read(UC_ARM64_REG_NZCV)
    flags = (nzcv >> 28) & 0xF          # N<<3|Z<<2|C<<1|V, same packing
    # Full 128-bit vector file, lo/hi word order matching the runner.
    vregs = []
    for i in range(32):
        q = uc.reg_read(qreg(i))
        vregs += [q & MASK64, (q >> 64) & MASK64]
    # Read the two mappings separately (mem_read can't span them).
    mem = bytes(uc.mem_read(MEM_BASE, EXEC_SIZE)) + \
        bytes(uc.mem_read(MEM_BASE + EXEC_SIZE, MEM_SIZE - EXEC_SIZE))
    return {
        'outcome': outcome,
        'pc': uc.reg_read(UC_ARM64_REG_PC) & MASK64,
        'regs': x + [uc.reg_read(UC_ARM64_REG_SP) & MASK64, flags],
        'vregs': vregs,
        'memhash': fnv1a(mem),
        'smc': smc['hit'],
    }


if __name__ == '__main__':
    sys.exit(main())
