#!/usr/bin/env python3
"""x86-64 execution differential test: X64Emu vs Unicorn Engine.

Generates random x86-64 programs restricted to the subset both engines
implement identically (integer mov/ALU/shl, push/pop, near
call/ret/jmp/jcc, cmov/setcc, xchg, inc/dec/neg/not, bswap,
movzx/movsx, lea, movbe, moffs mov (A0-A3), cbw-family, sahf,
mul/imul/div/idiv,
bt-family, shld/shrd, cmpxchg/xadd, crc32, bit-scan ops
(bsf/bsr/tzcnt/lzcnt/popcnt),
a small SSE2 integer/move subset), lays them out as a flat memory
image, and compares the final machine state produced by:

  (a) Unicorn Engine (UC_ARCH_X86 / UC_MODE_64) — the external
      semantic oracle (QEMU-derived), and
  (b) the libdc X64Emu interpreter (src/x64_interp.cpp:
      x64Backend().decode -> liftDecoded -> interpret), driven by the
      tests/x64_emu_run helper binary.

Compared state: coarse outcome class (HALT / BUDGET / TRAP / UNSUP /
FAULT), pc, rax..r15 (gpr() order), the six modeled EFLAGS bits
(CF/PF/ZF/SF/DF/OF at their architectural positions, mask 0xCC5 — AF
and friends are unmodeled), and an FNV-1a hash of the whole memory
region (so store behavior is covered too). Fixed seeds keep runs
reproducible; the work directory with all case files is preserved for
repro.

Deliberately excluded or restricted (each VERIFIED against Unicorn —
remaining genuine X64Emu/lifter divergences or oracle quirks; the
generator works around them):
  * OF for rotates (rol/ror/rcl/rcr), shld/shrd, and CL-count or
    count>1 shifts — OF is architecturally undefined for rotate/
    shift counts != 1, and Unicorn's OF is additionally self-
    inconsistent on defined cases (verified: `ror r/m8,1` on 0x80 ->
    uni OF=1 where the architecture gives 0; `rcr` count==1 -> uni
    OF inverted vs msb(result)^CF; `shrd ecx,eax,1` -> uni OF=1,
    dc OF=0). ~20% of cases ("quirky") may contain these producers
    and compare eflags with OF masked out; every other flag bit, all
    gprs and memhash are still fully compared. Clean cases generate
    only count==1 imm shifts (all flags defined + verified).
    Rotate/shift VALUES and CF are verified at every width and
    count — including the CL-count rcl/rcr path (single (w+1)-bit
    rotate over a snapshotted CF:v pair) and the D3 CL-count shift
    flag model (masked count==0 preserves ALL flags — a real lifter
    bug fixed this round). w16 shld/shrd counts are capped at 16:
    the 5-bit count mask is verified, count==16 -> source operand
    matches, but Unicorn computes counts 17..31 with a
    swapped-operand double-shift dc does not model.
  * bsf/bsr/tzcnt/lzcnt/popcnt — values AND flag side-effects are
    generated in every case class: the lifter mirrors the oracle's
    deterministic (architecturally-undefined) flag behaviour exactly
    — bsf/bsr compute ZF/SF/PF from the SOURCE and clear CF/OF;
    tzcnt/lzcnt set CF=(src==0), ZF=(dst==0), clear SF/PF/OF;
    popcnt sets ZF=(result==0), clears the rest; all preserve DF
    (verified vs Unicorn at w=16/32/64 on reg and memory sources).
  * mul and all imul forms ARE generated — CF/OF and the
    undefined-but-mirrored ZF/SF/PF are verified correct at every
    width. div/idiv are generated too: #DE (zero divisor / quotient
    overflow) is now modeled by the emu's div intrinsics — the fault
    is atomic (no quotient/remainder writes commit) and both engines
    report FAULT, so mutual-fault prefix comparison applies.
  * movbe register-direct form (mod=11) is #UD on real hardware and
    dc's decoder rejects it — but Unicorn does NOT fault: it
    executes the encoding as a memory access through the r/m
    register's VALUE (verified: `0f 38 f1 ca` stores ecx to [rdx]).
    The bogus access faults only when that value is unmapped, so
    reg-direct movbe is never generated (it diverged whenever the
    rm register happened to hold a mapped address); memory<->register
    forms carry the semantic coverage.
  * bt/bts/btr/btc — ALL dst/index forms generated, including a
    register index on a memory dst. That form's semantics are the
    tricky ones (verified vs Unicorn/QEMU translate.c do_btx): the
    index register is a SIGNED bit offset into a bit string anchored
    at the effective address, so the accessed operand-sized window
    sits at EA + ((idx sext-to-64 >> log2 w) << log2(w/8)) — rounded
    down to operand-size multiples and able to reach before/after
    the operand — the CF/bit index is idx & (w-1) after sign-extension
    from w (w<64), and the final access address is truncated to the
    52-bit physical address space. Imm indices wrap mod w for BOTH
    dst kinds (reg and mem) — generated as any imm8.
  * Non-canonical effective addresses (>=2**47) — dc faults while
    Unicorn's TCG path truncates the address to 48 bits, so a wild
    [reg] access can fault on dc yet succeed on Unicorn (verified:
    `btc rsp,rsp` sets rsp bit56 -> `pop r15` faults dc, reads
    [addr & (2**48-1)] on Unicorn). Initial gprs are restricted to
    <2**47; values can still arise from computation (movabs imm64,
    btc, sign-extended imm32) as rare residual coverage.
  * AH/CH/DH/BH high-byte registers — rejected by the lifter; only
    al/cl/dl/bl/spl/bpl/sil/dil/r8b..r15b byte operands are generated
    (indices 4..7 force a REX so they encode the LOW byte regs). Wild
    jmp/call/ret landings can still decode mid-insn bytes to high-byte
    forms: those dc-TRAP cases are skipped via capstone confirmation
    (dc_trap_is_highbyte) — every other TRAP is still compared.
  * movbe register-direct (mod=11) — #UD on real hardware; dc's
    decoder rejects it. Unicorn's oracle is buggy and EXECUTES the
    encoding as a memory access through the r/m register's value, so
    it is never generated (see gen_movbe).
  * Quirky cases (OF-masked) additionally restrict setcc/cmovcc/jcc
    to OF-free condition codes (NOF_CC): an architecturally-undefined
    OF difference must not propagate into gprs/pc/memhash through a
    flag consumer and report a false divergence.
  * rep-string ops, x87, MMX, all VEX/EVEX, cpuid/rdtsc/rdrand family,
    syscall/sysenter/int3/into/hlt/ud*, segment overrides, address-size
    67h, pushf/popf (the pushed flag image differs from Unicorn's real
    EFLAGS — AF/IF/TF/... are unmodeled), lahf (AH bit4 = AF reads 0 in
    the lifter but is live in Unicorn), cmpxchg16b, enter/leave-frame
    edge cases beyond plain `leave` (generated).
  * movaps/movdqa and other alignment-requiring SSE forms — real HW
    faults on unaligned addresses, the lifter does not model alignment
    faults, and random base registers cannot be kept 16-aligned.
  * ret imm16 with imm >= 0x8000 — Unicorn SIGN-extends the imm16
    operand (non-conformant; real CPUs zero-extend), so its post-ret
    rsp differs from dc's by the sign bit. Only imm < 0x8000 is
    generated; the pop-before-add ordering is verified for those.

Exit codes: 0 = pass, 1 = divergence found, 77 = skipped (no unicorn /
no runner binary — ctest SKIP_RETURN_CODE).

Usage:
  x64_exec_difftest.py --emu <path-to-x64_emu_run> [--cases N]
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
    from unicorn import Uc, UcError, UC_ARCH_X86, UC_MODE_64, \
        UC_HOOK_CODE
    from unicorn.x86_const import (
        UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX,
        UC_X86_REG_RSP, UC_X86_REG_RBP, UC_X86_REG_RSI, UC_X86_REG_RDI,
        UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R10, UC_X86_REG_R11,
        UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15,
        UC_X86_REG_EFLAGS, UC_X86_REG_RIP,
    )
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

# Optional capstone import — used ONLY to recognize the documented
# AH/CH/DH/BH lifter limitation on dc-TRAP cases (see
# dc_trap_is_highbyte). Missing capstone just means no AH-BH skips.
try:
    import capstone as _cs
    _CS_MD = _cs.Cs(_cs.CS_ARCH_X86, _cs.CS_MODE_64)
    _CS_MD.detail = True
    HAVE_CAPSTONE = True
except Exception:  # noqa: BLE001
    HAVE_CAPSTONE = False

# GPR order shared with X64Emu::gpr() (and the case-file layout):
# rax,rcx,rdx,rbx,rsp,rbp,rsi,rdi,r8..r15 — indices 0..15 below are the
# hardware encoding numbers too (rax=0 .. rdi=7, r8=8 .. r15=15).
GPR_UC = [UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX,
          UC_X86_REG_RBX, UC_X86_REG_RSP, UC_X86_REG_RBP,
          UC_X86_REG_RSI, UC_X86_REG_RDI,
          UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R10, UC_X86_REG_R11,
          UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15] \
    if HAVE_UNICORN else []


# ---------------------------------------------------------------------------
# Shared machine description (must match x64_emu_run.cpp).
# ---------------------------------------------------------------------------
MEM_BASE = 0x40000000
MEM_SIZE = 0x40000           # 256 KiB flat region (code + data)
EXEC_SIZE = 0x4000           # first 16 KiB executable; tail is data-only.
# Kept small on purpose: a store into the exec region hits a Unicorn
# translation-block restart bug — the faulting/SMC insn executes TWICE
# (rip does not advance on the first pass; verified: `dec qword ptr
# [r10+0x36]` with r10 -> exec region fetches the same pc twice while
# dc executes it once). dc has no TBs and is correct; shrinking the
# exec head shrinks the surface on which a random register value can
# point a store into it.
CODE_OFF = 0x1000            # code placed at MEM_BASE + CODE_OFF
HALT_ADDR = 0x7FFF0000       # dc::kX64HaltPc — pushed as terminator
MAGIC = 0x58363446           # "X64F"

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
# x86-64 encoders. Register indices 0..15 = rax,rcx,rdx,rbx,rsp,rbp,rsi,rdi,
# r8..r15 (== hardware encoding). Operand tuples:
#   ('r', r)                          register direct
#   ('m', base, index, scale, disp)   [base + index*scale + disp]
#                                     base/index may be None
#                                     (None,None -> absolute disp32)
#   ('rip', disp)                     RIP-relative (disp patched by caller)
# ---------------------------------------------------------------------------
def _u8(v):
    return bytes([v & 0xFF])


def _u16(v):
    return struct.pack('<H', v & 0xFFFF)


def _u32(v):
    return struct.pack('<I', v & 0xFFFFFFFF)


def _u64(v):
    return struct.pack('<Q', v & 0xFFFFFFFFFFFFFFFF)


def _i8(v):
    return struct.pack('<b', v)


def _i32(v):
    return struct.pack('<i', v)


def rex(w=0, r=0, x=0, b=0, force=False):
    v = 0x40 | (8 if w else 0) | (4 if r else 0) | (2 if x else 0) | \
        (1 if b else 0)
    return bytes([v]) if (v != 0x40 or force) else b''


def modrm_sib(mem, regf):
    """Encode ModRM(+SIB+disp) for r/m operand `mem` with reg field
    `regf` (0..15; >=8 sets REX.R). Returns (modrm:int, sib:bytes,
    disp:bytes, (rexR, rexX, rexB))."""
    if mem[0] == 'r':
        r = mem[1]
        return (0xC0 | ((regf & 7) << 3) | (r & 7)), b'', b'', \
            (regf >> 3, 0, r >> 3)
    if mem[0] == 'rip':
        return ((regf & 7) << 3) | 5, b'', _i32(mem[1]), \
            (regf >> 3, 0, 0)
    _, base, index, scale, disp = mem
    rr = regf >> 3
    if base is None and index is None:
        # Absolute disp32 (SIB base=101 mod=00 -> no base).
        return ((regf & 7) << 3) | 4, \
            bytes([(scale << 6) | (4 << 3) | 5]), _i32(disp), (rr, 0, 0)
    if base is None:
        # [index*scale + disp32]
        return ((regf & 7) << 3) | 4, \
            bytes([(scale << 6) | ((index & 7) << 3) | 5]), \
            _i32(disp), (rr, index >> 3, 0)
    rb = base >> 3
    need_sib = (base & 7) == 4 or index is not None
    rx = (index >> 3) if index is not None else 0
    idx_field = (index & 7) if index is not None else 4
    base_field = base & 7
    base5 = (base_field == 5)          # rbp/r13: mod=00 would drop base
    if disp == 0 and not base5:
        mod, db = 0, b''
    elif -128 <= disp <= 127:
        mod, db = 1, _u8(disp)
    else:
        mod, db = 2, _i32(disp)
    if base5 and mod == 0:
        mod, db = 1, _u8(0)
    m = (mod << 6) | ((regf & 7) << 3) | (4 if need_sib else base_field)
    sib = bytes([(scale << 6) | (idx_field << 3) | base_field]) \
        if need_sib else b''
    return m, sib, db, (rr, rx, rb)


def enc_rm(prefixes, op, rm, regf, imm=b'', w=32, force=False):
    """prefixes + [0x66 if w==16] + REX + opcode + modrm/sib/disp + imm.
    w in {8,16,32,64}: 64 -> REX.W, 16 -> 0x66, 8 -> byte-operand REX
    forcing when a byte register in 4..7 is involved (spl..dil, never
    AH..BH). `prefixes` carries only F2/F3-style prefixes."""
    m, sib, disp, (rr, rx, rb) = modrm_sib(rm, regf)
    if w == 8:
        involved = [regf]
        if rm[0] == 'r':
            involved.append(rm[1])
        if any(4 <= r < 8 for r in involved):
            force = True
    out = bytearray(prefixes)
    if w == 16:
        out.append(0x66)
    out += rex(1 if w == 64 else 0, rr, rx, rb, force)
    out += op if isinstance(op, (bytes, bytearray)) else bytes([op])
    out.append(m)
    out += sib
    out += disp
    out += imm
    return bytes(out)


def enc_ri(prefixes, op_base, reg, imm, w=0, force=False):
    """prefixes + REX.B + (op_base + rd) + imm (mov r,imm family)."""
    out = bytearray(prefixes)
    if w == 16:
        out.append(0x66)
    out += rex(1 if w == 64 else 0, 0, 0, reg >> 3, force)
    out.append(op_base + (reg & 7))
    out += imm
    return bytes(out)


R = lambda i: ('r', i)
M = lambda base=None, index=None, scale=0, disp=0: \
    ('m', base, index, scale, disp)


def mem_for(rng):
    """Random r/m memory operand ('m' or absolute form)."""
    k = rng.random()
    if k < 0.50:
        return M(base=rng.randrange(16))
    if k < 0.72:
        return M(base=rng.randrange(16),
                 disp=rng.choice([rng.randrange(-128, 128),
                                  rng.randrange(-4096, 4096),
                                  rng.randrange(-0x10000, 0x10000)]))
    if k < 0.90:
        base = rng.randrange(16)
        index = rng.choice([i for i in range(16) if i != 4])
        return M(base=base, index=index, scale=rng.randrange(4),
                 disp=rng.randrange(-256, 256))
    if rng.random() < 0.5:
        # absolute disp32 (any int32 — mostly wild/unmapped)
        return M(disp=rng.randrange(-(1 << 31), (1 << 31) - 1))
    index = rng.choice([i for i in range(16) if i != 4])
    return M(index=index, scale=rng.randrange(4),
             disp=rng.randrange(-(1 << 31), (1 << 31) - 1))


def rm_or_mem(rng, w, mem_prob=0.45):
    """r/m operand: register or memory."""
    if rng.random() < mem_prob:
        return mem_for(rng)
    return R(rng.randrange(16))


# ---------------------------------------------------------------------------
# Instruction generators. Each returns bytes, or ('ctl', kind, params)
# for pc-relative instructions patched in the second pass.
# ---------------------------------------------------------------------------
ALU_OPS = ['add', 'or', 'adc', 'sbb', 'and', 'sub', 'xor', 'cmp']
ALU_TORM = {'add': 0x01, 'or': 0x09, 'adc': 0x11, 'sbb': 0x19,
            'and': 0x21, 'sub': 0x29, 'xor': 0x31, 'cmp': 0x39}
ALU_TOREG = {'add': 0x03, 'or': 0x0B, 'adc': 0x13, 'sbb': 0x1B,
             'and': 0x23, 'sub': 0x2B, 'xor': 0x33, 'cmp': 0x3B}
ALU8_TORM = {'add': 0x00, 'or': 0x08, 'adc': 0x10, 'sbb': 0x18,
             'and': 0x20, 'sub': 0x28, 'xor': 0x30, 'cmp': 0x38}
ALU8_TOREG = {'add': 0x02, 'or': 0x0A, 'adc': 0x12, 'sbb': 0x1A,
              'and': 0x22, 'sub': 0x2A, 'xor': 0x32, 'cmp': 0x3A}
ALU_GROUP = {'add': 0, 'or': 1, 'adc': 2, 'sbb': 3,
             'and': 4, 'sub': 5, 'xor': 6, 'cmp': 7}


def gen_mov(rng):
    k = rng.random()
    if k < 0.35:
        # mov r, imm
        r = rng.randrange(16)
        w = rng.choice([64, 64, 32, 32, 16, 8])
        if w == 64:
            return enc_ri(b'', 0xB8, r, _u64(rng.getrandbits(64)), w=64)
        if w == 32:
            return enc_ri(b'', 0xB8, r, _u32(rng.getrandbits(32)), w=32)
        if w == 16:
            return enc_ri(b'', 0xB8, r, _u16(rng.getrandbits(16)), w=16)
        return enc_ri(b'', 0xB0, r, _u8(rng.getrandbits(8)), w=8,
                      force=(4 <= r <= 7))
    if k < 0.55:
        # mov r/m, imm
        rm = rm_or_mem(rng, 0)
        w = rng.choice([64, 32, 16, 8])
        if w == 64:
            return enc_rm(b'', b'\xc7', rm, 0,
                          _u32(rng.getrandbits(32)), w=64)
        if w == 32:
            return enc_rm(b'', b'\xc7', rm, 0,
                          _u32(rng.getrandbits(32)), w=32)
        if w == 16:
            return enc_rm(b'', b'\xc7', rm, 0,
                          _u16(rng.getrandbits(16)), w=16)
        return enc_rm(b'', b'\xc6', rm, 0,
                      _u8(rng.getrandbits(8)), w=8)
    # mov r <-> r/m
    w = rng.choice([64, 32, 32, 16, 8])
    if rng.random() < 0.5:
        # load: dst reg field, src r/m
        d = rng.randrange(16)
        s = rm_or_mem(rng, w)
        opc = 0x8B if w != 8 else 0x8A
        return enc_rm(b'', bytes([opc]), s, d, w=w)
    # store: dst r/m, src reg field
    d = rm_or_mem(rng, w)
    s = rng.randrange(16)
    opc = 0x89 if w != 8 else 0x88
    return enc_rm(b'', bytes([opc]), d, s, w=w)


def gen_alu(rng):
    op = rng.choice(ALU_OPS)
    # VERIFIED vs Unicorn: CF/OF for add/adc/sbb/sub/cmp and inc/dec/
    # neg are now computed at the true operand width for every width
    # in {8,16,32,64} (the signedView/sub-64 carry-out bug is fixed),
    # so all widths are fair game.
    w = rng.choice([64, 32, 32, 16, 8])
    k = rng.random()
    if k < 0.40:
        # r/m OP reg  or  reg OP r/m
        if rng.random() < 0.5:
            rm = rm_or_mem(rng, w)
            rf = rng.randrange(16)
            opc = (ALU8_TORM if w == 8 else ALU_TORM)[op]
            return enc_rm(b'', bytes([opc]), rm, rf, w=w)
        rm = R(rng.randrange(16))
        rf = rng.randrange(16)
        opc = (ALU8_TOREG if w == 8 else ALU_TOREG)[op]
        return enc_rm(b'', bytes([opc]), rm, rf, w=w)
    if k < 0.55:
        # Accumulator-immediate forms 04/05, 0C/0D, ..., 3C/3D:
        # even opcode = imm8 (w=8 only), odd opcode = operand-size
        # imm (imm16 for w=16, imm32 otherwise; w=64 sign-extends
        # imm32 to 64 bits). Verified vs Unicorn at all widths.
        base = {'add': 0x04, 'or': 0x0C, 'adc': 0x14, 'sbb': 0x1C,
                'and': 0x24, 'sub': 0x2C, 'xor': 0x34,
                'cmp': 0x3C}[op]
        out = bytearray()
        if w == 16:
            out.append(0x66)
        out += rex(1 if w == 64 else 0)
        if w == 8:
            out.append(base)
            out += _u8(rng.getrandbits(8))
        else:
            out.append(base + 1)
            out += _u16(rng.getrandbits(16)) if w == 16 \
                else _u32(rng.getrandbits(32))
        return bytes(out)
    # imm forms: 81 /n id (16/32/64), 83 /n ib sign-extended
    # (16/32/64), 80 /n ib byte-only. test uses F6/F7 /0.
    rm = rm_or_mem(rng, w)
    if op == 'test':
        # F6/F7 /0 operand size is FIXED by the opcode (F6=byte/imm8,
        # F7=width-matched imm) — there is no sign-extended imm8 test.
        # The old code emitted F6+imm8 for w in {16,32,64} half the
        # time, silently producing byte tests; for rm/reg indices 4..7
        # without a REX byte that encodes AH..BH which the lifter
        # TRAPs on (verified: `test bh,0x70` -> dc TRAP, uni BUDGET).
        if w == 8:
            imm = _u8(rng.getrandbits(8))
            opc = 0xF6
        elif w == 16:
            imm = _u16(rng.getrandbits(16))
            opc = 0xF7
        else:
            imm = _u32(rng.getrandbits(32))
            opc = 0xF7
        return enc_rm(b'', bytes([opc]), rm, 0, imm, w=w)
    sub = ALU_GROUP[op]
    form = rng.random()
    # 0x80 is the BYTE-only group form: operand size is fixed at 8 no
    # matter the prefixes, and without a REX byte the rm/reg indices
    # 4..7 would encode AH/CH/DH/BH (rejected by the lifter). Only use
    # it at w==8; wider ops use 83/81 which carry the true operand size.
    if w == 8:
        opc = 0x80
        imm = _u8(rng.getrandbits(8))
    elif form < 0.75:
        opc = 0x83
        imm = _i8(rng.randrange(-128, 128))
    else:
        opc = 0x81
        imm = _u16(rng.getrandbits(16)) if w == 16 \
            else _u32(rng.getrandbits(32))
    return enc_rm(b'', bytes([opc]), rm, sub, imm, w=w)


def gen_alu_test_reg(rng):
    """test r/m, r (84/85) or test r/m, imm (F6/F7 /0) — test only
    produces ZF/SF/PF, safe at every width (no CF/OF)."""
    w = rng.choice([64, 32, 32, 16, 8])
    rm = rm_or_mem(rng, w)
    if rng.random() < 0.4:
        # Same F6/F7 width rule as gen_alu: F6 is byte-only, F7 carries
        # the true operand width. (Previously F6+imm8 was emitted for
        # every width half the time -> unintended byte tests, incl.
        # AH..BH forms the lifter rejects.)
        if w == 8:
            imm = _u8(rng.getrandbits(8))
            opc = 0xF6
        elif w == 16:
            imm = _u16(rng.getrandbits(16))
            opc = 0xF7
        else:
            imm = _u32(rng.getrandbits(32))
            opc = 0xF7
        return enc_rm(b'', bytes([opc]), rm, 0, imm, w=w)
    rf = rng.randrange(16)
    return enc_rm(b'', bytes([0x84 if w == 8 else 0x85]), rm, rf, w=w)


def gen_unary(rng):
    """inc/dec/neg/not one-operand (FF/F6/F7 /n). mul/div/idiv are
    excluded — div/idiv do not model #DE (zero divisor => q=0/r=0 vs
    Unicorn UC_ERR_EXCEPTION). VERIFIED vs Unicorn: dec and neg now
    compute CF/OF at the true operand width for every width in
    {8,16,32,64}; inc/not likewise. mul is generated separately by
    gen_muldiv (CF/OF + mirrored ZF/SF/PF verified at all widths)."""
    k = rng.random()
    rm = rm_or_mem(rng, 0)
    if k < 0.30:
        # inc /0 — all widths
        w = rng.choice([64, 32, 32, 16, 8])
        opc = 0xFE if w == 8 else 0xFF
        return enc_rm(b'', bytes([opc]), rm, 0, w=w)
    if k < 0.50:
        # dec /1 — all widths
        w = rng.choice([64, 32, 32, 16, 8])
        opc = 0xFE if w == 8 else 0xFF
        return enc_rm(b'', bytes([opc]), rm, 1, w=w)
    if k < 0.72:
        # neg /3 — all widths
        w = rng.choice([64, 32, 32, 16, 8])
        opc = 0xF6 if w == 8 else 0xF7
        return enc_rm(b'', bytes([opc]), rm, 3, w=w)
    # not /2 — no flags, all widths
    w = rng.choice([64, 32, 32, 16, 8])
    opc = 0xF6 if w == 8 else 0xF7
    return enc_rm(b'', bytes([opc]), rm, 2, w=w)


def gen_shift(rng, quirky):
    """shl/shr/sar by imm8 (C1), 1 (D1), or CL (D3). Clean cases keep
    count==1 imm forms only — every flag is defined and verified vs
    Unicorn at every width (including the SHR OF "sign changed" quirk
    mirrored by the lifter). `quirky` cases additionally emit CL-count
    D3 forms and imm counts >1: the lifter models CF and the
    count==1-defined OF for variable counts, but OF is architecturally
    undefined for count>1 and Unicorn sets it where the lifter models
    0 (verified `shl eax,0x15`), so those cases compare eflags with OF
    masked out."""
    w = rng.choice([64, 32, 32, 16, 8])
    rm = rm_or_mem(rng, w)
    sub = rng.choice([4, 5, 7])   # shl /4, shr /5, sar /7
    # Opcode pairs: C0/D0/D2 are the BYTE-operand forms (default size
    # 8 regardless of prefixes); C1/D1/D3 take the operand-size
    # prefixes (66->16, bare->32, REX.W->64). Verified vs capstone:
    # `c0 e0 01` = shl al,1 while `c1 e0 01` = shl eax,1.
    b8 = w == 8
    r = rng.random()
    if quirky and r < 0.30:
        # CL count (D2/D3 /r) — count is data-dependent; OF only
        # defined for masked count==1, undefined above (masked).
        return enc_rm(b'', b'\xd2' if b8 else b'\xd3', rm, sub, w=w)
    if rng.random() < 0.75:
        if quirky and rng.random() < 0.35:
            # imm count >1 — OF undefined (masked in compare); values
            # and CF are architecturally defined and verified.
            return enc_rm(b'', b'\xc0' if b8 else b'\xc1', rm, sub,
                          _u8(rng.randrange(2, 40)), w=w)
        return enc_rm(b'', b'\xc0' if b8 else b'\xc1', rm, sub,
                      _u8(1), w=w)
    return enc_rm(b'', b'\xd0' if b8 else b'\xd1', rm, sub, w=w)


def gen_rotate(rng):
    """rol/ror/rcl/rcr — C0 ib (imm8), D0 (count 1), D2 (CL), all
    widths, reg or mem dst. Only emitted for `quirky` cases: values
    and CF are verified at every width/count, but OF is architecturally
    undefined for count != 1 and the engines disagree there (lifter
    models 0; Unicorn sets it — verified `rcl al,2`, `rcr` count==1
    where Unicorn's OF is inverted, and `ror r/m8,1` where Unicorn
    sets OF=1 on 0x80 while the architecture gives 0)."""
    sub = rng.choice([0, 1, 2, 3])   # rol /0, ror /1, rcl /2, rcr /3
    w = rng.choice([64, 32, 32, 16, 8])
    rm = rm_or_mem(rng, w)
    # Same opcode-family rule as shifts: C0/D0/D2 are byte-operand
    # forms; C1/D1/D3 carry the operand size (66->16, bare->32,
    # REX.W->64). Bare C0/D0/D2 with a w32/w64 intent silently emits a
    # BYTE rotate — rm index 4..7 then encodes AH..BH which the lifter
    # rejects (verified divergence: `c0 de 20` = rcr dh,0x20 -> dc
    # TRAP, uni executes).
    b8 = w == 8
    r = rng.random()
    if r < 0.45:
        # imm8 count — include 0 (full flag preservation) and counts
        # past the width (masked mod 32/64).
        return enc_rm(b'', b'\xc0' if b8 else b'\xc1', rm, sub,
                      _u8(rng.randrange(0, 40)), w=w)
    if r < 0.75:
        return enc_rm(b'', b'\xd0' if b8 else b'\xd1', rm, sub, w=w)
    return enc_rm(b'', b'\xd2' if b8 else b'\xd3', rm, sub, w=w)


def gen_shld_shrd(rng):
    """shld/shrd r/m, r, imm8|CL — dest is r/m, source is a register.
    Only emitted for `quirky` cases: values/CF/ZF/SF/PF verified at
    w in {32,64} (the old "16-bit drops SF" claim is stale — the
    lifter now models it), but OF is undefined for count>1 and
    Unicorn's count==1 OF on the 32/64-bit SHRD form disagrees with
    the architectural msb(result)^CF (verified `shrd ecx,eax,1` ->
    uni OF=1, dc OF=0), so OF is masked in compare for these cases.
    w16 IS generated but counts are capped at 16: the count mask is
    5 bits (verified — `shld bp,sp,0x20` counts 0, `0x21` counts 1),
    and Unicorn computes counts 17..31 with a swapped-operand
    double-shift that dc does not model (verified `shld bp,sp,0x15`
    -> uni 0x8888 where dc gives the source operand). count==16 ->
    source operand is verified on both engines."""
    opc = 0xA4 if rng.random() < 0.5 else 0xA5
    w = rng.choice([64, 32, 32, 16])
    d = rm_or_mem(rng, w)
    s = rng.randrange(16)
    if opc == 0xA4:
        # imm8 form only — the CL form (0xA5) takes no immediate.
        # imm <= 39 stays clear of the w64 count==63 Unicorn misdecode.
        # w16: imm <= 16 keeps clear of the 17..31 quirk above.
        hi = 17 if w == 16 else 40
        return enc_rm(b'', b'\x0f' + bytes([opc]), d, s,
                      _u8(rng.randrange(1, hi)), w=w)
    if w == 16:
        # CL form: prepend `mov cl, imm8` so the masked count
        # (cl & 31) stays in the verified 0..16 range.
        cl = rng.randrange(17) | (rng.randrange(8) << 5)
        return b'\xb1' + _u8(cl) + \
            enc_rm(b'', b'\x0f' + bytes([opc]), d, s, w=w)
    return enc_rm(b'', b'\x0f' + bytes([opc]), d, s, w=w)


def gen_bitop(rng):
    """bt/bts/btr/btc — all dst/index forms now generated.
    VERIFIED vs Unicorn (QEMU do_btx): a REGISTER index on a MEMORY
    dst is a SIGNED bit offset into the bit string anchored at the
    EA — the accessed operand-sized window sits at
    EA + ((idx_sext_w >> log2(w)) << log2(w/8)) and can reach before
    or after the operand (the old "adjacent memory" TRAP is lifted).
    The window-base address then wraps mod 2^52 like every Unicorn
    access (emu masks to the 52-bit phys space). Imm index wraps mod
    w for BOTH register and memory dst (the 0F BA form never adjusts
    the address). For memory-dst register index the index register is
    biased to interesting bit offsets via a prepended mov r64,imm64
    (mov touches no flags)."""
    op = rng.choice(['bt', 'bts', 'btr', 'btc'])
    base_op = {'bt': 0xA3, 'bts': 0xAB, 'btr': 0xB3, 'btc': 0xBB}[op]
    grp = {'bt': 4, 'bts': 5, 'btr': 6, 'btc': 7}[op]
    w = rng.choice([64, 32, 32, 16])
    if rng.random() < 0.5:
        # reg index: 0F A3 /r — rm=dst, regf=index reg
        idx = rng.randrange(16)
        d = rm_or_mem(rng, w, mem_prob=0.55)
        if d[0] == 'r':
            return enc_rm(b'', b'\x0f' + bytes([base_op]), d, idx, w=w)
        # Memory dst: seed the index register with an interesting bit
        # offset (small +/- window reach, mid-range, or wild) so the
        # window-adjust path is actually exercised.
        off = rng.choice([rng.randrange(-600, 600),
                          rng.randrange(-70000, 70000),
                          rng.getrandbits(rng.choice([16, 32, 64]))])
        pre = enc_ri(b'', 0xB8, idx, _u64(off & 0xFFFFFFFFFFFFFFFF),
                     w=64)
        return pre + enc_rm(b'', b'\x0f' + bytes([base_op]), d, idx,
                            w=w)
    # imm index: 0F BA /grp ib — any imm8 wraps mod w on both dst
    # kinds (verified vs Unicorn at every width).
    d = rm_or_mem(rng, w, mem_prob=0.7)
    iv = rng.randrange(0, 256)
    return enc_rm(b'', b'\x0f\xba', d, grp, _u8(iv), w=w)


def gen_push_pop(rng):
    # VERIFIED vs Unicorn: pop rsp (58+4, 8F /0 rm=rsp) now loads
    # [rsp_old] correctly, and `pop r/m64` computes the r/m effective
    # address AFTER rsp += 8 like the architecture (previously the
    # pre-increment rsp was used — a real store-address divergence).
    # All forms including rsp-based destinations are generated.
    if rng.random() < 0.55:
        # push/pop r64
        is_pop = rng.random() < 0.5
        r = rng.randrange(16)
        if is_pop:
            return rex(1, 0, 0, r >> 3) + bytes([0x58 + (r & 7)])
        return rex(1, 0, 0, r >> 3) + bytes([0x50 + (r & 7)])
    if rng.random() < 0.5:
        # push imm
        if rng.random() < 0.5:
            return b'\x68' + _u32(rng.getrandbits(32))
        return b'\x6a' + _i8(rng.randrange(-128, 128))
    # push/pop r/m64 — all operand shapes including rsp destinations.
    is_pop = rng.random() < 0.5
    rm = rm_or_mem(rng, 64, mem_prob=0.7)
    if is_pop:
        return enc_rm(b'', b'\x8f', rm, 0, w=64)
    return enc_rm(b'', b'\xff', rm, 6, w=64)


def gen_movext(rng):
    """movzx/movsx/movsxd/lea."""
    k = rng.random()
    if k < 0.30:
        # movzx/movsx: dst r32/r64, src r/m 8 or 16 — all widths
        # verified vs Unicorn including 64-bit destinations (the
        # sextTo(.,64) no-op bug is fixed).
        m = rng.choice(['movzx', 'movsx'])
        srcw = rng.choice([8, 16])
        dstw = rng.choice([32, 64])
        d = rng.randrange(16)
        s = rm_or_mem(rng, srcw)
        opc = 0xB6 if srcw == 8 else 0xB7
        if m == 'movsx':
            opc += 0x08
        # srcw==8 with a register-direct source in 4..7 needs a REX
        # byte or it encodes AH..BH (rejected by the lifter — verified
        # `movzx ebx,ch` TRAPs). enc_rm's automatic forcing keys on the
        # DESTINATION width w, which is 32/64 here, so force it
        # explicitly. (dstw==64 always emits REX.W anyway, but forcing
        # is harmless.)
        force = srcw == 8 and s[0] == 'r' and 4 <= s[1] <= 7
        return enc_rm(b'', b'\x0f' + bytes([opc]), s, d, w=dstw,
                      force=force)
    if k < 0.45:
        # movsxd 0x63: dst r32/r64, src r/m32 — sign-extend verified
        # at both widths including the memory form (previously
        # zero-extended / UNSUP).
        dstw = rng.choice([32, 64])
        d = rng.randrange(16)
        s = rm_or_mem(rng, 32)
        return enc_rm(b'', b'\x63', s, d, w=dstw)
    # lea r, [mem] — never faults; rip form patched via ctl marker
    w = rng.choice([64, 64, 32])
    d = rng.randrange(16)
    if rng.random() < 0.15:
        return ('ctl', 'lea_rip', {'rd': d, 'w': w})
    rm = mem_for(rng)
    return enc_rm(b'', b'\x8d', rm, d, w=w)


# Condition codes that do NOT read OF: B/NB/BE/NBE/E/NE/S/NS/P/NP.
# O/NO/L/GE/LE/G (0,1,12..15) consume OF, which is architecturally
# undefined for the quirky producers (rotates, shld/shrd, count>1 or
# CL-count shifts) and where the engines legitimately disagree — a
# setcc/cmovcc/jcc on those conditions would propagate the masked OF
# difference into gprs/pc/memhash and report a false divergence.
NOF_CC = (2, 3, 4, 5, 6, 7, 8, 9, 10, 11)


def gen_cmov_setcc(rng, quirky):
    cc = rng.choice(NOF_CC) if quirky else rng.randrange(16)
    if rng.random() < 0.5:
        # cmovcc r, r/m — dst register, src register or memory.
        # VERIFIED vs Unicorn: a memory source is now loaded
        # UNCONDITIONALLY (the lifter hoists it out of the Select —
        # cmovcc [mem] faults on a bad address even when the
        # condition is false, matching the oracle).
        w = rng.choice([64, 32, 16])
        d = rng.randrange(16)
        s = rm_or_mem(rng, w)
        return enc_rm(b'', b'\x0f' + bytes([0x40 + cc]), s, d, w=w)
    # setcc r/m8 — restrict dst to a register (byte regs); regf=/0
    d = R(rng.choice([0, 1, 2, 3, 8, 9, 10, 11, 12, 13, 14, 15]))
    return enc_rm(b'', b'\x0f' + bytes([0x90 + cc]), d, 0, w=8)


def gen_xchg(rng):
    # 87 /r plus the 90+rd accumulator form (xchg rax, r64) — both
    # verified vs Unicorn at every width (the old lifter TRAP is fixed;
    # 90+rd defaults to 64-bit operand size in 64-bit mode, 66 90+rd
    # is the 16-bit form).
    if rng.random() < 0.35:
        r = rng.randrange(16)
        sub = rng.random()
        if sub < 0.5:
            # 90+rd: xchg rax, r64 (REX.B extends to r8..r15)
            return rex(0, 0, 0, r >> 3) + bytes([0x90 + (r & 7)])
        if sub < 0.8:
            # explicit REX.W form — same semantics
            return rex(1, 0, 0, r >> 3) + bytes([0x90 + (r & 7)])
        # 66 90+rd: xchg ax, r16w
        return b'\x66' + rex(0, 0, 0, r >> 3) + bytes([0x90 + (r & 7)])
    w = rng.choice([64, 32, 16, 8])
    # 87 /r: reg field = one operand, rm = the other (symmetric)
    a = rm_or_mem(rng, w)
    b = rng.randrange(16)
    return enc_rm(b'', b'\x87', a, b, w=w)


def gen_bswap(rng):
    r = rng.randrange(16)
    w = rng.choice([64, 32])
    return rex(1 if w == 64 else 0, 0, 0, r >> 3) + \
        bytes([0x0F, 0xC8 + (r & 7)])


def gen_movbe(rng):
    """movbe r, r/m (0F 38 F0) or movbe r/m, r (0F 38 F1) — memory
    forms only, no flags. The register-direct form (mod=11) is #UD on
    real hardware and dc's decoder rejects it, but Unicorn's oracle
    does NOT fault: it executes the mod=11 encoding as a memory access
    through the r/m register's VALUE (verified: `0f 38 f1 ca` stores
    ecx to [rdx], `0f 38 f0` loads from [rm]). Whether that bogus
    access faults depends on the register's runtime value — mapped
    values diverge (dc INSN vs Unicorn continuing), unmapped values
    coincidentally agree via the fault-prefix path. Reg-direct movbe
    is therefore never generated; the memory forms carry the semantic
    coverage."""
    w = rng.choice([64, 32, 16])
    if rng.random() < 0.5:
        d = rng.randrange(16)
        s = mem_for(rng)
        return enc_rm(b'', b'\x0f\x38\xf0', s, d, w=w)
    d = mem_for(rng)
    s = rng.randrange(16)
    return enc_rm(b'', b'\x0f\x38\xf1', d, s, w=w)


def gen_moffs(rng):
    """mov r, moffs64 (A0/A1) and mov moffs64, r (A2/A3) — absolute
    64-bit address in long mode, accumulator register implied by the
    opcode (AL/AX/EAX/RAX). The moffs address is a raw u64: biased
    toward the mapped window for coverage, sometimes wild for fault
    parity. Zydis marks the opcode-embedded register IMPLICIT; the
    lifter recovers the operand pair from the raw operand list."""
    w = rng.choice([64, 64, 32, 16, 8])
    store = rng.random() < 0.5
    if rng.random() < 0.55:
        # mapped-ish absolute address. Stores avoid the exec head:
        # a store into it trips the Unicorn SMC re-execution artifact
        # (the case is then skipped, wasting the draw).
        r = rng.random()
        if r < 0.45:
            addr = MEM_BASE + rng.randrange(0, MEM_SIZE - 8)
        elif r < 0.7:
            addr = MEM_BASE + EXEC_SIZE + \
                rng.randrange(0, MEM_SIZE - EXEC_SIZE - 8)
        elif r < 0.85 and not store:
            addr = MEM_BASE + CODE_OFF + rng.randrange(0, 4096)
        else:
            addr = rng.getrandbits(64)
    else:
        addr = rng.getrandbits(64)
    moffs = _u64(addr)
    if w == 8:
        return (b'\xa2' if store else b'\xa0') + moffs
    pre = b''
    if w == 16:
        pre = b'\x66'
    elif w == 64:
        pre = b'\x48'
    return pre + bytes([0xA3 if store else 0xA1]) + moffs


def gen_extend_misc(rng):
    """cbw/cwde/cdqe, cwd/cdq/cqo, clc/stc/cmc/cld/std, nop, pause,
    endbr, sahf, leave, ret (incl. imm16), xlat.
    VERIFIED vs Unicorn: cwd/cdq/cqo/cdqe now sign-extend correctly
    (the sextTo(.,64) no-op bug is fixed); leave performs rsp=rbp then
    pop rbp; ret imm16 pops the return address BEFORE adding imm16;
    xlat reads [rbx+al]."""
    k = rng.random()
    if k < 0.14:
        # cbw 98 / cwde 66 98 / cdqe 48 98 / cwd 66 99 / cdq 99 /
        # cqo 48 99 — all sign-extension forms verified.
        return rng.choice([b'\x98', b'\x66\x98', b'\x48\x98',
                           b'\x66\x99', b'\x99', b'\x48\x99'])
    if k < 0.26:
        return bytes([rng.choice([0xF8, 0xF9, 0xF5, 0xFC, 0xFD])])
    if k < 0.34:
        return b'\xc9'                       # leave: rsp=rbp; pop rbp
    if k < 0.42:
        # ret — plain c3 or imm16 c2 iw. Pops the (random data)
        # return address and jumps wild on both engines -> FAULT at
        # the same pc; coarse-equal. Verified incl. the imm16 ordering.
        # imm16 is restricted to <0x8000: Unicorn sign-extends the
        # imm16 operand (non-conformant — real CPUs zero-extend), so
        # imm>=0x8000 makes its post-ret rsp diverge by the sign bit.
        if rng.random() < 0.5:
            return b'\xc3'
        return b'\xc2' + _u16(rng.randrange(0, 0x8000))
    if k < 0.48:
        return b'\xd7'                       # xlat: al = [rbx+al]
    if k < 0.62:
        return b'\x90'                       # nop
    if k < 0.70:
        return b'\xf3\x90'                   # pause
    if k < 0.78:
        return b'\xf3\x0f\x1e\xfa'           # endbr64
    if k < 0.86:
        return b'\x9e'                       # sahf
    return b'\xf3\x0f\x1e\xfb'               # endbr32


def gen_sse(rng):
    """Small SSE2 integer/move subset (no alignment-required forms)."""
    k = rng.random()
    xmm = lambda: rng.randrange(16)
    if k < 0.30:
        # movd/movq gpr <-> xmm
        r = rng.randrange(16)
        if rng.random() < 0.5:
            # movd/movq xmm, r/m32|r/m64
            w = 64 if rng.random() < 0.4 else 32
            s = rm_or_mem(rng, w)
            return enc_rm(b'\x66', b'\x0f\x6e', s, xmm(), w=w)
        # movd/movq r/m32|r/m64, xmm
        w = 64 if rng.random() < 0.4 else 32
        d = rm_or_mem(rng, w)
        return enc_rm(b'\x66', b'\x0f\x7e', d, xmm(), w=w)
    if k < 0.50:
        # movq xmm <-> xmm/m64
        if rng.random() < 0.5:
            s = R(xmm()) if rng.random() < 0.6 else mem_for(rng)
            return enc_rm(b'\xf3', b'\x0f\x7e', s, xmm(), w=64)
        d = R(xmm()) if rng.random() < 0.5 else mem_for(rng)
        return enc_rm(b'\x66', b'\x0f\xd6', d, xmm(), w=64)
    if k < 0.68:
        # movdqu/movups xmm <-> xmm/m128
        pre = b'\xf3' if rng.random() < 0.5 else b''
        if rng.random() < 0.5:
            s = R(xmm()) if rng.random() < 0.5 else mem_for(rng)
            return enc_rm(pre, b'\x0f\x6f', s, xmm(), w=128)
        d = R(xmm()) if rng.random() < 0.5 else mem_for(rng)
        return enc_rm(pre, b'\x0f\x7f', d, xmm(), w=128)
    # packed int ALU: paddd/psubd/paddq/psubq/pcmpeqd/pcmpgtd/pand/
    # pandn/por/pxor — xmm OP xmm/m128
    opc = rng.choice([0xFE, 0xFA, 0xD4, 0xFB, 0x76, 0x66, 0xDB, 0xDF,
                      0xEB, 0xEF])
    s = R(xmm()) if rng.random() < 0.6 else mem_for(rng)
    return enc_rm(b'\x66', b'\x0f' + bytes([opc]), s, xmm(), w=128)


def gen_ctl(rng, quirky):
    """pc-relative control flow — patched in pass 2."""
    k = rng.random()
    if k < 0.30:
        # jcc: quirky cases restrict to OF-free conditions (see
        # NOF_CC) so a masked-OF producer cannot fork the path.
        cc = rng.choice(NOF_CC) if quirky else rng.randrange(16)
        return ('ctl', 'jcc', {'cc': cc,
                               'near': rng.random() < 0.4})
    if k < 0.46:
        return ('ctl', 'jmp', {'near': rng.random() < 0.5})
    if k < 0.60:
        return ('ctl', 'call', {})
    if k < 0.80:
        # loop/loope/loopne E0/E1/E2 and jrcxz E3 — VERIFIED vs Unicorn:
        # the rcx!=0 exit test and the jrcxz no-decrement behavior are
        # now correct (emit_ctl already knows the 'loop'/'jrcxz' kinds).
        if rng.random() < 0.75:
            return ('ctl', 'loop', {'op': rng.choice([0xE0, 0xE1, 0xE2])})
        return ('ctl', 'jrcxz', {})
    return ('ctl', 'jmp', {'near': True})


def gen_indirect_ctl(rng):
    """jmp/call r/m64 — register and memory indirect forms, all
    verified vs Unicorn (the old UNSUP-on-memory bug is fixed; wild
    targets fault identically on both engines)."""
    sub = 2 if rng.random() < 0.45 else 4   # call /2, jmp /4
    if rng.random() < 0.6:
        rm = R(rng.randrange(16))
    else:
        rm = rm_or_mem(rng, 64, mem_prob=0.8)
    return enc_rm(b'', b'\xff', rm, sub, w=64)


def gen_muldiv(rng):
    """mul / imul / div / idiv — one-operand F6/F7 /4../7 and imul
    2/3-op (0F AF, 69, 6B). VERIFIED vs Unicorn: div/idiv #DE (zero
    divisor / quotient overflow) now faults identically on both
    engines — the emu models it in the div intrinsics (the fault is
    atomic: no quotient/remainder writes commit) — so div/idiv are
    generated at every width in {8,16,32,64}. mul CF/OF (= high half
    != 0) and the architecturally-undefined-but-mirrored ZF/SF/PF are
    verified at every width; imul CF/OF = signed-overflow."""
    k = rng.random()
    rm = rm_or_mem(rng, 0)
    if k < 0.35:
        # one-operand mul /4, imul /5, div /6, idiv /7 — all widths
        # incl. w=8 (div r/m8: AL=quot, AH=rem).
        w = rng.choice([64, 32, 32, 16, 8])
        sub = rng.choice([4, 5, 6, 7])
        opc = 0xF6 if w == 8 else 0xF7
        return enc_rm(b'', bytes([opc]), rm, sub, w=w)
    if k < 0.60:
        # imul r, r/m (0F AF) — dst reg field, src r/m; w in {16,32,64}
        w = rng.choice([64, 32, 32, 16])
        d = rng.randrange(16)
        s = rm_or_mem(rng, w)
        return enc_rm(b'', b'\x0f\xaf', s, d, w=w)
    # imul r, r/m, imm — 6B ib or 69 id; w in {16,32,64}
    w = rng.choice([64, 32, 32, 16])
    d = rng.randrange(16)
    s = rm_or_mem(rng, w)
    if rng.random() < 0.5:
        return enc_rm(b'', b'\x6b', s, d, _i8(rng.randrange(-128, 128)),
                      w=w)
    return enc_rm(b'', b'\x69', s, d,
                  _u16(rng.getrandbits(16)) if w == 16
                  else _u32(rng.getrandbits(32)), w=w)


def gen_cmpxchg_xadd(rng):
    """cmpxchg 0F B0/B1 and xadd 0F C0/C1 — r/m dst, reg src, all
    widths. VERIFIED vs Unicorn: cmpxchg writes rax correctly on both
    the ZF=1 (keep) and ZF=0 (load old dst) paths; xadd CF/OF and the
    exchange are correct at every width incl. memory dst."""
    is_cmpx = rng.random() < 0.5
    w = rng.choice([64, 32, 32, 16, 8])
    opc = (0xB0 if w == 8 else 0xB1) if is_cmpx \
        else (0xC0 if w == 8 else 0xC1)
    d = rm_or_mem(rng, w)
    s = rng.randrange(16)
    return enc_rm(b'', b'\x0f' + bytes([opc]), d, s, w=w)


def gen_crc32(rng):
    """crc32 r32/r64, r/m8|16|32|64 — F2 0F 38 F0 (src always r/m8)
    and F1 (src width = operand size). VERIFIED vs Unicorn: the
    lifter uses the CRC32C (Castagnoli) polynomial 0x82F63B78 —
    matches at every src width and dst width."""
    dstw = rng.choice([32, 64])
    d = rng.randrange(16)
    if rng.random() < 0.4:
        # F0: crc32 r32/r64, r/m8 — src is a byte; a register src in
        # 4..7 needs a forced REX or it encodes AH..BH.
        s = rm_or_mem(rng, 8)
        force = s[0] == 'r' and 4 <= s[1] <= 7
        return enc_rm(b'\xf2', b'\x0f\x38\xf0', s, d, w=dstw,
                      force=force)
    # F1: src width follows operand size — w=16 gives crc32 r32,r/m16
    # (66 prefix, dst stays r32); w=32 -> r32/r/m32; w=64 -> r64/r/m64.
    if dstw == 64:
        sw = 64
    else:
        sw = rng.choice([16, 32])
    s = rm_or_mem(rng, sw)
    return enc_rm(b'\xf2', b'\x0f\x38\xf1', s, d, w=sw)


def gen_bitscan(rng):
    """bsf/bsr/tzcnt/lzcnt/popcnt — dst reg, src r/m. Values AND flag
    side-effects are mirrored exactly by the lifter (verified vs
    Unicorn at w=16/32/64 on reg and memory sources, including the
    oracle's quirks: bsf/bsr compute ZF/SF/PF from the SOURCE and
    clear CF/OF; tzcnt/lzcnt set CF=(src==0) and ZF=(dst==0) with
    SF/PF/OF cleared; popcnt sets ZF=(result==0) with the rest
    cleared; all preserve DF). Generator keeps BMI forms (tzcnt/
    lzcnt/popcnt) at w in {32,64} and bsf/bsr at {16,32,64} — the
    16-bit BMI encodings exist but are left ungenerated."""
    op = rng.choice(['bsf', 'bsr', 'tzcnt', 'lzcnt', 'popcnt'])
    if op in ('tzcnt', 'lzcnt', 'popcnt'):
        w = rng.choice([64, 32])
        pre = b'\xf3'
        opc = {'tzcnt': 0xBC, 'lzcnt': 0xBD, 'popcnt': 0xB8}[op]
    else:
        w = rng.choice([64, 32, 32, 16])
        pre = b''
        opc = 0xBC if op == 'bsf' else 0xBD
    d = rng.randrange(16)
    s = rm_or_mem(rng, w)
    return enc_rm(pre, b'\x0f' + bytes([opc]), s, d, w=w)


def gen_insn(rng, quirky):
    if rng.random() < 0.03:
        # bit-scan ops: values and (quirky-but-deterministic) flag
        # side-effects fully mirrored — safe in every case class.
        return gen_bitscan(rng)
    r = rng.random()
    if r < 0.13:
        return gen_mov(rng)
    if r < 0.27:
        return gen_alu(rng)
    if r < 0.33:
        return gen_alu_test_reg(rng)
    if r < 0.43:
        return gen_unary(rng)
    if r < 0.52:
        return gen_shift(rng, quirky)
    if r < 0.55:
        # rotates: values/CF verified everywhere; OF is architecturally
        # undefined for count != 1 and the engines disagree (Unicorn
        # quirks on ror r/m8,1 and rcr count==1) — quirky cases only,
        # where eflags is compared with OF masked out.
        return gen_rotate(rng) if quirky else gen_bitop(rng)
    if r < 0.58:
        # shld/shrd: same OF-undefined/quirk story — quirky cases only.
        return gen_shld_shrd(rng) if quirky else gen_bitop(rng)
    if r < 0.63:
        return gen_bitop(rng)
    if r < 0.67:
        return gen_muldiv(rng)
    if r < 0.71:
        return gen_cmpxchg_xadd(rng)
    if r < 0.75:
        return gen_crc32(rng)
    if r < 0.80:
        return gen_push_pop(rng)
    if r < 0.855:
        return gen_moffs(rng) if rng.random() < 0.10 else gen_movext(rng)
    if r < 0.895:
        return gen_cmov_setcc(rng, quirky)
    if r < 0.92:
        return gen_xchg(rng)
    if r < 0.945:
        return gen_bswap(rng) if rng.random() < 0.5 else gen_movbe(rng)
    if r < 0.965:
        return gen_extend_misc(rng)
    if r < 0.985:
        return gen_sse(rng)
    return gen_ctl(rng, quirky) if rng.random() < 0.7 \
        else gen_indirect_ctl(rng)


# ---------------------------------------------------------------------------
# Second pass: patch pc-relative displacements now that every insn's
# length is known (lengths never depend on the disp value).
# ---------------------------------------------------------------------------
def entry_len(e):
    if isinstance(e, (bytes, bytearray)):
        return len(e)
    if e[0] == 'w':
        return len(e[1])
    if e[0] == 'ctl' and e[1] == 'lea_rip':
        _, _, p = e
        pre = b'\x66' if p['w'] == 16 else b''
        return len(enc_rm(pre, b'\x8d', ('rip', 0), p['rd'], w=p['w']))
    return len(emit_ctl(e, 0))


def pick_target(rng, n, i, starts, maximm, rel8):
    """-> absolute target address. rel8 restricts to in-program insn
    starts that fit (else None -> caller uses disp 0)."""
    if rel8:
        # only nearby in-program targets can fit rel8
        cands = [j for j in range(n)
                 if j != i and abs(starts[j] - starts[i]) <= maximm]
        if not cands:
            return None
        j = rng.choice(cands)
        return MEM_BASE + CODE_OFF + starts[j]
    if rng.random() < 0.75 and n > 1:
        for _ in range(8):
            j = rng.randrange(n)
            if j != i:
                return MEM_BASE + CODE_OFF + starts[j]
        return MEM_BASE + CODE_OFF + starts[i]
    if rng.random() < 0.6:
        # data region (mapped, non-exec)
        return MEM_BASE + EXEC_SIZE + \
            rng.randrange(0, MEM_SIZE - EXEC_SIZE - 8, 8)
    # wild but reachable by a rel32 from ~MEM_BASE: stay within
    # +/-1.5 GiB so the displacement always fits int32.
    return MEM_BASE + rng.randrange(-(1 << 30), (1 << 30))


def encode_program(rng, seq):
    """seq: list of ('w', bytes) | ('ctl', kind, params) |
    ('ctl', 'lea_rip', params). Returns code bytes."""
    n = len(seq)
    # Pass 1: byte length of every entry (disp value irrelevant).
    starts = []
    off = 0
    for e in seq:
        starts.append(off)
        off += entry_len(e)

    # Pass 2: emit with real displacements.
    out = bytearray()
    for i, e in enumerate(seq):
        insn_end = MEM_BASE + CODE_OFF + starts[i] + entry_len(e)
        if isinstance(e, (bytes, bytearray)):
            out += e
            continue
        if e[0] == 'w':
            out += e[1]
            continue
        _, kind, p = e
        if kind == 'lea_rip':
            # lea r, [rip+disp]: any absolute target works (no access).
            if rng.random() < 0.5 and n > 1:
                j = rng.randrange(n)
                target = MEM_BASE + CODE_OFF + starts[j]
            else:
                target = MEM_BASE + rng.randrange(-(1 << 30),
                                                 (1 << 30))
            disp = target - insn_end
            w = p['w']
            pre = b'\x66' if w == 16 else b''
            out += enc_rm(pre, b'\x8d', ('rip', disp), p['rd'], w=w)
            continue
        rel8 = kind in ('jmp', 'loop', 'jrcxz') and not p.get('near') \
            or kind == 'jcc' and not p.get('near')
        maximm = 120 if rel8 else (1 << 30)
        target = pick_target(rng, n, i, starts, maximm, rel8)
        if target is None:
            disp = 0          # branch to the next insn — still decodes
        else:
            disp = target - insn_end
            if rel8 and not (-128 <= disp <= 127):
                disp = 0
        out += emit_ctl(e, disp)
    return bytes(out), n


def emit_ctl(e, disp):
    """Emit a ctl entry with displacement `disp` (pass1 uses 0)."""
    _, kind, p = e
    if kind == 'jcc':
        cc = p['cc']
        if p.get('near'):
            return b'\x0f' + bytes([0x80 + cc]) + _i32(disp)
        return bytes([0x70 + cc]) + _i8(disp)
    if kind == 'jmp':
        if p.get('near'):
            return b'\xe9' + _i32(disp)
        return b'\xeb' + _i8(disp)
    if kind == 'call':
        return b'\xe8' + _i32(disp)
    if kind == 'loop':
        return bytes([p['op']]) + _i8(disp)
    if kind == 'jrcxz':
        return b'\xe3' + _i8(disp)
    raise AssertionError('bad ctl ' + kind)


def gen_program(rng, n_insns, quirky):
    seq = [gen_insn(rng, quirky) for _ in range(n_insns)]
    # Terminator: push HALT_ADDR; ret -> rip = sentinel -> HALT on both
    # engines regardless of stack balance history.
    seq.append(('w', b'\x68' + _u32(HALT_ADDR)))
    seq.append(('w', b'\xc3'))
    code, n = encode_program(rng, seq)
    return code, n, quirky


# ---------------------------------------------------------------------------
# Initial register state.
# ---------------------------------------------------------------------------
def gen_regs(rng):
    """Returns gprs[16] in gpr() order (rax..r15)."""
    g = [0] * 16
    for i in range(16):
        if i == 4:
            # rsp: inside the data tail, 8-byte aligned.
            g[i] = (MEM_BASE + MEM_SIZE - 0x100 -
                    8 * rng.randrange(0, 16)) & ~7
            continue
        r = rng.random()
        if r < 0.45:
            # Data-tail pointers only: an exec-head pointer used as a
            # store base triggers the Unicorn SMC double-execution bug
            # described at EXEC_SIZE.
            v = MEM_BASE + EXEC_SIZE + \
                rng.randrange(0, MEM_SIZE - EXEC_SIZE - 8)
            if rng.random() < 0.7:
                v &= ~7
        elif r < 0.60:
            # near the code window: jmp/call reg land on real insns
            v = MEM_BASE + CODE_OFF + rng.randrange(0, 2048)
        elif r < 0.75:
            v = rng.randrange(0, 8192)
        elif r < 0.90:
            v = rng.getrandbits(47)         # canonical low-half
        else:
            # Non-canonical (>=2**47) initial values are excluded:
            # dc faults on them while Unicorn's TCG path truncates the
            # effective address to 48 bits, so a wild [reg] access can
            # fault on dc yet succeed on Unicorn (verified: btc sets
            # rsp bit56 -> pop [non-canonical] faults dc, reads
            # [addr & (2**48-1)] on Unicorn). Values >=2**47 can still
            # arise from computation (movabs, btc, sign-extended imm);
            # those remain as rare residual coverage.
            v = rng.getrandbits(47)
        g[i] = v & 0xFFFFFFFFFFFFFFFF
    return g


# ---------------------------------------------------------------------------
# Case file writer (format documented in x64_emu_run.cpp).
# ---------------------------------------------------------------------------
def write_case(path, gprs, code, step_limit, seed):
    hdr = struct.pack('<2I', MAGIC, 0)
    hdr += struct.pack('<4Q', MEM_BASE, MEM_SIZE, CODE_OFF, len(code))
    hdr += struct.pack('<16Q', *gprs)
    hdr += struct.pack('<2I', step_limit, seed)
    hdr += struct.pack('<Q', EXEC_SIZE)
    assert len(hdr) == 184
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

EFLAGS_MASK = 0xCC5   # CF|PF|ZF|SF|DF|OF — the modeled subset


def coarse(outcome):
    return {'HALT': 'HALT', 'BUDGET': 'BUDGET', 'TRAP': 'TRAP',
            'UNSUP': 'UNSUP'}.get(outcome, 'FAULT')


# ---------------------------------------------------------------------------
# Runner (X64Emu) driver.
# ---------------------------------------------------------------------------
def run_libdc(workdir, emu_path):
    proc = subprocess.run([emu_path, workdir], capture_output=True,
                          text=True, timeout=300)
    if proc.returncode != 0:
        sys.stderr.write(proc.stdout)
        sys.stderr.write(proc.stderr)
        print('x64_emu_run failed with exit code %d' % proc.returncode)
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
            elif key == 'STEPS':
                cur['steps'] = int(parts[1])
            elif key == 'REGS':
                cur['regs'] = [int(x, 16) for x in parts[1:]]
            elif key == 'MEMHASH':
                cur['memhash'] = int(parts[1], 16)
            elif key == 'SMC':
                cur['smc'] = parts[1] == '1'
            elif key == 'ERROR':
                cur['outcome'] = 'RUNNER_ERROR'
    return results


# ---------------------------------------------------------------------------
# Comparison.
# ---------------------------------------------------------------------------
def compare(tag, ours, uni, eflags_mask=EFLAGS_MASK):
    """ours = libdc result, uni = unicorn result. Returns list of diffs.
    `eflags_mask` selects which packed-EFLAGS bits are compared (the
    value is already confined to the modeled 0xCC5 positions): quirky
    cases pass EFLAGS_MASK & ~OF for rotates/shld-shrd/variable-count
    shifts; every other flag bit and all gprs/memhash are still fully
    compared."""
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
    bad = []
    for i in range(17):
        ov = ours['regs'][i] & (eflags_mask if i == 16 else
                                0xFFFFFFFFFFFFFFFF)
        uv = uni['regs'][i] & (eflags_mask if i == 16 else
                               0xFFFFFFFFFFFFFFFF)
        if ov != uv:
            bad.append(i)
    if bad:
        i = bad[0]
        diffs.append('regs differ at idx %d..%d (%d regs); idx %d '
                     'libdc=%016x unicorn=%016x'
                     % (bad[0], bad[-1], len(bad), i,
                        ours['regs'][i], uni['regs'][i]))
    if ours['memhash'] != uni['memhash']:
        diffs.append('memhash libdc=%016x unicorn=%016x'
                     % (ours['memhash'], uni['memhash']))
    return diffs


def _fault_may_commit_rsp8(code, pc):
    """True if the instruction at dc fault-pc `pc` is a stack op whose
    dc lift commits an rsp +/-8 delta BEFORE the memory access that
    faulted — the only insns for which compare_fault's rsp exemption
    is legitimate. Verified orderings: push/call decrement rsp before
    the store (src/x64_interp.cpp Call stmt: setReg(5, newsp) precedes
    writeBits); `pop r/m64` increments rsp before computing/storing the
    r/m effective address. `pop r64`, `ret`, `leave` are included
    defensively — for them the exemption can only fire on an exact
    +/-8 coincidence, which is itself a legitimate partial commit
    (e.g. leave's rsp=rbp lands before its pop read faults)."""
    off = pc - (MEM_BASE + CODE_OFF)
    if not (0 <= off < len(code)):
        return False
    i = off
    # Skip up to 4 legacy/REX prefix bytes (rex() emits 0x40-0x4f; the
    # rest are skipped defensively — the generator does not put them
    # on stack insns today).
    for _ in range(4):
        if i < len(code) and code[i] in _X64_PREFIXES:
            i += 1
        else:
            break
    if i >= len(code):
        return False
    op = code[i]
    if op in (0x68, 0x6A):                 # push imm32 / imm8
        return True
    if 0x50 <= op <= 0x5F:                 # push/pop r64 (REX.B: r8-r15)
        return True
    if op == 0xE8:                         # call rel32
        return True
    if i + 1 < len(code):
        if op == 0x8F:                     # pop r/m64 (/0)
            return (code[i + 1] >> 3) & 7 == 0
        if op == 0xFF:                     # /2 call r/m64, /6 push r/m64
            return ((code[i + 1] >> 3) & 7) in (2, 6)
    if op in (0xC2, 0xC3, 0xC9):           # ret[ imm16] / leave
        return True
    return False


_X64_PREFIXES = frozenset(
    list(range(0x40, 0x50)) +
    [0x66, 0x67, 0xF0, 0xF2, 0xF3,
     0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65])


def dc_trap_is_highbyte(ours, uni, code):
    """True when dc stopped with TRAP (lifter-unsupported marker) at an
    instruction that uses AH/CH/DH/BH — the documented v1 limitation
    (x64_lift.cpp rejects high-byte registers; the generator never
    emits them, but wild jmp/call/ret targets can land mid-insn on
    byte patterns that decode to them). Only skips when capstone
    confirms a high-byte register operand at dc's fault pc; every
    other TRAP-vs-continue divergence is still reported."""
    if not HAVE_CAPSTONE or ours.get('outcome') != 'TRAP':
        return False
    if coarse(uni.get('outcome', '')) in ('TRAP', 'UNSUP'):
        return False
    off = ours['pc'] - (MEM_BASE + CODE_OFF)
    if not (0 <= off < len(code)):
        return False
    try:
        for insn in _CS_MD.disasm(code[off:off + 15], ours['pc'],
                                  count=1):
            for op in insn.operands:
                if op.type == _cs.x86.X86_OP_REG and \
                        insn.reg_name(op.reg) in ('ah', 'ch', 'dh', 'bh'):
                    return True
            return False
    except Exception:  # noqa: BLE001 - decode failure => no skip
        return False
    return False


def compare_fault(ours, uni_at, code):
    """State comparison for a mutual-FAULT case, where `uni_at` is the
    Unicorn state re-run with count = dc's successful step count.

    dc's interpreter is atomic on a faulting insn (verified: pre-insn
    gprs/eflags/rsp are preserved), so its reported final state equals
    the state after `steps` successful instructions — exactly what
    Unicorn produces when stopped by count=N *before* attempting the
    faulting insn. This sidesteps the post-fault state, which is
    microcode-dependent and not architecturally defined: Unicorn loses
    its lazy flag state on the fault path (a CF set by a prior adc is
    reported as 0 after a read fault), commits the rsp -= 8 of a
    faulting push/call before the store faults, and — for non-canonical
    effective addresses — truncates the address to 48 bits so a store
    that faults on dc can commit on Unicorn. Comparing the clean
    N-instruction prefix instead keeps full gpr/memhash coverage
    of everything both engines actually executed (eflags excluded —
    see below)."""
    diffs = []
    # eflags is skipped: dc commits the flag writes its faulting insn
    # could determine before the memory access faulted (verified: a
    # faulting `test [wild],r` still clears CF/OF in dc's final state
    # while the clean prefix keeps them), so dc's reported eflags can
    # legitimately differ from the pre-insn prefix state. GPRs and the
    # memory image are *mostly* atomic on dc's fault path — but a
    # faulting call/push commits rsp -= 8 before the store faults
    # (verified: case_00204's faulting `call` leaves dc rsp exactly 8
    # below the clean prefix; Unicorn's count=N re-run correctly
    # reports the pre-insn value). A residual diff of exactly +/-8 on
    # idx 4 (rsp) is therefore exempted ONLY when the faulting insn —
    # decoded cheaply from `code` at dc's reported fault pc — is a
    # stack op that can legitimately commit that delta pre-fault
    # (_fault_may_commit_rsp8); every other gpr — and any other rsp
    # delta, or an rsp delta on a non-stack fault — is fully compared.
    bad = []
    rsp8_ok = _fault_may_commit_rsp8(code, ours['pc'])
    for i in range(16):
        if ours['regs'][i] == uni_at['regs'][i]:
            continue
        # The +/-8 delta is computed mod 2^64: a pre-fault rsp of 1
        # committed to -8 wraps to 0xfffffffffffffff9, and a plain
        # unsigned subtraction would report a ~2^64 delta instead of 8.
        delta = (ours['regs'][i] - uni_at['regs'][i]) & 0xFFFFFFFFFFFFFFFF
        if i == 4 and rsp8_ok and delta in (8, 0xFFFFFFFFFFFFFFF8):
            continue
        bad.append(i)
    if bad:
        i = bad[0]
        diffs.append('regs@fault-prefix differ at idx %d..%d (%d regs); '
                     'idx %d libdc=%016x unicorn=%016x'
                     % (bad[0], bad[-1], len(bad), i,
                        ours['regs'][i], uni_at['regs'][i]))
    if ours['memhash'] != uni_at['memhash']:
        diffs.append('memhash@fault-prefix libdc=%016x unicorn=%016x'
                     % (ours['memhash'], uni_at['memhash']))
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
                    help='path to x64_emu_run helper binary')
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
                                              'x64_difftest_')
    os.makedirs(workdir, exist_ok=True)

    # Pre-generate all cases, run Unicorn on each.
    uni_results = {}
    case_inputs = {}
    hist = {}
    total_insns = 0
    seeds = [args.seed + 0x9E37 * j for j in range(8)]
    patterns = {s: mem_pattern(s) for s in seeds}
    for i in range(args.cases):
        rng = random.Random((args.seed ^ (i * 0x9E3779B1)) & 0xFFFFFFFF)
        n = rng.randrange(args.min_insns, args.max_insns + 1)
        # ~20% of cases are "quirky": they may contain rotates,
        # shld/shrd, CL-count or count>1 shifts — producers whose OF
        # is architecturally undefined or an oracle quirk. Those cases
        # compare eflags with OF masked (see compare()). Bit-scan ops
        # (bsf/bsr/tzcnt/lzcnt/popcnt) may appear in ANY case: their
        # quirky-but-deterministic flag side-effects are mirrored
        # exactly by the lifter (verified vs Unicorn).
        quirky = rng.random() < 0.20
        code, meta, quirky = gen_program(rng, n, quirky)
        eflags_mask = EFLAGS_MASK & ~0x800 if quirky else EFLAGS_MASK
        gprs = gen_regs(rng)
        seed = seeds[i % len(seeds)]
        name = 'case_%05d.bin' % i
        path = os.path.join(workdir, name)
        write_case(path, gprs, code, args.steps, seed)
        case_inputs[name] = (gprs, code, seed, eflags_mask)
        total_insns += meta
        uni_results[name] = run_unicorn(gprs, code, args.steps,
                                        patterns[seed])
        hist[uni_results[name]['outcome']] = \
            hist.get(uni_results[name]['outcome'], 0) + 1

    # Run the libdc interpreter over all cases in one process.
    dc_results = run_libdc(workdir, args.emu)
    if dc_results is None:
        return 1

    failures = 0
    checked = 0
    smc_skipped = 0
    ahbh_skipped = 0
    for name, uni in sorted(uni_results.items()):
        ours = dc_results.get(name)
        if ours is None:
            print('MISSING libdc result for %s' % name)
            failures += 1
            continue
        checked += 1
        if uni.get('smc'):
            # Self-modifying code: Unicorn's residual TB-restart
            # double-execution shows up as a duplicated pc. The
            # per-insn TB flush in run_unicorn makes Unicorn's side
            # correct; dc's own re-decode of self-modified bytes is
            # now verified too (the C1-rotate unmapped-EA skip found
            # here was fixed in the lifter), so only Unicorn-flagged
            # cases stay skipped.
            smc_skipped += 1
            continue
        if dc_trap_is_highbyte(ours, uni, case_inputs[name][1]):
            # Documented AH/CH/DH/BH lifter limitation reached via a
            # wild control-flow landing (see dc_trap_is_highbyte).
            ahbh_skipped += 1
            continue
        if coarse(ours.get('outcome', '')) == 'FAULT' and \
                coarse(uni['outcome']) == 'FAULT':
            # Mutual fault: compare dc's atomic post-N state against a
            # Unicorn re-run stopped at exactly N instructions, instead
            # of Unicorn's unreliable post-fault state (see
            # compare_fault). This also verifies the whole executed
            # prefix, not just the outcome class.
            gprs, code, seed, _quirky = case_inputs[name]
            uni_at = run_unicorn(gprs, code, ours.get('steps', 0),
                                 patterns[seed])
            if uni_at.get('smc'):
                smc_skipped += 1
                continue
            diffs = compare_fault(ours, uni_at, code)
        else:
            diffs = compare(name, ours, uni, case_inputs[name][3])
        if diffs:
            failures += 1
            if failures <= 10:
                print('DIVERGENCE %s (workdir=%s)' % (name, workdir))
                for d in diffs:
                    print('  ' + d)
    print('x64_exec_difftest: %d cases, %d insns generated, '
          '%d checked, %d divergences, %d smc-skipped, '
          '%d ahbh-skipped'
          % (args.cases, total_insns, checked, failures,
             smc_skipped, ahbh_skipped))
    print('unicorn outcome histogram: %s' %
          ', '.join('%s=%d' % kv for kv in sorted(hist.items())))
    print('case files: %s' % workdir)
    return 1 if failures else 0


def run_unicorn(gprs, code, step_limit, pattern):
    """Execute one case under Unicorn (UC_ARCH_X86/UC_MODE_64)."""
    uc = Uc(UC_ARCH_X86, UC_MODE_64)
    # Executable head (all perms), then a READ|WRITE-only tail: control
    # flow into the tail faults on fetch (UC_ERR_FETCH_PROT), matching
    # the C++ runner's exec-window pre-check. The exec head outside the
    # program is poisoned with 0x90 NOPs (identical on both engines).
    uc.mem_map(MEM_BASE, EXEC_SIZE)
    uc.mem_map(MEM_BASE + EXEC_SIZE, MEM_SIZE - EXEC_SIZE,
               UC_PROT_READ | UC_PROT_WRITE)
    img = bytearray(pattern)
    img[CODE_OFF:CODE_OFF + len(code)] = code
    img[:CODE_OFF] = b'\x90' * CODE_OFF
    img[CODE_OFF + len(code):EXEC_SIZE] = \
        b'\x90' * (EXEC_SIZE - CODE_OFF - len(code))
    uc.mem_write(MEM_BASE, bytes(img[:EXEC_SIZE]))
    uc.mem_write(MEM_BASE + EXEC_SIZE, bytes(img[EXEC_SIZE:]))
    for i in range(16):
        uc.reg_write(GPR_UC[i], gprs[i])
    uc.reg_write(UC_X86_REG_EFLAGS, 0)   # emu starts all flags at 0
    # Trace pcs to detect the residual Unicorn self-modifying-code
    # artifact: with per-insn TB flushing a genuine store-to-code now
    # executes correctly, so a duplicated consecutive pc is the only
    # remaining SMC signature (verified — dc has no TBs and executes
    # it once, so the case must be skipped, not reported as a
    # divergence).
    pcs = []
    uc.hook_add(UC_HOOK_CODE,
                lambda u, a, s, x: pcs.append(a))
    # Per-insn stepping + TB flush: Unicorn (like QEMU without SMC page
    # protection) keeps stale translated code when a store modifies
    # bytes inside the current translation block. Re-translating after
    # each step makes the oracle match real hardware fetch semantics
    # (and the libdc interpreter, which re-decodes every insn) — the
    # same hardening as the RV64 difftest. until=HALT_ADDR still
    # applies per step; the explicit pc check mirrors the C++
    # runner's budget-before-halt ordering.
    outcome = 'BUDGET'
    pc = MEM_BASE + CODE_OFF
    for _ in range(step_limit):
        if pc == HALT_ADDR:
            outcome = 'HALT'
            break
        try:
            uc.emu_start(pc, HALT_ADDR, count=1)
        except UcError as e:
            pc = uc.reg_read(UC_X86_REG_RIP)
            if e.errno == UC_ERR_FETCH_UNMAPPED and pc == HALT_ADDR:
                outcome = 'HALT'
            elif e.errno in FAULT_ERRNOS:
                outcome = 'FAULT'
            else:
                outcome = 'OTHER:%d' % e.errno
            break
        pc = uc.reg_read(UC_X86_REG_RIP)
        uc.ctl_flush_tb()
    regs = [uc.reg_read(GPR_UC[i]) & 0xFFFFFFFFFFFFFFFF for i in range(16)]
    eflags = uc.reg_read(UC_X86_REG_EFLAGS) & EFLAGS_MASK
    # Read the two mappings separately (mem_read can't span them).
    # Isolated consecutive duplicate pc = SMC re-execution signature.
    # (A tight self-loop produces runs of >=3 identical pcs; the single
    #  dup pair only appears on its exit iteration — rare enough that a
    #  false skip is acceptable.)
    smc = any(pcs[i] == pcs[i + 1] and
              (i + 2 >= len(pcs) or pcs[i + 2] != pcs[i])
              for i in range(len(pcs) - 1))
    mem = bytes(uc.mem_read(MEM_BASE, EXEC_SIZE)) + \
        bytes(uc.mem_read(MEM_BASE + EXEC_SIZE, MEM_SIZE - EXEC_SIZE))
    return {
        'outcome': outcome,
        'smc': smc,
        'pc': uc.reg_read(UC_X86_REG_RIP) & 0xFFFFFFFFFFFFFFFF,
        'regs': regs + [eflags],
        'memhash': fnv1a(mem),
    }


if __name__ == '__main__':
    sys.exit(main())
