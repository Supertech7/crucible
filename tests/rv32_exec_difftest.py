#!/usr/bin/env python3
"""RV32 execution differential test: libdc interpreter vs Unicorn Engine.

Generates random RV32IMC instruction sequences (restricted to the subset
both engines implement identically: no bitmanip/FP/CSR/A-atomics/
wfi-sfence — Unicorn's RV32 lacks them or disagrees on the hints), lays
them out as a flat memory image, and compares the final
machine state produced by:

  (a) Unicorn Engine (UC_ARCH_RISCV / UC_MODE_RISCV32) — the external
      semantic oracle (QEMU-derived), and
  (b) the libdc RV32 interpreter (src/interp.cpp stepInsn), driven by the
      tests/rv32_emu_run helper binary built from tests/rv32_emu_run.cpp.

Compared state: coarse outcome class (HALT / BUDGET / TRAP / FAULT), pc,
all 32 GPRs, and an FNV-1a hash of the whole memory region (so store
behavior is covered too). Fixed seeds keep runs reproducible; the work
directory with all case files is preserved for repro.

Exit codes: 0 = pass, 1 = divergence found, 77 = skipped (no unicorn /
no runner binary — ctest SKIP_RETURN_CODE).

Usage:
  rv32_exec_difftest.py --emu <path-to-rv32_emu_run> [--cases N]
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
    from unicorn import Uc, UcError, UC_ARCH_RISCV, UC_MODE_RISCV32
    from unicorn.riscv_const import UC_RISCV_REG_PC, UC_RISCV_REG_X0
    UC_ERR_FETCH_UNMAPPED = _uc.UC_ERR_FETCH_UNMAPPED
    UC_ERR_FETCH_UNALIGNED = _uc.UC_ERR_FETCH_UNALIGNED
    UC_ERR_READ_UNMAPPED = _uc.UC_ERR_READ_UNMAPPED
    UC_ERR_WRITE_UNMAPPED = _uc.UC_ERR_WRITE_UNMAPPED
    UC_ERR_READ_UNALIGNED = _uc.UC_ERR_READ_UNALIGNED
    UC_ERR_WRITE_UNALIGNED = _uc.UC_ERR_WRITE_UNALIGNED
    UC_ERR_READ_PROT = _uc.UC_ERR_READ_PROT
    UC_ERR_WRITE_PROT = _uc.UC_ERR_WRITE_PROT
    UC_ERR_INSN_INVALID = _uc.UC_ERR_INSN_INVALID
    UC_ERR_EXCEPTION = _uc.UC_ERR_EXCEPTION
    UC_ERR_FETCH_PROT = _uc.UC_ERR_FETCH_PROT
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

# ---------------------------------------------------------------------------
# Shared machine description (must match rv32_emu_run.cpp).
# ---------------------------------------------------------------------------
MEM_BASE = 0x10000000
MEM_SIZE = 0x20000          # 128 KiB flat region (code + data)
EXEC_SIZE = 0x8000           # first 32 KiB executable; tail is data-only
CODE_OFF = 0x1000           # code placed at MEM_BASE + CODE_OFF
HALT_ADDR = 0x7FFF0000      # dc::kEmuHalt — ra init; both sides terminate
MAGIC = 0x52564631          # "RVF1"

GOLDEN = 0x9E3779B9


def fmix(h):
    h &= 0xFFFFFFFF
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & 0xFFFFFFFF
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & 0xFFFFFFFF
    h ^= h >> 16
    return h


def fill_word(seed, i):
    return fmix((seed + (i * GOLDEN)) & 0xFFFFFFFF)


def mem_pattern(seed):
    """MEM_SIZE bytes of deterministic fill (must match the C++ runner)."""
    n = MEM_SIZE // 4
    return b"".join(struct.pack("<I", fill_word(seed, i)) for i in range(n))


def fnv1a(data):
    h = 14695981039346656037
    for b in data:
        h ^= b
        h = (h * 1099511628211) & 0xFFFFFFFFFFFFFFFF
    return h


# ---------------------------------------------------------------------------
# 32-bit RV32 encoders (fields per the spec; verified against probes).
# ---------------------------------------------------------------------------
def R(f7, f3, rs2, rs1, rd, op):
    return ((f7 & 0x7F) << 25) | ((rs2 & 31) << 20) | ((rs1 & 31) << 15) | \
        ((f3 & 7) << 12) | ((rd & 31) << 7) | op


def I(imm, f3, rs1, rd, op):
    return (((imm & 0xFFF) << 20) | ((rs1 & 31) << 15) | ((f3 & 7) << 12) |
            ((rd & 31) << 7) | op)


def S(imm, f3, rs2, rs1, op):
    u = imm & 0xFFF
    return (((u >> 5) << 25) | ((rs2 & 31) << 20) | ((rs1 & 31) << 15) |
            ((f3 & 7) << 12) | ((u & 31) << 7) | op)


def B(imm, f3, rs2, rs1):
    u = imm & 0x1FFF
    return ((((u >> 12) & 1) << 31) | (((u >> 5) & 0x3F) << 25) |
            ((rs2 & 31) << 20) | ((rs1 & 31) << 15) | ((f3 & 7) << 12) |
            (((u >> 1) & 0xF) << 8) | (((u >> 11) & 1) << 7) | 0x63)


def U(imm, rd, op):
    return ((imm & 0xFFFFF000) | ((rd & 31) << 7) | op)


def J(imm, rd):
    u = imm & 0x1FFFFF
    return ((((u >> 20) & 1) << 31) | (((u >> 1) & 0x3FF) << 21) |
            (((u >> 11) & 1) << 20) | (((u >> 12) & 0xFF) << 12) |
            ((rd & 31) << 7) | 0x6F)


# ---------------------------------------------------------------------------
# RV32C halfword encoders — exact inverses of src/interp.cpp
# expandCompressed (quadrant maps verified against that decode).
# Prime registers are x8..x15 (3-bit fields); imm choices keep every
# encoding inside the architecturally-valid subset Unicorn also accepts.
# ---------------------------------------------------------------------------
def c_addi4spn(rdp, imm):
    # imm = nzuimm, multiple of 4, 4..1020 -> addi x(8+rdp), sp, imm
    u = imm
    return (((u >> 4) & 3) << 11) | (((u >> 6) & 0xF) << 7) | \
        (((u >> 2) & 1) << 6) | (((u >> 3) & 1) << 5) | ((rdp & 7) << 2)


def c_lw(rdp, rs1p, imm):
    # imm bits {2..6}, multiple of 4 -> lw x(8+rdp), imm(x(8+rs1p))
    return ((2 << 13) | (((imm >> 3) & 7) << 10) | ((rs1p & 7) << 7) |
            (((imm >> 2) & 1) << 6) | (((imm >> 6) & 1) << 5) |
            ((rdp & 7) << 2))


def c_sw(rs2p, rs1p, imm):
    return ((6 << 13) | (((imm >> 3) & 7) << 10) | ((rs1p & 7) << 7) |
            (((imm >> 2) & 1) << 6) | (((imm >> 6) & 1) << 5) |
            ((rs2p & 7) << 2))


def _c_imm6(imm):
    # sext6 immediate -> (h12, h[6:2]) layout used by c.addi/c.li/c.andi
    return (((imm >> 5) & 1) << 12, imm & 31)


def c_addi(rd, imm):
    # imm in [-32,31]; rd==0 is a HINT (any imm), rd!=0 requires imm!=0
    b12, lo = _c_imm6(imm)
    return ((0 << 13) | b12 | ((rd & 31) << 7) | (lo << 2) | 1)


def c_li(rd, imm):
    b12, lo = _c_imm6(imm)
    return ((2 << 13) | b12 | ((rd & 31) << 7) | (lo << 2) | 1)


def c_jal(imm):
    u = imm & 0xFFF
    return ((1 << 13) | (((u >> 11) & 1) << 12) | (((u >> 4) & 1) << 11) |
            (((u >> 8) & 3) << 9) | (((u >> 10) & 1) << 8) |
            (((u >> 6) & 1) << 7) | (((u >> 7) & 1) << 6) |
            (((u >> 1) & 7) << 3) | (((u >> 5) & 1) << 2) | 1)


def c_lui(rd, k):
    # rd in {1,3..31}; k = nzimm[5:0] in [-32,31]\{0} -> lui rd, k<<12
    k &= 0x3F
    return ((3 << 13) | (((k >> 5) & 1) << 12) | ((rd & 31) << 7) |
            (((k >> 4) & 1) << 6) | (((k >> 3) & 1) << 5) |
            (((k >> 1) & 3) << 3) | ((k & 1) << 2) | 1)


def c_addi16sp(imm):
    # imm multiple of 16, nonzero, in [-512,496] -> addi sp, sp, imm
    u = imm & 0x3FF
    return ((3 << 13) | (2 << 7) | (((u >> 9) & 1) << 12) |
            (((u >> 4) & 1) << 6) | (((u >> 6) & 1) << 5) |
            (((u >> 7) & 3) << 3) | (((u >> 5) & 1) << 2) | 1)


def c_srli(rdp, sh):
    return ((4 << 13) | ((rdp & 7) << 7) | ((sh & 31) << 2) | 1)


def c_srai(rdp, sh):
    return ((4 << 13) | (1 << 10) | ((rdp & 7) << 7) | ((sh & 31) << 2) | 1)


def c_andi(rdp, imm):
    b12, lo = _c_imm6(imm)
    return ((4 << 13) | (2 << 10) | b12 | ((rdp & 7) << 7) | (lo << 2) | 1)


def c_logic(rdp, rs2p, sel):
    # sel: 0=sub 1=xor 2=or 3=and
    return ((4 << 13) | (3 << 10) | (sel << 5) | ((rdp & 7) << 7) |
            ((rs2p & 7) << 2) | 1)


def c_j(imm):
    u = imm & 0xFFF
    return ((5 << 13) | (((u >> 11) & 1) << 12) | (((u >> 4) & 1) << 11) |
            (((u >> 8) & 3) << 9) | (((u >> 10) & 1) << 8) |
            (((u >> 6) & 1) << 7) | (((u >> 7) & 1) << 6) |
            (((u >> 1) & 7) << 3) | (((u >> 5) & 1) << 2) | 1)


def c_branch(rsp, imm, kind):
    # kind: 0=c.beqz 1=c.bnez ; imm signed 9-bit even
    u = imm & 0x1FF
    return (((6 + kind) << 13) | (((u >> 8) & 1) << 12) |
            (((u >> 5) & 3) << 10) | (((u >> 3) & 3) << 5) |
            (((u >> 1) & 3) << 3) | (((u >> 7) & 1) << 2) |
            ((rsp & 7) << 7) | 1)


def c_slli(rd, sh):
    return ((0 << 13) | ((rd & 31) << 7) | ((sh & 31) << 2) | 2)


def c_lwsp(rd, imm):
    # imm bits {2..7}, multiple of 4 -> lw rd, imm(sp)
    return ((2 << 13) | (((imm >> 5) & 1) << 12) | ((rd & 31) << 7) |
            (((imm >> 2) & 7) << 4) | (((imm >> 6) & 3) << 2) | 2)


def c_jr(rs1):
    return ((4 << 13) | ((rs1 & 31) << 7) | 2)


def c_mv(rd, rs2):
    return ((4 << 13) | ((rd & 31) << 7) | ((rs2 & 31) << 2) | 2)


def c_jalr(rs1):
    return ((4 << 13) | (1 << 12) | ((rs1 & 31) << 7) | 2)


def c_add(rd, rs2):
    return ((4 << 13) | (1 << 12) | ((rd & 31) << 7) | ((rs2 & 31) << 2) | 2)


def c_swsp(rs2, imm):
    # imm bits {2..7}, multiple of 4 -> sw rs2, imm(sp)
    return ((6 << 13) | (((imm >> 2) & 0xF) << 9) | (((imm >> 6) & 3) << 7) |
            ((rs2 & 31) << 2) | 2)


C_NOP = 0x0001  # c.addi x0, 0


# ---------------------------------------------------------------------------
# Random program generator. Entries are either pre-encoded bytes
# ('w', word) / ('h', halfword) or patchable control transfers
# ('ctl', size, kind, params) whose pc-relative immediate is filled in a
# second pass once instruction offsets are known.
# ---------------------------------------------------------------------------
def rr(rng):
    return rng.randrange(32)


def rp(rng):
    return rng.randrange(8)  # prime reg x8..x15


def gen_compressed(rng):
    form = rng.randrange(26)
    if form == 0:   # c.addi4spn
        return ('h', c_addi4spn(rp(rng), 4 * rng.randrange(1, 256)))
    if form == 1:   # c.lw
        return ('h', c_lw(rp(rng), rp(rng), 4 * rng.randrange(0, 32)))
    if form == 2:   # c.sw
        return ('h', c_sw(rp(rng), rp(rng), 4 * rng.randrange(0, 32)))
    if form == 3:   # c.addi
        rd = rr(rng)
        imm = rng.randrange(-32, 32)
        if rd != 0 and imm == 0:
            imm = 1
        return ('h', c_addi(rd, imm))
    if form == 4:   # c.jal (ctl)
        return ('ctl', 2, 'cj', {'jal': True})
    if form == 5:   # c.li
        return ('h', c_li(rng.randrange(1, 32), rng.randrange(-32, 32)))
    if form == 6:   # c.lui
        k = rng.choice([k for k in range(-32, 32) if k != 0])
        rd = rng.choice([r for r in range(1, 32) if r != 2])
        return ('h', c_lui(rd, k))
    if form == 7:   # c.addi16sp
        n = rng.choice([n for n in range(-32, 32) if n != 0])
        return ('h', c_addi16sp(16 * n))
    if form == 8:   # c.srli
        return ('h', c_srli(rp(rng), rng.randrange(1, 32)))
    if form == 9:   # c.srai
        return ('h', c_srai(rp(rng), rng.randrange(1, 32)))
    if form == 10:  # c.andi
        return ('h', c_andi(rp(rng), rng.randrange(-32, 32)))
    if form <= 13:  # c.sub/xor/or/and
        return ('h', c_logic(rp(rng), rp(rng), form - 11))
    if form == 14:  # c.j (ctl)
        return ('ctl', 2, 'cj', {'jal': False})
    if form == 15:  # c.beqz (ctl)
        return ('ctl', 2, 'cb', {'kind': 0, 'rs1p': rp(rng)})
    if form == 16:  # c.bnez (ctl)
        return ('ctl', 2, 'cb', {'kind': 1, 'rs1p': rp(rng)})
    if form == 17:  # c.slli
        return ('h', c_slli(rng.randrange(1, 32), rng.randrange(1, 32)))
    if form == 18:  # c.lwsp
        return ('h', c_lwsp(rng.randrange(1, 32), 4 * rng.randrange(0, 64)))
    if form == 19:  # c.jr
        return ('h', c_jr(rng.randrange(1, 32)))
    if form == 20:  # c.mv
        return ('h', c_mv(rng.randrange(1, 32), rng.randrange(1, 32)))
    if form == 21:  # c.jalr
        return ('h', c_jalr(rng.randrange(1, 32)))
    if form == 22:  # c.add
        return ('h', c_add(rng.randrange(1, 32), rng.randrange(1, 32)))
    if form == 23:  # c.swsp
        return ('h', c_swsp(rr(rng), 4 * rng.randrange(0, 64)))
    return ('h', C_NOP)  # form 24/25: c.nop filler


def gen_w32(rng):
    kind = rng.random()
    if kind < 0.16:  # OP-IMM
        f3 = rng.choice([0, 1, 2, 3, 4, 5, 6, 7])
        rd, rs1 = rr(rng), rr(rng)
        if f3 == 1:
            # shamt 1..31: shamt==0 is a HINT encoding implementations
            # may treat differently.
            return ('w', I(rng.randrange(1, 32), 1, rs1, rd, 0x13))
        if f3 == 5:
            sh = rng.randrange(1, 32)
            imm = sh if rng.random() < 0.5 else 0x400 | sh
            return ('w', I(imm, 5, rs1, rd, 0x13))
        return ('w', I(rng.randrange(-2048, 2048), f3, rs1, rd, 0x13))
    if kind < 0.34:  # OP
        # f7=0x20 with f3!=0 is Zbb (xnor/sra/orn/andn) — Unicorn lacks
        # bitmanip, so only f3=0 (sub) is in the shared subset.
        f7 = rng.choice([0, 0x20, 1])
        if f7 == 0x20:
            f3 = 0
        else:
            f3 = rng.randrange(8)
        return ('w', R(f7, f3, rr(rng), rr(rng), rr(rng), 0x33))
    if kind < 0.42:  # loads
        f3 = rng.choice([0, 1, 2, 4, 5])
        return ('w', I(rng.randrange(-2048, 2048), f3, rr(rng), rr(rng), 0x03))
    if kind < 0.49:  # stores
        f3 = rng.choice([0, 1, 2])
        return ('w', S(rng.randrange(-2048, 2048), f3, rr(rng), rr(rng), 0x23))
    if kind < 0.57:  # branches
        return ('ctl', 4, 'b', {'f3': rng.choice([0, 1, 4, 5, 6, 7]),
                                 'rs1': rr(rng), 'rs2': rr(rng)})
    if kind < 0.61:  # jal
        return ('ctl', 4, 'j', {'rd': rr(rng)})
    if kind < 0.64:  # jalr
        return ('w', I(rng.randrange(-2048, 2048), 0, rr(rng), rr(rng), 0x67))
    if kind < 0.68:  # lui / auipc
        imm = rng.getrandbits(20) << 12
        op = 0x37 if rng.random() < 0.6 else 0x17
        return ('w', U(imm, rr(rng), op))
    # NOTE: RV32A atomics are NOT emitted — Unicorn's RV32 mode has no
    # A extension (every AMO raises UC_ERR_EXCEPTION) while libdc
    # executes them, so they cannot be part of the shared subset.
    if kind < 0.74:  # SYSTEM / fence forms
        # NOTE: only encodings both engines agree on are emitted. Unicorn
        # lacks sfence.wma/wfi and rejects fence variants with reserved
        # pred/succ/fm fields (libdc nops them all), so those are excluded.
        sub = rng.random()
        if sub < 0.30:
            return ('w', 0x0000100F)  # fence.i
        if sub < 0.45:
            # canonical fence: fm=pred=succ=0, rs1 ignored per spec
            return ('w', (rr(rng) << 15) | 0x0F)
        if sub < 0.65:
            return ('w', I(0x302, 0, 0, 0, 0x73))   # mret
        if sub < 0.85:
            return ('w', I(0x102, 0, 0, 0, 0x73))   # sret
        return ('w', I(0x002, 0, 0, 0, 0x73))       # uret
    # remainder: more OP-IMM / OP for ALU density
    if rng.random() < 0.5:
        f3 = rng.choice([0, 2, 3, 4, 6, 7])
        return ('w', I(rng.randrange(-2048, 2048), f3, rr(rng), rr(rng), 0x13))
    return ('w', R(0, rng.randrange(8), rr(rng), rr(rng), rr(rng), 0x33))


def gen_insn(rng):
    return gen_compressed(rng) if rng.random() < 0.30 else gen_w32(rng)


def gen_program(rng, n_insns):
    """Returns (code_bytes, meta) — code laid out with 4-byte alignment for
    32-bit insns (c.nop padding inserted where needed)."""
    seq = [gen_insn(rng) for _ in range(n_insns)]
    # Layout pass: assign offsets; pad with c.nop before a 4-byte insn that
    # would land at pc % 4 == 2.
    entries = []  # (entry, offset)
    off = 0
    for e in seq:
        size = 4 if e[0] == 'w' or (e[0] == 'ctl' and e[2] in ('b', 'j')) else 2
        if size == 4 and off % 4 == 2:
            entries.append((('h', C_NOP), off))
            off += 2
        entries.append((e, off))
        off += size
    boundaries = sorted(o for _, o in entries)

    # Encode pass.
    out = bytearray()
    for e, off in entries:
        if e[0] == 'w':
            out += struct.pack('<I', e[1] & 0xFFFFFFFF)
        elif e[0] == 'h':
            out += struct.pack('<H', e[1] & 0xFFFF)
        else:
            _, size, kind, p = e
            target = pick_target(rng, boundaries, off, kind)
            imm = target - off
            if kind == 'b':
                assert -4096 <= imm <= 4094 and imm % 2 == 0
                w = B(imm, p['f3'], p['rs2'], p['rs1'])
            elif kind == 'j':
                assert -0x100000 <= imm <= 0xFFFFE and imm % 2 == 0
                w = J(imm, p['rd'])
            elif kind == 'cb':
                assert -256 <= imm <= 254 and imm % 2 == 0
                w = c_branch(p['rs1p'], imm, p['kind'])
            else:  # 'cj'
                assert -2048 <= imm <= 2046 and imm % 2 == 0
                w = c_jal(imm) if p['jal'] else c_j(imm)
            out += struct.pack('<I' if size == 4 else '<H', w & 0xFFFFFFFF)
    # Terminator: jalr x0, 0(x1) -> jr ra. With ra=HALT_ADDR this ends a
    # clean run; a clobbered ra lands on mapped memory (fault/budget),
    # never on undefined "fill pattern" code. Fall-through is covered
    # because the exec head outside the program is poisoned with 0xFF.
    tail = []
    if off % 4 == 2:
        tail.append((('h', C_NOP), off))
        off += 2
    tail.append((('w', 0x00008067), off))  # jalr x0, 0(x1)
    entries.extend(tail)
    for e, _ in tail:
        if e[0] == 'w':
            out += struct.pack('<I', e[1] & 0xFFFFFFFF)
        else:
            out += struct.pack('<H', e[1] & 0xFFFF)
    meta = {'insns': len(entries), 'bytes': len(out)}
    return bytes(out), meta


# Max |pc-relative immediate| per control-transfer kind.
KIND_MAXIMM = {'b': 4094, 'j': 0xFFFFE, 'cb': 254, 'cj': 2046}


def pick_target(rng, boundaries, off, kind):
    """80% in-program target (filtered to the kind's immediate range),
    20% wild offset still inside that range."""
    maximm = KIND_MAXIMM[kind]
    span = max(boundaries) - min(boundaries) + 8
    if rng.random() < 0.8 or len(boundaries) < 2:
        cands = [t for t in boundaries
                 if t != off and abs(t - off) <= maximm]
        if cands:
            return rng.choice(cands)
    # wild: jump well outside the program but within insn range
    lo = min(max(64, span), maximm)
    delta = rng.randrange(lo, maximm + 1, 2)
    return off + rng.choice([-1, 1]) * delta


# ---------------------------------------------------------------------------
# Initial register state.
# ---------------------------------------------------------------------------
def gen_regs(rng):
    regs = [0] * 32
    regs[1] = HALT_ADDR      # ra -> clean halt via jalr x0,0(ra)/ret idiom
    # sp sits 1 KiB below the region top so c.lwsp/c.swsp offsets (<=~256)
    # stay mapped instead of faulting on the first stack access.
    regs[2] = MEM_BASE + MEM_SIZE - 1024
    for i in range(3, 32):
        r = rng.random()
        if r < 0.55:
            # pointer into the flat region. Half the time aim inside the
            # generated program window so indirect jumps (jalr/c.jr)
            # often land on real code -> deeper runs, more BUDGET cases.
            if rng.random() < 0.5:
                v = MEM_BASE + CODE_OFF + rng.randrange(0, 512)
            else:
                v = MEM_BASE + rng.randrange(0, MEM_SIZE - 64)
            if rng.random() < 0.6:
                v &= ~3
            regs[i] = v & 0xFFFFFFFF
        elif r < 0.75:
            regs[i] = rng.getrandbits(32)
        else:
            regs[i] = rng.randrange(0, 4096)
    return regs


# ---------------------------------------------------------------------------
# Case file writer (format documented in rv32_emu_run.cpp).
# ---------------------------------------------------------------------------
def write_case(path, regs, code, step_limit, seed):
    # layout: magic, mem_base, mem_size, code_off, code_len (5 u32)
    #         regs[32], step_limit, mem_seed, exec_size, code... = 160B hdr
    hdr = struct.pack('<5I', MAGIC, MEM_BASE, MEM_SIZE, CODE_OFF,
                      len(code))
    hdr += struct.pack('<32I', *regs)
    hdr += struct.pack('<3I', step_limit, seed, EXEC_SIZE)
    assert len(hdr) == 160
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
    return {'HALT': 'HALT', 'BUDGET': 'BUDGET', 'TRAP': 'TRAP'}.get(
        outcome, 'FAULT')


# ---------------------------------------------------------------------------
# Runner (libdc interpreter) driver.
# ---------------------------------------------------------------------------
def run_libdc(workdir, emu_path):
    proc = subprocess.run([emu_path, workdir], capture_output=True,
                          text=True, timeout=300)
    if proc.returncode != 0:
        sys.stderr.write(proc.stdout)
        sys.stderr.write(proc.stderr)
        print('rv32_emu_run failed with exit code %d' % proc.returncode)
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
        diffs.append('pc libdc=%08x unicorn=%08x'
                     % (ours['pc'], uni['pc']))
    bad = [i for i in range(32) if ours['regs'][i] != uni['regs'][i]]
    if bad:
        i = bad[0]
        diffs.append('regs differ at x%d..x%d (%d regs); x%d libdc=%08x '
                     'unicorn=%08x'
                     % (bad[0], bad[-1], len(bad), i,
                        ours['regs'][i], uni['regs'][i]))
    if ours['memhash'] != uni['memhash']:
        diffs.append('memhash libdc=%016x unicorn=%016x'
                     % (ours['memhash'], uni['memhash']))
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
                    help='path to rv32_emu_run helper binary')
    ap.add_argument('--cases', type=int, default=300)
    ap.add_argument('--seed', type=int, default=0xC0FFEE)
    ap.add_argument('--min-insns', type=int, default=8)
    ap.add_argument('--max-insns', type=int, default=48)
    ap.add_argument('--steps', type=int, default=448,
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
                                              'rv32_difftest_')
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
        code, meta = gen_program(rng, n)
        regs = gen_regs(rng)
        seed = seeds[i % len(seeds)]
        name = 'case_%05d.bin' % i
        path = os.path.join(workdir, name)
        write_case(path, regs, code, args.steps, seed)
        total_insns += meta['insns']
        uni_results[name] = run_unicorn_cached(
            regs, code, args.steps, patterns[seed], seed)
        hist[uni_results[name]['outcome']] = \
            hist.get(uni_results[name]['outcome'], 0) + 1

    # Run the libdc interpreter over all cases in one process.
    dc_results = run_libdc(workdir, args.emu)
    if dc_results is None:
        return 1

    failures = 0
    checked = 0
    for name, uni in sorted(uni_results.items()):
        ours = dc_results.get(name)
        if ours is None:
            print('MISSING libdc result for %s' % name)
            failures += 1
            continue
        checked += 1
        diffs = compare(name, ours, uni)
        if diffs:
            failures += 1
            if failures <= 10:
                print('DIVERGENCE %s (workdir=%s)' % (name, workdir))
                for d in diffs:
                    print('  ' + d)
    print('rv32_exec_difftest: %d cases, %d insns generated, '
          '%d checked, %d divergences'
          % (args.cases, total_insns, checked, failures))
    print('unicorn outcome histogram: %s' %
          ', '.join('%s=%d' % kv for kv in sorted(hist.items())))
    print('case files: %s' % workdir)
    return 1 if failures else 0


def run_unicorn_cached(regs, code, step_limit, pattern, seed):
    """run_unicorn with a precomputed memory pattern (same seed -> same
    fill, so the pattern only needs generating once per seed).

    Executes ONE instruction per emu_start(count=1) and flushes the TB
    cache after every step. Unicorn (like QEMU without SMC page
    protection) keeps stale translated code when a store modifies bytes
    inside the current translation block; re-translating after each
    step makes the oracle match real hardware fetch semantics (and the
    libdc interpreter, which re-decodes every insn)."""
    uc = Uc(UC_ARCH_RISCV, UC_MODE_RISCV32)
    # Executable head, then a READ|WRITE-only tail: control flow into the
    # tail faults on fetch (UC_ERR_FETCH_PROT), matching the C++ side's
    # exec-size check. The exec head outside the program is poisoned with
    # 0xFF (invalid on both engines), so wild branches fault identically.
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
    for i in range(1, 32):
        uc.reg_write(UC_RISCV_REG_X0 + i, regs[i])
    outcome = 'BUDGET'
    pc = MEM_BASE + CODE_OFF
    for _ in range(step_limit):
        try:
            uc.emu_start(pc, 0, count=1)
        except UcError as e:
            pc = uc.reg_read(UC_RISCV_REG_PC)
            if e.errno == UC_ERR_FETCH_UNMAPPED and pc == HALT_ADDR:
                outcome = 'HALT'
            elif e.errno in FAULT_ERRNOS:
                outcome = 'FAULT'
            else:
                outcome = 'OTHER:%d' % e.errno
            break
        pc = uc.reg_read(UC_RISCV_REG_PC)
        uc.ctl_flush_tb()
    uregs = [uc.reg_read(UC_RISCV_REG_X0 + i) & 0xFFFFFFFF for i in range(32)]
    uregs[0] = 0
    # Read the two mappings separately (mem_read can't span them).
    mem = bytes(uc.mem_read(MEM_BASE, EXEC_SIZE)) + \
        bytes(uc.mem_read(MEM_BASE + EXEC_SIZE, MEM_SIZE - EXEC_SIZE))
    return {
        'outcome': outcome,
        'pc': uc.reg_read(UC_RISCV_REG_PC) & 0xFFFFFFFF,
        'regs': uregs,
        'memhash': fnv1a(mem),
    }


if __name__ == '__main__':
    sys.exit(main())
