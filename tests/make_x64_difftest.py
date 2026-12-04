#!/usr/bin/env python3
"""Synthesize a minimal little-endian x86-64 ELF64 executable carrying the
integer-function corpus for tests/ir_difftest_x64.cpp.

No x86 toolchain is required: the ELF64 container and every instruction
are hand-assembled here. The encoder helpers (rex/modrm_sib/enc_rm/
enc_ri and the operand tuples) are copied from tests/x64_exec_difftest.py,
whose encodings are verified against Unicorn Engine — the same bytes are
reused so the lifter/emulator coverage matches that harness's proven set.

Layout (all addresses/vaddrs are absolute):
    .text @ 0x10000:  the f_* functions below, each ending in ret (or a
                      tail jmp for f_indirect_jmp)
    .data @ 0x20000:  g_val (u64) + g_buf (16 bytes) — object symbols
    entry point (e_entry) = f_leaf (a valid ret-only function)

Sections: null, .text, .data, .symtab, .strtab, .shstrtab.
Program headers: PT_LOAD RX over .text, PT_LOAD RW over .data.
e_machine = EM_X86_64 (62).

The corpus is INT-ONLY by design (the difftest's supported fragment
rejects FP/intrinsics/syscalls):
  * ALU two-operand reg/reg and reg/mem forms at 8/16/32/64 bits —
    exercises Bin eval at parametric widths plus the lazy-EFLAGS flag
    assigns (ZF/SF/PF via Extract/CPop/Bin, CF/OF via Expr::Kind::Flag
    at w==64).
  * adc/sbb (carry-in through the scratch pseudo), inc/dec/neg/not,
    bswap (Rev8), xchg.
  * shifts by cl and by imm8 (masked-count semantics).
  * movzx/movsx loads from memory (ZeroExt/SignExt nodes).
  * cmp+jcc chains covering jo/jc/js/jp/jnp/jl/jle/jg/jge/ja/jae/jb/
    jbe/je/jne — every CondJump condExpr shape the lifter emits.
  * setcc + cmovcc (flag reads into Select/Extract forms).
  * partial-width writes (al/bl byte ops, ax/bx word ops) — the
    Concat/Extract writeback merges.
  * loads/stores at 1/2/4/8 bytes, lea with base+index*scale+disp,
    push/pop through the stack, an absolute .data store+load.
  * near call/ret (f_call/f_nested), indirect call through a register
    loaded with movabs (f_dyncall), indirect jmp tail-call
    (f_indirect_jmp).
  * f_loop: a bounded-count loop (dec+jnz) to exercise back-edges.
  * f_mul/f_div/f_imul: one/two-operand mul/div/imul — the lifter
    lowers them to the integer intrinsics (mulh64, 128-bit div),
    which the difftest's evaluator implements including #DE faults.
  * f_crc32/f_div32/f_idiv32/f_div8: crc32 + narrow div/idiv at
    w=32/8 — the remaining integer intrinsics (crc32, DivNQ/DivNR).
  * f_decode_halt/f_decode_halt_after_ret: a Zydis-undecodable byte
    (into/0xCE, impossible in 64-bit mode) mid-extent — exercises
    Terminator::decodeHalt (synthetic Return -> IR fault at
    decodeHaltPc == machine decode-fault pc) and the real-ret
    discrimination case.
  * String ops (f_str_*): movs/stos/lods/scas/cmps at 1/2/4/8-byte
    widths plus cld/std and rep/repne/repe self-loop forms — plain
    Load/Store + GPR assigns + flag assigns in the int fragment.
  * f_bitscan: bsf/bsr/tzcnt/lzcnt/popcnt (Ctz/Clz/CPop UnOps).
  * f_bitops: bt/bts/btr/btc imm + register-index forms on reg and
    mem dsts (CF assign + Extract/Shr/Shl/Or RMW).
  * f_xlat/f_flagbyte/f_flagops/f_pushf_popf: xlat table load,
    sahf/lahf flag<->AH, clc/stc/cmc/cld/std flag-pseudo assigns,
    pushfq/popfq.
  * f_jrcxz/f_loop_insn/f_loope: rel8-only branches on rcx==0 /
    rcx!=0 / ZF (bounded counts so loops terminate).
  * f_rotate/f_rcl_rcr_cl/f_shld_shrd: rotates, carry rotates with
    CL counts, double shifts.
  * f_cwde/f_imul3/f_farload/f_movbe_diri/f_adcx/f_cmpxchg8b:
    sign-extension chains, 3-operand imul, movsxd, far-pointer
    loads, movbe/movdiri, ADX carry, cmpxchg8b.
  * f_bmi: BMI1/BMI2 (andn/bzhi/bextr/shlx/shrx/sarx/blsr/blsmsk/
    blsi/mulx/pdep/pext/rorx) — encodings verified against the
    backend-test vectors; pdep/pext/mulx land on integer intrinsics.
  * f_hints: endbr64/pause/nop/prefetch/lfence — zero-stmt insns
    (empty InsnGroup ranges).
  * f_decode_halt_{bound,arpl,salc}: more 64-bit-undecodable bytes.
  * f_cpuid/f_rdtsc/f_rdrand/f_maskmovdqu: EXPECTED unsupported —
    opaque-value assigns and a >8-byte masked store, documented as
    outside the int fragment.
"""

import struct
import sys
from pathlib import Path

TEXT_ADDR = 0x10000
DATA_ADDR = 0x20000
ENTRY = TEXT_ADDR  # patched to f_leaf below once offsets are known

# ---------------------------------------------------------------------------
# x86-64 encoders — copied from tests/x64_exec_difftest.py (verified vs
# Unicorn). Register indices 0..15 = rax,rcx,rdx,rbx,rsp,rbp,rsi,rdi,
# r8..r15 (== hardware encoding). Operand tuples:
#   ('r', r)                          register direct
#   ('m', base, index, scale, disp)   [base + index*scale + disp]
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
    AH..BH)."""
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

# Register indices (hardware encoding order).
RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI = range(8)
R8, R9, R10, R11, R12, R13, R14, R15 = range(8, 16)

# ALU opcode maps (same tables as x64_exec_difftest.py).
ALU_TORM = {0x01: 'add', 0x09: 'or', 0x11: 'adc', 0x19: 'sbb',
            0x21: 'and', 0x29: 'sub', 0x31: 'xor', 0x39: 'cmp'}
ALU_GROUP = {'add': 0, 'or': 1, 'adc': 2, 'sbb': 3,
             'and': 4, 'sub': 5, 'xor': 6, 'cmp': 7}

RET = b'\xc3'


# ---------------------------------------------------------------------------
# Tiny two-pass assembler: labels + rel32 branches/calls only (near jcc
# 0F 8x, jmp E9, call E8 — no short/near ambiguity).
# ---------------------------------------------------------------------------
class Asm:
    def __init__(self, base, ext=None):
        self.base = base
        self.buf = bytearray()
        self.labels = {}
        self.fixups = []    # (pos, name) rel32 patched at finish()
        self.fixups8 = []   # (pos, name) rel8 patched at finish()
        # ext: optional name -> absolute address map for cross-function
        # call/jmp targets (populated with earlier functions' addrs).
        self.ext = ext if ext is not None else {}

    def pos(self):
        return len(self.buf)

    def emit(self, data):
        self.buf += data

    def label(self, name):
        self.labels[name] = len(self.buf)

    def addr(self, name):
        return self.base + self.labels[name]

    def jcc(self, cc, name):
        self.emit(b'\x0f' + bytes([0x80 + cc]) + b'\x00\x00\x00\x00')
        self.fixups.append((self.pos() - 4, name))

    def jmp(self, name):
        self.emit(b'\xe9\x00\x00\x00\x00')
        self.fixups.append((self.pos() - 4, name))

    def call(self, name):
        self.emit(b'\xe8\x00\x00\x00\x00')
        self.fixups.append((self.pos() - 4, name))

    def jcxz8(self, name):
        # JRCXZ/JECXZ/JCXZ — E3 cb (rel8 only; no near form exists).
        self.emit(b'\xe3\x00')
        self.fixups8.append((self.pos() - 1, name))

    def loop8(self, op, name):
        # LOOP/LOOPE/LOOPNE — E0/E1/E2 cb (rel8 only).
        assert op in (0xE0, 0xE1, 0xE2)
        self.emit(bytes([op, 0x00]))
        self.fixups8.append((self.pos() - 1, name))

    def _target(self, name):
        if name in self.labels:
            return self.base + self.labels[name]
        return self.ext[name]

    def finish(self):
        for pos, name in self.fixups:
            rel = self._target(name) - (self.base + pos + 4)
            self.buf[pos:pos + 4] = struct.pack('<i', rel)
        for pos, name in self.fixups8:
            rel = self._target(name) - (self.base + pos + 1)
            assert -128 <= rel <= 127, \
                f"rel8 out of range for {name}: {rel}"
            self.buf[pos] = rel & 0xFF
        return bytes(self.buf)


def mov_rr(dst, src, w=64):
    # mov r64/r32, r/m  (8B /r): reg=dst, rm=src
    return enc_rm(b'', b'\x8b', R(src), dst, w=w)


def mov_rm_r(rm, src, w=64):
    # mov r/m, r  (89 /r): rm=dst, reg=src
    return enc_rm(b'', b'\x89', rm, src, w=w)


def mov_ri_imm(reg, imm, w):
    # mov r, imm: B8+rd — w=64 imm64 (movabs), w=32 imm32 (zext),
    # w=16 imm16, w=8 imm8 (B0+rd). imm may be an int or a string
    # naming an IMM64_PATCHES target (emits a zero placeholder that is
    # patched after layout).
    if isinstance(imm, str):
        imm = 0
    if w == 64:
        return enc_ri(b'', 0xB8, reg, _u64(imm), w=64)
    if w == 32:
        return enc_ri(b'', 0xB8, reg, _u32(imm), w=32)
    if w == 16:
        return enc_ri(b'', 0xB8, reg, _u16(imm), w=16)
    return enc_ri(b'', 0xB0, reg, _u8(imm), w=8)


def alu_rm_r(opc, rm, reg, w=64):
    # 01/09/11/19/21/29/31/39 group: r/m OP r  (opc = group opcode)
    return enc_rm(b'', bytes([opc]), rm, reg, w=w)


def alu_r_rm(opc, rm, reg, w=64):
    # 03/0B/13/1B/23/2B/33/3B group: reg OP r/m — rm holds the reg
    # index here is the SOURCE register... actually for reg,rm form the
    # ModRM reg field is the destination register and rm is the source.
    return enc_rm(b'', bytes([opc]), rm, reg, w=w)


def alu_imm(opname, rm, imm, w=64):
    # 81 /n id (or 83 /n ib for sign-extended byte imm)
    sub = ALU_GROUP[opname]
    if -128 <= imm <= 127 and w != 16:
        return enc_rm(b'', b'\x83', rm, sub, _i8(imm), w=w)
    if w == 16:
        return enc_rm(b'', b'\x81', rm, sub, _u16(imm & 0xFFFF), w=w)
    return enc_rm(b'', b'\x81', rm, sub, _u32(imm & 0xFFFFFFFF), w=w)


def shift(opname, rm, w=64):
    # D1 /n by 1, D3 /n by cl, C1 /n ib — sub: rol0 ror1 rcl2 rcr3
    # shl4 shr5 (none6) sar7
    sub = {'shl': 4, 'shr': 5, 'sar': 7}[opname]
    return enc_rm(b'', b'\xd1', rm, sub, w=w)


def shift_imm(opname, rm, cnt, w=64):
    sub = {'shl': 4, 'shr': 5, 'sar': 7}[opname]
    return enc_rm(b'', b'\xc1', rm, sub, _u8(cnt), w=w)


def shift_cl(opname, rm, w=64):
    sub = {'shl': 4, 'shr': 5, 'sar': 7}[opname]
    return enc_rm(b'', b'\xd3', rm, sub, w=w)


def ff_unary(sub, rm, w=64):
    # FF /n: inc0 dec1 call2 callf3 jmp4 jmpf5 push6 — for r/m64
    return enc_rm(b'', b'\xff', rm, sub, w=w)


def f7_unary(sub, rm, w=64):
    # F7 /n (w=64/32): test0 not2 neg3 mul4 imul5 div6 idiv7
    return enc_rm(b'', b'\xf7', rm, sub, w=w)


def f6_unary(sub, rm):
    # F6 /n (w=8): test0 not2 neg3 mul4 imul5 div6 idiv7
    return enc_rm(b'', b'\xf6', rm, sub, w=8)


def grp1_imm(sub, rm, imm, w=64):
    # 80/81/83 /n — test uses F6/F7, this is the generic form
    return enc_rm(b'', b'\x81', rm, sub, _u32(imm & 0xFFFFFFFF), w=w)


# ---------------------------------------------------------------------------
# Function corpus. Each entry: (name, builder) where builder gets an Asm
# positioned at the function start and emits the body ending in ret (or
# a tail jmp). `here` helpers resolve label addresses at finish() time.
# ---------------------------------------------------------------------------

def f_leaf(a):
    # Identity-ish leaf: rax = rdi + rsi (also the ELF entry point).
    a.emit(mov_rr(RAX, RDI, 64))
    a.emit(alu_rm_r(0x01, R(RAX), RSI, 64))   # add rax, rsi
    a.emit(RET)


def f_add(a):
    a.emit(mov_rr(RAX, RDI, 64))
    a.emit(alu_rm_r(0x01, R(RAX), RSI, 64))
    a.emit(RET)


def f_sub(a):
    a.emit(mov_rr(RAX, RDI, 64))
    a.emit(alu_rm_r(0x29, R(RAX), RSI, 64))   # sub rax, rsi
    a.emit(RET)


def f_imul(a):
    # Two-operand imul r64, r/m64: 0F AF /r (reg=dst, rm=src).
    a.emit(mov_rr(RAX, RDI, 64))
    a.emit(enc_rm(b'', b'\x0f\xaf', R(RSI), RAX, w=64))
    a.emit(RET)


def f_logic(a):
    a.emit(mov_rr(RAX, RDI, 64))
    a.emit(alu_rm_r(0x21, R(RAX), RSI, 64))   # and rax, rsi
    a.emit(alu_rm_r(0x09, R(RAX), RDX, 64))   # or  rax, rdx
    a.emit(alu_rm_r(0x31, R(RAX), RCX, 64))   # xor rax, rcx
    a.emit(RET)


def f_alu32(a):
    # 32-bit ALU ops zero-extend into rax — exercises the w=32 flag
    # model and the zext writeback.
    a.emit(mov_rr(RAX, RDI, 32))
    a.emit(alu_rm_r(0x01, R(RAX), RSI, 32))
    a.emit(RET)


def f_shift_cl(a):
    a.emit(mov_rr(RCX, RSI, 64))
    a.emit(mov_rr(RAX, RDI, 64))
    a.emit(shift_cl('shl', R(RAX), 64))
    a.emit(shift_cl('shr', R(RAX), 64))
    a.emit(shift_cl('sar', R(RAX), 64))
    a.emit(RET)


def f_shift_imm(a):
    a.emit(mov_rr(RAX, RDI, 64))
    a.emit(shift_imm('shl', R(RAX), 7, 64))
    a.emit(shift_imm('shr', R(RAX), 3, 64))
    a.emit(shift_imm('sar', R(RAX), 2, 64))
    a.emit(RET)


def f_incdec(a):
    a.emit(mov_rr(RAX, RDI, 64))
    a.emit(ff_unary(0, R(RAX), 64))           # inc rax
    a.emit(ff_unary(1, R(RAX), 64))           # dec rax
    a.emit(f7_unary(3, R(RAX), 64))           # neg rax
    a.emit(f7_unary(2, R(RAX), 64))           # not rax
    a.emit(RET)


def f_adc_sbb(a):
    # adc/sbb read the incoming CF through the scratch pseudo — entry
    # flags are 0 after reset, deterministic on both sides.
    a.emit(mov_rr(RAX, RDI, 64))
    a.emit(alu_rm_r(0x11, R(RAX), RSI, 64))   # adc rax, rsi
    a.emit(alu_rm_r(0x19, R(RAX), RDX, 64))   # sbb rax, rdx
    a.emit(RET)


def f_bswap_xchg(a):
    a.emit(mov_rr(RAX, RDI, 64))
    a.emit(b'\x48\x0f\xc8')                   # bswap rax
    a.emit(enc_rm(b'', b'\x87', R(RAX), RSI, w=64))  # xchg rax, rsi
    a.emit(RET)


def f_cmp_jcc(a):
    # Signed/unsigned/equality jcc coverage. cmp rdi, rsi sets all
    # flags; each branch returns a distinct small constant.
    a.emit(enc_rm(b'', b'\x39', R(RDI), RSI, w=64))  # cmp rdi, rsi
    a.jcc(0xC, 'neg')     # jl  (SF != OF)
    a.jcc(0xF, 'pos')     # jg  (ZF=0, SF==OF)
    a.jcc(0x4, 'eq')      # je  (ZF=1)
    a.emit(mov_ri_imm(RAX, 0, 32))
    a.jmp('end')
    a.label('neg')
    a.emit(mov_ri_imm(RAX, 1, 32))
    a.jmp('end')
    a.label('pos')
    a.emit(mov_ri_imm(RAX, 2, 32))
    a.jmp('end')
    a.label('eq')
    a.emit(mov_ri_imm(RAX, 3, 32))
    a.label('end')
    a.emit(RET)


def f_jcc_flags(a):
    # OF/CF/SF/PF/PF' coverage — each jcc reads a different flag
    # pseudo (CF/OF come from Expr::Kind::Flag on the 64-bit cmp).
    a.emit(enc_rm(b'', b'\x39', R(RDI), RSI, w=64))  # cmp rdi, rsi
    a.jcc(0x0, 'of')     # jo  (OF=1)
    a.jcc(0x2, 'cf')     # jb  (CF=1)
    a.jcc(0x8, 'sf')     # js  (SF=1)
    a.jcc(0xA, 'pf')     # jp  (PF=1)
    a.jcc(0xB, 'npf')    # jnp (PF=0)
    a.emit(mov_ri_imm(RAX, 0, 32))
    a.jmp('end')
    for name, val in (('of', 1), ('cf', 2), ('sf', 3), ('pf', 4),
                      ('npf', 5)):
        a.label(name)
        a.emit(mov_ri_imm(RAX, val, 32))
        a.jmp('end')
    a.label('end')
    a.emit(RET)


def f_jcc_more(a):
    # Remaining cond codes: ja/jae/jbe/jne/jge/jle.
    a.emit(enc_rm(b'', b'\x39', R(RDI), RSI, w=64))
    a.jcc(0x7, 'ja')     # ja  (CF=0 & ZF=0)
    a.jcc(0x3, 'ae')     # jae (CF=0)
    a.jcc(0x6, 'be')     # jbe (CF=1 | ZF=1)
    a.jcc(0x5, 'ne')     # jne (ZF=0)
    a.jcc(0xD, 'ge')     # jge (SF==OF)
    a.jcc(0xE, 'le')     # jle (ZF=1 | SF!=OF)
    a.emit(mov_ri_imm(RAX, 9, 32))
    a.jmp('end')
    for name, val in (('ja', 1), ('ae', 2), ('be', 3), ('ne', 4),
                      ('ge', 5), ('le', 6)):
        a.label(name)
        a.emit(mov_ri_imm(RAX, val, 32))
        a.jmp('end')
    a.label('end')
    a.emit(RET)


def f_setcc(a):
    # setg al + movzx — flag read into a byte write then zero-extend.
    a.emit(enc_rm(b'', b'\x39', R(RDI), RSI, w=64))  # cmp rdi, rsi
    a.emit(enc_rm(b'', b'\x0f\x9f', R(RAX), 0, w=8))  # setg al
    a.emit(enc_rm(b'', b'\x0f\xb6', R(RAX), RAX, w=32))  # movzx eax, al
    a.emit(RET)


def f_cmov(a):
    # cmovle rax, rdx after cmp — Select over flag-derived cond.
    a.emit(mov_rr(RAX, RDI, 64))
    a.emit(enc_rm(b'', b'\x39', R(RAX), RSI, w=64))  # cmp rax, rsi
    a.emit(enc_rm(b'', b'\x0f\x4e', R(RDX), RAX, w=64))  # cmovle rax, rdx
    a.emit(RET)


def f_ext(a):
    # movzx/movsx loads + sign/zero extension nodes.
    a.emit(enc_rm(b'', b'\x0f\xb6', M(base=RDI), RAX, w=32))   # movzx eax, byte [rdi]
    a.emit(enc_rm(b'', b'\x0f\xbf', M(base=RSI), RBX, w=64))   # movsx rbx, word [rsi]
    a.emit(enc_rm(b'', b'\x0f\xb7', M(base=RDI, disp=4), RCX, w=32))  # movzx ecx, word [rdi+4]
    a.emit(alu_rm_r(0x01, R(RAX), RBX, 64))   # add rax, rbx
    a.emit(alu_rm_r(0x01, R(RAX), RCX, 64))   # add rax, rcx
    a.emit(RET)


def f_load(a):
    # 8-byte load + store round trip through [rdi]/[rsi].
    a.emit(enc_rm(b'', b'\x8b', M(base=RDI, disp=8), RAX, w=64))
    a.emit(mov_rm_r(M(base=RSI, disp=-8), RAX, 64))
    a.emit(enc_rm(b'', b'\x8b', M(base=RDI), RCX, w=64))
    a.emit(mov_rm_r(M(base=RSI), RCX, 64))
    a.emit(RET)


def f_store8(a):
    # Byte stores (1-byte write path) through sil/dl.
    a.emit(enc_rm(b'', b'\x88', M(base=RDI), RSI, w=8))        # mov [rdi], sil
    a.emit(enc_rm(b'', b'\x88', M(base=RSI, disp=1), RDX, w=8))  # mov [rsi+1], dl
    a.emit(enc_rm(b'', b'\x0f\xb6', M(base=RDI), RAX, w=32))   # movzx eax, byte [rdi]
    a.emit(RET)


def f_partial(a):
    # 8/16-bit partial-register writeback: Concat/Extract merges.
    a.emit(enc_rm(b'', b'\x88', R(RAX), RBX, w=8))    # mov al, bl
    a.emit(enc_rm(b'', b'\x00', R(RAX), RBX, w=8))    # add al, bl
    a.emit(enc_rm(b'', b'\x89', R(RAX), RBX, w=16))  # mov ax, bx
    a.emit(RET)


def f_alu_imm(a):
    # Immediate-form ALU at 64 bits (81 /n id) — exercises Imm operands
    # inside flag exprs.
    a.emit(mov_rr(RAX, RDI, 64))
    a.emit(alu_imm('add', R(RAX), 0x11223344, 64))
    a.emit(alu_imm('xor', R(RAX), 0x55, 64))
    a.emit(RET)


def f_lea(a):
    # lea rax, [rdi + rsi*4 + 16] — base+index*scale+disp addr expr.
    a.emit(enc_rm(b'', b'\x8d', M(base=RDI, index=RSI, scale=2, disp=16),
                  RAX, w=64))
    a.emit(RET)


def f_helper(a):
    # Leaf callee for the call/indirect-call functions.
    a.emit(mov_rr(RAX, RDI, 64))
    a.emit(alu_rm_r(0x01, R(RAX), RSI, 64))   # add rax, rsi
    a.emit(alu_rm_r(0x01, R(RAX), RCX, 64))   # add rax, rcx
    a.emit(RET)


def f_mid(a):
    # Mid-level callee: calls f_helper then adjusts.
    a.emit(mov_rr(RBX, RDI, 64))
    a.call('f_helper')
    a.emit(alu_rm_r(0x29, R(RAX), RDX, 64))   # sub rax, rdx
    a.emit(mov_rr(RDI, RBX, 64))
    a.emit(RET)


def f_call(a):
    # Near call + return-address push/pop through the stack.
    a.emit(mov_rr(RCX, RSI, 64))
    a.call('f_helper')
    a.emit(alu_rm_r(0x01, R(RAX), RDI, 64))   # add rax, rdi
    a.emit(RET)


def f_nested(a):
    # Two-level call nesting (depth-2 CallFrame resume).
    a.emit(mov_rr(RCX, RDX, 64))
    a.call('f_mid')
    a.emit(alu_rm_r(0x01, R(RAX), RSI, 64))
    a.emit(RET)


def f_dyncall(a):
    # Indirect call through a register materialized with movabs —
    # Stmt::Call with a non-Imm callee resolved per case.
    a.emit(mov_ri_imm(RAX, 'f_helper', 64))   # patched below (imm64)
    a.emit(ff_unary(2, R(RAX), 64))           # call *rax  (FF /2)
    a.emit(alu_rm_r(0x01, R(RAX), RDI, 64))
    a.emit(RET)


def f_indirect_jmp(a):
    # Indirect tail jmp through a register — IndirectJump terminator
    # resolved via entryAt to f_helper (whose ret returns to OUR
    # caller's return address).
    a.emit(mov_ri_imm(RAX, 'f_helper', 64))
    a.emit(ff_unary(4, R(RAX), 64))           # jmp *rax  (FF /4)


def f_loop(a):
    # Bounded-count loop: xor eax,eax; do { eax += ecx; ecx-- } while
    # (ecx != 0). Exercises a backward CondJump edge and 32-bit writes.
    a.emit(b'\x31\xc0')                       # xor eax, eax
    a.label('top')
    a.emit(enc_rm(b'', b'\x01', R(RAX), RCX, w=32))   # add eax, ecx
    a.emit(ff_unary(1, R(RCX), 32))           # dec ecx
    a.jcc(0x5, 'top')                         # jnz top
    a.emit(RET)


def f_pushpop(a):
    # push/pop through the stack + a [rsp] reload.
    a.emit(b'\x57')                           # push rdi
    a.emit(enc_rm(b'', b'\x8b', M(base=RSP), RAX, w=64))  # mov rax, [rsp]
    a.emit(b'\x59')                           # pop rcx
    a.emit(alu_rm_r(0x01, R(RAX), RCX, 64))   # add rax, rcx
    a.emit(RET)


def f_mem_abs(a):
    # Absolute .data store + load via movabs — real data-memory diff.
    a.emit(mov_ri_imm(RAX, 'g_val', 64))      # patched below (imm64)
    a.emit(mov_rm_r(M(base=RAX), RDI, 64))    # mov [rax], rdi
    a.emit(enc_rm(b'', b'\x8b', M(base=RAX), RAX, w=64))  # mov rax, [rax]
    a.emit(RET)


def f_test(a):
    # test rax, rsi — logic-op flag path (CF=OF=0 assigns).
    a.emit(mov_rr(RAX, RDI, 64))
    a.emit(enc_rm(b'', b'\x85', R(RAX), RSI, w=64))  # test rax, rsi
    a.emit(RET)


def f_mul(a):
    # One-operand mul — EXPECTED unsupported: the lifter emits an
    # Intrinsic (mulh64) node outside the int fragment.
    a.emit(mov_rr(RAX, RDI, 64))
    a.emit(f7_unary(4, R(RSI), 64))           # mul rsi
    a.emit(RET)


def f_div(a):
    # One-operand div — 128/64 unsigned divide via the div intrinsics.
    a.emit(mov_rr(RAX, RDI, 64))
    a.emit(b'\x31\xd2')                       # xor edx, edx
    a.emit(f7_unary(6, R(RSI), 64))           # div rsi
    a.emit(RET)


def f_crc32(a):
    # crc32 rax, rsi — CRC32C intrinsic (id 14). rax is seed+result.
    a.emit(mov_rr(RAX, RDI, 64))
    a.emit(enc_rm(b'\xf2', b'\x0f\x38\xf0', R(RSI), RAX, w=64))
    a.emit(RET)


def f_div32(a):
    # div esi — narrow unsigned div (intrinsic 19/20, w=32):
    # eax = edi / esi, edx = remainder.
    a.emit(b'\x31\xd2')                       # xor edx, edx
    a.emit(enc_rm(b'', b'\x89', R(RAX), RDI, w=32))  # mov eax, edi
    a.emit(f7_unary(6, R(RSI), 32))           # div esi
    a.emit(RET)


def f_idiv32(a):
    # cdq + idiv esi — narrow signed div (w=32).
    a.emit(enc_rm(b'', b'\x89', R(RAX), RDI, w=32))  # mov eax, edi
    a.emit(b'\x99')                           # cdq (eax -> edx:eax)
    a.emit(f7_unary(7, R(RSI), 32))           # idiv esi
    a.emit(RET)


def f_div8(a):
    # div cl — narrow unsigned div at w=8: ax = di / cl8, al=quot,
    # ah=rem. AX is the 16-bit dividend (movzx keeps ah clean via
    # mov ax, di which writes all of ax).
    a.emit(enc_rm(b'', b'\x89', R(RAX), RDI, w=16))    # mov ax, di
    a.emit(f6_unary(6, R(RCX)))             # div cl
    a.emit(RET)


# ---------------------------------------------------------------------------
# Trap/syscall markers: syscall/sysenter/int/int1/int3/into/hlt/ud1/ud2 all
# lift to an opaque Stmt::Syscall — X64Emu halts the run (-3) and the IR
# walker reports IrOutcome::Syscall; register state at the stop is what
# gets compared. Each function does a little ALU work first so the
# pre-trap state is non-trivial.
# ---------------------------------------------------------------------------
def _trap_prelude(a):
    a.emit(enc_rm(b'', b'\x89', R(RAX), RDI, w=32))   # mov eax, edi
    a.emit(enc_rm(b'', b'\x01', R(RAX), RSI, w=32))   # add eax, esi
    a.emit(enc_rm(b'', b'\x31', R(RDX), RDX, w=32))   # xor edx, edx


def f_syscall(a):
    _trap_prelude(a)
    a.emit(b'\x0f\x05')                     # syscall
    a.emit(RET)                             # unreachable


def f_sysenter(a):
    _trap_prelude(a)
    a.emit(b'\x0f\x34')                     # sysenter
    a.emit(RET)                             # unreachable


def f_int3(a):
    _trap_prelude(a)
    a.emit(b'\xcc')                         # int3
    a.emit(RET)                             # unreachable


def f_int_imm(a):
    _trap_prelude(a)
    a.emit(b'\xcd\x80')                     # int 0x80
    a.emit(RET)                             # unreachable


def f_int1(a):
    _trap_prelude(a)
    a.emit(b'\xf1')                         # int1 (icebp)
    a.emit(RET)                             # unreachable


# Decode-halt fixtures (Terminator::decodeHalt coverage): `into` (0xCE)
# is impossible in 64-bit mode, so Zydis rejects it and buildFunction's
# decode loop halts at decodeHaltPc — the truncated tail is synthesized
# as a decodeHalt-flagged Return while X64Emu faults fetching the bad
# bytes. The walker mirrors that as IrOutcome::Fault at decodeHaltPc, so
# both sides agree on a fault at the exact same pc (judgeCase's
# "fault pc mismatch" check is the assertion). Bytes AFTER the halt are
# real code neither side ever reaches — they pin the mid-function
# (not tail-padding) shape.
def f_decode_halt(a):
    _trap_prelude(a)
    a.emit(b'\xce')                         # into — Zydis-rejects in 64-bit
    a.emit(mov_ri_imm(RAX, 7, 32))          # dead: never decoded
    a.emit(RET)                             # dead: never decoded


def f_decode_halt_after_ret(a):
    # Same undecodable byte, but a REAL ret is the last decoded insn:
    # decodeHaltPc still lands on the bad bytes yet no terminator may
    # carry decodeHalt (the flag discriminates the synthetic Return
    # from a genuine one — block.end == decodeHaltPc alone would
    # false-positive here). Both sides must simply return.
    _trap_prelude(a)
    a.emit(RET)
    a.emit(b'\xce')                         # into — decode halt here
    a.emit(mov_ri_imm(RAX, 3, 32))          # dead: never decoded
    a.emit(RET)                             # dead: never decoded


def f_hlt(a):
    _trap_prelude(a)
    a.emit(b'\xf4')                         # hlt
    a.emit(RET)                             # unreachable


def f_ud1(a):
    _trap_prelude(a)
    a.emit(b'\x0f\xb9\xc0')                 # ud1 eax (needs a modrm)
    a.emit(RET)                             # unreachable


def f_ud2(a):
    _trap_prelude(a)
    a.emit(b'\x0f\x0b')                     # ud2
    a.emit(RET)                             # unreachable


# ---------------------------------------------------------------------------
# LOCK-prefixed RMW / xadd / cmpxchg. The x86 lifter models all of these
# as PLAIN stmts (the LOCK prefix is a single-hart hint — no s.atomic
# marker is ever emitted on x64), so they exercise the same int fragment
# as ordinary ALU/memory ops. rdi/rsi are mapped arg pointers.
# ---------------------------------------------------------------------------
def f_xadd(a):
    # xadd rbx, rax (reg form) + lock xadd [rsi], rcx (mem form):
    # dst += src; src <- old dst. 0F C0 /r.
    a.emit(mov_rr(RAX, RDI, 64))
    a.emit(enc_rm(b'', b'\x0f\xc0', R(RBX), RAX, w=64))    # xadd rbx, rax
    a.emit(enc_rm(b'\xf0', b'\x0f\xc0', M(base=RSI), RCX, w=64))
    a.emit(RET)                             # lock xadd [rsi], rcx


def f_xadd32(a):
    # 32-bit xadd pair — same shape at operand width 32.
    a.emit(mov_rr(RAX, RDI, 32))
    a.emit(enc_rm(b'', b'\x0f\xc0', R(RBX), RAX, w=32))    # xadd ebx, eax
    a.emit(enc_rm(b'\xf0', b'\x0f\xc0', M(base=RSI), RCX, w=32))
    a.emit(RET)                             # lock xadd [rsi], ecx


def f_cmpxchg(a):
    # cmpxchg rbx, rcx (reg) + lock cmpxchg [rsi], rdx (mem):
    # rax vs dst; equal -> dst = src, else rax = dst. Select-modeled.
    a.emit(mov_rr(RAX, RDI, 64))
    a.emit(enc_rm(b'', b'\x0f\xb1', R(RBX), RCX, w=64))    # cmpxchg rbx, rcx
    a.emit(enc_rm(b'\xf0', b'\x0f\xb1', M(base=RSI), RDX, w=64))
    a.emit(RET)                             # lock cmpxchg [rsi], rdx


def f_lock_alu(a):
    # LOCK on plain read-modify-write memory ops: add/xor/and/inc/dec.
    a.emit(mov_rr(RAX, RDI, 64))
    a.emit(enc_rm(b'\xf0', b'\x01', M(base=RDI), RAX, w=64))  # lock add [rdi], rax
    a.emit(enc_rm(b'\xf0', b'\x31', M(base=RSI), RCX, w=64))  # lock xor [rsi], rcx
    a.emit(enc_rm(b'\xf0', b'\xff', M(base=RDI), 0, w=64))    # lock inc [rdi]  (FF /0)
    a.emit(enc_rm(b'\xf0', b'\xff', M(base=RSI), 1, w=64))    # lock dec [rsi]  (FF /1)
    a.emit(RET)


# ---------------------------------------------------------------------------
# String ops (A4-A7, AA-AF): the lifter emits plain Load/Store exprs plus
# rsi/rdi/rcx/rax assigns and flag assigns (DF via Select for scas/cmps,
# ZF/CF for the compares). rep forms emit the body once + rcx-- + a
# CondJump back to the insn pc — a self-loop block the walker already
# handles. Encodings verified against X64Emu in x64_interp_tests.cpp.
# ---------------------------------------------------------------------------
def f_str_movs(a):
    # movsb / movsw / movsd / movsq — all four element widths.
    a.emit(b'\xa4')                         # movsb
    a.emit(b'\x66\xa5')                     # movsw
    a.emit(b'\xa5')                         # movsd
    a.emit(b'\x48\xa5')                     # movsq
    a.emit(RET)


def f_str_stos_lods(a):
    # stosb / stosq + lodsb / lodsq — store/load through [rdi]/[rsi].
    a.emit(b'\xaa')                         # stosb
    a.emit(b'\x48\xab')                     # stosq
    a.emit(b'\xac')                         # lodsb
    a.emit(b'\x48\xad')                     # lodsq
    a.emit(RET)


def f_str_scas_cmps(a):
    # scasb / scasq + cmpsb / cmpsw / cmpsq — flag-writing compares.
    a.emit(b'\xae')                         # scasb
    a.emit(b'\x48\xaf')                     # scasq
    a.emit(b'\xa6')                         # cmpsb
    a.emit(b'\x66\xa7')                     # cmpsw
    a.emit(b'\x48\xa7')                     # cmpsq
    a.emit(RET)


def f_str_rep(a):
    # cld + rep movsb / rep movsq + repne scasb + repe cmpsb —
    # body + rcx-- + CondJump(pc) self-loop blocks.
    a.emit(b'\xfc')                         # cld (DF=0)
    a.emit(b'\xf3\xa4')                     # rep movsb
    a.emit(b'\xf3\x48\xa5')                 # rep movsq
    a.emit(b'\xf2\xae')                     # repne scasb
    a.emit(b'\xf3\xa6')                     # repe cmpsb
    a.emit(RET)


def f_str_std(a):
    # std -> backward movsb/movsq (DF=1 Select path) -> cld.
    a.emit(b'\xfd')                         # std
    a.emit(b'\xa4')                         # movsb (backward)
    a.emit(b'\x48\xa5')                     # movsq (backward)
    a.emit(b'\xfc')                         # cld
    a.emit(RET)


# ---------------------------------------------------------------------------
# Bit scans: bsf/bsr/tzcnt/lzcnt/popcnt — UnOp nodes (Ctz/Clz/CPop) plus
# the undefined-result flag selects the lifter emits.
# ---------------------------------------------------------------------------
def f_bitscan(a):
    a.emit(enc_rm(b'', b'\x0f\xbc', R(RDI), RAX, w=64))       # bsf rax, rdi
    a.emit(enc_rm(b'', b'\x0f\xbd', R(RSI), RCX, w=64))       # bsr rcx, rsi
    a.emit(enc_rm(b'\xf3', b'\x0f\xbc', R(RDX), RBX, w=64))   # tzcnt rbx, rdx
    a.emit(enc_rm(b'\xf3', b'\x0f\xbd', R(RCX), RDX, w=32))   # lzcnt edx, ecx
    a.emit(enc_rm(b'\xf3', b'\x0f\xb8', R(RSI), R8, w=64))    # popcnt r8, rsi
    a.emit(enc_rm(b'', b'\x0f\xbc', M(base=RDI, disp=8), RBX, w=16))
    # bsf bx, word [rdi+8] — 16-bit mem form (0x66 prefix via w=16)
    a.emit(RET)


# ---------------------------------------------------------------------------
# bt/bts/btr/btc — CF assign + (for the *s variants) Extract/Shr/Shl/Or
# read-modify-write on reg or mem dst, imm and register index forms.
# ---------------------------------------------------------------------------
def f_bitops(a):
    a.emit(mov_rr(RAX, RDI, 64))
    a.emit(enc_rm(b'', b'\x0f\xba', R(RAX), 4, _u8(7), w=64))  # bt rax, 7
    a.emit(enc_rm(b'', b'\x0f\xba', R(RCX), 5, _u8(40), w=64)) # bts rcx, 40
    a.emit(enc_rm(b'', b'\x0f\xba', M(base=RDI), 6, _u8(9), w=64))
    # btr qword [rdi], 9 — imm index on mem dst
    a.emit(enc_rm(b'', b'\x0f\xa3', R(RBX), RAX, w=64))       # bt rax, rbx
    a.emit(enc_rm(b'', b'\x0f\xab', M(base=RSI), RCX, w=64))  # bts [rsi], rcx
    a.emit(enc_rm(b'', b'\x0f\xbb', R(RDX), RCX, w=64))       # btc rdx, rcx
    a.emit(RET)


# ---------------------------------------------------------------------------
# xlat / sahf / lahf / clc-stc-cmc / pushf-popf / flag byte consumers.
# ---------------------------------------------------------------------------
def f_xlat(a):
    # xlat: al = [rbx + al] — rbx table base, al zero-extended index.
    a.emit(mov_rr(RBX, RDI, 64))
    a.emit(mov_rm_r(R(RAX), RSI, 32))          # mov eax, esi -> al = index
    a.emit(b'\xd7')                            # xlat
    a.emit(RET)


def f_flagbyte(a):
    # sahf (ah -> SF/ZF/PF/CF) + setnp al (reads PF) + lahf (flags -> ah).
    a.emit(enc_rm(b'', b'\x89', R(RAX), RDI, w=32))   # mov eax, edi
    a.emit(b'\x9e')                                    # sahf
    a.emit(enc_rm(b'', b'\x0f\x9b', R(RAX), 0, w=8))   # setnp al
    a.emit(b'\x9f')                                    # lahf
    a.emit(RET)


def f_flagops(a):
    # clc/stc/cmc + cld/std flag-pseudo assigns after a flag-setting op.
    a.emit(mov_rr(RAX, RDI, 64))
    a.emit(alu_rm_r(0x01, R(RAX), RSI, 64))    # add rax, rsi
    a.emit(b'\xf8')                            # clc
    a.emit(b'\xf9')                            # stc
    a.emit(b'\xf5')                            # cmc
    a.emit(b'\xfd')                            # std
    a.emit(b'\xfc')                            # cld
    a.emit(RET)


def f_pushf_popf(a):
    # pushfq/popfq — 8-byte flag image store/load + rsp adjust.
    a.emit(mov_rr(RAX, RDI, 64))
    a.emit(alu_rm_r(0x01, R(RAX), RSI, 64))
    a.emit(b'\x9c')                            # pushfq
    a.emit(b'\x9d')                            # popfq
    a.emit(RET)


# ---------------------------------------------------------------------------
# jrcxz / loop / loope — rel8-only branches on rcx==0 / rcx!=0 / ZF.
# rcx is bounded (<=8) so loops terminate quickly; ZF path needs a cmp.
# ---------------------------------------------------------------------------
def f_jrcxz(a):
    # rcx = edi & 3; jrcxz -> rcx==0 selects eax=2 else eax=1.
    a.emit(enc_rm(b'', b'\x81', R(RCX), 4, _u32(3), w=32))  # and ecx, 3
    a.jcxz8('zero')
    a.emit(mov_ri_imm(RAX, 1, 32))
    a.jmp('end')
    a.label('zero')
    a.emit(mov_ri_imm(RAX, 2, 32))
    a.label('end')
    a.emit(RET)


def f_loop_insn(a):
    # rcx = (edi & 7) + 1 (1..8); loop { eax += edx } while rcx-- != 0.
    a.emit(mov_rm_r(R(RCX), RDI, 32))          # mov ecx, edi
    a.emit(enc_rm(b'', b'\x81', R(RCX), 4, _u32(7), w=32))  # and ecx, 7
    a.emit(ff_unary(0, R(RCX), 32))            # inc ecx
    a.emit(b'\x31\xc0')                        # xor eax, eax
    a.label('top')
    a.emit(enc_rm(b'', b'\x01', R(RAX), RDX, w=32))  # add eax, edx
    a.loop8(0xE2, 'top')                       # loop top
    a.emit(RET)


def f_loope(a):
    # ZF = (edi == esi); rcx = (edi & 3) + 1; loope { r8d = eax } while
    # rcx-- != 0 && ZF==1. mov doesn't touch flags so ZF persists.
    a.emit(mov_rm_r(R(RCX), RDI, 32))          # mov ecx, edi
    a.emit(enc_rm(b'', b'\x81', R(RCX), 4, _u32(3), w=32))  # and ecx, 3
    a.emit(ff_unary(0, R(RCX), 32))            # inc ecx
    a.emit(mov_rr(RAX, RDI, 32))               # mov eax, edi
    a.emit(enc_rm(b'', b'\x39', R(RAX), RSI, w=32))  # cmp eax, esi
    a.label('top')
    a.emit(mov_rm_r(R(R8), RAX, 32))           # mov r8d, eax (no flags)
    a.loop8(0xE1, 'top')                       # loope top
    a.emit(RET)


# ---------------------------------------------------------------------------
# Rotates / shifts-through-carry / double shifts.
# ---------------------------------------------------------------------------
def f_rotate(a):
    # rol/ror/rcl/rcr imm+1+cl counts across widths.
    a.emit(mov_rr(RAX, RDI, 64))
    a.emit(enc_rm(b'', b'\xc1', R(RAX), 0, _u8(3), w=64))   # rol rax, 3
    a.emit(enc_rm(b'', b'\xd3', R(RCX), 1, w=64))           # ror rcx, cl
    a.emit(enc_rm(b'', b'\xd1', R(RDX), 2, w=64))           # rcl rdx, 1
    a.emit(enc_rm(b'', b'\xc1', R(RBX), 3, _u8(5), w=64))   # rcr rbx, 5
    a.emit(enc_rm(b'', b'\xc1', R(RSI), 0, _u8(17), w=32))  # rol esi, 17
    a.emit(RET)


def f_rcl_rcr_cl(a):
    # rcl/rcr with CL count — exercises the (w+1)-bit rotate path.
    a.emit(enc_rm(b'', b'\xd3', R(RSI), 2, w=64))           # rcl rsi, cl
    a.emit(enc_rm(b'', b'\xd3', R(RDI), 3, w=64))           # rcr rdi, cl
    a.emit(RET)


def f_shld_shrd(a):
    # shld/shrd imm + cl forms, reg + mem dsts, 32/64-bit.
    a.emit(mov_rr(RAX, RDI, 64))
    a.emit(mov_rr(RBX, RSI, 64))
    a.emit(enc_rm(b'', b'\x0f\xa4', R(RAX), RBX, _u8(5), w=64))  # shld rax,rbx,5
    a.emit(enc_rm(b'', b'\x0f\xad', R(RCX), RDX, w=64))         # shrd rcx,rdx,cl
    a.emit(enc_rm(b'', b'\x0f\xa4', M(base=RDI), RSI, _u8(11), w=64))
    # shld qword [rdi], rsi, 11 — mem dst
    a.emit(enc_rm(b'', b'\x0f\xac', R(R8), R9, _u8(3), w=32))   # shrd r8d,r9d,3
    a.emit(RET)


# ---------------------------------------------------------------------------
# misc single-insn classes: cwde family, imul 3-op, movsxd, far loads,
# movbe/movdiri, adcx, cmpxchg8b, BMI1/2, nop/prefetch/fence hints,
# and the undecodable-in-64-bit bytes (bound/arpl/salc).
# ---------------------------------------------------------------------------
def f_cwde(a):
    # cbw / cwde / cdqe + cdq / cqo / cwd — sign-extension chains.
    a.emit(b'\x98')                            # cbw
    a.emit(b'\x66\x98')                        # cwde
    a.emit(b'\x48\x98')                        # cdqe
    a.emit(b'\x99')                            # cdq
    a.emit(b'\x48\x99')                        # cqo
    a.emit(b'\x66\x99')                        # cwd
    a.emit(RET)


def f_imul3(a):
    # imul r, r/m, imm8/imm32 + movsxd reg/mem forms.
    a.emit(enc_rm(b'', b'\x6b', R(RDI), RAX, _i8(7), w=64))    # imul rax,rdi,7
    a.emit(enc_rm(b'', b'\x69', R(RSI), RCX, _i32(0x12345), w=64))
    # imul rcx, rsi, 0x12345
    a.emit(enc_rm(b'', b'\x6b', R(RBX), RAX, _i8(-5), w=32))   # imul eax,ebx,-5
    a.emit(enc_rm(b'', b'\x63', R(RDX), RCX, w=64))            # movsxd rcx, edx
    a.emit(enc_rm(b'', b'\x63', M(base=RDI), RAX, w=64))       # movsxd rax,[rdi]
    a.emit(RET)


def f_farload(a):
    # lfs/lgs/lss — far-pointer loads; only the offset reaches the GPR.
    a.emit(enc_rm(b'', b'\x0f\xb4', M(base=RDI), RAX, w=32))   # lfs eax, [rdi]
    a.emit(enc_rm(b'', b'\x0f\xb5', M(base=RSI), RDX, w=64))   # lgs rdx, [rsi]
    a.emit(enc_rm(b'', b'\x0f\xb2', M(base=RCX), RBX, w=32))   # lss ebx, [rcx]
    a.emit(RET)


def f_movbe_diri(a):
    # movbe load/store (byte-swapped) + movdiri (non-temporal store).
    a.emit(enc_rm(b'', b'\x0f\x38\xf0', M(base=RDI), RAX, w=32))  # movbe eax,[rdi]
    a.emit(enc_rm(b'', b'\x0f\x38\xf1', M(base=RSI), RCX, w=32))  # movbe [rsi],ecx
    a.emit(enc_rm(b'', b'\x0f\x38\xf0', M(base=RDX), RBX, w=64))  # movbe rbx,[rdx]
    a.emit(enc_rm(b'', b'\x0f\x38\xf8', M(base=RCX), RDX, w=64))  # movdiri [rcx],rdx
    a.emit(RET)


def f_adcx(a):
    # adcx r64,r64 / r32,r32 / mem — ADX carry flag (ADOX not decoded by
    # this Zydis build — see x64_backend_tests.cpp note).
    a.emit(mov_rr(RAX, RDI, 64))
    a.emit(mov_rr(RBX, RSI, 64))
    a.emit(b'\x66\x48\x0f\x38\xf6\xc3')                 # adcx rax, rbx
    a.emit(enc_rm(b'\x66', b'\x0f\x38\xf6', M(base=RDI), RDX, w=64))
    # adcx rdx, [rdi]
    a.emit(enc_rm(b'\x66', b'\x0f\x38\xf6', R(RCX), R8, w=32))
    # adcx r8d, ecx
    a.emit(RET)


def f_cmpxchg8b(a):
    # cmpxchg8b [r8] — edx:eax vs m64, ecx:ebx store-back on equal.
    a.emit(mov_rr(RAX, RDI, 64))
    a.emit(mov_rr(RDX, RSI, 64))
    a.emit(enc_rm(b'', b'\x0f\xc7', M(base=R8), 1, w=32))   # cmpxchg8b [r8]
    a.emit(RET)


# BMI1/BMI2 — byte encodings verified against the backend-test vectors
# (x64_backend_tests.cpp lines ~455-475). All forms land in the int
# fragment: andn/bzhi/bextr/shlx/shrx/sarx -> Bin/Un/Select/maskTo;
# blsr/blsmsk/blsi -> And/Sub/Neg/Xor; mulx -> Mul + mulh64 intrinsic;
# pdep/pext -> intrinsics 15/16; rorx -> rotate-by-imm path.
def f_bmi(a):
    a.emit(b'\xc4\xe2\xf0\xf2\xc8')                 # andn rcx, rcx, rax
    a.emit(b'\xc4\xe2\x70\xf2\xc8')                 # andn ecx, ecx, eax
    a.emit(b'\xc4\xe2\xfb\xf5\xc1')                 # pdep rax, rax, rcx
    a.emit(b'\xc4\xe2\xfa\xf5\xc1')                 # pext rax, rax, rcx
    a.emit(b'\xc4\xe2\xf8\xf5\xc1')                 # bzhi rax, rcx, rax
    a.emit(b'\xc4\xe2\x78\xf7\xc1')                 # bextr eax, ecx, eax
    a.emit(b'\xc4\xe2\x7b\xf7\xc1')                 # shrx eax, ecx, eax
    a.emit(b'\xc4\xe2\x7a\xf7\xc1')                 # sarx eax, ecx, eax
    a.emit(b'\xc4\xe2\x79\xf7\xc1')                 # shlx eax, ecx, eax
    a.emit(b'\xc4\xe2\xfb\xf7\xc1')                 # shrx rax, rcx, rax
    a.emit(b'\xc4\xe2\x78\xf3\xc9')                 # blsr eax, ecx
    a.emit(b'\xc4\xe2\x78\xf3\xd1')                 # blsmsk eax, ecx
    a.emit(b'\xc4\xe2\x78\xf3\xd9')                 # blsi eax, ecx
    a.emit(b'\xc4\xe2\xfb\xf6\xc1')                 # mulx rax, rax, rcx
    a.emit(b'\xc4\xe3\x7b\xf0\xc3\x05')             # rorx eax, ebx, 5
    a.emit(b'\xc4\xe3\xfb\xf0\xc3\x05')             # rorx rax, rbx, 5
    a.emit(RET)


def f_hints(a):
    # endbr64 / pause / nop / multi-byte nop / prefetch / lfence — all
    # lift to zero stmts + Fall (exercises empty InsnGroup ranges).
    a.emit(b'\xf3\x0f\x1e\xfa')                     # endbr64
    a.emit(b'\xf3\x90')                             # pause
    a.emit(b'\x90')                                 # nop
    a.emit(b'\x0f\x1f\x00')                         # nop dword [rax]
    a.emit(b'\x0f\x18\x07')                         # prefetchnta [rdi]
    a.emit(b'\x0f\xae\xe8')                         # lfence
    a.emit(RET)


def _trap_badbyte(a, bad):
    _trap_prelude(a)
    a.emit(bad)
    a.emit(RET)                                     # unreachable


def f_decode_halt_bound(a):
    _trap_badbyte(a, b'\x62\xc0')                   # bound eax, eax (UD in 64-bit)


def f_decode_halt_arpl(a):
    _trap_badbyte(a, b'\x63\xc0')                   # arpl eax, eax (UD in 64-bit)


def f_decode_halt_salc(a):
    _trap_badbyte(a, b'\xd6')                       # salc (undocumented/UD)


# Representative unsupported-class probes — these MUST report
# "unsupported" in the difftest (documented gaps, not silent passes):
# opaque-value producers and >8-byte / xmm stores.
def f_cpuid(a):
    _trap_prelude(a)
    a.emit(b'\x0f\xa2')                             # cpuid -> opaque assigns
    a.emit(RET)


def f_rdtsc(a):
    _trap_prelude(a)
    a.emit(b'\x0f\x31')                             # rdtsc -> opaque assigns
    a.emit(RET)


def f_rdrand(a):
    _trap_prelude(a)
    a.emit(b'\x48\x0f\xc7\xf0')                     # rdrand rax -> opaque
    a.emit(RET)


def f_maskmovdqu(a):
    _trap_prelude(a)
    a.emit(b'\x66\x0f\xf7\xc1')                     # maskmovdqu xmm0, xmm1
    a.emit(RET)


# Ordered corpus: (name, builder, needs_imm64_patch?) — f_dyncall and
# f_indirect_jmp embed the ABSOLUTE address of f_helper as an imm64;
# f_mem_abs embeds g_val's absolute address. Patches are applied after
# layout because call targets depend on final offsets.
FUNCS = [
    ('f_leaf', f_leaf),
    ('f_add', f_add),
    ('f_sub', f_sub),
    ('f_imul', f_imul),
    ('f_logic', f_logic),
    ('f_alu32', f_alu32),
    ('f_shift_cl', f_shift_cl),
    ('f_shift_imm', f_shift_imm),
    ('f_incdec', f_incdec),
    ('f_adc_sbb', f_adc_sbb),
    ('f_bswap_xchg', f_bswap_xchg),
    ('f_cmp_jcc', f_cmp_jcc),
    ('f_jcc_flags', f_jcc_flags),
    ('f_jcc_more', f_jcc_more),
    ('f_setcc', f_setcc),
    ('f_cmov', f_cmov),
    ('f_ext', f_ext),
    ('f_load', f_load),
    ('f_store8', f_store8),
    ('f_partial', f_partial),
    ('f_alu_imm', f_alu_imm),
    ('f_lea', f_lea),
    ('f_helper', f_helper),
    ('f_mid', f_mid),
    ('f_call', f_call),
    ('f_nested', f_nested),
    ('f_dyncall', f_dyncall),
    ('f_indirect_jmp', f_indirect_jmp),
    ('f_loop', f_loop),
    ('f_pushpop', f_pushpop),
    ('f_mem_abs', f_mem_abs),
    ('f_test', f_test),
    ('f_mul', f_mul),
    ('f_div', f_div),
    ('f_crc32', f_crc32),
    ('f_div32', f_div32),
    ('f_idiv32', f_idiv32),
    ('f_div8', f_div8),
    ('f_syscall', f_syscall),
    ('f_sysenter', f_sysenter),
    ('f_int3', f_int3),
    ('f_int_imm', f_int_imm),
    ('f_int1', f_int1),
    ('f_hlt', f_hlt),
    ('f_ud1', f_ud1),
    ('f_ud2', f_ud2),
    ('f_decode_halt', f_decode_halt),
    ('f_decode_halt_after_ret', f_decode_halt_after_ret),
    ('f_xadd', f_xadd),
    ('f_xadd32', f_xadd32),
    ('f_cmpxchg', f_cmpxchg),
    ('f_lock_alu', f_lock_alu),
    ('f_str_movs', f_str_movs),
    ('f_str_stos_lods', f_str_stos_lods),
    ('f_str_scas_cmps', f_str_scas_cmps),
    ('f_str_rep', f_str_rep),
    ('f_str_std', f_str_std),
    ('f_bitscan', f_bitscan),
    ('f_bitops', f_bitops),
    ('f_xlat', f_xlat),
    ('f_flagbyte', f_flagbyte),
    ('f_flagops', f_flagops),
    ('f_pushf_popf', f_pushf_popf),
    ('f_jrcxz', f_jrcxz),
    ('f_loop_insn', f_loop_insn),
    ('f_loope', f_loope),
    ('f_rotate', f_rotate),
    ('f_rcl_rcr_cl', f_rcl_rcr_cl),
    ('f_shld_shrd', f_shld_shrd),
    ('f_cwde', f_cwde),
    ('f_imul3', f_imul3),
    ('f_farload', f_farload),
    ('f_movbe_diri', f_movbe_diri),
    ('f_adcx', f_adcx),
    ('f_cmpxchg8b', f_cmpxchg8b),
    ('f_bmi', f_bmi),
    ('f_hints', f_hints),
    ('f_decode_halt_bound', f_decode_halt_bound),
    ('f_decode_halt_arpl', f_decode_halt_arpl),
    ('f_decode_halt_salc', f_decode_halt_salc),
    ('f_cpuid', f_cpuid),
    ('f_rdtsc', f_rdtsc),
    ('f_rdrand', f_rdrand),
    ('f_maskmovdqu', f_maskmovdqu),
]

# Symbols that embed an absolute imm64 needing a post-layout patch:
#   (func_name, imm_offset_in_func, target_kind, target_name)
# imm_offset is the byte offset of the 8-byte immediate inside the
# emitted function (48 B8+rd = 2-byte opcode then imm64).
IMM64_PATCHES = [
    ('f_dyncall', 2, 'func', 'f_helper'),
    ('f_indirect_jmp', 2, 'func', 'f_helper'),
    ('f_mem_abs', 2, 'data', 'g_val'),
]

TEXT = b''
FUNC_ADDR = {}
# First pass: emit each function at TEXT_ADDR + running offset. Branch
# fixups inside Asm resolve at finish() against label addresses; the
# ext map carries earlier functions' absolute addresses for the
# cross-function call/jmp targets (all callers are listed after
# f_helper). imm64 absolute patches are applied in a second pass.
for name, builder in FUNCS:
    FUNC_ADDR[name] = TEXT_ADDR + len(TEXT)
    a = Asm(TEXT_ADDR + len(TEXT), ext=FUNC_ADDR)
    builder(a)
    TEXT += a.finish()

# Patch imm64 absolute addresses (movabs B8+rd: REX.W at +0, opcode at
# +1, imm64 at +2).
TEXT_B = bytearray(TEXT)
for fname, off, kind, tname in IMM64_PATCHES:
    fbase = FUNC_ADDR[fname]
    pos = fbase - TEXT_ADDR + off
    target = FUNC_ADDR[tname] if kind == 'func' else DATA_ADDR
    TEXT_B[pos:pos + 8] = _u64(target)
TEXT = bytes(TEXT_B)

# .data: g_val (u64) + g_buf (16 bytes) — enough for the absolute
# store/load function.
DATA = struct.pack('<Q', 0x1122334455667788) + bytes(16)
G_VAL_ADDR = DATA_ADDR
G_BUF_ADDR = DATA_ADDR + 8

# ---- string tables ----
STRTAB = b'\x00' + b'\x00'.join(n.encode() for n, _ in FUNCS) + \
    b'\x00g_val\x00g_buf\x00'
NAME_OFF = {}
off = 1
for n, _ in FUNCS:
    NAME_OFF[n] = off
    off += len(n) + 1
NAME_GVAL = off
NAME_GBUF = off + len('g_val') + 1

SHSTRTAB = b'\x00.text\x00.data\x00.symtab\x00.strtab\x00.shstrtab\x00'
SH_TEXT = SHSTRTAB.index(b'.text')
SH_DATA = SHSTRTAB.index(b'.data')
SH_SYMTAB = SHSTRTAB.index(b'.symtab')
SH_STRTAB = SHSTRTAB.index(b'.strtab')
SH_SHSTRTAB = SHSTRTAB.index(b'.shstrtab')

# Function extents: each function runs to the next function's start;
# the last runs to end of .text.
SYMS = [(0, 0x00, 0, 0, 0, 0)]  # null
sorted_funcs = sorted(FUNC_ADDR.items(), key=lambda kv: kv[1])
for idx, (name, addr) in enumerate(sorted_funcs):
    end = (sorted_funcs[idx + 1][1] if idx + 1 < len(sorted_funcs)
           else TEXT_ADDR + len(TEXT))
    SYMS.append((NAME_OFF[name], 0x12, 0, 1, addr, end - addr))
# g_val / g_buf objects in .data
SYMS.append((NAME_GVAL, 0x11, 0, 2, G_VAL_ADDR, 8))
SYMS.append((NAME_GBUF, 0x11, 0, 2, G_BUF_ADDR, 16))

SYM_ENT = 24


def p16(v): return struct.pack('<H', v)
def p32(v): return struct.pack('<I', v)
def p64(v): return struct.pack('<Q', v)


def build() -> bytes:
    ehdr_size = 64
    phent = 56
    phnum = 2
    phdrs_off = ehdr_size
    text_off = phdrs_off + phent * phnum          # 176
    data_off = (text_off + len(TEXT) + 7) & ~7
    strtab_off = data_off + len(DATA)
    shstrtab_off = strtab_off + len(STRTAB)
    sym_off = (shstrtab_off + len(SHSTRTAB) + 7) & ~7
    shoff = (sym_off + len(SYMS) * SYM_ENT + 7) & ~7
    shnum = 6

    entry = FUNC_ADDR['f_leaf']

    # ELF64 header
    ident = b'\x7fELF' + bytes([2, 1, 1, 0]) + bytes(8)
    ehdr = ident
    ehdr += p16(2)          # ET_EXEC
    ehdr += p16(62)         # EM_X86_64
    ehdr += p32(1)          # EV_CURRENT
    ehdr += p64(entry)      # e_entry
    ehdr += p64(phdrs_off)  # e_phoff
    ehdr += p64(shoff)      # e_shoff
    ehdr += p32(0)          # e_flags
    ehdr += p16(ehdr_size)  # e_ehsize
    ehdr += p16(phent)      # e_phentsize
    ehdr += p16(phnum)      # e_phnum
    ehdr += p16(64)         # e_shentsize
    ehdr += p16(shnum)      # e_shnum
    ehdr += p16(5)          # e_shstrndx
    assert len(ehdr) == ehdr_size

    # program headers: PT_LOAD RX (.text), PT_LOAD RW (.data)
    ph = b''
    ph += p32(1) + p32(5) + p64(text_off) + p64(TEXT_ADDR) + \
        p64(TEXT_ADDR)
    ph += p64(len(TEXT)) + p64(len(TEXT)) + p64(0x1000)
    ph += p32(1) + p32(6) + p64(data_off) + p64(DATA_ADDR) + \
        p64(DATA_ADDR)
    ph += p64(len(DATA)) + p64(len(DATA)) + p64(0x1000)
    assert len(ph) == phent * phnum

    def shdr(name, typ, flags, addr, off, size, link=0, info=0,
             align=1, entsize=0):
        return (p32(name) + p32(typ) + p64(flags) + p64(addr) + p64(off) +
                p64(size) + p32(link) + p32(info) + p64(align) +
                p64(entsize))

    sh = b''
    sh += bytes(64)  # section 0
    sh += shdr(SH_TEXT, 1, 0x6, TEXT_ADDR, text_off, len(TEXT),
               align=16)                                # PROGBITS ALLOC|EXEC
    sh += shdr(SH_DATA, 1, 0x3, DATA_ADDR, data_off, len(DATA),
               align=8)                                 # PROGBITS ALLOC|WRITE
    sh += shdr(SH_SYMTAB, 2, 0, 0, sym_off, len(SYMS) * SYM_ENT,
               link=4, info=1, align=8, entsize=SYM_ENT)
    sh += shdr(SH_STRTAB, 3, 0, 0, strtab_off, len(STRTAB))
    sh += shdr(SH_SHSTRTAB, 3, 0, 0, shstrtab_off, len(SHSTRTAB))
    assert len(sh) == shnum * 64

    sym = b''
    for name, info, other, shndx, value, size in SYMS:
        sym += p32(name) + bytes([info, other]) + p16(shndx) + \
            p64(value) + p64(size)
    assert len(sym) == len(SYMS) * SYM_ENT

    blob = bytearray(shoff + len(sh))
    blob[0:len(ehdr)] = ehdr
    blob[phdrs_off:phdrs_off + len(ph)] = ph
    blob[text_off:text_off + len(TEXT)] = TEXT
    blob[data_off:data_off + len(DATA)] = DATA
    blob[strtab_off:strtab_off + len(STRTAB)] = STRTAB
    blob[shstrtab_off:shstrtab_off + len(SHSTRTAB)] = SHSTRTAB
    blob[sym_off:sym_off + len(sym)] = sym
    blob[shoff:shoff + len(sh)] = sh
    return bytes(blob)


def main() -> int:
    out = Path(sys.argv[1])
    out.write_bytes(build())
    print(f"wrote {out} ({out.stat().st_size} bytes): "
          f"{len(FUNCS)} functions, entry=0x{FUNC_ADDR['f_leaf']:x}, "
          f"g_val@0x{G_VAL_ADDR:x}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
