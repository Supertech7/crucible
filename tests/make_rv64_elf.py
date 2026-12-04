#!/usr/bin/env python3
"""Synthesize a minimal little-endian RV64 ELF64 executable for --image tests.

No RISC-V toolchain is required: the ELF64 container and the instructions
are hand-assembled here (same approach as the in-code BinaryImage fixtures
in tests/rv64_cfg_tests.cpp and the encoders in tests/rv64_exec_difftest.py,
both verified against libs/dc_arch/src/rv64_decode.cpp).

Layout (all addresses/vaddrs are absolute):
    .text @ 0x10000:
        add    @0x10000: add a0, a1, a2 ; ret        (8 bytes)
        caller @0x10008: jal x0, add   ; ret        (8 bytes, tail call)
        <difftest functions>          appended from 0x10010 — see FUNCS
    .data @ 0x20000: one u64 (8 bytes) — object symbol g_val
    entry point (e_entry) = 0x10008 (caller)

Two outputs are produced:
  argv[1] -> the canonical minimal fixture (add/caller/g_val) used by
             image_checks / gdb_image_cli / emulate_image_checks.
  argv[2] -> an extended fixture that additionally appends the difftest
             function corpus (19 functions covering integer ALU/M ops,
             *W word ops, Zbb/Zba/Zbs/Zicond-free bitmanip, branches,
             lui/auipc, loads/stores of every width, direct/indirect/
             compressed calls, and an unconditional jump) used by
             tests/ir_difftest_rv64.cpp.

Sections: null, .text, .data, .symtab, .strtab, .shstrtab.
Program headers: PT_LOAD RX over .text, PT_LOAD RW over .data.
"""

import struct
import sys
from pathlib import Path

TEXT_ADDR = 0x10000
DATA_ADDR = 0x20000
ADD_ADDR = TEXT_ADDR
CALLER_ADDR = TEXT_ADDR + 8
ENTRY = CALLER_ADDR

# ---- instruction encoders (verified against tests/rv64_exec_difftest.py /
# libs/dc_arch/src/rv64_decode.cpp) ----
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


# RV64C halfword encoders (subset of tests/rv64_exec_difftest.py).
def _c_imm6(imm):
    return (((imm >> 5) & 1) << 12, imm & 31)


def c_addi(rd, imm):
    b12, lo = _c_imm6(imm)
    return ((0 << 13) | b12 | ((rd & 31) << 7) | (lo << 2) | 1)


def c_li(rd, imm):
    b12, lo = _c_imm6(imm)
    return ((2 << 13) | b12 | ((rd & 31) << 7) | (lo << 2) | 1)


def c_jalr(rs1):
    # jalr x1, 0(rs1): compressed call — link reg is ra implicitly.
    return ((4 << 13) | (1 << 12) | ((rs1 & 31) << 7) | 2)


# ---- base encodings (kept from the original fixture) ----
# add a0, a1, a2  (OP, funct7=0, funct3=0, rd=10, rs1=11, rs2=12)
ADD_A0_A1_A2 = R(0, 0, 12, 11, 10, 0x33)
# jalr x0, 0(ra) == ret
RET = 0x00008067


def jal(rd: int, offset: int) -> int:
    """Encode JAL (opcode 0x6f) for a pc-relative `offset` (multiple of 2)."""
    assert offset % 2 == 0
    imm = offset & 0x1FFFFF  # 21-bit signed immediate
    inst = 0x6F
    inst |= rd << 7
    inst |= ((imm >> 12) & 0xFF) << 12      # imm[19:12]
    inst |= ((imm >> 11) & 0x1) << 20       # imm[11]
    inst |= ((imm >> 1) & 0x3FF) << 21      # imm[10:1]
    inst |= ((imm >> 20) & 0x1) << 31       # imm[20]
    return inst


# caller: jal x0, add (tail call, offset = ADD_ADDR - CALLER_ADDR = -8)
#         ; ret (unreachable padding keeps the symbol size at 8)
CALLER_JAL = jal(0, ADD_ADDR - CALLER_ADDR)

# Register numbers (x0..x31).
X0, RA, SP, GP, TP, T0, T1, T2, S0, S1 = range(10)
A0, A1, A2, A3, A4, A5, A6, A7 = range(10, 18)
S1 = 9
T3, T4, T5, T6 = 28, 29, 30, 31

GVAL_ADDR = DATA_ADDR  # 0x20000
GVAL_HI = GVAL_ADDR >> 12  # lui imm20 for absolute addressing
ADD_HI = ADD_ADDR >> 12    # 0x10

# ---------------------------------------------------------------------------
# Difftest function table.
#
# Each entry: (name, items). Items:
#   ('w', word)              4-byte instruction
#   ('h', half)              2-byte compressed instruction
#   ('label', name)          position marker (no bytes)
#   ('B', label, f3, rs2, rs1)  branch, pc-relative to label
#   ('J', label, rd)         jal, pc-relative to label
#   ('JAL', abs_addr, rd)    jal to an absolute address (cross-function)
#   ('ABS', rd, 'name')      materialize _func_addrs['name'] into rd
#                            (lui+addi pair; expanded in build_func_bytes)
# asm_func() resolves labels/fixups in two passes.
# ---------------------------------------------------------------------------

def asm_func(base, items):
    # Pass 1: label offsets (bytes from function base).
    pc = 0
    labels = {}
    for it in items:
        t = it[0]
        if t == 'label':
            labels[it[1]] = pc
        elif t == 'w':
            pc += 4
        elif t == 'h':
            pc += 2
        elif t == 'ABS':
            pc += 8  # lui+addi pair (expanded in build_func_bytes)
        else:  # B / J / JAL
            pc += 4
    # Pass 2: emit.
    out = bytearray()
    pc = 0
    for it in items:
        t = it[0]
        if t == 'label':
            continue
        if t == 'w':
            out += struct.pack('<I', it[1] & 0xFFFFFFFF)
            pc += 4
        elif t == 'h':
            out += struct.pack('<H', it[1] & 0xFFFF)
            pc += 2
        elif t == 'B':
            off = labels[it[1]] - pc
            assert off % 2 == 0 and -4096 <= off < 4096, \
                f"B out of range {off} in {items}"
            out += struct.pack('<I', B(off, it[2], it[3], it[4]))
            pc += 4
        elif t == 'J':
            off = labels[it[1]] - pc
            assert off % 2 == 0 and -1048576 <= off < 1048576, \
                f"J out of range {off}"
            out += struct.pack('<I', J(off, it[2]))
            pc += 4
        elif t == 'JAL':
            # it[1] may be None for cross-function calls patched later;
            # emit a placeholder jal x0-free encoding (size is what
            # matters for the address pass).
            tgt = it[1] if it[1] is not None else base + pc
            off = tgt - (base + pc)
            assert off % 2 == 0 and -1048576 <= off < 1048576, \
                f"JAL out of range {off} to 0x{it[1]:x}"
            out += struct.pack('<I', J(off, it[2]))
            pc += 4
        elif t == 'ABS':
            # Only reached by the sizing pass (build_func_bytes expands
            # 'ABS' into concrete lui+addi words); emit padding — the
            # byte count is what matters here.
            out += b'\0' * 8
            pc += 8
        else:
            raise AssertionError(it)
    return bytes(out)


FUNCS = [
    # RV64I ALU: sub + full M-extension set (mul/div/rem families).
    ("sub", [
        ('w', R(0x20, 0, A2, A1, A0, 0x33)),   # sub a0,a1,a2
        ('w', RET),
    ]),
    ("mul64", [
        ('w', R(1, 3, A2, A1, A0, 0x33)),      # mulhu a0,a1,a2
        ('w', R(1, 1, A3, A1, A1, 0x33)),      # mulh a1,a1,a3
        ('w', R(1, 2, A3, A2, A2, 0x33)),      # mulhsu a2,a2,a3
        ('w', RET),
    ]),
    ("divrem", [
        ('w', R(1, 4, A2, A1, A0, 0x33)),      # div a0,a1,a2
        ('w', R(1, 6, A2, A1, A3, 0x33)),      # rem a3,a1,a2
        ('w', R(1, 5, A2, A1, A4, 0x33)),      # divu a4,a1,a2
        ('w', R(1, 7, A2, A1, A5, 0x33)),      # remu a5,a1,a2
        ('w', RET),
    ]),
    ("shift", [
        ('w', R(0, 1, A2, A1, A0, 0x33)),      # sll a0,a1,a2
        ('w', R(0, 5, A3, A1, A1, 0x33)),      # srl a1,a1,a3
        ('w', R(0x20, 5, A3, A2, A2, 0x33)),   # sra a2,a2,a3
        ('w', RET),
    ]),
    ("logic", [
        ('w', R(0x20, 0, A2, A1, A0, 0x33)),      # sub a0,a1,a2
        ('w', R(0, 4, A3, A1, A1, 0x33)),        # xor a1,a1,a3
        ('w', R(0, 6, A2, A1, A2, 0x33)),        # or a2,a1,a2
        ('w', R(0, 7, A3, A1, A3, 0x33)),        # and a3,a1,a3
        ('w', R(0, 2, A2, A1, A0, 0x33)),        # slt a0,a1,a2
        ('w', R(0, 3, A3, A1, A1, 0x33)),      # sltu a1,a1,a3
        ('w', I(7, 2, A2, A2, 0x13)),          # slti a2,a2,7
        ('w', I(0xFF, 7, A3, A3, 0x13)),       # andi a3,a3,0xff
        ('w', I(0x100, 6, A4, A4, 0x13)),      # ori a4,a4,0x100
        ('w', I(-1, 4, A5, A5, 0x13)),         # xori a5,a5,-1
        ('w', RET),
    ]),
    # *W word ops: addiw + OP-32 forms — the IR v2 Extract/SignExt path.
    ("wops", [
        ('w', I(7, 0, A1, A0, 0x1B)),          # addiw a0,a1,7
        ('w', R(0, 0, A2, A1, A1, 0x3B)),      # addw a1,a1,a2
        ('w', R(0x20, 0, A3, A2, A2, 0x3B)),   # subw a2,a2,a3
        ('w', R(0, 1, A1, A3, A3, 0x3B)),      # sllw a3,a3,a1
        ('w', R(0, 5, A2, A4, A4, 0x3B)),      # srlw a4,a4,a2
        ('w', R(0x20, 5, A3, A5, A5, 0x3B)),   # sraw a5,a5,a3
        ('w', RET),
    ]),
    ("wmul", [
        ('w', R(1, 0, A2, A1, A0, 0x3B)),      # mulw a0,a1,a2
        ('w', R(1, 4, A3, A1, A1, 0x3B)),      # divw a1,a1,a3
        ('w', R(1, 5, A3, A2, A2, 0x3B)),      # divuw a2,a2,a3
        ('w', R(1, 6, A1, A3, A3, 0x3B)),      # remw a3,a3,a1
        ('w', R(1, 7, A2, A4, A4, 0x3B)),      # remuw a4,a4,a2
        ('w', RET),
    ]),
    # Zbb unary (clz/ctz/cpop/sext.b/sext.h) + orc.b/rev8.
    ("zbb", [
        ('w', I(0x600, 1, A1, A0, 0x13)),      # clz a0,a1
        ('w', I(0x601, 1, A2, A1, 0x13)),      # ctz a1,a2
        ('w', I(0x602, 1, A3, A2, 0x13)),      # cpop a2,a3
        ('w', I(0x604, 1, A4, A3, 0x13)),      # sext.b a3,a4
        ('w', I(0x605, 1, A5, A4, 0x13)),      # sext.h a4,a5
        ('w', I(0x287, 5, A6, A5, 0x13)),      # orc.b a5,a6
        ('w', I(0x698, 5, A1, A6, 0x13)),      # rev8 a6,a1
        ('w', RET),
    ]),
    # Zba shNadd + Zbs bit insert/extract + rol/ror + min/max +
    # zext.h/add.uw/shNadd.uw.
    ("bitmanip", [
        ('w', R(0x10, 2, A2, A1, A0, 0x33)),   # sh1add a0,a1,a2
        ('w', R(0x10, 4, A3, A1, A1, 0x33)),   # sh2add a1,a1,a3
        ('w', R(0x30, 1, A3, A2, A2, 0x33)),   # rol a2,a2,a3
        ('w', R(0x30, 5, A1, A3, A3, 0x33)),   # ror a3,a3,a1
        ('w', R(0x05, 4, A5, A4, A4, 0x33)),   # min a4,a4,a5
        ('w', R(0x05, 7, A2, A5, A5, 0x33)),   # maxu a5,a5,a2
        ('w', R(0x14, 1, A2, A0, A0, 0x33)),   # bset a0,a0,a2
        ('w', R(0x24, 1, A2, A1, A1, 0x33)),   # bclr a1,a1,a2
        ('w', R(0x34, 1, A3, A2, A2, 0x33)),   # binv a2,a2,a3
        ('w', R(0x24, 5, A1, A3, A3, 0x33)),   # bext a3,a3,a1
        ('w', R(0x04, 4, X0, A4, A4, 0x33)),   # zext.h a4,a4 (OP space)
        ('w', R(0x04, 0, A2, A5, A5, 0x3B)),   # add.uw a5,a5,a2
        ('w', R(0x10, 2, A3, A0, A0, 0x3B)),   # sh1add.uw a0,a0,a3
        ('w', RET),
    ]),
    # Conditional branches (CondJump terminators).
    ("branchy", [
        ('B', 'L1', 0, A1, A0),                # beq a0,a1,L1
        ('w', I(1, 0, A0, A0, 0x13)),          # addi a0,a0,1
        ('label', 'L1'),
        ('B', 'L2', 1, A3, A2),                # bne a2,a3,L2
        ('w', I(2, 0, A0, A0, 0x13)),          # addi a0,a0,2
        ('label', 'L2'),
        ('B', 'L3', 4, A1, A0),                # blt a0,a1,L3
        ('w', I(4, 0, A0, A0, 0x13)),          # addi a0,a0,4
        ('label', 'L3'),
        ('w', RET),
    ]),
    # Unconditional intra-function jump (Jump terminator).
    ("jmp", [
        ('J', 'L', X0),                        # jal x0, L
        ('w', I(1, 0, A0, A0, 0x13)),          # addi a0,a0,1 (skipped)
        ('w', I(2, 0, A0, A0, 0x13)),          # addi a0,a0,2 (skipped)
        ('label', 'L'),
        ('w', RET),
    ]),
    # lui/auipc materialization.
    ("lui", [
        ('w', U(0x12345000, T0, 0x37)),        # lui t0,0x12345
        ('w', I(-1, 0, T0, A0, 0x13)),         # addi a0,t0,-1
        ('w', U(0, T1, 0x17)),                 # auipc t1,0
        ('w', I(32, 0, T1, A1, 0x13)),         # addi a1,t1,32
        ('w', RET),
    ]),
    # Mixed 4-byte + compressed insns (2-byte fetch path).
    ("caddi", [
        ('w', I(5, 0, A0, A0, 0x13)),          # addi a0,a0,5
        ('h', c_addi(A0, 3)),                  # c.addi a0,a0,3
        ('h', c_li(A1, -7)),                   # c.li a1,-7
        ('w', RET),
    ]),
    # Loads of every width/sign through an absolute address (g_val).
    ("memrd", [
        ('w', U(GVAL_HI << 12, T0, 0x37)),     # lui t0,0x20 -> 0x20000
        ('w', I(0, 3, T0, A0, 0x03)),          # ld a0,0(t0)
        ('w', I(0, 2, T0, A1, 0x03)),          # lw a1,0(t0)
        ('w', I(4, 6, T0, A2, 0x03)),          # lwu a2,4(t0)
        ('w', I(6, 1, T0, A3, 0x03)),          # lh a3,6(t0)
        ('w', I(0, 5, T0, A4, 0x03)),          # lhu a4,0(t0)
        ('w', I(7, 0, T0, A5, 0x03)),          # lb a5,7(t0)
        ('w', I(1, 4, T0, A6, 0x03)),          # lbu a6,1(t0)
        ('w', RET),
    ]),
    # Stores of every width through absolute + sp-relative addresses.
    ("memwr", [
        ('w', U(GVAL_HI << 12, T0, 0x37)),     # lui t0,0x20 -> 0x20000
        ('w', S(0, 3, A0, T0, 0x23)),          # sd a0,0(t0)
        ('w', S(4, 2, A1, T0, 0x23)),          # sw a1,4(t0)
        ('w', S(6, 1, A2, T0, 0x23)),          # sh a2,6(t0)
        ('w', S(7, 0, A3, T0, 0x23)),          # sb a3,7(t0)
        ('w', S(-8, 3, A4, SP, 0x23)),         # sd a4,-8(sp)
        ('w', I(-8, 2, SP, A0, 0x03)),         # lw a0,-8(sp)
        ('w', RET),
    ]),
    # Direct call (jal ra -> Call stmt + continuation frame). ra is
    # saved in s0 across the call — the callee clobbers ra with its own
    # link, and the final ret must return to the harness halt pc.
    ("call2", [
        ('w', I(0, 0, RA, S0, 0x13)),          # addi s0,ra,0 (save ra)
        ('JAL', None, RA),                     # jal ra, sub  (patched)
        ('w', I(0, 0, A1, A0, 0x13)),          # addi a0,a0,a1
        ('w', I(0, 0, S0, RA, 0x13)),          # addi ra,s0,0 (restore)
        ('w', RET),
    ]),
    # Nested call chain: call2 -> sub (Call depth 2). callchain saves ra
    # in s1 (call2 uses s0); call2 restores its own ra internally.
    ("callchain", [
        ('w', I(0, 0, RA, S1, 0x13)),          # addi s1,ra,0 (save ra)
        ('JAL', None, RA),                     # jal ra, call2 (patched)
        ('w', I(2, 0, A0, A0, 0x13)),          # addi a0,a0,2
        ('w', I(0, 0, S1, RA, 0x13)),          # addi ra,s1,0 (restore)
        ('w', RET),
    ]),
    # Indirect jump to a supported function entry (jalr x0 ->
    # IndirectJump terminator followed into `add`).
    ("idirect", [
        ('w', U(ADD_HI << 12, T0, 0x37)),      # lui t0,0x10 -> 0x10000
        ('w', I(0, 0, T0, X0, 0x67)),          # jalr x0,0(t0)
        ('w', RET),                            # unreachable padding
    ]),
    # Compressed call: c.jalr -> Call stmt with insnLen == 2 (the ra
    # link must be pc+2, exercising the 2-byte length probe). ra is
    # saved in s0 across the call, same as call2.
    ("ccall", [
        ('w', I(0, 0, RA, S0, 0x13)),          # addi s0,ra,0 (save ra)
        ('w', U(ADD_HI << 12, T0, 0x37)),      # lui t0,0x10 -> 0x10000
        ('h', c_jalr(T0)),                     # c.jalr t0 -> add
        ('h', c_addi(A0, 1)),                  # c.addi a0,a0,1
        ('w', I(0, 0, S0, RA, 0x13)),          # addi ra,s0,0 (restore)
        ('w', RET),
    ]),
    # ------------------------------------------------------------------
    # RV64A .w atomics + SYSTEM markers for the IR difftest. Memory
    # operands are sp-relative (mapped stack); the IR walker mirrors
    # Rv64Emu::execAtomicStore incl. the LR/SC reservation and the
    # sc.w Opaque-result pairing.
    # ------------------------------------------------------------------
    # int atomicok(int a): lr.w/sc.w pair, reservation held -> sc.w
    # succeeds (t1 = 0).
    ("atomicok", [
        ('w', R(0x08, 2, X0, SP, T0, 0x2F)),   # lr.w   t0, (sp)
        ('w', R(0x0C, 2, A0, SP, T1, 0x2F)),   # sc.w   t1, a0, (sp)
        ('w', R(0, 0, T1, T0, A0, 0x33)),      # add    a0, t0, t1
        ('w', RET),
    ]),
    # int atomicfail(int a): the intervening sw overlaps the reserved
    # word -> sc.w fails (t1 = 1, no store).
    ("atomicfail", [
        ('w', R(0x08, 2, X0, SP, T0, 0x2F)),   # lr.w   t0, (sp)
        ('w', S(0, 2, A0, SP, 0x23)),          # sw     a0, 0(sp)
        ('w', R(0x0C, 2, A0, SP, T1, 0x2F)),   # sc.w   t1, a0, (sp)
        ('w', R(0, 0, T1, T0, A0, 0x33)),      # add    a0, t0, t1
        ('w', RET),
    ]),
    # int atomicamo(int a): AMO chain over sp+0/4/8; amoadd.w a0,a0,(sp)
    # has rd == rs2 -> exercises the lifter's kCsrTmp staging path.
    ("atomicamo", [
        ('w', R(0x00, 2, A0, SP, A0, 0x2F)),   # amoadd.w  a0, a0, (sp)
        ('w', I(4, 0, SP, T1, 0x13)),          # addi      t1, sp, 4
        ('w', R(0x04, 2, A0, T1, T0, 0x2F)),   # amoswap.w t0, a0, 0(t1)
        ('w', I(8, 0, SP, T1, 0x13)),          # addi      t1, sp, 8
        ('w', R(0x10, 2, A0, T1, T0, 0x2F)),   # amoxor.w  t0, a0, 0(t1)
        ('w', R(0x60, 2, A0, T1, T2, 0x2F)),   # amominu.w t2, a0, 0(t1)
        ('w', R(0, 0, T0, A0, A0, 0x33)),      # add       a0, a0, t0
        ('w', R(0, 4, T2, A0, A0, 0x33)),      # xor       a0, a0, t2
        ('w', RET),
    ]),
    # int sysnop(int a): fence/fence.i/sfence.vma/wfi — single-hart
    # nops on both sides. (mret/sret/uret moved to the priv* chain:
    # they now EXECUTE the privileged return — pc = *epc — in
    # Rv64Emu and runIr, so they can no longer sit mid-function as
    # fall-through nops.)
    ("sysnop", [
        ('w', 0x0FF0000F),                     # fence
        ('w', 0x0000100F),                     # fence.i
        ('w', I(0x120, 0, 0, 0, 0x73)),        # sfence.vma x0, x0
        ('w', I(0x105, 0, 0, 0, 0x73)),        # wfi
        ('w', RET),
    ]),
    # ------------------------------------------------------------------
    # Privileged-return chain: privmret -> privsret -> privuret -> halt.
    # Each *ret jumps to the NEXT function's entry through its *epc CSR
    # (mepc/sepc/uepc), exercising Rv64Emu's mret/sret/uret execution and
    # runIr's matching divert. The csrr mstatus reads fold the status
    # updates into a0: initial mstatus=0 -> post-mret 0x80 (MPIE=1) ->
    # post-sret 0xa0 (MPIE|SPIE) -> final a0 = a0_in + 0x120.
    # ------------------------------------------------------------------
    ("privmret", [
        ('ABS', T0, 'privsret'),                 # t0 = &privsret
        ('w', I(0x341, 1, T0, 0, 0x73)),         # csrw mepc, t0
        ('w', I(0x302, 0, 0, 0, 0x73)),          # mret -> privsret
        ('w', I(9, 0, A0, A0, 0x13)),            # dead (never reached)
        ('w', RET),
    ]),
    ("privsret", [
        ('w', I(0x300, 2, 0, T2, 0x73)),         # csrr t2, mstatus
        ('w', R(0, 0, T2, A0, A0, 0x33)),        # add  a0, a0, t2 (+=0x80)
        ('ABS', T0, 'privuret'),                # t0 = &privuret
        ('w', I(0x141, 1, T0, 0, 0x73)),         # csrw sepc, t0
        ('w', I(0x102, 0, 0, 0, 0x73)),          # sret -> privuret
        ('w', I(9, 0, A0, A0, 0x13)),            # dead
        ('w', RET),
    ]),
    ("privuret", [
        ('w', I(0x300, 2, 0, T2, 0x73)),         # csrr t2, mstatus
        ('w', R(0, 0, T2, A0, A0, 0x33)),        # add  a0, a0, t2 (+=0xa0)
        ('w', U(0x7FFF0000, T0, 0x37)),          # lui  t0, 0x7fff0 = haltPc
        ('w', I(0x041, 1, T0, 0, 0x73)),         # csrw uepc, t0
        ('w', I(0x002, 0, 0, 0, 0x73)),          # uret -> haltPc
        ('w', I(9, 0, A0, A0, 0x13)),            # dead
        ('w', RET),
    ]),
    # int ecallfn(int a): ecall halts the machine run (-3) and the IR
    # reports IrOutcome::Syscall; regs at the stop are compared.
    ("ecallfn", [
        ('w', I(0, 0, 0, 0, 0x73)),            # ecall
        ('w', RET),                            # unreachable
    ]),
    # int ebreakfn(int a): ebreak is the same syscall boundary.
    ("ebreakfn", [
        ('w', I(1, 0, 0, 0, 0x73)),            # ebreak
        ('w', RET),                            # unreachable
    ]),
    # int csrrw(int a, int b): Zicsr coverage — csrrw/csrr/csrrs/csrrc
    # plus the immediate forms on mscratch (0x340) and mepc (0x341).
    # The csrrs with rd == rs1 exercises the lifter's kCsrTmp staging
    # path (same shape as the atomic .w rd==rs1/rs2 case).
    ("csrrw", [
        ('w', I(0x340, 1, A0, T0, 0x73)),      # csrrw  t0, mscratch, a0
        ('w', I(0x340, 2, X0, T1, 0x73)),      # csrr   t1, mscratch
        ('w', I(5, 0, A1, T2, 0x13)),          # addi   t2, a1, 5
        ('w', I(0x341, 1, T2, T3, 0x73)),      # csrrw  t3, mepc, t2
        ('w', I(0x341, 6, 3, T4, 0x73)),       # csrrsi t4, mepc, 3
        ('w', I(0x340, 2, T2, T2, 0x73)),      # csrrs  t2, mscratch, t2
        ('w', I(0x340, 7, T1, T5, 0x73)),      # csrrc  t5, mscratch, t1
        ('w', R(0, 0, T1, T0, A0, 0x33)),      # add    a0, t0, t1
        ('w', R(0, 4, A0, A0, T3, 0x33)),      # xor    a0, a0, t3
        ('w', R(0, 0, A0, A0, T4, 0x33)),      # add    a0, a0, t4
        ('w', R(0, 0, A0, A0, T2, 0x33)),      # add    a0, a0, t2
        ('w', R(0, 0, A0, A0, T5, 0x33)),      # add    a0, a0, t5
        ('w', RET),
    ]),
]

# Patch cross-function JAL targets now that addresses are known: functions
# are laid out sequentially from CALLER_ADDR + 8.
_func_addrs = {}
_pc = CALLER_ADDR + 8
for _name, _items in FUNCS:
    _func_addrs[_name] = _pc
    _pc += len(asm_func(_func_addrs[_name], _items))
TEXT_END = _pc

# Resolve the ('JAL', None, rd) placeholders: call2 -> sub, callchain ->
# call2.
_PATCH = {"call2": "sub", "callchain": "call2"}


def li_abs_items(rd, addr):
    """('ABS', rd, addr) expansion: lui+addi materializing a 64-bit
    absolute address (all fixture addresses are small positives)."""
    hi = (addr + 0x800) >> 12
    lo = addr - (hi << 12)
    if lo >= 0x800:
        lo -= 0x1000
        hi += 1
    assert -2048 <= lo <= 2047
    return [('w', U((hi & 0xFFFFF) << 12, rd, 0x37)),
            ('w', I(lo, 0, rd, rd, 0x13))]


def build_func_bytes(name, items):
    patched = []
    for it in items:
        if it[0] == 'JAL' and it[1] is None:
            patched.append(('JAL', _func_addrs[_PATCH[name]], it[2]))
        elif it[0] == 'ABS':
            patched.extend(li_abs_items(it[1], _func_addrs[it[2]]))
        else:
            patched.append(it)
    return asm_func(_func_addrs[name], patched)


TEXT_BASE = struct.pack("<IIII", ADD_A0_A1_A2, RET, CALLER_JAL, RET)
TEXT_FULL = TEXT_BASE + b"".join(
    build_func_bytes(_name, _items) for _name, _items in FUNCS)
assert len(TEXT_FULL) == TEXT_END - TEXT_ADDR, \
    (len(TEXT_FULL), TEXT_END - TEXT_ADDR)
DATA = struct.pack("<Q", 0x1122334455667788)

SHSTRTAB = b"\x00.text\x00.data\x00.symtab\x00.strtab\x00.shstrtab\x00"
SH_TEXT = SHSTRTAB.index(b".text")
SH_DATA = SHSTRTAB.index(b".data")
SH_SYMTAB = SHSTRTAB.index(b".symtab")
SH_STRTAB = SHSTRTAB.index(b".strtab")
SH_SHSTRTAB = SHSTRTAB.index(b".shstrtab")

# ---- file layout ----
EHDR_SIZE = 64
PHENT = 56
PHNUM = 2
PHDRS_OFF = EHDR_SIZE
TEXT_OFF = PHDRS_OFF + PHENT * PHNUM          # 176
SYM_ENT = 24
SHNUM = 6


def p16(v): return struct.pack("<H", v)
def p32(v): return struct.pack("<I", v)
def p64(v): return struct.pack("<Q", v)


def build(full: bool) -> bytes:
    """Emit the ELF64 image. full=False produces the canonical minimal
    fixture (add/caller/g_val — what image_checks/gdb_image_cli expect);
    full=True appends the difftest function corpus for
    tests/ir_difftest_rv64.cpp."""
    text = TEXT_FULL if full else TEXT_BASE
    strtab = b"\x00add\x00caller\x00g_val\x00"
    name_add = 1
    name_caller = strtab.index(b"caller")
    name_gval = strtab.index(b"g_val")
    syms = [
        # st_name, st_info, st_other, st_shndx, st_value, st_size
        (0, 0x00, 0, 0, 0, 0),                              # null
        (name_add, 0x12, 0, 1, ADD_ADDR, 8),                # add
        (name_caller, 0x12, 0, 1, CALLER_ADDR, 8),          # caller
        (name_gval, 0x11, 0, 2, DATA_ADDR, 8),              # g_val
    ]
    if full:
        for _name, _ in FUNCS:
            strtab += _name.encode() + b"\x00"
        # appended names start right after the base string table
        off = len(b"\x00add\x00caller\x00g_val\x00")
        for _name, _ in FUNCS:
            syms.append((off, 0x12, 0, 1, _func_addrs[_name],
                         len(build_func_bytes(_name, _))))
            off += len(_name) + 1

    data_off = TEXT_OFF + len(text)
    data_off = (data_off + 7) & ~7                     # keep .data 8-aligned
    strtab_off = data_off + len(DATA)
    shstrtab_off = strtab_off + len(strtab)
    sym_off = (shstrtab_off + len(SHSTRTAB) + 7) & ~7  # .symtab: align 8
    shoff = (sym_off + len(syms) * SYM_ENT + 7) & ~7
    # ELF64 header
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)  # 64-bit, LE, SYSV
    ehdr = ident
    ehdr += p16(2)          # ET_EXEC
    ehdr += p16(243)        # EM_RISCV
    ehdr += p32(1)          # EV_CURRENT
    ehdr += p64(ENTRY)      # e_entry
    ehdr += p64(PHDRS_OFF)  # e_phoff
    ehdr += p64(shoff)      # e_shoff
    ehdr += p32(0)          # e_flags
    ehdr += p16(EHDR_SIZE)  # e_ehsize
    ehdr += p16(PHENT)      # e_phentsize
    ehdr += p16(PHNUM)      # e_phnum
    ehdr += p16(64)         # e_shentsize
    ehdr += p16(SHNUM)      # e_shnum
    ehdr += p16(5)          # e_shstrndx
    assert len(ehdr) == EHDR_SIZE

    # program headers: PT_LOAD RX (.text), PT_LOAD RW (.data)
    ph = b""
    ph += p32(1) + p32(5) + p64(TEXT_OFF) + p64(TEXT_ADDR) + p64(TEXT_ADDR)
    ph += p64(len(text)) + p64(len(text)) + p64(0x1000)
    ph += p32(1) + p32(6) + p64(data_off) + p64(DATA_ADDR) + p64(DATA_ADDR)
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
    sh += shdr(SH_TEXT, 1, 0x6, TEXT_ADDR, TEXT_OFF, len(text),
               align=16)                                # PROGBITS ALLOC|EXEC
    sh += shdr(SH_DATA, 1, 0x3, DATA_ADDR, data_off, len(DATA),
               align=8)                                 # PROGBITS ALLOC|WRITE
    sh += shdr(SH_SYMTAB, 2, 0, 0, sym_off, len(syms) * SYM_ENT,
               link=4, info=1, align=8, entsize=SYM_ENT)  # SYMTAB -> .strtab
    sh += shdr(SH_STRTAB, 3, 0, 0, strtab_off, len(strtab))
    sh += shdr(SH_SHSTRTAB, 3, 0, 0, shstrtab_off, len(SHSTRTAB))
    assert len(sh) == SHNUM * 64

    # .symtab entries (Elf64_Sym = 24 bytes)
    sym = b""
    for name, info, other, shndx, value, size in syms:
        sym += p32(name) + bytes([info, other]) + p16(shndx) + p64(value) + p64(size)
    assert len(sym) == len(syms) * SYM_ENT

    blob = bytearray(shoff + len(sh))
    blob[0:len(ehdr)] = ehdr
    blob[PHDRS_OFF:PHDRS_OFF + len(ph)] = ph
    blob[TEXT_OFF:TEXT_OFF + len(text)] = text
    blob[data_off:data_off + len(DATA)] = DATA
    blob[strtab_off:strtab_off + len(strtab)] = strtab
    blob[shstrtab_off:shstrtab_off + len(SHSTRTAB)] = SHSTRTAB
    blob[sym_off:sym_off + len(sym)] = sym
    blob[shoff:shoff + len(sh)] = sh
    return bytes(blob)


def main() -> int:
    # argv[1]: canonical minimal fixture (rv64.elf64 — image_checks,
    # gdb_image_cli, emulate_image_checks).
    # argv[2] (optional): difftest fixture with the extended function
    # corpus (rv64_difftest.elf64 — ir_difftest_rv64).
    out = Path(sys.argv[1])
    out.write_bytes(build(full=False))
    print(f"wrote {out} ({out.stat().st_size} bytes): "
          f"add@0x{ADD_ADDR:x} caller@0x{CALLER_ADDR:x} entry=0x{ENTRY:x} "
          f"g_val@0x{DATA_ADDR:x}")
    if len(sys.argv) > 2:
        dout = Path(sys.argv[2])
        dout.write_bytes(build(full=True))
        print(f"wrote {dout} ({dout.stat().st_size} bytes): "
              f"+{len(FUNCS)} difftest functions "
              f"({TEXT_END - TEXT_ADDR:#x} bytes .text)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
