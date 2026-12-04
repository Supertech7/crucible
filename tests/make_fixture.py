#!/usr/bin/env python3
"""Build a tiny ELF32 RISC-V fixture.

The fixture is intentionally hand-assembled so the decompiler tests do not
depend on a RISC-V cross toolchain being installed.
"""

import struct
import sys

# RV32I register numbers.
ZERO = 0
RA = 1
SP = 2
T0 = 5
T1 = 6
T2 = 7
S0 = 8
A0 = 10
A1 = 11
A2 = 12
T3 = 28
T4 = 29


def r_type(opcode, rd, funct3, rs1, rs2, funct7=0):
    return (funct7 << 25) | (rs2 << 20) | (rs1 << 15) | (funct3 << 12) | (rd << 7) | opcode


def i_type(opcode, rd, funct3, rs1, imm):
    imm &= 0xFFF
    return (imm << 20) | (rs1 << 15) | (funct3 << 12) | (rd << 7) | opcode


def s_type(opcode, funct3, rs1, rs2, imm):
    imm &= 0xFFF
    return (((imm >> 5) & 0x7F) << 25) | (rs2 << 20) | (rs1 << 15) | (funct3 << 12) | ((imm & 0x1F) << 7) | opcode


def b_type(opcode, funct3, rs1, rs2, imm):
    imm &= 0x1FFF
    return (
        (((imm >> 12) & 1) << 31)
        | (((imm >> 5) & 0x3F) << 25)
        | (rs2 << 20)
        | (rs1 << 15)
        | (funct3 << 12)
        | (((imm >> 1) & 0xF) << 8)
        | (((imm >> 11) & 1) << 7)
        | opcode
    )


def j_type(opcode, rd, imm):
    imm &= 0x1FFFFF
    return (
        (((imm >> 20) & 1) << 31)
        | (((imm >> 1) & 0x3FF) << 21)
        | (((imm >> 11) & 1) << 20)
        | (((imm >> 12) & 0xFF) << 12)
        | (rd << 7)
        | opcode
    )


def addi(rd, rs1, imm):
    return i_type(0x13, rd, 0, rs1, imm)


def add(rd, rs1, rs2):
    return r_type(0x33, rd, 0, rs1, rs2)


def sw(rs2, imm, rs1):
    return s_type(0x23, 2, rs1, rs2, imm)


def lw(rd, imm, rs1):
    return i_type(0x03, rd, 2, rs1, imm)


def blt(rs1, rs2, imm):
    return b_type(0x63, 4, rs1, rs2, imm)


def jal(rd, imm):
    return j_type(0x6F, rd, imm)


def lui(rd, imm20):
    return ((imm20 & 0xFFFFF) << 12) | (rd << 7) | 0x37


def div(rd, rs1, rs2):
    return r_type(0x33, rd, 4, rs1, rs2, funct7=1)


def mulh(rd, rs1, rs2):
    return r_type(0x33, rd, 1, rs1, rs2, funct7=1)


def mulhsu(rd, rs1, rs2):
    return r_type(0x33, rd, 2, rs1, rs2, funct7=1)


def mulhu(rd, rs1, rs2):
    return r_type(0x33, rd, 3, rs1, rs2, funct7=1)


def sub(rd, rs1, rs2):
    return r_type(0x33, rd, 0, rs1, rs2, funct7=0x20)


def bne(rs1, rs2, imm):
    return b_type(0x63, 1, rs1, rs2, imm)


def bge(rs1, rs2, imm):
    return b_type(0x63, 5, rs1, rs2, imm)


def beq(rs1, rs2, imm):
    return b_type(0x63, 0, rs1, rs2, imm)


def slti(rd, rs1, imm):
    return i_type(0x13, rd, 2, rs1, imm)


def andi(rd, rs1, imm):
    return i_type(0x13, rd, 7, rs1, imm)


def mul(rd, rs1, rs2):
    return r_type(0x33, rd, 0, rs1, rs2, funct7=1)


def sb(rs2, imm, rs1):
    return s_type(0x23, 0, rs1, rs2, imm)


def sh(rs2, imm, rs1):
    return s_type(0x23, 1, rs1, rs2, imm)


def xori(rd, rs1, imm):
    return i_type(0x13, rd, 4, rs1, imm)


def ori(rd, rs1, imm):
    return i_type(0x13, rd, 6, rs1, imm)


def rem(rd, rs1, rs2):
    return r_type(0x33, rd, 6, rs1, rs2, funct7=1)


def lbu(rd, imm, rs1):
    return i_type(0x03, rd, 4, rs1, imm)


def lb(rd, imm, rs1):
    return i_type(0x03, rd, 0, rs1, imm)


def lhu(rd, imm, rs1):
    return i_type(0x03, rd, 5, rs1, imm)


def lh(rd, imm, rs1):
    return i_type(0x03, rd, 1, rs1, imm)


def divu(rd, rs1, rs2):
    return r_type(0x33, rd, 5, rs1, rs2, funct7=1)


def sltiu(rd, rs1, imm):
    return i_type(0x13, rd, 3, rs1, imm)


def slli(rd, rs1, shamt):
    return i_type(0x13, rd, 1, rs1, shamt)


def srli(rd, rs1, shamt):
    return i_type(0x13, rd, 5, rs1, shamt)


def jalr(rd, rs1, imm=0):
    return i_type(0x67, rd, 0, rs1, imm)


def xor(rd, rs1, rs2):
    return r_type(0x33, rd, 4, rs1, rs2)


# RV32A .w atomic (opcode 0x2f, funct3 = 2). funct5 selects the op:
# lr=0x02 sc=0x03 add=0x00 swap=0x01 xor=0x04 or=0x08 and=0x0c
# min=0x10 max=0x14 minu=0x18 maxu=0x1c; aq/rl are ordering hints.
def amo(funct5, rs2, rs1, rd, aq=0, rl=0):
    return r_type(0x2f, rd, 2, rs1, rs2, (funct5 << 2) | (aq << 1) | rl)


# SYSTEM (opcode 0x73): Zicsr register forms (funct3 1/2/3, rs1 = reg)
# and immediate forms (funct3 5/6/7, rs1 field = uimm), plus the
# funct3 == 0 privileged/system encodings where imm12 is a funct12.
def sysreg(funct3, rd, imm12, rs1):
    return i_type(0x73, rd, funct3, rs1, imm12)


def csr_rd(rd, csr):  # csrr rd, csr  ==  csrrs rd, csr, x0
    return sysreg(2, rd, csr, ZERO)


# --- RV32C compressed encoders (independent of the decompiler's expander) ---

def c_addi(rd, imm):
    u = imm & 0x3F
    return (0b000 << 13) | (((u >> 5) & 1) << 12) | (rd << 7) | ((u & 0x1F) << 2) | 0b01


def c_li(rd, imm):
    u = imm & 0x3F
    return (0b010 << 13) | (((u >> 5) & 1) << 12) | (rd << 7) | ((u & 0x1F) << 2) | 0b01


def c_addi16sp(imm):
    u = imm & 0x3FF
    return (0b011 << 13) | (((u >> 9) & 1) << 12) | (2 << 7) | (((u >> 4) & 1) << 6) | \
           (((u >> 6) & 1) << 5) | (((u >> 7) & 3) << 3) | (((u >> 5) & 1) << 2) | 0b01


def c_addi4spn(rd, imm):
    return (0b000 << 13) | (((imm >> 4) & 3) << 11) | (((imm >> 6) & 0xF) << 7) | \
           (((imm >> 2) & 1) << 6) | (((imm >> 3) & 1) << 5) | ((rd - 8) << 2) | 0b00


def c_lwsp(rd, imm):
    return (0b010 << 13) | (((imm >> 5) & 1) << 12) | (rd << 7) | (((imm >> 2) & 7) << 4) | \
           (((imm >> 6) & 3) << 2) | 0b10


def c_swsp(rs2, imm):
    return (0b110 << 13) | (((imm >> 2) & 0xF) << 9) | (((imm >> 6) & 3) << 7) | (rs2 << 2) | 0b10


def c_lw(rd, rs1, imm):
    return (0b010 << 13) | (((imm >> 3) & 7) << 10) | ((rs1 - 8) << 7) | (((imm >> 2) & 1) << 6) | \
           (((imm >> 6) & 1) << 5) | ((rd - 8) << 2) | 0b00


def c_sw(rs2, rs1, imm):
    return (0b110 << 13) | (((imm >> 3) & 7) << 10) | ((rs1 - 8) << 7) | (((imm >> 2) & 1) << 6) | \
           (((imm >> 6) & 1) << 5) | ((rs2 - 8) << 2) | 0b00


def c_slli(rd, shamt):
    return (0b000 << 13) | (((shamt >> 5) & 1) << 12) | (rd << 7) | ((shamt & 31) << 2) | 0b10


def c_add(rd, rs2):
    return (0b100 << 13) | (1 << 12) | (rd << 7) | (rs2 << 2) | 0b10


def c_jr(rs1):
    return (0b100 << 13) | (rs1 << 7) | 0b10


def _c_jimm(imm):
    u = imm & 0xFFF
    return (((u >> 11) & 1) << 12) | (((u >> 4) & 1) << 11) | (((u >> 8) & 3) << 9) | \
           (((u >> 10) & 1) << 8) | (((u >> 6) & 1) << 7) | (((u >> 7) & 1) << 6) | \
           (((u >> 1) & 7) << 3) | (((u >> 5) & 1) << 2)


def c_jal(imm):
    return (0b001 << 13) | _c_jimm(imm) | 0b01


def c_j(imm):
    return (0b101 << 13) | _c_jimm(imm) | 0b01


def _c_bimm(imm):
    u = imm & 0x1FF
    return (((u >> 8) & 1) << 12) | (((u >> 3) & 3) << 10) | (((u >> 6) & 3) << 5) | \
           (((u >> 1) & 3) << 3) | (((u >> 5) & 1) << 2)


def c_beqz(rs1, imm):
    return (0b110 << 13) | _c_bimm(imm) | ((rs1 - 8) << 7) | 0b01


def c_bnez(rs1, imm):
    return (0b111 << 13) | _c_bimm(imm) | ((rs1 - 8) << 7) | 0b01


def ret():
    return i_type(0x67, 0, 0, RA, 0)


ADD_ADDR = 0x1000
MAX_ADDR = 0x1008
SUM_ADDR = 0x1018
MAIN_ADDR = 0x1038
WRAP_ADDR = 0x1058
DIVZERO_ADDR = 0x1064
MULHIGH_ADDR = 0x1070
TAIL_ADDR = 0x1078
IFELSE_ADDR = 0x1084
LOOPBREAK_ADDR = 0x109C
LOOPCONT_ADDR = 0x10BC
NESTED_ADDR = 0x10E4
LOOPEXIT_ADDR = 0x1104
LOCALS_ADDR = 0x1134
KEEPSLOT_ADDR = 0x116C
BYTEFRAME_ADDR = 0x119C
RVC_ADDR = 0x11B4
RVC2_ADDR = 0x11CE
RVBRANCH_ADDR = 0x11E2
IDIOMS_ADDR = 0x11F2
DEADCALL_ADDR = 0x121E
POKE_ADDR = 0x1242
SWITCH_ADDR = 0x124A
INDIRECT_ADDR = 0x128E
DEADSTORE_ADDR = 0x12B6
LIVESTORE_ADDR = 0x12CE
CALLSTORE_ADDR = 0x12EA
XBLOCK_ADDR = 0x131E
NARROW_ADDR = 0x133A
UDIV_ADDR = 0x134E
SWJOIN_ADDR = 0x1356
PARR_ADDR = 0x1392
FLDX_ADDR = 0x13AE
CATB_ADDR = 0x13C2
SWIF_ADDR = 0x13D6
SDIV_ADDR = 0x1422
GUARD_ADDR = 0x1436
ABSLD_ADDR = 0x145E
RETU32_ADDR = 0x1472
CALLU32_ADDR = 0x147A
MSGLD_ADDR = 0x1492
PARBR_ADDR = 0x149E
CALLMAX_ADDR = 0x14A6
CALLSUM_ADDR = 0x14C6
MULHU_ADDR = 0x14E2
MULHSU_ADDR = 0x14EA
NESTLOOP_ADDR = 0x14F2
STRUCTFN_ADDR = 0x152A
CALLMAXV_ADDR = 0x1542
USTASH_ADDR = 0x155A
WRAPUSTASH_ADDR = 0x1566
TAILUSTASH_ADDR = 0x1582
SWOFF_ADDR = 0x1586
ICALL_ADDR = 0x15D2
MIDUSTASH_ADDR = 0x15F2
DEEPUSTASH_ADDR = 0x160A
STRREF_ADDR = 0x160E
GLOAD_ADDR = 0x161A
GSTORE_ADDR = 0x1626
CPBYTE_ADDR = 0x1632
CPBYTE_ELSE = CPBYTE_ADDR + 0x10   # 0x1642
CPADD_ADDR = 0x164A
CPADD_ELSE = CPADD_ADDR + 0x10     # 0x165A
ZMEM_ADDR = 0x1662
ZMEM_LOOP = ZMEM_ADDR          # 0x1662
ZMEM_DONE = ZMEM_ADDR + 0x14   # 0x1676
RETP_ADDR = 0x167A
RETP_LOOP = RETP_ADDR          # 0x167A
RETP_DONE = RETP_ADDR + 0x14   # 0x168E
ZPEND_ADDR = 0x1692
ZPEND_LOOP = ZPEND_ADDR + 0xC   # 0x169E
ZPEND_DONE = ZPEND_ADDR + 0x1C  # 0x16AE
ARRSUM_ADDR = 0x16B6
ARRSET_ADDR = 0x16D2
UARRSUM_ADDR = 0x16DE
UARRSET_ADDR = 0x16FA
IPCALL_ADDR = 0x1706
ALIASST_ADDR = 0x172A
WSTEP_ADDR = 0x174A
# .rodata lives at 0x3000 (was 0x2000): the swmid/swmidn functions appended
# at the end of .text needed the room — every rodata-derived address below
# moved up by 0x1000. All uses go through these constants (or `& 0xFFF`,
# which is base-invariant), so only the definitions change.
GVAR_ADDR = 0x3050
IARR_ADDR = 0x3060
UARR_ADDR = 0x3070
STRHID_ADDR = 0x3040
SWOFF_CASE0 = SWOFF_ADDR + 0x24  # 0x15aa
SWOFF_CASE1 = SWOFF_ADDR + 0x2C  # 0x15b2
SWOFF_CASE2 = SWOFF_ADDR + 0x34  # 0x15BA
SWOFF_CASE3 = SWOFF_ADDR + 0x3C  # 0x15C2
SWOFF_DEFAULT = SWOFF_ADDR + 0x44  # 0x15CA
SWOFF_TABLE_ADDR = 0x3030
MSG_ADDR = 0x3020
RODATA_ADDR = 0x3000
TEXT_ADDR = 0x1000

text_words = [
    # int add(int a, int b) { return a + b; }
    add(A0, A0, A1),
    ret(),

    # int max(int a, int b) { return a < b ? b : a; }
    blt(A0, A1, 8),      # 0x1008 -> 0x1010
    ret(),               # 0x100c
    add(A0, A1, ZERO),   # 0x1010
    ret(),               # 0x1014

    # int sum_to(int n) { int s = 0; for (int i = 1; i <= n; i++) s += i; return s; }
    addi(T0, ZERO, 0),   # 0x1018  s = 0
    addi(T1, ZERO, 1),   # 0x101c  i = 1
    blt(A0, T1, 16),     # 0x1020  if (n < i) goto end (0x1030)
    add(T0, T0, T1),     # 0x1024  s += i
    addi(T1, T1, 1),     # 0x1028  i++
    jal(ZERO, -12),      # 0x102c  goto 0x1020
    add(A0, T0, ZERO),   # 0x1030  return s
    ret(),               # 0x1034

    # int main(void) { return add(2, 3); }
    addi(SP, SP, -16),   # 0x1038
    sw(RA, 12, SP),      # 0x103c
    addi(A0, ZERO, 2),   # 0x1040
    addi(A1, ZERO, 3),   # 0x1044
    jal(RA, ADD_ADDR - 0x1048),  # 0x1048 -> 0x1000
    lw(RA, 12, SP),      # 0x104c
    addi(SP, SP, 16),    # 0x1050
    ret(),               # 0x1054

    # int32_t wrap(void) { return (int32_t)(0x80000000u - 1u); }
    # Exercises 32-bit wraparound in constant folding: INT32_MIN + -1.
    lui(A0, 0x80000),    # 0x1058  a0 = 0x80000000
    addi(A0, A0, -1),    # 0x105c  a0 = 0x7fffffff
    ret(),               # 0x1060

    # int32_t divzero(int32_t a) { return a / 0; }  (RV32M: quotient is -1)
    addi(A1, ZERO, 0),   # 0x1064
    div(A0, A0, A1),     # 0x1068
    ret(),               # 0x106c

    # int32_t mulhigh(int32_t a, int32_t b) { return (int32_t)((int64_t)a * b >> 32); }
    mulh(A0, A0, A1),    # 0x1070
    ret(),               # 0x1074

    # int32_t tail(void) { return add(5, 7); }  (tail call)
    addi(A0, ZERO, 5),   # 0x1078
    addi(A1, ZERO, 7),   # 0x107c
    jal(ZERO, ADD_ADDR - 0x1080),  # 0x1080 -> add

    # int ifelse(int a, int b) { int r = a < b ? b - a : a - b; return r + 1; }
    blt(A0, A1, 12),     # 0x1084 -> 0x1090 (then)
    sub(A0, A0, A1),     # 0x1088 (else)
    jal(ZERO, 8),        # 0x108c -> 0x1094 (join)
    sub(A0, A1, A0),     # 0x1090 (then)
    addi(A0, A0, 1),     # 0x1094 (join)
    ret(),               # 0x1098

    # int loopbreak(int n) { int s = 0; while (1) { if (n < 1) break; s += n; n--; } return s; }
    addi(T0, ZERO, 0),   # 0x109c  s = 0
    slti(T1, A0, 1),     # 0x10a0  (loop header, has stmts)
    bne(T1, ZERO, 16),   # 0x10a4 -> 0x10b4 (break)
    add(T0, T0, A0),     # 0x10a8
    addi(A0, A0, -1),    # 0x10ac
    jal(ZERO, -16),      # 0x10b0 -> 0x10a0 (backedge)
    add(A0, T0, ZERO),   # 0x10b4 (exit)
    ret(),               # 0x10b8

    # int loopcont(int n) { int s = 0; while (n > 0) { n--; if (n & 1) continue; s += n; } return s; }
    addi(T0, ZERO, 0),   # 0x10bc  s = 0
    addi(T1, ZERO, 1),   # 0x10c0
    blt(A0, T1, 24),     # 0x10c4 -> 0x10dc (loop exit)
    addi(A0, A0, -1),    # 0x10c8
    andi(T2, A0, 1),     # 0x10cc
    bne(T2, ZERO, -12),  # 0x10d0 -> 0x10c4 (continue)
    add(T0, T0, A0),     # 0x10d4
    jal(ZERO, -20),      # 0x10d8 -> 0x10c4 (backedge)
    add(A0, T0, ZERO),   # 0x10dc (exit)
    ret(),               # 0x10e0

    # int nested(int a, int b, int c) { if (a < b) { if (a >= c) a = 2; else a = 1; } else a = 3; return a; }
    blt(A0, A1, 12),     # 0x10e4 -> 0x10f0 (inner if)
    addi(A0, ZERO, 3),   # 0x10e8 (outer else)
    jal(ZERO, 20),       # 0x10ec -> 0x1100 (join)
    bge(A0, A2, 12),     # 0x10f0 -> 0x10fc (inner else)
    addi(A0, ZERO, 1),   # 0x10f4 (inner then)
    jal(ZERO, 8),        # 0x10f8 -> 0x1100 (join)
    addi(A0, ZERO, 2),   # 0x10fc (inner else)
    ret(),               # 0x1100 (join)

    # int loopexit(int n) { int s = 0; if (n < 1) return 0;
    #                       do { s += n; n--; } while (n >= 1); return s; }
    addi(T0, ZERO, 0),   # 0x1104  s = 0
    slti(T1, A0, 1),     # 0x1108
    beq(T1, ZERO, 12),   # 0x110c -> 0x1118 (body)
    addi(A0, ZERO, 0),   # 0x1110  early return 0
    ret(),               # 0x1114
    add(T0, T0, A0),     # 0x1118  (loop header, has stmts)
    addi(A0, A0, -1),    # 0x111c
    slti(T1, A0, 1),     # 0x1120
    bne(T1, ZERO, 8),    # 0x1124 -> 0x112c (break)
    jal(ZERO, -16),      # 0x1128 -> 0x1118 (backedge)
    add(A0, T0, ZERO),   # 0x112c  (exit)
    ret(),               # 0x1130

    # int locals(int a, int b) { int x = a + 1, y = b + 2; return x*y + x - y; }
    # (-O0 style: x and y spilled to the frame)
    addi(SP, SP, -16),   # 0x1134
    addi(T0, A0, 1),     # 0x1138  x = a + 1
    sw(T0, 8, SP),       # 0x113c
    addi(T1, A1, 2),     # 0x1140  y = b + 2
    sw(T1, 4, SP),       # 0x1144
    lw(T2, 8, SP),       # 0x1148
    lw(T3, 4, SP),       # 0x114c
    mul(T2, T2, T3),     # 0x1150  x*y
    lw(T3, 8, SP),       # 0x1154
    add(T2, T2, T3),     # 0x1158  + x
    lw(T3, 4, SP),       # 0x115c
    sub(A0, T2, T3),     # 0x1160  - y
    addi(SP, SP, 16),    # 0x1164
    ret(),               # 0x1168

    # keepslot: s0 is saved/restored around a call but also holds a live value
    # and is re-read after the restore, so the slot must NOT be eliminated.
    addi(SP, SP, -16),   # 0x116c
    sw(RA, 12, SP),      # 0x1170
    sw(S0, 8, SP),       # 0x1174
    addi(S0, A0, 7),     # 0x1178
    add(A0, S0, ZERO),   # 0x117c
    addi(A1, ZERO, 0),   # 0x1180
    jal(RA, ADD_ADDR - 0x1184),  # 0x1184 -> add
    lw(S0, 8, SP),       # 0x1188  restore
    addi(A0, S0, 1),     # 0x118c  read after restore
    lw(RA, 12, SP),      # 0x1190
    addi(SP, SP, 16),    # 0x1194
    ret(),               # 0x1198

    # byteframe: byte-wide stack access must abort frame recovery.
    addi(SP, SP, -16),   # 0x119c
    addi(T0, ZERO, 65),  # 0x11a0
    sb(T0, 8, SP),       # 0x11a4
    lbu(A0, 8, SP),      # 0x11a8
    addi(SP, SP, 16),    # 0x11ac
    ret(),               # 0x11b0
]

text = b"".join(word.to_bytes(4, "little") for word in text_words)
assert len(text) == BYTEFRAME_ADDR - TEXT_ADDR + 24

# int rvc(int a, int b) { int s = a + b; if (s < 10) s += 5; else s -= 3; return s * 2; }
# Mixed 16/32-bit instructions, compressed frame setup/teardown.
rvc_hw = [
    c_addi16sp(-16),     # +0
    c_swsp(RA, 12),      # +2
    c_add(A0, A1),       # +4   s = a + b
    c_li(T0, 10),        # +6
]
rvc_bytes = b"".join(h.to_bytes(2, "little") for h in rvc_hw)
rvc_bytes += blt(A0, T0, 8).to_bytes(4, "little")  # +8 -> +16 (then)
rvc_hw2 = [
    c_addi(A0, -3),      # +12  else: s -= 3
    c_j(4),              # +14 -> +18 (join)
    c_addi(A0, 5),       # +16  then: s += 5
    c_slli(A0, 1),       # +18  join: s *= 2
    c_lwsp(RA, 12),      # +20
    c_addi16sp(16),      # +22
    c_jr(RA),            # +24
]
rvc_bytes += b"".join(h.to_bytes(2, "little") for h in rvc_hw2)
assert len(rvc_bytes) == 26

# rvc2: Q0 loads/stores through a pointer + c.jal call.
# The sp-derived pointer defeats frame recovery (conservative abort).
rvc2_hw = [
    c_addi16sp(-16),     # +0
    c_swsp(RA, 12),      # +2
    c_addi4spn(A0, 4),   # +4   a0 = sp + 4
    c_li(A1, 7),         # +6
    c_sw(A1, A0, 0),     # +8   [a0] = 7
    c_lw(A0, A0, 0),     # +10  a0 = [a0]
    c_jal(ADD_ADDR - (RVC2_ADDR + 12)),  # +12  call add(a0, a1)
    c_lwsp(RA, 12),      # +14
    c_addi16sp(16),      # +16
    c_jr(RA),            # +18
]
rvc2_bytes = b"".join(h.to_bytes(2, "little") for h in rvc2_hw)
assert len(rvc2_bytes) == 20

# int rvbranch(int a) { if (a == 0) return 1; if (a != 0) return 2; return 3; }
rvbranch_hw = [
    c_beqz(A0, 8),       # +0  -> +8
    c_bnez(A0, 10),      # +2  -> +12
    c_li(A0, 3),         # +4
    c_jr(RA),            # +6
    c_li(A0, 1),         # +8
    c_jr(RA),            # +10
    c_li(A0, 2),         # +12
    c_jr(RA),            # +14
]
rvbranch_bytes = b"".join(h.to_bytes(2, "little") for h in rvbranch_hw)
assert len(rvbranch_bytes) == 16

text += rvc_bytes + rvc2_bytes + rvbranch_bytes
assert len(text) == RVBRANCH_ADDR - TEXT_ADDR + 16

# int idioms(int a) { a = a + a; a = -a; a = ~a; a = a - (-5);
#                    int t = a % 1; a = a * (a1 | -1); return t - a; }
# Every line is an algebraic idiom the folder must simplify, and every fold
# result flows into the return value (differential mutations must be caught).
idioms_words = [
    add(A0, A0, A0),     # 0x11f2  a0 = a0 + a0 -> a0 * 2
    sub(A0, ZERO, A0),   # 0x11f6  a0 = 0 - a0  -> -a0
    xori(A0, A0, -1),    # 0x11fa  a0 = a0 ^ -1 -> ~a0
    addi(A2, ZERO, -5),  # 0x11fe
    sub(A0, A0, A2),     # 0x1202  a0 = a0 - (-5) -> a0 + 5
    ori(A1, A1, -1),     # 0x1206  a1 = a1 | -1 -> -1 (symbolic operand)
    addi(A2, ZERO, 1),   # 0x120a
    rem(A2, A0, A2),     # 0x120e  a2 = a0 % 1 -> 0 (symbolic dividend)
    mul(A0, A0, A1),     # 0x1212  a0 = a0 * -1 -> -a0
    sub(A0, A2, A0),     # 0x1216  a0 = 0 - a0 -> -a0 (consumes the rem result)
    ret(),               # 0x121a
]
text += b"".join(word.to_bytes(4, "little") for word in idioms_words)
assert len(text) == IDIOMS_ADDR - TEXT_ADDR + 44

# int deadcall(int a) { int saved = a; add(a, 5); return saved + 1; }
# The call result in a0 is overwritten before any read: it must be emitted
# as a bare call (and the ra save/restore frame must still be promoted).
deadcall_words = [
    addi(SP, SP, -16),   # 0x121e
    sw(RA, 12, SP),      # 0x1222
    add(T0, A0, ZERO),   # 0x1226  t0 = a0
    addi(A1, ZERO, 5),   # 0x122a
    jal(RA, ADD_ADDR - 0x122E),  # 0x122e -> add (result ignored)
    addi(A0, T0, 1),     # 0x1232  a0 = t0 + 1
    lw(RA, 12, SP),      # 0x1236
    addi(SP, SP, 16),    # 0x123a
    ret(),               # 0x123e
]
text += b"".join(word.to_bytes(4, "little") for word in deadcall_words)
assert len(text) == DEADCALL_ADDR - TEXT_ADDR + 36

# void poke(int *p, int v) { *p = v; }
# a0 is never read or written and there are no calls: the function is void.
poke_words = [
    sw(A2, 0, A1),       # 0x1242  [a1] = a2
    ret(),               # 0x1246
]
text += b"".join(word.to_bytes(4, "little") for word in poke_words)
assert len(text) == POKE_ADDR - TEXT_ADDR + 8

# int switchfn(int a) { switch (a) { case 0: return 10; case 1: return 20;
#   case 2: return 30; case 3: return 40; default: return -1; } }
# Bounds check (sltiu/beq) + scaled index + absolute jump table in .rodata.
# The table base 0x2000 has zero low 12 bits, so a single lui materializes it.
SWITCH_CASE0 = SWITCH_ADDR + 0x1C   # 0x1266
SWITCH_CASE1 = SWITCH_ADDR + 0x24   # 0x126e
SWITCH_CASE2 = SWITCH_ADDR + 0x2C   # 0x1276
SWITCH_CASE3 = SWITCH_ADDR + 0x34   # 0x127e
SWITCH_DEFAULT = SWITCH_ADDR + 0x3C  # 0x1286
switch_words = [
    sltiu(T0, A0, 4),                    # 0x124a  t0 = (unsigned)a < 4
    beq(T0, ZERO, SWITCH_DEFAULT - (SWITCH_ADDR + 4)),  # 0x124e -> default
    slli(T1, A0, 2),                     # 0x1252  t1 = a * 4
    lui(T2, RODATA_ADDR >> 12),          # 0x1256  t2 = 0x2000
    add(T2, T2, T1),                     # 0x125a  t2 = &table[a]
    lw(T3, 0, T2),                       # 0x125e  t3 = table[a]
    jalr(ZERO, T3, 0),                   # 0x1262  jr t3  (indirect)
    addi(A0, ZERO, 10),                  # 0x1266  case 0
    ret(),                               # 0x126a
    addi(A0, ZERO, 20),                  # 0x126e  case 1
    ret(),                               # 0x1272
    addi(A0, ZERO, 30),                  # 0x1276  case 2
    ret(),                               # 0x127a
    addi(A0, ZERO, 40),                  # 0x127e  case 3
    ret(),                               # 0x1282
    addi(A0, ZERO, -1),                  # 0x1286  default
    ret(),                               # 0x128a
]
text += b"".join(word.to_bytes(4, "little") for word in switch_words)
assert len(text) == SWITCH_ADDR - TEXT_ADDR + 0x44

# int computed(int a) { return (a & 1) ? 222 : 111; }  via a COMPUTED jump,
# not a memory jump table: target = arm0 + (a & 1) * 8. No Load in the target
# expression, but the tableless-affine switch recovery matches
# `base + (x & m) * stride` with a bounded mask and recovers it as
# `switch (a & 1)`.
INDIRECT_ARM0 = INDIRECT_ADDR + 0x18  # 0x12a6
indirect_words = [
    andi(T0, A0, 1),                     # 0x128e  t0 = a & 1
    slli(T0, T0, 3),                     # 0x1292  t0 *= 8 (arm stride)
    lui(T1, INDIRECT_ARM0 >> 12),        # 0x1296  t1 = 0x1000
    addi(T1, T1, INDIRECT_ARM0 & 0xFFF),  # 0x129a  t1 = arm0
    add(T1, T1, T0),                     # 0x129e  t1 = arm0 + (a&1)*8
    jalr(ZERO, T1, 0),                   # 0x12a2  jr t1  (indirect, no table)
    addi(A0, ZERO, 111),                 # 0x12a6  arm0
    ret(),                               # 0x12aa
    addi(A0, ZERO, 222),                 # 0x12ae  arm1
    ret(),                               # 0x12b2
]
text += b"".join(word.to_bytes(4, "little") for word in indirect_words)
assert len(text) == INDIRECT_ADDR - TEXT_ADDR + 0x28

# int deadstore(int *p) { p[0] = p + 111; p[0] = p + 222; return p[0]; }
# The first store is fully overwritten by the second with no intervening
# memory read, call, or address change: memory-store DCE must remove it
# (and the dead t0 setup). Final memory is unchanged, so the differential
# stack-hash comparison stays valid.
deadstore_words = [
    addi(T0, A0, 111),   # 0x12b6  t0 = p + 111
    sw(T0, 0, A0),       # 0x12ba  [p] = t0   (dead store)
    addi(T1, A0, 222),   # 0x12be  t1 = p + 222
    sw(T1, 0, A0),       # 0x12c2  [p] = t1   (overwrites)
    lw(A0, 0, A0),       # 0x12c6  return [p]
    ret(),               # 0x12ca
]
text += b"".join(word.to_bytes(4, "little") for word in deadstore_words)
assert len(text) == DEADSTORE_ADDR - TEXT_ADDR + 24

# int livestore(int *p) { p[0] = p + 111; int v = p[0];
#                         p[0] = p + 222; return v + (p + 222); }
# The load between the two stores observes the first write: BOTH stores
# must survive (guard against over-elimination).
livestore_words = [
    addi(T0, A0, 111),   # 0x12ce
    sw(T0, 0, A0),       # 0x12d2  [p] = p + 111
    lw(T1, 0, A0),       # 0x12d6  v = [p]  (observes store 1)
    addi(T2, A0, 222),   # 0x12da
    sw(T2, 0, A0),       # 0x12de  [p] = p + 222
    add(A0, T1, T2),     # 0x12e2  return v + (p + 222)
    ret(),               # 0x12e6
]
text += b"".join(word.to_bytes(4, "little") for word in livestore_words)
assert len(text) == LIVESTORE_ADDR - TEXT_ADDR + 28

# int callstore(int *p) { p[0] = p + 111; add(p, 5);
#                         p[0] = p + 222; return p[0]; }
# The call between the stores may read memory: BOTH stores must survive.
# The pointer lives in a2 (caller-saved a0/a1 hold the call arguments), and
# the ra save/restore frame is a closed pair (fully promoted, like deadcall).
callstore_words = [
    addi(SP, SP, -16),   # 0x12ea
    sw(RA, 12, SP),      # 0x12ee
    addi(T0, A2, 111),   # 0x12f2
    sw(T0, 0, A2),       # 0x12f6  [p] = p + 111
    add(A0, A2, ZERO),   # 0x12fa  arg0 = p
    addi(A1, ZERO, 5),   # 0x12fe  arg1 = 5
    jal(RA, ADD_ADDR - 0x1302),  # 0x1302 -> add (may observe memory)
    addi(T1, A2, 222),   # 0x1306
    sw(T1, 0, A2),       # 0x130a  [p] = p + 222
    lw(A0, 0, A2),       # 0x130e  return [p]
    lw(RA, 12, SP),      # 0x1312
    addi(SP, SP, 16),    # 0x1316
    ret(),               # 0x131a
]
text += b"".join(word.to_bytes(4, "little") for word in callstore_words)
assert len(text) == CALLSTORE_ADDR - TEXT_ADDR + 52

# int xblock(int *p, int c) { *p = c + 1; if (c <= 0) return 0; return *p; }
# The store lives in the entry block and the load in a dominated successor:
# cross-block store-to-load forwarding must replace the load with c + 1.
xblock_words = [
    addi(T0, A1, 1),    # 0x131e  t0 = c + 1
    sw(T0, 0, A0),      # 0x1322  [p] = t0
    bge(ZERO, A1, 12),  # 0x1326  if (0 >= c) goto else (0x1332)
    lw(A0, 0, A0),      # 0x132a  return [p]  (forwards t0)
    ret(),              # 0x132e
    addi(A0, ZERO, 0),  # 0x1332  else: return 0
    ret(),              # 0x1336
]
text += b"".join(word.to_bytes(4, "little") for word in xblock_words)
assert len(text) == XBLOCK_ADDR - TEXT_ADDR + 28

# int narrow(int32_t *p) { int8_t x = *(int8_t*)p; uint8_t y = *(uint8_t*)p;
#                          return x + y + x; }
# Narrow load widths feed typed locals; p is only ever a whole load address,
# so it must be recovered as a pointer parameter.
narrow_words = [
    lb(T0, 0, A1),      # 0x133a  x = *(int8_t*)p
    lbu(T1, 0, A1),     # 0x133e  y = *(uint8_t*)p
    add(A0, T0, T1),    # 0x1342  s = x + y
    add(A0, A0, T0),    # 0x1346  s += x  (t0 stays live: multi-use)
    ret(),              # 0x134a
]
text += b"".join(word.to_bytes(4, "little") for word in narrow_words)
assert len(text) == NARROW_ADDR - TEXT_ADDR + 20

# uint32_t udiv(uint32_t a, int32_t b) { return a /u b; }
# An unsigned-only definition must recover a uint32_t parameter/return.
udiv_words = [
    divu(A0, A0, A1),   # 0x134e
    ret(),              # 0x1352
]
text += b"".join(word.to_bytes(4, "little") for word in udiv_words)
assert len(text) == UDIV_ADDR - TEXT_ADDR + 8

# int swjoin(int a) { int r; switch (a) { case 0: r = 10; break;
#   case 1: r = 20; break; default: r = -1; } return r; }
# Every case jumps to a shared join block: inline-case structuring must emit
# `break;` arms and continue at the join (a0 doubles as the result).
SWJOIN_CASE0 = SWJOIN_ADDR + 0x20   # 0x1376
SWJOIN_CASE1 = SWJOIN_ADDR + 0x28   # 0x137e
SWJOIN_DEFAULT = SWJOIN_ADDR + 0x30  # 0x1386
SWJOIN_JOIN = SWJOIN_ADDR + 0x38     # 0x138e
swjoin_words = [
    sltiu(T0, A0, 2),                          # 0x1356
    beq(T0, ZERO, SWJOIN_DEFAULT - (SWJOIN_ADDR + 4)),  # 0x135a -> default
    slli(T1, A0, 2),                           # 0x135e
    lui(T2, RODATA_ADDR >> 12),                # 0x1362  0x2000
    addi(T2, T2, 0x10),                        # 0x1366  base 0x2010
    add(T2, T2, T1),                           # 0x136a
    lw(T3, 0, T2),                             # 0x136e
    jalr(ZERO, T3, 0),                         # 0x1372
    addi(A0, ZERO, 10),                        # 0x1376  case 0
    jal(ZERO, SWJOIN_JOIN - (SWJOIN_ADDR + 0x24)),  # 0x137a -> join
    addi(A0, ZERO, 20),                        # 0x137e  case 1
    jal(ZERO, SWJOIN_JOIN - (SWJOIN_ADDR + 0x2c)),  # 0x1382 -> join
    addi(A0, ZERO, -1),                        # 0x1386  default
    jal(ZERO, SWJOIN_JOIN - (SWJOIN_ADDR + 0x34)),  # 0x138a -> join
    ret(),                                     # 0x138e  join: return a0
]
text += b"".join(word.to_bytes(4, "little") for word in swjoin_words)
assert len(text) == SWJOIN_ADDR - TEXT_ADDR + 60

# void parr(int i, int *p) { p[i & 7] = p[1] + i; }
# The masked index keeps differential runs inside the stack window; the
# store through the computed address exercises pointer-offset and
# scaled-index recovery, and the memory hash verifies the address math.
parr_words = [
    andi(T0, A0, 7),     # 0x1392  idx = i & 7
    slli(T0, T0, 2),     # 0x1396  idx * 4
    add(T0, A1, T0),     # 0x139a  p + idx*4
    lw(T1, 4, A1),       # 0x139e  p[1]
    add(T1, T1, A0),     # 0x13a2  + i
    sw(T1, 0, T0),       # 0x13a6  p[idx] = ...
    ret(),               # 0x13aa
]
text += b"".join(word.to_bytes(4, "little") for word in parr_words)
assert len(text) == PARR_ADDR - TEXT_ADDR + 28

# int fldx(int *p, int v) { *p = v; return *(int16_t*)(p + 2) + *(uint8_t*)(p + 3); }
# The word store must forward byte ranges to the offset narrow loads: the
# halfword observes stored bytes 2-3 (sign-extended) and the byte observes
# byte 3 (zero-extended). The return value verifies the extraction end to
# end through the differential harness.
fldx_words = [
    sw(A1, 0, A0),       # 0x13ae  *p = v
    lh(T0, 2, A0),       # 0x13b2  hi = sext16(*(p + 2))
    lbu(T1, 3, A0),      # 0x13b6  top = *(uint8_t*)(p + 3)
    add(A0, T0, T1),     # 0x13ba  return hi + top
    ret(),               # 0x13be
]
text += b"".join(word.to_bytes(4, "little") for word in fldx_words)
assert len(text) == FLDX_ADDR - TEXT_ADDR + 20

# uint32_t catb(int *p, int v) { *(uint8_t*)p = v; *(uint8_t*)(p + 1) = v >> 8;
#                              return *(uint16_t*)p; }
# No single store covers the halfword load, but the two adjacent byte facts
# tile it: the result must concatenate to v & 0xffff.
catb_words = [
    sb(A1, 0, A0),       # 0x13c2  p[0] = low byte of v
    srli(T0, A1, 8),     # 0x13c6  v >> 8
    sb(T0, 1, A0),       # 0x13ca  p[1] = byte 1 of v
    lhu(A0, 0, A0),      # 0x13ce  return *(uint16_t*)p
    ret(),               # 0x13d2
]
text += b"".join(word.to_bytes(4, "little") for word in catb_words)
assert len(text) == CATB_ADDR - TEXT_ADDR + 20

# int swif(int a) { switch (a) { case 0: if (a < 6) r = 2; else r = 1; break;
#   case 1: r = 7; break; default: r = -3; } return r; }
# case 0's body is a three-block if/else diamond reconverging at the shared
# join: multi-block case structuring must inline it as `if/else` + `break`.
SWIF_CASE0 = SWIF_ADDR + 0x20    # 0x13f6
SWIF_CASE1 = SWIF_ADDR + 0x38    # 0x140e
SWIF_DEFAULT = SWIF_ADDR + 0x40  # 0x1416
SWIF_JOIN = SWIF_ADDR + 0x48     # 0x141e
swif_words = [
    sltiu(T0, A0, 2),                              # 0x13d6  bounds check
    beq(T0, ZERO, SWIF_DEFAULT - (SWIF_ADDR + 4)), # 0x13da  -> default
    slli(T1, A0, 2),                               # 0x13de
    lui(T2, RODATA_ADDR >> 12),                    # 0x13e2  0x2000
    addi(T2, T2, 0x18),                            # 0x13e6  base 0x2018
    add(T2, T2, T1),                               # 0x13ea
    lw(T3, 0, T2),                                 # 0x13ee
    jalr(ZERO, T3, 0),                             # 0x13f2
    slti(T0, A0, 6),                               # 0x13f6  case 0: a < 6?
    bne(T0, ZERO, SWIF_ADDR + 0x30 - (SWIF_ADDR + 0x24)),  # 0x13fa -> else
    addi(A0, ZERO, 1),                             # 0x13fe  then: r = 1
    jal(ZERO, SWIF_JOIN - (SWIF_ADDR + 0x2c)),     # 0x1402  -> join
    addi(A0, ZERO, 2),                             # 0x1406  else: r = 2
    jal(ZERO, SWIF_JOIN - (SWIF_ADDR + 0x34)),     # 0x140a  -> join
    addi(A0, ZERO, 7),                             # 0x140e  case 1: r = 7
    jal(ZERO, SWIF_JOIN - (SWIF_ADDR + 0x3c)),     # 0x1412  -> join
    addi(A0, ZERO, -3),                            # 0x1416  default: r = -3
    jal(ZERO, SWIF_JOIN - (SWIF_ADDR + 0x44)),     # 0x141a  -> join
    ret(),                                         # 0x141e  join
]
text += b"".join(word.to_bytes(4, "little") for word in swif_words)
assert len(text) == SWIF_ADDR - TEXT_ADDR + 76

# int sdiv(int a) { return a / 8 + a % 8; }
# Signed div/rem by a power of two must fold through the rounding fixup;
# the differential harness feeds negative dividends too.
sdiv_words = [
    addi(T0, ZERO, 8),   # 0x1422
    div(T1, A0, T0),     # 0x1426  a / 8
    rem(T2, A0, T0),     # 0x142a  a % 8
    add(A0, T1, T2),     # 0x142e
    ret(),               # 0x1432
]
text += b"".join(word.to_bytes(4, "little") for word in sdiv_words)
assert len(text) == SDIV_ADDR - TEXT_ADDR + 20

# int guard(int a, int b) { if (a > 0 && b > 0) return 1;
#   if (a < 0 || b < 0) return 2; return 3; }
# The && / || guard diamonds must merge into single conditions.
GUARD_E1 = GUARD_ADDR + 0x10   # 0x1446
GUARD_R2 = GUARD_ADDR + 0x20   # 0x1456
guard_words = [
    bge(ZERO, A0, GUARD_E1 - GUARD_ADDR),      # 0x1436  a <= 0 -> else
    bge(ZERO, A1, GUARD_E1 - (GUARD_ADDR + 4)),# 0x143a  b <= 0 -> else
    addi(A0, ZERO, 1),                          # 0x143e  return 1
    ret(),                                      # 0x1442
    blt(A0, ZERO, GUARD_R2 - GUARD_E1),        # 0x1446  a < 0 -> ret2
    blt(A1, ZERO, GUARD_R2 - (GUARD_E1 + 4)),  # 0x144a  b < 0 -> ret2
    addi(A0, ZERO, 3),                          # 0x144e  return 3
    ret(),                                      # 0x1452
    addi(A0, ZERO, 2),                          # 0x1456  return 2
    ret(),                                      # 0x145a
]
text += b"".join(word.to_bytes(4, "little") for word in guard_words)
assert len(text) == GUARD_ADDR - TEXT_ADDR + 40

# int absld(void) { return *(int32_t*)0x2000 + *(uint8_t*)0x2001; }
# Absolute accesses into named STT_OBJECT data print as `&name` offsets.
absld_words = [
    lui(T0, RODATA_ADDR >> 12),  # 0x145e  t0 = 0x2000
    lw(T1, 0, T0),               # 0x1462  *(int32_t*)0x2000
    lbu(T2, 1, T0),              # 0x1466  *(uint8_t*)0x2001
    add(A0, T1, T2),             # 0x146a
    ret(),                       # 0x146e
]
text += b"".join(word.to_bytes(4, "little") for word in absld_words)
assert len(text) == ABSLD_ADDR - TEXT_ADDR + 20

# uint32_t retu32(uint32_t a) { return a >> 1; }  (srl -> U32 return type)
retu32_words = [
    srli(A0, A0, 1),   # 0x1472
    ret(),             # 0x1476
]
text += b"".join(word.to_bytes(4, "little") for word in retu32_words)
assert len(text) == RETU32_ADDR - TEXT_ADDR + 8

# uint32_t callu32(uint32_t a) { return retu32(a); }  (call + ret, not tail)
# ra must be saved around the call: a bare `jal ra, retu32; ret` would set
# ra to the ret itself and loop forever (the interpreter diff-tests this).
callu32_words = [
    addi(SP, SP, -4),                       # 0x147a  sp -= 4
    sw(RA, 0, SP),                          # 0x147e  [sp] = ra
    jal(RA, RETU32_ADDR - (CALLU32_ADDR + 8)),  # 0x1482  call retu32
    lw(RA, 0, SP),                          # 0x1486  ra = [sp]
    addi(SP, SP, 4),                        # 0x148a  sp += 4
    ret(),                                  # 0x148e
]
text += b"".join(word.to_bytes(4, "little") for word in callu32_words)
assert len(text) == CALLU32_ADDR - TEXT_ADDR + 24

# uint8_t msgld(void) { return *(uint8_t*)0x2020; }  ('D' of "Decompile me!")
msgld_words = [
    lui(T0, RODATA_ADDR >> 12),  # 0x1492  t0 = 0x2000
    lbu(A0, 32, T0),             # 0x1496  *(uint8_t*)0x2020
    ret(),                       # 0x149a
]
text += b"".join(word.to_bytes(4, "little") for word in msgld_words)
assert len(text) == MSGLD_ADDR - TEXT_ADDR + 12

# uint8_t parrb(int32_t *a1) { return *(uint8_t*)((char*)a1 + 1); }
# Byte offset 1 is not element-aligned, so the address keeps the char* form.
parrb_words = [
    lbu(A0, 1, A1),  # 0x149e  *(uint8_t*)(a1 + 1)
    ret(),           # 0x14a2
]
text += b"".join(word.to_bytes(4, "little") for word in parrb_words)
assert len(text) == PARBR_ADDR - TEXT_ADDR + 8

# int callmax(void) { return max(4, 9); }
# Constant-call folding demo: max is a pure multi-block leaf and the call
# result feeds only the return, so --all emits `return 9`. The function sits
# at 2-mod-4 CALLMAX_ADDR (legal under the C extension, like parrb) so the
# stripped linear sweep discovers the same extent as the symbol table.
callmax_words = [
    addi(SP, SP, -16),          # 0x14a6  frame for ra save
    sw(RA, 12, SP),             # 0x14aa
    addi(A0, ZERO, 4),          # 0x14ae  arg0 = 4
    addi(A1, ZERO, 9),          # 0x14b2  arg1 = 9
    jal(RA, MAX_ADDR - (CALLMAX_ADDR + 16)), # 0x14c6  -> max
    lw(RA, 12, SP),             # 0x14ba
    addi(SP, SP, 16),           # 0x14be
    ret(),                      # 0x14c2  return a0
]
text += b"".join(word.to_bytes(4, "little") for word in callmax_words)
assert len(text) == CALLMAX_ADDR - TEXT_ADDR + 32

# int callsum(void) { return sum_to(4); }
# Loop-callee folding demo: sum_to's CFG has a constant-trip-count loop, so
# the bounded path exploration in evalLeafCall folds the call to `return 10`.
callsum_words = [
    addi(SP, SP, -16),           # 0x14c6  frame for ra save
    sw(RA, 12, SP),              # 0x14ca
    addi(A0, ZERO, 4),           # 0x14ce  arg0 = 4
    jal(RA, SUM_ADDR - (CALLSUM_ADDR + 12)), # 0x14e2  -> sum_to
    lw(RA, 12, SP),              # 0x14d6
    addi(SP, SP, 16),            # 0x14da
    ret(),                       # 0x14de  return a0
]
text += b"".join(word.to_bytes(4, "little") for word in callsum_words)
assert len(text) == CALLSUM_ADDR - TEXT_ADDR + 28

# uint32_t mulhu(uint32_t a, uint32_t b) { return (a *u b) >> 32; }
# Unsigned high-word multiply: exercises the MulHU emission path with
# zero-extended operands.
mulhu_words = [
    mulhu(A0, A0, A1),   # 0x14e2
    ret(),               # 0x14e6
]
text += b"".join(word.to_bytes(4, "little") for word in mulhu_words)
assert len(text) == MULHU_ADDR - TEXT_ADDR + 8

# int32_t mulhsu(int32_t a, uint32_t b) { return (int64_t)a * b >> 32; }
# Mixed-sign high-word multiply: lhs sign-extends, rhs zero-extends —
# exercises both mulOperand signedness branches in one function.
mulhsu_words = [
    mulhsu(A0, A0, A1),  # 0x14ea
    ret(),               # 0x14ee
]
text += b"".join(word.to_bytes(4, "little") for word in mulhsu_words)
assert len(text) == MULHSU_ADDR - TEXT_ADDR + 8

# int nestloop(int n) { int s = 0, i = 0;
#   while (i < n) { int j = 0; while (j < i) { s += j; j++; } i++; }
#   return s; }
# Nested loops: exercises inner/outer LoopRegion nesting, inner preheader
# and latch recovery inside an outer body. Sits at a 2-mod-4 address like
# mulhu/mulhsu; the linear sweep must agree on the entry point.
nestloop_words = [
    addi(T0, ZERO, 0),    # 0x14f2  s = 0      (outer preheader)
    addi(T1, ZERO, 0),    # 0x14f6  i = 0
    jal(ZERO, 4),         # 0x14fa  -> 0x14fe (outer head)
    bge(T1, A0, 36),      # 0x14fe  if (i >= n) -> 0x1522 (exit)
    addi(T2, ZERO, 0),    # 0x1502  j = 0      (inner preheader)
    jal(ZERO, 4),         # 0x1506  -> 0x150a (inner head)
    blt(T2, T1, 12),      # 0x150a  if (j < i) -> 0x1516 (inner body)
    addi(T1, T1, 1),      # 0x150e  i++        (inner exit / outer step)
    jal(ZERO, -20),       # 0x1512  -> 0x14fe (outer head)
    add(T0, T0, T2),      # 0x1516  s += j     (inner body)
    addi(T2, T2, 1),      # 0x151a  j++
    jal(ZERO, -20),       # 0x151e  -> 0x150a (inner head)
    add(A0, T0, ZERO),    # 0x1522  return s   (exit)
    ret(),                # 0x1526
]
text += b"".join(word.to_bytes(4, "little") for word in nestloop_words)
assert len(text) == NESTLOOP_ADDR - TEXT_ADDR + 56

# int structfn(int32_t *p, int32_t a) {
#   p[0] = a; *(uint8_t *)(p + 4) = a; return *(int16_t *)(p + 6) + p[0]; }
# Mixed-width constant-offset fields through one base: exercises aggregate
# (struct) recovery — i32@0, u8@4, i16@6 is not uniform element indexing.
structfn_words = [
    sw(A1, 0, A0),      # 0x152a  p[0] = a
    sb(A1, 4, A0),      # 0x152e  *(uint8_t *)(p + 4) = a
    lh(T0, 6, A0),      # 0x1532  t0 = *(int16_t *)(p + 6)
    lw(T1, 0, A0),      # 0x1536  t1 = p[0]
    add(A0, T0, T1),    # 0x153a  return t0 + t1
    ret(),              # 0x153e
]
text += b"".join(word.to_bytes(4, "little") for word in structfn_words)
assert len(text) == STRUCTFN_ADDR - TEXT_ADDR + 24

# int callmaxv(int32_t a, int32_t b) { return max(a, b); }
# Symbolic multi-block inlining demo: max's if/else diamond cannot const-fold
# (args are symbolic), but evalLeafExprMB merges the two return paths into
# `a0 < a1 ? a1 : a0`. Params already sit in a0/a1, so no arg setup is needed.
callmaxv_words = [
    addi(SP, SP, -16),                        # 0x1542  frame for ra save
    sw(RA, 12, SP),                           # 0x1546
    jal(RA, MAX_ADDR - (CALLMAXV_ADDR + 8)),  # 0x154a  -> max
    lw(RA, 12, SP),                           # 0x154e
    addi(SP, SP, 16),                         # 0x1552
    ret(),                                    # 0x1556  return a0
]
text += b"".join(word.to_bytes(4, "little") for word in callmaxv_words)
assert len(text) == CALLMAXV_ADDR - TEXT_ADDR + 24

# void ustash(uint32_t a, int32_t *p) { *p = a >> 1; }
# Impure leaf (a store) so call folding cannot erase it; the srl makes a0
# unsigned-only, recovering `uint32_t` for the callee's first parameter.
ustash_words = [
    srli(A0, A0, 1),                           # 0x155A  a0 >>= 1 (logical)
    sw(A0, 0, A1),                             # 0x155E  *a1 = a0
    ret(),                                     # 0x1562
]
text += b"".join(word.to_bytes(4, "little") for word in ustash_words)
assert len(text) == USTASH_ADDR - TEXT_ADDR + 12

# int wrapustash(uint32_t a, int32_t *p) { ustash(a, p); return 0; }
# Passthrough caller: its a0 is only ever a call argument, so the callee's
# recovered uint32_t param type flows back through callArgTypesFor.
wrapustash_words = [
    addi(SP, SP, -16),                         # 0x1566  frame for ra save
    sw(RA, 12, SP),                            # 0x156A
    jal(RA, USTASH_ADDR - (WRAPUSTASH_ADDR + 8)),  # 0x156E  -> ustash
    lw(RA, 12, SP),                            # 0x1572
    addi(SP, SP, 16),                          # 0x1576
    addi(A0, ZERO, 0),                        # 0x157A  return 0
    ret(),                                     # 0x157E
]
text += b"".join(word.to_bytes(4, "little") for word in wrapustash_words)
assert len(text) == WRAPUSTASH_ADDR - TEXT_ADDR + 28

# uint32_t tailustash(uint32_t a, int32_t *p) { return ustash(a, p); }
# Args already sit in a0/a1, so the tail call is a single jal x0. The
# callee's uint32_t param type must flow back through the implicit
# tail-call ABI argument reads.
tailustash_words = [
    jal(ZERO, USTASH_ADDR - TAILUSTASH_ADDR),  # 0x1582  -> ustash
]
text += b"".join(word.to_bytes(4, "little") for word in tailustash_words)
assert len(text) == TAILUSTASH_ADDR - TEXT_ADDR + 4

# int swoff(int a) { switch (a) { case 5: return 50; case 6: return 60;
#   case 7: return 70; case 8: return 80; default: return -9; } }
# The table index is `a - 5`, so recovery should emit `switch (a)` with
# case labels 5..8 instead of normalized labels 0..3.
swoff_words = [
    addi(T0, A0, -5),                              # 0x1586  idx = a - 5
    sltiu(T1, T0, 4),                              # 0x158a  bounds check
    beq(T1, ZERO, SWOFF_DEFAULT - (SWOFF_ADDR + 8)),  # 0x158e -> default
    slli(T2, T0, 2),                               # 0x1592  idx * 4
    lui(T3, SWOFF_TABLE_ADDR >> 12),               # 0x1596  0x2000
    addi(T3, T3, SWOFF_TABLE_ADDR & 0xFFF),        # 0x159a  +0x30
    add(T3, T3, T2),                               # 0x159e  &table[idx]
    lw(T4, 0, T3),                                 # 0x15a2
    jalr(ZERO, T4, 0),                             # 0x15a6
    addi(A0, ZERO, 50),                            # 0x15aa  case 5
    ret(),                                         # 0x15ae
    addi(A0, ZERO, 60),                            # 0x15b2  case 6
    ret(),                                         # 0x15b6
    addi(A0, ZERO, 70),                            # 0x15ba  case 7
    ret(),                                         # 0x15be
    addi(A0, ZERO, 80),                            # 0x15c2  case 8
    ret(),                                         # 0x15c6
    addi(A0, ZERO, -9),                            # 0x15ca  default
    ret(),                                         # 0x15ce
]
text += b"".join(word.to_bytes(4, "little") for word in swoff_words)
assert len(text) == SWOFF_ADDR - TEXT_ADDR + 0x4C

# int icall(int (*fn)(int), int x) { return fn(x); }
# a0 is the callee pointer and a1 is the argument. ra is saved because the
# indirect jalr overwrites it with the return address inside icall.
icall_words = [
    addi(SP, SP, -16),      # 0x15d2
    sw(RA, 12, SP),         # 0x15d6
    add(T0, A0, ZERO),      # 0x15da  t0 = fn
    add(A0, A1, ZERO),      # 0x15de  a0 = x
    jalr(RA, T0, 0),        # 0x15e2  call *t0
    lw(RA, 12, SP),         # 0x15e6
    addi(SP, SP, 16),       # 0x15ea
    ret(),                  # 0x15ee
]
text += b"".join(word.to_bytes(4, "little") for word in icall_words)
assert len(text) == ICALL_ADDR - TEXT_ADDR + 0x20

# uint32_t midustash(uint32_t a, int32_t *p) { return ustash(a, p); }
# Non-tail passthrough one hop from ustash: mid's a0 inherits uint32_t from
# ustash's recovered param type via argument feedback.
midustash_words = [
    addi(SP, SP, -16),                               # 0x15F2  frame for ra
    sw(RA, 12, SP),                                  # 0x15F6
    jal(RA, USTASH_ADDR - (MIDUSTASH_ADDR + 8)),     # 0x15FA  -> ustash
    lw(RA, 12, SP),                                  # 0x15FE
    addi(SP, SP, 16),                                # 0x1602
    ret(),                                           # 0x1606
]
text += b"".join(word.to_bytes(4, "little") for word in midustash_words)
assert len(text) == MIDUSTASH_ADDR - TEXT_ADDR + 24

# uint32_t deepustash(uint32_t a, int32_t *p) { return midustash(a, p); }
# Two-hop chain via tail call: deep's a0 only recovers uint32_t when the
# callee cache feeds midustash its own argument feedback from ustash —
# mid's param type is itself interprocedural, not locally derivable.
deepustash_words = [
    jal(ZERO, MIDUSTASH_ADDR - DEEPUSTASH_ADDR),     # 0x160A  -> midustash
]
text += b"".join(word.to_bytes(4, "little") for word in deepustash_words)
assert len(text) == DEEPUSTASH_ADDR - TEXT_ADDR + 4

# strref(void) { return "Hidden string!"; } — materializes the address of
# the unnamed .rodata string at STRHID_ADDR with no symbol. The decompiler
# recovers it as a uint8_t * return (the machine code cannot distinguish a
# pointer return from an integer cast of the same address).
strref_words = [
    lui(A0, STRHID_ADDR >> 12),   # 0x160E  a0 = 0x2000
    addi(A0, A0, STRHID_ADDR & 0xFFF),  # 0x1612  a0 = 0x2040
    ret(),                        # 0x1616
]
text += b"".join(word.to_bytes(4, "little") for word in strref_words)
assert len(text) == STRREF_ADDR - TEXT_ADDR + 12

# int32_t gload(void) { return gvar; } / int32_t gstore(int32_t a0) {
# gvar = a0; return a0; } — absolute word accesses into the 4-byte STT_OBJECT
# gvar collapse it to a scalar global (`int32_t gvar = 42;`).
gload_words = [
    lui(T0, RODATA_ADDR >> 12),  # 0x161a  t0 = 0x2000
    lw(A0, GVAR_ADDR & 0xFFF, T0),  # 0x161e  *(int32_t*)0x2050
    ret(),                       # 0x1622
]
text += b"".join(word.to_bytes(4, "little") for word in gload_words)
gstore_words = [
    lui(T0, RODATA_ADDR >> 12),  # 0x1626  t0 = 0x2000
    sw(A0, GVAR_ADDR & 0xFFF, T0),  # 0x162a  *(int32_t*)0x2050 = a0
    ret(),                       # 0x162e
]
text += b"".join(word.to_bytes(4, "little") for word in gstore_words)
assert len(text) == GSTORE_ADDR - TEXT_ADDR + 12

# uint8_t cpbyte(uint8_t *p, int32_t c) { const uint8_t *q = p;
#   if (c) return *q; return q[1]; }
# The copy `q = p` is defined in the entry block but read in two successor
# blocks, so SSA propagation cannot fold it away: pointer candidacy must
# flow backward through the surviving copy to recover `uint8_t *p`.
cpbyte_words = [
    add(T0, A0, ZERO),                            # 0x1632  q = p
    beq(A1, ZERO, CPBYTE_ELSE - (CPBYTE_ADDR + 4)),  # 0x1636  c==0 -> else
    lbu(A0, 0, T0),                               # 0x163A  return *q
    ret(),                                        # 0x163E
    lbu(A0, 1, T0),                               # 0x1642  return q[1]
    ret(),                                        # 0x1646
]
text += b"".join(word.to_bytes(4, "little") for word in cpbyte_words)
assert len(text) == CPBYTE_ADDR - TEXT_ADDR + 24

# int32_t cpadd(int32_t a, int32_t c) { int32_t b = a;
#   if (c) return b + 1; return b + 2; }
# Same cross-block copy shape, but the copy feeds arithmetic: both regs
# must stay scalar — pointer candidacy may not leak through value uses.
cpadd_words = [
    add(T0, A0, ZERO),                            # 0x164A  b = a
    beq(A1, ZERO, CPADD_ELSE - (CPADD_ADDR + 4)),   # 0x164E  c==0 -> else
    addi(A0, T0, 1),                              # 0x1652  return b + 1
    ret(),                                        # 0x1656
    addi(A0, T0, 2),                              # 0x165A  return b + 2
    ret(),                                        # 0x165E
]
text += b"".join(word.to_bytes(4, "little") for word in cpadd_words)
assert len(text) == CPADD_ADDR - TEXT_ADDR + 24

# void zmem(uint8_t *p) { while (*p) { *p = 0; p += 1; } }
# The induction variable is a1: self-arithmetic defs (`a1 += 1`) plus
# byte-width address uses must recover `uint8_t *a1`. a1 is not the
# return register, so no implicit return read vetoes candidacy. The loop
# header is also the entry block, so the back-edge value needs an SSA
# phi at the entry or the increment is dead-coded away.
zmem_words = [
    lbu(T0, 0, A1),                                 # 0x1662  c = *p (loop)
    beq(T0, ZERO, ZMEM_DONE - (ZMEM_ADDR + 4)),     # 0x1666  -> done
    sb(ZERO, 0, A1),                                # 0x166A  *p = 0
    addi(A1, A1, 1),                                # 0x166E  p += 1
    jal(ZERO, ZMEM_LOOP - (ZMEM_ADDR + 0x10)),      # 0x1672  -> loop
    ret(),                                          # 0x1676  done
]
text += b"".join(word.to_bytes(4, "little") for word in zmem_words)
assert len(text) == ZMEM_ADDR - TEXT_ADDR + 24

# uint8_t *retp(uint8_t *p) { while (*p) { *p = 0; p += 1; } return p; }
# Same induction shape as zmem but the pointer is a0 and the function
# returns it: the implicit `return a0` read is pointer-compatible, so
# both the parameter and the return type recover uint8_t *.
retp_words = [
    lbu(T0, 0, A0),                                 # 0x167A  c = *p (loop)
    beq(T0, ZERO, RETP_DONE - (RETP_ADDR + 4)),     # 0x167E  -> done
    sb(ZERO, 0, A0),                                # 0x1682  *p = 0
    addi(A0, A0, 1),                                # 0x1686  p += 1
    jal(ZERO, RETP_LOOP - (RETP_ADDR + 0x10)),      # 0x168A  -> loop
    ret(),                                          # 0x168E  done: return a0
]
text += b"".join(word.to_bytes(4, "little") for word in retp_words)
assert len(text) == RETP_ADDR - TEXT_ADDR + 24

# int32_t zpend(uint8_t *p, int32_t n) {
#     uint8_t *end = p + n;          // a2 = a0 + a1 — derived def, dst != src
#     int32_t s = 0;
#     while (p != end) { s += *p; p += 1; }
#     return s + n;                  // complex retVal: a0's pseudo-def is
#                                    // skipped, so a0 keeps pointer type
#                                    // while the return stays int32_t
# }
# `end` is never dereferenced — only compared — so it recovers as a pointer
# purely through the derived-def + anchored-comparison rules, inheriting
# a0's byte element width.
zpend_words = [
    add(A2, A0, A1),                               # 0x1692  end = p + n
    addi(T2, ZERO, 0),                             # 0x1696  s = 0
    beq(A0, A2, ZPEND_DONE - (ZPEND_ADDR + 0xC)),  # 0x169A  p == end -> done
    lbu(T0, 0, A0),                                # 0x169E  loop: c = *p
    add(T2, T2, T0),                               # 0x16A2  s += c
    addi(A0, A0, 1),                               # 0x16A6  p += 1
    bne(A2, A0, ZPEND_LOOP - (ZPEND_ADDR + 0x1C)), # 0x16AA  end != p -> loop
    add(A0, T2, A1),                               # 0x16AE  done: a0 = s + n
    ret(),                                         # 0x16B2
]
text += b"".join(word.to_bytes(4, "little") for word in zpend_words)
assert len(text) == ZPEND_ADDR - TEXT_ADDR + 0x24

# int32_t arrsum(void) { return iarr[0] + iarr[1] + iarr[2]; } — absolute
# word accesses at 0x2060/0x2064/0x2068 into the 12-byte STT_OBJECT iarr
# recover it as `int32_t iarr[3]` (uniform width-4 accesses at aligned
# offsets) instead of a byte array.
arrsum_words = [
    lui(T0, IARR_ADDR >> 12),              # 0x16B6  t0 = 0x2000
    lw(A0, IARR_ADDR & 0xFFF, T0),         # 0x16BA  *(int32_t*)0x2060
    lw(T1, (IARR_ADDR + 4) & 0xFFF, T0),   # 0x16BE  *(int32_t*)0x2064
    add(A0, A0, T1),                       # 0x16C2
    lw(T1, (IARR_ADDR + 8) & 0xFFF, T0),   # 0x16C6  *(int32_t*)0x2068
    add(A0, A0, T1),                       # 0x16CA
    ret(),                                 # 0x16CE
]
text += b"".join(word.to_bytes(4, "little") for word in arrsum_words)
assert len(text) == ARRSUM_ADDR - TEXT_ADDR + 0x1C

# void arrset(int32_t v) { iarr[1] = v; } — a store is not folded, so the
# typed-array access printing (`iarr + 1`) is exercised too.
arrset_words = [
    lui(T0, IARR_ADDR >> 12),              # 0x16D2  t0 = 0x2000
    sw(A0, (IARR_ADDR + 4) & 0xFFF, T0),   # 0x16D6  *(int32_t*)0x2064 = a0
    ret(),                                 # 0x16DA
]
text += b"".join(word.to_bytes(4, "little") for word in arrset_words)
assert len(text) == ARRSET_ADDR - TEXT_ADDR + 0xC

# uint16_t uarrsum(void) { return uarr[0] + uarr[1] + uarr[2]; } — lhu loads
# are zero-extending, so the 16-byte STT_OBJECT uarr recovers as
# `uint16_t uarr[8]`. Loads fold to file bytes; sign evidence is recorded
# pre-fold.
uarrsum_words = [
    lui(T0, UARR_ADDR >> 12),              # 0x16DE  t0 = 0x2000
    lhu(A0, UARR_ADDR & 0xFFF, T0),        # 0x16E2  *(uint16_t*)0x2070
    lhu(T1, (UARR_ADDR + 2) & 0xFFF, T0),  # 0x16E6  *(uint16_t*)0x2072
    add(A0, A0, T1),                       # 0x16EA
    lhu(T1, (UARR_ADDR + 4) & 0xFFF, T0),  # 0x16EE  *(uint16_t*)0x2074
    add(A0, A0, T1),                       # 0x16F2
    ret(),                                 # 0x16F6
]
text += b"".join(word.to_bytes(4, "little") for word in uarrsum_words)
assert len(text) == UARRSUM_ADDR - TEXT_ADDR + 0x1C

# void uarrset(uint32_t v) { uarr[1] = v; } — exercises scaled store printing.
uarrset_words = [
    lui(T0, UARR_ADDR >> 12),              # 0x16FA  t0 = 0x2000
    sh(A0, (UARR_ADDR + 2) & 0xFFF, T0),   # 0x16FE  *(uint16_t*)0x2072 = a0
    ret(),                                 # 0x1702
]
text += b"".join(word.to_bytes(4, "little") for word in uarrset_words)
assert len(text) == UARRSET_ADDR - TEXT_ADDR + 0xC

# int ipcall(int x) { int (*fp)(int, int) = max; return fp(x, 7); }
# The callee register holds a provably constant function address, so
# resolveIndirectCallTargets folds the jalr into a direct `max` call.
ipcall_words = [
    addi(SP, SP, -16),                    # 0x1706
    sw(RA, 12, SP),                       # 0x170A
    lui(T0, MAX_ADDR >> 12),              # 0x170E  t0 = 0x1000
    addi(T0, T0, MAX_ADDR & 0xFFF),       # 0x1712  t0 = &max
    addi(A1, ZERO, 7),                    # 0x1716  a1 = 7
    jalr(RA, T0, 0),                      # 0x171A  call *t0
    lw(RA, 12, SP),                       # 0x171E
    addi(SP, SP, 16),                     # 0x1722
    ret(),                                # 0x1726
]
text += b"".join(word.to_bytes(4, "little") for word in ipcall_words)
assert len(text) == IPCALL_ADDR - TEXT_ADDR + 0x24

# int32_t aliasst(int32_t *p) { *p = 7; *(int32_t *)0x2050 = 9; return *p; }
# The absolute store may alias p, so store-to-load forwarding must not
# reuse the *p = 7 fact for the final load — it has to stay a real load.
aliasst_words = [
    addi(T0, ZERO, 7),               # 0x172A  t0 = 7
    sw(T0, 0, A0),                   # 0x172E  *p = 7
    addi(T1, ZERO, 9),               # 0x1732  t1 = 9
    lui(T2, GVAR_ADDR >> 12),        # 0x1736  t2 = 0x2000
    addi(T2, T2, GVAR_ADDR & 0xFFF), # 0x173A  t2 = 0x2050
    sw(T1, 0, T2),                   # 0x173E  *(int32_t *)0x2050 = 9
    lw(A0, 0, A0),                   # 0x1742  a0 = *p
    ret(),                           # 0x1746
]
text += b"".join(word.to_bytes(4, "little") for word in aliasst_words)
assert len(text) == ALIASST_ADDR - TEXT_ADDR + 0x20

# int32_t wstep(int32_t *p) { return *p + *(p + 1) + *(p + 2); } — the
# derived def `q = p + 4` is byte arithmetic on the machine but C `p + 4`
# on an int32_t * advances 16 bytes, so it must print through intptr_t.
wstep_words = [
    lw(T0, 0, A0),      # 0x174A  t0 = *p
    addi(T1, A0, 4),    # 0x174E  t1 = p + 4 (bytes)
    lw(T2, 0, T1),      # 0x1752  t2 = *t1
    lw(T3, 4, T1),      # 0x1756  t3 = *(t1 + 4)
    add(A0, T0, T2),    # 0x175A
    add(A0, A0, T3),    # 0x175E
    ret(),              # 0x1762
]
text += b"".join(word.to_bytes(4, "little") for word in wstep_words)
assert len(text) == WSTEP_ADDR - TEXT_ADDR + 0x1C

# --- Switch-recovery stress fixtures (appended; no renumbering) ---

# int swsparse(int a) { switch (a) { case 0: return 10; case 1: return 20;
#   case 3: return 40; case 4: return 50; case 6: return 70; case 7: return 80;
#   default: return -1; } }
# Sparse jump table: slots 2 and 5 point at the default arm, so recovery must
# emit the real (non-contiguous) case values 0,1,3,4,6,7 — six distinct
# values inside a span of 8, which also qualifies for enum recovery.
SWSPARSE_ADDR = 0x1766
SWSPARSE_CASE0 = SWSPARSE_ADDR + 0x20   # 0x1786
SWSPARSE_CASE1 = SWSPARSE_ADDR + 0x28   # 0x178e
SWSPARSE_CASE3 = SWSPARSE_ADDR + 0x30   # 0x1796
SWSPARSE_CASE4 = SWSPARSE_ADDR + 0x38   # 0x179e
SWSPARSE_CASE6 = SWSPARSE_ADDR + 0x40   # 0x17a6
SWSPARSE_CASE7 = SWSPARSE_ADDR + 0x48   # 0x17ae
SWSPARSE_DEFAULT = SWSPARSE_ADDR + 0x50  # 0x17b6
swsparse_words = [
    sltiu(T0, A0, 8),                                   # 0x1766
    beq(T0, ZERO, SWSPARSE_DEFAULT - (SWSPARSE_ADDR + 4)),  # 0x176a -> default
    slli(T1, A0, 2),                                    # 0x176e
    lui(T2, RODATA_ADDR >> 12),                         # 0x1772  0x2000
    addi(T2, T2, 0x80),                                 # 0x1776  table 0x2080
    add(T2, T2, T1),                                    # 0x177a
    lw(T3, 0, T2),                                      # 0x177e
    jalr(ZERO, T3, 0),                                  # 0x1782
    addi(A0, ZERO, 10),                                 # 0x1786  case 0
    ret(),                                              # 0x178a
    addi(A0, ZERO, 20),                                 # 0x178e  case 1
    ret(),                                              # 0x1792
    addi(A0, ZERO, 40),                                 # 0x1796  case 3
    ret(),                                              # 0x179a
    addi(A0, ZERO, 50),                                 # 0x179e  case 4
    ret(),                                              # 0x17a2
    addi(A0, ZERO, 70),                                 # 0x17a6  case 6
    ret(),                                              # 0x17aa
    addi(A0, ZERO, 80),                                 # 0x17ae  case 7
    ret(),                                              # 0x17b2
    addi(A0, ZERO, -1),                                 # 0x17b6  default
    ret(),                                              # 0x17ba
]
text += b"".join(word.to_bytes(4, "little") for word in swsparse_words)
assert len(text) == SWSPARSE_ADDR - TEXT_ADDR + 0x58

# int swbig(int a) { switch (a) { case 300..305: return 1..6;
#   default: return -9; } }
# The table index is `a - 300`, so recovery must keep the original labels
# 300..305 — outside the old [0,255] enum window but inside the widened span.
SWBIG_ADDR = 0x17BE
SWBIG_CASE0 = SWBIG_ADDR + 0x24   # 0x17e2  (value 300)
SWBIG_DEFAULT = SWBIG_ADDR + 0x54  # 0x1812
swbig_words = [
    addi(T0, A0, -300),                              # 0x17be  idx = a - 300
    sltiu(T1, T0, 6),                                # 0x17c2  bounds check
    beq(T1, ZERO, SWBIG_DEFAULT - (SWBIG_ADDR + 8)),  # 0x17c6 -> default
    slli(T2, T0, 2),                                 # 0x17ca
    lui(T3, RODATA_ADDR >> 12),                      # 0x17ce  0x2000
    addi(T3, T3, 0xA0),                              # 0x17d2  table 0x20a0
    add(T3, T3, T2),                                 # 0x17d6
    lw(T4, 0, T3),                                   # 0x17da
    jalr(ZERO, T4, 0),                               # 0x17de
    addi(A0, ZERO, 1),                               # 0x17e2  case 300
    ret(),                                           # 0x17e6
    addi(A0, ZERO, 2),                               # 0x17ea  case 301
    ret(),                                           # 0x17ee
    addi(A0, ZERO, 3),                               # 0x17f2  case 302
    ret(),                                           # 0x17f6
    addi(A0, ZERO, 4),                               # 0x17fa  case 303
    ret(),                                           # 0x17fe
    addi(A0, ZERO, 5),                               # 0x1802  case 304
    ret(),                                           # 0x1806
    addi(A0, ZERO, 6),                               # 0x180a  case 305
    ret(),                                           # 0x180e
    addi(A0, ZERO, -9),                              # 0x1812  default
    ret(),                                           # 0x1816
]
text += b"".join(word.to_bytes(4, "little") for word in swbig_words)
assert len(text) == SWBIG_ADDR - TEXT_ADDR + 0x5C

# int swfall(int a) { int r = a; switch (a) { case 0: r += 1; break;
#   case 1: r += 2; break; case 2: r += 4; /* fallthrough */
#   default: r = -1; /* fallthrough */ } return r; }
# case 2's body falls through into default, and default falls through into
# the shared join: TermKind::Fall bodies must inline without a `break`.
SWFALL_ADDR = 0x181A
SWFALL_CASE0 = SWFALL_ADDR + 0x20   # 0x183a
SWFALL_CASE1 = SWFALL_ADDR + 0x28   # 0x1842
SWFALL_CASE2 = SWFALL_ADDR + 0x30   # 0x184a
SWFALL_DEFAULT = SWFALL_ADDR + 0x34  # 0x184e
SWFALL_JOIN = SWFALL_ADDR + 0x38     # 0x1852
swfall_words = [
    sltiu(T0, A0, 3),                                   # 0x181a
    beq(T0, ZERO, SWFALL_DEFAULT - (SWFALL_ADDR + 4)),  # 0x181e -> default
    slli(T1, A0, 2),                                    # 0x1822
    lui(T2, RODATA_ADDR >> 12),                         # 0x1826  0x2000
    addi(T2, T2, 0xB8),                                 # 0x182a  table 0x20b8
    add(T2, T2, T1),                                    # 0x182e
    lw(T3, 0, T2),                                      # 0x1832
    jalr(ZERO, T3, 0),                                  # 0x1836
    addi(A0, A0, 1),                                    # 0x183a  case 0
    jal(ZERO, SWFALL_JOIN - (SWFALL_ADDR + 0x24)),      # 0x183e -> join
    addi(A0, A0, 2),                                    # 0x1842  case 1
    jal(ZERO, SWFALL_JOIN - (SWFALL_ADDR + 0x2C)),      # 0x1846 -> join
    addi(A0, A0, 4),                                    # 0x184a  case 2 (falls through)
    addi(A0, ZERO, -1),                                 # 0x184e  default (falls through)
    ret(),                                              # 0x1852  join: return a0
]
text += b"".join(word.to_bytes(4, "little") for word in swfall_words)
assert len(text) == SWFALL_ADDR - TEXT_ADDR + 0x3C

# int swnest(int a, int b) { switch (a) { case 0: switch (b) {
#   case 0: return 21; case 1: return 22; case 2: return 23;
#   default: return -2; } default: return -9; } }
# A nested switch inside a case body: the outer case's private region
# contains the inner dispatch and all inner arms.
SWNEST_ADDR = 0x1856
SWNEST_INNER = SWNEST_ADDR + 0x20   # 0x1876  inner guard/dispatch
SWNEST_IC0 = SWNEST_ADDR + 0x40     # 0x1896
SWNEST_IC1 = SWNEST_ADDR + 0x48     # 0x189e
SWNEST_IC2 = SWNEST_ADDR + 0x50     # 0x18a6
SWNEST_INDEF = SWNEST_ADDR + 0x58   # 0x18ae
SWNEST_OUTCASE1 = SWNEST_ADDR + 0x60  # 0x18b6
SWNEST_OUTDEF = SWNEST_ADDR + 0x68    # 0x18be
swnest_words = [
    sltiu(T0, A0, 2),                                   # 0x1856  outer bounds
    beq(T0, ZERO, SWNEST_OUTDEF - (SWNEST_ADDR + 4)),   # 0x185a -> outer default
    slli(T1, A0, 2),                                    # 0x185e
    lui(T2, RODATA_ADDR >> 12),                         # 0x1862  0x2000
    addi(T2, T2, 0xC4),                                 # 0x1866  outer table 0x20c4
    add(T2, T2, T1),                                    # 0x186a
    lw(T3, 0, T2),                                      # 0x186e
    jalr(ZERO, T3, 0),                                  # 0x1872
    sltiu(T0, A1, 3),                                   # 0x1876  inner bounds (case 0)
    beq(T0, ZERO, SWNEST_INDEF - (SWNEST_ADDR + 0x24)), # 0x187a -> inner default
    slli(T1, A1, 2),                                    # 0x187e
    lui(T2, RODATA_ADDR >> 12),                         # 0x1882  0x2000
    addi(T2, T2, 0xCC),                                 # 0x1886  inner table 0x20cc
    add(T2, T2, T1),                                    # 0x188a
    lw(T3, 0, T2),                                      # 0x188e
    jalr(ZERO, T3, 0),                                  # 0x1892
    addi(A0, ZERO, 21),                                 # 0x1896  inner case 0
    ret(),                                              # 0x189a
    addi(A0, ZERO, 22),                                 # 0x189e  inner case 1
    ret(),                                              # 0x18a2
    addi(A0, ZERO, 23),                                 # 0x18a6  inner case 2
    ret(),                                              # 0x18aa
    addi(A0, ZERO, -2),                                 # 0x18ae  inner default
    ret(),                                              # 0x18b2
    addi(A0, ZERO, 7),                                  # 0x18b6  outer case 1
    ret(),                                              # 0x18ba
    addi(A0, ZERO, -9),                                 # 0x18be  outer default
    ret(),                                              # 0x18c2
]
text += b"".join(word.to_bytes(4, "little") for word in swnest_words)
assert len(text) == SWNEST_ADDR - TEXT_ADDR + 0x70

# int swshare(int a) { int r = a; switch (a) { case 0: r += 1; break;
#   case 1: r += 2; break;
#   case 2: if (a >= 0) r += 3; else { r -= 3; r += 10; } break;
#   default: if (a < 0) r = -2; else r = -1; r += 10; } return r + 100; }
# Shared-tail shape: case 2's else branch and BOTH default arms exit through
# the same forwarder block X (`r += 10`) before the join. Multi-exit bodies
# whose exits all forward to the join must still inline.
SWSHARE_ADDR = 0x18C6
SWSHARE_CASE0 = SWSHARE_ADDR + 0x20   # 0x18E6
SWSHARE_CASE1 = SWSHARE_ADDR + 0x28   # 0x18EE
SWSHARE_CASE2 = SWSHARE_ADDR + 0x30   # 0x18F6
SWSHARE_ELSE = SWSHARE_ADDR + 0x34    # 0x18FA
SWSHARE_THEN = SWSHARE_ADDR + 0x3C    # 0x1902
SWSHARE_X = SWSHARE_ADDR + 0x44       # 0x190A  shared forwarder (r += 10)
SWSHARE_DEF = SWSHARE_ADDR + 0x4C     # 0x1912  default diamond
SWSHARE_DNEG = SWSHARE_ADDR + 0x54    # 0x191A
SWSHARE_D1 = SWSHARE_ADDR + 0x5C      # 0x1922
SWSHARE_TAIL = SWSHARE_ADDR + 0x64    # 0x192A  join (r += 100; ret)
swshare_words = [
    sltiu(T0, A0, 3),                                   # 0x18C6
    beq(T0, ZERO, SWSHARE_DEF - (SWSHARE_ADDR + 4)),    # 0x18CA -> default
    slli(T1, A0, 2),                                    # 0x18CE
    lui(T2, RODATA_ADDR >> 12),                         # 0x18D2  0x2000
    addi(T2, T2, 0xD8),                                 # 0x18D6  table 0x20d8
    add(T2, T2, T1),                                    # 0x18DA
    lw(T3, 0, T2),                                      # 0x18DE
    jalr(ZERO, T3, 0),                                  # 0x18E2
    addi(A0, A0, 1),                                    # 0x18E6  case 0
    jal(ZERO, SWSHARE_TAIL - (SWSHARE_ADDR + 0x24)),    # 0x18EA -> join
    addi(A0, A0, 2),                                    # 0x18EE  case 1
    jal(ZERO, SWSHARE_TAIL - (SWSHARE_ADDR + 0x2C)),    # 0x18F2 -> join
    bge(A0, ZERO, SWSHARE_THEN - (SWSHARE_ADDR + 0x30)),  # 0x18F6  case 2: a >= 0?
    addi(A0, A0, -3),                                   # 0x18FA  else: r -= 3
    jal(ZERO, SWSHARE_X - (SWSHARE_ADDR + 0x38)),       # 0x18FE -> X
    addi(A0, A0, 3),                                    # 0x1902  then: r += 3
    jal(ZERO, SWSHARE_TAIL - (SWSHARE_ADDR + 0x40)),    # 0x1906 -> join
    addi(A0, A0, 10),                                   # 0x190A  X: r += 10 (shared)
    jal(ZERO, SWSHARE_TAIL - (SWSHARE_ADDR + 0x48)),    # 0x190E -> join
    slti(T0, A0, 0),                                    # 0x1912  default: a < 0?
    beq(T0, ZERO, SWSHARE_D1 - (SWSHARE_ADDR + 0x50)),  # 0x1916 -> D1
    addi(A0, ZERO, -2),                                 # 0x191A  a < 0: r = -2
    jal(ZERO, SWSHARE_X - (SWSHARE_ADDR + 0x58)),       # 0x191E -> X
    addi(A0, ZERO, -1),                                 # 0x1922  D1: r = -1
    jal(ZERO, SWSHARE_X - (SWSHARE_ADDR + 0x60)),       # 0x1926 -> X
    addi(A0, A0, 100),                                  # 0x192A  join: r += 100
    ret(),                                              # 0x192E
]
text += b"".join(word.to_bytes(4, "little") for word in swshare_words)
assert len(text) == SWSHARE_ADDR - TEXT_ADDR + 0x6C

# int swcmp(int a) { switch (a) { case 3: return 30; case 100: return 100;
#   case 700: return 7; case -40: return -4; default: return -1; } }
# Sparse compare chain: no jump table — each case is a `li`+`beq` pair. The
# lifter folds the constant into the branch condition, leaving statement-free
# compare blocks that recoverCompareSwitches rewrites into a switch.
SWCMP_ADDR = 0x1932
SWCMP_CASE3 = SWCMP_ADDR + 0x28    # 0x195a
SWCMP_CASE100 = SWCMP_ADDR + 0x30  # 0x1962
SWCMP_CASE700 = SWCMP_ADDR + 0x38  # 0x196a
SWCMP_CASEN40 = SWCMP_ADDR + 0x40  # 0x1972
swcmp_words = [
    addi(T0, ZERO, 3),                                     # 0x1932
    beq(A0, T0, SWCMP_CASE3 - (SWCMP_ADDR + 4)),           # 0x1936
    addi(T0, ZERO, 100),                                   # 0x193a
    beq(A0, T0, SWCMP_CASE100 - (SWCMP_ADDR + 0xC)),       # 0x193e
    addi(T0, ZERO, 700),                                   # 0x1942
    beq(A0, T0, SWCMP_CASE700 - (SWCMP_ADDR + 0x14)),      # 0x1946
    addi(T0, ZERO, -40),                                   # 0x194a
    beq(A0, T0, SWCMP_CASEN40 - (SWCMP_ADDR + 0x1C)),      # 0x194e
    addi(A0, ZERO, -1),                                    # 0x1952  default
    ret(),                                                 # 0x1956
    addi(A0, ZERO, 30),                                    # 0x195a  case 3
    ret(),                                                 # 0x195e
    addi(A0, ZERO, 100),                                   # 0x1962  case 100
    ret(),                                                 # 0x1966
    addi(A0, ZERO, 7),                                     # 0x196a  case 700
    ret(),                                                 # 0x196e
    addi(A0, ZERO, -4),                                    # 0x1972  case -40
    ret(),                                                 # 0x1976
]
text += b"".join(word.to_bytes(4, "little") for word in swcmp_words)
assert len(text) == SWCMP_ADDR - TEXT_ADDR + 0x48

# int swcmpdense(int a) { switch (a) { case 10..14: return 100..104;
#   default: return -7; } }
# Five dense cases in a compare chain: span 5 qualifies for enum recovery,
# so labels print as E_swcmpdense_0_10 .. E_swcmpdense_0_14.
SWCMPDENSE_ADDR = 0x197A
SWCMPDENSE_CASE10 = SWCMPDENSE_ADDR + 0x30  # 0x19aa
swcmpdense_words = [
    addi(T0, ZERO, 10),                                    # 0x197a
    beq(A0, T0, SWCMPDENSE_CASE10 - (SWCMPDENSE_ADDR + 4)),  # 0x197e
    addi(T0, ZERO, 11),                                    # 0x1982
    beq(A0, T0, SWCMPDENSE_ADDR + 0x38 - (SWCMPDENSE_ADDR + 0xC)),  # 0x1986
    addi(T0, ZERO, 12),                                    # 0x198a
    beq(A0, T0, SWCMPDENSE_ADDR + 0x40 - (SWCMPDENSE_ADDR + 0x14)),  # 0x198e
    addi(T0, ZERO, 13),                                    # 0x1992
    beq(A0, T0, SWCMPDENSE_ADDR + 0x48 - (SWCMPDENSE_ADDR + 0x1C)),  # 0x1996
    addi(T0, ZERO, 14),                                    # 0x199a
    beq(A0, T0, SWCMPDENSE_ADDR + 0x50 - (SWCMPDENSE_ADDR + 0x24)),  # 0x199e
    addi(A0, ZERO, -7),                                    # 0x19a2  default
    ret(),                                                 # 0x19a6
    addi(A0, ZERO, 100),                                   # 0x19aa  case 10
    ret(),                                                 # 0x19ae
    addi(A0, ZERO, 101),                                   # 0x19b2  case 11
    ret(),                                                 # 0x19b6
    addi(A0, ZERO, 102),                                   # 0x19ba  case 12
    ret(),                                                 # 0x19be
    addi(A0, ZERO, 103),                                   # 0x19c2  case 13
    ret(),                                                 # 0x19c6
    addi(A0, ZERO, 104),                                   # 0x19ca  case 14
    ret(),                                                 # 0x19ce
]
text += b"".join(word.to_bytes(4, "little") for word in swcmpdense_words)
assert len(text) == SWCMPDENSE_ADDR - TEXT_ADDR + 0x58

# int swcmpno(int a) { switch (a) { case 21: return 210; case 22: return 220;
#   case 23: return 230; case 24: return 240; default: return -5; } }
# Four cases — dense enough — but the SECOND compare block carries a store
# (`*sp = 22`), so the chain has a side effect mid-dispatch and must stay an
# if-chain.
SWCMPNO_ADDR = 0x19D2
SWCMPNO_CASE21 = SWCMPNO_ADDR + 0x2C   # 0x19fe
SWCMPNO_CASE22 = SWCMPNO_ADDR + 0x34   # 0x1a06
SWCMPNO_CASE23 = SWCMPNO_ADDR + 0x3C   # 0x1a0e
SWCMPNO_CASE24 = SWCMPNO_ADDR + 0x44   # 0x1a16
swcmpno_words = [
    addi(T0, ZERO, 21),                                    # 0x19d2
    beq(A0, T0, SWCMPNO_CASE21 - (SWCMPNO_ADDR + 4)),      # 0x19d6
    addi(T0, ZERO, 22),                                    # 0x19da
    sw(T0, 0, SP),                                         # 0x19de  *sp = 22
    beq(A0, T0, SWCMPNO_CASE22 - (SWCMPNO_ADDR + 0x10)),   # 0x19e2
    addi(T0, ZERO, 23),                                    # 0x19e6
    beq(A0, T0, SWCMPNO_CASE23 - (SWCMPNO_ADDR + 0x18)),   # 0x19ea
    addi(T0, ZERO, 24),                                    # 0x19ee
    beq(A0, T0, SWCMPNO_CASE24 - (SWCMPNO_ADDR + 0x20)),   # 0x19f2
    addi(A0, ZERO, -5),                                    # 0x19f6  default
    ret(),                                                 # 0x19fa
    addi(A0, ZERO, 210),                                   # 0x19fe  case 21
    ret(),                                                 # 0x1a02
    addi(A0, ZERO, 220),                                   # 0x1a06  case 22
    ret(),                                                 # 0x1a0a
    addi(A0, ZERO, 230),                                   # 0x1a0e  case 23
    ret(),                                                 # 0x1a12
    addi(A0, ZERO, 240),                                   # 0x1a16  case 24
    ret(),                                                 # 0x1a1a
]
text += b"".join(word.to_bytes(4, "little") for word in swcmpno_words)
assert len(text) == SWCMPNO_ADDR - TEXT_ADDR + 0x4C

# int forcont(int n) { int s = 0, i = 0;
#   for (; i < n; i++) { int j = 0;
#     while (j < 3) { if (j == 1) goto outerstep; s += j; j++; }
#     outerstep: ; } return s; }
# Nested loops where the INNER body jumps to the OUTER for-loop's latch
# (the i++ step block): C has no labeled continue, so the structurer must
# emit `goto L_cont_<header>` to the label at the outer body's end — a
# plain goto to the latch's blockPos would land before `for (` and re-run
# the init clause.
FORCONT_ADDR = 0x1A1E
FORCONT_H = FORCONT_ADDR + 0x10    # 0x1a2e  outer cond
FORCONT_BODY = FORCONT_ADDR + 0x1C  # 0x1a3a  j = 0
FORCONT_HI = FORCONT_ADDR + 0x24   # 0x1a42  inner cond j < 3
FORCONT_IB = FORCONT_ADDR + 0x2C   # 0x1a4a  j == 1 ?
FORCONT_B2 = FORCONT_ADDR + 0x30   # 0x1a4e  s += j; j++
FORCONT_LAT = FORCONT_ADDR + 0x3C  # 0x1a5a  i++ (outer latch)
forcont_words = [
    addi(T0, ZERO, 0),                                  # 0x1a1e  s = 0
    addi(T1, ZERO, 0),                                  # 0x1a22  i = 0
    addi(T3, ZERO, 3),                                  # 0x1a26  lim = 3
    addi(T4, ZERO, 1),                                  # 0x1a2a  one = 1
    blt(T1, A0, FORCONT_BODY - (FORCONT_ADDR + 0x10)),  # 0x1a2e  i < n -> body
    add(A0, T0, ZERO),                                  # 0x1a32  return s
    ret(),                                              # 0x1a36
    addi(T2, ZERO, 0),                                  # 0x1a3a  j = 0
    jal(ZERO, FORCONT_HI - (FORCONT_ADDR + 0x20)),      # 0x1a3e  -> inner head
    blt(T2, T3, FORCONT_IB - (FORCONT_ADDR + 0x24)),    # 0x1a42  j < 3 -> ib
    jal(ZERO, FORCONT_LAT - (FORCONT_ADDR + 0x28)),     # 0x1a46  inner exit -> latch
    beq(T2, T4, FORCONT_LAT - (FORCONT_ADDR + 0x2C)),   # 0x1a4a  j == 1 -> outer latch
    add(T0, T0, T2),                                    # 0x1a4e  s += j
    addi(T2, T2, 1),                                    # 0x1a52  j++
    jal(ZERO, FORCONT_HI - (FORCONT_ADDR + 0x38)),      # 0x1a56  -> inner head
    addi(T1, T1, 1),                                    # 0x1a5a  i++ (latch)
    jal(ZERO, FORCONT_H - (FORCONT_ADDR + 0x40)),       # 0x1a5e  -> outer head
]
text += b"".join(word.to_bytes(4, "little") for word in forcont_words)
assert len(text) == FORCONT_ADDR - TEXT_ADDR + 0x44

T5 = 30
T6 = 31


def bltu(rs1, rs2, imm):
    return b_type(0x63, 6, rs1, rs2, imm)


def bgeu(rs1, rs2, imm):
    return b_type(0x63, 7, rs1, rs2, imm)


def auipc(rd, imm20):
    return ((imm20 & 0xFFFFF) << 12) | (rd << 7) | 0x17


# int swgrange(int a) { switch (a) { case 5: return 50; case 6: return 60;
#   case 7: return 70; case 8: return 80; default: return -9; } }
# Two signed guards (`a <s 5`, `a >=s 9`) prove the range jointly — the
# single-guard parseSwitchBound cannot read either one alone.
SWGRANGE_ADDR = 0x1A62
SWGRANGE_TABLE = 0x30E4
SWGRANGE_DEF = SWGRANGE_ADDR + 0x4C
swgrange_words = [
    addi(T0, ZERO, 5),                                     # 0x1a64
    blt(A0, T0, SWGRANGE_DEF - (SWGRANGE_ADDR + 4)),       # 0x1a68  a0 <s 5 -> def
    addi(T1, ZERO, 9),                                     # 0x1a6c
    bge(A0, T1, SWGRANGE_DEF - (SWGRANGE_ADDR + 0xC)),     # 0x1a70  a0 >=s 9 -> def
    addi(T2, A0, -5),                                      # 0x1a74  idx = a - 5
    slli(T3, T2, 2),                                       # 0x1a78
    lui(T4, SWGRANGE_TABLE >> 12),                         # 0x1a7c
    addi(T4, T4, SWGRANGE_TABLE & 0xFFF),                  # 0x1a80
    add(T4, T4, T3),                                       # 0x1a84
    lw(T5, 0, T4),                                         # 0x1a88
    jalr(ZERO, T5, 0),                                     # 0x1a8c
    addi(A0, ZERO, 50),                                    # 0x1a90  case 5
    ret(),                                                 # 0x1a94
    addi(A0, ZERO, 60),                                    # 0x1a98  case 6
    ret(),                                                 # 0x1a9c
    addi(A0, ZERO, 70),                                    # 0x1aa0  case 7
    ret(),                                                 # 0x1aa4
    addi(A0, ZERO, 80),                                    # 0x1aa8  case 8
    ret(),                                                 # 0x1aac
    addi(A0, ZERO, -9),                                    # 0x1ab0  default
    ret(),                                                 # 0x1ab4
]
text += b"".join(word.to_bytes(4, "little") for word in swgrange_words)
assert len(text) == SWGRANGE_ADDR - TEXT_ADDR + 0x54

# int swgrangeu(int a) { same shape with unsigned guards (bltu/bgeu). }
SWGRANGEU_ADDR = 0x1AB6
SWGRANGEU_TABLE = 0x30F4
SWGRANGEU_DEF = SWGRANGEU_ADDR + 0x4C
swgrangeu_words = [
    addi(T0, ZERO, 5),                                     # 0x1ab8
    bltu(A0, T0, SWGRANGEU_DEF - (SWGRANGEU_ADDR + 4)),    # 0x1abc  a0 <u 5 -> def
    addi(T1, ZERO, 9),                                     # 0x1ac0
    bgeu(A0, T1, SWGRANGEU_DEF - (SWGRANGEU_ADDR + 0xC)),  # 0x1ac4  a0 >=u 9 -> def
    addi(T2, A0, -5),                                      # 0x1ac8  idx = a - 5
    slli(T3, T2, 2),                                       # 0x1acc
    lui(T4, SWGRANGEU_TABLE >> 12),                        # 0x1ad0
    addi(T4, T4, SWGRANGEU_TABLE & 0xFFF),                 # 0x1ad4
    add(T4, T4, T3),                                       # 0x1ad8
    lw(T5, 0, T4),                                         # 0x1adc
    jalr(ZERO, T5, 0),                                     # 0x1ae0
    addi(A0, ZERO, 150),                                   # 0x1ae4  case 5
    ret(),                                                 # 0x1ae8
    addi(A0, ZERO, 160),                                   # 0x1aec  case 6
    ret(),                                                 # 0x1af0
    addi(A0, ZERO, 170),                                   # 0x1af4  case 7
    ret(),                                                 # 0x1af8
    addi(A0, ZERO, 180),                                   # 0x1afc  case 8
    ret(),                                                 # 0x1b00
    addi(A0, ZERO, -8),                                    # 0x1b04  default
    ret(),                                                 # 0x1b08
]
text += b"".join(word.to_bytes(4, "little") for word in swgrangeu_words)
assert len(text) == SWGRANGEU_ADDR - TEXT_ADDR + 0x54

# int swpic(int a) { switch (a) { case 0: return 10; ... case 3: return 40;
#   default: return -1; } }
# PIC-style jump table: entries are offsets relative to an auipc anchor
# (`target = anchor + *table`), the shape GCC emits for position-independent
# code. The decompiler must recover absolute targets before table matching.
SWPIC_ADDR = 0x1B0A
SWPIC_TABLE = 0x3104
SWPIC_DEF = SWPIC_ADDR + 0x48
swpic_words = [
    sltiu(T0, A0, 4),                                      # 0x1b0c  a0 <u 4
    beq(T0, ZERO, SWPIC_DEF - (SWPIC_ADDR + 4)),          # 0x1b10  -> default
    slli(T1, A0, 2),                                      # 0x1b14
    lui(T2, SWPIC_TABLE >> 12),                           # 0x1b18
    addi(T2, T2, SWPIC_TABLE & 0xFFF),                    # 0x1b1c
    add(T2, T2, T1),                                      # 0x1b20
    lw(T3, 0, T2),                                        # 0x1b24  offset
    auipc(T4, 0),                                         # 0x1b28  anchor = pc
    add(T4, T4, T3),                                      # 0x1b2c  target = anchor + off
    jalr(ZERO, T4, 0),                                    # 0x1b30
    addi(A0, ZERO, 10),                                   # 0x1b34  case 0
    ret(),                                                # 0x1b38
    addi(A0, ZERO, 20),                                   # 0x1b3c  case 1
    ret(),                                                # 0x1b40
    addi(A0, ZERO, 30),                                   # 0x1b44  case 2
    ret(),                                                # 0x1b48
    addi(A0, ZERO, 40),                                   # 0x1b4c  case 3
    ret(),                                                # 0x1b50
    addi(A0, ZERO, -1),                                   # 0x1b54  default
    ret(),                                                # 0x1b58
]
text += b"".join(word.to_bytes(4, "little") for word in swpic_words)
assert len(text) == SWPIC_ADDR - TEXT_ADDR + 0x50

# int swmask(int a) { switch (a & 7) { case 0: return 1; ... case 7: return 8;
#   default: return -1; } }
# Mask-bounded index: `a & 7` provably lands in [0, 7], so the eight-slot
# table needs no range proof — only the (still emitted, redundant) bounds
# check supplies the default arm.
SWMASK_ADDR = 0x1B5A
SWMASK_TABLE = 0x3114
SWMASK_DEF = SWMASK_ADDR + 0x64
swmask_words = [
    sltiu(T0, A0, 8),                                     # 0x1b5c  a0 <u 8
    beq(T0, ZERO, SWMASK_DEF - (SWMASK_ADDR + 4)),       # 0x1b60  -> default
    andi(T1, A0, 7),                                     # 0x1b64  idx = a & 7
    slli(T2, T1, 2),                                     # 0x1b68
    lui(T3, SWMASK_TABLE >> 12),                         # 0x1b6c
    addi(T3, T3, SWMASK_TABLE & 0xFFF),                  # 0x1b70
    add(T3, T3, T2),                                     # 0x1b74
    lw(T4, 0, T3),                                       # 0x1b78
    jalr(ZERO, T4, 0),                                   # 0x1b7c
]
for i in range(8):
    swmask_words += [addi(A0, ZERO, i + 1), ret()]        # cases 0..7
swmask_words += [addi(A0, ZERO, -1), ret()]               # default
text += b"".join(word.to_bytes(4, "little") for word in swmask_words)
assert len(text) == SWMASK_ADDR - TEXT_ADDR + 0x6C

# int32_t tabcall(int32_t a) { return ops[a & 3](a); } — indirect call
# through a 4-entry function-pointer table in .rodata. The mask-bounded
# index (`a & 3` provably lands in [0, 3]) lets resolveIndirectCallTargets
# enumerate every slot, so the call graph gains real edges to all four
# targets even though the emitted call stays indirect (multi-target).
TABCALL_ADDR = 0x1BC6
TAB_ADDR = RODATA_ADDR + 0x134   # 0x2134, right after the swmask table
TAB2_ADDR = RODATA_ADDR + 0x144  # 0x2144
TABCALL_IDX = 3
tabcall_words = [
    addi(SP, SP, -16),               # 0x1bc6
    sw(RA, 12, SP),                  # 0x1bca
    andi(T0, A0, TABCALL_IDX),       # 0x1bce  idx = a & 3
    slli(T1, T0, 2),                 # 0x1bd2  idx * 4
    lui(T2, TAB_ADDR >> 12),         # 0x1bd6  0x2000
    addi(T3, T2, TAB_ADDR & 0xFFF),  # 0x1bda  t3 = 0x2134
    add(T4, T3, T1),                 # 0x1bde  &tab[idx]
    lw(T2, 0, T4),                   # 0x1be2  target = tab[idx]
    jalr(RA, T2, 0),                 # 0x1be6  call *t2
    lw(RA, 12, SP),                  # 0x1bea
    addi(SP, SP, 16),                # 0x1bee
    ret(),                           # 0x1bf2
]
text += b"".join(word.to_bytes(4, "little") for word in tabcall_words)
assert len(text) == TABCALL_ADDR - TEXT_ADDR + 0x30

# int32_t tabone(int32_t a) { return ops2[a & 1](a); } — same shape but the
# two-slot table's entries are both `add`, so the proven target set is the
# singleton {add} and the call folds to a direct `add(...)`.
TABONE_ADDR = TABCALL_ADDR + 0x30  # 0x1bf6
TABONE_IDX = 1
tabone_words = [
    addi(SP, SP, -16),               # 0x1bf6
    sw(RA, 12, SP),                  # 0x1bfa
    andi(T0, A0, TABONE_IDX),        # 0x1bfe  idx = a & 1
    slli(T1, T0, 2),                 # 0x1c02  idx * 4
    lui(T2, TAB2_ADDR >> 12),        # 0x1c06  0x2000
    addi(T3, T2, TAB2_ADDR & 0xFFF), # 0x1c0a  t3 = 0x2144
    add(T4, T3, T1),                 # 0x1c0e  &tab2[idx]
    lw(T2, 0, T4),                   # 0x1c12  target = tab2[idx]
    jalr(RA, T2, 0),                 # 0x1c16  call *t2
    lw(RA, 12, SP),                  # 0x1c1a
    addi(SP, SP, 16),                # 0x1c1e
    ret(),                           # 0x1c22
]
text += b"".join(word.to_bytes(4, "little") for word in tabone_words)
assert len(text) == TABONE_ADDR - TEXT_ADDR + 0x30

# int32_t tabguard(int32_t a) { if (a <u 2 || a >=u 4) return -7;
#   return ops3[a](a); } — indirect call through a 4-entry function-pointer
# table whose index range is proven ONLY by two dominating unsigned guards
# (a0 in [2,3]). resolveIndirectCallTargets must enumerate just slots 2
# and 3; slots 0/1 stay unclaimed and no ?indirect? node appears.
TABGUARD_ADDR = TABONE_ADDR + 0x30   # 0x1C26
TABGUARD_DEF = TABGUARD_ADDR + 0x3C  # 0x1C62
TAB3_ADDR = RODATA_ADDR + 0x14C      # 0x214C, after the tabone table
tabguard_words = [
    addi(SP, SP, -16),               # 0x1c26
    sw(RA, 12, SP),                  # 0x1c2a
    addi(T0, ZERO, 2),               # 0x1c2e
    bltu(A0, T0, TABGUARD_DEF - (TABGUARD_ADDR + 0xC)),   # 0x1c32 -> def
    addi(T1, ZERO, 4),               # 0x1c36
    bgeu(A0, T1, TABGUARD_DEF - (TABGUARD_ADDR + 0x14)),  # 0x1c3a -> def
    slli(T2, A0, 2),                 # 0x1c3e  idx * 4
    lui(T3, TAB3_ADDR >> 12),        # 0x1c42  0x2000
    addi(T4, T3, TAB3_ADDR & 0xFFF), # 0x1c46  t4 = 0x214c
    add(T5, T4, T2),                 # 0x1c4a  t5 = &tab3[a0]
    lw(T2, 0, T5),                   # 0x1c4e  target = tab3[a0]
    jalr(RA, T2, 0),                 # 0x1c52  call *t2
    lw(RA, 12, SP),                  # 0x1c56
    addi(SP, SP, 16),                # 0x1c5a
    ret(),                           # 0x1c5e
    addi(A0, ZERO, -7),              # 0x1c62  default
    ret(),                           # 0x1c66
]
text += b"".join(word.to_bytes(4, "little") for word in tabguard_words)
assert len(text) == TABGUARD_ADDR - TEXT_ADDR + 0x44

# int swdup(int a) { int r = a; switch (a) { case 0: r += 1; break;
#   case 1: r += 2; break; case 2: case 3: r += 3; break;
#   default: r = -1; } return r + 100; }
# Duplicated case targets: table slots 2 and 3 alias the same body block.
# The representative (case 2, first occurrence) inlines; case 3 stays a
# `goto` arm whose label retrofits to the shared body's emission position.
SWDUP_ADDR = 0x1C6C
SWDUP_CASE0 = SWDUP_ADDR + 0x20   # 0x1c8c
SWDUP_CASE1 = SWDUP_ADDR + 0x28   # 0x1c94
SWDUP_CASE23 = SWDUP_ADDR + 0x30  # 0x1c9c  shared by slots 2 and 3
SWDUP_DEFAULT = SWDUP_ADDR + 0x38  # 0x1ca4
SWDUP_JOIN = SWDUP_ADDR + 0x40     # 0x1cac
SWDUP_TABLE = 0x3160
text += b"\0" * (SWDUP_ADDR - TEXT_ADDR - len(text))
swdup_words = [
    sltiu(T0, A0, 4),                                    # 0x1c6c
    beq(T0, ZERO, SWDUP_DEFAULT - (SWDUP_ADDR + 4)),    # 0x1c70 -> default
    slli(T1, A0, 2),                                     # 0x1c74
    lui(T2, SWDUP_TABLE >> 12),                          # 0x1c78  0x2000
    addi(T2, T2, SWDUP_TABLE & 0xFFF),                   # 0x1c7c  0x2160
    add(T2, T2, T1),                                     # 0x1c80
    lw(T3, 0, T2),                                       # 0x1c84
    jalr(ZERO, T3, 0),                                   # 0x1c88
    addi(A0, A0, 1),                                     # 0x1c8c  case 0
    jal(ZERO, SWDUP_JOIN - (SWDUP_ADDR + 0x24)),         # 0x1c90 -> join
    addi(A0, A0, 2),                                     # 0x1c94  case 1
    jal(ZERO, SWDUP_JOIN - (SWDUP_ADDR + 0x2C)),         # 0x1c98 -> join
    addi(A0, A0, 3),                                     # 0x1c9c  case 2/3 shared
    jal(ZERO, SWDUP_JOIN - (SWDUP_ADDR + 0x34)),         # 0x1ca0 -> join
    addi(A0, ZERO, -1),                                  # 0x1ca4  default
    jal(ZERO, SWDUP_JOIN - (SWDUP_ADDR + 0x3C)),         # 0x1ca8 -> join
    addi(A0, A0, 100),                                   # 0x1cac  join
    ret(),                                               # 0x1cb0
]
text += b"".join(word.to_bytes(4, "little") for word in swdup_words)
assert len(text) == SWDUP_ADDR - TEXT_ADDR + 0x48

# int swdupm(int a) { switch (a) { case 0: ->F2; case 1: case 2:
#   if (a >= 0) ->SPOS(+1 ->F2) else ->SNEG(-1 ->F1); default: ->F1 } }
# F1/F2 are shared tails WITH side effects (stores), so they cannot be
# tail-folded into returns: the shared body's exits land on TWO distinct
# non-join blocks (F1 preds {SNEG,DEF}, F2 preds {CASE0,SPOS}), and the
# join candidates conflict — the shared body still inlines inside the
# first occurrence's arm (goto-only exit sets no longer veto), while
# later occurrences keep `goto` arms onto its retrofitted label.
SWDUPM_ADDR = 0x1CB4
SWDUPM_CASE0 = SWDUPM_ADDR + 0x20    # 0x1cd4
SWDUPM_SHARED = SWDUPM_ADDR + 0x28   # 0x1cdc  slots 1 and 2
SWDUPM_SNEG = SWDUPM_ADDR + 0x2C     # 0x1ce0
SWDUPM_SPOS = SWDUPM_ADDR + 0x34     # 0x1ce8
SWDUPM_F1 = SWDUPM_ADDR + 0x3C       # 0x1cf0
SWDUPM_F2 = SWDUPM_ADDR + 0x48       # 0x1cfc
SWDUPM_DEFAULT = SWDUPM_ADDR + 0x54  # 0x1d08
SWDUPM_TABLE = 0x3170
swdupm_words = [
    sltiu(T0, A0, 3),                                       # 0x1cb4
    beq(T0, ZERO, SWDUPM_DEFAULT - (SWDUPM_ADDR + 4)),     # 0x1cb8 -> default
    slli(T1, A0, 2),                                        # 0x1cbc
    lui(T2, SWDUPM_TABLE >> 12),                            # 0x1cc0  0x2000
    addi(T2, T2, SWDUPM_TABLE & 0xFFF),                     # 0x1cc4  0x2170
    add(T2, T2, T1),                                        # 0x1cc8
    lw(T3, 0, T2),                                          # 0x1ccc
    jalr(ZERO, T3, 0),                                      # 0x1cd0
    addi(A0, ZERO, 10),                                     # 0x1cd4  case 0 -> F2
    jal(ZERO, SWDUPM_F2 - (SWDUPM_ADDR + 0x24)),            # 0x1cd8
    bge(A0, ZERO, SWDUPM_SPOS - (SWDUPM_ADDR + 0x28)),      # 0x1cdc  a >= 0 -> SPOS
    addi(A0, A0, -1),                                       # 0x1ce0  SNEG: r -= 1
    jal(ZERO, SWDUPM_F1 - (SWDUPM_ADDR + 0x30)),            # 0x1ce4 -> F1
    addi(A0, A0, 1),                                        # 0x1ce8  SPOS: r += 1
    jal(ZERO, SWDUPM_F2 - (SWDUPM_ADDR + 0x38)),            # 0x1cec -> F2
    addi(A0, A0, 100),                                      # 0x1cf0  F1: r += 100
    sw(A0, 0, SP),                                          # 0x1cf4  *sp = r
    ret(),                                                  # 0x1cf8
    addi(A0, A0, 200),                                      # 0x1cfc  F2: r += 200
    sw(A0, 4, SP),                                          # 0x1d00  sp[1] = r
    ret(),                                                  # 0x1d04
    addi(A0, ZERO, -9),                                     # 0x1d08  default -> F1
    jal(ZERO, SWDUPM_F1 - (SWDUPM_ADDR + 0x58)),            # 0x1d0c
]
text += b"".join(word.to_bytes(4, "little") for word in swdupm_words)
assert len(text) == SWDUPM_ADDR - TEXT_ADDR + 0x5C

# int swcone(int a) { int r = a; switch (a) { case 0: r += 2; break;
#   case 1: r += 1; if (*(int *)sp >= 0) r += 10; else r -= 1; break;
#   case 2: r += 4; break; default: r = -1; if (*(int *)sp >= 0) r += 10;
#   else r -= 1; } r += 100; switch (r) { case 0: r += 1; case 1: r += 2;
#   default: r += 3; } return r; }
# Branching exit cone: SHARED is a conditional diamond reached both from
# case 1's body and from default, so it has an outside predecessor and
# stays OUTSIDE each body's private region — it is an exit block, not
# region code. Every path through the diamond reaches the join J, so the
# bounded cone proof inlines it inside the arm (default reaches the same
# diamond through a `goto` onto the label retrofitted inside case 1).
# The diamond condition reads *sp: a loaded value the simplify pass's
# exit-facts cannot fold (a register condition on a0 was being folded to
# a constant here). J's continuation holds a SECOND jump-table switch:
# that IndirectJump vetoes the shallower "join = SHARED" candidate,
# forcing the deep join.
SWCONE_ADDR = 0x1D10
SWCONE_CASE0 = SWCONE_ADDR + 0x20    # 0x1d30
SWCONE_CASE1 = SWCONE_ADDR + 0x28    # 0x1d38
SWCONE_CASE2 = SWCONE_ADDR + 0x30    # 0x1d40
SWCONE_SHARED = SWCONE_ADDR + 0x38   # 0x1d48  diamond header (lw)
SWCONE_DE = SWCONE_ADDR + 0x40       # 0x1d50
SWCONE_DT = SWCONE_ADDR + 0x48       # 0x1d58
SWCONE_DEFAULT = SWCONE_ADDR + 0x50  # 0x1d60
SWCONE_JOIN = SWCONE_ADDR + 0x58     # 0x1d68
SWCONE_S2C0 = SWCONE_ADDR + 0x7C     # 0x1d8c
SWCONE_S2C1 = SWCONE_ADDR + 0x84     # 0x1d94
SWCONE_S2DEF = SWCONE_ADDR + 0x8C    # 0x1d9c
SWCONE_TABLE = 0x3180
SWCONE2_TABLE = 0x3190
swcone_words = [
    sltiu(T0, A0, 3),                                       # 0x1d10
    beq(T0, ZERO, SWCONE_DEFAULT - (SWCONE_ADDR + 4)),     # 0x1d14 -> default
    slli(T1, A0, 2),                                        # 0x1d18
    lui(T2, SWCONE_TABLE >> 12),                            # 0x1d1c  0x2000
    addi(T2, T2, SWCONE_TABLE & 0xFFF),                     # 0x1d20  0x2180
    add(T2, T2, T1),                                        # 0x1d24
    lw(T3, 0, T2),                                          # 0x1d28
    jalr(ZERO, T3, 0),                                      # 0x1d2c
    addi(A0, A0, 2),                                        # 0x1d30  case 0
    jal(ZERO, SWCONE_JOIN - (SWCONE_ADDR + 0x24)),          # 0x1d34 -> join
    addi(A0, A0, 1),                                        # 0x1d38  case 1
    jal(ZERO, SWCONE_SHARED - (SWCONE_ADDR + 0x2C)),        # 0x1d3c -> shared
    addi(A0, A0, 4),                                        # 0x1d40  case 2
    jal(ZERO, SWCONE_JOIN - (SWCONE_ADDR + 0x34)),          # 0x1d44 -> join
    lw(T0, 0, SP),                                          # 0x1d48  shared: t0 = *sp
    bge(T0, ZERO, SWCONE_DT - (SWCONE_ADDR + 0x3C)),        # 0x1d4c  t0 >= 0 -> DT
    addi(A0, A0, -1),                                       # 0x1d50  DE: r -= 1
    jal(ZERO, SWCONE_JOIN - (SWCONE_ADDR + 0x44)),          # 0x1d54 -> join
    addi(A0, A0, 10),                                       # 0x1d58  DT: r += 10
    jal(ZERO, SWCONE_JOIN - (SWCONE_ADDR + 0x4C)),          # 0x1d5c -> join
    addi(A0, ZERO, -1),                                     # 0x1d60  default
    jal(ZERO, SWCONE_SHARED - (SWCONE_ADDR + 0x54)),        # 0x1d64 -> shared
    addi(A0, A0, 100),                                      # 0x1d68  join: r += 100
    sltiu(T0, A0, 2),                                       # 0x1d6c  second switch
    beq(T0, ZERO, SWCONE_S2DEF - (SWCONE_ADDR + 0x60)),     # 0x1d70
    slli(T1, A0, 2),                                        # 0x1d74
    lui(T2, SWCONE2_TABLE >> 12),                           # 0x1d78  0x2000
    addi(T2, T2, SWCONE2_TABLE & 0xFFF),                    # 0x1d7c  0x2190
    add(T2, T2, T1),                                        # 0x1d80
    lw(T3, 0, T2),                                          # 0x1d84
    jalr(ZERO, T3, 0),                                      # 0x1d88
    addi(A0, A0, 1),                                        # 0x1d8c  s2 case 0
    ret(),                                                  # 0x1d90
    addi(A0, A0, 2),                                        # 0x1d94  s2 case 1
    ret(),                                                  # 0x1d98
    addi(A0, A0, 3),                                        # 0x1d9c  s2 default
    ret(),                                                  # 0x1da0
]
text += b"".join(word.to_bytes(4, "little") for word in swcone_words)
assert len(text) == SWCONE_ADDR - TEXT_ADDR + 0x94

# int swconem(int a) { same shape as swcone, but the diamond's else arm
# escapes into case 2's body instead of reaching the join — one path
# never reaches J, so the shared diamond cannot inline: arms emit their
# private prefixes then `goto` onto the diamond's retrofitted label.
SWCONEM_ADDR = 0x1DA4
SWCONEM_CASE0 = SWCONEM_ADDR + 0x20   # 0x1dc4
SWCONEM_CASE1 = SWCONEM_ADDR + 0x28   # 0x1dcc
SWCONEM_CASE2 = SWCONEM_ADDR + 0x30   # 0x1dd4
SWCONEM_SHARED = SWCONEM_ADDR + 0x38  # 0x1ddc
SWCONEM_DE = SWCONEM_ADDR + 0x40      # 0x1de4
SWCONEM_DT = SWCONEM_ADDR + 0x48      # 0x1dec
SWCONEM_DEFAULT = SWCONEM_ADDR + 0x50 # 0x1df4
SWCONEM_JOIN = SWCONEM_ADDR + 0x58    # 0x1dfc
SWCONEM_S2C0 = SWCONEM_ADDR + 0x7C    # 0x1e20
SWCONEM_S2C1 = SWCONEM_ADDR + 0x84    # 0x1e28
SWCONEM_S2DEF = SWCONEM_ADDR + 0x8C   # 0x1e30
SWCONEM_TABLE = 0x31A0
SWCONEM2_TABLE = 0x31B0
swconem_words = [
    sltiu(T0, A0, 3),                                       # 0x1da4
    beq(T0, ZERO, SWCONEM_DEFAULT - (SWCONEM_ADDR + 4)),   # 0x1da8 -> default
    slli(T1, A0, 2),                                        # 0x1dac
    lui(T2, SWCONEM_TABLE >> 12),                           # 0x1db0  0x2000
    addi(T2, T2, SWCONEM_TABLE & 0xFFF),                    # 0x1db4  0x21a0
    add(T2, T2, T1),                                        # 0x1db8
    lw(T3, 0, T2),                                          # 0x1dbc
    jalr(ZERO, T3, 0),                                      # 0x1dc0
    addi(A0, A0, 2),                                        # 0x1dc4  case 0
    jal(ZERO, SWCONEM_JOIN - (SWCONEM_ADDR + 0x24)),        # 0x1dc8 -> join
    addi(A0, A0, 1),                                        # 0x1dcc  case 1
    jal(ZERO, SWCONEM_SHARED - (SWCONEM_ADDR + 0x2C)),      # 0x1dd0 -> shared
    addi(A0, A0, 4),                                        # 0x1dd4  case 2
    jal(ZERO, SWCONEM_JOIN - (SWCONEM_ADDR + 0x34)),        # 0x1dd8 -> join
    lw(T0, 0, SP),                                          # 0x1ddc  shared: t0 = *sp
    bge(T0, ZERO, SWCONEM_DT - (SWCONEM_ADDR + 0x3C)),      # 0x1de0  t0 >= 0 -> DT
    addi(A0, A0, -1),                                       # 0x1de4  DE: r -= 1
    jal(ZERO, SWCONEM_DEFAULT - (SWCONEM_ADDR + 0x44)),     # 0x1de8 -> default (escape)
    addi(A0, A0, 10),                                       # 0x1dec  DT: r += 10
    jal(ZERO, SWCONEM_JOIN - (SWCONEM_ADDR + 0x4C)),        # 0x1df0 -> join
    addi(A0, ZERO, -1),                                     # 0x1df4  default
    jal(ZERO, SWCONEM_SHARED - (SWCONEM_ADDR + 0x54)),      # 0x1df8 -> shared
    addi(A0, A0, 100),                                      # 0x1dfc  join: r += 100
    sltiu(T0, A0, 2),                                       # 0x1e00  second switch
    beq(T0, ZERO, SWCONEM_S2DEF - (SWCONEM_ADDR + 0x60)),   # 0x1e04
    slli(T1, A0, 2),                                        # 0x1e08
    lui(T2, SWCONEM2_TABLE >> 12),                          # 0x1e0c  0x2000
    addi(T2, T2, SWCONEM2_TABLE & 0xFFF),                   # 0x1e10  0x21b0
    add(T2, T2, T1),                                        # 0x1e14
    lw(T3, 0, T2),                                          # 0x1e18
    jalr(ZERO, T3, 0),                                      # 0x1e1c
    addi(A0, A0, 1),                                        # 0x1e20  s2 case 0
    ret(),                                                  # 0x1e24
    addi(A0, A0, 2),                                        # 0x1e28  s2 case 1
    ret(),                                                  # 0x1e2c
    addi(A0, A0, 3),                                        # 0x1e30  s2 default
    ret(),                                                  # 0x1e34
]
text += b"".join(word.to_bytes(4, "little") for word in swconem_words)
assert len(text) == SWCONEM_ADDR - TEXT_ADDR + 0x94

# int swft(int a) { int r = a; switch (a) { case 0: r += 1; break;
#   case 1: r += 2; r += 3;   /* falls into case 2 */
#   case 2: r += 4; break; default: r = -1; }
#   gvar = r; return r + 100; }   /* gvar store defeats return folding */
# Inter-case fallthrough through a MULTI-block body: case 1's private
# region is two non-adjacent blocks (C1B2 sits after case 2 in memory)
# whose only exit is case 2's entry. The arm must emit both adds with no
# break/goto — C fallthrough into `case 2:` is the exact CFG edge.
SWFT_ADDR = 0x1E38
SWFT_CASE0 = SWFT_ADDR + 0x20    # 0x1e58
SWFT_CASE1 = SWFT_ADDR + 0x28    # 0x1e60
SWFT_CASE2 = SWFT_ADDR + 0x30    # 0x1e68
SWFT_C1B2 = SWFT_ADDR + 0x38     # 0x1e70  case1 block2 -> case2 entry
SWFT_DEFAULT = SWFT_ADDR + 0x40  # 0x1e78
SWFT_JOIN = SWFT_ADDR + 0x48     # 0x1e80
SWFT_TABLE = 0x31C0
text += b"\0" * (SWFT_ADDR - TEXT_ADDR - len(text))
swft_words = [
    sltiu(T0, A0, 3),                                    # 0x1e38
    beq(T0, ZERO, SWFT_DEFAULT - (SWFT_ADDR + 4)),      # 0x1e3c -> default
    slli(T1, A0, 2),                                     # 0x1e40
    lui(T2, SWFT_TABLE >> 12),                           # 0x1e44  0x2000
    addi(T2, T2, SWFT_TABLE & 0xFFF),                    # 0x1e48  0x21c0
    add(T2, T2, T1),                                     # 0x1e4c
    lw(T3, 0, T2),                                       # 0x1e50
    jalr(ZERO, T3, 0),                                   # 0x1e54
    addi(A0, A0, 1),                                     # 0x1e58  case 0
    jal(ZERO, SWFT_JOIN - (SWFT_ADDR + 0x24)),           # 0x1e5c -> join
    addi(A0, A0, 2),                                     # 0x1e60  case 1
    jal(ZERO, SWFT_C1B2 - (SWFT_ADDR + 0x2C)),           # 0x1e64 -> b2
    addi(A0, A0, 4),                                     # 0x1e68  case 2
    jal(ZERO, SWFT_JOIN - (SWFT_ADDR + 0x34)),           # 0x1e6c -> join
    addi(A0, A0, 3),                                     # 0x1e70  b2: r += 3
    jal(ZERO, SWFT_CASE2 - (SWFT_ADDR + 0x3C)),          # 0x1e74 -> case2!
    addi(A0, ZERO, -1),                                  # 0x1e78  default
    jal(ZERO, SWFT_JOIN - (SWFT_ADDR + 0x44)),           # 0x1e7c -> join
    lui(T0, GVAR_ADDR >> 12),                            # 0x1e80  join: gvar = r
    addi(T0, T0, GVAR_ADDR & 0xFFF),                     # 0x1e84
    sw(A0, 0, T0),                                       # 0x1e88
    addi(A0, A0, 100),                                   # 0x1e8c  r += 100
    ret(),                                               # 0x1e90
]
text += b"".join(word.to_bytes(4, "little") for word in swft_words)
assert len(text) == SWFT_ADDR - TEXT_ADDR + 0x5C

# int swftm(int a) { same layout as swft, but case 1's second block jumps
# to DEFAULT — a NON-adjacent case entry (case 2's label intervenes), so
# C fallthrough cannot express the edge: the arm must emit `goto` onto
# the default body's label instead of falling through.
SWFTM_ADDR = 0x1E94
SWFTM_CASE0 = SWFTM_ADDR + 0x20   # 0x1eb4
SWFTM_CASE1 = SWFTM_ADDR + 0x28   # 0x1ebc
SWFTM_CASE2 = SWFTM_ADDR + 0x30   # 0x1ec4
SWFTM_C1B2 = SWFTM_ADDR + 0x38    # 0x1ecc  case1 block2 -> default
SWFTM_DEFAULT = SWFTM_ADDR + 0x40  # 0x1ed4
SWFTM_JOIN = SWFTM_ADDR + 0x48    # 0x1edc
SWFTM_TABLE = 0x31D0
text += b"\0" * (SWFTM_ADDR - TEXT_ADDR - len(text))
swftm_words = [
    sltiu(T0, A0, 3),                                    # 0x1e94
    beq(T0, ZERO, SWFTM_DEFAULT - (SWFTM_ADDR + 4)),    # 0x1e98 -> default
    slli(T1, A0, 2),                                     # 0x1e9c
    lui(T2, SWFTM_TABLE >> 12),                          # 0x1ea0  0x2000
    addi(T2, T2, SWFTM_TABLE & 0xFFF),                   # 0x1ea4  0x21d0
    add(T2, T2, T1),                                     # 0x1ea8
    lw(T3, 0, T2),                                       # 0x1eac
    jalr(ZERO, T3, 0),                                   # 0x1eb0
    addi(A0, A0, 1),                                     # 0x1eb4  case 0
    jal(ZERO, SWFTM_JOIN - (SWFTM_ADDR + 0x24)),         # 0x1eb8 -> join
    addi(A0, A0, 2),                                     # 0x1ebc  case 1
    jal(ZERO, SWFTM_C1B2 - (SWFTM_ADDR + 0x2C)),         # 0x1ec0 -> b2
    addi(A0, A0, 4),                                     # 0x1ec4  case 2
    jal(ZERO, SWFTM_JOIN - (SWFTM_ADDR + 0x34)),         # 0x1ec8 -> join
    addi(A0, A0, 3),                                     # 0x1ecc  b2: r += 3
    jal(ZERO, SWFTM_DEFAULT - (SWFTM_ADDR + 0x3C)),      # 0x1ed0 -> default!
    addi(A0, ZERO, -1),                                  # 0x1ed4  default
    jal(ZERO, SWFTM_JOIN - (SWFTM_ADDR + 0x44)),         # 0x1ed8 -> join
    lui(T0, GVAR_ADDR >> 12),                            # 0x1edc  join: gvar = r
    addi(T0, T0, GVAR_ADDR & 0xFFF),                     # 0x1ee0
    sw(A0, 0, T0),                                       # 0x1ee4
    addi(A0, A0, 100),                                   # 0x1ee8  r += 100
    ret(),                                               # 0x1eec
]
text += b"".join(word.to_bytes(4, "little") for word in swftm_words)
assert len(text) == SWFTM_ADDR - TEXT_ADDR + 0x5C

# int bfchain(int32_t *p, int32_t v) — register-chained bitfield RMW with
# a MULTI-USE value temp over the chain temp (single-use temps inline
# away before recovery):
#   t0 = *p;
#   u1 = (t0 & ~0x38) | ((v & 7) << 3);   (chain temp, pending [3,5])
#   v1 = u1 & 0xFF00;                      (value temp over u1, 2 uses)
#   r  = ((v1 >> 8) & 15) + ((v1 >> 12) & 15);
#                                        -> container bits [8,11] and
#                                           [12,15], both disjoint from
#                                           pending: safe
#   *p = u1;                               (commit: records insert [3,5])
#   *(int16_t *)(p + 4) = v;               (keeps the struct two-field)
#   return r;
BFCHAIN_ADDR = 0x1EF0
bfchain_words = [
    lw(T0, 0, A0),            # 0x1ef0  t0 = *p
    addi(T1, ZERO, -57),      # 0x1ef4  ~0x38
    r_type(0x33, T1, 7, T0, T1),   # 0x1ef8  t0 & ~0x38
    addi(T2, ZERO, 7),        # 0x1efc
    r_type(0x33, T2, 7, A1, T2),   # 0x1f00  v & 7
    slli(T2, T2, 3),          # 0x1f04  << 3
    r_type(0x33, T1, 6, T1, T2),   # 0x1f08  u1
    addi(T2, ZERO, 255),      # 0x1f0c
    slli(T2, T2, 8),          # 0x1f10  0xFF00
    r_type(0x33, T3, 7, T1, T2),   # 0x1f14  v1 = u1 & 0xFF00
    srli(T4, T3, 8),          # 0x1f18
    andi(T4, T4, 15),         # 0x1f1c  (v1 >> 8) & 15  -> [8,11]
    srli(T5, T3, 12),         # 0x1f20
    andi(T5, T5, 15),         # 0x1f24  (v1 >> 12) & 15 -> [12,15]
    add(T4, T4, T5),          # 0x1f28  r = sum
    sw(T1, 0, A0),            # 0x1f2c  *p = u1
    sh(A1, 4, A0),            # 0x1f30  *(i16 *)(p+4) = v
    lhu(T0, 4, A0),           # 0x1f34  keep a second-field access
    add(A0, T4, ZERO),        # 0x1f38  return r
    ret(),                    # 0x1f3c
]
text += b"".join(word.to_bytes(4, "little") for word in bfchain_words)
assert len(text) == BFCHAIN_ADDR - TEXT_ADDR + 0x50

# int structshare(int32_t a, int32_t *p) { p[0] = a; *(uint8_t *)(p + 4) = a;
#   return *(int16_t *)(p + 6) + p[0]; }
# Same aggregate layout as structfn but reached through a1 instead of a0:
# exercises program-scope struct dedup — both recoveries must share one
# file-scope `struct S_a0` declaration under --all.
STRUCTSHARE_ADDR = 0x1F40
structshare_words = [
    sw(A0, 0, A1),      # 0x1f40  p[0] = a
    sb(A0, 4, A1),      # 0x1f44  *(uint8_t *)(p + 4) = a
    lh(T0, 6, A1),      # 0x1f48  t0 = *(int16_t *)(p + 6)
    lw(T1, 0, A1),      # 0x1f4c  t1 = p[0]
    add(A0, T0, T1),    # 0x1f50  return t0 + t1
    ret(),              # 0x1f54
]
text += b"".join(word.to_bytes(4, "little") for word in structshare_words)
assert len(text) == STRUCTSHARE_ADDR - TEXT_ADDR + 24

# int structshare2(int32_t a, int32_t *p) { ... same body via a2 ... }
# A third accessor through yet another parameter register: the dedup table
# must collapse S_a0/S_a1/S_a2 (identical layout) into one declaration.
STRUCTSHARE2_ADDR = 0x1F58
structshare2_words = [
    sw(A0, 0, A2),      # 0x1f58  p[0] = a
    sb(A0, 4, A2),      # 0x1f5c  *(uint8_t *)(p + 4) = a
    lh(T0, 6, A2),      # 0x1f60  t0 = *(int16_t *)(p + 6)
    lw(T1, 0, A2),      # 0x1f64  t1 = p[0]
    add(A0, T0, T1),    # 0x1f68  return t0 + t1
    ret(),              # 0x1f6c
]
text += b"".join(word.to_bytes(4, "little") for word in structshare2_words)
assert len(text) == STRUCTSHARE2_ADDR - TEXT_ADDR + 24

# int swchain6(int a) { switch (a) { case 3: case 4: case 5: return 42;
#   default: return a; } }
# FIVE signed guard blocks jointly prove the index range [3,5] — beyond
# the old fixed 4-link guard-chain cap. The bounds are pairwise
# non-redundant (the lone lower bound 3 is outermost; upper bounds
# 8>7>6>5 tighten inward), so no earlier simplification pass can fold
# them away: each guard's branch outcome is undecidable from the guards
# before it. The outermost guard carries the ESSENTIAL lower bound —
# any truncation of the chain leaves the index unbounded below and must
# reject, so this shape was unrecoverable before the adaptive deep-chain
# walk. Sized to keep .text below the .rodata section at 0x2000.
SWCHAIN6_ADDR = 0x1F70
SWCHAIN6_TABLE = 0x31E0
SWCHAIN6_DEF = SWCHAIN6_ADDR + 0x48
SWCHAIN6_CASE = SWCHAIN6_ADDR + 0x40
swchain6_words = [
    addi(T0, ZERO, 3),                                       # 0x1f70  g0: a <s 3
    blt(A0, T0, SWCHAIN6_DEF - (SWCHAIN6_ADDR + 4)),         # 0x1f74  -> def
    addi(T1, ZERO, 8),                                       # 0x1f78  g1: a >s 8
    blt(T1, A0, SWCHAIN6_DEF - (SWCHAIN6_ADDR + 0xC)),       # 0x1f7c  -> def
    addi(T1, ZERO, 7),                                       # 0x1f80  g2: a >s 7
    blt(T1, A0, SWCHAIN6_DEF - (SWCHAIN6_ADDR + 0x14)),      # 0x1f84  -> def
    addi(T1, ZERO, 6),                                       # 0x1f88  g3: a >s 6
    blt(T1, A0, SWCHAIN6_DEF - (SWCHAIN6_ADDR + 0x1C)),      # 0x1f8c  -> def
    addi(T1, ZERO, 5),                                       # 0x1f90  g4: a >s 5
    blt(T1, A0, SWCHAIN6_DEF - (SWCHAIN6_ADDR + 0x24)),      # 0x1f94  -> def
    slli(T3, A0, 2),                                         # 0x1f98  idx = a * 4
    lui(T4, SWCHAIN6_TABLE >> 12),                           # 0x1f9c
    addi(T4, T4, SWCHAIN6_TABLE & 0xFFF),                    # 0x1fa0
    add(T4, T4, T3),                                         # 0x1fa4
    lw(T5, 0, T4),                                           # 0x1fa8
    jalr(ZERO, T5, 0),                                       # 0x1fac
    addi(A0, ZERO, 42),                                      # 0x1fb0  case 3/4/5
    ret(),                                                   # 0x1fb4
    ret(),                                                   # 0x1fb8  default
]
text += b"".join(word.to_bytes(4, "little") for word in swchain6_words)
assert len(text) == SWCHAIN6_ADDR - TEXT_ADDR + 0x4C

# Near-miss twin of swchain6: identical five-link shape, but guard g1
# bounds a1 instead of a0. The chain still collects five links, yet that
# link's DNF proof fails — recovery must refuse (no switch, the computed
# goto survives). No case bodies: the proof fails before any table slot
# is read, so the table content is irrelevant.
SWCHAIN6N_ADDR = 0x1FBC
SWCHAIN6N_DEF = SWCHAIN6N_ADDR + 0x40
swchain6n_words = [
    addi(T0, ZERO, 3),                                       # 0x1fbc  g0: a <s 3
    blt(A0, T0, SWCHAIN6N_DEF - (SWCHAIN6N_ADDR + 4)),       # 0x1fc0  -> def
    addi(T1, ZERO, 8),                                       # 0x1fc4  g1: a1 >s 8
    blt(T1, A1, SWCHAIN6N_DEF - (SWCHAIN6N_ADDR + 0xC)),     # 0x1fc8  -> def
    addi(T1, ZERO, 7),                                       # 0x1fcc  g2: a >s 7
    blt(T1, A0, SWCHAIN6N_DEF - (SWCHAIN6N_ADDR + 0x14)),    # 0x1fd0  -> def
    addi(T1, ZERO, 6),                                       # 0x1fd4  g3: a >s 6
    blt(T1, A0, SWCHAIN6N_DEF - (SWCHAIN6N_ADDR + 0x1C)),    # 0x1fd8  -> def
    addi(T1, ZERO, 5),                                       # 0x1fdc  g4: a >s 5
    blt(T1, A0, SWCHAIN6N_DEF - (SWCHAIN6N_ADDR + 0x24)),    # 0x1fe0  -> def
    slli(T3, A0, 2),                                         # 0x1fe4  idx = a * 4
    lui(T4, SWCHAIN6_TABLE >> 12),                           # 0x1fe8
    addi(T4, T4, SWCHAIN6_TABLE & 0xFFF),                    # 0x1fec
    add(T4, T4, T3),                                         # 0x1ff0
    lw(T5, 0, T4),                                           # 0x1ff4
    jalr(ZERO, T5, 0),                                       # 0x1ff8
    ret(),                                                   # 0x1ffc  default
]
text += b"".join(word.to_bytes(4, "little") for word in swchain6n_words)
assert len(text) == SWCHAIN6N_ADDR - TEXT_ADDR + 0x44

# int swmid(int a) { int r = a; switch (a) { case 0: r += 1;
#   /* fallthrough */ case 1: r += 2; break; case 2: r += 4; break;
#   default: r = -1; } return r + 100; }
# NON-LEADER table target: case 1's entry (SWMID_CASE1MID) points into the
# MIDDLE of the case-0 block — case 0's `r += 1` falls through into case
# 1's `r += 2` with no terminator between, so the CFG sees one block
# [0x2020..0x202c). Recovery must split that block at the instruction
# boundary to admit the slot as a case arm.
SWMID_ADDR = 0x2000
SWMID_CASE0 = SWMID_ADDR + 0x20    # 0x2020  leader (post-jalr fallthrough)
SWMID_CASE1MID = SWMID_ADDR + 0x24  # 0x2024  NON-leader: mid-block!
SWMID_CASE2 = SWMID_ADDR + 0x2C    # 0x202c  leader (post-jal fallthrough)
SWMID_DEFAULT = SWMID_ADDR + 0x34  # 0x2034
SWMID_JOIN = SWMID_ADDR + 0x3C     # 0x203c
SWMID_TABLE = RODATA_ADDR + 0x200  # 0x3200
swmid_words = [
    sltiu(T0, A0, 3),                                    # 0x2000  a <u 3
    beq(T0, ZERO, SWMID_DEFAULT - (SWMID_ADDR + 4)),    # 0x2004 -> default
    slli(T1, A0, 2),                                     # 0x2008
    lui(T2, SWMID_TABLE >> 12),                          # 0x200c  0x3000
    addi(T2, T2, SWMID_TABLE & 0xFFF),                   # 0x2010  0x3200
    add(T2, T2, T1),                                     # 0x2014
    lw(T3, 0, T2),                                       # 0x2018
    jalr(ZERO, T3, 0),                                   # 0x201c  jr t3
    addi(A0, A0, 1),                                     # 0x2020  case 0: r += 1
    # NO jump: case 0 falls through into case 1's entry — the mid-block
    # table target at 0x2024.
    addi(A0, A0, 2),                                     # 0x2024  case 1: r += 2
    jal(ZERO, SWMID_JOIN - (SWMID_ADDR + 0x28)),         # 0x2028 -> join
    addi(A0, A0, 4),                                     # 0x202c  case 2: r += 4
    jal(ZERO, SWMID_JOIN - (SWMID_ADDR + 0x30)),         # 0x2030 -> join
    addi(A0, ZERO, -1),                                  # 0x2034  default: r=-1
    jal(ZERO, SWMID_JOIN - (SWMID_ADDR + 0x38)),         # 0x2038 -> join
    addi(A0, A0, 100),                                   # 0x203c  join: r + 100
    ret(),                                               # 0x2040
]
text += b"".join(word.to_bytes(4, "little") for word in swmid_words)
assert len(text) == SWMID_ADDR - TEXT_ADDR + 0x44

# Near-miss twin of swmid: identical layout including the mid-block table
# target, but the bounds check constrains a1 instead of a0 — no attempt
# can prove the index range, so recovery must refuse and the computed
# goto survives (and no gratuitous block split may appear either).
SWMIDN_ADDR = 0x2044
SWMIDN_CASE0 = SWMIDN_ADDR + 0x20   # 0x2064
SWMIDN_CASE1MID = SWMIDN_ADDR + 0x24  # 0x2068  mid-block
SWMIDN_CASE2 = SWMIDN_ADDR + 0x2C   # 0x2070
SWMIDN_DEF = SWMIDN_ADDR + 0x34     # 0x2078
SWMIDN_JOIN = SWMIDN_ADDR + 0x3C    # 0x2080
SWMIDN_TABLE = RODATA_ADDR + 0x20C  # 0x320C
swmidn_words = [
    sltiu(T0, A1, 3),                                    # 0x2044  a1 <u 3 (wrong reg)
    beq(T0, ZERO, SWMIDN_DEF - (SWMIDN_ADDR + 4)),      # 0x2048 -> default
    slli(T1, A0, 2),                                     # 0x204c
    lui(T2, SWMIDN_TABLE >> 12),                         # 0x2050  0x3000
    addi(T2, T2, SWMIDN_TABLE & 0xFFF),                  # 0x2054  0x320c
    add(T2, T2, T1),                                     # 0x2058
    lw(T3, 0, T2),                                       # 0x205c
    jalr(ZERO, T3, 0),                                   # 0x2060  jr t3
    addi(A0, A0, 1),                                     # 0x2064  case 0
    addi(A0, A0, 2),                                     # 0x2068  case 1 (mid-block)
    jal(ZERO, SWMIDN_JOIN - (SWMIDN_ADDR + 0x28)),       # 0x206c -> join
    addi(A0, A0, 4),                                     # 0x2070  case 2
    jal(ZERO, SWMIDN_JOIN - (SWMIDN_ADDR + 0x30)),       # 0x2074 -> join
    addi(A0, ZERO, -1),                                  # 0x2078  default
    jal(ZERO, SWMIDN_JOIN - (SWMIDN_ADDR + 0x38)),       # 0x207c -> join
    addi(A0, A0, 100),                                   # 0x2080  join
    ret(),                                               # 0x2084
]
text += b"".join(word.to_bytes(4, "little") for word in swmidn_words)
assert len(text) == SWMIDN_ADDR - TEXT_ADDR + 0x44

# int swdupna(int a) { int r = a; switch (a) { case 0: r += 1; break;
#   case 1: r += 2; break; case 2: r += 3; break; case 3: r += 2; break;
#   default: r = -1; } return r + 100; }
# NON-adjacent duplicate case targets: slots 1 and 3 alias the same tiny
# body block, but case 2's body sits between them so no shared label line
# is possible. The representative (case 1) inlines; the emitter's
# transactional duplication probe re-emits the small goto-free body
# under `case 3:` instead of a `goto` arm.
SWDUPNA_ADDR = 0x2088
SWDUPNA_CASE0 = SWDUPNA_ADDR + 0x20   # 0x20a8
SWDUPNA_SHARED = SWDUPNA_ADDR + 0x28  # 0x20b0  slots 1 and 3
SWDUPNA_CASE2 = SWDUPNA_ADDR + 0x30   # 0x20b8
SWDUPNA_DEFAULT = SWDUPNA_ADDR + 0x38  # 0x20c0
SWDUPNA_JOIN = SWDUPNA_ADDR + 0x40    # 0x20c8
SWDUPNA_TABLE = 0x3218
text += b"\0" * (SWDUPNA_ADDR - TEXT_ADDR - len(text))
swdupna_words = [
    sltiu(T0, A0, 4),                                     # 0x2088
    beq(T0, ZERO, SWDUPNA_DEFAULT - (SWDUPNA_ADDR + 4)),  # -> default
    slli(T1, A0, 2),                                      # 0x2090
    lui(T2, SWDUPNA_TABLE >> 12),                         # 0x2094  0x3000
    addi(T2, T2, SWDUPNA_TABLE & 0xFFF),                  # 0x2098  0x1218
    add(T2, T2, T1),                                      # 0x209c
    lw(T3, 0, T2),                                        # 0x20a0
    jalr(ZERO, T3, 0),                                    # 0x20a4
    addi(A0, A0, 1),                                      # 0x20a8  case 0
    jal(ZERO, SWDUPNA_JOIN - (SWDUPNA_ADDR + 0x24)),      # 0x20ac -> join
    addi(A0, A0, 2),                                      # 0x20b0  case 1/3 shared
    jal(ZERO, SWDUPNA_JOIN - (SWDUPNA_ADDR + 0x2C)),      # 0x20b4 -> join
    addi(A0, A0, 3),                                      # 0x20b8  case 2
    jal(ZERO, SWDUPNA_JOIN - (SWDUPNA_ADDR + 0x34)),      # 0x20bc -> join
    addi(A0, ZERO, -1),                                   # 0x20c0  default
    jal(ZERO, SWDUPNA_JOIN - (SWDUPNA_ADDR + 0x3C)),      # 0x20c4 -> join
    addi(A0, A0, 100),                                    # 0x20c8  join
    ret(),                                                # 0x20cc
]
text += b"".join(word.to_bytes(4, "little") for word in swdupna_words)
assert len(text) == SWDUPNA_ADDR - TEXT_ADDR + 0x48

# int swdupnb(int a) { switch (a) { case 0: ->F2(+10); case 1: case 3:
#   if (a >= 0) ->SPOS(+1 ->F2) else ->SNEG(-1 ->F1); case 2: ->F1(+20);
#   default: ->F1(-9) } }
# Near-miss twin of swdupna: slots 1 and 3 are again non-adjacent aliases
# of one body, but the shared body is a conditional diamond whose exits
# land on TWO distinct side-effect tails (F1/F2, like swdupm). The
# duplication probe's copy would need `goto`s, so case 3 must stay a
# `goto` arm onto the representative's retrofitted label.
SWDUPNB_ADDR = 0x20D0
SWDUPNB_CASE0 = SWDUPNB_ADDR + 0x20    # 0x20f0
SWDUPNB_SHARED = SWDUPNB_ADDR + 0x28   # 0x20f8  slots 1 and 3
SWDUPNB_SNEG = SWDUPNB_ADDR + 0x2C     # 0x20fc
SWDUPNB_SPOS = SWDUPNB_ADDR + 0x34     # 0x2104
SWDUPNB_CASE2 = SWDUPNB_ADDR + 0x3C    # 0x210c
SWDUPNB_DEFAULT = SWDUPNB_ADDR + 0x44  # 0x2114
SWDUPNB_F1 = SWDUPNB_ADDR + 0x4C       # 0x211c
SWDUPNB_F2 = SWDUPNB_ADDR + 0x58       # 0x2128
SWDUPNB_TABLE = 0x3228
swdupnb_words = [
    sltiu(T0, A0, 4),                                       # 0x20d0
    beq(T0, ZERO, SWDUPNB_DEFAULT - (SWDUPNB_ADDR + 4)),   # -> default
    slli(T1, A0, 2),                                        # 0x20d4
    lui(T2, SWDUPNB_TABLE >> 12),                           # 0x20d8  0x3000
    addi(T2, T2, SWDUPNB_TABLE & 0xFFF),                    # 0x20dc  0x1228
    add(T2, T2, T1),                                        # 0x20e0
    lw(T3, 0, T2),                                          # 0x20e4
    jalr(ZERO, T3, 0),                                      # 0x20e8
    addi(A0, ZERO, 10),                                     # 0x20f0 case 0 -> F2
    jal(ZERO, SWDUPNB_F2 - (SWDUPNB_ADDR + 0x24)),          # 0x20f4 -> F2
    bge(A0, ZERO, SWDUPNB_SPOS - (SWDUPNB_ADDR + 0x28)),    # 0x20f8 shared hdr
    addi(A0, A0, -1),                                       # 0x20fc SNEG: r -= 1
    jal(ZERO, SWDUPNB_F1 - (SWDUPNB_ADDR + 0x30)),          # -> F1
    addi(A0, A0, 1),                                        # SPOS: r += 1
    jal(ZERO, SWDUPNB_F2 - (SWDUPNB_ADDR + 0x38)),          # -> F2
    addi(A0, A0, 20),                                       # case 2 -> F1
    jal(ZERO, SWDUPNB_F1 - (SWDUPNB_ADDR + 0x40)),          # -> F1
    addi(A0, ZERO, -9),                                     # default -> F1
    jal(ZERO, SWDUPNB_F1 - (SWDUPNB_ADDR + 0x48)),          # -> F1
    addi(A0, A0, 100),                                      # F1: r += 100
    sw(A0, 0, SP),                                          # *sp = r
    ret(),                                                  # F1 end
    addi(A0, A0, 200),                                      # F2: r += 200
    sw(A0, 4, SP),                                          # sp[1] = r
    ret(),                                                  # F2 end
]
text += b"".join(word.to_bytes(4, "little") for word in swdupnb_words)
assert len(text) == SWDUPNB_ADDR - TEXT_ADDR + 0x64

# ---------------------------------------------------------------------------
# RV32A / Zicsr / SYSTEM functions for the IR difftest
# (tests/ir_difftest.cpp). All memory operands are sp-relative so cases stay
# inside the mapped stack; CSR traffic uses mscratch (0x340, plain storage)
# and the sstatus view of mstatus (0x100 -> 0x300). ecall is placed last so
# its (architecturally unreachable) fallthrough runs off the end of .text.
# ---------------------------------------------------------------------------

# int atomicok(int a) { lr.w t0,(sp); sc.w t1,a,(sp); return t0 + t1; }
# Reservation held across the pair -> sc.w succeeds (t1 = 0).
ATOMIC_OK_ADDR = 0x2134
atomicok_words = [
    amo(0x02, ZERO, SP, T0),   # 0x2134  lr.w   t0, (sp)
    amo(0x03, A0, SP, T1),     # 0x2138  sc.w   t1, a0, (sp)
    add(A0, T0, T1),           # 0x213c  a0 = old + status
    ret(),                     # 0x2140
]
text += b"".join(word.to_bytes(4, "little") for word in atomicok_words)
assert len(text) == ATOMIC_OK_ADDR - TEXT_ADDR + 16

# int atomicfail(int a) { lr.w t0,(sp); sw a0,0(sp); sc.w t1,a0,(sp);
#                          return t0 + t1; }
# The intervening sw overlaps the reserved word and clears the
# reservation -> sc.w fails (t1 = 1, no store).
ATOMIC_FAIL_ADDR = ATOMIC_OK_ADDR + 16
atomicfail_words = [
    amo(0x02, ZERO, SP, T0),   # 0x2144  lr.w   t0, (sp)
    sw(A0, 0, SP),             # 0x2148  sw     a0, 0(sp)  clears resv
    amo(0x03, A0, SP, T1),     # 0x214c  sc.w   t1, a0, (sp) -> t1 = 1
    add(A0, T0, T1),           # 0x2150
    ret(),                     # 0x2154
]
text += b"".join(word.to_bytes(4, "little") for word in atomicfail_words)
assert len(text) == ATOMIC_FAIL_ADDR - TEXT_ADDR + 20

# int atomicamo(int a) { AMO chain over sp+0/4/8; return folded old
# values. amoadd.w a0,a0,(sp) has rd == rs2 -> exercises the lifter's
# kCsrTmp staging path.
ATOMIC_AMO_ADDR = ATOMIC_FAIL_ADDR + 20
atomicamo_words = [
    amo(0x00, A0, SP, A0),     # 0x2158  amoadd.w a0, a0, (sp)
    addi(T1, SP, 4),           # 0x215c
    amo(0x01, A0, T1, T0),     # 0x2160  amoswap.w t0, a0, 4(sp)
    addi(T1, SP, 8),           # 0x2164
    amo(0x04, A0, T1, T0),     # 0x2168  amoxor.w  t0, a0, 8(sp)
    amo(0x18, A0, T1, T2),     # 0x216c  amominu.w t2, a0, 8(sp)
    add(A0, A0, T0),           # 0x2170
    xor(A0, A0, T2),           # 0x2174
    ret(),                     # 0x2178
]
text += b"".join(word.to_bytes(4, "little") for word in atomicamo_words)
assert len(text) == ATOMIC_AMO_ADDR - TEXT_ADDR + 36

# int csrrw(int a) { CSR read-modify-write checksum over mscratch
# (0x340) and the sstatus view (0x100). Covers csrrw/csrrwi/csrrs/csrr/
# csrrc, the zero-source no-write rule, and the rd == rs1 staging path.
CSR_RW_ADDR = ATOMIC_AMO_ADDR + 36
csrrw_words = [
    sysreg(1, T0, 0x340, A0),  # 0x217c  csrrw  t0, mscratch, a0
    sysreg(5, T1, 0x340, 21),  # 0x2180  csrrwi t1, mscratch, 21
    sysreg(2, T2, 0x340, A0),  # 0x2184  csrrs  t2, mscratch, a0
    csr_rd(T3, 0x340),         # 0x2188  csrr   t3, mscratch
    sysreg(3, S0, 0x340, A1),  # 0x218c  csrrc  s0, mscratch, a1
    sysreg(2, A2, 0x340, A2),  # 0x2190  csrrs  a2, mscratch, a2 (rd==rs1)
    sysreg(1, T4, 0x100, A0),  # 0x2194  csrrw  t4, sstatus, a0
    csr_rd(A0, 0x340),         # 0x2198  csrr   a0, mscratch
    xor(A0, A0, T0),           # 0x219c
    xor(A0, A0, T1),           # 0x21a0
    xor(A0, A0, T2),           # 0x21a4
    xor(A0, A0, T3),           # 0x21a8
    xor(A0, A0, S0),           # 0x21ac
    xor(A0, A0, A2),           # 0x21b0
    csr_rd(T0, 0x100),         # 0x21b4  csrr   t0, sstatus
    xor(A0, A0, T0),           # 0x21b8
    ret(),                     # 0x21bc
]
text += b"".join(word.to_bytes(4, "little") for word in csrrw_words)
assert len(text) == CSR_RW_ADDR - TEXT_ADDR + 68

# int sysnop(int a) { fence.i; fence; sfence.vma x0,x0; wfi; return a; }
# (fence.i first: bare `fence` is nop-equivalent and function discovery
# skips nop-equivalent insns as candidate starts — see cfg.cpp sweep.)
# All four are single-hart nops in the emulator; the IR models them as
# Syscall markers 5/6/7 (nop) — vs ecall/ebreak which halt the run.
SYSNOP_ADDR = CSR_RW_ADDR + 68
sysnop_words = [
    i_type(0x0F, 0, 1, 0, 0),  # 0x21c0  fence.i = 0x0000100F
    0x0FF0000F,                # 0x21c4  fence
    sysreg(0, 0, 0x120, 0),    # 0x21c8  sfence.vma x0, x0
    sysreg(0, 0, 0x105, 0),    # 0x21cc  wfi
    ret(),                     # 0x21d0
]
text += b"".join(word.to_bytes(4, "little") for word in sysnop_words)
assert len(text) == SYSNOP_ADDR - TEXT_ADDR + 20

# int ecallfn(int a) { ecall; } — the machine halts (rc -3) and the IR
# reports IrOutcome::Syscall; the register file at the stop is compared.
ECALL_ADDR = SYSNOP_ADDR + 20
ecallfn_words = [
    sysreg(0, 0, 0, 0),        # 0x21d4  ecall = 0x00000073
    ret(),                     # 0x21d8  (unreachable)
]
text += b"".join(word.to_bytes(4, "little") for word in ecallfn_words)
assert len(text) == ECALL_ADDR - TEXT_ADDR + 8

# Jump table for switchfn: four case-body addresses, placed in .rodata.
rodata_words = [SWITCH_CASE0, SWITCH_CASE1, SWITCH_CASE2, SWITCH_CASE3,
                SWJOIN_CASE0, SWJOIN_CASE1, SWIF_CASE0, SWIF_CASE1]
rodata = b"".join(word.to_bytes(4, "little") for word in rodata_words)
# Named string object at 0x2020, read by msgld.
rodata += b"Decompile me!\0"
# Keep msg at 0x2020, then align the offset switch table to 0x2030.
rodata += b"\0" * (0x30 - len(rodata))
rodata_words = [SWOFF_CASE0, SWOFF_CASE1, SWOFF_CASE2, SWOFF_CASE3]
rodata += b"".join(word.to_bytes(4, "little") for word in rodata_words)
# Unnamed string at 0x2040 — no STT_OBJECT covers it, so defined-string
# recovery is the only way it gets a name.
rodata += b"Hidden string!\0"
rodata += b"\0" * (0x50 - len(rodata))
assert len(rodata) == 0x50
# 4-byte STT_OBJECT at 0x2050 accessed only as int32_t -> scalar global.
rodata += (42).to_bytes(4, "little")
assert len(rodata) == 0x54
# Pad to 0x60, then a 12-byte STT_OBJECT at 0x2060 accessed as int32_t at
# offsets 0/4/8 -> `int32_t iarr[3] = {10, 20, 30}`.
rodata += b"\0" * (0x60 - len(rodata))
rodata += (10).to_bytes(4, "little") + (20).to_bytes(4, "little") + \
          (30).to_bytes(4, "little")
assert len(rodata) == 0x6C
# Pad to 0x70, then a 16-byte STT_OBJECT at 0x2070 accessed via lhu/sh at
# halfword offsets -> `uint16_t uarr[8]`. First element >= 0x8000 proves the
# zero-extending loads, not just the width.
rodata += b"\0" * (0x70 - len(rodata))
rodata += b"".join(v.to_bytes(2, "little") for v in
                   (0x8001, 2, 3, 4, 5, 6, 7, 8))
assert len(rodata) == 0x80

# Switch jump tables appended at 0x2080+ (4-byte aligned throughout).
# swsparse: slots 2 and 5 alias the default arm -> sparse values 0,1,3,4,6,7.
rodata += b"".join(w.to_bytes(4, "little") for w in [
    SWSPARSE_CASE0, SWSPARSE_CASE1, SWSPARSE_DEFAULT, SWSPARSE_CASE3,
    SWSPARSE_CASE4, SWSPARSE_DEFAULT, SWSPARSE_CASE6, SWSPARSE_CASE7])
assert len(rodata) == 0xA0
# swbig: six dense slots for values 300..305 (index already biased by -300).
rodata += b"".join(w.to_bytes(4, "little") for w in [
    SWBIG_ADDR + 0x24, SWBIG_ADDR + 0x2C, SWBIG_ADDR + 0x34,
    SWBIG_ADDR + 0x3C, SWBIG_ADDR + 0x44, SWBIG_ADDR + 0x4C])
assert len(rodata) == 0xB8
# swfall: three slots; case 2 falls through into default.
rodata += b"".join(w.to_bytes(4, "little") for w in [
    SWFALL_CASE0, SWFALL_CASE1, SWFALL_CASE2])
assert len(rodata) == 0xC4
# swnest: outer two slots (case 0 -> inner dispatch, case 1 -> return 7),
# then the inner three slots for b in {0,1,2}.
rodata += b"".join(w.to_bytes(4, "little") for w in [
    SWNEST_INNER, SWNEST_OUTCASE1])
assert len(rodata) == 0xCC
rodata += b"".join(w.to_bytes(4, "little") for w in [
    SWNEST_IC0, SWNEST_IC1, SWNEST_IC2])
assert len(rodata) == 0xD8
# swshare: three slots; case 2 and default are multi-block bodies.
rodata += b"".join(w.to_bytes(4, "little") for w in [
    SWSHARE_CASE0, SWSHARE_CASE1, SWSHARE_CASE2])
assert len(rodata) == 0xE4
# swgrange: four slots for values 5..8 (index biased by -5).
rodata += b"".join(w.to_bytes(4, "little") for w in [
    SWGRANGE_ADDR + 0x2C, SWGRANGE_ADDR + 0x34,
    SWGRANGE_ADDR + 0x3C, SWGRANGE_ADDR + 0x44])
assert len(rodata) == 0xF4
# swgrangeu: same shape under unsigned guards.
rodata += b"".join(w.to_bytes(4, "little") for w in [
    SWGRANGEU_ADDR + 0x2C, SWGRANGEU_ADDR + 0x34,
    SWGRANGEU_ADDR + 0x3C, SWGRANGEU_ADDR + 0x44])
assert len(rodata) == 0x104
# swpic: anchor-relative offsets (case addr - auipc anchor at +0x1c).
SWPIC_ANCHOR = SWPIC_ADDR + 0x1C
rodata += b"".join(
    ((SWPIC_ADDR + off - SWPIC_ANCHOR) & 0xFFFFFFFF).to_bytes(4, "little")
    for off in (0x28, 0x30, 0x38, 0x40))
assert len(rodata) == 0x114
# swmask: eight slots for `a & 7`.
rodata += b"".join(
    (SWMASK_ADDR + 0x24 + i * 8).to_bytes(4, "little") for i in range(8))
assert len(rodata) == 0x134
# tabcall: four absolute function-pointer slots (add, max, sum_to, main).
rodata += b"".join(w.to_bytes(4, "little") for w in
                   [ADD_ADDR, MAX_ADDR, SUM_ADDR, MAIN_ADDR])
assert len(rodata) == 0x144
# tabone: two slots, both `add` — every index resolves to the same target.
rodata += b"".join(w.to_bytes(4, "little") for w in [ADD_ADDR, ADD_ADDR])
assert len(rodata) == 0x14C
# tabguard: four absolute slots (add, max, sum_to, main); the guard chain
# proves only indices 2 and 3, so only sum_to/main may become call edges.
rodata += b"".join(w.to_bytes(4, "little") for w in
                   [ADD_ADDR, MAX_ADDR, SUM_ADDR, MAIN_ADDR])
assert len(rodata) == 0x15C
# swdup: four slots; slots 2 and 3 alias the shared case-2/3 body.
rodata += b"\0" * (0x160 - len(rodata))
rodata += b"".join(w.to_bytes(4, "little") for w in
                   [SWDUP_CASE0, SWDUP_CASE1, SWDUP_CASE23, SWDUP_CASE23])
assert len(rodata) == 0x170
# swdupm: three slots; slots 1 and 2 alias the shared multi-exit body.
rodata += b"".join(w.to_bytes(4, "little") for w in
                   [SWDUPM_CASE0, SWDUPM_SHARED, SWDUPM_SHARED])
assert len(rodata) == 0x17C
# swcone: three slots (case 0/1/2), then a two-slot second-switch table.
rodata += b"\0" * (0x180 - len(rodata))
rodata += b"".join(w.to_bytes(4, "little") for w in
                   [SWCONE_CASE0, SWCONE_CASE1, SWCONE_CASE2])
assert len(rodata) == 0x18C
rodata += b"\0" * (0x190 - len(rodata))
rodata += b"".join(w.to_bytes(4, "little") for w in
                   [SWCONE_S2C0, SWCONE_S2C1])
assert len(rodata) == 0x198
# swconem: same layout - three slots, then a two-slot second-switch table.
rodata += b"\0" * (0x1A0 - len(rodata))
rodata += b"".join(w.to_bytes(4, "little") for w in
                   [SWCONEM_CASE0, SWCONEM_CASE1, SWCONEM_CASE2])
assert len(rodata) == 0x1AC
rodata += b"\0" * (0x1B0 - len(rodata))
rodata += b"".join(w.to_bytes(4, "little") for w in
                   [SWCONEM_S2C0, SWCONEM_S2C1])
assert len(rodata) == 0x1B8
# swft: three slots; case 1's multi-block body falls into case 2.
rodata += b"\0" * (0x1C0 - len(rodata))
rodata += b"".join(w.to_bytes(4, "little") for w in
                   [SWFT_CASE0, SWFT_CASE1, SWFT_CASE2])
assert len(rodata) == 0x1CC
# swftm: same slots; case 1's body exits to default (non-adjacent).
rodata += b"\0" * (0x1D0 - len(rodata))
rodata += b"".join(w.to_bytes(4, "little") for w in
                   [SWFTM_CASE0, SWFTM_CASE1, SWFTM_CASE2])
assert len(rodata) == 0x1DC
# swchain6: six slots for indices 0..5; proven range is [3,5], so only
# slots 3, 4 and 5 are ever read — all alias the shared case body.
# swchain6n reuses this table (its proof fails before any slot is read).
rodata += b"\0" * (0x1E0 - len(rodata))
rodata += b"".join(w.to_bytes(4, "little") for w in [
    SWCHAIN6_DEF, SWCHAIN6_DEF, SWCHAIN6_DEF,
    SWCHAIN6_CASE, SWCHAIN6_CASE, SWCHAIN6_CASE])
assert len(rodata) == 0x1F8
# swmid: three slots; slot 1 (case 1) is the mid-block target 0x2024.
rodata += b"\0" * (0x200 - len(rodata))
rodata += b"".join(w.to_bytes(4, "little") for w in
                   [SWMID_CASE0, SWMID_CASE1MID, SWMID_CASE2])
assert len(rodata) == 0x20C
# swmidn: same shape pointing into its own body (proof fails regardless).
rodata += b"".join(w.to_bytes(4, "little") for w in
                   [SWMIDN_CASE0, SWMIDN_CASE1MID, SWMIDN_CASE2])
assert len(rodata) == 0x218
# swdupna: four slots; slots 1 and 3 alias the shared tiny body.
rodata += b"".join(w.to_bytes(4, "little") for w in
                   [SWDUPNA_CASE0, SWDUPNA_SHARED, SWDUPNA_CASE2,
                    SWDUPNA_SHARED])
assert len(rodata) == 0x228
# swdupnb: four slots; slots 1 and 3 alias the shared multi-exit body.
rodata += b"".join(w.to_bytes(4, "little") for w in
                   [SWDUPNB_CASE0, SWDUPNB_SHARED, SWDUPNB_CASE2,
                    SWDUPNB_SHARED])
assert len(rodata) == 0x238


def align(value, alignment):
    return (value + alignment - 1) & ~(alignment - 1)


def build_elf(path):
    text_off = 0x1000
    rodata_off = align(text_off + len(text), 4)
    symtab_off = align(rodata_off + len(rodata), 4)
    symtab_size = 128 * 16
    strtab_off = symtab_off + symtab_size

    strtab = b"\0add\0max\0sum_to\0main\0wrap\0divzero\0mulhigh\0tail\0ifelse\0loopbreak\0loopcont\0nested\0loopexit\0locals\0keepslot\0byteframe\0rvc\0rvc2\0rvbranch\0idioms\0deadcall\0poke\0switchfn\0computed\0deadstore\0livestore\0callstore\0xblock\0narrow\0udiv\0swjoin\0parr\0fldx\0catb\0swif\0sdiv\0guard\0absld\0rodata\0retu32\0callu32\0msg\0msgld\0parrb\0callmax\0callsum\0mulhu\0mulhsu\0"
    name_swoff = len(strtab)
    strtab += b"swoff\0"
    name_nestloop = len(strtab)
    strtab += b"nestloop\0"
    name_structfn = len(strtab)
    strtab += b"structfn\0"
    name_structshare = len(strtab)
    strtab += b"structshare\0"
    name_structshare2 = len(strtab)
    strtab += b"structshare2\0"
    name_callmaxv = len(strtab)
    strtab += b"callmaxv\0"
    name_ustash = len(strtab)
    strtab += b"ustash\0"
    name_wrapustash = len(strtab)
    strtab += b"wrapustash\0"
    name_tailustash = len(strtab)
    strtab += b"tailustash\0"
    name_icall = len(strtab)
    strtab += b"icall\0"
    name_midustash = len(strtab)
    strtab += b"midustash\0"
    name_deepustash = len(strtab)
    strtab += b"deepustash\0"
    name_strref = len(strtab)
    strtab += b"strref\0"
    name_gload = len(strtab)
    strtab += b"gload\0"
    name_gstore = len(strtab)
    strtab += b"gstore\0"
    name_gvar = len(strtab)
    strtab += b"gvar\0"
    name_cpbyte = len(strtab)
    strtab += b"cpbyte\0"
    name_cpadd = len(strtab)
    strtab += b"cpadd\0"
    name_zmem = len(strtab)
    strtab += b"zmem\0"
    name_retp = len(strtab)
    strtab += b"retp\0"
    name_zpend = len(strtab)
    strtab += b"zpend\0"
    name_arrsum = len(strtab)
    strtab += b"arrsum\0"
    name_arrset = len(strtab)
    strtab += b"arrset\0"
    name_iarr = len(strtab)
    strtab += b"iarr\0"
    name_uarrsum = len(strtab)
    strtab += b"uarrsum\0"
    name_uarrset = len(strtab)
    strtab += b"uarrset\0"
    name_uarr = len(strtab)
    strtab += b"uarr\0"
    name_ipcall = len(strtab)
    strtab += b"ipcall\0"
    name_aliasst = len(strtab)
    strtab += b"aliasst\0"
    name_wstep = len(strtab)
    strtab += b"wstep\0"
    name_swsparse = len(strtab)
    strtab += b"swsparse\0"
    name_swbig = len(strtab)
    strtab += b"swbig\0"
    name_swfall = len(strtab)
    strtab += b"swfall\0"
    name_swnest = len(strtab)
    strtab += b"swnest\0"
    name_swshare = len(strtab)
    strtab += b"swshare\0"
    name_swcmp = len(strtab)
    strtab += b"swcmp\0"
    name_swcmpdense = len(strtab)
    strtab += b"swcmpdense\0"
    name_swcmpno = len(strtab)
    strtab += b"swcmpno\0"
    name_forcont = len(strtab)
    strtab += b"forcont\0"
    name_swgrange = len(strtab)
    strtab += b"swgrange\0"
    name_swgrangeu = len(strtab)
    strtab += b"swgrangeu\0"
    name_swpic = len(strtab)
    strtab += b"swpic\0"
    name_swmask = len(strtab)
    strtab += b"swmask\0"
    name_tabcall = len(strtab)
    strtab += b"tabcall\0"
    name_tabone = len(strtab)
    strtab += b"tabone\0"
    name_tabguard = len(strtab)
    strtab += b"tabguard\0"
    name_swdup = len(strtab)
    strtab += b"swdup\0"
    name_swdupm = len(strtab)
    strtab += b"swdupm\0"
    name_swcone = len(strtab)
    strtab += b"swcone\0"
    name_swconem = len(strtab)
    strtab += b"swconem\0"
    name_swft = len(strtab)
    strtab += b"swft\0"
    name_swftm = len(strtab)
    strtab += b"swftm\0"
    name_bfchain = len(strtab)
    strtab += b"bfchain\0"
    name_swchain6 = len(strtab)
    strtab += b"swchain6\0"
    name_swchain6n = len(strtab)
    strtab += b"swchain6n\0"
    name_swmid = len(strtab)
    strtab += b"swmid\0"
    name_swmidn = len(strtab)
    strtab += b"swmidn\0"
    name_swdupna = len(strtab)
    strtab += b"swdupna\0"
    name_swdupnb = len(strtab)
    strtab += b"swdupnb\0"
    name_atomicok = len(strtab)
    strtab += b"atomicok\0"
    name_atomicfail = len(strtab)
    strtab += b"atomicfail\0"
    name_atomicamo = len(strtab)
    strtab += b"atomicamo\0"
    name_csrrw = len(strtab)
    strtab += b"csrrw\0"
    name_sysnop = len(strtab)
    strtab += b"sysnop\0"
    name_ecallfn = len(strtab)
    strtab += b"ecallfn\0"
    name_add = 1
    name_max = 5
    name_sum = 9
    name_main = 16
    name_wrap = 21
    name_divzero = 26
    name_mulhigh = 34
    name_tail = 42
    name_ifelse = 47
    name_loopbreak = 54
    name_loopcont = 64
    name_nested = 73
    name_loopexit = 80
    name_locals = 89
    name_keepslot = 96
    name_byteframe = 105
    name_rvc = 115
    name_rvc2 = 119
    name_rvbranch = 124
    name_idioms = 133
    name_deadcall = 140
    name_poke = 149
    name_switchfn = 154
    name_indirect = 163
    name_deadstore = 172
    name_livestore = 182
    name_callstore = 192
    name_xblock = 202
    name_narrow = 209
    name_udiv = 216
    name_swjoin = 221
    name_parr = 228
    name_fldx = 233
    name_catb = 238
    name_swif = 243
    name_sdiv = 248
    name_guard = 253
    name_absld = 259
    name_rodata = 265
    name_retu32 = 272
    name_callu32 = 279
    name_msg = 287
    name_msgld = 291
    name_parrb = 297
    name_callmax = 303
    name_callsum = 311
    name_mulhu = 319
    name_mulhsu = 325

    shstrtab = b"\0.text\0.rodata\0.symtab\0.strtab\0.shstrtab\0"
    sh_name_text = 1
    sh_name_rodata = 7
    sh_name_symtab = 15
    sh_name_strtab = 23
    sh_name_shstrtab = 31

    shstrtab_off = strtab_off + len(strtab)
    shoff = align(shstrtab_off + len(shstrtab), 4)
    shnum = 6
    total = shoff + shnum * 40

    data = bytearray(total)

    # ELF header.
    e_ident = b"\x7fELF" + bytes([1, 1, 1, 0]) + b"\0" * 8
    struct.pack_into(
        "<16sHHIIIIIHHHHHH",
        data,
        0,
        e_ident,
        2,        # ET_EXEC
        243,      # EM_RISCV
        1,        # version
        MAIN_ADDR,
        0,        # phoff
        shoff,
        0,        # flags
        52,       # ehsize
        0,        # phentsize
        0,        # phnum
        40,       # shentsize
        shnum,
        5,        # shstrndx
    )

    data[text_off:text_off + len(text)] = text
    data[rodata_off:rodata_off + len(rodata)] = rodata

    symbols = [
        (0, 0, 0, 0, 0),
        (name_add, ADD_ADDR, 8, 0x12, 1),
        (name_max, MAX_ADDR, 16, 0x12, 1),
        (name_sum, SUM_ADDR, 32, 0x12, 1),
        (name_main, MAIN_ADDR, 32, 0x12, 1),
        (name_wrap, WRAP_ADDR, 12, 0x12, 1),
        (name_divzero, DIVZERO_ADDR, 12, 0x12, 1),
        (name_mulhigh, MULHIGH_ADDR, 8, 0x12, 1),
        (name_tail, TAIL_ADDR, 12, 0x12, 1),
        (name_ifelse, IFELSE_ADDR, 24, 0x12, 1),
        (name_loopbreak, LOOPBREAK_ADDR, 32, 0x12, 1),
        (name_loopcont, LOOPCONT_ADDR, 40, 0x12, 1),
        (name_nested, NESTED_ADDR, 32, 0x12, 1),
        (name_loopexit, LOOPEXIT_ADDR, 48, 0x12, 1),
        (name_locals, LOCALS_ADDR, 56, 0x12, 1),
        (name_keepslot, KEEPSLOT_ADDR, 48, 0x12, 1),
        (name_byteframe, BYTEFRAME_ADDR, 24, 0x12, 1),
        (name_rvc, RVC_ADDR, 26, 0x12, 1),
        (name_rvc2, RVC2_ADDR, 20, 0x12, 1),
        (name_rvbranch, RVBRANCH_ADDR, 16, 0x12, 1),
        (name_idioms, IDIOMS_ADDR, 44, 0x12, 1),
        (name_deadcall, DEADCALL_ADDR, 36, 0x12, 1),
        (name_poke, POKE_ADDR, 8, 0x12, 1),
        (name_switchfn, SWITCH_ADDR, 0x44, 0x12, 1),
        (name_indirect, INDIRECT_ADDR, 0x28, 0x12, 1),
        (name_deadstore, DEADSTORE_ADDR, 24, 0x12, 1),
        (name_livestore, LIVESTORE_ADDR, 28, 0x12, 1),
        (name_callstore, CALLSTORE_ADDR, 52, 0x12, 1),
        (name_xblock, XBLOCK_ADDR, 28, 0x12, 1),
        (name_narrow, NARROW_ADDR, 20, 0x12, 1),
        (name_udiv, UDIV_ADDR, 8, 0x12, 1),
        (name_swjoin, SWJOIN_ADDR, 60, 0x12, 1),
        (name_parr, PARR_ADDR, 28, 0x12, 1),
        (name_fldx, FLDX_ADDR, 20, 0x12, 1),
        (name_catb, CATB_ADDR, 20, 0x12, 1),
        (name_swif, SWIF_ADDR, 76, 0x12, 1),
        (name_sdiv, SDIV_ADDR, 20, 0x12, 1),
        (name_guard, GUARD_ADDR, 40, 0x12, 1),
        (name_absld, ABSLD_ADDR, 20, 0x12, 1),
        # STT_OBJECT (info 0x11) over .rodata: absolute accesses print as
        # `&rodata` / `(char *)&rodata + off`.
        (name_rodata, RODATA_ADDR, 32, 0x11, 2),
        (name_retu32, RETU32_ADDR, 8, 0x12, 1),
        (name_callu32, CALLU32_ADDR, 24, 0x12, 1),
        (name_msg, MSG_ADDR, 14, 0x11, 2),
        (name_msgld, MSGLD_ADDR, 12, 0x12, 1),
        (name_parrb, PARBR_ADDR, 8, 0x12, 1),
        (name_callmax, CALLMAX_ADDR, 32, 0x12, 1),
        (name_callsum, CALLSUM_ADDR, 28, 0x12, 1),
        (name_mulhu, MULHU_ADDR, 8, 0x12, 1),
        (name_mulhsu, MULHSU_ADDR, 8, 0x12, 1),
        (name_nestloop, NESTLOOP_ADDR, 56, 0x12, 1),
        (name_structfn, STRUCTFN_ADDR, 24, 0x12, 1),
        (name_callmaxv, CALLMAXV_ADDR, 24, 0x12, 1),
        (name_ustash, USTASH_ADDR, 12, 0x12, 1),
        (name_wrapustash, WRAPUSTASH_ADDR, 28, 0x12, 1),
        (name_tailustash, TAILUSTASH_ADDR, 4, 0x12, 1),
        (name_swoff, SWOFF_ADDR, 0x4C, 0x12, 1),
        (name_icall, ICALL_ADDR, 0x20, 0x12, 1),
        (name_midustash, MIDUSTASH_ADDR, 24, 0x12, 1),
        (name_deepustash, DEEPUSTASH_ADDR, 4, 0x12, 1),
        (name_strref, STRREF_ADDR, 12, 0x12, 1),
        (name_gload, GLOAD_ADDR, 12, 0x12, 1),
        (name_gstore, GSTORE_ADDR, 12, 0x12, 1),
        (name_gvar, GVAR_ADDR, 4, 0x11, 2),
        (name_cpbyte, CPBYTE_ADDR, 24, 0x12, 1),
        (name_cpadd, CPADD_ADDR, 24, 0x12, 1),
        (name_zmem, ZMEM_ADDR, 24, 0x12, 1),
        (name_retp, RETP_ADDR, 24, 0x12, 1),
        (name_zpend, ZPEND_ADDR, 0x24, 0x12, 1),
        (name_arrsum, ARRSUM_ADDR, 0x1C, 0x12, 1),
        (name_arrset, ARRSET_ADDR, 0xC, 0x12, 1),
        (name_iarr, IARR_ADDR, 12, 0x11, 2),
        (name_uarrsum, UARRSUM_ADDR, 0x1C, 0x12, 1),
        (name_uarrset, UARRSET_ADDR, 0xC, 0x12, 1),
        (name_uarr, UARR_ADDR, 16, 0x11, 2),
        (name_ipcall, IPCALL_ADDR, 0x24, 0x12, 1),
        (name_aliasst, ALIASST_ADDR, 0x20, 0x12, 1),
        (name_wstep, WSTEP_ADDR, 0x1C, 0x12, 1),
        (name_swsparse, SWSPARSE_ADDR, 0x58, 0x12, 1),
        (name_swbig, SWBIG_ADDR, 0x5C, 0x12, 1),
        (name_swfall, SWFALL_ADDR, 0x3C, 0x12, 1),
        (name_swnest, SWNEST_ADDR, 0x70, 0x12, 1),
        (name_swshare, SWSHARE_ADDR, 0x6C, 0x12, 1),
        (name_swcmp, SWCMP_ADDR, 0x48, 0x12, 1),
        (name_swcmpdense, SWCMPDENSE_ADDR, 0x58, 0x12, 1),
        (name_swcmpno, SWCMPNO_ADDR, 0x4C, 0x12, 1),
        (name_forcont, FORCONT_ADDR, 0x44, 0x12, 1),
        (name_swgrange, SWGRANGE_ADDR, 0x54, 0x12, 1),
        (name_swgrangeu, SWGRANGEU_ADDR, 0x54, 0x12, 1),
        (name_swpic, SWPIC_ADDR, 0x50, 0x12, 1),
        (name_swmask, SWMASK_ADDR, 0x6C, 0x12, 1),
        (name_tabcall, TABCALL_ADDR, 0x30, 0x12, 1),
        (name_tabone, TABONE_ADDR, 0x30, 0x12, 1),
        (name_tabguard, TABGUARD_ADDR, 0x44, 0x12, 1),
        (name_swdup, SWDUP_ADDR, 0x48, 0x12, 1),
        (name_swdupm, SWDUPM_ADDR, 0x5C, 0x12, 1),
        (name_swcone, SWCONE_ADDR, 0x94, 0x12, 1),
        (name_swconem, SWCONEM_ADDR, 0x94, 0x12, 1),
        (name_swft, SWFT_ADDR, 0x5C, 0x12, 1),
        (name_swftm, SWFTM_ADDR, 0x5C, 0x12, 1),
        (name_bfchain, BFCHAIN_ADDR, 0x50, 0x12, 1),
        (name_swchain6, SWCHAIN6_ADDR, 0x4C, 0x12, 1),
        (name_swchain6n, SWCHAIN6N_ADDR, 0x44, 0x12, 1),
        (name_swmid, SWMID_ADDR, 0x44, 0x12, 1),
        (name_swmidn, SWMIDN_ADDR, 0x44, 0x12, 1),
        (name_swdupna, SWDUPNA_ADDR, 0x48, 0x12, 1),
        (name_swdupnb, SWDUPNB_ADDR, 0x64, 0x12, 1),
        (name_atomicok, ATOMIC_OK_ADDR, 16, 0x12, 1),
        (name_atomicfail, ATOMIC_FAIL_ADDR, 20, 0x12, 1),
        (name_atomicamo, ATOMIC_AMO_ADDR, 36, 0x12, 1),
        (name_csrrw, CSR_RW_ADDR, 68, 0x12, 1),
        (name_sysnop, SYSNOP_ADDR, 20, 0x12, 1),
        (name_ecallfn, ECALL_ADDR, 8, 0x12, 1),
        (name_structshare, STRUCTSHARE_ADDR, 24, 0x12, 1),
        (name_structshare2, STRUCTSHARE2_ADDR, 24, 0x12, 1),
    ]
    for index, (name, value, size, info, shndx) in enumerate(symbols):
        struct.pack_into("<IIIBBH", data, symtab_off + index * 16, name, value, size, info, 0, shndx)

    data[strtab_off:strtab_off + len(strtab)] = strtab
    data[shstrtab_off:shstrtab_off + len(shstrtab)] = shstrtab

    def section(index, name, sh_type, flags, addr, offset, size, link, info, alignment, entsize):
        struct.pack_into(
            "<IIIIIIIIII",
            data,
            shoff + index * 40,
            name,
            sh_type,
            flags,
            addr,
            offset,
            size,
            link,
            info,
            alignment,
            entsize,
        )

    section(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    section(1, sh_name_text, 1, 0x6, TEXT_ADDR, text_off, len(text), 0, 0, 4, 0)
    section(2, sh_name_rodata, 1, 0x2, RODATA_ADDR, rodata_off, len(rodata), 0, 0, 4, 0)
    section(3, sh_name_symtab, 2, 0, 0, symtab_off, symtab_size, 4, 1, 4, 16)
    section(4, sh_name_strtab, 3, 0, 0, strtab_off, len(strtab), 0, 0, 1, 0)
    section(5, sh_name_shstrtab, 3, 0, 0, shstrtab_off, len(shstrtab), 0, 0, 1, 0)

    with open(path, "wb") as handle:
        handle.write(data)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: make_fixture.py <output.elf>", file=sys.stderr)
        sys.exit(2)
    build_elf(sys.argv[1])
