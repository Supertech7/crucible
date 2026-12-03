#!/usr/bin/env python3
"""Build a tiny ELF32 RV32F/RV32D fixture for tests/ir_difftest.cpp.

Hand-assembled (no cross toolchain needed), same style as make_fixture.py.
Every function is straight-line FP code ending in `ret`; inputs arrive as
raw int bits in a0..a3 which are stored to the stack and reloaded through
flw/fld, giving arbitrary float/double bit patterns (NaN/Inf/denormals)
without needing FP argument registers. Results are observed through the
integer register file (fcvt.w.*, fmv.x.w, fclass) and through post-run
FP register + memory diffs.
"""

import struct
import sys

ZERO, RA, SP = 0, 1, 2
A0, A1, A2, A3, A4, A5, A6, A7 = 10, 11, 12, 13, 14, 15, 16, 17
T0, T1, T2, T3 = 5, 6, 7, 28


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


def addi(rd, rs1, imm):
    return i_type(0x13, rd, 0, rs1, imm)


def add(rd, rs1, rs2):
    return r_type(0x33, rd, 0, rs1, rs2, 0)


def andi(rd, rs1, imm):
    return i_type(0x13, rd, 7, rs1, imm)


def lui(rd, imm20):
    return (imm20 & 0xFFFFF) << 12 | (rd << 7) | 0x37


def sw(rs2, imm, rs1):
    return s_type(0x23, 2, rs1, rs2, imm)


def lw(rd, imm, rs1):
    return i_type(0x03, rd, 2, rs1, imm)


def bne(rs1, rs2, imm):
    return b_type(0x63, 1, rs1, rs2, imm)


def jalr(rd, rs1, imm=0):
    return i_type(0x67, rd, 0, rs1, imm)


RET = jalr(ZERO, RA, 0)


def flw(rd, imm, rs1):
    return i_type(0x07, rd, 2, rs1, imm)


def fld(rd, imm, rs1):
    return i_type(0x07, rd, 3, rs1, imm)


def fsw(rs2, imm, rs1):
    return s_type(0x27, 2, rs1, rs2, imm)


def fsd(rs2, imm, rs1):
    return s_type(0x27, 3, rs1, rs2, imm)


def fp_r(f5, fmt, f3, rd, rs1, rs2, opcode=0x53):
    # OP-FP: funct7 = f5<<2 | fmt ; funct3 = rm (arith) / op (compares).
    return r_type(opcode, rd, f3, rs1, rs2, (f5 << 2) | fmt)


# fadd/fsub/fmul/fdiv: f5 0..3 ; fsqrt f5 0x0b rs2=0 ; fmin/fmax f5 0x05 ;
# fsgnj* f5 0x04 ; compares f5 0x14 (f3: 0=fle 1=flt 2=feq) ;
# fcvt fp->int f5 0x18 (rs2 field: 0=w 1=wu) ; int->fp f5 0x1a ;
# fcvt.s.d f5 0x08 fmt=0 rs2=1 ; fcvt.d.s f5 0x08 fmt=1 rs2=0 ;
# fmv.x.w/fclass f5 0x1c (f3 0/1) ; fmv.w.x f5 0x1e.
FADD_S = lambda rd, a, b: fp_r(0, 0, 0, rd, a, b)
FSUB_S = lambda rd, a, b: fp_r(1, 0, 0, rd, a, b)
FMUL_S = lambda rd, a, b: fp_r(2, 0, 0, rd, a, b)
FDIV_S = lambda rd, a, b: fp_r(3, 0, 0, rd, a, b)
FADD_D = lambda rd, a, b: fp_r(0, 1, 0, rd, a, b)
FSUB_D = lambda rd, a, b: fp_r(1, 1, 0, rd, a, b)
FMUL_D = lambda rd, a, b: fp_r(2, 1, 0, rd, a, b)
FDIV_D = lambda rd, a, b: fp_r(3, 1, 0, rd, a, b)
FMIN_S = lambda rd, a, b: fp_r(0x05, 0, 0, rd, a, b)
FMAX_S = lambda rd, a, b: fp_r(0x05, 0, 1, rd, a, b)
FMIN_D = lambda rd, a, b: fp_r(0x05, 1, 0, rd, a, b)
FMAX_D = lambda rd, a, b: fp_r(0x05, 1, 1, rd, a, b)
FSGNJ_S = lambda rd, a, b: fp_r(0x04, 0, 0, rd, a, b)
FSGNJN_S = lambda rd, a, b: fp_r(0x04, 0, 1, rd, a, b)
FSGNJX_S = lambda rd, a, b: fp_r(0x04, 0, 2, rd, a, b)
FSGNJ_D = lambda rd, a, b: fp_r(0x04, 1, 0, rd, a, b)
FSGNJN_D = lambda rd, a, b: fp_r(0x04, 1, 1, rd, a, b)
FSGNJX_D = lambda rd, a, b: fp_r(0x04, 1, 2, rd, a, b)
FSQRT_S = lambda rd, a: fp_r(0x0B, 0, 0, rd, a, ZERO)
FSQRT_D = lambda rd, a: fp_r(0x0B, 1, 0, rd, a, ZERO)
FEQ_S = lambda rd, a, b: fp_r(0x14, 0, 2, rd, a, b)
FLT_S = lambda rd, a, b: fp_r(0x14, 0, 1, rd, a, b)
FLE_S = lambda rd, a, b: fp_r(0x14, 0, 0, rd, a, b)
FEQ_D = lambda rd, a, b: fp_r(0x14, 1, 2, rd, a, b)
FLT_D = lambda rd, a, b: fp_r(0x14, 1, 1, rd, a, b)
FLE_D = lambda rd, a, b: fp_r(0x14, 1, 0, rd, a, b)
FCVT_WS = lambda rd, a: fp_r(0x18, 0, 0, rd, a, ZERO)
FCVT_WUS = lambda rd, a: fp_r(0x18, 0, 0, rd, a, 1)
FCVT_WD = lambda rd, a: fp_r(0x18, 1, 0, rd, a, ZERO)
FCVT_WUD = lambda rd, a: fp_r(0x18, 1, 0, rd, a, 1)


# int->fp: rs1 is the int source register, rs2 field selects w/wu.
def FCVT_SWX(rd, rs1, uns):
    return fp_r(0x1A, 0, 0, rd, rs1, 1 if uns else 0)


def FCVT_DWX(rd, rs1, uns):
    return fp_r(0x1A, 1, 0, rd, rs1, 1 if uns else 0)


FCVT_SD = lambda rd, a: fp_r(0x08, 0, 0, rd, a, 1)  # fcvt.s.d d->s
FCVT_DS = lambda rd, a: fp_r(0x08, 1, 0, rd, a, 0)  # fcvt.d.s s->d
FMV_XW = lambda rd, a: fp_r(0x1C, 0, 0, rd, a, ZERO)
FCLASS_S = lambda rd, a: fp_r(0x1C, 0, 1, rd, a, ZERO)
FCLASS_D = lambda rd, a: fp_r(0x1C, 1, 1, rd, a, ZERO)
FMV_WX = lambda rd, rs1: fp_r(0x1E, 0, 0, rd, rs1, ZERO)


def FMADD_S(rd, rs1, rs2, rs3):
    return r_type(0x43, rd, 0, rs1, rs2, (rs3 << 2) | 0)


def FMSUB_S(rd, rs1, rs2, rs3):
    return r_type(0x47, rd, 0, rs1, rs2, (rs3 << 2) | 0)


def FNMSUB_S(rd, rs1, rs2, rs3):
    return r_type(0x4B, rd, 0, rs1, rs2, (rs3 << 2) | 0)


def FNMADD_S(rd, rs1, rs2, rs3):
    return r_type(0x4F, rd, 0, rs1, rs2, (rs3 << 2) | 0)


def FMADD_D(rd, rs1, rs2, rs3):
    return r_type(0x43, rd, 0, rs1, rs2, (rs3 << 2) | 1)


def FMSUB_D(rd, rs1, rs2, rs3):
    return r_type(0x47, rd, 0, rs1, rs2, (rs3 << 2) | 1)


def FNMSUB_D(rd, rs1, rs2, rs3):
    return r_type(0x4B, rd, 0, rs1, rs2, (rs3 << 2) | 1)


def FNMADD_D(rd, rs1, rs2, rs3):
    return r_type(0x4F, rd, 0, rs1, rs2, (rs3 << 2) | 1)


# FP register numbers: f0..f31 -> 0..31 in the encoding.
F1, F2, F3, F4, F5, F6, F7, F8, F9, F10, F11, F12, F13, F14 = range(1, 15)
F15, F16, F17, F18, F19, F20, F21, F22, F23, F24, F25 = range(15, 26)


def function(words_with_labels):
    """words_with_labels: list of ints or ('label', name) / ('branch', op, name)."""
    out = []
    labels = {}
    for item in words_with_labels:
        if isinstance(item, tuple):
            if item[0] == "label":
                labels[item[1]] = len(out)
            elif item[0] == "beqz" or item[0] == "bnez":
                out.append((item[0], item[1], item[2]))
            else:
                raise ValueError(item)
        else:
            out.append(item)
    # second pass: resolve branches (all forward, within function)
    resolved = []
    for item in out:
        if isinstance(item, tuple):
            kind, reg, name = item
            off = labels[name] - (len(resolved) + 1)
            imm = off * 4
            if kind == "beqz":
                resolved.append(b_type(0x63, 0, reg, ZERO, imm))
            else:
                resolved.append(b_type(0x63, 1, reg, ZERO, imm))
        else:
            resolved.append(item)
    return resolved


def build_functions():
    funcs = []  # (name, [words])

    # --- fps_arith: single-precision arith/minmax/sgnj/sqrt/class/compares
    funcs.append(("fps_arith", function([
        sw(A0, -64, SP), sw(A1, -60, SP), sw(A2, -56, SP), sw(A3, -52, SP),
        flw(F1, -64, SP), flw(F2, -60, SP), flw(F3, -56, SP), flw(F4, -52, SP),
        FADD_S(F5, F1, F2), FSUB_S(F6, F1, F3), FMUL_S(F7, F2, F4), FDIV_S(F8, F3, F1),
        FADD_S(F9, F5, F6), FMUL_S(F10, F7, F8), FADD_S(F11, F9, F10),
        FMIN_S(F12, F5, F6), FMAX_S(F13, F7, F8),
        FSGNJ_S(F14, F5, F6), FSGNJN_S(F15, F7, F8), FSGNJX_S(F16, F9, F10),
        FSQRT_S(F17, F11),
        FMV_XW(A4, F17), FCLASS_S(A5, F17),
        FEQ_S(A6, F5, F6), FLT_S(A7, F7, F8), FLE_S(T0, F11, F12),
        ("bnez", A7, "skip"),
        FADD_S(F11, F11, F12),
        ("label", "skip"),
        FMV_XW(A0, F11),
        add(A0, A0, A4), add(A0, A0, A5), add(A0, A0, A6), add(A0, A0, A7),
        add(A0, A0, T0),
        RET,
    ])))

    # --- fps_dbl: double-precision arith + cvt.s.d/d.s + fsd/fld roundtrip
    funcs.append(("fps_dbl", function([
        sw(A0, -64, SP), sw(A1, -60, SP), sw(A2, -56, SP), sw(A3, -52, SP),
        fld(F1, -64, SP), fld(F2, -56, SP),
        FADD_D(F3, F1, F2), FSUB_D(F4, F1, F1), FMUL_D(F5, F2, F2), FDIV_D(F6, F1, F2),
        FADD_D(F7, F3, F4), FMUL_D(F8, F5, F6), FADD_D(F9, F7, F8),
        FMIN_D(F10, F3, F4), FMAX_D(F11, F5, F6), FSGNJ_D(F12, F7, F8),
        FSGNJN_D(F13, F9, F10), FSGNJX_D(F14, F11, F12),
        FSQRT_D(F15, F9),
        FCVT_SD(F16, F15),          # d -> s
        FCVT_DS(F17, F16),          # s -> d
        fsd(F9, -64, SP), fsd(F15, -56, SP),
        fld(F18, -64, SP),
        FCVT_WD(A0, F18), FCVT_WUD(A1, F15),
        FMV_XW(A2, F16),             # low 32 = single bits of boxed value
        FCLASS_D(A3, F9),
        FEQ_D(A4, F9, F18), FLT_D(A5, F7, F8), FLE_D(A6, F3, F10),
        add(A0, A0, A1), add(A0, A0, A2), add(A0, A0, A3),
        add(A0, A0, A4), add(A0, A0, A5), add(A0, A0, A6),
        RET,
    ])))

    # --- fps_cvt: int<->fp conversion matrix + raw-bit moves
    funcs.append(("fps_cvt", function([
        FCVT_SWX(F1, A0, False),     # fcvt.s.w
        FCVT_SWX(F2, A1, True),      # fcvt.s.wu
        FCVT_WS(A2, F1),             # fcvt.w.s
        FCVT_WUS(A3, F2),            # fcvt.wu.s
        FCVT_DWX(F3, A2, False),     # fcvt.d.w
        FCVT_DWX(F4, A3, True),      # fcvt.d.wu
        FCVT_WD(A4, F3),             # fcvt.w.d
        FCVT_WUD(A5, F4),            # fcvt.wu.d
        FCVT_DS(F5, F1),             # fcvt.d.s
        FCVT_SD(F6, F5),             # fcvt.s.d
        FADD_S(F7, F1, F6),
        FCVT_WS(A6, F7),
        FMV_WX(F8, A0),              # raw int bits -> float bits
        FCVT_WS(A7, F8),             # NaN/Inf -> int sentinel
        FMV_XW(A1, F8),              # raw float bits -> int
        FCLASS_S(T0, F8),
        add(A0, A2, A3), add(A0, A0, A4), add(A0, A0, A5),
        add(A0, A0, A6), add(A0, A0, A7), add(A0, A0, A1), add(A0, A0, T0),
        RET,
    ])))

    # --- fps_fma: fused multiply-add variants, .s and .d
    funcs.append(("fps_fma", function([
        sw(A0, -64, SP), sw(A1, -60, SP), sw(A2, -56, SP), sw(A3, -52, SP),
        flw(F1, -64, SP), flw(F2, -60, SP), flw(F3, -56, SP),
        FMADD_S(F4, F1, F2, F3), FMSUB_S(F5, F1, F2, F3),
        FNMSUB_S(F6, F1, F2, F3), FNMADD_S(F7, F1, F2, F3),
        FADD_S(F8, F4, F5), FADD_S(F9, F6, F7), FADD_S(F10, F8, F9),
        fld(F11, -64, SP), fld(F12, -56, SP), fld(F13, -48, SP),
        FMADD_D(F14, F11, F12, F13), FMSUB_D(F15, F11, F12, F13),
        FNMSUB_D(F16, F11, F12, F13), FNMADD_D(F17, F11, F12, F13),
        FADD_D(F18, F14, F15), FADD_D(F19, F16, F17), FADD_D(F20, F18, F19),
        FCVT_WS(A0, F10), FCVT_WD(A1, F20),
        add(A0, A0, A1),
        RET,
    ])))

    # --- fps_mem: FP load/store incl. unaligned access + int re-read
    funcs.append(("fps_mem", function([
        sw(A1, -64, SP), sw(A2, -60, SP), sw(A3, -56, SP),
        addi(T0, SP, -63),            # unaligned base
        fld(F1, 0, T0),               # unaligned double load
        FADD_D(F2, F1, F1),
        fsd(F2, 0, T0),               # unaligned double store
        fld(F3, 0, T0),
        FSUB_D(F4, F3, F2),           # == 0
        FEQ_D(A0, F4, F4),            # -> 1
        addi(T1, SP, -61),
        flw(F5, 0, T1),               # unaligned single load
        FADD_S(F6, F5, F5),
        fsw(F6, 0, T1),               # unaligned single store
        flw(F7, 0, T1),
        FSUB_S(F8, F7, F6),
        FEQ_S(A1, F8, F8),
        lw(A2, -64, SP),              # int view of stored bytes
        add(A0, A0, A1), add(A0, A0, A2),
        RET,
    ])))

    # --- fps_nan: crafted NaN/Inf/denormal/-0 bit patterns
    funcs.append(("fps_nan", function([
        lui(T0, 0x7FC00),             # 0x7fc00000 quiet NaN (single)
        lui(T1, 0x7F800),             # 0x7f800000 +Inf
        addi(T2, ZERO, 0),            # +0.0f bits
        lui(T3, 0xBF800),             # 0xbf800000 -1.0f
        FMV_WX(F1, T0), FMV_WX(F2, T1), FMV_WX(F3, T2), FMV_WX(F4, T3),
        FADD_S(F5, F1, F3),           # NaN + 0 = NaN
        FSUB_S(F6, F2, T3),           # Inf - (-1.0) = Inf
        FDIV_S(F7, F3, F3),           # 0/0 = NaN
        FDIV_S(F8, F2, F3),           # Inf/0 = Inf
        FMUL_S(F9, F1, F2),           # NaN * Inf = NaN
        FMIN_S(F10, F1, F2),          # min(NaN, Inf) = Inf
        FMAX_S(F11, F1, F2),          # max(NaN, Inf) = Inf
        FSQRT_S(F12, F4),             # sqrt(-1) = NaN
        FSQRT_S(F13, F5),             # sqrt(NaN) = NaN
        FCLASS_S(A0, F1), FCLASS_S(A1, F2), FCLASS_S(A2, F12),
        FMV_XW(A3, F5), FMV_XW(A4, F10), FMV_XW(A5, F7),
        # doubles: 0x7ff8000000000000 (qNaN), 0xfff0000000000000 (-Inf)
        addi(T0, ZERO, 0),
        lui(T1, 0x7FF80),             # hi word of double qNaN
        sw(T0, -64, SP), sw(T1, -60, SP),
        fld(F20, -64, SP),            # double NaN
        lui(T1, 0xFFF00),             # hi word of -Inf double
        sw(T0, -56, SP), sw(T1, -52, SP),
        fld(F21, -56, SP),            # double -Inf
        FADD_D(F22, F20, F20),        # NaN
        FMIN_D(F23, F20, F21),        # min(NaN,-Inf) = -Inf
        FMAX_D(F24, F20, F21),        # max(NaN,-Inf) = -Inf
        FSQRT_D(F25, F20),            # sqrt(NaN) = NaN
        FCVT_WD(A6, F22),             # NaN -> INT_MAX
        FCVT_WUD(A7, F22),            # NaN -> UINT_MAX
        FCVT_SD(F14, F22),            # NaN d -> canonical s NaN
        fsd(F14, -48, SP),
        lw(A7, -48, SP),              # low word = boxed single bits
        add(A0, A0, A1), add(A0, A0, A2), add(A0, A0, A3),
        add(A0, A0, A4), add(A0, A0, A5), add(A0, A0, A6), add(A0, A0, A7),
        RET,
    ])))

    return funcs


def build_elf(path):
    funcs = build_functions()
    TEXT_ADDR = 0x1000
    text_off = 0x1000

    # Lay out functions back to back, 4-byte aligned.
    text = bytearray()
    syms = []          # (name, addr, size)
    strtab = b"\0"
    name_off = {}
    for name, words in funcs:
        addr = TEXT_ADDR + len(text)
        for w in words:
            text += struct.pack("<I", w & 0xFFFFFFFF)
        while len(text) % 4:
            text += b"\0"
        syms.append((name, addr, len(words) * 4))
        name_off[name] = len(strtab)
        strtab += name.encode() + b"\0"

    symtab_off = text_off + len(text)
    symtab_off = (symtab_off + 3) & ~3
    symtab_size = (len(syms) + 1) * 16
    strtab_off = symtab_off + symtab_size

    shstrtab = b"\0.text\0.symtab\0.strtab\0.shstrtab\0"
    shstrtab_off = strtab_off + len(strtab)
    shoff = (shstrtab_off + len(shstrtab) + 3) & ~3
    shnum = 5
    total = shoff + shnum * 40
    data = bytearray(total)

    e_ident = b"\x7fELF" + bytes([1, 1, 1, 0]) + b"\0" * 8
    struct.pack_into(
        "<16sHHIIIIIHHHHHH",
        data, 0, e_ident,
        2,        # ET_EXEC
        243,      # EM_RISCV
        1,        # version
        TEXT_ADDR,  # entry
        0, shoff, 0,
        52, 0, 0, 40, shnum, 4,
    )

    data[text_off:text_off + len(text)] = text

    # symtab: null + FUNC symbols
    for i, (name, addr, size) in enumerate(syms):
        struct.pack_into(
            "<IIIBBH", data, symtab_off + (i + 1) * 16,
            name_off[name], addr, size, 0x12, 0, 1,
        )
    data[strtab_off:strtab_off + len(strtab)] = strtab
    data[shstrtab_off:shstrtab_off + len(shstrtab)] = shstrtab

    sh_name_text, sh_name_symtab = 1, 7
    sh_name_strtab, sh_name_shstrtab = 15, 23

    def section(index, name, sh_type, flags, addr, offset, size, link, info, alignment, entsize):
        struct.pack_into(
            "<IIIIIIIIII", data, shoff + index * 40,
            name, sh_type, flags, addr, offset, size, link, info, alignment, entsize,
        )

    section(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    section(1, sh_name_text, 1, 0x6, TEXT_ADDR, text_off, len(text), 0, 0, 4, 0)
    section(2, sh_name_symtab, 2, 0, 0, symtab_off, symtab_size, 3, 1, 4, 16)
    section(3, sh_name_strtab, 3, 0, 0, strtab_off, len(strtab), 0, 0, 1, 0)
    section(4, sh_name_shstrtab, 3, 0, 0, shstrtab_off, len(shstrtab), 0, 0, 1, 0)

    with open(path, "wb") as fh:
        fh.write(data)
    print(f"wrote {path}: {len(funcs)} functions, {len(text)} bytes of text")
    for name, addr, size in syms:
        print(f"  {name:12s} 0x{addr:04x} size {size}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: _make_fp_fixture.py <output.elf>", file=sys.stderr)
        sys.exit(2)
    build_elf(sys.argv[1])
