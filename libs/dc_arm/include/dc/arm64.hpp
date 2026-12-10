#pragma once

// AArch64 (A64) decode/format/lift API for the dc_arm backend.
//
// The decoder is hand-rolled (no external disassembler library): A64 is a
// fixed 32-bit ISA, so `word` always carries the complete encoding and the
// decoded fields live in arm64::Insn. Coverage and the operand/syntax
// conventions are documented in libs/dc_arm/src/arm64_decode.cpp and
// arm64_common.hpp.
//
// Register-id scheme (matches the arm64Arch() descriptor in arch.hpp):
//   architectural field number n (0..30) -> IR id n+1, so x0..x30 are ids
//   1..31; xzr = 32, sp = 33; v0..v31 = 0x4000..0x401F (isFp). Decoded
//   Insn fields keep the raw 5-bit architectural numbers (0..31); the
//   SP-vs-XZR meaning of field 31 is resolved by the Op + mode fields.

#include "dc/ir.hpp"
#include "dc/result.hpp"
#include "dc/riscv.hpp"   // LiftedInsn

#include <cstdint>
#include <string>

namespace dc {
namespace arm64 {

// Decoded instruction operation. One enumerator per supported encoding
// family; sub-variants (mnemonic, operand order, addressing mode,
// sign/zero extension) are carried in the Insn fields documented below.
enum class Op : uint16_t {
    Invalid,

    // ---- Data-processing immediate ----
    Adr, Adrp,                 // PC-relative address
    AddSubImm,                 // add/sub/adds/subs (immediate)
    LogicalImm,                // and/orr/eor/ands (bitmask immediate)
    MoveWide,                  // movn/movz/movk
    Bitfield,                  // sbfm/bfm/ubfm (incl. lsl/lsr/asr/ubfx/... aliases)
    Extract,                   // extr (incl. ror alias)

    // ---- Branches, exception, system ----
    B, Bl, BCond,              // unconditional / conditional branches
    Cbz, Cbnz, Tbz, Tbnz,      // compare/test-and-branch
    Br, Blr, Ret,              // register branches (br/blr/ret)
    Svc, Hvc, Smc, Brk, Hlt, Dcps,   // exception generation
    Msr, Mrs,                  // system-register move
    Hint,                      // nop/yield/wfe/wfi/sev/sevl/hint #n
    Dmb, Dsb, Isb, Clrex,      // barriers
    DaifSet, DaifClr,          // daif set/clr (msr immediate)
    Eret, Drps,                // exception return

    // ---- Loads and stores ----
    // Scalar load/store in every supported addressing mode (insn.mode).
    // isLoad picks load vs store; `opc`/`size`/`signExt`/`is64` select the
    // exact mnemonic (ldr/ldrb/.../str/strb/strh/prfm). rt2 unused.
    LoadStore,
    // Load/store pair (stp/ldp/stnp/ldnp/ldpsw); second register in rt2.
    LoadStorePair,

    // ---- Data-processing register ----
    AddSubShift,               // add/sub/adds/subs (shifted register)
    AddSubExt,                 // add/sub/adds/subs (extended register)
    AddSubCarry,               // adc/adcs/sbc/sbcs
    LogicalShift,              // and/bic/orr/orn/eor/eon/ands/bics (shifted)
    CondSelect,                // csel/csinc/csinv/csneg
    CondCompare,               // ccmn/ccmp (register and immediate)
    DataProc2Src,              // udiv/sdiv/lsl/lsr/asr/ror (register) + crc32*
    DataProc1Src,              // rbit/rev/rev16/rev32/clz/cls
    MulDiv,                    // mul/madd/msub/mneg
    MulWide,                   // smull/umull/smaddl/umaddl/smsubl/umsubl/
                              // smnegl/umnegl (32x32->64 into Xd)
    MulHi,                     // smulh/umulh (64x64 -> high 64; invert=unsigned)

    // ---- Scalar floating-point / SIMD moves ----
    // The FP/SIMD data-processing group decodes ONLY scalar single/double
    // forms (ftype 0=S, 1=D); packed-vector (Q) and half-precision (H)
    // encodings stay rejected. v registers are FP-valued (double in the
    // emitter), matching the RV64 FP model — see arm64_lift.cpp.
    FpCvt,                     // int<->fp conversions + fmov (general) bit moves
                              // + fixed-point fcvtzs/fcvtzu/scvtf/ucvtf
                              // (imm2 = fbits, 1..64; 0 = integer form)
    FpMoveImm,                 // fmov s/d, #imm (VFPExpandImm decoded to bits)
    FpArith,                   // scalar 2-src: fmul/fdiv/fadd/fsub/fmax/fmin
    FpUnary,                   // scalar misc: fmov(reg)/fneg/fabs/fsqrt/fcvt
                              // + fjcvtzs (opc 6) + frint* (opc 7..17)
    FpFma,                     // scalar 3-src: fmadd/fmsub/fnmsub/fnmadd
                              // (aux = fmaOp 0..3, rt2 = addend Ra)
    FpCmp,                     // fcmp/fcmpe -> NZCV
    FpCondCmp,                 // fccmp/fccmpe -> NZCV
    FpCondSel,                 // fcsel

    // ---- Advanced SIMD (packed vector) ----
    // All vector ops set isFp (v registers) and is64 = Q (128-bit when
    // set, 64-bit when clear). `size` carries the element-size code
    // (0=B,1=H,2=S,3=D -> esize = 8<<size). `invert` carries the U/op
    // bit. `opc` is the group sub-opcode; `imm`/`imm2`/`aux`/`mode` carry
    // group-specific immediates (see arm64_decode.cpp per-Op comments).
    // Vector registers are modeled as 128-bit bit-pattern values
    // (Extract/Concat lanes, x86 SIMD model); scalar FP ops view the
    // low 32/64 bits as float/double.
    VecThreeSame,               // 01110 b21=1 b10=1: 3-register vector ops
    VecMisc,                    // 01110 b21=1 b10=0: 2-reg misc, across
                              // lanes, long/narrow (widen/narrow) ops
    VecPermute,                 // 01110 b21=0: tbl/tbx/uzp/trn/zip/ext/
                              // dup/ins/mov/umov/smov
    VecShiftImm,                // 01111 imm8>=8: shift-by-immediate
    VecModImm,                  // 01111 imm8<8: movi/mvni/orr/bic/fmov-imm
    VecIndexed,                 // 01111 bit10=0: vector x indexed element
    VecLdst,                    // 001100/001101: SIMD structure ldst

    // ---- Exclusive / atomic load-store ----
    Exclusive,                 // ldxr/stxr/ldaxr/stlxr/ldxp/stxp/ldaxp/stlxp/
                              // ldar/ldlar/stlr/stllr (aux = kind)
    Cas,                       // cas/casl/casa/casal b/h/w/x variants
    Atomic,                    // LSE RMW: ldadd/ldclr/ldeor/ldset/ldsmax/
                              // ldsmin/ldumax/ldumin/swp + A/R orderings

    // ---- Memory Tagging Extension ----------------------------------------
    // Recognized MTE instructions. Allocation-tag memory/state is outside
    // the IR. LDG/IRG therefore preserve only the exact underlying address
    // bits (tag bits are metadata), tag-only stores are silent, and zeroing
    // tag stores still emit their exact data-zeroing stores. aux:
    //   1=ldg, 2=stg, 3=stzg, 4=st2g, 5=stz2g, 6=irg, 7=gmi
    Mte,

    // ---- FEAT_MOPS memory copy/set ----------------------------------------
    // Hardware memory copy/set stage instructions. Their per-stage memory
    // progress is implementation-defined, so lifting is conservative and
    // explicitly opaque while preserving the register-writeback boundary.
    // aux: 1=cpyp 2=cpym 3=cpye, 4=cpyfp 5=cpyfm 6=cpyfe,
    //      7=setp 8=setm 9=sete.
    Mops,

    // ---- Advanced SIMD scalar forms ---------------------------------------
    // Scalar-only AdvSIMD operations outside the packed-vector groups.
    // aux: 1=addp d,Vn.2d, 2=cmge d,d,#0.
    VecScalar,

    // ---- Scalable-vector / SME boundary ----------------------------------
    // Recognized SVE/SME instructions whose exact result depends on the
    // implementation-selected scalable vector length (or on unmodeled
    // predicate state). They decode so the containing CFG is preserved, but
    // lifting is explicitly opaque. aux: 1=cnt[bhwd], 2=addsvl,
    // 3=mov z.<elem>,w, 4=ptrue, 5=ld1b, 6=st1b, 7=whilelo,
    // 8=str za. For ld1b/st1b, mode 0 is scalar+immediate and mode 1 is
    // scalar+scalar.
    Sve,
};

// Scalar load/store addressing modes (Insn::mode).
enum class AddrMode : uint8_t {
    UImm,        // unsigned scaled immediate: [xn, #imm]
    Unscaled,    // unscaled signed imm9: ldur/stur/prfum
    PostIndex,   // post-index writeback: [xn], #imm
    PreIndex,    // pre-index writeback: [xn, #imm]!
    Unpriv,      // unprivileged: ldtr/sttr
    RegOff,      // register offset: [xn, xm{, extend #amt}]
    Literal,     // PC-relative literal: ldr/ldrsw/prfm label
};

// Load/store pair addressing modes (Insn::mode).
enum class PairMode : uint8_t {
    NoAlloc,     // stnp/ldnp (non-temporal pair)
    PostIndex,   // [xn], #imm
    Offset,      // [xn, #imm]  (signed scaled offset)
    PreIndex,    // [xn, #imm]!
};

struct Insn {
    Addr pc = 0;
    uint32_t word = 0;         // the complete 32-bit encoding
    Op op = Op::Invalid;

    // Operand size: true = 64-bit (sf=1 / X registers), false = 32-bit.
    bool is64 = false;

    // Register fields, raw architectural numbers 0..31. Which of field 31
    // means XZR vs SP is fixed by the Op (see decode comments); the
    // formatter/lifter resolve it via regField()/spField() helpers.
    uint32_t rd = 0;           // Rt / Rd (destination, or first source)
    uint32_t rn = 0;           // Rn (base / first source)
    uint32_t rm = 0;           // Rm (third operand); unused where absent
    uint32_t rt2 = 0;          // pair: second register; else unused

    uint32_t cond = 0;         // condition code 0..15 (b.cond/csel/ccmp)

    // Primary immediate, already decoded to a useful unit:
    //   Adr/Adrp/B/Bl/BCond/Cbz/Cbnz/Tbz/Tbnz : signed byte offset
    //   Bitfield: immr (lsb); Extract: lsb; MoveWide: imm16 value
    //   AddSubImm: imm12 * (1<<shift); LogicalImm: raw N:imms:immr packed?
    //   (see per-op comments in arm64_decode.cpp)
    //   LoadStore/Pair: byte offset (scaled); RegOff: not used (ext fields)
    //   CondCompare: nzcv (low 4 bits); Hint/exception: imm16/hint number
    //   Msr/Mrs: packed sysreg fields in aux; Daif: mask
    int64_t imm = 0;
    // Secondary immediate where an op needs two (Bitfield imms, CondCompare
    // register-vs-immediate flag lives in `isImm`, extended-reg imm3).
    int64_t imm2 = 0;

    // ---- semantic fields ----
    uint8_t opc = 0;           // raw opc/sub-opcode (logical, movw, pair, bitfield)
    uint8_t size = 0;          // load/store access size code 0..3 (B,H,W,X)
    uint8_t mode = 0;          // AddrMode or PairMode value
    uint8_t shiftType = 0;     // 0=lsl 1=lsr 2=asr 3=ror (DP shifts)
    uint8_t shiftAmt = 0;      // 0..63
    uint8_t extType = 0;       // extend type 0..7 (extended reg / reg offset)
    uint8_t extAmt = 0;        // extend/shift amount 0..4 (or access-size log2)
    uint8_t aux = 0;           // packed extras (N flag, S flag, op2, sysreg...)

    bool isLoad = false;       // LoadStore / LoadStorePair direction
    bool isPair = false;       // LoadStorePair marker
    bool isFp = false;         // FP/SIMD load/store or FP data-processing:
                             // register fields index v0..v31 (0x4000+),
                             // `size` = log2 access bytes for ldst, and
                             // `invert` carries the FP type (0=S, 1=D).
    bool signExt = false;      // sign-extending load / signed pair data
    bool setFlags = false;     // S-bit op (adds/subs/ands/logical N)
    bool isSub = false;        // subtract variant (op=1)
    bool invert = false;       // N=1 logical (bic/orn/eon/bics) / movn-style
    bool isImm = false;        // CondCompare immediate form
};

// Decode ONE A64 instruction. `word` is the 32-bit instruction; `pc` its
// address. Fills `out` on success. Result::error describes reserved or
// unsupported encodings (FP/SIMD, unallocated, FEAT_* beyond the subset).
Result<void> decodeInsn(Addr pc, uint32_t word, Insn& out);

// Disassembly text in ARM ARM convention: lowercase mnemonic, operands in
// assembly order, `#` immediates, `[xn, #imm]` memory operands, aliases
// preferred where the ARM ARM defines them (mov/neg/mvn/lsl/lsr/asr/ubfx/
// sbfx/sxt*/bfi/bfxil/ret/mov bitmask...).
std::string disasmText(const Insn& insn);

// Lift to IR v2. See arm64_lift.cpp for coverage.
LiftedInsn liftInsn(const Insn& insn);

// Register helpers: map a decoded 5-bit field to an IR register id given
// whether the field's 31 means SP (true) or XZR (false). n < 31 -> id n+1.
inline uint32_t regId(uint32_t n, bool sp) {
    if (n == 31) return sp ? 33u : 32u;
    return n + 1u;
}
// IR id of architectural register field n as XZR-context (data processing).
inline uint32_t xreg(uint32_t n) { return regId(n, false); }
// IR id of architectural register field n as SP-context (load/store base,
// pair base, sp-rel operands).
inline uint32_t spReg(uint32_t n) { return regId(n, true); }

}  // namespace arm64
}  // namespace dc
