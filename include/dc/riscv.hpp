#pragma once

#include "dc/ir.hpp"
#include "dc/result.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace dc {

enum class InsnId {
    Invalid,
    Lui, Auipc,
    Jal, Jalr,
    Beq, Bne, Blt, Bge, Bltu, Bgeu,
    Lb, Lh, Lw, Lbu, Lhu,
    Sb, Sh, Sw,
    Addi, Slti, Sltiu, Xori, Ori, Andi, Slli, Srli, Srai,
    Add, Sub, Sll, Slt, Sltu, Xor, Srl, Sra, Or, And,
    Mul, Mulh, Mulhsu, Mulhu, Div, Divu, Rem, Remu,
    // Zbb basic bitmanipulation. ClzW/CtzW/CPopW are the RV64-only word
    // forms (OP-IMM-32 space): they count in the low 32 bits of rs1.
    Andn, Orn, Xnor, Clz, Ctz, CPop, Max, Maxu, Min, Minu,
    ClzW, CtzW, CPopW,
    SextB, SextH, ZextH, Rol, Ror, Rori, Orcb, Rev8,
    // Zba address generation
    Sh1Add, Sh2Add, Sh3Add, AddUw, SlliUw, Sh1AddUw, Sh2AddUw, Sh3AddUw,
    // Zbs single-bit operations
    Bclr, Bclri, Bext, Bexti, Binv, Binvi, Bset, Bseti,
    // Zbkb (RV32 subset) plus the Zbkx/Zbp crossbar permutations
    // xperm.n/b/h, which share the funct7 = 0x14 row with Zbs bset.
    Pack, Packh, Brev8, Zip, Unzip, XpermN, XpermB, XpermH,
    // Zbc carry-less multiply: OP major, funct7 = 0x05 row shared with the
    // Zbb min/max funct3 4-7 encodings. funct3 1/2/3 = clmul/clmulr/clmulh
    // (funct3 0 stays reserved).
    Clmul, ClmulR, ClmulH,
    // Zicond conditional zero (OP major, funct7 = 0x07, funct3 = 5/7).
    // rs1 is the value operand, rs2 the condition: czero.eqz writes 0 when
    // rs2 == 0 (else copies rs1); czero.nez mirrors it for rs2 != 0.
    CzeroEqz, CzeroNez,
    // RV32F/RV32D floating-point. FpArith covers the whole OP-FP major
    // opcode (arithmetic, min/max, sign injection, compares, moves, class,
    // conversions); the exact operation is recovered from funct7/funct3/rs2
    // in liftInsn/disasmText. FpFma covers the four R4 fused ops, with the
    // variant in the opcode and precision in funct7[1:0].
    Flw, Fld, Fsw, Fsd,
    FpArith, FpFma,
    // RV32A atomics (opcode 0x2F, funct3 == 2 = .w). Like FpArith, one id
    // covers the whole space: lr.w/sc.w and all nine amo*.w operations are
    // distinguished by funct5 (funct7 >> 2) in disasmText/liftInsn. On
    // RV64 the .d encodings (funct3 == 3) share this id; the cell width
    // is recovered from funct3 at lift time.
    Atomic,
    Fence, Ecall, Ebreak,
    // Privileged SYSTEM (opcode 0x73, funct3 == 0) and MISC-MEM
    // (opcode 0x0F, funct3 == 1) forms: trap returns, wait-for-
    // interrupt, the supervisor TLB fence, and fence.i. They carry no
    // lifted register semantics worth modeling — liftInsn renders them
    // as marker statements (see kSc* pseudo syscall numbers in ir.hpp).
    Mret, Sret, Uret, Wfi, SfenceVma, FenceI,
    // Zicsr CSR access (csrrw/s/c + immediate forms). The operation is
    // selected by funct3 (1-3 register, 5-7 immediate); the CSR number is
    // in insn.imm.
    Csr,
    // ---- RV64-only instruction ids (appended; the RV32 decoder can never
    // produce them). Everything else RV64 shares with RV32 reuses the ids
    // above: the mnemonic/encoding is identical and any width-dependent
    // semantics (64-bit mul/div/rem/mulh, sext32 loads, .uw forms, 6-bit
    // shifts, orc.b/rev8/clz widths) are resolved by the arch-aware
    // lifter, not by the id. `insn.imm` on RV64 shift/bitmanip-immediate
    // forms holds the raw 6-bit shamt (0..63), not a sign-extended imm12.
    Ld, Lwu, Sd,          // 64-bit load / lwu / 64-bit store
    Addiw,                // OP-IMM-32 addiw (sext32 of low-32 add)
    Slliw, Srliw, Sraiw,           // OP-IMM-32 word shifts
    Addw, Subw, Sllw, Srlw, Sraw,   // OP-32 word ops
    Mulw, Divw, Divuw, Remw, Remuw, // OP-32 M-extension word ops
    // RVV vector major opcode (0x57). The decompiler does not model the
    // vector register file or variable-length memory operations; decoding
    // these as a distinct opaque instruction preserves the scalar CFG
    // instead of terminating the enclosing function at the first vector insn.
    Vector,
    // Valid architecture encoding whose exact semantics are not yet modeled
    // by the IR. The lifter keeps an opaque side effect and makes any scalar
    // destination opaque, preserving CFG shape without inventing semantics.
    Unsupported,
};

struct Insn {
    Addr pc = 0;
    uint32_t word = 0;
    InsnId id = InsnId::Invalid;
    uint32_t rd = 0;
    uint32_t rs1 = 0;
    uint32_t rs2 = 0;
    uint32_t funct3 = 0;
    uint32_t funct7 = 0;
    int32_t imm = 0;
    uint32_t length = 4;  // 2 for compressed (RVC), 4 otherwise
};

const char* insnName(InsnId id);
// Decode one instruction word (expanding RVC halfwords in place via
// out.length). Result::error describes undecodable/reserved encodings.
Result<void> decodeInsn(Addr pc, uint32_t word, Insn& out);
// Expands an RV32C halfword to its 32-bit equivalent instruction word.
Result<void> expandRvc(Addr pc, uint16_t hw, uint32_t& out);
std::string disasmText(const Insn& insn);

struct LiftedInsn {
    std::vector<Stmt> stmts;
    Terminator term;
};

LiftedInsn liftInsn(const Insn& insn);

// ---------------------------------------------------------------------------
// RV64 decoder/lifter (dc_arch backend). Same Insn/InsnId carrier types —
// RV64-only encodings use the appended InsnId values above; shared ids mean
// "same encoding", with 64-bit semantics resolved by liftInsnRv64.
// decodeInsnRv64/expandRvcRv64 mirror decodeInsn/expandRvc but implement
// the RV64C quadrant map and the RV64 opcode differences documented in
// libs/dc_arch/src/rv64_decode.cpp. disasmTextRv64 prints RV64 operand
// forms (6-bit shift amounts, ld/sd/lwu, W-suffix mnemonics).
// ---------------------------------------------------------------------------
Result<void> decodeInsnRv64(Addr pc, uint32_t word, Insn& out);
Result<void> expandRvcRv64(Addr pc, uint16_t hw, uint32_t& out);
std::string disasmTextRv64(const Insn& insn);
LiftedInsn liftInsnRv64(const Insn& insn);

}  // namespace dc
