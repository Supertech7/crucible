// RV64 assembler unit tests (dc_arch): every emitted word is decoded
// back through decodeInsnRv64 and checked field-for-field, li expansion
// is verified by simulating the emitted sequence, and the rejection
// paths (FP, XLEN bitmanip, reserved compressed slots,
// out-of-range immediates) must fail cleanly. Built as its own
// executable (dc_rv64_asm_tests) like dc_arch_tests.
//
// Field-alias note (same convention as arch_backend_tests.cpp): on
// I/S-type encodings the unused register fields alias immediate bits —
// insn.rs2 == imm[4:0] for I-type, insn.rd == imm[4:0] for S-type — so
// the expected rs2/rd values below are the raw extracted fields, not the
// architectural operands. U/J-type checks use checkInsnLight because
// their immediate bits alias rs1/rs2 non-locally.

#include "dc/arch_backend.hpp"
#include "dc/rv64_asm.hpp"
#include "dc/riscv.hpp"

#include <cstdint>
#include <cstdio>
#include <span>
#include <string>
#include <vector>

namespace {

int failures = 0;

#define CHECK(condition, ...)                                                          \
    do {                                                                          \
        if (!(condition)) {                                                       \
            std::fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__,           \
                         __LINE__, #condition);                                   \
            ++failures;                                                           \
        }                                                                         \
    } while (false)

using dc::Addr;
using dc::Insn;
using dc::InsnId;

uint32_t loadWord(const std::vector<uint8_t>& bytes) {
    uint32_t word = 0;
    for (size_t i = 0; i < bytes.size() && i < 4; ++i)
        word |= static_cast<uint32_t>(bytes[i]) << (8 * i);
    return word;
}

// Assembles `text` at `pc` (must succeed), requires exactly `wantLen`
// bytes, decodes the first instruction via decodeInsnRv64, and compares
// every decoded field. For compressed forms `word` is the 16-bit
// halfword (decodeInsnRv64 expands it in place).
void checkInsn(const char* text, Addr pc, InsnId wantId, uint32_t wantRd,
               uint32_t wantRs1, uint32_t wantRs2, int32_t wantImm,
               uint32_t wantLen) {
    auto bytes = dc::assembleInsnRv64(text, pc);
    if (!bytes.ok) {
        std::fprintf(stderr, "  assemble '%s' failed: %s\n", text,
                     bytes.error.c_str());
        ++failures;
        return;
    }
    CHECK(bytes->size() == wantLen);
    if (bytes->size() != wantLen) return;
    const uint32_t word = loadWord(*bytes);
    Insn insn;
    auto d = dc::decodeInsnRv64(pc, word, insn);
    if (!d.ok) {
        std::fprintf(stderr, "  decodeInsnRv64 of '%s' (word 0x%x) failed: "
                     "%s\n", text, word, d.error.c_str());
        ++failures;
        return;
    }
    CHECK(insn.id == wantId);
    CHECK(insn.rd == wantRd);
    CHECK(insn.rs1 == wantRs1);
    CHECK(insn.rs2 == wantRs2);
    CHECK(insn.imm == wantImm);
    CHECK(insn.length == wantLen);
    if (insn.id != wantId || insn.rd != wantRd || insn.rs1 != wantRs1 ||
        insn.rs2 != wantRs2 || insn.imm != wantImm ||
        insn.length != wantLen) {
        std::fprintf(stderr,
                     "  '%s': got id=%d rd=%u rs1=%u rs2=%u imm=%d len=%u\n",
                     text, static_cast<int>(insn.id), insn.rd, insn.rs1,
                     insn.rs2, insn.imm, insn.length);
    }
}

// Lighter variant for U/J-type instructions whose immediate bits alias
// the rs1/rs2 register fields: checks id, rd, imm, and length only.
void checkInsnLight(const char* text, Addr pc, InsnId wantId,
                    uint32_t wantRd, int32_t wantImm, uint32_t wantLen) {
    auto bytes = dc::assembleInsnRv64(text, pc);
    if (!bytes.ok) {
        std::fprintf(stderr, "  assemble '%s' failed: %s\n", text,
                     bytes.error.c_str());
        ++failures;
        return;
    }
    CHECK(bytes->size() == wantLen);
    if (bytes->size() != wantLen) return;
    const uint32_t word = loadWord(*bytes);
    Insn insn;
    auto d = dc::decodeInsnRv64(pc, word, insn);
    if (!d.ok) {
        std::fprintf(stderr, "  decodeInsnRv64 of '%s' failed: %s\n", text,
                     d.error.c_str());
        ++failures;
        return;
    }
    CHECK(insn.id == wantId);
    CHECK(insn.rd == wantRd);
    CHECK(insn.imm == wantImm);
    CHECK(insn.length == wantLen);
}

// Assembles `text` at `pc` and requires a clean failure.
void checkAsmError(const char* text, Addr pc) {
    auto bytes = dc::assembleInsnRv64(text, pc);
    if (bytes.ok) {
        std::fprintf(stderr, "  '%s' unexpectedly assembled (%zu bytes)\n",
                     text, bytes->size());
        ++failures;
        return;
    }
}

// Simulates a `li` expansion: decodes every emitted instruction through
// the backend and evaluates the tiny Addi/Lui/Addiw/Slli subset the
// expander emits, returning the final value of `rd`.
uint64_t simulateLi(const dc::IArchBackend& be,
                    const std::vector<uint8_t>& bytes, Addr pc,
                    uint32_t rd) {
    uint64_t regs[32] = {};
    size_t off = 0;
    Addr cur = pc;
    while (off < bytes.size()) {
        auto d = be.decode(
            std::span<const uint8_t>(bytes.data() + off, bytes.size() - off),
            cur);
        CHECK(d.ok);
        if (!d.ok) return 0;
        const Insn& i = d->insn;
        switch (i.id) {
            case InsnId::Addi:
                regs[i.rd] =
                    regs[i.rs1] +
                    static_cast<uint64_t>(static_cast<int64_t>(i.imm));
                break;
            case InsnId::Lui:
                // insn.imm is the sign-extended immU field: exactly the
                // 64-bit value LUI produces.
                regs[i.rd] = static_cast<uint64_t>(static_cast<int64_t>(i.imm));
                break;
            case InsnId::Addiw: {
                const uint64_t sum =
                    regs[i.rs1] +
                    static_cast<uint64_t>(static_cast<int64_t>(i.imm));
                regs[i.rd] = static_cast<uint64_t>(
                    static_cast<int64_t>(static_cast<int32_t>(
                        static_cast<uint32_t>(sum))));
                break;
            }
            case InsnId::Slli:
                regs[i.rd] = regs[i.rs1] << i.imm;
                break;
            default:
                std::fprintf(stderr,
                             "  li expansion emitted unexpected id %d\n",
                             static_cast<int>(i.id));
                ++failures;
                break;
        }
        off += d->bytes.size();
        cur += static_cast<Addr>(d->bytes.size());
    }
    return regs[rd];
}

// Assembles `li rd, value` (value formatted as hex) and checks the
// simulated result plus the emitted instruction count.
void checkLi(const dc::IArchBackend& be, const char* rdName, uint64_t want,
             size_t wantMinInsns, size_t wantMaxInsns) {
    char buf[40];
    std::snprintf(buf, sizeof(buf), "li %s, 0x%llx", rdName,
                  static_cast<unsigned long long>(want));
    const std::string text(buf);
    auto bytes = dc::assembleInsnRv64(text, 0x1000);
    if (!bytes.ok) {
        std::fprintf(stderr, "  assemble '%s' failed: %s\n", text.c_str(),
                     bytes.error.c_str());
        ++failures;
        return;
    }
    const size_t nInsns = bytes->size() / 4;
    CHECK(nInsns >= wantMinInsns && nInsns <= wantMaxInsns);
    const uint32_t rd = rdName[0] == 'a' && rdName[1] == '0' ? 10
                        : rdName[0] == 't'                        ? 5
                                                                  : 0;
    const uint64_t got = simulateLi(be, *bytes, 0x1000, rd);
    if (got != want) {
        std::fprintf(stderr,
                     "  li %s: simulated 0x%llx, want 0x%llx (%zu insns)\n",
                     text.c_str(), static_cast<unsigned long long>(got),
                     static_cast<unsigned long long>(want), nInsns);
        ++failures;
    }
}

}  // namespace

int main() {
    const dc::IArchBackend& be = dc::rv64Backend();
    CHECK(be.canAssemble());

    // ---------------- RV64I base forms (OP, real register fields) ------
    checkInsn("add a0, a1, a2", 0x1000, InsnId::Add, 10, 11, 12, 0, 4);
    checkInsn("sub a0, a1, a2", 0x1004, InsnId::Sub, 10, 11, 12, 0, 4);
    checkInsn("sll a0, a1, a2", 0x1008, InsnId::Sll, 10, 11, 12, 0, 4);
    checkInsn("slt a0, a1, a2", 0x100c, InsnId::Slt, 10, 11, 12, 0, 4);
    checkInsn("sltu a0, a1, a2", 0x1010, InsnId::Sltu, 10, 11, 12, 0, 4);
    checkInsn("xor a0, a1, a2", 0x1014, InsnId::Xor, 10, 11, 12, 0, 4);
    checkInsn("srl a0, a1, a2", 0x1018, InsnId::Srl, 10, 11, 12, 0, 4);
    checkInsn("sra a0, a1, a2", 0x101c, InsnId::Sra, 10, 11, 12, 0, 4);
    checkInsn("or a0, a1, a2", 0x1020, InsnId::Or, 10, 11, 12, 0, 4);
    checkInsn("and a0, a1, a2", 0x1024, InsnId::And, 10, 11, 12, 0, 4);

    // Register aliases: fp == s0 == x8, s1 == x9.
    checkInsn("add a0, fp, s1", 0x1028, InsnId::Add, 10, 8, 9, 0, 4);
    checkInsn("add x10, x11, x12", 0x102c, InsnId::Add, 10, 11, 12, 0, 4);

    // ---------------- RV64M ----------------
    checkInsn("mul a0, a1, a2", 0x1030, InsnId::Mul, 10, 11, 12, 0, 4);
    checkInsn("mulh a0, a1, a2", 0x1034, InsnId::Mulh, 10, 11, 12, 0, 4);
    checkInsn("mulhsu a0, a1, a2", 0x1038, InsnId::Mulhsu, 10, 11, 12, 0, 4);
    checkInsn("mulhu a0, a1, a2", 0x103c, InsnId::Mulhu, 10, 11, 12, 0, 4);
    checkInsn("div a0, a1, a2", 0x1040, InsnId::Div, 10, 11, 12, 0, 4);
    checkInsn("divu a0, a1, a2", 0x1044, InsnId::Divu, 10, 11, 12, 0, 4);
    checkInsn("rem a0, a1, a2", 0x1048, InsnId::Rem, 10, 11, 12, 0, 4);
    checkInsn("remu a0, a1, a2", 0x104c, InsnId::Remu, 10, 11, 12, 0, 4);

    // ---------------- OP-32 word ops + M word ops + Zba .uw ----------
    checkInsn("addw a0, a1, a2", 0x1050, InsnId::Addw, 10, 11, 12, 0, 4);
    checkInsn("subw a0, a1, a2", 0x1054, InsnId::Subw, 10, 11, 12, 0, 4);
    checkInsn("sllw a0, a1, a2", 0x1058, InsnId::Sllw, 10, 11, 12, 0, 4);
    checkInsn("srlw a0, a1, a2", 0x105c, InsnId::Srlw, 10, 11, 12, 0, 4);
    checkInsn("sraw a0, a1, a2", 0x1060, InsnId::Sraw, 10, 11, 12, 0, 4);
    checkInsn("mulw a0, a1, a2", 0x1064, InsnId::Mulw, 10, 11, 12, 0, 4);
    checkInsn("divw a0, a1, a2", 0x1068, InsnId::Divw, 10, 11, 12, 0, 4);
    checkInsn("divuw a0, a1, a2", 0x106c, InsnId::Divuw, 10, 11, 12, 0, 4);
    checkInsn("remw a0, a1, a2", 0x1070, InsnId::Remw, 10, 11, 12, 0, 4);
    checkInsn("remuw a0, a1, a2", 0x1074, InsnId::Remuw, 10, 11, 12, 0, 4);
    checkInsn("add.uw a0, a1, a2", 0x1078, InsnId::AddUw, 10, 11, 12, 0, 4);
    checkInsn("sh1add.uw a0, a1, a2", 0x107c, InsnId::Sh1AddUw, 10, 11, 12, 0, 4);
    checkInsn("sh2add.uw a0, a1, a2", 0x1080, InsnId::Sh2AddUw, 10, 11, 12, 0, 4);
    checkInsn("sh3add.uw a0, a1, a2", 0x1084, InsnId::Sh3AddUw, 10, 11, 12, 0, 4);

    // ---------------- Zba/Zbb/Zbs/Zicond register forms ----------------
    checkInsn("sh1add a0, a1, a2", 0x1088, InsnId::Sh1Add, 10, 11, 12, 0, 4);
    checkInsn("sh2add a0, a1, a2", 0x108c, InsnId::Sh2Add, 10, 11, 12, 0, 4);
    checkInsn("sh3add a0, a1, a2", 0x1090, InsnId::Sh3Add, 10, 11, 12, 0, 4);
    checkInsn("andn a0, a1, a2", 0x1094, InsnId::Andn, 10, 11, 12, 0, 4);
    checkInsn("orn a0, a1, a2", 0x1098, InsnId::Orn, 10, 11, 12, 0, 4);
    checkInsn("xnor a0, a1, a2", 0x109c, InsnId::Xnor, 10, 11, 12, 0, 4);
    checkInsn("min a0, a1, a2", 0x10a0, InsnId::Min, 10, 11, 12, 0, 4);
    checkInsn("minu a0, a1, a2", 0x10a4, InsnId::Minu, 10, 11, 12, 0, 4);
    checkInsn("max a0, a1, a2", 0x10a8, InsnId::Max, 10, 11, 12, 0, 4);
    checkInsn("maxu a0, a1, a2", 0x10ac, InsnId::Maxu, 10, 11, 12, 0, 4);
    checkInsn("rol a0, a1, a2", 0x10b0, InsnId::Rol, 10, 11, 12, 0, 4);
    checkInsn("ror a0, a1, a2", 0x10b4, InsnId::Ror, 10, 11, 12, 0, 4);
    checkInsn("bclr a0, a1, a2", 0x10b8, InsnId::Bclr, 10, 11, 12, 0, 4);
    checkInsn("bext a0, a1, a2", 0x10bc, InsnId::Bext, 10, 11, 12, 0, 4);
    checkInsn("binv a0, a1, a2", 0x10c0, InsnId::Binv, 10, 11, 12, 0, 4);
    checkInsn("bset a0, a1, a2", 0x10c4, InsnId::Bset, 10, 11, 12, 0, 4);
    checkInsn("czero.eqz a0, a1, a2", 0x10c8, InsnId::CzeroEqz, 10, 11, 12, 0, 4);
    checkInsn("czero.nez a0, a1, a2", 0x10cc, InsnId::CzeroNez, 10, 11, 12, 0, 4);
    // zext.h: 2-operand form, rs2 field is reserved-zero.
    checkInsn("zext.h a0, a1", 0x10d0, InsnId::ZextH, 10, 11, 0, 0, 4);

    // ---------------- OP-IMM (rs2 aliases imm[4:0]) --------------------
    checkInsn("addi a0, a1, -5", 0x10d4, InsnId::Addi, 10, 11, 27, -5, 4);
    checkInsn("slti a0, a1, 7", 0x10d8, InsnId::Slti, 10, 11, 7, 7, 4);
    checkInsn("sltiu a0, a1, 7", 0x10dc, InsnId::Sltiu, 10, 11, 7, 7, 4);
    checkInsn("xori a0, a1, -1", 0x10e0, InsnId::Xori, 10, 11, 31, -1, 4);
    checkInsn("ori a0, a1, 3", 0x10e4, InsnId::Ori, 10, 11, 3, 3, 4);
    checkInsn("andi a0, a1, -16", 0x10e8, InsnId::Andi, 10, 11, 16, -16, 4);

    // imm12 boundaries.
    checkInsn("addi a0, a1, 2047", 0x10ec, InsnId::Addi, 10, 11, 31, 2047, 4);
    checkInsn("addi a0, a1, -2048", 0x10f0, InsnId::Addi, 10, 11, 0, -2048, 4);
    checkAsmError("addi a0, a1, 2048", 0x10f4);
    checkAsmError("addi a0, a1, -2049", 0x10f4);

    // 6-bit shamt boundaries (RV64: bit25 is shamt[5]); rs2 aliases
    // shamt[4:0].
    checkInsn("slli a0, a1, 0", 0x10f4, InsnId::Slli, 10, 11, 0, 0, 4);
    checkInsn("slli a0, a1, 63", 0x10f8, InsnId::Slli, 10, 11, 31, 63, 4);
    checkInsn("srli a0, a1, 32", 0x10fc, InsnId::Srli, 10, 11, 0, 32, 4);
    checkInsn("srli a0, a1, 63", 0x1100, InsnId::Srli, 10, 11, 31, 63, 4);
    checkInsn("srai a0, a1, 0", 0x1104, InsnId::Srai, 10, 11, 0, 0, 4);
    checkInsn("srai a0, a1, 63", 0x1108, InsnId::Srai, 10, 11, 31, 63, 4);
    checkAsmError("slli a0, a1, 64", 0x110c);

    // OP-IMM-32.
    checkInsn("addiw a0, a1, -1", 0x1110, InsnId::Addiw, 10, 11, 31, -1, 4);
    checkInsn("sext.w a0, a1", 0x1114, InsnId::Addiw, 10, 11, 0, 0, 4);
    checkInsn("zext.w a0, a1", 0x1118, InsnId::AddUw, 10, 11, 0, 0, 4);
    checkInsn("slli.uw a0, a1, 20", 0x111c, InsnId::SlliUw, 10, 11, 20, 20, 4);
    checkInsn("slli.uw a0, a1, 63", 0x1120, InsnId::SlliUw, 10, 11, 31, 63, 4);
    checkInsn("slliw a0, a1, 5", 0x1124, InsnId::Slliw, 10, 11, 5, 5, 4);
    checkInsn("srliw a0, a1, 5", 0x1128, InsnId::Srliw, 10, 11, 5, 5, 4);
    checkInsn("sraiw a0, a1, 5", 0x112c, InsnId::Sraiw, 10, 11, 5, 5, 4);
    checkInsn("slliw a0, a1, 31", 0x1130, InsnId::Slliw, 10, 11, 31, 31, 4);
    checkAsmError("slliw a0, a1, 32", 0x1134);

    // Zbb/Zbs immediate forms (imm = shamt or the decoded immI).
    checkInsn("clz a0, a1", 0x1128, InsnId::Clz, 10, 11, 0, 0x600, 4);
    checkInsn("ctz a0, a1", 0x112c, InsnId::Ctz, 10, 11, 1, 0x601, 4);
    checkInsn("cpop a0, a1", 0x1130, InsnId::CPop, 10, 11, 2, 0x602, 4);
    // Zbb word forms: same imm selector space under OP-IMM-32 (0x1b),
    // and insn.imm keeps the raw selector like the OP-IMM row does.
    checkInsn("clzw a0, a1", 0x1128, InsnId::ClzW, 10, 11, 0, 0x600, 4);
    checkInsn("ctzw a0, a1", 0x112c, InsnId::CtzW, 10, 11, 1, 0x601, 4);
    checkInsn("cpopw a0, a1", 0x1130, InsnId::CPopW, 10, 11, 2, 0x602, 4);
    {
        // Round-trip field pin: clzw must land in opcode 0x1b, not 0x13.
        auto b = dc::assembleInsnRv64("clzw a0, a1", 0x1128);
        CHECK(b.ok);
        if (b.ok) {
            Insn in;
            CHECK(dc::decodeInsnRv64(0x1128, loadWord(*b), in).ok);
            CHECK((loadWord(*b) & 0x7f) == 0x1b);
            CHECK(in.id == InsnId::ClzW);
        }
    }
    checkInsn("sext.b a0, a1", 0x1134, InsnId::SextB, 10, 11, 4, 0x604, 4);
    checkInsn("sext.h a0, a1", 0x1138, InsnId::SextH, 10, 11, 5, 0x605, 4);
    checkInsn("orc.b a0, a1", 0x113c, InsnId::Orcb, 10, 11, 7, 0x287, 4);
    checkInsn("rev8 a0, a1", 0x1140, InsnId::Rev8, 10, 11, 24, 0x698, 4);
    checkInsn("bclri a0, a1, 5", 0x1144, InsnId::Bclri, 10, 11, 5, 5, 4);
    checkInsn("binvi a0, a1, 63", 0x1148, InsnId::Binvi, 10, 11, 31, 63, 4);
    checkInsn("bseti a0, a1, 0", 0x114c, InsnId::Bseti, 10, 11, 0, 0, 4);
    checkInsn("bexti a0, a1, 32", 0x1150, InsnId::Bexti, 10, 11, 0, 32, 4);
    checkInsn("rori a0, a1, 63", 0x1154, InsnId::Rori, 10, 11, 31, 63, 4);

    // ---------------- U-type / jumps / branches -----------------------
    checkInsnLight("lui a0, 0x12345", 0x1158, InsnId::Lui, 10,
                   0x12345000, 4);
    // Already-shifted form encodes the same word.
    {
        auto a = dc::assembleInsnRv64("lui a0, 0x12345", 0x1158);
        auto b = dc::assembleInsnRv64("lui a0, 0x12345000", 0x1158);
        CHECK(a.ok && b.ok && *a == *b);
    }
    checkInsnLight("auipc a0, 1", 0x115c, InsnId::Auipc, 10, 0x1000, 4);
    // jal takes an ABSOLUTE target: imm = target - pc.
    checkInsnLight("jal ra, 0x2000", 0x1000, InsnId::Jal, 1, 0x1000, 4);
    checkInsnLight("jal a0, 0x2004", 0x1000, InsnId::Jal, 10, 0x1004, 4);
    checkInsnLight("j 0x1008", 0x1000, InsnId::Jal, 0, 8, 4);
    // jalr/jr/ret are I-type: rs1 is real, rs2 aliases imm[4:0].
    checkInsn("jalr a0, 8(a1)", 0x1160, InsnId::Jalr, 10, 11, 8, 8, 4);
    checkInsn("jr a0", 0x1164, InsnId::Jalr, 0, 10, 0, 0, 4);
    checkInsn("ret", 0x1168, InsnId::Jalr, 0, 1, 0, 0, 4);
    // Branches: rs1/rs2 are real fields, imm = target - pc. B-type rd
    // aliases {imm[4:1], imm[11]} = ((imm>>1)&0xf)<<1 | ((imm>>11)&1):
    // +16 -> 16, +8 -> 8, +4 -> 4, -4 -> 29.
    checkInsn("beq a0, a1, 0x1010", 0x1000, InsnId::Beq, 16, 10, 11, 0x10, 4);
    checkInsn("bne a0, a1, 0x1010", 0x1000, InsnId::Bne, 16, 10, 11, 0x10, 4);
    checkInsn("blt a0, a1, 0x1004", 0x1000, InsnId::Blt, 4, 10, 11, 4, 4);
    checkInsn("bge a0, a1, 0x0ffc", 0x1000, InsnId::Bge, 29, 10, 11, -4, 4);
    checkInsn("bltu a0, a1, 0x1010", 0x1000, InsnId::Bltu, 16, 10, 11, 0x10, 4);
    checkInsn("bgeu a0, a1, 0x1010", 0x1000, InsnId::Bgeu, 16, 10, 11, 0x10, 4);
    checkAsmError("beq a0, a1, 0x2000", 0x1000);  // out of B range
    checkAsmError("jal ra, 0x200000", 0x1000);    // out of J range

    // ---------------- loads / stores (I/S-type field aliasing) --------
    checkInsn("lb a0, -4(a1)", 0x116c, InsnId::Lb, 10, 11, 28, -4, 4);
    checkInsn("lh a0, 2(a1)", 0x1170, InsnId::Lh, 10, 11, 2, 2, 4);
    checkInsn("lw a0, 4(a1)", 0x1174, InsnId::Lw, 10, 11, 4, 4, 4);
    checkInsn("ld a0, 8(a1)", 0x1178, InsnId::Ld, 10, 11, 8, 8, 4);
    checkInsn("lbu a0, 1(a1)", 0x117c, InsnId::Lbu, 10, 11, 1, 1, 4);
    checkInsn("lhu a0, 2(a1)", 0x1180, InsnId::Lhu, 10, 11, 2, 2, 4);
    checkInsn("lwu a0, 4(a1)", 0x1184, InsnId::Lwu, 10, 11, 4, 4, 4);
    // S-type: rd field aliases imm[4:0]; rs2 is the stored register.
    checkInsn("sb a0, 0(a1)", 0x1188, InsnId::Sb, 0, 11, 10, 0, 4);
    checkInsn("sh a0, 2(a1)", 0x118c, InsnId::Sh, 2, 11, 10, 2, 4);
    checkInsn("sw a0, 4(a1)", 0x1190, InsnId::Sw, 4, 11, 10, 4, 4);
    checkInsn("sd a0, 8(a1)", 0x1194, InsnId::Sd, 8, 11, 10, 8, 4);
    // Bare register / (reg) memory forms mean imm = 0.
    checkInsn("ld a0, (a1)", 0x1198, InsnId::Ld, 10, 11, 0, 0, 4);
    checkInsn("ld a0, a1", 0x119c, InsnId::Ld, 10, 11, 0, 0, 4);

    // ---------------- RV64A .w atomics --------------------------------
    // lr.w: funct7 = 0x02 << 2 = 8, rs2 field zero, imm unused.
    checkInsn("lr.w a0, (a1)", 0x11a0, InsnId::Atomic, 10, 11, 0, 0, 4);
    {
        auto b = dc::assembleInsnRv64("lr.w a0, (a1)", 0x11a0);
        CHECK(b.ok);
        if (b.ok) {
            Insn in;
            CHECK(dc::decodeInsnRv64(0x11a0, loadWord(*b), in).ok);
            CHECK(in.funct7 == 8);
            CHECK(in.funct3 == 2);
        }
    }
    // sc.w: f5=3 -> funct7 = 12; rd=a0, rs2=a1(addend), rs1=a2(base).
    checkInsn("sc.w a0, a1, (a2)", 0x11a4, InsnId::Atomic, 10, 12, 11, 0, 4);
    {
        auto b = dc::assembleInsnRv64("sc.w a0, a1, (a2)", 0x11a4);
        CHECK(b.ok);
        if (b.ok) {
            Insn in;
            CHECK(dc::decodeInsnRv64(0x11a4, loadWord(*b), in).ok);
            CHECK(in.funct7 == 12);
        }
    }
    // amoadd.w.aqrl: f5=0, aq=rl=1 -> funct7 = 3.
    checkInsn("amoadd.w.aqrl a0, a1, (a2)", 0x11a8, InsnId::Atomic, 10,
              12, 11, 0, 4);
    {
        auto b = dc::assembleInsnRv64("amoadd.w.aqrl a0, a1, (a2)", 0x11a8);
        CHECK(b.ok);
        if (b.ok) {
            Insn in;
            CHECK(dc::decodeInsnRv64(0x11a8, loadWord(*b), in).ok);
            CHECK(in.funct7 == 3);
            CHECK(in.rs2 == 11);
            CHECK(in.rs1 == 12);
        }
    }
    // amoswap.w.rl: f5=1, rl -> funct7 = 5.
    {
        auto b = dc::assembleInsnRv64("amoswap.w.rl a0, a1, (a2)", 0x11ac);
        CHECK(b.ok);
        if (b.ok) {
            Insn in;
            CHECK(dc::decodeInsnRv64(0x11ac, loadWord(*b), in).ok);
            CHECK(in.funct7 == 5);
            CHECK(in.id == InsnId::Atomic);
        }
    }
    // .d atomics: same encoding space with funct3 == 3.
    checkInsn("amoadd.d a0, a1, (a2)", 0x11b0, InsnId::Atomic, 10, 12, 11,
              0, 4);
    {
        auto b = dc::assembleInsnRv64("amoadd.d a0, a1, (a2)", 0x11b0);
        CHECK(b.ok);
        if (b.ok) {
            Insn in;
            CHECK(dc::decodeInsnRv64(0x11b0, loadWord(*b), in).ok);
            CHECK(in.funct3 == 3);
            CHECK(in.funct7 == 0);
        }
    }
    {
        auto b = dc::assembleInsnRv64("lr.d a0, (a1)", 0x11b0);
        CHECK(b.ok);
        if (b.ok) {
            Insn in;
            CHECK(dc::decodeInsnRv64(0x11b0, loadWord(*b), in).ok);
            CHECK(in.funct3 == 3);
            CHECK(in.funct7 == 8);  // f5=2, aq=rl=0
            CHECK(in.rs2 == 0);
            CHECK(in.id == InsnId::Atomic);
        }
    }
    {
        // sc.d round-trips through the width-8 atomic path.
        auto b = dc::assembleInsnRv64("sc.d.aq a0, a1, (a2)", 0x11b0);
        CHECK(b.ok);
        if (b.ok) {
            Insn in;
            CHECK(dc::decodeInsnRv64(0x11b0, loadWord(*b), in).ok);
            CHECK(in.funct3 == 3);
            CHECK(in.funct7 == 0x0e);  // f5=3, aq=1
        }
    }
    checkAsmError("amoadd.w a0, a1, 4(a2)", 0x11b0);  // AMOs have no offset
    checkAsmError("amoadd.d a0, a1, 4(a2)", 0x11b0);  // same for .d forms

    // ---------------- Zicsr / system -----------------------------------
    checkInsn("csrrw a0, mstatus, a1", 0x11b4, InsnId::Csr, 10, 11, 0,
              0x300, 4);
    checkInsn("csrrs a0, cycle, a1", 0x11b8, InsnId::Csr, 10, 11, 0,
              0xc00, 4);
    checkInsn("csrrc a0, sstatus, a1", 0x11bc, InsnId::Csr, 10, 11, 0,
              0x100, 4);
    checkInsn("csrrwi a0, mstatus, 3", 0x11c0, InsnId::Csr, 10, 3, 0,
              0x300, 4);
    checkInsn("csrrsi a0, cycle, 5", 0x11c4, InsnId::Csr, 10, 5, 0,
              0xc00, 4);
    checkInsn("csrrci a0, sstatus, 1", 0x11c8, InsnId::Csr, 10, 1, 0,
              0x100, 4);
    {
        // CSR funct3 selects the operation.
        auto b = dc::assembleInsnRv64("csrrw a0, mstatus, a1", 0x11b4);
        CHECK(b.ok);
        if (b.ok) {
            Insn in;
            CHECK(dc::decodeInsnRv64(0x11b4, loadWord(*b), in).ok);
            CHECK(in.funct3 == 1);
        }
        auto b2 = dc::assembleInsnRv64("csrrsi a0, cycle, 5", 0x11c4);
        CHECK(b2.ok);
        if (b2.ok) {
            Insn in;
            CHECK(dc::decodeInsnRv64(0x11c4, loadWord(*b2), in).ok);
            CHECK(in.funct3 == 6);
            CHECK(in.rs1 == 5);
        }
    }
    checkInsn("ecall", 0x11cc, InsnId::Ecall, 0, 0, 0, 0, 4);
    // SYSTEM insns: rs2 aliases imm12[4:0] = funct12[4:0].
    checkInsn("ebreak", 0x11d0, InsnId::Ebreak, 0, 0, 1, 0, 4);
    checkInsn("mret", 0x11d4, InsnId::Mret, 0, 0, 2, 0, 4);
    checkInsn("sret", 0x11d8, InsnId::Sret, 0, 0, 2, 0, 4);
    checkInsn("uret", 0x11dc, InsnId::Uret, 0, 0, 2, 0, 4);
    checkInsn("wfi", 0x11e0, InsnId::Wfi, 0, 0, 5, 0, 4);
    checkInsn("fence.i", 0x11e4, InsnId::FenceI, 0, 0, 0, 0, 4);
    checkInsn("fence", 0x11e8, InsnId::Fence, 0, 0, 31, 0, 4);
    checkInsn("sfence.vma a0, a1", 0x11ec, InsnId::SfenceVma, 0, 10, 11, 0, 4);
    checkAsmError("csrrw a0, nosuchcsr, a1", 0x11f0);

    // ---------------- pseudoinstructions ------------------------------
    checkInsn("nop", 0x11f4, InsnId::Addi, 0, 0, 0, 0, 4);
    checkInsn("mv a0, a1", 0x11f8, InsnId::Addi, 10, 11, 0, 0, 4);
    checkInsn("neg a0, a1", 0x11fc, InsnId::Sub, 10, 0, 11, 0, 4);
    checkInsn("not a0, a1", 0x1200, InsnId::Xori, 10, 11, 31, -1, 4);
    checkInsn("seqz a0, a1", 0x1204, InsnId::Sltiu, 10, 11, 1, 1, 4);
    checkInsn("snez a0, a1", 0x1208, InsnId::Sltu, 10, 0, 11, 0, 4);
    checkInsn("sltz a0, a1", 0x120c, InsnId::Slt, 10, 11, 0, 0, 4);
    checkInsn("sgtz a0, a1", 0x1210, InsnId::Slt, 10, 0, 11, 0, 4);

    // ---------------- li expansion ------------------------------------
    // 1 insn: simm12 range (hex >= 2^63 that is -1 included).
    {
        auto b = dc::assembleInsnRv64("li a0, 5", 0x2000);
        CHECK(b.ok && b->size() == 4);
        auto b2 = dc::assembleInsnRv64("li a0, -2048", 0x2000);
        CHECK(b2.ok && b2->size() == 4);
        auto b3 = dc::assembleInsnRv64("li a0, 0xffffffffffffffff", 0x2000);
        CHECK(b3.ok && b3->size() == 4);  // -1 fits simm12
    }
    // 2 insns: sign-extended-32-bit values (lui+addiw).
    {
        auto b = dc::assembleInsnRv64("li a0, 2048", 0x2000);
        CHECK(b.ok && b->size() == 8);
        auto b2 = dc::assembleInsnRv64("li a0, -2049", 0x2000);
        CHECK(b2.ok && b2->size() == 8);
        auto b3 = dc::assembleInsnRv64("li a0, 0x12345678", 0x2000);
        CHECK(b3.ok && b3->size() == 8);
        auto b4 = dc::assembleInsnRv64("li a0, 0xffffffff80000001", 0x2000);
        CHECK(b4.ok && b4->size() == 8);
        // The 2-insn form really is lui+addiw.
        if (b3.ok) {
            Insn in;
            CHECK(dc::decodeInsnRv64(0x2000, loadWord(*b3), in).ok);
            CHECK(in.id == InsnId::Lui);
            const uint32_t w2 = static_cast<uint32_t>((*b3)[4]) |
                                (static_cast<uint32_t>((*b3)[5]) << 8) |
                                (static_cast<uint32_t>((*b3)[6]) << 16) |
                                (static_cast<uint32_t>((*b3)[7]) << 24);
            Insn in2;
            CHECK(dc::decodeInsnRv64(0x2004, w2, in2).ok);
            CHECK(in2.id == InsnId::Addiw);
        }
    }
    // Simulated value checks across the range classes.
    checkLi(be, "a0", 0, 1, 1);
    checkLi(be, "a0", 2047, 1, 1);
    checkLi(be, "a0", 0xfffffffffffff800ULL, 1, 1);   // -2048
    checkLi(be, "a0", 2048, 2, 2);
    checkLi(be, "a0", 0xfffffffffffff7ffULL, 2, 2);   // -2049
    checkLi(be, "a0", 0x12345678, 2, 2);
    checkLi(be, "a0", 0xffffffff80000000ULL, 2, 2);   // INT32_MIN
    checkLi(be, "a0", 0x7fffffff, 2, 2);
    checkLi(be, "a0", 0xffffffff, 3, 11);             // not sext32 -> Horner
    checkLi(be, "a0", 0x00000000fffff800ULL, 3, 11);  // not sext32 -> Horner
    checkLi(be, "a0", 0x123456789abcdef0ULL, 3, 11);
    checkLi(be, "a0", 0x8000000000000000ULL, 3, 11);  // INT64_MIN pattern
    checkLi(be, "a0", 0x7fffffffffffffffULL, 3, 11);
    checkLi(be, "a0", 0xdeadbeefcafebabeULL, 3, 11);
    // Decimal and negative forms.
    {
        auto b = dc::assembleInsnRv64("li a0, -1", 0x2000);
        CHECK(b.ok && b->size() == 4);
        auto b2 = dc::assembleInsnRv64("li t0, 4294967295", 0x2000);
        CHECK(b2.ok);
        if (b2.ok) CHECK(simulateLi(be, *b2, 0x2000, 5) == 0xffffffffULL);
        auto b3 = dc::assembleInsnRv64("li a0, -9223372036854775808", 0x2000);
        CHECK(b3.ok);
        if (b3.ok)
            CHECK(simulateLi(be, *b3, 0x2000, 10) == 0x8000000000000000ULL);
    }

    // ---------------- RV64C compressed forms ---------------------------
    checkInsn("c.nop", 0x3000, InsnId::Addi, 0, 0, 0, 0, 2);
    checkInsn("c.ebreak", 0x3002, InsnId::Ebreak, 0, 0, 1, 0, 2);
    // c.addi/c.li/c.addiw/c.addi16sp expand to I-type: rs2 aliases imm[4:0].
    checkInsn("c.addi a0, 1", 0x3004, InsnId::Addi, 10, 10, 1, 1, 2);
    checkInsn("c.addi a0, -32", 0x3006, InsnId::Addi, 10, 10, 0, -32, 2);
    checkInsn("c.li a1, -1", 0x3008, InsnId::Addi, 11, 0, 31, -1, 2);
    checkInsnLight("c.lui a0, 1", 0x300a, InsnId::Lui, 10, 0x1000, 2);
    checkInsn("c.addi16sp, -16", 0x300c, InsnId::Addi, 2, 2, 16, -16, 2);
    // c.addiw — RV64-only (the RV32 c.jal slot).
    checkInsn("c.addiw a0, 1", 0x300e, InsnId::Addiw, 10, 10, 1, 1, 2);
    checkInsn("c.addiw a0, -32", 0x3010, InsnId::Addiw, 10, 10, 0, -32, 2);
    checkInsn("c.addiw a0, 31", 0x3012, InsnId::Addiw, 10, 10, 31, 31, 2);
    checkInsn("c.addiw a0, 0", 0x3014, InsnId::Addiw, 10, 10, 0, 0, 2);  // sext.w form
    checkAsmError("c.addiw zero, 1", 0x3014);  // reserved: rd = x0
    checkAsmError("c.jal 0x3014", 0x3014);     // no c.jal on RV64
    // c.j pc-relative (range +-2046): target 0x17fe at pc 0x1000 -> +2046.
    checkInsnLight("c.j 0x17fe", 0x1000, InsnId::Jal, 0, 0x7fe, 2);
    checkAsmError("c.j 0x2000", 0x1000);   // offset 0x1000 > C.J range
    // beqz/bnez aliases (expand to B-type with rs2 = x0); B-type rd
    // aliases imm bits as above: +16 -> 16, +8 -> 8.
    checkInsn("beqz a0, 0x1010", 0x1000, InsnId::Beq, 16, 10, 0, 0x10, 2);
    checkInsn("bnez a1, 0x1008", 0x1000, InsnId::Bne, 8, 11, 0, 8, 2);
    checkInsn("c.beqz a0, 0x1010", 0x1000, InsnId::Beq, 16, 10, 0, 0x10, 2);
    checkInsn("c.bnez a0, 0x1008", 0x1000, InsnId::Bne, 8, 10, 0, 8, 2);
    // Compressed shifts: 6-bit shamt on RV64 (bit12 = shamt[5]).
    checkInsn("c.slli a0, 5", 0x3016, InsnId::Slli, 10, 10, 5, 5, 2);
    checkInsn("c.slli a0, 63", 0x3018, InsnId::Slli, 10, 10, 31, 63, 2);
    checkInsn("c.srli a0, 40", 0x301a, InsnId::Srli, 10, 10, 8, 40, 2);
    checkInsn("c.srli a0, 63", 0x301c, InsnId::Srli, 10, 10, 31, 63, 2);
    checkInsn("c.srai a0, 33", 0x301e, InsnId::Srai, 10, 10, 1, 33, 2);
    checkInsn("c.andi a0, -8", 0x3020, InsnId::Andi, 10, 10, 24, -8, 2);
    // Quadrant-1 register ALU ops (compressed regs x8-x15 only).
    checkInsn("c.sub a0, a1", 0x3022, InsnId::Sub, 10, 10, 11, 0, 2);
    checkInsn("c.xor a0, a1", 0x3024, InsnId::Xor, 10, 10, 11, 0, 2);
    checkInsn("c.or a0, a1", 0x3026, InsnId::Or, 10, 10, 11, 0, 2);
    checkInsn("c.and a0, a1", 0x3028, InsnId::And, 10, 10, 11, 0, 2);
    checkInsn("c.subw a0, a1", 0x302a, InsnId::Subw, 10, 10, 11, 0, 2);
    checkInsn("c.addw a0, a1", 0x302c, InsnId::Addw, 10, 10, 11, 0, 2);
    checkAsmError("c.sub a0, t0", 0x302e);   // t0 = x5, not compressible
    checkAsmError("c.addw a0, t0", 0x302e);
    // Quadrant-0/2 memory forms (loads: rs2 aliases imm[4:0]; stores:
    // rd aliases imm[4:0]).
    checkInsn("c.lw a0, 4(a1)", 0x3030, InsnId::Lw, 10, 11, 4, 4, 2);
    checkInsn("c.sw a0, 4(a1)", 0x3032, InsnId::Sw, 4, 11, 10, 4, 2);
    checkInsn("c.ld a0, 16(a1)", 0x3034, InsnId::Ld, 10, 11, 16, 16, 2);
    checkInsn("c.sd a0, 16(a1)", 0x3036, InsnId::Sd, 16, 11, 10, 16, 2);
    checkInsn("c.ldsp a0, 16", 0x3038, InsnId::Ld, 10, 2, 16, 16, 2);
    checkInsn("c.sdsp a0, 16", 0x303a, InsnId::Sd, 16, 2, 10, 16, 2);
    checkInsn("c.lwsp a0, 16", 0x303c, InsnId::Lw, 10, 2, 16, 16, 2);
    checkInsn("c.swsp a0, 16", 0x303e, InsnId::Sw, 16, 2, 10, 16, 2);
    checkAsmError("c.ld a0, 4(a1)", 0x3040);    // imm must be mult of 8
    checkAsmError("c.ldsp a0, 4", 0x3040);      // imm must be mult of 8
    checkAsmError("c.sdsp a0, 500", 0x3040);    // out of range / not mult 8
    // Jump register forms.
    checkInsn("c.jr a0", 0x3042, InsnId::Jalr, 0, 10, 0, 0, 2);
    checkInsn("c.jalr a0", 0x3044, InsnId::Jalr, 1, 10, 0, 0, 2);
    checkInsn("c.mv a0, a1", 0x3046, InsnId::Add, 10, 0, 11, 0, 2);
    checkInsn("c.add a0, a1", 0x3048, InsnId::Add, 10, 10, 11, 0, 2);

    // Alignment rules.
    checkAsmError("add a0, a1, a2", 0x1002);   // 4-byte insn at 2 mod 4
    {
        auto ok = dc::assembleInsnRv64("c.addi a0, 1", 0x1002);
        CHECK(ok.ok);  // RVC only needs 2-byte alignment
    }

    // ---------------- error paths --------------------------------------
    checkAsmError("definitely_not_an_insn", 0x4000);
    checkAsmError("fld a0, 0(a1)", 0x4000);       // FP load
    checkAsmError("fsd a0, 0(a1)", 0x4000);       // FP store
    checkAsmError("fadd.s a0, a1, a2", 0x4000);   // FP op
    checkAsmError("fld a0, 0(a1)", 0x4000);
    checkAsmError("c.fld a0, 8(a1)", 0x4000);     // FP compressed
    checkAsmError("c.fldsp a0, 8", 0x4000);
    checkAsmError("pack a0, a1, a2", 0x4000);     // XLEN bitmanip
    checkAsmError("packh a0, a1, a2", 0x4000);
    checkAsmError("clmul a0, a1, a2", 0x4000);    // Zbc
    checkAsmError("brev8 a0, a1", 0x4000);        // Zbkb XLEN
    checkAsmError("xperm.n a0, a1, a2", 0x4000);  // Zbkx
    checkAsmError("add a0, a1", 0x4000);          // operand count
    checkAsmError("add a0, a1, a2, a3", 0x4000);
    checkAsmError("add foo, a1, a2", 0x4000);     // bad register
    checkAsmError("addi a0, a1, xyz", 0x4000);    // bad immediate
    checkAsmError("lw a0, 3000(a1)", 0x4000);     // imm out of range

    // ---------------- block assembly -----------------------------------
    {
        // Mixed 4-byte and 2-byte lines; pc advances so the branch's
        // absolute target resolves against the right pc.
        auto blk = dc::assembleBlockRv64(
            "addi a0, zero, 0\n"
            "beq a0, zero, 0x1010\n"
            "c.nop\n"
            "c.addi a1, 3   # comment",
            0x1000);
        CHECK(blk.ok);
        if (blk.ok) {
            CHECK(blk->size() == 4 + 4 + 2 + 2);
            // beq at pc 0x1004 -> target 0x1010 => offset 0xc.
            const uint32_t w = loadWord(std::vector<uint8_t>(
                blk->begin() + 4, blk->begin() + 8));
            Insn in;
            CHECK(dc::decodeInsnRv64(0x1004, w, in).ok);
            CHECK(in.id == InsnId::Beq);
            CHECK(in.imm == 0xc);
        }
        // ';' separators and blank lines.
        auto blk2 = dc::assembleBlockRv64("nop;\n\n; mv a0, a1", 0x2000);
        CHECK(blk2.ok);
        if (blk2.ok) CHECK(blk2->size() == 8);
        // Line-numbered errors.
        auto bad = dc::assembleBlockRv64("nop\nnop\nbogus_insn", 0x3000);
        CHECK(!bad.ok);
        if (!bad.ok) CHECK(bad.error.find("line 3") != std::string::npos);
        CHECK(!dc::assembleBlockRv64("", 0x3000).ok);
    }

    // ---------------- backend end-to-end -------------------------------
    {
        CHECK(be.canAssemble());
        auto enc = be.assemble("add a0, a1, a2", 0x5000);
        CHECK(enc.ok);
        if (enc.ok) {
            auto d = be.decode(*enc, 0x5000);
            CHECK(d.ok);
            if (d.ok) {
                CHECK(d->insn.id == InsnId::Add);
                CHECK(d->insn.rd == 10);
                CHECK(d->insn.rs1 == 11);
                CHECK(d->insn.rs2 == 12);
            }
        }
        // 4-byte insns first (a 4-byte insn at pc%4==2 is rejected),
        // compressed forms last.
        auto blk = be.assemble("addi a0, zero, 1\nld a0, 8(sp)\nc.nop",
                               0x6000);
        CHECK(blk.ok);
        if (blk.ok) CHECK(blk->size() == 10);
        CHECK(!be.assemble("fld a0, 0(a1)", 0x7000).ok);
        CHECK(!be.assemble("c.jal 0x7000", 0x7000).ok);
        // Every emitted word of a mixed block decodes cleanly.
        // 4-byte insns first so the compressed tail stays 2-aligned and
        // every emitted word decodes cleanly.
        auto all = dc::assembleBlockRv64(
            "add a0, a1, a2\nmul a0, a1, a2\nld a0, 8(sp)\n"
            "amoadd.w a0, a1, (a2)\ncsrrw a0, mstatus, a1\n"
            "li a1, 0x123456789abcdef0\n"
            "c.addiw a0, 1\nc.ld a0, 8(a1)\nc.addw a0, a1",
            0x8000);
        CHECK(all.ok);
        if (all.ok) {
            Addr cur = 0x8000;
            size_t off = 0;
            while (off < all->size()) {
                auto d = be.decode(
                    std::span<const uint8_t>(all->data() + off,
                                             all->size() - off),
                    cur);
                CHECK(d.ok);
                if (!d.ok) break;
                off += d->bytes.size();
                cur += static_cast<Addr>(d->bytes.size());
            }
            CHECK(off == all->size());
        }
    }

    if (failures == 0) {
        std::puts("dc_rv64_asm_tests: all checks passed");
        return 0;
    }
    std::fprintf(stderr, "dc_rv64_asm_tests: %d check(s) failed\n",
                 failures);
    return 1;
}
