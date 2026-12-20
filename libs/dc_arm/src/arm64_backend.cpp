// AArch64 IArchBackend adapter (dc_arm backend).
//
// Decoder/disassembler live in arm64_decode.cpp, the IR lifter in
// arm64_lift.cpp; this file owns the IArchBackend surface.
//
// Insn carrier mapping (documented contract):
//   insn.pc      = instruction address
//   insn.length  = 4 (A64 is fixed-width)
//   insn.word    = the complete 32-bit instruction encoding, little-endian
//   insn.id      = InsnId::Invalid (InsnId is the RISC-V enum; A64 has no
//                  ids there — do not interpret rd/rs*/funct* fields)
//   insn.imm     = unused (0)
//   DecodedInsn::bytes = the exact 4 raw bytes
// Because `word` carries the COMPLETE encoding, the Insn-only hooks
// (lift/formatInsn, used by cfg.cpp) re-decode statelessly — no pc-keyed
// decode cache is needed (unlike x64's variable-length path).
//
// Registration: dc_arch cannot reference arm64Backend() (dc_arm depends
// on dc_arch), so this TU self-registers with registerArchBackend() from
// a static initializer — same pattern as x64_backend.cpp.

#include "dc/arch_backend.hpp"
#include "dc/arm32.hpp"
#include "dc/arm64.hpp"
#include "dc/arm64_asm.hpp"

#include "arm64_common.hpp"   // kScArmBase (same-directory src header)

#include <cstdio>
#include <string>

namespace dc {
namespace {

class Arm64Backend final : public IArchBackend {
public:
    ArchId archId() const override { return ArchId::AARCH64; }

    const ArchInfo& archInfo() const override { return arm64Arch(); }

    // A64 instructions are exactly 4 bytes.
    size_t maxInsnBytes() const override { return 4; }
    size_t minInsnBytes() const override { return 4; }

    Result<DecodedInsn> decode(std::span<const uint8_t> bytes,
                               Addr pc) const override {
        if (bytes.size() < 4) {
            return Result<DecodedInsn>::failure(
                "need 4 bytes to decode an A64 instruction");
        }
        uint32_t word = 0;
        for (int i = 0; i < 4; ++i)
            word |= static_cast<uint32_t>(bytes[i]) << (8 * i);

        arm64::Insn insn;
        auto dec = arm64::decodeInsn(pc, word, insn);
        if (!dec.ok) {
            return Result<DecodedInsn>::failure(dec.error);
        }

        DecodedInsn out;
        out.insn.pc = pc;
        out.insn.length = 4;
        out.insn.word = word;
        out.insn.id = InsnId::Invalid;
        out.bytes.assign(bytes.begin(), bytes.begin() + 4);
        return Result<DecodedInsn>::success(std::move(out));
    }

    std::string formatInsn(const Insn& insn,
                           const InsnSymResolver* /*symResolver*/) const override {
        arm64::Insn a;
        if (!arm64::decodeInsn(insn.pc, insn.word, a).ok) return "?";
        return arm64::disasmText(a);
    }

    std::string formatDecoded(const DecodedInsn& decoded,
                              const InsnSymResolver* symResolver) const override {
        return formatInsn(decoded.insn, symResolver);
    }

    LiftedInsn lift(const Insn& insn) const override {
        arm64::Insn a;
        if (!arm64::decodeInsn(insn.pc, insn.word, a).ok) {
            // Should not happen (decode() gates this), but never drop an
            // instruction silently.
            LiftedInsn out;
            out.stmts.push_back(Stmt::makeSyscall(arm64::kScArmBase));
            out.term.kind = TermKind::Fall;
            return out;
        }
        return arm64::liftInsn(a);
    }

    LiftedInsn liftDecoded(const DecodedInsn& decoded) const override {
        return lift(decoded.insn);
    }

    Result<std::vector<uint8_t>> assemble(std::string_view text,
                                          Addr pc) const override {
        return arm64::assembleInsnArm64(text, pc);
    }

    bool canAssemble() const override { return true; }
};

}  // namespace

const IArchBackend& arm64Backend() {
    static const Arm64Backend kArm64;
    return kArm64;
}

namespace {

struct Arm64BackendRegistration {
    Arm64BackendRegistration() {
        registerArchBackend(ArchId::AARCH64, arm64Backend());
    }
};
const Arm64BackendRegistration kArm64BackendRegistration;

}  // namespace

// ---------------------------------------------------------------------------
// ARM32 (A32) and core Thumb-16 / Thumb-2 decode, format, and IR lift slice
// ---------------------------------------------------------------------------
namespace arm32 {
namespace {

uint32_t ror32(uint32_t v, uint32_t n) {
    n &= 31u;
    return n == 0 ? v : ((v >> n) | (v << (32u - n)));
}

int32_t signExtend(uint32_t val, unsigned bits) {
    const uint32_t shift = 32u - bits;
    return static_cast<int32_t>(val << shift) >> shift;
}

std::string regText(uint8_t r) {
    switch (r & 15u) {
        case 13: return "sp";
        case 14: return "lr";
        case 15: return "pc";
        default: return "r" + std::to_string(r & 15u);
    }
}

std::string formatRegList(uint16_t mask) {
    std::string out = "{";
    bool first = true;
    for (uint8_t i = 0; i < 16; ++i) {
        if ((mask & (1u << i)) == 0) continue;
        if (!first) out += ", ";
        out += regText(i);
        first = false;
    }
    out += "}";
    return out;
}

std::string hex32(uint64_t v) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "0x%llx",
                  static_cast<unsigned long long>(v));
    return buf;
}

ExprPtr condExpr(Cond c) {
    auto flag = [](uint32_t f) { return Expr::makeReg(f); };
    auto zero = []() { return Expr::makeImm(0); };
    switch (c) {
        case Cond::EQ: return Expr::makeBin(BinOp::Eq, flag(kFlagZ), Expr::makeImm(1));
        case Cond::NE: return Expr::makeBin(BinOp::Eq, flag(kFlagZ), zero());
        case Cond::CS: return Expr::makeBin(BinOp::Eq, flag(kFlagC), Expr::makeImm(1));
        case Cond::CC: return Expr::makeBin(BinOp::Eq, flag(kFlagC), zero());
        case Cond::MI: return Expr::makeBin(BinOp::Eq, flag(kFlagN), Expr::makeImm(1));
        case Cond::PL: return Expr::makeBin(BinOp::Eq, flag(kFlagN), zero());
        case Cond::VS: return Expr::makeBin(BinOp::Eq, flag(kFlagV), Expr::makeImm(1));
        case Cond::VC: return Expr::makeBin(BinOp::Eq, flag(kFlagV), zero());
        case Cond::HI:
            return Expr::makeBin(
                BinOp::And,
                Expr::makeBin(BinOp::Eq, flag(kFlagC), Expr::makeImm(1)),
                Expr::makeBin(BinOp::Eq, flag(kFlagZ), zero()));
        case Cond::LS:
            return Expr::makeBin(
                BinOp::Or,
                Expr::makeBin(BinOp::Eq, flag(kFlagC), zero()),
                Expr::makeBin(BinOp::Eq, flag(kFlagZ), Expr::makeImm(1)));
        case Cond::GE: return Expr::makeBin(BinOp::Eq, flag(kFlagN), flag(kFlagV));
        case Cond::LT: return Expr::makeBin(BinOp::Ne, flag(kFlagN), flag(kFlagV));
        case Cond::GT:
            return Expr::makeBin(
                BinOp::And,
                Expr::makeBin(BinOp::Eq, flag(kFlagZ), zero()),
                Expr::makeBin(BinOp::Eq, flag(kFlagN), flag(kFlagV)));
        case Cond::LE:
            return Expr::makeBin(
                BinOp::Or,
                Expr::makeBin(BinOp::Eq, flag(kFlagZ), Expr::makeImm(1)),
                Expr::makeBin(BinOp::Ne, flag(kFlagN), flag(kFlagV)));
        default:
            return Expr::makeImm(1);
    }
}

void emitNZ(std::vector<Stmt>& stmts, const ExprPtr& val) {
    stmts.push_back(Stmt::makeAssign(
        kFlagN, Expr::makeBin(BinOp::Lt, val, Expr::makeImm(0))));
    stmts.push_back(Stmt::makeAssign(
        kFlagZ, Expr::makeBin(BinOp::Eq, val, Expr::makeImm(0))));
}

void emitCmpFlags(std::vector<Stmt>& stmts, const ExprPtr& a, const ExprPtr& b) {
    ExprPtr diff = Expr::makeBin(BinOp::Sub, a, b);
    emitNZ(stmts, diff);
    stmts.push_back(Stmt::makeAssign(
        kFlagC, Expr::makeBin(BinOp::GeU, a, b)));
    stmts.push_back(Stmt::makeAssign(
        kFlagV, Expr::makeFlag(FlagOp::OverflowSub, a, b)));
}

void emitAddFlags(std::vector<Stmt>& stmts, const ExprPtr& a, const ExprPtr& b) {
    ExprPtr sum = Expr::makeBin(BinOp::Add, a, b);
    emitNZ(stmts, sum);
    stmts.push_back(Stmt::makeAssign(
        kFlagC, Expr::makeFlag(FlagOp::CarryAdd, a, b)));
    stmts.push_back(Stmt::makeAssign(
        kFlagV, Expr::makeFlag(FlagOp::OverflowAdd, a, b)));
}

void emitCondAssign(std::vector<Stmt>& stmts, Cond cond, uint32_t dst,
                    const ExprPtr& val) {
    if (cond == Cond::AL || cond == Cond::NV) {
        stmts.push_back(Stmt::makeAssign(dst, val));
    } else {
        stmts.push_back(Stmt::makeAssign(
            dst, Expr::makeSelect(condExpr(cond), val, Expr::makeReg(dst))));
    }
}

int popcount16(uint16_t mask) {
    int c = 0;
    for (int i = 0; i < 16; ++i) {
        if ((mask & (1u << i)) != 0) ++c;
    }
    return c;
}

}  // namespace

const char* condName(Cond c) {
    switch (c) {
        case Cond::EQ: return "eq";
        case Cond::NE: return "ne";
        case Cond::CS: return "cs";
        case Cond::CC: return "cc";
        case Cond::MI: return "mi";
        case Cond::PL: return "pl";
        case Cond::VS: return "vs";
        case Cond::VC: return "vc";
        case Cond::HI: return "hi";
        case Cond::LS: return "ls";
        case Cond::GE: return "ge";
        case Cond::LT: return "lt";
        case Cond::GT: return "gt";
        case Cond::LE: return "le";
        case Cond::AL: return "";
        case Cond::NV: return "nv";
    }
    return "";
}

const char* opName(Op op) {
    switch (op) {
        case Op::Invalid: return "invalid";
        case Op::Nop:  return "nop";
        case Op::Mov:  return "mov";
        case Op::Mvn:  return "mvn";
        case Op::Add:  return "add";
        case Op::Sub:  return "sub";
        case Op::Rsb:  return "rsb";
        case Op::And:  return "and";
        case Op::Orr:  return "orr";
        case Op::Eor:  return "eor";
        case Op::Cmp:  return "cmp";
        case Op::Tst:  return "tst";
        case Op::Ldr:  return "ldr";
        case Op::Str:  return "str";
        case Op::Push: return "push";
        case Op::Pop:  return "pop";
        case Op::B:    return "b";
        case Op::Bl:   return "bl";
        case Op::Bx:   return "bx";
        case Op::Cbz:  return "cbz";
        case Op::Cbnz: return "cbnz";
        case Op::Movw: return "movw";
        case Op::Movt: return "movt";
    }
    return "invalid";
}

Result<Insn> decodeArm32(uint32_t word, Addr pc) {
    Insn insn;
    insn.pc = pc;
    insn.raw = word;
    insn.length = 4;
    insn.isThumb = false;
    insn.cond = static_cast<Cond>((word >> 28u) & 0xfu);

    if (word == 0xe320f000u) {
        insn.op = Op::Nop;
        return Result<Insn>::success(insn);
    }

    // BX Rn: xxxx 0001 0010 1111 1111 1111 0001 Rn
    if ((word & 0x0ffffff0u) == 0x012fff10u) {
        insn.op = Op::Bx;
        insn.rn = static_cast<uint8_t>(word & 0xfu);
        return Result<Insn>::success(insn);
    }

    // B / BL: xxxx 101L imm24
    if (((word >> 25u) & 0x7u) == 0x5u) {
        const bool link = ((word >> 24u) & 1u) != 0;
        insn.op = link ? Op::Bl : Op::B;
        insn.hasImm = true;
        insn.imm = signExtend(word & 0x00ffffffu, 24) * 4;
        insn.target = static_cast<Addr>(
            static_cast<uint32_t>(static_cast<int64_t>(pc) + 8 + insn.imm));
        return Result<Insn>::success(insn);
    }

    // PUSH (STMDB sp!, {reglist}): xxxx 1001 0010 1101 reglist
    if ((word & 0x0fff0000u) == 0x092d0000u) {
        insn.op = Op::Push;
        insn.rn = 13;
        insn.regMask = static_cast<uint16_t>(word & 0xffffu);
        return Result<Insn>::success(insn);
    }

    // POP (LDMIA sp!, {reglist}): xxxx 1000 1011 1101 reglist
    if ((word & 0x0fff0000u) == 0x08bd0000u) {
        insn.op = Op::Pop;
        insn.rn = 13;
        insn.regMask = static_cast<uint16_t>(word & 0xffffu);
        return Result<Insn>::success(insn);
    }

    // LDR/STR (immediate offset, word): xxxx 010P U0WL Rn Rd imm12
    if (((word >> 26u) & 0x3u) == 0x1u && ((word >> 25u) & 1u) == 0 &&
        ((word >> 22u) & 1u) == 0) {
        const bool pre = ((word >> 24u) & 1u) != 0;
        const bool up = ((word >> 23u) & 1u) != 0;
        const bool wb = ((word >> 21u) & 1u) != 0;
        const bool load = ((word >> 20u) & 1u) != 0;
        insn.op = load ? Op::Ldr : Op::Str;
        insn.hasImm = true;
        insn.preIndex = pre;
        insn.addOffset = up;
        insn.writeBack = wb;
        insn.rn = static_cast<uint8_t>((word >> 16u) & 0xfu);
        insn.rd = static_cast<uint8_t>((word >> 12u) & 0xfu);
        insn.imm = static_cast<int32_t>(word & 0xfffu);
        return Result<Insn>::success(insn);
    }

    // Data-processing (immediate or unshifted register): xxxx 00I opcode S Rn Rd op2
    if (((word >> 26u) & 0x3u) == 0x0u) {
        const bool isImm = ((word >> 25u) & 1u) != 0;
        const uint32_t opcode = (word >> 21u) & 0xfu;
        const bool sBit = ((word >> 20u) & 1u) != 0;
        insn.rn = static_cast<uint8_t>((word >> 16u) & 0xfu);
        insn.rd = static_cast<uint8_t>((word >> 12u) & 0xfu);
        insn.setFlags = sBit;
        insn.hasImm = isImm;
        if (isImm) {
            const uint32_t rot = ((word >> 8u) & 0xfu) * 2u;
            const uint32_t imm8 = word & 0xffu;
            insn.imm = static_cast<int32_t>(ror32(imm8, rot));
        } else {
            if (((word >> 4u) & 0xffu) != 0) {
                return Result<Insn>::failure("unsupported A32 shifted register form");
            }
            insn.rm = static_cast<uint8_t>(word & 0xfu);
        }

        switch (opcode) {
            case 0:  insn.op = Op::And; break;
            case 1:  insn.op = Op::Eor; break;
            case 2:  insn.op = Op::Sub; break;
            case 3:  insn.op = Op::Rsb; break;
            case 4:  insn.op = Op::Add; break;
            case 8:  insn.op = Op::Tst; insn.setFlags = true; break;
            case 10: insn.op = Op::Cmp; insn.setFlags = true; break;
            case 12: insn.op = Op::Orr; break;
            case 13: insn.op = Op::Mov; break;
            case 15: insn.op = Op::Mvn; break;
            default:
                return Result<Insn>::failure("unsupported A32 data-processing opcode");
        }
        return Result<Insn>::success(insn);
    }

    return Result<Insn>::failure("unsupported A32 instruction");
}

Result<Insn> decodeThumb16(uint16_t hw, Addr pc) {
    Insn insn;
    insn.pc = pc;
    insn.raw = hw;
    insn.length = 2;
    insn.isThumb = true;
    insn.cond = Cond::AL;

    if (hw == 0xbf00u) {
        insn.op = Op::Nop;
        return Result<Insn>::success(insn);
    }

    // BX Rm: 0100 0111 0 Rm 000
    if ((hw & 0xff87u) == 0x4700u) {
        insn.op = Op::Bx;
        insn.rn = static_cast<uint8_t>((hw >> 3u) & 0xfu);
        return Result<Insn>::success(insn);
    }

    // MOV Rd, Rm (special/high reg): 0100 0110 D Rm Rd
    if ((hw & 0xff00u) == 0x4600u) {
        insn.op = Op::Mov;
        insn.rd = static_cast<uint8_t>(((hw >> 4u) & 0x8u) | (hw & 0x7u));
        insn.rm = static_cast<uint8_t>((hw >> 3u) & 0xfu);
        return Result<Insn>::success(insn);
    }

    // ADD/SUB (3-reg or 3-bit imm): 0001 1 I op imm3/rm rn rd
    if ((hw >> 11u) == 0x3u) {
        const bool isImm = ((hw >> 10u) & 1u) != 0;
        const bool isSub = ((hw >> 9u) & 1u) != 0;
        insn.op = isSub ? Op::Sub : Op::Add;
        insn.setFlags = true;
        insn.hasImm = isImm;
        insn.rd = static_cast<uint8_t>(hw & 0x7u);
        insn.rn = static_cast<uint8_t>((hw >> 3u) & 0x7u);
        if (isImm) {
            insn.imm = static_cast<int32_t>((hw >> 6u) & 0x7u);
        } else {
            insn.rm = static_cast<uint8_t>((hw >> 6u) & 0x7u);
        }
        return Result<Insn>::success(insn);
    }

    // MOVS/CMP/ADDS/SUBS imm8: 001 op Rd imm8
    if ((hw >> 13u) == 0x1u) {
        const uint16_t sub = (hw >> 11u) & 0x3u;
        insn.rd = static_cast<uint8_t>((hw >> 8u) & 0x7u);
        insn.rn = insn.rd;
        insn.hasImm = true;
        insn.setFlags = true;
        insn.imm = static_cast<int32_t>(hw & 0xffu);
        switch (sub) {
            case 0: insn.op = Op::Mov; break;
            case 1: insn.op = Op::Cmp; break;
            case 2: insn.op = Op::Add; break;
            case 3: insn.op = Op::Sub; break;
        }
        return Result<Insn>::success(insn);
    }

    // STR/LDR (immediate word): 0110 L imm5 Rn Rd
    if ((hw >> 12u) == 0x6u) {
        const bool load = ((hw >> 11u) & 1u) != 0;
        insn.op = load ? Op::Ldr : Op::Str;
        insn.hasImm = true;
        insn.rn = static_cast<uint8_t>((hw >> 3u) & 0x7u);
        insn.rd = static_cast<uint8_t>(hw & 0x7u);
        insn.imm = static_cast<int32_t>(((hw >> 6u) & 0x1fu) * 4u);
        return Result<Insn>::success(insn);
    }

    // STR/LDR (SP-relative word): 1001 L Rd imm8
    if ((hw >> 12u) == 0x9u) {
        const bool load = ((hw >> 11u) & 1u) != 0;
        insn.op = load ? Op::Ldr : Op::Str;
        insn.hasImm = true;
        insn.rn = 13;
        insn.rd = static_cast<uint8_t>((hw >> 8u) & 0x7u);
        insn.imm = static_cast<int32_t>((hw & 0xffu) * 4u);
        return Result<Insn>::success(insn);
    }

    // PUSH: 1011 010 M reglist8
    if ((hw & 0xfe00u) == 0xb400u) {
        insn.op = Op::Push;
        insn.rn = 13;
        insn.regMask = static_cast<uint16_t>(hw & 0xffu);
        if ((hw & 0x0100u) != 0) insn.regMask |= (1u << 14u);  // LR
        return Result<Insn>::success(insn);
    }

    // POP: 1011 110 P reglist8
    if ((hw & 0xfe00u) == 0xbc00u) {
        insn.op = Op::Pop;
        insn.rn = 13;
        insn.regMask = static_cast<uint16_t>(hw & 0xffu);
        if ((hw & 0x0100u) != 0) insn.regMask |= (1u << 15u);  // PC
        return Result<Insn>::success(insn);
    }

    // CBZ / CBNZ: 1011 op 0 i 1 imm5 Rn
    if ((hw & 0xf500u) == 0xb100u) {
        const bool isNz = ((hw >> 11u) & 1u) != 0;
        const uint32_t i = (hw >> 9u) & 1u;
        const uint32_t imm5 = (hw >> 3u) & 0x1fu;
        const uint32_t off = ((i << 5u) | imm5) * 2u;
        insn.op = isNz ? Op::Cbnz : Op::Cbz;
        insn.rn = static_cast<uint8_t>(hw & 0x7u);
        insn.hasImm = true;
        insn.imm = static_cast<int32_t>(off);
        insn.target = static_cast<Addr>(
            static_cast<uint32_t>(static_cast<int64_t>(pc) + 4 + off));
        return Result<Insn>::success(insn);
    }

    // B<cc>: 1101 cond imm8 (cond < 14)
    if ((hw >> 12u) == 0xd && ((hw >> 8u) & 0xfu) < 14u) {
        insn.op = Op::B;
        insn.cond = static_cast<Cond>((hw >> 8u) & 0xfu);
        insn.hasImm = true;
        insn.imm = signExtend(hw & 0xffu, 8) * 2;
        insn.target = static_cast<Addr>(
            static_cast<uint32_t>(static_cast<int64_t>(pc) + 4 + insn.imm));
        return Result<Insn>::success(insn);
    }

    // B (unconditional): 1110 0 imm11
    if ((hw >> 11u) == 0x1cu) {
        insn.op = Op::B;
        insn.cond = Cond::AL;
        insn.hasImm = true;
        insn.imm = signExtend(hw & 0x7ffu, 11) * 2;
        insn.target = static_cast<Addr>(
            static_cast<uint32_t>(static_cast<int64_t>(pc) + 4 + insn.imm));
        return Result<Insn>::success(insn);
    }

    return Result<Insn>::failure("unsupported Thumb-16 instruction");
}

Result<Insn> decodeThumb(std::span<const uint8_t> bytes, Addr pc) {
    if (bytes.size() < 2) {
        return Result<Insn>::failure("need at least 2 bytes for Thumb decode");
    }
    const uint16_t hw1 = static_cast<uint16_t>(
        static_cast<uint16_t>(bytes[0]) |
        (static_cast<uint16_t>(bytes[1]) << 8u));

    // Thumb-2 32-bit MOVW (T3) / MOVT (T1):
    // hw1 = 11110 i 10 op1 100 imm4, hw2 = 0 imm3 Rd imm8
    if ((hw1 & 0xfb70u) == 0xf240u) {
        if (bytes.size() < 4) {
            return Result<Insn>::failure("truncated 32-bit Thumb-2 instruction");
        }
        const uint16_t hw2 = static_cast<uint16_t>(
            static_cast<uint16_t>(bytes[2]) |
            (static_cast<uint16_t>(bytes[3]) << 8u));
        if ((hw2 & 0x8000u) == 0) {
            const bool isTop = ((hw1 >> 7u) & 1u) != 0;
            const uint32_t i = (hw1 >> 10u) & 1u;
            const uint32_t imm4 = hw1 & 0xfu;
            const uint32_t imm3 = (hw2 >> 12u) & 0x7u;
            const uint32_t imm8 = hw2 & 0xffu;
            const uint32_t imm16 =
                (imm4 << 12u) | (i << 11u) | (imm3 << 8u) | imm8;
            Insn insn;
            insn.pc = pc;
            insn.raw = static_cast<uint32_t>(hw1) |
                       (static_cast<uint32_t>(hw2) << 16u);
            insn.length = 4;
            insn.isThumb = true;
            insn.cond = Cond::AL;
            insn.op = isTop ? Op::Movt : Op::Movw;
            insn.rd = static_cast<uint8_t>((hw2 >> 8u) & 0xfu);
            insn.hasImm = true;
            insn.imm = static_cast<int32_t>(imm16);
            return Result<Insn>::success(insn);
        }
        return Result<Insn>::failure("unsupported 32-bit Thumb-2 instruction");
    }

    // Thumb-2 32-bit unsigned-immediate STR.W (T3) / LDR.W (T3):
    // hw1 = 11111000 110L Rn, hw2 = Rt imm12
    if ((hw1 & 0xffe0u) == 0xf8c0u) {
        if (bytes.size() < 4) {
            return Result<Insn>::failure("truncated 32-bit Thumb-2 instruction");
        }
        const uint16_t hw2 = static_cast<uint16_t>(
            static_cast<uint16_t>(bytes[2]) |
            (static_cast<uint16_t>(bytes[3]) << 8u));
        const bool isLoad = ((hw1 >> 4u) & 1u) != 0;
        Insn insn;
        insn.pc = pc;
        insn.raw = static_cast<uint32_t>(hw1) |
                   (static_cast<uint32_t>(hw2) << 16u);
        insn.length = 4;
        insn.isThumb = true;
        insn.cond = Cond::AL;
        insn.op = isLoad ? Op::Ldr : Op::Str;
        insn.hasImm = true;
        insn.preIndex = true;
        insn.addOffset = true;
        insn.writeBack = false;
        insn.rn = static_cast<uint8_t>(hw1 & 0xfu);
        insn.rd = static_cast<uint8_t>((hw2 >> 12u) & 0xfu);
        insn.imm = static_cast<int32_t>(hw2 & 0xfffu);
        return Result<Insn>::success(insn);
    }

    // Thumb-2 32-bit BL (T1 encoding):
    // hw1 = 11110 S imm10, hw2 = 11 J1 1 J2 imm11
    if ((hw1 & 0xf800u) == 0xf000u) {
        if (bytes.size() < 4) {
            return Result<Insn>::failure("truncated 32-bit Thumb-2 instruction");
        }
        const uint16_t hw2 = static_cast<uint16_t>(
            static_cast<uint16_t>(bytes[2]) |
            (static_cast<uint16_t>(bytes[3]) << 8u));
        if ((hw2 & 0xd000u) == 0xd000u) {
            const uint32_t s = (hw1 >> 10u) & 1u;
            const uint32_t imm10 = hw1 & 0x3ffu;
            const uint32_t j1 = (hw2 >> 13u) & 1u;
            const uint32_t j2 = (hw2 >> 11u) & 1u;
            const uint32_t imm11 = hw2 & 0x7ffu;
            const uint32_t i1 = (~(j1 ^ s)) & 1u;
            const uint32_t i2 = (~(j2 ^ s)) & 1u;
            const uint32_t rawOff =
                (s << 24u) | (i1 << 23u) | (i2 << 22u) | (imm10 << 12u) |
                (imm11 << 1u);
            Insn insn;
            insn.pc = pc;
            insn.raw = static_cast<uint32_t>(hw1) |
                       (static_cast<uint32_t>(hw2) << 16u);
            insn.length = 4;
            insn.isThumb = true;
            insn.cond = Cond::AL;
            insn.op = Op::Bl;
            insn.hasImm = true;
            insn.imm = signExtend(rawOff, 25);
            insn.target = static_cast<Addr>(
                static_cast<uint32_t>(static_cast<int64_t>(pc) + 4 + insn.imm));
            return Result<Insn>::success(insn);
        }
        return Result<Insn>::failure("unsupported 32-bit Thumb-2 instruction");
    }

    return decodeThumb16(hw1, pc);
}

std::string formatInsn(const Insn& insn) {
    const std::string mnem =
        std::string(opName(insn.op)) +
        (insn.op != Op::B && insn.setFlags && insn.op != Op::Cmp &&
                 insn.op != Op::Tst
             ? "s"
             : "") +
        condName(insn.cond);
    switch (insn.op) {
        case Op::Nop:
            return "nop";
        case Op::Bx:
            return mnem + " " + regText(insn.rn);
        case Op::B:
        case Op::Bl:
            return mnem + " " + hex32(insn.target);
        case Op::Cbz:
        case Op::Cbnz:
            return mnem + " " + regText(insn.rn) + ", " + hex32(insn.target);
        case Op::Movw:
        case Op::Movt:
            return mnem + " " + regText(insn.rd) + ", #" +
                   std::to_string(static_cast<uint32_t>(insn.imm));
        case Op::Push:
        case Op::Pop:
            return mnem + " " + formatRegList(insn.regMask);
        case Op::Ldr:
        case Op::Str: {
            std::string off =
                insn.imm == 0
                    ? ""
                    : (", #" + std::string(insn.addOffset ? "" : "-") +
                       std::to_string(insn.imm));
            if (insn.preIndex) {
                return mnem + " " + regText(insn.rd) + ", [" +
                       regText(insn.rn) + off + "]" +
                       (insn.writeBack ? "!" : "");
            }
            return mnem + " " + regText(insn.rd) + ", [" +
                   regText(insn.rn) + "]" + off;
        }
        case Op::Mov:
        case Op::Mvn:
            return mnem + " " + regText(insn.rd) + ", " +
                   (insn.hasImm ? "#" + std::to_string(insn.imm)
                                : regText(insn.rm));
        case Op::Cmp:
        case Op::Tst:
            return mnem + " " + regText(insn.rn) + ", " +
                   (insn.hasImm ? "#" + std::to_string(insn.imm)
                                : regText(insn.rm));
        case Op::Add:
        case Op::Sub:
        case Op::Rsb:
        case Op::And:
        case Op::Orr:
        case Op::Eor:
            return mnem + " " + regText(insn.rd) + ", " + regText(insn.rn) +
                   ", " +
                   (insn.hasImm ? "#" + std::to_string(insn.imm)
                                : regText(insn.rm));
        case Op::Invalid:
            break;
    }
    return "?";
}

LiftedInsn liftArm32(const Insn& insn) {
    LiftedInsn out;
    out.term.kind = TermKind::Fall;
    const ExprPtr rhs = insn.hasImm ? Expr::makeImm(insn.imm)
                                    : Expr::makeReg(gprId(insn.rm));

    switch (insn.op) {
        case Op::Nop:
            return out;
        case Op::Mov: {
            emitCondAssign(out.stmts, insn.cond, gprId(insn.rd), rhs);
            if (insn.setFlags && insn.cond == Cond::AL) emitNZ(out.stmts, rhs);
            return out;
        }
        case Op::Mvn: {
            ExprPtr v = Expr::makeUn(UnOp::BitNot, rhs);
            emitCondAssign(out.stmts, insn.cond, gprId(insn.rd), v);
            if (insn.setFlags && insn.cond == Cond::AL) emitNZ(out.stmts, v);
            return out;
        }
        case Op::Add:
        case Op::Sub:
        case Op::Rsb:
        case Op::And:
        case Op::Orr:
        case Op::Eor: {
            ExprPtr rn = Expr::makeReg(gprId(insn.rn));
            ExprPtr v;
            switch (insn.op) {
                case Op::Add: v = Expr::makeBin(BinOp::Add, rn, rhs); break;
                case Op::Sub: v = Expr::makeBin(BinOp::Sub, rn, rhs); break;
                case Op::Rsb: v = Expr::makeBin(BinOp::Sub, rhs, rn); break;
                case Op::And: v = Expr::makeBin(BinOp::And, rn, rhs); break;
                case Op::Orr: v = Expr::makeBin(BinOp::Or, rn, rhs); break;
                default:      v = Expr::makeBin(BinOp::Xor, rn, rhs); break;
            }
            emitCondAssign(out.stmts, insn.cond, gprId(insn.rd), v);
            if (insn.setFlags && insn.cond == Cond::AL) {
                if (insn.op == Op::Add) emitAddFlags(out.stmts, rn, rhs);
                else if (insn.op == Op::Sub) emitCmpFlags(out.stmts, rn, rhs);
                else if (insn.op == Op::Rsb) emitCmpFlags(out.stmts, rhs, rn);
                else emitNZ(out.stmts, v);
            }
            return out;
        }
        case Op::Cmp:
            emitCmpFlags(out.stmts, Expr::makeReg(gprId(insn.rn)), rhs);
            return out;
        case Op::Tst:
            emitNZ(out.stmts, Expr::makeBin(BinOp::And,
                                            Expr::makeReg(gprId(insn.rn)), rhs));
            return out;
        case Op::Ldr:
        case Op::Str: {
            ExprPtr base = Expr::makeReg(gprId(insn.rn));
            ExprPtr off = Expr::makeImm(insn.addOffset ? insn.imm : -insn.imm);
            ExprPtr eff = insn.imm == 0
                              ? base
                              : Expr::makeBin(BinOp::Add, base, off);
            ExprPtr addr = insn.preIndex ? eff : base;
            if (insn.op == Op::Ldr) {
                emitCondAssign(out.stmts, insn.cond, gprId(insn.rd),
                               Expr::makeLoad(addr, 4, false));
            } else {
                out.stmts.push_back(
                    Stmt::makeStore(addr, Expr::makeReg(gprId(insn.rd)), 4));
            }
            if (!insn.preIndex || insn.writeBack) {
                emitCondAssign(out.stmts, insn.cond, gprId(insn.rn), eff);
            }
            return out;
        }
        case Op::Push: {
            const int n = popcount16(insn.regMask);
            if (n > 0) {
                const int32_t total = n * 4;
                ExprPtr newSp = Expr::makeBin(
                    BinOp::Sub, Expr::makeReg(kSp), Expr::makeImm(total));
                out.stmts.push_back(Stmt::makeAssign(kSp, newSp));
                int32_t off = 0;
                for (uint8_t r = 0; r < 16; ++r) {
                    if ((insn.regMask & (1u << r)) == 0) continue;
                    ExprPtr addr = off == 0
                                       ? Expr::makeReg(kSp)
                                       : Expr::makeBin(BinOp::Add,
                                                       Expr::makeReg(kSp),
                                                       Expr::makeImm(off));
                    out.stmts.push_back(
                        Stmt::makeStore(addr, Expr::makeReg(gprId(r)), 4));
                    off += 4;
                }
            }
            return out;
        }
        case Op::Pop: {
            bool popsPc = false;
            int32_t off = 0;
            for (uint8_t r = 0; r < 16; ++r) {
                if ((insn.regMask & (1u << r)) == 0) continue;
                ExprPtr addr = off == 0
                                   ? Expr::makeReg(kSp)
                                   : Expr::makeBin(BinOp::Add,
                                                   Expr::makeReg(kSp),
                                                   Expr::makeImm(off));
                if (r == 15) {
                    popsPc = true;
                } else {
                    out.stmts.push_back(Stmt::makeAssign(
                        gprId(r), Expr::makeLoad(addr, 4, false)));
                }
                off += 4;
            }
            if (off > 0) {
                out.stmts.push_back(Stmt::makeAssign(
                    kSp, Expr::makeBin(BinOp::Add, Expr::makeReg(kSp),
                                       Expr::makeImm(off))));
            }
            if (popsPc) {
                out.term.kind = TermKind::Return;
                out.term.retVal = Expr::makeReg(gprId(0));
            }
            return out;
        }
        case Op::B: {
            if (insn.cond == Cond::AL) {
                out.term.kind = TermKind::Jump;
                out.term.target = insn.target;
            } else {
                out.term.kind = TermKind::CondJump;
                out.term.cond = condExpr(insn.cond);
                out.term.target = insn.target;
                out.term.fallthrough = insn.pc + insn.length;
            }
            return out;
        }
        case Op::Bl: {
            out.stmts.push_back(Stmt::makeCall(
                Expr::makeImm(static_cast<int64_t>(insn.target)), {}));
            return out;
        }
        case Op::Bx: {
            if (insn.rn == 14) {
                out.term.kind = TermKind::Return;
                out.term.retVal = Expr::makeReg(gprId(0));
            } else {
                out.term.kind = TermKind::IndirectJump;
                out.term.targetExpr = Expr::makeReg(gprId(insn.rn));
            }
            return out;
        }
        case Op::Cbz:
        case Op::Cbnz: {
            out.term.kind = TermKind::CondJump;
            out.term.cond = Expr::makeBin(
                insn.op == Op::Cbz ? BinOp::Eq : BinOp::Ne,
                Expr::makeReg(gprId(insn.rn)), Expr::makeImm(0));
            out.term.target = insn.target;
            out.term.fallthrough = insn.pc + insn.length;
            return out;
        }
        case Op::Movw:
            out.stmts.push_back(Stmt::makeAssign(
                gprId(insn.rd),
                Expr::makeImm(static_cast<uint32_t>(insn.imm) & 0xffffu)));
            return out;
        case Op::Movt: {
            ExprPtr cur = Expr::makeReg(gprId(insn.rd));
            ExprPtr lo = Expr::makeBin(BinOp::And, cur, Expr::makeImm(0xffff));
            ExprPtr hi = Expr::makeImm(
                (static_cast<uint32_t>(insn.imm) & 0xffffu) << 16u);
            out.stmts.push_back(Stmt::makeAssign(
                gprId(insn.rd), Expr::makeBin(BinOp::Or, lo, hi)));
            return out;
        }
        case Op::Invalid:
            break;
    }
    out.stmts.push_back(Stmt::makeSyscall(arm64::kScArmBase));
    return out;
}

namespace {

bool condPassed(Cond c, const EmuState& st) {
    switch (c) {
        case Cond::EQ: return st.z;
        case Cond::NE: return !st.z;
        case Cond::CS: return st.c;
        case Cond::CC: return !st.c;
        case Cond::MI: return st.n;
        case Cond::PL: return !st.n;
        case Cond::VS: return st.v;
        case Cond::VC: return !st.v;
        case Cond::HI: return st.c && !st.z;
        case Cond::LS: return !st.c || st.z;
        case Cond::GE: return st.n == st.v;
        case Cond::LT: return st.n != st.v;
        case Cond::GT: return !st.z && (st.n == st.v);
        case Cond::LE: return st.z || (st.n != st.v);
        case Cond::AL:
        case Cond::NV: return true;
    }
    return true;
}

void setNZ(EmuState& st, uint32_t val) {
    st.n = (val & 0x80000000u) != 0;
    st.z = (val == 0);
}

uint32_t emuAddFlags(EmuState& st, uint32_t a, uint32_t b, bool update) {
    const uint64_t sum64 = static_cast<uint64_t>(a) + static_cast<uint64_t>(b);
    const uint32_t res = static_cast<uint32_t>(sum64);
    if (update) {
        setNZ(st, res);
        st.c = sum64 > 0xffffffffull;
        st.v = (((~(a ^ b)) & (a ^ res)) & 0x80000000u) != 0;
    }
    return res;
}

uint32_t emuSubFlags(EmuState& st, uint32_t a, uint32_t b, bool update) {
    const uint32_t res = a - b;
    if (update) {
        setNZ(st, res);
        st.c = (a >= b);
        st.v = (((a ^ b) & (a ^ res)) & 0x80000000u) != 0;
    }
    return res;
}

bool emuReadU32(const std::vector<uint8_t>& mem, uint32_t baseAddr,
                uint32_t addr, uint32_t& out) {
    if (addr < baseAddr) return false;
    const size_t off = static_cast<size_t>(addr - baseAddr);
    if (off > mem.size() || mem.size() - off < 4) return false;
    out = static_cast<uint32_t>(mem[off]) |
          (static_cast<uint32_t>(mem[off + 1]) << 8u) |
          (static_cast<uint32_t>(mem[off + 2]) << 16u) |
          (static_cast<uint32_t>(mem[off + 3]) << 24u);
    return true;
}

bool emuWriteU32(std::vector<uint8_t>& mem, uint32_t baseAddr,
                 uint32_t addr, uint32_t val) {
    if (addr < baseAddr) return false;
    const size_t off = static_cast<size_t>(addr - baseAddr);
    if (off > mem.size() || mem.size() - off < 4) return false;
    mem[off]     = static_cast<uint8_t>(val & 0xffu);
    mem[off + 1] = static_cast<uint8_t>((val >> 8u) & 0xffu);
    mem[off + 2] = static_cast<uint8_t>((val >> 16u) & 0xffu);
    mem[off + 3] = static_cast<uint8_t>((val >> 24u) & 0xffu);
    return true;
}

}  // namespace

bool emulateArm32(const uint8_t* code, size_t codeLen, uint32_t baseAddr,
                  EmuState& state, std::vector<uint8_t>& mem,
                  uint32_t maxSteps) {
    if (!code || codeLen < 4) return false;
    if (state.regs[15] == 0) state.regs[15] = baseAddr;

    const auto inCode = [&](uint32_t pc) -> bool {
        if (pc < baseAddr) return false;
        const size_t off = static_cast<size_t>(pc - baseAddr);
        return off + 4 <= codeLen;
    };

    while (!state.halted && state.steps < maxSteps) {
        const uint32_t pc = state.regs[15];
        if (!inCode(pc)) {
            state.halted = true;
            return true;
        }
        const size_t off = static_cast<size_t>(pc - baseAddr);
        const uint32_t word = static_cast<uint32_t>(code[off]) |
                              (static_cast<uint32_t>(code[off + 1]) << 8u) |
                              (static_cast<uint32_t>(code[off + 2]) << 16u) |
                              (static_cast<uint32_t>(code[off + 3]) << 24u);
        auto dec = decodeArm32(word, pc);
        if (!dec.ok) return false;
        const Insn& insn = *dec;
        ++state.steps;

        uint32_t nextPc = pc + 4;
        if (!condPassed(insn.cond, state)) {
            state.regs[15] = nextPc;
            continue;
        }

        const uint32_t rhs = insn.hasImm
                                 ? static_cast<uint32_t>(insn.imm)
                                 : state.regs[insn.rm & 15u];
        const uint32_t rnVal = state.regs[insn.rn & 15u];

        switch (insn.op) {
            case Op::Nop:
                break;
            case Op::Mov:
                state.regs[insn.rd & 15u] = rhs;
                if (insn.setFlags) setNZ(state, rhs);
                break;
            case Op::Mvn: {
                const uint32_t v = ~rhs;
                state.regs[insn.rd & 15u] = v;
                if (insn.setFlags) setNZ(state, v);
                break;
            }
            case Op::Add:
                state.regs[insn.rd & 15u] =
                    emuAddFlags(state, rnVal, rhs, insn.setFlags);
                break;
            case Op::Sub:
                state.regs[insn.rd & 15u] =
                    emuSubFlags(state, rnVal, rhs, insn.setFlags);
                break;
            case Op::Rsb:
                state.regs[insn.rd & 15u] =
                    emuSubFlags(state, rhs, rnVal, insn.setFlags);
                break;
            case Op::And: {
                const uint32_t v = rnVal & rhs;
                state.regs[insn.rd & 15u] = v;
                if (insn.setFlags) setNZ(state, v);
                break;
            }
            case Op::Orr: {
                const uint32_t v = rnVal | rhs;
                state.regs[insn.rd & 15u] = v;
                if (insn.setFlags) setNZ(state, v);
                break;
            }
            case Op::Eor: {
                const uint32_t v = rnVal ^ rhs;
                state.regs[insn.rd & 15u] = v;
                if (insn.setFlags) setNZ(state, v);
                break;
            }
            case Op::Cmp:
                (void)emuSubFlags(state, rnVal, rhs, true);
                break;
            case Op::Tst:
                setNZ(state, rnVal & rhs);
                break;
            case Op::Ldr:
            case Op::Str: {
                const uint32_t delta = static_cast<uint32_t>(insn.imm);
                const uint32_t eff = insn.addOffset ? (rnVal + delta)
                                                    : (rnVal - delta);
                const uint32_t addr = insn.preIndex ? eff : rnVal;
                if (insn.op == Op::Ldr) {
                    uint32_t v = 0;
                    if (!emuReadU32(mem, baseAddr, addr, v)) return false;
                    state.regs[insn.rd & 15u] = v;
                } else {
                    if (!emuWriteU32(mem, baseAddr, addr,
                                     state.regs[insn.rd & 15u])) {
                        return false;
                    }
                }
                if (!insn.preIndex || insn.writeBack) {
                    state.regs[insn.rn & 15u] = eff;
                }
                break;
            }
            case Op::Push: {
                const int n = popcount16(insn.regMask);
                uint32_t sp = state.regs[13] - static_cast<uint32_t>(n * 4);
                state.regs[13] = sp;
                uint32_t curAddr = sp;
                for (uint8_t r = 0; r < 16; ++r) {
                    if ((insn.regMask & (1u << r)) == 0) continue;
                    if (!emuWriteU32(mem, baseAddr, curAddr, state.regs[r])) {
                        return false;
                    }
                    curAddr += 4;
                }
                break;
            }
            case Op::Pop: {
                uint32_t curAddr = state.regs[13];
                bool branchedPc = false;
                for (uint8_t r = 0; r < 16; ++r) {
                    if ((insn.regMask & (1u << r)) == 0) continue;
                    uint32_t v = 0;
                    if (!emuReadU32(mem, baseAddr, curAddr, v)) return false;
                    if (r == 15) {
                        nextPc = v;
                        branchedPc = true;
                        if (v == 0 || !inCode(v)) state.halted = true;
                    } else {
                        state.regs[r] = v;
                    }
                    curAddr += 4;
                }
                state.regs[13] = curAddr;
                (void)branchedPc;
                break;
            }
            case Op::B:
                nextPc = static_cast<uint32_t>(insn.target);
                break;
            case Op::Bl:
                state.regs[14] = pc + 4;
                nextPc = static_cast<uint32_t>(insn.target);
                break;
            case Op::Bx: {
                const uint32_t tgt = state.regs[insn.rn & 15u] & ~1u;
                nextPc = tgt;
                if (tgt == 0 || !inCode(tgt)) state.halted = true;
                break;
            }
            case Op::Cbz:
                if (state.regs[insn.rn & 15u] == 0) {
                    nextPc = static_cast<uint32_t>(insn.target);
                }
                break;
            case Op::Cbnz:
                if (state.regs[insn.rn & 15u] != 0) {
                    nextPc = static_cast<uint32_t>(insn.target);
                }
                break;
            case Op::Movw:
                state.regs[insn.rd & 15u] =
                    static_cast<uint32_t>(insn.imm) & 0xffffu;
                break;
            case Op::Movt:
                state.regs[insn.rd & 15u] =
                    (state.regs[insn.rd & 15u] & 0xffffu) |
                    ((static_cast<uint32_t>(insn.imm) & 0xffffu) << 16u);
                break;
            case Op::Invalid:
                return false;
        }
        state.regs[15] = nextPc;
    }

    return true;
}

bool emulateThumb(const uint8_t* code, size_t codeLen, uint32_t baseAddr,
                  EmuState& state, std::vector<uint8_t>& mem,
                  uint32_t maxSteps) {
    if (!code || codeLen < 2) return false;
    if (state.regs[15] == 0) state.regs[15] = baseAddr;

    const auto inCode = [&](uint32_t pc) -> bool {
        if (pc < baseAddr) return false;
        const size_t off = static_cast<size_t>(pc - baseAddr);
        return off + 2 <= codeLen;
    };

    while (!state.halted && state.steps < maxSteps) {
        const uint32_t pc = state.regs[15] & ~1u;
        if (!inCode(pc)) {
            state.halted = true;
            return true;
        }
        const size_t off = static_cast<size_t>(pc - baseAddr);
        const std::span<const uint8_t> avail(code + off, codeLen - off);
        auto dec = decodeThumb(avail, pc);
        if (!dec.ok) return false;
        const Insn& insn = *dec;
        ++state.steps;

        uint32_t nextPc = pc + insn.length;
        if (!condPassed(insn.cond, state)) {
            state.regs[15] = nextPc;
            continue;
        }

        const uint32_t rhs = insn.hasImm
                                 ? static_cast<uint32_t>(insn.imm)
                                 : state.regs[insn.rm & 15u];
        const uint32_t rnVal = state.regs[insn.rn & 15u];

        switch (insn.op) {
            case Op::Nop:
                break;
            case Op::Mov:
                state.regs[insn.rd & 15u] = rhs;
                if (insn.setFlags) setNZ(state, rhs);
                break;
            case Op::Movw:
                state.regs[insn.rd & 15u] =
                    static_cast<uint32_t>(insn.imm) & 0xffffu;
                break;
            case Op::Movt:
                state.regs[insn.rd & 15u] =
                    (state.regs[insn.rd & 15u] & 0xffffu) |
                    ((static_cast<uint32_t>(insn.imm) & 0xffffu) << 16u);
                break;
            case Op::Add:
                state.regs[insn.rd & 15u] =
                    emuAddFlags(state, rnVal, rhs, insn.setFlags);
                break;
            case Op::Sub:
                state.regs[insn.rd & 15u] =
                    emuSubFlags(state, rnVal, rhs, insn.setFlags);
                break;
            case Op::Cmp:
                (void)emuSubFlags(state, rnVal, rhs, true);
                break;
            case Op::Ldr: {
                const uint32_t addr = rnVal + static_cast<uint32_t>(insn.imm);
                uint32_t v = 0;
                if (!emuReadU32(mem, baseAddr, addr, v)) return false;
                state.regs[insn.rd & 15u] = v;
                break;
            }
            case Op::Str: {
                const uint32_t addr = rnVal + static_cast<uint32_t>(insn.imm);
                if (!emuWriteU32(mem, baseAddr, addr,
                                 state.regs[insn.rd & 15u])) {
                    return false;
                }
                break;
            }
            case Op::Push: {
                const int n = popcount16(insn.regMask);
                uint32_t sp = state.regs[13] - static_cast<uint32_t>(n * 4);
                state.regs[13] = sp;
                uint32_t curAddr = sp;
                for (uint8_t r = 0; r < 16; ++r) {
                    if ((insn.regMask & (1u << r)) == 0) continue;
                    if (!emuWriteU32(mem, baseAddr, curAddr, state.regs[r])) {
                        return false;
                    }
                    curAddr += 4;
                }
                break;
            }
            case Op::Pop: {
                uint32_t curAddr = state.regs[13];
                for (uint8_t r = 0; r < 16; ++r) {
                    if ((insn.regMask & (1u << r)) == 0) continue;
                    uint32_t v = 0;
                    if (!emuReadU32(mem, baseAddr, curAddr, v)) return false;
                    if (r == 15) {
                        nextPc = v & ~1u;
                        if (nextPc == 0 || !inCode(nextPc)) state.halted = true;
                    } else {
                        state.regs[r] = v;
                    }
                    curAddr += 4;
                }
                state.regs[13] = curAddr;
                break;
            }
            case Op::B:
                nextPc = static_cast<uint32_t>(insn.target) & ~1u;
                break;
            case Op::Bl:
                state.regs[14] = (pc + insn.length) | 1u;
                nextPc = static_cast<uint32_t>(insn.target) & ~1u;
                break;
            case Op::Bx:
                nextPc = state.regs[insn.rn & 15u] & ~1u;
                if (nextPc == 0 || !inCode(nextPc)) state.halted = true;
                break;
            case Op::Cbz:
                if (state.regs[insn.rn & 15u] == 0) {
                    nextPc = static_cast<uint32_t>(insn.target) & ~1u;
                }
                break;
            case Op::Cbnz:
                if (state.regs[insn.rn & 15u] != 0) {
                    nextPc = static_cast<uint32_t>(insn.target) & ~1u;
                }
                break;
            default:
                return false;
        }
        state.regs[15] = nextPc;
    }

    return true;
}

}  // namespace arm32

}  // namespace dc
