// x86-64 decode helpers (BUILD_PLAN Phase 2, x86-64 slice).
//
// Decoder and formatter are Zydis (vendored amalgamation under
// third_party/zydis, MIT license). The IArchBackend adapter lives in
// x64_backend.cpp; the IR lifter in x64_lift.cpp. This file owns the
// shared Zydis contexts plus the Zydis-register -> IR-id mappings used
// by both.
//
// Insn carrier mapping for x86-64 (documented contract — Insn cannot
// hold a 15-byte variable-length instruction):
//   insn.pc      = instruction address
//   insn.length  = Zydis instruction length (1..15)
//   insn.word    = first min(4,length) bytes, little-endian, zero-padded
//   insn.imm     = FNV-1a 32-bit hash of ALL consumed bytes (cache key
//                  check for the Insn-only path; NOT an operand value)
//   insn.id      = InsnId::Invalid (InsnId is the RISC-V enum; x86 has no
//                  ids there — do not interpret rd/rs*/funct* fields)
//   insn.bytes   (DecodedInsn::bytes) = exact raw encoding
// Callers that need real semantics must use liftDecoded()/formatDecoded()
// (or keep the DecodedInsn); lift(Insn&)/formatInsn(Insn&) work through a
// pc-keyed decode cache populated by decode() in x64_backend.cpp.

#include "x64_common.hpp"

#include <Zydis.h>

namespace dc {
namespace x64 {

const ZydisDecoder& decoder() {
    static const ZydisDecoder kDecoder = [] {
        ZydisDecoder d;
        // Long mode, 64-bit stack — x86-64 user code.
        ZydisDecoderInit(&d, ZYDIS_MACHINE_MODE_LONG_64,
                         ZYDIS_STACK_WIDTH_64);
        return d;
    }();
    return kDecoder;
}

const ZydisFormatter& formatter() {
    static const ZydisFormatter kFormatter = [] {
        ZydisFormatter f;
        ZydisFormatterInit(&f, ZYDIS_FORMATTER_STYLE_INTEL);
        return f;
    }();
    return kFormatter;
}

bool decodeFull(std::span<const uint8_t> bytes, Addr /*pc*/,
                ZydisDecodedInstruction& insn,
                ZydisDecodedOperand* operands) {
    const ZyanStatus st = ZydisDecoderDecodeFull(
        &decoder(), bytes.data(), bytes.size(), &insn, operands);
    return ZYAN_SUCCESS(st) && insn.length != 0 &&
           insn.length <= bytes.size();
}

uint32_t gprId(ZydisRegister reg) {
    // Canonicalize any GPR class (8/16/32/64, incl. high-byte and REX
    // forms) to the 64-bit register, then map the contiguous
    // ZYDIS_REGISTER_RAX..R15 enum range onto ids 1..16.
    const ZydisRegister wide = ZydisRegisterGetLargestEnclosing(
        ZYDIS_MACHINE_MODE_LONG_64, reg);
    if (wide < ZYDIS_REGISTER_RAX || wide > ZYDIS_REGISTER_R15) return 0;
    return 1u + static_cast<uint32_t>(wide - ZYDIS_REGISTER_RAX);
}

bool isHighByteReg(ZydisRegister reg) {
    return reg == ZYDIS_REGISTER_AH || reg == ZYDIS_REGISTER_CH ||
           reg == ZYDIS_REGISTER_DH || reg == ZYDIS_REGISTER_BH;
}

uint32_t xmmId(ZydisRegister reg) {
    if (reg >= ZYDIS_REGISTER_XMM0 && reg <= ZYDIS_REGISTER_XMM15)
        return 0x4000u + static_cast<uint32_t>(reg - ZYDIS_REGISTER_XMM0);
    // xmm16..31 (EVEX-only lanes): internal pseudo range per the layout in
    // x64_common.hpp — no architectural reg-file slot exists.
    if (reg >= ZYDIS_REGISTER_XMM16 && reg <= ZYDIS_REGISTER_XMM31)
        return kXmmExtBase +
               static_cast<uint32_t>(reg - ZYDIS_REGISTER_XMM16);
    return 0;
}

int ymmIndex(ZydisRegister reg) {
    // YMM0..YMM31 are contiguous in the Zydis enum. VEX encodings top
    // out at ymm15; ymm16+ only appear under EVEX/MVEX (MVEX stays
    // rejected, EVEX models all 32 lanes).
    if (reg < ZYDIS_REGISTER_YMM0 || reg > ZYDIS_REGISTER_YMM31) return -1;
    return static_cast<int>(reg - ZYDIS_REGISTER_YMM0);
}

int zmmIndex(ZydisRegister reg) {
    // ZMM0..ZMM31 are contiguous; all 32 lanes are modeled (the
    // extended lanes live in the kYmmHi*/kZmmHi*/kXmmExt* pseudo
    // ranges — see kZmmHi2Base in x64_common.hpp).
    if (reg < ZYDIS_REGISTER_ZMM0 || reg > ZYDIS_REGISTER_ZMM31) return -1;
    return static_cast<int>(reg - ZYDIS_REGISTER_ZMM0);
}

uint32_t kMaskId(ZydisRegister reg) {
    if (reg < ZYDIS_REGISTER_K0 || reg > ZYDIS_REGISTER_K7) return 0;
    return kMaskBase +
           static_cast<uint32_t>(reg - ZYDIS_REGISTER_K0);
}

uint32_t mmId(ZydisRegister reg) {
    // MM0..MM7 alias the x87 physical slots (see x64_common.hpp): the
    // ids are kX87PhysBase+0..7, never 0.
    if (reg < ZYDIS_REGISTER_MM0 || reg > ZYDIS_REGISTER_MM7) return 0;
    return kX87PhysBase +
           static_cast<uint32_t>(reg - ZYDIS_REGISTER_MM0);
}

int operandWidthBits(const ZydisDecodedOperand& op) {
    if (op.size != 0) return static_cast<int>(op.size);
    if (op.type == ZYDIS_OPERAND_TYPE_REGISTER) {
        const ZydisRegisterWidth w = ZydisRegisterGetWidth(
            ZYDIS_MACHINE_MODE_LONG_64, op.reg.value);
        return static_cast<int>(w);
    }
    return 0;
}

}  // namespace x64

// ---------------------------------------------------------------------------
// x86-32 (IA-32) decode & lift vertical slice (Zydis LEGACY_32).
// ---------------------------------------------------------------------------
namespace x86 {

X86CallConvInfo x86CallConvInfo(X86CallConv cc) {
    switch (cc) {
        case X86CallConv::Cdecl:
            return {"cdecl", {}, x64::kRax, false};
        case X86CallConv::Stdcall:
            return {"stdcall", {}, x64::kRax, true};
        case X86CallConv::Fastcall:
            // Win32 __fastcall: first two integer args in ecx, edx.
            return {"fastcall", {x64::kRcx, x64::kRdx}, x64::kRax, true};
        case X86CallConv::Thiscall:
            // MSVC __thiscall: `this` pointer passed in ecx.
            return {"thiscall", {x64::kRcx}, x64::kRax, true};
    }
    return {"cdecl", {}, x64::kRax, false};
}

const ZydisDecoder& decoder32() {
    static const ZydisDecoder kDecoder32 = [] {
        ZydisDecoder d;
        ZydisDecoderInit(&d, ZYDIS_MACHINE_MODE_LEGACY_32,
                         ZYDIS_STACK_WIDTH_32);
        return d;
    }();
    return kDecoder32;
}

bool decodeFull32(std::span<const uint8_t> bytes, Addr /*pc*/,
                  ZydisDecodedInstruction& insn,
                  ZydisDecodedOperand* operands) {
    const ZyanStatus st = ZydisDecoderDecodeFull(
        &decoder32(), bytes.data(), bytes.size(), &insn, operands);
    return ZYAN_SUCCESS(st) && insn.length != 0 &&
           insn.length <= bytes.size();
}

namespace {

uint32_t gprId32(ZydisRegister reg) {
    const ZydisRegister wide = ZydisRegisterGetLargestEnclosing(
        ZYDIS_MACHINE_MODE_LEGACY_32, reg);
    if (wide < ZYDIS_REGISTER_EAX || wide > ZYDIS_REGISTER_EDI) return 0;
    return 1u + static_cast<uint32_t>(wide - ZYDIS_REGISTER_EAX);
}

uint32_t opBytes32(const ZydisDecodedOperand& op) {
    const int bits = x64::operandWidthBits(op);
    if (bits <= 8) return 1;
    if (bits <= 16) return 2;
    return 4;
}

ExprPtr memAddr32(const ZydisDecodedOperand& op, Addr pc, uint8_t insnLen) {
    ExprPtr addr;
    if (op.mem.base == ZYDIS_REGISTER_EIP) {
        addr = Expr::makeImm(static_cast<int64_t>(
            static_cast<uint32_t>(pc + insnLen + op.mem.disp.value)));
    } else if (op.mem.base != ZYDIS_REGISTER_NONE) {
        const uint32_t base = gprId32(op.mem.base);
        if (!base) return nullptr;
        addr = Expr::makeReg(base);
    }
    if (op.mem.index != ZYDIS_REGISTER_NONE && op.mem.scale != 0) {
        const uint32_t idx = gprId32(op.mem.index);
        if (!idx) return nullptr;
        ExprPtr scaled = Expr::makeReg(idx);
        if (op.mem.scale != 1) {
            scaled = Expr::makeBin(BinOp::Mul, std::move(scaled),
                                   Expr::makeImm(op.mem.scale));
        }
        addr = addr ? Expr::makeBin(BinOp::Add, std::move(addr), std::move(scaled))
                    : std::move(scaled);
    }
    if (op.mem.disp.has_displacement && op.mem.base != ZYDIS_REGISTER_EIP) {
        const int64_t disp = static_cast<int32_t>(op.mem.disp.value);
        if (disp != 0 || !addr) {
            ExprPtr d = Expr::makeImm(disp);
            addr = addr ? Expr::makeBin(BinOp::Add, std::move(addr), std::move(d))
                        : std::move(d);
        }
    }
    if (!addr) addr = Expr::makeImm(0);
    return addr;
}

ExprPtr readOp32(const ZydisDecodedOperand& op, Addr pc, uint8_t insnLen) {
    switch (op.type) {
        case ZYDIS_OPERAND_TYPE_REGISTER: {
            if (x64::isHighByteReg(op.reg.value)) return nullptr;
            const uint32_t id = gprId32(op.reg.value);
            return id ? Expr::makeReg(id) : nullptr;
        }
        case ZYDIS_OPERAND_TYPE_IMMEDIATE: {
            const int64_t val = op.imm.is_relative
                ? static_cast<int64_t>(static_cast<uint32_t>(
                      pc + insnLen + static_cast<uint64_t>(op.imm.value.s)))
                : (op.imm.is_signed
                       ? static_cast<int64_t>(static_cast<int32_t>(op.imm.value.s))
                       : static_cast<int64_t>(static_cast<uint32_t>(op.imm.value.u)));
            return Expr::makeImm(val);
        }
        case ZYDIS_OPERAND_TYPE_MEMORY: {
            ExprPtr addr = memAddr32(op, pc, insnLen);
            if (!addr) return nullptr;
            return Expr::makeLoad(std::move(addr), opBytes32(op), false);
        }
        default:
            return nullptr;
    }
}

bool writeOp32(const ZydisDecodedOperand& op, ExprPtr val, Addr pc,
               uint8_t insnLen, std::vector<Stmt>& stmts) {
    if (!val) return false;
    switch (op.type) {
        case ZYDIS_OPERAND_TYPE_REGISTER: {
            if (x64::isHighByteReg(op.reg.value)) return false;
            const uint32_t id = gprId32(op.reg.value);
            if (!id) return false;
            stmts.push_back(Stmt::makeAssign(id, std::move(val)));
            return true;
        }
        case ZYDIS_OPERAND_TYPE_MEMORY: {
            ExprPtr addr = memAddr32(op, pc, insnLen);
            if (!addr) return false;
            stmts.push_back(
                Stmt::makeStore(std::move(addr), std::move(val), opBytes32(op)));
            return true;
        }
        default:
            return false;
    }
}

ExprPtr flagCond32(ZydisMnemonic m) {
    const auto f = [](uint32_t id) { return Expr::makeReg(id); };
    const auto notF = [&](uint32_t id) { return Expr::makeUn(UnOp::LogNot, f(id)); };
    const auto eqSF_OF = [&] { return Expr::makeBin(BinOp::Eq, f(x64::kFlagSF), f(x64::kFlagOF)); };
    const auto neSF_OF = [&] { return Expr::makeBin(BinOp::Ne, f(x64::kFlagSF), f(x64::kFlagOF)); };
    switch (m) {
        case ZYDIS_MNEMONIC_JZ:   return f(x64::kFlagZF);
        case ZYDIS_MNEMONIC_JNZ:  return notF(x64::kFlagZF);
        case ZYDIS_MNEMONIC_JB:   return f(x64::kFlagCF);
        case ZYDIS_MNEMONIC_JNB:  return notF(x64::kFlagCF);
        case ZYDIS_MNEMONIC_JBE:
            return Expr::makeBin(BinOp::Or, f(x64::kFlagCF), f(x64::kFlagZF));
        case ZYDIS_MNEMONIC_JNBE:
            return Expr::makeUn(UnOp::LogNot,
                                Expr::makeBin(BinOp::Or, f(x64::kFlagCF), f(x64::kFlagZF)));
        case ZYDIS_MNEMONIC_JL:   return neSF_OF();
        case ZYDIS_MNEMONIC_JNL:  return eqSF_OF();
        case ZYDIS_MNEMONIC_JLE:
            return Expr::makeBin(BinOp::Or, f(x64::kFlagZF), neSF_OF());
        case ZYDIS_MNEMONIC_JNLE:
            return Expr::makeBin(BinOp::And, notF(x64::kFlagZF), eqSF_OF());
        case ZYDIS_MNEMONIC_JS:   return f(x64::kFlagSF);
        case ZYDIS_MNEMONIC_JNS:  return notF(x64::kFlagSF);
        case ZYDIS_MNEMONIC_JO:   return f(x64::kFlagOF);
        case ZYDIS_MNEMONIC_JNO:  return notF(x64::kFlagOF);
        default:                  return nullptr;
    }
}

void emitZeroSignFlags32(const ExprPtr& res, std::vector<Stmt>& stmts) {
    stmts.push_back(Stmt::makeAssign(
        x64::kFlagZF, Expr::makeBin(BinOp::Eq, res, Expr::makeImm(0))));
    stmts.push_back(Stmt::makeAssign(
        x64::kFlagSF, Expr::makeBin(BinOp::Lt, res, Expr::makeImm(0))));
}

LiftedInsn unsupported32() {
    LiftedInsn out;
    out.stmts.push_back(Stmt::makeSyscall(x64::kUnsupportedSyscall));
    out.term.kind = TermKind::Fall;
    return out;
}

}  // namespace

LiftedInsn liftInstruction32(Addr pc, std::span<const uint8_t> bytes) {
    ZydisDecodedInstruction insn;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    if (!decodeFull32(bytes, pc, insn, ops)) return unsupported32();

    LiftedInsn out;
    out.term.kind = TermKind::Fall;
    const uint8_t len = insn.length;
    const auto esp = [] { return Expr::makeReg(x64::kRsp); };

    switch (insn.mnemonic) {
        case ZYDIS_MNEMONIC_NOP:
            return out;

        case ZYDIS_MNEMONIC_MOV: {
            if (insn.operand_count < 2) return unsupported32();
            ExprPtr src = readOp32(ops[1], pc, len);
            if (!writeOp32(ops[0], std::move(src), pc, len, out.stmts))
                return unsupported32();
            return out;
        }

        case ZYDIS_MNEMONIC_LEA: {
            if (insn.operand_count < 2 || ops[1].type != ZYDIS_OPERAND_TYPE_MEMORY)
                return unsupported32();
            ExprPtr addr = memAddr32(ops[1], pc, len);
            if (!writeOp32(ops[0], std::move(addr), pc, len, out.stmts))
                return unsupported32();
            return out;
        }

        case ZYDIS_MNEMONIC_PUSH: {
            if (insn.operand_count < 1) return unsupported32();
            ExprPtr val = readOp32(ops[0], pc, len);
            if (!val) return unsupported32();
            ExprPtr newSp = Expr::makeBin(BinOp::Sub, esp(), Expr::makeImm(4));
            out.stmts.push_back(Stmt::makeAssign(x64::kRsp, newSp));
            out.stmts.push_back(Stmt::makeStore(esp(), std::move(val), 4));
            return out;
        }

        case ZYDIS_MNEMONIC_POP: {
            if (insn.operand_count < 1) return unsupported32();
            ExprPtr loaded = Expr::makeLoad(esp(), 4, false);
            if (!writeOp32(ops[0], std::move(loaded), pc, len, out.stmts))
                return unsupported32();
            out.stmts.push_back(Stmt::makeAssign(
                x64::kRsp, Expr::makeBin(BinOp::Add, esp(), Expr::makeImm(4))));
            return out;
        }

        case ZYDIS_MNEMONIC_ADD:
        case ZYDIS_MNEMONIC_SUB:
        case ZYDIS_MNEMONIC_AND:
        case ZYDIS_MNEMONIC_OR:
        case ZYDIS_MNEMONIC_XOR:
        case ZYDIS_MNEMONIC_SHL:
        case ZYDIS_MNEMONIC_SHR:
        case ZYDIS_MNEMONIC_SAR: {
            if (insn.operand_count < 2) return unsupported32();
            ExprPtr lhs = readOp32(ops[0], pc, len);
            ExprPtr rhs = readOp32(ops[1], pc, len);
            if (!lhs || !rhs) return unsupported32();
            BinOp bop = BinOp::Add;
            switch (insn.mnemonic) {
                case ZYDIS_MNEMONIC_ADD: bop = BinOp::Add; break;
                case ZYDIS_MNEMONIC_SUB: bop = BinOp::Sub; break;
                case ZYDIS_MNEMONIC_AND: bop = BinOp::And; break;
                case ZYDIS_MNEMONIC_OR:  bop = BinOp::Or;  break;
                case ZYDIS_MNEMONIC_XOR: bop = BinOp::Xor; break;
                case ZYDIS_MNEMONIC_SHL: bop = BinOp::Shl; break;
                case ZYDIS_MNEMONIC_SHR: bop = BinOp::Shr; break;
                case ZYDIS_MNEMONIC_SAR: bop = BinOp::Sar; break;
                default: break;
            }
            ExprPtr res = Expr::makeBin(bop, lhs, rhs);
            if (!writeOp32(ops[0], res, pc, len, out.stmts))
                return unsupported32();
            if (insn.mnemonic == ZYDIS_MNEMONIC_ADD) {
                out.stmts.push_back(Stmt::makeAssign(
                    x64::kFlagCF, Expr::makeFlag(FlagOp::CarryAdd, lhs, rhs)));
                out.stmts.push_back(Stmt::makeAssign(
                    x64::kFlagOF, Expr::makeFlag(FlagOp::OverflowAdd, lhs, rhs)));
            } else if (insn.mnemonic == ZYDIS_MNEMONIC_SUB) {
                out.stmts.push_back(Stmt::makeAssign(
                    x64::kFlagCF, Expr::makeFlag(FlagOp::CarrySub, lhs, rhs)));
                out.stmts.push_back(Stmt::makeAssign(
                    x64::kFlagOF, Expr::makeFlag(FlagOp::OverflowSub, lhs, rhs)));
            } else if (insn.mnemonic == ZYDIS_MNEMONIC_AND ||
                       insn.mnemonic == ZYDIS_MNEMONIC_OR ||
                       insn.mnemonic == ZYDIS_MNEMONIC_XOR) {
                out.stmts.push_back(Stmt::makeAssign(x64::kFlagCF, Expr::makeImm(0)));
                out.stmts.push_back(Stmt::makeAssign(x64::kFlagOF, Expr::makeImm(0)));
            }
            emitZeroSignFlags32(res, out.stmts);
            return out;
        }

        case ZYDIS_MNEMONIC_CMP:
        case ZYDIS_MNEMONIC_TEST: {
            if (insn.operand_count < 2) return unsupported32();
            ExprPtr lhs = readOp32(ops[0], pc, len);
            ExprPtr rhs = readOp32(ops[1], pc, len);
            if (!lhs || !rhs) return unsupported32();
            if (insn.mnemonic == ZYDIS_MNEMONIC_CMP) {
                ExprPtr res = Expr::makeBin(BinOp::Sub, lhs, rhs);
                out.stmts.push_back(Stmt::makeAssign(
                    x64::kFlagCF, Expr::makeFlag(FlagOp::CarrySub, lhs, rhs)));
                out.stmts.push_back(Stmt::makeAssign(
                    x64::kFlagOF, Expr::makeFlag(FlagOp::OverflowSub, lhs, rhs)));
                emitZeroSignFlags32(res, out.stmts);
            } else {
                ExprPtr res = Expr::makeBin(BinOp::And, lhs, rhs);
                out.stmts.push_back(Stmt::makeAssign(x64::kFlagCF, Expr::makeImm(0)));
                out.stmts.push_back(Stmt::makeAssign(x64::kFlagOF, Expr::makeImm(0)));
                emitZeroSignFlags32(res, out.stmts);
            }
            return out;
        }

        case ZYDIS_MNEMONIC_INC:
        case ZYDIS_MNEMONIC_DEC: {
            if (insn.operand_count < 1) return unsupported32();
            ExprPtr lhs = readOp32(ops[0], pc, len);
            if (!lhs) return unsupported32();
            ExprPtr one = Expr::makeImm(1);
            const bool isInc = (insn.mnemonic == ZYDIS_MNEMONIC_INC);
            ExprPtr res = Expr::makeBin(isInc ? BinOp::Add : BinOp::Sub, lhs, one);
            if (!writeOp32(ops[0], res, pc, len, out.stmts))
                return unsupported32();
            out.stmts.push_back(Stmt::makeAssign(
                x64::kFlagOF,
                Expr::makeFlag(isInc ? FlagOp::OverflowAdd : FlagOp::OverflowSub,
                               lhs, one)));
            emitZeroSignFlags32(res, out.stmts);
            return out;
        }

        case ZYDIS_MNEMONIC_JMP: {
            if (insn.operand_count < 1) return unsupported32();
            if (ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                ExprPtr target = readOp32(ops[0], pc, len);
                if (!target || target->kind != Expr::Kind::Imm)
                    return unsupported32();
                out.term.kind = TermKind::Jump;
                out.term.target = static_cast<Addr>(static_cast<uint32_t>(target->imm));
                return out;
            }
            ExprPtr target = readOp32(ops[0], pc, len);
            if (!target) return unsupported32();
            out.term.kind = TermKind::IndirectJump;
            out.term.targetExpr = std::move(target);
            return out;
        }

        case ZYDIS_MNEMONIC_JZ:
        case ZYDIS_MNEMONIC_JNZ:
        case ZYDIS_MNEMONIC_JB:
        case ZYDIS_MNEMONIC_JNB:
        case ZYDIS_MNEMONIC_JBE:
        case ZYDIS_MNEMONIC_JNBE:
        case ZYDIS_MNEMONIC_JL:
        case ZYDIS_MNEMONIC_JNL:
        case ZYDIS_MNEMONIC_JLE:
        case ZYDIS_MNEMONIC_JNLE:
        case ZYDIS_MNEMONIC_JS:
        case ZYDIS_MNEMONIC_JNS:
        case ZYDIS_MNEMONIC_JO:
        case ZYDIS_MNEMONIC_JNO: {
            if (insn.operand_count < 1 ||
                ops[0].type != ZYDIS_OPERAND_TYPE_IMMEDIATE)
                return unsupported32();
            ExprPtr cond = flagCond32(insn.mnemonic);
            ExprPtr target = readOp32(ops[0], pc, len);
            if (!cond || !target || target->kind != Expr::Kind::Imm)
                return unsupported32();
            out.term.kind = TermKind::CondJump;
            out.term.cond = std::move(cond);
            out.term.target = static_cast<Addr>(static_cast<uint32_t>(target->imm));
            out.term.fallthrough = static_cast<Addr>(static_cast<uint32_t>(pc + len));
            return out;
        }

        case ZYDIS_MNEMONIC_CALL: {
            if (insn.operand_count < 1) return unsupported32();
            ExprPtr callee = readOp32(ops[0], pc, len);
            if (!callee) return unsupported32();
            out.stmts.push_back(Stmt::makeCall(std::move(callee), {}));
            return out;
        }

        case ZYDIS_MNEMONIC_RET: {
            out.term.kind = TermKind::Return;
            out.term.retVal = Expr::makeReg(x64::kRax);
            return out;
        }

        default:
            return unsupported32();
    }
}

namespace {

bool memRead32(const std::vector<uint8_t>& mem, uint32_t baseAddr,
               uint32_t addr, uint32_t width, uint32_t& out) {
    if (addr < baseAddr) return false;
    const uint64_t off = static_cast<uint64_t>(addr - baseAddr);
    if (off + width > mem.size()) return false;
    uint32_t v = 0;
    for (uint32_t i = 0; i < width; ++i)
        v |= static_cast<uint32_t>(mem[static_cast<size_t>(off + i)]) << (8u * i);
    out = v;
    return true;
}

bool memWrite32(std::vector<uint8_t>& mem, uint32_t baseAddr,
                uint32_t addr, uint32_t width, uint32_t val) {
    if (addr < baseAddr) return false;
    const uint64_t off = static_cast<uint64_t>(addr - baseAddr);
    if (off + width > mem.size()) return false;
    for (uint32_t i = 0; i < width; ++i)
        mem[static_cast<size_t>(off + i)] = static_cast<uint8_t>((val >> (8u * i)) & 0xFFu);
    return true;
}

bool evalMemAddrEmu32(const ZydisDecodedOperand& op, const EmuState32& st,
                      uint32_t nextEip, uint32_t& addrOut) {
    uint32_t addr = 0;
    if (op.mem.base == ZYDIS_REGISTER_EIP) {
        addr = nextEip;
    } else if (op.mem.base != ZYDIS_REGISTER_NONE) {
        const uint32_t id = gprId32(op.mem.base);
        if (id < 1 || id > 8) return false;
        addr = st.gprs[id - 1];
    }
    if (op.mem.index != ZYDIS_REGISTER_NONE && op.mem.scale != 0) {
        const uint32_t id = gprId32(op.mem.index);
        if (id < 1 || id > 8) return false;
        addr += st.gprs[id - 1] * static_cast<uint32_t>(op.mem.scale);
    }
    if (op.mem.disp.has_displacement) {
        addr += static_cast<uint32_t>(static_cast<int32_t>(op.mem.disp.value));
    }
    addrOut = addr;
    return true;
}

bool readOpEmu32(const ZydisDecodedOperand& op, const EmuState32& st,
                 const std::vector<uint8_t>& mem, uint32_t baseAddr,
                 uint32_t nextEip, uint32_t& out) {
    switch (op.type) {
        case ZYDIS_OPERAND_TYPE_REGISTER: {
            if (x64::isHighByteReg(op.reg.value)) return false;
            const uint32_t id = gprId32(op.reg.value);
            if (id < 1 || id > 8) return false;
            const uint32_t w = opBytes32(op);
            const uint32_t mask = (w == 1) ? 0xFFu : (w == 2 ? 0xFFFFu : 0xFFFFFFFFu);
            out = st.gprs[id - 1] & mask;
            return true;
        }
        case ZYDIS_OPERAND_TYPE_IMMEDIATE:
            out = op.imm.is_relative
                ? nextEip + static_cast<uint32_t>(static_cast<int32_t>(op.imm.value.s))
                : static_cast<uint32_t>(op.imm.value.u);
            return true;
        case ZYDIS_OPERAND_TYPE_MEMORY: {
            uint32_t addr = 0;
            if (!evalMemAddrEmu32(op, st, nextEip, addr)) return false;
            return memRead32(mem, baseAddr, addr, opBytes32(op), out);
        }
        default:
            return false;
    }
}

bool writeOpEmu32(const ZydisDecodedOperand& op, uint32_t val, EmuState32& st,
                  std::vector<uint8_t>& mem, uint32_t baseAddr,
                  uint32_t nextEip) {
    switch (op.type) {
        case ZYDIS_OPERAND_TYPE_REGISTER: {
            if (x64::isHighByteReg(op.reg.value)) return false;
            const uint32_t id = gprId32(op.reg.value);
            if (id < 1 || id > 8) return false;
            const uint32_t w = opBytes32(op);
            if (w == 1) st.gprs[id - 1] = (st.gprs[id - 1] & ~0xFFu) | (val & 0xFFu);
            else if (w == 2) st.gprs[id - 1] = (st.gprs[id - 1] & ~0xFFFFu) | (val & 0xFFFFu);
            else st.gprs[id - 1] = val;
            return true;
        }
        case ZYDIS_OPERAND_TYPE_MEMORY: {
            uint32_t addr = 0;
            if (!evalMemAddrEmu32(op, st, nextEip, addr)) return false;
            return memWrite32(mem, baseAddr, addr, opBytes32(op), val);
        }
        default:
            return false;
    }
}

void setZS32(EmuState32& st, uint32_t res) {
    st.zf = (res == 0);
    st.sf = (res & 0x80000000u) != 0;
}

bool condMet32(ZydisMnemonic m, const EmuState32& st) {
    switch (m) {
        case ZYDIS_MNEMONIC_JZ:   return st.zf;
        case ZYDIS_MNEMONIC_JNZ:  return !st.zf;
        case ZYDIS_MNEMONIC_JB:   return st.cf;
        case ZYDIS_MNEMONIC_JNB:  return !st.cf;
        case ZYDIS_MNEMONIC_JBE:  return st.cf || st.zf;
        case ZYDIS_MNEMONIC_JNBE: return !st.cf && !st.zf;
        case ZYDIS_MNEMONIC_JL:   return st.sf != st.of;
        case ZYDIS_MNEMONIC_JNL:  return st.sf == st.of;
        case ZYDIS_MNEMONIC_JLE:  return st.zf || (st.sf != st.of);
        case ZYDIS_MNEMONIC_JNLE: return !st.zf && (st.sf == st.of);
        case ZYDIS_MNEMONIC_JS:   return st.sf;
        case ZYDIS_MNEMONIC_JNS:  return !st.sf;
        case ZYDIS_MNEMONIC_JO:   return st.of;
        case ZYDIS_MNEMONIC_JNO:  return !st.of;
        default:                  return false;
    }
}

}  // namespace

bool emulateX86_32(const uint8_t* code, size_t codeLen, uint32_t baseAddr,
                   EmuState32& state, std::vector<uint8_t>& mem,
                   uint32_t maxSteps) {
    if (!code || codeLen == 0) return false;
    if (state.eip == 0) state.eip = baseAddr;
    constexpr size_t kEsp = 4;  // gprs[4] = esp

    for (uint32_t step = 0; step < maxSteps; ++step) {
        if (state.eip < baseAddr) return false;
        const uint64_t codeOff = static_cast<uint64_t>(state.eip - baseAddr);
        if (codeOff >= codeLen) return false;

        ZydisDecodedInstruction insn;
        ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
        if (!decodeFull32(std::span<const uint8_t>(code + codeOff, codeLen - static_cast<size_t>(codeOff)),
                          state.eip, insn, ops)) {
            return false;
        }
        const uint32_t nextEip = state.eip + insn.length;
        ++state.steps;

        switch (insn.mnemonic) {
            case ZYDIS_MNEMONIC_NOP:
                state.eip = nextEip;
                break;

            case ZYDIS_MNEMONIC_MOV: {
                uint32_t val = 0;
                if (insn.operand_count < 2 ||
                    !readOpEmu32(ops[1], state, mem, baseAddr, nextEip, val) ||
                    !writeOpEmu32(ops[0], val, state, mem, baseAddr, nextEip))
                    return false;
                state.eip = nextEip;
                break;
            }

            case ZYDIS_MNEMONIC_LEA: {
                uint32_t addr = 0;
                if (insn.operand_count < 2 || ops[1].type != ZYDIS_OPERAND_TYPE_MEMORY ||
                    !evalMemAddrEmu32(ops[1], state, nextEip, addr) ||
                    !writeOpEmu32(ops[0], addr, state, mem, baseAddr, nextEip))
                    return false;
                state.eip = nextEip;
                break;
            }

            case ZYDIS_MNEMONIC_PUSH: {
                uint32_t val = 0;
                if (insn.operand_count < 1 ||
                    !readOpEmu32(ops[0], state, mem, baseAddr, nextEip, val))
                    return false;
                state.gprs[kEsp] -= 4;
                if (!memWrite32(mem, baseAddr, state.gprs[kEsp], 4, val))
                    return false;
                state.eip = nextEip;
                break;
            }

            case ZYDIS_MNEMONIC_POP: {
                uint32_t val = 0;
                if (insn.operand_count < 1 ||
                    !memRead32(mem, baseAddr, state.gprs[kEsp], 4, val))
                    return false;
                state.gprs[kEsp] += 4;
                if (!writeOpEmu32(ops[0], val, state, mem, baseAddr, nextEip))
                    return false;
                state.eip = nextEip;
                break;
            }

            case ZYDIS_MNEMONIC_ADD:
            case ZYDIS_MNEMONIC_SUB:
            case ZYDIS_MNEMONIC_CMP:
            case ZYDIS_MNEMONIC_AND:
            case ZYDIS_MNEMONIC_OR:
            case ZYDIS_MNEMONIC_XOR:
            case ZYDIS_MNEMONIC_TEST:
            case ZYDIS_MNEMONIC_SHL:
            case ZYDIS_MNEMONIC_SHR:
            case ZYDIS_MNEMONIC_SAR: {
                uint32_t a = 0, b = 0;
                if (insn.operand_count < 2 ||
                    !readOpEmu32(ops[0], state, mem, baseAddr, nextEip, a) ||
                    !readOpEmu32(ops[1], state, mem, baseAddr, nextEip, b))
                    return false;
                uint32_t r = 0;
                bool writeBack = true;
                switch (insn.mnemonic) {
                    case ZYDIS_MNEMONIC_ADD: {
                        const uint64_t sum = static_cast<uint64_t>(a) + b;
                        r = static_cast<uint32_t>(sum);
                        state.cf = (sum >> 32) != 0;
                        state.of = ((~(a ^ b) & (a ^ r)) & 0x80000000u) != 0;
                        break;
                    }
                    case ZYDIS_MNEMONIC_CMP:
                        writeBack = false;
                        [[fallthrough]];
                    case ZYDIS_MNEMONIC_SUB:
                        r = a - b;
                        state.cf = (a < b);
                        state.of = (((a ^ b) & (a ^ r)) & 0x80000000u) != 0;
                        break;
                    case ZYDIS_MNEMONIC_TEST:
                        writeBack = false;
                        [[fallthrough]];
                    case ZYDIS_MNEMONIC_AND:
                        r = a & b; state.cf = false; state.of = false; break;
                    case ZYDIS_MNEMONIC_OR:
                        r = a | b; state.cf = false; state.of = false; break;
                    case ZYDIS_MNEMONIC_XOR:
                        r = a ^ b; state.cf = false; state.of = false; break;
                    case ZYDIS_MNEMONIC_SHL:
                        r = a << (b & 31u); break;
                    case ZYDIS_MNEMONIC_SHR:
                        r = a >> (b & 31u); break;
                    case ZYDIS_MNEMONIC_SAR:
                        r = static_cast<uint32_t>(static_cast<int32_t>(a) >> (b & 31u)); break;
                    default:
                        break;
                }
                setZS32(state, r);
                if (writeBack && !writeOpEmu32(ops[0], r, state, mem, baseAddr, nextEip))
                    return false;
                state.eip = nextEip;
                break;
            }

            case ZYDIS_MNEMONIC_INC:
            case ZYDIS_MNEMONIC_DEC: {
                uint32_t a = 0;
                if (insn.operand_count < 1 ||
                    !readOpEmu32(ops[0], state, mem, baseAddr, nextEip, a))
                    return false;
                const uint32_t r = (insn.mnemonic == ZYDIS_MNEMONIC_INC) ? (a + 1u) : (a - 1u);
                state.of = (insn.mnemonic == ZYDIS_MNEMONIC_INC) ? (a == 0x7FFFFFFFu) : (a == 0x80000000u);
                setZS32(state, r);
                if (!writeOpEmu32(ops[0], r, state, mem, baseAddr, nextEip))
                    return false;
                state.eip = nextEip;
                break;
            }

            case ZYDIS_MNEMONIC_JMP: {
                uint32_t target = 0;
                if (insn.operand_count < 1 ||
                    !readOpEmu32(ops[0], state, mem, baseAddr, nextEip, target))
                    return false;
                state.eip = target;
                break;
            }

            case ZYDIS_MNEMONIC_JZ:
            case ZYDIS_MNEMONIC_JNZ:
            case ZYDIS_MNEMONIC_JB:
            case ZYDIS_MNEMONIC_JNB:
            case ZYDIS_MNEMONIC_JBE:
            case ZYDIS_MNEMONIC_JNBE:
            case ZYDIS_MNEMONIC_JL:
            case ZYDIS_MNEMONIC_JNL:
            case ZYDIS_MNEMONIC_JLE:
            case ZYDIS_MNEMONIC_JNLE:
            case ZYDIS_MNEMONIC_JS:
            case ZYDIS_MNEMONIC_JNS:
            case ZYDIS_MNEMONIC_JO:
            case ZYDIS_MNEMONIC_JNO: {
                uint32_t target = 0;
                if (insn.operand_count < 1 ||
                    !readOpEmu32(ops[0], state, mem, baseAddr, nextEip, target))
                    return false;
                state.eip = condMet32(insn.mnemonic, state) ? target : nextEip;
                break;
            }

            case ZYDIS_MNEMONIC_CALL: {
                uint32_t target = 0;
                if (insn.operand_count < 1 ||
                    !readOpEmu32(ops[0], state, mem, baseAddr, nextEip, target))
                    return false;
                state.gprs[kEsp] -= 4;
                if (!memWrite32(mem, baseAddr, state.gprs[kEsp], 4, nextEip))
                    return false;
                state.eip = target;
                break;
            }

            case ZYDIS_MNEMONIC_RET: {
                uint32_t retAddr = 0;
                if (!memRead32(mem, baseAddr, state.gprs[kEsp], 4, retAddr))
                    return false;
                state.gprs[kEsp] += 4;
                state.eip = retAddr;
                if (retAddr == 0 || retAddr < baseAddr ||
                    static_cast<uint64_t>(retAddr - baseAddr) >= codeLen) {
                    state.halted = true;
                    return true;
                }
                break;
            }

            default:
                return false;
        }
    }
    return false;
}

}  // namespace x86

// ---------------------------------------------------------------------------
// x86-16 (real mode / BIOS / DOS / MBR) decode & lift vertical slice.
// Uses Zydis ZYDIS_MACHINE_MODE_LEGACY_16 / ZYDIS_STACK_WIDTH_16.
// Register IDs share the canonical 1..8 GPR ordering (ax=1..di=8).
// ---------------------------------------------------------------------------
namespace x86_16 {

const ZydisDecoder& decoder16() {
    static const ZydisDecoder kDecoder16 = [] {
        ZydisDecoder d;
        ZydisDecoderInit(&d, ZYDIS_MACHINE_MODE_LEGACY_16,
                         ZYDIS_STACK_WIDTH_16);
        return d;
    }();
    return kDecoder16;
}

bool decodeFull16(std::span<const uint8_t> bytes, Addr /*pc*/,
                  ZydisDecodedInstruction& insn,
                  ZydisDecodedOperand* operands) {
    const ZyanStatus st = ZydisDecoderDecodeFull(
        &decoder16(), bytes.data(), bytes.size(), &insn, operands);
    return ZYAN_SUCCESS(st) && insn.length != 0 &&
           insn.length <= bytes.size();
}

std::string formatInstruction16(Addr pc, std::span<const uint8_t> bytes) {
    ZydisDecodedInstruction insn;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    if (!decodeFull16(bytes, pc, insn, ops)) return "?";
    char buf[256];
    const ZyanStatus st = ZydisFormatterFormatInstruction(
        &x64::formatter(), &insn, ops, insn.operand_count_visible, buf,
        sizeof(buf), pc & 0xFFFFu, nullptr);
    if (!ZYAN_SUCCESS(st)) return "?";
    return std::string(buf);
}

namespace {

uint32_t gprId16(ZydisRegister reg) {
    const ZydisRegister wide = ZydisRegisterGetLargestEnclosing(
        ZYDIS_MACHINE_MODE_LEGACY_16, reg);
    if (wide < ZYDIS_REGISTER_AX || wide > ZYDIS_REGISTER_DI) return 0;
    return 1u + static_cast<uint32_t>(wide - ZYDIS_REGISTER_AX);
}

uint32_t opBytes16(const ZydisDecodedOperand& op) {
    const int bits = x64::operandWidthBits(op);
    if (bits <= 8) return 1;
    return 2;
}

ExprPtr memAddr16(const ZydisDecodedOperand& op) {
    ExprPtr addr;
    if (op.mem.base != ZYDIS_REGISTER_NONE) {
        const uint32_t base = gprId16(op.mem.base);
        if (!base) return nullptr;
        addr = Expr::makeReg(base);
    }
    if (op.mem.index != ZYDIS_REGISTER_NONE && op.mem.scale != 0) {
        const uint32_t idx = gprId16(op.mem.index);
        if (!idx) return nullptr;
        ExprPtr scaled = Expr::makeReg(idx);
        if (op.mem.scale != 1) {
            scaled = Expr::makeBin(BinOp::Mul, std::move(scaled),
                                   Expr::makeImm(op.mem.scale));
        }
        addr = addr ? Expr::makeBin(BinOp::Add, std::move(addr), std::move(scaled))
                    : std::move(scaled);
    }
    if (op.mem.disp.has_displacement) {
        const int64_t disp = static_cast<int16_t>(op.mem.disp.value);
        if (disp != 0 || !addr) {
            ExprPtr d = Expr::makeImm(disp);
            addr = addr ? Expr::makeBin(BinOp::Add, std::move(addr), std::move(d))
                        : std::move(d);
        }
    }
    if (!addr) addr = Expr::makeImm(0);
    return addr;
}

ExprPtr readOp16(const ZydisDecodedOperand& op, Addr pc, uint8_t insnLen) {
    switch (op.type) {
        case ZYDIS_OPERAND_TYPE_REGISTER: {
            if (x64::isHighByteReg(op.reg.value)) return nullptr;
            const uint32_t id = gprId16(op.reg.value);
            return id ? Expr::makeReg(id) : nullptr;
        }
        case ZYDIS_OPERAND_TYPE_IMMEDIATE: {
            const int64_t val = op.imm.is_relative
                ? static_cast<int64_t>(static_cast<uint16_t>(
                      pc + insnLen + static_cast<uint64_t>(op.imm.value.s)))
                : (op.imm.is_signed
                       ? static_cast<int64_t>(static_cast<int16_t>(op.imm.value.s))
                       : static_cast<int64_t>(static_cast<uint16_t>(op.imm.value.u)));
            return Expr::makeImm(val);
        }
        case ZYDIS_OPERAND_TYPE_MEMORY: {
            ExprPtr addr = memAddr16(op);
            if (!addr) return nullptr;
            return Expr::makeLoad(std::move(addr), opBytes16(op), false);
        }
        default:
            return nullptr;
    }
}

bool writeOp16(const ZydisDecodedOperand& op, ExprPtr val,
               std::vector<Stmt>& stmts) {
    if (!val) return false;
    switch (op.type) {
        case ZYDIS_OPERAND_TYPE_REGISTER: {
            if (x64::isHighByteReg(op.reg.value)) return false;
            const uint32_t id = gprId16(op.reg.value);
            if (!id) return false;
            stmts.push_back(Stmt::makeAssign(id, std::move(val)));
            return true;
        }
        case ZYDIS_OPERAND_TYPE_MEMORY: {
            ExprPtr addr = memAddr16(op);
            if (!addr) return false;
            stmts.push_back(
                Stmt::makeStore(std::move(addr), std::move(val), opBytes16(op)));
            return true;
        }
        default:
            return false;
    }
}

ExprPtr flagCond16(ZydisMnemonic m) {
    const auto f = [](uint32_t id) { return Expr::makeReg(id); };
    const auto notF = [&](uint32_t id) { return Expr::makeUn(UnOp::LogNot, f(id)); };
    const auto eqSF_OF = [&] { return Expr::makeBin(BinOp::Eq, f(x64::kFlagSF), f(x64::kFlagOF)); };
    const auto neSF_OF = [&] { return Expr::makeBin(BinOp::Ne, f(x64::kFlagSF), f(x64::kFlagOF)); };
    switch (m) {
        case ZYDIS_MNEMONIC_JZ:   return f(x64::kFlagZF);
        case ZYDIS_MNEMONIC_JNZ:  return notF(x64::kFlagZF);
        case ZYDIS_MNEMONIC_JB:   return f(x64::kFlagCF);
        case ZYDIS_MNEMONIC_JNB:  return notF(x64::kFlagCF);
        case ZYDIS_MNEMONIC_JBE:
            return Expr::makeBin(BinOp::Or, f(x64::kFlagCF), f(x64::kFlagZF));
        case ZYDIS_MNEMONIC_JNBE:
            return Expr::makeUn(UnOp::LogNot,
                                Expr::makeBin(BinOp::Or, f(x64::kFlagCF), f(x64::kFlagZF)));
        case ZYDIS_MNEMONIC_JL:   return neSF_OF();
        case ZYDIS_MNEMONIC_JNL:  return eqSF_OF();
        case ZYDIS_MNEMONIC_JLE:
            return Expr::makeBin(BinOp::Or, f(x64::kFlagZF), neSF_OF());
        case ZYDIS_MNEMONIC_JNLE:
            return Expr::makeBin(BinOp::And, notF(x64::kFlagZF), eqSF_OF());
        case ZYDIS_MNEMONIC_JS:   return f(x64::kFlagSF);
        case ZYDIS_MNEMONIC_JNS:  return notF(x64::kFlagSF);
        case ZYDIS_MNEMONIC_JO:   return f(x64::kFlagOF);
        case ZYDIS_MNEMONIC_JNO:  return notF(x64::kFlagOF);
        default:                  return nullptr;
    }
}

void emitZeroSignFlags16(const ExprPtr& res, std::vector<Stmt>& stmts) {
    stmts.push_back(Stmt::makeAssign(
        x64::kFlagZF, Expr::makeBin(BinOp::Eq, res, Expr::makeImm(0))));
    stmts.push_back(Stmt::makeAssign(
        x64::kFlagSF, Expr::makeBin(BinOp::Lt, res, Expr::makeImm(0))));
}

LiftedInsn unsupported16() {
    LiftedInsn out;
    out.stmts.push_back(Stmt::makeSyscall(x64::kUnsupportedSyscall));
    out.term.kind = TermKind::Fall;
    return out;
}

}  // namespace

LiftedInsn liftInstruction16(Addr pc, std::span<const uint8_t> bytes) {
    ZydisDecodedInstruction insn;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    if (!decodeFull16(bytes, pc, insn, ops)) return unsupported16();

    LiftedInsn out;
    out.term.kind = TermKind::Fall;
    const uint8_t len = insn.length;
    const auto sp = [] { return Expr::makeReg(x64::kRsp); };  // id 5 = sp/esp/rsp

    switch (insn.mnemonic) {
        case ZYDIS_MNEMONIC_NOP:
            return out;

        case ZYDIS_MNEMONIC_HLT:
            out.term.kind = TermKind::Return;
            out.term.trap = true;
            return out;

        case ZYDIS_MNEMONIC_INT: {
            if (insn.operand_count < 1 ||
                ops[0].type != ZYDIS_OPERAND_TYPE_IMMEDIATE)
                return unsupported16();
            const uint32_t vec = static_cast<uint32_t>(ops[0].imm.value.u) & 0xFFu;
            out.stmts.push_back(Stmt::makeSyscall(vec));
            return out;
        }

        case ZYDIS_MNEMONIC_MOV: {
            if (insn.operand_count < 2) return unsupported16();
            ExprPtr src = readOp16(ops[1], pc, len);
            if (!writeOp16(ops[0], std::move(src), out.stmts))
                return unsupported16();
            return out;
        }

        case ZYDIS_MNEMONIC_LEA: {
            if (insn.operand_count < 2 || ops[1].type != ZYDIS_OPERAND_TYPE_MEMORY)
                return unsupported16();
            ExprPtr addr = memAddr16(ops[1]);
            if (!writeOp16(ops[0], std::move(addr), out.stmts))
                return unsupported16();
            return out;
        }

        case ZYDIS_MNEMONIC_PUSH: {
            if (insn.operand_count < 1) return unsupported16();
            ExprPtr val = readOp16(ops[0], pc, len);
            if (!val) return unsupported16();
            ExprPtr newSp = Expr::makeBin(BinOp::Sub, sp(), Expr::makeImm(2));
            out.stmts.push_back(Stmt::makeAssign(x64::kRsp, newSp));
            out.stmts.push_back(Stmt::makeStore(sp(), std::move(val), 2));
            return out;
        }

        case ZYDIS_MNEMONIC_POP: {
            if (insn.operand_count < 1) return unsupported16();
            ExprPtr loaded = Expr::makeLoad(sp(), 2, false);
            if (!writeOp16(ops[0], std::move(loaded), out.stmts))
                return unsupported16();
            out.stmts.push_back(Stmt::makeAssign(
                x64::kRsp, Expr::makeBin(BinOp::Add, sp(), Expr::makeImm(2))));
            return out;
        }

        case ZYDIS_MNEMONIC_ADD:
        case ZYDIS_MNEMONIC_SUB:
        case ZYDIS_MNEMONIC_AND:
        case ZYDIS_MNEMONIC_OR:
        case ZYDIS_MNEMONIC_XOR:
        case ZYDIS_MNEMONIC_SHL:
        case ZYDIS_MNEMONIC_SHR:
        case ZYDIS_MNEMONIC_SAR: {
            if (insn.operand_count < 2) return unsupported16();
            ExprPtr lhs = readOp16(ops[0], pc, len);
            ExprPtr rhs = readOp16(ops[1], pc, len);
            if (!lhs || !rhs) return unsupported16();
            BinOp bop = BinOp::Add;
            switch (insn.mnemonic) {
                case ZYDIS_MNEMONIC_ADD: bop = BinOp::Add; break;
                case ZYDIS_MNEMONIC_SUB: bop = BinOp::Sub; break;
                case ZYDIS_MNEMONIC_AND: bop = BinOp::And; break;
                case ZYDIS_MNEMONIC_OR:  bop = BinOp::Or;  break;
                case ZYDIS_MNEMONIC_XOR: bop = BinOp::Xor; break;
                case ZYDIS_MNEMONIC_SHL: bop = BinOp::Shl; break;
                case ZYDIS_MNEMONIC_SHR: bop = BinOp::Shr; break;
                case ZYDIS_MNEMONIC_SAR: bop = BinOp::Sar; break;
                default: break;
            }
            ExprPtr res = Expr::makeBin(bop, lhs, rhs);
            if (!writeOp16(ops[0], res, out.stmts))
                return unsupported16();
            if (insn.mnemonic == ZYDIS_MNEMONIC_ADD) {
                out.stmts.push_back(Stmt::makeAssign(
                    x64::kFlagCF, Expr::makeFlag(FlagOp::CarryAdd, lhs, rhs)));
                out.stmts.push_back(Stmt::makeAssign(
                    x64::kFlagOF, Expr::makeFlag(FlagOp::OverflowAdd, lhs, rhs)));
            } else if (insn.mnemonic == ZYDIS_MNEMONIC_SUB) {
                out.stmts.push_back(Stmt::makeAssign(
                    x64::kFlagCF, Expr::makeFlag(FlagOp::CarrySub, lhs, rhs)));
                out.stmts.push_back(Stmt::makeAssign(
                    x64::kFlagOF, Expr::makeFlag(FlagOp::OverflowSub, lhs, rhs)));
            } else if (insn.mnemonic == ZYDIS_MNEMONIC_AND ||
                       insn.mnemonic == ZYDIS_MNEMONIC_OR ||
                       insn.mnemonic == ZYDIS_MNEMONIC_XOR) {
                out.stmts.push_back(Stmt::makeAssign(x64::kFlagCF, Expr::makeImm(0)));
                out.stmts.push_back(Stmt::makeAssign(x64::kFlagOF, Expr::makeImm(0)));
            }
            emitZeroSignFlags16(res, out.stmts);
            return out;
        }

        case ZYDIS_MNEMONIC_CMP:
        case ZYDIS_MNEMONIC_TEST: {
            if (insn.operand_count < 2) return unsupported16();
            ExprPtr lhs = readOp16(ops[0], pc, len);
            ExprPtr rhs = readOp16(ops[1], pc, len);
            if (!lhs || !rhs) return unsupported16();
            if (insn.mnemonic == ZYDIS_MNEMONIC_CMP) {
                ExprPtr res = Expr::makeBin(BinOp::Sub, lhs, rhs);
                out.stmts.push_back(Stmt::makeAssign(
                    x64::kFlagCF, Expr::makeFlag(FlagOp::CarrySub, lhs, rhs)));
                out.stmts.push_back(Stmt::makeAssign(
                    x64::kFlagOF, Expr::makeFlag(FlagOp::OverflowSub, lhs, rhs)));
                emitZeroSignFlags16(res, out.stmts);
            } else {
                ExprPtr res = Expr::makeBin(BinOp::And, lhs, rhs);
                out.stmts.push_back(Stmt::makeAssign(x64::kFlagCF, Expr::makeImm(0)));
                out.stmts.push_back(Stmt::makeAssign(x64::kFlagOF, Expr::makeImm(0)));
                emitZeroSignFlags16(res, out.stmts);
            }
            return out;
        }

        case ZYDIS_MNEMONIC_INC:
        case ZYDIS_MNEMONIC_DEC: {
            if (insn.operand_count < 1) return unsupported16();
            ExprPtr lhs = readOp16(ops[0], pc, len);
            if (!lhs) return unsupported16();
            ExprPtr one = Expr::makeImm(1);
            const bool isInc = (insn.mnemonic == ZYDIS_MNEMONIC_INC);
            ExprPtr res = Expr::makeBin(isInc ? BinOp::Add : BinOp::Sub, lhs, one);
            if (!writeOp16(ops[0], res, out.stmts))
                return unsupported16();
            out.stmts.push_back(Stmt::makeAssign(
                x64::kFlagOF,
                Expr::makeFlag(isInc ? FlagOp::OverflowAdd : FlagOp::OverflowSub,
                               lhs, one)));
            emitZeroSignFlags16(res, out.stmts);
            return out;
        }

        case ZYDIS_MNEMONIC_JMP: {
            if (insn.operand_count < 1) return unsupported16();
            if (ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                ExprPtr target = readOp16(ops[0], pc, len);
                if (!target || target->kind != Expr::Kind::Imm)
                    return unsupported16();
                out.term.kind = TermKind::Jump;
                out.term.target = static_cast<Addr>(static_cast<uint16_t>(target->imm));
                return out;
            }
            ExprPtr target = readOp16(ops[0], pc, len);
            if (!target) return unsupported16();
            out.term.kind = TermKind::IndirectJump;
            out.term.targetExpr = std::move(target);
            return out;
        }

        case ZYDIS_MNEMONIC_JZ:
        case ZYDIS_MNEMONIC_JNZ:
        case ZYDIS_MNEMONIC_JB:
        case ZYDIS_MNEMONIC_JNB:
        case ZYDIS_MNEMONIC_JBE:
        case ZYDIS_MNEMONIC_JNBE:
        case ZYDIS_MNEMONIC_JL:
        case ZYDIS_MNEMONIC_JNL:
        case ZYDIS_MNEMONIC_JLE:
        case ZYDIS_MNEMONIC_JNLE:
        case ZYDIS_MNEMONIC_JS:
        case ZYDIS_MNEMONIC_JNS:
        case ZYDIS_MNEMONIC_JO:
        case ZYDIS_MNEMONIC_JNO: {
            if (insn.operand_count < 1 ||
                ops[0].type != ZYDIS_OPERAND_TYPE_IMMEDIATE)
                return unsupported16();
            ExprPtr cond = flagCond16(insn.mnemonic);
            ExprPtr target = readOp16(ops[0], pc, len);
            if (!cond || !target || target->kind != Expr::Kind::Imm)
                return unsupported16();
            out.term.kind = TermKind::CondJump;
            out.term.cond = std::move(cond);
            out.term.target = static_cast<Addr>(static_cast<uint16_t>(target->imm));
            out.term.fallthrough = static_cast<Addr>(static_cast<uint16_t>(pc + len));
            return out;
        }

        case ZYDIS_MNEMONIC_CALL: {
            if (insn.operand_count < 1) return unsupported16();
            ExprPtr callee = readOp16(ops[0], pc, len);
            if (!callee) return unsupported16();
            out.stmts.push_back(Stmt::makeCall(std::move(callee), {}));
            return out;
        }

        case ZYDIS_MNEMONIC_RET:
        case ZYDIS_MNEMONIC_IRET: {
            out.term.kind = TermKind::Return;
            out.term.retVal = Expr::makeReg(x64::kRax);
            return out;
        }

        default:
            return unsupported16();
    }
}

}  // namespace x86_16
}  // namespace dc
