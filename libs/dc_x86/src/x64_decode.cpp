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
}  // namespace dc
