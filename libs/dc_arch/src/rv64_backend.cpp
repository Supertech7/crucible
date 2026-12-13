// RV64 IArchBackend adapter (BUILD_PLAN Phase 2, RV64 backend).
//
// Delegates to the RV64 decoder/disassembler/lifter in this library
// (rv64_decode.cpp / rv64_lift.cpp) and to the RV64 assembler in
// rv64_asm.cpp (the RV64 counterpart of the RV32 assembler in
// src/riscv_asm.cpp).
//
// Supported ISA (see rv64_decode.cpp header for the full list):
// RV64I/M/A(both widths)/C/Zicsr + Zba/Zbb/Zbs/Zicond subsets. F/D/Q
// and XLEN-dependent bitmanip (Zbkb/Zbc/Zbkx/Zbp) are rejected at
// decode; the assembler refuses what the decoder rejects.

#include "dc/arch_backend.hpp"
#include "dc/rv64_asm.hpp"

namespace dc {
namespace {

class Rv64Backend final : public IArchBackend {
public:
    ArchId archId() const override { return ArchId::RV64; }

    const ArchInfo& archInfo() const override { return rv64Arch(); }

    Result<DecodedInsn> decode(std::span<const uint8_t> bytes,
                               Addr pc) const override {
        // RV64 instructions are 2 bytes (RV64C, low bits != 11) or 4.
        if (bytes.size() < 2) {
            return Result<DecodedInsn>::failure(
                "need at least 2 bytes to decode an RV64 instruction");
        }
        const uint16_t hw = static_cast<uint16_t>(bytes[0]) |
                             static_cast<uint16_t>(static_cast<uint16_t>(bytes[1]) << 8);
        uint32_t word = hw;
        size_t length = 2;
        if ((hw & 3u) == 3u) {
            if (bytes.size() < 4) {
                return Result<DecodedInsn>::failure(
                    "need 4 bytes for a 32-bit RV64 instruction");
            }
            word = static_cast<uint32_t>(bytes[0]) |
                   (static_cast<uint32_t>(bytes[1]) << 8) |
                   (static_cast<uint32_t>(bytes[2]) << 16) |
                   (static_cast<uint32_t>(bytes[3]) << 24);
            length = 4;
        }
        Insn insn;
        auto dec = decodeInsnRv64(pc, word, insn);
        if (!dec.ok) {
            return Result<DecodedInsn>::failure(dec.error);
        }
        DecodedInsn out;
        out.insn = insn;
        out.bytes.assign(bytes.begin(), bytes.begin() + static_cast<std::ptrdiff_t>(length));
        return Result<DecodedInsn>::success(std::move(out));
    }

    std::string formatInsn(const Insn& insn,
                           const InsnSymResolver* /*symResolver*/) const override {
        return disasmTextRv64(insn);
    }

    LiftedInsn lift(const Insn& insn) const override { return liftInsnRv64(insn); }

    Result<std::vector<uint8_t>> assemble(std::string_view asmText,
                                          Addr pc) const override {
        return assembleBlockRv64(asmText, pc);
    }

    bool canAssemble() const override { return true; }
};

}  // namespace

const IArchBackend& rv64Backend() {
    static const Rv64Backend kRv64;
    return kRv64;
}

}  // namespace dc
