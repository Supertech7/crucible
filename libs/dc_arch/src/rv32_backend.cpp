// RV32 IArchBackend adapter (BUILD_PLAN Phase 2, WS1).
//
// Pure delegation over the existing RV32 implementation: decodeInsn +
// expandRvc (src/riscv.cpp), disasmText/insnName, liftInsn, and
// assembleInsn/assembleBlock (src/riscv_asm.cpp). Nothing here changes
// pipeline behavior — cfg.cpp keeps calling the free functions directly
// until the Phase-2c/d rewiring consumes backendFor()/rv32Backend().

#include "dc/arch_backend.hpp"

#include "dc/riscv_asm.hpp"

namespace dc {
namespace {

class Rv32Backend final : public IArchBackend {
public:
    ArchId archId() const override { return ArchId::RV32; }

    const ArchInfo& archInfo() const override { return rv32Arch(); }

    Result<DecodedInsn> decode(std::span<const uint8_t> bytes,
                               Addr pc) const override {
        // RV32 instructions are 2 bytes (RVC, low bits != 11) or 4 bytes.
        if (bytes.size() < 2) {
            return Result<DecodedInsn>::failure(
                "need at least 2 bytes to decode an RV32 instruction");
        }
        const uint16_t hw = static_cast<uint16_t>(bytes[0]) |
                             static_cast<uint16_t>(static_cast<uint16_t>(bytes[1]) << 8);
        uint32_t word = hw;
        size_t length = 2;
        if ((hw & 3u) == 3u) {
            if (bytes.size() < 4) {
                return Result<DecodedInsn>::failure(
                    "need 4 bytes for a 32-bit RV32 instruction");
            }
            word = static_cast<uint32_t>(bytes[0]) |
                   (static_cast<uint32_t>(bytes[1]) << 8) |
                   (static_cast<uint32_t>(bytes[2]) << 16) |
                   (static_cast<uint32_t>(bytes[3]) << 24);
            length = 4;
        }
        Insn insn;
        auto dec = decodeInsn(pc, word, insn);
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
        return disasmText(insn);
    }

    LiftedInsn lift(const Insn& insn) const override { return liftInsn(insn); }

    Result<std::vector<uint8_t>> assemble(std::string_view asmText,
                                          Addr pc) const override {
        // assembleBlock accepts single lines too and lays multi-line
        // blocks out consecutively from pc, so it covers both uses.
        return assembleBlock(asmText, pc);
    }

    bool canAssemble() const override { return true; }
};

}  // namespace

const IArchBackend& rv32Backend() {
    static const Rv32Backend kRv32;
    return kRv32;
}

// ---------------------------------------------------------------------------
// Self-registration slots for backends living outside dc_arch (dc_x86).
// See registerArchBackend() in arch_backend.hpp for why dc_arch cannot
// reference those backends' symbols directly. Indexed by ArchId; entries
// are written once during static init / first use, then read-only.
// ---------------------------------------------------------------------------
namespace {

constexpr size_t kRegistrySlots = 16;  // > ArchId::SLEIGH with headroom
const IArchBackend* g_registered[kRegistrySlots] = {};

}  // namespace

void registerArchBackend(ArchId id, const IArchBackend& backend) {
    const size_t slot = static_cast<size_t>(id);
    if (slot < kRegistrySlots) g_registered[slot] = &backend;
}

const IArchBackend* backendFor(ArchId id) {
    // Foreign-registered backends win nothing over the hardcoded cases —
    // they only fill ids this switch does not implement (X64 today).
    switch (id) {
        case ArchId::RV32:
            return &rv32Backend();
        case ArchId::RV64:
            return &rv64Backend();
        // X86/X64/ARM/AARCH64/SLEIGH: X64 self-registers from dc_x86 via
        // registerArchBackend(); the rest land in later Phase-2 slices.
        default:
            break;
    }
    const size_t slot = static_cast<size_t>(id);
    if (slot < kRegistrySlots) return g_registered[slot];
    return nullptr;
}

}  // namespace dc
