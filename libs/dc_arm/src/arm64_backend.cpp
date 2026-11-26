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
#include "dc/arm64.hpp"
#include "dc/arm64_asm.hpp"

#include "arm64_common.hpp"   // kScArmBase (same-directory src header)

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

}  // namespace dc
