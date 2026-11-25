// IArchBackend unit tests (BUILD_PLAN Phase 2, WS1): verifies the RV32
// adapter round-trips through the existing decoder/assembler and that the
// registry answers correctly for implemented vs. not-yet-implemented
// architectures. Built as its own executable (dc_arch_tests) so it does
// not disturb the shared dc_tests harness.

#include "dc/arch_backend.hpp"
#include "dc/riscv_asm.hpp"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {

int failures = 0;

#define CHECK(condition)                                                          \
    do {                                                                          \
        if (!(condition)) {                                                       \
            std::fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__,           \
                         __LINE__, #condition);                                   \
            ++failures;                                                           \
        }                                                                         \
    } while (false)

using dc::Addr;
using dc::ArchId;
using dc::DecodedInsn;
using dc::Insn;
using dc::InsnId;

// Assembles `text` at `pc`, feeds the bytes to both backend->decode and
// decodeInsn, and checks the two decoded forms agree field-for-field.
void checkRoundTrip(const dc::IArchBackend& be, const char* text, Addr pc) {
    auto bytes = dc::assembleInsn(text, pc);
    CHECK(bytes.ok);
    if (!bytes.ok) return;

    auto viaBackend = be.decode(std::span<const uint8_t>(*bytes), pc);
    CHECK(viaBackend.ok);
    if (!viaBackend.ok) {
        std::fprintf(stderr, "  decode of '%s' failed: %s\n", text, viaBackend.error.c_str());
        return;
    }

    // Reference decode: same word the cfg.cpp loop would build.
    uint32_t word = 0;
    const size_t n = bytes->size() < 4 ? bytes->size() : 4;
    for (size_t i = 0; i < n; ++i) word |= static_cast<uint32_t>((*bytes)[i]) << (8 * i);
    Insn ref;
    CHECK(dc::decodeInsn(pc, word, ref).ok);

    const Insn& got = viaBackend->insn;
    CHECK(got.pc == ref.pc);
    CHECK(got.id == ref.id);
    CHECK(got.rd == ref.rd);
    CHECK(got.rs1 == ref.rs1);
    CHECK(got.rs2 == ref.rs2);
    CHECK(got.funct3 == ref.funct3);
    CHECK(got.funct7 == ref.funct7);
    CHECK(got.imm == ref.imm);
    CHECK(got.length == ref.length);
    CHECK(viaBackend->bytes.size() == bytes->size());
    CHECK(viaBackend->bytes == *bytes);

    // formatInsn must produce non-empty text and agree with disasmText.
    const std::string fmt = be.formatInsn(got);
    CHECK(!fmt.empty());
    CHECK(fmt == dc::disasmText(got));

    // lift() must bridge to liftInsn without crashing (terminator kind
    // varies: Fall for ALU ops, CondJump/Jump/TailCall for control flow).
    const dc::LiftedInsn lifted = be.lift(got);
    (void)lifted;
}

}  // namespace

int main() {
    const dc::IArchBackend& be = dc::rv32Backend();

    // Identity / descriptor.
    CHECK(be.archId() == ArchId::RV32);
    CHECK(be.archInfo().id == ArchId::RV32);
    CHECK(be.archInfo().addrBits == 32);
    CHECK(be.archInfo().name == "rv32");
    CHECK(be.registerFile().size() == 64);   // 32 int + 32 FP
    CHECK(be.callingConventions().intArgRegs.size() == 8);
    CHECK(be.callingConventions().retReg == dc::rv::A0);
    CHECK(be.callingConventions().isCallerSaved(dc::rv::RA));
    CHECK(be.callingConventions().isCalleeSaved(dc::rv::S0));
    CHECK(be.stepBackend() == nullptr);      // hook lands in Phase 5

    // Registry.
    CHECK(dc::backendFor(ArchId::RV32) == &be);
    CHECK(dc::backendFor(ArchId::RV64) == nullptr);
    CHECK(dc::backendFor(ArchId::X86) == nullptr);
    CHECK(dc::backendFor(ArchId::X64) == nullptr);
    CHECK(dc::backendFor(ArchId::ARM) == nullptr);
    CHECK(dc::backendFor(ArchId::AARCH64) == nullptr);
    CHECK(dc::backendFor(ArchId::SLEIGH) == nullptr);

    // Decode round-trips: 4-byte base forms and 2-byte compressed forms.
    checkRoundTrip(be, "add a0, a1, a2", 0x1000);
    checkRoundTrip(be, "lw a0, 4(sp)", 0x1004);
    checkRoundTrip(be, "addi sp, sp, -16", 0x1008);
    checkRoundTrip(be, "beq a0, a1, 0x1010", 0x100c);
    checkRoundTrip(be, "jal ra, 0x2000", 0x1010);
    checkRoundTrip(be, "mul a0, a1, a2", 0x1014);
    checkRoundTrip(be, "c.nop", 0x1018);
    checkRoundTrip(be, "c.addi a0, 1", 0x101a);
    checkRoundTrip(be, "c.li a1, -1", 0x101c);

    // Hand-encoded sanity: c.nop is halfword 0x0001 -> length 2.
    {
        const uint8_t buf[2] = {0x01, 0x00};
        auto d = be.decode(buf, 0x3000);
        CHECK(d.ok);
        if (d.ok) {
            CHECK(d->insn.length == 2);
            CHECK(d->insn.id == InsnId::Addi);
            CHECK(d->bytes.size() == 2);
        }
    }

    // Error paths: short buffer, reserved encoding, bad asm text.
    {
        const uint8_t one[1] = {0x13};
        CHECK(!be.decode(one, 0x4000).ok);
        // 32-bit insn marker (low bits 11) with only 2 bytes present.
        const uint8_t two[2] = {0x37, 0x00};  // lui a0, ... -> needs 4 bytes
        CHECK(!be.decode(two, 0x4002).ok);
        // Reserved compressed encoding: quadrant 0, funct3 = 1 (c.fld space
        // on RV32) -> expandRvc rejects it.
        const uint8_t rvcBad[2] = {0x00, 0x20};
        CHECK(!be.decode(rvcBad, 0x4004).ok);
    }

    // Assemble: backend->assemble must round-trip through backend->decode.
    CHECK(be.canAssemble());
    {
        auto enc = be.assemble("add a0, a1, a2", 0x5000);
        CHECK(enc.ok);
        if (enc.ok) {
            auto d = be.decode(*enc, 0x5000);
            CHECK(d.ok);
            if (d.ok) {
                CHECK(d->insn.id == InsnId::Add);
                CHECK(d->insn.rd == dc::rv::A0);
                CHECK(d->insn.rs1 == dc::rv::A1);
                CHECK(d->insn.rs2 == dc::rv::A2);
            }
        }
        // Multi-line block support (assembleBlock semantics).
        auto blk = be.assemble("addi a0, zero, 1\naddi a1, zero, 2", 0x6000);
        CHECK(blk.ok);
        if (blk.ok) CHECK(blk->size() == 8);
        // Unsupported mnemonic -> clean error, not a crash.
        CHECK(!be.assemble("definitely_not_an_insn", 0x7000).ok);
    }

    if (failures == 0) {
        std::puts("dc_arch_tests: all checks passed");
        return 0;
    }
    std::fprintf(stderr, "dc_arch_tests: %d check(s) failed\n", failures);
    return 1;
}
